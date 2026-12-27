package com.nemesis.bluelinktethering;

import static org.junit.Assert.*;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

public class UsbExportTest {
    @Rule public TemporaryFolder folder = new TemporaryFolder();
    private final byte[] report = "{\"schema_version\":2}\n".getBytes(StandardCharsets.UTF_8);

    private static String mounted(File file) {
        return "/dev/test " + file.getPath() + " vfat rw,nosuid,nodev 0 0\n";
    }

    @Test public void rejectsStaleReadOnlyDuplicateAndUntrustedMounts() throws Exception {
        File root = folder.getRoot().getCanonicalFile();
        File usb0 = folder.newFolder("usb0").getCanonicalFile();
        File usb1 = folder.newFolder("usb1").getCanonicalFile();
        File other = folder.newFolder("other").getCanonicalFile();
        Files.createSymbolicLink(new File(root, "usb2").toPath(), other.toPath());
        assertTrue(UsbExport.targets(() -> new StringReader(""), root).isEmpty());
        String text = mounted(usb0).replace("rw", "ro") + mounted(usb1) + mounted(usb1)
                + mounted(new File(root, "usb2")) + mounted(other) + mounted(new File(root, "usb10"));
        assertTrue(UsbExport.targets(() -> new StringReader(text), root).isEmpty());
        assertTrue(UsbExport.targets(() -> new StringReader(mounted(usb0).replace("vfat", "tmpfs")), root).isEmpty());
        assertThrows(IOException.class, () -> UsbExport.targets(() -> { throw new IOException(); }, root));
    }

    @Test public void exportIsReadBackAndDoesNotOverwritePreviousVisit() throws Exception {
        File root = folder.getRoot().getCanonicalFile();
        File usb0 = folder.newFolder("usb0").getCanonicalFile();
        File usb1 = folder.newFolder("usb1").getCanonicalFile();
        UsbExport.Mounts mounts = () -> new StringReader(mounted(usb1) + mounted(usb0));
        List<UsbExport.Volume> available = UsbExport.targets(mounts, root);
        assertEquals(2, available.size());
        UsbExport.Volume volume = available.get(1);
        File first = UsbExport.export(volume, mounts, stream -> stream.write(report));
        File second = UsbExport.export(volume, mounts, stream -> stream.write(report));
        assertNotEquals(first, second);
        assertEquals(usb1, first.getParentFile());
        assertArrayEquals(report, Files.readAllBytes(first.toPath()));
        assertArrayEquals(report, Files.readAllBytes(second.toPath()));
        assertEquals(0, usb0.list().length);
    }

    @Test public void removalOrReplacementCannotPassVerification() throws Exception {
        File root = folder.getRoot().getCanonicalFile();
        File usb = folder.newFolder("usb0").getCanonicalFile();
        String mount = mounted(usb);
        UsbExport.Volume selected = UsbExport.targets(() -> new StringReader(mount), root).get(0);
        assertThrows(IOException.class, () -> UsbExport.export(selected,
                () -> new StringReader(mount.replace("/dev/test", "/dev/new")), out -> out.write(report)));
        assertEquals(0, usb.list().length);
        AtomicInteger attempts = new AtomicInteger();
        assertThrows(IOException.class, () -> UsbExport.export(selected,
                () -> new StringReader(attempts.getAndIncrement() == 0 ? mount : ""), out -> out.write(report)));
        assertTrue(attempts.get() >= 2);
        assertTrue(usb.list()[0].endsWith(".json.part"));
    }

    @Test public void interruptedWriteDoesNotPublishAnIncompleteReport() throws Exception {
        File root = folder.getRoot().getCanonicalFile();
        File usb = folder.newFolder("usb0").getCanonicalFile();
        UsbExport.Mounts mounts = () -> new StringReader(mounted(usb));
        UsbExport.Volume volume = UsbExport.targets(mounts, root).get(0);
        assertThrows(IOException.class, () -> UsbExport.export(volume, mounts, out -> {
            out.write(report);
            throw new IOException("disk full");
        }));
        assertEquals(0, usb.list().length);
    }

    @Test public void rejectsTruncationExtraBytesNullStreamsAndContentErrors() throws Exception {
        byte[] expected = UsbExport.write(new ByteArrayOutputStream(), out -> out.write(report));
        UsbExport.verify(new ByteArrayInputStream(report), expected);
        assertThrows(IOException.class, () -> UsbExport.verify(null, expected));
        assertThrows(IOException.class, () -> UsbExport.write(null, out -> out.write(report)));
        assertThrows(IOException.class, () -> UsbExport.verify(new ByteArrayInputStream(report, 0, 10), expected));
        assertThrows(IOException.class, () -> UsbExport.verify(new ByteArrayInputStream(
                java.util.Arrays.copyOf(report, report.length + 1)), expected));
        assertThrows(IOException.class, () -> UsbExport.write(new ByteArrayOutputStream(), out -> { throw new IOException(); }));
    }
}
