package com.nemesis.bluelinktethering;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.Reader;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

/** App-UID only. Never use the collector, a root shell, a path from an intent
 * or a directory that merely happens to exist as evidence of a mounted USB. */
final class UsbExport {
    interface Content { void write(OutputStream out) throws IOException; }
    interface Mounts { Reader open() throws IOException; }

    static final class Volume {
        final File root;
        private final String mount;

        private Volume(File root, String mount) {
            this.root = root;
            this.mount = mount; // Ephemeral comparison only. Never part of a report.
        }

        private void requireMounted(Mounts mounts) throws IOException {
            if (root.equals(root.getCanonicalFile()) && root.isDirectory()) {
                for (Volume current : targets(mounts, root.getParentFile())) {
                    if (current.root.equals(root) && current.mount.equals(mount)) return;
                }
            }
            throw new IOException("USB removed or changed");
        }
    }

    static List<Volume> targets(Mounts mounts, File storage) throws IOException {
        Volume[] found = new Volume[3];
        boolean[] seen = new boolean[3];
        try (BufferedReader reader = new BufferedReader(mounts.open())) {
            String line;
            while ((line = reader.readLine()) != null) {
                String[] parts = line.split("\\s+");
                if (parts.length < 4) continue;
                for (int i = 0; i < found.length; i++) {
                    File root = new File(storage, "usb" + i);
                    if (!parts[1].equals(root.getPath())) continue;
                    List<String> options = Arrays.asList(parts[3].split(","));
                    if (!seen[i] && options.contains("rw") && !options.contains("ro")
                            && !parts[2].equals("tmpfs") && !parts[2].equals("ramfs")
                            && root.isDirectory() && root.equals(root.getCanonicalFile()) && root.canWrite()) {
                        found[i] = new Volume(root, line);
                    } else {
                        found[i] = null;
                    }
                    seen[i] = true;
                }
            }
        }
        List<Volume> result = new ArrayList<>();
        for (Volume volume : found) if (volume != null) result.add(volume);
        return result;
    }

    static String newName() {
        return "gen5w-" + UUID.randomUUID().toString().substring(0, 13) + ".json";
    }

    static File export(Volume volume, Mounts mounts, Content content) throws IOException {
        volume.requireMounted(mounts);
        File file = new File(volume.root, newName());
        File staged = new File(volume.root, file.getName() + ".part");
        if (!staged.createNewFile() || !staged.equals(staged.getCanonicalFile())) throw new IOException("USB create");
        try {
            byte[] expected;
            try (FileOutputStream stream = new FileOutputStream(staged)) {
                expected = write(stream, content);
                stream.getFD().sync();
            }
            volume.requireMounted(mounts);
            try (InputStream check = new FileInputStream(staged)) {
                verify(check, expected);
            }
            volume.requireMounted(mounts);
            if (file.exists() || !file.equals(file.getCanonicalFile()) || !staged.renameTo(file)) {
                throw new IOException("USB commit");
            }
        } catch (IOException | RuntimeException error) {
            // On a disconnect leave a .part marker. Never remove a file on
            // replacement media, or a document chosen through a provider.
            try {
                volume.requireMounted(mounts);
                if (staged.equals(staged.getCanonicalFile())) staged.delete();
            } catch (IOException | RuntimeException ignored) { }
            throw error;
        }
        return file;
    }

    static byte[] write(OutputStream stream, Content content) throws IOException {
        if (stream == null) throw new IOException("output unavailable");
        MessageDigest digest = sha256();
        DigestOutputStream output = new DigestOutputStream(stream, digest);
        content.write(output);
        output.flush();
        return digest.digest();
    }

    static void verify(InputStream stream, byte[] expected) throws IOException {
        if (stream == null) throw new IOException("readback unavailable");
        MessageDigest digest = sha256();
        byte[] buffer = new byte[8192];
        int read, total = 0;
        while ((read = stream.read(buffer)) != -1) {
            total += read;
            if (read == 0 || total > VisitStore.MAX_BYTES) throw new IOException("readback size");
            digest.update(buffer, 0, read);
        }
        if (total == 0 || !MessageDigest.isEqual(expected, digest.digest())) throw new IOException("mismatch");
    }

    private static MessageDigest sha256() {
        try { return MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException e) { throw new AssertionError(e); }
    }

    private UsbExport() { }
}
