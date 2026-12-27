package com.nemesis.bluelinktethering;

import static org.junit.Assert.*;

import android.os.Build;
import android.os.Looper;
import android.view.View;
import android.widget.TextView;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.junit.runner.RunWith;
import org.robolectric.Robolectric;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.Shadows;
import org.robolectric.android.controller.ActivityController;
import org.robolectric.annotation.Config;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

@RunWith(RobolectricTestRunner.class)
@Config(sdk = 19, qualifiers = "w1280dp-h480dp-land-mdpi")
public class KitKatTest {
    @Rule public TemporaryFolder folder = new TemporaryFolder();

    @Test public void kitKatDoesNotLoadNewNetworkApis() {
        assertEquals(19, Build.VERSION.SDK_INT);
        Capture capture = new Capture("initial", FrameworkChecks.collect(RuntimeEnvironment.getApplication()));
        assertEquals("unsupported", capture.find("android_network_api").status);
        assertEquals("unsupported", capture.find("network_transport").status);
        assertEquals("unsupported", capture.find("upstream_authorization").status);
        assertNotNull(capture.find("visible_interfaces"));
    }

    @Test public void consoleCanOpenAndExitOnKitKat() {
        ActivityController<MainActivity> controller = Robolectric.buildActivity(MainActivity.class).setup();
        MainActivity activity = controller.get();
        Shadows.shadowOf(Looper.getMainLooper()).idle();
        View root = activity.findViewById(android.R.id.content);
        ArrayList<View> buttons = new ArrayList<>();
        root.findViewsWithText(buttons, activity.getString(R.string.capture), View.FIND_VIEWS_WITH_TEXT);
        assertFalse(buttons.isEmpty());
        assertTrue(buttons.get(0) instanceof TextView);
        activity.finish();
        assertTrue(activity.isFinishing());
        controller.pause().stop().destroy();
    }

    @Test public void repeatedVisitsKeepDistinctIdsAndAllPhases() throws Exception {
        VisitStore store = new VisitStore(folder.getRoot());
        List<Capture> visit = new ArrayList<>();
        for (int i = 0; i < VisitStore.MAX_HISTORY; i++) {
            List<Check> checks = Arrays.asList(new Check("tools", "tools", "ok", "ip=1,iw=0"),
                    new Check("wireless", "iw", "unsupported", "ap_stations=unknown"));
            visit.add(new Capture(Capture.PHASES[i % 4], checks));
            store.commit(visit);
        }
        List<Capture> read = store.load();
        assertEquals(16, read.size());
        for (int i = 0; i < read.size(); i++) {
            assertEquals(visit.get(i).captureId, read.get(i).captureId);
            assertEquals(i % 4, read.get(i).phaseIndex());
            assertEquals("ip=1,iw=0", read.get(i).find("tools").summary);
        }
        ByteArrayOutputStream exported = new ByteArrayOutputStream();
        VisitStore.write(read, exported);
        File history = new File(folder.getRoot(), "diagnostic-captures-v2.json");
        assertArrayEquals(Files.readAllBytes(history.toPath()), exported.toByteArray());
        visit.add(visit.get(0));
        assertThrows(IOException.class, () -> store.commit(visit));
        assertEquals(16, store.load().size());
        read.remove(3);
        store.commit(read);
        assertEquals(visit.get(4).captureId, store.load().get(3).captureId);
        store.commit(Collections.emptyList());
        assertTrue(store.load().isEmpty());
    }

    @Test public void acceptsLegacyToolGuardAndPackageStatus() throws Exception {
        VisitStore store = new VisitStore(folder.getRoot());
        List<Check> rows = Arrays.asList(
                new Check("host_guard", "shell", "unsupported", "timeout_required=1"),
                new Check("active_network", "android_service", "ok", "Android reports no active network."),
                new Check("packages", "pm", "ok", "app=0.3.0,korea_projection_app=unknown,"
                        + "korea_projection_status=failed,korea_projection_alt=unknown,"
                        + "korea_projection_alt_status=failed,hmgapi_android=unknown,hmgapi_android_status=failed"));
        store.commit(Collections.singletonList(new Capture("initial", rows)));
        Capture restored = store.load().get(0);
        assertEquals("timeout_required=1", restored.find("host_guard").summary);
        assertEquals("0.3.0", restored.find("packages").field("app"));
    }

    @Test public void badOrDuplicateHistoryNeverReplacesTheDataOnLoad() throws Exception {
        VisitStore store = new VisitStore(folder.getRoot());
        List<Check> rows = Collections.singletonList(new Check("tools", "tools", "ok", "ip=1"));
        Capture item = new Capture("initial", rows);
        File file = new File(folder.getRoot(), "diagnostic-captures-v2.json");
        store.commit(Collections.singletonList(item));
        String original = new String(Files.readAllBytes(file.toPath()), "UTF-8");
        for (String malformed : Arrays.asList(original.replace("initial", "other"),
                original.replace("ip=1", "address=192.0.2.3"), original + "{}", original.substring(0, 65),
                original.replace("ip=1", "secret=token"), original.replace(item.generatedAt, "invalid"))) {
            Files.write(file.toPath(), malformed.getBytes("UTF-8"));
            assertThrows(IOException.class, store::load);
            assertEquals(malformed, new String(Files.readAllBytes(file.toPath()), "UTF-8"));
        }
        for (String field : Arrays.asList("customer=private", "token=id", "name=untrusted", "ip=1.2.3.4")) {
            Capture invalid = new Capture("initial", Collections.singletonList(
                    new Check("active_network", "android_service", "ok", field)));
            store.commit(Collections.singletonList(invalid));
            assertThrows(IOException.class, store::load);
        }
        store.commit(Arrays.asList(item, item));
        assertThrows(IOException.class, store::load);
        byte[] damaged = Files.readAllBytes(file.toPath());
        store.preserveUnreadable();
        assertTrue(store.load().isEmpty());
        File[] backups = folder.getRoot().listFiles((dir, name) -> name.endsWith(".bak"));
        assertEquals(1, backups.length);
        assertArrayEquals(damaged, Files.readAllBytes(backups[0].toPath()));
        store.commit(Collections.singletonList(item));
        assertEquals(1, store.load().size());
    }
}
