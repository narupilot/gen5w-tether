"""Guard the vehicle diagnostic entry points against accidental mutating probes."""

from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
import unittest
from xml.etree import ElementTree


ROOT = Path(__file__).resolve().parents[1]
COLLECTOR = ROOT / "package/bin/diagnose.sh"
ACTIVITY = ROOT / "android/app/src/main/java/com/nemesis/bluelinktethering/MainActivity.java"


class CaptureBoundaryTests(unittest.TestCase):
    def test_nemesis_bridge_uses_only_fixed_command_and_arguments(self):
        source = ACTIVITY.read_text()
        self.assertIn('NEMESIS_BINARY = "/system/xbin/nemesis";', source)
        self.assertIn(
            'COLLECTOR_COMMAND = "/system/bin/sh /data/nemesis/apps/5w.bluelink.tethering/bin/diagnose.sh";',
            source,
        )
        self.assertEqual(
            re.findall(r"new ProcessBuilder\(([^\n]+?)\)", source),
            ['NEMESIS_BINARY, "root", "-c", COLLECTOR_COMMAND'],
        )

    def test_android_permissions_and_process_launch_surface(self):
        manifest = ElementTree.parse(ROOT / "android/app/src/main/AndroidManifest.xml")
        ns = "{http://schemas.android.com/apk/res/android}"
        permissions = {tag.get(ns + "name"): tag.get(ns + "maxSdkVersion")
                       for tag in manifest.findall("uses-permission")}
        self.assertEqual(permissions, {
            "android.permission.ACCESS_NETWORK_STATE": None,
            "android.permission.GET_TASKS": "19",
            "android.permission.WRITE_EXTERNAL_STORAGE": "19",
        })
        self.assertEqual(manifest.find("application").get(ns + "allowBackup"), "false")
        sources = "\n".join(file.read_text() for file in ACTIVITY.parent.glob("*.java"))
        self.assertEqual(sources.count("new ProcessBuilder("), 1)
        self.assertNotRegex(sources, r"Runtime[.]getRuntime|[.]exec\(|getRunningTasks\(|getRecentTasks\(")
        self.assertNotIn("getIntent()", sources)
        self.assertIn("Intent.EXTRA_LOCAL_ONLY, true", sources)

    def test_install_hook_grants_only_our_own_regular_file_owner_execution(self):
        program = COLLECTOR.with_name("install.sh").read_text()
        self.assertNotIn("chmod", COLLECTOR.read_text())
        self.assertNotIn("/data/nemesis/apps/korea.projection/bin/", COLLECTOR.read_text())
        self.assertEqual([line for line in program.splitlines() if "chmod" in line],
                         ['/system/bin/chmod 0700 "$root/bin/busybox"'])
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "bin").mkdir()
            tool = root / "bin/busybox"
            outside = root / "unrelated"
            outside.write_bytes(b"unrelated")
            outside.chmod(0o644)
            script = root / "hook.sh"
            script.write_text(program.replace("/data/nemesis/apps/5w.bluelink.tethering", str(root))
                              .replace("/system/bin/chmod", "/bin/chmod"))
            def install(*args, cwd=root):
                return subprocess.run(["/bin/sh", str(script), *args], cwd=cwd, timeout=5).returncode
            self.assertNotEqual(install(), 0)
            tool.symlink_to(outside)
            self.assertNotEqual(install(), 0)
            self.assertEqual(outside.stat().st_mode & 0o7777, 0o644)
            tool.unlink()
            tool.write_bytes(b"tool")
            tool.chmod(0o644)
            self.assertNotEqual(install(cwd=root / "bin"), 0)
            self.assertNotEqual(install("ignored"), 0)
            self.assertEqual(tool.stat().st_mode & 0o7777, 0o644)
            self.assertEqual(install(), 0)
            self.assertEqual(install(), 0)
            self.assertEqual(tool.stat().st_mode & 0o7777, 0o700)
            self.assertEqual(outside.stat().st_mode & 0o7777, 0o644)

    def test_wrapped_queries_are_explicitly_allowlisted(self):
        lines = COLLECTOR.read_text().splitlines()
        commands = {
            line.strip().removeprefix("run_capture ")
            for line in lines
            if line.strip().startswith("run_capture ")
        }
        netd_queries = {
            line.strip().removeprefix("run_ndc_capture ")
            for line in lines
            if line.strip().startswith("run_ndc_capture ")
        }
        allowed = {
            "ip -o link show",
            *(f"ip -o -{family} address show" for family in (4, 6)),
            *(f"ip -{family} route show table all" for family in (4, 6)),
            *(f"ip -{family} rule show" for family in (4, 6)),
            *(f"ip -{family} neigh show" for family in (4, 6)),
            "iptables-save --modprobe=/dev/null", "ip6tables-save --modprobe=/dev/null",
            'iptables --modprobe=/dev/null -t "$fw_table" -S',
            'ip6tables --modprobe=/dev/null -t "$fw_table" -S',
            "iw dev", "iw list",
            'iw dev "$iface" station dump',
            "ps", "getprop sys.kp.aa_ap", "getprop init.svc.netd",
            "service check connectivity", "service check network_management",
            'ndc "$@"',
            'dumpsys package "$1"', "nemesis version",
        }
        self.assertEqual(commands, allowed)
        self.assertEqual(netd_queries, {"210 tether status", "111 tether interface list", "112 tether dns list"})
