import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "package/bin/diagnose.sh"


class PrivilegedCollectorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.fixture = Path(self.temp.name)
        self.bin = self.fixture / "bin"
        self.bin.mkdir()
        self.script = self.fixture / "diagnose.sh"
        # Redirect the trusted Android PATH to synthetic allowlisted commands.
        source = SCRIPT.read_text().replace(
            "PATH=/system/bin:/system/xbin:/data/nemesis/bin",
            f"PATH={self.bin}",
        ).replace(
            "/data/nemesis/apps/5w.bluelink.tethering/bin/busybox",
            str(self.bin / "busybox"),
        ).replace(
            "/system/bin/busybox", str(self.bin / "system_busybox"),
        ).replace(
            "/data/local/tmp/korea-projection-status.txt",
            str(self.fixture / "kp-status.txt"),
        ).replace(
            "/proc/net/arp",
            str(self.fixture / "arp"),
        ).replace(
            "/data/nemesis/apps/5w.bluelink.tethering/bin/topology.awk",
            str(SCRIPT.with_name("topology.awk")),
        ).replace(
            "/data/nemesis/apps/5w.bluelink.tethering/bin/relationships.awk",
            str(SCRIPT.with_name("relationships.awk")),
        )
        # Never inspect the test runner's real process list or network state.
        for device_path, local in (
            ("/proc/", "proc/"), ("/sys/module/", "sys/module/"), ("/sys/class/", "sys/class/"),
            ("/data/misc/dhcp/", "dhcp/"), ("/data/local/tmp/korea.projection", "kp"),
            ("/data/nemesis/apps/", "apps/"), ("/data/hmgapi/", "hmgapi/"),
        ):
            source = source.replace(device_path, str(self.fixture) + "/" + local)
        self.script.write_text(source)
        self.put("id", "#!/bin/sh\n[ \"$#\" -eq 0 ] || exit 1\necho 'uid=0(root) gid=0(root) groups=0(root)'\n")
        self.put("getprop", "#!/bin/sh\ncase \"$1\" in ro.build.version.sdk) echo 19;; sys.kp.aa_ap) echo true;; esac\n")
        self.put("timeout", "#!/bin/sh\nshift\nexec \"$@\"\n")
        self.put("true", "#!/bin/sh\nexit 0\n")
        self.put("ip", self.ip_fixture())
        self.put("iptables-save", "#!/bin/sh\ncat <<'OUT'\n*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -s 10.99.0.1/24 -j ACCEPT\nCOMMIT\n*nat\n:POSTROUTING ACCEPT [0:0]\n-A POSTROUTING -o wlan0 -j MASQUERADE\nCOMMIT\n*mangle\n:PREROUTING ACCEPT [0:0]\nCOMMIT\nOUT\n")
        self.put("ip6tables-save", "#!/bin/sh\ncat <<'OUT'\n*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -s 2001:db8::1 -j ACCEPT\nCOMMIT\nOUT\n")
        self.put("iw", self.iw_fixture())
        self.put("ps", "#!/bin/sh\n[ \"$#\" -eq 0 ] || exit 1\ncat <<'OUT'\nUSER PID PPID VSIZE RSS WCHAN PC NAME\nroot 123 1 100 10 0 0 korea.projection.app\nroot 124 1 100 10 0 0 dnsmasq\nsystem 125 1 100 10 0 0 system_server\nOUT\n")
        self.put("dumpsys", """#!/bin/sh
case "$*" in
  "package hmgapi.app") echo ' versionName=1.0.2';;
  "package korea.projection.app") echo ' versionName=1.8.0';;
  "package com.nemesis.bluelinktethering") echo ' versionName=0.3.1';;
  *) echo 'Unknown package';;
esac
""")
        self.put("service", "#!/bin/sh\ncase \"$*\" in 'check connectivity') echo 'Service connectivity: found';; 'check network_management') echo 'Service network_management: not found';; esac\n")
        self.put("ndc", self.ndc_fixture())
        cat = shutil.which("cat")
        if cat:
            (self.bin / "cat").symlink_to(cat)
        awk = shutil.which("awk")
        if awk:
            (self.bin / "awk").symlink_to(awk)
        head = shutil.which("head")
        if head:
            (self.bin / "head").symlink_to(head)

    def with_providers(self):
        (self.bin / "tr").symlink_to(shutil.which("tr"))
        fixtures = {
            "proc/301/stat": "301 (hostapd) S 1 0 0\n",
            "proc/301/cmdline": "hostapd\0/data/misc/wifi/hostapd-kp.conf\0-i\0wlan0\0",
            "proc/302/stat": "302 (dnsmasq) S 1 0 0\n",
            "proc/302/cmdline": ("dnsmasq\0--interface=wlan0\0"
                "--dhcp-range=192.0.2.10,192.0.2.50,255.255.255.0,1h\0"
                "--dhcp-option=3\0--dhcp-option=6\0--other=DO_NOT_EMIT\0"),
            "proc/sys/kernel/random/boot_id": "SYNTHETIC_BOOT_ID\n",
            "sys/class/net/wlan0/ifindex": "2\n",
            "sys/class/net/wlan0/phy80211/index": "0\n",
            "kp/ktime": "SYNTHETIC_BOOT_ID 245.33 2\n",
            "kp/dnsmasq.pid": "302 SYNTHETIC_BOOT_ID\n",
            "dhcp/dnsmasq.leases": "9000 aa:bb:cc:dd:ee:ff 192.0.2.9 DO_NOT_EMIT *\n",
            "apps/korea.projection/NEMESIS.data": "package-version=1.8.0\n",
            "apps/hmgapi/NEMESIS.data": "package-version=1.0.2\n",
            "hmgapi/mods/wireless-carplay-aa/mod.json": '  "version": "2.4.9",\n',
            "kp-status.txt": "ap_mode=ours\nour_ap=yes\nother_ap=no\nour_dhcp=yes\ncp_conn=1\n",
        }
        for name, data in fixtures.items():
            path = self.fixture / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(data)
        self.put("nemesis", "#!/bin/sh\necho 1.16.9\n")

    def test_process_ownership_and_dhcp_relationships(self):
        self.with_providers()
        result = self.run_script()
        rows = {row["id"]: row for row in map(json.loads, result.stdout.splitlines())}
        self.assertIn("owner=kp_hostapd", result.stdout)
        self.assertIn("owner=kp_dnsmasq", result.stdout)
        self.assertIn("option=router,state=suppressed", result.stdout)
        self.assertIn("option=dns,state=suppressed", result.stdout)
        self.assertIn("mac_ref=mac1", rows["rel_lease_1"]["summary"])
        self.assertIn("mac_ref=mac1", rows["rel_station_1"]["summary"])
        self.assertIn("mac_ref=mac1", rows["rel_ipv4_neighbor_1"]["summary"])
        self.assertNotRegex(result.stdout, "SYNTHETIC|DO_NOT_EMIT|192[.]0[.]2[.]9|wlan0")
        (self.fixture / "kp/dnsmasq.pid").write_text("302 STALE\n")
        (self.fixture / "proc/301/stat").write_text("301 (hostapd) Z 1 0 0\n")
        result = self.run_script()
        self.assertNotIn("owner=kp_dnsmasq", result.stdout)
        self.assertNotIn("owner=kp_hostapd", result.stdout)
        self.assertIn("owner=unknown_dnsmasq", result.stdout)

    def tearDown(self):
        self.temp.cleanup()

    def put(self, name, content):
        path = self.bin / name
        path.write_text(content)
        path.chmod(0o755)

    @staticmethod
    def ip_fixture():
        return """#!/bin/sh
case "$*" in
  '-o link show') echo '2: wlan0: <BROADCAST,UP,LOWER_UP> mtu 1500'; echo '3: rmnet_data0: <UP> mtu 1500';;
  '-o -4 address show') echo '2: wlan0 inet 192.0.2.9/24 scope global wlan0';;
  '-o -6 address show') echo '3: rmnet_data0 inet6 2001:db8::1/64 scope global';;
  '-4 route show table all') echo 'default via 192.0.2.1 dev wlan0'; echo '10.0.0.0/8 dev rmnet_data0 table 100';;
  '-6 route show table all') echo 'default via fe80::1 dev rmnet_data0';;
  '-4 rule show') echo '100: from all fwmark 0x10/0xff iif wlan0 lookup 100';;
  '-6 rule show') echo '100: from all oif wlan0 lookup 101';;
  '-4 neigh show') echo '192.0.2.9 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE';;
  '-6 neigh show') echo 'fe80::2 dev rmnet_data0 lladdr 00:11:22:33:44:55 STALE';;
  *) exit 1;;
esac
"""

    @staticmethod
    def iw_fixture():
        return """#!/bin/sh
if [ "$*" = 'dev' ]; then
cat <<'OUT'
phy#0
 Interface wlan0
  type AP
phy#1
 Interface wlan1
  type managed
OUT
elif [ "$*" = 'dev wlan0 station dump' ]; then
 echo 'Station aa:bb:cc:dd:ee:ff (on wlan0)'
elif [ "$*" = 'list' ]; then
 echo ' Band 1:'
 echo '  Supported interface modes:'
 echo '   * managed'
 echo '   * AP'
fi
"""

    def run_script(self, *args):
        env = dict(os.environ, PATH=str(self.bin))
        return subprocess.run(["/bin/sh", str(self.script), *args], env=env,
                              text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=10, check=False)

    def ndc_fixture(self):
        log = self.fixture / "ndc.calls"
        return f'''#!/bin/sh
echo "$*" >> '{log}'
case "$*" in
  'tether status') echo '210 0 Tethering services started';;
  'tether interface list') echo '111 0 wlan0'; echo '200 0 Tether operation succeeded';;
  'tether dns list') echo '112 0 192.0.2.1'; echo '200 0 Tether operation succeeded';;
  *) exit 1;;
esac
'''

    def test_synthetic_root_android_run_emits_private_safe_json_lines(self):
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertTrue(rows)
        self.assertEqual(rows[-1]["id"], "collector_end")
        self.assertEqual({"id", "source", "status", "summary"}, set(rows[0]))
        self.assertTrue(all(row["status"] in {"ok", "unsupported", "permission_denied", "failed"} for row in rows))
        output = result.stdout
        for secret in ("192.0.2.1", "192.0.2.9", "fe80::1", "aa:bb:cc:dd:ee:ff",
                       "2001:db8::1", "korea.projection.app"):
            self.assertNotIn(secret, output)
        by_id = {row["id"]: row for row in rows}
        self.assertIn("default4_type=wifi", by_id["routes"]["summary"])
        self.assertIn("default6_type=cellular", by_id["routes"]["summary"])
        self.assertIn("ap_stations=1", by_id["wireless"]["summary"])
        self.assertIn("ipv4_filter=1", by_id["firewall"]["summary"])
        self.assertIn("ipv4_nat=1", by_id["firewall"]["summary"])
        self.assertIn("rx_marks4=1", by_id["routing_rules"]["summary"])
        self.assertIn("mark=0x10,mask=0xff", by_id["ipv4_rule_1"]["summary"])
        self.assertIn("ipv4_records=1", by_id["addresses"]["summary"])
        self.assertIn("connectivity=present", by_id["android_services"]["summary"])
        self.assertIn("network_management=absent", by_id["android_services"]["summary"])
        self.assertIn("korea_projection_app=1.8.0", by_id["packages"]["summary"])
        self.assertIn("hmgapi_android=1.0.2,hmgapi_android_status=ok", by_id["packages"]["summary"])
        self.assertIn("rel_tether_1", by_id)
        self.assertIn("rel_tether_1", result.stdout)
        calls = (self.fixture / "ndc.calls").read_text().splitlines()
        self.assertEqual(calls, ["tether status", "tether interface list", "tether dns list"])
        self.assertNotRegex(result.stdout, r"(?i)tether (start|stop|enable|disable)")

    def test_parser_and_lease_failures_are_separate_without_duplicate_rows(self):
        parser = self.fixture / "broken.awk"
        self.script.write_text(self.script.read_text().replace(str(SCRIPT.with_name("relationships.awk")), str(parser)))
        parser.write_text("BEGIN { exit 1 }\n")
        rows = list(map(json.loads, self.run_script().stdout.splitlines()))
        self.assertEqual(len(rows), len({(row["source"], row["id"]) for row in rows}))
        by_id = {row["id"]: row for row in rows}
        self.assertEqual(by_id["topology_relations"]["status"], "failed")
        self.assertEqual(by_id["dhcp_leases"]["status"], "unsupported")
        self.assertEqual(rows[-1]["id"], "collector_end")
        self.with_providers()
        parser.unlink()
        rows = list(map(json.loads, self.run_script().stdout.splitlines()))
        by_id = {row["id"]: row for row in rows}
        self.assertEqual(by_id["dhcp_leases"]["status"], "unsupported")
        self.assertEqual(by_id["dhcp_leases"]["summary"], "reason=parser_unavailable")
        self.assertEqual(by_id["nemesis_version"]["status"], "ok")
        self.assertEqual(rows[-1]["id"], "collector_end")

    def test_failed_probe_is_unknown_and_never_reported_as_zero(self):
        self.put("ip", "#!/bin/sh\ncase \"$*\" in '-4 route show table all') exit 1;; *) echo '2: wlan0: <UP>'; exit 0;; esac\n")
        result = self.run_script()
        rows = {row["id"]: row for row in map(json.loads, result.stdout.splitlines())}
        self.assertEqual(rows["routes"]["status"], "failed")
        self.assertIn("ipv4=unknown", rows["routes"]["summary"])
        self.assertEqual(rows["relationship_input_routes4"]["status"], "failed")
        self.assertNotIn("rel_routes4_summary", rows)

    def test_ndc_aosp_unsupported_codes_are_not_treated_as_empty_success(self):
        self.put("ndc", "#!/bin/sh\ncase \"$*\" in 'tether status') echo '111 0 Command not recognized';; 'tether interface list') echo '112 0 Tethering unsupported';; 'tether dns list') echo '111 0 Command not recognized';; esac\n")
        result = self.run_script()
        rows = {row["id"]: row for row in map(json.loads, result.stdout.splitlines())}
        self.assertEqual(rows["netd_tether_feature"]["status"], "unsupported")
        self.assertIn("availability=unsupported", rows["netd_tether_feature"]["summary"])
        self.assertNotIn("rel_tether_summary", rows)
        self.assertEqual(rows["relationship_input_tether"]["status"], "unsupported")

    def test_kitkat_terminal_response_and_independent_statuses(self):
        self.put("ndc", """#!/bin/sh
case "$*" in
  'tether status') echo '210 0 Tethering services started';;
  'tether interface list') echo '111 0 ap-test';;
  'tether dns list') echo '400 0 Permission denied';;
esac
""")
        rows = {row["id"]: row for row in map(json.loads, self.run_script().stdout.splitlines())}
        self.assertEqual(rows["netd_tether_feature"]["status"], "ok")
        self.assertEqual(rows["netd_tether_interfaces"]["status"], "failed")
        self.assertEqual(rows["netd_tether_dns"]["status"], "permission_denied")
        self.assertNotIn("rel_tether_2", rows)
        self.assertEqual(rows["collector_end"]["status"], "ok")

    def test_kitkat_empty_lists_are_not_missing_queries(self):
        self.put("ndc", """#!/bin/sh
case "$*" in
  'tether status') echo '210 0 Tethering services stopped';;
  *) echo '200 0 Tether operation succeeded';;
esac
""")
        rows = {row["id"]: row for row in map(json.loads, self.run_script().stdout.splitlines())}
        self.assertEqual(rows["netd_tether_interfaces"]["summary"], "interfaces=0")
        self.assertEqual(rows["netd_tether_dns"]["summary"], "dns_records=0")
        self.assertEqual(rows["netd_tether_interfaces"]["status"], "ok")

    def test_ndc_unknown_response_code_is_failed(self):
        self.put("ndc", "#!/bin/sh\necho '500 0 Internal error'\n")
        result = self.run_script()
        rows = {row["id"]: row for row in map(json.loads, result.stdout.splitlines())}
        self.assertEqual(rows["netd_tether_feature"]["status"], "failed")
        self.assertEqual(rows["relationship_input_tether"]["status"], "failed")

    def test_ndc_error_after_list_record_is_failed(self):
        self.put("ndc", "#!/bin/sh\ncase \"$*\" in 'tether status') echo '210 0 Tethering services started';; *) echo '111 0 wlan0'; echo '500 0 Internal error';; esac\n")
        rows = {row["id"]: row for row in map(json.loads, self.run_script().stdout.splitlines())}
        self.assertIn("interfaces=unknown", rows["netd_tether_feature"]["summary"])

    def test_kitkat_iptables_listing_reads_only_loaded_tables(self):
        for name in ("iptables-save", "ip6tables-save"):
            (self.bin / name).unlink()
        net = self.fixture / "proc/net"
        net.mkdir(parents=True)
        (net / "ip_tables_names").write_text("filter\nnat\nfilter\n")
        (net / "ip6_tables_names").write_text("filter\ninvalid-name\n")
        log = self.fixture / "iptables.calls"
        for tool in ("iptables", "ip6tables"):
            self.put(tool, f"""#!/bin/sh
echo '{tool}' "$@" >> '{log}'
case "$*" in
  '--modprobe=/dev/null -t filter -S')
    echo '-P FORWARD DROP'
    echo '-N privatechain'
    echo '-A FORWARD -i wlan0 -j privatechain'
    echo '-A privatechain -p tcp --dport 443 -j ACCEPT';;
  '--modprobe=/dev/null -t nat -S')
    echo '-P POSTROUTING ACCEPT'
    echo '-A POSTROUTING -j MASQUERADE';;
  *) exit 1;;
esac
""")
        result = self.run_script()
        rows = {row["id"]: row for row in map(json.loads, result.stdout.splitlines())}
        self.assertEqual(log.read_text().splitlines(), [
            "iptables --modprobe=/dev/null -t filter -S", "iptables --modprobe=/dev/null -t nat -S",
            "ip6tables --modprobe=/dev/null -t filter -S"])
        self.assertEqual(rows["ipv4_firewall_source"]["summary"], "method=list,listed=2,skipped=0")
        self.assertEqual(rows["ipv6_firewall_source"]["status"], "unsupported")
        self.assertIn("policy=drop,hook=forward", rows["rel_fw_chain_1"]["summary"])
        self.assertIn("target=chain2,action=chain", rows["rel_fw_rule_1"]["summary"])
        self.assertIn("action=masquerade", rows["rel_fw_rule_3"]["summary"])
        self.assertIn("family=6", rows["rel_fw_rule_4"]["summary"])
        self.assertNotIn("privatechain", result.stdout)

    def test_no_loaded_table_evidence_never_calls_iptables(self):
        (self.bin / "iptables-save").unlink()
        log = self.fixture / "iptables.calls"
        self.put("iptables", f"#!/bin/sh\necho called >> '{log}'\n")
        result = self.run_script()
        rows = {row["id"]: row for row in map(json.loads, result.stdout.splitlines())}
        self.assertFalse(log.exists())
        self.assertEqual(rows["ipv4_firewall_source"]["status"], "unsupported")
        self.assertNotIn("rel_iptables4_summary", rows)

    def test_busybox_ip_used_only_when_system_ip_missing(self):
        (self.bin / "ip").rename(self.bin / "fake_ip")
        self.put("busybox", f"""#!/bin/sh
case "$1" in
  --list) echo ip;;
  awk) shift; exec "{shutil.which('awk')}" "$@";;
  timeout) shift 2; exec "$@";;
  ip) shift; exec "{self.bin}/fake_ip" "$@";;
  *) exit 1;;
esac
""")
        result = self.run_script()
        rows = {row["id"]: row for row in map(json.loads, result.stdout.splitlines())}
        self.assertIn("ip=1,ip_source=busybox", rows["tools"]["summary"])
        self.assertIn("default4_type=wifi", rows["routes"]["summary"])

    def test_bundled_busybox_applets_without_standalone_tools(self):
        awk = shutil.which("awk")
        tr = shutil.which("tr")
        (self.bin / "awk").unlink()
        (self.bin / "timeout").unlink()
        self.put("busybox", f'''#!/bin/sh
applet=$1; shift
case "$applet" in
  printf) printf "$@";;
  awk) exec "{awk}" "$@";;
  tr) exec "{tr}" "$@";;
  timeout) shift; exec "$@";;
  *) exit 1;;
esac
''')
        result = self.run_script()
        rows = {row["id"]: row for row in map(json.loads, result.stdout.splitlines())}
        self.assertEqual(rows["collector_end"]["status"], "ok")
        self.assertIn("timeout=1", rows["tools"]["summary"])
        self.assertIn("toolset=bundled", rows["tools"]["summary"])
        self.assertIn("tr=1", rows["tools"]["summary"])
        self.assertEqual(rows["routes"]["status"], "ok")

    def test_unusable_busybox_cannot_be_mistaken_for_working_tools(self):
        self.put("busybox", "#!/bin/sh\nexit 1\n")
        self.put("system_busybox", "#!/bin/sh\nexit 1\n")
        (self.bin / "timeout").unlink()
        rows = list(map(json.loads, self.run_script().stdout.splitlines()))
        self.assertEqual([row["id"] for row in rows], ["host_guard", "collector_end"])
        self.assertEqual(rows[0]["status"], "unsupported")
        self.assertEqual(rows[0]["summary"], "tools_required=1")

    def test_large_captures_do_not_become_external_arguments(self):
        awk = shutil.which("awk")
        tr = shutil.which("tr")
        (self.bin / "awk").unlink()
        (self.bin / "timeout").unlink()
        self.put("busybox", f'''#!/bin/sh
for arg in "$@"; do
  [ "${{#arg}}" -lt 120000 ] || exit 125
done
applet=$1; shift
case "$applet" in
  awk) exec "{awk}" "$@";;
  tr) exec "{tr}" "$@";;
  timeout) shift; exec "$@";;
  *) exit 1;;
esac
''')
        firewall = self.fixture / "firewall"
        firewall.write_text("*filter\n:FORWARD ACCEPT [0:0]\n" +
                            "-A FORWARD -j ACCEPT\n" * 9000 + "COMMIT\n")
        self.put("iptables-save", f'#!/bin/sh\ncat "{firewall}"\n')
        parser = self.fixture / "large.awk"
        parser.write_text('BEGIN { for (i=1; i<=3000; i++) printf "{\\"id\\":\\"fixture_%d\\",\\"source\\":\\"ip\\",\\"status\\":\\"ok\\",\\"summary\\":\\"count=1\\"}\\n", i }\n')
        self.script.write_text(self.script.read_text().replace(
            str(SCRIPT.with_name("relationships.awk")), str(parser)))
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = {row["id"]: row for row in map(json.loads, result.stdout.splitlines())}
        self.assertIn("forward_rules=9000", rows["ipv4_firewall_features"]["summary"])
        self.assertIn("fixture_3000", rows)
        self.assertEqual(rows["collector_end"]["status"], "ok")

    def test_partial_station_dump_and_scan_limit_are_unknown(self):
        calls = self.fixture / "iw.calls"
        self.put("iw", f'''#!/bin/sh
case "$*" in
  dev) cat <<'OUT'
phy#0
 Interface wlan0
  type AP
phy#1
 Interface wlan1
  type AP
phy#2
 Interface wlan2
  type AP
phy#3
 Interface wlan3
  type AP
phy#4
 Interface wlan4
  type AP
OUT
  ;;
  'dev wlan1 station dump') echo "$*" >> "{calls}"; exit 1;;
  dev" "*) echo "$*" >> "{calls}"; echo 'Station aa:bb:cc:dd:ee:ff';;
  list) exit 0;;
  *) exit 1;;
esac
''')
        rows = {row["id"]: row for row in map(json.loads, self.run_script().stdout.splitlines())}
        self.assertEqual(rows["wireless"]["status"], "failed")
        self.assertIn("ap_stations=unknown", rows["wireless"]["summary"])
        self.assertIn("phy0_stations=unknown", rows["wireless"]["summary"])
        self.assertEqual(rows["relationship_input_stations"]["status"], "failed")
        self.assertIn("iface=iface1", rows["rel_station_1"]["summary"])
        self.assertIn("mac_ref=mac1", rows["rel_station_3"]["summary"])
        self.assertEqual(len(calls.read_text().splitlines()), 4)
        self.assertNotIn("wlan4", calls.read_text())

    def test_missing_iw_preserves_phy_links_and_separate_same_boot_estimate(self):
        self.with_providers()
        (self.bin / "iw").unlink()
        result = self.run_script()
        rows = {row["id"]: row for row in map(json.loads, result.stdout.splitlines())}
        self.assertEqual(rows["wireless"]["status"], "unsupported")
        self.assertIn("ap_stations=unknown", rows["wireless"]["summary"])
        self.assertEqual(rows["wifi_link_1"]["summary"], "ifindex=2,phy=phy0")
        self.assertIn("ifindex=2,", rows["rel_link_1"]["summary"])
        self.assertEqual(rows["korea_station_cache"]["summary"], "count=2")
        self.assertNotIn("rel_station_1", rows)
        for private in ("SYNTHETIC_BOOT_ID", "245.33", "wlan0"):
            self.assertNotIn(private, result.stdout)
        (self.fixture / "kp/ktime").write_text("prior_boot 23.7 3\n")
        (self.fixture / "sys/class/net/wlan0/phy80211/index").write_text("not_a_number\n")
        result = self.run_script()
        rows = {row["id"]: row for row in map(json.loads, result.stdout.splitlines())}
        self.assertEqual(rows["korea_station_cache"]["status"], "failed")
        self.assertNotIn("prior_boot", result.stdout)
        self.assertEqual(rows["wifi_link_1"]["status"], "failed")
        self.assertEqual(rows["wifi_link_1"]["summary"], "ifindex=2,phy=unknown")

    def test_cached_korea_status_is_allowlisted_and_rejects_symlinks(self):
        cache = self.fixture / "kp-status.txt"
        cache.write_text("ap_mode=ours\nour_ap=yes\nother_ap=no\nour_dhcp=yes\ncp_conn=2\nssid=private-network\n")
        result = self.run_script()
        rows = {row["id"]: row for row in map(json.loads, result.stdout.splitlines())}
        self.assertEqual(rows["korea_projection_cache"]["summary"],
                         "ap_mode=ours,our_ap=yes,other_ap=no,our_dhcp=yes,cp_conn=2")
        self.assertNotIn("private-network", result.stdout)
        cache.write_text("ap_mode=ours\nour_ap=yes\nother_ap=no\nour_dhcp=yes\ncp_conn=secret\n")
        result = self.run_script()
        rows = {row["id"]: row for row in map(json.loads, result.stdout.splitlines())}
        self.assertEqual(rows["korea_projection_cache"]["status"], "failed")
        self.assertNotIn("secret", result.stdout)
        cache.unlink()
        cache.symlink_to(self.fixture / "target")
        result = self.run_script()
        rows = {row["id"]: row for row in map(json.loads, result.stdout.splitlines())}
        self.assertIn("symlink_rejected", rows["korea_projection_cache"]["summary"])

    def test_arp_fallback_when_ip_neighbor_query_is_unavailable(self):
        (self.fixture / "arp").write_text(
            "IP address HW type Flags HW address Mask Device\n"
            "192.0.2.5 0x1 0x2 aa:bb:cc:dd:ee:ff * wlan0\n"
        )
        self.put("ip", "#!/bin/sh\ncase \"$*\" in '-4 neigh show') exit 1;; *) exit 0;; esac\n")
        result = self.run_script()
        rows = {row["id"]: row for row in map(json.loads, result.stdout.splitlines())}
        self.assertEqual(rows["arp_cache"]["status"], "ok")
        self.assertIn("ipv4=1", rows["neighbors"]["summary"])
        self.assertNotIn("192.0.2.5", result.stdout)
        self.assertNotIn("aa:bb:cc:dd:ee:ff", result.stdout)

    def test_ndc_empty_list_response_is_supported_and_missing_probe_is_explicit(self):
        self.put("ndc", "#!/bin/sh\ncase \"$*\" in 'tether status') echo '210 0 Tethering services stopped';; 'tether interface list') echo '200 0 Tether interface list completed';; 'tether dns list') echo '200 0 Tether dns list completed';; esac\n")
        (self.bin / "iw").unlink()
        result = self.run_script()
        rows = {row["id"]: row for row in map(json.loads, result.stdout.splitlines())}
        self.assertEqual(rows["netd_tether_feature"]["status"], "ok")
        self.assertIn("state=stopped,interfaces=0,dns_records=0", rows["netd_tether_feature"]["summary"])
        self.assertEqual(rows["relationship_input_stations"]["status"], "unsupported")
        self.assertEqual(rows["relationship_input_iwdev"]["status"], "unsupported")
        self.assertNotIn("rel_stations_summary", rows)

    def test_rejects_all_external_arguments_without_running_probes(self):
        result = self.run_script("ip", "route")
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(rows[0]["id"], "invocation")
        self.assertEqual(rows[0]["status"], "failed")
        self.assertEqual(rows[-1]["id"], "collector_end")
        self.assertEqual(len(rows), 2)

    def test_nonroot_host_is_rejected_before_device_probes(self):
        self.put("id", "#!/bin/sh\necho 'uid=501(shell) gid=501(shell)'\n")
        result = self.run_script()
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(rows[0]["id"], "host_guard")
        self.assertEqual(rows[0]["status"], "permission_denied")
        self.assertEqual(rows[-1]["id"], "collector_end")
        self.assertEqual(len(rows), 2)


if __name__ == "__main__":
    if sys.argv[1:] == ["--emit-fixture"]:
        case = PrivilegedCollectorTests()
        case.setUp()
        try:
            case.with_providers()
            result = case.run_script()
            result.check_returncode()
            sys.stdout.write(result.stdout)
        finally:
            case.tearDown()
    else:
        unittest.main()
