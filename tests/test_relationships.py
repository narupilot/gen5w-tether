import json
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PARSER = ROOT / "package/bin/relationships.awk"


def parse(text):
    result = subprocess.run(
        ["awk", "-f", str(PARSER)], input=text, text=True, capture_output=True, check=True
    )
    return [json.loads(line) for line in result.stdout.splitlines()]


class RelationshipsTests(unittest.TestCase):
  def test_links_include_down_and_unnumbered_interfaces(self):
    rows = parse("""@section links
2: wlan0: <BROADCAST,UP,LOWER_UP> mtu 1500 link/ether 00:aa:bb:cc:dd:ee
4: rmnet_test@if3: <NOARP> mtu 1360
@section addresses4
2: wlan0 inet 192.0.2.1/24
@section routes4
default dev rmnet_test table 123
""")
    by_id = {row["id"]: row["summary"] for row in rows}
    self.assertEqual(by_id["rel_link_1"], "ifindex=2,iface=iface1,role=wifi,up=1,mtu=1500")
    self.assertEqual(by_id["rel_link_2"], "ifindex=4,iface=iface2,role=cellular,up=0,mtu=1360")
    self.assertIn("iface=iface1", by_id["rel_ipv4_address_1"])
    self.assertIn("iface=iface2,table=123", by_id["rel_ipv4_route_1"])
    self.assertNotRegex(str(rows), "wlan0|rmnet_test|00:aa:bb")

  def test_aliases_prefix_membership_and_firewall_graph_are_stable(self):
    rows = parse(
        """@section addresses4
2: wlan0 inet 192.168.043.1/24 brd 192.168.43.255 scope global wlan0
@section addresses6
3: wlan0 inet6 2001:db8::1/64 scope global
@section neighbors4
192.168.43.20 dev wlan0 lladdr AA-BB-CC-DD-EE-FF REACHABLE
@section neighbors6
2001:0db8:0:0:0:0:0:20 dev wlan0 lladdr aa:bb:cc:dd:ee:ff STALE
@section iptables4
*filter
:INPUT ACCEPT [0:0]
:NEMESIS - [0:0]
-A INPUT -s 192.168.43.0/24 -j NEMESIS
-A NEMESIS -p tcp --dport 443 -j ACCEPT
@section iptables6
*filter
:INPUT ACCEPT [0:0]
-A INPUT -s 2001:db8::/64 -j DROP
"""
    )
    by_id = {row["id"]: row for row in rows}
    self.assertIn("network=net1", by_id["rel_ipv4_neighbor_1"]["summary"])
    self.assertIn("network=net2", by_id["rel_ipv6_neighbor_1"]["summary"])
    # The same station MAC written with case and separator changes has one alias.
    self.assertIn("mac_ref=mac1", by_id["rel_ipv4_neighbor_1"]["summary"])
    self.assertIn("mac_ref=mac1", by_id["rel_ipv6_neighbor_1"]["summary"])
    self.assertEqual(len([r for r in rows if r["id"].startswith("rel_fw_rule_")]), 3)
    self.assertEqual(len([r for r in rows if r["id"].startswith("rel_fw_chain_")]), 3)
    self.assertEqual(len({r["id"] for r in rows}), len(rows))
    self.assertIn("target=chain2", by_id["rel_fw_rule_1"]["summary"])
    self.assertIn("target=accept", by_id["rel_fw_rule_2"]["summary"])
    self.assertIn("action=drop", by_id["rel_fw_rule_3"]["summary"])


  def test_provider_range_and_dns_options_emit_aliases_without_raw_values(self):
    rows = parse(
        """@section addresses4
1: ap0 inet 192.168.42.1/24 scope global
@section providers
owner=kp_dnsmasq
--dhcp-range=192.168.42.20,192.168.42.80,255.255.255.0,12h
--dhcp-option=3,192.168.42.1
--dhcp-option=6,192.168.42.1,8.8.8.8
--dhcp-option=6
"""
    )
    encoded = "\n".join(json.dumps(r, sort_keys=True) for r in rows)
    self.assertIn("owner=kp_dnsmasq", encoded)
    self.assertIn("option=range,range_start_ref=ip", encoded)
    self.assertIn("network=net1,prefix=24", encoded)
    self.assertIn("option=router,state=configured,option_refs=_ip", encoded)
    self.assertIn("option=dns,state=configured,option_refs=_ip", encoded)
    self.assertIn("option=dns,state=suppressed,option_refs=none", encoded)
    for private_value in ("192.168.42.20", "192.168.42.80", "8.8.8.8"):
        self.assertNotIn(private_value, encoded)


  def test_summaries_bound_rows_and_raw_option_text_never_escapes(self):
    neighbors = "\n".join(
        f"10.0.{index // 250}.{index % 250 + 1} dev eth0 lladdr 02:00:00:00:{index // 256:02x}:{index % 256:02x} STALE"
        for index in range(600)
    )
    rows = parse(
        "@section neighbors4\n" + neighbors + "\n@section providers\nowner=netd_dnsmasq\n"
        "--dhcp-option=6,1.1.1.1\n--dhcp-option=option:secret,do-not-print\n"
    )
    self.assertLessEqual(len(rows), 505)  # 500 capped neighbor rows plus provider records and summaries.
    summary = next(r for r in rows if r["id"] == "rel_neighbors4_summary")
    self.assertEqual(summary["summary"], "entries=600,truncated=1")
    encoded = "\n".join(json.dumps(r, sort_keys=True) for r in rows)
    self.assertNotIn("do-not-print", encoded)
    self.assertNotIn("option:secret", encoded)

  def test_station_lease_neighbor_and_ordered_matches_remain_joinable(self):
    rows = parse(
        """@section addresses4
2: wlan0 inet 192.0.2.1/24 scope global
@section neighbors4
192.0.2.30 dev wlan0 lladdr 02:00:00:00:00:11 REACHABLE
@section stations
Station 02:00:00:00:00:11 (on wlan0)
@section leases
1700000000 02:00:00:00:00:11 192.0.2.30 private-host private-token
@section iptables4
*filter
:FORWARD DROP [0:0]
:OEM_FORWARD - [0:0]
-A FORWARD -i wlan0 -g OEM_FORWARD
-A OEM_FORWARD -p tcp --dport 443 -m comment --comment "private-comment --mark 0x10/private-token" -j ACCEPT
COMMIT
"""
    )
    fields = {
        row["id"]: dict(pair.split("=", 1) for pair in row["summary"].split(","))
        for row in rows
    }
    station = fields["rel_station_1"]
    lease = fields["rel_lease_1"]
    neighbor = fields["rel_ipv4_neighbor_1"]
    self.assertEqual(station["mac_ref"], lease["mac_ref"])
    self.assertEqual(station["iface"], neighbor["iface"])
    self.assertEqual(lease["mac_ref"], neighbor["mac_ref"])
    self.assertEqual(lease["ip_ref"], neighbor["ip_ref"])
    self.assertEqual(lease["network"], fields["rel_ipv4_address_1"]["network"])
    self.assertEqual(fields["rel_fw_chain_1"]["hook"], "forward")
    self.assertEqual(fields["rel_fw_rule_1"]["transfer"], "goto")
    self.assertEqual(fields["rel_fw_rule_1"]["target"], fields["rel_fw_rule_2"]["chain"])
    self.assertEqual(fields["rel_fw_rule_2"]["dport"], "443")
    self.assertEqual(fields["rel_fw_rule_2"]["mark"], "none")
    encoded = json.dumps(rows)
    for secret in ("192.0.2.30", "02:00:00:00:00:11", "private-host", "private-token", "private-comment"):
        self.assertNotIn(secret, encoded)

  def test_ipv6_equivalence_and_invalid_addresses(self):
    rows = parse(
      """@section addresses6
2: wlan0 inet6 2001:db8::ffff:192.0.2.1/96 scope global
3: wlan0 inet6 2001::db8::1/64 scope global
4: wlan0 inet6 2001:db8:1:2:3:4:5:/64 scope global
@section neighbors6
2001:0db8:0:0:0:ffff:c000:0201 dev wlan0 lladdr aa:bb:cc:dd:ee:ff STALE router
2001::db8::1 dev wlan0 lladdr aa:bb:cc:dd:ee:ff STALE
::ffff:999.0.0.1 dev wlan0 FAILED
"""
    )
    fields = {r["id"]: dict(x.split("=", 1) for x in r["summary"].split(",")) for r in rows}
    self.assertEqual(fields["rel_ipv6_address_1"]["ip_ref"], fields["rel_ipv6_neighbor_1"]["ip_ref"])
    self.assertEqual(fields["rel_ipv6_address_1"]["network"], fields["rel_ipv6_neighbor_1"]["network"])
    self.assertEqual(fields["rel_ipv6_neighbor_1"]["state"], "stale")
    self.assertNotIn("rel_ipv6_address_2", fields)
    self.assertNotIn("rel_ipv6_neighbor_2", fields)
    self.assertNotIn("rel_ipv6_neighbor_3", fields)

  def test_neighbor_membership_is_scoped_to_its_interface(self):
    rows = parse(
      """@section addresses4
2: wlan0@if9 inet 192.0.2.1/24 scope global
3: eth0 inet 192.0.2.129/25 scope global
@section neighbors4
192.0.2.150 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
192.0.2.150 dev eth0 lladdr aa:bb:cc:dd:ee:ff STALE
192.0.2.150 dev rmnet0 FAILED
"""
    )
    fields = {r["id"]: dict(x.split("=", 1) for x in r["summary"].split(",")) for r in rows}
    self.assertEqual(fields["rel_ipv4_neighbor_1"]["iface"], fields["rel_ipv4_address_1"]["iface"])
    self.assertEqual(fields["rel_ipv4_neighbor_1"]["network"], fields["rel_ipv4_address_1"]["network"])
    self.assertEqual(fields["rel_ipv4_neighbor_2"]["network"], fields["rel_ipv4_address_2"]["network"])
    self.assertEqual(fields["rel_ipv4_neighbor_3"]["network"], "none")

  def test_dhcp_masks_and_invalid_lease_mac(self):
    rows = parse(
      """@section providers
owner=netd_dnsmasq
--dhcp-range=192.0.2.2,192.0.2.100,255.255.255.128,12h
--dhcp-range=192.0.2.2,192.0.2.100,255.255.255.254,12h
--dhcp-range=192.0.2.2,192.0.2.100,255.255.255.253,12h
--dhcp-range=192.0.2.2,192.0.2.100,0.0.0.0,12h
--dhcp-option=secret
@section leases
1700000000 deadbeef 192.0.2.2 private-host private-token
1700000000 aa:bb:cc:dd:ee:ff 192.0.2.3 private-host private-token
"""
    )
    ranges = [dict(x.split("=", 1) for x in r["summary"].split(","))
              for r in rows if "option=range" in r["summary"]]
    self.assertEqual([r["prefix"] for r in ranges], ["25", "31", "unknown", "0"])
    self.assertEqual(ranges[2]["network"], "none")
    self.assertIn("state=unknown", next(r["summary"] for r in rows if "option=other" in r["summary"]))
    self.assertEqual(len([r for r in rows if r["id"].startswith("rel_lease_") and not r["id"].endswith("summary")]), 1)
    self.assertNotIn("private", json.dumps(rows))

  def test_marks_graph_and_malformed_values(self):
    rows = parse(
      """@section rules4
100: from all fwmark 16/255 lookup main
101: from all fwmark 0x00000010/0x00ff lookup 100
102: from all blackhole
103: from all fwmark 0x123456789abcdef/secret lookup 9999999999999999999999999
@section iptables4
*filter
:FORWARD DROP [0:0]
:OEM - [0:0]
-A FORWARD ! -i wlan0 -g OEM
-A OEM -m mark ! --mark 0x00000010/0xff -j ACCEPT
-A OEM -j UNRECOGNIZED
*nat
:PREROUTING ACCEPT [0:0]
-A PREROUTING -j OEM
"""
    )
    fields = {r["id"]: dict(x.split("=", 1) for x in r["summary"].split(",")) for r in rows}
    self.assertEqual(fields["rel_ipv4_rule_1"]["mark"], fields["rel_ipv4_rule_2"]["mark"])
    self.assertEqual(fields["rel_ipv4_rule_1"]["mask"], fields["rel_ipv4_rule_2"]["mask"])
    self.assertEqual(fields["rel_ipv4_rule_3"]["action"], "blackhole")
    self.assertEqual(fields["rel_ipv4_rule_4"]["mark"], "unknown")
    self.assertEqual(fields["rel_ipv4_rule_4"]["table"], "unknown")
    self.assertEqual(fields["rel_fw_rule_1"]["in_iface_negated"], "1")
    self.assertEqual(fields["rel_fw_rule_2"]["mark_negated"], "1")
    self.assertEqual(fields["rel_fw_rule_2"]["mark"], fields["rel_ipv4_rule_1"]["mark"])
    self.assertEqual(fields["rel_fw_rule_3"]["action"], "unknown")
    self.assertEqual(fields["rel_fw_rule_4"]["action"], "unknown")
    self.assertNotIn("secret", json.dumps(rows))

  def test_lease_without_interface_does_not_guess_overlapping_network(self):
    rows = parse(
      """@section addresses4
2: wlan0 inet 192.0.2.1/24
3: eth0 inet 192.0.2.129/25
@section leases
0 aa:bb:cc:dd:ee:ff 192.0.2.150 private-host private-token
"""
    )
    lease = next(r["summary"] for r in rows if r["id"] == "rel_lease_1")
    self.assertIn("network=unknown", lease)
    self.assertIn("expiry=unlimited", lease)

  def test_emitted_summaries_fit_android_machine_format(self):
    import re
    rows = parse(
      """@section routes4
default via 192.0.2.1 dev wlan0
default nexthop via 192.0.2.1 dev wlan0 weight 1 nexthop via 192.0.2.2 dev eth0 weight 1
@section rules4
100: not from all fwmark 16/255 lookup main
@section iptables4
*filter
:INPUT ACCEPT [0:0]
-A INPUT ! -s 192.0.2.0/24 -p tcp --dport 443 -j MARK --set-xmark 0x10/0xff
@section iwdev
phy#0
  Interface wlan0
    type managed
    type managed
"""
    )
    for row in rows:
      self.assertLessEqual(len(row["summary"]), 512)
      self.assertRegex(row["summary"], r"^[a-z][a-z0-9_]*=[a-z0-9._-]+(?:,[a-z][a-z0-9_]*=[a-z0-9._-]+)*$")
    by_id = {r["id"]: r["summary"] for r in rows}
    self.assertEqual(len(by_id), len(rows))
    self.assertIn("multipath=1", by_id["rel_ipv4_route_2"])
    self.assertIn("via=none,iface=none", by_id["rel_ipv4_route_2"])
    self.assertIn("inverted=1", by_id["rel_ipv4_rule_1"])
    self.assertIn("mark_kind=xset", by_id["rel_fw_rule_1"])

  def test_untrusted_section_names_never_appear_in_output(self):
    rows = parse(
      """@section addresses_private_secret
2: wlan0 inet 192.0.2.1/24
@section routes4_secret
default via 192.0.2.1 dev wlan0
@section addresses4
2: wlan0 inet 192.0.2.1/24
"""
    )
    self.assertNotIn("private_secret", json.dumps(rows))
    self.assertNotIn("routes4_secret", json.dumps(rows))
    self.assertEqual(len(rows), 2)

  def test_detail_byte_budget_preserves_all_source_summaries(self):
    rules = "\n".join(
      f"-A INPUT -s 192.0.{i // 250}.{i % 250 + 1}/32 -p tcp --dport 443 -j ACCEPT"
      for i in range(480)
    )
    rules6 = "\n".join(
      f"-A INPUT -s 2001:db8::{i + 1:x}/128 -p tcp --dport 443 -j DROP"
      for i in range(480)
    )
    neighbors = "\n".join(
      f"10.0.{i // 250}.{i % 250 + 1} dev wlan0 lladdr 02:00:00:00:{i // 256:02x}:{i % 256:02x} STALE"
      for i in range(500)
    )
    rows = parse(
      "@section iptables4\n*filter\n:INPUT ACCEPT [0:0]\n" + rules +
      "\n@section iptables6\n*filter\n:INPUT DROP [0:0]\n" + rules6 +
      "\n@section neighbors4\n" + neighbors +
      "\n@section providers\nowner=netd_dnsmasq\n"
    )
    summaries = [r for r in rows if r["id"].endswith("_summary")]
    details = [r for r in rows if not r["id"].endswith("_summary")]
    # json.dumps with compact separators reproduces the parser's framing.
    size = sum(len(json.dumps(r, separators=(",", ":"))) + 1 for r in details)
    self.assertLessEqual(size, 370 * 1024)
    by_id = {r["id"]: r["summary"] for r in summaries}
    self.assertEqual(set(by_id), {"rel_iptables4_summary", "rel_iptables6_summary",
                                  "rel_neighbors4_summary", "rel_providers_summary"})
    self.assertTrue(any("truncated=1" in s for s in by_id.values()))
    self.assertLess(sum(len(json.dumps(r, separators=(",", ":"))) + 1 for r in rows), 512 * 1024)

  def test_complex_firewall_matches_are_partial(self):
    rows = parse(
      """@section iptables4
*filter
:INPUT DROP [0:0]
-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT
-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT
-A INPUT -m iprange --src-range 192.0.2.1-192.0.2.9 -j DROP
-A INPUT ! -s 192.0.2.0/24 -j DROP
-A INPUT -p mystery -j ACCEPT
-A INPUT -j UNKNOWN_TARGET
-A INPUT -m comment --comment "private --state ESTABLISHED" -j DROP
"""
    )
    fields = [dict(x.split("=", 1) for x in r["summary"].split(","))
              for r in rows if r["id"].startswith("rel_fw_rule_")]
    self.assertEqual([r["partial"] for r in fields], ["0", "1", "1", "1", "1", "1", "1", "0"])
    self.assertNotIn("private", json.dumps(rows))

  def test_rpdb_selectors_and_long_dhcp_values_are_bounded(self):
    rows = parse(
      """@section rules6
100: from 2001:db8::1234/64 to 2001:db8:1::1/128 fwmark 16/255 lookup main
101: from all to all lookup default
102: from secret to 2001::db8::1 lookup 999999999999999999999999999
@section providers
owner=netd_dnsmasq
""" + "--dhcp-option=6," + ",".join(f"192.0.2.{i}" for i in range(1, 100)) + "\n"
    )
    fields = {r["id"]: dict(x.split("=", 1) for x in r["summary"].split(",")) for r in rows}
    self.assertEqual(fields["rel_ipv6_rule_1"]["from_prefix"], "64")
    self.assertEqual(fields["rel_ipv6_rule_1"]["to_prefix"], "128")
    self.assertTrue(fields["rel_ipv6_rule_1"]["from_ref"].startswith("net"))
    self.assertEqual(fields["rel_ipv6_rule_2"]["from_ref"], "all")
    self.assertEqual(fields["rel_ipv6_rule_3"]["to_ref"], "unknown")
    self.assertEqual(fields["rel_provider_2"]["state"], "unknown")
    self.assertEqual(fields["rel_provider_2"]["option_refs"], "none")
    self.assertNotIn("secret", json.dumps(rows))
    self.assertTrue(all(len(r["summary"]) <= 512 for r in rows))

  def test_duplicate_sections_and_malformed_firewall_selectors(self):
    rows = parse(
      """@section iptables4
*filter
:INPUT ACCEPT [0:0]
-A INPUT -s 192.0.2.0/24/secret -j DROP
-A INPUT -m mark --mark 0x1/secret -j ACCEPT
-A INPUT -m mark --mark 1 -j MARK --set-mark 2
@section iptables4
*filter
:INPUT DROP [0:0]
"""
    )
    by_id = {r["id"]: r["summary"] for r in rows}
    self.assertEqual(len(by_id), len(rows))
    for index in range(1, 4):
      self.assertIn("partial=1", by_id[f"rel_fw_rule_{index}"])
    self.assertIn("source=unknown", by_id["rel_fw_rule_1"])
    self.assertNotIn("secret", json.dumps(rows))

  def test_absent_and_implicit_full_mark_masks_are_distinct(self):
    rows = parse(
      """@section rules4
100: from all lookup main
101: from all fwmark 1 lookup main
@section iptables4
*mangle
:OUTPUT ACCEPT [0:0]
-A OUTPUT -j ACCEPT
-A OUTPUT -m mark --mark 1 -j MARK --set-mark 2
-A OUTPUT -j MARK --set-xmark 2
"""
    )
    fields = {r["id"]: dict(x.split("=", 1) for x in r["summary"].split(",")) for r in rows}
    self.assertEqual(fields["rel_ipv4_rule_1"]["mask"], "none")
    self.assertEqual(fields["rel_ipv4_rule_2"]["mask"], "0xffffffff")
    self.assertEqual(fields["rel_fw_rule_1"]["mask"], "none")
    self.assertEqual(fields["rel_fw_rule_2"]["partial"], "1")
    self.assertEqual(fields["rel_fw_rule_3"]["mask"], "0xffffffff")
