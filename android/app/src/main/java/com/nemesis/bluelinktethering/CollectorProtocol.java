package com.nemesis.bluelinktethering;

import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** The installed shell emits a fixed, flat ASCII JSONL dialect. Reject rather
 * than repair, log or forward an unexpected line, even when it parses as JSON. */
final class CollectorProtocol {
    static final int MAX_CHECKS = 1400;
    static final int MAX_BYTES = 512 * 1024; // NEMESIS 1.16.9 native/su.c
    private static final int MAX_LINE = 2048;
    private static final Pattern ROW = Pattern.compile(
            "\\{\"id\":\"([a-z][a-z0-9_]{0,63})\",\"source\":\"([a-z][a-z0-9_]{0,63})\","
            + "\"status\":\"(ok|unsupported|permission_denied|failed)\",\"summary\":\"([a-z0-9=_.,-]{1,512})\"\\}");
    private static final Set<String> SOURCES = words("shell tools ip proc proc_sysfs iptables iw ps android "
            + "service ndc dhcp policy collector pm nemesis_metadata nemesis hmg_api_metadata");
    private static final Set<String> IDS = words("invocation host_guard tools links addresses routes routing_rules "
            + "forwarding firewall arp_cache neighbors wireless wireless_capabilities processes backend_signals "
            + "korea_projection_cache korea_station_cache wireless_sysfs android_services netd_tether_feature netd_tether_interfaces netd_tether_dns reachability carrier_authorization "
            + "dhcp_ipv4_listeners dhcp_ipv6_listeners dhcp_leases topology_relations reverse_path_filter "
            + "route_localnet kernel_features packages korea_projection_version hmg_api_version nemesis_version "
            + "wireless_mod_version collector_end");
    private static final String SECTION = "(?:links|(?:addresses|routes|rules|neighbors|iptables)[46]"
            + "|stations|leases|iwdev|providers|dhcpconfig|tether)";
    private static final Pattern DETAIL_ID = Pattern.compile(
            "ipv[46]_(?:firewall_(?:features|source)|(?:routes|rules|addresses)_detail|(?:routes|rules|address)_summary)"
            + "|(?:(?:rel_)?ipv[46]_(?:address|route|rule|neighbor)|iw_interface|wifi_link"
            + "|rel_(?:link|station|lease|fw_chain|fw_rule|iw_interface_type|dhcp_config|provider|tether))_[0-9]{1,6}"
            + "|relationship_input_" + SECTION + "|rel_" + SECTION + "_summary");
    private static final Set<String> KEYS = words("complete args android_required awk_required root_required "
            + "tools_required builtin_output_required reason ip_source toolset iptables ip6tables method listed skipped iptables_save ip6tables_save iw ps pm dumpsys nemesis "
            + "service getprop timeout ndc tr interfaces up ipv4_records ipv6_records ipv4 ipv6 tables4 tables6 "
            + "default4 default4_type default6 default6_type marks4 marks6 rx_marks4 rx_marks6 tx_marks4 tx_marks6 "
            + "ipv4_rules ipv4_chains ipv4_filter ipv4_nat ipv4_mangle ipv6_rules ipv6_chains ipv6_filter ipv6_nat "
            + "ipv6_mangle forward_policy forward_rules source_nat dest_nat mark_rules phys ap_interfaces ap_stations "
            + "phy0_stations phy1_stations phy2_stations phy3_stations other_phy_stations station_scans ap_mode "
            + "managed_mode bands tether korea_projection root_owned diagnostic ap_signal hostapd_config runtime "
            + "dnsmasq_pidfile processes our_ap other_ap our_dhcp cp_conn netd netd_status connectivity "
            + "connectivity_status network_management network_management_status availability state dns_records "
            + "sockets parser value config_visibility conntrack_module korea_projection_status korea_projection_alt_status "
            + "hmgapi_android_status ifindex mtu family prefix count groups observed truncated entries type route table "
            + "metric iface priority mark mask iif oif from to default specific table_local table_main table_default "
            + "table_numeric wifi cellular ethernet other seq role ip_ref network via multipath action inverted from_ref "
            + "from_prefix to_ref to_prefix mac_ref tx expiry chain policy hook rules chains options records phy "
            + "target transfer proto in_iface out_iface in_iface_negated out_iface_negated source source_negated "
            + "destination destination_negated sport sport_negated dport dport_negated mark_kind mark_negated comment "
            + "partial provider owner option range_start_ref range_end_ref option_refs status dns_ref");
    private static final Set<String> VERSION_KEYS = words("version app korea_projection_app korea_projection_alt hmgapi_android");
    private static final Set<String> ENUMS = words("ok unsupported permission_denied failed unknown none present absent "
            + "unavailable system busybox bundled standalone save list on off yes no stock ours running stopped restarting started available complete "
            + "wifi cellular ethernet other virtual default specific local unicast broadcast multicast throw "
            + "unreachable prohibit blackhole nat anycast lookup nop goto all reachable stale delay probe incomplete "
            + "permanent noarp observed unlimited filter mangle raw security accept drop reject policy input output "
            + "forward prerouting postrouting return log masquerade snat dnat mark connmark notrack chain jump "
            + "any tcp udp icmp icmpv6 esp ah sctp match set xset managed ap monitor p2p-client p2p-go mesh ibss "
            + "range option host authoritative leasefile kp_hostapd netd_hostapd foreign_hostapd unknown_hostapd "
            + "kp_dnsmasq netd_dnsmasq unknown_dnsmasq router dns configured suppressed query_unavailable "
            + "parser_unavailable parser_failed cache_unavailable cache_invalid symlink_rejected access_denied "
            + "active_probe_disabled not_exposed proc_unavailable query_failed lease_file_unavailable "
            + "unrecognized_version metadata_unavailable");
    private static final Pattern NUMBER = Pattern.compile("[0-9]{1,10}");
    private static final Pattern ALIAS = Pattern.compile("(?:ip|mac|iface|net|chain|provider|phy)[0-9]{1,7}");
    private static final Pattern MARK = Pattern.compile("0x[0-9a-f]{1,8}");
    private static final Pattern PORT_RANGE = Pattern.compile("[0-9]{1,5}-[0-9]{1,5}");
    private static final Pattern VERSION = Pattern.compile("[0-9]{1,8}(?:\\.[0-9]{1,8}){0,2}");
    private static final Pattern OPTION_REFS = Pattern.compile("(?:_ip[0-9]{1,7}){1,32}");

    private static Set<String> words(String list) {
        return new HashSet<>(Arrays.asList(list.split(" ")));
    }

    private static boolean allowed(Check row, String key, String value) {
        // This is the availability of the ip executable, never an address.
        if ("ip".equals(key)) return "tools".equals(row.id) && "tools".equals(row.source)
                && ("0".equals(value) || "1".equals(value));
        if (VERSION_KEYS.contains(key)) return ("version".equals(key)
                ? row.id.endsWith("_version") : "packages".equals(row.id))
                && ("unknown".equals(value) || VERSION.matcher(value).matches());
        if (!KEYS.contains(key)) return false;
        if (ENUMS.contains(value) || NUMBER.matcher(value).matches() || ALIAS.matcher(value).matches()) return true;
        if ("mark".equals(key) || "mask".equals(key)) return MARK.matcher(value).matches();
        if ("sport".equals(key) || "dport".equals(key)) return PORT_RANGE.matcher(value).matches();
        return "option_refs".equals(key) && OPTION_REFS.matcher(value).matches();
    }

    static boolean valid(Check row) {
        // v0.3.0 used this specific failure code before testing individual applets.
        if ("host_guard".equals(row.id) && "shell".equals(row.source)
                && "unsupported".equals(row.status) && "timeout_required=1".equals(row.summary)) return true;
        if (!SOURCES.contains(row.source) || (!IDS.contains(row.id) && !DETAIL_ID.matcher(row.id).matches())
                || row.summary.length() > 512 || row.summary.isEmpty()) return false;
        Set<String> seen = new HashSet<>();
        for (String pair : row.summary.split(",", -1)) {
            int split = pair.indexOf('=');
            if (split < 1) return false;
            String key = pair.substring(0, split);
            if (!seen.add(key) || !allowed(row, key, pair.substring(split + 1))) return false;
        }
        return true;
    }

    static Check parse(String line) {
        Matcher m = ROW.matcher(line);
        if (!m.matches()) return null;
        Check row = new Check(m.group(1), m.group(2), m.group(3), m.group(4));
        return valid(row) ? row : null;
    }

    interface Progress { void received(int count); }

    /** Reserve one final slot for a protocol, timeout or process failure. */
    static String read(InputStream input, List<Check> destination, Progress progress) throws IOException {
        Set<String> seen = new HashSet<>();
        StringBuilder line = new StringBuilder();
        byte[] buffer = new byte[8192];
        int total = 0;
        int count;
        boolean end = false;
        boolean bad = false;
        boolean rejectLine = false;
        while ((count = input.read(buffer)) != -1) {
            for (int i = 0; i < count; i++) {
                if (++total > MAX_BYTES) return "collector_protocol";
                int c = buffer[i];
                if (c != '\n') {
                    if (c < 32 || c > 126 || line.length() >= MAX_LINE) rejectLine = true;
                    else if (!rejectLine) line.append((char) c);
                    continue;
                }
                Check row = rejectLine ? null : parse(line.toString());
                line.setLength(0);
                rejectLine = false;
                if (end || row == null) {
                    bad = true;
                } else if ("collector_end".equals(row.id)) {
                    end = "collector".equals(row.source) && "ok".equals(row.status) && "complete=1".equals(row.summary);
                    if (!end) bad = true;
                } else if (destination.size() >= MAX_CHECKS - 1 || !seen.add(row.key())) {
                    bad = true;
                } else {
                    destination.add(row);
                    progress.received(seen.size());
                }
            }
        }
        if (bad || rejectLine || line.length() > 0) return "collector_protocol";
        if (!end) return "collector_incomplete";
        if (seen.isEmpty()) return "collector_result";
        if (!seen.contains("shell/host_guard") && !seen.contains("shell/invocation")) {
            for (String required : REQUIRED) if (!seen.contains(required)) return "collector_incomplete";
        }
        return null;
    }

    private static final Set<String> REQUIRED = words("tools/tools ip/links ip/addresses ip/routes ip/routing_rules "
            + "proc/forwarding iptables/firewall ip/neighbors iw/wireless iw/wireless_capabilities ps/processes "
            + "android/backend_signals service/android_services ndc/netd_tether_feature policy/reachability "
            + "policy/carrier_authorization collector/topology_relations proc_sysfs/kernel_features pm/packages "
            + "nemesis_metadata/korea_projection_version nemesis_metadata/hmg_api_version nemesis/nemesis_version "
            + "hmg_api_metadata/wireless_mod_version");

    private CollectorProtocol() { }
}
