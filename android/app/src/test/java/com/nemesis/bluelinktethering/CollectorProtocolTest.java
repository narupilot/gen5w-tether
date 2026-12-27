package com.nemesis.bluelinktethering;

import static org.junit.Assert.*;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class CollectorProtocolTest {
    private static String line(String id, String source, String summary) {
        return "{\"id\":\"" + id + "\",\"source\":\"" + source
                + "\",\"status\":\"ok\",\"summary\":\"" + summary + "\"}";
    }
    private static final String END = line("collector_end", "collector", "complete=1") + "\n";
    private static final String TOOLS = line("tools", "tools", "ip=1,iw=0") + "\n";

    private static String read(String text, List<Check> rows) throws IOException {
        return CollectorProtocol.read(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)),
                rows, count -> { });
    }

    @Test public void actualCollectorAndAppAgree() throws Exception {
        Process fixture = new ProcessBuilder("python3", System.getProperty("collector.fixture"),
                "--emit-fixture").redirectError(ProcessBuilder.Redirect.INHERIT).start();
        List<Check> rows = new ArrayList<>();
        String issue = CollectorProtocol.read(fixture.getInputStream(), rows, count -> assertEquals(rows.size(), count));
        assertEquals(0, fixture.waitFor());
        assertNull(issue);
        Capture capture = new Capture("initial", rows);
        assertEquals("1", capture.find("tools").field("ip"));
        assertEquals("kp_hostapd", capture.find("rel_provider_1").field("owner"));
        assertEquals("kp_dnsmasq", capture.find("rel_provider_3").field("owner"));
        assertEquals("phy0", capture.find("wifi_link_1").field("phy"));
        assertEquals("2", capture.find("korea_station_cache").field("count"));
        assertEquals("mac1", capture.find("rel_station_1").field("mac_ref"));
        assertEquals(capture.find("rel_lease_1").field("ip_ref"), capture.find("rel_ipv4_neighbor_1").field("ip_ref"));
        assertEquals("unsupported", capture.find("carrier_authorization").status);
        assertEquals("1", capture.find("netd_tether_dns").field("dns_records"));
        assertNull(capture.find("collector_end"));
    }

    @Test public void acceptsOnlyDocumentedTokensAndAliases() {
        assertNotNull(CollectorProtocol.parse(line("tools", "tools", "ip=0,iw=1")));
        assertNotNull(CollectorProtocol.parse(line("rel_provider_2", "proc", "option=dns,option_refs=_ip1_ip2")));
        assertNotNull(CollectorProtocol.parse(line("rel_fw_rule_27", "iptables",
                "mark=0x80000000,mask=0xffffffff,proto=tcp,dport=20-21,partial=1")));
        for (String value : Arrays.asList("ssid=mycar", "ip=10.0.0.1", "ip=22", "ip=0,ip=1",
                "key=abcdef", "vin=abcd", "token=1", "auth=secret", "state=private", "owner=carname",
                "option_refs=fe80::1", "iface=wlan0", "mac_ref=aa:bb:cc:dd:ee:ff", "state=unknown,",
                "version=1.2.3", "state=ok\n", "network=192.168.1.4", "bssid=0", "psk=none")) {
            assertNull(value, CollectorProtocol.parse(line("tools", "tools", value)));
        }
        assertNull(CollectorProtocol.parse(line("links", "ip", "ip=1")));
        assertNull(CollectorProtocol.parse(line("unknown_id", "ip", "seq=1")));
        assertNull(CollectorProtocol.parse(line("routes", "untrusted_source", "seq=1")));
        assertNull(CollectorProtocol.parse(TOOLS.trim() + " {}"));
        assertNull(CollectorProtocol.parse(TOOLS.trim().replace("\"ip=1,iw=0\"", "true")));
    }

    @Test public void preservesLaterResultsAfterInvalidOrRepeatedRows() throws Exception {
        char[] oversized = new char[2050];
        Arrays.fill(oversized, 'x');
        String input = "unexpected\n" + TOOLS + new String(oversized) + "\n"
                + line("tools", "tools", "ip=0") + "\n" + line("links", "ip", "up=1") + "\n" + END;
        List<Check> rows = new ArrayList<>();
        assertEquals("collector_protocol", read(input, rows));
        assertEquals(2, rows.size());
        assertEquals("1", rows.get(0).field("ip"));
        assertEquals("links", rows.get(1).id);
    }

    @Test public void requiresExactlyOneTerminalMarkerAndBaseline() throws Exception {
        assertEquals("collector_incomplete", read(TOOLS, new ArrayList<>()));
        assertEquals("collector_incomplete", read(TOOLS + END, new ArrayList<>()));
        assertEquals("collector_result", read(END, new ArrayList<>()));
        assertEquals("collector_protocol", read(TOOLS + END + END, new ArrayList<>()));
        assertEquals("collector_protocol", read(END + TOOLS, new ArrayList<>()));
        assertEquals("collector_protocol", read(TOOLS + END.trim(), new ArrayList<>()));
        String denied = line("host_guard", "shell", "root_required=1").replace("\"ok\"", "\"permission_denied\"");
        assertNull(read(denied + "\n" + END, new ArrayList<>()));
    }

    @Test public void enforcesLimitsWhileReservingAnErrorRow() throws Exception {
        StringBuilder input = new StringBuilder();
        for (int i = 1; i <= 1450; i++) input.append(line("rel_station_" + i, "iw", "seq=" + i)).append('\n');
        List<Check> rows = new ArrayList<>();
        assertEquals("collector_protocol", read(input + END, rows));
        assertEquals(1399, rows.size());
        assertEquals("collector_protocol", read(new String(new char[CollectorProtocol.MAX_BYTES + 1]), new ArrayList<>()));
        assertTrue(new Check("links", "ip", "ok", "truncated=1").limited());
        assertTrue(new Check("rel_fw_rule_1", "iptables", "ok", "seq=1,partial=1").limited());
        assertFalse(new Check("links", "ip", "ok", "truncated=0").limited());
    }
}
