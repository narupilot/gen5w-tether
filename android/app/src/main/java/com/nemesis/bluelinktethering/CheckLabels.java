package com.nemesis.bluelinktethering;

/** Operator-facing explanations. Raw identifiers remain visible for analysis. */
final class CheckLabels {
    static String title(Check row) {
        String status;
        switch (row.status) {
            case "permission_denied": status = "권한 부족"; break;
            case "failed": status = "조회 실패"; break;
            case "unsupported": status = "미지원"; break;
            default: status = row.limited() ? "일부 수집" : "성공";
        }
        return status + "   ·   " + label(row);
    }

    private static String label(Check row) {
        switch (row.id) {
            case "collector_available": return "NEMESIS 실행 파일을 확인하세요";
            case "collector_launch": return "NEMESIS 실행 권한을 확인하세요";
            case "collector_protocol": return "수집기 응답 형식 오류 · 패키지 버전을 확인하세요";
            case "collector_timeout": return "수집 시간 초과 · 시스템이 안정되면 다시 시도하세요";
            case "collector_incomplete":
            case "collector_exit":
            case "collector_result": return "수집이 끝나지 않았습니다. 다시 진단하세요";
            case "host_guard": return "NEMESIS 권한 또는 필수 도구를 확인하세요";
            case "active_network": return "Android 기본 연결";
            case "network_transport": return "기본 연결의 전송 방식";
            case "visible_interfaces": return "앱에서 확인한 네트워크 인터페이스";
            case "android_network_api": return "Android 네트워크별 정보";
            case "ap_owner": return "Android 공개 API로 AP 소유자를 확인할 수 없습니다";
            case "connected_clients": return "Android 공개 API로 AP 접속 기기를 확인할 수 없습니다";
            case "upstream_authorization":
            case "carrier_authorization": return "회선의 인터넷 공유 허용 여부는 별도 확인이 필요합니다";
            case "reachability": return "읽기 전용 진단에서는 인터넷 접속을 시험하지 않습니다";
            case "tools": return "진단 도구 설치 상태";
            case "links": return "커널의 네트워크 인터페이스";
            case "addresses": return "IPv4 및 IPv6 주소 수";
            case "routes": return "라우팅 테이블 및 기본 경로";
            case "routing_rules": return "정책 라우팅 및 fwmark";
            case "forwarding": return "IP 전달 설정";
            case "firewall": return "방화벽 및 NAT 규칙";
            case "neighbors": return "인접 기기 목록";
            case "arp_cache": return "IPv4 ARP 보조 자료";
            case "wireless":
                return "ok".equals(row.status) ? "AP " + row.field("ap_interfaces")
                        + "개  ·  접속 기기 " + row.field("ap_stations") + "대" : "무선 AP와 접속 기기";
            case "wireless_sysfs": return "커널에 등록된 무선 인터페이스";
            case "korea_station_cache": return "Korea Projection 접속 대수 기록 · 현재 대수와 다를 수 있습니다";
            case "wireless_capabilities": return "Wi-Fi 지원 모드";
            case "processes": return "실행 중인 관련 프로세스";
            case "backend_signals": return "Korea Projection 동작 단서";
            case "korea_projection_cache": return "Korea Projection의 마지막 기록 · 현재 상태와 다를 수 있습니다";
            case "netd_tether_interfaces": return "netd 테더링 인터페이스";
            case "netd_tether_dns": return "netd DNS 전달 설정";
            case "netd_tether_feature": return "Android netd 테더링 상태";
            case "android_services": return "Android 네트워크 서비스";
            case "dhcp_ipv4_listeners":
            case "dhcp_ipv6_listeners": return "DHCP 수신 소켓";
            case "rel_stations_summary": return "AP 접속 단말 기록";
            case "rel_leases_summary":
            case "dhcp_leases": return "DHCP 임대 기록";
            case "topology_relations": return "네트워크 관계 분석";
            case "packages": return "관련 앱 버전";
            case "kernel_features": return "커널 기능 확인 범위";
            case "korea_projection_version": return "Korea Projection 버전";
            case "hmg_api_version": return "HMG-API 버전";
            case "wireless_mod_version": return "Wireless CarPlay 모드 버전";
            case "nemesis_version": return "NEMESIS 버전";
            default:
                if (row.id.startsWith("wifi_link_")) return "커널의 무선 인터페이스와 PHY 연결";
                if (row.id.startsWith("rel_fw_rule_")) return "방화벽 규칙 " + row.field("seq");
                if (row.id.startsWith("rel_fw_chain_")) return "방화벽 체인";
                if (row.id.startsWith("rel_provider_")) return "AP 및 DHCP 실행 정보";
                if (row.id.startsWith("android_link_")) return "Android 연결과 인터페이스 번호 대조";
                if (row.id.startsWith("android_network_")) return "Android 연결별 정보";
                if (row.id.startsWith("relationship_input_")) return "관계 분석에 필요한 자료 누락";
                return row.id;
        }
    }

    static String guidance(Capture capture) {
        if (capture.find("collector_available") != null || capture.find("collector_launch") != null)
            return "NEMESIS 수집 불가 · Android 결과만 저장했습니다.";
        if (capture.find("host_guard") != null)
            return "차량 수집을 시작할 수 없습니다. 첫 항목을 확인하세요.";
        boolean limited = false;
        for (Check row : capture.checks) {
            if ("failed".equals(row.status) || "permission_denied".equals(row.status))
                return "일부 조회에 실패했습니다. 수집된 항목은 보존했습니다.";
            if (row.limited()) limited = true;
        }
        return limited ? "진단 완료 · 일부 항목은 수집 범위에 제한이 있습니다." : "진단 완료 · 저장된 항목별 결과를 확인하세요.";
    }

    private CheckLabels() { }
}
