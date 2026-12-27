# 권한 진단 경로와 M2 증거 공백

## 목적과 현재 상태

0.3.1 콘솔은 Android 공개 API 관측값과 고정 NEMESIS 수집기의 커널 관측값을 한 보고서에 기록한다. `src/network_snapshot.py`는 개발 호스트용이다. 차량 설치·실행과 M2에 필요한 전체 증거 확보 여부는 실차에서 검증한다.

기준선은 NEMESIS 1.16.9, HMG-API 1.0.2, Korea Projection 1.8.0이다. 공개 태그와 배포 archive 검토 결과 및 해석 한계는 [업스트림 기준선](upstream.md)에 기록했다. 소스에서 확인한 동작은 해당 버전의 구현 증거이지, 차량 설치물의 동일성이나 모든 차종의 동작을 증명하지 않는다.

## 0.3.1에서 결과를 읽는 방법

- `android_service`와 `android_framework`는 공개 API로 보이는 기본 연결과 인터페이스 범위를 표시한다. API 21 이상 `android_network`의 `network_id`는 캡처 내부 순번이다. 커널 `netId`나 fwmark와 같은 값으로 취급하지 않는다. `android_link_*`의 `ifindex`가 확인되면 `rel_link_*`에서 같은 번호를 찾아 `iface`를 따라간다. API 19의 NetworkCapabilities는 미지원으로 남긴다. 인터페이스 번호를 얻지 못하면 확인된 링크 집계와 능력 플래그까지 보존한다.
- `tools`의 `toolset=bundled`는 패키지 내 ARM 도구를 선택했다는 뜻이다. `system`과 `standalone`은 대체 도구다. `ip_source`는 주소와 경로를 조회한 도구를 따로 표시한다. `ip=1`은 명령 가용성이다.
- `rel_provider_*`에서 같은 `provider`의 소유권 단서·인터페이스·DHCP 범위·옵션 3/6을 대조한다. `kp_hostapd`는 정해진 설정 경로가 실행 인자에 있음을 뜻한다. 설정 파일의 암호나 SSID는 읽지 않는다. `kp_dnsmasq`는 현재 부팅과 PID가 모두 맞아야 한다. PID와 부팅 식별자는 보고서에 담지 않는다. `korea_projection_cache`는 이전 상태일 수 있으며 단독으로 현재 AP를 확정하지 않는다.
- `wireless_sysfs`는 최대 16개 무선 인터페이스를 별도로 검사한다. `wifi_link_*`의 `ifindex` 및 `phy`를 `rel_link_*`와 `iw_interface_*`에 대조한다. 이 번호만으로 AP 모드를 결정하지 않는다. `korea_station_cache`는 같은 부팅의 이벤트 기록에 한정한 참고값이다. `iw`가 없으면 현재 station 수와 목록은 미확정으로 둔다.
- `rel_station_*` → `rel_lease_*` → `rel_ipv4_neighbor_*`의 `mac_ref` 및 `ip_ref`를 대조한다. ARP 보조 자료는 IPv4에 한정한다. 활성 AP별 단말 목록 중 일부만 성공한 경우 성공한 행을 유지하고 누락을 표시한다. `rel_ipv4_route_*`와 `rel_ipv4_rule_*`은 `iface`, `table`, `priority`, `mark` 및 `mask`를 대조한다. IPv6도 같은 방식으로 본다.
- 방화벽은 주소군과 테이블별 `rel_fw_chain_*`의 정책·훅과 `rel_fw_rule_*`의 `seq`·`chain`·`target`·`transfer`를 따른다. 상세 규칙 ID의 숫자를 원래 순번으로 사용하지 않는다. `partial=1`은 해석하지 못한 조건이 있음을, `truncated=1`은 상세가 일부 생략됐음을 뜻한다. 요약과 관계 파서는 상한이 따로 있다.
- `ok`, `unsupported`, `permission_denied`, `failed`를 구분한다. 실패 또는 미지원 값이 `unknown`이면 수량 0으로 계산하지 않는다. `collector_*` 오류가 있으면 누락된 커널 상태는 미확정이다. `reachability`와 `carrier_authorization`은 이 버전에서 모두 미지원이다. 수집기는 외부로 접속하지 않는다.

[스크립트](../package/bin/diagnose.sh), [관계 파서](../package/bin/relationships.awk), [Android 파서](../android/app/src/main/java/com/nemesis/bluelinktethering/CollectorProtocol.java), [스키마](schema/diagnostics-v2.json)를 함께 검토한다. 아래 0.1.0과 0.2.0 절은 당시 수집 범위를 기록한 것이다.

## 0.1.0 수집기 범위

이 표는 0.1.0 구현을 검토한 기준선이다.

| 항목 | Android 콘솔 | 호스트 Python CLI | M2에 필요한 증거 |
|---|---|---|---|
| 연결 상태·인터페이스·주소 | 활성 네트워크 유형/상태, 일반 앱에 보이는 UP 인터페이스와 주소 | 인터페이스, 주소 | AP/STA/USB 역할과 소유자를 확인할 수 있어야 함 |
| AP 소유권·Wi-Fi 관리 주체 | 미지원 | 미지원 | 순정, Korea Projection 또는 다른 패키지 중 실제 소유자와 충돌 여부 |
| 단말·DHCP | 연결 단말과 DHCP 임대 미지원 | 미지원 | 실제 AP 클라이언트 및 DHCP 서버/임대의 출처와 시각 |
| DNS | 구성 DNS를 읽지 않음 | Linux `resolv.conf`, macOS `scutil --dns` 또는 파일 대체 | AP 클라이언트가 받은 DNS 및 승인된 업스트림과의 관계 |
| 경로·정책 규칙 | 미지원 | Linux IPv4/IPv6 전체 경로 및 `ip rule`; macOS 경로. macOS 정책 규칙 미지원 | 업스트림과 단말 경로, 모든 관련 테이블·우선순위 규칙 |
| 라우팅 mark | 미지원 | 미지원 | mark/mask와 이를 참조하는 정책·방화벽 규칙 |
| 포워딩 | 미지원 | Linux IPv4/IPv6 커널 forwarding, macOS sysctl forwarding | 실제 적용 상태와 소유자, 전후 차이 |
| 방화벽 | 미지원 | 미지원 | IPv4/IPv6 규칙, 정책, 체인·인터페이스·mark 관계 및 소유권 |
| 인터넷 연결·권한 | 연결 상태만 표시. 호스트 탐색을 하지 않음 | 로컬 설정만 읽음. 외부 연결을 시험하지 않음 | 승인 업스트림 및 승인 단말 기준 DNS와 HTTPS 증거. 연결 가능성은 권한 증명이 아님 |
| 개인정보 | 화면은 주소를 표시하고, 내보내기는 화면 텍스트를 JSON에 담음 | 기본 주소 가림, `--include-addresses` 선택 가능 | 차량 보고서는 최소 allowlist, 주소·MAC·식별정보 기본 비식별화 필요 |

Android 구현은 `MainActivity`에서 `ConnectivityManager`와 `NetworkInterface`를 읽고 AP 소유자, 클라이언트/임대, 업스트림 권한을 미지원이라고 명시한다. 내보내기는 화면에 렌더링된 문자열을 JSON으로 저장한다. Python CLI는 읽기 전용이며 명령마다 기본 3초 제한을 둔다. Linux에서 표에 적은 일부 라우팅 자료를 읽지만 Wi-Fi 소유권, DHCP, mark, 방화벽을 포착하지 않는다. 이 호스트 결과를 차량 진단 또는 차량의 인터넷 경로 증거로 사용해서는 안 된다. (`android/app/src/main/java/com/nemesis/bluelinktethering/MainActivity.java`, `src/network_snapshot.py`)

원본 Korea Projection 1.8.0의 상태 앱과 `bin/status.sh`는 패키지 자체 AP/DHCP 상태, 무선 기능/모드, 연결 징후, 일부 방화벽 상태를 보고한다. 서비스 스크립트에는 AP/DHCP 프로세스 식별과 공존 로직이 있다. 이는 해당 패키지가 자기 상태를 점검하는 구현이다. 다른 AP 소유자의 전체 상태, 연결별 DHCP 경로, 승인된 업스트림, 모든 policy routing/mark/firewall 상태에 대한 완전한 진단으로 해석할 수 없다. 특정 차량용 보고 값과 판정의 한계는 [업스트림 기준선의 소스 판별 절](upstream.md)에 따른다. 주요 참고 파일은 `nemesis-pkg/app-src/java/korea/projection/app/StatusActivity.java`, `Report.java`, `nemesis-pkg/korea.projection/bin/status.sh`, `svc/hotspot.sh`다.

## NEMESIS 권한 실행 경로

NEMESIS 1.16.9에는 일반 패키지 `Launch` 진입점과 `nemesis root [-c command]` 실행 경로가 있다. `main.c`는 유효 UID가 0이 아닌 호출을 NEMESIS daemon으로 보내고, root CLI는 실행 명령을 `/system/bin/sh -c`로 넘긴다. daemon의 캡처 요청은 stdout/stderr를 모아 명령 종료 뒤 결과를 반환하며, 출력 상한을 가진다. 따라서 구현은 NEMESIS `root -c`를 통해 고정 명령 하나만 실행하는 제한된 어댑터를 사용한다. HMG-API `hmgapid sh`는 별도 daemon/권한 체계이며 이 경로와 혼동하지 않는다. HMG-API 공개 문서에서 일반 앱에는 선언된 HMG-API 작업을 제공하고 `sh`는 root 작업으로 구분한다.

```text
argv[0] = /system/xbin/nemesis
argv[1] = root
argv[2] = -c
argv[3] = /system/bin/sh /data/nemesis/apps/5w.bluelink.tethering/bin/diagnose.sh
```

위는 전달할 고정 인자 배열의 형태다. 사용자 입력, 동적 명령, 옵션, 경로 또는 임의 셸 문자열은 받지 않는다. 스크립트는 인자를 거부하고 허용된 읽기 명령만 고정 순서로 실행하며, 결과는 구조화된 allowlist 필드만 반환해야 한다. Android UI는 명령행을 조립하지 않고 정해진 요청만 호출한다. 조회 전용 인자만 사용한다. `iptables-save`와 `ip6tables-save`를 먼저 시도하고 필요하면 `/proc/net/ip_tables_names` 및 `ip6_tables_names`에서 활성화가 확인된 허용 테이블만 `-S`로 읽는다. 모듈 보조 프로그램은 `--modprobe=/dev/null`로 비활성화한다. 오류에는 원시 셸 출력이나 민감한 경로/환경값을 그대로 포함하지 않는다.

NEMESIS daemon이 캡처하는 결과는 명령이 끝날 때까지 기다린 뒤 반환되므로, UI는 진행 중 스트리밍을 기대하지 않는다. 결과 크기를 작게 유지하고, 빈 출력·비정상 종료·상한 도달·타임아웃은 완전한 스냅샷과 구분한다. 사용자가 진단을 시작할 때만 이 경로를 호출한다. 도구 조회는 기본 2초, 앱에서 명령 응답을 기다리는 시간은 120초로 제한한다. 앱의 중단은 로컬 CLI에 적용되며, 데몬 자식이 즉시 종료되는지는 미검증이다. 설치 차량의 NEMESIS 버전과 실제 Manager Launch를 통해 검증해야 한다.

`root -c`는 셸 문자열을 해석하므로 호출부는 위 상수 argv만 통과시켜야 하고, 패키지 파일의 쓰기 권한/소유권과 스크립트 교체 경로를 확인해야 한다. 일반 Manager Launch가 root 권한을 곧바로 제공한다는 뜻은 아니다. NEMESIS daemon 권한 중계가 대상 패키지의 해당 호출을 허용하는지, 스크립트 파일이 신뢰할 수 있는 패키지 소유자인지, 반환 코드와 출력 상한/시간 제한을 어떻게 처리하는지는 차량에서 확인할 미확정 항목이다.

## 0.2.0 통합 수집

- Android 공개 API는 활성 전송 유형·연결 상태 및 보이는 인터페이스의 IPv4·IPv6 주소 수를 보고한다. API 21 이상에서 읽을 수 있는 NetworkCapabilities 요약을 추가한다. KitKat에서도 수집 가능한 커널 결과는 별도 출처로 유지한다.
- 고정 수집기는 링크·주소 집계, IPv4·IPv6 `table all`과 RPDB, fwmark/mask와 테이블 관계, 포워딩 및 경로 관련 sysctl, 방화벽 filter/NAT/mangle 활성 여부와 FORWARD·NAT·mark 규칙 요약, neighbor 집계, Wi-Fi PHY·AP 모드와 station 수를 읽는다. 경로의 인터페이스 종류는 이름 기반 힌트다.
- netd 및 Binder 서비스 상태, 패키지·모드 버전, 호스트 AP/DHCP 프로세스와 Korea Projection 런타임 신호, DHCP 포트 소켓 수, 커널과 실행 도구의 관측 가능 여부를 남긴다. 포트나 프로세스 존재만으로 서버 소유자·임대 발행 여부를 확정할 수 없다.
- 주소·경로·규칙 상세는 주소 원문 대신 인터페이스 인덱스, 주소군, 접두사 길이, 숫자 테이블·마스크, 선택자 존재 여부를 기록한다. 주소군과 항목 종류별 상세는 최대 11행이며 초과 시 요약에 `truncated=1`을 남긴다. 비밀번호·인증 토큰·Wi-Fi 이름·원본 주소·MAC은 결과에 넣지 않는다.
- 수집기에서 변경용 네트워크 명령은 실행하지 않는다. NEMESIS 1.16.9 CLI 자체는 권한 요청을 처리하며 자체 디렉터리·권한을 초기화하고 래퍼를 기록할 수 있다. 실차 인수에서 NEMESIS 자체 파일 처리와 차량·네트워크 설정 보존을 확인한다. [ensure_dirs와 install_mount_wrap](https://github.com/xwtk/hmg_nemesis/blob/809e966ecdda4d6483ed8188fa80e84a95a5e458/NEMESIS%20Source/native/util.c#L79-L126)

## M2 진단 커버리지 게이트

권한 스냅샷은 후보 공유 경로를 판단하는 증거 수집기다. 자체 판정만으로 공유를 활성화하지 않는다. 보고서에는 생성 시각과 항목별 출처·상태를 남긴다. 같은 개념을 여러 출처에서 조회하더라도 관측 범위가 다를 수 있으므로 단순히 같은 값이라고 간주하지 않는다.

| M2 영역 | 요구할 관측값 | 현재 공백 또는 주의점 |
|---|---|---|
| AP | 현재 AP 상태, 인터페이스, 프로세스/서비스 소유자, 패키지 출처 | 패키지 상태 신호는 관측. 실제 AP와 프로세스 소유권의 연결은 실차에서 확인 |
| DHCP | 서버/리스너 소유자, 임대와 클라이언트 대응, 제공 게이트웨이/DNS | 고정 경로의 임대와 프로세스의 공개 옵션을 비교한다. 실제 단말 수신과 OEM의 다른 임대 경로는 미확인 |
| 경로 | IPv4/IPv6 전체 테이블, 기본 경로, 인터페이스 및 다음 홉 | 호스트 Linux 수집물은 개발 호스트 자료일 뿐. 대상 차량 `ip` 출력 호환성 미검증 |
| `rpdb` | IPv4/IPv6 규칙 우선순위, selector, mark, 참조 table | 텍스트를 파싱하며 차량별 ip 옵션·출력을 검증해야 함 |
| marks | mark/mask를 설정·매칭하는 정책과 관련 소유 체인 | RPDB mark/mask는 관측. 전체 방화벽 체인과의 충돌 분석은 미완료 |
| 방화벽 | IPv4·IPv6 정책/규칙과 체인·인터페이스·mark 연결, 수집 권한 | 체인·정책·순서·점프와 일부 match를 관측한다. 미해석 확장과 규칙별 소유권은 미확정 |
| Wi-Fi 소유권 | 순정 Wi-Fi/AP, Korea Projection, 기타 서비스의 상태와 프로세스 소유권 | SSID나 인터페이스 이름만으로 소유자를 추정하지 않음 |
| 전달 승인 | 업스트림 식별, 통신사/서비스 제공자의 승인, 대상 경로 | 링크 활성·DNS 응답·HTTPS 성공은 승인 증거가 아님 |

진단은 단말별 게이트웨이/DNS 제공, IPv4/IPv6 전달 범위, CarPlay 및 iPhone 기본 경로, 순정 서비스 격리, 롤백 가능성을 별도 항목으로 남긴다. 이 항목이 모두 확인되지 않으면 M2 준비 완료로 판정하지 않는다.

## 보안 및 실차 검증 경계

- 권한 진단은 관찰만 한다. 활성 테더링, 인터넷 도달성, AP 재시작, DHCP 갱신, 경로/규칙 변경을 진단 동작에 섞지 않는다.
- 읽은 자료는 공유 활성화 정책으로 바로 승격하지 않는다. 소비자가 원본 식별값을 필요로 하지 않으면 주소·MAC·SSID·차량 식별자를 기본 제거 또는 가림 처리한다.
- 일반 인터넷 공유는 이동통신사 및 서비스 제공자가 해당 차량 회선의 tethering/hotspot 사용을 승인했는지 별도로 확인해야 한다. DNS/HTTPS 성공은 기술적 도달성만 보여주며 가입 권한, 요금제 허용 또는 무제한 사용을 입증하지 않는다. 승인이 문서화되지 않으면 비활성 상태를 유지한다.
- 차량별 권한 경로와 명령 지원은 정차 상태에서 승인된 시험 차량으로 검증한다. 차량·펌웨어·패키지 버전, 스크립트 해시, 명령별 성공/미지원/권한거부, 반환 필드 및 민감정보 제거 결과를 기록한다.
- 실차에서 정상 상태와 AP 미지원, 데몬 미실행, 권한 거부, 명령 부재, 부분 실패, 타임아웃, 출력 초과를 확인한다. 수집 전후 네트워크 설정이 동일한지 검증하고 USB 내보내기 파일을 검토한다. 운행 중 검증하지 않는다.
- 핵심 미확정 항목: 실제 설치된 NEMESIS/HMG-API가 고정 진단 호출을 앱/패키지에 허용하는지, 배포 디렉터리의 소유권과 쓰기 주체가 무엇인지, 차량 toolbox/iproute2/iptables가 어떤 옵션과 출력을 제공하는지, 순정 AP의 DHCP·클라이언트 자료를 안전하게 읽을 수 있는지, 통신사 회선의 일반 인터넷 공유가 승인됐는지다.

## 근거

- NEMESIS 1.16.9 Manager Launch 진입점: [업스트림 기준선](upstream.md), [PackageActivity.java](https://github.com/xwtk/hmg_nemesis/blob/809e966ecdda4d6483ed8188fa80e84a95a5e458/NEMESIS%20Source/manager/src/com/nemesis/manager/PackageActivity.java#L59-L71). `main.c`의 root 진입점과 유효 UID 기반 daemon 전달은 [v1.16.9 `main.c`](https://github.com/xwtk/hmg_nemesis/blob/809e966ecdda4d6483ed8188fa80e84a95a5e458/NEMESIS%20Source/native/main.c#L29-L60), [root 명령 처리](https://github.com/xwtk/hmg_nemesis/blob/809e966ecdda4d6483ed8188fa80e84a95a5e458/NEMESIS%20Source/native/usb.c#L59-L115), [캡처·반환](https://github.com/xwtk/hmg_nemesis/blob/809e966ecdda4d6483ed8188fa80e84a95a5e458/NEMESIS%20Source/native/su.c#L136-L212)에 있다.
- HMG-API 1.0.2 CLI/엔진은 별도 인터페이스다. 버전 및 권한 경계는 [업스트림 기준선](upstream.md)에 기록했다. 이를 NEMESIS `root -c` 경로의 근거로 사용하지 않는다.
- Korea Projection 1.8.0의 패키지 상태 요약과 일부 방화벽 판정: [v1.8.0 `Report.java`](https://github.com/StopDragon/korea-projection/blob/v1.8.0/nemesis-pkg/app-src/java/korea/projection/app/Report.java#L675-L685), [`status.sh`](https://github.com/StopDragon/korea-projection/blob/v1.8.0/nemesis-pkg/korea.projection/bin/status.sh#L325-L347). 자체 DHCP 프로세스 식별 및 순정 AP 양보 근거는 [`hotspot.sh`](https://github.com/StopDragon/korea-projection/blob/v1.8.0/nemesis-pkg/korea.projection/svc/hotspot.sh#L62-L67)와 [순정 AP 처리](https://github.com/StopDragon/korea-projection/blob/v1.8.0/nemesis-pkg/korea.projection/svc/hotspot.sh#L1252-L1259)다.
- 현재 프로젝트 수집기: [`MainActivity.java`](../android/app/src/main/java/com/nemesis/bluelinktethering/MainActivity.java), [`network_snapshot.py`](../src/network_snapshot.py).

## 0.3.0 최초 방문 캡처

0.3.0부터 한 방문에서 서로 다른 네 상태의 보고서를 따로 저장하고 한 파일로 내보낸다. 각 캡처의 별칭은 해당 캡처 안에서만 유효하다. 반복 진단으로 생기는 차이는 상태, 출처, 관측 범위 및 정책 구조를 기준으로 비교한다. [사용 절차](../README.md#최초-실차-진단) · [스키마 v2](schema/diagnostics-v2.json)

| 증거 | 조회 근거와 해석 |
| --- | --- |
| DHCP 서버와 옵션 | Korea Projection 1.8.0은 자체 dnsmasq를 띄울 때 할당 범위, 인터페이스, 라우터 옵션 3 및 DNS 옵션 6을 인자로 넘긴다. 빈 옵션은 생략 신호다. 옵션을 실제로 클라이언트가 받았는지는 별도 관측이다. [Korea Projection dns_launch](https://github.com/StopDragon/korea-projection/blob/a0978573558a36a9af588edc204fb0b16cd48031/nemesis-pkg/korea.projection/svc/hotspot.sh#L729-L743) |
| DHCP 임대 | AOSP KitKat dnsmasq에는 Android용 기본 lease 경로가 있다. OEM 빌드나 실행 옵션으로 경로가 달라질 수 있고 파일이 남았더라도 현재 서버의 임대라는 보장은 없다. [AOSP dnsmasq config.h](https://android.googlesource.com/platform/external/dnsmasq/+/android-4.4.4_r2/src/config.h#44) |
| AP와 DHCP 소유권 | AP 인터페이스와 PHY는 커널 상태를, 고정 hostapd 설정 경로 및 프로세스 단서는 소유권을 뒷받침하는 별도 관측값을 제공한다. Korea Projection의 AP 속성이나 PID 파일이 존재한다는 사실만으로 현재 AP 소유자를 확정하지 않는다. [Korea Projection 상태 판정](https://github.com/StopDragon/korea-projection/blob/a0978573558a36a9af588edc204fb0b16cd48031/nemesis-pkg/korea.projection/svc/hotspot.sh#L599-L671) |
| netd | KitKat AOSP의 상태, 테더링 인터페이스 목록, DNS 목록은 읽기 전용 분기다. OEM 구현 지원은 실행 결과로 판정한다. 상태 조회의 성공이 테더링 활성화 권한이나 통신사 승인을 입증하지 않는다. [AOSP netd CommandListener.cpp](https://android.googlesource.com/platform/system/netd/+/android-4.4.4_r2/CommandListener.cpp#714) |
| 셀룰러 관계 | Android 5.0 이상에서 얻을 수 있는 활성 Network의 인터페이스 인덱스와 커널의 인터페이스·경로·RPDB를 교차 확인한다. API 19에서는 Android Network 단위 교차 확인을 보류하고 커널 증거를 유지한다. 인터페이스 이름 계열은 유형 단서다. |

별칭 보고서는 IPv4와 지원되는 IPv6 표기의 동일성을 정규화하고, 관찰한 로컬 접두사 중 가장 긴 일치 관계를 기록한다. 테이블 번호와 RPDB 우선순위, 검증된 mark/mask, 방화벽 훅·정책·순서·jump/goto, 지원되는 주소·인터페이스·포트 조건은 유지한다. 복합 match 확장, IPv6 scope, 모든 중첩 접두사, 공급자 인자가 보여 주지 않는 DHCP 설정은 이 보고서로 복원할 수 없다. 상세는 소스별 최대 500행, 관계 상세 합계 최대 1,000행 및 370 KiB이며 상한은 요약의 `truncated`에 표시한다.

Korea Projection hostapd 설정 경로와 부팅이 일치하는 dnsmasq PID 파일은 관측 증거다. netd의 자식이라는 단서는 netd 소유 프로세스를 식별하는 데 쓴다. 관측된 인터페이스 인자가 없는 hostapd 인스턴스에서 AP 소유 관계는 미확정으로 유지한다.
