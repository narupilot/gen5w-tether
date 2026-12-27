# gen5w-tether

Hyundai Gen5W의 기존 무선 CarPlay AP와 일반 인터넷 공유가 승인된 셀룰러 업스트림을 사용해 comma four에 표준 Wi-Fi 연결을 제공하는 독립 NEMESIS 패키지 프로젝트다.

**0.3.1은 정차 중 사용하는 읽기 전용 진단 패키지다.** 인터넷 공유를 켜거나 AP·방화벽·회선 설정을 변경하지 않는다. 일반 인터넷 공유가 승인된 경로, 기존 AP 소유권과 단말별 DHCP 동작을 실차에서 확인한 뒤 M2를 설계한다. [현재 검증 결과](docs/validation.md)에서 로컬 시험과 실차 시험을 구분한다.

- [제품 요구사항](docs/requirements.md)
- [업스트림 기준선과 근거](docs/upstream.md)
- [아키텍처 결정](docs/architecture.md)
- [개발 로드맵과 인수 게이트](docs/validation.md)
- [차량 진단 범위 및 권한 모델](docs/privileged-diagnostics.md)
- [차량 방문 보고서 JSON 스키마 v2](docs/schema/diagnostics-v2.json) ([0.2.0 스키마 v1](docs/schema/diagnostics-v1.json))
- [comma four 클라이언트 검증](docs/client.md)

## 최초 실차 진단

**업데이트 전에 기존 기록을 먼저 내보내고 파일이 열리는지 확인한다.** NEMESIS 1.16.9는 업데이트 과정에서 기존 APK를 제거하므로 내부 기록도 사라질 수 있다. 헤드유닛이 완전히 켜진 뒤 설치하고, 설치 USB를 꽂은 채로 재부팅하지 않는다. [NEMESIS의 재설치 처리](https://github.com/xwtk/hmg_nemesis/blob/809e966ecdda4d6483ed8188fa80e84a95a5e458/NEMESIS%20Source/native/usb.c#L385-L417)와 [이전 APK 제거](https://github.com/xwtk/hmg_nemesis/blob/809e966ecdda4d6483ed8188fa80e84a95a5e458/NEMESIS%20Source/native/pkg.c#L851-L889)를 참조한다.

1. 컴퓨터에서 `bluelink-diagnostics-0.3.1-usb.zip`의 SHA-256을 대조한 뒤 빈 USB 최상위에 한 번만 푼다. `NEMESIS.data`, `packages/`, `sources/`가 바로 보여야 한다. 안쪽 ZIP 두 개는 그대로 둔다.
2. 정차 상태에서 설치 USB를 연결한다. **Bluelink Tethering Diagnostics** 설치를 확인한 뒤 완료되면 USB를 뺀다. NEMESIS Manager에서 패키지의 **Launch**를 누르고 화면의 `0.3.1`을 확인한다.
3. 아래 상태를 차례로 만든 뒤 **진단할 차량 상태**를 고르고 **진단 시작**을 누른다. 진단 중에는 상태를 유지한다. 기록 수가 늘고 결과가 보이면 다음 단계로 이동한다.

   | 화면에서 고를 상태 | 기록 시점 | JSON 단계 |
   | --- | --- | --- |
   | 시동 후 초기 상태 | 두 기기가 연결되기 전 | `initial` |
   | 무선 CarPlay 연결 | 차량에서 무선 CarPlay 화면을 확인한 직후 | `carplay_connected` |
   | comma four 연결 시도 후 | comma four에서 차량 Wi-Fi 연결을 시도한 직후. 실패해도 기록 | `comma_wifi_attempt` |
   | 두 기기 동시 연결 | 실제로 두 기기가 함께 연결됐을 때만 기록 | `simultaneous` |

4. **전체 기록 내보내기**를 누른다. 설치 파일이 없는 쓰기 가능한 USB를 권장한다. 표시된 USB 경로를 고르거나 **다른 위치 선택**으로 차량의 USB 저장소를 고른다. **저장 및 검증 완료**와 건수를 확인한 뒤 USB를 분리한다. 파일 이름은 `gen5w-*.json`이다.

### 문제가 생기면

- **미지원·권한 부족·조회 실패·일부 수집** 항목도 남긴다. NEMESIS 결과가 없으면 Manager가 정상 동작하는지 확인하고 같은 단계에서 한 번 더 진단한다. 실패한 기록도 함께 내보낸다.
- **저장 또는 검증 실패**가 나오면 다른 쓰기 가능한 USB나 저장 위치로 재시도한다. `.part` 파일이나 검증 실패 파일은 분석에 쓰지 않는다. **내부 저장 실패** 시 현재 결과는 앱을 닫기 전에 내보낸다.
- 기록은 최대 16개다. 가득 찼으면 전체 내보내기를 확인한 뒤 필요 없는 기록만 삭제한다. 읽을 수 없는 파일은 **새 기록 시작**을 확인하면 앱 내부에 별도 보관한다. 앱 제거 시 내부 보관본도 사라질 수 있다.

### 보고서 해석

[스키마 v2](docs/schema/diagnostics-v2.json)의 각 기록에는 UUID, 단계, UTC 시각, 출처와 개별 결과가 있다. 단계는 사용자가 고른 라벨이다. 같은 캡처 안의 주소·기기·인터페이스 별칭으로 관계를 대조한다. 별칭은 캡처마다 초기화되므로 서로 다른 캡처의 같은 번호를 동일 기기로 간주하지 않는다. 보고서는 시각과 네트워크 구조를 담으므로 비공개로 관리한다. 실차 자료는 검토한 비식별 사본만 로컬 테스트에 쓴다.

## 개발 및 배포 검증

[Android 빌드 안내](android/README.md)에 JDK·SDK 버전, 고정 의존성 준비, 서명 및 USB 검증 절차가 있다. 아래 명령은 개발 컴퓨터에서만 실행한다.

```sh
python3 -m unittest discover -s tests -v
python3 src/network_snapshot.py
```

호스트 CLI는 기본값으로 주소를 제외한다. `--include-addresses`에는 네트워크 식별 정보가 포함될 수 있다. 이 CLI와 차량 보고서의 관측 환경은 다르다.
