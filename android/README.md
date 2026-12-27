# Android 콘솔 진단

`com.nemesis.bluelinktethering/.MainActivity`가 NEMESIS의 `kind=apk` 및 Manager **Launch** 진입점이다. 최소 API 19, 대상 API 28, 컴파일 API 35로 설정했다. [차량에서 사용하는 순서](../README.md#최초-실차-진단)와 [권한 및 해석 범위](../docs/privileged-diagnostics.md)를 함께 참조한다.

## 빌드와 검사

저장소 루트에서 JDK 17, Android SDK Platform 35와 Build Tools 35.0.0, Python 3.10 이상 및 curl을 사용한다. `JAVA_HOME`과 `ANDROID_HOME`은 실제 설치 위치를 가리켜야 한다. Gradle 8.9 래퍼와 AGP 8.7.3을 사용한다. SDK 설치가 끝난 환경에서는 `sdkmanager` 명령을 생략해도 된다.

```sh
set -eu
sdkmanager 'platforms;android-35' 'build-tools;35.0.0'
python3 -m unittest discover -s tests -v
python3 tools/prepare_busybox.py
./android/gradlew -p android --no-daemon :app:assembleDiagnostic :app:assembleDebug \
  :app:testDiagnosticUnitTest :app:testDebugUnitTest :app:lintDebug :app:lintDiagnostic
tools="$ANDROID_HOME/build-tools/35.0.0"
archive=$(python3 tools/build_nemesis_usb.py \
  --apk android/app/build/outputs/apk/diagnostic/app-diagnostic.apk \
  --build-tools "$tools" --output-dir dist)
python3 tools/verify_nemesis_usb.py --archive "dist/$archive" --build-tools "$tools"
(cd dist && shasum -a 256 -c "$archive.sha256")
```

- 빌드 시 [고정 목록](../package/runtime.lock.json)에 있는 6개 입력을 내려받아 해시를 검증한다. 이후 `python3 tools/prepare_busybox.py --offline`으로 캐시에서 다시 만들 수 있다. 차량에서 내려받는 파일은 없다.
- `diagnostic`은 디버깅을 끄고 빌드 환경의 Android 개발용 인증서로 서명한다. 키 파일은 배포하지 않는다. `debug` APK로 USB를 만들면 빌더가 거부한다. API 19의 v1 서명과 전체 지원 범위 서명을 각각 검증한다. CI와 개발 컴퓨터의 서명자가 다를 수 있다.
- 앱과 수집기, 설치 훅, 런타임 고정 목록 및 빌드 정의의 SHA-256을 APK 자산에 기록한다. 빌더는 버전·앱 ID·Launch·입력 해시가 맞는지 확인한다. 같은 APK와 파일들로 만든 USB ZIP은 바이트가 같다. 전체 ZIP의 SHA-256과 신뢰할 수 있는 배포 경로를 별도로 확인해야 한다.
- `sources/`는 [도구의 대응 소스와 고지](../package/NOTICE.md)를 담는다. USB 바깥 ZIP을 풀 때 보존한다. NEMESIS는 `packages/` 아래의 내부 패키지만 설치한다. 설치 훅은 자신의 `bin/busybox`에만 소유자 실행 권한을 부여한다. 진단 경로는 파일 권한을 변경하지 않는다.
- Android 단위 테스트에만 JUnit 4.13.2와 [API 19를 지원하는 Robolectric 4.12.2](https://robolectric.org/compatibility_table/)를 사용한다. 최초 실행에는 Maven 의존성 다운로드가 필요하다.

## NEMESIS 파서로 교차 확인

선택적으로 [NEMESIS 1.16.9](https://github.com/xwtk/hmg_nemesis/tree/809e966ecdda4d6483ed8188fa80e84a95a5e458/NEMESIS%20Source/native)의 변경되지 않은 소스와 C 컴파일러, zlib으로 검사한다. `NEMESIS_SRC`는 해당 체크아웃의 최상위 디렉터리다. 위에서 검증한 로컬 빌드만 빈 임시 디렉터리에서 연다. 이 시험은 데몬과 Android 설치기를 실행하지 않는다.

```sh
set -eu
test "$(git -C "$NEMESIS_SRC" rev-parse HEAD)" = 809e966ecdda4d6483ed8188fa80e84a95a5e458
native="$NEMESIS_SRC/NEMESIS Source/native"
root="$PWD"
stage=$(mktemp -d)
cc -I"$native" tests/nemesis_package_check.c "$native/ini.c" "$native/meta.c" \
  "$native/zip.c" -lz -o "$stage/check"
version=$(python3 -c 'from tools.build_nemesis_usb import source_version; print(source_version()[0])')
(
  cd "$stage"
  ./check "$root/dist/$archive" "$version"
  cmp package/app/diagnostics.apk "$root/android/app/build/outputs/apk/diagnostic/app-diagnostic.apk"
  for f in diagnose.sh topology.awk relationships.awk install.sh; do
    cmp "package/bin/$f" "$root/package/bin/$f"
  done
  cmp package/bin/busybox "$root/.runtime/busybox"
  cmp usb/sources/busybox-1.36.1-r31-src.zip "$root/.runtime/busybox-1.36.1-r31-src.zip"
)
```

## 기록 재사용

로컬의 검토된 비식별 사본은 `tests/fixtures/diagnostics-v2-local-방문명.json`에 두면 호스트 테스트가 자동으로 검사한다. 이 패턴은 Git에서 제외한다. 공유 예제에는 합성 자료만 사용한다. JSON의 `source`와 `status`를 함께 읽고 `unknown`, `partial=1`, `truncated=1`을 해석에 반영한다.
