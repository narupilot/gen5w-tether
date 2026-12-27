"""Build and verify a NEMESIS 1.16.9 USB archive from a signed diagnostics APK."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import NamedTemporaryFile
from zipfile import ZIP_STORED, BadZipFile, ZipFile, ZipInfo


APP_ID = "com.nemesis.bluelinktethering"
ACTIVITY = APP_ID + ".MainActivity"
PACKAGE_ID = "5w.bluelink.tethering"
APK_PATH = "app/diagnostics.apk"
COLLECTOR_PATH = "bin/diagnose.sh"
TOPOLOGY_PATH = "bin/topology.awk"
RELATIONSHIPS_PATH = "bin/relationships.awk"
ROOT = Path(__file__).resolve().parents[1]
PACKAGE_SOURCE = ROOT / "package"
INSTALL_PATH = "bin/install.sh"
BUSYBOX_PATH = "bin/busybox"
SOURCES_PATH = "sources/busybox-1.36.1-r31-src.zip"
RUNTIME_DIR = ROOT / ".runtime"
RUNTIME_LOCK = PACKAGE_SOURCE / "runtime.lock.json"
RUNTIME = json.loads(RUNTIME_LOCK.read_text(encoding="utf-8"))
COLLECTOR_SOURCE = PACKAGE_SOURCE / COLLECTOR_PATH
PACKAGE_PATH = f"packages/{PACKAGE_ID}.zip"
VERSION_PATTERN = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"


def zip_bytes(entries):
    output = io.BytesIO()
    with ZipFile(output, "w") as archive:
        for name, content in entries:
            # Fixed timestamps and stored entries make output reproducible.
            member = ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            member.create_system = 3
            member.external_attr = 0o100644 << 16
            member.compress_type = ZIP_STORED
            archive.writestr(member, content)
    return output.getvalue()


def package_descriptor(version):
    if not re.fullmatch(VERSION_PATTERN, version):
        raise ValueError("APK versionName must be a numeric MAJOR.MINOR.PATCH version")
    return f"""[nemesis]
version=1.1
id={PACKAGE_ID}
name=Bluelink Tethering Diagnostics
type=application
package-version={version}
short-desc=Read-only network diagnostics
postinstall={INSTALL_PATH}

[app.0]
kind=apk
path={APK_PATH}
package={APP_ID}
component={APP_ID}/{ACTIVITY}
""".encode()


USB_DESCRIPTOR = f"[nemesis]\nversion=1.0\ntype=install\npath={PACKAGE_PATH}\n".encode()


def collector_entries():
    return [(name, (PACKAGE_SOURCE / name).read_bytes())
            for name in (COLLECTOR_PATH, TOPOLOGY_PATH, RELATIONSHIPS_PATH, INSTALL_PATH)]


def verify_runtime(binary, sources):
    for name, content, key in ((BUSYBOX_PATH, binary, "binary_sha256"), (SOURCES_PATH, sources, "sources_sha256")):
        if hashlib.sha256(content).hexdigest() != RUNTIME[key]:
            raise ValueError(f"Runtime digest mismatch: {name}")


def build_usb(apk, version):
    descriptor = package_descriptor(version)
    try:
        binary = (RUNTIME_DIR / "busybox").read_bytes()
        sources = (RUNTIME_DIR / Path(SOURCES_PATH).name).read_bytes()
    except FileNotFoundError as e:
        raise ValueError("Run python3 tools/prepare_busybox.py before building the USB archive") from e
    verify_runtime(binary, sources)
    package = zip_bytes([
        ("NEMESIS.data", descriptor),
        (APK_PATH, apk),
        *collector_entries(),
        (BUSYBOX_PATH, binary),
    ])
    return zip_bytes([("NEMESIS.data", USB_DESCRIPTOR), (PACKAGE_PATH, package), (SOURCES_PATH, sources)])


def source_version():
    """Read the single explicit defaultConfig version from the Android build file."""
    source = (ROOT / "android/app/build.gradle").read_text()
    names = re.findall(r"^\s*versionName\s+['\"]([^'\"]+)['\"]\s*$", source, re.M)
    codes = re.findall(r"^\s*versionCode\s+([0-9]+)\s*$", source, re.M)
    if len(names) != 1 or len(codes) != 1 or not re.fullmatch(VERSION_PATTERN, names[0]) or int(codes[0]) < 1:
        raise ValueError("Android build must declare one numeric versionName and positive versionCode")
    return names[0], int(codes[0])


STAMP = "assets/diagnostic-inputs.sha256"


def input_stamp():
    """Match writeDiagnosticStamp, including the same-version stale-APK case."""
    sources = [ROOT / "android" / name for name in ("app/build.gradle", "build.gradle", "gradle.properties")]
    sources.append(RUNTIME_LOCK)
    sources += [item for item in (ROOT / "android/app/src/main").rglob("*")
                if item.suffix in (".java", ".xml") and item.is_file()]
    sources += [item for item in (PACKAGE_SOURCE / "bin").iterdir()
                if item.suffix in (".sh", ".awk") and item.is_file()]
    sums = sorted(f"{path.relative_to(ROOT).as_posix()} {hashlib.sha256(path.read_bytes()).hexdigest()}\n"
                  for path in sources)
    return (hashlib.sha256("".join(sums).encode()).hexdigest() + "\n").encode()


def check_apk_inputs(apk_bytes):
    try:
        with ZipFile(io.BytesIO(apk_bytes)) as apk:
            if (apk.namelist().count(STAMP) != 1 or apk.getinfo(STAMP).file_size != 65
                    or apk.read(STAMP) != input_stamp()):
                raise ValueError("APK input digest differs from this checkout; rebuild the diagnostic APK")
    except BadZipFile as error:
        raise ValueError("Invalid APK ZIP") from error


def checked_metadata(apk, build_tools):
    # Verify the entire declared platform range, then explicitly verify API 19.
    # API 19 only supports APK Signature Scheme v1.
    signer = str(build_tools / "apksigner")
    for options in ([], ["--min-sdk-version", "19", "--max-sdk-version", "19"]):
        subprocess.run([signer, "verify", *options, str(apk)], check=True, timeout=30, stdout=sys.stderr)
    badging = subprocess.run(
        [str(build_tools / "aapt"), "dump", "badging", str(apk)],
        check=True, timeout=30, capture_output=True, text=True,
    ).stdout
    package = re.search(r"^package: name='([^']+)' versionCode='([0-9]+)' versionName='([^']+)'", badging, re.M)
    launcher = re.search(r"^launchable-activity: name='([^']+)'", badging, re.M)
    minimum_sdk = re.search(r"^sdkVersion:'([0-9]+)'", badging, re.M)
    if not package or package[1] != APP_ID or not launcher or launcher[1] != ACTIVITY:
        raise ValueError("APK must contain the Bluelink diagnostics launcher")
    if re.search(r"^application-debuggable\b", badging, re.M):
        raise ValueError("Use the non-debuggable diagnostic variant for USB packages")
    if not minimum_sdk or int(minimum_sdk[1]) > 19:
        raise ValueError("APK must support Android API 19")
    if not re.fullmatch(VERSION_PATTERN, package[3]) or int(package[2]) < 1:
        raise ValueError("APK must have a numeric MAJOR.MINOR.PATCH version and positive versionCode")
    return package[3], int(package[2])


def checked_version(apk, build_tools):
    return checked_metadata(apk, build_tools)[0]


def check_archive(archive_bytes, version, expected_apk=None):
    """Check nested paths, CRCs, descriptors and the actual collector bytes."""
    def check_members(archive, expected_names):
        if archive.namelist() != expected_names:
            raise ValueError("Unexpected or duplicate archive paths")
        if archive.testzip() is not None:
            raise ValueError("Archive CRC check failed")
        for member in archive.infolist():
            if (member.compress_type != ZIP_STORED or member.is_dir()
                    or member.create_system != 3 or member.external_attr >> 16 != 0o100644
                    or member.date_time != (1980, 1, 1, 0, 0, 0)):
                raise ValueError("Unexpected archive member format or metadata")

    try:
        with ZipFile(io.BytesIO(archive_bytes)) as usb:
            check_members(usb, ["NEMESIS.data", PACKAGE_PATH, SOURCES_PATH])
            if usb.read("NEMESIS.data") != USB_DESCRIPTOR:
                raise ValueError("Invalid USB descriptor")
            with ZipFile(io.BytesIO(usb.read(PACKAGE_PATH))) as package:
                entries = collector_entries()
                check_members(package, ["NEMESIS.data", APK_PATH, *(name for name, _ in entries), BUSYBOX_PATH])
                verify_runtime(package.read(BUSYBOX_PATH), usb.read(SOURCES_PATH))
                if package.read("NEMESIS.data") != package_descriptor(version):
                    raise ValueError("Invalid package descriptor")
                if expected_apk is not None and package.read(APK_PATH) != expected_apk:
                    raise ValueError("Embedded APK differs from input")
                for name, content in entries:
                    if not content or package.read(name) != content:
                        raise ValueError(f"Collector content differs: {name}")
    except BadZipFile as error:
        raise ValueError("Invalid ZIP archive or CRC") from error


def checksum_text(path, content):
    return f"{hashlib.sha256(content).hexdigest()}  {path.name}\n"


def atomic_write(path, content):
    with NamedTemporaryFile(dir=path.parent, delete=False) as temporary:
        temporary_path = Path(temporary.name)
        try:
            temporary.write(content)
            temporary.close()
            temporary_path.replace(path)
        finally:
            temporary_path.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", type=Path, required=True)
    parser.add_argument("--build-tools", type=Path, required=True)
    output = parser.add_mutually_exclusive_group(required=True)
    output.add_argument("--output", type=Path)
    output.add_argument("--output-dir", type=Path, help="Name the archive from the verified APK version")
    arguments = parser.parse_args()
    try:
        apk = arguments.apk.resolve(strict=True)
        version, code = checked_metadata(apk, arguments.build_tools.resolve(strict=True))
        if (version, code) != source_version():
            raise ValueError("APK versionName/versionCode differs from Android source; rebuild the APK")
        destination = arguments.output or arguments.output_dir / f"bluelink-diagnostics-{version}-usb.zip"
        checksum = destination.with_name(destination.name + ".sha256")
        if apk in (destination.resolve(), checksum.resolve()):
            raise ValueError("Output must be different from the input APK")
        apk_bytes = apk.read_bytes()
        check_apk_inputs(apk_bytes)
        completed_archive = build_usb(apk_bytes, version)
        check_archive(completed_archive, version, apk_bytes)
        destination.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(destination, completed_archive)
        atomic_write(checksum, checksum_text(destination, completed_archive).encode())
        print(destination.name)
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
