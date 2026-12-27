import configparser
import io
import hashlib
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile
from tools.verify_nemesis_usb import verify_archive

from tools.build_nemesis_usb import (
    ACTIVITY, APK_PATH, APP_ID, COLLECTOR_PATH, COLLECTOR_SOURCE, PACKAGE_ID,
    INSTALL_PATH, BUSYBOX_PATH, SOURCES_PATH,
    PACKAGE_PATH, PACKAGE_SOURCE, RELATIONSHIPS_PATH, TOPOLOGY_PATH, build_usb, checked_version,
    check_archive, checksum_text, checked_metadata, source_version,
)


def read_descriptor(archive):
    descriptor = configparser.ConfigParser()
    descriptor.read_string(archive.read("NEMESIS.data").decode())
    return descriptor


class NemesisUsbTest(unittest.TestCase):
    def setUp(self):
        # Unit tests must run without the build host's runtime cache or network.
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.runtime = Path(directory.name)
        binary = b"synthetic-static-tool"
        sources = b"synthetic-corresponding-sources"
        (self.runtime / "busybox").write_bytes(binary)
        (self.runtime / Path(SOURCES_PATH).name).write_bytes(sources)
        runtime = patch.multiple("tools.build_nemesis_usb", RUNTIME_DIR=self.runtime, RUNTIME={
            "binary_sha256": hashlib.sha256(binary).hexdigest(),
            "sources_sha256": hashlib.sha256(sources).hexdigest(),
        })
        runtime.start()
        self.addCleanup(runtime.stop)

    def test_missing_or_changed_runtime_never_packages(self):
        for filename in ("busybox", Path(SOURCES_PATH).name):
            path = self.runtime / filename
            original = path.read_bytes()
            path.write_bytes(b"substitute")
            with self.assertRaisesRegex(ValueError, "Runtime digest mismatch"):
                build_usb(b"apk", "0.3.1")
            path.unlink()
            with self.assertRaisesRegex(ValueError, "prepare_busybox"):
                build_usb(b"apk", "0.3.1")
            path.write_bytes(original)

    def test_unauthorized_change_to_tool_or_sources_fails_in_archive(self):
        from tools.build_nemesis_usb import zip_bytes
        archive = build_usb(b"apk", "0.3.1")
        with ZipFile(io.BytesIO(archive)) as usb:
            with ZipFile(io.BytesIO(usb.read(PACKAGE_PATH))) as package:
                for target in (BUSYBOX_PATH, SOURCES_PATH):
                    inner = zip_bytes([(name, b"changed" if name == target else package.read(name))
                                       for name in package.namelist()])
                    rewritten = zip_bytes([(name, inner if name == PACKAGE_PATH else
                                            b"changed" if name == target else usb.read(name))
                                           for name in usb.namelist()])
                    with self.assertRaisesRegex(ValueError, "Runtime digest mismatch"):
                        check_archive(rewritten, "0.3.1")

    def test_archive_layout_and_descriptor(self):
        apk = b"test fixture"
        result = build_usb(apk, "0.1.0")
        self.assertEqual(result, build_usb(apk, "0.1.0"))
        with ZipFile(io.BytesIO(result)) as usb:
            usb_descriptor = read_descriptor(usb)
            self.assertEqual(usb.namelist(), ["NEMESIS.data", PACKAGE_PATH, SOURCES_PATH])
            self.assertEqual(usb_descriptor["nemesis"]["type"], "install")
            self.assertEqual(usb_descriptor["nemesis"]["path"], PACKAGE_PATH)

            with ZipFile(io.BytesIO(usb.read(PACKAGE_PATH))) as package:
                self.assertEqual(package.namelist(), ["NEMESIS.data", APK_PATH, COLLECTOR_PATH, TOPOLOGY_PATH, RELATIONSHIPS_PATH, INSTALL_PATH, BUSYBOX_PATH])
                self.assertEqual(package.read(APK_PATH), apk)
                self.assertEqual(package.read(COLLECTOR_PATH), COLLECTOR_SOURCE.read_bytes())
                self.assertEqual(package.read(TOPOLOGY_PATH), (PACKAGE_SOURCE / TOPOLOGY_PATH).read_bytes())
                self.assertEqual(package.read(RELATIONSHIPS_PATH), (PACKAGE_SOURCE / RELATIONSHIPS_PATH).read_bytes())
                descriptor = read_descriptor(package)
                self.assertEqual(descriptor.sections(), ["nemesis", "app.0"])
                self.assertEqual(descriptor["nemesis"]["id"], PACKAGE_ID)
                self.assertEqual(descriptor["nemesis"]["postinstall"], INSTALL_PATH)
                self.assertEqual(package.read(INSTALL_PATH), (PACKAGE_SOURCE / INSTALL_PATH).read_bytes())
                self.assertEqual(descriptor["nemesis"]["package-version"], "0.1.0")
                self.assertEqual(descriptor["app.0"]["kind"], "apk")
                self.assertEqual(descriptor["app.0"]["path"], APK_PATH)
                self.assertEqual(descriptor["app.0"]["package"], APP_ID)
                self.assertEqual(descriptor["app.0"]["component"], f"{APP_ID}/{ACTIVITY}")

    def test_rejects_descriptor_injection_in_version(self):
        with self.assertRaises(ValueError):
            build_usb(b"test fixture", "0.1.0\n[service.0]")

    def test_metadata_must_match_app_and_platform(self):
        apk = Path("/example/console.apk")
        tools = Path("/example/build-tools")
        for api, activity, error in (
            (19, ACTIVITY, None),
            (21, ACTIVITY, "must support Android API 19"),
            (19, "example.Other", "must contain the Bluelink diagnostics launcher"),
        ):
            with self.subTest(api=api, activity=activity):
                badging = (
                    f"package: name='{APP_ID}' versionCode='1' versionName='0.1.0'\n"
                    f"sdkVersion:'{api}'\n"
                    f"launchable-activity: name='{activity}'\n"
                )
                results = [
                    subprocess.CompletedProcess([], 0),
                    subprocess.CompletedProcess([], 0),
                    subprocess.CompletedProcess([], 0, stdout=badging),
                ]
                with patch("tools.build_nemesis_usb.subprocess.run", side_effect=results) as run:
                    if error:
                        with self.assertRaisesRegex(ValueError, error):
                            checked_version(apk, tools)
                    else:
                        self.assertEqual(checked_version(apk, tools), "0.1.0")
                    self.assertEqual(run.call_args_list[0].args[0], [
                        str(tools / "apksigner"), "verify", str(apk),
                    ])
                    self.assertEqual(run.call_args_list[1].args[0], [
                        str(tools / "apksigner"), "verify", "--min-sdk-version", "19",
                        "--max-sdk-version", "19", str(apk),
                    ])

    def test_strict_versions(self):
        for version in ("01.2.3", "0.03.1", "1.2", "1.2.3-rc1", "1.2.3+4"):
            with self.subTest(version=version), self.assertRaises(ValueError):
                build_usb(b"apk", version)
        version, code = source_version()
        self.assertGreater(code, 0)
        check_archive(build_usb(b"apk", version), version, b"apk")

    def test_archive_rejects_changed_content_and_crc(self):
        archive = build_usb(b"unique-apk-payload", "0.1.0")
        with self.assertRaisesRegex(ValueError, "Embedded APK"):
            check_archive(archive, "0.1.0", b"different")
        with self.assertRaisesRegex(ValueError, "descriptor"):
            check_archive(archive, "0.1.1")
        damaged = archive.replace(b"unique-apk-payload", b"broken-apk-payload", 1)
        with self.assertRaisesRegex(ValueError, "CRC|ZIP"):
            check_archive(damaged, "0.1.0")

    def test_archive_rejects_unexpected_paths_and_member_metadata(self):
        archive = build_usb(b"apk", "0.1.0")
        with ZipFile(io.BytesIO(archive)) as original:
            entries = [(name, original.read(name)) for name in original.namelist()]
        from tools.build_nemesis_usb import zip_bytes
        with self.assertRaisesRegex(ValueError, "archive paths"):
            check_archive(zip_bytes(entries + [("../escape", b"bad")]), "0.1.0")
        changed = io.BytesIO()
        with ZipFile(io.BytesIO(archive)) as original, ZipFile(changed, "w") as rewritten:
            for member in original.infolist():
                content = original.read(member)
                if member.filename == "NEMESIS.data":
                    member.external_attr = 0o120777 << 16
                rewritten.writestr(member, content)
        with self.assertRaisesRegex(ValueError, "metadata"):
            check_archive(changed.getvalue(), "0.1.0")

    def test_collector_contents_are_verified(self):
        archive = build_usb(b"apk", "0.1.0")
        from tools.build_nemesis_usb import zip_bytes
        with ZipFile(io.BytesIO(archive)) as outer:
            with ZipFile(io.BytesIO(outer.read(PACKAGE_PATH))) as package:
                entries = [(name, b"changed" if name == COLLECTOR_PATH else package.read(name))
                           for name in package.namelist()]
            rewritten = zip_bytes([(name, zip_bytes(entries) if name == PACKAGE_PATH else outer.read(name))
                                   for name in outer.namelist()])
        with self.assertRaisesRegex(ValueError, "Collector content differs"):
            check_archive(rewritten, "0.1.0")

    def test_same_version_apk_with_missing_or_stale_sources_is_rejected(self):
        from tools.build_nemesis_usb import STAMP, check_apk_inputs, input_stamp, zip_bytes
        check_apk_inputs(zip_bytes([(STAMP, input_stamp())]))
        for stale in (zip_bytes([]), zip_bytes([(STAMP, b"0" * 64 + b"\n")])):
            with self.subTest(stale=stale), self.assertRaisesRegex(ValueError, "input digest"):
                check_apk_inputs(stale)

    def test_verifier_checks_checksum_and_embedded_apk(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "test.zip"
            version, code = source_version()
            from tools.build_nemesis_usb import STAMP, input_stamp, zip_bytes
            content = build_usb(zip_bytes([(STAMP, input_stamp())]), version)
            path.write_bytes(content)
            companion = path.with_name(path.name + ".sha256")
            companion.write_text(checksum_text(path, content))
            with patch("tools.build_nemesis_usb.checked_metadata", return_value=(version, code)) as metadata:
                verify_archive(path, Path("/tools"))
                self.assertEqual(metadata.call_count, 1)
            with patch("tools.build_nemesis_usb.checked_metadata", return_value=(version, code + 1)):
                with self.assertRaisesRegex(ValueError, "versionName/versionCode"):
                    verify_archive(path, Path("/tools"))
            companion.write_text(checksum_text(Path("other.zip"), content))
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                verify_archive(path, Path("/tools"))

    def test_build_rejects_stale_apk_version_and_code(self):
        from tools.build_nemesis_usb import main
        with TemporaryDirectory() as directory:
            apk = Path(directory) / "input.apk"
            apk.write_bytes(b"apk")
            output = Path(directory) / "out.zip"
            version, code = source_version()
            for metadata in (("0.0.0", code), (version, code + 1)):
                with self.subTest(metadata=metadata), \
                     patch("sys.argv", ["build", "--apk", str(apk), "--build-tools", directory, "--output", str(output)]), \
                     patch("tools.build_nemesis_usb.checked_metadata", return_value=metadata), \
                     patch("sys.stderr", new_callable=io.StringIO), self.assertRaises(SystemExit):
                    main()
                self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
