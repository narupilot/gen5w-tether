"""Verify a NEMESIS USB archive and its SHA-256 companion against this checkout."""

import argparse
import io
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZipFile

if __package__:
    from . import build_nemesis_usb as usb
else:
    import build_nemesis_usb as usb


def verify_archive(archive, build_tools):
    content = archive.read_bytes()
    checksum = archive.with_name(archive.name + ".sha256").read_text()
    if checksum != usb.checksum_text(archive, content):
        raise ValueError("SHA-256 companion does not match the archive basename and digest")
    version, code = usb.source_version()
    usb.check_archive(content, version)
    with ZipFile(io.BytesIO(content)) as outer:
        with ZipFile(io.BytesIO(outer.read(usb.PACKAGE_PATH))) as package:
            apk = package.read(usb.APK_PATH)
    usb.check_apk_inputs(apk)
    with TemporaryDirectory() as directory:
        path = Path(directory) / "diagnostics.apk"
        path.write_bytes(apk)
        if usb.checked_metadata(path, build_tools) != (version, code):
            raise ValueError("Embedded APK versionName/versionCode differs from Android source")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--build-tools", type=Path, required=True)
    args = parser.parse_args()
    try:
        verify_archive(args.archive, args.build_tools.resolve(strict=True))
    except (OSError, subprocess.SubprocessError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print(f"Verified {args.archive.name}")


if __name__ == "__main__":
    main()
