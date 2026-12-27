"""Prepare a pinned standalone ARM tool and corresponding source on the build host."""

import argparse
import gzip
import hashlib
import io
from pathlib import Path
import subprocess
import tarfile

if __package__:
    from . import build_nemesis_usb as usb
else:
    import build_nemesis_usb as usb


def fetch(item, cache, offline):
    path = cache / item["name"]
    if path.is_file():
        data = path.read_bytes()
    elif offline:
        raise ValueError(f"Missing offline input: {path.name}")
    else:
        data = subprocess.check_output(
            ["curl", "--proto", "=https", "-fsSL", "--retry", "2", "--max-time", "120",
             "--max-filesize", "25165824", item["url"]], timeout=400)
    if hashlib.sha256(data).hexdigest() != item["sha256"]:
        raise ValueError(f"Input digest mismatch: {path.name}")
    if not path.exists():
        usb.atomic_write(path, data)
    return data


def read_member(archive, name):
    member = archive.getmember(name)
    if not member.isfile():
        raise ValueError(f"Unexpected member: {name}")
    return archive.extractfile(member).read()


def assemble(cache, offline):
    lock = usb.RUNTIME
    # Alpine APK v2 consists of concatenated gzip streams with tar records.
    # Read only the selected file, never extract paths to the host filesystem.
    data = gzip.decompress(fetch(lock["package"], cache, offline))
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:", ignore_zeros=True) as apk:
        binary = read_member(apk, "bin/busybox.static")
        info = read_member(apk, ".PKGINFO")
    entries = {"Alpine-PKGINFO.txt": info, "README.md": (usb.PACKAGE_SOURCE / "NOTICE.md").read_bytes()}
    folders = []
    for item in lock["sources"]:
        name = item["name"]
        project = name.split("-")[0]
        root = name.split(".tar.")[0]
        folders.append("main/" + project + "/")
        entries[name] = fetch(item, cache, offline)
        with tarfile.open(fileobj=io.BytesIO(entries[name]), mode="r:*") as source:
            entries["licenses/" + project + ".txt"] = read_member(source, root + "/" + item["license"])
    tree = fetch(lock["aports"], cache, offline)
    prefix = lock["aports"]["name"].split(".tar.")[0] + "/"
    with tarfile.open(fileobj=io.BytesIO(tree), mode="r|gz") as archive:
        for member in archive:
            if not member.name.startswith(prefix) or member.isdir():
                continue
            name = member.name[len(prefix):]
            if not name.startswith(tuple(folders)):
                continue
            if not member.isfile() or ".." in name or name in entries:
                raise ValueError(f"Unexpected Alpine build input: {name}")
            entries[name] = archive.extractfile(member).read()
    for item in lock["sources"]:
        name = item["name"]
        recipe = entries["main/" + name.split("-")[0] + "/APKBUILD"]
        digest = hashlib.sha512(entries[name]).hexdigest()
        if f"{digest}  {name}".encode() not in recipe:
            raise ValueError(f"Source differs from Alpine recipe: {name}")
    return binary, usb.zip_bytes(sorted(entries.items()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=usb.RUNTIME_DIR / "downloads")
    parser.add_argument("--offline", action="store_true", help="Require cached, verified downloads")
    args = parser.parse_args()
    try:
        args.cache.mkdir(parents=True, exist_ok=True)
        binary, sources = assemble(args.cache, args.offline)
        usb.verify_runtime(binary, sources)
        usb.RUNTIME_DIR.mkdir(exist_ok=True)
        usb.atomic_write(usb.RUNTIME_DIR / "busybox", binary)
        usb.atomic_write(usb.RUNTIME_DIR / Path(usb.SOURCES_PATH).name, sources)
        print("Verified ARMv7 BusyBox and corresponding sources")
    except (OSError, subprocess.SubprocessError, tarfile.TarError, ValueError, KeyError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
