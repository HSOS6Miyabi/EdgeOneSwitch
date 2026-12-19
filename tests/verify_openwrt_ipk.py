"""Verify the native LuCI release artifact without installing it."""
import io
from pathlib import Path
import sys
import tarfile

from openwrt_luci import MANIFEST, PACKAGE

DEPENDENCIES = {"luci-base", "rpcd-mod-ucode", "ucode-mod-fs", "ucode-mod-uci", "ucode-mod-ubus"}


def contents(archive, name):
    for member in archive:
        if member.name.removeprefix("./") == name and member.isfile():
            return archive.extractfile(member).read()
    raise ValueError(f"Missing IPK member: {name}")


def verify(path):
    with tarfile.open(path, "r:*") as package:
        control_bytes = contents(package, "control.tar.gz")
    with tarfile.open(path, "r:*") as package:
        data_bytes = contents(package, "data.tar.gz")
    with tarfile.open(fileobj=io.BytesIO(control_bytes)) as control:
        raw = contents(control, "control").decode("utf-8")
    metadata = dict(line.split(": ", 1) for line in raw.splitlines()
                    if line and not line[0].isspace() and ": " in line)
    assert metadata["Package"] == "luci-app-originpilot"
    assert metadata["Architecture"] == "all"
    assert DEPENDENCIES <= set(metadata["Depends"].split(", "))
    assert path.name == f"luci-app-originpilot_{metadata['Version']}_all.ipk"
    with tarfile.open(fileobj=io.BytesIO(data_bytes)) as data:
        files = {}
        for entry in data:
            if entry.isdir():
                continue
            name = entry.name.removeprefix("./")
            assert entry.isfile() and name not in files
            assert entry.mode & 0o7777 == 0o644 and entry.uid == 0 and entry.gid == 0
            files[name] = data.extractfile(entry).read()
        assert set(files) == MANIFEST
        for name, contents_ in files.items():
            assert contents_ == (PACKAGE / "files" / name).read_bytes(), f"Stale package member: {name}"
    print(f"Verified {path.name}: four LuCI files, expected dependencies, no service/config payload.")


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
