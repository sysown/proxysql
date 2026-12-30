#!/usr/bin/env python3
"""Stage the license texts and source directions for a ProxySQL binary package."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tarfile


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "tools/package-license-manifest.json"


def archive_notices(component):
    archive = ROOT / component["archive"]
    members = component["members"]
    notices = {}
    with tarfile.open(str(archive), "r|*") as source:
        for member in source:
            if member.name in members:
                if not member.isfile() or not member.size:
                    raise ValueError("Invalid license file: {}:{}".format(archive, member.name))
                notices[member.name] = source.extractfile(member).read()
    missing = set(members) - set(notices)
    if missing:
        raise ValueError("Missing license files in {}: {}".format(archive, ", ".join(sorted(missing))))
    return [(component["archive"] + ":" + name, notices[name]) for name in members]


def stage(destination, v40, clickhouse):
    scopes = {"all", "v40" if v40 else "v31"}
    if clickhouse:
        scopes.add("clickhouse")
    if v40 or clickhouse:
        scopes.add("lz4")
    components = json.loads(MANIFEST.read_text(encoding="utf-8"))
    revision = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"]).decode().strip()
    destination.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(str(ROOT / "LICENSE"), str(destination / "LICENSE"))
    with (destination / "THIRD_PARTY_NOTICES").open("wb") as output:
        output.write(b"Third-party software notices for ProxySQL\n\n")
        output.write(("Source revision: {}\n\n".format(revision)).encode())
        for component in components:
            if component["scope"] not in scopes:
                continue
            output.write(("=" * 72 + "\n" + component["name"] + "\n" + "=" * 72 + "\n").encode())
            if "archive" in component:
                notices = archive_notices(component)
            else:
                notices = [(name, (ROOT / name).read_bytes()) for name in component["files"]]
            for name, notice in notices:
                if not notice:
                    raise ValueError("Empty license file: {}".format(name))
                output.write(("\nSource: {}\n\n".format(name)).encode())
                output.write(notice)
                output.write(b"\n")
            output.write(b"\n")
    (destination / "SOURCE").write_text(
        "ProxySQL corresponding source\n\n"
        "Git revision: {}\n"
        "Source archive: https://github.com/sysown/proxysql/archive/{}.tar.gz\n"
        "Repository: https://github.com/sysown/proxysql\n\n"
        "The repository includes vendored dependency source archives, local patches and build recipes.\n"
        "See the Makefile and docker/images/proxysql/ for the build and packaging instructions.\n".format(revision, revision),
        encoding="utf-8",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--v40", choices=("0", "1"), default="0")
    parser.add_argument("--build-target", default="")
    args = parser.parse_args()
    stage(args.destination, args.v40 == "1", "clickhouse" in args.build_target)


if __name__ == "__main__":
    main()
