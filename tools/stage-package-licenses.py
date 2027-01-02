#!/usr/bin/env python3
"""Stage the license texts and source directions for a ProxySQL binary package."""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import shutil
import subprocess
import tarfile


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "tools/package-license-manifest.json"
COPYRIGHT_TEMPLATE = ROOT / "docker/images/proxysql/deb-compliant/ctl/copyright"
SUPPORTED_SCOPES = {"all", "v31", "v40", "clickhouse", "lz4"}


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


def debian_copyright(components):
    # DEP-5 Files patterns describe the original sources of the combined
    # executable and plugins; the upstream texts remain in the notice bundle.
    year = str(datetime.now(timezone.utc).year)
    template = COPYRIGHT_TEMPLATE.read_text(encoding="utf-8").replace("PKG_YEAR", year)
    paragraphs = [template.rstrip()]
    for component in components:
        paths = component.get("source_paths") or ([component["archive"]] if "archive" in component else [])
        if not paths or not component.get("copyright") or not component.get("license"):
            raise ValueError("Missing copyright metadata: {}".format(component["name"]))
        paragraphs.append(
            "Files: {}\nCopyright: {}\nLicense: {}\n"
            " Applicable license texts, copyright notices and attributions for {}\n"
            " are in /usr/share/licenses/proxysql/THIRD_PARTY_NOTICES.".format(
                " ".join(paths), component["copyright"], component["license"], component["name"]
            )
        )
    return "\n\n".join(paragraphs) + "\n"


def selected_components(v40, clickhouse):
    scopes = {"all", "v40" if v40 else "v31"}
    if clickhouse:
        scopes.add("clickhouse")
    if v40 or clickhouse:
        scopes.add("lz4")
    components = json.loads(MANIFEST.read_text(encoding="utf-8"))
    for component in components:
        if component.get("scope") not in SUPPORTED_SCOPES:
            raise ValueError("Unsupported license manifest scope {!r} for {}".format(
                component.get("scope"), component["name"]
            ))
    return [component for component in components if component["scope"] in scopes]


def component_notices(component):
    notices = archive_notices(component) if "archive" in component else []
    notices.extend((name, (ROOT / name).read_bytes()) for name in component.get("files", []))
    if not notices:
        raise ValueError("No license files for {}".format(component["name"]))
    for name, notice in notices:
        if not notice:
            raise ValueError("Empty license file: {}".format(name))
    return notices


def stage(destination, v40, clickhouse, include_debian_copyright=False):
    components = selected_components(v40, clickhouse)
    revision = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"]).decode().strip()
    destination.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(str(ROOT / "LICENSE"), str(destination / "LICENSE"))
    with (destination / "THIRD_PARTY_NOTICES").open("wb") as output:
        output.write(b"Third-party software notices for ProxySQL\n\n")
        output.write(("Source revision: {}\n\n".format(revision)).encode())
        for component in components:
            output.write(("=" * 72 + "\n" + component["name"] + "\n" + "=" * 72 + "\n").encode())
            for name, notice in component_notices(component):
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
    if include_debian_copyright:
        (destination / "copyright").write_text(debian_copyright(components), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--v40", choices=("0", "1"), default="0")
    parser.add_argument("--clickhouse", choices=("0", "1"), default="1")
    parser.add_argument("--debian-copyright", action="store_true")
    args = parser.parse_args()
    stage(args.destination, args.v40 == "1", args.clickhouse == "1", args.debian_copyright)


if __name__ == "__main__":
    main()
