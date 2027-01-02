#!/usr/bin/env python3
from datetime import datetime, timezone
from fnmatch import fnmatchcase
import importlib.util
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("package_licenses", ROOT / "tools/stage-package-licenses.py")
licenses = importlib.util.module_from_spec(spec)
spec.loader.exec_module(licenses)


class PackageLicenseTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name)
        self.destination = self.repo / "package"
        self.copyright = self.destination / "copyright"
        (self.repo / "LICENSE").write_bytes(b"Project license\n")
        (self.repo / "BASE").write_bytes(b"Base notice\n")
        (self.repo / "EXTRA").write_bytes(b"Additional archive notice\n")
        with tarfile.open(str(self.repo / "dependency.tar.gz"), "w:gz") as archive:
            archive.add(str(self.repo / "BASE"), arcname="dependency/LICENSE")
        self.components = [{
            "name": "BASE", "scope": "all", "archive": "dependency.tar.gz",
            "members": ["dependency/LICENSE"], "files": ["EXTRA"],
            "copyright": "Base authors", "license": "MIT"
        }]
        for name, scope, notice in [
            ("V31", "v31", "Connector 3.3 notice"),
            ("V40", "v40", "Connector 3.4 notice"),
            ("CLICKHOUSE", "clickhouse", "ClickHouse notice"),
            ("LZ4", "lz4", "LZ4 notice"),
        ]:
            (self.repo / name).write_text(notice + "\n")
            self.components.append({
                "name": name, "scope": scope, "files": [name],
                "source_paths": ["source/" + name], "copyright": name + " authors",
                "license": "BSD-2-Clause"
            })
        self.manifest = self.repo / "manifest.json"
        self.write_manifest()
        template = self.repo / "copyright-template"
        template.write_text("Files: src/*\nCopyright: 2013-PKG_YEAR Project authors\nLicense: GPL-3\n")
        for attribute, value in [
            ("ROOT", self.repo), ("MANIFEST", self.manifest), ("COPYRIGHT_TEMPLATE", template)
        ]:
            self.enter_patch(patch.object(licenses, attribute, value))
        self.enter_patch(patch.object(licenses.subprocess, "check_output", return_value=b"1234567890\n"))

    def enter_patch(self, patcher):
        patcher.start()
        self.addCleanup(patcher.stop)

    def write_manifest(self):
        self.manifest.write_text(json.dumps(self.components))

    def test_tier_selection_and_notice_contents(self):
        for v40, clickhouse in [(False, False), (True, False), (False, True), (True, True)]:
            with self.subTest(v40=v40, clickhouse=clickhouse):
                licenses.stage(self.destination, v40, clickhouse, include_debian_copyright=True)
                notices = (self.destination / "THIRD_PARTY_NOTICES").read_bytes()
                copyright = self.copyright.read_text()
                self.assertIn("2013-{} Project authors".format(datetime.now(timezone.utc).year), copyright)
                self.assertNotIn("PKG_YEAR", copyright)
                self.assertIn(b"Base notice", notices)
                self.assertIn(b"Additional archive notice", notices)
                self.assertIn(b"dependency.tar.gz:dependency/LICENSE", notices)
                self.assertIn("Files: dependency.tar.gz\nCopyright: Base authors\nLicense: MIT", copyright)
                self.assertEqual(b"Connector 3.4 notice" in notices, v40)
                self.assertEqual(b"Connector 3.3 notice" in notices, not v40)
                self.assertEqual(b"ClickHouse notice" in notices, clickhouse)
                self.assertEqual(b"LZ4 notice" in notices, v40 or clickhouse)
                self.assertEqual("Files: source/V40\n" in copyright, v40)
                self.assertEqual("Files: source/V31\n" in copyright, not v40)
                self.assertEqual("Files: source/CLICKHOUSE\n" in copyright, clickhouse)
                self.assertEqual("Files: source/LZ4\n" in copyright, v40 or clickhouse)
                self.assertEqual((self.destination / "LICENSE").read_bytes(), b"Project license\n")
                self.assertIn("archive/1234567890.tar.gz", (self.destination / "SOURCE").read_text())

    def test_libscram_source_copyright(self):
        manifest = json.loads((ROOT / "tools/package-license-manifest.json").read_text())
        component = next(item for item in manifest if item["name"] == "libscram")
        template = ROOT / "docker/images/proxysql/deb-compliant/ctl/copyright"
        with patch.object(licenses, "COPYRIGHT_TEMPLATE", template):
            copyright = licenses.debian_copyright([component])

        # DEP-5 uses the last matching Files paragraph. Preserve attribution
        # for the PgBouncer-derived code and cover the project-specific files.
        paragraphs = [paragraph.splitlines() for paragraph in copyright.split("\n\n")
                      if paragraph.startswith("Files: ")]
        for source in sorted((ROOT / "deps/libscram/src").glob("*.c")) + \
                sorted((ROOT / "deps/libscram/include").glob("*.h")):
            path = source.relative_to(ROOT).as_posix()
            with self.subTest(path=path):
                matches = [paragraph for paragraph in paragraphs
                           if any(fnmatchcase(path, pattern) for pattern in paragraph[0].split()[1:])]
                self.assertTrue(matches)
                expected = "ISC" if source.name in ("scram.c", "scram.h") else "GPL-3"
                self.assertIn("License: " + expected, matches[-1])

    def test_clickhouse_cli_default_and_opt_out(self):
        for flags, enabled in [([], True), (["--clickhouse", "0"], False)]:
            with self.subTest(flags=flags), patch("sys.argv", ["stage", str(self.destination)] + flags):
                licenses.main()
                notices = (self.destination / "THIRD_PARTY_NOTICES").read_bytes()
                self.assertEqual(b"ClickHouse notice" in notices, enabled)
                self.assertEqual(b"LZ4 notice" in notices, enabled)

    def test_missing_archive_notice_fails(self):
        self.components[0]["members"].append("dependency/NOTICE")
        self.write_manifest()
        with self.assertRaisesRegex(ValueError, "dependency/NOTICE"):
            licenses.stage(self.destination, False, False)

    def test_unknown_scope_fails(self):
        self.components[-1]["scope"] = "lz-4"
        self.write_manifest()
        with self.assertRaisesRegex(ValueError, "Unsupported license manifest scope 'lz-4'"):
            licenses.stage(self.destination, False, False)


if __name__ == "__main__":
    unittest.main()
