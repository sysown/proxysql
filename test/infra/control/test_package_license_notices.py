#!/usr/bin/env python3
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
    def test_tier_selection_and_notice_contents(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "LICENSE").write_bytes(b"Project license\n")
            (repo / "BASE").write_bytes(b"Base notice\n")
            (repo / "V31").write_bytes(b"Connector 3.3 notice\n")
            (repo / "V40").write_bytes(b"Connector 3.4 notice\n")
            (repo / "CLICKHOUSE").write_bytes(b"ClickHouse notice\n")
            (repo / "LZ4").write_bytes(b"LZ4 notice\n")
            manifest = repo / "manifest.json"
            manifest.write_text(json.dumps([
                {"name": name, "scope": scope, "files": [name]}
                for name, scope in [("BASE", "all"), ("V31", "v31"), ("V40", "v40"),
                                    ("CLICKHOUSE", "clickhouse"), ("LZ4", "lz4")]
            ]))
            with patch.object(licenses, "ROOT", repo), patch.object(licenses, "MANIFEST", manifest), \
                    patch.object(licenses.subprocess, "check_output", return_value=b"1234567890\n"):
                for v40, clickhouse in [(False, False), (True, False), (False, True)]:
                    destination = repo / "package"
                    licenses.stage(destination, v40, clickhouse)
                    notices = (destination / "THIRD_PARTY_NOTICES").read_bytes()
                    self.assertIn(b"Base notice", notices)
                    self.assertEqual(b"Connector 3.4 notice" in notices, v40)
                    self.assertEqual(b"Connector 3.3 notice" in notices, not v40)
                    self.assertEqual(b"ClickHouse notice" in notices, clickhouse)
                    self.assertEqual(b"LZ4 notice" in notices, v40 or clickhouse)
                    self.assertEqual((destination / "LICENSE").read_bytes(), b"Project license\n")
                    self.assertIn("archive/1234567890.tar.gz", (destination / "SOURCE").read_text())

    def test_missing_archive_notice_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            notice = repo / "LICENSE"
            notice.write_bytes(b"Original license\n")
            with tarfile.open(str(repo / "dependency.tar.gz"), "w:gz") as archive:
                archive.add(str(notice), arcname="dependency/LICENSE")
            component = {"archive": "dependency.tar.gz", "members": ["dependency/LICENSE"]}
            with patch.object(licenses, "ROOT", repo):
                self.assertEqual(licenses.archive_notices(component),
                                 [("dependency.tar.gz:dependency/LICENSE", b"Original license\n")])
                component["members"].append("dependency/NOTICE")
                with self.assertRaisesRegex(ValueError, "dependency/NOTICE"):
                    licenses.archive_notices(component)


if __name__ == "__main__":
    unittest.main()
