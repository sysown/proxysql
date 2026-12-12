"""Keep maintenance package jobs off the v3.1 release line."""

from pathlib import Path
import unittest

import yaml


WORKFLOWS = Path(__file__).resolve().parents[3] / ".github" / "workflows"


class PackageTierTests(unittest.TestCase):
    def test_release_profiles(self):
        for pattern in ("CI-package-*-*.yml", "CI-build-macos-*.yml"):
            for path in sorted(WORKFLOWS.glob(pattern)):
                with self.subTest(workflow=path.name):
                    jobs = yaml.safe_load(path.read_text())["jobs"]
                    build = jobs["build"]
                    if "-tarball" in path.stem:
                        profiles = build["strategy"]["matrix"]["include"]
                        self.assertCountEqual(
                            [(p["tier"], p["flags"]) for p in profiles],
                            [("v3.1", "PROXYSQL31=1"), ("v4.0", "PROXYSQL40=1")],
                        )
                    elif "-genai" not in path.stem and "-v31" not in path.stem:
                        self.assertEqual(jobs["init_release"].get("if"), "github.ref == 'refs/heads/v3.0'")
                        self.assertEqual(build["needs"], "init_release")
                    else:
                        self.assertNotIn("if", jobs["init_release"])
                        if "macos" in path.stem:
                            self.assertEqual(build["env"]["PROXYSQL31"], "1")
                        else:
                            step = next(s for s in build["steps"] if s.get("name") == "Build package")
                            flag = "PROXYSQL40=1" if "-genai" in path.stem else "PROXYSQL31=1"
                            self.assertIn(flag + " make ", step["run"])


if __name__ == "__main__":
    unittest.main()
