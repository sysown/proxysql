#!/usr/bin/env python3
"""Check that 3.0 packages explicitly disable the newer build tiers."""

from pathlib import Path
import unittest

import yaml


WORKFLOWS = Path(__file__).resolve().parents[3] / ".github" / "workflows"


class PackageTierTests(unittest.TestCase):
    def test_linux_package_profiles(self):
        for path in sorted(WORKFLOWS.glob("CI-package-*-*.yml")):
            with self.subTest(workflow=path.name):
                job = yaml.safe_load(path.read_text())["jobs"]["build"]
                if "-tarball" in path.stem:
                    profiles = job["strategy"]["matrix"]["include"]
                    flags = next(profile["flags"] for profile in profiles if profile["tier"] == "v3.0")
                    self.assertEqual(flags.split(), ["PROXYSQL31=0", "PROXYSQL40="])
                elif "-genai" not in path.stem and "-v31" not in path.stem:
                    step = next(step for step in job["steps"] if step.get("name") == "Build package")
                    self.assertIn("PROXYSQL31=0 PROXYSQL40= make ", step["run"])


if __name__ == "__main__":
    unittest.main()
