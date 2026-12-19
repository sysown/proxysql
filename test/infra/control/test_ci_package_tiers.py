"""Only the maintenance branch can package v3.0."""

import os
from pathlib import Path
import subprocess
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[3]
WORKFLOWS = ROOT / ".github" / "workflows"


class PackageTierTests(unittest.TestCase):
    def test_almalinux8_tier_availability(self):
        self.assertEqual(len(list(WORKFLOWS.glob('CI-package-*-almalinux8-v31*.yml'))), 4)
        self.assertEqual(list(WORKFLOWS.glob('CI-package-*-almalinux8-genai*.yml')), [])

    def test_release_inventory_under_ci(self):
        # The dry-run inventory must not include the clean-install command's
        # second reference to the runtime filename or its trailing quote.
        environment = dict(os.environ, GITHUB_ACTIONS="true", PROXYSQL40="1")
        result = subprocess.run(
            ["make", "-s", "amd64-release-assets", "arm64-release-assets"],
            cwd=ROOT, env=environment, check=True, text=True, capture_output=True,
        )
        names = result.stdout.splitlines()
        native_count = len(list(WORKFLOWS.glob("CI-package-*-genai*.yml")))
        tarball_count = len(list(WORKFLOWS.glob("CI-package-*-tarball.yml")))
        self.assertEqual(len(names), 2 * native_count + 4 * tarball_count)
        self.assertEqual(len(names), len(set(names)))
        self.assertFalse(any('"' in name or "almalinux8" in name for name in names))

    def test_release_profiles(self):
        for pattern in ("CI-package-*-*.yml", "CI-build-macos-*.yml"):
            for path in sorted(WORKFLOWS.glob(pattern)):
                with self.subTest(workflow=path.name):
                    jobs = yaml.safe_load(path.read_text())["jobs"]
                    build = jobs["build"]
                    if "-tarball" in path.stem:
                        self.assertEqual(
                            build["strategy"]["matrix"]["tier"],
                            """${{ fromJSON(github.ref == 'refs/heads/v3.0' && '["v3.0","v3.1","v4.0"]' || '["v3.1","v4.0"]') }}""",
                        )
                        self.assertEqual(build["env"]["PROXYSQL31"], "${{ matrix.tier == 'v3.0' && '0' || '1' }}")
                        self.assertEqual(build["env"]["PROXYSQL40"], "${{ matrix.tier == 'v4.0' && '1' || '' }}")
                    elif "-genai" not in path.stem and "-v31" not in path.stem:
                        self.assertEqual(jobs["init_release"].get("if"), "github.ref == 'refs/heads/v3.0'")
                        self.assertEqual(build["needs"], "init_release")
                        if "macos" not in path.stem:
                            step = next(s for s in build["steps"] if s.get("name") == "Build package")
                            self.assertIn("PROXYSQL31=0 PROXYSQL40= make ", step["run"])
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
