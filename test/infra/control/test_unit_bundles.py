#!/usr/bin/env python3
"""Exercise the unit bundle Make rules without building ProxySQL."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


UNIT = Path(__file__).resolve().parents[2] / 'tap/tests/unit'


@unittest.skipUnless(shutil.which('make') and shutil.which('c++'), 'needs make and c++')
class UnitBundleTest(unittest.TestCase):
    def test_bundle_runs_each_case_and_reports_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / 'Makefile').write_text(f"""
ODIR := obj
OPT := -std=c++17 $(CASE_FLAGS)
CASES ?= first-t other-t
include {UNIT}/unit_bundle.mk
$(eval $(call unit_bundle,sample-t,$(CASES),,))
""")
            (path / 'first-t.cpp').write_text('''
int main() {
#ifdef FAIL_FIRST
    return 9;
#else
    return 0;
#endif
}
''')
            (path / 'other-t.cpp').write_text('''
#include <cstring>
int main(int argc, char** argv) {
    return argc == 2 && std::strcmp(argv[1], "check") == 0 ? 7 : 8;
}
''')
            subprocess.run(['make', '-j2', 'sample-t'], cwd=path, check=True,
                           capture_output=True, text=True)
            self.assertFalse((path / 'first-t').exists())
            self.assertFalse((path / 'other-t').exists())
            suite = subprocess.run(['./sample-t'], cwd=path, capture_output=True, text=True)
            self.assertEqual(suite.returncode, 1)
            self.assertIn('1..2', suite.stdout)
            self.assertIn('ok 1 - first-t', suite.stdout)
            self.assertIn('not ok 2 - other-t', suite.stdout)
            case = subprocess.run(['./sample-t', '--case', 'other-t', 'check'], cwd=path)
            self.assertEqual(case.returncode, 7)
            unknown = subprocess.run(['./sample-t', '--case', 'missing-t'], cwd=path,
                                     capture_output=True, text=True)
            self.assertEqual(unknown.returncode, 2)

            # A tier change alters the member list and a build profile change
            # alters the flags even if all the source timestamps are unchanged.
            subprocess.run(['make', 'sample-t', 'CASES=first-t', 'CASE_FLAGS=-DFAIL_FIRST'],
                           cwd=path, check=True, capture_output=True, text=True)
            suite = subprocess.run(['./sample-t'], cwd=path, capture_output=True, text=True)
            self.assertEqual(suite.returncode, 1)
            self.assertIn('1..1', suite.stdout)
            self.assertIn('not ok 1 - first-t', suite.stdout)
            self.assertNotIn('other-t', suite.stdout)


if __name__ == '__main__':
    unittest.main()
