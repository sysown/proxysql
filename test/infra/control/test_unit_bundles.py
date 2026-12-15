#!/usr/bin/env python3
"""Exercise the unit bundle Make rules without building ProxySQL."""

import os
from pathlib import Path
import re
import shutil
import signal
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
CXX := c++
ODIR := obj
OPT := -std=c++17 $(CASE_FLAGS) $(COVERAGE_FLAGS)
CASES ?= first-t other-t signal-t
include {UNIT}/unit_bundle.mk
$(eval $(call unit_bundle,sample-t,$(CASES),,,$(CASE_LOCAL_FLAGS)))
""")
            (path / 'first-t.cpp').write_text('''
#include <cstdio>
#include <unistd.h>
int main() {
    std::printf("pid=%ld", static_cast<long>(getpid()));
#ifdef FAIL_FIRST
    return 9;
#else
    return 0;
#endif
}
''')
            (path / 'other-t.cpp').write_text('''
#include <cstdio>
#include <cstring>
#include <unistd.h>
int main(int argc, char** argv) {
    std::printf("pid=%ld\\n", static_cast<long>(getpid()));
    return argc == 2 && std::strcmp(argv[1], "check") == 0 ? 7 : 8;
}
''')
            (path / 'signal-t.cpp').write_text('''
#include <csignal>
int main() {
    std::raise(SIGTERM);
    return 0;
}
''')
            coverage_report = os.environ.get('UNIT_BUNDLE_COVERAGE_REPORT')
            make = ['make', '-j2', 'sample-t']
            if coverage_report:
                make.append('COVERAGE_FLAGS=--coverage')
            subprocess.run(make, cwd=path, check=True, capture_output=True, text=True)
            self.assertFalse((path / 'first-t').exists())
            self.assertFalse((path / 'other-t').exists())
            suite = subprocess.run(['./sample-t'], cwd=path, capture_output=True, text=True)
            self.assertEqual(suite.returncode, 1)
            self.assertIn('1..3', suite.stdout)
            self.assertIn('ok 1 - first-t', suite.stdout)
            self.assertIn('not ok 2 - other-t', suite.stdout)
            self.assertIn('not ok 3 - signal-t', suite.stdout)
            self.assertIn(f'# signal-t terminated by signal {signal.SIGTERM}', suite.stdout)
            pids = re.findall(r'^# pid=(\d+)$', suite.stdout, re.MULTILINE)
            self.assertEqual(len(pids), 2, suite.stdout)
            self.assertNotEqual(*pids)
            case = subprocess.run(['./sample-t', '--case', 'other-t', 'check'], cwd=path,
                                  capture_output=True, text=True)
            self.assertEqual(case.returncode, 7)
            unknown = subprocess.run(['./sample-t', '--case', 'missing-t'], cwd=path,
                                     capture_output=True, text=True)
            self.assertEqual(unknown.returncode, 2)
            self.assertIn('Unknown unit case: missing-t', unknown.stderr)
            invalid = subprocess.run(['./sample-t', '--case'], cwd=path,
                                     capture_output=True, text=True)
            self.assertEqual(invalid.returncode, 2)
            self.assertIn('Usage:', invalid.stderr)

            if coverage_report:
                subprocess.run(
                    ['lcov', '--quiet', '--capture', '--directory', str(path / 'obj'),
                     '--include', str(UNIT / 'unit_bundle.h'), '--output-file', coverage_report],
                    check=True,
                )

            # A tier change alters the member list and a build profile change
            # alters the flags even if all the source timestamps are unchanged.
            subprocess.run(['make', 'sample-t', 'CASES=first-t', 'CASE_FLAGS=-DFAIL_FIRST'],
                           cwd=path, check=True, capture_output=True, text=True)
            suite = subprocess.run(['./sample-t'], cwd=path, capture_output=True, text=True)
            self.assertEqual(suite.returncode, 1)
            self.assertIn('1..1', suite.stdout)
            self.assertIn('not ok 1 - first-t', suite.stdout)
            self.assertNotIn('other-t', suite.stdout)

            subprocess.run(['make', 'sample-t', 'CASES=first-t'],
                           cwd=path, check=True, capture_output=True, text=True)
            suite = subprocess.run(['./sample-t'], cwd=path, capture_output=True, text=True)
            self.assertEqual(suite.returncode, 0, suite.stdout)

            # A case-only flag change must also invalidate an existing bundle.
            subprocess.run(['make', 'sample-t', 'CASES=first-t', 'CASE_LOCAL_FLAGS=-DFAIL_FIRST'],
                           cwd=path, check=True, capture_output=True, text=True)
            suite = subprocess.run(['./sample-t'], cwd=path, capture_output=True, text=True)
            self.assertIn('not ok 1 - first-t', suite.stdout)


if __name__ == '__main__':
    unittest.main()
