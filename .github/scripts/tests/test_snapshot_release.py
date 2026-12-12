"""Exercise the snapshot workflow against a local release API fixture."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

import yaml


WORKFLOW = Path(__file__).resolve().parents[2] / 'workflows/ci-package-build.yml'
JOBS = yaml.safe_load(WORKFLOW.read_text())['jobs']
SHA = 'a' * 40


class SnapshotTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = dict(os.environ, GITHUB_REPOSITORY='org/repo', SHA=SHA, BRANCH='v3.1',
                        GITHUB_OUTPUT=str(self.root / 'output'), RELEASE_ID='42',
                        BIN_PKG='test+1.deb', VERSION='3.1.14-4-gaaaaaaa',
                        GITHUB_SERVER_URL='https://github.com', GITHUB_RUN_ID='123')
        (self.root / 'test+1.deb').touch()
        (self.root / 'Makefile').write_text(
            'print-build-version:\n\t@echo 3.$(PROXYSQL31).14-4-gaaaaaaa$(PROXYSQL40)\n')
        (self.root / 'calls').touch()
        self.release = dict(id=42, tag_name='v3.1-head', draft=True, target_commitish=SHA,
                            author={'login': 'github-actions[bot]'}, body='## Development Snapshot')
        self.write_fixtures()

    def write_fixtures(self):
        (self.root / 'release').write_text(json.dumps(self.release))
        old = dict(self.release, id=35)
        drafts = [old, self.release, dict(old, id=36, draft=False), dict(old, id=37, tag_name='v3.0-head'),
                  dict(old, id=38, author={'login': 'other'}), dict(old, id=44)]
        (self.root / 'drafts').write_text(json.dumps(drafts))

    def step(self, job, name, success=True):
        script = next(step['run'] for step in JOBS[job]['steps'] if step.get('name') == name)
        fixture = r"""
gh() {
  echo "$@" >> calls
  case "$*" in
    *git/ref/heads/*) echo "${HEAD_SHA:-$SHA}" ;;
    *'POST repos/org/repo/releases '*) cat release ;;
    *'GET repos/org/repo/releases/42') cat release ;;
    *'releases/42/assets?'*--paginate*) echo '[]'; echo '[{"name":"test+1.deb","id":9}]' ;;
    *'releases?per_page=100'*) cat drafts ;;
    *'POST https://uploads.github.com/'*|*'PATCH '*|*'DELETE '*) return 0 ;;
    *) echo "Unexpected API call: $*" >&2; return 1 ;;
  esac
}
"""
        result = subprocess.run(['bash', '-eo', 'pipefail', '-c', fixture + script],
                                cwd=self.root, env=self.env, capture_output=True, text=True)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        return (self.root / 'calls').read_text()

    def test_matrix_uses_checkout_targets(self):
        (self.root / 'Makefile').write_text(
            'amd64-packages: amd64-debian amd64-tarball\n'
            'amd64-debian: debian12 debian12-dbg debian12-clang\n'
            'amd64-tarball: tarball-almalinux9\n')
        self.step('prepare', 'Select distros')
        self.assertEqual((self.root / 'output').read_text().strip(),
                         'dists=["debian12","tarball-almalinux9"]')

    def test_version_uses_release_branch_flags(self):
        for branch in ('v3.0', 'v3.1'):
            with self.subTest(branch=branch):
                self.env.update(BRANCH=branch, PROXYSQL40='1')
                self.step('prepare', 'Resolve package version')
                self.assertEqual((self.root / 'output').read_text().splitlines()[-1],
                                 'version=' + branch[1:] + '.14-4-gaaaaaaa')

    def test_create_pins_commit_and_records_draft_id(self):
        calls = self.step('prepare', 'Create snapshot draft')
        self.assertIn('target_commitish=' + SHA, calls)
        self.assertIn('name=v3.1-head - 3.1.14-4-gaaaaaaa', calls)
        self.assertIn('release_id=42', (self.root / 'output').read_text().splitlines())

    def test_old_run_cannot_replace_branch_snapshot(self):
        self.env['HEAD_SHA'] = 'b' * 40
        self.assertNotIn('POST', self.step('prepare', 'Create snapshot draft', success=False))

    def test_upload_uses_release_id_and_encodes_filename(self):
        calls = self.step('build', 'Push packages')
        self.assertIn('DELETE repos/org/repo/releases/assets/9', calls)
        self.assertIn('/releases/42/assets?name=test%2B1.deb', calls)

    def test_upload_rejects_retargeted_or_published_release(self):
        for change in (dict(target_commitish='b' * 40), dict(draft=False), dict(tag_name='v3.0-head')):
            with self.subTest(change=change):
                original = self.release.copy()
                self.release.update(change)
                self.write_fixtures()
                calls = self.step('build', 'Push packages', success=False)
                self.assertNotIn('POST', calls)
                self.assertNotIn('DELETE', calls)
                self.release = original

    def test_finalize_only_removes_older_generated_drafts_for_this_branch(self):
        calls = self.step('finalize', 'Update release')
        self.assertIn('PATCH repos/org/repo/releases/42 ', calls)
        deletes = [line for line in calls.splitlines() if 'DELETE' in line]
        self.assertEqual(deletes, ['api -X DELETE repos/org/repo/releases/35'])


if __name__ == '__main__':
    unittest.main()
