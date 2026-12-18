#!/usr/bin/env python3
"""Run real package/tarball upload bodies against an offline, stateful gh fake.

Catches missing asset-list pagination, wrong replacement IDs/order, and errors
that must stop the shell before it deletes or uploads another asset. No real gh
executable or network endpoint is used. Fixtures reproduce the release smoke's
51 assets with the target at position 39, plus a target beyond page size 100.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
FAKE_GH = r'''
import json
import os
from pathlib import Path
import subprocess
import sys
from urllib.parse import parse_qs, urlparse

state_file = Path(os.environ['FAKE_GH_STATE'])
state = json.loads(state_file.read_text())
args = sys.argv[1:]

def save():
    state_file.write_text(json.dumps(state))

def fail(message):
    save()
    print(message, file=sys.stderr)
    sys.exit(1)

if not args or args[0] != 'api':
    fail('unexpected gh command: ' + repr(args))
method = 'GET'
for option in ['-X', '--method']:
    if option in args:
        method = args[args.index(option) + 1]
endpoint = next((a for a in args if a.startswith(('repos/', 'https://uploads.github.com/'))), '')
state['calls'].append({'method': method, 'endpoint': endpoint})
save()
if method == 'GET':
    if endpoint.split('?')[0] == 'repos/sysown/proxysql/releases':
        print(json.dumps(state['drafts']))
        sys.exit(0)
    if endpoint == 'repos/sysown/proxysql/releases/77':
        failure = state.get('failure')
        tag = 'v3.1-head'
        name = 'v3.1-head - 3.1.14'
        if failure in ('wrong-tag', 'untagged', 'untagged-wrong-name', 'untagged-null-name'):
            tag = 'other-head' if failure == 'wrong-tag' else 'untagged-fixture'
        if failure == 'untagged-wrong-name':
            name = 'v3.0-head - 3.1.14'
        if failure == 'untagged-null-name':
            name = None
        print(json.dumps({'draft': failure != 'published', 'tag_name': tag, 'name': name,
                          'target_commitish': 'wrong' if failure == 'wrong-sha' else os.environ['GITHUB_SHA']}))
        sys.exit(0)
    if endpoint.split('?')[0] != 'repos/sysown/proxysql/releases/77/assets':
        fail('unexpected asset-list endpoint')
    page_size = int(parse_qs(urlparse(endpoint).query).get('per_page', ['30'])[0])
    pages = [state['assets'][i:i + page_size] for i in range(0, len(state['assets']), page_size)] or [[]]
    if '--paginate' not in args:
        pages = pages[:1]
    query = args[args.index('--jq') + 1] if '--jq' in args else None
    for index, page in enumerate(pages):
        if state.get('failure') == 'get-first' or (state.get('failure') == 'get-next' and index == 1):
            fail('simulated asset-list failure')
        if query is None:
            print(json.dumps(page), flush=True)
            continue
        result = subprocess.run([os.environ['FAKE_GH_JQ'], '-r', query],
                                input=json.dumps(page), stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, universal_newlines=True)
        if result.returncode:
            fail(result.stderr)
        print(result.stdout, end='', flush=True)
    save()
elif method == 'DELETE':
    prefix = 'repos/sysown/proxysql/releases/assets/'
    if not endpoint.startswith(prefix):
        fail('unexpected deletion endpoint')
    if state.get('failure') == 'delete':
        fail('simulated delete failure')
    asset_id = int(endpoint[len(prefix):])
    if not any(a['id'] == asset_id for a in state['assets']):
        fail('deleted nonexistent asset')
    state['assets'] = [a for a in state['assets'] if a['id'] != asset_id]
    save()
elif method == 'POST':
    parsed = urlparse(endpoint)
    if parsed.netloc != 'uploads.github.com' or parsed.path != '/repos/sysown/proxysql/releases/77/assets':
        fail('unexpected upload endpoint')
    name = parse_qs(parsed.query)['name'][0]
    if any(a['name'] == name for a in state['assets']):
        fail('HTTP 422 ReleaseAsset already_exists: ' + name)
    upload_number = sum(call['method'] == 'POST' for call in state['calls'])
    if state.get('failure') == 'upload' or (
            state.get('failure') == 'upload-second' and upload_number == 2):
        fail('simulated upload failure')
    if '--input' not in args:
        fail('upload did not select the local artifact')
    content = Path(args[args.index('--input') + 1]).read_text()
    state['assets'].append({'id': 900000 + upload_number, 'name': name, 'size': len(content),
                            'state': 'uploaded', 'uploaded_content': content})
    save()
else:
    fail('unexpected mutation method: ' + method)
'''


def upload_body(workflow):
    lines = workflow.read_text().splitlines()
    start = lines.index('    - name: Upload to release')
    run = next(i for i in range(start + 1, len(lines)) if lines[i].startswith('      run: '))
    if lines[run] != '      run: |':
        return lines[run].removeprefix('      run: ') + '\n'
    body = []
    for line in lines[run + 1:]:
        if line.strip() and not line.startswith('        '):
            break
        body.append(line[8:] if line else '')
    script = '\n'.join(body).replace('${{ github.repository }}', 'sysown/proxysql')
    if '${{' in script:
        raise AssertionError('unhandled GitHub expression in upload body')
    return script + '\n'


class UploadPaginationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.jq = shutil.which('jq')
        if cls.jq is None:
            raise RuntimeError('this offline gh fake requires the local jq command')
        directory = ROOT / '.github/workflows'
        cls.workflows = sorted(directory.glob('CI-package-amd64-*.yml')) + sorted(directory.glob('CI-package-arm64-*.yml'))
        if not cls.workflows:
            raise AssertionError('no producer workflows found')
        cls.package = directory / 'CI-package-amd64-debian12.yml'
        cls.tarball = directory / 'CI-package-amd64-tarball.yml'
        cls.split_package_names = {
            'CI-package-amd64-ubuntu24-v31.yml': 'proxysql_3.1.14-ubuntu24_amd64.deb',
            'CI-package-amd64-centos10-genai.yml': 'proxysql-4.0.14-1-centos10.x86_64.rpm',
            'CI-package-amd64-tarball.yml': 'proxysql-4.0.14-linux-amd64.tar.gz',
        }
        missing = cls.split_package_names.keys() - {workflow.name for workflow in cls.workflows}
        if missing:
            raise AssertionError(f'missing release package workflows: {", ".join(sorted(missing))}')

    @staticmethod
    def sidecars(name):
        if name.endswith('.deb'):
            return ('proxysql-dbgsym_' + name.removeprefix('proxysql_'), name.removesuffix('.deb') + '.id-hash')
        if name.endswith('.rpm'):
            return ('proxysql-debuginfo-' + name.removeprefix('proxysql-'), name.removesuffix('.rpm') + '.id-hash')
        symbols = name.removesuffix('.tar.gz') + '-symbols.tar.xz'
        return (symbols, symbols + '.sha256', name + '.sha256')

    def run_upload(self, workflow, name, position=38, count=51, failure=None, extra_names=(),
                   sidecars=()):
        # Literal target position/ID expectations are independent of the upload code.
        assets = [{'id': i + 1, 'name': 'unrelated-%03d.deb' % i,
                   'size': 17, 'state': 'uploaded'} for i in range(count)]
        if position is not None:
            for offset, artifact in enumerate((name, *sidecars)):
                assets[position - offset] = {'id': 77739 + offset, 'name': artifact,
                                             'size': 3, 'state': 'uploaded'}
        original = [a.copy() for a in assets]
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            binary_dir = directory / 'binaries'
            binary_dir.mkdir()
            (directory / 'tools').symlink_to(ROOT / 'tools', target_is_directory=True)
            for artifact in (name, *sidecars):
                (binary_dir / artifact).write_text('replacement artifact')
            for extra in extra_names:
                (binary_dir / extra).write_text('later artifact')
            fake_bin = directory / 'fake-bin'
            fake_bin.mkdir()
            fake = fake_bin / 'gh'
            fake.write_text('#!' + sys.executable + '\n' + FAKE_GH)
            fake.chmod(0o755)
            state_file = directory / 'state.json'
            state_file.write_text(json.dumps({'assets': assets, 'calls': [], 'failure': failure}))
            environment = os.environ.copy()
            environment.update({'PATH': str(fake_bin) + os.pathsep + os.defpath,
                                'RELEASE_ID': '77', 'GITHUB_SHA': 'abcdef0123456789', 'GITHUB_REF_NAME': 'v3.1', 'GITHUB_REPOSITORY': 'sysown/proxysql', 'FAKE_GH_STATE': str(state_file),
                                'FAKE_GH_JQ': self.jq})
            if sidecars:
                environment['BIN_PKG'] = f'binaries/{name}'
            body = upload_body(workflow)
            syntax = subprocess.run(['bash', '-n'], input=body, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, universal_newlines=True)
            self.assertEqual(syntax.returncode, 0, syntax.stderr)
            result = subprocess.run(['bash', '-c', body], cwd=str(directory), env=environment,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    universal_newlines=True, timeout=15)
            return result, json.loads(state_file.read_text()), original

    def assert_replaced(self, result, state, original, name):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        matches = [a for a in state['assets'] if a['name'] == name]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]['id'], 900001)
        self.assertEqual(matches[0]['uploaded_content'], 'replacement artifact')
        self.assertEqual([a for a in state['assets'] if a['name'] != name],
                         [a for a in original if a['name'] != name])
        self.assertEqual([c['method'] for c in state['calls']], ['GET', 'DELETE', 'POST'])
        self.assertEqual(state['calls'][1]['endpoint'], 'repos/sysown/proxysql/releases/assets/77739')

    def test_asset_39_of_51_is_replaced_before_upload(self):
        name = 'proxysql_3.0.12-debian12_amd64.deb'
        self.assert_replaced(*self.run_upload(self.package, name), name)

    def test_every_producer_replaces_an_asset_beyond_100(self):
        groups = {}
        for workflow in self.workflows:
            body = upload_body(workflow)
            if any(part in workflow.stem for part in ('-v31', '-genai', '-tarball')):
                self.assertIn('tools/upload-package-assets.sh', body, workflow.name)
                self.assertIn('tools/verify-package-symbols-ci.sh', workflow.read_text(), workflow.name)
                self.assertIn('tools/init-package-release.sh', workflow.read_text(), workflow.name)
            else:
                groups.setdefault(body, []).append(workflow)
        for workflows in groups.values():
            with self.subTest(workflow=workflows[0].name):
                name = 'proxysql_3.0.12-debian12_amd64.deb'
                self.assert_replaced(*self.run_upload(workflows[0], name, position=238, count=251), name)
        for workflow in self.workflows:
            if workflow.name in self.split_package_names:
                self.assert_split_package_replaced(workflow, self.split_package_names[workflow.name])

    def assert_split_package_replaced(self, workflow, name):
        sidecars = self.sidecars(name)
        result, state, original = self.run_upload(workflow, name, position=238, count=251, sidecars=sidecars)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        count = len(sidecars) + 1
        replacements = state['assets'][-count:]
        self.assertEqual([a['name'] for a in replacements], [*sidecars, name])
        self.assertTrue(all(a['uploaded_content'] == 'replacement artifact' for a in replacements))
        self.assertEqual(state['assets'][:-count], [a for a in original if a['name'] not in (name, *sidecars)])
        self.assertEqual([call['method'] for call in state['calls']], ['GET'] * (count + 1) + ['DELETE'] * count + ['POST'] * count)
        self.assertEqual([call['endpoint'].rsplit('/', 1)[1] for call in state['calls'][count+1:2*count+1]],
                         [str(77739 + i) for i in range(count)])

    def test_split_package_sidecar_failure_leaves_no_runtime_package(self):
        for workflow in self.workflows:
            if workflow.name not in self.split_package_names:
                continue
            with self.subTest(workflow=workflow.name):
                name = self.split_package_names[workflow.name]
                sidecars = self.sidecars(name)
                result, state, original = self.run_upload(workflow, name, sidecars=sidecars, failure='upload-second')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('simulated upload failure', result.stderr)
                self.assertEqual(state['assets'][:-1], [a for a in original if a['name'] not in (name, *sidecars)])
                self.assertEqual(state['assets'][-1]['name'], sidecars[0])
                count = len(sidecars) + 1
                self.assertEqual([call['method'] for call in state['calls']], ['GET'] * (count + 1) + ['DELETE'] * count + ['POST'] * 2)

    def test_init_release_selects_the_matching_build_draft(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            fake_bin = directory / 'bin'
            fake_bin.mkdir()
            fake = fake_bin / 'gh'
            fake.write_text('#!' + sys.executable + '\n' + FAKE_GH)
            fake.chmod(0o755)
            for command, output in [('git', '3.1.14-1-gabcdef0'), ('sleep', '')]:
                path = fake_bin / command
                path.write_text('#!/bin/sh\nprintf "%s\\n" ' + repr(output) + '\n')
                path.chmod(0o755)
            sha = 'abcdef0123456789'
            base = {'draft': True, 'target_commitish': sha,
                    'tag_name': 'v3.1-head', 'name': 'v3.1-head - 3.1.14'}
            drafts = [dict(base, id=1, tag_name='other-head'),
                      dict(base, id=2, tag_name='untagged-fixture', name='other-head - 3.1.14'),
                      dict(base, id=3, tag_name='untagged-fixture', name=None),
                      dict(base, id=4, draft=False),
                      dict(base, id=5, target_commitish='other'),
                      dict(base, id=6, body='## Development Snapshot'),
                      dict(base, id=7, tag_name='untagged-fixture'),
                      dict(base, id=8)]
            state_file = directory / 'state.json'
            state_file.write_text(json.dumps({'drafts': drafts, 'calls': []}))
            output_file = directory / 'output'
            environment = dict(os.environ, PATH=str(fake_bin) + os.pathsep + os.environ['PATH'],
                               FAKE_GH_STATE=str(state_file), GITHUB_OUTPUT=str(output_file),
                               GITHUB_SHA=sha, GITHUB_REF_NAME='v3.1', GITHUB_REPOSITORY='sysown/proxysql')
            result = subprocess.run(['bash', str(ROOT / 'tools/init-package-release.sh')],
                                    cwd=directory, env=environment, capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('release_id=7', output_file.read_text().splitlines())
            self.assertEqual([call['method'] for call in json.loads(state_file.read_text())['calls']], ['GET'])

    def test_native_upload_requires_matching_draft(self):
        workflow = self.tarball.parent / 'CI-package-amd64-ubuntu24-v31.yml'
        name = self.split_package_names[workflow.name]
        for failure in ('wrong-sha', 'published', 'wrong-tag', 'untagged-wrong-name', 'untagged-null-name'):
            with self.subTest(failure=failure):
                result, state, original = self.run_upload(workflow, name, sidecars=self.sidecars(name), failure=failure)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(state['assets'], original)
                self.assertEqual([call['method'] for call in state['calls']], ['GET'])

    def test_native_upload_reuses_an_untagged_staging_draft(self):
        workflow = self.tarball.parent / 'CI-package-amd64-ubuntu24-v31.yml'
        name = self.split_package_names[workflow.name]
        result, state, original = self.run_upload(workflow, name, sidecars=self.sidecars(name), failure='untagged')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(state['assets'][-1]['name'], name)

    def test_missing_symbol_package_prevents_upload(self):
        workflow = self.tarball.parent / 'CI-package-amd64-ubuntu24-v31.yml'
        result, state, original = self.run_upload(workflow, self.split_package_names[workflow.name])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(state['assets'], original)
        self.assertEqual(state['calls'], [])
        self.assertIn('Missing release artifact', result.stderr)

    def test_first_page_replacement_preserves_unrelated_assets(self):
        name = 'proxysql_3.0.12-debian12_amd64.deb'
        self.assert_replaced(*self.run_upload(self.package, name, position=0), name)

    def test_missing_asset_is_uploaded_without_deletion(self):
        name = 'proxysql_3.0.12-debian12_amd64.deb'
        result, state, original = self.run_upload(self.package, name, position=None)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(state['assets'][:-1], original)
        self.assertEqual(state['assets'][-1]['name'], name)
        self.assertEqual([c['method'] for c in state['calls']], ['GET', 'POST'])

    def test_id_hash_and_tarball_checksum_sidecars_are_replaced(self):
        cases = [(self.package, 'proxysql_3.0.12-debian12_amd64.id-hash')]
        for workflow, name in cases:
            with self.subTest(artifact=name):
                self.assert_replaced(*self.run_upload(workflow, name, position=138, count=151), name)

    def test_asset_list_failure_prevents_mutations(self):
        result, state, original = self.run_upload(self.package, 'proxysql_3.0.12-debian12_amd64.deb', failure='get-first')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(state['assets'], original)
        self.assertEqual([c['method'] for c in state['calls']], ['GET'])

    def test_later_page_error_prevents_mutation_even_after_match(self):
        result, state, original = self.run_upload(self.package, 'proxysql_3.0.12-debian12_amd64.deb',
                                                position=0, count=251, failure='get-next')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(state['assets'], original)
        self.assertEqual([c['method'] for c in state['calls']], ['GET'])

    def test_delete_failure_prevents_upload(self):
        result, state, original = self.run_upload(self.package, 'proxysql_3.0.12-debian12_amd64.deb',
                                                position=0, failure='delete')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(state['assets'], original)
        self.assertEqual([c['method'] for c in state['calls']], ['GET', 'DELETE'])

    def test_upload_failure_stops_before_next_artifact(self):
        name = 'proxysql_3.0.12-debian12_amd64.deb'
        result, state, original = self.run_upload(self.package, name, position=0, failure='upload',
                                                extra_names=('proxysql_3.0.12-debian12_amd64.id-hash',))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(state['assets'], [a for a in original if a['name'] != name])
        self.assertEqual([c['method'] for c in state['calls']], ['GET', 'DELETE', 'POST'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
