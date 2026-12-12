import json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
import yaml
ROOT=Path(__file__).resolve().parents[3]
def workflow(name):return yaml.safe_load((ROOT/'.github/workflows'/name).read_text())
class WorkflowTests(unittest.TestCase):
 def run_build_prefix(self,make_body,mode='normal',tier='v31'):
  step=next(s for s in workflow('ci-builds.yml')['jobs']['builds']['steps'] if s.get('name')=='Build')
  # Execute the actual setup and build pipeline, stopping before packaging.
  script=step['run'].split('# create matrix of all test folders',1)[0]+'\nfi\n'
  for expression,value in [('matrix.dist','ubuntu24'),('matrix.type','-tap'),('runner.environment','github-hosted')]:
   script=script.replace('${{ '+expression+' }}',value)
  with tempfile.TemporaryDirectory() as folder:
   root=Path(folder);(root/'proxysql').mkdir();(root/'tools').mkdir()
   (root/'proxysql/docker-compose.yml').write_text('services:\n  build:\n    environment:\n      - FIXTURE=1\n    command: true\n')
   for name,body in [('git','exit 0'),('make',make_body)]:
    p=root/'tools'/name;p.write_text('#!/bin/sh\n'+body+'\n');p.chmod(0o755)
   env=dict(os.environ,PATH=str(root/'tools')+os.pathsep+os.environ['PATH'],TIER=tier,VARIANT='fixture',TAP_BUILD_MODE=mode)
   for name in ('WITHASAN','TEST_WITHASAN','PROXYSQL31','PROXYSQL40'):env.pop(name,None)
   result=subprocess.run(['bash','-e','-c',script],cwd=root,env=env,capture_output=True,text=True,timeout=10)
   return result
 def test_failed_build_survives_tee_even_after_a_successful_container_exit(self):
  result=self.run_build_prefix('echo "builder exited with code 0"; exit 23')
  self.assertEqual(result.returncode,23,result.stdout+result.stderr)
 def test_legacy_make_cannot_hide_a_failed_container(self):
  result=self.run_build_prefix('echo "builder exited with code 2"; exit 0')
  self.assertNotEqual(result.returncode,0,result.stdout+result.stderr)
 def test_successful_container_and_make_pass(self):
  result=self.run_build_prefix('echo "builder exited with code 0"; exit 0')
  self.assertEqual(result.returncode,0,result.stdout+result.stderr)
 def test_host_make_and_container_receive_the_same_sanitizer_mode(self):
  for tier in ('v30','v31','v40'):
   for mode in ('normal','asan'):
    with self.subTest(tier=tier,mode=mode):
     body='printf "host sanitizer: %s/%s\\n" "${WITHASAN:-0}" "${TEST_WITHASAN:-0}"\n'
     body+='grep -- "- WITHASAN=1\\|- TEST_WITHASAN=1" docker-compose.yml || true\n'
     result=self.run_build_prefix(body+'echo "builder exited with code 0"',mode=mode,tier=tier)
     self.assertEqual(result.returncode,0,result.stdout+result.stderr)
     flag='1' if mode=='asan' else '0'
     self.assertIn('host sanitizer: '+flag+'/'+flag,result.stdout)
     for name in ('WITHASAN','TEST_WITHASAN'):
      self.assertEqual('- '+name+'=1' in result.stdout,mode=='asan')
 def test_host_make_receives_the_selected_product_tier(self):
  for tier,flags in [('v30','0/'),('v31','1/'),('v40','1/1')]:
   with self.subTest(tier=tier):
    body='printf "host tier: %s/%s\\n" "${PROXYSQL31-unset}" "${PROXYSQL40-unset}"\n'
    result=self.run_build_prefix(body+'echo "builder exited with code 0"',tier=tier)
    self.assertEqual(result.returncode,0,result.stdout+result.stderr)
    self.assertIn('host tier: '+flags+'\n',result.stdout)
 def test_snapshot_package_follows_release_branch(self):
  steps=workflow('ci-package-build.yml')['jobs']['build']['steps']
  script=next(step['run'] for step in steps if step.get('name')=='Build package')
  script=script.replace('${{ matrix.dist }}','ubuntu24').replace('${{ matrix.type }}','')
  for branch,flag in [('v3.0','0'),('v3.1','1')]:
   with self.subTest(branch=branch),tempfile.TemporaryDirectory() as folder:
    root=Path(folder)
    (root/'binaries').mkdir()
    fixture='make() { echo "$PROXYSQL31/$PROXYSQL40"; touch binaries/test.deb; }\n'
    env=dict(os.environ,BRANCH=branch,GITHUB_ENV=str(root/'env'),PROXYSQL40='1')
    result=subprocess.run(['bash','-ec',fixture+script],cwd=root,env=env,capture_output=True,text=True)
    self.assertEqual(result.returncode,0,result.stderr)
    self.assertEqual(result.stdout.strip(),flag+'/')
 def test_explicit_context_permissions_allow_stale_run_cancellation(self):
  docs={file.name:workflow(file.name) for file in (ROOT/'.github/workflows').glob('*.yml')}
  # Include wrappers (for example ci-ai-g1 -> ci-ai-gcov -> ci-tier-context):
  # a permission restriction at any level constrains the context's token.
  context_callers={'ci-tier-context.yml'}
  while True:
   parents={name for name,doc in docs.items() if any(
    job.get('uses','').rsplit('/',1)[-1] in context_callers for job in doc.get('jobs',{}).values())}
   if parents<=context_callers:break
   context_callers.update(parents)
  for name,doc in docs.items():
   for job in doc.get('jobs',{}).values():
    if job.get('uses','').rsplit('/',1)[-1] not in context_callers:continue
    permissions=job.get('permissions',doc.get('permissions'))
    if isinstance(permissions,dict):
     with self.subTest(file=name):
      self.assertEqual(permissions.get('actions'),'write')
      self.assertEqual(permissions.get('pull-requests'),'read')
 def test_cancellation_never_executes_pr_code_or_waits_for_self_hosted(self):
  d=workflow('ci-cancel-superseded.yml');job=d['jobs']['cancel']
  self.assertEqual(d['permissions'],{'actions':'write','contents':'read','pull-requests':'read'})
  self.assertEqual(job['runs-on'],'ubuntu-24.04')
# Both trusted events are swept: pull_request_target for PRs, push for
 # long-lived branches. Neither path may check out the code under test.
 # There is deliberately no event guard: the job must also run for an
 # unsupported event so ci_cancel_superseded.py rejects it, instead of
 # skipping silently and reporting success.
  self.assertNotIn('if',job)
  checkout=job['steps'][0]
  self.assertEqual(checkout['with']['repository'],'sysown/proxysql')
  self.assertEqual(checkout['with']['ref'],'GH-Actions')
  self.assertFalse(checkout['with']['persist-credentials'])
  self.assertEqual(job['steps'][1]['run'],'python3 .github/scripts/ci_cancel_superseded.py')
 def test_plugin_handoff_contracts(self):
  for script in ['test-genai-plugin-handoff.py','test-runtime-handoff.py']:
   with self.subTest(script=script):
    result=subprocess.run([sys.executable,str(ROOT/'.github/scripts/tests'/script)],
                          cwd=ROOT,capture_output=True,text=True)
    self.assertEqual(result.returncode,0,result.stdout+result.stderr)
 def test_build_matrix_uses_single_snapshot(self):
  d=workflow('ci-builds.yml');self.assertIn('plan',d['jobs'])
  self.assertIn('needs.plan.outputs.matrix',str(d['jobs']['builds']['strategy']['matrix']))
  self.assertFalse(d['jobs']['builds']['strategy']['fail-fast'])
 def test_consumers_have_tier_identity(self):
  cat=json.loads((ROOT/'.github/ci-tier-consumers.json').read_text())
  for item in cat['consumers']:
   d=workflow(item['file']);j=d['jobs'][item['job']]
   with self.subTest(file=item['file'],job=item['job']):
    self.assertIn('tier-context',d['jobs'])
    self.assertIn('matrix.check_name',j.get('name',''))
    if item.get('build_from_source'):
     build_name={'ci-codeql.yml':'Build C++','ci-maketest.yml':'Make-test'}.get(item['file'],'Build selected product inside Docker')
     build=next(s for s in j['steps'] if s.get('name')==build_name)
     self.assertRegex(build.get('run',''),r'(?m)^\s*make\s+')
     self.assertEqual(build['env']['PROXYSQL40'], "${{ matrix.tier == 'v40' && '1' || '' }}")
     self.assertEqual(build['env']['PROXYSQL31'], "${{ matrix.tier == 'v31' && '1' || '' }}")
    else:
     self.assertTrue(any('ci_tier_runtime.py restore' in s.get('run','') for s in j['steps']))
    self.assertFalse(any('repos/${REPO}/actions/artifacts?name=' in s.get('run','') for s in j['steps']))
 def test_no_producer_only_test_runner(self):
  self.assertNotIn('ci_tier_runtime.py units', (ROOT/'.github/workflows/ci-builds.yml').read_text())
  cat=json.loads((ROOT/'.github/ci-tier-consumers.json').read_text())
  self.assertFalse(any(row['job']=='tier-units' for row in cat['consumers']))
 def test_sanitizers_use_shared_consumers_for_every_tier(self):
  cat=json.loads((ROOT/'.github/ci-tier-consumers.json').read_text())
  for suffix,job in [('asan-coverage','unit-tests'),('tsan','unit-tests-tsan')]:
   rows=[r for r in cat['consumers'] if r['workflow']=='CI-unit-tests-'+suffix]
   self.assertEqual(len(rows),1)
   self.assertEqual(set(rows[0]['tiers']),{'v30','v31','v40'})
   self.assertTrue(rows[0]['automatic'])
   d=workflow(rows[0]['file']);j=d['jobs'][job]
   self.assertIn('needs.tier-context.outputs.matrices',str(j['strategy']))
   run=next(s['run'] for s in j['steps'] if s.get('name','').startswith('Run '))
   self.assertIn('docker compose run --rm',run)
   self.assertIn('ubuntu24_dbg_build',run)
   self.assertNotIn('matrix.tier',run)
   self.assertNotIn('TIER',run)
 def test_maketest_is_not_planned_for_pull_requests(self):
  cat=json.loads((ROOT/'.github/ci-tier-consumers.json').read_text())
  self.assertFalse(any(row['workflow']=='CI-maketest' for row in cat['consumers']))
 def test_catalogue_does_not_choose_different_workflows_by_tier(self):
  cat=json.loads((ROOT/'.github/ci-tier-consumers.json').read_text())
  for row in cat['consumers']:
   with self.subTest(workflow=row['workflow']):
    self.assertEqual(set(row['tiers']),{'v30','v31','v40'})
 def test_specialty_trigger_unchanged(self):
  for file in ['ci-unit-group.yml','ci-ai-gcov.yml']:
   d=workflow(file);events=d.get('on',d.get(True,{}))
   self.assertNotIn('pull_request',events)
 def test_test_execution_is_independent_of_coverage(self):
  for file in (ROOT/'.github/workflows').glob('*.yml'):
   doc=workflow(file.name)
   for job in doc.get('jobs',{}).values():
    for step in job.get('steps',[]):
     if 'run-tests-isolated.bash' in step.get('run',''):
      with self.subTest(file=file.name):self.assertNotIn('matrix.coverage',str(step.get('if','')))
 def test_runner_picker_does_not_wait_on_its_target_pool(self):
  for file in (ROOT/'.github/workflows').glob('*.yml'):
   with self.subTest(file=file.name):self.assertNotIn('pick-runner',workflow(file.name).get('jobs',{}))
  context=workflow('ci-tier-context.yml')['jobs']['context']
  self.assertNotIn('self-hosted',str(context['runs-on']))
  self.assertTrue(any(s.get('name')=='Pick runner pool' for s in context['steps']))
 def test_coverage_uses_tested_sha_and_infrastructure_path(self):
  for file in (ROOT/'.github/workflows').glob('*.yml'):
   for job in workflow(file.name).get('jobs',{}).values():
    if 'CI_BINDING' not in job.get('env',{}):continue
    for step in job.get('steps',[]):
     if 'codecov' in step.get('uses',''):
      with self.subTest(file=file.name):self.assertEqual(step.get('with',{}).get('override_commit'),'${{ env.SHA }}')
  text=(ROOT/'.github/workflows/ci-set_parser_algorithm_3-g1.yml').read_text()
  self.assertNotIn('ci_infra_logs/ci-set_parser_algorithm_3-g1/',text)

 def test_every_codecov_upload_guards_external_pull_requests(self):
  # This local policy check covers every initial upload and retry. The paired
  # product-branch suite evaluates these conditions against event fixtures.
  guard=("(!github.event.pull_request || github.event.pull_request.head.repo.full_name == github.repository) && "
         "(!github.event.workflow_run || github.event.workflow_run.head_repository.full_name == github.repository)")
  checked=0
  for file in (ROOT/'.github/workflows').glob('*.yml'):
   for job in workflow(file.name).get('jobs',{}).values():
    for step in job.get('steps',[]):
     if not step.get('uses','').startswith('codecov/codecov-action@'):continue
     checked+=1
     with self.subTest(file=file.name,step=step.get('name')):
      condition=' '.join(str(step.get('if','')).split())
      self.assertTrue(condition.endswith(' && '+guard+' }}'),condition)
  self.assertGreater(checked,0)

if __name__=='__main__':unittest.main()
