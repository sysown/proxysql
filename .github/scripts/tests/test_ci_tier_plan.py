import re
import itertools
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import yaml
from ci_tier_plan import resolve_selection, make_plan, consumer_matrix, validate_manifest, applicable_tests, NO_DAEMON_GROUPS
CATALOGUE=Path(__file__).resolve().parents[2]/'ci-tier-consumers.json'
WORKFLOWS=Path(__file__).resolve().parents[2]/'workflows'

class SelectionTests(unittest.TestCase):
    def context(self):
        return dict(repository='sysown/proxysql', sha='a'*40, trigger_id=12,
                    trigger_attempt=1, build_id=34, build_attempt=1,
                    control_sha='b'*40, event='pull_request', pull_requests=[{'number':42}])

    def test_eight_combinations(self):
        for v30,v31,asan in itertools.product([False,True], repeat=3):
            labels=[n for n,b in [('ci:v3.0',v30),('ci:v3.1',v31),('ci:asan',asan)] if b]
            fetch=Mock(return_value={'labels':[{'name':n} for n in labels]})
            got=resolve_selection(self.context(),True,fetch)
            self.assertEqual(got['tiers'],['v40']+(['v30'] if v30 else [])+(['v31'] if v31 else []))
            self.assertEqual(got['mode'],'asan' if asan else 'normal')
            fetch.assert_called_once_with(42)

    def test_epoll_label_combinations(self):
        for epoll,v31,asan in itertools.product([False,True], repeat=3):
            labels=[n for n,b in [('ci:epoll',epoll),('ci:v3.1',v31),('ci:asan',asan)] if b]
            with self.subTest(labels=labels):
                got=resolve_selection(self.context(),True,Mock(return_value={'labels':[{'name':n} for n in labels]}))
                self.assertEqual((got['tiers'],got['mode'],got['epoll']),
                                 (['v40']+(['v31'] if v31 else []),'asan' if asan else 'normal',epoll))
        fetch=Mock(return_value={'labels':[{'name':n} for n in ['ci:epoll-extra','ci:epol','epoll']]})
        self.assertFalse(resolve_selection(self.context(),True,fetch)['epoll'])

    def test_epoll_label_is_ignored_where_v40_is_not_built(self):
        pr={'base':{'ref':'v3.0'},'labels':[{'name':'ci:epoll'},{'name':'ci:asan'}]}
        got=resolve_selection(self.context(),True,lambda number:pr)
        self.assertEqual((got['tiers'],got['mode'],got['epoll']),(['v30'],'asan',False))
        for event,trusted,branch in [('push',True,'v3.1'),('push',True,'v3.0'),('workflow_dispatch',True,'v3.1'),('pull_request',False,None)]:
            with self.subTest(event=event,trusted=trusted,branch=branch):
                c=self.context();c['event']=event;c['branch']=branch
                self.assertFalse(resolve_selection(c,trusted,Mock(side_effect=AssertionError('must not query')))['epoll'])

    def test_epoll_label_on_fork_pr_run_branch(self):
        for base,expected,epoll in [('v3.1',['v40'],True),('GH-Actions',['v40'],True),('v3.0',['v30'],False)]:
            with self.subTest(base=base):
                c=self.context();c['event']='workflow_dispatch';c['branch']='ci/pr-6781';c['pull_requests']=[]
                fetch=Mock(return_value={'base':{'ref':base},'labels':[{'name':'ci:epoll'}]})
                got=resolve_selection(c,True,fetch)
                self.assertEqual((got['tiers'],got['epoll'],got['pr_number']),(expected,epoll,6781))

    def test_epoll_plan_repeats_daemon_tap_groups_on_the_v40_build(self):
        rows=[dict(workflow='CI-g',file='ci-g.yml',job='tests',automatic=True,tiers=['v40','v30','v31'],groups=['g1'],cells=[{'infradb':'mysql84'}]),
              dict(workflow='CI-axis',file='ci-axis.yml',job='tests',automatic=True,tiers=['v40','v31'],groups=['a1'],cells=[],
                   axes={'infradb':['mysql84'],'tap_group':['a1','a2']},group_axis='tap_group'),
              dict(workflow='CI-unit',file='ci-unit.yml',job='tests',automatic=True,tiers=['v40'],groups=['unit-tests-g1'],cells=[{}]),
              dict(workflow='CI-e2e',file='ci-e2e.yml',job='e2e',automatic=True,tiers=['v40'],groups=[],applicability_groups=['g1'],cells=[{}]),
              dict(workflow='CI-basic',file='ci-basic.yml',job='tests',automatic=True,tiers=['v40'],groups=[],cells=[{'infradb':'mysql57'}])]
        for mode,label in [('normal','coverage'),('asan','asan+gcov')]:
            with self.subTest(mode=mode):
                normal=make_plan(self.context(),dict(tiers=['v40','v31'],mode=mode,epoll=False,pr_number=42),{'consumers':rows})
                plan=make_plan(self.context(),dict(tiers=['v40','v31'],mode=mode,epoll=True,pr_number=42),{'consumers':rows})
                validate_manifest(plan)
                # No extra build: the same legs, and every normal check is unchanged.
                self.assertEqual(plan['legs'],normal['legs'])
                self.assertEqual([c for c in plan['checks'] if 'worker_engine' not in c['cell']],normal['checks'])
                epoll=[c for c in plan['checks'] if 'worker_engine' in c['cell']]
                self.assertEqual(sorted(c['name'] for c in epoll),
                                 [f'CI-axis / tests (v4.0, mysql84, a1, epoll, {label})',
                                  f'CI-axis / tests (v4.0, mysql84, a2, epoll, {label})',
                                  f'CI-g / tests (v4.0, mysql84, epoll, {label})'])
                self.assertTrue(all(c['tier']=='v40' and c['cell']['worker_engine']=='epoll' for c in epoll))
                self.assertFalse({c['key'] for c in epoll}&{c['key'] for c in normal['checks']})
                self.assertFalse({c['name'] for c in epoll}&{c['name'] for c in normal['checks']})
                cells=consumer_matrix(plan,'CI-g','tests')
                self.assertEqual(sorted((c['tier'],c.get('worker_engine','')) for c in cells),
                                 [('v31',''),('v40',''),('v40','epoll')])
                v40=next(l['artifact_name'] for l in plan['legs'] if l['tier']=='v40')
                self.assertEqual({c['artifact_name'] for c in cells if c['tier']=='v40'},{v40})
                for workflow,job in [('CI-unit','tests'),('CI-e2e','e2e'),('CI-basic','tests')]:
                    cells=consumer_matrix(plan,workflow,job)
                    self.assertTrue(cells and all('worker_engine' not in c for c in cells))
        # Manifests written before ci:epoll have no epoll selection.
        old=make_plan(self.context(),dict(tiers=['v40'],mode='normal',pr_number=42),{'consumers':rows})
        self.assertFalse(any('worker_engine' in c['cell'] for c in old['checks']))
        with self.assertRaises(ValueError):
            make_plan(self.context(),dict(tiers=['v40'],mode='normal',epoll='yes',pr_number=42),{'consumers':rows})

    def test_epoll_cells_reach_the_harness_on_their_own_infrastructure(self):
        catalogue=json.loads(CATALOGUE.read_text())
        plan=make_plan(self.context(),dict(tiers=['v40','v30','v31'],mode='normal',epoll=True,pr_number=42),catalogue)
        epoll={(c['workflow'],c['job']) for c in plan['checks'] if 'worker_engine' in c['cell']}
        self.assertIn(('CI-mysql84-g1','tests'),epoll)
        self.assertIn(('CI-ai-g1','tests'),epoll)
        self.assertNotIn(('CI-unit-tests-tsan','unit-tests-tsan'),epoll)
        self.assertNotIn(('CI-mysqlx-g1','tests'),epoll)
        self.assertNotIn(('CI-mysqlx','e2e-tests'),epoll)
        self.assertNotIn(('CI-basictests','tests'),epoll)
        for check in plan['checks']:
            if 'worker_engine' in check['cell']:
                self.assertFalse(set(check['groups'])<=NO_DAEMON_GROUPS)
        files={row['workflow']:row['file'] for row in catalogue['consumers']}
        for workflow,job in sorted(epoll):
            with self.subTest(workflow=workflow,job=job):
                text=(WORKFLOWS/files[workflow]).read_text()
                body=yaml.safe_load(text)['jobs'][job]
                self.assertEqual(body['env']['CI_WORKER_ENGINE'],'${{ matrix.worker_engine }}')
                # The normal and epoll runs of one tier share a run ID; their infrastructure must not.
                self.assertNotIn('${{ matrix.tier }}-${{ github.run_id }}',yaml.safe_dump(body,width=10**6))
                ids=re.findall(r'^\s*(?:export INFRA_ID=|infra-id: )(.*)$',text,re.M)
                self.assertTrue(ids)
                for infra_id in ids:
                    self.assertIn('matrix.worker_engine',infra_id)

    def test_v31_pr_cannot_request_a_v30_build(self):
        for base,expected in [('v3.0',['v30']),('v3.1',['v40','v31'])]:
            with self.subTest(base=base):
                pr={'base':{'ref':base},'labels':[{'name':'ci:v3.0'},{'name':'ci:v3.1'}]}
                got=resolve_selection(self.context(),True,lambda number:pr)
                self.assertEqual(got['tiers'],expected)

    def test_v30_pr_builds_only_v30(self):
        for labels,mode in [([],'normal'),(['ci:v3.0'],'normal'),(['ci:v3.1'],'normal'),
                            (['ci:v3.0','ci:v3.1','ci:asan'],'asan'),(['ci:asan'],'asan')]:
            with self.subTest(labels=labels):
                pr={'base':{'ref':'v3.0'},'labels':[{'name':n} for n in labels]}
                got=resolve_selection(self.context(),True,lambda number:pr)
                self.assertEqual((got['tiers'],got['mode']),(['v30'],mode))
        for base in ('v3.1','GH-Actions'):
            with self.subTest(base=base):
                pr={'base':{'ref':base},'labels':[]}
                self.assertEqual(resolve_selection(self.context(),True,lambda number:pr)['tiers'],['v40'])

    def test_push_to_v30_builds_only_v30(self):
        for branch,trusted,expected in [('v3.0',True,['v30']),('v3.1',True,['v40']),
                                        ('GH-Actions',True,['v40']),(None,True,['v40']),('v3.0',False,['v40'])]:
            with self.subTest(branch=branch,trusted=trusted):
                c=self.context();c['event']='push';c['branch']=branch
                fetch=Mock(side_effect=AssertionError('must not query'))
                self.assertEqual(resolve_selection(c,trusted,fetch)['tiers'],expected)
                fetch.assert_not_called()

    def test_dispatch_on_fork_pr_run_branch_selects_as_that_pr(self):
        for base,labels,expected,mode in [('v3.0',[],['v30'],'normal'),
                                          ('v3.0',['ci:v3.1','ci:asan'],['v30'],'asan'),
                                          ('v3.1',['ci:v3.0'],['v40'],'normal')]:
            with self.subTest(base=base,labels=labels):
                c=self.context();c['event']='workflow_dispatch';c['branch']='ci/pr-6781';c['pull_requests']=[]
                fetch=Mock(return_value={'base':{'ref':base},'labels':[{'name':n} for n in labels]})
                got=resolve_selection(c,True,fetch)
                self.assertEqual((got['tiers'],got['mode'],got['pr_number']),(expected,mode,6781))
                fetch.assert_called_once_with(6781)
        for branch,trusted in [('ci/pr-0',True),('ci/pr-12a',True),('ci/pr-',True),('v3.0',True),
                               ('xci/pr-1',True),('ci/pr-6781',False),(None,True)]:
            with self.subTest(branch=branch,trusted=trusted):
                c=self.context();c['event']='workflow_dispatch';c['branch']=branch
                fetch=Mock(side_effect=AssertionError('must not query'))
                self.assertEqual(resolve_selection(c,trusted,fetch)['tiers'],['v40'])
                fetch.assert_not_called()

    def test_pr_plans_do_not_require_nightly_codeql_for_any_product_or_mode(self):
        catalogue=json.loads((Path(__file__).resolve().parents[2]/'ci-tier-consumers.json').read_text())
        context=self.context()
        context['variables']={axis['var']:'["fixture"]'
            for consumer in catalogue['consumers']
            for axis in consumer.get('axes',{}).values() if isinstance(axis,dict)}
        for mode in ('normal','asan'):
            with self.subTest(mode=mode):
                plan=make_plan(context,dict(tiers=['v40','v30','v31'],mode=mode,pr_number=42),catalogue)
                self.assertEqual({check['tier'] for check in plan['checks'] if check['workflow']=='CI-builds'},
                                 {'v40','v30','v31'})
                self.assertTrue(any(check['workflow']=='CI-legacy-g1' for check in plan['checks']))
                self.assertFalse(any(check['workflow']=='CI-CodeQL' for check in plan['checks']))

    def test_mysql57_core_transition_selects_only_the_product_group(self):
        catalogue=json.loads((Path(__file__).resolve().parents[2]/'ci-tier-consumers.json').read_text())
        tiers=['v40','v30','v31']
        for workflow,old_group,new_group in [('CI-legacy-g8','legacy-g8','mysql57-core-g1'),
                                             ('CI-legacy-g7','legacy-g7','mysql57-core-g2')]:
            row=next(c for c in catalogue['consumers'] if c['workflow']==workflow)
            for group in (old_group,new_group):
                for mode in ('normal','asan'):
                    with self.subTest(group=group,mode=mode):
                        plan=make_plan(self.context(),dict(tiers=tiers,mode=mode,pr_number=42),{'consumers':[row]})
                        for check in plan['checks']:
                            if check['workflow']==workflow:
                                check['applicable']=any(applicable_tests({'test-t':[group]},g,'4.0.12') for g in check['groups'])
                        cells=consumer_matrix(plan,workflow,'tests')
                        self.assertEqual({(cell['tier'],cell['tap_group']) for cell in cells},
                                         {(tier,group) for tier in tiers})
                        self.assertEqual(len(cells),len(tiers))

    def test_legacy_g3_is_retired_while_mysql84_g3_remains_automatic(self):
        catalogue=json.loads((Path(__file__).resolve().parents[2]/'ci-tier-consumers.json').read_text())
        self.assertFalse(any(c['workflow']=='CI-legacy-g3' for c in catalogue['consumers']))
        row=next(c for c in catalogue['consumers'] if c['workflow']=='CI-mysql84-g3')
        self.assertTrue(row['automatic'])
        self.assertEqual(set(row['tiers']),{'v30','v31','v40'})
        self.assertEqual(row['groups'],['mysql84-g3'])

    def test_pgsql_cluster_consumer_keeps_the_cluster_test_group(self):
        catalogue=json.loads((Path(__file__).resolve().parents[2]/'ci-tier-consumers.json').read_text())
        row=next(c for c in catalogue['consumers'] if c['file']=='ci-taptests-pgsql-cluster.yml')
        self.assertEqual(row['groups'],['legacy-g5'])
        workflow=(Path(__file__).resolve().parents[2]/'workflows/ci-taptests-pgsql-cluster.yml').read_text()
        self.assertEqual(workflow.count('export TAP_GROUP="legacy-g5"'),3)
        self.assertNotIn('legacy-g3',workflow)

    def test_exact_and_deduplicated(self):
        fetch=Mock(return_value={'labels':[{'name':n} for n in ['ci:v3.0-extra','ci:asan-extra','ci:v3.1','ci:v3.1']]})
        self.assertEqual(resolve_selection(self.context(),True,fetch)['tiers'],['v40','v31'])

    def test_non_pr_and_untrusted_never_query(self):
        for event,trusted in [('push',True),('workflow_dispatch',True),('pull_request',False)]:
            c=self.context(); c['event']=event
            fetch=Mock(side_effect=AssertionError('must not query'))
            self.assertEqual(resolve_selection(c,trusted,fetch)['tiers'],['v40'])
            fetch.assert_not_called()

    def test_association_and_api_failure_are_errors(self):
        for prs in [[],[{'number':1},{'number':2}],[{}]]:
            c=self.context();c['pull_requests']=prs
            with self.assertRaises(ValueError): resolve_selection(c,True,Mock())
        with self.assertRaises(RuntimeError):
            resolve_selection(self.context(),True,Mock(side_effect=RuntimeError('API failed')))

    def test_plan_identity_and_consumer_axes(self):
        cat={'consumers':[{'workflow':'CI-example','file':'ci-example.yml','job':'tests','automatic':True,'tiers':['v40','v30','v31'],'groups':['g1'],'cells':[{'infradb':'mysql84'},{'infradb':'mysql57'}]},
                          {'workflow':'CI-manual','file':'ci-manual.yml','job':'tests','automatic':False,'tiers':['v40'],'groups':[],'cells':[{}]}]}
        p=make_plan(self.context(),{'tiers':['v40','v30'],'mode':'asan','pr_number':42},cat)
        self.assertEqual(p['execution_id'],'t12-a1-b34-a1')
        self.assertEqual(len(p['checks']),6) # two builds, four tests; manual excluded
        self.assertEqual(len(consumer_matrix(p,'CI-example','tests')),4)
        self.assertTrue(all(leg['coverage'] for leg in p['legs']))
        self.assertTrue(all(cell['coverage'] for cell in consumer_matrix(p,'CI-example','tests')))
        self.assertNotEqual(p['legs'][0]['artifact_name'],p['legs'][1]['artifact_name'])
        # A result step reports from its cell without loading the manifest again.
        for index,check in enumerate(c for c in p['checks'] if c['workflow']=='CI-example'):check['check_id']=100+index
        p['summary_check_id']=99
        for cell in consumer_matrix(p,'CI-example','tests'):
            check=next(c for c in p['checks'] if c['key']==cell['check_key'])
            self.assertEqual((cell['check_id'],cell['summary_check_id'],cell['reporting_repository']),(check['check_id'],99,p['repository']))
        validate_manifest(p)
        p['schema']=900
        with self.assertRaises(ValueError):validate_manifest(p)

    def test_variable_names_follow_github_case_insensitivity(self):
        c=self.context();c['variables']={'MATRIX_MYSQL':"[ 'mysql84' ]"}
        cat={'consumers':[dict(workflow='CI-example',file='ci-example.yml',job='tests',automatic=True,tiers=['v40'],groups=[],cells=[],axes={'infradb':{'var':'MATRIX_mysql'}},instance='run')]}
        plan=make_plan(c,dict(tiers=['v40'],mode='normal',pr_number=42),cat)
        self.assertEqual(plan['checks'][1]['cell']['infradb'],'mysql84')

    def test_feature_applicability_does_not_claim_an_unexecuted_tap_group(self):
        row=dict(workflow='CI-plugin',file='ci-plugin.yml',job='e2e',automatic=True,
                 tiers=['v40','v30','v31'],groups=[],applicability_groups=['plugin-g1'],cells=[{}])
        plan=make_plan(self.context(),dict(tiers=['v40','v30','v31'],mode='normal'),{'consumers':[row]})
        checks=[check for check in plan['checks'] if check['workflow']=='CI-plugin']
        self.assertEqual(len(checks),3)
        self.assertTrue(all(check['groups']==['plugin-g1'] for check in checks))

    def test_repository_short_minimum_version_tags(self):
        groups={'core-t':['g1'],'innovative-t':['g1','@proxysql_min_version:3.1'],'plugin-t':['g1','@proxysql_min_version:4.0']}
        self.assertEqual(applicable_tests(groups,'g1','3.0.12'),['core-t'])
        self.assertEqual(applicable_tests(groups,'g1','3.1.12'),['core-t','innovative-t'])
        self.assertEqual(applicable_tests(groups,'g1','4.0.12'),sorted(groups))

if __name__=='__main__':unittest.main()
