#!/usr/bin/env python3
"""Pure CI product configuration and execution identity contracts."""
import ast
import hashlib
import itertools
import json
import re

TIERS = {'v40': 'v4.0', 'v30': 'v3.0', 'v31': 'v3.1'}
UNIT_GROUPS = {'unit-tests-g1','ai-g1','ai-g2','mysqlx-g1','mysqlx-tsan-g1','no-infra-g1'}
# TAP groups whose tests do not run against a ProxySQL daemon. `ci:epoll` repeats only the groups
# that start one; the other UNIT_GROUPS (ai-g1, ai-g2, no-infra-g1) do.
NO_DAEMON_GROUPS = {'unit-tests-g1','mysqlx-g1','mysqlx-tsan-g1'}
# `ci:epoll` repeats the TAP groups of these tiers with the worker engine forced to epoll.
EPOLL_TIERS = {'v40'}

# Branch a maintainer pushes a reviewed fork PR commit to, then dispatches CI-builds on
# (doc/GH-Actions/README.md, "Full CI for a fork pull request").
FORK_PR_RUN_BRANCH = re.compile(r'ci/pr-([1-9][0-9]*)')

def select_for_pr(result, number, fetch_pr):
    """Tiers and mode from PR `number`'s labels and base branch."""
    result['pr_number'] = number
    pr = fetch_pr(number)
    labels = {label['name'] for label in pr['labels']}
    base = pr.get('base',{}).get('ref')
    result['mode'] = 'asan' if 'ci:asan' in labels else 'normal'
    # The v3.0 branch ships only the v3.0 tier: a PR against it builds and tests that tier alone,
    # whatever its labels say.
    if base == 'v3.0':
        result['tiers'] = ['v30']
        return result
    # Only v4.0 has the epoll worker engine; a v3.0 PR, handled above, never selects it.
    result['epoll'] = 'ci:epoll' in labels
    # A retargeted PR can retain the maintenance label.
    if base == 'v3.1':
        labels.discard('ci:v3.0')
    result['tiers'] += [tier for tier, label in [('v30', 'ci:v3.0'), ('v31', 'ci:v3.1')] if label in labels]
    return result

def resolve_selection(context, trusted, fetch_pr):
    result = {'tiers': ['v40'], 'mode': 'normal', 'epoll': False, 'pr_number': None}
    if not trusted:
        return result
    if context.get('event') == 'push':
        # A push to v3.0, such as a merge, builds and tests only the v3.0 tier, as a PR against v3.0 does.
        if context.get('branch') == 'v3.0':
            result['tiers'] = ['v30']
        return result
    if context.get('event') == 'workflow_dispatch':
        # A dispatch on ci/pr-<N> runs a fork PR's reviewed commit: select as PR N would.
        match = FORK_PR_RUN_BRANCH.fullmatch(context.get('branch') or '')
        return select_for_pr(result, int(match.group(1)), fetch_pr) if match else result
    if context.get('event') != 'pull_request':
        return result
    prs = context.get('pull_requests', [])
    if len(prs) != 1 or not isinstance(prs[0].get('number'), int):
        raise ValueError('PR-backed execution requires one unambiguous PR association')
    return select_for_pr(result, prs[0]['number'], fetch_pr)

def check_key(workflow, job, tier, cell):
    identity = json.dumps([workflow, job, tier, cell], sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(identity.encode()).hexdigest()[:24]

def mode_label(tier, mode):
    return 'asan+gcov' if mode == 'asan' else 'coverage'

def consumer_axes(consumer, context):
    """Axis values of a catalogue row: literal lists, or {"var": NAME} resolved from context['variables']."""
    variables = {k.upper(): value for k,value in context.get('variables', {}).items()}
    missing = [v['var'] for v in consumer['axes'].values() if isinstance(v,dict) and v['var'].upper() not in variables]
    if missing:
        raise ValueError('consumer matrix variable not set: '+', '.join(missing)+' ('+consumer['workflow']+')')
    return {k: parse_axis(variables[v['var'].upper()]) if isinstance(v,dict) else v for k,v in consumer['axes'].items()}

def make_plan(context, selection, catalogue):
    for field in ('trigger_id', 'trigger_attempt', 'build_id', 'build_attempt'):
        if not isinstance(context.get(field), int) or context[field] <= 0:
            raise ValueError('invalid execution identity: ' + field)
    for field in ('sha', 'control_sha'):
        if not re.fullmatch('[0-9a-f]{40}', context.get(field, '')):
            raise ValueError('invalid ' + field)
    if selection['mode'] not in ('normal', 'asan') or not selection['tiers'] or len(set(selection['tiers'])) != len(selection['tiers']):
        raise ValueError('invalid tier selection')
    if not isinstance(selection.get('epoll', False), bool):
        raise ValueError('invalid epoll selection')
    eid = 't{trigger_id}-a{trigger_attempt}-b{build_id}-a{build_attempt}'.format(**context)
    plan = dict(context, schema=1, execution_id=eid, selection=selection, legs=[], checks=[])
    for tier in selection['tiers']:
        if tier not in TIERS:
            raise ValueError('invalid product tier')
        mode = selection['mode']
        leg = dict(tier=tier, mode=mode, coverage=True,
                   variant=f'ubuntu24-tap-{tier}-{mode}',
                   artifact_name=f'ci-handoff-{eid}-{tier}-{mode}-slim',
                   unit_artifact_name=f'ci-handoff-{eid}-{tier}-{mode}-unit')
        plan['legs'].append(leg)
        plan['checks'].append(dict(key=check_key('CI-builds','builds',tier,{}),workflow='CI-builds',job='builds',
            tier=tier,mode=mode,cell={},groups=[],required=True,applicable=True,
            name=f'CI-builds / builds ({TIERS[tier]}, {mode_label(tier,mode)})'))
        for consumer in catalogue['consumers']:
            if not consumer['automatic'] or tier not in consumer['tiers']:
                continue
            cells = consumer['cells']
            if consumer.get('axes'):
                axes = consumer_axes(consumer, context)
                if any(not isinstance(v,list) or not v for v in axes.values()):
                    raise ValueError('empty/invalid configured consumer matrix: '+consumer['workflow'])
                cells = [dict(zip(axes,values)) for values in itertools.product(*axes.values())]
            for cell in cells:
                cell = dict(cell)
                if 'instance' in consumer: cell['ci_instance'] = consumer['instance']
                groups = consumer.get('applicability_groups', consumer['groups'])
                group_axis = consumer.get('group_axis')
                if group_axis is not None:
                    if not isinstance(group_axis, str) or not isinstance(cell.get(group_axis), str) or not cell[group_axis]:
                        raise ValueError('consumer group_axis requires a nonempty group in every cell')
                    groups = [cell[group_axis]]
                needs_unit = any(g in UNIT_GROUPS for g in groups)
                variants = [cell]
                # ci:epoll repeats a job that runs TAP groups against a daemon, on the same build.
                # worker_engine sets CI_WORKER_ENGINE in the job and keeps its check name and key
                # apart from the normal run. Applicability groups are not executed: they do not count.
                executed = groups if group_axis is not None else consumer['groups']
                if selection.get('epoll') and tier in EPOLL_TIERS and executed and not set(executed) <= NO_DAEMON_GROUPS:
                    variants.append(dict(cell, worker_engine='epoll'))
                for variant in variants:
                    info = ', '.join(str(v) for k,v in variant.items() if k not in ('testdist','ci_instance'))
                    middle = (info + ', ') if info else ''
                    plan['checks'].append(dict(key=check_key(consumer['workflow'],consumer['job'],tier,variant),
                        workflow=consumer['workflow'],job=consumer['job'],tier=tier,mode=mode,cell=variant,
                        groups=groups,required=True,applicable=True,needs_unit_binaries=needs_unit,
                        name=f"{consumer['workflow']} / {consumer['job']} ({TIERS[tier]}, {middle}{mode_label(tier,mode)})"))
    return plan

def validate_manifest(plan):
    if plan.get('schema') != 1:
        raise ValueError('unsupported CI manifest schema')
    expected = 't{trigger_id}-a{trigger_attempt}-b{build_id}-a{build_attempt}'.format(**plan)
    if plan.get('execution_id') != expected:
        raise ValueError('manifest execution identity mismatch')
    if len({c['key'] for c in plan['checks']}) != len(plan['checks']):
        raise ValueError('duplicate logical check')
    for leg in plan['legs']:
        if leg['tier'] not in TIERS or leg['mode'] not in ('normal','asan'):
            raise ValueError('invalid manifest leg')
        if leg['artifact_name'] != f"ci-handoff-{expected}-{leg['tier']}-{leg['mode']}-slim":
            raise ValueError('handoff identity mismatch')
        if leg.get('unit_artifact_name') != f"ci-handoff-{expected}-{leg['tier']}-{leg['mode']}-unit":
            raise ValueError('unit handoff identity mismatch')

def consumer_matrix(plan, workflow, job, instance=None):
    validate_manifest(plan)
    return [dict(c['cell'],tier=c['tier'],mode=c['mode'],coverage=next(l['coverage'] for l in plan['legs'] if l['tier']==c['tier']),
                 check_key=c['key'],check_name=c['name'],check_id=c.get('check_id',0),
                 summary_check_id=plan.get('summary_check_id',0),
                 reporting_repository=plan.get('reporting',{}).get('repository',plan['repository']),
                 execution_id=plan['execution_id'],build_id=plan['build_id'],build_attempt=plan['build_attempt'],
                 artifact_name=next(l['artifact_name'] for l in plan['legs'] if l['tier']==c['tier']),
                 unit_artifact_name=next((l.get('unit_artifact_name') for l in plan['legs'] if l['tier']==c['tier']),None),
                 needs_unit_binaries=c.get('needs_unit_binaries',False))
            for c in plan['checks'] if c['workflow']==workflow and c['job']==job and c['applicable'] and (instance is None or c['cell'].get('ci_instance','run')==instance)]

def version_tuple(version):
    match=re.search(r'(\d+)\.(\d+)(?:\.(\d+))?',version)
    if not match:raise ValueError('invalid binary version')
    return tuple(int(part or 0) for part in match.groups())

def applicable_tests(groups, group, version):
    limit=version_tuple(version)
    return sorted(name for name,tags in groups.items() if group in tags and
                  all(version_tuple(t.split(':',1)[1]) <= limit for t in tags if t.startswith('@proxysql_min_version:')))

def parse_axis(value):
    try: result=json.loads(value)
    except ValueError: result=ast.literal_eval(value)
    if not isinstance(result,list) or any(not isinstance(item,(str,int,float,bool)) for item in result):
        raise ValueError('matrix axis must be a JSON array of scalars')
    return result
