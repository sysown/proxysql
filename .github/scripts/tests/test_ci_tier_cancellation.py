"""Cancellation must follow PR provenance, not workflow_run's default-branch SHA."""
import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ci_cancel_superseded
from ci_cancel_superseded import (cancel_closed_pr, cancel_superseded, cancel_if_superseded,
                                  cancel_superseded_push)

REPO = 'sysown/proxysql'
OLD, CURRENT, NEWER = 'a'*40, 'b'*40, 'c'*40


def pr(sha=CURRENT, state='open'):
    return dict(number=42, state=state, head=dict(sha=sha, ref='feature/test', repo=dict(full_name=REPO)))


def run(identifier, sha=OLD, event='pull_request', **changes):
    row = dict(id=identifier, event=event, status='in_progress', head_sha=sha,
               head_branch='feature/test', head_repository=dict(full_name=REPO),
               pull_requests=[dict(number=42)], path='.github/workflows/CI-trigger.yml',
               display_title='CI-trigger')
    row.update(changes)
    return row


def push_run(identifier, sha=OLD, branch='v3.0', **changes):
    """A run on a long-lived branch, as produced by a push to that branch."""
    changes.setdefault('event', 'push')
    changes.setdefault('pull_requests', [])
    return run(identifier, sha=sha, head_branch=branch, **changes)


class API:
    repository = REPO

    def __init__(self, runs, current=None, branch_sha=CURRENT, branch='v3.0'):
        self.runs = {row['id']: copy.deepcopy(row) for row in runs}
        self.pr = current or pr()
        self.branch = branch
        self.branch_sha = branch_sha
        self.cancelled = []
        self.reads = 0
        self.advance_on_read = None
        self.reopen_on_read = None
        self.complete_on_cancel = False
        self.failing_cancels = 0

    def pages(self, path, key):
        status = path.split('status=')[1]
        return [copy.deepcopy(row) for row in self.runs.values() if row['status'] == status]

    def request(self, path, method='GET'):
        if path == f'repos/{REPO}/pulls/42':
            self.reads += 1
            if self.reads == self.advance_on_read:
                self.pr = pr(NEWER)
            if self.reads == self.reopen_on_read:
                self.pr['state'] = 'open'
            return copy.deepcopy(self.pr)
        if path == f'repos/{REPO}/commits/{self.branch}':
            self.reads += 1
            if self.reads == self.advance_on_read:
                self.branch_sha = NEWER
            return dict(sha=self.branch_sha)
        identifier = int(path.split('/runs/')[1].split('/')[0])
        if method == 'POST':
            assert path.endswith('/cancel')
            if self.complete_on_cancel:
                self.runs[identifier]['status'] = 'completed'
                raise RuntimeError('already completed')
            if self.failing_cancels:
                self.failing_cancels -= 1
                raise RuntimeError('gh: Server Error (HTTP 502)')
            self.cancelled.append(identifier)
        return copy.deepcopy(self.runs[identifier])


def closed_api(rows):
    """A PR that was merged or closed at CURRENT."""
    return API(rows, current=pr(CURRENT, state='closed'))


class CancellationTests(unittest.TestCase):
    def test_native_pr_cascade_is_cancelled_when_superseded_or_closed(self):
        origin = run(10, status='completed', path='.github/workflows/CI-builds.yml')
        child = run(11, sha='d'*40, event='workflow_run', head_branch='v3.0', pull_requests=[],
                    display_title='feature/test CI-tests '+OLD+' trigger=10/1')
        api = API([origin, child, run(12, CURRENT, path='.github/workflows/CI-builds.yml')])
        self.assertEqual(set(cancel_superseded(api, 42, CURRENT, 99)), {11})
        api = closed_api([origin, child])
        self.assertEqual(set(cancel_closed_pr(api, 42, 99)), {11})

    def test_native_push_cascade_is_cancelled_without_touching_unrelated_push_jobs(self):
        origin = push_run(10, status='completed', path='.github/workflows/CI-builds.yml')
        child = run(11, event='workflow_run', head_branch='v3.0', pull_requests=[],
                    display_title='v3.0 CI-tests '+OLD+' trigger=10/1')
        direct = push_run(12, path='.github/workflows/CI-builds.yml')
        unrelated = push_run(13, path='.github/workflows/CI-package-build.yml')
        api = API([origin, child, direct, unrelated])
        self.assertEqual(set(cancel_superseded_push(api, 'v3.0', CURRENT, 99)), {11, 12})

    def test_old_direct_and_cascade_runs_cancel_but_new_head_is_preserved(self):
        origin = run(10, status='completed')
        child = run(11, sha='d'*40, event='workflow_run', head_branch='v3.0',
                    pull_requests=[], display_title='feature/test CI-tests '+OLD+' trigger=10/1')
        api = API([origin, child, run(12), run(13, CURRENT), run(14, CURRENT, event='push')])
        self.assertEqual(set(cancel_superseded(api, 42, CURRENT, 99)), {11, 12})
        self.assertEqual(set(api.cancelled), {11, 12})

    def test_other_pr_fork_branch_and_manual_runs_are_preserved(self):
        rows = [run(1, pull_requests=[dict(number=43)]),
                run(2, head_repository=dict(full_name='someone/proxysql')),
                run(3, head_branch='other'), run(4, event='workflow_dispatch'),
                run(5, event='schedule'), run(6, event='pull_request_target'),
                run(7, pull_requests=[])]
        api = API(rows)
        self.assertEqual(cancel_superseded(api, 42, CURRENT, 99), [])

    def test_title_alone_cannot_claim_another_prs_cascade(self):
        other = run(10, status='completed', pull_requests=[dict(number=43)])
        child = run(11, event='workflow_run', display_title='feature/test CI-tests '+OLD+' trigger=10/1')
        api = API([other, child])
        self.assertEqual(cancel_superseded(api, 42, CURRENT, 99), [])

    def test_same_branch_push_cascade_is_cancelled_but_manual_origin_is_preserved(self):
        push = run(10, event='push', status='completed', pull_requests=[])
        manual = run(20, event='workflow_dispatch', status='completed')
        push_child = run(11, event='workflow_run', display_title='CI-tests trigger=10/1')
        manual_child = run(21, event='workflow_run', display_title='CI-tests trigger=20/1')
        api = API([push, manual, push_child, manual_child])
        self.assertEqual(cancel_superseded(api, 42, CURRENT, 99), [11])

    def test_cascade_requires_a_real_ci_trigger_and_an_exact_title_suffix(self):
        other = run(10, status='completed', path='.github/workflows/unrelated.yml')
        child = run(11, event='workflow_run', display_title='CI-tests trigger=10/1')
        malformed = run(12, event='workflow_run', display_title='CI-tests trigger=10/1 extra')
        api = API([other, child, malformed])
        self.assertEqual(cancel_superseded(api, 42, CURRENT, 99), [])

    def test_all_active_states_and_same_branch_push_are_cancelled(self):
        states = ['queued', 'in_progress', 'pending', 'waiting', 'requested']
        api = API([run(i+1, status=state) for i, state in enumerate(states)] + [run(20, event='push')])
        self.assertEqual(set(cancel_superseded(api, 42, CURRENT, 99)), {1, 2, 3, 4, 5, 20})

    def test_delayed_event_cannot_cancel_a_newer_commit(self):
        api = API([run(1), run(2, NEWER)], current=pr(NEWER))
        self.assertEqual(cancel_superseded(api, 42, CURRENT, 99), [])

    def test_head_advancing_during_sweep_stops_further_cancellations(self):
        api = API([run(1), run(2)])
        api.advance_on_read = 3
        self.assertEqual(cancel_superseded(api, 42, CURRENT, 99), [1])

    def test_completed_run_racing_cancel_is_harmless(self):
        api = API([run(1)])
        api.complete_on_cancel = True
        self.assertEqual(cancel_superseded(api, 42, CURRENT, 99), [])

    def test_late_old_consumer_cancels_itself_before_artifact_work(self):
        api = API([run(7, event='workflow_run')])
        context = dict(repository=REPO, event='pull_request', sha=OLD, pull_requests=[dict(number=42)])
        with self.assertRaisesRegex(RuntimeError, 'superseded'):
            cancel_if_superseded(context, api, 7)
        self.assertEqual(api.cancelled, [7])

    def test_current_consumer_and_manual_historical_run_are_preserved(self):
        for event, sha in [('pull_request', CURRENT), ('workflow_dispatch', OLD), ('push', OLD)]:
            with self.subTest(event=event):
                api = API([])
                context = dict(repository=REPO, event=event, sha=sha, pull_requests=[dict(number=42)])
                cancel_if_superseded(context, api, 7)
                self.assertEqual(api.cancelled, [])


class PushSweepTests(unittest.TestCase):
    """A push to a long-lived branch must prune that branch's older cascades."""

    def test_older_push_cascade_on_same_branch_is_cancelled(self):
        old = push_run(10, status='completed')
        old_child = push_run(11, event='workflow_run', pull_requests=[],
                             display_title='v3.0 CI-mysql84-g1 '+OLD+' trigger=10/1')
        current = push_run(12, sha=CURRENT)
        current_child = push_run(13, sha=CURRENT, event='workflow_run', pull_requests=[],
                                 display_title='v3.0 CI-mysql84-g1 '+CURRENT+' trigger=12/1')
        api = API([old, old_child, current, current_child])
        self.assertEqual(set(cancel_superseded_push(api, 'v3.0', CURRENT, 99)), {11})
        self.assertEqual(set(api.cancelled), {11})

    def test_other_branch_and_pr_runs_are_preserved(self):
        rows = [push_run(1, branch='v3.1'), push_run(2, branch='release/3.0'),
                run(3, head_branch='feature/test'), push_run(4, event='workflow_dispatch')]
        api = API(rows)
        self.assertEqual(cancel_superseded_push(api, 'v3.0', CURRENT, 99), [])

    def test_sweeper_run_itself_is_never_cancelled(self):
        api = API([push_run(1), push_run(99, event='pull_request_target')])
        self.assertEqual(cancel_superseded_push(api, 'v3.0', CURRENT, 99), [1])

    def test_manual_dispatch_cascade_is_never_swept(self):
        manual = push_run(10, event='workflow_dispatch', status='completed')
        manual_child = push_run(11, event='workflow_run', pull_requests=[],
                                display_title='v3.0 CI-mysql84-g1 trigger=10/1')
        api = API([manual, manual_child])
        self.assertEqual(cancel_superseded_push(api, 'v3.0', CURRENT, 99), [])

    def test_delayed_push_event_cannot_cancel_a_newer_commit(self):
        api = API([push_run(1), push_run(2, NEWER)], branch_sha=NEWER)
        self.assertEqual(cancel_superseded_push(api, 'v3.0', CURRENT, 99), [])

    def test_head_advancing_during_sweep_stops_further_cancellations(self):
        api = API([push_run(1), push_run(2)])
        api.advance_on_read = 2
        self.assertEqual(cancel_superseded_push(api, 'v3.0', CURRENT, 99), [1])

    def test_completed_run_racing_cancel_is_harmless(self):
        api = API([push_run(1)])
        api.complete_on_cancel = True
        self.assertEqual(cancel_superseded_push(api, 'v3.0', CURRENT, 99), [])

    def test_all_active_states_are_swept(self):
        states = ['queued', 'in_progress', 'pending', 'waiting', 'requested']
        rows = [push_run(i + 1, status=state) for i, state in enumerate(states)]
        api = API(rows)
        self.assertEqual(set(cancel_superseded_push(api, 'v3.0', CURRENT, 99)), {1, 2, 3, 4, 5})

    def test_unrelated_push_workflow_is_not_swept(self):
        """Only CI-trigger cascades are superseded CI.

        CI-package-build (and any release/deploy workflow added later) also
        runs on push. Pruning an older commit's cascade must not cancel it
        just because it happens to share the branch and event.
        """
        package = push_run(1, path='.github/workflows/CI-package-build.yml')
        cascade = push_run(2)
        api = API([package, cascade])
        self.assertEqual(cancel_superseded_push(api, 'v3.0', CURRENT, 99), [2])
        self.assertEqual(api.cancelled, [2])


class CancelRetryTests(unittest.TestCase):
    """Cancelling is idempotent, so a transient API error is retried."""

    def setUp(self):
        self.sleeps = []
        self.addCleanup(setattr, ci_cancel_superseded, 'sleep', ci_cancel_superseded.sleep)
        ci_cancel_superseded.sleep = self.sleeps.append

    def test_transient_error_is_retried(self):
        api = API([run(1)])
        api.failing_cancels = 2
        self.assertEqual(cancel_superseded(api, 42, CURRENT, 99), [1])
        self.assertEqual(api.cancelled, [1])
        self.assertEqual(len(self.sleeps), 2)

    def test_state_change_during_retry_stops_the_sweep(self):
        api = closed_api([run(1), run(2)])
        api.failing_cancels = 1
        api.reopen_on_read = 4  # head, pre-check, first POST, then the retry
        self.assertEqual(cancel_closed_pr(api, 42, 99), [])
        self.assertEqual(api.cancelled, [])

    def test_persistent_error_on_an_active_run_is_reported(self):
        api = API([run(1)])
        api.failing_cancels = ci_cancel_superseded.CANCEL_ATTEMPTS
        with self.assertRaisesRegex(RuntimeError, 'HTTP 502'):
            cancel_superseded(api, 42, CURRENT, 99)


class ClosedPRTests(unittest.TestCase):
    """A merged or closed PR cancels all of its CI, its last head included."""

    def test_deleted_source_repository_is_left_alone(self):
        # GitHub returns head.repo as null once the PR's source is deleted.
        for sweeper in (lambda api: cancel_closed_pr(api, 42, 99),
                        lambda api: cancel_superseded(api, 42, CURRENT, 99)):
            api = API([run(1, head_repository=None)],
                      current=dict(pr(CURRENT, state='closed'), head=dict(sha=CURRENT, ref='feature/test', repo=None)))
            self.assertEqual(sweeper(api), [])

    def test_all_runs_of_the_closed_pr_are_cancelled(self):
        # GitHub empties pull_requests once the PR is closed.
        origin = run(10, sha=CURRENT, pull_requests=[], status='completed')
        child = run(11, sha='d'*40, event='workflow_run', head_branch='v3.0', pull_requests=[],
                    display_title='feature/test CI-tests '+CURRENT+' trigger=10/1')
        api = closed_api([origin, child, run(12, pull_requests=[]), run(13, CURRENT)])
        self.assertEqual(set(cancel_closed_pr(api, 42, 99)), {11, 12, 13})

    def test_other_prs_forks_branches_and_push_runs_are_preserved(self):
        rows = [run(1, pull_requests=[dict(number=43)]),
                run(2, head_repository=dict(full_name='someone/proxysql')),
                run(3, head_branch='other'), run(4, event='workflow_dispatch'),
                run(5, event='push', pull_requests=[]), run(6, event='pull_request_target'),
                run(7, path='.github/workflows/unrelated.yml', status='completed'),
                run(8, event='workflow_run', display_title='CI-tests trigger=7/1')]
        api = closed_api(rows)
        self.assertEqual(cancel_closed_pr(api, 42, 99), [])

    def test_reopened_pr_keeps_its_ci(self):
        api = API([run(1), run(2)])
        self.assertEqual(cancel_closed_pr(api, 42, 99), [])

    def test_reopening_during_the_sweep_stops_it(self):
        api = closed_api([run(1), run(2)])
        api.reopen_on_read = 4
        self.assertEqual(cancel_closed_pr(api, 42, 99), [1])


class EntryPointTests(unittest.TestCase):
    """main() dispatches each event to the right sweep (#6843)."""

    def main_with(self, name, event, api):
        with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as f:
            json.dump(event, f)
        self.addCleanup(os.unlink, f.name)
        env = dict(GITHUB_EVENT_NAME=name, GITHUB_EVENT_PATH=f.name,
                   GITHUB_REPOSITORY=REPO, GITHUB_RUN_ID='99')
        out = io.StringIO()
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(ci_cancel_superseded, 'GitHubAPI', lambda repository: api), \
                contextlib.redirect_stdout(out):
            ci_cancel_superseded.main()
        return out.getvalue()

    @staticmethod
    def pr_event(action, sha=CURRENT, head_repo=REPO):
        return dict(action=action, number=42,
                    pull_request=dict(number=42, head=dict(sha=sha, ref='feature/test',
                                                           repo=head_repo and dict(full_name=head_repo))))

    def test_pull_request_sweeps_like_pull_request_target(self):
        for name in ('pull_request', 'pull_request_target'):
            for action in ('opened', 'reopened', 'synchronize'):
                with self.subTest(event=name, action=action):
                    api = API([run(1), run(2, CURRENT)])
                    self.main_with(name, self.pr_event(action), api)
                    self.assertEqual(api.cancelled, [1])

    def test_closed_pull_request_cancels_all_of_its_ci(self):
        for name in ('pull_request', 'pull_request_target'):
            with self.subTest(event=name):
                api = closed_api([run(1), run(2, CURRENT)])
                self.main_with(name, self.pr_event('closed'), api)
                self.assertEqual(set(api.cancelled), {1, 2})

    def test_fork_pull_request_warns_and_touches_nothing(self):
        # A fork PR's pull_request token is read-only: no request may be made.
        for head_repo in ('someone/proxysql', None):
            with self.subTest(head_repo=head_repo):
                api = mock.Mock(spec=['request', 'pages', 'repository'])
                out = self.main_with('pull_request', self.pr_event('synchronize', head_repo=head_repo), api)
                self.assertIn('::warning', out)
                self.assertIn('fork', out)
                api.request.assert_not_called()
                api.pages.assert_not_called()

    def test_fork_pull_request_target_is_still_swept(self):
        # pull_request_target gets a write token even for forks.
        api = API([run(1, head_repository=dict(full_name='someone/proxysql'))],
                  current=dict(pr(), head=dict(sha=CURRENT, ref='feature/test',
                                               repo=dict(full_name='someone/proxysql'))))
        self.main_with('pull_request_target', self.pr_event('synchronize', head_repo='someone/proxysql'), api)
        self.assertEqual(api.cancelled, [1])

    def test_unsupported_event_is_still_rejected(self):
        with self.assertRaises(ValueError):
            self.main_with('schedule', {}, API([]))


if __name__ == '__main__':
    unittest.main()
