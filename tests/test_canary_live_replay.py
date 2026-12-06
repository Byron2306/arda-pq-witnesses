"""Throwaway-cgroup live replay orchestration, with fakes only (never run live)."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'reviewed-runtime'))
from backend.services import canary_live_replay as lr  # noqa: E402

PATHS = [f'/usr/bin/t{i}' for i in range(137)]
MANIFEST = {'manifest_id': 'm14', 'generation': 14, 'entries': [{'path': p} for p in PATHS]}
OK = dict(flag=lr.LIVE_REPLAY_FLAG, euid=0, exists=lambda p: True)


class FakeExecutor:
    def __init__(self, deny=(), negative_allowed=False, leak=0, fault=None):
        self.rows = {'measured_exec_map': 990, 'verity_identity_map': 990, 'selectors_nonzero': 12}
        self.deny, self.negative_allowed, self.leak, self.fault = set(deny), negative_allowed, leak, fault
        self.log = []

    def census(self):
        self.log.append('census'); return dict(self.rows)

    def create_cgroup(self):
        self.log.append('create'); return type('H', (), {'scope_id': 99999})()

    def stage(self, handle, entries):
        self.log.append('stage')
        if self.fault == 'stage': raise RuntimeError('boom')
        self.rows['measured_exec_map'] += len(entries); self.rows['verity_identity_map'] += len(entries)
        return [('m', i) for i in range(len(entries))]

    def publish(self, handle, generation):
        self.log.append('publish'); self.rows['selectors_nonzero'] += 1

    def probe(self, handle, path):
        return path not in self.deny

    def negative_control(self, handle, entries):
        self.log.append('negative'); return '/tmp/unmeasured-copy', self.negative_allowed

    def quarantine(self, handle):
        self.log.append('quarantine'); self.rows['selectors_nonzero'] -= 1

    def retire(self, handle, owned):
        self.log.append('retire')
        n = len(owned) - self.leak
        self.rows['measured_exec_map'] -= n; self.rows['verity_identity_map'] -= n

    def destroy_cgroup(self, handle):
        self.log.append('destroy')


class LiveReplayTests(unittest.TestCase):
    def test_gate_needs_flag_root_and_bpf_pins(self):
        ex = FakeExecutor()
        with self.assertRaisesRegex(lr.LiveReplayRefused, 'live_replay_flag_absent'):
            lr.run_live_replay(MANIFEST, ex, flag=None, euid=0, exists=lambda p: True)
        with self.assertRaisesRegex(lr.LiveReplayRefused, 'live_replay_requires_root'):
            lr.run_live_replay(MANIFEST, ex, flag=lr.LIVE_REPLAY_FLAG, euid=1000, exists=lambda p: True)
        with self.assertRaisesRegex(lr.LiveReplayRefused, 'live_replay_requires_bpf_pin'):
            lr.run_live_replay(MANIFEST, ex, flag=lr.LIVE_REPLAY_FLAG, euid=0, exists=lambda p: False)
        self.assertEqual(ex.log, [])  # refused before any executor call

    def test_no_flag_never_probes_bpf_filesystem(self):
        probed = []
        refusals = lr.preconditions(flag=None, euid=1000, exists=lambda p: probed.append(p) or True)
        self.assertEqual(refusals, ['live_replay_flag_absent', 'live_replay_requires_root'])
        self.assertEqual(probed, [])
        refusals = lr.preconditions(flag=lr.LIVE_REPLAY_FLAG, euid=1000, exists=lambda p: probed.append(p) or True)
        self.assertEqual((refusals, probed), (['live_replay_requires_root'], []))

    def test_137_positives_and_denied_negative_admit_and_return_to_baseline(self):
        ex = FakeExecutor()
        r = lr.run_live_replay(MANIFEST, ex, **OK)
        self.assertEqual(r['verdict'], 'ADMIT', r['reasons'])
        self.assertEqual(r['positives'], 137)
        self.assertEqual(r['after'], r['baseline'])
        self.assertEqual(ex.log[-4:], ['quarantine', 'retire', 'destroy', 'census'])
        self.assertLess(ex.log.index('quarantine'), ex.log.index('retire'))  # selector first

    def test_denied_positive_refuses_and_still_tears_down(self):
        ex = FakeExecutor(deny={PATHS[7]})
        r = lr.run_live_replay(MANIFEST, ex, **OK)
        self.assertEqual((r['verdict'], r['failures']), ('REFUSE', [PATHS[7]]))
        self.assertIn('destroy', ex.log)

    def test_admitted_negative_control_refuses(self):
        r = lr.run_live_replay(MANIFEST, FakeExecutor(negative_allowed=True), **OK)
        self.assertEqual(r['verdict'], 'REFUSE')
        self.assertIn('negative_control_admitted', r['reasons'])

    def test_leaked_rows_escalate_on_baseline_invariant(self):
        r = lr.run_live_replay(MANIFEST, FakeExecutor(leak=1), **OK)
        self.assertEqual(r['verdict'], 'ESCALATE')
        self.assertIn('occupancy_not_returned_to_baseline', r['reasons'])

    def test_executor_fault_is_fail_closed(self):
        r = lr.run_live_replay(MANIFEST, FakeExecutor(fault='stage'), **OK)
        self.assertEqual(r['verdict'], 'REFUSE')
        self.assertTrue(any(x.startswith('replay_fault') for x in r['reasons']))

    def test_wrong_positive_count_refuses_before_touching_kernel(self):
        ex = FakeExecutor()
        r = lr.run_live_replay(dict(MANIFEST, entries=MANIFEST['entries'][:5]), ex, **OK)
        self.assertEqual(r['verdict'], 'REFUSE'); self.assertEqual(ex.log, [])

    def test_shipped_kernel_executor_refuses_everything(self):
        with self.assertRaisesRegex(lr.LiveReplayRefused, 'live_replay_executor_not_reviewed:census'):
            lr.run_live_replay(MANIFEST, lr.UnreviewedKernelExecutor(), **OK)


if __name__ == '__main__':
    unittest.main()
