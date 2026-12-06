"""Arm-style residency and retire planner: pure userspace, fake map dumps."""
import contextlib
import io
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'reviewed-runtime'))
from backend.services import projection_residency as pr  # noqa: E402

BOOT = 'boot-a'


def sel(scope, gen):
    return {'key': struct.pack('<Q', scope).hex(), 'value': struct.pack('<Q', gen).hex()}


def vkey(scope, gen, i):
    return struct.pack('<QQHH64s4x', scope, gen, 1, 32, bytes([i % 256]) * 32 + bytes(32)).hex()


def rows(scope, gen, n):
    m = [pr.measured_key(scope, gen, 1000 + i, 66309) for i in range(n)]
    v = [vkey(scope, gen, i) for i in range(n)]
    return m, v


def dump(selectors, groups):
    d = {'active_generation_map': [sel(s, g) for s, g in selectors],
         'measured_exec_map': [], 'verity_identity_map': []}
    for m, v in groups:
        d['measured_exec_map'] += [{'key': k, 'value': '01000000'} for k in m]
        d['verity_identity_map'] += [{'key': k, 'value': '01000000'} for k in v]
    return d


def lease(lid, scope, gen, m, v, *, state='held', boot=BOOT, expires=None, owner='postboot'):
    return dict(lease_id=lid, owner=owner, scope_id=scope, generation=gen, boot_id=boot, expires_at=expires,
                state=state, owned_keys={'measured_exec_map': list(m), 'verity_identity_map': list(v)})


class ResidencyTests(unittest.TestCase):
    def setUp(self):
        self.ring0 = rows(3144, 12, 133)            # active ring0 gen12: protected
        self.pb1 = rows(5001, 12, 133)              # postboot cohort, released
        self.pb2 = rows(5002, 12, 133)              # postboot cohort, still held
        self.legacy = rows(4000, 7, 50)             # unowned legacy rows
        self.d = dump([(3144, 12), (5001, 0), (5002, 12), (4000, 0), (6000, 9)],
                      [self.ring0, self.pb1, self.pb2, self.legacy])

    def plan(self, leases, **kw):
        return pr.plan_retirement(self.d, pr.ResidencyLedger(leases), boot_id=BOOT, **kw)

    def test_released_cohort_is_retired_exactly_and_occupancy_returns_to_baseline(self):
        p = self.plan([lease('pb1', 5001, 12, *self.pb1, state='released'), lease('pb2', 5002, 12, *self.pb2)])
        self.assertEqual(p['status'], 'DRY_RUN_OK')
        unit = [u for u in p['retire_units'] if u['lease_id'] == 'pb1']
        self.assertEqual(len(unit), 1)
        self.assertEqual(unit[0]['retire_rows'], 266)
        keys = unit[0]['steps'][0]['keys']
        self.assertEqual(sorted(keys['measured_exec_map']), sorted(self.pb1[0]))
        o = p['occupancy']
        self.assertTrue(o['invariant_occupancy_returns_to_baseline'])
        self.assertEqual(o['before']['measured_exec_map'], 133 * 3 + 50)
        self.assertEqual(o['baseline_unowned']['measured_exec_map'], 133 + 50)   # ring0 + legacy unowned
        self.assertEqual(o['predicted_after']['measured_exec_map'], 133 + 50 + 133)  # + pb2 still held

    def test_active_generation_rows_are_never_touched_even_if_lease_released(self):
        p = self.plan([lease('ring', 3144, 12, *self.ring0, state='released')])
        self.assertTrue(any(x['scope_id'] == 3144 for x in p['protected']))
        self.assertFalse(any(u['scope_id'] == 3144 and u['retire_rows'] for u in p['retire_units']))

    def test_stale_selector_is_quarantined_to_zero_never_deleted(self):
        p = self.plan([lease('pb2', 5002, 12, *self.pb2, state='released')])
        q = [u for u in p['retire_units'] if u['steps'][0]['op'] == 'quarantine_selector_to_zero']
        self.assertEqual([u['scope_id'] for u in q], [5002])
        self.assertEqual(q[0]['steps'][1]['op'], 'readback_selector_is_zero')
        self.assertIn('never_delete_selector', p['rules'])
        text = json.dumps(p)
        self.assertNotIn('delete_selector', text.replace('never_delete_selector', ''))
        # its rows are protected until the selector reads back 0
        self.assertTrue(any(x['scope_id'] == 5002 for x in p['protected']))

    def test_expiry_and_dead_scope_are_transitions(self):
        p = self.plan([lease('pb1', 5001, 12, *self.pb1, expires=100)], now=200)
        self.assertEqual(p['retire_units'][0]['trigger'], 'expired')
        p = self.plan([lease('pb1', 5001, 12, *self.pb1)], live_scopes={3144})
        self.assertEqual(p['retire_units'][0]['trigger'], 'scope_gone')
        p = self.plan([lease('pb1', 5001, 12, *self.pb1, expires=100)], now=50)
        self.assertEqual(p['retire_units'], [])

    def test_unowned_rows_and_selectors_are_diagnostic_only(self):
        p = self.plan([])
        self.assertEqual(p['retire_units'], [])
        reasons = {d['reason'] for d in p['diagnostics']}
        self.assertIn('unowned_rows_diagnostic_only', reasons)
        self.assertEqual(p['selectors']['unowned_nonzero_diagnostic'], 3)  # 3144, 5002, 6000

    def test_pre_existing_keys_are_never_owned_and_residue_untouched(self):
        led = pr.ResidencyLedger()
        led.acquire('pb1', owner='postboot', scope_id=5001, generation=12, boot_id=BOOT)
        m, v = self.pb1
        for k in m[:100]:
            self.assertTrue(led.record_insert('pb1', 'measured_exec_map', k, present_before=False))
        for k in m[100:]:
            self.assertFalse(led.record_insert('pb1', 'measured_exec_map', k, present_before=True))
        for k in v:
            led.record_insert('pb1', 'verity_identity_map', k, present_before=False)
        led.release('pb1')
        p = pr.plan_retirement(self.d, led, boot_id=BOOT)
        self.assertEqual(p['retire_units'][0]['retire_rows'], 100 + 133)
        self.assertIn('unowned_residue_in_leased_keyspace_not_touched', {d['reason'] for d in p['diagnostics']})
        with self.assertRaises(ValueError):
            led.record_insert('pb1', 'measured_exec_map', m[0], present_before=False)  # released

    def test_lease_keyspace_and_scope_exclusivity(self):
        led = pr.ResidencyLedger()
        led.acquire('a', owner='postboot', scope_id=1, generation=2, boot_id=BOOT)
        with self.assertRaisesRegex(ValueError, 'scope_already_leased'):
            led.acquire('b', owner='other', scope_id=1, generation=3, boot_id=BOOT)
        with self.assertRaisesRegex(ValueError, 'insert_outside_lease_keyspace'):
            led.record_insert('a', 'measured_exec_map', pr.measured_key(1, 9, 1, 1), present_before=False)
        with self.assertRaisesRegex(ValueError, 'insert_outside_lease_keyspace'):
            led.record_insert('a', 'active_generation_map', pr.measured_key(1, 2, 1, 1), present_before=False)

    def test_cross_boot_intent_is_never_replayed_and_breaks_invariant(self):
        p = self.plan([lease('old', 5001, 12, *self.pb1, state='released', boot='boot-z')])
        self.assertEqual(p['retire_units'], [])
        self.assertIn('cross_boot_intent_never_replayed', {d['reason'] for d in p['diagnostics']})
        self.assertEqual(p['status'], 'ESCALATE')
        self.assertEqual(p['occupancy']['leaked_owned_rows']['measured_exec_map'], 133)

    def test_journal_rows_become_exact_leases(self):
        m, v = self.pb1
        jrows = [{'txid': 't1', 'boot_id': BOOT, 'phase': 'ABORTED',
                  'plan': {'action': 'restore', 'scope_id': 5001, 'generation': 12},
                  'inventory': {'rows': [{'map': 'measured_exec_map', 'key': k} for k in m]
                                + [{'map': 'verity_identity_map', 'key': k} for k in v]}},
                 {'txid': 't2', 'boot_id': BOOT, 'phase': 'COMMITTED',
                  'plan': {'action': 'quarantine', 'scope_id': 1, 'generation': 1}, 'inventory': None}]
        led = pr.ResidencyLedger.from_journal_rows(jrows)
        self.assertEqual(list(led.leases), ['t1'])
        p = pr.plan_retirement(self.d, led, boot_id=BOOT)
        self.assertEqual(p['retire_units'][0]['steps'][0]['action'], 'collect')
        self.assertEqual(p['retire_units'][0]['retire_rows'], 266)

    def test_verify_after_and_bpftool_dump_format(self):
        p = self.plan([lease('pb1', 5001, 12, *self.pb1, state='released')])
        after = dump([], [self.ring0, self.pb2, self.legacy])
        self.assertTrue(pr.verify_after(p, after)['ok'])
        self.assertFalse(pr.verify_after(p, self.d)['ok'])
        k = bytes.fromhex(self.pb1[0][0])
        bt = {'measured_exec_map': [{'key': [f'0x{b:02x}' for b in k], 'value': ['0x01', '0x00', '0x00', '0x00']}]}
        self.assertEqual(list(pr.load_dump(bt)['measured_exec_map']), [k.hex()])

    def test_cli_dry_run_prints_plan(self):
        from tools import gen14_residency_plan as cli
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        dp = Path(tmp.name) / 'd.json'; dp.write_text(json.dumps(self.d))
        lp = Path(tmp.name) / 'l.json'
        lp.write_text(json.dumps([lease('pb1', 5001, 12, *self.pb1, state='released')]))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = cli.main(['--dump', str(dp), '--leases', str(lp), '--boot-id', BOOT])
        self.assertEqual(code, 0)
        self.assertIn('WOULD RETIRE lease=pb1', out.getvalue())
        self.assertIn('PROTECTED scope=3144', out.getvalue())


if __name__ == '__main__':
    unittest.main()
