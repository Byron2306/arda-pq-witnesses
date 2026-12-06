"""Arm-style residency and retire for postboot cohort rows and stale selectors.

BRACHIUM ``Arms.retract(name)`` closes exactly the readers one arm opened and
nothing else. D3.3 (Valinor-D3.3/DESIGN.md, writer contract 4-6) asks the same
of the postboot writer: bind the exact key bytes a transaction inserted, treat
keys present before the transaction as *not owned*, and on exit retire the
selector first (readback), then the exact owned keys (readback).

This module formalises that as leases and a pure planner:

  lease   = {lease_id, owner, scope_id, generation, boot_id, expires_at,
             state: held|released, owned_keys: {map: [hex,...]}}
  retire  = on transition (released, or expired) of a lease whose selector is
            not the scope's live generation.

Fail-closed rules (never relaxed here):
  * a selector is never deleted; retiring it means publishing 0 (deny marker)
  * rows of a scope's *active* generation are never touched
  * only exact owned keys are retired; unowned residue is diagnostic only
  * cross-boot intents and unowned selectors are diagnostics, never actions

Invariant: occupancy after retirement == baseline + rows of still-resident
leases, where baseline = rows owned by no lease. A plan that cannot satisfy
it is ESCALATE.

Pure userspace: input is a map dump (JSON), output is a plan. Nothing here
opens /sys/fs/bpf or writes a map. Execution, if ever approved, goes through
ProjectionCoordinator (quarantine / collect) with a permit per step.
"""
import json
import struct

ROW_MAPS = ('measured_exec_map', 'verity_identity_map')
SELECTOR_MAP = 'active_generation_map'
SCHEMA = 'arda.residency_plan.v1'


def _hex(value):
    if isinstance(value, str):
        return bytes.fromhex(value.replace('0x', '').replace(' ', '')).hex()
    if isinstance(value, list):  # bpftool -j: ["0x01","0x00",...]
        return bytes(int(b, 16) if isinstance(b, str) else int(b) for b in value).hex()
    raise ValueError('map_dump_key_shape')


def load_dump(document):
    """Normalise a dump to {map: {key_hex: value_hex}}.

    Accepts {map: [{"key": hex|bytes-list, "value": ...}, ...]} (our format or
    one bpftool -j dump per map) and {map: {key_hex: value_hex}}.
    """
    out = {}
    for name in (SELECTOR_MAP,) + ROW_MAPS:
        rows = document.get(name) or []
        if isinstance(rows, dict):
            out[name] = {_hex(k): _hex(v) for k, v in rows.items()}
        else:
            out[name] = {_hex(r['key']): _hex(r['value']) for r in rows}
    return out


def decode_selector(key_hex, value_hex):
    return struct.unpack('<Q', bytes.fromhex(key_hex))[0], struct.unpack('<Q', bytes.fromhex(value_hex))[0]


def row_owner(key_hex):
    raw = bytes.fromhex(key_hex)
    if len(raw) < 16:
        raise ValueError('projection_key_size')
    return struct.unpack_from('<QQ', raw)


def measured_key(scope, generation, inode, dev):
    return struct.pack('<QQQI4x', scope, generation, inode, dev).hex()


class ResidencyLedger:
    """Owner + lease tracking. Only keys absent before insert become owned."""

    def __init__(self, leases=None):
        self.leases = {l['lease_id']: dict(l) for l in (leases or [])}

    def acquire(self, lease_id, *, owner, scope_id, generation, boot_id, expires_at=None):
        if lease_id in self.leases:
            raise ValueError('lease_exists')
        for l in self.leases.values():
            if l['state'] == 'held' and l['scope_id'] == scope_id:
                # Refuse an existing selector rather than claiming its ownership.
                raise ValueError('scope_already_leased')
        self.leases[lease_id] = dict(lease_id=lease_id, owner=owner, scope_id=scope_id,
                                     generation=generation, boot_id=boot_id, expires_at=expires_at,
                                     state='held', owned_keys={m: [] for m in ROW_MAPS})
        return self.leases[lease_id]

    def record_insert(self, lease_id, map_name, key_hex, *, present_before):
        lease = self.leases[lease_id]
        if lease['state'] != 'held':
            raise ValueError('lease_not_held')
        if map_name not in ROW_MAPS or row_owner(key_hex) != (lease['scope_id'], lease['generation']):
            raise ValueError('insert_outside_lease_keyspace')
        if present_before:
            return False  # pre-existing keys are never owned
        lease['owned_keys'][map_name].append(key_hex)
        return True

    def release(self, lease_id):
        """The transition: the owner is done; rows become retire candidates."""
        self.leases[lease_id]['state'] = 'released'

    @classmethod
    def from_journal_rows(cls, rows, *, owner='projection_journal'):
        """Leases from exported ProjectionJournal rows (exact inventory keys)."""
        leases = []
        for r in rows:
            plan, inv = r.get('plan') or {}, r.get('inventory')
            if plan.get('action') not in {'activate', 'rollback', 'restore'} or not inv:
                continue
            keys = {m: [] for m in ROW_MAPS}
            for row in inv.get('rows', []):
                if row.get('map') in keys:
                    keys[row['map']].append(_hex(row['key']))
            leases.append(dict(lease_id=r['txid'], owner=f"{owner}:{plan['action']}",
                               scope_id=plan['scope_id'], generation=plan['generation'],
                               boot_id=r.get('boot_id'), expires_at=None,
                               state='held' if r.get('phase') == 'COMMITTED' else 'released',
                               owned_keys=keys))
        return cls(leases)

    def to_json(self):
        return json.dumps(sorted(self.leases.values(), key=lambda l: l['lease_id']), indent=1, sort_keys=True)


def plan_retirement(dump, ledger, *, boot_id, now=None, live_scopes=None):
    """Pure planner. Returns a dry-run plan; performs nothing."""
    maps = load_dump(dump)
    selectors = dict(decode_selector(k, v) for k, v in maps[SELECTOR_MAP].items())
    present = {m: set(maps[m]) for m in ROW_MAPS}
    groups = {}
    for m in ROW_MAPS:
        for k in present[m]:
            groups.setdefault(row_owner(k), {n: set() for n in ROW_MAPS})[m].add(k)

    def lease_state(lease):
        if lease['state'] == 'released':
            return 'released'
        if lease.get('expires_at') is not None and now is not None and now >= lease['expires_at']:
            return 'expired'
        if live_scopes is not None and lease['scope_id'] not in live_scopes:
            return 'scope_gone'
        return 'held'

    by_owner = {}
    for lease in ledger.leases.values():
        by_owner.setdefault((lease['scope_id'], lease['generation']), []).append(lease)

    units, protected, diagnostics = [], [], []
    owned_all = {m: set() for m in ROW_MAPS}
    resident_owned = {m: set() for m in ROW_MAPS}
    retire_keys = {m: set() for m in ROW_MAPS}

    for lease in ledger.leases.values():
        for m in ROW_MAPS:
            owned_all[m] |= set(lease['owned_keys'].get(m, [])) & present[m]

    for (scope, gen), keys in sorted(groups.items()):
        active = selectors.get(scope)
        count = sum(len(v) for v in keys.values())
        if active is not None and active == gen and gen != 0:
            protected.append({'scope_id': scope, 'generation': gen, 'rows': count,
                              'reason': 'active_generation_rows_never_touched'})
            for lease in by_owner.get((scope, gen), []):
                for m in ROW_MAPS:
                    resident_owned[m] |= set(lease['owned_keys'].get(m, [])) & present[m]
            continue
        leases = by_owner.get((scope, gen), [])
        if not leases:
            diagnostics.append({'scope_id': scope, 'generation': gen, 'rows': count,
                                'reason': 'unowned_rows_diagnostic_only'})
            continue
        for lease in leases:
            owned = {m: set(lease['owned_keys'].get(m, [])) & present[m] for m in ROW_MAPS}
            if lease.get('boot_id') != boot_id:
                diagnostics.append({'lease_id': lease['lease_id'], 'scope_id': scope, 'generation': gen,
                                    'reason': 'cross_boot_intent_never_replayed'})
                continue
            st = lease_state(lease)
            if st == 'held':
                for m in ROW_MAPS:
                    resident_owned[m] |= owned[m]
                continue
            # The selector is absent, 0, or points at another generation: these
            # rows are inactive. Only the exact owned keys are retired; the
            # selector of another generation is not ours to change.
            steps = []
            steps.append({'op': 'collect_exact_owned_keys', 'action': 'collect', 'scope_id': scope,
                          'generation': gen, 'txid': lease['lease_id'],
                          'keys': {m: sorted(owned[m]) for m in ROW_MAPS}})
            steps.append({'op': 'readback_keys_absent'})
            units.append({'lease_id': lease['lease_id'], 'owner': lease['owner'], 'trigger': st,
                          'scope_id': scope, 'generation': gen,
                          'retire_rows': sum(len(v) for v in owned.values()), 'steps': steps})
            for m in ROW_MAPS:
                retire_keys[m] |= owned[m]
        residue = {m: keys[m] - owned_all[m] for m in ROW_MAPS}
        if any(residue.values()):
            diagnostics.append({'scope_id': scope, 'generation': gen,
                                'rows': sum(len(v) for v in residue.values()),
                                'reason': 'unowned_residue_in_leased_keyspace_not_touched'})

    # Stale selectors: a live (non-zero) selector whose own lease transitioned.
    for scope, gen in sorted(selectors.items()):
        if gen == 0:
            continue
        leases = [l for l in by_owner.get((scope, gen), []) if l.get('boot_id') == boot_id]
        if not leases:
            continue  # unowned selector: diagnostic counted below, never touched
        if all(lease_state(l) != 'held' for l in leases):
            unit = {'lease_id': leases[-1]['lease_id'], 'owner': leases[-1]['owner'],
                    'trigger': lease_state(leases[-1]), 'scope_id': scope, 'generation': gen,
                    'retire_rows': 0, 'steps': [
                        {'op': 'quarantine_selector_to_zero', 'action': 'quarantine', 'scope_id': scope,
                         'generation': gen, 'note': 'selector is never deleted'},
                        {'op': 'readback_selector_is_zero'},
                        {'op': 'then_collect_in_next_permitted_transition', 'note':
                         'rows of this generation become inactive only after readback'}]}
            units.insert(0, unit)
    unowned_selectors = sum(1 for s, g in selectors.items() if g != 0 and not by_owner.get((s, g)))

    before = {m: len(present[m]) for m in ROW_MAPS}
    baseline = {m: len(present[m] - owned_all[m]) for m in ROW_MAPS}
    predicted = {m: len(present[m] - retire_keys[m]) for m in ROW_MAPS}
    expected = {m: baseline[m] + len(resident_owned[m] - retire_keys[m]) for m in ROW_MAPS}
    # Owned rows that are neither still resident nor retired are a leak (for
    # example a cross-boot intent that may not be replayed): the invariant
    # fails and the plan escalates instead of guessing.
    leaked = {m: len(owned_all[m] - resident_owned[m] - retire_keys[m]) for m in ROW_MAPS}
    invariant = predicted == expected
    status = 'DRY_RUN_OK' if invariant else 'ESCALATE'
    return {
        'schema': SCHEMA, 'status': status, 'dry_run': True, 'boot_id': boot_id,
        'occupancy': {'before': before, 'baseline_unowned': baseline, 'predicted_after': predicted,
                      'expected_after': expected, 'leaked_owned_rows': leaked,
                      'invariant_occupancy_returns_to_baseline': invariant},
        'selectors': {'total': len(selectors), 'zero': sum(1 for g in selectors.values() if g == 0),
                      'unowned_nonzero_diagnostic': unowned_selectors},
        'retire_units': units, 'protected': protected, 'diagnostics': diagnostics,
        'rules': ['never_delete_selector', 'quarantine_to_zero', 'never_touch_active_generation_rows',
                  'exact_owned_keys_only', 'selector_first_then_keys'],
        'production_authorized': False,
    }


def verify_after(plan, after_dump):
    """After a real transition: did occupancy land exactly where the plan said?"""
    maps = load_dump(after_dump)
    got = {m: len(maps[m]) for m in ROW_MAPS}
    return {'expected_after': plan['occupancy']['expected_after'], 'observed_after': got,
            'ok': got == plan['occupancy']['expected_after']}


def render(plan):
    o = plan['occupancy']
    lines = [f"residency plan ({plan['status']}, dry run, boot {plan['boot_id']})",
             f"  occupancy before={o['before']} baseline_unowned={o['baseline_unowned']}",
             f"  predicted_after={o['predicted_after']} expected_after={o['expected_after']} "
             f"invariant={'OK' if o['invariant_occupancy_returns_to_baseline'] else 'VIOLATED'}",
             f"  selectors total={plan['selectors']['total']} zero={plan['selectors']['zero']} "
             f"unowned_nonzero(diagnostic)={plan['selectors']['unowned_nonzero_diagnostic']}"]
    for u in plan['retire_units']:
        lines.append(f"  WOULD RETIRE lease={u['lease_id']} owner={u['owner']} trigger={u['trigger']} "
                     f"scope={u['scope_id']} gen={u['generation']} rows={u['retire_rows']}")
        for s in u['steps']:
            lines.append(f"      - {s['op']}")
    for p in plan['protected']:
        lines.append(f"  PROTECTED scope={p['scope_id']} gen={p['generation']} rows={p['rows']} ({p['reason']})")
    for d in plan['diagnostics']:
        lines.append(f"  DIAGNOSTIC {json.dumps(d, sort_keys=True)}")
    return '\n'.join(lines)
