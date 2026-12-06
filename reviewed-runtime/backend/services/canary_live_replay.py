"""Throwaway-cgroup live replay (DESIGN + fake-tested orchestration only).

BEAST leaf replay runs a crystal against positives and negatives in a lab
before admission. The Gen14 analogue: before the real selector flip, stage the
same 137 rows under a *throwaway* cgroup with its own scope id, publish a
throwaway selector, and replay

  * 137 positives - every measured path must be ALLOWED inside the cgroup
  * 1 negative control - an unmeasured byte-identical copy on another inode
    must be DENIED (proves the hook is live and keyed by inode/dev, so the
    positives are not passing vacuously)

then retire the throwaway rows (selector -> 0 first, then exact owned keys)
and prove occupancy returned to the pre-replay baseline.

Hard gate: this mode needs root, the pinned ARDA maps and an explicit flag
(``LIVE_REPLAY_FLAG``). It has NOT been run on any host. The only executor in
this tree that touches the kernel is ``UnreviewedKernelExecutor``, which
refuses every call: a real executor must be written and reviewed separately
and must go through the journalled ProjectionCoordinator with its own permit.
Unit tests drive the orchestration with fakes.
"""
import os
from pathlib import Path

from .canary_admission import ADMIT, ESCALATE, REFUSE, manifest_entries, manifest_header

LIVE_REPLAY_FLAG = '--live-replay-i-have-root-and-bpf'
PIN_ROOT = Path('/sys/fs/bpf/arda')
EXPECTED_POSITIVES = 137
SCHEMA = 'arda.canary_live_replay.v1'
BASELINE_KEYS = ('measured_exec_map', 'verity_identity_map', 'selectors_nonzero')


class LiveReplayRefused(ValueError):
    pass


def preconditions(*, flag, euid=None, pin_root=PIN_ROOT, exists=None):
    """Return a list of refusal reasons (empty == allowed to proceed)."""
    euid = os.geteuid() if euid is None else euid
    exists = exists or (lambda p: Path(p).exists())
    reasons = []
    if flag != LIVE_REPLAY_FLAG:
        reasons.append('live_replay_flag_absent')
    if euid != 0:
        reasons.append('live_replay_requires_root')
    if reasons:
        return reasons  # never even stat /sys/fs/bpf without the flag and root
    for pin in ('active_generation_map', 'measured_exec_map', 'verity_identity_map'):
        try:
            present = exists(Path(pin_root) / pin)
        except OSError:
            present = False
        if not present:
            reasons.append('live_replay_requires_bpf_pin:' + pin)
    return reasons


class UnreviewedKernelExecutor:
    """Placeholder for the real kernel executor. Refuses everything."""

    def __getattr__(self, name):
        def refuse(*a, **k):
            raise LiveReplayRefused('live_replay_executor_not_reviewed:' + name)
        return refuse


def run_live_replay(manifest, executor, *, flag=None, euid=None, exists=None,
                    pin_root=PIN_ROOT, expected_positives=EXPECTED_POSITIVES):
    """Orchestrate one replay. Every step is delegated to ``executor``:

    executor.census() -> {'measured_exec_map': n, 'verity_identity_map': n, 'selectors_nonzero': n}
    executor.create_cgroup() -> handle with .scope_id (fresh, never an existing scope)
    executor.stage(handle, entries) -> owned key list (no-overwrite inserts)
    executor.publish(handle, generation)       selector write for the throwaway scope only
    executor.probe(handle, path) -> True if exec/mmap allowed inside the cgroup
    executor.negative_control(handle, entries) -> (path, allowed_bool)
    executor.quarantine(handle)                selector -> 0 (never deleted)
    executor.retire(handle, owned_keys)        exact owned keys only
    executor.destroy_cgroup(handle)
    """
    refusals = preconditions(flag=flag, euid=euid, pin_root=pin_root, exists=exists)
    if refusals:
        raise LiveReplayRefused(';'.join(refusals))
    entries = manifest_entries(manifest)
    header = manifest_header(manifest)
    result = {'schema': SCHEMA, 'manifest': header, 'positives': len(entries), 'failures': [],
              'negative_control': None, 'baseline': None, 'after': None, 'production_authorized': False}
    if len(entries) != expected_positives:
        result.update(verdict=REFUSE, reasons=['positive_count_mismatch'])
        return result
    baseline = executor.census()
    result['baseline'] = baseline
    handle = executor.create_cgroup()
    owned = []
    reasons = []
    try:
        owned = list(executor.stage(handle, entries))
        executor.publish(handle, header['generation'])
        for e in entries:
            if not executor.probe(handle, e['path']):
                result['failures'].append(e['path'])
        control, allowed = executor.negative_control(handle, entries)
        result['negative_control'] = {'path': control, 'allowed': bool(allowed)}
        if result['failures']:
            reasons.append('positive_denied')
        if allowed:
            reasons.append('negative_control_admitted')
    except Exception as exc:  # any executor fault is fail-closed
        reasons.append('replay_fault:' + type(exc).__name__)
    finally:
        teardown = []
        for step in (lambda: executor.quarantine(handle), lambda: executor.retire(handle, owned),
                     lambda: executor.destroy_cgroup(handle)):
            try:
                step()
            except Exception as exc:
                teardown.append(type(exc).__name__)
        after = executor.census()
        result['after'] = after
        if teardown:
            reasons.append('teardown_fault:' + ','.join(teardown))
        # Baseline invariant over allow rows and *live* selectors. The throwaway
        # selector itself stays behind as a 0 deny marker (selectors are never
        # deleted), so total selector count is deliberately not compared.
        if any(after.get(k) != baseline.get(k) for k in BASELINE_KEYS):
            reasons.append('occupancy_not_returned_to_baseline')
    if any(r.startswith(('positive_denied', 'negative_control_admitted', 'replay_fault')) for r in reasons):
        verdict = REFUSE
    elif reasons:
        verdict = ESCALATE
    else:
        verdict = ADMIT
    result.update(verdict=verdict, reasons=reasons)
    return result
