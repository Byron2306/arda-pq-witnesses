#!/usr/bin/env python3
"""Dry-run residency/retire planner over a map dump. Prints; never writes.

  python3 tools/gen14_residency_plan.py --dump maps.json --journal-export rows.json

``maps.json``: {"active_generation_map": [{"key": hex, "value": hex}...],
"measured_exec_map": [...], "verity_identity_map": [...]} (bpftool -j dump
lists per map are accepted too). Leases come from an exported projection
journal (exact inventory keys) and/or a leases JSON. Output lists what would
be retired (selector -> 0 first, then exact owned keys), what is protected
(active generation rows) and diagnostics (unowned rows/selectors).
"""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'reviewed-runtime'))
from backend.services import projection_residency as pr  # noqa: E402


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--dump', required=True)
    ap.add_argument('--journal-export', help='JSON list of ProjectionJournal rows')
    ap.add_argument('--leases', help='JSON list of lease records')
    ap.add_argument('--boot-id', help='default: /proc/sys/kernel/random/boot_id')
    ap.add_argument('--now', type=int, help='epoch seconds for lease expiry')
    ap.add_argument('--live-scopes', help='JSON list of cgroup ids that still exist')
    ap.add_argument('--json', action='store_true')
    args = ap.parse_args(argv)
    leases = []
    if args.journal_export:
        leases += list(pr.ResidencyLedger.from_journal_rows(json.loads(Path(args.journal_export).read_text())).leases.values())
    if args.leases:
        leases += json.loads(Path(args.leases).read_text())
    boot = args.boot_id or Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    live = set(json.loads(Path(args.live_scopes).read_text())) if args.live_scopes else None
    plan = pr.plan_retirement(json.loads(Path(args.dump).read_text()), pr.ResidencyLedger(leases),
                              boot_id=boot, now=args.now, live_scopes=live)
    print(json.dumps(plan, indent=1, sort_keys=True) if args.json else pr.render(plan))
    return 0 if plan['status'] == 'DRY_RUN_OK' else 20


if __name__ == '__main__':
    raise SystemExit(main())
