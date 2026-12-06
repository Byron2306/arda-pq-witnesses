#!/usr/bin/env python3
"""Dry-run canary admission for a staged measured generation (read-only).

  python3 tools/gen14_canary_admission.py --manifest /var/lib/arda/projection/measured-<id>.json

Checks every staged row against current host reality (fs-verity state and
digest, content sha256, inode/dev, map headroom) and prints one typed verdict:
ADMIT / REVALIDATE / ESCALATE / REFUSE. Never writes, never loads BPF, never
enables fs-verity. Exit code: 0 ADMIT, 10 REVALIDATE, 20 ESCALATE, 30 REFUSE.

Run it before step 8/9 of ~/arda-gen13-prep/RUNBOOK.md against the re-measured
manifest (out/r12-staged.json) to prove the libraries still match it.

--live-replay needs the explicit flag, root and the pinned maps, and even then
only reaches an executor that refuses: the live mode is designed, not enabled.
"""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'reviewed-runtime'))
from backend.services import canary_admission as ca  # noqa: E402
from backend.services import canary_live_replay as lr  # noqa: E402

EXIT = {ca.ADMIT: 0, ca.REVALIDATE: 10, ca.ESCALATE: 20, ca.REFUSE: 30}


def load(path):
    return json.loads(Path(path).read_text())


def render(result):
    out = [f"canary admission: {result['verdict']}  (rows: {result['row_verdict']}, "
           f"manifest {result['manifest'].get('manifest_id')} gen {result['manifest'].get('generation')})",
           f"  checked {result['checked_rows']} rows: {result['row_counts']}"]
    for f in result['findings']:
        extra = []
        for k in ('actions', 'old_workload_digest', 'current_workload_digest', 'current_verity',
                  'expected_fs_verity_digest', 'detail'):
            if k in f:
                extra.append(f"{k}={f[k]}")
        if 'explanation' in f:
            e = f['explanation']
            extra.append(f"explained_by={e.get('source')}:{e.get('package') or ''}={e.get('version') or ''}")
        out.append(f"  {f['verdict']:<10} {f['path']}  [{f['reason']}]")
        for x in extra:
            out.append(f"               {x}")
    for h in result['headroom']:
        out.append(f"  headroom {h['map']}: {h['verdict']} [{h['reason']}]"
                   + (f" cap={h['capacity']} occ={h['occupied']} need={h['rows_needed']} free_after={h['free_after']}"
                      if 'capacity' in h else ''))
    out.append(f"  evidence_sha256={result['evidence_sha256']}  production_authorized=False")
    return '\n'.join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--manifest', required=True, help='staged manifest, staging request or ledger record JSON')
    ap.add_argument('--remeasured', action='append', default=[], help='re-measured manifest explaining drift')
    ap.add_argument('--deb-digests', action='append', default=[], help='JSON {path:{sha256,package,version}}')
    ap.add_argument('--no-dpkg', action='store_true', help='do not use dpkg md5sums as a drift explanation')
    ap.add_argument('--census-dump', help='map dump JSON for headroom (else headroom is unverified)')
    ap.add_argument('--capacity', type=int, default=8192)
    ap.add_argument('--minimum-free-rows', type=int, default=256)
    ap.add_argument('--reference-identities', help='JSON {path:{inode,device}} from a prior inventory')
    ap.add_argument('--json', action='store_true')
    ap.add_argument('--live-replay', metavar='FLAG', help='designed only; needs ' + lr.LIVE_REPLAY_FLAG)
    args = ap.parse_args(argv)
    manifest = load(args.manifest)
    if args.live_replay is not None:
        try:
            result = lr.run_live_replay(manifest, lr.UnreviewedKernelExecutor(), flag=args.live_replay)
        except lr.LiveReplayRefused as exc:
            print(json.dumps({'live_replay': 'REFUSED', 'reasons': str(exc).split(';')}))
            return 30
        print(json.dumps(result, indent=1, sort_keys=True))
        return EXIT[result['verdict']]
    explainers = [ca.ManifestExplainer(load(p), label='remeasured:' + Path(p).name) for p in args.remeasured]
    for p in args.deb_digests:
        explainers.append(ca.DigestSetExplainer(load(p), label='deb:' + Path(p).name))
    if not args.no_dpkg:
        explainers.append(ca.DpkgExplainer())
    census = None
    if args.census_dump:
        census = ca.MapCensus.from_dump(load(args.census_dump), args.capacity)
    refs = load(args.reference_identities) if args.reference_identities else None
    admission = ca.CanaryAdmission(explainers=explainers, minimum_free_rows=args.minimum_free_rows,
                                   minimum_capacity=args.capacity, reference_identities=refs)
    result = admission.evaluate(manifest, census)
    print(json.dumps(result, indent=1, sort_keys=True) if args.json else render(result))
    return EXIT[result['verdict']]


if __name__ == '__main__':
    raise SystemExit(main())
