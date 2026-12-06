#!/usr/bin/env python3
"""Opt-in v2 Merkle-DAG manifest root, delta and inclusion proofs (read-only).

  root  DOC                 flat artifact_root_sha256 + artifact_dag_root_sha256
  delta OLD NEW [--field F] changed leaves between two manifests/requests
  prove DOC PATH            inclusion proof for one entry
  verify ROOT PATH DIGEST PROOF.json

DOC may be a staging request (deployment.artifacts, sha256 digests) or a
measured manifest (entries; --field fs_verity_digest|workload_digest).
The flat root is unchanged and remains what witnesses sign.
"""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from arda_quorum import manifest_dag as md  # noqa: E402


def leaves(path, field):
    doc = json.loads(Path(path).read_text())
    if isinstance(doc.get('deployment'), dict) and field == 'artifacts':
        return doc['deployment']['artifacts']
    return md.manifest_leaves(doc, 'fs_verity_digest' if field == 'artifacts' else field)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    for name, extra in (('root', ['doc']), ('delta', ['old', 'new']), ('prove', ['doc', 'path'])):
        p = sub.add_parser(name)
        for e in extra:
            p.add_argument(e)
        p.add_argument('--field', default='artifacts',
                       help='artifacts (request) | fs_verity_digest | workload_digest (manifest entries)')
    v = sub.add_parser('verify')
    for e in ('root', 'path', 'digest', 'proof'):
        v.add_argument(e)
    a = ap.parse_args(argv)
    if a.cmd == 'root':
        lv = leaves(a.doc, a.field)
        out = md.bindings_v2(lv) if a.field == 'artifacts' else {
            'artifact_dag_root_sha256': md.artifact_dag_root_sha256(lv), 'leaves': len(lv)}
    elif a.cmd == 'delta':
        out = md.delta(leaves(a.old, a.field), leaves(a.new, a.field))
    elif a.cmd == 'prove':
        out = md.prove(leaves(a.doc, a.field), a.path)
    else:
        ok = md.verify_proof(a.root, a.path, a.digest, json.loads(Path(a.proof).read_text()))
        print(json.dumps({'verified': ok}))
        return 0 if ok else 1
    print(json.dumps(out, indent=1, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
