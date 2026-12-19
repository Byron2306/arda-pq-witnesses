#!/usr/bin/env python3
"""REFERENCE ONLY - GitHub witness step for Byron2306/arda-pq-witnesses (not added there, not run).
Usage (inside the workflow job): run_vote.py --request request.json --pins pins/quorum-pins.json --out vote.json
Signing key: path given by --key-path (the job writes the environment secret to a 0600 temp file; never echoed).
Ed25519 shown; if the repo's existing witness key is SLH-DSA, swap sign() for that signer and set --scheme.
"""
import argparse, json, os, sys
from datetime import datetime, timezone
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import witness_core as wc  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--request", required=True); ap.add_argument("--pins", required=True)
    ap.add_argument("--out", required=True); ap.add_argument("--key-path", required=True)
    ap.add_argument("--scheme", default="ed25519"); ap.add_argument("--seq", type=int, required=True)
    ap.add_argument("--expected-request-digest", required=True)
    a = ap.parse_args()
    req = json.load(open(a.request)); d = json.load(open(a.pins))
    if wc.vq.request_digest(req) != a.expected_request_digest:
        print("request digest does not match the dispatched input", file=sys.stderr); return 2
    pins = wc.Pins(**d["pins"])
    now = datetime.now(timezone.utc)
    checks = wc.check_request(req, pins, now)
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    sk = load_pem_private_key(open(a.key_path, "rb").read(), password=None)
    vote = wc.build_vote(req, checks, witness_id=d["witness"]["witness_id"], witness_class="ci-workflow",
                         key_id=d["witness"]["key_id"], sig_scheme=a.scheme, seq=a.seq, now=now, sign=sk.sign)
    json.dump(vote, open(a.out, "w"), sort_keys=True, indent=1)
    print(f"decision={vote['decision']} request_digest={vote['request_digest']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
