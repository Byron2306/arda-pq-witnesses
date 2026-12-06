#!/usr/bin/env python3
"""Host-side helper for the ready-first GitHub authorities (review vote, Rekor, Gen14 permit).

The R13 challenge the host verifier accepts lives 120 s, and production_admission checks it at
activation time. Votes, the Rekor entry and the permit therefore have to be collected after the
capture inside that window. Every GitHub run is dispatched, approved and warmed up BEFORE the
capture; this tool then hands each one its public input through a per-session inbox branch and
collects the public artifact it produces. It never handles a private key or a secret value: it
uses the operator's own `gh` login for dispatch, branch creation and artifact download.

  session                         print a fresh 64-hex session
  dispatch  --workflow W --ref R [-f k=v ...]   dispatch and print the new run id
  wait-ready --run-id N --name A  wait until the run's readiness artifact exists
  post --kind review|rekor|permit --session S --run-id N --attempt A --payload FILE
  wait-artifact --run-id N --name A --out DIR    wait for and download an artifact
Every command prints elapsed seconds so the collection path can be measured.
"""
import argparse
import base64
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time

REPO = "Byron2306/arda-pq-witnesses"
SESSION = re.compile(r"[0-9a-f]{64}")
KINDS = {
    "review": ("arda-review-inbox/", "request.json", "arda.github.review_inbox.v1"),
    "rekor": ("arda-rekor-inbox/", "rekor-request.json", "arda.rekor.commitment_inbox.v1"),
    "permit": ("arda-gen14-permit-inbox/", "permit-request.json", "arda.gen14.permit_inbox.v1"),
}
PERMIT_FIELDS = {"certificate_sha256", "rekor_bundle_sha256", "permit_id", "not_after"}


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def envelope(kind, session, run_id, attempt, payload):
    """Build the exact canonical bytes each workflow's inbox reader accepts."""
    need(kind in KINDS, "inbox_kind")
    need(type(session) is str and SESSION.fullmatch(session), "session_format")
    need(re.fullmatch(r"[0-9]+", run_id) and re.fullmatch(r"[0-9]+", attempt), "run_identity")
    schema = KINDS[kind][2]
    head = {"schema": schema, "session": session, "run_id": run_id, "run_attempt": attempt}
    if kind == "review":
        need(type(payload) is dict and set(payload) == {"schema", "proposal", "capture"}
             and payload["schema"] == "arda.pq.witness_request.v1", "review_request_fields")
        data = canonical(dict(head, request=payload))
        need(len(canonical(payload)) <= 65536 and len(data) <= 66000, "review_request_size")
    elif kind == "rekor":
        need(type(payload) is str and re.fullmatch(r"[0-9a-f]{64}", payload), "rekor_digest")
        data = canonical(dict(head, certificate_sha256=payload))
    else:
        need(type(payload) is dict and set(payload) == PERMIT_FIELDS
             and all(type(v) is str for v in payload.values()), "permit_request_fields")
        data = canonical(dict(head, request=payload))
        need(len(data) <= 4096, "permit_request_size")
    return KINDS[kind][0] + session, KINDS[kind][1], data


def gh(*args, input_bytes=None, timeout=60):
    run = subprocess.run(["gh", *args], input=input_bytes, capture_output=True, timeout=timeout)
    need(run.returncode == 0, "gh_failed:" + " ".join(a for a in args[:2]))
    return run.stdout


def post(kind, session, run_id, attempt, payload, call=gh):
    branch, name, data = envelope(kind, session, run_id, attempt, payload)
    main = call("api", f"repos/{REPO}/git/ref/heads/main", "--jq", ".object.sha").decode().strip()
    need(re.fullmatch(r"[0-9a-f]{40}", main), "main_sha")
    call("api", "-X", "POST", f"repos/{REPO}/git/refs", "-f", f"ref=refs/heads/{branch}", "-f", f"sha={main}")
    body = canonical({"message": f"ARDA inbox {kind} {session[:12]}", "branch": branch,
                      "content": base64.b64encode(data).decode("ascii")})
    call("api", "-X", "PUT", f"repos/{REPO}/contents/{name}", "--input", "-", input_bytes=body)
    return branch


def artifacts(run_id, call=gh):
    out = call("api", f"repos/{REPO}/actions/runs/{run_id}/artifacts", "--jq", "[.artifacts[].name]")
    names = json.loads(out)
    need(type(names) is list and all(type(n) is str for n in names), "artifact_listing")
    return names


def wait_for(run_id, name, timeout, call=gh, sleep=time.sleep, monotonic=time.monotonic, interval=1.0):
    end = monotonic() + timeout
    while monotonic() < end:
        if name in artifacts(run_id, call):
            return True
        sleep(interval)
    raise ValueError("artifact_timeout")


def dispatch(workflow, ref, fields, call=gh, sleep=time.sleep):
    t0 = int(time.time()) - 5
    args = ["workflow", "run", workflow, "-R", REPO, "--ref", ref]
    for f in fields:
        need("=" in f, "field_format")
        args += ["-f", f]
    call(*args)
    since = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t0))
    for _ in range(60):
        out = call("api", f"repos/{REPO}/actions/workflows/{workflow}/runs?event=workflow_dispatch"
                   f"&created=%3E%3D{since}&per_page=5", "--jq", "[.workflow_runs[].id]")
        ids = json.loads(out)
        if ids:
            return str(max(ids))
        sleep(1)
    raise ValueError("dispatched_run_not_found")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("session")
    d = sub.add_parser("dispatch")
    d.add_argument("--workflow", required=True)
    d.add_argument("--ref", required=True)
    d.add_argument("-f", dest="fields", action="append", default=[])
    w = sub.add_parser("wait-ready")
    w.add_argument("--run-id", required=True)
    w.add_argument("--name", required=True)
    w.add_argument("--timeout", type=int, default=900)
    p = sub.add_parser("post")
    p.add_argument("--kind", required=True, choices=sorted(KINDS))
    p.add_argument("--session", required=True)
    p.add_argument("--run-id", required=True)
    p.add_argument("--attempt", default="1")
    p.add_argument("--payload", required=True, type=Path)
    a = sub.add_parser("wait-artifact")
    a.add_argument("--run-id", required=True)
    a.add_argument("--name", required=True)
    a.add_argument("--out", required=True, type=Path)
    a.add_argument("--timeout", type=int, default=120)
    args = ap.parse_args(argv)
    t = time.monotonic()
    if args.cmd == "session":
        print(secrets.token_hex(32))
        return
    if args.cmd == "dispatch":
        print(dispatch(args.workflow, args.ref, args.fields))
    elif args.cmd == "wait-ready":
        wait_for(args.run_id, args.name, args.timeout, interval=3.0)
        print("READY")
    elif args.cmd == "post":
        raw = args.payload.read_bytes()
        payload = raw.decode("ascii").strip() if args.kind == "rekor" else json.loads(raw)
        print(post(args.kind, args.session, args.run_id, args.attempt, payload))
    else:
        wait_for(args.run_id, args.name, args.timeout)
        need(not args.out.exists(), "output_exists")
        gh("run", "download", args.run_id, "-R", REPO, "-n", args.name, "-D", str(args.out))
        print(args.out)
    print(f"ELAPSED_SECONDS={time.monotonic() - t:.2f}", file=sys.stderr)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        reason = str(exc) if isinstance(exc, ValueError) and re.fullmatch(r"[a-z0-9_:. -]+", str(exc)) else ""
        print(f"ARDA_INBOX_REFUSED ({type(exc).__name__}{': ' + reason if reason else ''})", file=sys.stderr)
        sys.exit(1)
