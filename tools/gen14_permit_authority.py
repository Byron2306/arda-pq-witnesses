#!/usr/bin/env python3
"""Sign single-use Gen14 admission permits with a dedicated GitHub-held Ed25519 key.

This is the permit role that tools/production_admission.verify_admission_permit and
tools/gen14_host_activation.run_activation accept (schema arda.gen14.admission_permit.v1,
domain ARDA/GEN14/ADMISSION-AUTHORIZATION/v1). It is a separate key from the Gen12 boot
continuity release key: it cannot sign a boot deployment, a projection permit or a
witness vote, and the Gen12 key cannot sign this.

Modes
  sign    GitHub Actions only (workflow arda-gen14-permit.yml, environment
          arda-gen14-permit-authority). Refuses outside the approved context, for
          any input that differs from the environment's approved pins, and for a
          permit_id that an earlier successful run already issued.
          Ready-first (input `session`): the run is dispatched and approved BEFORE
          the R13 capture with only the pinned plan/boot/context; `sign --ready-only`
          validates those and writes ready.json, then `sign` waits for the
          certificate/Rekor digests on branch arda-gen14-permit-inbox/<session>.
          This is needed because the host verifier requires the whole chain
          (votes, Rekor, permit, activation) inside the 120 s R13 challenge window.
  verify  Offline, any machine. Checks a permit exactly as the host verifier does.
  check-public-key  Validates a public PEM's shape and prints its SHA-256.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re

TARGET_GENERATION = 18  # must equal arda_quorum.generation.TARGET
PRIOR_GENERATION = 16   # must equal arda_quorum.generation.PRIOR
import subprocess
import sys
import tempfile
import time

REPO = "Byron2306/arda-pq-witnesses"
REPO_ID = "1458361210"
ENVIRONMENT = "arda-gen14-permit-authority"
WORKFLOW = "arda-gen14-permit.yml"
KEY_SECRET = "ARDA_GEN14_PERMIT_ED25519_PKCS8_B64"
RUN_TITLE = "ARDA Gen14 permit "
# The two domains below must equal tools/production_admission.py (cross-checked in tests).
ID_DOMAIN = b"ARDA/GEN18/ADMISSION-PERMIT/v1\0"
SIGNING_DOMAIN = b"ARDA/GEN18/ADMISSION-AUTHORIZATION/v1\0"
SCHEMA = "arda.gen18.admission_permit.v1"
RING = "/sys/fs/cgroup/system.slice/arda-ring0.service"
NODE = "debian"
PLAN_FIELDS = frozenset({"action", "scope_id", "scope_path", "generation", "prior_generation",
                         "node_id", "manifest_id", "manifest_digest"})
BINDINGS = ("context_sha256", "certificate_sha256", "rekor_bundle_sha256")
PERMIT_FIELDS = PLAN_FIELDS | {"schema", "permit_id", "boot_id", "issued_at", "expires_at",
                               "production_cutover_authorized"} | set(BINDINGS)
MAX_TTL = 300
MIN_TTL = 30
MIN_WINDOW = 5  # a permit clipped to not_after must still leave this many seconds
INBOX_PREFIX = "arda-gen14-permit-inbox/"
INBOX_FILE = "permit-request.json"
INBOX_SCHEMA = "arda.gen18.permit_inbox.v1"
READY_SCHEMA = "arda.gen18.permit_ready.v1"
INBOX_REQUEST_FIELDS = frozenset({"certificate_sha256", "rekor_bundle_sha256", "permit_id", "not_after"})
INBOX_DEADLINE = 540
ARTIFACT_PREFIX = "arda-gen14-admission-permit-"
SESSION = re.compile(r"[0-9a-f]{64}")
DER_KEY_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
OPENSSL = "/usr/bin/openssl"
CHILD_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C"}
HEX64 = re.compile(r"[0-9a-f]{64}")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def unique(pairs):
    out = {}
    for k, v in pairs:
        require(k not in out, "duplicate_json_key")
        out[k] = v
    return out


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique)


def hex64(v):
    return type(v) is str and HEX64.fullmatch(v) is not None


def bound_permit_id(context_sha256, certificate_sha256, rekor_bundle_sha256):
    pins = (context_sha256, certificate_sha256, rekor_bundle_sha256)
    require(all(hex64(p) for p in pins), "permit_binding_inputs")
    return sha(ID_DOMAIN + b"".join(bytes.fromhex(p) for p in pins))[:32]


def check_plan(plan):
    require(type(plan) is dict and plan.keys() == PLAN_FIELDS, "plan_fields")
    require(plan["action"] == "activate" and type(plan["generation"]) is int and plan["generation"] == TARGET_GENERATION
            and type(plan["prior_generation"]) is int and plan["prior_generation"] == PRIOR_GENERATION
            and plan["scope_path"] == RING and plan["node_id"] == NODE
            and type(plan["scope_id"]) is int and 0 < plan["scope_id"] < 1 << 64
            and type(plan["manifest_id"]) is str
            and re.fullmatch(r"measured-[0-9a-f]{32}", plan["manifest_id"])
            and type(plan["manifest_digest"]) is str
            and re.fullmatch(r"sha256:[0-9a-f]{64}", plan["manifest_digest"]), "plan_not_gen16_to_gen18")
    return plan


def check_payload(p):
    require(type(p) is dict and p.keys() == PERMIT_FIELDS and p["schema"] == SCHEMA
            and p["production_cutover_authorized"] is True, "permit_fields")
    check_plan({k: p[k] for k in PLAN_FIELDS})
    require(type(p["boot_id"]) is str and UUID.fullmatch(p["boot_id"])
            and p["boot_id"] != "00000000-0000-0000-0000-000000000000", "permit_boot_id")
    require(type(p["issued_at"]) is int and type(p["expires_at"]) is int and p["issued_at"] > 0
            and 0 < p["expires_at"] - p["issued_at"] <= MAX_TTL, "permit_time_fields")
    require(all(hex64(p[k]) for k in BINDINGS), "permit_digest_fields")
    require(p["permit_id"] == bound_permit_id(*(p[k] for k in BINDINGS)), "permit_id_binding")
    return p


def openssl(*args):
    result = subprocess.run([OPENSSL, *map(str, args)], env=CHILD_ENV, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=20)
    require(result.returncode == 0, "openssl_operation_failed")
    return result.stdout


def write_new(path, data):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(data)


def pem_from_spki(spki):
    require(len(spki) == len(SPKI_PREFIX) + 32 and spki.startswith(SPKI_PREFIX), "permit_public_key_type")
    return b"-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(spki) + b"\n-----END PUBLIC KEY-----\n"


def public_key_check(pem, pin=None):
    lines = pem.splitlines()
    require(len(lines) == 3 and lines[0] == b"-----BEGIN PUBLIC KEY-----"
            and lines[2] == b"-----END PUBLIC KEY-----" and pem.endswith(b"\n")
            and pem == b"\n".join(lines) + b"\n", "public_pem_shape")
    raw = base64.b64decode(lines[1], validate=True)
    require(pem_from_spki(raw) == pem, "permit_public_key_type")
    if pin is not None:
        require(hex64(pin) and sha(pem) == pin, "permit_public_key_pin")
    return raw[len(SPKI_PREFIX):]


def protect_context(env):
    pin = env.get("ARDA_GEN14_PERMIT_APPROVED_COMMIT", "")
    require(env.get("GITHUB_ACTIONS") == "true"
            and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and env.get("GITHUB_REPOSITORY") == REPO
            and env.get("GITHUB_REPOSITORY_ID") == REPO_ID
            and env.get("GITHUB_REF") == "refs/heads/main"
            and env.get("GITHUB_REF_PROTECTED") == "true"
            and env.get("GITHUB_WORKFLOW_REF") == f"{REPO}/.github/workflows/{WORKFLOW}@refs/heads/main"
            and re.fullmatch(r"[0-9a-f]{40}", pin) and env.get("GITHUB_SHA") == pin
            and env.get("ARDA_GEN14_PERMIT_ENABLED") == "true", "unapproved_workflow_context")


def approved_static(env, inputs):
    """Plan, boot, context and ttl: known before the R13 capture, pinned by Byron."""
    plan_raw = base64.b64decode(inputs["plan_b64"], validate=True)
    require(0 < len(plan_raw) <= 4096, "plan_size")
    plan = check_plan(parse(plan_raw))
    require(canonical(plan) == plan_raw, "plan_not_canonical")
    require(hex64(env.get("ARDA_GEN14_PERMIT_PLAN_SHA256", ""))
            and sha(plan_raw) == env["ARDA_GEN14_PERMIT_PLAN_SHA256"], "plan_not_approved")
    require(hex64(env.get("ARDA_GEN14_PERMIT_CONTEXT_SHA256", ""))
            and inputs["context_sha256"] == env["ARDA_GEN14_PERMIT_CONTEXT_SHA256"], "context_not_approved")
    require(UUID.fullmatch(env.get("ARDA_GEN14_PERMIT_BOOT_ID", "") or "x")
            and inputs["boot_id"] == env["ARDA_GEN14_PERMIT_BOOT_ID"], "boot_not_approved")
    require(re.fullmatch(r"[1-9][0-9]{1,2}", inputs["ttl_seconds"] or "")
            and MIN_TTL <= int(inputs["ttl_seconds"]) <= MAX_TTL, "permit_ttl")
    return plan, int(inputs["ttl_seconds"])


def approved_bindings(inputs, now):
    """Certificate/Rekor digests, recomputed permit_id and optional not_after (R13 expiry)."""
    require(hex64(inputs["certificate_sha256"]) and hex64(inputs["rekor_bundle_sha256"]), "binding_digests")
    pid = bound_permit_id(inputs["context_sha256"], inputs["certificate_sha256"], inputs["rekor_bundle_sha256"])
    require(inputs["permit_id"] == pid, "permit_id_input_mismatch")
    not_after = inputs.get("not_after", "")
    if not_after in ("", None):
        return pid, None
    require(type(not_after) is str and re.fullmatch(r"[1-9][0-9]{9}", not_after), "not_after_format")
    require(int(not_after) - now >= MIN_WINDOW, "not_after_too_close")
    return pid, int(not_after)


def approved_inputs(env, inputs, now=None):
    """Every request field must equal what Byron pinned in the protected environment."""
    plan, ttl = approved_static(env, inputs)
    pid, not_after = approved_bindings(inputs, int(time.time()) if now is None else now)
    return plan, pid, ttl, not_after


def refuse_reissue(permit_id, runs, current_run_id):
    """Single use at the signer: no earlier successful run may carry this permit_id.

    The host enforces single use independently (review journal consumption and the
    projection journal's permit record); this stops the signer minting a second
    envelope for the same review and Rekor bundle."""
    require(type(runs) is list, "workflow_run_listing_invalid")
    title = RUN_TITLE + permit_id
    for run in runs:
        require(type(run) is dict and type(run.get("display_title")) is str
                and type(run.get("id")) is int, "workflow_run_listing_invalid")
        if run["id"] == current_run_id:
            continue
        require(not (run["display_title"] == title and run.get("conclusion") == "success"),
                "permit_already_issued")


def refuse_existing_artifact(permit_id, artifacts):
    """Second signer-side guard: a permit artifact for this permit_id must not exist yet."""
    require(type(artifacts) is list, "artifact_listing_invalid")
    for a in artifacts:
        require(type(a) is dict and type(a.get("name")) is str, "artifact_listing_invalid")
        require(a["name"] != ARTIFACT_PREFIX + permit_id, "permit_already_issued")


def gh_json_lines(token, path, jq):
    env = dict(CHILD_ENV, GH_TOKEN=token, GH_HOST="github.com", GH_PROMPT_DISABLED="1",
               HOME=os.environ.get("HOME", "/tmp"))
    result = subprocess.run(["gh", "api", "--paginate", "--jq", jq, path],
                            env=env, capture_output=True, timeout=60, stdin=subprocess.DEVNULL)
    require(result.returncode == 0, "github_listing_failed")
    return [parse(line) for line in result.stdout.decode("utf-8").splitlines() if line.strip()]


def list_artifacts(token, permit_id):
    return gh_json_lines(token, f"repos/{REPO}/actions/artifacts?per_page=100&name={ARTIFACT_PREFIX}{permit_id}",
                         ".artifacts[] | {name}")


def read_inbox(raw, session, run_id, attempt):
    """Strict decode of the GitHub contents API response for the inbox file."""
    require(len(raw) <= 65536, "inbox_size")
    body = parse(raw)
    require(type(body) is dict and body.get("encoding") == "base64", "inbox_encoding")
    data = base64.b64decode("".join(body["content"].split()), validate=True)
    require(len(data) <= 4096, "inbox_envelope_size")
    env = parse(data)
    require(canonical(env) == data, "inbox_not_canonical")
    require(type(env) is dict and env.keys() == {"schema", "session", "run_id", "run_attempt", "request"}
            and (env["schema"], env["session"], env["run_id"], env["run_attempt"])
            == (INBOX_SCHEMA, session, run_id, attempt), "inbox_binding")
    req = env["request"]
    require(type(req) is dict and req.keys() == INBOX_REQUEST_FIELDS
            and all(type(req[k]) is str for k in INBOX_REQUEST_FIELDS), "inbox_request_fields")
    return req


def wait_inbox(session, run_id, attempt, token, deadline=INBOX_DEADLINE, opener=None, sleep=time.sleep,
               monotonic=time.monotonic):
    import urllib.error
    import urllib.request

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None
    opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    url = (f"https://api.github.com/repos/{REPO}/contents/{INBOX_FILE}?ref={INBOX_PREFIX}{session}")
    end = monotonic() + deadline
    while monotonic() < end:
        req = urllib.request.Request(url, headers={"Authorization": "Bearer " + token,
                                                   "Accept": "application/vnd.github+json",
                                                   "User-Agent": "ARDA-Gen14-Permit-Inbox",
                                                   "Cache-Control": "no-cache"})
        try:
            with opener.open(req, timeout=15) as resp:
                raw = resp.read(65537)
        except urllib.error.HTTPError as err:
            require(err.code == 404, "inbox_http_refused")
            sleep(1)
            continue
        return read_inbox(raw, session, run_id, attempt)
    raise ValueError("inbox_timeout")


def list_runs(token):
    env = dict(CHILD_ENV, GH_TOKEN=token, GH_HOST="github.com", GH_PROMPT_DISABLED="1",
               HOME=os.environ.get("HOME", "/tmp"))
    result = subprocess.run(["gh", "api", "--paginate", "--jq", ".workflow_runs[] | {id, display_title, conclusion}",
                             f"repos/{REPO}/actions/workflows/{WORKFLOW}/runs?per_page=100"],
                            env=env, capture_output=True, timeout=60, stdin=subprocess.DEVNULL)
    require(result.returncode == 0, "workflow_run_listing_failed")
    return [parse(line) for line in result.stdout.decode("utf-8").splitlines() if line.strip()]


def issue(plan, boot_id, bindings, ttl, der, pin, temp=None, clock=None, not_after=None):
    check_plan(plan)
    require(len(der) == len(DER_KEY_PREFIX) + 32 and der.startswith(DER_KEY_PREFIX), "permit_private_key_type")
    clock = clock or (lambda: int(time.time()))
    issued = clock()
    expires = issued + ttl
    if not_after is not None:
        # The host requires permit.expires_at <= the certificate/R13 expiry.
        require(type(not_after) is int, "not_after_format")
        expires = min(expires, not_after)
    require(expires - issued >= MIN_WINDOW, "permit_window_too_short")
    payload = dict(plan, schema=SCHEMA, boot_id=boot_id, issued_at=issued, expires_at=expires,
                   production_cutover_authorized=True, permit_id=bound_permit_id(*bindings),
                   **dict(zip(BINDINGS, bindings)))
    check_payload(payload)
    with tempfile.TemporaryDirectory(dir=temp) as td:
        key, pub, msg, sig = (Path(td) / n for n in ("key.der", "key.pub.pem", "message", "signature"))
        write_new(key, der)
        pem = pem_from_spki(openssl("pkey", "-inform", "DER", "-in", key, "-pubout", "-outform", "DER"))
        public_key_check(pem, pin)
        write_new(pub, pem)
        write_new(msg, SIGNING_DOMAIN + canonical(payload))
        openssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-keyform", "DER", "-in", msg, "-out", sig)
        openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pub, "-in", msg, "-sigfile", sig)
        signature = sig.read_bytes()
    require(len(signature) == 64, "permit_signature_length")
    envelope = {"payload": payload, "signature_b64": base64.b64encode(signature).decode("ascii")}
    verify(envelope, pem, pin, now=issued)
    return envelope


def verify(envelope, pem, pin, *, now=None, plan=None, boot_id=None, context_sha256=None):
    """Mirror of production_admission.verify_admission_permit (signature, shape, window)."""
    raw_key = public_key_check(pem, pin)
    require(type(envelope) is dict and envelope.keys() == {"payload", "signature_b64"}, "permit_envelope")
    p = check_payload(envelope["payload"])
    sig = envelope["signature_b64"]
    require(type(sig) is str and len(sig) == 88, "permit_signature_length")
    signature = base64.b64decode(sig, validate=True)
    require(len(signature) == 64, "permit_signature_length")
    with tempfile.TemporaryDirectory() as td:
        pub, msg, s = (Path(td) / n for n in ("pub.pem", "message", "sig"))
        write_new(pub, pem)
        write_new(msg, SIGNING_DOMAIN + canonical(p))
        write_new(s, signature)
        openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pub, "-in", msg, "-sigfile", s)
    if now is not None:
        require(type(now) is int and p["issued_at"] <= now < p["expires_at"], "permit_expired_or_future")
    if plan is not None:
        require(all(p[k] == plan[k] for k in PLAN_FIELDS), "permit_plan_binding")
    if boot_id is not None:
        require(p["boot_id"] == boot_id, "permit_boot")
    if context_sha256 is not None:
        require(p["context_sha256"] == context_sha256, "permit_context_binding")
    return {"permit_id": p["permit_id"], "expires_at": p["expires_at"], "raw_public_key_len": len(raw_key)}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="mode", required=True)
    s = sub.add_parser("sign")
    s.add_argument("--output", required=True, type=Path)
    s.add_argument("--ready-only", action="store_true",
                   help="ready-first: validate the pinned plan/boot/context and write ready.json only")
    v = sub.add_parser("verify")
    v.add_argument("--permit", required=True, type=Path)
    v.add_argument("--public-key", required=True, type=Path)
    v.add_argument("--public-key-sha256", required=True)
    v.add_argument("--plan", type=Path, help="canonical plan JSON to bind")
    v.add_argument("--boot-id")
    v.add_argument("--context-sha256")
    v.add_argument("--now", action="store_true", help="also require the permit to be valid right now")
    c = sub.add_parser("check-public-key")
    c.add_argument("--public-key", required=True, type=Path)
    args = ap.parse_args()
    if args.mode == "sign":
        env = os.environ
        protect_context(env)
        inputs = {k: env.get("ARDA_IN_" + k.upper(), "") for k in
                  ("plan_b64", "boot_id", "context_sha256", "certificate_sha256", "rekor_bundle_sha256",
                   "permit_id", "ttl_seconds", "not_after", "session")}
        session = inputs.pop("session")
        require(session == "" or SESSION.fullmatch(session), "session_format")
        token = env.pop("GITHUB_TOKEN_FOR_RUNS", "")
        run_id, attempt = env.get("GITHUB_RUN_ID", ""), env.get("GITHUB_RUN_ATTEMPT", "")
        require(re.fullmatch(r"[0-9]+", run_id) and re.fullmatch(r"[0-9]+", attempt), "run_identity")
        plan, ttl = approved_static(env, inputs)
        if args.ready_only:
            require(session != "", "ready_only_requires_session")
            require(KEY_SECRET not in env, "ready_step_must_not_hold_key")
            ready = dict(schema=READY_SCHEMA, session=session, run_id=run_id, run_attempt=attempt,
                         commit=env["GITHUB_SHA"], plan_sha256=sha(canonical(plan)), boot_id=inputs["boot_id"],
                         context_sha256=inputs["context_sha256"], production_authorized=False)
            write_new(args.output, canonical(ready))
            print("GEN14_PERMIT=READY session=" + session)
            return
        if session:
            require(not any(inputs[k] for k in INBOX_REQUEST_FIELDS), "ready_first_inputs_come_from_inbox")
            inputs.update(wait_inbox(session, run_id, attempt, token))
        pid, not_after = approved_bindings(inputs, int(time.time()))
        refuse_reissue(pid, list_runs(token), int(run_id))
        refuse_existing_artifact(pid, list_artifacts(token, pid))
        der = base64.b64decode(env.pop(KEY_SECRET, ""), validate=True)
        result = issue(plan, inputs["boot_id"], tuple(inputs[k] for k in BINDINGS), ttl, der,
                       env.get("ARDA_GEN14_PERMIT_PUBLIC_PEM_SHA256", ""), temp=Path(env["RUNNER_TEMP"]),
                       not_after=not_after)
        del der
        write_new(args.output, canonical(result) + b"\n")
        if env.get("GITHUB_OUTPUT"):
            with open(env["GITHUB_OUTPUT"], "a", encoding="ascii") as out:
                out.write(f"permit_id={pid}\n")
        print(f"GEN14_PERMIT=ISSUED permit_id={pid} issued_at={result['payload']['issued_at']} "
              f"expires_at={result['payload']['expires_at']}")
    elif args.mode == "verify":
        plan = parse(args.plan.read_bytes()) if args.plan else None
        out = verify(parse(args.permit.read_bytes()), args.public_key.read_bytes(), args.public_key_sha256,
                     now=int(time.time()) if args.now else None, plan=plan, boot_id=args.boot_id,
                     context_sha256=args.context_sha256)
        print(f"GEN14_PERMIT=VERIFIED permit_id={out['permit_id']} expires_at={out['expires_at']}")
    else:
        pem = args.public_key.read_bytes()
        public_key_check(pem)
        print(f"ARDA_GEN14_PERMIT_PUBLIC_PEM_SHA256={sha(pem)}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, TypeError, OSError, KeyError, subprocess.SubprocessError, RecursionError) as exc:
        # Never render exception details that may contain input or secret values.
        reason = str(exc) if isinstance(exc, ValueError) and re.fullmatch(r"[a-z0-9_]+", str(exc)) else ""
        print(f"ARDA_GEN14_PERMIT_REFUSED ({type(exc).__name__}{': ' + reason if reason else ''})", file=sys.stderr)
        sys.exit(1)
