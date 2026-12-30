#!/usr/bin/env python3
"""Sign only the reviewed GEN21 boot profile with the existing GitHub-held Gen12 release key.

GEN21 QUALIFICATIO FINALIS, Gate 7 authorized by Byron Bunt on 2026-12-29 17:52 SAST
("authorize gate 7 with gen20 fallback"). Binds node debian, the Lenovo machine-id, measured
generation 21 manifest measured-06229f16be3d4024842d55afbd97017e and its digest, the 573 GEN20
release-tree artifacts plus the 5 GEN21 overlay files (578 total).

Differences from the GEN20 signer, all deliberate:
- The reviewed template is a COMMITTED repository file (inputs/generation21-boot-template.json),
  pinned by TEMPLATE_PIN, instead of an environment template secret. No new secret is needed.
- The validity window is FIXED at VALID_HOURS = 720 hours (30 days, the same window the GEN20
  boot envelope received from ARDA_GEN12_RELEASE_VALID_HOURS=720), not taken from the shared
  ARDA_GEN12_RELEASE_VALID_HOURS variable. 720 hours is the maximum lifetime accepted by
  valid_window (MAX_LIFETIME = 30 * 86400) and by the ring-0 verifier deployment_profile.py
  (expires_at - issued_at <= 30*86400). The first GEN21 envelope (24h) was the short-lived
  Gate 7 envelope; this longer-lived re-signing keeps GEN21 production admission past its expiry.
- production_admission_authorized must be True (records the Gate 7 authorization; ring-0 only
  type-checks this field).
Uses the existing enrolled Gen12 release key (pin 49a41a66...). FAIL-CLOSED on every pin."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

REPO = "Byron2306/arda-pq-witnesses"
REPO_ID = "1458361210"
ENVIRONMENT = "arda-release-authority"
KEY_SECRET = "ARDA_GEN12_RELEASE_ED25519_PKCS8_B64"
TEMPLATE_FILE = Path(__file__).resolve().parents[1] / "inputs" / "generation21-boot-template.json"
# GEN21 template = GEN20 signed envelope payload (template ab948f23) minus deployment_id/issued_at/expires_at,
# with generation 21, the GEN21 manifest id/digest, production_admission_authorized=true, and the 5 GEN21
# overlay files added to artifacts (573 + 5 = 578).
TEMPLATE_PIN = "c59558edd09ac7a04707169884b41b6650534bcd1b9bc7c986df3883682221b6"
GEN21_R13_POLICY = "2eaee1f0e1102d314ac3e80e94a68b73ca45a7358246b9680068bb9cb2ddb580"
GEN21_MANIFEST_ID = "measured-2103c469d737433d934ed0438c3330aa"
GEN21_MANIFEST_DIGEST = "sha256:afe60e2de63d39156e62232837460294d5b1379c1f0d7596daac31dddc366e90"
GEN21_BASE_LOADER = "/usr/lib/arda/releases/gen17-foedus-r1/arda_os/backend/services/bpf/foedus_gen17_loader"
GEN21_BASE_OBJECT = "/usr/lib/arda/releases/gen17-foedus-r1/arda_os/backend/services/bpf/arda_physical_lsm.foedus-gen17.o"
GEN21_ARTIFACTS = 580
GEN21_OVERLAY = (
    "/usr/local/libexec/arda/gen21/publication_boundary.py",
    "/usr/local/libexec/arda/gen21/gen21_consumer_delegation.py",
    "/usr/local/libexec/arda/gen21/incremental_root.py",
    "/usr/local/libexec/arda/gen21/r7_key_transition_qualification.py",
    "/usr/local/libexec/arda/gen21/r7_witness_correspondence.py",
    "/usr/local/libexec/arda/gen21/delta.py",
    "/usr/local/libexec/arda/gen21/__init__.py",
)
GEN21_MACHINE_ID_SHA256 = "c3cf4096d2202a0803df0d6fbae99e030a8165937466a85c8534ef1b9d6be198"
VALID_HOURS = 720
LEGACY_PEM_PIN = "b8119d39f6d27567f641f5d9a603074a30f31e4e55c2e06af536b9febaf69253"
DOMAIN = b"ARDA/BOOT-DEPLOYMENT/v1\0"
SCHEMA = "arda.gen21.detached-boot-signature.v1"
DER_KEY_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
DYNAMIC = {"deployment_id", "issued_at", "expires_at"}
CAP = 128 * 1024
MAX_LIFETIME = 30 * 86400
OPENSSL = "/usr/bin/openssl"
CHILD_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C"}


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


def load_file(path, cap=CAP):
    with path.open("rb") as stream:
        raw = stream.read(cap + 1)
    require(0 < len(raw) <= cap, "file_size")
    return raw


def template(raw):
    require(re.fullmatch(r"[0-9a-f]{64}", TEMPLATE_PIN)
            and re.fullmatch(r"measured-[0-9a-f]{32}", GEN21_MANIFEST_ID), "gen21_template_not_pinned")
    require(sha(raw) == TEMPLATE_PIN, "reviewed_template_hash")
    p = parse(raw)
    require(canonical(p) == raw and not DYNAMIC.intersection(p), "template_shape")
    require(type(p["generation"]) is int and p["generation"] == 21
            and p["production_admission_authorized"] is True
            and p["schema"] == "arda.boot.deployment.v1"
            and p["boot_scope_path"] == "/sys/fs/cgroup/system.slice/arda-ring0.service"
            and p["manifest_id"] == GEN21_MANIFEST_ID
            and p["manifest_digest"] == GEN21_MANIFEST_DIGEST
            and p["loader_path"] == GEN21_BASE_LOADER and p["bpf_object_path"] == GEN21_BASE_OBJECT
            and len(p["artifacts"]) == GEN21_ARTIFACTS
            and GEN21_BASE_LOADER in p["artifacts"] and GEN21_BASE_OBJECT in p["artifacts"]
            and not any("gen15-foedus-r1" in k for k in p["artifacts"])
            and all(o in p["artifacts"] for o in GEN21_OVERLAY)
            and p["node_id"] == "debian"
            and p["subject_machine_id_sha256"] == GEN21_MACHINE_ID_SHA256
            and p["policy_generation"] == "ARDA-POLICY-V1@1.1.0"
            and p.get("r13_policy_sha256") == GEN21_R13_POLICY, "gen21_boot_only")
    return p


def load_template_file():
    return template(load_file(TEMPLATE_FILE, CAP))


def protect_context(env, mode):
    workflow = {"sign": "arda-release-gen21-boot.yml"}[mode]
    pin = env.get("ARDA_RELEASE_APPROVED_COMMIT", "")
    require(env.get("GITHUB_ACTIONS") == "true"
            and env.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
            and env.get("GITHUB_REPOSITORY") == REPO
            and env.get("GITHUB_REPOSITORY_ID") == REPO_ID
            and env.get("GITHUB_REF") == "refs/heads/main"
            and env.get("GITHUB_REF_PROTECTED") == "true"
            and env.get("GITHUB_WORKFLOW_REF") == f"{REPO}/.github/workflows/{workflow}@refs/heads/main"
            and re.fullmatch(r"[0-9a-f]{40}", pin)
            and env.get("GITHUB_SHA") == pin
            and env.get("ARDA_RELEASE_ENABLED") == "true", "unapproved_workflow_context")


def openssl(*args):
    result = subprocess.run([OPENSSL, *map(str, args)], env=CHILD_ENV, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=20)
    require(result.returncode == 0, "openssl_operation_failed")
    return result.stdout


def new_der():
    return openssl("genpkey", "-algorithm", "Ed25519", "-outform", "DER")


def write_new(path, data):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(data)


def write_der(path, der):
    require(len(der) == len(DER_KEY_PREFIX) + 32 and der.startswith(DER_KEY_PREFIX),
            "release_private_key_type")
    write_new(path, der)


def pem_from_der(path):
    pub = openssl("pkey", "-inform", "DER", "-in", path, "-pubout", "-outform", "DER")
    require(len(pub) == len(SPKI_PREFIX) + 32 and pub.startswith(SPKI_PREFIX), "release_public_key_type")
    return b"-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(pub) + b"\n-----END PUBLIC KEY-----\n"


def public_key_check(pem, pin):
    require(re.fullmatch(r"[0-9a-f]{64}", pin) and pin != LEGACY_PEM_PIN and sha(pem) == pin,
            "release_public_key_pin")
    lines = pem.splitlines()
    require(len(lines) == 3 and lines[0] == b"-----BEGIN PUBLIC KEY-----"
            and lines[2] == b"-----END PUBLIC KEY-----", "public_pem_shape")
    raw = base64.b64decode(lines[1], validate=True)
    require(len(raw) == len(SPKI_PREFIX) + 32 and raw.startswith(SPKI_PREFIX),
            "release_public_key_type")


def valid_window(fields, now):
    issued, expires = fields["issued_at"], fields["expires_at"]
    require(type(issued) is int and type(expires) is int and type(now) is int
            and 0 < expires - issued <= MAX_LIFETIME and issued <= now < expires,
            "deployment_time_window")


def issue(p, der, pin, valid_hours, temp=None, clock=None):
    # Revalidate even when called outside main() and before using the private key.
    p = template(canonical(p))
    require(valid_hours == str(VALID_HOURS), "release_lifetime")
    clock = clock or (lambda: int(time.time()))
    issued = clock()
    dynamic = {"deployment_id": secrets.token_hex(16), "issued_at": issued,
               "expires_at": issued + int(valid_hours) * 3600}
    payload = dict(p, **dynamic)
    with tempfile.TemporaryDirectory(dir=temp) as td:
        key, pub, msg, sig = (Path(td) / name for name in ("key.der", "key.pub.pem", "message", "signature"))
        write_der(key, der)
        pem = pem_from_der(key)
        public_key_check(pem, pin)
        write_new(pub, pem)
        write_new(msg, DOMAIN + canonical(payload))
        openssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-keyform", "DER",
                "-in", msg, "-out", sig)
        openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pub, "-in", msg, "-sigfile", sig)
        signature = load_file(sig, 64)
        require(len(signature) == 64, "release_signature_length")
    valid_window(dynamic, clock())
    return {"schema": SCHEMA, "template_sha256": TEMPLATE_PIN,
            "public_pem_sha256": pin, "deployment_fields": dynamic,
            "signature_b64": base64.b64encode(signature).decode("ascii")}


def assemble(p, receipt, pem, pin, now):
    p = template(canonical(p))
    public_key_check(pem, pin)
    require(type(receipt) is dict and set(receipt) == {"schema", "template_sha256", "public_pem_sha256",
            "deployment_fields", "signature_b64"} and receipt["schema"] == SCHEMA
            and receipt["template_sha256"] == TEMPLATE_PIN
            and receipt["public_pem_sha256"] == pin, "detached_receipt_binding")
    fields = receipt["deployment_fields"]
    require(type(fields) is dict and fields.keys() == DYNAMIC and type(fields["deployment_id"]) is str
            and re.fullmatch(r"[0-9a-f]{32}", fields["deployment_id"]), "deployment_fields")
    valid_window(fields, now)
    sig = base64.b64decode(receipt["signature_b64"], validate=True)
    require(len(sig) == 64, "release_signature_length")
    payload = dict(p, **fields)
    with tempfile.TemporaryDirectory() as td:
        pub, msg, signature = (Path(td) / name for name in ("key.pub.pem", "message", "signature"))
        write_new(pub, pem)
        write_new(msg, DOMAIN + canonical(payload))
        write_new(signature, sig)
        openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pub,
                "-in", msg, "-sigfile", signature)
    return {"payload": payload, "signature_b64": receipt["signature_b64"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    sub.add_parser("sign").add_argument("--output", required=True, type=Path)
    verify = sub.add_parser("assemble")
    for name in ("request", "receipt", "public-key", "output"):
        verify.add_argument(f"--{name}", required=True, type=Path)
    verify.add_argument("--public-key-sha256", required=True)
    args = parser.parse_args()
    if args.mode == "sign":
        protect_context(os.environ, args.mode)
        temp = Path(os.environ["RUNNER_TEMP"])
        p = load_template_file()
        der = base64.b64decode(os.environ.pop(KEY_SECRET, ""), validate=True)
        result = issue(p, der, os.environ.get("ARDA_GEN12_RELEASE_PUBLIC_PEM_SHA256", ""),
                       str(VALID_HOURS), temp=temp)
        write_new(args.output, canonical(result) + b"\n")
        print("GEN21_BOOT_SIGNATURE=ISSUED PRODUCTION_ADMISSION_AUTHORIZED=true VALID_HOURS=720")
    elif args.mode == "assemble":
        p = template(canonical(parse(load_file(args.request))["boot_deployment_fields"]))
        result = assemble(p, parse(load_file(args.receipt, 4096)),
                          load_file(args.public_key, 8192), args.public_key_sha256, int(time.time()))
        write_new(args.output, canonical(result) + b"\n")
        print("GEN21_BOOT_ENVELOPE=VERIFIED PRODUCTION_ADMISSION_AUTHORIZED=true")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, TypeError, OSError, KeyError, subprocess.SubprocessError, RecursionError) as exc:
        # Never render exception details that may contain input or secret values.
        print(f"ARDA_GEN21_RELEASE_REFUSED ({type(exc).__name__})", file=sys.stderr)
        sys.exit(1)
