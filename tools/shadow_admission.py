"""Verify one staged activation offline. Never consume it or grant authority."""

import argparse
from functools import lru_cache
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from types import ModuleType

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key

from arda_quorum.crypto import Backends
from arda_quorum.proposal import REVIEWED_REQUEST_SHA256, validate_request
from arda_quorum.quorum import canonical, hex64, need, sha, strict_load, unbase64
from arda_quorum.r13_bridge import PinnedR13, verify_with_r13
from tools import verify_rekor_commitment as rekor


ROOT = Path(__file__).resolve().parents[1]
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
MACHINE_ID = Path("/etc/machine-id")
PERMIT_SOURCE = ROOT / "reviewed-runtime/backend/services/projection_journal.py"
PERMIT_SOURCE_SHA256 = "60fb3064a11e9842941788fda4b5c9345a01a78f4cfa6de796a818e6300a173c"
SCHEMA = "arda.pq.shadow_admission.v1"
SHADOW_PERMIT_SCHEMA = "arda.pq.shadow_permit.v1"
SHADOW_PERMIT_DOMAIN = b"ARDA/SHADOW-ADMISSION-PERMIT/v1\0"
SHADOW_PERMIT_FIELDS = {"schema", "boot_id", "plan_sha256", "certificate_sha256",
                        "issued_at", "expires_at", "production_cutover_authorized"}
CLOSED = {"production_authorized": False, "interlock": "KEEP_CLOSED",
          "evidence_only": True, "live_state_checked": False}
INPUT_ERRORS = (ValueError, KeyError, TypeError, AttributeError, OSError,
                RecursionError, OverflowError, subprocess.SubprocessError)


def _read(path, cap=1 << 20):
    with Path(path).open("rb") as stream:
        raw = stream.read(cap + 1)
    need(0 < len(raw) <= cap, "shadow_input_size")
    return raw


def _pinned(raw, expected_sha256, reason):
    need(hex64(expected_sha256) and sha(raw) == expected_sha256, reason)
    return raw


@lru_cache(maxsize=1)
def _permit_verifier():
    # Load the reviewed bytes directly. Do not resolve a live backend or
    # instantiate its Journal. Only call validate_plan and verify_permit.
    source = _pinned(_read(PERMIT_SOURCE), PERMIT_SOURCE_SHA256, "reviewed_permit_source_pin")
    module = ModuleType("_arda_shadow_reviewed_permit")
    exec(compile(source, str(PERMIT_SOURCE), "exec"), module.__dict__)
    return module


def _refuse(stage, reason):
    return dict(schema=SCHEMA, decision="REFUSE", stage=stage, reason=reason, **CLOSED)


def _reason(exc):
    message = exc.args[0] if type(exc) is ValueError and len(exc.args) == 1 else None
    if isinstance(message, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,100}", message):
        return message
    return "shadow_input_or_verifier_error"


def _now():
    return int(time.time())


def _distinct_shadow_key(shadow_key, release_key):
    need(isinstance(shadow_key, Ed25519PublicKey) and isinstance(release_key, Ed25519PublicKey),
         "shadow_ed25519_keys_required")
    need(shadow_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
         != release_key.public_bytes(Encoding.Raw, PublicFormat.Raw), "shadow_release_key_reuse")


def verify_shadow_permit(permit, shadow_key, release_key, plan, boot_id, certificate_sha256, now):
    _distinct_shadow_key(shadow_key, release_key)
    need(type(permit) is dict and permit.keys() == {"payload", "signature_b64"}, "shadow_permit_envelope")
    payload = permit["payload"]
    need(type(payload) is dict and payload.keys() == SHADOW_PERMIT_FIELDS
         and payload["schema"] == SHADOW_PERMIT_SCHEMA, "shadow_permit_schema")
    need(payload["production_cutover_authorized"] is False, "shadow_permit_authority_must_be_false")
    need(payload["boot_id"] == boot_id and payload["plan_sha256"] == sha(canonical(plan))
         and payload["certificate_sha256"] == certificate_sha256, "shadow_permit_context_binding")
    issued, expiry = payload["issued_at"], payload["expires_at"]
    need(type(now) is int and type(issued) is int and type(expiry) is int
         and 0 < issued <= now < expiry and expiry - issued <= 120, "shadow_permit_time_window")
    try:
        signature = unbase64(permit["signature_b64"], 64)
        need(len(signature) == 64, "shadow_permit_signature_size")
        shadow_key.verify(signature, SHADOW_PERMIT_DOMAIN + canonical(payload))
    except (InvalidSignature, ValueError, TypeError) as exc:
        raise ValueError("shadow_permit_signature") from exc
    return payload


def verify(*, plan, expected, boot_id, certificate, enrollment_raw, enrollment_sha256,
           capture, r13_gate, permit, release_key, shadow_key, backends, bundle_path, trust_path,
           rekor_policy_path, rekor_policy_sha256, clock=_now):
    """Trusted caller supplies independent context, pins, verifiers and clock."""
    stage = "context"
    try:
        support = _permit_verifier()
        plan, expected, certificate, capture, permit = (
            strict_load(canonical(obj)) for obj in (plan, expected, certificate, capture, permit)
        )
        support.validate_plan(plan)
        need(plan["action"] == "activate", "shadow_activation_only")
        need(expected["boot_id"] == boot_id, "shadow_boot_binding")
        need(all(plan[k] == expected[k] and type(plan[k]) is type(expected[k])
                 for k in ("generation", "manifest_id", "manifest_digest")), "shadow_candidate_binding")

        stage = "enrollment"
        enrollment = strict_load(_pinned(enrollment_raw, enrollment_sha256, "shadow_enrollment_pin"))
        stage = "r13_quorum"
        started = clock()
        need(type(started) is int and started > 0, "shadow_clock_invalid")
        checked = verify_with_r13(certificate, enrollment, expected=expected,
                                  capture=capture, r13_gate=r13_gate, now=started, backends=backends)
        need(checked.get("r13_valid") is True, "shadow_r13_refused")
        need(checked.get("quorum_valid") is True, "shadow_pq_quorum_refused")
        raw = canonical(certificate)
        digest = sha(raw)
        need(checked["certificate_sha256"] == digest, "shadow_checked_certificate_binding")

        stage = "permit"
        signed = verify_shadow_permit(permit, shadow_key, release_key, plan, boot_id, digest, started)
        need(certificate["proposal"]["issued_at"] <= signed["issued_at"]
             and signed["expires_at"] <= checked["expires_at"], "shadow_permit_outlives_review")

        stage = "rekor"
        with TemporaryDirectory(prefix="arda-shadow-") as directory:
            path = Path(directory) / "certificate.json"
            path.write_bytes(raw)
            proof = rekor.verify(path, bundle_path, trust_path, rekor_policy_path, rekor_policy_sha256)
        need(proof.get("transparency_verified") is True and proof["certificate_sha256"] == digest,
             "shadow_rekor_certificate_binding")

        stage = "freshness"
        finished = clock()
        need(type(finished) is int and started <= finished < signed["expires_at"],
             "shadow_expired_or_clock_rollback")
        return dict(schema=SCHEMA, decision="WOULD_ADMIT", stage="complete", **CLOSED,
                    permit_binding=SHADOW_PERMIT_SCHEMA, checked_at=finished,
                    expires_at=signed["expires_at"], boot_id=boot_id,
                    generation=plan["generation"], manifest_id=plan["manifest_id"],
                    manifest_digest=plan["manifest_digest"], plan_sha256=sha(canonical(plan)),
                    staging_request_sha256=expected["staging_request_sha256"],
                    enrollment_sha256=enrollment_sha256, rekor_policy_sha256=rekor_policy_sha256,
                    certificate_sha256=digest, r13_capture_sha256=checked["r13_capture_sha256"],
                    permit_sha256=sha(canonical(permit)), rekor_bundle_sha256=proof["bundle_sha256"])
    except INPUT_ERRORS as exc:
        return _refuse(stage, _reason(exc))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("request", "plan", "certificate", "capture", "permit", "enrollment",
                 "release-public-key", "shadow-public-key", "r13-verifier-public-key", "r13-ak-public-key",
                 "approved-pcrs", "rekor-bundle", "rekor-trust-config", "rekor-policy"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("plan", "enrollment", "release-public-key", "shadow-public-key", "rekor-policy"):
        parser.add_argument("--" + name + "-sha256", required=True,
                            help="Independent operator-reviewed SHA-256 of the exact input file")
    args = parser.parse_args(argv)
    stage = "host_context"
    try:
        request_raw = _read(args.request)
        expected = validate_request(request_raw, REVIEWED_REQUEST_SHA256)
        request = strict_load(request_raw)
        boot = _read(BOOT_ID, 128).decode("ascii").strip()
        need(expected["boot_id"] == boot, "shadow_live_boot_differs_from_reviewed_request")
        need(sha(_read(MACHINE_ID, 128).strip()) == expected["machine_id_sha256"],
             "shadow_live_machine_differs_from_reviewed_request")
        stage = "trusted_inputs"
        plan = strict_load(_pinned(_read(args.plan, 8192), args.plan_sha256, "shadow_plan_pin"))
        need(plan["node_id"] == request["node_id"], "shadow_plan_node_binding")
        release = load_pem_public_key(_pinned(_read(args.release_public_key, 8192),
                                             args.release_public_key_sha256, "shadow_release_key_pin"))
        shadow = load_pem_public_key(_pinned(_read(args.shadow_public_key, 8192),
                                            args.shadow_public_key_sha256, "shadow_diagnostic_key_pin"))
        _distinct_shadow_key(shadow, release)
        deployment = request["deployment"]
        gate = PinnedR13(_read(args.r13_verifier_public_key, 8192), _read(args.r13_ak_public_key, 8192),
                         strict_load(_read(args.approved_pcrs, 4096)), dict(
                             verifier_spki_sha256=deployment["r13_verifier_spki_sha256"],
                             ak_spki_sha256=deployment["r13_ak_spki_sha256"],
                             policy_sha256=deployment["r13_policy_sha256"],
                             node_id=deployment["r13_subject_node_id"], verifier_id="cloudflare-r13-v2"))
        stage = "evidence_inputs"
        capture = strict_load(_read(args.capture, 65536))
        expected["r13_evidence_sha256"] = sha(canonical(capture))
        result = verify(plan=plan, expected=expected, boot_id=boot,
                        certificate=strict_load(_read(args.certificate)),
                        enrollment_raw=_read(args.enrollment), enrollment_sha256=args.enrollment_sha256,
                        capture=capture, r13_gate=gate, permit=strict_load(_read(args.permit, 16384)),
                        release_key=release, shadow_key=shadow, backends=Backends(), bundle_path=args.rekor_bundle,
                        trust_path=args.rekor_trust_config, rekor_policy_path=args.rekor_policy,
                        rekor_policy_sha256=args.rekor_policy_sha256)
    except INPUT_ERRORS as exc:
        result = _refuse(stage, _reason(exc))
    print(canonical(result).decode("ascii"))
    return 0 if result["decision"] == "WOULD_ADMIT" else 2


if __name__ == "__main__":
    raise SystemExit(main())
