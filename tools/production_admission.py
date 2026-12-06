"""Gen12-to-Gen14 admission candidate. No CLI, signing, or live configuration."""
import base64
from dataclasses import dataclass
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from types import MappingProxyType

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from arda_quorum.proposal import validate_request
from arda_quorum.quorum import canonical, hex64, need, sha, strict_load
from arda_quorum.r13_bridge import PinnedR13, verify_with_r13
from backend.services.projection_journal import PERMIT_FIELDS, VerifiedPermit, validate_plan
from tools import verify_rekor_commitment as rekor


SCHEMA = "arda.gen14.admission_context.v1"
RING = "/sys/fs/cgroup/system.slice/arda-ring0.service"
CONTEXT_PINS = {"request_sha256", "current_boot_deployment_sha256", "enrollment_sha256",
                "release_key_pem_sha256", "rekor_policy_sha256"}
ID_DOMAIN = b"ARDA/GEN14/ADMISSION-PERMIT/v1\0"
PERMIT_SCHEMA = "arda.gen14.admission_permit.v1"
PERMIT_SIGNING_DOMAIN = b"ARDA/GEN14/ADMISSION-AUTHORIZATION/v1\0"
PERMIT_BINDINGS = ("context_sha256", "certificate_sha256", "rekor_bundle_sha256")


def pinned(raw, expected, reason):
    need(type(raw) is bytes and hex64(expected) and sha(raw) == expected, reason)
    return raw


def bound_permit_id(context_sha256, certificate_sha256, rekor_bundle_sha256):
    pins = (context_sha256, certificate_sha256, rekor_bundle_sha256)
    need(all(hex64(p) for p in pins), "admission_permit_binding_inputs")
    return sha(ID_DOMAIN + b"".join(bytes.fromhex(p) for p in pins))[:32]


class AttemptTime:
    """Use the same rollback guard at admission and at every journal permit check."""
    def __init__(self):
        self.last = 0

    def check(self, now):
        need(type(now) is int and now > 0 and now >= self.last, "admission_clock_rollback")
        self.last = now
        return now


@dataclass(frozen=True)
class AdmissionPermit(VerifiedPermit):
    time: AttemptTime

    def check(self, plan, boot_id, now):
        super().check(plan, boot_id, self.time.check(now))


def verify_admission_permit(envelope, key, plan, boot_id, now, time):
    """Only this verifier accepts the Gen14 release-signing domain."""
    need(type(envelope) is dict and envelope.keys() == {"payload", "signature_b64"},
         "admission_permit_envelope")
    body = envelope["payload"]
    need(type(body) is dict and body.keys() == PERMIT_FIELDS | set(PERMIT_BINDINGS)
         and body["schema"] == PERMIT_SCHEMA
         and body["production_cutover_authorized"] is True, "admission_permit_fields")
    need(type(body["permit_id"]) is str and re.fullmatch("[0-9a-f]{32}", body["permit_id"]),
         "permit_id")
    need(type(body["issued_at"]) is int and type(body["expires_at"]) is int
         and 0 < body["expires_at"] - body["issued_at"] <= 300, "permit_time_fields")
    need(isinstance(key, Ed25519PublicKey), "permit_pinned_key")
    need(all(hex64(body[k]) for k in PERMIT_BINDINGS), "admission_permit_digest_fields")
    sig = envelope["signature_b64"]
    need(type(sig) is str and len(sig) == 88, "permit_signature_length")
    try:
        raw = base64.b64decode(sig, validate=True)
        need(len(raw) == 64, "permit_signature_length")
        key.verify(raw, PERMIT_SIGNING_DOMAIN + canonical(body))
    except (InvalidSignature, TypeError, ValueError) as exc:
        raise ValueError("permit_signature") from exc
    permit = AdmissionPermit(MappingProxyType(dict(body)), time)
    permit.check(plan, boot_id, now)
    return permit


def admission_context(context_raw, context_pin, request_raw):
    trusted = strict_load(pinned(context_raw, context_pin, "admission_context_pin"))
    need(type(trusted) is dict and trusted.keys() == CONTEXT_PINS | {"schema"}
         and trusted["schema"] == SCHEMA
         and all(hex64(trusted[name]) for name in CONTEXT_PINS), "admission_context_fields")
    expected = validate_request(request_raw, trusted["request_sha256"])
    request = strict_load(request_raw)
    plan = request["activation_plan"]
    validate_plan(plan)
    need(plan["action"] == "activate" and plan["generation"] == 14
         and plan["prior_generation"] == 12 and plan["scope_path"] == RING,
         "admission_transition_scope")
    need(all(plan[key] == expected[key] for key in ("manifest_id", "manifest_digest", "generation"))
         and plan["node_id"] == request["node_id"]
         and request["manifest"]["cgroup_kernel_id"] == plan["scope_id"]
         and request["manifest"]["cgroup_id"] == RING.removeprefix("/sys/fs/cgroup"),
         "admission_plan_request_binding")
    return trusted, expected, plan, request["deployment"]


def activate(*, context_raw, context_sha256, request_raw, enrollment_raw, release_public_pem,
             r13_verifier_pem, r13_ak_pem, approved_pcrs_raw,
             certificate_raw, capture_raw, permit_raw, bundle_path, trust_path, rekor_policy_path,
             review_journal, coordinator, live_snapshot, rekor_site=None):
    """Use only with an independently pinned context and trusted host adapters.

    The protected host wrapper must source the context pin and live identity
    independently of the evidence bundle. Tests supply a disposable coordinator.
    """
    trusted, expected, plan, deployment = admission_context(context_raw, context_sha256, request_raw)
    enrollment = strict_load(pinned(enrollment_raw, trusted["enrollment_sha256"],
                                    "admission_enrollment_pin"))
    release_key = load_pem_public_key(pinned(release_public_pem, trusted["release_key_pem_sha256"],
                                            "admission_release_key_pin"))
    gate = PinnedR13(r13_verifier_pem, r13_ak_pem, strict_load(approved_pcrs_raw), dict(
        verifier_spki_sha256=deployment["r13_verifier_spki_sha256"],
        ak_spki_sha256=deployment["r13_ak_spki_sha256"],
        policy_sha256=deployment["r13_policy_sha256"],
        node_id=deployment["r13_subject_node_id"], verifier_id="cloudflare-r13-v2"))
    certificate, capture, envelope = map(strict_load, (certificate_raw, capture_raw, permit_raw))
    expected["r13_evidence_sha256"] = sha(canonical(capture))
    digest = sha(canonical(certificate))
    journal = coordinator.journal
    time = AttemptTime()

    def check_live():
        wanted = dict(boot_id=expected["boot_id"], machine_id_sha256=expected["machine_id_sha256"],
                      boot_deployment_sha256=trusted["current_boot_deployment_sha256"],
                      scope_id=plan["scope_id"], scope_path=plan["scope_path"], live_selector=12)
        need(journal.boot_id() == wanted["boot_id"]
             and canonical(live_snapshot()) == canonical(wanted), "admission_live_context_changed")
        need(coordinator.adapter.active(plan["scope_id"]) == 12, "admission_prior_selector_changed")

    check_live()
    now = time.check(journal.clock())
    checked = verify_with_r13(certificate, enrollment, expected=expected,
                              capture=capture, r13_gate=gate, now=now,
                              backends=review_journal.backends)
    need(checked.get("quorum_valid") is True and checked.get("r13_valid") is True
         and checked.get("certificate_sha256") == digest
         and checked.get("r13_capture_sha256") == expected["r13_evidence_sha256"],
         "admission_r13_or_quorum_refused")
    permit = verify_admission_permit(envelope, release_key, plan, expected["boot_id"], now, time)
    need(permit.payload["context_sha256"] == context_sha256
         and permit.payload["certificate_sha256"] == digest,
         "admission_permit_context_certificate_rekor_binding")
    need(certificate["proposal"]["issued_at"] <= permit.payload["issued_at"]
         and permit.payload["expires_at"] <= checked["expires_at"],
         "admission_permit_outlives_review")

    with TemporaryDirectory(prefix="arda-admission-proof-") as t:
        path = Path(t) / "certificate.json"
        path.write_bytes(canonical(certificate))
        proof = rekor.verify(path, bundle_path, trust_path, rekor_policy_path,
                             trusted["rekor_policy_sha256"],
                             **({"installed_site": rekor_site} if rekor_site is not None else {}))
    need(proof.get("transparency_verified") is True
         and proof.get("certificate_sha256") == digest
         and proof.get("policy_sha256") == trusted["rekor_policy_sha256"],
         "admission_rekor_certificate_or_policy_binding")
    bundle_digest = proof["bundle_sha256"]
    need(permit.payload["rekor_bundle_sha256"] == bundle_digest
         and permit.payload["permit_id"] == bound_permit_id(context_sha256, digest, bundle_digest),
         "admission_permit_context_certificate_rekor_binding")
    binding = {
        "schema": "arda.gen14.admission_binding.v1",
        "context_sha256": context_sha256,
        "request_sha256": expected["staging_request_sha256"],
        "r13_capture_sha256": expected["r13_evidence_sha256"],
        "certificate_sha256": digest,
        "rekor_bundle_sha256": bundle_digest,
        "permit_id": permit.payload["permit_id"],
    }

    with journal.locked():
        permit.check(plan, journal.boot_id(), journal.clock())
        check_live()
        coordinator.adapter.validate_scope(plan)
        reviewed = review_journal.consume(certificate, enrollment, expected=expected)
        need(reviewed.get("review_consumed") is True and reviewed.get("certificate_sha256") == digest,
             "admission_review_consumption_refused")
        # A crash or expiry after reservation burns that review, even if there
        # has not yet been a projection transaction. Never release it to retry.
        permit.check(plan, journal.boot_id(), journal.clock())
        check_live()
        applied = coordinator.apply(plan, permit, admission_binding=binding)
        need(applied["phase"] == "COMMITTED"
             and coordinator.adapter.active(plan["scope_id"]) == 14,
             "admission_projection_completion_not_verified")
        return dict(applied, binding=binding)
