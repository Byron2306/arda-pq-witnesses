"""Wire the approved Gen14 admission library to the protected host writer."""
from contextlib import ExitStack
import os
from pathlib import Path
import stat
import sys

from arda_quorum.crypto import Backends
from arda_quorum.journal import ReviewJournal
from arda_quorum.quorum import canonical, hex64, need, strict_load
from backend.services import canary_admission
from backend.services.measured_identity import MeasuredProjectionGenerationStore
from backend.services.projection_bpf import BpfProjectionAdapter
from backend.services.projection_coordinator import ProjectionCoordinator
from backend.services.projection_journal import DEFAULT_ROOT, Journal
from tools import production_admission as admission
from tools.gen14_host_preflight import APPROVAL, protected_input, read_only_host_checkpoint


PROJECTION_DB = Path("/var/lib/arda/projection/arda_measured_generation.sqlite3")
REVIEW_DB = Path("/var/lib/arda/gen14-admission/review.sqlite3")
INBOX = APPROVAL / "evidence"

INPUTS = {
    "enrollment_raw": (APPROVAL / "enrollment.json", 1 << 20),
    "release_public_pem": (APPROVAL / "release-public.pem", 8192),
    "r13_verifier_pem": (APPROVAL / "r13-verifier-public.pem", 8192),
    "r13_ak_pem": (APPROVAL / "r13-ak-public.pem", 8192),
    "approved_pcrs_raw": (APPROVAL / "approved-pcrs.json", 1 << 20),
    "certificate_raw": (INBOX / "certificate.json", 1 << 20),
    "capture_raw": (INBOX / "r13-capture.json", 1 << 20),
    "permit_raw": (INBOX / "permit.json", 1 << 16),
}


def database_path(path):
    for parent in reversed(path.parents):
        s = parent.lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022,
             "activation_database_directory")
    for suffix in ("", "-wal", "-shm", "-journal"):
        try:
            s = Path(str(path) + suffix).lstat()
        except FileNotFoundError:
            if not suffix:
                raise ValueError("activation_database_not_provisioned:" + path.name) from None
            continue
        need(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1
             and not s.st_mode & 0o022, "activation_database_permissions")


class ProtectedWriter:
    """Open write handles only after the verified admission callback runs.

    The pre-commit canary gate (canary_admission.CanaryGate) re-checks every
    staged row against host reality before the coordinator may write the
    selector. Anything but ADMIT refuses, and no gate refuses.
    """

    def __init__(self, journal, adapter, canary_gate=None):
        self.journal, self.adapter, self.canary_gate = journal, adapter, canary_gate

    def apply(self, plan, permit, *, admission_binding):
        self.journal.check_lock()
        need(isinstance(permit, admission.AdmissionPermit) and admission_binding
             and admission_binding["permit_id"] == permit.payload["permit_id"],
             "activation_verified_permit_required")
        database_path(DEFAULT_ROOT / "journal.sqlite3")
        database_path(PROJECTION_DB)
        with ExitStack() as close:
            store = MeasuredProjectionGenerationStore(str(PROJECTION_DB))
            close.callback(store.close)
            adapter = BpfProjectionAdapter(store)
            close.callback(adapter.close)
            need({k: m.info["id"] for k, m in adapter.maps.items()} ==
                 {k: m.info["id"] for k, m in self.adapter.maps.items()}, "activation_map_set_changed")
            need(self.canary_gate is not None, "canary_admission_gate_required")
            verdict = canary_admission.require_admit(self.canary_gate(plan, adapter))
            # Recorded in the projection journal with the admission evidence.
            binding = dict(admission_binding, canary_admission=canary_admission.summary(verdict))
            return ProjectionCoordinator(Journal(), adapter).apply(
                plan, permit, admission_binding=binding)


class ProtectedReview:
    def __init__(self, backends):
        self.backends = backends

    def consume(self, certificate, enrollment, *, expected):
        database_path(REVIEW_DB)
        return ReviewJournal(REVIEW_DB, backends=self.backends).consume(
            certificate, enrollment, expected=expected)


def run_activation(runtime):
    need(os.geteuid() == 0 and sys.flags.isolated and sys.flags.no_site
         and sys.flags.dont_write_bytecode
         and Path(__file__).resolve() == runtime / "app/tools/gen14_host_activation.py",
         "activation_requires_protected_runtime")
    request = protected_input(APPROVAL / "reviewed-request.json", 8 << 20)
    context = protected_input(APPROVAL / "approved-context.json", 4096)
    pin = protected_input(APPROVAL / "approved-context.sha256", 65).decode("ascii").strip()
    trusted, expected, plan, _ = admission.admission_context(context, pin, request)
    inputs = {k: protected_input(path, limit) for k, (path, limit) in INPUTS.items()}
    bundle = INBOX / "rekor-bundle.json"
    trust = APPROVAL / "sigstore-trust.json"
    policy = APPROVAL / "rekor-policy.json"
    for path, limit in ((bundle, 1 << 20), (trust, 1 << 20), (policy, 4096)):
        protected_input(path, limit)
    op = protected_input(APPROVAL / "openssl.sha256", 65).decode("ascii").strip()
    need(hex64(op), "activation_openssl_pin")
    openssl = Path("/usr/bin/openssl").resolve(strict=True)
    protected_input(openssl, 16 << 20)
    backends = Backends(root=runtime / "app", openssl_path=openssl, expected_openssl_pin=op)
    # Refuse a missing/expired/wrong-scope permit before touching even the
    # read-only BPF and ledger handles. The admission gate verifies it again.
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from time import time
    key = load_pem_public_key(admission.pinned(inputs["release_public_pem"],
                                              trusted["release_key_pem_sha256"], "admission_release_key_pin"))
    admission.verify_admission_permit(strict_load(inputs["permit_raw"]), key, plan,
                                      expected["boot_id"], int(time()), admission.AttemptTime())
    for path in (PROJECTION_DB, REVIEW_DB, DEFAULT_ROOT / "journal.sqlite3"):
        database_path(path)
    journal = Journal(read_only=True)
    staged = strict_load(request)
    target_manifest = canonical(staged["manifest"])
    gate = canary_admission.CanaryGate(staged["manifest"], canary_admission.CanaryAdmission(
        explainers=[canary_admission.DpkgExplainer()],
        minimum_free_rows=staged["deployment"]["minimum_free_rows"],
        minimum_capacity=staged["deployment"]["minimum_map_capacity"]))
    with ExitStack() as close:
        store = MeasuredProjectionGenerationStore(str(PROJECTION_DB), read_only=True)
        close.callback(store.close)
        adapter = BpfProjectionAdapter(store, read_only=True)
        close.callback(adapter.close)

        def live_snapshot():
            snapshot = read_only_host_checkpoint(request)
            adapter.validate_scope(plan)
            need(canonical(adapter._manifest(plan)) == target_manifest, "activation_staged_manifest_mismatch")
            # Canary admission runs here too, i.e. before the review is
            # consumed: a drifted host must not burn a witness review.
            canary_admission.require_admit(gate(plan, adapter))
            return snapshot

        return admission.activate(
            context_raw=context, context_sha256=pin, request_raw=request, **inputs,
            bundle_path=bundle, trust_path=trust, rekor_policy_path=policy,
            review_journal=ProtectedReview(backends), coordinator=ProtectedWriter(journal, adapter, gate),
            live_snapshot=live_snapshot, rekor_site=runtime / "site")
