"""Offline admission integration using disposable keys, journals and selector."""
import base64
import copy
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import test_quorum
import test_r13_bridge
import test_rekor_commitment
from arda_quorum.proposal import public_commitment, validate_request
from arda_quorum.quorum import DOMAIN, canonical, sha

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "reviewed-runtime"))
from backend.services.projection_journal import PERMIT_DOMAIN, verify_permit
from tools.guest_admission import GuestAdmission
from tools import production_admission as gate


class AdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_quorum.QuorumTests.setUpClass()
        cls.addClassCleanup(test_quorum.QuorumTests.tearDownClass)
        cls.r13 = test_r13_bridge.R13BridgeTests
        cls.r13.setUpClass(boot_id="4a52cc20-d85c-486c-8e5c-6a27ac78eb1f")
        cls.pq = test_quorum.QuorumTests
        request = json.loads((ROOT / "inputs/generation14-staging-request.json").read_bytes())
        request["boot_id"] = cls.r13.boot
        request["manifest"]["cgroup_kernel_id"] = 77
        request["deployment"].update(r13_policy_sha256=cls.r13.pins["policy_sha256"],
                                     r13_ak_spki_sha256=cls.r13.pins["ak_spki_sha256"],
                                     r13_verifier_spki_sha256=cls.r13.pins["verifier_spki_sha256"])
        cls.plan = dict(action="activate", scope_id=77, scope_path=gate.RING,
                        prior_generation=12, **{k: request[k] for k in
                                                 ("manifest_id", "manifest_digest", "generation", "node_id")})
        request["activation_plan"] = cls.plan
        cls.request = canonical(request)
        cls.expected = validate_request(cls.request, sha(cls.request))
        cls.expected["r13_evidence_sha256"] = sha(canonical(cls.r13.capture))
        cls.cert = copy.deepcopy(cls.pq.certificate)
        cls.cert["proposal"].update(cls.expected, issued_at=1000)
        for vote in cls.cert["votes"]:
            body = vote["payload"]
            body.update(issued_at=1000, proposal_sha256=sha(canonical(cls.cert["proposal"])))
            vote["signature_b64"] = base64.b64encode(cls.pq.signers.sign(
                body["provider"], DOMAIN + canonical(body))).decode()

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.now = 1000
        self.release = Ed25519PrivateKey.generate()
        self.pem = self.release.public_key().public_bytes(serialization.Encoding.PEM,
                                                            serialization.PublicFormat.SubjectPublicKeyInfo)
        self.fixture = test_rekor_commitment.RekorCommitmentTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.context = dict(schema=gate.SCHEMA, request_sha256=sha(self.request),
                            current_boot_deployment_sha256="7" * 64, enrollment_sha256=sha(canonical(self.pq.policy)),
                            release_key_pem_sha256=sha(self.pem), rekor_policy_sha256=self.fixture.policy_pin)
        self.host = dict(boot_id=self.r13.boot, machine_id_sha256=self.expected["machine_id_sha256"],
                         boot_deployment_sha256=self.context["current_boot_deployment_sha256"],
                         scope_id=77, scope_path=gate.RING, live_selector=12)
        self.guest = GuestAdmission(temp.name, boot_id=self.r13.boot, clock=lambda: self.now,
                                    scope_id=77, scope_path=gate.RING, initial_generation=12,
                                    backends=self.pq.backend, release_key=self.release.public_key())
        self.rekor_exit = 0
        self.after_rekor = lambda: None
        offline = patch.object(gate.rekor, "subprocess",
                               SimpleNamespace(run=self.sigstore, DEVNULL=subprocess.DEVNULL))
        offline.start()
        self.addCleanup(offline.stop)

    def sigstore(self, args, **kwargs):
        self.assertIn("--offline", args)
        self.assertEqual(Path(args[-1]).read_bytes(), canonical(public_commitment(self.cert)))
        self.after_rekor()
        return subprocess.CompletedProcess(args, self.rekor_exit)

    def permit(self, *, domain=b"ARDA/GEN14/ADMISSION-AUTHORIZATION/v1\0", **overrides):
        context_hash, cert_hash, bundle_hash = (sha(canonical(self.context)), sha(canonical(self.cert)),
                                                 sha(self.fixture.bundle_path.read_bytes()))
        permit_id = gate.bound_permit_id(context_hash, cert_hash, bundle_hash)
        payload = dict(self.plan, schema="arda.gen14.admission_permit.v1", permit_id=permit_id,
                       boot_id=self.r13.boot, issued_at=1000, expires_at=1100,
                       context_sha256=context_hash, certificate_sha256=cert_hash,
                       rekor_bundle_sha256=bundle_hash,
                       production_cutover_authorized=True)
        payload.update(overrides)
        return canonical(dict(payload=payload, signature_b64=base64.b64encode(
            self.release.sign(domain + canonical(payload))).decode()))

    def execute(self, **overrides):
        args = dict(context_raw=canonical(self.context), context_sha256=sha(canonical(self.context)),
                    request_raw=self.request, enrollment_raw=canonical(self.pq.policy),
                    release_public_pem=self.pem, r13_verifier_pem=self.r13.public,
                    r13_ak_pem=self.r13.ak_public, approved_pcrs_raw=canonical(self.r13.profile),
                    capture_raw=canonical(self.r13.capture), certificate_raw=canonical(self.cert),
                    permit_raw=self.permit(), bundle_path=self.fixture.bundle_path,
                    trust_path=self.fixture.trust_path, rekor_policy_path=self.fixture.policy_path,
                    review_journal=self.guest.review, coordinator=self.guest.coordinator,
                    live_snapshot=lambda: dict(self.host))
        args.update(overrides)
        return gate.activate(**args)

    def reviews(self):
        with self.guest.review.connect() as conn:
            return conn.execute("SELECT count(*) FROM reviews").fetchone()[0]

    def untouched(self):
        self.assertEqual(self.reviews(), 0)
        self.assertEqual(self.guest.active_generation(), 12)
        self.assertEqual(self.guest.journal.rows(), [])

    def test_exact_chain_consumes_once_and_journals_evidence_with_projection(self):
        result = self.execute()
        self.assertEqual(result["phase"], "COMMITTED")
        self.assertEqual(self.guest.active_generation(), 14)
        self.assertEqual(self.reviews(), 1)
        row, = self.guest.journal.rows()
        kinds = [op["kind"] for op in row["operations"]]
        self.assertLess(kinds.index("production_admission_evidence"), kinds.index("guest_selector_write"))
        binding, = (op["details"] for op in row["operations"] if op["kind"] == "production_admission_evidence")
        self.assertEqual(binding, result["binding"])
        self.assertEqual(binding["request_sha256"], sha(self.request))
        with self.assertRaisesRegex(ValueError, "admission_prior_selector_changed"):
            self.execute()

    def test_protected_writer_runs_existing_transaction_after_verified_evidence(self):
        from tools import gen14_host_activation as host
        adapter = self.guest.coordinator.adapter
        adapter.maps = {"fixture": SimpleNamespace(info={"id": 17})}
        adapter.close = lambda: None
        calls = []

        def admit(plan, live_adapter):  # canary gate stub: host reality is faked here
            calls.append(plan["generation"])
            return {"schema": host.canary_admission.SCHEMA, "verdict": "ADMIT", "reasons": [],
                    "checked_rows": 137, "row_counts": {}, "revalidate_paths": [], "evidence_sha256": "0" * 64}
        writer = host.ProtectedWriter(self.guest.journal, adapter, admit)
        with (patch.object(host, "database_path"),
              patch.object(host, "MeasuredProjectionGenerationStore") as write_store,
              patch.object(host, "Journal", return_value=self.guest.journal),
              patch.object(host, "BpfProjectionAdapter", return_value=adapter)):
            with self.assertRaisesRegex(ValueError, "admission_permit_fields"):
                self.execute(coordinator=writer, permit_raw=b'{"payload":{},"signature_b64":""}')
            write_store.assert_not_called()
            self.untouched()
            result = self.execute(coordinator=writer)
            write_store.assert_called_once()
        self.assertEqual(result["phase"], "COMMITTED")
        self.assertEqual(self.guest.active_generation(), 14)
        events = [op["kind"] for op in self.guest.journal.rows()[0]["operations"]]
        self.assertLess(events.index("production_admission_evidence"), events.index("guest_selector_write"))
        self.assertEqual(calls, [14])
        evidence = next(op for op in self.guest.journal.rows()[0]["operations"]
                        if op["kind"] == "production_admission_evidence")
        self.assertEqual(evidence["details"]["canary_admission"]["verdict"], "ADMIT")

    def test_tampered_context_or_request_refuses(self):
        for override, reason in (({"context_sha256": "f" * 64}, "admission_context_pin"),
                                 ({"request_raw": self.request + b" "}, "staging_request_pin")):
            with self.subTest(override=override), self.assertRaisesRegex(ValueError, reason):
                self.execute(**override)
        self.untouched()

    def test_r13_pass_summary_or_missing_vote_is_not_evidence(self):
        broken = copy.deepcopy(self.cert)
        broken["votes"].pop()
        for overrides in ({"certificate_raw": canonical(broken)}, {"capture_raw": b'{"status":"PASS"}'}):
            with self.subTest(overrides=overrides), self.assertRaisesRegex(ValueError, "admission_r13_or_quorum_refused"):
                self.execute(**overrides)
        self.untouched()

    def test_bare_valid_signature_or_other_permit_scope_refuses(self):
        with self.assertRaisesRegex(ValueError, "admission_permit_context_certificate_rekor_binding"):
            self.execute(permit_raw=self.permit(permit_id="a" * 32))
        with self.assertRaisesRegex(ValueError, "permit_plan_binding"):
            self.execute(permit_raw=self.permit(scope_id=88))
        self.untouched()

    def test_legacy_signed_activation_cannot_enter_gen14_admission(self):
        payload = dict(self.plan, schema="arda.projection.permit.v1",
                       permit_id=gate.bound_permit_id(sha(canonical(self.context)),
                           sha(canonical(self.cert)), sha(self.fixture.bundle_path.read_bytes())),
                       boot_id=self.r13.boot, issued_at=1000, expires_at=1100,
                       production_cutover_authorized=True)
        envelope = dict(payload=payload, signature_b64=base64.b64encode(
            self.release.sign(PERMIT_DOMAIN + canonical(payload))).decode())
        verify_permit(envelope, self.release.public_key(), self.plan, self.r13.boot, self.now)
        with self.assertRaisesRegex(ValueError, "admission_permit_fields"):
            self.execute(permit_raw=canonical(envelope))
        self.untouched()

    def test_gen14_permit_is_not_a_legacy_projection_permit(self):
        envelope = json.loads(self.permit())
        with self.assertRaisesRegex(ValueError, "permit_fields|permit_not_production_authorization"):
            verify_permit(envelope, self.release.public_key(), self.plan, self.r13.boot, self.now)
        self.untouched()

    def test_gen14_fields_signed_with_legacy_domain_are_refused(self):
        with self.assertRaisesRegex(ValueError, "permit_signature"):
            self.execute(permit_raw=self.permit(domain=PERMIT_DOMAIN))
        self.untouched()

    def test_explicit_rekor_digest_mismatch_refuses_despite_matching_permit_id(self):
        with self.assertRaisesRegex(ValueError, "admission_permit_context_certificate_rekor_binding"):
            self.execute(permit_raw=self.permit(rekor_bundle_sha256="a" * 64))
        self.untouched()

    def test_expired_or_mismatched_proof_never_reserves(self):
        self.rekor_exit = 1
        with self.assertRaisesRegex(ValueError, "sigstore_verification_refused"):
            self.execute()
        self.rekor_exit = 0
        self.after_rekor = lambda: setattr(self, "now", 1100)
        with self.assertRaisesRegex(ValueError, "permit_expired_or_future"):
            self.execute()
        self.untouched()

    def test_live_scope_change_after_external_verification_refuses_before_reservation(self):
        self.after_rekor = lambda: self.host.update(scope_id=88)
        with self.assertRaisesRegex(ValueError, "admission_live_context_changed"):
            self.execute()
        self.untouched()

    def test_clock_rollback_after_external_verification_never_reserves(self):
        self.after_rekor = lambda: setattr(self, "now", 999)
        # Bypass the guest fixture's independent clock guard to exercise the
        # production candidate's own rollback check.
        with (patch.object(self.guest.journal, "clock", lambda: self.now),
              self.assertRaisesRegex(ValueError, "admission_clock_rollback")):
            self.execute()
        self.untouched()

    def test_crash_gap_burns_reservation_and_cannot_retry(self):
        with patch.object(self.guest.coordinator, "apply", side_effect=RuntimeError("fixture failure")):
            with self.assertRaisesRegex(RuntimeError, "fixture failure"):
                self.execute()
        self.assertEqual(self.reviews(), 1)
        self.assertEqual(self.guest.active_generation(), 12)
        self.assertEqual(self.guest.journal.rows(), [])
        with self.assertRaisesRegex(ValueError, "admission_review_consumption_refused"):
            self.execute()

    def test_permit_does_not_outlive_shortest_review_evidence(self):
        with self.assertRaisesRegex(ValueError, "admission_permit_outlives_review"):
            self.execute(permit_raw=self.permit(expires_at=1101))
        self.untouched()


class OfficialCliTests(unittest.TestCase):
    def test_bare_activate_refuses_before_constructing_journal(self):
        # Snapshot omits the full file measurement implementation. The CLI
        # must refuse bare activation before the adapter could use it.
        key = "backend.services.proof_file_measurement"
        fixture = ModuleType(key)
        fixture.open_measured = lambda *_: self.fail("unexpected measurement")
        with patch.dict(sys.modules, {key: fixture}):
            from backend.services import projection_ctl
        with (patch.object(sys, "argv", ["projection_ctl", "apply", "permit.json"]),
              patch.object(projection_ctl.os, "geteuid", return_value=0),
              patch.object(projection_ctl, "protected_json", return_value={"payload": {"action": "activate"}}),
              patch.object(projection_ctl, "Journal") as journal):
            with self.assertRaisesRegex(ValueError, "activation_requires_integrated_admission"):
                projection_ctl.main()
            journal.assert_not_called()


if __name__ == "__main__":
    unittest.main()
