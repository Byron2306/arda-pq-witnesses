import base64
import copy
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import test_quorum
import test_r13_bridge
import test_r13_quorum
import test_rekor_commitment
from arda_quorum.proposal import public_commitment
from arda_quorum.quorum import canonical, sha
from tools import verify_rekor_commitment as rekor


class ShadowAdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_r13_quorum.BoundQuorumTests.setUpClass()
        cls.addClassCleanup(test_r13_quorum.BoundQuorumTests.tearDownClass)

    def setUp(self):
        self.fixture = test_rekor_commitment.RekorCommitmentTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.cert = copy.deepcopy(test_r13_quorum.BoundQuorumTests.certificate)
        self.expected = dict(test_r13_quorum.BoundQuorumTests.expected)
        self.plan = dict(action="activate", scope_id=11, scope_path="/sys/fs/cgroup/shadow-test",
                         prior_generation=13, node_id="guest",
                         **{k: self.expected[k] for k in ("generation", "manifest_id", "manifest_digest")})
        self.enrollment = canonical(test_quorum.QuorumTests.policy)
        self.release = Ed25519PrivateKey.generate()
        self.diagnostic = Ed25519PrivateKey.generate()
        self.now = 1000
        self.offline_exit = 0
        self.after_offline = lambda: None
        self.offline_calls = 0
        patcher = patch.object(rekor, "subprocess", SimpleNamespace(
            run=self.offline, DEVNULL=subprocess.DEVNULL, TimeoutExpired=subprocess.TimeoutExpired))
        patcher.start()
        self.addCleanup(patcher.stop)

    def offline(self, command, **kwargs):
        self.offline_calls += 1
        self.assertIn("--offline", command)
        self.assertEqual(Path(command[-1]).read_bytes(), canonical(public_commitment(self.cert)))
        self.after_offline()
        return subprocess.CompletedProcess(command, self.offline_exit)

    def signed(self, **replacements):
        payload = dict(schema="arda.pq.shadow_permit.v1", boot_id=self.expected["boot_id"],
                       plan_sha256=sha(canonical(self.plan)), certificate_sha256=sha(canonical(self.cert)),
                       issued_at=1000, expires_at=1100, production_cutover_authorized=False)
        payload.update(replacements)
        sig = self.diagnostic.sign(b"ARDA/SHADOW-ADMISSION-PERMIT/v1\0" + canonical(payload))
        return dict(payload=payload, signature_b64=base64.b64encode(sig).decode("ascii"))

    def production_permit(self):
        digest = sha(canonical(self.cert))
        payload = dict(self.plan, schema="arda.projection.permit.v1",
                       permit_id=sha(b"ARDA/GUEST-CERTIFICATE-PERMIT/v1\0" + bytes.fromhex(digest))[:32],
                       boot_id=self.expected["boot_id"], issued_at=1000, expires_at=1100,
                       production_cutover_authorized=True)
        sig = self.release.sign(b"ARDA/PROJECTION-PERMIT/v1\0" + canonical(payload))
        return dict(payload=payload, signature_b64=base64.b64encode(sig).decode("ascii"))

    def shadow(self, **changes):
        from tools import shadow_admission

        args = dict(plan=self.plan, expected=self.expected, boot_id=self.expected["boot_id"],
                    certificate=self.cert, enrollment_raw=self.enrollment,
                    enrollment_sha256=sha(self.enrollment), capture=test_r13_bridge.R13BridgeTests.capture,
                    r13_gate=test_r13_bridge.R13BridgeTests.gate, permit=self.signed(),
                    release_key=self.release.public_key(), shadow_key=self.diagnostic.public_key(),
                    backends=test_quorum.QuorumTests.backend,
                    bundle_path=self.fixture.bundle_path, trust_path=self.fixture.trust_path,
                    rekor_policy_path=self.fixture.policy_path, rekor_policy_sha256=self.fixture.policy_pin,
                    clock=lambda: self.now)
        args.update(changes)
        return shadow_admission.verify(**args)

    def test_repeated_valid_evidence_does_not_open_a_database_or_change_inputs(self):
        before = {p.name: p.read_bytes() for p in self.fixture.root.iterdir()}
        with patch.object(sqlite3, "connect", side_effect=AssertionError("must not open a journal")):
            first, second = self.shadow(), self.shadow()
        self.assertEqual(first, second)
        self.assertEqual(first["decision"], "WOULD_ADMIT")
        self.assertEqual(first["certificate_sha256"], sha(canonical(self.cert)))
        self.assertIs(first["production_authorized"], False)
        self.assertEqual(first["permit_binding"], "arda.pq.shadow_permit.v1")
        self.assertIs(first["live_state_checked"], False)
        self.assertEqual(first["interlock"], "KEEP_CLOSED")
        self.assertEqual(self.offline_calls, 2)
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.fixture.root.iterdir()})

    def test_wrong_boot_wrong_candidate_and_wrong_enrollment_refuse(self):
        for changes, stage in (
            ({"boot_id": "17e16991-6f3d-460a-a30c-ebd9c218e427"}, "context"),
            ({"plan": dict(self.plan, generation=15)}, "context"),
            ({"enrollment_sha256": "0" * 64}, "enrollment"),
        ):
            with self.subTest(stage=stage):
                self.assert_refusal(self.shadow(**changes), stage)
        self.assertEqual(self.offline_calls, 0)

    def test_real_signature_on_unbound_or_outliving_permit_refuses(self):
        self.assert_refusal(self.shadow(permit=self.signed(certificate_sha256="f" * 64)), "permit")
        self.assert_refusal(self.shadow(permit=self.signed(expires_at=1101)), "permit")
        other_scope = dict(self.plan, scope_id=12)
        self.assert_refusal(self.shadow(permit=self.signed(plan_sha256=sha(canonical(other_scope)))), "permit")
        self.assert_refusal(self.shadow(permit=self.signed(production_cutover_authorized=True)), "permit")
        self.assertEqual(self.offline_calls, 0)

    def test_production_and_shadow_permits_are_not_interchangeable(self):
        from tools.shadow_admission import _permit_verifier

        verify_production = _permit_verifier().verify_permit
        verify_production(self.production_permit(), self.release.public_key(),
                          self.plan, self.expected["boot_id"], self.now)
        # Even if misconfigured with the diagnostic key, the real production
        # verifier cannot accept the shadow envelope.
        with self.assertRaises(ValueError):
            verify_production(self.signed(), self.diagnostic.public_key(),
                              self.plan, self.expected["boot_id"], self.now)
        self.assert_refusal(self.shadow(permit=self.production_permit()), "permit")
        self.assert_refusal(self.shadow(shadow_key=self.release.public_key()), "permit")
        self.assertEqual(self.offline_calls, 0)

    def test_diagnostic_issuer_matches_the_verifier_without_production_key(self):
        from tools.issue_shadow_permit import issue

        args = dict(plan=self.plan, certificate=self.cert, expected=self.expected, now=self.now,
                    private_key=self.diagnostic, shadow_key=self.diagnostic.public_key(),
                    release_key=self.release.public_key())
        permit = issue(**args)
        self.assertIs(permit["payload"]["production_cutover_authorized"], False)
        self.assertEqual(self.shadow(permit=permit)["decision"], "WOULD_ADMIT")
        with self.assertRaisesRegex(ValueError, "shadow_release_key_reuse"):
            issue(**dict(args, private_key=self.release, shadow_key=self.release.public_key()))
        with self.assertRaisesRegex(ValueError, "shadow_issue_candidate_binding"):
            issue(**dict(args, plan=dict(self.plan, generation=15)))
        with self.assertRaisesRegex(ValueError, "shadow_issue_certificate_window"):
            issue(**dict(args, now=1100))

    def test_forged_r13_pass_and_invalid_pq_signature_refuse(self):
        self.assert_refusal(self.shadow(capture={"r13_valid": True}), "r13_quorum")
        other = copy.deepcopy(self.cert)
        other["votes"][0]["signature_b64"] = "AAAA"
        self.assert_refusal(self.shadow(certificate=other), "r13_quorum")
        self.assertEqual(self.offline_calls, 0)

    def test_invalid_offline_proof_and_policy_pin_refuse(self):
        self.offline_exit = 1
        self.assert_refusal(self.shadow(), "rekor")
        self.assert_refusal(self.shadow(rekor_policy_sha256="0" * 64), "rekor")
        self.assertEqual(self.offline_calls, 1)

    def test_expiry_and_clock_rollback_during_rekor_refuse(self):
        for after in (1100, 999):
            with self.subTest(after=after):
                self.now = 1000
                self.after_offline = lambda: setattr(self, "now", after)
                self.assert_refusal(self.shadow(), "freshness")

    def assert_refusal(self, receipt, stage):
        self.assertEqual(receipt["decision"], "REFUSE", receipt)
        self.assertEqual(receipt["stage"], stage, receipt)
        self.assertIs(receipt["production_authorized"], False)
        self.assertEqual(receipt["interlock"], "KEEP_CLOSED")

    def test_cli_refuses_a_different_running_boot_before_loading_other_inputs(self):
        from tools import shadow_admission

        root = self.fixture.root
        boot = root / "boot_id"
        boot.write_text("17e16991-6f3d-460a-a30c-ebd9c218e427\n")
        request = shadow_admission.ROOT / "inputs/generation14-staging-request.json"
        args = ["--request", str(request)]
        for name in ("plan", "certificate", "capture", "permit", "enrollment",
                     "release-public-key", "shadow-public-key", "r13-verifier-public-key", "r13-ak-public-key",
                     "approved-pcrs", "rekor-bundle", "rekor-trust-config", "rekor-policy"):
            args += ["--" + name, str(root / "must-not-read")]
        for name in ("plan", "enrollment", "release-public-key", "shadow-public-key", "rekor-policy"):
            args += ["--" + name + "-sha256", "0" * 64]
        stream = io.StringIO()
        with patch.object(shadow_admission, "BOOT_ID", boot), redirect_stdout(stream):
            self.assertEqual(shadow_admission.main(args), 2)
        receipt = json.loads(stream.getvalue())
        self.assert_refusal(receipt, "host_context")
        self.assertEqual(receipt["reason"], "shadow_live_boot_differs_from_reviewed_request")
