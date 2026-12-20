import base64
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zlib

from tools import gen16_release_authority as signer

LOADER = signer.GEN16_LOADER
OBJECT = signer.GEN16_OBJECT


class Gen16ReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.der = signer.new_der()
        with tempfile.TemporaryDirectory() as td:
            key = Path(td) / "key"
            signer.write_der(key, cls.der)
            cls.pem = signer.pem_from_der(key)
        cls.pin = signer.sha(cls.pem)
        arts = {f"/boot/test-fixture-{i}": "00" * 32 for i in range(signer.GEN16_ARTIFACTS - 2)}
        arts[LOADER] = "11" * 32
        arts[OBJECT] = "22" * 32
        cls.p = {"generation": 16, "production_admission_authorized": False,
                 "schema": "arda.boot.deployment.v1",
                 "boot_scope_path": "/sys/fs/cgroup/system.slice/arda-ring0.service",
                 "manifest_id": signer.GEN16_MANIFEST_ID, "manifest_digest": signer.GEN16_MANIFEST_DIGEST,
                 "loader_path": LOADER, "bpf_object_path": OBJECT, "artifacts": arts,
                 "r13_policy_sha256": signer.GEN16_R13_POLICY}
        cls.now = 1700000000

    def setUp(self):
        ctx = patch.object(signer, "TEMPLATE_PIN", signer.sha(signer.canonical(self.p)))
        self.addCleanup(ctx.stop)
        ctx.start()

    def sign(self, p=None):
        return signer.issue(p or self.p, self.der, self.pin, "24", clock=lambda: self.now)

    def test_roundtrip_gen16_and_schema(self):
        receipt = self.sign()
        self.assertEqual(receipt["schema"], "arda.gen16.detached-boot-signature.v1")
        self.assertNotIn("artifacts", json.dumps(receipt))
        self.assertNotIn(base64.b64encode(self.der).decode(), json.dumps(receipt))
        result = signer.assemble(self.p, receipt, self.pem, self.pin, self.now)
        self.assertEqual(result["payload"]["generation"], 16)
        self.assertIs(result["payload"]["production_admission_authorized"], False)

    def test_gen12_and_other_generations_refused_even_if_pinned(self):
        for change in ({"generation": 12}, {"generation": 14}, {"generation": 15},
                       {"production_admission_authorized": True}, {"manifest_id": "measured-" + "0" * 32},
                       {"manifest_digest": "sha256:" + "0" * 64}, {"loader_path": "/usr/lib/arda/x"},
                       {"bpf_object_path": "/usr/lib/arda/y"}):
            p = dict(self.p, **change)
            with self.subTest(change=change), patch.object(signer, "TEMPLATE_PIN", signer.sha(signer.canonical(p))):
                with self.assertRaisesRegex(ValueError, "gen16_boot_only"):
                    self.sign(p)

    def test_artifact_count_pinned(self):
        p = copy.deepcopy(self.p)
        p["artifacts"].pop("/boot/test-fixture-0")
        with patch.object(signer, "TEMPLATE_PIN", signer.sha(signer.canonical(p))):
            with self.assertRaisesRegex(ValueError, "gen16_boot_only"):
                self.sign(p)

    def test_template_hash_and_unpinned(self):
        with self.assertRaisesRegex(ValueError, "reviewed_template_hash"):
            self.sign(dict(self.p, minimum_free_rows=1))
        with patch.object(signer, "TEMPLATE_PIN", ""), self.assertRaisesRegex(ValueError, "gen16_template_not_pinned"):
            self.sign()

    def test_receipt_from_other_schema_refused(self):
        receipt = self.sign()
        receipt["schema"] = "arda.gen12.detached-boot-signature.v1"
        with self.assertRaisesRegex(ValueError, "detached_receipt_binding"):
            signer.assemble(self.p, receipt, self.pem, self.pin, self.now)

    def test_compressed_template(self):
        raw = zlib.compress(signer.canonical(self.p), 9)
        self.assertEqual(signer.decode_template(base64.b64encode(raw).decode()), self.p)

    def test_workflow_identity_is_gen16_workflow_only(self):
        commit = "a" * 40
        env = {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_dispatch",
               "GITHUB_REPOSITORY": signer.REPO, "GITHUB_REPOSITORY_ID": signer.REPO_ID,
               "GITHUB_REF": "refs/heads/main", "GITHUB_REF_PROTECTED": "true",
               "GITHUB_WORKFLOW_REF": signer.REPO + "/.github/workflows/arda-release-gen16-boot.yml@refs/heads/main",
               "ARDA_RELEASE_APPROVED_COMMIT": commit, "GITHUB_SHA": commit, "ARDA_RELEASE_ENABLED": "true"}
        signer.protect_context(env, "sign")
        gen12 = dict(env, GITHUB_WORKFLOW_REF=signer.REPO + "/.github/workflows/arda-release-gen12-continuity.yml@refs/heads/main")
        with self.assertRaisesRegex(ValueError, "unapproved_workflow_context"):
            signer.protect_context(gen12, "sign")
        with self.assertRaises(KeyError):
            signer.protect_context(env, "enroll")

    def test_no_enroll_and_same_key_secret(self):
        self.assertFalse(hasattr(signer, "enroll"))
        self.assertEqual(signer.KEY_SECRET, "ARDA_GEN12_RELEASE_ED25519_PKCS8_B64")
        self.assertEqual(signer.TEMPLATE_SECRET, "ARDA_GEN16_RELEASE_TEMPLATE_ZLIB_B64")
        self.assertEqual(signer.DOMAIN, b"ARDA/BOOT-DEPLOYMENT/v1\0")

    def test_real_template_pin_matches_built_template_if_present(self):
        import os
        built = Path(os.environ.get("G16_BOOT_TEMPLATE", str(Path.home() / "arda-gen16-prep/out/gen16-boot-template.json")))
        if not built.exists():
            self.skipTest("built template not present")
        raw = built.read_bytes()
        p = signer.parse(raw)
        with patch.object(signer, "TEMPLATE_PIN", type(self)._real_pin):
            self.assertEqual(signer.template(raw), p)
        self.assertEqual(signer.sha(raw), "2213da404bbd5bafc30a3dd6996d8757646063b7c1cf92ae608625998b6d69ec")
        self.assertEqual(p["r13_policy_sha256"], signer.GEN16_R13_POLICY)

    def test_old_policy_template_refused_even_if_pinned(self):
        for pol in ("073b99a8c8752bafb09985303efa87c4142a4df3124b77525334ce5f3d19f390", None):
            p = dict(self.p)
            if pol is None:
                p.pop("r13_policy_sha256")
            else:
                p["r13_policy_sha256"] = pol
            with self.subTest(pol=pol), patch.object(signer, "TEMPLATE_PIN", signer.sha(signer.canonical(p))):
                with self.assertRaisesRegex(ValueError, "gen16_boot_only"):
                    self.sign(p)

    def test_gen15_receipt_schema_refused(self):
        receipt = self.sign()
        receipt["schema"] = "arda.gen15.detached-boot-signature.v1"
        with self.assertRaisesRegex(ValueError, "detached_receipt_binding"):
            signer.assemble(self.p, receipt, self.pem, self.pin, self.now)


Gen16ReleaseTests._real_pin = signer.TEMPLATE_PIN

if __name__ == "__main__":
    unittest.main()
