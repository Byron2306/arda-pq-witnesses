import json
from unittest.mock import patch
import unittest

from tools import gen12_release_authority as signer
from tests import test_gen12_release_authority as gen12_tests

GEN13_ID = "measured-" + "1" * 32


class Gen13ReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        gen12_tests.ReleaseTests.setUpClass.__func__(cls)
        cls.p13 = dict(cls.p, generation=13, manifest_id=GEN13_ID)

    def pinned(self, p=None):
        p = p or self.p13
        return (patch.object(signer, "GEN13_TEMPLATE_PIN", signer.sha(signer.canonical(p))),
                patch.object(signer, "GEN13_MANIFEST_ID", GEN13_ID))

    def test_unpinned_gen13_fails_closed(self):
        with self.assertRaisesRegex(ValueError, "gen13_template_not_pinned"):
            signer.issue(self.p13, self.der, self.pin, "24", generation=13)

    def test_gen13_roundtrip_has_distinct_schema(self):
        a, b = self.pinned()
        with a, b:
            receipt = signer.issue(self.p13, self.der, self.pin, "24", clock=lambda: self.now, generation=13)
            self.assertEqual(receipt["schema"], signer.GEN13_SCHEMA)
            result = signer.assemble(self.p13, receipt, self.pem, self.pin, self.now, generation=13)
            self.assertEqual(result["payload"]["generation"], 13)
            self.assertEqual(result["payload"]["manifest_id"], GEN13_ID)
            with self.assertRaisesRegex(ValueError, "gen12_template_not_pinned|reviewed_template_hash|detached_receipt_binding"):
                signer.assemble(self.p13, receipt, self.pem, self.pin, self.now, generation=12)

    def test_gen13_pin_cannot_sign_gen12_14_or_production(self):
        for change in ({"generation": 12}, {"generation": 14}, {"production_admission_authorized": True},
                       {"manifest_id": "measured-b28567e939474e3ea436872aadd9e1c3"}):
            p = dict(self.p13, **change)
            a, b = self.pinned(p)
            with self.subTest(change=change), a, b, self.assertRaisesRegex(ValueError, "gen13_boot_only"):
                signer.issue(p, self.der, self.pin, "24", generation=13)

    def test_generation_14_unsupported(self):
        with self.assertRaisesRegex(ValueError, "unsupported_generation"):
            signer.issue(dict(self.p13, generation=14), self.der, self.pin, "24", generation=14)

    def test_gen13_workflow_identity(self):
        commit = "b" * 40
        env = {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_dispatch",
               "GITHUB_REPOSITORY": signer.REPO, "GITHUB_REPOSITORY_ID": signer.REPO_ID,
               "GITHUB_REF": "refs/heads/main", "GITHUB_REF_PROTECTED": "true",
               "GITHUB_WORKFLOW_REF": signer.REPO + "/.github/workflows/arda-release-gen13-boot.yml@refs/heads/main",
               "ARDA_RELEASE_APPROVED_COMMIT": commit, "GITHUB_SHA": commit, "ARDA_RELEASE_ENABLED": "true"}
        signer.protect_context(env, "sign", 13)
        with self.assertRaisesRegex(ValueError, "unapproved_workflow_context"):
            signer.protect_context(env, "sign", 12)


if __name__ == "__main__":
    unittest.main()
