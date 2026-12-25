import base64
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
import zlib

from tools import gen16_release_authority as gen16
from tools import gen18_release_authority as signer

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "gen18_release_authority.py"
LOADER = signer.GEN18_BASE_LOADER
OBJECT = signer.GEN18_BASE_OBJECT
G17_TEMPLATE = Path(os.environ.get(
    "G17_BOOT_TEMPLATE", str(Path.home() / "/data/byron/PROBATIO-GEN18-AUTHORITY-TRANSITION-20261225/lenovo-gen18-authority/out/gen18-boot-template.json")))
G17_REQUEST = Path(os.environ.get(
    "G17_BOOT_REQUEST", str(Path.home() / "/data/byron/PROBATIO-GEN18-AUTHORITY-TRANSITION-20261225/lenovo-gen18-authority/out/gen18-boot-request.json")))
G16_REQUEST = Path(os.environ.get(
    "G16_BOOT_REQUEST", str(Path.home() / "arda-gen16-prep/out/gen16-boot-request.json")))
G16_TEMPLATE = Path(os.environ.get(
    "G16_BOOT_TEMPLATE", str(Path.home() / "arda-gen16-prep/out/gen16-boot-template.json")))


class Gen18ReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.der = signer.new_der()  # ephemeral Ed25519 test key, never the release key
        with tempfile.TemporaryDirectory() as td:
            key = Path(td) / "key"
            signer.write_der(key, cls.der)
            cls.pem = signer.pem_from_der(key)
        cls.pin = signer.sha(cls.pem)
        arts = {f"/boot/test-fixture-{i}": "00" * 32 for i in range(signer.GEN18_ARTIFACTS - 2)}
        arts[LOADER] = "11" * 32
        arts[OBJECT] = "22" * 32
        cls.p = {"generation": 18, "production_admission_authorized": False,
                 "schema": "arda.boot.deployment.v1",
                 "boot_scope_path": "/sys/fs/cgroup/system.slice/arda-ring0.service",
                 "manifest_id": signer.GEN18_MANIFEST_ID, "manifest_digest": signer.GEN18_MANIFEST_DIGEST,
                 "loader_path": LOADER, "bpf_object_path": OBJECT, "artifacts": arts,
                 "r13_policy_sha256": signer.GEN18_R13_POLICY}
        cls.now = 1700000000

    def setUp(self):
        ctx = patch.object(signer, "TEMPLATE_PIN", signer.sha(signer.canonical(self.p)))
        self.addCleanup(ctx.stop)
        ctx.start()

    def sign(self, p=None):
        return signer.issue(p or self.p, self.der, self.pin, "24", clock=lambda: self.now)

    def test_pins(self):
        self.assertEqual(type(self)._real_pin,
                         "3d4018f8dc16146e5bf282d75cfe1d16382c12070d80ffd0255c5729dee53c22")
        self.assertEqual(signer.KEY_SECRET, "ARDA_GEN12_RELEASE_ED25519_PKCS8_B64")
        self.assertEqual(signer.TEMPLATE_SECRET, "ARDA_GEN18_RELEASE_TEMPLATE_ZLIB_B64")
        self.assertEqual(signer.SCHEMA, "arda.gen18.detached-boot-signature.v1")
        self.assertEqual(signer.GEN18_ARTIFACTS, 573)
        self.assertEqual(signer.DOMAIN, b"ARDA/BOOT-DEPLOYMENT/v1\0")
        self.assertFalse(hasattr(signer, "enroll"))

    def test_roundtrip_gen18_and_schema(self):
        receipt = self.sign()
        self.assertEqual(receipt["schema"], "arda.gen18.detached-boot-signature.v1")
        self.assertNotIn("artifacts", json.dumps(receipt))
        self.assertNotIn(base64.b64encode(self.der).decode(), json.dumps(receipt))
        result = signer.assemble(self.p, receipt, self.pem, self.pin, self.now)
        self.assertEqual(result["payload"]["generation"], 18)
        self.assertEqual(result["payload"]["loader_path"], LOADER)
        self.assertIs(result["payload"]["production_admission_authorized"], False)

    def test_other_generations_and_gen16_paths_refused_even_if_pinned(self):
        for change in ({"generation": 12}, {"generation": 15}, {"generation": 16}, {"generation": 17},
                       {"production_admission_authorized": True}, {"manifest_id": "measured-" + "0" * 32},
                       {"manifest_digest": "sha256:" + "0" * 64}, {"loader_path": "/usr/lib/arda/x"},
                       {"bpf_object_path": "/usr/lib/arda/y"},
                       {"loader_path": gen16.GEN16_LOADER}, {"bpf_object_path": gen16.GEN16_OBJECT}):
            p = dict(self.p, **change)
            with self.subTest(change=change), patch.object(signer, "TEMPLATE_PIN", signer.sha(signer.canonical(p))):
                with self.assertRaisesRegex(ValueError, "gen18_boot_only"):
                    self.sign(p)

    def test_gen15_artifact_leftover_refused_even_if_pinned(self):
        p = copy.deepcopy(self.p)
        p["artifacts"]["/usr/lib/arda/releases/gen15-foedus-r1/x"] = "33" * 32
        p["artifacts"].pop("/boot/test-fixture-0")
        with patch.object(signer, "TEMPLATE_PIN", signer.sha(signer.canonical(p))):
            with self.assertRaisesRegex(ValueError, "gen18_boot_only"):
                self.sign(p)

    def test_artifact_count_pinned(self):
        p = copy.deepcopy(self.p)
        p["artifacts"].pop("/boot/test-fixture-0")
        with patch.object(signer, "TEMPLATE_PIN", signer.sha(signer.canonical(p))):
            with self.assertRaisesRegex(ValueError, "gen18_boot_only"):
                self.sign(p)

    def test_tampered_signature_refused(self):
        receipt = self.sign()
        sig = bytearray(base64.b64decode(receipt["signature_b64"]))
        sig[0] ^= 1
        receipt["signature_b64"] = base64.b64encode(bytes(sig)).decode()
        with self.assertRaises(ValueError):
            signer.assemble(self.p, receipt, self.pem, self.pin, self.now)

    def test_template_hash_and_unpinned(self):
        with self.assertRaisesRegex(ValueError, "reviewed_template_hash"):
            self.sign(dict(self.p, minimum_free_rows=1))
        with patch.object(signer, "TEMPLATE_PIN", ""), self.assertRaisesRegex(ValueError, "gen18_template_not_pinned"):
            self.sign()

    def test_gen16_receipt_schema_refused(self):
        for schema in ("arda.gen16.detached-boot-signature.v1", "arda.gen15.detached-boot-signature.v1"):
            receipt = self.sign()
            receipt["schema"] = schema
            with self.subTest(schema=schema), self.assertRaisesRegex(ValueError, "detached_receipt_binding"):
                signer.assemble(self.p, receipt, self.pem, self.pin, self.now)

    def test_compressed_template(self):
        raw = zlib.compress(signer.canonical(self.p), 9)
        self.assertEqual(signer.decode_template(base64.b64encode(raw).decode()), self.p)

    def test_workflow_identity_is_gen18_workflow_only(self):
        commit = "a" * 40
        env = {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_dispatch",
               "GITHUB_REPOSITORY": signer.REPO, "GITHUB_REPOSITORY_ID": signer.REPO_ID,
               "GITHUB_REF": "refs/heads/main", "GITHUB_REF_PROTECTED": "true",
               "GITHUB_WORKFLOW_REF": signer.REPO + "/.github/workflows/arda-release-gen18-boot.yml@refs/heads/main",
               "ARDA_RELEASE_APPROVED_COMMIT": commit, "GITHUB_SHA": commit, "ARDA_RELEASE_ENABLED": "true"}
        signer.protect_context(env, "sign")
        for other in ("arda-release-gen16-boot.yml", "arda-release-gen12-continuity.yml"):
            bad = dict(env, GITHUB_WORKFLOW_REF=signer.REPO + "/.github/workflows/" + other + "@refs/heads/main")
            with self.subTest(other=other), self.assertRaisesRegex(ValueError, "unapproved_workflow_context"):
                signer.protect_context(bad, "sign")
        with self.assertRaisesRegex(ValueError, "unapproved_workflow_context"):
            signer.protect_context(dict(env, ARDA_RELEASE_ENABLED="false"), "sign")
        with self.assertRaises(KeyError):
            signer.protect_context(env, "enroll")

    # Real built template / requests (skipped when the local files are absent, e.g. on a CI checkout).
    def test_real_gen18_template_matches_pin(self):
        if not G17_TEMPLATE.exists():
            self.skipTest("built gen18 template not present")
        raw = G17_TEMPLATE.read_bytes()
        self.assertEqual(signer.sha(raw), type(self)._real_pin)
        with patch.object(signer, "TEMPLATE_PIN", type(self)._real_pin):
            p = signer.template(raw)
        self.assertEqual(p["generation"], 18)
        self.assertEqual(p["loader_path"], LOADER)
        self.assertEqual(p["bpf_object_path"], OBJECT)

    def run_cli(self, *args, stdin=None):
        return subprocess.run([sys.executable, str(TOOL), *map(str, args)], input=stdin,
                              capture_output=True, timeout=60, cwd=ROOT)

    def test_cli_encode_template_real_gen18_request_roundtrips(self):
        if not G17_REQUEST.exists():
            self.skipTest("gen18 request not present")
        r = self.run_cli("encode-template", "--request", G17_REQUEST)
        self.assertEqual(r.returncode, 0, r.stderr)
        raw = zlib.decompress(base64.b64decode(r.stdout, validate=True))
        self.assertEqual(signer.sha(raw), type(self)._real_pin)
        self.assertLessEqual(len(r.stdout), 48000)
        with patch.object(signer, "TEMPLATE_PIN", type(self)._real_pin):
            self.assertEqual(signer.decode_template(r.stdout.decode()), json.loads(raw))

    def test_cli_encode_template_refuses_gen16_request(self):
        for req in (G16_REQUEST, G16_TEMPLATE):
            if not req.exists():
                continue
            if req == G16_TEMPLATE:
                with tempfile.TemporaryDirectory() as td:
                    wrapped = Path(td) / "gen16-wrapped.json"
                    wrapped.write_bytes(signer.canonical({"boot_deployment_fields": json.loads(req.read_bytes())}))
                    r = self.run_cli("encode-template", "--request", wrapped)
            else:
                r = self.run_cli("encode-template", "--request", req)
            with self.subTest(req=req.name):
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(b"ARDA_GEN18_RELEASE_REFUSED", r.stderr)
                self.assertEqual(r.stdout, b"")

    def test_real_gen16_template_refused_by_sign(self):
        if not G16_TEMPLATE.exists():
            self.skipTest("gen16 template not present")
        raw = G16_TEMPLATE.read_bytes()
        self.assertEqual(signer.sha(raw), gen16.TEMPLATE_PIN)
        with self.assertRaisesRegex(ValueError, "reviewed_template_hash"):
            signer.template(raw)
        with self.assertRaisesRegex(ValueError, "reviewed_template_hash"):
            signer.issue(json.loads(raw), self.der, self.pin, "24")

    def test_cli_sign_refused_outside_workflow(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "r.json"
            r = self.run_cli("sign", "--output", out)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn(b"ARDA_GEN18_RELEASE_REFUSED", r.stderr)
            self.assertFalse(out.exists())

    def test_cli_offline_sign_assemble_roundtrip_real_template(self):
        """Offline sign + assemble with an ephemeral key: issue() is the same code path the workflow's sign uses."""
        if not (G17_REQUEST.exists() and G17_TEMPLATE.exists()):
            self.skipTest("gen18 request/template not present")
        p = json.loads(G17_REQUEST.read_bytes())["boot_deployment_fields"]
        self.assertEqual(signer.sha(signer.canonical(p)), type(self)._real_pin)
        with patch.object(signer, "TEMPLATE_PIN", type(self)._real_pin):
            receipt = signer.issue(p, self.der, self.pin, "24")
            with tempfile.TemporaryDirectory() as td:
                rp, pp, out = (Path(td) / n for n in ("receipt.json", "pub.pem", "envelope.json"))
                rp.write_bytes(signer.canonical(receipt) + b"\n")
                pp.write_bytes(self.pem)
                # assemble via the CLI, with the real pin patched in-process through a small driver
                driver = ("import sys, time; from pathlib import Path; sys.path.insert(0, %r); "
                          "from tools import gen18_release_authority as s; "
                          "r = s.assemble(s.template(s.canonical(s.parse(s.load_file(Path(sys.argv[1])))"
                          "['boot_deployment_fields'])), s.parse(s.load_file(Path(sys.argv[2]), 4096)), "
                          "s.load_file(Path(sys.argv[3]), 8192), sys.argv[4], int(time.time())); "
                          "s.write_new(Path(sys.argv[5]), s.canonical(r) + b'\\n'); print('GEN18_BOOT_ENVELOPE=VERIFIED')"
                          ) % str(ROOT)
                res = subprocess.run([sys.executable, "-c", driver, str(G17_REQUEST), str(rp), str(pp),
                                      self.pin, str(out)], capture_output=True, timeout=60)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn(b"GEN18_BOOT_ENVELOPE=VERIFIED", res.stdout)
                env = json.loads(out.read_bytes())
                payload = env["payload"]
                for k, v in p.items():
                    self.assertEqual(payload[k], v)
                self.assertEqual(signer.assemble(p, receipt, self.pem, self.pin, int(time.time())), env)
        self.assertEqual(receipt["template_sha256"], type(self)._real_pin)


Gen18ReleaseTests._real_pin = signer.TEMPLATE_PIN

if __name__ == "__main__":
    unittest.main()
