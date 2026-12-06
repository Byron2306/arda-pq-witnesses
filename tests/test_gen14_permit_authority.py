import base64
import copy
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

from tools import gen14_permit_authority as pa

ROOT = Path(__file__).resolve().parents[1]
CTX, CERT, BUNDLE = "a" * 64, "b" * 64, "c" * 64
BOOT = "ae384e3f-5809-47e8-ad15-6f26fed88302"
PLAN = {"action": "activate", "scope_id": 50797, "scope_path": pa.RING, "generation": 14,
        "prior_generation": 12, "node_id": "debian",
        "manifest_id": "measured-" + "1" * 32, "manifest_digest": "sha256:" + "2" * 64}


def new_der():
    return pa.openssl("genpkey", "-algorithm", "Ed25519", "-outform", "DER")


def pem_for(der):
    with tempfile.TemporaryDirectory() as td:
        k = Path(td) / "k"
        pa.write_new(k, der)
        return pa.pem_from_spki(pa.openssl("pkey", "-inform", "DER", "-in", k, "-pubout", "-outform", "DER"))


class PermitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.der = new_der()
        cls.pem = pem_for(cls.der)
        cls.pin = pa.sha(cls.pem)
        cls.now = 1797000000

    def issue(self, **kw):
        args = dict(plan=dict(PLAN), boot_id=BOOT, bindings=(CTX, CERT, BUNDLE), ttl=300,
                    der=self.der, pin=self.pin, clock=lambda: self.now)
        args.update(kw)
        return pa.issue(**args)

    def test_round_trip_and_fields(self):
        env = self.issue()
        p = env["payload"]
        self.assertEqual(set(p), pa.PERMIT_FIELDS)
        self.assertEqual(p["expires_at"] - p["issued_at"], 300)
        self.assertEqual(p["permit_id"], pa.bound_permit_id(CTX, CERT, BUNDLE))
        self.assertEqual(len(env["signature_b64"]), 88)
        pa.verify(env, self.pem, self.pin, now=self.now + 299, plan=PLAN, boot_id=BOOT, context_sha256=CTX)
        with self.assertRaisesRegex(ValueError, "permit_expired_or_future"):
            pa.verify(env, self.pem, self.pin, now=self.now + 300)

    def test_host_verifier_accepts_it(self):
        """Cross-check against the real Gen14 verifier when it is in the tree."""
        try:
            import sys
            sys.path.insert(0, str(ROOT / "reviewed-runtime"))
            from tools import production_admission as admission
            from cryptography.hazmat.primitives.serialization import load_pem_public_key
        except ImportError as exc:
            self.skipTest(f"gen14 admission code not in this tree ({exc.name})")
        self.assertEqual(admission.PERMIT_SIGNING_DOMAIN, pa.SIGNING_DOMAIN)
        self.assertEqual(admission.ID_DOMAIN, pa.ID_DOMAIN)
        self.assertEqual(admission.PERMIT_SCHEMA, pa.SCHEMA)
        env = self.issue()
        key = load_pem_public_key(self.pem)
        permit = admission.verify_admission_permit(env, key, dict(PLAN), BOOT, self.now + 1, admission.AttemptTime())
        self.assertEqual(permit.payload["permit_id"],
                         admission.bound_permit_id(CTX, CERT, BUNDLE))
        bad = copy.deepcopy(env)
        bad["payload"]["scope_id"] += 1
        with self.assertRaises(ValueError):
            admission.verify_admission_permit(bad, key, dict(PLAN), BOOT, self.now + 1, admission.AttemptTime())

    def test_tamper_refused(self):
        env = self.issue()
        for field, value in (("scope_id", 1), ("generation", 15), ("boot_id", "11111111-1111-1111-1111-111111111111"),
                             ("expires_at", self.now + 200)):
            bad = copy.deepcopy(env)
            bad["payload"][field] = value
            with self.assertRaises(ValueError):
                pa.verify(bad, self.pem, self.pin)

    def test_other_key_and_pin_refused(self):
        env = self.issue()
        other = pem_for(new_der())
        with self.assertRaises(ValueError):
            pa.verify(env, other, pa.sha(other))
        with self.assertRaisesRegex(ValueError, "permit_public_key_pin"):
            self.issue(pin="0" * 64)

    def test_plan_ttl_and_binding_limits(self):
        with self.assertRaisesRegex(ValueError, "permit_time_fields"):
            self.issue(ttl=301)
        for k, v in (("generation", 13), ("prior_generation", 11), ("action", "rollback"),
                     ("scope_path", "/sys/fs/cgroup/x"), ("node_id", "acer")):
            with self.assertRaisesRegex(ValueError, "plan_not_gen12_to_gen14"):
                self.issue(plan=dict(PLAN, **{k: v}))
        with self.assertRaisesRegex(ValueError, "plan_fields"):
            self.issue(plan=dict(PLAN, extra=1))

    def inputs(self, **kw):
        raw = pa.canonical(PLAN)
        env = {"ARDA_GEN14_PERMIT_PLAN_SHA256": pa.sha(raw), "ARDA_GEN14_PERMIT_CONTEXT_SHA256": CTX,
               "ARDA_GEN14_PERMIT_BOOT_ID": BOOT}
        inp = {"plan_b64": base64.b64encode(raw).decode(), "boot_id": BOOT, "context_sha256": CTX,
               "certificate_sha256": CERT, "rekor_bundle_sha256": BUNDLE,
               "permit_id": pa.bound_permit_id(CTX, CERT, BUNDLE), "ttl_seconds": "300"}
        inp.update(kw)
        return env, inp

    def test_approved_inputs(self):
        env, inp = self.inputs()
        plan, pid, ttl = pa.approved_inputs(env, inp)
        self.assertEqual((plan, ttl), (PLAN, 300))
        for k, v, reason in (("context_sha256", "d" * 64, "context_not_approved"),
                             ("boot_id", "11111111-1111-1111-1111-111111111111", "boot_not_approved"),
                             ("permit_id", "0" * 32, "permit_id_input_mismatch"),
                             ("ttl_seconds", "301", "permit_ttl"), ("ttl_seconds", "5", "permit_ttl"),
                             ("plan_b64", base64.b64encode(json.dumps(PLAN).encode()).decode(), "plan_not_canonical")):
            env, inp = self.inputs(**{k: v})
            with self.assertRaisesRegex(ValueError, reason):
                pa.approved_inputs(env, inp)
        env, inp = self.inputs()
        env["ARDA_GEN14_PERMIT_PLAN_SHA256"] = "e" * 64
        with self.assertRaisesRegex(ValueError, "plan_not_approved"):
            pa.approved_inputs(env, inp)

    def test_single_use_at_signer(self):
        pid = pa.bound_permit_id(CTX, CERT, BUNDLE)
        title = pa.RUN_TITLE + pid
        pa.refuse_reissue(pid, [{"id": 1, "display_title": title, "conclusion": "failure"},
                                {"id": 2, "display_title": title, "conclusion": None},
                                {"id": 9, "display_title": title, "conclusion": "success"}], 9)
        with self.assertRaisesRegex(ValueError, "permit_already_issued"):
            pa.refuse_reissue(pid, [{"id": 1, "display_title": title, "conclusion": "success"}], 9)
        with self.assertRaisesRegex(ValueError, "workflow_run_listing_invalid"):
            pa.refuse_reissue(pid, [{"id": "1"}], 9)

    def test_context_gate(self):
        good = {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REPOSITORY": pa.REPO,
                "GITHUB_REPOSITORY_ID": pa.REPO_ID, "GITHUB_REF": "refs/heads/main", "GITHUB_REF_PROTECTED": "true",
                "GITHUB_WORKFLOW_REF": f"{pa.REPO}/.github/workflows/{pa.WORKFLOW}@refs/heads/main",
                "ARDA_GEN14_PERMIT_APPROVED_COMMIT": "f" * 40, "GITHUB_SHA": "f" * 40,
                "ARDA_GEN14_PERMIT_ENABLED": "true"}
        pa.protect_context(good)
        for k, v in (("ARDA_GEN14_PERMIT_ENABLED", "false"), ("GITHUB_SHA", "e" * 40),
                     ("GITHUB_REF", "refs/heads/x"), ("GITHUB_WORKFLOW_REF", "x")):
            with self.assertRaisesRegex(ValueError, "unapproved_workflow_context"):
                pa.protect_context(dict(good, **{k: v}))

    def test_keygen_never_writes_private_key(self):
        """Run the key script against a fake gh that records the uploaded secret."""
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            fake = td / "bin" / "gh"
            fake.parent.mkdir()
            fake.write_text("#!/bin/bash\n"
                            "case \"$1 $2\" in\n"
                            "  'auth status'|'api repos/Byron2306/arda-pq-witnesses/environments/arda-gen14-permit-authority') exit 0;;\n"
                            "  'secret list') [ -f \"$FAKE_STORE\" ] && echo ARDA_GEN14_PERMIT_ED25519_PKCS8_B64; exit 0;;\n"
                            "  'secret set') cat > \"$FAKE_STORE\"; exit 0;;\n"
                            "esac\nexit 3\n")
            fake.chmod(0o755)
            store, out = td / "store", td / "pub" / "gen14-permit-public.pem"
            env = dict(os.environ, PATH=f"{fake.parent}:/usr/bin:/bin", FAKE_STORE=str(store), HOME=str(td))
            run = subprocess.run(["bash", str(ROOT / "tools" / "gen14_permit_keygen.sh"), str(out)],
                                 env=env, capture_output=True, text=True, timeout=60, cwd=td)
            self.assertEqual(run.returncode, 0, run.stderr)
            der = base64.b64decode(store.read_text(), validate=True)
            self.assertNotIn(store.read_text(), run.stdout + run.stderr)
            pem = out.read_bytes()
            self.assertEqual(pem_for(der), pem)
            self.assertIn("ARDA_GEN14_PERMIT_PUBLIC_PEM_SHA256=" + pa.sha(pem), run.stdout)
            leftovers = [p for p in td.rglob("*") if p.is_file() and p not in (store, out, fake)]
            self.assertEqual(leftovers, [])
            # A second run refuses to replace the key.
            out.unlink()
            again = subprocess.run(["bash", str(ROOT / "tools" / "gen14_permit_keygen.sh"), str(out)],
                                   env=env, capture_output=True, text=True, timeout=60, cwd=td)
            self.assertNotEqual(again.returncode, 0)
            self.assertIn("already exists", again.stderr)
            # The signer accepts the generated key.
            permit = pa.issue(dict(PLAN), BOOT, (CTX, CERT, BUNDLE), 120, der, pa.sha(pem),
                              clock=lambda: 1797000000)
            pa.verify(permit, pem, pa.sha(pem), now=1797000001)


if __name__ == "__main__":
    unittest.main()
