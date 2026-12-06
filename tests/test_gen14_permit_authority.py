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
        plan, pid, ttl, not_after = pa.approved_inputs(env, inp)
        self.assertEqual((plan, ttl, not_after), (PLAN, 300, None))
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

    def test_not_after_clips_expiry_to_r13_window(self):
        env = self.issue(not_after=self.now + 40)
        self.assertEqual(env["payload"]["expires_at"], self.now + 40)
        self.assertEqual(self.issue(not_after=self.now + 900)["payload"]["expires_at"], self.now + 300)
        with self.assertRaisesRegex(ValueError, "permit_window_too_short"):
            self.issue(not_after=self.now + 4)
        e, inp = self.inputs(not_after=str(self.now + 60))
        self.assertEqual(pa.approved_inputs(e, inp, now=self.now)[3], self.now + 60)
        for bad, reason in (("12", "not_after_format"), (str(self.now + 3), "not_after_too_close")):
            e, inp = self.inputs(not_after=bad)
            with self.assertRaisesRegex(ValueError, reason):
                pa.approved_inputs(e, inp, now=self.now)

    def test_inbox_envelope_is_strict(self):
        session, run, att = "f" * 64, "123", "1"
        req = {"certificate_sha256": CERT, "rekor_bundle_sha256": BUNDLE,
               "permit_id": pa.bound_permit_id(CTX, CERT, BUNDLE), "not_after": str(self.now + 90)}

        def wrap(envelope, raw=None):
            data = raw if raw is not None else pa.canonical(envelope)
            return json.dumps({"encoding": "base64", "content": base64.b64encode(data).decode()}).encode()
        good = {"schema": pa.INBOX_SCHEMA, "session": session, "run_id": run, "run_attempt": att, "request": req}
        self.assertEqual(pa.read_inbox(wrap(good), session, run, att), req)
        for change, reason in (({"session": "e" * 64}, "inbox_binding"), ({"run_id": "124"}, "inbox_binding"),
                               ({"schema": "x"}, "inbox_binding"),
                               ({"request": dict(req, extra="1")}, "inbox_request_fields")):
            with self.assertRaisesRegex(ValueError, reason):
                pa.read_inbox(wrap(dict(good, **change)), session, run, att)
        with self.assertRaisesRegex(ValueError, "inbox_not_canonical"):
            pa.read_inbox(wrap(None, raw=json.dumps(good).encode()), session, run, att)

    def test_inbox_wait_polls_then_times_out(self):
        import urllib.error
        calls = []

        class Opener:
            def open(self, req, timeout):
                calls.append(req.full_url)
                raise urllib.error.HTTPError(req.full_url, 404, "nf", {}, None)
        clock = iter(range(0, 10000, 200))
        with self.assertRaisesRegex(ValueError, "inbox_timeout"):
            pa.wait_inbox("f" * 64, "1", "1", "t", deadline=500, opener=Opener(), sleep=lambda s: None,
                          monotonic=lambda: next(clock))
        self.assertTrue(calls and calls[0].endswith("?ref=arda-gen14-permit-inbox/" + "f" * 64))

        class Refuse:
            def open(self, req, timeout):
                raise urllib.error.HTTPError(req.full_url, 403, "no", {}, None)
        with self.assertRaisesRegex(ValueError, "inbox_http_refused"):
            pa.wait_inbox("f" * 64, "1", "1", "t", opener=Refuse(), sleep=lambda s: None)

    def test_ready_only_step_validates_pins_without_key(self):
        e, inp = self.inputs()
        sha40 = "1" * 40
        base = dict(os.environ, GITHUB_ACTIONS="true", GITHUB_EVENT_NAME="workflow_dispatch",
                    GITHUB_REPOSITORY=pa.REPO, GITHUB_REPOSITORY_ID=pa.REPO_ID, GITHUB_REF="refs/heads/main",
                    GITHUB_REF_PROTECTED="true", GITHUB_SHA=sha40, GITHUB_RUN_ID="77", GITHUB_RUN_ATTEMPT="1",
                    GITHUB_WORKFLOW_REF=f"{pa.REPO}/.github/workflows/{pa.WORKFLOW}@refs/heads/main",
                    ARDA_GEN14_PERMIT_APPROVED_COMMIT=sha40, ARDA_GEN14_PERMIT_ENABLED="true", **e,
                    ARDA_IN_PLAN_B64=inp["plan_b64"], ARDA_IN_BOOT_ID=BOOT, ARDA_IN_CONTEXT_SHA256=CTX,
                    ARDA_IN_TTL_SECONDS="300", ARDA_IN_SESSION="a" * 64)
        tool = ROOT / "tools" / "gen14_permit_authority.py"
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "ready.json"
            r = subprocess.run(["python3", "-I", "-B", str(tool), "sign", "--ready-only", "--output", str(out)],
                               env=base, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            ready = json.loads(out.read_bytes())
            self.assertEqual((ready["schema"], ready["run_id"], ready["plan_sha256"]),
                             (pa.READY_SCHEMA, "77", pa.sha(pa.canonical(PLAN))))
            r = subprocess.run(["python3", "-I", "-B", str(tool), "sign", "--ready-only", "--output",
                                str(Path(td) / "r2.json")], env=dict(base, **{pa.KEY_SECRET: "x"}),
                               capture_output=True, text=True)
            self.assertIn("ready_step_must_not_hold_key", r.stderr)
            r = subprocess.run(["python3", "-I", "-B", str(tool), "sign", "--ready-only", "--output",
                                str(Path(td) / "r3.json")], env=dict(base, ARDA_IN_BOOT_ID="11111111-1111-1111-1111-111111111111"),
                               capture_output=True, text=True)
            self.assertIn("boot_not_approved", r.stderr)

    def test_existing_artifact_refused(self):
        pid = pa.bound_permit_id(CTX, CERT, BUNDLE)
        pa.refuse_existing_artifact(pid, [{"name": pa.ARTIFACT_PREFIX + "0" * 32}])
        with self.assertRaisesRegex(ValueError, "permit_already_issued"):
            pa.refuse_existing_artifact(pid, [{"name": pa.ARTIFACT_PREFIX + pid}])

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
