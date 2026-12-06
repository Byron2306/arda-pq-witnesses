import base64
import json
from pathlib import Path
import sys
import unittest

from tools import gen14_inbox as ib
from tools import gen14_permit_authority as pa

S = "d" * 64


class InboxTests(unittest.TestCase):
    def test_permit_envelope_is_what_the_signer_reads(self):
        req = {"certificate_sha256": "b" * 64, "rekor_bundle_sha256": "c" * 64,
               "permit_id": pa.bound_permit_id("a" * 64, "b" * 64, "c" * 64), "not_after": "1797000100"}
        branch, name, data = ib.envelope("permit", S, "42", "1", req)
        self.assertEqual((branch, name), (pa.INBOX_PREFIX + S, pa.INBOX_FILE))
        api = json.dumps({"encoding": "base64", "content": base64.b64encode(data).decode()}).encode()
        self.assertEqual(pa.read_inbox(api, S, "42", "1"), req)

    def test_review_envelope_matches_review_inbox_reader(self):
        root = Path(__file__).resolve().parents[1]
        reader = root / "tools" / "github_review_inbox.py"
        req = {"schema": "arda.pq.witness_request.v1", "proposal": {"x": 1}, "capture": {"y": 2}}
        branch, name, data = ib.envelope("review", S, "7", "2", req)
        self.assertEqual((branch, name), ("arda-review-inbox/" + S, "request.json"))
        env = json.loads(data)
        self.assertEqual(set(env), {"schema", "session", "run_id", "run_attempt", "request"})
        self.assertEqual(env["schema"], "arda.github.review_inbox.v1")
        if reader.exists():  # the reader lives on the review (candidate) branch
            import importlib.util
            spec = importlib.util.spec_from_file_location("rin", reader)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            api = json.dumps({"encoding": "base64", "content": base64.b64encode(data).decode()}).encode()
            self.assertEqual(mod.decode_response(api, S, "7", "2"), ib.canonical(req))

    def test_rekor_envelope(self):
        branch, name, data = ib.envelope("rekor", S, "9", "1", "e" * 64)
        self.assertEqual(json.loads(data), {"schema": "arda.rekor.commitment_inbox.v1", "session": S,
                                            "run_id": "9", "run_attempt": "1", "certificate_sha256": "e" * 64})
        self.assertEqual(data, ib.canonical(json.loads(data)))

    def test_refusals(self):
        for args, reason in ((("rekor", "x", "9", "1", "e" * 64), "session_format"),
                             (("rekor", S, "9a", "1", "e" * 64), "run_identity"),
                             (("rekor", S, "9", "1", "E" * 64), "rekor_digest"),
                             (("permit", S, "9", "1", {"permit_id": "1"}), "permit_request_fields"),
                             (("review", S, "9", "1", {"schema": "x", "proposal": 1, "capture": 2}),
                              "review_request_fields"),
                             (("other", S, "9", "1", None), "inbox_kind")):
            with self.assertRaisesRegex(ValueError, reason):
                ib.envelope(*args)

    def test_post_and_wait_use_only_gh(self):
        calls = []

        def call(*args, input_bytes=None, timeout=60):
            calls.append((args, input_bytes))
            if args[1].endswith("git/ref/heads/main"):
                return b"1" * 40 + b"\n"
            if args[1].endswith("/artifacts"):
                return b'["arda-github-review-ready"]' if len(calls) > 7 else b"[]"
            return b"{}"
        branch = ib.post("rekor", S, "9", "1", "e" * 64, call=call)
        self.assertEqual(branch, "arda-rekor-inbox/" + S)
        put = json.loads(calls[2][1])
        self.assertEqual(put["branch"], branch)
        self.assertEqual(json.loads(base64.b64decode(put["content"]))["certificate_sha256"], "e" * 64)
        clock = iter(range(100))
        self.assertTrue(ib.wait_for("5", "arda-github-review-ready", 50, call=call, sleep=lambda s: None,
                                    monotonic=lambda: next(clock)))
        with self.assertRaisesRegex(ValueError, "artifact_timeout"):
            ib.wait_for("5", "never", 3, call=call, sleep=lambda s: None, monotonic=lambda: next(clock))


if __name__ == "__main__":
    unittest.main()
