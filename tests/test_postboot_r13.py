import copy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from arda_quorum.quorum import canonical, sha
import test_r13_bridge


class PostbootR13Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_r13_bridge.R13BridgeTests.setUpClass()
        cls.fixture = test_r13_bridge.R13BridgeTests

    def setUp(self):
        self.host = (self.fixture.boot, "ab" * 32, "6.12.111-valinor")
        self.now = 1000

    def check(self, **kwargs):
        from tools import postboot_r13 as postboot

        args = dict(gate=self.fixture.gate, machine_pin=self.host[1], kernel_release=self.host[2],
                    host=lambda: self.host, clock=lambda: self.now,
                    get_capture=lambda: copy.deepcopy(self.fixture.capture))
        args.update(kwargs)
        return postboot.observe(**args)

    def test_valid_boot_receipt_verifies_without_legacy_grade_or_production_authority(self):
        result = self.check()
        self.assertEqual(result["status"], "R13_BOOT_EVIDENCE_PASS", result)
        self.assertEqual(result["boot_id"], self.fixture.boot)
        self.assertEqual(result["capture_sha256"], sha(canonical(self.fixture.capture)))
        self.assertIs(result["legacy_phase4_equivalent"], False)
        self.assertIs(result["live_projection_verified"], False)
        self.assertIs(result["production_authorized"], False)
        self.assertEqual(result["interlock"], "KEEP_CLOSED")

    def test_wrong_machine_or_kernel_does_not_attempt_capture(self):
        def must_not_capture():
            self.fail("attestation attempted from unapproved host context")

        for changes in ({"machine_pin": "cd" * 32}, {"kernel_release": "other"}):
            self.assertEqual(self.check(get_capture=must_not_capture, **changes)["stage"], "host_context")

    def test_current_boot_and_time_not_the_archived_boot_or_caller_pass(self):
        for snapshot, now, capture in (
            (("fe2be65f-108b-4dd0-82a8-1ff9fea8a156", *self.host[1:]), self.now, self.fixture.capture),
            (self.host, 1120, self.fixture.capture),
            (self.host, self.now, {"r13_valid": True}),
        ):
            result = self.check(host=lambda: snapshot, clock=lambda: now, get_capture=lambda: capture)
            self.assertEqual(result["status"], "REFUSE", result)
            self.assertEqual(result["stage"], "receipt", result)
            self.assertIs(result["production_authorized"], False)

    def test_damaged_quote_has_no_legacy_fallback(self):
        capture = copy.deepcopy(self.fixture.capture)
        capture["evidence"]["quote_b64"] = "YQ=="
        result = self.check(get_capture=lambda: capture)
        self.assertEqual(result["status"], "REFUSE", result)
        self.assertEqual(result["stage"], "receipt")

    def test_recheck_host_and_clock_after_verification(self):
        different = ("fe2be65f-108b-4dd0-82a8-1ff9fea8a156", *self.host[1:])
        calls = iter((self.host, different))
        self.assertEqual(self.check(host=lambda: next(calls))["reason"], "postboot_host_changed")
        for last in (1120, 999):
            clock = iter((1000, 1000, last))
            self.assertEqual(self.check(clock=lambda: next(clock))["stage"], "stability")

    def test_frozen_cloudflare_client_rejects_modified_source(self):
        from tools import postboot_r13 as postboot

        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for name in ("attest_cloud.py", "quote_client.py", "r13_v2.py"):
                (root / name).write_bytes((postboot.ROOT / "r13-source" / name).read_bytes())
            with patch.object(postboot, "CLIENT_DIR", root):
                self.assertEqual(set(postboot.client_sources()), {"attest_cloud.py", "quote_client.py", "r13_v2.py"})
                (root / "quote_client.py").write_bytes(b"unreviewed")
                with self.assertRaisesRegex(ValueError, "postboot_client_source_pin"):
                    postboot.client_sources()

    def test_snapshot_child_starts_and_refuses_invalid_token_before_network(self):
        from tools import postboot_r13 as postboot

        with tempfile.TemporaryDirectory() as d:
            token = Path(d) / "invalid.token"
            token.touch(mode=0o600)
            token.write_bytes(b"not-an-authentication-token\n")
            with self.assertRaisesRegex(ValueError, "TOKEN_FILE_FORMAT"):
                postboot.capture_from_cloudflare(gate=self.fixture.gate, pem=self.fixture.public,
                                                 token_file=token, ak_handle="0x81000130")
