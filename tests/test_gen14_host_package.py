"""Package-integrity checks using real files and an isolated child interpreter."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tools import gen14_host_bootstrap as boot
from tools import build_gen14_host_package as build


def h(raw):
    return hashlib.sha256(raw).hexdigest()


class RuntimeInventoryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.member = self.root / "app" / "x.py"
        self.member.parent.mkdir(mode=0o700)
        self.member.write_bytes(b"MARK = 1\n")
        self.member.chmod(0o600)
        self.manifest = self.root / "runtime-manifest.json"
        self.body = dict(schema="arda.gen14.host_runtime.v1", python=boot.platform_identity(),
                         files={"app/x.py": h(self.member.read_bytes())})
        self.refresh()

    def refresh(self):
        raw = json.dumps(self.body, sort_keys=True).encode()
        self.manifest.write_bytes(raw)
        self.manifest.chmod(0o600)
        self.pin = h(raw)

    def verify(self):
        return boot.verify_runtime(self.root, self.pin, owner=os.geteuid())

    def test_independently_pinned_exact_tree(self):
        self.assertEqual(self.verify(), 1)

    def test_unsigned_inventory_change_cannot_authorize_new_bytes(self):
        self.manifest.write_bytes(self.manifest.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "runtime_manifest_pin"):
            self.verify()

    def test_tampered_member_refuses_even_if_inventory_still_has_valid_pin(self):
        self.member.write_bytes(b"MARK = 2\n")
        with self.assertRaisesRegex(ValueError, "runtime_file_digest"):
            self.verify()

    def test_extra_module_refuses_before_import(self):
        (self.member.parent / "extra.py").write_bytes(b"raise AssertionError")
        with self.assertRaisesRegex(ValueError, "runtime_inventory_mismatch"):
            self.verify()

    def test_symlink_and_group_writable_member_refuse(self):
        self.member.chmod(0o660)
        with self.assertRaisesRegex(ValueError, "runtime_file_permissions"):
            self.verify()
        self.member.unlink()
        self.member.symlink_to(self.manifest)
        with self.assertRaisesRegex(ValueError, "runtime_tree_type"):
            self.verify()

    def test_reprovisioned_wrong_interpreter_still_fails(self):
        self.body["python"]["sha256"] = "1" * 64
        self.refresh()
        with self.assertRaisesRegex(ValueError, "runtime_interpreter_binding"):
            self.verify()

    def test_checkout_launcher_cannot_activate(self):
        proc = subprocess.run([sys.executable, "-I", "-S", "-B", boot.__file__, "activate"],
                              capture_output=True, text=True, timeout=10)
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(json.loads(proc.stdout)["reason"], "runtime_protected_launcher_required")

    def test_activation_needs_separate_runtime_and_launcher_pins(self):
        from unittest.mock import patch
        with patch.object(boot, "APPROVAL", self.root), patch.object(boot, "parents"):
            first = self.root / "activation-runtime.sha256"
            second = self.root / "activation-bootstrap.sha256"
            first.write_text("a" * 64 + "\n")
            second.write_text("b" * 64 + "\n")
            with patch.object(boot, "read_file", side_effect=lambda p, *_: (p.read_bytes(), 65)):
                boot.require_activation_pins("a" * 64, "b" * 64)
                with self.assertRaisesRegex(ValueError, "activation-bootstrap"):
                    boot.require_activation_pins("a" * 64, "c" * 64)
                first.unlink()
                with self.assertRaises(FileNotFoundError):
                    boot.require_activation_pins("a" * 64, "b" * 64)


class StageTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.repo = self.root / "repo"
        self.out = self.root / "out"
        self.out.mkdir()
        self.site = self.root / "site"
        self.runtime = self.repo / "reviewed-runtime" / "backend" / "services"
        for item in build.APP + ("tools/gen14_host_bootstrap.py",):
            path = self.repo / item
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"fixture\n")
        (self.repo / "build/BUILD.json").write_text(json.dumps(dict(schema="arda.pq.build.v1",
            binary_sha256={"hss-verify": h(b"fixture\n")})))
        (self.repo / "build/test-hss-sign").write_bytes(b"must not ship")
        self.runtime.mkdir(parents=True)
        for item in build.RUNTIME:
            (self.runtime / item).write_bytes(b"fixture\n")
        shutil.copyfile(Path(__file__).resolve().parents[1] / "reviewed-runtime" /
                        "backend/services/proof_file_measurement.py",
                        self.runtime / "proof_file_measurement.py")
        (self.site / "sigstore").mkdir(parents=True)
        (self.site / "sigstore/__init__.py").write_bytes(b"fixture\n")
        (self.site / "startup.pth").write_bytes(b"import danger\n")
        (self.site / "test.pyc").write_bytes(b"must not ship")

    def test_stage_is_reproducible_and_omits_startup_hooks_and_fixture_signer(self):
        first, pin, launcher_pin = build.stage(self.repo, self.site, self.out)
        second, pin2, launcher_pin2 = build.stage(self.repo, self.site, self.out)
        self.assertNotEqual(first, second)
        self.assertEqual((pin, launcher_pin), (pin2, launcher_pin2))
        manifest = json.loads((first / "payload" / boot.MANIFEST).read_bytes())["files"]
        self.assertEqual(manifest[boot.MEASUREMENT_PATH], boot.MEASUREMENT)
        self.assertIn("app/build/hss-verify", manifest)
        self.assertIn("site/sigstore/__init__.py", manifest)
        self.assertFalse(any(p.endswith((".pth", ".pyc", "test-hss-sign")) for p in manifest))
        self.assertEqual(boot.verify_runtime(first / "payload", pin, owner=os.geteuid()), len(manifest))
        (first / "payload/app/build/hss-verify").chmod(0o644)
        with self.assertRaisesRegex(ValueError, "runtime_native_not_executable"):
            boot.verify_runtime(first / "payload", pin, owner=os.geteuid())

    def test_stage_refuses_wrong_helper_and_removes_failed_stage(self):
        (self.runtime / "proof_file_measurement.py").write_bytes(b"wrong")
        with self.assertRaisesRegex(ValueError, "runtime_measurement_helper_pin"):
            build.stage(self.repo, self.site, self.out)
        self.assertEqual(list(self.out.iterdir()), [])

    def test_stage_refuses_unpinned_native_bytes_and_venv_symlinks(self):
        native = self.repo / "build/hss-verify"
        native.write_bytes(b"wrong")
        with self.assertRaisesRegex(ValueError, "runtime_native_build_pin"):
            build.stage(self.repo, self.site, self.out)
        native.write_bytes(b"fixture\n")
        (self.site / "untrusted.py").symlink_to(native)
        with self.assertRaisesRegex(ValueError, "runtime_venv_symlink"):
            build.stage(self.repo, self.site, self.out)
        self.assertEqual(list(self.out.iterdir()), [])
