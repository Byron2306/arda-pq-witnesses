"""Exercise the transport framing and host receipt checks without QEMU."""
from pathlib import Path
import unittest

from tools import gen14_vm_sigstore_handoff as wire
from tools import run_gate3_d3282_vm as vm


class HandoffTests(unittest.TestCase):
    def test_roundtrip_and_certificate_binding_at_frame_limits(self):
        pin = "a" * 64
        for raw in (b"{}", bytes(range(256)) * 256):
            frame = wire.encode_frame(raw, pin)
            self.assertEqual(wire.decode_frame(frame, pin), raw)
            with self.assertRaisesRegex(ValueError, "serial_certificate_mismatch"):
                wire.decode_frame(frame, "b" * 64)
            with self.assertRaises(ValueError):
                wire.decode_frame(frame[:-1], pin)
        with self.assertRaises(ValueError):
            wire.encode_frame(bytes(wire.MAX_BUNDLE + 1), pin)

    def test_tampered_bundle_under_original_header_is_refused(self):
        pin = "c" * 64
        original = wire.encode_frame(bytes(512), pin).splitlines()
        changed = wire.encode_frame(bytes([1]) * 512, pin).splitlines()
        with self.assertRaisesRegex(ValueError, "serial_bundle_digest_mismatch"):
            wire.decode_frame(b"\n".join([original[0], *changed[1:]]) + b"\n", pin)

    def test_host_never_promotes_stub_to_real_sigstore(self):
        normal = "\n".join(vm.EXPECTED) + "\n"
        stubbed = "\n".join(vm.GEN14_MARKERS) + "\n"
        real = "\n".join(vm.GEN14_REAL_MARKERS) + "\n"
        self.assertTrue(vm.serial_passed(0, normal + real, gen14=True, same_cert=True))
        self.assertFalse(vm.serial_passed(0, normal + real + stubbed, gen14=True, same_cert=True))
        self.assertFalse(vm.serial_passed(0, normal + stubbed, gen14=True, same_cert=True))
        self.assertFalse(vm.serial_passed(0, normal + real.replace("GEN14_VM_REAL_SIGSTORE_TAMPER=REFUSED", ""),
                                         gen14=True, same_cert=True))

    def test_qemu_transport_is_a_second_serial_port_without_network_or_host_mount(self):
        cmd = vm.qemu_command("qemu", Path("/tmp/kernel"), Path("/tmp/init"),
                              Path("/tmp/disk"), "kvm", rekor_socket=Path("/tmp/test/rekor.sock"))
        self.assertEqual(cmd.count("-serial"), 2)
        self.assertIn("chardev:gen14rekor", cmd)
        self.assertEqual(cmd[cmd.index("-nic") + 1], "none")
        self.assertEqual(cmd.count("-drive"), 1)
        for arg in ("-virtfs", "-fsdev", "-netdev"):
            self.assertNotIn(arg, cmd)

if __name__ == "__main__":
    unittest.main()
