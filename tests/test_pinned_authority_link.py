"""Exercise the exact kernel requests without requiring or modifying live BPF pins."""
import ctypes
import errno
import importlib.util
import struct
import sys
import unittest
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

runtime = Path(__file__).resolve().parents[1] / "reviewed-runtime"
sys.path.insert(0, str(runtime))
from backend.services import projection_journal  # Load the actual _need() implementation.

# The guest snapshot omits the installed file-measurement adapter. None of
# these link-readback tests exercise that separate dependency.
module_name = "backend.services.proof_file_measurement"
spec = importlib.util.spec_from_file_location("backend.services._link_test_projection_bpf",
                                              runtime / "backend/services/projection_bpf.py")
bpf = importlib.util.module_from_spec(spec)
if importlib.util.find_spec(module_name) is None:
    fixture = ModuleType(module_name)
    def unused_measurement(*args, **kwargs):
        raise AssertionError("link readback must not invoke file measurement")
    fixture.open_measured = unused_measurement
    with patch.dict(sys.modules, {module_name: fixture}):
        spec.loader.exec_module(bpf)
else:
    spec.loader.exec_module(bpf)


class PinnedAuthorityLinkTests(unittest.TestCase):
    pin = Path("/sys/fs/bpf/arda/authority_link")

    def verify(self, *, link=3, program=32, attach=27, kind=2, size=48,
               fd_name="anon_inode:bpf-link", open_error=None, info_error=None):
        self.calls = []

        def invoke(command, attr):
            self.calls.append(command)
            if command == 7:
                self.assertEqual(len(attr), 16)
                address, fd_arg, flags = struct.unpack_from("<QII", attr)
                self.assertEqual(ctypes.string_at(address), bytes(self.pin))
                self.assertEqual((fd_arg, flags), (0, 0))
                if open_error:
                    raise OSError(open_error, "open failure")
                return 87
            self.assertEqual(command, 15)
            fd, offered, address = struct.unpack_from("<IIQ", attr)
            self.assertEqual((fd, offered), (87, 256))
            if info_error:
                raise OSError(info_error, "readback failure")
            raw = struct.pack("<7I", kind, link, program, 0, attach, 1, 58244)
            ctypes.memmove(address, raw, len(raw))
            struct.pack_into("<I", attr, 4, size)
            return 0

        with (patch.object(bpf, "_invoke", side_effect=invoke),
              patch.object(bpf.os, "readlink", return_value=fd_name) as readlink,
              patch.object(bpf.os, "close") as close):
            try:
                bpf.verify_pinned_lsm_link(self.pin, expected_link_id=3, expected_program_id=32)
            finally:
                if open_error:
                    readlink.assert_not_called()
                    close.assert_not_called()
                else:
                    readlink.assert_called_once_with("/proc/self/fd/87")
                    close.assert_called_once_with(87)

    def test_reopens_pin_and_compares_both_ids_without_invoking_bpftool_show(self):
        self.verify()
        self.assertEqual(self.calls, [7, 15])

    def test_absent_pin_fails_closed(self):
        with self.assertRaises(OSError) as caught:
            self.verify(open_error=errno.ENOENT)
        self.assertEqual(caught.exception.errno, errno.ENOENT)
        self.assertEqual(self.calls, [7])

    def test_map_fd_is_not_parsed_as_link(self):
        with self.assertRaisesRegex(ValueError, "authority_pin_is_not_bpf_link"):
            self.verify(fd_name="anon_inode:bpf-map")
        self.assertEqual(self.calls, [7])

    def test_wrong_link_program_or_attach_type_fails_closed(self):
        for overrides in ({"link": 2}, {"program": 21}, {"attach": 25}, {"kind": 3}):
            with self.subTest(overrides=overrides), self.assertRaisesRegex(ValueError, "authority_pin_readback"):
                self.verify(**overrides)

    def test_short_or_excessive_kernel_info_fails_closed(self):
        for size in (12, 27, 257):
            with self.subTest(size=size), self.assertRaisesRegex(ValueError, "authority_pin_link_info_size"):
                self.verify(size=size)

    def test_kernel_info_error_fails_closed_and_closes_fd(self):
        with self.assertRaises(OSError) as caught:
            self.verify(info_error=errno.EPERM)
        self.assertEqual(caught.exception.errno, errno.EPERM)

    def test_invalid_expected_identity_never_opens_pin(self):
        with patch.object(bpf, "_invoke") as call:
            for bad in (0, -1, True, 2 ** 32):
                with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "invalid_expected_authority_link_identity"):
                    bpf.verify_pinned_lsm_link(self.pin, expected_link_id=3, expected_program_id=bad)
            call.assert_not_called()


if __name__ == "__main__":
    unittest.main()
