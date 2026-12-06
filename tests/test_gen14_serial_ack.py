"""A successful write to the QEMU socket is not a guest acknowledgement."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
import hashlib
import io
import os
from pathlib import Path
import select
import socket
import stat
import sys
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from arda_quorum.quorum import canonical
from tools import gen14_vm_sigstore_handoff as wire
from tools import send_gen14_rekor_bundle as sender
from tools.gen14_vm_sigstore_handoff import encode_frame


CERT = "a" * 64
BUNDLE = b'{"disposable_test":true}'
ACK = f"GEN14_REKOR_BUNDLE_ACK_V1 {CERT} {hashlib.sha256(BUNDLE).hexdigest()}\n".encode()


class SenderAckTests(unittest.TestCase):
    def run_sender(self, replies):
        def guest(conn):
            with conn:
                conn.settimeout(5)
                frame = encode_frame(BUNDLE, CERT)
                with conn.makefile("rb") as stream:
                    self.assertEqual(stream.read(len(frame)), frame)
                for reply in replies:
                    try:
                        conn.sendall(reply)
                    except BrokenPipeError:
                        break

        with TemporaryDirectory(prefix="arda_gate3_vm_") as tmp:
            root = Path(tmp)
            sock = root / "rekor.sock"
            os.mknod(sock, stat.S_IFSOCK | 0o600)
            (root / "public-commitment.json").write_bytes(canonical({
                "schema": "arda.pq.public_commitment.v1", "certificate_sha256": CERT,
            }))
            (root / "public-commitment.json.sigstore.json").write_bytes(BUNDLE)
            client, server = socket.socketpair()
            # Substitute only socket creation and connect. Reads, writes and
            # peer closure go through real AF_UNIX sockets.
            def connected(*_):
                return client

            class ConnectedSocket(socket.socket):
                def connect(self, addr):
                    self.test_connect_address = addr

            client = ConnectedSocket(fileno=client.detach())
            transport = SimpleNamespace(AF_UNIX=socket.AF_UNIX, SOCK_STREAM=socket.SOCK_STREAM,
                                        socket=connected)
            stdout = io.StringIO()
            argv = ["send_gen14_rekor_bundle", "--socket", str(sock), "--artifact", str(root),
                    "--certificate-sha256", CERT]
            with client, ThreadPoolExecutor(max_workers=1) as workers:
                future = workers.submit(guest, server)
                with patch.object(sender, "socket", transport), patch.object(sys, "argv", argv), redirect_stdout(stdout):
                    try:
                        sender.main()
                    except SystemExit as exc:
                        status, error = 1, str(exc)
                    else:
                        status, error = 0, ""
                future.result(timeout=5)
                return status, stdout.getvalue(), error

    def test_socket_write_without_guest_acknowledgement_is_not_success(self):
        status, stdout, _ = self.run_sender([])
        self.assertNotEqual(status, 0)
        self.assertNotIn("GEN14_REKOR_BUNDLE_SENT", stdout)

    def test_acks_for_a_different_bundle_are_refused(self):
        status, stdout, _ = self.run_sender([ACK[:-2] + (b"f\n" if ACK[-2] != ord("f") else b"0\n")])
        self.assertNotEqual(status, 0)
        self.assertNotIn("GEN14_REKOR_BUNDLE_SENT", stdout)

    def test_matching_acknowledgement_completes_send(self):
        status, stdout, stderr = self.run_sender([ACK[:20], ACK[20:]])
        self.assertEqual(status, 0, stderr)
        self.assertIn("GEN14_REKOR_BUNDLE_ACKNOWLEDGED=" + CERT, stdout)


class GuestAckTests(unittest.TestCase):
    def test_guest_acknowledges_only_the_validated_complete_frame(self):
        for valid in (False, True):
            with self.subTest(valid=valid):
                master, slave = os.openpty()
                ready = Event()

                def console(line, **_):
                    if line.startswith("GEN14_VM_WAITING_FOR_REKOR_BUNDLE"):
                        ready.set()

                try:
                    with (patch.object(wire, "SERIAL_DEVICE", os.ttyname(slave)),
                          patch.object(wire, "version", return_value="4.5.0"),
                          patch.object(wire, "WAIT_SECONDS", 2),
                          patch.object(wire, "print", console, create=True),
                          ThreadPoolExecutor(max_workers=1) as workers):
                        future = workers.submit(wire.receive, CERT)
                        self.assertTrue(ready.wait(1))
                        frame = encode_frame(BUNDLE, CERT)
                        self.assertEqual(os.write(master, frame[:-2]), len(frame) - 2)
                        self.assertFalse(select.select([master], [], [], 0.05)[0])
                        os.write(master, frame[-2:] if valid else b"A\n")
                        if valid:
                            self.assertEqual(future.result(timeout=2), BUNDLE)
                            self.assertTrue(select.select([master], [], [], 0.5)[0])
                            self.assertEqual(os.read(master, len(ACK)), ACK)
                        else:
                            with self.assertRaises(ValueError):
                                future.result(timeout=2)
                            self.assertFalse(select.select([master], [], [], 0.05)[0])
                finally:
                    os.close(slave)
                    os.close(master)
