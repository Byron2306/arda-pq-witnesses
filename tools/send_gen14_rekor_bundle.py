"""Send one public Rekor fixture to the isolated Gen14 QEMU serial port."""
import argparse
from pathlib import Path
import re
import socket
import stat
import time

from arda_quorum.quorum import canonical
from tools.gen14_vm_sigstore_handoff import MAX_BUNDLE, acknowledgement, encode_frame

REKOR_ARTIFACT = "public-commitment.json.sigstore.json"
ACK_TIMEOUT = 120


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", type=Path, required=True)
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--certificate-sha256", required=True)
    args = parser.parse_args()
    value = args.certificate_sha256
    if not re.fullmatch("[a-f0-9]{64}", value):
        raise SystemExit("Expected a lowercase SHA-256 digest from the paused VM")
    local_socket = args.socket
    if (not local_socket.is_absolute() or local_socket.name != "rekor.sock" or
            not local_socket.parent.name.startswith("arda_gate3_vm_") or
            not stat.S_ISSOCK(local_socket.lstat().st_mode)):
        raise SystemExit("Expected the temporary Rekor socket from the VM launcher")
    expected = canonical(dict(schema="arda.pq.public_commitment.v1", certificate_sha256=value))
    with (args.artifact / "public-commitment.json").open("rb") as inp:
        if inp.read(512) != expected:
            raise SystemExit("Hosted artifact is for a different certificate")
    with (args.artifact / REKOR_ARTIFACT).open("rb") as inp:
        bundle = inp.read(MAX_BUNDLE + 1)
    frame = encode_frame(bundle, value)
    expected_ack = acknowledgement(value, bundle)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(20)
        conn.connect(str(local_socket))
        conn.sendall(frame)
        print("GEN14_REKOR_FRAME_WRITTEN=" + value, flush=True)
        deadline = time.monotonic() + ACK_TIMEOUT
        received = bytearray()
        while len(received) < len(expected_ack):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SystemExit("Timed out waiting for the guest's Rekor frame acknowledgement")
            conn.settimeout(remaining)
            try:
                chunk = conn.recv(len(expected_ack) - len(received))
            except TimeoutError as exc:
                raise SystemExit("Timed out waiting for the guest's Rekor frame acknowledgement") from exc
            if not chunk:
                raise SystemExit("Guest socket closed before acknowledging the Rekor frame")
            received.extend(chunk)
            if not expected_ack.startswith(received):
                raise SystemExit("The guest's Rekor frame acknowledgement did not match")
    print("GEN14_REKOR_BUNDLE_ACKNOWLEDGED=" + value)
    print("GEN14_REKOR_BUNDLE_SENT=" + value)


if __name__ == "__main__":
    main()
