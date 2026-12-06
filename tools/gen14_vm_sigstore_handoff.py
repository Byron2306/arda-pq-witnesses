"""Bounded serial handoff for a single disposable witness certificate."""
import base64
import binascii
from importlib.metadata import version
import os
from pathlib import Path
import re
import select
import time

from tools import rehearse_gen14_sigstore as archived
from tools import verify_rekor_commitment as rekor
from arda_quorum.quorum import canonical, sha, strict_load

TAG = "GEN14_VM_CERTIFICATE_SHA256="
HEADER = "GEN14_REKOR_BUNDLE_V1"
ACK_HEADER = "GEN14_REKOR_BUNDLE_ACK_V1"
MAX_BUNDLE = 64 * 1024
MAX_FRAME = 90 * 1024
WAIT_SECONDS = 900
SERIAL_DEVICE = "/dev/ttyS1"


def trusted_files(root):
    """Use the already-pinned public trust root, never trust material from the bundle."""
    published = strict_load(archived.fixture()["published-trusted-root.json"])
    trust = canonical({"mediaType": rekor.TRUST_TYPE, "trustedRoot": published,
                       "signingConfig": {"mediaType": "application/vnd.dev.sigstore.signingconfig.v0.2+json"}})
    policy = canonical({"schema": rekor.SCHEMA, "certificate_identity": rekor.IDENTITY,
                        "oidc_issuer": rekor.ISSUER, "trust_config_sha256": sha(trust),
                        "rekor_log_id_sha256": archived.LOG_ID})
    trust_path, policy_path = root / "trust.json", root / "policy.json"
    trust_path.write_bytes(trust)
    policy_path.write_bytes(policy)
    return trust_path, policy_path, sha(policy)


def encode_frame(bundle, certificate_sha):
    if not re.fullmatch("[a-f0-9]{64}", certificate_sha) or not 0 < len(bundle) <= MAX_BUNDLE:
        raise ValueError("invalid_serial_handoff")
    payload = base64.b64encode(bundle)
    header = f"{HEADER} {certificate_sha} {sha(bundle)} {len(payload)}\n".encode("ascii")
    return header + b"\n".join(payload[i:i + 512] for i in range(0, len(payload), 512)) + b"\n"


def decode_frame(raw, certificate_sha):
    if len(raw) > MAX_FRAME or not raw.endswith(b"\n"):
        raise ValueError("invalid_serial_frame_size")
    header, *rows = raw.splitlines()
    m = re.fullmatch(rb"GEN14_REKOR_BUNDLE_V1 ([a-f0-9]{64}) ([a-f0-9]{64}) ([1-9][0-9]{0,5})", header)
    if not m or m[1].decode("ascii") != certificate_sha:
        raise ValueError("serial_certificate_mismatch")
    n = int(m[3])
    if not rows or any(not row or len(row) > 512 for row in rows) or any(len(row) != 512 for row in rows[:-1]):
        raise ValueError("invalid_serial_rows")
    payload = b"".join(rows)
    if len(payload) != n:
        raise ValueError("invalid_serial_payload_length")
    try:
        bundle = base64.b64decode(payload, validate=True)
    except binascii.Error as exc:
        raise ValueError("invalid_serial_encoding") from exc
    if not 0 < len(bundle) <= MAX_BUNDLE or m[2].decode("ascii") != sha(bundle):
        raise ValueError("serial_bundle_digest_mismatch")
    return bundle


def acknowledgement(certificate_sha, bundle):
    return f"{ACK_HEADER} {certificate_sha} {sha(bundle)}\n".encode("ascii")


def write_acknowledgement(fd, ack):
    pending = memoryview(ack)
    deadline = time.monotonic() + 10
    while pending:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([], [fd], [], remaining)[1]:
            raise TimeoutError("Rekor acknowledgement could not be written")
        try:
            sent = os.write(fd, pending)
        except BlockingIOError:
            continue
        if not sent:
            raise OSError("Rekor acknowledgement write made no progress")
        pending = pending[sent:]


def receive(certificate_sha):
    """A raw, dedicated emulated serial port, separate from the console."""
    if version("sigstore") != "4.5.0":
        raise ValueError("guest_sigstore_4_5_0_required")
    import termios
    import tty
    deadline = time.monotonic() + WAIT_SECONDS
    fd = os.open(SERIAL_DEVICE, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        tty.setraw(fd, termios.TCSANOW)
        buf = bytearray()
        payload_size = 0
        header = None
        print(TAG + certificate_sha, flush=True)
        print(f"GEN14_VM_WAITING_FOR_REKOR_BUNDLE timeout={WAIT_SECONDS}s", flush=True)
        while time.monotonic() < deadline:
            if not select.select([fd], [], [], max(0.0, deadline - time.monotonic()))[0]:
                break
            buf.extend(os.read(fd, 8192))
            if len(buf) > MAX_FRAME:
                raise ValueError("invalid_serial_frame_size")
            candidate, sep, body = buf.partition(b"\n")
            if sep and header is None:
                match = re.fullmatch(rb"GEN14_REKOR_BUNDLE_V1 ([a-f0-9]{64}) ([a-f0-9]{64}) ([1-9][0-9]{0,5})", candidate)
                if not match or match[1].decode("ascii") != certificate_sha:
                    raise ValueError("serial_certificate_mismatch")
                header = candidate
                payload_size = int(match[3])
                if payload_size > 4 * ((MAX_BUNDLE + 2) // 3):
                    raise ValueError("invalid_serial_payload_length")
            if header is not None and len(body) >= payload_size + (payload_size + 511) // 512:
                bundle = decode_frame(bytes(buf), certificate_sha)
                write_acknowledgement(fd, acknowledgement(certificate_sha, bundle))
                print("GEN14_VM_REKOR_FRAME_ACCEPTED=" + certificate_sha, flush=True)
                return bundle
        raise TimeoutError(f"Rekor bundle did not arrive (received_bytes={len(buf)})")
    finally:
        os.close(fd)
