"""Verify current-boot Cloudflare R13 v2 evidence without legacy or production authority."""

import argparse
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from arda_quorum.proposal import REVIEWED_REQUEST_SHA256, validate_request
from arda_quorum.quorum import canonical, need, sha, strict_load
from arda_quorum.r13_bridge import PinnedR13
from arda_quorum.r13_protocol import is_boot


ROOT = Path(__file__).resolve().parents[1]
CLIENT_DIR = ROOT / "r13-source"
# Frozen R1 copies recorded in R13_SOURCE_PROVENANCE.json. Execute only a
# private snapshot of these exact bytes, not a client selected by the receipt.
CLIENT_PINS = {
    "attest_cloud.py": "bab66cd9010ff7ff2ba67622bc8928a1aef5d726ef4892e6f05e7f08e28f4b39",
    "quote_client.py": "9db527002b824ea402fa1c4ef8e8c9bce881fb98e99433018b8eae68319e37ce",
    "r13_v2.py": "ba6fc3fb06b1710f6a3e23f49e7f1ca45a83a12f93d95d2a66b96dc878a80f0e",
}
VERIFIER = "cloudflare-r13-v2"
SCHEMA = "arda.r13.postboot_evidence.v1"
CLOSED = dict(production_authorized=False, interlock="KEEP_CLOSED",
              legacy_phase4_equivalent=False, live_projection_verified=False)
ERRORS = (ValueError, KeyError, TypeError, AttributeError, OSError, OverflowError,
          RecursionError, subprocess.SubprocessError)


def read(path, cap):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        need(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "postboot_input_not_regular")
        raw = stream.read(cap + 1)
    need(0 < len(raw) <= cap, "postboot_input_size")
    return raw


def client_sources():
    snapshots = {}
    for name, digest in CLIENT_PINS.items():
        blob = read(CLIENT_DIR / name, 131072)
        need(sha(blob) == digest, "postboot_client_source_pin")
        snapshots[name] = blob
    return snapshots


def host_context():
    return (read(Path("/proc/sys/kernel/random/boot_id"), 128).decode("ascii").strip(),
            sha(read(Path("/etc/machine-id"), 128).strip()), platform.release())


def _now():
    return int(time.time())


def _require_host(snapshot, machine_pin, kernel_release):
    boot, machine, kernel = snapshot
    need(is_boot(boot), "postboot_boot_id")
    need(machine == machine_pin, "postboot_machine_pin")
    need(kernel == kernel_release, "postboot_kernel_release")


def _refuse(stage, reason):
    return dict(schema=SCHEMA, status="REFUSE", stage=stage, reason=reason, **CLOSED)


def _reason(exc):
    reason = exc.args[0] if type(exc) is ValueError and len(exc.args) == 1 else None
    if isinstance(reason, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_:]{0,100}", reason):
        return reason
    return "postboot_input_or_capture_error"


def observe(*, gate, machine_pin, kernel_release, get_capture,
            host=host_context, clock=_now):
    stage = "host_context"
    try:
        before = host()
        _require_host(before, machine_pin, kernel_release)
        start = clock()
        need(type(start) is int and start > 0, "postboot_clock")

        stage = "capture"
        capture = get_capture()
        stage = "receipt"
        checked = clock()
        need(type(checked) is int and checked >= start, "postboot_clock_rollback")
        result = gate.verify(capture, expected_boot=before[0], now=checked)
        need(result.get("r13_valid") is True, result.get("reason", "postboot_r13_refused"))

        stage = "stability"
        need(host() == before, "postboot_host_changed")
        finished = clock()
        need(type(finished) is int and checked <= finished < result["expires_at"],
             "postboot_expired_or_clock_rollback")
        return dict(schema=SCHEMA, status="R13_BOOT_EVIDENCE_PASS", **CLOSED,
                    boot_id=before[0], kernel_release=before[2], verified_at=finished,
                    verifier_id=gate.pins["verifier_id"], node_id=result["node_id"],
                    verifier_spki_sha256=result["verifier_spki_sha256"],
                    policy_sha256=result["policy_sha256"], capture_sha256=result["capture_sha256"],
                    evidence_sha256=result["evidence_sha256"], expires_at=result["expires_at"])
    except ERRORS as exc:
        return _refuse(stage, _reason(exc))


def capture_from_cloudflare(*, gate, pem, token_file, ak_handle):
    need(re.fullmatch(r"0x81[0-9a-f]{6}", ak_handle) is not None, "postboot_ak_handle")
    sources = client_sources()
    with TemporaryDirectory(prefix="arda-r13-postboot-") as directory:
        work = Path(directory)
        for name, data in sources.items():
            (work / name).write_bytes(data)
        key_file, archive = work / "verifier.pem", work / "capture.json"
        key_file.write_bytes(pem)
        entry = ("import runpy,sys; p=sys.argv.pop(1); sys.path.insert(0,p); "
                 "f=p+'/attest_cloud.py'; sys.argv[0]=f; runpy.run_path(f,run_name='__main__')")
        cmd = [sys.executable, "-I", "-B", "-c", entry, str(work),
               "--token-file", str(token_file.absolute()), "--ak-handle", ak_handle,
               "--node-id", gate.pins["node_id"], "--verifier-id", gate.pins["verifier_id"],
               "--verifier-public-key", str(key_file),
               "--verifier-spki-sha256", gate.pins["verifier_spki_sha256"],
               "--policy-sha256", gate.pins["policy_sha256"], "--out", str(archive)]
        run = subprocess.run(cmd, env={"PATH": os.defpath, "LANG": "C.UTF-8"},
                             cwd=work, stdin=subprocess.DEVNULL, capture_output=True,
                             check=False, timeout=60)
        if run.returncode:
            # Make safe protocol diagnostics useful without echoing a traceback,
            # paths, response body, or bearer credentials.
            code = re.search(rb"(?m)^R13_V2_CAPTURE_REFUSED=([A-Z0-9_]{1,80})$", run.stderr)
            raise ValueError(code[1].decode("ascii") if code else "postboot_cloudflare_capture_failed")
        return strict_load(read(archive, 65536))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", type=Path, default=ROOT / "inputs/generation14-staging-request.json")
    for name in ("verifier-public-key", "ak-public-key", "approved-pcrs"):
        parser.add_argument("--" + name, type=Path, required=True)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--preflight", action="store_true", help="check public inputs only, without TPM or network")
    modes.add_argument("--archive", type=Path, help="verify a supplied R13 v2 capture offline")
    modes.add_argument("--capture-token-file", type=Path, help="request a fresh authenticated Cloudflare capture")
    parser.add_argument("--ak-handle", help="existing persistent handle (required only for live capture)")
    args = parser.parse_args(argv)
    if bool(args.capture_token_file) != bool(args.ak_handle):
        parser.error("--capture-token-file and --ak-handle must be supplied together")

    try:
        raw = read(args.request, 1 << 20)
        expected = validate_request(raw, REVIEWED_REQUEST_SHA256)
        d = strict_load(raw)["deployment"]
        pem = read(args.verifier_public_key, 8192)
        gate = PinnedR13(pem, read(args.ak_public_key, 8192),
                         strict_load(read(args.approved_pcrs, 4096)), dict(
                             node_id=d["r13_subject_node_id"], verifier_id=VERIFIER,
                             verifier_spki_sha256=d["r13_verifier_spki_sha256"],
                             ak_spki_sha256=d["r13_ak_spki_sha256"], policy_sha256=d["r13_policy_sha256"]))
        name = Path(d["kernel_path"]).name
        need(name.startswith("vmlinuz-") and len(name) > 8, "postboot_reviewed_kernel_path")
        release = name.removeprefix("vmlinuz-")
        machine = expected["machine_id_sha256"]
    except ERRORS as exc:
        result = _refuse("public_inputs", _reason(exc))
    else:
        if args.preflight:
            try:
                _require_host(host_context(), machine, release)
                client_sources()
                result = dict(schema=SCHEMA, status="R13_PUBLIC_INPUTS_READY", **CLOSED)
            except ERRORS as exc:
                result = _refuse("preflight", _reason(exc))
        else:
            def get_capture():
                if args.archive:
                    return strict_load(read(args.archive, 65536))
                return capture_from_cloudflare(gate=gate, pem=pem,
                                               token_file=args.capture_token_file, ak_handle=args.ak_handle)

            # The reviewed request pins identity and the baseline, not a
            # permanently fixed Linux boot ID for recurring postboot checks.
            result = observe(gate=gate, machine_pin=machine, kernel_release=release, get_capture=get_capture)
            if result["status"] == "R13_BOOT_EVIDENCE_PASS":
                result["capture_source"] = "offline_archive" if args.archive else "cloudflare_direct"
    print(canonical(result).decode("ascii"))
    return 2 if result["status"] == "REFUSE" else 0


if __name__ == "__main__":
    raise SystemExit(main())
