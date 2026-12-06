"""Exercise the repaired pin readback with the actual ARDA native artifacts in QEMU."""
import json
import os
from pathlib import Path
import stat
import subprocess
import time

from backend.services.projection_bpf import verify_pinned_lsm_link

BPFTOOL = "/usr/bin/bpftool"
VIRT = "/usr/bin/systemd-detect-virt"


def need(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def link_inventory():
    raw = subprocess.check_output([BPFTOOL, "-j", "link", "show"], timeout=12)
    rows = json.loads(raw)
    need(type(rows) is list and all(type(row) is dict and type(row.get("id")) is int
                                   for row in rows), "unexpected kernel link inventory")
    return {row["id"]: row for row in rows}


def await_line(child, log, line, seconds=35):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        contents = log.read_text(errors="replace")
        if line in contents.splitlines():
            return
        if child.poll() is not None:
            break
        time.sleep(0.05)
    print(log.read_bytes()[-6000:].decode(errors="replace"), flush=True)
    raise RuntimeError("native loader did not reach " + line)


def stop(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=8)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=8)


def prove_refusal(path, expected_link_id, expected_program_id, error):
    try:
        verify_pinned_lsm_link(path, expected_link_id=expected_link_id,
                               expected_program_id=expected_program_id)
    except ValueError as exc:
        need(str(exc) == error, "unexpected readback refusal: " + str(exc))
    else:
        raise RuntimeError("wrong pinned authority was accepted")


def probe(fixture, work, pins):
    # These constraints supplement the runner's networkless guest and
    # private mount namespace. Do not call this against the host pin root.
    need(os.geteuid() == 0 and "arda_gate3_vm=1" in Path("/proc/cmdline").read_text().split()
         and os.stat("/proc/self/ns/mnt").st_ino != os.stat("/proc/1/ns/mnt").st_ino
         and subprocess.run([VIRT, "--vm"], capture_output=True, timeout=5).returncode == 0,
         "disposable Gate 3 guest required")
    need(fixture == Path("/gate3/authority-fixture") and pins.parent == work
         and work.parent == Path("/work") and os.path.ismount(pins), "unexpected fixture layout")
    pin_root = pins / "authority-rehearsal"
    pin_root.mkdir(mode=0o700)
    gate = Path("/run/gate3-authority-link.ready")
    log = work / "native-loader.log"
    native = fixture / "arda_lsm_loader"
    obj = fixture / "arda_physical_lsm.o"
    pin = pin_root / "authority_link"
    child = None
    try:
        before = link_inventory()
        with log.open("xb") as stream:
            child = subprocess.Popen(
                [native, obj, "--pin-root", pin_root, "--enforcement-mode", "scoped_strict",
                 "--defer-attach-until", gate],
                stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT,
            )
            await_line(child, log, "ARDA_LOADER: waiting for attachment gate " + str(gate))
            with gate.open("x") as ready:
                ready.write(Path("/proc/sys/kernel/random/boot_id").read_text())
            await_line(child, log, "ARDA_LOADER: attached " + str(obj))
            candidates = [
                row for link_id, row in link_inventory().items() if link_id not in before
                and row.get("type") == "tracing" and row.get("prog_type") == "lsm"
                and row.get("attach_type") == "lsm_mac"
            ]
            need(len(candidates) == 1, "expected one new native LSM link")
            row = candidates[0]
            link, program = row["id"], row["prog_id"]
            need(type(program) is int and 0 < program < 0xffffffff, "invalid kernel program ID")
            subprocess.run([BPFTOOL, "link", "pin", "id", str(link), str(pin)], check=True, timeout=10)
            verify_pinned_lsm_link(pin, expected_link_id=link, expected_program_id=program)
            prove_refusal(pin, link, program + 1, "authority_pin_readback")
            prove_refusal(pin_root / "state_map", link, program, "authority_pin_is_not_bpf_link")

            diagnostic = subprocess.run([BPFTOOL, "-j", "link", "show", "pinned", str(pin)],
                                        capture_output=True, timeout=10)
            print(f"GATE_3_VM_AUTHORITY_LINK_IDS link={link} program={program} "
                  f"bpftool_single_link_rc={diagnostic.returncode}", flush=True)
            stop(child)
            verify_pinned_lsm_link(pin, expected_link_id=link, expected_program_id=program)
    finally:
        if child is not None:
            stop(child)
        gate.unlink(missing_ok=True)
        for item in pin_root.iterdir():
            need(stat.S_ISREG(item.lstat().st_mode), "unexpected private fixture pin type")
            item.unlink()
        pin_root.rmdir()
    need(link not in link_inventory(), "private authority link remained attached after cleanup")
    print("GATE_3_VM_AUTHORITY_LINK=PASS", flush=True)
