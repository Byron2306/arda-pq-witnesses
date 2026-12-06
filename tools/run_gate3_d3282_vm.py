#!/usr/bin/env python3
"""Boot Gate 3 with D3282's pinned kernel and initramfs builder, unprivileged."""
import argparse
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys
import sysconfig
from tempfile import TemporaryDirectory, mkdtemp

from tools.run_guest_kernel_admission import MEASUREMENT_SHA256, MEASUREMENT_SOURCE, pinned_bytes


ROOT = Path(__file__).resolve().parents[1]
TEST_FIXTURES = (
    "fixture_crypto.py", "test_quorum.py", "test_r13_bridge.py", "test_r13_quorum.py",
    "test_rekor_commitment.py", "test_guest_admission.py",
)
TOOLS = ("run_guest_kernel_admission.py", "guest_admission.py", "verify_rekor_commitment.py")
EXPECTED = ("GATE_3_KERNEL_ADAPTER=PASS tests=15", "PRODUCTION_AUTHORIZED=FALSE",
            "INTERLOCK=KEEP_CLOSED", "GATE_3_VM_INIT=PASS", "GATE_3_VM_ENTROPY=READY")
AUTHORITY_MARKER = "GATE_3_VM_AUTHORITY_LINK=PASS"
GEN14_MARKERS = ("GEN14_VM_ADMISSION_KERNEL=PASS", "GEN14_VM_REKOR_BOUNDARY=STUBBED")
GEN14_REAL_MARKERS = ("GEN14_VM_ADMISSION_KERNEL=PASS", "GEN14_VM_REKOR_BOUNDARY=REAL_OFFLINE_SIGSTORE",
                      "GEN14_VM_REAL_SIGSTORE_TAMPER=REFUSED")
AUTHORITY_FIXTURE = (
    ("arda_lsm_loader", Path("/usr/lib/arda/src/arda_os/backend/services/bpf/arda_lsm_loader"),
     "85d58a748bd6642735ecc4dab81e8c7b434a71800894981ed563283b3cb37d6a"),
    ("arda_physical_lsm.o", Path("/usr/lib/arda/releases/campaign-d-6e3159ece165402e/"
                                 "arda_os/backend/services/bpf/arda_physical_lsm.o"),
     "d8026b59a81e8cd5b0db9e9af41c4b304ddca05453cdf4efac69ed784515a874"),
)

DISK_DRIVERS = {
    "virtio": (("virtio_pci", "VIRTIO_PCI"), ("virtio_blk", "VIRTIO_BLK")),
    "nvme": (("nvme", "BLK_DEV_NVME"),),
    "ide": (("ata_piix", "ATA_PIIX"), ("sd_mod", "BLK_DEV_SD")),
}


def qemu_command(qemu, kernel, archive, disk, accel, storage="virtio", *, rekor_socket=None):
    if accel not in {"kvm", "tcg"} or storage not in DISK_DRIVERS or "," in str(disk):
        raise ValueError("invalid QEMU scratch path, acceleration mode or storage frontend")
    cmd = [str(qemu), "-accel", accel, "-machine", "q35" if storage == "nvme" else "pc",
            "-m", "1024", "-smp", "2", "-nodefaults",
            "-display", "none", "-serial", "stdio", "-monitor", "none", "-nic", "none",
            "-no-reboot", "-kernel", str(kernel), "-initrd", str(archive),
            "-append", f"console=ttyS0 rdinit=/init panic=1 arda_gate3_vm=1 arda_gate3_disk={storage}"]
    if rekor_socket is not None:
        socket_path = str(rekor_socket)
        if not Path(socket_path).is_absolute() or "," in socket_path or len(os.fsencode(socket_path)) >= 108:
            raise ValueError("invalid serial socket path")
        cmd += ["-chardev", f"socket,id=gen14rekor,path={socket_path},server=on,wait=off",
                "-serial", "chardev:gen14rekor"]
    if storage == "nvme":
        return cmd + ["-drive", f"file={disk},format=raw,if=none,id=gate3_fixture",
                      "-device", "nvme,drive=gate3_fixture,serial=ARDA_GATE3_FIXTURE"]
    return cmd + ["-drive", f"file={disk},format=raw,if={storage}"]


def serial_passed(returncode, serial, *, authority_link=False, gen14=False, same_cert=False):
    lines = [s.strip() for s in serial.splitlines()]
    if same_cert and (not gen14 or "GEN14_VM_REKOR_BOUNDARY=STUBBED" in lines):
        return False
    gen14_markers = GEN14_REAL_MARKERS if same_cert else GEN14_MARKERS
    markers = EXPECTED + ((AUTHORITY_MARKER,) if authority_link else ()) + (gen14_markers if gen14 else ())
    return (returncode == 0 and all(lines.count(marker) == 1 for marker in markers)
            and not any(s.startswith("GATE_3_VM_INIT=FAIL") or "Kernel panic" in s for s in lines))


def load_d3282(directory):
    spec = importlib.util.spec_from_file_location("_arda_d3282_pack", directory / "pack.py")
    pack = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = pack
    sys.path.insert(0, str(directory))
    try:
        spec.loader.exec_module(pack)
    finally:
        sys.path.pop(0)
    pack.verify_manifest()
    return pack


def executable(name, override=None):
    candidate = override or shutil.which(name) or Path("/usr/sbin") / name
    # Preserve argv[0] for multicall binaries such as modprobe -> kmod.
    path = Path(candidate).absolute()
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError(f"not an executable: {path}")
    return path


def module_paths(output):
    paths = []
    for line in output.splitlines():
        fields = line.split()
        if not fields or (len(fields) == 2 and fields[0] == "builtin"):
            continue
        if len(fields) != 2 or fields[0] != "insmod" or not Path(fields[1]).is_absolute():
            raise ValueError(f"unsupported module dependency record: {line}")
        paths.append(Path(fields[1]))
    return paths


def choose_storage(config, resolve_modules, requested="auto"):
    if config and "CONFIG_FS_VERITY=y" not in config:
        raise ValueError("pinned kernel config lacks CONFIG_FS_VERITY=y")

    def require(targets):
        paths = []
        for name, symbol in targets:
            if f"CONFIG_{symbol}=y" in config:
                continue
            if config and f"CONFIG_{symbol}=m" not in config:
                raise ValueError(f"CONFIG_{symbol} is disabled")
            paths.extend(resolve_modules(name))
        return paths

    filesystem = [("ext4", "EXT4_FS")]
    if "CONFIG_CRYPTO_SHA256=m" in config:
        filesystem.append(("sha256_generic", "CRYPTO_SHA256"))
    common = require(filesystem)
    # modprobe can list both providers for the crc32c soft dependency.
    # Keep the portable provider and avoid a CPU-gated module in QEMU.
    def module_name(path):
        return path.name.split(".ko", 1)[0].replace("-", "_")

    if "CONFIG_CRYPTO_CRC32C=y" in config or any(
            module_name(path) == "crc32c_generic" for path in common):
        common = [path for path in common if module_name(path) != "crc32c_intel"]
    rejected = []
    for storage in DISK_DRIVERS if requested == "auto" else (requested,):
        try:
            modules = require(DISK_DRIVERS[storage])
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            rejected.append(f"{storage}: {exc}")
            continue
        return storage, list(dict.fromkeys(modules + common))
    raise ValueError("no scratch disk driver available for the pinned kernel (" +
                     "; ".join(rejected) + ")")


def guest_modules(release, requested="auto"):
    expected_root = (Path("/lib/modules") / release).resolve()
    config_path = Path("/boot") / f"config-{release}"
    proc_config = Path("/proc/config.gz")
    config = set()
    if config_path.is_file():
        config = set(config_path.read_text().splitlines())
    elif os.uname().release == release and proc_config.is_file():
        with gzip.open(proc_config, "rt") as handle:
            config = set(handle.read().splitlines())

    def resolve(name):
        modprobe = executable("modprobe")
        run = subprocess.run(
            [modprobe, "-C", "/dev/null", "--set-version", release, "--show-depends", name],
            capture_output=True, text=True, timeout=15, check=False,
        )
        if run.returncode or not run.stdout.strip():
            raise ValueError(run.stderr.strip() or f"no dependency record for {name}")
        paths = []
        for path in module_paths(run.stdout):
            resolved = path.resolve(strict=True)
            if not resolved.is_relative_to(expected_root):
                raise ValueError(f"module outside kernel release: {path}")
            paths.append(resolved)
        return paths

    return choose_storage(config, resolve, requested)


def copy_python_dependencies(add):
    for name in ("cryptography", "yaml", "cffi", "_cffi_backend", "pycparser", "typing_extensions"):
        spec = importlib.util.find_spec(name)
        if spec is None:
            if name in {"cryptography", "yaml"}:
                raise ValueError(f"Debian system Python is missing {name}")
            continue
        for directory in spec.submodule_search_locations or ():
            base = Path(directory)
            for path in sorted(base.rglob("*")):
                if path.is_file() and path.suffix in {".py", ".so"}:
                    add(f"/gate3/pydeps/{name}/{path.relative_to(base)}", path)
        if not spec.submodule_search_locations:
            source = Path(spec.origin)
            add(f"/gate3/pydeps/{source.name}", source)


def add_authority_fixture(stage, add):
    for name, source, digest in AUTHORITY_FIXTURE:
        with source.open("rb") as stream:
            raw = stream.read(16 * 1024 * 1024 + 1)
        if len(raw) > 16 * 1024 * 1024 or hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError(f"authority rehearsal artifact does not match the reviewed hash: {source}")
        staged = stage / name
        staged.write_bytes(raw)
        # The ELF dependency scanner needs an executable file on the host.
        native_loader = name == "arda_lsm_loader"
        if native_loader:
            staged.chmod(0o500)
        add(f"/gate3/authority-fixture/{name}", staged, native_loader)
    add("/gate3/tools/gate3_authority_link_probe.py", ROOT / "tools/gate3_authority_link_probe.py")


def add_same_certificate_inputs(venv_python, builder, add):
    # Match the ABI of the Debian interpreter already packed by the builder.
    # Install nothing. Only copy an ordinary user's existing isolated venv.
    interpreter = Path(venv_python).absolute()
    code = ("import sys,sysconfig,json;from importlib.metadata import version;"
            "print(json.dumps([list(sys.version_info[:2]),sys.prefix,sys.base_prefix,"
            "sysconfig.get_path('purelib'),sysconfig.get_path('platlib'),version('sigstore')]))")
    abi, prefix, base, pure, plat, version = json.loads(subprocess.check_output(
        [str(interpreter), "-I", "-B", "-c", code], text=True, timeout=20))
    if (abi != list(sys.version_info[:2]) or version != "4.5.0" or prefix == base
            or Path(pure).resolve() != Path(plat).resolve()):
        raise ValueError("need a Sigstore 4.5.0 venv matching Debian Python")
    packages = Path(pure).resolve(strict=True)
    if not packages.is_relative_to(Path(prefix).resolve(strict=True)):
        raise ValueError("venv package directory is outside its prefix")
    count = total = 0
    for path in sorted(packages.rglob("*")):
        rel = path.relative_to(packages)
        if path.is_symlink():
            raise ValueError("unexpected symlink in Sigstore venv: " + str(rel))
        if not path.is_file() or path.suffix in {".pth", ".pyc"} or "__pycache__" in rel.parts:
            continue
        count += 1
        total += path.stat().st_size
        if count > 16000 or total > 200 * 1024 * 1024:
            raise ValueError("Sigstore venv exceeds guest package budget")
        add("/usr/lib/python3/dist-packages/" + rel.as_posix(), path)
    builder.data("/gate3/gen14-real-sigstore", b"same disposable certificate\n")
    for name in ("gen14_vm_sigstore_handoff.py", "rehearse_gen14_sigstore.py"):
        add("/gate3/tools/" + name, ROOT / "tools" / name)
    fixture = "tests/fixtures/rekor-run-44054255441"
    for name in ("synthetic-certificate.json", "published-trusted-root.json", "public-commitment.json.sigstore.json"):
        path = fixture + "/" + name
        add("/gate3/" + path, ROOT / path)


def build_initramfs(pack, stage, bpftool, measurement, modules=(), *, authority_link=False,
                    gen14=False, sigstore_python=None):
    builder = pack.Image()
    for name in ("/dev", "/proc", "/sys", "/run", "/tmp", "/etc", "/root", "/work"):
        builder.add(name, stat.S_IFDIR | (0o1777 if name == "/tmp" else 0o755))
    builder.add("/dev/console", stat.S_IFCHR | 0o600, major=5, minor=1)
    builder.add("/dev/null", stat.S_IFCHR | 0o666, major=1, minor=3)
    builder.add("/dev/random", stat.S_IFCHR | 0o600, major=1, minor=8)
    builder.data("/etc/passwd", b"root:x:0:0:root:/root:/bin/false\n")
    builder.data("/etc/group", b"root:x:0:\n")
    builder.data("/etc/os-release", b'ID=valinor\nPRETTY_NAME="Valinor Gate 3 disposable guest"\n')
    builder.data(str(MEASUREMENT_SOURCE), measurement)
    bootstrap = stage / "gate3-init"
    subprocess.run(["cc", "-static", "-O2", "-Wall", "-Wextra", "-Werror",
                    ROOT / "tools/gate3_vm_bootstrap.c", "-o", bootstrap],
                   check=True, timeout=60)
    builder.file("/init", bootstrap, 0o555)
    builder.file("/gate3/init.py", ROOT / "tools/gate3_vm_init.py", 0o555)
    libraries = {str(pack.INTERPRETER)}

    def add(dest, path, executable_mode=False):
        builder.file(dest, path, 0o555 if executable_mode else 0o644)
        if executable_mode or path.suffix == ".so":
            libraries.update(str(p) for p in pack.deps(path))

    for name in ("python3", "mount", "umount", "unshare", "systemd-detect-virt",
                 "openssl", "fsverity", "bpftool"):
        path = Path("/usr/bin/python3") if name == "python3" else executable(
            name, bpftool if name == "bpftool" else None)
        add(f"/usr/bin/{name}", path, True)
    if authority_link:
        add_authority_fixture(stage, add)
    if gen14:
        builder.data("/gate3/gen14-admission-rehearsal", b"disposable fixture\n")
        for name in ("gate3_gen14_admission_probe.py", "production_admission.py"):
            add("/gate3/tools/" + name, ROOT / "tools" / name)

    if modules:
        # kmod dispatches by argv[0], including when copied as insmod.
        add("/usr/bin/insmod", executable("insmod"), True)
        for path in modules:
            builder.file(str(path), path)
    builder.data("/gate3/modules", "".join(f"{p}\n" for p in modules).encode())

    stdlib = Path(sysconfig.get_path("stdlib"))
    if stdlib.parent != Path("/usr/lib"):
        raise ValueError("use /usr/bin/python3 to match the guest interpreter")
    excluded = {"site-packages", "dist-packages", "__pycache__", "test", "tests",
                "ensurepip", "idlelib", "tkinter", "turtledemo", "venv"}
    for path in sorted(stdlib.rglob("*")):
        if path.is_file() and not (set(path.relative_to(stdlib).parts) & excluded):
            add(str(path), path)
    copy_python_dependencies(add)
    if sigstore_python is not None:
        if not gen14:
            raise ValueError("Sigstore packages require the Gen14 rehearsal")
        add_same_certificate_inputs(sigstore_python, builder, add)
    runtime = json.loads((ROOT / "REVIEWED_SOURCE_FILES.json").read_bytes())["files"]
    for rel in ("REVIEWED_SOURCE_FILES.json", "build/BUILD.json",
                *(p["path"] for p in runtime), *(f"tests/{name}" for name in TEST_FIXTURES),
                *(f"tools/{name}" for name in TOOLS),
                *(str(p.relative_to(ROOT)) for p in (ROOT / "arda_quorum").glob("*.py"))):
        add("/gate3/" + rel, ROOT / rel)
    for name in ("hss-verify", "test-hss-sign"):
        add(f"/gate3/build/{name}", ROOT / "build" / name, True)
    for name in sorted(libraries):
        builder.file(name, name, 0o555)
        if name.startswith("/usr/lib/") and Path(name.removeprefix("/usr")).exists():
            builder.file(name.removeprefix("/usr"), name, 0o555)
        if name.startswith("/lib/") and Path("/usr" + name).exists():
            builder.file("/usr" + name, name, 0o555)
    archive = stage / "gate3.cpio.gz"
    seed_path = stage / "boot.seed"
    fd = os.open(seed_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as seed:
            seed.write(os.urandom(32))
        builder.file("/gate3/boot.seed", seed_path, 0o400)
        builder.save(archive)
    finally:
        seed_path.unlink()
    return archive


def format_fixture_disk(mkfs, disk):
    with disk.open("xb") as handle:
        handle.truncate(128 * 1024 * 1024)
    # Small ext4 images can default to 1 KiB blocks. The admission runner's
    # fsverity enable uses 4 KiB Merkle blocks, capped by the ext4 block size.
    subprocess.run([mkfs, "-q", "-F", "-b", "4096", "-O", "verity", disk],
                   check=True, timeout=30)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--d3282", type=Path, required=True)
    parser.add_argument("--measurement-source", type=Path, default=MEASUREMENT_SOURCE)
    parser.add_argument("--bpftool", type=Path)
    parser.add_argument("--authority-link-rehearsal", action="store_true",
                        help="briefly attach the pinned native ARDA object inside this disposable VM")
    parser.add_argument("--gen14-admission-rehearsal", action="store_true",
                        help="exercise the Gen14 admission candidate with guest-local fixture keys")
    parser.add_argument("--same-cert-sigstore-python", type=Path,
                        help="Sigstore 4.5.0 venv interpreter for the same-certificate lane")
    parser.add_argument("--tcg", action="store_true")
    parser.add_argument("--storage", choices=("auto", *DISK_DRIVERS), default="auto")
    args = parser.parse_args()
    same_cert = args.same_cert_sigstore_python is not None
    if same_cert and not args.gen14_admission_rehearsal:
        raise ValueError("same-certificate mode requires --gen14-admission-rehearsal")
    if os.geteuid() == 0 or platform.machine() != "x86_64":
        raise ValueError("run as the ordinary x86-64 Debian user, without sudo")
    if Path(sysconfig.get_path("stdlib")).parent != Path("/usr/lib"):
        raise ValueError("use /usr/bin/python3")
    if not args.tcg and not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise ValueError("KVM unavailable to this user, rerun with --tcg")
    measurement = pinned_bytes(args.measurement_source, MEASUREMENT_SHA256)
    qemu = executable("qemu-system-x86_64")
    mkfs = executable("mkfs.ext4")
    pack = load_d3282(args.d3282.resolve(strict=True))
    storage, modules = guest_modules(pack.RELEASE_NAME, args.storage)
    print(f"GATE_3_VM_STORAGE={storage}", flush=True)
    accel = "tcg" if args.tcg else "kvm"
    evidence = Path(mkdtemp(prefix="gate3-vm-evidence-", dir=Path.cwd()))
    serial = evidence / "guest.serial.log"
    print(f"GATE_3_VM_EVIDENCE={evidence}", flush=True)
    with TemporaryDirectory(prefix="arda_gate3_vm_") as tmp:
        stage = Path(tmp)
        kernel = stage / "kernel"
        kernel.write_bytes(pack.checked(Path("/boot") / f"vmlinuz-{pack.RELEASE_NAME}",
                                        pack.KERNEL_SHA, "KERNEL"))
        archive = build_initramfs(pack, stage, args.bpftool, measurement, modules,
                                  authority_link=args.authority_link_rehearsal,
                                  gen14=args.gen14_admission_rehearsal,
                                  sigstore_python=args.same_cert_sigstore_python)
        disk = stage / "fixture.ext4"
        format_fixture_disk(mkfs, disk)
        socket_path = (stage / "rekor.sock") if same_cert else None
        if same_cert:
            print(f"GEN14_SAME_CERT_SERIAL_SOCKET={socket_path}", flush=True)
            print(f"GEN14_SAME_CERT_SERIAL_LOG={serial}", flush=True)
        with serial.open("xb") as log:
            try:
                rc = subprocess.run(qemu_command(qemu, kernel, archive, disk, accel, storage,
                                                           rekor_socket=socket_path),
                                    stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                    timeout=1200 if same_cert else 480 if args.tcg else 180).returncode
            except subprocess.TimeoutExpired:
                rc = 124
        raw = serial.read_bytes()
        decoded = raw.decode(errors="replace")
        passed = serial_passed(rc, decoded, authority_link=args.authority_link_rehearsal,
                               gen14=args.gen14_admission_rehearsal, same_cert=same_cert)
        receipt = dict(passed=passed, qemu_exit=rc, accel=accel, storage=storage, serial_sha256=hashlib.sha256(raw).hexdigest(),
                       authority_link_rehearsal=args.authority_link_rehearsal,
                       gen14_admission_rehearsal=args.gen14_admission_rehearsal, same_certificate_sigstore=same_cert,
                       kernel_sha256=pack.KERNEL_SHA, initramfs_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
                       production_authorized=False, interlock="KEEP_CLOSED")
    (evidence / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print("\n".join(decoded.splitlines()[-45:]))
    if args.authority_link_rehearsal:
        print("GATE_3_VM_AUTHORITY_LINK_HOST=" + ("PASS" if passed else "FAIL"))
    if args.gen14_admission_rehearsal:
        print("GEN14_VM_ADMISSION_HOST=" + ("PASS" if passed else "FAIL"))
    if same_cert:
        print("GEN14_SAME_CERT_HOST=" + ("PASS" if passed else "FAIL"))
    print("GATE_3_VM_HOST_RECEIPT=" + ("PASS" if passed else "FAIL"))
    return 0 if passed else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        raise SystemExit(f"GATE_3_VM_HOST_ERROR={exc}") from exc
