"""Standard-library bootstrap for the protected Gen14 runtime."""
import argparse
import hashlib
import importlib
import importlib.metadata
import json
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import stat
import subprocess
import sys
import sysconfig


SCHEMA = "arda.gen14.host_runtime.v1"
MANIFEST = "runtime-manifest.json"
APPROVAL = Path("/etc/arda/gen14-admission")
RELEASES = Path("/usr/lib/arda/gen14-admission/releases")
LAUNCHER = Path("/usr/local/libexec/arda/gen14-host-bootstrap.py")
MAX_FILES = 16000
MAX_BYTES = 200 * 1024 * 1024
CLOSED = {"production_authorized": False, "interlock": "KEEP_CLOSED"}
MEASUREMENT = "f0154a16f10b4d182323564dd37b0ab682edaa612b9a0ff71bde68e93577c769"
MEASUREMENT_PATH = "app/backend/services/proof_file_measurement.py"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def hex64(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


def directory(path, owner):
    info = path.lstat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid == owner and not info.st_mode & 0o022,
         "runtime_directory_permissions")


def parents(path):
    need(path.is_absolute() and ".." not in path.parts, "runtime_protected_path")
    for parent in reversed(path.parents):
        directory(parent, 0)


def read_file(path, owner, limit, *, hash_only=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        a = os.fstat(stream.fileno())
        need(stat.S_ISREG(a.st_mode) and a.st_uid == owner and a.st_nlink == 1
             and not a.st_mode & 0o7022 and 0 <= a.st_size <= limit, "runtime_file_permissions")
        if hash_only:
            sha, remaining = hashlib.sha256(), a.st_size
            while remaining:
                block = stream.read(min(remaining, 1024 * 1024))
                need(bool(block), "runtime_file_changed")
                sha.update(block)
                remaining -= len(block)
            result = sha.hexdigest()
        else:
            result = stream.read(a.st_size)
            need(len(result) == a.st_size, "runtime_file_changed")
        b = os.fstat(stream.fileno())
        need(stream.read(1) == b"" and (a.st_size, a.st_mtime_ns, a.st_ctime_ns)
             == (b.st_size, b.st_mtime_ns, b.st_ctime_ns), "runtime_file_changed")
        return result, a.st_size


def platform_identity():
    executable = Path(sys.executable).resolve(strict=True)
    with executable.open("rb") as stream:
        executable_sha = hashlib.file_digest(stream, "sha256").hexdigest()
    return dict(sha256=executable_sha, abi=sysconfig.get_config_var("SOABI"),
                major_minor=list(sys.version_info[:2]), machine=os.uname().machine)


def relative_member(value):
    if type(value) is not str or not 0 < len(value) <= 1024:
        return False
    path = PurePosixPath(value)
    return (re.fullmatch(r"(?:[A-Za-z0-9_.+@/\-]|%[0-9A-Fa-f]{2})+", value) is not None
            and path.as_posix() == value and len(path.parts) >= 2
            and path.parts[0] in {"app", "site"} and ".." not in path.parts
            and "__pycache__" not in path.parts and path.suffix not in {".pth", ".pyc", ".pyo"})


def strict_json(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result, "runtime_duplicate_field")
            result[key] = value
        return result
    def invalid(_):
        raise ValueError("runtime_nonfinite_json")
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def verify_runtime(root, approved_pin, *, owner):
    directory(root, owner)
    raw, _ = read_file(root / MANIFEST, owner, 4 << 20)
    need(hex64(approved_pin) and digest(raw) == approved_pin, "runtime_manifest_pin")
    manifest = strict_json(raw)
    need(type(manifest) is dict and manifest.keys() == {"schema", "python", "files"}
         and manifest["schema"] == SCHEMA, "runtime_manifest_fields")
    need(manifest["python"] == platform_identity(), "runtime_interpreter_binding")
    approved = manifest["files"]
    need(type(approved) is dict and 0 < len(approved) <= MAX_FILES
         and all(relative_member(k) and hex64(v) for k, v in approved.items()),
         "runtime_manifest_inventory")
    dirs = {p.as_posix() for k in approved for p in PurePosixPath(k).parents}
    seen, total = set(), 0

    def inaccessible(exc):
        raise exc

    for current, subdirs, files in os.walk(root, followlinks=False, onerror=inaccessible):
        base = Path(current)
        for name in subdirs + files:
            file = base / name
            info = file.lstat()
            rel = file.relative_to(root).as_posix()
            if stat.S_ISDIR(info.st_mode):
                need(rel in dirs, "runtime_inventory_mismatch")
                directory(file, owner)
                continue
            need(stat.S_ISREG(info.st_mode), "runtime_tree_type")
            if rel == MANIFEST:
                continue
            need(rel in approved and rel not in seen, "runtime_inventory_mismatch")
            if rel == "app/build/hss-verify":
                need(info.st_mode & stat.S_IXUSR, "runtime_native_not_executable")
            sha, size = read_file(file, owner, MAX_BYTES - total, hash_only=True)
            need(sha == approved[rel], "runtime_file_digest:" + rel)
            seen.add(rel)
            total += size
    need(seen == set(approved), "runtime_inventory_mismatch")
    return len(seen)


def import_runtime(root, owner):
    need(read_file(root / MEASUREMENT_PATH, owner, 1 << 20, hash_only=True)[0] == MEASUREMENT,
         "runtime_measurement_helper_pin")
    app, site = root / "app", root / "site"
    sys.path.extend((str(app), str(site)))
    for name, base in (
        ("tools.gen14_host_preflight", app), ("tools.production_admission", app),
        ("tools.gen14_host_activation", app),
        ("backend.services.projection_bpf", app), ("backend.services.projection_coordinator", app),
        ("backend.services.deployment_profile", app), ("arda_quorum.crypto", app),
        ("arda_quorum.journal", app), ("cryptography", site), ("sigstore.verify", site),
    ):
        module = importlib.import_module(name)
        need(Path(module.__file__).resolve().is_relative_to(base), "runtime_import_outside_package")
    need(importlib.metadata.version("sigstore") == "4.5.0", "runtime_sigstore_version")


def require_activation_pins(runtime_pin, launcher_pin):
    for name, expected in (("activation-runtime.sha256", runtime_pin),
                           ("activation-bootstrap.sha256", launcher_pin)):
        path = APPROVAL / name
        parents(path)
        value = read_file(path, 0, 65)[0].decode("ascii").rstrip("\n")
        need(hex64(value) and value == expected, "runtime_activation_pin:" + name)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    smoke = sub.add_parser("smoke")
    smoke.add_argument("runtime", type=Path)
    smoke.add_argument("--pin", required=True)
    sub.add_parser("checkpoint")
    sub.add_parser("activate")
    args = parser.parse_args(argv)
    try:
        need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode,
             "runtime_requires_python_I_S_B")
        owner = os.geteuid()
        if args.command == "smoke":
            need(owner != 0, "runtime_smoke_unprivileged_only")
            root, pin = args.runtime.resolve(strict=True), args.pin
        else:
            need(owner == 0 and Path(__file__).absolute() == LAUNCHER
                 and Path(sys.executable) == Path("/usr/bin/python3"), "runtime_protected_launcher_required")
            parents(LAUNCHER)
            launcher, _ = read_file(LAUNCHER, 0, 1 << 20)
            pin_path = APPROVAL / "runtime.sha256"
            parents(pin_path)
            pin = read_file(pin_path, 0, 65)[0].decode("ascii").rstrip("\n")
            need(hex64(pin), "runtime_manifest_pin")
            root = RELEASES / pin
            parents(root)
            if args.command == "activate":
                require_activation_pins(pin, digest(launcher))
        files = verify_runtime(root, pin, owner=owner)
        import_runtime(root, owner)
        if args.command == "activate":
            from tools.gen14_host_activation import run_activation
            result = run_activation(root)
            print(json.dumps(dict(result, status="GEN14_HOST_ACTIVATION_COMMITTED",
                                  runtime_manifest_sha256=pin, production_authorized=True),
                             sort_keys=True))
            return 0
        if args.command == "checkpoint":
            from tools.gen14_host_preflight import read_only_host_checkpoint
            approved_request = APPROVAL / "reviewed-request.json"
            parents(approved_request)
            snapshot = read_only_host_checkpoint(read_file(approved_request, 0, 8 << 20)[0])
            result = dict(status="GEN14_HOST_CHECKPOINT_PASS", snapshot=snapshot)
        else:
            result = dict(status="GEN14_RUNTIME_STAGE_SMOKE_PASS", mounted_host_state=False)
        print(json.dumps(dict(result, runtime_manifest_sha256=pin, files=files,
                              sigstore="4.5.0", **CLOSED), sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, ImportError,
            sqlite3.Error, subprocess.SubprocessError) as exc:
        if args.command == "activate":
            print(json.dumps(dict(status="GEN14_HOST_ACTIVATION_NOT_CONFIRMED",
                                  reason=str(exc)), sort_keys=True))
            return 1
        print(json.dumps(dict(status="REFUSE", reason=str(exc), **CLOSED), sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
