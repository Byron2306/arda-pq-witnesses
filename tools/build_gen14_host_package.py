"""Assemble and smoke-test a non-authorizing Gen14 checkpoint package."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile

from tools import gen14_host_bootstrap as boot

ROOT = Path(__file__).resolve().parents[1]
APP = (
    "arda_quorum/__init__.py", "arda_quorum/crypto.py", "arda_quorum/journal.py",
    "arda_quorum/proposal.py", "arda_quorum/quorum.py", "arda_quorum/r13_bridge.py",
    "arda_quorum/r13_protocol.py", "tools/gen14_host_preflight.py", "tools/gen14_host_activation.py",
    "tools/production_admission.py", "tools/verify_rekor_commitment.py",
    "build/BUILD.json", "build/hss-verify",
)
RUNTIME = (
    "canary_admission.py", "deployment_profile.py", "measured_identity.py", "production_files.py",
    "projection_bpf.py", "projection_coordinator.py", "projection_journal.py",
    "proof_file_measurement.py",
)


def package_dir(interpreter):
    code = (
        "import json,sys,sysconfig; from importlib.metadata import version; "
        "print(json.dumps([list(sys.version_info[:2]),sysconfig.get_config_var('SOABI'),"
        "sys.prefix,sys.base_prefix,sysconfig.get_path('purelib'),sysconfig.get_path('platlib'),"
        "version('sigstore')]))"
    )
    mm, abi, prefix, base, pure, plat, version = json.loads(subprocess.check_output(
        [str(interpreter.absolute()), "-I", "-B", "-c", code], text=True, timeout=20))
    identity = boot.platform_identity()
    boot.need(mm == identity["major_minor"] and abi == identity["abi"]
              and prefix != base and version == "4.5.0", "runtime_requires_matching_sigstore_venv")
    path = Path(pure).resolve(strict=True)
    boot.need(path == Path(plat).resolve(strict=True)
              and path.is_relative_to(Path(prefix).resolve(strict=True)), "runtime_venv_package_path")
    return path


def copy_file(src, dst, limit, *, staging_root, executable=False):
    fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    digest, size = hashlib.sha256(), 0
    with os.fdopen(fd, "rb") as stream:
        a = os.fstat(stream.fileno())
        boot.need(stat.S_ISREG(a.st_mode) and 0 <= a.st_size <= limit, "runtime_source_file")
        # Explicit boundary: only the private staging tree is writable.
        staging = Path(staging_root).absolute()
        destination = Path(dst).absolute()
        boot.need(
            destination != staging
            and destination.is_relative_to(staging),
            "runtime_stage_directory_boundary",
        )

        current = staging
        root_info = current.lstat()
        boot.need(
            stat.S_ISDIR(root_info.st_mode)
            and root_info.st_uid == os.geteuid()
            and not root_info.st_mode & 0o077,
            "runtime_stage_directory_permissions",
        )

        for part in destination.parent.relative_to(staging).parts:
            current = current / part
            try:
                current.mkdir(mode=0o700)
            except FileExistsError:
                pass

            info = current.lstat()
            boot.need(
                stat.S_ISDIR(info.st_mode)
                and info.st_uid == os.geteuid()
                and not info.st_mode & 0o077,
                "runtime_stage_directory_permissions",
            )
        with dst.open("xb") as out:
            for data in iter(lambda: stream.read(1024 * 1024), b""):
                size += len(data)
                boot.need(size <= a.st_size, "runtime_source_changed")
                out.write(data)
                digest.update(data)
        b = os.fstat(stream.fileno())
        boot.need(size == a.st_size and (a.st_size, a.st_ctime_ns, a.st_mtime_ns)
                  == (b.st_size, b.st_ctime_ns, b.st_mtime_ns), "runtime_source_changed")
    dst.chmod(0o755 if executable else 0o644)
    return digest.hexdigest(), size


def stage(repo, packages, out_parent):
    work = Path(tempfile.mkdtemp(dir=out_parent, prefix="arda-gen14-runtime-"))
    try:
        payload = work / "payload"
        payload.mkdir(mode=0o700)
        files, total = {}, 0

        def add(relative, source, *, executable=False):
            nonlocal total
            boot.need(boot.relative_member(relative) and relative not in files
                      and len(files) < boot.MAX_FILES, "runtime_stage_inventory")
            files[relative], count = copy_file(source, payload / relative, boot.MAX_BYTES - total,
                                               staging_root=work, executable=executable)
            total += count

        for item in APP:
            add("app/" + item, repo / item, executable=item == "build/hss-verify")
        for name in RUNTIME:
            item = "backend/services/" + name
            add("app/" + item, repo / "reviewed-runtime" / item)
        # Make package boundaries explicit so a third-party module with the
        # same top-level name cannot replace an application namespace.
        for package in ("tools", "backend", "backend/services"):
            relative = "app/" + package + "/__init__.py"
            initializer = payload / relative
            initializer.write_bytes(b"")
            initializer.chmod(0o644)
            files[relative] = boot.digest(b"")
        boot.need(files[boot.MEASUREMENT_PATH] == boot.MEASUREMENT, "runtime_measurement_helper_pin")
        native = boot.strict_json((payload / "app/build/BUILD.json").read_bytes())
        boot.need(native["schema"] == "arda.pq.build.v1" and
                  native["binary_sha256"]["hss-verify"] == files["app/build/hss-verify"],
                  "runtime_native_build_pin")
        for path in sorted(packages.rglob("*")):
            rel = path.relative_to(packages)
            boot.need(not path.is_symlink(), "runtime_venv_symlink:" + rel.as_posix())
            if path.is_dir() or "__pycache__" in rel.parts or path.suffix in {".pth", ".pyc", ".pyo"}:
                continue
            add("site/" + rel.as_posix(), path)
        boot.need(any(name.startswith("site/sigstore/") for name in files), "runtime_sigstore_files_missing")
        manifest = dict(schema=boot.SCHEMA, python=boot.platform_identity(), files=files)
        raw = (json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        inventory = payload / boot.MANIFEST
        inventory.write_bytes(raw)
        inventory.chmod(0o644)
        launcher = work / boot.LAUNCHER.name
        launcher_sha, _ = copy_file(repo / "tools/gen14_host_bootstrap.py", launcher, 1 << 20,
                                    staging_root=work)
        pin = boot.digest(raw)
        boot.verify_runtime(payload, pin, owner=os.geteuid())
        return work, pin, launcher_sha
    except BaseException:
        shutil.rmtree(work)
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sigstore-python", type=Path, required=True)
    parser.add_argument("--out-parent", type=Path, default=Path.home())
    args = parser.parse_args(argv)
    try:
        boot.need(os.geteuid() != 0, "runtime_stage_unprivileged_only")
        os.umask(0o077)
        packages = package_dir(args.sigstore_python)
        work, pin, bootstrap = stage(ROOT, packages, args.out_parent.resolve(strict=True))
        print("GEN14_RUNTIME_STAGE=" + str(work), flush=True)
        print("GEN14_RUNTIME_MANIFEST_SHA256=" + pin, flush=True)
        print("GEN14_RUNTIME_BOOTSTRAP_SHA256=" + bootstrap, flush=True)
        result = subprocess.run(
            [sys.executable, "-I", "-S", "-B", str(work / boot.LAUNCHER.name),
             "smoke", str(work / "payload"), "--pin", pin],
            timeout=120, stdin=subprocess.DEVNULL, check=False,
        )
        return result.returncode
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        print(json.dumps(dict(status="REFUSE", reason=str(exc), **boot.CLOSED), sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
