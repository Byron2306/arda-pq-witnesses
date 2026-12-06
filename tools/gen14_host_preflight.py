"""Read-only host checkpoint for a future measured Gen14 entry point.

No executable CLI, installer, signing, provisioning or publication path.
Import this only from the separately reviewed and protected release.
"""
from contextlib import ExitStack
from pathlib import Path
import stat
import struct
import time

from arda_quorum.quorum import hex64, need, sha, strict_load
from backend.services.production_files import protected_bytes
from backend.services.projection_journal import TERMINAL
from tools.production_admission import RING, admission_context


PROFILE = Path("/etc/arda/production-profile.json")
APPROVAL = Path("/etc/arda/gen14-admission")
RESTORE = Path("/run/arda/ring0-restore.json")
AUTHORITY = Path("/run/arda/ring0-ready.authority.json")
READY = Path("/run/arda/ring0-ready")
BOOT = Path("/proc/sys/kernel/random/boot_id")
MACHINE = Path("/etc/machine-id")
LINK = Path("/sys/fs/bpf/arda/authority_link")
COHORTS = ("measured_exec_map", "verity_identity_map")
MAPS = frozenset((*COHORTS, "active_generation_map", "state_map", "policy_state_map", "lockdown_map"))
BASELINE_FIELDS = ("node_id", "subject_machine_id_sha256", "boot_scope_path", "policy_generation",
                   "r13_policy_sha256", "r13_verifier_spki_sha256", "r13_ak_spki_sha256",
                   "r13_subject_node_id")


def protected_input(path, cap):
    path = Path(path)
    need(path.is_absolute() and ".." not in path.parts, "host_input_path")
    for ancestor in reversed(path.parents):
        info = ancestor.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
             "host_unprotected_input_directory")
    return protected_bytes(path, cap)


def checkpoint(trusted, expected, plan, target, deployment, restore, authority, rows, live):
    """Correlate the independent signed boot, journal, receipts and live kernel."""
    p, boot = deployment.payload, expected["boot_id"]
    need(deployment.sha256 == trusted["current_boot_deployment_sha256"]
         and p["generation"] == 12 and p["production_admission_authorized"] is False
         and plan["scope_path"] == p["boot_scope_path"] == RING
         and p["node_id"] == plan["node_id"]
         and p["subject_machine_id_sha256"] == expected["machine_id_sha256"]
         and plan["action"] == "activate" and plan["generation"] == 14
         and plan["prior_generation"] == 12, "host_signed_gen12_boot_binding")
    need(all(p[k] == target[k] for k in BASELINE_FIELDS), "host_target_boot_baseline_mismatch")
    need(p["artifacts"][p["bpf_object_path"]] == target["artifacts"][target["bpf_object_path"]],
         "host_target_bpf_not_attached")
    need(live["boot_id"] == boot and live["scope_id"] == plan["scope_id"]
         and live["machine_id_sha256"] == expected["machine_id_sha256"]
         and live["selector"] == 12 and live["mode"] == 3 and live["lockdown"] == 0,
         "host_live_boot_scope_or_policy")
    prefix, rules, flags = struct.unpack("<8sII", live["policy"])
    need(prefix.hex() == sha(p["policy_generation"].encode())[:16]
         and rules > 0 and flags == 1, "host_live_policy_binding")
    need(restore["ok"] is True and restore["boot_id"] == boot
         and restore["deployment_sha256"] == deployment.sha256
         and restore["scope_path"] == RING and restore["generation"] == 12
         and restore["manifest_id"] == p["manifest_id"]
         and restore["active_generation"] == {"cgroup_kernel_id": plan["scope_id"], "generation": 12}
         and restore["current_cgroup_kernel_id"] == plan["scope_id"]
         and restore["enforcement_mode"] == "scoped_strict", "host_restore_receipt")
    pair = (authority["link_id"], authority["program_id"])
    need(authority["verified"] is True and authority["boot_id"] == boot
         and all(type(n) is int and 0 < n <= 0xffffffff for n in pair)
         and live["link"] == pair, "host_authority_receipt")

    # The ordinary writer refuses unfinished transactions even from a prior
    # boot. Detect those here, before a witness review can be burned.
    need(all(r["phase"] in TERMINAL for r in rows), "host_unfinished_projection_intent")
    current = [r for r in rows if r["boot_id"] == boot]
    expected_restore = dict(action="restore", scope_id=plan["scope_id"], scope_path=RING,
                            prior_generation=None, generation=12, node_id=p["node_id"],
                            manifest_id=p["manifest_id"], manifest_digest=p["manifest_digest"])
    by_id = {r["txid"]: r for r in current}
    rid, aid = restore["transaction_id"], authority["transaction_id"]
    need(rid != aid and rid in by_id and aid in by_id
         and all(by_id[k]["phase"] == "COMMITTED" and by_id[k]["plan"] == expected_restore
                 for k in (rid, aid)), "host_boot_journal_binding")

    def unique_op(txid, name):
        matches = [op["details"] for op in by_id[txid]["operations"] if op["kind"] == name]
        need(len(matches) == 1, "host_boot_journal_operation")
        return matches[0]

    need(unique_op(rid, "native_bootstrap")["deployment_sha256"] == deployment.sha256,
         "host_native_boot_deployment")
    link = unique_op(aid, "authority_link_pin_before")
    need(link["path"] == str(LINK) and link["link_id"] == pair[0], "host_native_link_binding")
    maps = live["maps"]
    need(set(maps) == MAPS and unique_op(rid, "native_maps_ready")["map_ids"]
         == {name: m["id"] for name, m in maps.items()}, "host_boot_map_identity")
    capacity = max(p["minimum_map_capacity"], target["minimum_map_capacity"])
    free = max(p["minimum_free_rows"], target["minimum_free_rows"])
    for name in COHORTS:
        need(maps[name]["target_rows"] == 0, "host_target_rows_already_present")
        need(maps[name]["capacity"] >= capacity and maps[name]["free"] >= free + 137,
             "host_target_map_headroom")
    return dict(boot_id=boot, machine_id_sha256=live["machine_id_sha256"],
                boot_deployment_sha256=deployment.sha256, scope_id=plan["scope_id"],
                scope_path=RING, live_selector=12)


def read_live(plan, authority):
    from backend.services.projection_bpf import PinnedMap, cgroup_kernel_id, verify_pinned_lsm_link

    pair = (authority["link_id"], authority["program_id"])
    check_link = lambda: verify_pinned_lsm_link(LINK, expected_link_id=pair[0],
                                               expected_program_id=pair[1])
    boot, scope = BOOT.read_text().strip(), cgroup_kernel_id(RING)
    check_link()
    with ExitStack() as close:
        maps = {}
        details = {}
        for name in sorted(MAPS):
            m = PinnedMap(name, read_only=True)
            close.callback(m.close)
            maps[name] = m
            details[name] = {k: m.info[k] for k in ("id", "capacity")}
            if name in COHORTS:
                rows = m.rows()
                prefix = struct.pack("<QQ", scope, plan["generation"])
                details[name].update(free=m.info["capacity"] - len(rows),
                                     target_rows=sum(k.startswith(prefix) for k in rows))
        def int_entry(name, key):
            raw = maps[name].read(key)
            return int.from_bytes(raw, "little") if raw is not None else None
        live = dict(boot_id=boot, scope_id=scope, machine_id_sha256=sha(protected_input(MACHINE, 4096).strip()),
                    selector=int_entry("active_generation_map", struct.pack("<Q", scope)),
                    mode=int_entry("state_map", bytes(4)), lockdown=int_entry("lockdown_map", bytes(4)),
                    policy=maps["policy_state_map"].read(bytes(4)), maps=details, link=pair)
        for m in maps.values():
            m.assert_pin_identity()
        check_link()
        need(BOOT.read_text().strip() == boot and cgroup_kernel_id(RING) == scope,
             "host_boot_or_scope_changed_during_read")
        return live


def read_only_host_checkpoint(request_raw):
    """Fixed trust locations. The request cannot pick its pin, profile or adapters."""
    from backend.services.deployment_profile import load_profile
    from backend.services.projection_journal import Journal

    pin = protected_input(APPROVAL / "approved-context.sha256", 65).decode("ascii").rstrip("\n")
    need(hex64(pin), "host_approved_context_pin")
    context = protected_input(APPROVAL / "approved-context.json", 4096)
    trusted, expected, plan, target = admission_context(context, pin, request_raw)
    cfg = strict_load(protected_input(PROFILE, 16384))
    protected_input(cfg["release_public_key"], 8192)
    protected_input(cfg["deployment_envelope"], 8 << 20)
    checked, deployment, _ = load_profile(str(PROFILE), now=int(time.time()))
    need(checked == cfg, "host_boot_profile_changed_during_read")
    journal = Journal(read_only=True)
    with journal.locked():
        restore = strict_load(protected_input(RESTORE, 65536))
        authority = strict_load(protected_input(AUTHORITY, 65536))
        need(protected_input(READY, 64).decode("ascii").strip() == expected["boot_id"],
             "host_ready_gate_boot")
        rows = journal.rows()
        live = read_live(plan, authority)
        return checkpoint(trusted, expected, plan, target, deployment, restore, authority, rows, live)
