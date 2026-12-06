"""Host checkpoint requirements. No real host files or BPF pins are opened."""
import hashlib
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "reviewed-runtime"))
from tools import gen14_host_preflight as host


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.boot = "57f00caf-f126-4f56-a3bc-843d1ecc7112"
        self.ring = "/sys/fs/cgroup/system.slice/arda-ring0.service"
        self.policy = "ARDA-POLICY-V1@1.1.0"
        obj = "/usr/lib/arda/releases/fixture/arda_physical_lsm.o"
        r13 = dict(r13_policy_sha256="a" * 64, r13_verifier_spki_sha256="b" * 64,
                   r13_ak_spki_sha256="c" * 64, r13_subject_node_id="fixture-lenovo")
        self.boot_payload = dict(node_id="debian", generation=12, manifest_id="fixture-12",
                                 manifest_digest="sha256:" + "1" * 64,
                                 subject_machine_id_sha256="2" * 64, boot_scope_path=self.ring,
                                 policy_generation=self.policy, production_admission_authorized=False,
                                 artifacts={obj: "3" * 64}, bpf_object_path=obj,
                                 minimum_map_capacity=8192, minimum_free_rows=256, **r13)
        self.expected = dict(boot_id=self.boot, machine_id_sha256="2" * 64)
        self.trusted = dict(current_boot_deployment_sha256="4" * 64)
        self.target = dict(self.boot_payload, generation=14, manifest_id="fixture-14")
        self.plan = dict(action="activate", scope_id=3245, scope_path=self.ring, generation=14,
                         prior_generation=12, node_id="debian", manifest_id="fixture-14",
                         manifest_digest="sha256:" + "6" * 64)
        self.restore = dict(ok=True, boot_id=self.boot, scope_path=self.ring, generation=12,
                            manifest_id="fixture-12", deployment_sha256="4" * 64,
                            current_cgroup_kernel_id=3245,
                            active_generation={"cgroup_kernel_id": 3245, "generation": 12},
                            enforcement_mode="scoped_strict", transaction_id="boot-tx")
        self.authority = dict(verified=True, boot_id=self.boot, link_id=3, program_id=32,
                              transaction_id="link-tx")
        self.ids = dict(active_generation_map=16, measured_exec_map=17, verity_identity_map=15,
                        state_map=13, policy_state_map=18, lockdown_map=19)
        boot_plan = dict(action="restore", prior_generation=None, scope_path=self.ring,
                         generation=12, scope_id=3245, node_id="debian",
                         manifest_id="fixture-12", manifest_digest="sha256:" + "1" * 64)
        def row(txid, *operations):
            return dict(txid=txid, boot_id=self.boot, phase="COMMITTED", plan=dict(boot_plan),
                        operations=[dict(kind=k, details=d) for k, d in operations])
        self.rows = [row("boot-tx", ("native_bootstrap", {"deployment_sha256": "4" * 64}),
                         ("native_maps_ready", {"map_ids": dict(self.ids)})),
                     row("link-tx", ("authority_link_pin_before",
                                      {"link_id": 3, "path": "/sys/fs/bpf/arda/authority_link"}))]
        self.maps = {k: dict(id=v, capacity=8192, free=8059, target_rows=0)
                     for k, v in self.ids.items()}
        self.observed = dict(boot_id=self.boot, scope_id=3245, machine_id_sha256="2" * 64,
                             selector=12, mode=3, lockdown=0,
                             policy=hashlib.sha256(self.policy.encode()).digest()[:8]
                             + bytes.fromhex("0700000001000000"),
                             maps=self.maps, link=(3, 32))

    def verify(self):
        return host.checkpoint(self.trusted, self.expected, self.plan, self.target,
                               SimpleNamespace(payload=self.boot_payload, sha256="4" * 64),
                               self.restore, self.authority, self.rows, self.observed)

    def test_real_checkpoint_shape_yields_only_gen12_live_snapshot(self):
        result = self.verify()
        self.assertEqual(result, dict(boot_id=self.boot, scope_id=3245, scope_path=self.ring,
                                     machine_id_sha256="2" * 64, live_selector=12,
                                     boot_deployment_sha256="4" * 64))

    def test_active_bpf_must_match_the_target_object_by_bytes(self):
        self.target["artifacts"] = {self.target["bpf_object_path"]: "a" * 64}
        with self.assertRaisesRegex(ValueError, "host_target_bpf_not_attached"):
            self.verify()

    def test_no_stale_receipt_rebound_pin_or_unfinished_intent(self):
        for mutation, reason in (
            ((self.restore, "boot_id", "stale"), "host_restore_receipt"),
            ((self.restore["active_generation"], "cgroup_kernel_id", 89), "host_restore_receipt"),
            ((self.maps["active_generation_map"], "id", 89), "host_boot_map_identity"),
            ((self.rows[1], "phase", "INTENT"), "host_unfinished_projection_intent"),
            ((self.observed, "link", (3, 33)), "host_authority_receipt"),
            ((self.observed, "selector", 14), "host_live_boot_scope_or_policy"),
        ):
            container, key, value = mutation
            old, container[key] = container[key], value
            try:
                with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                    self.verify()
            finally:
                container[key] = old

    def test_map_reserve_must_survive_after_inserting_target_rows(self):
        self.maps["measured_exec_map"]["free"] = 256 + 136
        with self.assertRaisesRegex(ValueError, "host_target_map_headroom"):
            self.verify()

    def test_existing_target_rows_refuse_even_with_headroom(self):
        self.maps["verity_identity_map"]["target_rows"] = 1
        with self.assertRaisesRegex(ValueError, "host_target_rows_already_present"):
            self.verify()

    def test_old_boot_unfinished_intent_also_blocks_the_writer(self):
        self.rows.append(dict(self.rows[0], boot_id="a3a2851d-a9d8-4439-98be-3665d4472106",
                              txid="prior-boot", phase="PUBLISH_INTENT"))
        with self.assertRaisesRegex(ValueError, "host_unfinished_projection_intent"):
            self.verify()
