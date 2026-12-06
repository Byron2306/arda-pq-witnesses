"""Guard and writer wiring tests, with no handles to the live kernel."""
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "reviewed-runtime"))
from tools import gen14_host_activation as host


class HostActivationTests(unittest.TestCase):
    def test_unprotected_process_refuses_before_reading_inputs(self):
        with patch.object(host, "protected_input") as read:
            with self.assertRaisesRegex(ValueError, "activation_requires_protected_runtime"):
                host.run_activation(Path("/tmp/unapproved"))
            read.assert_not_called()

    def test_unsigned_writer_call_does_not_open_writable_handles(self):
        writer = host.ProtectedWriter(Mock(), Mock())
        with patch.object(host, "MeasuredProjectionGenerationStore") as store:
            with self.assertRaisesRegex(ValueError, "activation_verified_permit_required"):
                writer.apply({}, object(), admission_binding={"permit_id": "fixture"})
            store.assert_not_called()

    def test_writer_checks_pin_ids_and_does_not_commit_on_replacement(self):
        readonly = SimpleNamespace(maps={"m": SimpleNamespace(info={"id": 11})})
        permit = host.admission.AdmissionPermit({"permit_id": "fixture"}, host.admission.AttemptTime())
        writer = host.ProtectedWriter(Mock(), readonly)
        with (patch.object(host, "database_path"),
              patch.object(host, "MeasuredProjectionGenerationStore"),
              patch.object(host, "BpfProjectionAdapter") as rw,
              patch.object(host, "ProjectionCoordinator") as coordinator):
            rw.return_value.maps = {"m": SimpleNamespace(info={"id": 12})}
            with self.assertRaisesRegex(ValueError, "activation_map_set_changed"):
                writer.apply({}, permit, admission_binding={"permit_id": "fixture"})
            coordinator.assert_not_called()
            rw.return_value.close.assert_called_once()


class CanaryGateWiringTests(unittest.TestCase):
    """The commit path accepts a canary ADMIT and nothing else."""

    def writer_call(self, gate):
        readonly = SimpleNamespace(maps={"m": SimpleNamespace(info={"id": 11})})
        permit = host.admission.AdmissionPermit({"permit_id": "fixture"}, host.admission.AttemptTime())
        writer = host.ProtectedWriter(Mock(), readonly, gate)
        with (patch.object(host, "database_path"),
              patch.object(host, "MeasuredProjectionGenerationStore"),
              patch.object(host, "Journal"),
              patch.object(host, "BpfProjectionAdapter") as rw,
              patch.object(host, "ProjectionCoordinator") as coordinator):
            rw.return_value.maps = {"m": SimpleNamespace(info={"id": 11})}
            try:
                writer.apply({"manifest_id": "x", "generation": 14}, permit,
                             admission_binding={"permit_id": "fixture"})
            finally:
                self.coordinator = coordinator
        return coordinator

    def verdict(self, v):
        return {"schema": host.canary_admission.SCHEMA, "verdict": v, "reasons": [], "checked_rows": 137,
                "row_counts": {}, "revalidate_paths": [], "evidence_sha256": "0" * 64}

    def test_missing_gate_refuses_before_coordinator(self):
        with self.assertRaisesRegex(ValueError, "canary_admission_gate_required"):
            self.writer_call(None)
        self.coordinator.assert_not_called()

    def test_every_non_admit_verdict_refuses_before_selector_write(self):
        for v in ("REVALIDATE", "ESCALATE", "REFUSE"):
            with self.assertRaisesRegex(ValueError, "canary_admission_" + v.lower()):
                self.writer_call(lambda plan, adapter, v=v: self.verdict(v))
            self.coordinator.assert_not_called()

    def test_admit_reaches_coordinator_with_verdict_in_journal_binding(self):
        coordinator = self.writer_call(lambda plan, adapter: self.verdict("ADMIT"))
        _, kwargs = coordinator.return_value.apply.call_args
        self.assertEqual(kwargs["admission_binding"]["permit_id"], "fixture")
        self.assertEqual(kwargs["admission_binding"]["canary_admission"]["verdict"], "ADMIT")
