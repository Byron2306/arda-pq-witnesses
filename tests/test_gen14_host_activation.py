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
