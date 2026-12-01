"""Host driver regressions with a mocked guest, requiring no registry access."""
import subprocess
import unittest
from unittest.mock import patch

import commercial_native_reference_registry as lab

VM = "DF60038E"
SCOPE = "ClassMesh-commercial-reference-lab-" + "a" * 32


class RegistryDriverTest(unittest.TestCase):
    def test_vmpal_unknown_exit_never_counts_as_completed_failure(self):
        with patch.object(lab.subprocess, "run") as command:
            for status in (124, 125, 130, 143, -9):
                with self.subTest(status=status):
                    command.return_value = subprocess.CompletedProcess([], status, "", "")
                    with self.assertRaisesRegex(RuntimeError, "guest outcome unknown"):
                        lab.run(VM, "Create", SCOPE, True)

    def test_input_validation_precedes_guest_invocation(self):
        with patch.object(lab.subprocess, "run") as command:
            for vm, mode, scope, admin in [
                (VM, "Invalid", SCOPE, True),
                (VM, "Create", SCOPE + "'", True),
                ("invalid", "Create", SCOPE, True),
                (VM, "ProbeDenied", SCOPE, True),
            ]:
                with self.subTest(mode=mode):
                    with self.assertRaises(ValueError):
                        lab.run(vm, mode, scope, admin)
            command.assert_not_called()

    def test_interruption_or_unknown_guest_outcome_leaves_exact_scope_for_recovery(self):
        for outcome in ("timeout", "interrupt"):
            with self.subTest(outcome=outcome), patch.object(lab.subprocess, "run") as command:
                interruption = (
                    subprocess.TimeoutExpired(["vmpal"], 60)
                    if outcome == "timeout" else KeyboardInterrupt()
                )
                command.side_effect = [
                    subprocess.CompletedProcess([], 0, "ABSENT", ""),
                    subprocess.CompletedProcess([], 0, "MISSING_REFERENCE_REJECTED", ""),
                    interruption,
                    AssertionError("cleanup started while guest might still be active"),
                ]
                with patch("sys.argv", ["registry-lab", "--vm", VM]):
                    with self.assertRaisesRegex(RuntimeError, "guest outcome unknown"):
                        lab.main()
                self.assertEqual(command.call_count, 3)

    def test_completed_failure_cleans_confirmed_fixture_and_checks_absence(self):
        calls = []

        def guest(vm, mode, scope, admin):
            self.assertEqual(scope, SCOPE)
            calls.append(mode)
            if mode == "Read":
                raise RuntimeError("known completed failure")
            if calls.count("Create") == 2 and mode == "Create":
                raise RuntimeError("Refusing existing scope")
            return {"Absent": "ABSENT", "ExpectMissing": "MISSING_REFERENCE_REJECTED",
                    "Create": "CREATED", "Remove": "REMOVED"}[mode]

        with self.assertRaisesRegex(RuntimeError, "known completed failure"):
            lab.exercise(VM, SCOPE, guest)
        self.assertEqual(calls, ["Absent", "ExpectMissing", "Create", "Create", "Read", "Remove", "Absent"])

    def test_initial_create_refusal_never_deletes_existing_scope(self):
        calls = []

        def guest(vm, mode, scope, admin):
            calls.append(mode)
            return {
                "Absent": "ABSENT", "ExpectMissing": "MISSING_REFERENCE_REJECTED", "Create": "REFUSED",
                "Remove": "REMOVED",
            }[mode]

        with self.assertRaisesRegex(RuntimeError, "missing witness CREATED"):
            lab.exercise(VM, SCOPE, guest)
        self.assertEqual(calls, ["Absent", "ExpectMissing", "Create"])
