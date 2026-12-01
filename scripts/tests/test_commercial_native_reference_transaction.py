"""Host-only driver contract tests. Never invoke VMPal or a registry."""
import subprocess
import unittest
from unittest.mock import patch
from commercial_native_reference_transaction import UnknownGuestOutcome, exercise, invoke

SCOPE = "ClassMesh-commercial-reference-lab-" + "a" * 32
VM = "DF60038E"
FENCE = "ab" * 16
EXPECTED = {
    "Absent": "ABSENT", "Create": "CREATED", "Read": "EXACT_RECORD_REOPEN",
    "Abort": "TRANSACTION_ABORTED", "ReadAborted": "ABORT_REFERENCE_AND_RESERVATION_UNCHANGED",
    "Race": f"EXACTLY_ONE_WRITER_COMMITTED\nOVERLAPPING_RESERVATION_CONFLICT\nWINNER=A\nFENCE={FENCE}",
    "ReadWinner": f"EXACT_WINNER_REOPEN\nWINNER=A\nFENCE={FENCE}",
    "Stale": f"STALE_WRITER_REJECTED\nWINNER=A\nFENCE={FENCE}",
    "ProbeDenied": "UNELEVATED_READ_WRITE_DENIED", "Remove": "REMOVED",
}

class TransactionDriverTest(unittest.TestCase):
    def test_unknown_guest_outcome_never_triggers_cleanup_while_guest_may_run(self):
        calls = []
        def guest(vm, mode, scope):
            calls.append(mode)
            if mode == "Race":
                raise UnknownGuestOutcome("timeout")
            return EXPECTED[mode]
        with self.assertRaises(UnknownGuestOutcome):
            exercise(VM, SCOPE, guest)
        self.assertEqual(calls[-1], "Race")
        self.assertNotIn("Remove", calls)

    def test_interrupted_guest_does_not_trigger_cleanup(self):
        calls=[]
        def guest(vm,mode,scope):
            calls.append(mode)
            if mode == "Race":
                raise KeyboardInterrupt()
            return EXPECTED[mode]
        with self.assertRaises(KeyboardInterrupt):
            exercise(VM,SCOPE,guest)
        self.assertEqual(calls[-1],"Race")
        self.assertNotIn("Remove",calls)

    def test_invocation_classifies_interruption_as_unknown(self):
        with patch("commercial_native_reference_transaction.subprocess.run",side_effect=KeyboardInterrupt):
            with self.assertRaises(UnknownGuestOutcome):
                invoke(VM,"Race",SCOPE)

    def test_known_failure_after_create_cleans_only_exact_scope(self):
        calls = []
        def guest(vm, mode, scope):
            self.assertEqual(scope,SCOPE)
            calls.append(mode)
            if mode == "Abort":
                raise RuntimeError("explicit completed failure")
            return EXPECTED[mode]
        with self.assertRaises(RuntimeError):
            exercise(VM,SCOPE,guest)
        self.assertEqual(calls[-2:],["Remove","Absent"])

    def test_driver_rejects_invalid_command_arguments_before_guest_execution(self):
        with patch("commercial_native_reference_transaction.subprocess.run") as command:
            for vm,mode,scope in [("not-vm","Race",SCOPE),(VM,"OtherMode",SCOPE),(VM,"Race","unrelated"),(VM,"Race",SCOPE+"'")]:
                with self.assertRaises(ValueError):
                    invoke(vm,mode,scope)
            command.assert_not_called()

    def test_invocation_distinguishes_unknown_guest_status_from_completed_failure(self):
        with patch("commercial_native_reference_transaction.subprocess.run") as command:
            for status in (124, 125, -9):
                command.return_value = subprocess.CompletedProcess([], status, "", "")
                with self.assertRaises(UnknownGuestOutcome):
                    invoke(VM,"Race",SCOPE)
            command.side_effect = subprocess.TimeoutExpired(["vmpal"],60)
            with self.assertRaises(UnknownGuestOutcome):
                invoke(VM,"Race",SCOPE)
            command.side_effect = None
            command.return_value = subprocess.CompletedProcess([],1,"","completed error")
            with self.assertRaises(RuntimeError) as failure:
                invoke(VM,"Race",SCOPE)
            self.assertNotIsInstance(failure.exception,UnknownGuestOutcome)
            command.return_value = subprocess.CompletedProcess([],0,"UNELEVATED_READ_WRITE_DENIED","")
            self.assertEqual(invoke(VM,"ProbeDenied",SCOPE),"UNELEVATED_READ_WRITE_DENIED")
            self.assertNotIn("--admin",command.call_args.args[0])

    def test_race_without_overlap_witness_is_rejected(self):
        def guest(vm,mode,scope):
            if mode == "Race":
                return EXPECTED[mode].replace("OVERLAPPING_RESERVATION_CONFLICT", "")
            return EXPECTED[mode]
        with self.assertRaises(RuntimeError):
            exercise(VM,SCOPE,guest)

    def test_changed_reservation_after_stale_is_rejected(self):
        def guest(vm,mode,scope):
            if mode == "Stale":
                return EXPECTED[mode].replace(FENCE,"cd"*16)
            return EXPECTED[mode]
        with self.assertRaises(RuntimeError):
            exercise(VM,SCOPE,guest)

    def test_missing_abort_reservation_witness_is_rejected(self):
        def guest(vm,mode,scope):
            if mode == "ReadAborted":
                return "EXACT_RECORD_REOPEN"
            return EXPECTED[mode]
        with self.assertRaises(RuntimeError):
            exercise(VM,SCOPE,guest)

    def test_success_requires_same_winner_and_clean_absence(self):
        calls=[]
        def guest(vm,mode,scope):
            calls.append(mode)
            return EXPECTED[mode]
        exercise(VM,SCOPE,guest)
        self.assertEqual(calls[-2:],["Remove","Absent"])
        self.assertEqual(calls.count("ReadWinner"),2)

if __name__=="__main__":
    unittest.main()
