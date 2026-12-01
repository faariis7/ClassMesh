"""Host-only checkpoint orchestration and guest outcome regressions."""
import subprocess
import unittest
from unittest.mock import patch

import commercial_native_checkpoint_recovery as lab
from commercial_native_reference_registry import UnknownGuestOutcome

VM = "DF60038E"
SCOPE = "ClassMesh-commercial-reference-lab-" + "a" * 32
INITIAL, COMMITTED = "12" * 32, "34" * 32
FENCE_ONE, FENCE_TWO = "ab" * 16, "cd" * 16


class CheckpointDriverTest(unittest.TestCase):
    def setup_guest(self, outcomes=None):
        calls = []
        results = {
            "Absent": "ABSENT",
            "FilesAbsent": "CHECKPOINT_FILES_ABSENT",
            "Create": "CREATED",
            "Stage": f"STAGED_CIPHERTEXT_FLUSHED\nPRIMARY_DIGEST={INITIAL}\nSTAGED_DIGEST={COMMITTED}",
            "SeedCheckpoint": "CHECKED_CHECKPOINT_COMMIT",
            "ReadInitialCheckpoint": f"CHECKPOINT_DIGEST={INITIAL}\nFENCE={FENCE_ONE}",
            "RecoverInitial": "UNCOMMITTED_STAGE_IGNORED",
            "InterruptCheckpoint": "INTERRUPTING_WITH_OPEN_TRANSACTION",
            "AdvanceCheckpoint": "CHECKED_CHECKPOINT_COMMIT",
            "ReadCommittedCheckpoint": f"CHECKPOINT_DIGEST={COMMITTED}\nFENCE={FENCE_TWO}",
            "ProbeDenied": "UNELEVATED_READ_WRITE_DENIED",
            "RecoverCommitted": "EXACT_STAGED_CHECKPOINT_RECOVERED",
            "RemoveStaged": "STAGED_CIPHERTEXT_REMOVED",
            "RecoverMissing": "MISSING_COMMITTED_CHECKPOINT_REJECTED",
            "RemoveFiles": "CHECKPOINT_FILES_REMOVED",
            "Remove": "REMOVED",
        }
        results.update(outcomes or {})

        def guest(vm, mode, scope, digests=None):
            self.assertEqual((vm, scope), (VM, SCOPE))
            calls.append((mode, digests))
            result = results[mode]
            if isinstance(result, Exception):
                raise result
            return result

        return guest, calls

    def test_recovers_only_the_registry_digest_and_checks_same_fence_after_restart(self):
        guest, calls = self.setup_guest()
        lab.exercise(VM, SCOPE, guest, lambda vm: calls.append(("Restart", None)))
        self.assertIn(("RecoverInitial", INITIAL), calls)
        self.assertIn(("InterruptCheckpoint", f"{INITIAL}:{COMMITTED}"), calls)
        self.assertIn(("AdvanceCheckpoint", f"{INITIAL}:{COMMITTED}"), calls)
        self.assertEqual(calls.count(("RecoverCommitted", COMMITTED)), 2)
        self.assertIn(("ProbeDenied", None), calls)
        self.assertLess(calls.index(("Restart", None)), calls.index(("RemoveStaged", None)))
        self.assertEqual(calls[-4:], [("RemoveFiles", None), ("FilesAbsent", None),
                                      ("Remove", None), ("Absent", None)])

    def test_wrong_anchor_digest_blocks_decryption_even_if_stage_exists(self):
        guest, calls = self.setup_guest({
            "ReadCommittedCheckpoint": f"CHECKPOINT_DIGEST={'56' * 32}\nFENCE={FENCE_TWO}",
        })
        with self.assertRaisesRegex(RuntimeError, "digest differs"):
            lab.exercise(VM, SCOPE, guest)
        self.assertFalse(any(mode == "RecoverCommitted" for mode, _ in calls))

    def test_unknown_interruption_keeps_files_and_registry_for_inspection(self):
        guest, calls = self.setup_guest({"InterruptCheckpoint": UnknownGuestOutcome("unavailable")})
        with self.assertRaises(UnknownGuestOutcome):
            lab.exercise(VM, SCOPE, guest)
        self.assertFalse(any(mode.startswith("Remove") for mode, _ in calls))

    def test_vmpal_runs_file_commands_filtered_and_only_anchor_commands_elevated(self):
        with patch("commercial_native_reference_registry.subprocess.run") as command:
            command.return_value = subprocess.CompletedProcess([], 0, "", "")
            lab.invoke(VM, "RecoverCommitted", SCOPE, COMMITTED)
            self.assertNotIn("--admin", command.call_args.args[0])
            lab.invoke(VM, "AdvanceCheckpoint", SCOPE, f"{INITIAL}:{COMMITTED}")
            self.assertIn("--admin", command.call_args.args[0])
            command.reset_mock()
            with self.assertRaises(ValueError):
                lab.invoke(VM, "AdvanceCheckpoint", SCOPE, COMMITTED + "'")
            command.assert_not_called()
