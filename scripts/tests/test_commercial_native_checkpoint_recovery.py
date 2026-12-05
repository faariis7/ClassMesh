"""Host-only checkpoint orchestration and guest outcome regressions."""
import base64
from contextlib import redirect_stdout
import io
import subprocess
import unittest
from unittest.mock import patch

import commercial_native_checkpoint_recovery as lab
from commercial_native_reference_registry import UnknownGuestOutcome

VM = "DF60038E"
SCOPE = "ClassMesh-commercial-reference-lab-" + "a" * 32
INITIAL, COMMITTED = "12" * 32, "34" * 32
PRIMARY_TOKEN, STAGED_TOKEN = "56" * 32, "78" * 32
FENCE_ONE, FENCE_TWO = "ab" * 16, "cd" * 16


class CheckpointDriverTest(unittest.TestCase):
    def setup_guest(self, outcomes=None):
        calls = []
        results = {
            "Absent": "ABSENT",
            "FilesAbsent": "CHECKPOINT_FILES_ABSENT",
            "Create": "CREATED",
            "Stage": (f"STAGED_CIPHERTEXT_FLUSHED\nPRIMARY_DIGEST={INITIAL}\nSTAGED_DIGEST={COMMITTED}\n"
                      f"PRIMARY_TOKEN={PRIMARY_TOKEN}\nSTAGED_TOKEN={STAGED_TOKEN}"),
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
        self.assertLess(calls.index(("Restart", None)), calls.index(("RemoveStaged", STAGED_TOKEN)))
        self.assertEqual(calls[-4:], [("RemoveFiles", f"{PRIMARY_TOKEN}:{STAGED_TOKEN}"), ("FilesAbsent", None),
                                      ("Remove", None), ("Absent", None)])

    def test_wrong_anchor_digest_blocks_decryption_even_if_stage_exists(self):
        guest, calls = self.setup_guest({
            "ReadCommittedCheckpoint": f"CHECKPOINT_DIGEST={'56' * 32}\nFENCE={FENCE_TWO}",
        })
        with self.assertRaisesRegex(RuntimeError, "digest differs"):
            lab.exercise(VM, SCOPE, guest)
        self.assertFalse(any(mode == "RecoverCommitted" for mode, _ in calls))

    def test_ambiguous_committed_readback_blocks_recovery(self):
        for field in ("CHECKPOINT_DIGEST", "FENCE"):
            with self.subTest(field=field):
                guest, calls = self.setup_guest({
                    "ReadCommittedCheckpoint": (
                        f"CHECKPOINT_DIGEST={COMMITTED}\nFENCE={FENCE_TWO}\n{field}=malformed"
                    ),
                })
                with self.assertRaisesRegex(RuntimeError, f"missing or duplicate {field}"):
                    lab.exercise(VM, SCOPE, guest)
                self.assertFalse(any(mode == "RecoverCommitted" for mode, _ in calls))

    def test_unknown_interruption_keeps_files_and_registry_for_inspection(self):
        guest, calls = self.setup_guest({"InterruptCheckpoint": UnknownGuestOutcome("unavailable")})
        evidence = io.StringIO()
        with redirect_stdout(evidence), self.assertRaises(UnknownGuestOutcome):
            lab.exercise(VM, SCOPE, guest)
        self.assertFalse(any(mode.startswith("Remove") for mode, _ in calls))
        for witness in (
            f"PRIMARY_DIGEST={INITIAL}", f"STAGED_DIGEST={COMMITTED}",
            f"PRIMARY_TOKEN={PRIMARY_TOKEN}", f"STAGED_TOKEN={STAGED_TOKEN}",
            f"INITIAL_REFERENCE_DIGEST={INITIAL}", f"INITIAL_RESERVATION={FENCE_ONE}",
        ):
            self.assertIn(witness, evidence.getvalue())

    def test_create_new_refusal_does_not_delete_unconfirmed_file_paths(self):
        guest, calls = self.setup_guest({"Stage": RuntimeError("file already exists")})
        with self.assertRaisesRegex(RuntimeError, "file already exists"):
            lab.exercise(VM, SCOPE, guest)
        self.assertNotIn(("RemoveFiles", None), calls)
        self.assertEqual(calls[-2:], [("Remove", None), ("Absent", None)])

    def test_stage_without_file_identity_witness_cannot_enable_cleanup(self):
        guest, calls = self.setup_guest({
            "Stage": f"STAGED_CIPHERTEXT_FLUSHED\nPRIMARY_DIGEST={INITIAL}\nSTAGED_DIGEST={COMMITTED}",
        })
        with self.assertRaisesRegex(RuntimeError, "missing or duplicate PRIMARY_TOKEN"):
            lab.exercise(VM, SCOPE, guest)
        self.assertFalse(any(mode == "RemoveFiles" for mode, _ in calls))

    def test_initial_registry_refusal_leaves_existing_scope_and_files_alone(self):
        guest, calls = self.setup_guest({"Create": RuntimeError("Refusing existing scope")})
        with self.assertRaisesRegex(RuntimeError, "Refusing existing scope"):
            lab.exercise(VM, SCOPE, guest)
        self.assertEqual(calls, [("Absent", None), ("FilesAbsent", None), ("Create", None)])

    def test_missing_ciphertext_uses_actual_recovery_mode_and_specific_exit(self):
        with patch("commercial_native_reference_registry.subprocess.run") as command:
            result = "MISSING_COMMITTED_CHECKPOINT_REJECTED"
            command.return_value = subprocess.CompletedProcess([], 98, result, "")
            self.assertEqual(lab.invoke(VM, "RecoverMissing", SCOPE, COMMITTED), result)
            source = base64.b64decode(command.call_args.args[0][-1]).decode("utf-16-le")
            self.assertIn("} -Mode 'RecoverCommitted'", source)
            command.return_value = subprocess.CompletedProcess([], 0, result, "")
            with self.assertRaises(RuntimeError):
                lab.invoke(VM, "RecoverMissing", SCOPE, COMMITTED)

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
