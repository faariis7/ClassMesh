"""Host-only tests for the coherent DPAPI/registry qualification driver."""
import base64
import hashlib
import unittest
from unittest.mock import patch

import commercial_native_coherent_registry as lab
from commercial_native_reference_registry import UnknownGuestOutcome

VM = "DF60038E"
SCOPE = "ClassMesh-commercial-reference-lab-" + "a" * 32
PUB = "04" + "12" * 64
PRIMARY = b"fixture-old"
STAGED = b"fixture-new"
A = hashlib.sha256(b"ClassMesh:commercial:testing:protected-reference:v1\0"
                   + b"\0\0\0\x01a" + (1).to_bytes(8,"big")
                   + len(PRIMARY).to_bytes(4,"big") + PRIMARY).hexdigest()
B = lab.commitment(2, STAGED)
P_TOKEN, S_TOKEN = "56"*32, "78"*32
F1, F2 = "ab"*16, "cd"*16


def material():
    enc = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
    return "\n".join((f"PUBLIC_KEY={PUB}", f"PRIMARY_CIPHER={enc(PRIMARY)}",
                      f"STAGED_CIPHER={enc(STAGED)}", f"PRIMARY_RECORD={lab.record(1,A).hex()}",
                      f"STAGED_RECORD={lab.record(2,B).hex()}"))


class CoherentDriverTest(unittest.TestCase):
    def setup(self, *, overrides=None, stage=None, material_text=None):
        calls = []
        results = {"Absent":"ABSENT", "FilesAbsent":"CHECKPOINT_FILES_ABSENT", "Create":"CREATED",
                   "SeedCheckpoint":"CHECKED_CHECKPOINT_COMMIT",
                   "ReadInitialCheckpoint":f"CHECKPOINT_DIGEST={A}\nFENCE={F1}",
                   "InterruptCheckpoint":"INTERRUPTING_WITH_OPEN_TRANSACTION",
                   "AdvanceCheckpoint":"CHECKED_CHECKPOINT_COMMIT",
                   "ReadCommittedCheckpoint":f"CHECKPOINT_DIGEST={B}\nFENCE={F2}",
                   "ProbeDenied":"UNELEVATED_READ_WRITE_DENIED", "RemoveStaged":"STAGED_CIPHERTEXT_REMOVED",
                   "RemoveFiles":"CHECKPOINT_FILES_REMOVED", "Remove":"REMOVED"}
        results.update(overrides or {})
        def guest(vm, mode, scope, digests=None):
            self.assertEqual((vm,scope),(VM,SCOPE));calls.append((mode,digests))
            result=results[mode]
            if isinstance(result,Exception): raise result
            return result
        def native(*args):
            calls.append(("native",args))
            if args==("stage",): return material() if material_text is None else material_text
            self.assertEqual(args[:3],("recover",SCOPE,PUB))
            return {"initial":"COHERENT_INITIAL_ONLY","committed":"COHERENT_COMMITTED_ONLY",
                    "missing":"COHERENT_MISSING_DENIED"}[args[-1]]
        def staging(vm, scope, primary, staged):
            self.assertEqual((vm,scope,primary,staged),(VM,SCOPE,PRIMARY,STAGED))
            calls.append(("Stage",None))
            if isinstance(stage,Exception): raise stage
            return stage if stage is not None else ("STAGED_CIPHERTEXT_FLUSHED\n"
                f"PRIMARY_DIGEST={hashlib.sha256(PRIMARY).hexdigest()}\nSTAGED_DIGEST={hashlib.sha256(STAGED).hexdigest()}\n"
                f"PRIMARY_TOKEN={P_TOKEN}\nSTAGED_TOKEN={S_TOKEN}")
        return calls, guest, native, staging

    def test_exact_readback_record_and_cleanup_order(self):
        calls,guest,native,stage=self.setup()
        lab.exercise(VM,SCOPE,guest,native,stage)
        self.assertIn(("SeedCheckpoint",A),calls)
        self.assertIn(("AdvanceCheckpoint",A+":"+B),calls)
        self.assertEqual(calls.count(("native",("recover",SCOPE,PUB,lab.record(1,A).hex(),"initial"))),2)
        self.assertIn(("native",("recover",SCOPE,PUB,lab.record(2,B).hex(),"committed")),calls)
        self.assertIn(("native",("recover",SCOPE,PUB,lab.record(2,B).hex(),"missing")),calls)
        self.assertEqual(calls[-4:],[("RemoveFiles",P_TOKEN+":"+S_TOKEN),("FilesAbsent",None),("Remove",None),("Absent",None)])

    def test_bad_reference_material_stops_before_any_registry_or_file_operation(self):
        calls,guest,native,stage=self.setup(material_text=material().replace(A,"00"*32))
        with self.assertRaisesRegex(ValueError,"reference record"):
            lab.exercise(VM,SCOPE,guest,native,stage)
        self.assertEqual(calls,[("native",("stage",))])

    def test_conflicting_stage_material_stops_before_registry_or_file_operations(self):
        output = material() + "\nPRIMARY_RECORD=invalid"
        calls, guest, native, stage = self.setup(material_text=output)
        with self.assertRaisesRegex(ValueError, "duplicate PRIMARY_RECORD"):
            lab.exercise(VM, SCOPE, guest, native, stage)
        self.assertEqual(calls, [("native", ("stage",))])

    def test_unknown_interruption_preserves_owned_fixture(self):
        calls,guest,native,stage=self.setup(overrides={"InterruptCheckpoint":UnknownGuestOutcome("timeout")})
        with self.assertRaises(UnknownGuestOutcome):
            lab.exercise(VM,SCOPE,guest,native,stage)
        self.assertFalse(any(mode.startswith("Remove") for mode,_ in calls))

    def test_unconfirmed_file_ownership_preserves_fixture(self):
        calls,guest,native,stage=self.setup(stage="STAGED_CIPHERTEXT_FLUSHED")
        with self.assertRaises((RuntimeError,ValueError)):
            lab.exercise(VM,SCOPE,guest,native,stage)
        self.assertFalse(any(mode.startswith("Remove") for mode,_ in calls))
        self.assertFalse(any(mode=="SeedCheckpoint" for mode,_ in calls))

    def test_wrong_reopened_digest_never_passed_to_native_recovery(self):
        calls,guest,native,stage=self.setup(overrides={"ReadCommittedCheckpoint":f"CHECKPOINT_DIGEST={'00'*32}\nFENCE={F2}"})
        with self.assertRaisesRegex(RuntimeError,"digest differs"):
            lab.exercise(VM,SCOPE,guest,native,stage)
        self.assertFalse(any(mode=="native" and args[-1]=="committed" for mode,args in calls))

    def test_stage_probe_is_filtered_and_uses_existing_file_creation(self):
        with patch.object(lab,"invoke_encoded",return_value="ok") as invoke:
            self.assertEqual(lab.stage_files(VM,SCOPE,PRIMARY,STAGED),"ok")
            self.assertEqual(invoke.call_args.args[:3],(VM,"Stage",SCOPE))
            self.assertIs(invoke.call_args.args[4],False)

    def test_native_arguments_and_workspace_are_narrow(self):
        with patch.object(lab.subprocess,"run") as command:
            for workspace,args in [("..",("stage",)),("cm-p6-coherent-registry-lab-20261202",("stage","extra")),
                                  ("cm-p6-coherent-registry-lab-20261202",("recover","bad",PUB,lab.record(1,A).hex(),"initial"))]:
                with self.assertRaises(ValueError):
                    lab.rust(VM,workspace,*args)
            command.assert_not_called()
