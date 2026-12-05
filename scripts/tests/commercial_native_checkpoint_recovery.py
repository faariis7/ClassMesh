"""Run the synthetic DPAPI and native Registry checkpoint lab on an authorized VM."""
import argparse
import re
import uuid

from commercial_native_reference_registry import (
    ROOT, UnknownGuestOutcome, invoke_encoded, require, run,
)
from commercial_native_reference_transaction import PROBE, restart_windows

FILES = ROOT / "commercial-native-checkpoint-files.ps1"
FILE_MODES = (
    "FilesAbsent", "Stage", "RecoverInitial", "RecoverCommitted", "RemoveStaged",
    "RemoveFiles",
)
ANCHOR_MODES = (
    "SeedCheckpoint", "ReadInitialCheckpoint", "InterruptCheckpoint",
    "AdvanceCheckpoint", "ReadCommittedCheckpoint",
)


def invoke(vm, mode, scope, digests=None):
    if mode in ("Absent", "Create", "ProbeDenied", "Remove"):
        if digests is not None:
            raise ValueError("registry fixture operation takes no digests")
        return run(vm, mode, scope, mode != "ProbeDenied")
    if mode in FILE_MODES:
        return invoke_encoded(vm, mode, scope, FILES, False, digests=digests)
    if mode == "RecoverMissing":
        return invoke_encoded(vm, "RecoverCommitted", scope, FILES, False, 98, digests=digests)
    if mode in ANCHOR_MODES:
        expected_exit = 97 if mode == "InterruptCheckpoint" else 0
        commit_witness = "CHECKED_CHECKPOINT_COMMIT" if mode in ("SeedCheckpoint", "AdvanceCheckpoint") else None
        return invoke_encoded(vm, mode, scope, PROBE, True, expected_exit,
                              commit_witness=commit_witness, digests=digests)
    raise ValueError("invalid checkpoint lab operation")


def witness(output, name, hex_length):
    prefix = f"{name}="
    values = [line[len(prefix):] for line in output.splitlines() if line.startswith(prefix)]
    if len(values) != 1:
        raise RuntimeError(f"missing or duplicate {name} witness")
    if re.fullmatch(rf"[0-9a-f]{{{hex_length}}}", values[0]) is None:
        raise RuntimeError(f"invalid {name} witness")
    return values[0]


def reopen(vm, scope, guest, mode, expected):
    output = guest(vm, mode, scope)
    digest = witness(output, "CHECKPOINT_DIGEST", 64)
    if digest != expected:
        raise RuntimeError("native reference digest differs from staged bytes")
    return digest, witness(output, "FENCE", 32)


def exercise(vm, scope, guest, restart=None):
    require(guest(vm, "Absent", scope), "ABSENT")
    require(guest(vm, "FilesAbsent", scope), "CHECKPOINT_FILES_ABSENT")
    cleanup_safe = True
    fixture_created = False
    stage_started = False
    files_created = False
    try:
        require(guest(vm, "Create", scope), "CREATED")
        fixture_created = True
        stage_started = True
        files = guest(vm, "Stage", scope)
        require(files, "STAGED_CIPHERTEXT_FLUSHED")
        primary = witness(files, "PRIMARY_DIGEST", 64)
        staged = witness(files, "STAGED_DIGEST", 64)
        if staged == primary:
            raise RuntimeError("checkpoint ciphertext digests must be distinct")
        primary_token = witness(files, "PRIMARY_TOKEN", 64)
        staged_token = witness(files, "STAGED_TOKEN", 64)
        files_created = True
        print(f"PRIMARY_DIGEST={primary}", f"STAGED_DIGEST={staged}",
              f"PRIMARY_TOKEN={primary_token}", f"STAGED_TOKEN={staged_token}", sep="\n", flush=True)
        both = f"{primary}:{staged}"

        require(guest(vm, "SeedCheckpoint", scope, primary), "CHECKED_CHECKPOINT_COMMIT")
        original = reopen(vm, scope, guest, "ReadInitialCheckpoint", primary)
        print(f"INITIAL_REFERENCE_DIGEST={original[0]}", f"INITIAL_RESERVATION={original[1]}",
              sep="\n", flush=True)
        require(guest(vm, "RecoverInitial", scope, original[0]), "UNCOMMITTED_STAGE_IGNORED")
        require(guest(vm, "InterruptCheckpoint", scope, both), "INTERRUPTING_WITH_OPEN_TRANSACTION")
        if reopen(vm, scope, guest, "ReadInitialCheckpoint", primary) != original:
            raise RuntimeError("interruption changed the original checkpoint reservation")
        print("INTERRUPTED_CHECKPOINT_REFERENCE_AND_RESERVATION_UNCHANGED", flush=True)
        require(guest(vm, "RecoverInitial", scope, original[0]), "UNCOMMITTED_STAGE_IGNORED")

        require(guest(vm, "AdvanceCheckpoint", scope, both), "CHECKED_CHECKPOINT_COMMIT")
        committed = reopen(vm, scope, guest, "ReadCommittedCheckpoint", staged)
        if committed[1] == original[1]:
            raise RuntimeError("new commit reused the original checkpoint reservation")
        print(f"COMMITTED_REFERENCE_DIGEST={committed[0]}", f"COMMITTED_RESERVATION={committed[1]}",
              sep="\n", flush=True)
        require(guest(vm, "RecoverCommitted", scope, committed[0]), "EXACT_STAGED_CHECKPOINT_RECOVERED")
        require(guest(vm, "ProbeDenied", scope), "UNELEVATED_READ_WRITE_DENIED")
        if restart is not None:
            restart(vm)
            if reopen(vm, scope, guest, "ReadCommittedCheckpoint", staged) != committed:
                raise RuntimeError("restart changed the committed checkpoint reservation")
            require(guest(vm, "RecoverCommitted", scope, committed[0]), "EXACT_STAGED_CHECKPOINT_RECOVERED")
            print("EXACT_CHECKPOINT_RECOVERED_AFTER_RESTART", flush=True)
        require(guest(vm, "RemoveStaged", scope, staged_token), "STAGED_CIPHERTEXT_REMOVED")
        require(guest(vm, "RecoverMissing", scope, committed[0]), "MISSING_COMMITTED_CHECKPOINT_REJECTED")
    except (UnknownGuestOutcome, KeyboardInterrupt):
        cleanup_safe = False
        print(f"CLEANUP_REQUIRED_AFTER_GUEST_QUIESCED={scope}", flush=True)
        raise
    finally:
        if cleanup_safe and fixture_created:
            try:
                if files_created:
                    require(guest(vm, "RemoveFiles", scope, f"{primary_token}:{staged_token}"),
                            "CHECKPOINT_FILES_REMOVED")
                    require(guest(vm, "FilesAbsent", scope), "CHECKPOINT_FILES_ABSENT")
                elif stage_started:
                    print(f"CHECKPOINT_FILE_CLEANUP_REQUIRES_OWNERSHIP_CHECK={scope}", flush=True)
                require(guest(vm, "Remove", scope), "REMOVED")
                require(guest(vm, "Absent", scope), "ABSENT")
            except (Exception, KeyboardInterrupt):
                print(f"CLEANUP_NOT_CONFIRMED={scope}", flush=True)
                raise
        elif cleanup_safe:
            print(f"REGISTRY_CLEANUP_REQUIRES_OWNERSHIP_CHECK={scope}", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--vm", required=True)
    parser.add_argument("--restart", action="store_true")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9A-Fa-f]{8}", args.vm):
        parser.error("explicit authorized VM id required")
    for script in (FILES, PROBE):
        script.read_text(encoding="utf-8")
    scope = "ClassMesh-commercial-reference-lab-" + uuid.uuid4().hex
    print(f"LAB_SCOPE={scope}", flush=True)
    exercise(args.vm, scope, invoke, restart_windows if args.restart else None)
    print("NATIVE_CHECKPOINT_LAB_PASS", flush=True)


if __name__ == "__main__":
    main()
