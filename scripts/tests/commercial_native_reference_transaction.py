"""Explicitly authorized disposable VM transaction lab, not a production adapter."""
import argparse
from datetime import datetime
import pathlib
import re
import subprocess
import uuid

from commercial_native_reference_registry import UnknownGuestOutcome, invoke_encoded, require

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROBE = ROOT / "commercial-native-reference-transaction.ps1"

def invoke(vm, mode, scope):
    transaction_modes = ("Abort", "Interrupt", "ReadAborted", "Race", "ReadWinner", "Stale")
    registry_modes = ("Absent", "Create", "Read", "ProbeDenied", "Remove")
    if mode not in transaction_modes + registry_modes:
        raise ValueError("invalid disposable guest invocation")
    path = PROBE if mode in transaction_modes else ROOT / "commercial-native-reference-registry.ps1"
    output = invoke_encoded(
        vm, mode, scope, path, mode != "ProbeDenied", 97 if mode == "Interrupt" else 0,
        commit_witness="CHECKED_REG_FLUSH_AND_READBACK" if mode == "Race" else None,
    )
    if mode == "Interrupt" and "INTERRUPTING_WITH_OPEN_TRANSACTION" not in output.splitlines():
        raise RuntimeError("interrupted writer witness missing")
    return output

def restart_windows(vm):
    boot_command = [
        "vmpal", "exec", vm, "--timeout", "20s", "powershell.exe",
        "-NoProfile", "-NonInteractive", "-Command",
        "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')",
    ]
    try:
        before = subprocess.run(boot_command, text=True, capture_output=True, check=True, timeout=30)
        subprocess.run(["vmpal", "restart", vm, "--wait", "--timeout", "3m"],
                       text=True, capture_output=True, check=True, timeout=200)
        after = subprocess.run(boot_command, text=True, capture_output=True, check=True, timeout=30)
        first_boot = datetime.fromisoformat(before.stdout.strip())
        next_boot = datetime.fromisoformat(after.stdout.strip())
    except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as error:
        raise UnknownGuestOutcome("could not verify Windows restarted and reconnected") from error
    if first_boot.tzinfo is None or next_boot.tzinfo is None or next_boot <= first_boot:
        raise UnknownGuestOutcome("Windows boot time did not advance")
    print(f"WINDOWS_RESTART_CONFIRMED={first_boot.isoformat()} -> {next_boot.isoformat()}", flush=True)

def winner(output):
    results = [line for line in output.splitlines() if line in ("WINNER=A", "WINNER=B")]
    if len(results) != 1:
        raise RuntimeError(f"expected exactly one winner: {output}")
    fences = [line for line in output.splitlines() if re.fullmatch(r"FENCE=[0-9a-f]{32}", line)]
    if len(fences) != 1:
        raise RuntimeError("expected exactly one reservation witness")
    return results[0], fences[0]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--vm", required=True)
    parser.add_argument("--restart", action="store_true", help="restart the authorized VM before final readback")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9A-Fa-f]{8}", args.vm):
        parser.error("explicit authorized VM id required")
    # Probe source is required before any guest write.
    PROBE.read_text(encoding="utf-8")
    scope = "ClassMesh-commercial-reference-lab-" + uuid.uuid4().hex
    print(f"LAB_SCOPE={scope}", flush=True)
    exercise(args.vm, scope, invoke, restart_windows if args.restart else None)
    print("NATIVE_TRANSACTION_LAB_PASS", flush=True)

def exercise(vm, scope, guest, restart=None):
    require(guest(vm, "Absent", scope), "ABSENT")
    cleanup_safe = True
    fixture_created = False
    try:
        require(guest(vm, "Create", scope), "CREATED")
        fixture_created = True
        require(guest(vm, "Read", scope), "EXACT_RECORD_REOPEN")
        require(guest(vm, "Abort", scope), "TRANSACTION_ABORTED")
        require(guest(vm, "Read", scope), "EXACT_RECORD_REOPEN")
        require(guest(vm, "ReadAborted", scope), "ABORT_REFERENCE_AND_RESERVATION_UNCHANGED")
        require(guest(vm, "Interrupt", scope), "INTERRUPTING_WITH_OPEN_TRANSACTION")
        require(guest(vm, "ReadAborted", scope), "ABORT_REFERENCE_AND_RESERVATION_UNCHANGED")
        raced = guest(vm, "Race", scope)
        require(raced, "EXACTLY_ONE_WRITER_COMMITTED")
        require(raced, "OVERLAPPING_RESERVATION_CONFLICT")
        require(raced, "CHECKED_REG_FLUSH_AND_READBACK")
        committed = winner(raced)
        print(*committed, sep="\n", flush=True)
        for mode in ("ReadWinner", "Stale", "ReadWinner"):
            output = guest(vm, mode, scope)
            require(output, "STALE_WRITER_REJECTED" if mode == "Stale" else "EXACT_WINNER_REOPEN")
            if winner(output) != committed:
                raise RuntimeError("winner or reservation changed after independent readback")
        require(guest(vm, "ProbeDenied", scope), "UNELEVATED_READ_WRITE_DENIED")
        if restart is not None:
            restart(vm)
            reopened = guest(vm, "ReadWinner", scope)
            require(reopened, "EXACT_WINNER_REOPEN")
            if winner(reopened) != committed:
                raise RuntimeError("winner or reservation changed after Windows restart")
            print("EXACT_WINNER_AND_RESERVATION_AFTER_RESTART", flush=True)
    except (UnknownGuestOutcome, KeyboardInterrupt):
        cleanup_safe = False
        print(f"CLEANUP_REQUIRED_AFTER_GUEST_QUIESCED={scope}", flush=True)
        raise
    finally:
        if cleanup_safe and fixture_created:
            try:
                require(guest(vm, "Remove", scope), "REMOVED")
                require(guest(vm, "Absent", scope), "ABSENT")
            except (Exception, KeyboardInterrupt):
                print(f"CLEANUP_NOT_CONFIRMED={scope}", flush=True)
                raise
        elif cleanup_safe:
            print(f"REGISTRY_CLEANUP_REQUIRES_OWNERSHIP_CHECK={scope}", flush=True)
if __name__ == "__main__":
    main()
