"""Explicitly authorized disposable VM transaction lab, not a production adapter."""
import argparse
import base64
from datetime import datetime
import pathlib
import re
import subprocess
import uuid

from commercial_native_reference_registry import require

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROBE = ROOT / "commercial-native-reference-transaction.ps1"

class UnknownGuestOutcome(RuntimeError):
    """Guest operation may be active; do not issue automatic cleanup."""

def invoke(vm, mode, scope):
    transaction_modes = ("Abort", "Interrupt", "ReadAborted", "Race", "ReadWinner", "Stale")
    registry_modes = ("Absent", "Create", "Read", "ProbeDenied", "Remove")
    if (not re.fullmatch(r"[0-9A-Fa-f]{8}", vm)
            or mode not in transaction_modes + registry_modes
            or not re.fullmatch(r"ClassMesh-commercial-reference-lab-[0-9a-f]{32}", scope)):
        raise ValueError("invalid disposable guest invocation")
    path = PROBE if mode in transaction_modes else ROOT / "commercial-native-reference-registry.ps1"
    script = path.read_text(encoding="utf-8")
    source = "& {\n" + script + "\n} -Mode '" + mode + "' -Scope '" + scope + "'"
    encoded = base64.b64encode(source.encode("utf-16-le")).decode("ascii")
    # Leave room for the executable and flags in the Windows 32766-character command.
    if len(encoded) > 31000:
        raise RuntimeError("encoded probe exceeds safe command size")
    args = ["vmpal", "exec", vm, "--timeout", "40s"]
    if mode != "ProbeDenied":
        args.append("--admin")
    args += ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]
    try:
        result = subprocess.run(args, text=True, capture_output=True, timeout=60)
    except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
        raise UnknownGuestOutcome(f"{mode}: host timeout or interruption; guest outcome unknown") from error
    if result.returncode in (124, 125) or not 0 <= result.returncode < 128:
        raise UnknownGuestOutcome(f"{mode}: guest outcome unavailable ({result.returncode})")
    if mode == "Interrupt":
        if result.returncode != 97 or "INTERRUPTING_WITH_OPEN_TRANSACTION" not in result.stdout.splitlines():
            raise RuntimeError(f"interrupted writer witness missing: exit {result.returncode}: {result.stderr} {result.stdout}")
        return result.stdout
    if result.returncode:
        raise RuntimeError(f"{mode}: {result.returncode}: {result.stderr} {result.stdout}")
    return result.stdout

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
    try:
        require(guest(vm, "Create", scope), "CREATED")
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
        if cleanup_safe:
            try:
                require(guest(vm, "Remove", scope), "REMOVED")
                require(guest(vm, "Absent", scope), "ABSENT")
            except Exception:
                print(f"CLEANUP_NOT_CONFIRMED={scope}", flush=True)
                raise
if __name__ == "__main__":
    main()
