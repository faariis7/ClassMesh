"""Explicitly authorized disposable VM transaction lab, not a production adapter."""
import argparse
import base64
import pathlib
import re
import subprocess
import uuid

from commercial_native_reference_registry import require, run

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROBE = ROOT / "commercial-native-reference-transaction.ps1"

def tx(vm, mode, scope):
    script = PROBE.read_text(encoding="utf-8")
    source = "& {\n" + script + "\n} -Mode '" + mode + "' -Scope '" + scope + "'"
    encoded = base64.b64encode(source.encode("utf-16-le")).decode("ascii")
    if len(encoded) > 29000:
        raise RuntimeError("encoded probe exceeds safe command size")
    result = subprocess.run(
        ["vmpal", "exec", vm, "--timeout", "40s", "--admin",
         "powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        text=True, capture_output=True, timeout=60,
    )
    if result.returncode:
        raise RuntimeError(f"{mode}: {result.returncode}: {result.stderr} {result.stdout}")
    return result.stdout

def winner(output):
    results = [line for line in output.splitlines() if line in ("WINNER=A", "WINNER=B")]
    if len(results) != 1:
        raise RuntimeError(f"expected exactly one winner: {output}")
    return results[0]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--vm", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9A-Fa-f]{8}", args.vm):
        parser.error("explicit authorized VM id required")
    # Probe source is required before any guest write.
    PROBE.read_text(encoding="utf-8")
    scope = "ClassMesh-commercial-reference-lab-" + uuid.uuid4().hex
    print(f"LAB_SCOPE={scope}", flush=True)
    require(run(args.vm, "Absent", scope, True), "ABSENT")
    try:
        require(run(args.vm, "Create", scope, True), "CREATED")
        require(run(args.vm, "Read", scope, True), "EXACT_RECORD_REOPEN")
        require(tx(args.vm, "Abort", scope), "TRANSACTION_ABORTED")
        require(run(args.vm, "Read", scope, True), "EXACT_RECORD_REOPEN")
        raced = tx(args.vm, "Race", scope)
        require(raced, "EXACTLY_ONE_WRITER_COMMITTED")
        committed = winner(raced)
        print(committed, flush=True)
        for mode in ("ReadWinner", "Stale", "ReadWinner"):
            output = tx(args.vm, mode, scope)
            require(output, "STALE_WRITER_REJECTED" if mode == "Stale" else "EXACT_WINNER_REOPEN")
            if winner(output) != committed:
                raise RuntimeError("winner changed after independent readback")
        require(run(args.vm, "ProbeDenied", scope, False), "UNELEVATED_READ_WRITE_DENIED")
    finally:
        require(run(args.vm, "Remove", scope, True), "REMOVED")
        require(run(args.vm, "Absent", scope, True), "ABSENT")
    print("NATIVE_TRANSACTION_LAB_PASS", flush=True)

if __name__ == "__main__":
    main()
