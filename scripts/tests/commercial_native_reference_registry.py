"""VM1-only disposable native registry probe driver. No production namespace."""
import argparse
import base64
import gzip
import pathlib
import re
import subprocess
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROBE = ROOT / "commercial-native-reference-registry.ps1"
MODES = (
    "Absent", "Create", "Read", "ProbeDenied", "ExpectMissing", "CorruptDigest",
    "CorruptLength", "CorruptType", "RejectCorrupt", "RestoreFixture",
    "CorruptAcl", "RejectAcl", "RestoreAcl", "Remove",
)


class UnknownGuestOutcome(RuntimeError):
    """The guest operation may still be active."""


def run(vm, mode, scope, admin):
    if mode not in MODES or admin != (mode != "ProbeDenied"):
        raise ValueError("invalid registry lab invocation")
    return invoke_encoded(vm, mode, scope, PROBE, admin)


def invoke_encoded(vm, mode, scope, probe, admin, expected_exit=0, *, commit_witness=None, digests=None):
    if (not re.fullmatch(r"[0-9A-Fa-f]{8}", vm)
            or not re.fullmatch(r"[A-Za-z]+", mode)
            or not re.fullmatch(r"ClassMesh-commercial-reference-lab-[0-9a-f]{32}", scope)):
        raise ValueError("invalid disposable guest invocation")
    script = probe.read_text(encoding="utf-8")
    source = "& {\n" + script + "\n} -Mode '" + mode + "' -Scope '" + scope + "'"
    if digests is not None:
        if not re.fullmatch(r"[0-9a-f]{64}(?::[0-9a-f]{64})?", digests):
            raise ValueError("invalid synthetic ciphertext digests")
        source += f" -Digests '{digests}'"
    encoded = base64.b64encode(source.encode("utf-16-le")).decode("ascii")
    # Leave space for the executable and flags in a Windows command line.
    if len(encoded) > 31000:
        packed = base64.b64encode(gzip.compress(source.encode("utf-8"), mtime=0)).decode("ascii")
        # Carry the same local probe without handing an elevated process a guest-writable script.
        transport = (
            f"$inputBytes = [Convert]::FromBase64String('{packed}')\n"
            "$stream = [IO.MemoryStream]::new($inputBytes, $false)\n"
            "$gzip = [IO.Compression.GZipStream]::new($stream, [IO.Compression.CompressionMode]::Decompress)\n"
            "$reader = [IO.StreamReader]::new($gzip)\n"
            "try { & ([ScriptBlock]::Create($reader.ReadToEnd())) } finally { $reader.Dispose() }"
        )
        encoded = base64.b64encode(transport.encode("utf-16-le")).decode("ascii")
    if len(encoded) > 31000:
        raise RuntimeError("encoded probe exceeds safe command size")
    args = ["vmpal", "exec", vm, "--timeout", "40s"]
    if admin:
        args.append("--admin")
    args += ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]
    try:
        result = subprocess.run(args, text=True, capture_output=True, timeout=60)
    except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
        raise UnknownGuestOutcome(f"{mode}: guest outcome unknown after host timeout or interruption") from error
    # VMPal reserves 124 for timeout, 125 for unavailable and 128+N for signals.
    if result.returncode in (124, 125) or not 0 <= result.returncode < 128:
        raise UnknownGuestOutcome(f"{mode}: guest outcome unknown (exit {result.returncode})")
    witnesses = result.stdout.splitlines()
    if "NATIVE_COMMIT_STARTED" in witnesses and (
        result.returncode != expected_exit or commit_witness not in witnesses
    ):
        raise UnknownGuestOutcome(f"{mode}: verify the native commit outcome before cleanup")
    if result.returncode != expected_exit:
        raise RuntimeError(f"{mode}: exit {result.returncode}: {result.stderr} {result.stdout}")
    return result.stdout

def require(output, expected):
    if expected not in output.splitlines():
        raise RuntimeError(f"missing witness {expected}: {output}")
    print(expected, flush=True)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--vm", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9A-Fa-f]{8}", args.vm):
        parser.error("use the explicit eight-hex-character authorized VM id")
    scope = "ClassMesh-commercial-reference-lab-" + uuid.uuid4().hex
    print(f"LAB_SCOPE={scope}", flush=True)
    exercise(args.vm, scope, run)
    print("NATIVE_REGISTRY_LAB_PASS", flush=True)


def exercise(vm, scope, guest):
    # Read before any write, and only remove our unique disposable scope.
    require(guest(vm, "Absent", scope, True), "ABSENT")
    require(guest(vm, "ExpectMissing", scope, True), "MISSING_REFERENCE_REJECTED")
    cleanup_safe = True
    fixture_created = False
    try:
        require(guest(vm, "Create", scope, True), "CREATED")
        fixture_created = True
        try:
            guest(vm, "Create", scope, True)
        except RuntimeError as error:
            if "Refusing existing scope" not in str(error):
                raise
            print("DUPLICATE_CREATE_REJECTED", flush=True)
        else:
            raise RuntimeError("duplicate create unexpectedly accepted")
        require(guest(vm, "Read", scope, True), "EXACT_RECORD_REOPEN")
        require(guest(vm, "ProbeDenied", scope, False), "UNELEVATED_READ_WRITE_DENIED")
        require(guest(vm, "Read", scope, True), "EXACT_RECORD_REOPEN")
        for mode in ("CorruptDigest", "CorruptLength", "CorruptType"):
            require(guest(vm, mode, scope, True), "CORRUPT_FIXTURE_WRITTEN")
            require(guest(vm, "RejectCorrupt", scope, True), "CORRUPT_REFERENCE_REJECTED")
            require(guest(vm, "RestoreFixture", scope, True), "FIXTURE_RESTORED")
            require(guest(vm, "Read", scope, True), "EXACT_RECORD_REOPEN")
        require(guest(vm, "CorruptAcl", scope, True), "UNEXPECTED_READ_ACE_ADDED")
        require(guest(vm, "RejectAcl", scope, True), "ACL_REFERENCE_REJECTED")
        require(guest(vm, "RestoreAcl", scope, True), "ACL_RESTORED")
        require(guest(vm, "ProbeDenied", scope, False), "UNELEVATED_READ_WRITE_DENIED")
        require(guest(vm, "Read", scope, True), "EXACT_RECORD_REOPEN")
    except (UnknownGuestOutcome, KeyboardInterrupt):
        cleanup_safe = False
        print(f"CLEANUP_REQUIRED_AFTER_GUEST_QUIESCED={scope}", flush=True)
        raise
    finally:
        if cleanup_safe and fixture_created:
            try:
                require(guest(vm, "Remove", scope, True), "REMOVED")
                require(guest(vm, "Absent", scope, True), "ABSENT")
            except (Exception, KeyboardInterrupt):
                print(f"CLEANUP_NOT_CONFIRMED={scope}", flush=True)
                raise
        elif cleanup_safe:
            print(f"REGISTRY_CLEANUP_REQUIRES_OWNERSHIP_CHECK={scope}", flush=True)

if __name__ == "__main__":
    main()
