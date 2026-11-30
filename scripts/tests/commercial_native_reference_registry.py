"""VM1-only disposable native registry probe driver. No production namespace."""
import argparse
import base64
import pathlib
import re
import subprocess
import uuid

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROBE = ROOT / "commercial-native-reference-registry.ps1"

def run(vm, mode, scope, admin):
    script = PROBE.read_text(encoding="utf-8")
    source = "& {\n" + script + "\n} -Mode '" + mode + "' -Scope '" + scope + "'"
    encoded = base64.b64encode(source.encode("utf-16-le")).decode("ascii")
    args = ["vmpal", "exec", vm, "--timeout", "40s"]
    if admin:
        args.append("--admin")
    args += ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]
    result = subprocess.run(args, text=True, capture_output=True, timeout=60)
    if result.returncode:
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
    # Read before any write, and only remove our unique disposable scope.
    require(run(args.vm, "Absent", scope, True), "ABSENT")
    require(run(args.vm, "ExpectMissing", scope, True), "MISSING_REFERENCE_REJECTED")
    try:
        require(run(args.vm, "Create", scope, True), "CREATED")
        try:
            run(args.vm, "Create", scope, True)
        except RuntimeError as error:
            if "Refusing existing scope" not in str(error):
                raise
            print("DUPLICATE_CREATE_REJECTED", flush=True)
        else:
            raise RuntimeError("duplicate create unexpectedly accepted")
        require(run(args.vm, "Read", scope, True), "EXACT_RECORD_REOPEN")
        require(run(args.vm, "ProbeDenied", scope, False), "UNELEVATED_READ_WRITE_DENIED")
        require(run(args.vm, "Read", scope, True), "EXACT_RECORD_REOPEN")
        for mode in ("CorruptDigest", "CorruptLength", "CorruptType"):
            require(run(args.vm, mode, scope, True), "CORRUPT_FIXTURE_WRITTEN")
            require(run(args.vm, "RejectCorrupt", scope, True), "CORRUPT_REFERENCE_REJECTED")
            require(run(args.vm, "RestoreFixture", scope, True), "FIXTURE_RESTORED")
            require(run(args.vm, "Read", scope, True), "EXACT_RECORD_REOPEN")
        require(run(args.vm, "CorruptAcl", scope, True), "UNEXPECTED_READ_ACE_ADDED")
        require(run(args.vm, "RejectAcl", scope, True), "ACL_REFERENCE_REJECTED")
        require(run(args.vm, "RestoreAcl", scope, True), "ACL_RESTORED")
        require(run(args.vm, "ProbeDenied", scope, False), "UNELEVATED_READ_WRITE_DENIED")
        require(run(args.vm, "Read", scope, True), "EXACT_RECORD_REOPEN")
    finally:
        require(run(args.vm, "Remove", scope, True), "REMOVED")
        require(run(args.vm, "Absent", scope, True), "ABSENT")
    print("NATIVE_REGISTRY_LAB_PASS", flush=True)

if __name__ == "__main__":
    main()
