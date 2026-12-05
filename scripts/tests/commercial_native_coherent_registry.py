"""Disposable VM1 lab. Existing elevated registry probe is unmodified."""
import argparse
import base64
import hashlib
import pathlib
import re
import subprocess
import tempfile
import uuid

from commercial_native_reference_registry import UnknownGuestOutcome, invoke_encoded, require
from commercial_native_checkpoint_recovery import FILES, invoke, reopen, witness

SCOPE_PATTERN = r"ClassMesh-commercial-reference-lab-[0-9a-f]{32}"
WORKSPACE_PATTERN = r"cm-p6-coherent-registry-lab-[0-9a-f]{8,32}"

def rust(vm, workspace, *args):
    if not re.fullmatch(r"[0-9A-Fa-f]{8}", vm) or not re.fullmatch(WORKSPACE_PATTERN, workspace):
        raise ValueError("invalid isolated VM or workspace")
    if args != ("stage",) and not (
        len(args) == 5 and args[0] == "recover"
        and re.fullmatch(SCOPE_PATTERN, args[1])
        and re.fullmatch(r"04[0-9a-f]{128}", args[2])
        and re.fullmatch(r"[0-9a-f]{226}", args[3])
        and args[4] in ("initial", "committed", "missing")
    ):
        raise ValueError("unexpected lab argument")
    exe = workspace + r"\target\debug\examples\commercial_coherent_registry_lab.exe"
    command = "& (Join-Path $HOME '" + exe + "') " + " ".join("'" + a + "'" for a in args) + "; exit $LASTEXITCODE"
    try:
        r = subprocess.run(["vmpal", "exec", vm, "--timeout", "30s", "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                           text=True, capture_output=True, timeout=45)
    except (subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
        raise UnknownGuestOutcome("Rust lab process outcome unknown") from exc
    if r.returncode in (124,125) or not 0 <= r.returncode < 128:
        raise UnknownGuestOutcome("Rust lab process outcome unknown")
    if r.returncode:
        raise RuntimeError("Rust lab failure: " + r.stderr[:1000])
    return r.stdout

def unique_value(out, name, pattern):
    prefix = f"{name}="
    values = [line[len(prefix):] for line in out.splitlines() if line.startswith(prefix)]
    if len(values) != 1:
        raise ValueError(f"missing or duplicate {name}")
    if not re.fullmatch(pattern, values[0]):
        raise ValueError(f"invalid {name}")
    return values[0]

def ciphertext(out,name):
    val=unique_value(out,name,r"[A-Za-z0-9_-]{1,131072}")
    raw=base64.urlsafe_b64decode(val+"="*((-len(val))%4))
    if not 0<len(raw)<=98304 or base64.urlsafe_b64encode(raw).decode().rstrip("=")!=val:
        raise ValueError("invalid ciphertext representation")
    return raw

def record(generation, digest):
    return b"CMREF001"+bytes([1])+b"a"+bytes(63)+generation.to_bytes(8,"big")+bytes.fromhex(digest)

def commitment(generation, raw):
    return hashlib.sha256(b"ClassMesh:commercial:testing:protected-reference:v1\0"
        +(1).to_bytes(4,"big")+b"a"+generation.to_bytes(8,"big")+len(raw).to_bytes(4,"big")+raw).hexdigest()

def stage_files(vm, scope, primary, staged):
    if not all(0 < len(b) <= 98304 for b in (primary, staged)):
        raise ValueError("invalid fixture ciphertext size")
    # Only filtered-user file creation changes. Original create-new,
    # same-handle flush/readback and identity-token cleanup remain unchanged.
    source=FILES.read_text()
    original='    $plain = [Text.Encoding]::UTF8.GetBytes("synthetic-checkpoint-generation-${Generation}")\n    $bytes = [Security.Cryptography.ProtectedData]::Protect($plain, $entropy, $protection)'
    if source.count(original)!=1:
        raise RuntimeError("unexpected reviewed stage implementation")
    a=base64.b64encode(primary).decode()
    b=base64.b64encode(staged).decode()
    changed="    $plain = [byte[]]::new(0)\n    $bytes = if ($Generation -eq 1) { [Convert]::FromBase64String('"+a+"') } elseif ($Generation -eq 2) { [Convert]::FromBase64String('"+b+"') } else { throw 'Invalid fixture generation' }"
    with tempfile.TemporaryDirectory(prefix="cm-coherent-stage-") as directory:
        p = pathlib.Path(directory) / "stage.ps1"
        p.write_text(source.replace(original, changed, 1), encoding="utf-8")
        # Never send this guest-writable material through an elevated process.
        return invoke_encoded(vm, "Stage", scope, p, False)

def equal(actual, expected, what):
    if actual != expected:
        raise ValueError(what)

def exercise(vm, scope, guest, native, staging):
    if not re.fullmatch(r"[0-9A-Fa-f]{8}", vm) or not re.fullmatch(SCOPE_PATTERN, scope):
        raise ValueError("invalid isolated VM or fixture scope")
    print("LAB_SCOPE="+scope,flush=True)
    material=native("stage")
    key=unique_value(material,"PUBLIC_KEY",r"[0-9a-f]{130}")
    if not key.startswith("04"):
        raise ValueError("invalid public key")
    primary=ciphertext(material,"PRIMARY_CIPHER")
    staged=ciphertext(material,"STAGED_CIPHER")
    a=commitment(1,primary);b=commitment(2,staged)
    equal(unique_value(material,"PRIMARY_RECORD",r"[0-9a-f]{226}"), record(1,a).hex(), "initial reference record mismatch")
    equal(unique_value(material,"STAGED_RECORD",r"[0-9a-f]{226}"), record(2,b).hex(), "candidate reference record mismatch")
    print("RUST_AND_INDEPENDENT_PYTHON_REFERENCE_RECORDS_MATCH",flush=True)
    fixture=False; files=False; attempted=False; safe=True
    try:
        require(guest(vm,"Absent",scope),"ABSENT")
        require(guest(vm,"FilesAbsent",scope),"CHECKPOINT_FILES_ABSENT")
        require(guest(vm,"Create",scope),"CREATED")
        fixture=True
        attempted=True
        result=staging(vm,scope,primary,staged)
        require(result,"STAGED_CIPHERTEXT_FLUSHED")
        equal(witness(result,"PRIMARY_DIGEST",64), hashlib.sha256(primary).hexdigest(), "primary file digest mismatch")
        equal(witness(result,"STAGED_DIGEST",64), hashlib.sha256(staged).hexdigest(), "staged file digest mismatch")
        ptoken=witness(result,"PRIMARY_TOKEN",64);stoken=witness(result,"STAGED_TOKEN",64)
        files=True
        print("PRIMARY_TOKEN="+ptoken,"STAGED_TOKEN="+stoken,sep="\n",flush=True)
        print("PRIMARY_REFERENCE="+a,"STAGED_REFERENCE="+b,sep="\n",flush=True)
        require(guest(vm,"SeedCheckpoint",scope,a),"CHECKED_CHECKPOINT_COMMIT")
        initial=reopen(vm,scope,guest,"ReadInitialCheckpoint",a)
        require(native("recover",scope,key,record(1,initial[0]).hex(),"initial"),"COHERENT_INITIAL_ONLY")
        require(guest(vm,"InterruptCheckpoint",scope,a+":"+b),"INTERRUPTING_WITH_OPEN_TRANSACTION")
        equal(reopen(vm,scope,guest,"ReadInitialCheckpoint",a), initial, "interrupted reference or reservation changed")
        require(native("recover",scope,key,record(1,initial[0]).hex(),"initial"),"COHERENT_INITIAL_ONLY")
        require(guest(vm,"AdvanceCheckpoint",scope,a+":"+b),"CHECKED_CHECKPOINT_COMMIT")
        committed=reopen(vm,scope,guest,"ReadCommittedCheckpoint",b)
        if committed[1] == initial[1]:
            raise RuntimeError("commit reused reservation")
        require(native("recover",scope,key,record(2,committed[0]).hex(),"committed"),"COHERENT_COMMITTED_ONLY")
        require(guest(vm,"ProbeDenied",scope),"UNELEVATED_READ_WRITE_DENIED")
        equal(reopen(vm,scope,guest,"ReadCommittedCheckpoint",b), committed, "committed reference or reservation changed")
        require(guest(vm,"RemoveStaged",scope,stoken),"STAGED_CIPHERTEXT_REMOVED")
        require(native("recover",scope,key,record(2,committed[0]).hex(),"missing"),"COHERENT_MISSING_DENIED")
    except (UnknownGuestOutcome,KeyboardInterrupt):
        safe=False
        print("PRESERVE_UNKNOWN_GUEST_OUTCOME="+scope,flush=True)
        raise
    finally:
        if safe and fixture:
            if files:
                require(guest(vm,"RemoveFiles",scope,ptoken+":"+stoken),"CHECKPOINT_FILES_REMOVED")
                require(guest(vm,"FilesAbsent",scope),"CHECKPOINT_FILES_ABSENT")
            elif attempted:
                print("PRESERVE_UNCONFIRMED_FILE_OWNERSHIP="+scope,flush=True)
                # Preserve the entire fixture if staging ownership is unknown.
                raise RuntimeError("file ownership not confirmed")
            require(guest(vm,"Remove",scope),"REMOVED")
            require(guest(vm,"Absent",scope),"ABSENT")
    print("NATIVE_COHERENT_REGISTRY_DPAPI_PASS",flush=True)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vm", required=True, help="explicit authorized disposable VM id")
    parser.add_argument("--guest-workspace", required=True, help="isolated guest checkout containing the built example")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9A-Fa-f]{8}", args.vm) or not re.fullmatch(WORKSPACE_PATTERN, args.guest_workspace):
        parser.error("invalid isolated VM or workspace")
    scope = "ClassMesh-commercial-reference-lab-" + uuid.uuid4().hex
    exercise(args.vm, scope, invoke, lambda *a: rust(args.vm, args.guest_workspace, *a), stage_files)

if __name__=="__main__":
    main()
