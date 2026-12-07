"""Create or validate a Preview handoff receipt from the existing Windows artifacts."""
import argparse
import hashlib
import json
import posixpath
import re
import zipfile
from pathlib import Path, PurePosixPath
from urllib.parse import quote, unquote

RECEIPT = "kit-receipt.json"
ZIP = "classmesh-windows-mvp-x64.zip"
MSI_FILES = {
    "ClassMeshTeacher-x64.msi", "ClassMeshStudent-x64.msi", "Cargo.lock",
    "fuzz-Cargo.lock", "release-installers.json", "RELEASE_NOTES.md",
}
HASH = re.compile(r"[0-9a-f]{64}")
MAX_JSON = 4 * 1024 * 1024
OPERATOR_DOCS = frozenset({
    "docs/WINDOWS_OPERATOR_INDEX.md", "docs/WINDOWS_M5_INSTALLER.md",
    "docs/WINDOWS_ADVANCED_QUALIFICATION.md",
    "docs/WINDOWS_FINAL_RELEASE_QUALIFICATION.md", "docs/WINDOWS_RUNTIME_PLAN.md",
    "docs/WINDOWS_MVP_QUICKSTART.md", "docs/PHASE11_TEACHER_UI_SMOKE.md",
    "docs/PHASE13_SERVICE_WORKER_PREREQUISITES.md", "docs/decisions/0009-teacher-roster-trust.md",
    "docs/M3_INSTALLED_PRESENTATION_QUALIFICATION.md", "docs/M3_ASYNC_H264_HARDWARE_QUALIFICATION.md",
    "docs/M4_RUNTIME_RECOVERY_QUALIFICATION.md", "docs/PHASE4_TWO_PC_QUALIFICATION.md",
    "tools/classmesh-lab/WINDOWS_TEACHER_LIVE.md", "tools/classmesh-lab/WINDOWS_LAB_CA.md",
    "tools/classmesh-lab/docs/MULTICAST_DELIVERY_DIAGNOSTIC.md",
})
LOCAL_MARKDOWN_LINK = re.compile(r"(?<=\]\()([.\w%/-]+)(#[^)\s]+)?(?=\))")
FLAT_GUIDES = {
    "qualification": (
        "docs/decisions/0009-teacher-roster-trust.md",
        "docs/PHASE6F_TWO_PC_QUALIFICATION.md", "docs/PHASE6F_TWO_PC_RESULTS.md",
        "tools/classmesh-lab/WINDOWS_TEACHER_LIVE.md", "tools/classmesh-lab/WINDOWS_LAB_CA.md",
    ),
    "mvp": (
        "docs/PHASE11_TEACHER_UI_SMOKE.md", "docs/PHASE11_TEACHER_UI_SMOKE_RESULTS.md",
        "docs/PHASE13_SERVICE_WORKER_PREREQUISITES.md", "docs/WINDOWS_MVP_QUICKSTART.md",
    ),
}


def stage_release_guides(source, root, revision, layout):
    """Keep shipped guide links offline and pin repository-only destinations."""
    if layout == "operator":
        destinations = {name: name for name in sorted(OPERATOR_DOCS)}
    else:
        destinations = {name: posixpath.basename(name) for name in FLAT_GUIDES[layout]}
    for name, destination in destinations.items():
        def resolve(match):
            relative = unquote(match[1])
            if relative.startswith("//"):
                return match[0]
            target = posixpath.normpath(posixpath.join(posixpath.dirname(name), relative))
            if target.startswith(("../", "/")) or target == "..":
                raise ValueError(f"Operator guide link leaves repository: {name}: {relative}")
            if target in destinations:
                output_folder = posixpath.dirname(destination) or "."
                output_path = posixpath.relpath(destinations[target], output_folder)
                return f"{quote(output_path)}{match[2] or ''}"
            path = source / target
            if not path.exists():
                raise ValueError(f"Missing operator guide destination: {name}: {relative}")
            kind = "tree" if path.is_dir() else "blob"
            return f"https://github.com/faariis7/ClassMesh/{kind}/{revision}/{quote(target)}{match[2] or ''}"

        document = (source / name).read_text(encoding="utf-8-sig")
        path = root / destination
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(LOCAL_MARKDOWN_LINK.sub(resolve, document))


def sha_stream(stream):
    digest = hashlib.sha256()
    while block := stream.read(1024 * 1024):
        digest.update(block)
    return digest.hexdigest()


def sha_file(path):
    with path.open("rb") as stream:
        return sha_stream(stream)


def read_json_bytes(path):
    with path.open("rb") as stream:
        data = stream.read(MAX_JSON + 1)
    if len(data) > MAX_JSON:
        raise ValueError(f"Oversized JSON record: {path.name}")
    return data


def load_json(path):
    return json.loads(read_json_bytes(path).decode("utf-8-sig"))


def inventory(root, exclude=()):
    files = {}
    for path in sorted(root.rglob("*")):
        name = path.relative_to(root).as_posix()
        if path.is_symlink():
            raise ValueError(f"Symbolic link in release kit: {name}")
        if path.is_dir() or name in exclude:
            continue
        if not path.is_file():
            raise ValueError(f"Unexpected release kit entry: {name}")
        files[name] = sha_file(path)
    return files


def require_context(record, expected, label):
    for field, value in expected.items():
        if str(record.get(field)) != value:
            raise ValueError(f"{label} {field} mismatch")


def require_sums(root, names, sums_name="SHA256SUMS"):
    lines = (root / sums_name).read_text(encoding="utf-8-sig").splitlines()
    sums = {}
    for line in lines:
        digest, delimiter, name = line.partition("  ")
        if not delimiter or not HASH.fullmatch(digest) or name not in names or name in sums:
            raise ValueError(f"Invalid checksum entry in {sums_name}")
        sums[name] = digest
    if set(sums) != names or any(sha_file(root / name) != digest for name, digest in sums.items()):
        raise ValueError(f"File inventory mismatch in {sums_name}")


def require_payload_bindings(roles, mvp, lab):
    expected = {
        "TeacherExe": ("classmesh-teacher-ui.exe", mvp, ""),
        "WorkerExe": ("classmesh-worker.exe", mvp, ""),
        "ServiceExe": ("classmesh-service.exe", lab, "protected-lab/"),
        "ProvisionerExe": ("classmesh-trusted-provision.exe", lab, "protected-lab/"),
    }
    for role, (name, inventory, subdir) in expected.items():
        entry = roles[role]
        if entry["path"] != name or entry["sha256"] != inventory[subdir + name]:
            raise ValueError(f"MSI payload differs from same-run {subdir}{name}")


def require_mvp_zip(path, index_pin, context):
    with zipfile.ZipFile(path) as archive:
        index = archive.getinfo("mvp-bundle-index.json")
        if index.file_size > MAX_JSON:
            raise ValueError("MVP index is oversized")
        data = archive.read(index)
        if hashlib.sha256(data).hexdigest() != index_pin:
            raise ValueError("MVP index digest differs from MSI provenance")
        record = json.loads(data.decode("utf-8-sig"))
        require_context(record, context, "MVP index")
        if record["target"] != "windows-x64" or record["production_qualified"] is not False:
            raise ValueError("Unexpected MVP release profile")
        files = record["files"]
        indexed = {entry["path"] for entry in files}
        if (len(indexed) != len(files) or len(archive.namelist()) != len(indexed) + 1
                or set(archive.namelist()) != indexed | {index.filename}):
            raise ValueError("MVP ZIP has missing, duplicate or unindexed entries")
        hashes = {}
        for entry in files:
            name = entry["path"]
            member = archive.getinfo(name)
            if (PurePosixPath(name).name != name or "\\" in name or member.is_dir()
                    or member.file_size != entry["bytes"] or member.file_size > 128 * 1024 * 1024):
                raise ValueError(f"Invalid MVP ZIP member: {name}")
            with archive.open(member) as stream:
                digest = sha_stream(stream)
            if digest != entry["sha256"]:
                raise ValueError(f"MVP ZIP payload hash mismatch: {name}")
            hashes[name] = digest
        return hashes


def require_sbom_profile(doc, project):
    target = ("x86_64-unknown-linux-gnu" if project == "classmesh-fuzz"
              else "x86_64-pc-windows-msvc")
    if (not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX"
            or doc.get("specVersion") != "1.6"):
        raise ValueError(f"Unexpected SBOM format for {project}")
    metadata = doc.get("metadata")
    if not isinstance(metadata, dict):
        raise ValueError(f"Missing SBOM metadata for {project}")
    component = metadata.get("component")
    if (not isinstance(component, dict) or component.get("name") != project
            or not isinstance(component.get("bom-ref"), str) or not component["bom-ref"]):
        raise ValueError(f"Unexpected SBOM root component for {project}")
    properties = metadata.get("properties")
    if not isinstance(properties, list):
        raise ValueError(f"Missing SBOM target for {project}")
    targets = [prop.get("value") for prop in properties
               if isinstance(prop, dict) and prop.get("name") == "cdx:rustc:sbom:target:triple"]
    if targets != [target]:
        raise ValueError(f"Unexpected SBOM target for {project}")
    components = doc.get("components")
    dependencies = doc.get("dependencies")
    if (not isinstance(components, list) or not components
            or not isinstance(dependencies, list)):
        raise ValueError(f"Missing SBOM dependency graph for {project}")
    roots = [node for node in dependencies if isinstance(node, dict)
             and node.get("ref") == component["bom-ref"]]
    if len(roots) != 1 or not isinstance(roots[0].get("dependsOn"), list) or not roots[0]["dependsOn"]:
        raise ValueError(f"Missing or invalid SBOM root dependency node for {project}")


    # The pinned cargo-cyclonedx producer emits a flat, complete dependency
    # graph. Require every reference to resolve uniquely before staging a receipt.
    component_refs = {component["bom-ref"]}
    for entry in components:
        ref = entry.get("bom-ref") if isinstance(entry, dict) else None
        if not isinstance(ref, str) or not ref or ref in component_refs:
            raise ValueError(f"Invalid or duplicate SBOM component reference for {project}")
        component_refs.add(ref)
    graph = {}
    for node in dependencies:
        ref = node.get("ref") if isinstance(node, dict) else None
        if not isinstance(ref, str) or ref not in component_refs or ref in graph:
            raise ValueError(f"Invalid or duplicate SBOM dependency node for {project}")
        edges = node.get("dependsOn", [])
        if (not isinstance(edges, list)
                or any(not isinstance(edge, str) or edge not in component_refs for edge in edges)
                or len(edges) != len(set(edges))):
            raise ValueError(f"Invalid or duplicate SBOM dependency edge for {project}")
        graph[ref] = edges
    if graph.keys() != component_refs:
        raise ValueError(f"Missing SBOM dependency node for {project}")
    pending = [component["bom-ref"]]
    reached = set()
    while pending:
        ref = pending.pop()
        if ref not in reached:
            reached.add(ref)
            pending.extend(graph[ref])
    if reached != component_refs:
        raise ValueError(f"Found unreachable SBOM dependency for {project}")


def check_parts(root, context):
    installers = root / "installers"
    mvp = root / "mvp"
    qualification = root / "qualification"
    msi = load_json(installers / "release-installers.json")
    require_context(msi, context, "MSI receipt")
    if (msi["channel"] != "preview" or msi["target"] != "windows-x64"
            or msi["student_service_profile"] != "experimental-trusted-policy"):
        raise ValueError("Unexpected MSI profile")
    require_sums(installers, MSI_FILES)
    require_sums(mvp, {ZIP}, ZIP + ".sha256")
    provenance = load_json(mvp / "release-candidate.json")
    require_context(provenance, {"source_revision": context["source_revision"]}, "MVP build receipt")
    for name, key in (("Cargo.lock", "cargo_lock_sha256"), ("fuzz-Cargo.lock", "fuzz_lock_sha256")):
        if sha_file(installers / name) != provenance[key]:
            raise ValueError(f"MSI and ZIP build lockfiles disagree: {name}")

    lab = load_json(qualification / "source-and-checksums.json")
    require_context(lab, {"source_revision": context["source_revision"], "github_run_id": context["ci_run_id"],
                          "github_run_attempt": context["ci_run_attempt"]}, "qualification receipt")
    if lab["lab_only"] is not True or lab["protected_service_features"] != ["experimental-trusted-policy"]:
        raise ValueError("Unexpected qualification profile")
    files = inventory(qualification, {"source-and-checksums.json"})
    if files != lab["files_sha256"]:
        raise ValueError("Protected qualification files differ from their receipt")
    required_tools = {"classmesh-lab-ca.exe", "classmesh-enrollment-request.exe",
                      "classmesh-enrollment-install.exe", "classmesh-enrollment-authority.exe",
                      "classmesh-teacher-roster-lab.exe", "classmesh-teacher-policy.exe",
                      "classmesh-student-authorization-init.exe", "classmesh-student-authorize-teacher.exe"}
    if not required_tools <= files.keys():
        raise ValueError("Release kit is missing an enrollment or policy tool")
    hashes = require_mvp_zip(mvp / ZIP, msi["mvp_index_sha256"], context)
    require_payload_bindings(msi["payloads"], hashes, files)
    for project in ("classmesh-teacher", "classmesh-service", "classmesh-worker", "classmesh-lab",
                    "classmesh-win32", "classmesh-fuzz"):
        doc = load_json(root / "sbom" / (project + ".cdx.json"))
        require_sbom_profile(doc, project)
    return {"channel": msi["channel"], "version": msi["version"], "release_sequence": msi["release_sequence"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("stage", "verify", "stage-guides"))
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--source-revision", required=True)
    parser.add_argument("--ci-run-id")
    parser.add_argument("--ci-run-attempt")
    parser.add_argument("--expected-receipt-sha256")
    parser.add_argument("--operator-source", type=Path, help="stage operator guides from the exact source checkout")
    parser.add_argument("--guide-layout", choices=tuple(FLAT_GUIDES))
    args = parser.parse_args()
    context = {field: getattr(args, field) for field in ("source_revision", "ci_run_id", "ci_run_attempt")}
    if not re.fullmatch(r"[0-9a-f]{40}", args.source_revision):
        parser.error("Expected the exact source revision")
    if args.mode == "stage-guides":
        if args.operator_source is None or args.guide_layout is None:
            parser.error("Guide staging requires the exact source checkout and a guide layout")
    elif any(not re.fullmatch(r"[1-9][0-9]{0,19}", context[field] or "")
             for field in ("ci_run_id", "ci_run_attempt")):
        parser.error("Expected the exact Actions run and attempt")
    root = args.directory
    receipt = root / RECEIPT
    try:
        if root.is_symlink() or not root.is_dir():
            raise ValueError("Release kit must be a real directory")
        if args.mode == "stage-guides":
            stage_release_guides(args.operator_source, root, args.source_revision, args.guide_layout)
            return
        if args.mode == "verify":
            receipt_bytes = read_json_bytes(receipt)
            receipt_digest = hashlib.sha256(receipt_bytes).hexdigest()
            if args.expected_receipt_sha256 != receipt_digest:
                raise ValueError("Release kit receipt differs from the trusted SHA-256 pin")
        if args.mode == "stage" and args.operator_source is not None:
            stage_release_guides(args.operator_source, root, args.source_revision, "operator")
        files = inventory(root, {RECEIPT})
        release = check_parts(root, context)
        expected = {"schema_version": 1, "production_qualified": False, "ci_job": "windows",
                    **context, **release, "files_sha256": files}
        if args.mode == "stage":
            receipt_bytes = (json.dumps(expected, indent=2, sort_keys=True) + "\n").encode("utf-8")
            with receipt.open("xb") as out:
                out.write(receipt_bytes)
            receipt_digest = hashlib.sha256(receipt_bytes).hexdigest()
        elif json.loads(receipt_bytes.decode("utf-8-sig")) != expected:
            raise ValueError("Release kit inventory or provenance changed")
        print(f"release_kit_receipt_sha256={receipt_digest}")
        print(f"release_kit_verified=true files={len(files)} source={args.source_revision}")
    except (OSError, ValueError, KeyError, RuntimeError, zipfile.BadZipFile) as error:
        parser.exit(1, f"Release kit rejected: {error}\n")


if __name__ == "__main__":
    main()
