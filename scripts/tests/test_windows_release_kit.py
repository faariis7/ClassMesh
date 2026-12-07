"""Regression fixtures for the same-job release kit receipt."""
import json
import hashlib
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import windows_release_kit as kit


class KitReceiptTests(unittest.TestCase):
    def test_receipt_pin_and_parser_share_one_bounded_read(self):
        context = {"source_revision": "a" * 40, "ci_run_id": "42", "ci_run_attempt": "1"}
        data = json.dumps({"schema_version": 1, "production_qualified": False, "ci_job": "windows",
                           **context, "files_sha256": {}}).encode()
        pin = hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory() as temp:
            receipt = Path(temp) / kit.RECEIPT
            receipt.write_bytes(data)
            arguments = ["kit", "verify", "--directory", temp, "--source-revision",
                         context["source_revision"], "--ci-run-id", "42", "--ci-run-attempt", "1",
                         "--expected-receipt-sha256", pin]
            open_path = Path.open
            receipt_reads = []

            def track_open(path, *args, **kwargs):
                if path == receipt:
                    receipt_reads.append(args)
                return open_path(path, *args, **kwargs)

            output = io.StringIO()
            with patch.object(sys, "argv", arguments), patch.object(kit, "check_parts", return_value={}), \
                    patch.object(Path, "open", track_open), redirect_stdout(output):
                kit.main()
            self.assertEqual(receipt_reads, [("rb",)])
            self.assertIn(f"release_kit_receipt_sha256={pin}", output.getvalue())

    def test_operator_guides_have_offline_or_immutable_source_links(self):
        source = Path(__file__).resolve().parents[2]
        revision = "a" * 40
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            kit.stage_release_guides(source, root, revision, "operator")
            index = (root / "docs/WINDOWS_OPERATOR_INDEX.md").read_text(encoding="utf-8")
            self.assertIn("](WINDOWS_M5_INSTALLER.md)", index)
            self.assertTrue((root / "tools/classmesh-lab/WINDOWS_TEACHER_LIVE.md").is_file())
            multicast = (root / "tools/classmesh-lab/docs/MULTICAST_DELIVERY_DIAGNOSTIC.md").read_text(encoding="utf-8")
            self.assertIn(
                f"https://github.com/faariis7/ClassMesh/blob/{revision}/tools/classmesh-lab/src/bin/classmesh-multicast-probe.rs",
                multicast)

    def test_flattened_guides_resolve_in_their_own_archives(self):
        source = Path(__file__).resolve().parents[2]
        revision = "a" * 40
        with tempfile.TemporaryDirectory() as temp:
            qualification = Path(temp) / "qualification"
            mvp = Path(temp) / "mvp"
            kit.stage_release_guides(source, qualification, revision, "qualification")
            kit.stage_release_guides(source, mvp, revision, "mvp")
            live = (qualification / "WINDOWS_TEACHER_LIVE.md").read_text(encoding="utf-8")
            self.assertIn("](0009-teacher-roster-trust.md)", live)
            self.assertIn(f"/blob/{revision}/docs/WINDOWS_RUNTIME_PLAN.md#protected-", live)
            quickstart = (mvp / "WINDOWS_MVP_QUICKSTART.md").read_text(encoding="utf-8")
            self.assertIn(f"/blob/{revision}/tools/classmesh-lab/WINDOWS_TEACHER_LIVE.md", quickstart)

    def test_inventory_rejects_changed_or_unindexed_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            binary = root / "teacher.msi"
            binary.write_bytes(b"preview")
            expected = kit.inventory(root)
            self.assertEqual(len(expected), 1)
            binary.write_bytes(b"changed")
            self.assertNotEqual(kit.inventory(root), expected)
            binary.write_bytes(b"preview")
            (root / "extra.exe").write_bytes(b"unexpected")
            self.assertNotEqual(kit.inventory(root), expected)

    def test_build_context_is_exact(self):
        expected = {"source_revision": "a" * 40, "ci_run_id": "79", "ci_run_attempt": "2"}
        kit.require_context(expected, expected, "fixture")
        for field in expected:
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, field):
                kit.require_context(dict(expected, **{field: "1"}), expected, "fixture")

    def test_checksum_paths_are_fixed_basename_tokens(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "teacher.msi").write_bytes(b"preview")
            h = kit.sha_file(root / "teacher.msi")
            (root / "SHA256SUMS").write_text(f"{h}  teacher.msi\n")
            kit.require_sums(root, {"teacher.msi"})
            for name in ("../teacher.msi", "Teacher.msi", "more.msi"):
                (root / "SHA256SUMS").write_text(f"{h}  {name}\n")
                with self.subTest(name=name), self.assertRaises(ValueError):
                    kit.require_sums(root, {"teacher.msi"})

    def test_sbom_matches_project_target_and_contains_root_graph(self):
        def document(project, target):
            return {
                "bomFormat": "CycloneDX", "specVersion": "1.6",
                "metadata": {
                    "component": {"name": project, "bom-ref": "root"},
                    "properties": [{"name": "cdx:rustc:sbom:target:triple", "value": target}],
                },
                "components": [{"name": "dep", "bom-ref": "dep"}],
                "dependencies": [{"ref": "root", "dependsOn": ["dep"]}, {"ref": "dep"}],
            }

        windows = "x86_64-pc-windows-msvc"
        linux = "x86_64-unknown-linux-gnu"
        valid = document("classmesh-teacher", windows)
        kit.require_sbom_profile(valid, "classmesh-teacher")
        kit.require_sbom_profile(document("classmesh-fuzz", linux), "classmesh-fuzz")
        missing_root = document("classmesh-teacher", windows)
        missing_root["dependencies"] = [{"ref": "dep"}]
        duplicate_target = document("classmesh-teacher", windows)
        duplicate_target["metadata"]["properties"] += duplicate_target["metadata"]["properties"]
        no_components = document("classmesh-teacher", windows)
        no_components["components"] = []
        for invalid in (
            document("classmesh-worker", windows),
            document("classmesh-teacher", linux),
            {"bomFormat": "CycloneDX", "specVersion": "1.6"},
            missing_root, duplicate_target, no_components,
        ):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "SBOM"):
                kit.require_sbom_profile(invalid, "classmesh-teacher")

    def test_sbom_graph_rejects_unresolved_or_duplicate_references(self):
        valid = {
            "bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {
                "component": {"name": "classmesh-service", "bom-ref": "root"},
                "properties": [{"name": "cdx:rustc:sbom:target:triple",
                                "value": "x86_64-pc-windows-msvc"}],
            },
            "components": [{"name": "dep", "bom-ref": "dep"}],
            "dependencies": [{"ref": "root", "dependsOn": ["dep"]},
                             {"ref": "dep", "dependsOn": []}],
        }
        kit.require_sbom_profile(valid, "classmesh-service")
        mutations = {
            "dangling edge": lambda d: d["dependencies"][0]["dependsOn"].append("absent"),
            "duplicate component": lambda d: d["components"].append(d["components"][0]),
            "root reused as component": lambda d: d["components"].append({"bom-ref": "root"}),
            "unknown node": lambda d: d["dependencies"].append({"ref": "absent"}),
            "duplicate node": lambda d: d["dependencies"].append(d["dependencies"][1]),
            "missing node": lambda d: d["dependencies"].pop(),
            "invalid edge type": lambda d: d["dependencies"][0]["dependsOn"].append({}),
            "invalid node type": lambda d: d["dependencies"].append(None),
            "duplicate edge": lambda d: d["dependencies"][0]["dependsOn"].append("dep"),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label):
                broken = json.loads(json.dumps(valid))
                mutate(broken)
                with self.assertRaisesRegex(ValueError, "SBOM"):
                    kit.require_sbom_profile(broken, "classmesh-service")

    def test_sbom_graph_rejects_components_unreachable_from_project(self):
        doc = {
            "bomFormat": "CycloneDX", "specVersion": "1.6",
            "metadata": {
                "component": {"name": "classmesh-service", "bom-ref": "root"},
                "properties": [{"name": "cdx:rustc:sbom:target:triple",
                                "value": "x86_64-pc-windows-msvc"}],
            },
            "components": [{"bom-ref": "direct"}, {"bom-ref": "transitive"}],
            "dependencies": [
                {"ref": "root", "dependsOn": ["direct"]},
                {"ref": "direct", "dependsOn": ["transitive"]},
                {"ref": "transitive"},
            ],
        }
        kit.require_sbom_profile(doc, "classmesh-service")
        doc["dependencies"][1]["dependsOn"] = []
        with self.assertRaisesRegex(ValueError, "unreachable SBOM dependency"):
            kit.require_sbom_profile(doc, "classmesh-service")

    def test_only_the_expected_payload_provenance_matches(self):
        roles = {
            "TeacherExe": {"path": "classmesh-teacher-ui.exe", "sha256": "a"},
            "WorkerExe": {"path": "classmesh-worker.exe", "sha256": "b"},
            "ServiceExe": {"path": "classmesh-service.exe", "sha256": "c"},
            "ProvisionerExe": {"path": "classmesh-trusted-provision.exe", "sha256": "d"},
        }
        mvp = {"classmesh-teacher-ui.exe": "a", "classmesh-worker.exe": "b",
               "classmesh-service.exe": "unprotected"}
        lab = {"protected-lab/classmesh-service.exe": "c",
               "protected-lab/classmesh-trusted-provision.exe": "d"}
        kit.require_payload_bindings(roles, mvp, lab)
        # Copy over the ordinary ZIP Service digest in place of the protected build.
        substitute = json.loads(json.dumps(roles))
        substitute["ServiceExe"]["sha256"] = "unprotected"
        with self.assertRaisesRegex(ValueError, "protected"):
            kit.require_payload_bindings(substitute, mvp, lab)


if __name__ == "__main__":
    unittest.main()
