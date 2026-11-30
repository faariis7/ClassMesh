"""Check offline installer authoring boundaries before building native MSIs."""
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

NS = {"w": "http://wixtoolset.org/schemas/v4/wxs"}
AUTHORING = Path(__file__).resolve().parents[2] / "packaging" / "windows" / "ClassMesh.wxs"


class InstallerAuthoring(unittest.TestCase):
    def setUp(self):
        self.package = ET.parse(AUTHORING).getroot().find("w:Package", NS)

    def test_teacher_smoke_waits_for_the_actual_window(self):
        native = (AUTHORING.parents[2] / "scripts" / "tests" / "windows-release-installer-native.ps1").read_text()
        self.assertNotIn(".WaitForInputIdle(", native)
        self.assertIn("$process.MainWindowHandle", native)
        self.assertIn("$process.Responding", native)
        self.assertIn("-RedirectStandardError", native)
        self.assertNotIn("& $Executable @flags", native)
        self.assertIn("installed_teacher_offline_gui=blocked", native)
        self.assertIn("egui_glow requires opengl 2.0+", native)
        self.assertIn('throw "Installed Teacher offline exited during startup:', native)

    def test_wix_receives_the_constructed_argument_array(self):
        build = (AUTHORING.parents[2] / "scripts" / "windows-release-installer-build.ps1").read_text()
        self.assertIn("& $Wix @buildArgs", build)

    def test_stable_build_checks_exact_payload_signatures_before_wix(self):
        build = (AUTHORING.parents[2] / "scripts" / "windows-release-installer.ps1").read_text()
        self.assertLess(build.index("Assert-StableAuthenticodeFile $path"),
                        build.index("New-WindowsRoleMsis $Wix"))
        self.assertIn("Assert-StableAuthenticodePins $PackageSignerSha256 $TimestampSignerSha256", build)

    def test_native_transaction_can_restore_previous_product(self):
        upgrade = self.package.find("w:MajorUpgrade", NS)
        self.assertEqual(self.package.get("Scope"), "perMachine")
        self.assertEqual(upgrade.get("Schedule"), "afterInstallInitialize")
        self.assertEqual(upgrade.get("AllowSameVersionUpgrades"), "no")
        self.assertIsNone(upgrade.get("AllowDowngrades"))
        self.assertIsNotNone(upgrade.get("DowngradeErrorMessage"))

    def test_exact_files_replace_only_during_major_upgrade(self):
        reinstall = self.package.find("w:SetProperty[@Id='REINSTALLMODE']", NS)
        self.assertIsNotNone(reinstall)
        self.assertEqual(reinstall.get("Before"), "CostInitialize")
        self.assertEqual(reinstall.get("Condition"), "WIX_UPGRADE_DETECTED AND NOT Installed")
        self.assertIn("a", reinstall.get("Value"))
        self.assertIsNone(self.package.find("w:Property[@Id='REINSTALLMODE']", NS))

    def test_installer_has_no_runtime_activation_or_recursive_cleanup(self):
        for instruction in ("ServiceInstall", "ServiceControl", "CustomAction",
                            "RemoveRegistryKey", "RemoveFile", "Permission", "PermissionEx"):
            self.assertFalse(self.package.findall(f".//w:{instruction}", NS), instruction)
        student_guard = self.package.find(".//w:RegistrySearch[@Id='FindClassMeshService']", NS)
        self.assertEqual(student_guard.get("Key"),
                         r"SYSTEM\CurrentControlSet\Services\ClassMeshService")
        self.assertEqual(student_guard.get("Name"), "ImagePath")

    def test_cleanup_only_targets_the_empty_role_directory(self):
        remove = self.package.findall(".//w:RemoveFolder", NS)
        self.assertEqual(len(remove), 2)
        self.assertTrue(all(rule.get("Directory") == "RoleFolder" and rule.get("On") == "uninstall"
                            for rule in remove))

    def test_files_and_shortcuts_are_explicitly_owned(self):
        files = {file.get("Name") for file in self.package.findall(".//w:File", NS)}
        self.assertEqual(files, {"classmesh-teacher-ui.exe", "classmesh-service.exe",
                                 "classmesh-worker.exe", "classmesh-trusted-provision.exe"})
        shortcuts = self.package.findall(".//w:Shortcut", NS)
        self.assertEqual({shortcut.get("Directory") for shortcut in shortcuts},
                         {"DesktopFolder", "ProgramMenuFolder"})
        self.assertTrue(all(shortcut.get("Advertise") == "yes" for shortcut in shortcuts))


if __name__ == "__main__":
    unittest.main()
