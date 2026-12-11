# ClassMesh Windows installer and release operator guide

## Package selection

ClassMesh has two per-machine, x64 MSI packages. Choose Teacher for the classroom console and Student for the Service, Worker and trusted provisioner. The Teacher MSI adds all-users Desktop and Start Menu entries. Both appear in Windows Installed Apps. Windows Installer requests elevation to stage files in Program Files. Run the Teacher GUI from the designated ordinary Windows account.

| Channel | Installed Apps label | Program Files path | Distribution |
| --- | --- | --- | --- |
| Preview | ClassMesh Teacher (Preview) / ClassMesh Student (Preview) | `ClassMesh Preview\Teacher` or `ClassMesh Preview\Student` | Explicit development ring. Hosted artifacts are unsigned. A separately reviewed lab signer may qualify exact hashes. |
| Stable | ClassMesh Teacher (Stable) / ClassMesh Student (Stable) | `ClassMesh\Teacher` or `ClassMesh\Student` | Reserved for independently approved assets, Authenticode signing and release manifest trust. |

Preview and stable have distinct Windows Installer identities and paths. Retire Preview through the approved procedure before promoting a host. The Student MSI checks for a registered `ClassMeshService` before any package change. It stages binaries and leaves SCM, service activation, firewalls, enrollment, Windows CNG keys, certificate stores, protected Registry, policy epochs and existing configuration under their existing owners. It does not launch the Service or Worker. For protected development evaluation use the exact asset signing and independent approval workflow in [Teacher Live Mode](../tools/classmesh-lab/WINDOWS_TEACHER_LIVE.md). An MSI certificate does not stand in for the approved Service/Worker image signatures, enrollment authority or provisioner approvals.

Native x64 is the MSI support target. The package checks Windows architecture and the matching x64 v14 runtime DLL versions in System32. Distribute the current [Microsoft-signed x64 Redistributable](https://aka.ms/vc14/vc_redist.x64.exe) as a managed prerequisite. The existing [Windows MVP preflight](WINDOWS_MVP_QUICKSTART.md) also checks both Registry views for conflicting runtime metadata. Record the exact VC minimum from `release-installers.json`.

## Classroom setup after installing Preview

Run `qualification/windows-classroom-setup.ps1` from the verified release kit.
Choose `-Role Teacher` or `-Role Student` and the installed channel. In the
designated enrollment context, run `-Step Request -Request <new-file.pb>` and send
the request to your enrollment authority. Once the authority returns the signed
response, run `-Step Prepare` with the original `-Request`, `-ApprovedResult`,
independently approved `-TrustRoot`.

For Teacher, Prepare exports the verified machine identity. Build the approved
roster policy with that export, then run `-Step PlanTeacherPolicy` with
`-TeacherPolicy` and the reviewed `-Epoch`. For Student, supply `-Epoch`,
`-ApprovedStudentRuntime` and the approved Teacher's enrollment request,
result and trust roots via `-ApprovedTeacherRequest`, `-ApprovedTeacherResult`
and `-ApprovedTeacherTrustRoot`. Use `-AllowTeacherMessage` when that exact
permission is approved. Prepare checks the exact inputs via the existing tools
and prints the paths for protected publication.

Publish using the [Teacher Live Mode](../tools/classmesh-lab/WINDOWS_TEACHER_LIVE.md)
and [protected Student procedure](MVP_SERVICE_PROTECTED_PREFLIGHT.md). Run
`-Step Check` on each role after publication and SCM setup. Run Teacher Check
as the designated ordinary Teacher account and keep the Student Windows session
signed in for Worker initialization. For a disposable approved Windows lab,
`-Role Student -Step QualifyService` invokes the guarded SCM registration and
cleanup with the exact Service, Worker and provisioner SHA-256 pins, approved
signer and independent approvals. It accepts the existing bounded
`-QualificationWindowSeconds` for the Teacher check.

## Administration

For a signed release staged by Discover, use the helper from the kit’s `update` directory.
Run `windows-release-manifest.ps1 -Mode Install -InstallRole Teacher` or `Student`
with the same release directory, channel, protected minimum sequence and
independent signing pins. Add `-WhatIf` to verify the package before starting
Windows Installer. Keep the package and generated Windows Installer log in an
administrator-controlled directory. Student installation follows the existing
SCM retirement requirement. After exit 3010, reboot and run
`Verify -InstalledRole` before starting the product.

Use a trusted administrative console or an organization-managed deployment running in the approved machine context. Store packages and logs in admin-writable storage with ordinary users limited to read access. Validate the manifest from a trusted checkout before using any managed package. The examples below use the Teacher package. Substitute `ClassMeshStudent-x64.msi` for student staging.

```powershell
msiexec.exe /i C:\ClassMeshStaging\ClassMeshTeacher-x64.msi /qn /norestart /L*v C:\ClassMeshLogs\teacher-install.log
msiexec.exe /famus '{TEACHER-PRODUCT-CODE}' /qn /norestart /L*v C:\ClassMeshLogs\teacher-repair.log
msiexec.exe /x '{TEACHER-PRODUCT-CODE}' /qn /norestart /L*v C:\ClassMeshLogs\teacher-remove.log
```

1. Create the log directory before invoking Windows Installer. For attended setup use the usual Windows Installer progress UI by opening the MSI or omitting `/qn`. For enterprise deployment, use each role's separate MSI and its detected ProductCode/version from `release-installers.json`. Record each exit code. Treat 3010 as success pending reboot, 1618 as another installation in progress, and 1603 as a failure requiring log inspection. Search the latter for `Return value 3` and the preceding operation.
2. Before upgrade, close the Teacher and stop any presentations. For Student changes, retire the Service and Worker and check the original SCM registration was removed through its owner-approved procedure. An unowned existing role directory requires administrator inspection or migration to a supported directory. Preserve its contents and configuration.
3. Install the newer approved package with the same role and channel. A three-field MSI version cannot downgrade or replace a parallel same version in that product family. An accepted upgrade installs the exact role files even if their embedded PE version numbers match the previous build. Use repair with the recorded ProductCode and retain the verified original source MSI if Windows Installer needs the source.
4. On transaction failure collect the log and verify the prior ProductCode and SHA-256 inventory before restarting. Version rollback after a successful upgrade uses a newly reviewed, higher-sequence and higher-version package of the approved previous code. Preserve the enrollment epoch and evidence throughout.
5. After installing, verify the exact binaries with `Verify -InstalledRole Teacher` or `Student` and check the previous/downgraded ProductCode is absent. Launch Teacher as an ordinary user only after designated provisioning. Use `classmesh-teacher-ui.exe --check-live` for the protected configuration preflight.
6. Uninstall the exact ProductCode and verify the installed binaries, shortcuts and Installed Apps entry are gone. The installer removes empty role directories and preserves additional files and the shared parent. Inspect any remaining role directory before cleaning it up. The MSI does not reverse enrollment or service state owned by other procedures.

## Release build, signing and update discovery

The Windows CI job builds Preview MSI pair from matching same-run x64 PE assets. It revalidates the unified bundle index and verifies the separately recorded feature-enabled Service and provisioner hashes. The installer inventory records source SHA, run and attempt, role file hashes, MSI ProductCodes, versions, toolchain data, the existing Rust lockfiles and generated release notes. `SHA256SUMS` is provenance evidence for the unsigned CI package. Each hosted Preview build uses version `0.0.<CI run number>`. A release version and sequence are immutable per channel and must increase across promotions. Rebuilding the same version is for provenance verification only. Publish the exact qualified MSI bytes. Windows Installer embeds build-specific package metadata so byte-identical MSI reconstruction is not claimed.

Use access-restricted signing, review and publishing directories. Sign the runtime images before MSI construction for a deployable release, then Authenticode-sign the finished MSI files and independently verify the final executable and package hashes. Do not substitute the unsigned hosted build for individually signed Teacher, Service, Worker or provisioner assets. A build from independently reviewed signing custody and Authenticode qualification of that pipeline remain release gates.

```powershell
# Offline publisher, after final SHA256SUMS review
$cert = Get-Item Cert:\CurrentUser\My\APPROVED_RELEASE_SIGNER_THUMBPRINT
./scripts/windows-release-manifest.ps1 -Mode Sign -Directory C:\ClassMeshStaging -Channel preview -ExpectedChecksumsSha256 $reviewedChecksumsPin -SigningCertificate $cert

# Admin on the receiving system, with pre-provisioned trusted values
./scripts/windows-release-manifest.ps1 -Mode Verify -Directory C:\ClassMeshStaging -Channel preview -MinimumSequence $managedSequence -TrustedSignerSha256 $managedCmsPin -InstalledRole Teacher
./scripts/windows-release-manifest.ps1 -Mode Discover -Directory C:\ClassMeshStaging\Verified -Channel preview -MinimumSequence $managedSequence -TrustedSignerSha256 $managedCmsPin -BaseUri $managedHttpsBaseDirectory
```

The pair `installer-release.json` and `installer-release.p7s` uses the existing detached CMS profile, with exactly one signer and a separately supplied SHA-256 certificate DER pin. The signed JSON binds channel, MSI version, monotonic sequence, source SHA and a fixed file inventory with exact size and SHA-256. Preview CMS signing can authenticate an unsigned development package, which still requires its own lab approval for protected activation.

For Stable `Sign`, `Verify` and `Discover`, supply `-PackageSignerSha256` and `-TimestampSignerSha256` from the independently approved deployment policy. Both values are SHA-256 hashes of the exact leaf certificates in DER format. Windows must report an embedded Authenticode signature as `Valid`, return the approved publisher and identify the associated timestamp certificate. The timestamp certificate must have a single critical EKU with only the time-stamping purpose (`1.3.6.1.5.5.7.3.8`). Approve both pins separately from the detached CMS signer. The publisher procedure uses SignTool with RFC 3161 and SHA-256 and records its output. See the [Stable promotion procedure](WINDOWS_FINAL_RELEASE_QUALIFICATION.md#preview-to-stable-signing-and-promotion).

For discovery, publish fixed payload filenames under `<base>/<channel>/releases/<sequence>/`. Publish the channel's detached pair at `<base>/<channel>/` after the immutable payloads. Discovery uses the administrator's HTTPS origin, refuses redirects, bounds byte counts and waits, verifies the CMS pair before fetching any payload, then verifies all payloads before exposing the output directory. A partial or mixed publication fails verification. Keep the independent signer pins, expected channel and minimum sequence in a protected school deployment system. Commit the new sequence only after successful acceptance, preserve it on repair/uninstall, and use a separate preview and stable floor. The tool requires that externally protected floor and does not write it or execute an MSI. Publisher policy must prohibit signing two different releases at the same channel/sequence. Rotate CMS and Authenticode pins through the organization's protected deployment process before changing signing identities.

## Disposable qualification procedure

For the integrated release kit, independent receipt verification and the Stable promotion steps, use the [final Windows release qualification guide](WINDOWS_FINAL_RELEASE_QUALIFICATION.md).

Use a clean, separate Windows x64 snapshot or throwaway machine and retain logs, screenshot and hashes elsewhere. Verify snapshots, available disk space, administrator and ordinary account, no colliding paths or SCM services, package SHA-256, and exact source before beginning. Keep the active M2 VM outside this procedure.

| Scenario | Procedure and required evidence |
| --- | --- |
| Fresh, silent and attended | Install each role separately. Record MSI-exit code, Installer log, Installed Apps, Teacher shortcut destinations, runtime versions, files/hashes and Program Files ACL. Confirm standard user cannot replace an image and Teacher launches as the designated ordinary user. |
| Prerequisite or architecture mismatch | On disposable clean images, test missing/older VC++ and an incompatible architecture. Confirm the installer fails before staging; save log and final inventory. Never remove a required runtime from an active machine. |
| Repair | Remove the installer-owned Teacher executable on the disposable image, then repair by ProductCode. Verify restored hash and both shortcuts. |
| Upgrade and failure rollback | Install a higher related MSI. Check the old ProductCode disappears and enrollment/protected state is preserved. For prompted cancel or VM interruption, exercise the fixture only on the disposable image. After restart, record Windows Installer rollback or compare the recovered image to the pre-run snapshot. Test both successful upgrade and interrupted/aborted upgrade. |
| Downgrade and tamper | Try the older MSI and record its failure without state change. Change one test copy of the MSI, manifest, signature or pin and confirm verification fails. Test cross-channel and stale-sequence rejection. |
| Protected Student | Obtain exact-image and enrollment approvals first. Follow the guarded Service startup/retirement procedure. Verify exact Service/Worker and protected IPC separately and collect the #688 activation acceptance evidence. |
| Uninstallation | Remove by exact ProductCode with Service retired. Confirm binaries, shortcuts and ARP entry are gone, protected policy and epoch are preserved, and no run-owned Service or Worker remains. |

The hosted native fixture uses exact Preview MSIs to measure repair, upgrade, injected failure and rollback, downgrade, installed hashes, ARP, shortcuts and cleanup. The stopped, disabled SCM fixture executes no payload. It checks the exact Student refusal for fresh install, repair, upgrade and uninstall. The native log artifact includes both snapshots for each operation and CI records fixture removal. The forced-failure copy is private to the fixture. Windows interruption/restart, approved signed installation, protected activation and physical classroom acceptance each require their own evidence.

## Technology and commercial prerequisites

- WiX authors native transactional MSI and supports enterprise MSI tools, upgrades and repair. Removal after `InstallInitialize` runs in the transaction and can roll back a previous version. The candidate pins WiX CLI 5.0.2. Reassess the maintained toolchain and WiX v6+ Open Source Maintenance Fee terms before a commercial build. [WiX release history](https://github.com/wixtoolset/wix/releases) · [WiX major upgrades](https://docs.firegiant.com/wix/schema/wxs/majorupgrade/) · [WiX OSMF terms](https://docs.firegiant.com/wix/osmf/)
- MSIX has advantages for managed application distribution. Its restrictions for Windows services and package identity would require separate validation of the protected installer and runtime paths. A custom executable installer would need equivalent ARP, repair, rollback and enterprise deployment behavior. [Microsoft MSIX deployment requirements](https://learn.microsoft.com/en-us/windows/msix/desktop/managing-your-msix-deployment-targetdevices) · [Windows Installer UAC](https://learn.microsoft.com/en-us/windows/win32/msi/using-windows-installer-with-uac)
- Commercial signing choices include a traditional organization-validated or EV code-signing certificate with protected key custody, and Microsoft Artifact Signing where region and identity eligibility permit. Microsoft lists Basic at USD 9.99/month and Premium at USD 99.99/month, with different included signing volumes. CA, token and HSM fees depend on the vendor and contract. Choose signing custody, timestamp and rotation policy with the owner before purchasing or provisioning anything. [Microsoft code signing options](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/code-signing-options) · [Artifact Signing plans](https://learn.microsoft.com/en-us/azure/artifact-signing/how-to-change-sku)
