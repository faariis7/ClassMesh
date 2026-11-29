# ClassMesh Windows release candidate qualification

This branch integrates M2 [#776](https://github.com/faariis7/ClassMesh/pull/776), M3 [#778](https://github.com/faariis7/ClassMesh/pull/778), M4 [#779](https://github.com/faariis7/ClassMesh/pull/779) and M5 [#780](https://github.com/faariis7/ClassMesh/pull/780) as existing ancestors. Main at `19a472e5714c0945ab6585093584ba3848e53e09` is already an ancestor. The committed Start fix in #777, security fixes in #772 and physical diagnostics in #775 are included. The Windows/RustSec work from #774 was reconciled by the existing integration cherry-picks.

## Take delivery from one Actions run

Use the completed exact-head CI on the release integration PR. Download `classmesh-windows-preview-release-kit` from that run. Get `release_kit_receipt_sha256` from the same Windows Build step through the authenticated GitHub session. Keep the source SHA, run ID, run attempt and receipt pin with the package.

```powershell
python -B scripts/windows_release_kit.py verify --directory C:\ClassMesh\PreviewKit --source-revision $SourceSha --ci-run-id $RunId --ci-run-attempt $Attempt --expected-receipt-sha256 $ReviewedReceiptPin
```

The kit includes the Teacher and Student MSI pair, unified MVP ZIP, matching protected Service and trusted provisioner, and the qualification/enrollment tools. The Worker used by the Student MSI is the same build as the Worker in the unified ZIP. The protected Service in the Student MSI originates from `qualification\protected-lab\classmesh-service.exe`. The Service in the unified ZIP is the ordinary package build. Use the protected Service path for the guarded procedure. The verifier binds the MSI receipts to the actual inner ZIP index, hashes the complete ZIP contents and qualification tool inventory, and checks source, run, and attempt. It verifies provenance against the independently obtained receipt pin. Release trust is managed through the separate signed CMS and Authenticode policy.

The kit contains Cargo and fuzz lockfiles and CycloneDX 1.6 dependency graphs from pinned cargo-cyclonedx. The Windows SBOMs describe the selected Rust crates on the MSVC target, including the opt-in protected Service build. The fuzz SBOM describes the Linux fuzz tool graph. Operating system, VC++ runtime already on the machine, timestamp service and installer authoring tool are documented separately. Use the kit notes for architecture, VC++ runtime, ProductCodes and package hashes. The Preview installers and binaries produced by hosted CI are unsigned.

## Preview to Stable signing and promotion

1. Have the release owner select the immutable source commit, stable MSI version and increasing Stable release sequence. Approve the signing environment, approved publisher and timestamp pins, independent CMS pin, rollout ring and rollback policy. Maintain separate sequence floors for Preview and Stable.
2. Build matching Windows x64 images from the qualified source in that environment. Preserve the CI source and dependency inventories. Compare executable content to the reviewed candidate with the existing independent artifact process. Sign each service, worker, Teacher, provisioner and applicable enrollment image before constructing the Stable MSI pair. Use the Stable installer identities in the existing WiX role configuration. Never relabel Preview binaries as Stable installation packages.
3. Sign the finished MSI pair and verify each image and MSI with the general Authenticode policy. Use the approved provider and select the exact certificate. Treat a missing timestamp, nonzero verification result, wrong signer, or failed exact-byte review as a release failure.

```powershell
signtool sign /sha1 $ApprovedPublisherThumbprint /fd SHA256 /tr $ApprovedTimestampUrl /td SHA256 $Package
signtool verify /pa /all /tw /v $Package
```

4. Recreate the signed-stage MSI and binary hash inventory after signing. Independently approve its `SHA256SUMS` pin before producing the detached CMS pair. Verify it with the independently distributed CMS signer, Authenticode signer pin and Stable floor. Publish exact immutable verified assets under the approved origin only after disposable signed installation and protected acceptance. [Microsoft SignTool documentation](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool)
5. Deploy using the [administrator guide](WINDOWS_M5_INSTALLER.md) and capture logs, installed hashes, exact ProductCodes, ordinary-user denial and startup, Worker health and teardown. After accepting the new package, commit the sequence floor in the protected deployment system. To roll back an accepted release, qualify the previously approved code under a newer MSI version and sequence. Keep protected machine epochs intact.

## Remaining acceptance evidence

| Gate | Evidence carried by this candidate | Who provides the remaining evidence |
| --- | --- | --- |
| M2 protected control | Installed startup, negotiated control and protected Worker are implemented and covered by native tests. Earlier VM1 exact-asset/configuration evidence is recorded under #688. | Security and enrollment owners must authorize the exact reviewed signed images, authorities and scope. The lab owner renews the disposable window. An ordinary Teacher and real Student operator must record Worker authentication, negotiated Message, visible acknowledgment, exact `Completed`, denials and clean retirement. |
| M3 presentation | Unicast and Multicast use the authenticated lifecycle and synchronous decoder. | Media and network owners run both modes on physical Windows x64 endpoints, verify changing visible output and capture render, network, restart and key evidence. Follow [M3](M3_INSTALLED_PRESENTATION_QUALIFICATION.md). |
| M4 recovery | Sender timeout retains its join handle in the terminal runtime result until window shutdown. It prevents replacement and closes the former QUIC route before returning. | On the isolated two-host lab, measure lock, resume, Worker loss, repeated reconnect, interrupted Start/Stop, expired authorization and post-exit thread, socket and process evidence. Follow [M4](M4_RUNTIME_RECOVERY_QUALIFICATION.md). |
| M5 packaging | Hosted automation exercises both roles through fresh install, repair, upgrade, injected failure, downgrade denial and uninstall. Teacher diagnostics use the installed binary on hosted Windows. | Windows lab owner provides a clean disposable x64 snapshot and ordinary interactive account. Test authenticated signatures, installer interruption or reboot, cleanup and registered-Service denial without touching VM1. Signing and timestamping require the release/security owners. |

For an interrupted Windows Installer run, retain the snapshot and capture the verbose MSI log to storage outside the guest. Reproduce interruption during a major upgrade on the disposable machine only and reboot. Check that MSI registration and all executable hashes match either the full approved previous installation or the full approved upgrade, with no mixed files. Verify shortcuts, ownership, policy epoch and pre-existing resources. Preserve the original snapshot until all evidence is saved.

The Teacher desktop requires a graphics driver that provides OpenGL 2.0 or later. Hosted installer diagnostics capture the application exit and preserve its log if the desktop renderer is unavailable. For visual qualification on an interactive disposable desktop with the required driver, use the [Teacher offline smoke procedure](PHASE11_TEACHER_UI_SMOKE.md) and record the ordinary account, session, package hash, responsive window and graceful close. After current signed and protected approvals follow the [Live Mode runbook](../tools/classmesh-lab/WINDOWS_TEACHER_LIVE.md). Keep [#688](https://github.com/faariis7/ClassMesh/issues/688) open until the measured acceptance gates are satisfied.
