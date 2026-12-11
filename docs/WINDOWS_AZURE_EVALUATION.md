# Azure Windows x64 qualification

Use the existing operator-managed Windows 11 Pro 25H2 x64 evaluation guest
alongside VM1. The recorded guest has 2 vCPUs, 16 GiB RAM, a 127 GiB OS disk,
an interactive RDP session and an enrolled remote agent. The latest
independent access attempt timed out. The lab owner confirms access and the
run window through the private inventory before starting a batch.

Keep automatic shutdown, restricted source access and the existing
trial-credit budget. The owner deallocates the VM when the run is idle.
Record authorization and guest identity privately. The evidence bundle uses
role, session and boot evidence with private identifiers removed.

## Baseline and artifact

1. Record Windows edition/build and x64 architecture, boot time, free disk,
   current interactive account class, profile path and effective privilege.
   Inventory existing ClassMesh MSI registrations, SCM services, processes,
   tasks, test Registry scopes and files. Use a new run-owned checkout and
   scratch directory. Preserve existing resources and record a known-clean
   rollback baseline before attributing fresh-install evidence.
2. From the authorized native x64 toolchain session, record `rustc -vV`,
   `cargo --version`, the installed MSVC compiler/SDK and `where.exe cl`.
   Verify `x86_64-pc-windows-msvc` on the guest. Use the pinned checkout
   and locked dependencies. After the toolchain is ready, run
   `cargo test --locked -p classmesh-service --bin classmesh-service terminal_authorization_tests`
   and record the native test result. Record any configuration preparation
   separately from test results.
3. Within the approved maintenance window, validate remote-agent recovery
   after a normal restart while the guest is otherwise at baseline. Record
   old/new boot timestamps, guest identity, remote command success and
   interactive access. Treat a timed-out command or an online device listing
   as unresolved until the exact guest returns a fresh response. Defer
   privileged work until the owner confirms control after restart.
4. Extract the exact consolidated Preview artifact into a fresh directory.
   Pin the archive against GitHub Actions metadata and obtain the independent
   receipt SHA-256 from the authentic Windows job log. Use the source-matched
   verifier with the actual run attempt and record both role installer
   hashes plus the MVP and SBOM inventory.

```powershell
if ((Get-FileHash -LiteralPath $KitArchive -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ArchiveSha256) {
    throw 'Preview archive digest mismatch'
}
python -B scripts/windows_release_kit.py verify --directory $ExtractedKit --source-revision $SourceSha --ci-run-id $RunId --ci-run-attempt $Attempt --expected-receipt-sha256 $ReceiptSha256
if ($LASTEXITCODE -ne 0) { throw 'Exact kit verification failed' }
```

## Qualification sequence

| Run | Evidence and completion conditions |
|---|---|
| Teacher UI | Launch the verified Preview from an ordinary interactive x64 session. Exercise startup, resize, keyboard input, exit and relaunch. Record expected live-mode refusal without authorized enrollment, screen and exit status, and absence of run-owned UI processes after close. Follow the [Teacher procedure](../tools/classmesh-lab/WINDOWS_TEACHER_LIVE.md). |
| MSI lifecycle | In the disposable baseline use both exact role installers. Capture verbose MSI logs and before/after hashes, ProductCodes, shortcuts and registrations for fresh install, repair, upgrade, rejected downgrade, interruption, restart and uninstall. Compare the resulting files to a complete valid old or new installation. Preserve the documented registered-Service behavior and the fixture rollback baseline. Follow the [installer guide](WINDOWS_M5_INSTALLER.md). |
| Protected Service and Worker | Obtain approvals that explicitly bind the verified images, target and operator window. Start with the guarded SCM plan. Capture LocalSystem and Session 0 identity for Service plus the ordinary interactive Worker PID, Windows session and generation. Prove authenticated IPC, rejection for a wrong caller or stale incarnation, and an enrolled ordinary-user Teacher message with genuine `Accepted` and `Completed` from the same request. Revoke and clean up through the existing guarded paths. Follow the [runtime procedure](WINDOWS_RUNTIME_PLAN.md). |
| Media control recovery | On the authorized runtime capture the control heartbeat while a media start is pending, exact stream and Worker binding, Stop/cleanup, and the behavior after a late result or Worker replacement. Record Focused UDP and both Presentation transports separately. The physical lab supplies decoded/rendered output, GPU, latency and network acceptance. Follow the [M3 procedure](M3_INSTALLED_PRESENTATION_QUALIFICATION.md) and [M4 matrix](M4_RUNTIME_RECOVERY_QUALIFICATION.md). |
| Commercial DPAPI/Registry | Use approved synthetic inputs, the current default-off feature gate and a unique disposable scope. Record overlapping writers, one verified winner, checked flush and exact Registry readback, stale-writer denial, and authentic DPAPI recovery after restart. Exercise abandoned stage and wrong-context denial. Run using the approved Windows guest procedure and the exact candidate scripts; the VMPal host driver targets VM1. Preserve loss-of-evidence scopes until ownership and quiescence are verified. Follow the [native lab contract](COMMERCIAL_NATIVE_COHERENT_REGISTRY_LAB.md). |

## Cleanup and rollback

Export run-owned evidence and compare process, socket, SCM, MSI, task,
Registry and file inventories to the recorded baseline. Close the run's
processes and use the scoped uninstall and rollback procedures. Confirm
machine and ordinary-user state, including absence of disposable keys and
resources. Preserve uncertain artifacts for the owner and record what blocked
cleanup. Confirm the remote agent remains available before concluding the
guest checks. Keep the existing shutdown behavior and budget.

Azure VM evidence supports native x64 Windows evaluation. Physical GPU,
glass-to-glass latency, wired multicast/Wi-Fi, physical power loss and
classroom-scale gates remain with the corresponding physical lab. Protected
runtime and signed release outcomes require exact approvals for the tested
package and target. [Final release qualification](WINDOWS_FINAL_RELEASE_QUALIFICATION.md)
