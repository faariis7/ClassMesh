# ClassMesh advanced qualification

## Local transport and classroom scales

Run `cargo test --locked -p classmesh-control enrolled_loopback_reconnects_at_classroom_scales -- --nocapture`. Each scale opens real certificate-authenticated QUIC connections on loopback, sends eight framed requests per connection, waits for correlated acknowledgments, and closes both endpoints' connections. In every cycle one peer waits 25 ms before its first response. The test joins all channel owners and checks that active connections return to zero after four cycles at each scale. Test endpoints share disposable certificate material.

On the macOS arm64 engineering host, 268 connections completed and carried 2,144 correlated responses. Setup p95 ranged from 8.3 ms at two endpoints to 67.6 ms at 30. Control p95 was 27.8 ms at two endpoints and 1.2 ms at 30. At the smaller scale the deliberately delayed peer is visible in the aggregate p95. Maximum control time was 28.9 ms. At 30 endpoints the test observed 30 open connections and zero after teardown.

For a sustained run, use the same test with
`CLASSMESH_CLASSROOM_SOAK_SECONDS=60`. It runs six 30-connection sessions each
on clean and impaired IPv4 loopback, with one burst per second per connection.
Each burst pipelines a heartbeat and a presentation Start/Stop pair over the
same authenticated QUIC channel. Verify `classroom_latency` for setup, control
and presentation P50/P95/P99/max. A seeded two-way UDP relay adds 8 ms base
delay, 0–12 ms jitter, 3% loss and 15% extra 25 ms delay for reordering. The
seed fixes decisions for a given arrival order. OS scheduling can change that
order. The relay checks measured overtaking, queue bounds and drain. Both
fixture ends close at each cycle and active connections must return to zero.
At each profile boundary the test rebinds every fixture UDP port. The supported
duration range is 30–300 rounds per cycle.

For host resource evidence, run the test binary from Cargo's reported path and
sample that process every five seconds. Record resident memory, thread and UDP
descriptor counts together with monotonic sample time. Retain the test binary
SHA-256, host OS/architecture and raw test output. Inspect the
`classroom_outlier` records for requests over one second, then compare clean
and impaired latency. Identify any concurrent host workload when interpreting
the tails. Start/Stop responses are produced by the transport fixture. Actual
Teacher, Worker, media rendering and Windows HANDLE acceptance still use
their authorized qualification environments.

To exercise the media packet queue, generate an AUD-delimited 180-frame 1280×720 H.264 test pattern at 60 fps. Run `classmesh-recorded-media-udp` into the existing `classmesh-network-impairment-proxy` with both addresses on IPv4 loopback. Bind a UDP collector before the run and count forwarded packets separately. Use seed 31 and five seconds. The baseline used queue capacity 256. The pressure profile used queue capacity 4 with `--loss-bp 700 --reorder-bp 2500 --jitter-ms 24 --reorder-delay-ms 25`.

| Profile | Input datagrams | Collector received | Impairment drops | Queue drops | Peak / final queue |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | 4,223 | 4,223 | 0 | 0 | 47 / 0 |
| Pressure | 4,223 | 417 | 308 | 3,498 | 4 / 0 |

Peak proxy RSS was 2,211,840 bytes and 2,195,456 bytes respectively. Packet counts and transport acknowledgments describe loopback transport. Record physical H.264 playback, actual Teacher commands, Worker termination, Windows HANDLE counts and long-running resource recovery under their respective lab procedures.

## Preview installer and preflight

Hosted MSI fixtures create an unreachable Visual C++ minimum using WiX file search and leave the runner's installed DLLs in place. Corrupt repair media exercises the native database failure path, checks installed executable hashes and ARP records, then repairs using the original package. The registered-Service cases and major-upgrade rollback remain covered by the native lifecycle.

The Stable-channel test packages contain disposable inert PE files. Their install and removal check that Preview's registration and binaries stay intact under separate channel identities. Stable signed deployment still requires the approved publisher, timestamp and CMS flow.

### Locked file, low disk space and interrupted upgrade

Use a separate disposable Windows x64 guest, its recoverable snapshot, and an
external evidence destination. Use the same channel/role baseline and upgrade
MSIs built by the native installer qualification run. Record their receipts,
package hashes, product codes and versions. Restore the clean baseline between
scenarios and repeat for Teacher and Student. Capture installed executable
hashes, both product registrations, owned paths and ACLs, and current protected
policy epoch where applicable. An authorized disposable configuration fixture
may be used for epoch preservation. Keep Service registration absent so the
Student MSI does not refuse before reaching the scenario.

1. **Locked file.** In a separate PowerShell console open one baseline-installed
   executable whose path and SHA-256 already match the receipt. Keep the
   handle open through the upgrade attempt.

   ```powershell
   $lock = [IO.File]::Open($installedExe, 'Open', 'Read', 'Read')
   try {
       Write-Host "fixture_lock_ready pid=$PID"
       $null = Read-Host 'Release after the upgrade has reached its observed outcome'
   } finally {
       $lock.Dispose()
   }
   ```

   Use a second console to run
   `msiexec /i <upgrade.msi> /qn /norestart /l*vx! <external-log>`.
   Preserve a default Restart Manager attempt. If it resolves the file in
   use by stopping the lock owner, rerun from a restored snapshot with
   `MSIRESTARTMANAGERCONTROL=DisableShutdown` to measure the blocked path.
   Record the lock owner and exit code, any FilesInUse or deferred replacement
   evidence, and whether the file actually stayed locked through the attempt.
   A 3010 result remains pending until operator reboot and hash verification.
   [Restart Manager control](https://learn.microsoft.com/en-us/windows/win32/msi/msirestartmanagercontrol).
2. **Low disk space.** ClassMesh installs under Program Files on the guest
   system drive. Constrain that drive only inside the dedicated disposable
   guest. Keep the MSI input and flushed log on an independent volume.
   Determine the guest's observed rollback and file-costing requirements from
   a successful dry run. Use one removable run-owned allocation to place the
   free space between the guest recovery floor and the installer requirement.
   If there is no safe interval, stop and use a storage-constrained clone.
   Require the log to show the space refusal or failure on the intended
   volume. Release the allocation, confirm the baseline is consistent and
   repeat the same upgrade successfully.
   [Windows Installer disk checks](https://learn.microsoft.com/en-us/windows/win32/msi/outofnorbdiskspace).
3. **Interrupted upgrade and reboot.** Write the verbose log outside the guest
   with `/l*vx!`. First use the hosted Type 19 fixture as the synchronous
   rollback control. For actual interruption, monitor the transaction log
   externally and capture the selected interruption point after
   `RemoveExistingProducts` starts and before `InstallFinalize` completes.
   Interrupt the disposable guest at that boundary using the hypervisor and
   reboot. Record the exact last flushed action, the host interruption
   timestamp, boot identity and MSI recovery events. A missed transaction
   window is an inconclusive attempt. Capture both product registrations and
   every image hash before repair or retry.
   [Removal sequence](https://learn.microsoft.com/en-us/windows/win32/msi/removeexistingproducts-action).
   [Reboot behavior](https://learn.microsoft.com/en-us/windows/win32/msi/system-reboots).

For each terminal result, require one complete known role version with its
matching Windows Installer registration and no mixed files. Verify the policy
and ACL baselines and inspect any pending replacement before marking the
result. Keep complete output and logs outside the guest before restoration.
Use the [installation guide](WINDOWS_M5_INSTALLER.md) and
[recovery guide](M4_RUNTIME_RECOVERY_QUALIFICATION.md).


Run the read-only launcher `Diagnose` mode with the independently obtained bundle pin; optionally specify `-ExpectedUdpPorts` with the planned bind ports. The report records session and elevation, host and process architecture, free disk, GPU driver versions, active interface count, occupied requested ports, installed roles, executable signature statuses and the VC runtime. An occupied port is an observation and may belong to the expected Service. Verify actual OpenGL support in the ordinary interactive smoke. [Quickstart](WINDOWS_MVP_QUICKSTART.md)
