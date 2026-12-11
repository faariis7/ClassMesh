## Final integration corrections — 2026-12-07

The #819 qualification baseline `43b4117019b365a2f037ed736a5e616d0e258114`
produced unsigned Preview 0.0.3032. The kit verifier checked 51 files and six
SBOMs. The hosted Windows installer matrix passed 14 lifecycle outcomes and
four safety refusals. VM1 ARM64 and Azure Session 0 evidence covers native
fixtures and helpers. Installed protected runtime, interactive x64 and
physical acceptance remain open.

The follow-up binds archived receipts to the exact bytes verified, enforces
absolute admission deadlines at the Service consumer, fences queued Teacher
interaction and clipboard metadata to their authenticated Worker, and
releases the matching file source when its reply cannot be delivered. macOS
workspace tests and Clippy, the Windows x64 Service cross-check and release
verifier regressions passed. A second correction fences queued input and
focused capture, releases abandoned inbound files and holds a read lease
across both Stable MSI digest and signature verification. The workspace and
fuzz locks now select serde_json 1.0.157 for RustSec findings RUSTSEC-2026-0649
and RUSTSEC-2026-0650. This source needs exact-head hosted CI, a Preview and
independent re-review. [Unified PR](https://github.com/faariis7/ClassMesh/pull/819)

## Verified Preview checkpoint — 2026-12-07

[#818](https://github.com/faariis7/ClassMesh/pull/818) at
`fbd8f61c585a04b17c23a64ef600ebd38aae5ab7` adds established-route bounds
for Focused UDP and both Presentation transports. The stacked Teacher,
administrative reply and live file-pull authorization changes are included.
When an exact committed result is unavailable, the route retires and the
session releases its owned resources. Media and key responses recheck live
authorization before egress. Clipboard read returns an unavailable response
without text; clipboard write has no enabled executor.

Hosted Windows Stable and Rust 1.88 each passed 1,871 workspace tests, and
Windows Commercial opt-in passed 341. Portable verification passed 1,363
workspace tests and 205 Commercial opt-in tests. macOS reproduced both
counts, Rustfmt, Clippy and 9 release verifier tests. VM1 native ARM64
passed 18 loopback Service route tests and the isolated synthetic native
Registry/DPAPI coherence exercise. The Preview kit verified all 51 files.
Hosted MSI fixtures exercised both role lifecycles and four registered-Service
refusals. Signed and protected runtime acceptance remains open.
[Exact workflows and handoff](AGENT_HANDOFF.md)

## Final Windows release candidate

The classroom harness also supports sustained 30-connection clean and impaired
QUIC transport qualification. The expiry regression covers pending command
retirement and replay after authorization returns. Commercial integration
remains gated independently. [Advanced qualification](WINDOWS_ADVANCED_QUALIFICATION.md)
[Commercial integration contract](COMMERCIAL_TEACHER_SERVICE_CONTRACT.md)

The release kit binds the Preview MSIs, MVP ZIP, protected tools and CycloneDX inventories to one exact Actions run. A timed-out Teacher sender remains owned by the terminal result through window shutdown. Windows installer fixtures exercise repair, failed upgrade, rollback and ownership for both roles. Native protected and physical results are recorded separately. [Final release qualification](WINDOWS_FINAL_RELEASE_QUALIFICATION.md)

The release kit verifier checks project, target and root, then requires unique component and dependency identifiers and resolved dependency edges. Stable MSI verification requires valid embedded Windows Authenticode, a pinned publisher and a pinned timestamp certificate with critical timestamp-only usage. The policy regression uses in-memory certificates. Hosted Windows checks the actual unsigned MSI and publishes the Student refusal and Teacher startup logs. Approved signed installation and protected runtime remain open in #688.

The [advanced qualification](WINDOWS_ADVANCED_QUALIFICATION.md) records 268 certificate-authenticated loopback connections, 2,144 control acknowledgments and an impaired media queue draining to zero. The operator guides are staged with offline links or exact-commit source links. Use the kit's operator index and the linked native CI evidence when qualifying installation.

## Windows M5 candidate

The candidate implements role-specific native Windows MSI authoring, independent preview/stable installation identities, and a signed release manifest and discovery CLI. The Windows workflow records executable hashes and Cargo inventories and exercises installation lifecycle in an isolated hosted runner. Program Files staging leaves protected activation with the existing Service qualification procedure. The Teacher now expires recent egress and pressure labels, and the retirement test covers a native sender that remains pending at its deadline.

Portable test evidence covers egress freshness, retirement timeout, manifest signature and pin, checksum mismatch, channel and sequence rejection, file tamper and unsecured discovery rejection. The [Windows M5 guide](WINDOWS_M5_INSTALLER.md) tracks native installer evidence separately from protected activation and physical classroom acceptance.

## Installed Teacher recovery implementation

Installed Teacher reauthenticates after recoverable transport loss. Local
connection generations fence queued UI actions. The protected checkpoint is
pinned for the GUI lifetime and is revalidated during recovery. Worker and
media-lifetime retirement close the previous presentation route; suspend
drops receiver sockets and the old key. Hosted tests cover the state, control
and error paths. Native protected execution, physical GPU rendering and
repeated-cycle resource measurements remain open on this revision. See the
[M4 runtime qualification](M4_RUNTIME_RECOVERY_QUALIFICATION.md).

## Trusted Teacher runtime implementation

The actual Windows binary now prepares a protected, versioned signed roster,
checks the anchored epoch and CNG enrollment, and establishes one enrolled
QUIC session with the selected roster StudentDevice. Startup with unprovisioned
trust denies with exit 3. CLI probe and native GUI use the same startup. The
shared duplex path retires the connection on policy change, stale freshness,
certificate expiry or revoked inputs. Protected SCM, Worker human confirmation,
physical Student rendering and recovery remain acceptance gates outside hosted CI.
[ADR-0009](decisions/0009-teacher-roster-trust.md)

The Student enrollment CLI now lets the authority issue the exact endpoint SAN
required by Teacher's enrolled TLS configuration. A real portable loopback
QUIC regression reproduced the rejection of the former SAN-free certificate
and verifies approved DNS and IP names plus rejection of a CSR-supplied
unapproved name. The 2026-11-26 VM1 run verified all 13 signed images natively
and installed protected Teacher and Student policy. The packaged Teacher
executable reached enrolled mTLS/QUIC Hello and Student verification, then
rejected Live Mode with exit 3 at `NotNegotiated`. The Worker launched in
Session 1 but did not establish authenticated IPC. See the
[measured run record](WINDOWS_RUNTIME_PLAN.md#protected-vm1-run--2026-11-26).

The native Worker follow-up replaces the direct ordinary-user process/token
open with restricted handles delegated to the exact launched Worker. The
Worker verifies a SYSTEM-owned primary pipe, kernel Session 0 and PID,
process liveness and the Service token's LocalSystem SID before publishing
capabilities. A native ordinary Session 1 test reads the pipe descriptor and
rejects an unauthorized endpoint. The protected positive path and genuine
Message receipt require the next exact-asset-approved VM1 run.

## Installed Teacher presentation

[Draft PR #778](https://github.com/faariis7/ClassMesh/pull/778) adds explicit
protected Unicast selection to the installed Multicast presentation owner.
The installed path uses the same enrolled setup and checks correlated
reservation, Worker key confirmation and offer acceptance before capture.
Teacher reports sender progress and attempts a correlated Stop after a
receiver refusal. Its Windows-only regression uses enrolled QUIC over
loopback and a Service response fixture to verify key/offer order, refusal,
Stop, a fresh binding on restart and denial on mid-start receiver revocation.
Physical use of both transports and rendered output remain open. See the
[installed presentation procedure](M3_INSTALLED_PRESENTATION_QUALIFICATION.md)
and the Draft PR's exact-head checks.

## Unified RC follow-up — 2026-11-25

[Draft PR #776](https://github.com/faariis7/ClassMesh/pull/776) holds the exact
candidate SHA, validation and artifact links. The 2026-11-18 results below apply
to the earlier baseline only.

- The root lockfile moves to `url 2.5.9` for RUSTSEC-2026-0592. Its required
  `form_urlencoded 1.2.3` is the only related resolution change. See
  [current dependency audit notes](RUST_DEPENDENCY_AUDIT.md).
- The #777 commit is integrated by ancestry. The dispatch boundary keeps a
  committed slot after the caller leaves, rejects overlap across transports,
  verifies the current exact Worker and its confirmed key, and accepts a
  terminal result only on that binding. Matching clear/Stop uses ordered Worker
  IPC. On IPC loss or missing terminal after 15 seconds, the Service revokes
  the exact Worker binding, disconnects its pipe and requests termination
  before releasing the dispatch slot. The watchdog retains the process handle
  until exit is observed, so recovery cannot run a replacement concurrently.
  The 1-second pre-commit cancellation window is separate.
- Protected M2 requires independently approved enrollment and exact signed images.
  The authorized interactive command workflow and Student render remain qualification gates.
- The unsigned x64 package and lab artifacts have 30-day PR retention. A
  candidate package may be validated and used for offline diagnostics. Protected
  installation, native physical GPU and two-host multicast remain separate
  acceptance gates. Historical main CodeQL alerts #1–#5 stay open pending main
  integration/review. The remediations from #772 remain in this branch.

## Unified release candidate — 2026-11-18

Branch `integration/classmesh-unified-release-candidate`, Draft stacked on #771.
Candidate SHA, current check URLs, native logs and artifact checksums are recorded
in the Draft PR evidence section; source-PR results never qualify this candidate.

### Integrated provenance

- #771 `11233f8236d15fa36aefab1ebb559997d412eed5` is the M3 baseline,
  including #772 `71efba19` and #775 `d33d6b72` by ancestry.
- Merge #773 `9a4373a2cc75d44c8b24b693ec14fbdcb0c4e5b1`: only the missing
  `a2368353`, `6ffe2d5a`, `9a4373a2` commits above shared base `49fdd990`.
  Retains Service #761/#764 revocation and exact pending-install cancellation;
  #763 `2426ca65` changes are consolidated in #773, not duplicated by history.
- Cherry-pick #774 `a3a56ef0`, `0c972966`, `4bd9441d` with `-x` trailers;
  no unrelated-history merge. `git range-diff` confirms source patches;
  workflow conflicts preserve multicast checks plus Cargo-JSON test discovery.
- Merge current main `19a472e5`, retaining #696 `34a3826d` unified Windows
  packaging and engineering instructions, absent from the older M3 base.
- RC-specific changes: one equivalent heartbeat let-chain for new MSRV Clippy;
  committed root/fuzz lockfiles, locked CI and dependency inventory/provenance.
  No new protocol, trust authority, allow path, feature activation or crypto downgrade.

### Release checklist and evidence rules

- [x] One reversible unified branch; source branches unchanged; no main merge.
- [x] Software boundaries retained: deny-only bounded roster screening; exact
  Worker/session revocation; bounded starts and cancellation; authenticated IPC;
  authenticated SFrame before H.264, replay/rotation and bounded recovery queues.
- [x] All source heads refreshed and hosted source CI/Security verified before import.
- [ ] Exact final SHA: macOS fmt, Clippy, workspace/doc tests, correlation and audit.
- [ ] Exact final SHA: VM1 native workspace, Service/Worker/Teacher/Identity,
  ACL/v12, trusted-policy, protected loopback, Clippy, native guards/build/bundle.
- [ ] Exact final SHA: Portable Rust, Windows Build including Rust 1.88 tests,
  CodeQL analysis AND alert gate, Gitleaks, root/fuzz RustSec and fuzz smoke.
- [ ] Download same-head Windows x64 package; validate fixed executables/index,
  record ZIP/index/executable SHA-256 and source/CI metadata; inspect for secrets.
- [ ] Independent security-owner and release-owner review, trust approval,
  physical GPU/two-host qualification and authorized deployment decision.

Unchecked boxes are release gates, not claims of failed implementation. The Draft
PR carries live measured outcomes to avoid self-referential SHA edits and stale
CI claims in source. VM1 is Windows 11 ARM64, not physical x64. Hosted x64 tests,
VM tests, implemented code and production approval are separate statuses.

### Measured candidate validation

The unified candidate has passed macOS ARM64 Rust 1.100 stable and Rust 1.88
workspace/doc tests (1,333 each), rustfmt, workspace Clippy with warnings denied,
6 multicast correlation regressions, Cargo artifact selection fixtures, 28 package
and 30 diagnostic regressions. Root/fuzz audits use cargo-audit 0.23.0 and database
`233155b4025b854c68a4b199c0e32d7fd53291a2`: zero blocking vulnerabilities, no ignores;
four visible root maintenance notices remain. Reviewed #774 external dependency
versions are retained; only local workspace dependency edges are reconciled.

VM1 Windows 11 ARM64 / Rust 1.99 native validation is split by required privileges:
1,749 top-level workspace tests passed as the ordinary account; 49 tests needing
machine CNG keys, protected test ACL/Registry/volume access or symlink fixtures
passed in a narrowly filtered elevated rerun. This covers all 1,798 top-level
workspace tests, with no ignored tests or unresolved failures. Child-process
results are kept in logs rather than double-counted. Ordinary-user Clippy and
trusted-policy Clippy, Service config parser, protected unicast/multicast loopback
(replay, forged high ID, epoch rotation), and native application builds passed.
The initial OS permission failures are retained as harness evidence, not presented
as code regressions or hidden by skips. No Service was installed and no persistent
trust/SCM setting was changed. VM1 is not physical x64 qualification.

The final immutable SHA, same-SHA reruns, hosted outcomes, CodeQL scan ref/tree,
artifact URLs and ZIP/index/executable checksums are the live evidence record in
[Draft PR #776](https://github.com/faariis7/ClassMesh/pull/776). These prose counts
alone never qualify a later commit: exact-head Actions and native evidence remain
mandatory. Hosted x64 stable/MSRV builds and package validation are independent
of VM1; no unsigned bundle is commercially trusted or approved for installation.

### Security disposition and external owners

Main CodeQL alerts #1–#5 remain OPEN, verified through GitHub on 2026-11-18.
#1 nonce buffer was filled with OS randomness before use and failed on entropy
error; #772 uses explicit `ring::rand::generate`. #2 was a test-only zero fallback,
now replaced by live-proof replay denial. #3–#5 unchecked descriptor/ACE/SID typed
reads are bounded/aligned by #772, with native negative regressions. They are
remediated on this candidate, not dismissed on main. Final CodeQL must find no
candidate alerts. Independent security review is still required; automated scans
and this integration review do not grant that approval.

| Gate | Accountable role | Required evidence |
| --- | --- | --- |
| M2 trust and real Completed | Security/trust owner + Service/Teacher owners | Approved CA/root, image signer, enrollment, roster issuer/verifier; LocalSystem to ordinary Teacher to Worker Completed; unauthorized/replay rejection and cleanup (#688) |
| M3 GPU/presentation | Media/GPU owner + physical lab operator | Windows x64 D3D11 H.264, authenticated changing nonblank Student output, Stop/restart/recovery/device loss/minimize/restore |
| Multicast target network | Network owner + two-host lab operator | Two physical x64 hosts/VLAN, selected sender/receiver NIC counters, attributed packets and Worker delivery |
| Independent security/release approval | Security reviewer + release owner | Alert disposition, dependency maintenance notices, signing/installer/rollback approval |

Roles are required owners, not an assertion that a named person has accepted.

### Installation and rollback

Use the existing [Windows package guide](WINDOWS_MVP_QUICKSTART.md) to download,
verify ZIP SHA-256 from trusted CI, expand into a fresh local private directory,
and Validate with independently recorded source/run/attempt/index pins. Package
`0.0.1` is an unsigned RC: Windows 11 x64 is the qualification target, Rust 1.88+
plus MSVC/Windows SDK is required for source builds, and the x64 VC++ runtime
must satisfy each executable's generated bundle index. Preflight the actual
machine; compilation does not prove runtime availability. Both lockfiles are the
dependency inventory; toolchain/image versions must accompany any rebuild.

Do not install Service or enroll trust from this task. An approved deployment
requires protected paths/ACLs, approved Authenticode images, independently enrolled
trust/roster authority, actual LocalSystem lifecycle and verified previous signed
artifacts. Keep async H.264 confined to the qualification lab.

For this noninstalled package, close only its own Teacher process, retain evidence,
and remove only the newly created extraction/report directories. Roll back code
by selecting the prior reviewed SHA on a new branch (no source-branch resets).
For a future installed release, the Service/installer owner must stop the approved
Service, retire Worker/session/key state, invoke the approved signed rollback
transaction and recheck exact image pins, policy epoch, ordinary-account denial
and authorized Completed. Never copy old policy files, lower an antirollback epoch,
change trusted signers or assume an older EXE alone is an authorized rollback.

Recommendation remains **NO-GO for production** until all independent/physical
and exact-candidate validation gates are satisfied. Software RC review may proceed
once the exact-head checks and artifacts are verified in the Draft PR.

## M3 final multicast integration candidate — 2026-11-18

PR #771 combines the existing protected M3/decoder recovery, #769 bounded
multicast diagnostics, #770 async H.264 qualification lab and #772 security
hardening with the three additional qualification commits from #775
(`3b0f3168`, `95741822`, `d33d6b72`). #769 is already an ancestor; its endpoints
and diagnostic implementation are reused, not reintroduced.

The #775 increment adds the bounded Windows PowerShell runner, selected-NIC
counter-checked gap attribution, exact reassembly expiry/window-eviction IDs,
Worker consumer totals, redacted reports and native runner parsing in CI.
The merge retains the integrated receive-window byte budget. Production UDP,
SFrame and NACK policy, authentication and decoder selection are unchanged.

Acceptance requires Rustfmt, workspace Clippy with warnings denied, workspace
tests, correlation regressions, available native VM1 paths and both CI/security
workflows on the final #771 head. Exact commits, commands, outcomes and scan
refs are recorded in PR #771; older checkpoint results do not qualify this head.
The candidate remains Draft and is not merged to `main`.

Open gates: two physical Windows x64 hosts on the target wired VLAN, paired
NIC captures on the affected and comparison adapters, authenticated changing
nonblank Student HWND/D3D11 frames through Stop/restart/device loss and
minimize/restore, independent security sign-off, and the protected M2 trust
roots/signers plus authorized LocalSystem-to-Teacher-to-Worker flow (#688).
VM1 ARM64 and synthetic ciphertext-consumer counts do not satisfy those gates.

## RustSec / CI candidate — PR #774 (2026-11-18)

PR #774 raises the workspace MSRV to Rust 1.88 to consume published fixes for
the `quick-xml` and `time` advisories, retains the fixed `p256` crypto graph,
and resolves the Phase 10 test executable through Cargo JSON. Local Rust 1.88
workspace tests and the upgraded-graph audit pass; exact-head hosted results
are recorded on the PR. Windows CI now tests the full workspace on 1.88 in
addition to its existing stable checks. See [the dependency report](RUST_DEPENDENCY_AUDIT.md)
for the measured backport comparison, compiler compatibility, and evidence limits.
This tooling/toolchain candidate does not close any physical or production gate.

**Phase 13 create-only signed manifest producer (2026-10-31):** Isolated branch `codex/phase13-release-signing` adds an operator-owned RSA-2048+ code-signing certificate producer for fixed Service/Worker metadata. VM1 RED missing signer and GREEN signed output/independent verification, duplicate and zero-sequence negatives pass. Production certificate, Authenticode signing, protected pin enrollment, installer and release rollback remain open.

**Phase 13 signed release manifest foundation (2026-10-31):** #644 merged `ce6fe692` after CI `41138625385`, and #649 merged `9d20c90e` after exact-head CI `41141769130`; both Portable Rust and Windows Build passed. Exact #644 Service/Worker artifact passed VM1 validation/preflight; Service, Worker and Teacher EXEs are `NotSigned`. The same Teacher artifact passed VM1 seven-second Session 1 window smoke. #649 pinned detached-CMS verifier passed VM1 temporary-certificate positive/wrong pin/SHA-1/tamper negatives and hosted Windows native test. Production pin, release certificate, installer and release rollback remain open.

**Phase 13 exact CI artifact VM1 retest (2026-10-29):** #642 merged as `4dead76a8` after exact-head CI `40853923424` passed both jobs. The unchanged hosted Teacher UI bundle passed VM1 validation, VC++ runtime preflight, seven-second non-admin Session 1 window smoke, and visible desktop launch with keyboard navigation across all five sections. See `PHASE11_TEACHER_UI_SMOKE_RESULTS.md` for artifact/evidence hashes. Fresh-clean Windows, full current-artifact accessibility, signed installer, Service/Worker runtime prerequisites and physical gates remain open.

**Phase 13 Teacher UI runtime prerequisite (2026-10-29):** #641 merged as `15fa6b69` after CI `40848542126` passed both gates. Branch `codex/phase13-vc-runtime-preflight` adds schema-2 bundle toolset version, x64 VC++ runtime version preflight, and mandatory responsive Teacher window before smoke success evidence. macOS/VM1 PowerShell version negatives passed; VM1 actual Session 1 bundle passed Index/Validate/Preflight with toolset 14.44.35207.0 and runtime 14.51.36247.0; a higher required version and wrong-window executable failed without success evidence. Phase 13 hosted CI/review pending. Fresh VM first-launch, full installer deployment, visual accessibility and physical classroom gates remain open; VM2 unavailable.

**Phase 13 native VM1 addendum:** PR #642 is open. VM1 real x64 release Teacher UI reached a responsive ClassMesh Teacher window in non-admin Session 1 after 7 seconds; evidence recorded 2026-10-29T09:46:24Z. The EXE imports VCRUNTIME140.dll. Final helper explicitly rejects x86 Windows; focused architecture tests pass on macOS. Final-head VM1 reindexed real-UI smoke passed (Arm64, responsive window, 7 seconds); exact-head CI pending. Fresh Windows first-launch, exact GitHub artifact, installer, visual/accessibility and physical gates remain open.

**Phase 13 cleanup regression:** VM1 Session 1 RED used a wrong-window executable with `-LeaveRunning`; the failed smoke rejected it but left one process alive. GREEN final helper still rejected it and left zero survivors, while a reindexed real Teacher UI bundle again passed a 7-second responsive-window smoke. Only successful smoke can honor `-LeaveRunning`.

**Phase 13 stale-evidence regression:** VM1 RED wrong-window retry left an older `launch-smoke-evidence.json` in place. GREEN clears the helper-owned fixed-name file before checks; the same failed retry left zero processes and no success evidence. A separate final-script real UI rerun passed with a responsive window and fresh evidence.

**Phase 13 Service/Worker prerequisite bundle (2026-10-31):** Branch `codex/phase13-service-worker-prereq` adds x64 PE and SHA-256/size validation, separately named VC++ runtime minima and shared preflight, and CI staging for a separate Service/Worker artifact; Teacher bundle schema 3 hashes the shared helper. VM1 local release Service/Worker imports `VCRUNTIME140.dll`; native bundle/preflight/tamper negative and Teacher schema-3 window smoke passed. macOS/VM1 focused PowerShell tests passed. Hosted CI and exact hosted Service/Worker artifact qualification pending. No installer, SCM/firewall mutation, signed update authority or production activation.

**Registry value-kind regression:** VM1 HKCU disposable RED failed because the shared record reader was absent; GREEN rejects text `Installed=1`, DWORD `Version`, and accepts only the documented DWORD/REG_SZ kinds. The test deletes its exact HKCU key. Both VM1 bundles reindexed and passed real HKLM preflight after the change. Hosted CI on the final head remains required.

**Per-binary prerequisite regression:** the initial single shared minimum was replaced with schema-2 entries keyed separately to `classmesh-service.exe` and `classmesh-worker.exe`. macOS and VM1 tests reject an absent Worker entry; VM1 native preflight rejected a Service-only `14.99.0.0` minimum while the Worker minimum remained `14.44.35207.0`, then restored the exact index. Final-head hosted CI and exact hosted artifact still pending.

**Phase 12 offline startup inspection (2026-10-29):** #640 merged as `952d45b2` after exact-head CI `40795113425` passed Portable Rust and Windows Build. `codex/phase12-startup-inspector` adds a fixed-scope `--verify-startup` recovery preflight using the same protected HANDLE lease as opt-in Service startup. It checks the Registry-bound policy, identity-to-active-credential binding, certificate expiry, matching non-exportable CNG key and protected config. VM1 native trusted-policy suite 9/9 passed; the new checks reject malformed identity/config, a revoked machine credential after policy update and an active lease, while valid installation passes. Mac workspace tests/Clippy/Rustfmt and VM1 feature Clippy pass. Exact-head CI 40848542126 passed and #641 merged as 15fa6b69; default activation, hot reload with queued-work revocation, VM2 and physical evidence remain open.

**Phase 12 policy staging interruption (2026-10-29):** #639 merged as `a8e862e3` after exact-head CI `40416079197` Portable Rust and Windows Build PASS. New `codex/phase12-file-stage-powercut` adds test-only before/after-file-flush cut points. Native VM1 x64 admin RED lacked the marker; GREEN trusted-policy tests 9/9 and feature Clippy PASS. Actual VM1 forced cuts before file flush, after file flush before Registry commit, and at the final two-stage Registry before-flush point each recovered verified epoch 1, rejected stale epoch and staged orphan, and cleaned their exact protected scopes; earlier post-Registry-flush cut recovered epoch 2. The cuts preceded final test-marker create-only hardening; final native suite/Clippy passed afterward without changing pause/commit ordering. Windows Recovery → Continue was needed after the third cut. All three new roots/Registry keys and markers were verified absent. Mac Rustfmt, workspace tests and Clippy PASS; exact-head CI 40795113425 passed and #640 merged as 952d45b2. VM2 password is obsolete, so its new-stage tests and physical power-loss are unmeasured. Trusted Service remains default-off; in-process reload/revocation and physical-device qualification remain open.

**Historical Phase 12 VM power-cut recovery (2026-10-27):** In an isolated test-only branch, a bounded `cfg(test)` pause brackets KTM commit and Registry flush/readback. VM1 forced off at both boundaries: pre-flush reboot verified epoch 1; post-flush reboot verified epoch 2 after Windows Recovery → Continue. The pre-flush hard cut used the first single-stage hook; the final two-stage refactor was compiled and regression-tested but not hard-cut at that same point. Both runs rejected epoch-1 reinstall and cleaned exact test-owned policy roots and 64-bit HKLM keys. Native policy 7/7 and Registry 5/5, feature Clippy, Mac Rustfmt, workspace tests and Clippy PASS; #639 exact-head CI and merge are recorded above. This qualifies only VM recovery under these two interruption points, not physical power-loss or full Phase 12 production readiness. Independent offline inspector #638 is merged.

**Historical Phase 12 committed-epoch inspection (2026-10-27):** #638 merged as `266a0694` after exact-head CI `40413518841` passed Windows Build and Portable Rust. Opt-in `--verify-policy` resolves ambiguous installer outcomes by reopening and parsing the fixed protected Registry-bound policy while holding the exclusive lease. Acquisition can flush the Registry record and commit the writer-reservation fence without changing the epoch. It reports the committed epoch only, never repairs orphan blobs or claims identity/config readiness. VM1 x64 admin native CLI: absent installation denied; disposable epoch 1→2 reported 2; same-epoch changed policy denied; exact test roots/Registry removed. Mac Rustfmt, workspace tests and Clippy, VM1 feature Clippy PASS. Feature remains default-off.

**Historical Phase 12 trusted-input bound (2026-10-24):** #618 merged as `4effb466` after exact-head CI `39850005488` passed Windows Build and Portable Rust. Branch `fix/phase12-trusted-input-handle-bounds` rejected oversized identity/config primaries from the original exclusive HANDLE before passing a reader to a callback. VM1 RED demonstrated a callback could otherwise ignore the extra byte; GREEN `trusted_policy::tests` 7/7 and feature Clippy passed. This work merged as #633 `0a123615` after CI `40051308139` passed. Installed stop/update/restart evidence from #618 remains valid; default activation, live hot reload, real physical power loss and physical hardware remain OPEN.

**Phase 12 trusted fresh-install integration (2026-10-22):** #573 merged (`c1347f8`, CI `39256003390` PASS). PR #618 combines opt-in policy/identity/config/CNG preflight with absence checks for an old protected policy root and Registry epoch anchor before any create; RED showed that omitting this could make an old policy startable after a failed fresh install. The installer exposes fixed `--fresh` and `--update` commands. VM1/VM2 native suite 7/7 and feature Clippy PASS; VM1 default all-targets Clippy PASS. VM2 positive installed SCM LocalSystem feature Service reached Running with its QUIC/UDP endpoint; CLI epoch-2 disabled-principal update then made restart stop with exit 1/no UDP, and stale/repeated epochs were rejected. Test-owned service/key/roots/Registry and policy input were removed. Final exact-head CI `39850005488` passed and #618 merged as `4effb466`. Feature default-off; live hot reload, physical hardware and sudden power loss OPEN. No production or Phase 10 files changed.

**Phase 10 Win32 diagnostic transport prerequisite (2026-10-22):**
The isolated `feat/phase10-telemetry-service-wire` introduces **inactive**
write-only Worker / inbound-only Service local named-pipe primitives, Windows
OS peer attestation + live Worker HANDLE checks, incarnation-scoped addressing
and bounded cancel/drain overlapped I/O. Tests on the native Windows platform
and exact-head CI must pass before merge. No application sender/receiver is
launched yet, and no Teacher delivery or physical 10G qualification is claimed.

## Active execution checkpoint — protected fresh startup provisioning (2026-10-19)

PR #569 merged at `c02d40f` (CI `39204535126` PASS). PR #571 merged at `f7bd34b58cb4b3bfe6a3f4bef47532186056e1b2` (exact-head CI `39253288095` Portable Rust + Windows Build PASS); VM1 genuine SCM LocalSystem negative startup failed closed with Win32 exit 1 and fixture cleanup PASS. PR #573, rebased onto that main, adds a fixed, create-only protected `ClassMesh/state` and `ClassMesh/config` seed API for new installs. It validates identity/config before any write, serializes recognized fields only, and retains the NT-relative parent and original file HANDLEs through flush and exact readback. Existing or partial roots are never adopted. Service opt-in config parsing uses the same bounded v1 parser as provisioning; default loaders are unchanged. Native VM1 and VM2 adversarial tests, genuine SCM LocalSystem Session0 tests with cleanup and feature Clippy passed on both; VM1 default identity/Win32/Service Clippy+tests also passed. Hosted exact-head CI after #573's final rebase remains required; no existing installation was touched.

## Historical checkpoint — Phase 12 trusted startup inputs (2026-10-19)

PR #569 merged at `c02d40fef66174bcea4951439bab996459ffd3ec`; hosted CI `39204535126` Portable Rust + Windows Build PASS. VM1 default/feature gates plus genuine SCM LocalSystem tests passed. VM2 final full run aborted at disk capacity and is not qualified. Its opt-in Service policy load remains default-off.

PR #571, rebased onto current main, adds bounded canonical machine-identity parsing from the retained trusted HANDLE, protected primary-only `ClassMesh/state/machine-identity.json` and `ClassMesh/config/control-runtime.json` reads, and opt-in Service startup integration. No identity `.bak` recovery or `ProgramData` environment path exists in that feature path. Disposable VM1 native test proves in-flight write/rename denial, hardlink and missing-primary rejection, size limits and unwind cleanup; one Service config differential test passed. VM1 feature Clippy, portable identity tests and genuine SCM LocalSystem identity test passed. Fresh exact-head hosted CI remains required after rebase. Dependent PR #573 adds fresh protected provisioning; neither PR activates the feature by default. No installed Service runtime, actual power-loss or physical-device proof is claimed.

## Historical checkpoint — independent Registry anchor and rooted reader (2026-10-18)

## Historical checkpoint — native installation and opt-in Service startup (2026-10-19)

Registry/reader #553 merged at `0ff3a2662b003545201ecb8818d857af62870c42`, CI `39148646332` Portable Rust + Windows Build PASS. New batch `feat/phase12-trusted-policy-install-runtime`, code `1932805`: native protected create-only, exclusive, write-through policy file; same-HANDLE flush/bounded digest+JSON readback before Registry commit. Fixed `ClassMesh-Policy-v2` namespace; stable protected `authority.lock` retained from before epoch acquisition through Service runtime shutdown. Updates require stop/install/restart; no lock recreation, old-file fallback or orphan adoption.

`experimental-trusted-policy` is default-off in Win32 and Service. The opt-in real `load_control_state` uses the qualified reader and keeps the extracted authorization's lease until ControlRuntime stops/joins. Existing identity, config and CNG validation remain; identity/config path loaders are NOT migrated or newly qualified. Default production behavior unchanged. Native tests cover independent process exclusion, extracting policy while retaining lease, panic cleanup, staged/committed process exits, hardlinked/missing lock, partial orphan, malformed/modified/missing current policy and rollback. Targeted VM2 3/3 functions and feature Clippy PASS. VM1 default+feature+SCM PASS; VM2 full run interrupted by 100 GB virtual disk limit (restored at 108 GB); hosted CI pending; independent final review no blockers after fixing colliding test scopes and rejecting the installed scope in the test worker.

Still open: machine power-loss/storage qualification, installed Service positive/negative lifecycle qualification, identity/config trusted acquisition, authorized live reload and revocation lifecycle. This is compiled Service integration, not default activation or full Phase 12 completion. No actual production objects are written by tests. See ASTRA WORK HANDOFF.


#539 merged at `8a4021945def79949940ccb77856c3e6cad6cb44` after rebasing onto current Phase 10 main and exact-head CI `39147201155` PASS. Preserve Phase 10 files/worktrees. Active Phase 12 work is `feat/phase12-registry-epoch-anchor` in managed `registry-epoch` worktree, code `21fc0d9`, based on #539.

Registry anchor now implements create-only protected HKLM/SOFTWARE 64-bit test scope, same-key owner/DACL checks, fixed bounded V2 record, monotonic compare/commit, flush and exact readback. Native RED exposed stale read-before-write TxR rollback; a unique transaction writer reservation before authoritative read fixes it. Positive/negative tests cover competing transaction AND process, rejected old/equal/stale expectations, actual registry symbolic links, malformed/type/torn records, real OS write denial, DACL changes, drop/unwind and process exit before/after commit. Five registry tests include one child-process entry point; targeted VM2 tests pass. Rooted reader now selects ONLY the blob named by the independently stored epoch/digest, parses while reservation is held, and releases the result only after commit/flush/readback. Missing current blob never falls back to an old one. VM1 security+Win32 and VM2 full workspace fmt/Clippy/tests PASS; both SCM LocalSystem reader1/registry5 and cleanup PASS. Final independent review found no blocker; hosted CI not submitted.

Threat model explicitly chosen by user: policy-file rollback within trusted Windows; full disk/VM restore and malicious administrator/kernel excluded. This remains an acquisition-time candidate, not a publication lease. Next gaps: qualified file staging/order, machine-power interruption evidence, Service startup integration and synchronized install/publication/revocation. Production Service still uses its legacy path loader; no new path activated. See ASTRA WORK HANDOFF and immutable-install review.

## Active execution checkpoint — rooted bounded policy parsing (2026-10-18)

Latest merged main is `253c7d9a9279e95ec4897c33a48168e18fd8e3be` (#538, CI `39121896263` Portable Rust + Windows Build PASS), following #536–537. Current reader batch retains the complete independently discovered/ACL-checked HANDLE chain through the existing V2 digest, supplied-epoch, JSON and authorization-store parser. A new generic Read entry point preserves the existing File API; the Windows chain remains test-only. Byte ceilings preserve oversize sentinels; malformed, torn, trailing, changed, oversized and wrong-epoch candidates reject. Native tests cover unwind cleanup and a writable mapped view surviving both original HANDLEs. VM1 x64 fmt/Clippy/security+Win32 tests and SCM reader 1 + relative 6 PASS; VM2 full workspace fmt/Clippy/tests and SCM reader 1 + relative 6 PASS with cleanup; hosted CI pending. Earlier acquisition-only VM1/VM2 gates passed. Independent review found no blocker.

User-selected Phase A threat model: prevent policy-file rollback within trusted Windows; administrator/kernel and complete disk/VM snapshot restore are outside this guarantee. Next: a separately protected machine Registry anchor with concurrent-writer and crash qualification. No ordinary file/hash is treated as durable authority. Production publication, durable anchor, Phases A–D and physical two-PC qualification remain OPEN. See [ASTRA WORK HANDOFF](AGENT_HANDOFF.md). Historical checkpoints below are superseded by this entry and live GitHub.

> **2026-10-16 Phase12E18c5d (OS Known Folder ProgramData, read-only):** Added `program_data_known_folder::resolve_os_program_data_path` via COM-initialized `SHGetKnownFolderPath(FOLDERID_ProgramData)` and `CoTaskMemFree`, bounded strict UTF-16 decode, local-drive absolute path checks, no environment fallback or writes. VM2 Windows 2/2 tests and real SCM LocalSystem 2/2, Clippy PASS; VM1/Synology/hosted CI pending at documentation authoring. Still path text only, not pinned trusted volume/ProgramData ancestry or production installer/Service wiring. See `docs/PHASE12_OS_KNOWN_PROGRAMDATA_REVIEW.md`.

> **2026-10-17 Phase12E18c5c (isolated create-only protected state child; CI pending):** Added `create_new_protected_state_child(&CreatedAppRoot)` requiring a freshly created retained app-root object; protected SYSTEM/Admin SDDL, no adoption of precreated state, retained parent/child HANDLEs with immediate-child attestation, native tests for rename denial and attacker marker preservation. RED first verified missing API compile failure, VM1 ARM64 and VM2 x64 GREEN 5/5 bootstrap tests each; both real SCM LocalSystem 5/5 with cleanup; VM2 Clippy PASS; hosted CI to qualify before merge. No real ProgramData trusted origin, NT relative creation, durable anchor or production Service wiring. See `docs/PHASE12_CREATE_ONLY_STATE_BOOTSTRAP_REVIEW.md`.

> **2026-10-16 Phase12E18c5e (isolated trusted epoch admission):** Added opt-in `recover_committed_policy_at_trusted_epoch` in classmesh-security. It rejects zero/mismatched externally trusted startup epoch **before any blob opener invocation**, then checks exact V2 checkpoint/policy digest. TDD RED compiler failure followed by 2/2 GREEN Synology tests; full CI pending. No anchor authentication or production wiring.

> **2026-10-16 Phase12E18c5c (isolated create-only protected root):** Added experimental `protected_app_bootstrap::create_new_protected_classmesh_app_root` using Windows CreateDirectoryW with explicit protected SYSTEM/Admin SDDL at creation, refuses preexisting attacker root and parent inheritance, then holds/attests new root + immediate parent HANDLEs. VM2 Windows 3/3 native tests and Clippy PASS; VM1/SCM/CI pending at documentation authoring. NOT an OS-resolved ProgramData/volume-root or atomic create+open, not a real installer or production Service integration. See `docs/PHASE12_CREATE_ONLY_BOOTSTRAP_REVIEW.md`.

> **2026-10-16 Phase12E18c5b (isolated pinned bound checkpoint pair):** Added `PinnedBoundPolicyPair` to hold fixed V2 checkpoint + epoch-named policy + protected ClassMesh/state ancestor Windows HANDLEs concurrently. Native VM2 2/2 unit and 1/1 Service-package V2 integration with startup epoch equality; VM2 Clippy PASS. VM1/SCM/hosted CI pending at documentation authoring. No real ProgramData/volume-root trust, durable anchor, atomic commit or production Service wiring. See `docs/PHASE12_PINNED_BOUND_PAIR_REVIEW.md`.

> **2026-10-16 Phase12E18c5a (isolated Windows epoch-scoped protected HANDLE):** Added `open_protected_epoch_policy_in_app_root` with epoch-only filename, strict SYSTEM/Admin leaf+ClassMesh/state ACL, retained ancestor HANDLEs and same-volume immediate-child checks; Service-package V2 digest integration test. Native VM1 ARM64 2/2, VM2 x64 2/2 + 1/1 integration, VM2 Clippy PASS; SCM/hosted CI pending at documentation authoring. No production Service wiring, ProgramData/volume-root trust, NT relative-handle open or durable anchor. See `docs/PHASE12_EPOCH_BLOB_HANDLE_REVIEW.md`.

> **2026-10-16 Phase12E18c4z (checkpoint-selected recovery, isolated; CI pending):** Added `policy_blob_recovery::recover_committed_policy_from_qualified_handle` which checks exact V2 framing and nonzero epoch before calling a supplied qualified File opener once, verifies bounded exact policy bytes on that returned HANDLE, and never consults older files or backups. Tests cover crash before/after anchor commit, missing selected blob, changed content, size bound and malformed checkpoint. No production Service wiring or independently trusted Windows anchor, ACL/ancestor attestation, atomic durability or physical E2E. See `docs/PHASE12_CHECKPOINT_RECOVERY_REVIEW.md`.\n\n> **2026-10-16 Phase12E18c4y (create-only blob stage, isolated):** Added `policy_blob_stage` candidate writer: validated deterministic epoch filename, create-new no-overwrite, bounded exact bytes, `File::sync_all`, retained-HANDLE readback SHA-256, no reuse of crash orphans. VM2 Windows 6/6 tests + Clippy PASS. Not an OS-qualified immutable/trusted/durable store: no parent-directory flush, ACL/ancestor attestation, trusted anchor or production Service integration. See `docs/PHASE12_BLOB_STAGE_REVIEW.md`.

> **2026-10-16 Phase12E18c4x (immutable policy-first ordering, isolated):** Added `stage_then_commit_bound_policy` with validated V2 checkpoint, strict monotonic epoch, immutable candidate stage callback before trusted checkpoint commit callback, and receipt only after both succeed. Fault injection covers stage/commit failures, crash before/after anchor update, no fallback on missing/mutated committed blobs. Windows VM2 19/19 policy epoch tests + Clippy PASS. No real OS writer, durable anchor, production reload or physical qualification; see `docs/PHASE12_IMMUTABLE_INSTALL_REVIEW.md`.

> **2026-10-16 Phase12E18c4w (V2 bound policy isolated):** Added 48-byte `CMPBND02` epoch + SHA-256 policy-byte binding, bounded exact-record parser, no-path-reopen/no-backup `parse_bound_primary_from_open_files`, negative same-epoch altered JSON tests and Windows dual protected retained HANDLE test. VM2: 60/60 security library tests + 1/1 Windows Service-package integration; Rustfmt + Clippy -D warnings PASS. Unkeyed hash is not authentication; no independently trusted durable anchor, atomic transaction, qualified real ProgramData root or production wiring. See `docs/PHASE12_BOUND_POLICY_REVIEW.md`.

> **2026-10-16 Phase12E18c4v (isolated epoch transition slice):** Added fail-closed startup epoch equality, commit-first transition receipt, bounded versioned 16-byte checkpoint codec, portable negative tests and Windows retained-HANDLE checkpoint integration test. VM2 Windows x64-emulated native Rust: 10/10 policy epoch tests, 1/1 Service-package checkpoint integration, rustfmt and Clippy -D warnings PASS. Not production-wired; no authenticated durable anchor, policy/epoch cryptographic binding, transactional crash recovery, full Windows ProgramData trust or authorized live reload. See `docs/PHASE12_EPOCH_TRANSITION_REVIEW.md`.

> **Merge scope update (2026-10-16):** Prior “local-only” and “unpublished” entries are historical execution evidence. The current isolated batch can be submitted as a PR after native validation. All production enablement blockers remain open; the legacy Service loader is unchanged.

## Latest local-only Phase 12 security qualification (2026-10-16)

- Unpublished `batch/phase12-policy-origin-qualification`: ProgramData-prefix same-HANDLE strict qualification, retained-handle GetFinalPathNameByHandleW parent/child path attestation, native source program data path rejection for Users-writable ACL, and disposable SCM service harness that executes **the actual Rust test executable under LocalSystem Session0** (not merely a separate C# predicate).
- **VM1 ARM64 SCM LocalSystem:** 6/6 native Rust security unit tests PASS; clean temporary service. **VM2 Windows ARM64 with x64-emulated binaries SCM LocalSystem:** 6/6 native Rust tests PASS; **3/3 Service-package parser integration tests** PASS under SCM LocalSystem; clean services. VM2 Toolchain now installed (Visual Studio Build Tools 2022 and x64 Rust), no GitHub needed for these local native runs. All tests are still isolated; production `load_control_state` is unchanged.
- Subsequent ACL-mask hardening: RED native Windows test demonstrated that an ACE naming SYSTEM with write-only access was wrongly accepted. The retained-HANDLE descriptor now requires READ_DATA/LIST_DIRECTORY and READ_CONTROL (or GENERIC_READ/ALL) for EACH trusted SID; leaf and ancestor negative tests pass on VM1/VM2 and 6/6 native Rust SCM LocalSystem requalification on both. This is still local-only.
- Added same-HANDLE volume serial + distinct file ID ancestry gate, with synthetic mismatch negatives and real HANDLE positive; VM1 and VM2 native Rust 7/7 and genuine SCM LocalSystem 7/7 each. Synology Rustfmt, Clippy and full Rust Workspace PASS. Still no trusted volume root or atomic NT relative-open proof.
- Security review: `docs/PHASE12_LOCAL_BATCH_SECURITY_REVIEW.md`. Not ready to enable because system C:\ProgramData has a nontrivial Users ACL by default, no volume-to-ProgramData atomic relative-handle chain, no durable protected epoch/bootstrapping, no trusted reload or mid-flight Worker cancellation. Keep #477/#479 and clipboard v11 fail-only.

---

## Phase 12 local-first verified leaf / pinned app-subtree proof (unpublished, 2026-10-16)

- Working Mac-only branch `batch/phase12-policy-origin-qualification`; NOT pushed or merged. Independent new Windows Rust leaf opener `open_protected_policy_leaf` retains its OS HANDLE, opens with no sharing and OPEN_REPARSE_POINT, denies directory/reparse/missing/multiple-hardlink file, then reads owner + DACL from that SAME HANDLE using GetSecurityInfo. Owner must be SYSTEM or BUILTIN\Administrators; DACL must be non-null, explicitly allowed only SYSTEM/Administrators with both present, and ACE types/flags/SID lengths bounded (fail-closed). Test-first native VM1 RED missing function then GREEN; VM1 ARM64 and VM2 x64-emulated Windows tests each passed **3/3**: leaf hardlink/reparse, protected owner ACL positive→Users ACE denial→restoration, protected ClassMesh/state ancestor Users ACE denial and junction/reparse denial→restoration.
- Added isolated `PinnedPolicyCandidate` holding ClassMesh root, state directory and authorization file handles, preserving them through a caller-supplied parse callback. Protected root and state directory DACL+owner are checked on their OWN original HANDLEs; protocol clipboard v11 untouched. Windows VM2 `classmesh-service` package integration **2/2 passed**, including actual `DurableAuthorizationState::parse_primary_from_open_file` on retained pinned candidate, and failure on untrusted Users read ACE.
- VM2 tooling repaired locally (VS Build Tools 2022, Windows SDK, Git, Rust x86_64-msvc host toolchain). VM2 is Windows ARM64 running x64 test binaries under Windows emulation; this is not a physical second PC nor native ARM64 proof. VM1 ARM64 ran 3 focused Rust tests. Full service integration on VM1 was blocked by missing clang when compiling ring ARM64; VM2 x64 Windows service-package integration succeeded.
- Further local Windows Rust hardening: fail closed before opening a candidate app root containing `..` parent traversal or a UNC path; tested **4/4 native focused tests on VM1 and VM2**. The pinned subtree case also verifies an in-flight attempt to rename the state directory fails while handles are held. Post-run scan on both guests confirmed **0 remaining temporary test directories** and **0 c4p ProgramData fixtures**. No remote network endpoint was accessed in the negative-prefix test.
- **NOT production qualified**: no pinned/attested volume root or ProgramData prefix beyond the ClassMesh application root, no robust NT native relative-path traversal / directory rename or open preexisting-handle ACL race proof, no protected persistent generation/anti-rollback anchor, no authorized reload, no active Teacher/Worker cancellation, and no actual SCM LocalSystem ClassMesh Service integration. Existing `load_control_state` uses legacy loader; no production call path or clipboard success was changed. Require those gates plus exact-HEAD hosted Windows/Portable CI, structured security review and physical 2-PC evidence before declaring production security. #477/#479 deliberate security gates remain.

---

## Local-First Phase12 Windows retained policy leaf preflight — native code (unpublished)

- Mac local batch commits `203818e`, `cbee67b`, `23bbb48`: Windows-only `classmesh-win32::policy_file_origin::open_single_link_policy_leaf` uses `OpenOptionsExt` with FILE_FLAG_OPEN_REPARSE_POINT, share_mode(0), same retained File HANDLE and Win32 GetFileInformationByHandle to fail closed on leaf reparse, directories and link count != 1. Missing leaf naturally fails I/O. Native Rust test on VM1 **PASS** after initial test-fixture filename correction (original Windows Error 123). Windows VM1 actual focused test reports `rejects_hardlink_and_retains_original_file ... ok`. Synology mirror fmt/clippy/whole workspace GREEN.
- Important limitations: does not check Windows OWNER/DACL of held file, pin/verify every ProgramData ancestor, prove trust against races with previously opened write HANDLEs, or establish protected durable epoch. This function is NOT wired to production `load_control_state` and MUST NOT be mistaken for a trusted file origin. VM2 native Rust test currently blocked by missing MSVC `link.exe` (older VM checkout); its earlier native PowerShell tests do not qualify this new Rust module. `#477`, `#479`, v11 ClipboardRead failure-only and physical 2-PC gates remain.

---

## Local-First Phase12 policy origin batch (unpublished; 2026-10-16)

- Working branch `batch/phase12-policy-origin-qualification` remains LOCAL to Mac checkout, based on merged #507 main `1f499197`; do not infer any GitHub PR/CI from these commits. Current local changes: retained file parser strict malformed/oversize test `e962317`, primary-only refuses absent/malformed primary even when .bak valid `cada0d7`, pure fail-closed monotonic generation decision (NO protected on-disk anchor) `bee7f2e`, Windows native c4p disallowed Users read ACE qualification `100bb65`.
- Synology Rust fmt/clippy/workspace GREEN after the first three commits. Native disposable Windows VM1 AND VM2 c4p test returned `POLICY_UNTRUSTED_READ_ACE_DENIED` on both, and subsequent independent scan reported zero residual `classmesh-e18c4p-*` directories on each VM. This c4p test is non-Service admin-mode security predicate coverage, NOT production verified origin.
- Follow-up local commit `6855ff5` added c4p **parent-directory unauthorized Users READ ACE** negative/restore-positive coverage in addition to file-leaf check. Both VM1 and VM2 returned `POLICY_ANCESTOR_UNTRUSTED_READ_ACE_DENIED` and `POLICY_UNTRUSTED_READ_ACE_DENIED`; independent cleanup found zero c4p fixture directories. Synology mirror full workspace tests, rustfmt, clippy GREEN after pure-epoch and parser tests. This is NOT a Windows Service test.
- Still BLOCKED: production trusted retained HANDLE owner/DACL of entire canonical ancestor chain under LocalSystem, pinned ancestry and cross-directory replacement / TOCTOU / hardlink integrity, persistent independently protected epoch, authorized live reload and Teacher/Worker revocation. Do not wire into production or claim physical two-PC proof. v11 ClipboardRead failure-only; #477/#479 security gates intact.

---

## Phase 12E18c4n — native policy hardlink-origin qualification fixture (NOT production integration)

- From #505 merged main `e14f1133`, plan FIRST `c19e316`. Test FIRST `9ff5df9`: elevated Windows VM1 and VM2 both actually failed with explicit `RED: exact-handle owner/DACL predicate accepts multiply-linked policy inode`. The c4j/C# fixture checked OWNER/DACL and reparse status but missed native hardlink count.
- Follow-up fixture-only implementation `d01f26a` adds Win32 `GetFileInformationByHandle` link count inspection to the SAME already-open handle; both VM1 and VM2 returned `NATIVE_HARDLINK_ORIGIN_DENIED`, exit 0. All fixtures use isolated GUID directories and cleanup in finally. The reviewed c4j source is left unchanged; only the derived c4n test fixture is hardened.
- This is **NOT the ClassMesh Rust Service production file opener**. It does not protect canonical ancestor identity against races, retain an attested HANDLE into `DurableAuthorizationState`, prove privileged stable owner/DACL post-open, enforce protected persistent epoch or implement reload/revocation. Do not claim any production fix from the fixture alone. #477/#479 and ClipboardRead v11 fail-only boundaries remain.

---

## Phase 12E18c4m — disposable SCM ancestor negative tests (VMs qualified; CI pending)

- PLAN FIRST `282d8de`; missing-script RED `9800afb` verified on macOS PowerShell (NOT a native Windows security RED). Implemented separate disposable SCM LocalSystem Session0 probe, added Windows CI Help-only smoke and repaired an observed native Windows Junction cleanup NullReferenceException in `d8f49c4`.
- Native Windows 11 VM2 and VM1 **independently** ran the PowerShell test wrapper elevated; both `SCM_ANCESTOR_POLICY_PROBE_PASS` proving protected policy test directory allow, Users-writable parent denial and test-directory Junction/reparse denial by actual SCM LocalSystem process using existing native same-HANDLE predicate. After fixing cleanup, independently confirmed **0 remaining `ClassMeshE18c4m*` services and 0 `classmesh-e18c4m-*` directories** on BOTH VMs. These are virtual Windows machines, NOT two physical computers.
- Test harness ONLY; no production Service origin reader/path ancestor pinning, policy parse from verified HANDLE, arbitrary ancestor rename and hardlink race protection, persistent monotonic generation, trusted live reload or midflight Teacher/Worker cancellation. Protocol v11 ClipboardRead remains failure-only, #477 intentionally open, #479 section HANDLE secret bootstrap forbidden. Require final same-HEAD hosted Windows Build and Portable Rust success and complete security review before merge.

---

## Phase 12E18c4l — retained open-file parser foundation (IN PROGRESS; NOT production path trust)

- From merged #503 main `4400319d`, plan-first `46fa3a0`, test-first `6c1b476` actually failed on Synology Rust E0599 (no open-file parser), then private bounded `load_from_open_file(File)` refactor `88af974` made the exact focused test GREEN. The test opens a revoked-policy file, renames it, replaces the canonical path with a more permissive policy, then proves parsing of the pre-opened file does **not** follow the replacement path. Existing path-based loaders still delegate to the private file-handle parser.
- This is only the **portable retained-handle parsing primitive**. It performs NO native Windows owner/DACL, ancestor, reparse, file-ID or hardlink attestation and does NOT wire the production ClassMesh Service to a verified OS handle. It does not activate live reload, cross-restart rollback prevention or Worker cancellation. These remain mandatory separately test-first and native Windows-qualified steps.
- Generic IPC v11 ClipboardRead remains failure-only; #477 native RED / #479 forbids section-HANDLE secret bootstrap; no actual v12 clipboard bytes, keys or physical two-PC proof.

---

# ClassMesh Implementation Status

## Phase12E18c4k — actual SCM LocalSystem native test-file owner/ACL/reparse proof (CI pending)

- Plan FIRST bb23674, native test RED 52f33d1 missing SCM probe, real VM1. Created unique isolated ProgramData test binary/dir/file, compiled C# ServiceBase, registered SCM own-process LocalSystem, checked true SCM running PID/StartName plus OS runtime SID S-1-5-18/Session0, executed native c4j exact opened-HANDLE OWNER+DACL and FileAttributeTagInfo predicate INSIDE SERVICE. Positive SYSTEM+Builtin Admin protected policy file/dir, five fail-closed negative witnesses: user-writable file, user-writable parent, untrusted owner, leaf symbolic-link reparse, missing primary. Actual independent Windows 11 VM1 and VM2 SCM_POLICY_PROBE_PASS with stop/delete + cleanup unique GUID subtree. Hosted Windows pipeline only validates Help without elevation.
- Still a disposable standalone TEST SERVICE; production ClassMesh Service not modified and no sensitive data, keys, IPC or Teacher clipboard result touched. No production safe canonical path/ancestor handle chain, actual protected file lifetime across parser/publisher, hardlink/race proof, persistent anti-rollback source, trusted policy reload or midflight Worker cancellation. Requires exact-head fmt/Clippy/workspace and hosted Windows+Portable CI prior to merge; #477 RED, #479 section key forbidden, generic v11 ClipboardRead failure-only.

---


## Phase 12E18c4j — native Windows file owner, ACL and reparse attestation (hosted CI pending)

- Baseline main 4ca8f92 from #501. PLAN first 8b6287f; RED test witness contract 3a2d88b actually executed on VM1 and threw because implementation was missing. Added opt-in disposable script scripts/phase12e18c4j-protected-file-probe.ps1 and wrapper test. Real Windows ARM64 VM1+VM2 (elevated, signed-in non-SYSTEM interactive user) compiled C# Win32 P/Invoke and verified CreateFileW OPEN_REPARSE_POINT, GetFileInformationByHandleEx(FileAttributeTagInfo) and GetSecurityInfo OWNER+DACL on same opened handle for both a new disposable ProgramData directory and canonical test file. Positive ACL with SYSTEM/Admin and correct owner ALLOW; fail-close witnesses for Users-writable file, Users-writable parent, untrusted user owner, symlink leaf reparse, missing file. Test wrapper reports SECURITY_PROBE_PASS; native cleanup reports CLEANUP_COMPLETE. Initial native C# optional-argument signature compile error caught and corrected before final tests. No ClassMesh real auth file modified. Hosted Windows job now validates -Mode Help, no elevated action.
- Proof LIMITS: no real LocalSystem SCM Service token or production open path is involved; returned witness is only from a disposable path owned by current elevated Administrator. Native test does not hold the same authorized handle through a later parse/publish, does not pin every ancestor or verify a SYSTEM-bound trusted path, nor prove signed durable policy origin or persisted monotonic rollback epoch. Strict primary-only candidate load #501 is NOT yet connected to this native path attestation. A future production PR must build an actual Service-owned safe handle + owner/DACL/reparse-checked ancestor and protected durable epoch, test malicious junction/symlink and hard-link / owner / race on Windows before enabling a trusted hot reload. IPC v11 ClipboardRead failure-only, #477 Windows RED and #479 section key bootstrap blocked. Hosted Portable+Windows CI, all workspace fmt/Clippy/tests and security review required before Squash.

---


## Phase 12E18c4i — concurrency-safe conditional policy updates and strict primary-only load (CI pending)

- Baseline main 33c0816f after #500 merged. PLAN-first 2177c2d, RED E0599 for both APIs 9a64735 (Synology cargo 101). CAS publishes whole real AuthorizationStore only if current generation equals expected; concurrent writers can't both win, stale revoked ReadClipboard grant cannot overwrite later policy, error keeps version and permissions unchanged. Removed old unchecked publisher (no production callers), updated earlier tests. load_primary_only rejects absent or malformed primary even with readable older .bak; legacy startup load still preserves interrupted save backup recovery. Metadata bound from already-open File. Synology 10 targeted control and 8 persistence tests PASS. No Windows ProgramData ACL, owner, junction/reparse proof, signing or persisted epoch anchor, no production live reload or instant session/Worker cancellation.
- Scope: in-process optimistic concurrency fence plus strict candidate reader only, not proof of cross-restart anti-rollback or external policy updates. Future separately reviewed native protected durable epoch/owner/DACL/reparse, trusted writer, authorized hot-reload, current-session revoke and physical Windows tests remain OPEN. IPC v11 ClipboardRead remains failure-only; #477 intentionally Windows RED and #479 section HANDLE key/bootstrap forbidden. Exact-HEAD full lint/tests/Windows+Portable CI and security review required before merge.

---


## Phase 12E18c4h — canonical atomic live policy publisher and actual Service read-side hookup (hosted CI pending)

- SOURCE: verified latest main 08f3124 after #499 merged; plan-FIRST commit 7804a96; deterministic real Synology E0432 missing module RED commit 1e74c57. Added versioned canonical LiveAuthorizationStore wrapping one AuthorizationStore Arc in a short-held std RwLock (no lock across async await): snapshot returns consistent immutable principal+credential+permissions generation; publish atomically swaps entire validated-by-caller policy, checks epoch overflow, returns explicit Poisoned/GenerationExhausted instead of stale allow. Tested real Security Principal/ReadClipboard grant, credential revoke, 3 concurrent readers, explicit fault poison and generation overflow. New control-side fixture obtains real dispatched move-only AuthorizedClipboardRead, issues existing ClipboardAuthorityLease, then publishes policy without ReadClipboard and rechecks fresh snapshot: original lease fails, follow-up privileged command fails, replay denied. Old retained snapshots remain stale by design: callers MUST resample. No Worker-supplied grants trusted.
- Actual Windows Service control_runtime now creates a *single* shared store from its durable-loaded state.authorization; takes atomic snapshots for TLS Hello, rechecks peer credential validity on a SECOND fresh snapshot immediately after asynchronous handshake, and re-samples on each incoming control envelope (all existing privileged dispatch paths), rejects revoked credential/principal even for heartbeat or other non-privileged control traffic, plus rechecks presentation feedback. No active production publisher/reloader is connected: durable changes cannot yet be observed mid-flight without new trusted update path, and old snapshot held during an awaited operation cannot guarantee continuous permission. This is neither real v12 authorization, Worker lifetime/pipe attestation, key distribution, clipboard data, payload OVERLAPPED CancelIoEx/drain, Teacher result, nor actual 2-physical-PC test. v11 ClipboardRead remains failure-only; #477 deliberately Windows RED and #479 section HANDLE key blocked. Require exact-head fmt/Clippy/workspace+hosted Windows Build/Portable Rust SUCCESS and security review prior to merge.

---



## Phase12E18c4g — real enrolled Teacher grant and credential policy contract (CI pending)

- Based on actual Service source: its enrolled control_runtime authenticates the Teacher certificate to a stable PrincipalId, negotiates ClipboardText, uses AuthenticatedControlGuard and dispatch_privileged_command to authorize ReadClipboard; the Service currently shares an immutable Arc<AuthorizationStore>, **so real dynamic midflight revocation is NOT yet wired**. New portable classmesh-control ClipboardAuthorityLease accepts the UNIQUE move-only AuthorizedClipboardRead token and typed authenticated session/peer/guard, and fresh security AuthorizationStore references per recheck. It verifies matching control session, stable Teacher principal and credential fingerprint, exact in-flight (control session, original sequence, request ID), protocol, ClipboardText and current ReadClipboard permission. Actual AuthorizationStore tests mutate permissions, Teacher enabled/type, certificate revocation and expiration and verify denial; other negative tests cover wrong session/guard, replaced pending ID, absent state, deadline, monotonic regression and one-shot completion. Denial poisons lease, no clipboard data/wire or v11 success.
- The initial RED was missing source module in real Synology test. First implementation 7/8 targeted green uncovered a failing wrong-Guard-control-session test; added read-only AuthenticatedControlGuard.control_session_id() and explicit comparison; latest targeted tests pending final verification and hosted full Portable+Windows CI. This module DOES NOT refresh production immutable auth store, authenticate v12 Worker, prove Windows OS HANDLE or establish any secret bootstrap, payload ReadFile drain, Teacher result or physical PC E2E. #477 deliberately Windows-RED; #479 section HANDLE prohibited.

---



## Phase12E18c4f — inert Service-owned live-control and dual-grant recheck contract (CI pending)

- Plan FIRST commit 2e06f6b; tests RED commit 7c8f783 produced real Synology missing-module unresolved-import error (exit101). A new, deliberately **unwired** portable Rust policy seam requires the caller to query fresh Service-owned authority on initialization, native pipe connection, before native clipboard read, every bounded fragment and pre-Teacher delivery. It matches all six Worker/control/request identity fields, current native-attested original peer PID/session, live original Worker process, authenticated control and both grants; any missing/changed/revoked state permanently poisons the request. Per-request one-shot, monotonic time/2.5s expiry, max 64 fragments. Synthetic tests cover valid transition, all six mismatches, both grants, decoy native PID/session, dead Worker, control unavailable, lost accessor, time/order/budget/replay and explicit cancellation, and an accessor panic that must poison a pending request before unwinding. No payload or new IPC, Service/Worker integration, authenticated v12, cryptographic key transport, actual current Service authority provider, global replay DB or physical Windows proof is claimed. Legacy v11 ClipboardRead remains failure-only, #477 Windows-RED/#479 section-key blocked.
- Require exact head Synology fmt/Clippy/workspace tests + full hosted Portable Rust and Windows Build CI plus structured security review before Squash. Next separately attach real Service-owned control store and Windows-native Worker handle accessor and prove revocation before considering an independent authenticated key channel, payload cancellation/drain/zeroization and two-PC clipboard E2E.

---



## Phase12E18c4e3 — post-connect original Worker death fails closed (native VM1+VM2, CI pending)

- Test-only opt-in WorkerPipeDeath on Windows ARM64 VM1 and VM2 under genuine SCM LocalSystem Session0. Service creates original OS Worker with WTS/CreateProcessAsUser and native protected first-instance overlapped Named Pipe. Previously admitted OS client PID/session is first verified against *original live owned* Worker process HANDLE/birth/user SID. The interactive Worker naturally exits after a bounded 12-second wait. SCM independently waits for actual original OS HANDLE to become signaled; marks stale once-valid peer status as DEAD_WORKER_DENIED. Observer confirms native live-Worker identity predicate no longer accepts that same PID/session/birth and Service itself remains live; stop/teardown only unique test resources. Native mode EXIT0 VM1 + VM2.
- A C# Add-Type static compiler warning (unreachable false branch) surfaced during VM1 baseline WorkerPipePositive regression, then was fixed using a runtime readonly test-mode boolean without weakening any security assertion. Afterwards WorkerPipePositive/WorkerPipeDecoy/WorkerPipeDeath EXIT0 on VM1 and VM2; before that adjustment Run/Pipe/DenyLocalService/LaunchWorker/CancelConnect all PASS on VM1. Native proof is *test-only* OS process liveness, NOT actual live Teacher authorization or revocation, cryptographic future-v12 handshake, safe key bootstrap, Windows payload ReadFile cancellation/drain, clipboard success or physical E2E. #477 red and #479 section bootstrap blocked; v11 ClipboardRead failure-only. CI/security review pending.

---



## Phase 12E18c4e2 — actual native SCM-launched Worker pipe peer positive and same-SID decoy negative; CI pending

- **Baseline main:** 8bac719e0f23fd9ebfc6c14dfc4135a5b9ab3029 after #495 merged. Test-only helper extends two opt-in modes WorkerPipePositive and WorkerPipeDecoy, reusing disposable SCM LocalSystem Service, current interactive user WTS token/CreateProcessAsUser, protected target SID pipe DACL, pinned live process HANDLE/birth and async ConnectNamedPipe CancelIoEx completion-drain. Real OS GetNamedPipeClientProcessId+GetNamedPipeClientSessionId is compared inside the *actual Service* against its exact launched child HANDLE/PID and interactive session. Observer also checks SCM->child OS process ancestry, TokenUser SID, non-elevated TokenElevation, process+token SessionId and creation FILETIME.
- **Actual Windows ARM64 VM1+VM2:** WorkerPipePositive exit0 (exact legitimate live Worker native client PID, correct session and original birth); WorkerPipeDecoy exit0 (another current SID/session process got native pipe HANDLE but OS-reported PID mismatched trusted Worker, specifically **REJECTED**, not marked authenticated). VM1 original Run/Pipe/DenyLocalService/LaunchWorker/CancelConnect regression modes all exit0. First VM2 attempt lost VMPal Tools during auto-update; reconnected and independently confirmed no remaining test services/processes/dirs before rerunning both VM2 cases GREEN. Only public protected witness, no payload sent, no secrets.
- **Open gates:** Native pipe PID/session plus pinned Service-originated Worker process are OS evidence, but not cryptographic v12 mutual authentication or up-to-date Teacher control, both grants, revoke/replay, key bootstrap, robust process replacement atomicity or production integration. Do not send clipboard bytes. #477 original section HANDLE escalation deliberately Windows RED (#479 blocked); active IPC v11 ClipboardRead failure-only; payload OVERLAPPED ReadFile CancelIoEx completion drain/zeroization and Teacher result UNIMPLEMENTED; actual two physical Windows PCs, GPU/media/classroom/network/performance/accessibility E2E OPEN. Hosted latest-head full CI and security review pending.

---



## Phase12E18c4e1 — real SCM overlapped no-client connect cancellation, native proof, CI pending

- Plan-first 89bf185, VM1 missing-mode RED db3cd6a. Separate Windows 11 ARM64 VM1 and VM2 native CancelConnect exit0: genuine LocalSystem SCM Session0 service creates protected first-instance outbound local pipe, FILE_FLAG_OVERLAPPED, stable unmanaged OVERLAPPED and manual-reset event. ConnectNamedPipe returns ERROR_IO_PENDING 997, 750ms timeout with NO client, targeted CancelIoEx then GetOverlappedResult completion ERROR_OPERATION_ABORTED 995 before freeing OS in-flight resources. Parent confirms pinned SCM Service identity/process still alive and responsive, clean SCM stop, stale pipe denied. Eight consecutive VM1 repeats green 8/8. Existing Run/Pipe/DenyLocalService/LaunchWorker modes VM1 and LaunchWorker VM2 regressions pass. No production code changed.
- This is negative no-client cancellation lifetime evidence, NOT OS client PID-to-launched Worker HANDLE positive, authentication, control/grant rechecks, v12, secret or clipboard payload. Exceptional OS cancellation failure path may still block while draining, so no general bounded-drain or production guarantee claimed. #477 OPEN intentionally Windows RED, #479 section HANDLE forbidden, IPC v11 ClipboardRead failure-only, real E2E two-PC/GPU/classroom/UX/accessibility and payload ReadFile CancelIoEx drain OPEN. Hosted latest-head Portable Rust+full Windows Build/security review pending.

---


Security follow-up before merge: CreateProcessAsUser uses explicit minimal Unicode environment instead of inheriting LocalSystem variables; native VM1+VM2 retest exit0; NEW exact-head CI required.


## Phase 12E18c4d — local native VM1/VM2 GREEN; hosted CI pending

- Real SCM-managed LocalSystem Session0 process calls WTSQueryUserToken and CreateProcessAsUser to launch only a disposable inert interactive Worker. In actual separate Windows ARM64 VM1 and VM2, both test invocations exit0: original pinned OS process HANDLE alive, OS ParentProcessId equals live SCM PID, exact expected TokenUser SID, process and token session>0, TokenElevation=0, creation FILETIME; mismatched Worker PID, session, SYSTEM SID and creation time DENIED. Stopping SCM signals exact pinned Worker HANDLE. Public PID/birth/session witness in SYSTEM/Administrators protected temporary folder; target user has read/execute only, no writable service executable.
- Windows VM1 prior Run, Pipe, DenyLocalService regression modes also PASS after c4d. A combined Service-launched Worker native pipe attempt was RED, and a blocked disposable ConnectNamedPipe test instance was force-cleaned by exact process/service identity. C4d GREEN is strictly launched-process topology, NOT a Worker-to-pipe handshake, cryptographic authentication, new clipboard route, control/permissions or physical PC proof. #477 still OPEN Windows RED, #479 section bootstrap BLOCKED, v11 clipboard failure-only. Require exact-head Portable Rust and full Windows CI plus security review before merge. Safe cancellable real Worker-pipe identity proof, authenticated v12/current grants/replay and payload ReadFile cancellation/completion-drain/zeroization remain OPEN.

---



## Active Phase 12E18c4c — actual denied LocalService OS SID (2026-10-15)

- **GitHub Live main after c4b #492:** cf21bff170ce713831c94109230d31728b750577. #492 both Portable Rust and complete hosted Windows Build GREEN CI run 38645037954, Squash merged. This branch c4c was planned first, then rebased only the planning commit on the new exact main; test-only existing SCM harness further extends Mode DenyLocalService without touching production code or generic IPC.
- **Independent real Windows 11 ARM64 VM1 and VM2 native proof:** a real disposable SCM own-process LocalSystem service created the unique first-instance outbound pipe with protected explicit SYSTEM+target-interactive-user SID ACL and no payload. A second real SCM service running under **LocalService (S-1-5-19)** tried to OpenPipe with GENERIC_READ and was allowed to start only after exact native Win32 ERROR_ACCESS_DENIED 5. The observer independently pinned the wrong service native OS process HANDLE and queried actual TokenUser SID=S-1-5-19, Session0, live PID, separately from SYSTEM and target user; service teardown signaled the original HANDLE. Both VM1 and VM2 passed **32/32 assertions each, exit 0**. Crucially **AFTER** the denied LocalService attempt, the right interactive SID opened the SAME existing System-owned native pipe, matched its reported server OS PID/session, pinned live SCM HANDLE creation FILETIME, denied second first-instance, and denied the stale pipe after stop. Existing Mode Run VM1 15/15 and Mode Pipe VM2 25/25 also GREEN. LocalService received only directory/binary RX, never write; both services own unique names and cleanup.
- **Boundaries:** LocalService is a true different Windows OS identity but runs as SCM service in Session0, **NOT another signed-in ordinary non-admin user or Service-launched interactive Worker**. No native remote-client rejection attempt yet, no real managed Worker process grants/control lineage, no fully atomic trusted Worker PID, no live revocation/replay, no authenticated v12 session or safely provisioned per-request HMAC key. No clipboard data transferred. Original #477 intentionally Windows RED and #479 section-HANDLE key bootstrap BLOCKED. Production ClipboardRead generic v11 remains failure-only. The payload ReadFile CancelIoEx completion-drain/zeroization, Teacher result and physical two Windows PCs/GPU/classroom/performance/accessibility E2E are OPEN.
- **CI merge gate:** Latest-head hosted Portable Rust+full Windows Build AND independent security review required before c4c Squash, Windows hosted executes Help-mode only (native privileged Run/Pipe/DenyLocalService validated on isolated VMs, never in hosted CI).

---


## ACTIVE Phase 12E18c4b — inert cross-session Service-owned OUTBOUND pipe (2026-10-15)

- **Baseline** main 7d3063a5948f0c97c10df6aec04cac462df608d2 after merged #491 (native SCM LocalSystem/Session0). c4a actual VM1+VM2 Windows ARM64 15/15 each, and exact-HEAD hosted Portable Rust + full Windows Build SUCCESS CI run 38643093596.
- **c4b real native evidence before PR CI:** Mode Pipe added to the existing disposable isolated SCM harness, no duplicated service/runtime code and NO PRODUCTION changes. A genuine SCM-controlled SYSTEM service in Session0 creates one first-instance OUTBOUND Windows named pipe with a PROTECTED explicit DACL granting SYSTEM full access and current interactive non-SYSTEM SID read access only, PIPE_REJECT_REMOTE_CLIENTS flag, non-inheritable handle, no payload. In each separate Windows ARM64 VM1 and VM2, elevated interactive client opened the native pipe HANDLE, the kernel reported server PID and Session0, both matched the SCM-owned live original process HANDLE and creation FILETIME; deliberate non-SYSTEM/wrong-session server identity fails, a duplicate first-instance attempt gets expected ERROR_ACCESS_DENIED, and stale pipe opens are denied after service stop. **25/25 native assertions on VM1 and separately 25/25 on VM2**, both exit 0. Original Mode Run regression 15/15 on VM1. A local RED proved path failure (Windows error 161) and was corrected; assertions never lowered, collision now insists on exact error 5. All generated named services/ProgramData directories were removed.
- **NOT PROVED:** this interactive test observer is an **elevated local Administrator** (different SID/session from SYSTEM), not an independently Service-launched non-admin Worker. No wrong-user cross-account ACL denial, remote-machine connection attempt, mutual v12 authentication, current grants/control/replay/death lineage binding, key bootstrap, payload/cancellation/Teacher response or real clipboard E2E. Existing PID-to-OpenProcess acquisition race remains. Original #477 intentionally remains Windows-RED and #479 forbids the section-HANDLE bootstrap; production v11 ClipboardRead failure-only. Physical two Windows PCs, GPU/media/classroom/performance and accessibility OPEN. Require security review, exact-head hosted Portable+Windows CI before c4b Squash.
- **Resources:** both VMPal machines operational, Mac Data ~135 GiB free after authorized cleanup, VM2 limit 85GB, zero VMPal snapshots; older historical low-disk notes below superseded.

---


## Active Phase 12E18c4a — real SCM LocalSystem/Session0 probe (2026-10-15)

- **Baseline** GitHub main 7d2c33428c331b4c9c5f45f60d3eddf4d44b8b08 after merged #490. Native disposable Windows SCM test harness in feature branch feat/phase12e18c4a-scm-native, NOT production runtime.
- **Native VM1 evidence:** a real uniquely named Windows own-process ServiceBase service started via SCM as LocalSystem and was observed from a separately signed-in elevated, non-SYSTEM interactive Windows ARM64 session. Native pinned OS process HANDLE, exact PID and creation FILETIME, real service TokenUser=LocalSystem (S-1-5-18), native process/token Session0, other Worker-side SID and session>0; negative mismatched SID/session/FILETIME and stopped Service HANDLE rejection all passed (15 assertions). Directory containing the temporary executable explicitly ACL restricted to SYSTEM+Administrators before launch; only test service registered/stopped/deleted and temporary files removed.
- **LIMITS:** no actual outbound pipe, separate *Service-launched* Worker HANDLE, restrictive pipe DACL, current Service control/grants, per-request authenticated key transport, or native clipboard payload; VM1 evidence only proves OS/SCM topology and must not be called v12 authentication. **#477 intentionally RED** and **#479 section-key bootstrap BLOCKED**; IPC v11 ClipboardRead remains failure-only. Later gates include cross-session outbound pipe ACL/Worker linkage, worker reincarnation/replay/revocation, safe v12 secret provisioning, CancelIoEx payload completion-drain zeroization, physical two-PC/GPU/classroom/performance/accessibility E2E.
- **Resource checkpoint:** after explicit user-approved VMPal cleanup Mac Data ~141 GiB free, VM1/VM2 snapshots removed; VM2 virtual disk limit 85 GB and no longer over quota. Older no-resize/no-snapshots text below is archival. Validate actual VM2 and hosted latest-head checks before merge.

---

## Verified 2026-10-15 local — merged through Phase 12E18c3e

- **GitHub main:** `968ac652281151413d6dc5fb745d3d1b85a8734e`. #486 docs, #487 `f6bd2ba` non-LocalSystem server test, #488 `31b6cff` pinned server process liveness + OS creation FILETIME and #489 `968ac65` actual already-exited owned process HANDLE rejection are all merged. Hosted exact HEAD Portable Rust AND full Windows Build SUCCESS for #487 (`38636641261`), #488 (`38637534664`), #489 (`38638656877`); Synology Windows ARM64 cross-target check + rustfmt/Clippy -D warnings/full workspace GREEN. VM1 real Windows ARM64 #488 native 8/8 plus 20 serial repeats 160/160 PASS, then VM1 re-suspended. #489 native VM1 not run; Windows hosted x64 test successful.
- **Unimplemented/blocked:** actual privileged System Service Session0→interactive launched Worker and independently authenticated per-request key/bootstrap to future v12, cancellation-safe OVERLAPPED payload ReadFile, zeroizing Teacher result. Test-only same-user token/PID/timestamp evidence alone is not authentication, and PID→OpenProcess race persists without trusted HANDLE ownership. #477 remains OPEN/Windows RED; #479 forbids section-HANDLE key bootstrap after proven writable escalation. Production v11 ClipboardRead still failure-only. VM2 over 56GB guest limit suspended; Mac ~12GiB free. Physical Windows two-PC, GPU/media, classroom/performance, accessibility and real clipboard E2E OPEN.

---


## VERIFIED CURRENT — 2026-10-14 after #485 (v12 not production)

- **GitHub main:** `61f02365cf70baddc9e367f1b25b89a43d8c99a7`; PR #484 Squash merged `1f4c534` after exact-head full hosted CI `38617974874` SUCCESS for Portable Rust and Windows Build; PR #485 Squash merged `61f0236` after exact-head `38619466224` both SUCCESS. Real separate same-session Windows child probes OS-reported outbound server PID/session and requires wrong-PID denial (#484), then native bounded TokenUser SID retrieval and wrong-SID denial without logging SID bytes (#485). Local Synology Windows ARM64 cross-target compilation, fmt, Clippy -D warnings, full workspace tests PASS.
- **Not authenticated v12:** These inert same-user tests do not prove System/Session0 cross-session Service identity or launched Worker ownership; TokenUser SID and OS PID alone are insufficient against PID reuse/replacement without a stable handle and current trust binding. No key, secret, clipboard bytes or generic IPC v11 changes; Service→Worker bootstrap, v12 negotiation and cancel-safe OVERLAPPED payload read remain UNIMPLEMENTED.
- **Security block:** #477 remains OPEN/Windows RED due to actual FILE_MAP_READ handle escalating to writable for a PAGE_READWRITE section; never lower test expectations or use this section-key route (#479). VM2 56.7/56GB guest disk limit suspended, Mac ~16GiB available; no new VM native privileged cross-session proof. Two physical Windows PCs, GPU/media, classroom/network, accessibility and actual clipboard E2E OPEN. Active v11 ClipboardRead failure-only.

---



## CURRENT VERIFIED — 2026-10-14, Phase 12E18c2g completed, key bootstrap BLOCKED

- **GitHub main** `6d6b71a0c596eecd010121b36d6ca526813dd2d6`; #480, #481, #482 merged with exact-head Portable Rust + full Windows Build successes (runs `38601169040`, `38602651786`, `38603907410`). Native Windows evidence: `PAGE_READONLY` at **section creation** denies writable mapped views even after HANDLE promotion in one same-session child (#481); restricting only an existing mapped view via `VirtualProtect` does **not** restrict the original `PAGE_READWRITE` object's new writable views (#482). All used public inert/zero bytes.
- **BLOCKING SECURITY FAILURE remains RED:** #477, run `38594235925`, Windows Build FAIL because the same-session child re-duplicated its `FILE_MAP_READ` HANDLE with `FILE_MAP_WRITE` and obtained a write-capable mapping to a `PAGE_READWRITE` object. Not merged or weakened. Section-based real key bootstrap NOT authorized; see #479 and `docs/PHASE12E18C_BOOTSTRAP.md`.
- **Current production:** IPC v11 ClipboardRead unavailable/empty. No Service-to-Worker v12 HMAC key transfer, authenticated native v12 clipboard read, cancellable zeroizing payload/Teacher result; no privileged LocalSystem→interactive Worker or physical two-PC/GPU/classroom/UX/accessibility proof.
- **Next:** an independently authenticated and narrowly ACL-restricted Service-owned outbound v12 bootstrap *design/probe*, then native privileged cross-session positive/negative evidence, current grants/control anti-replay and independent security review before considering any key. Mac offline, VM2 virtual disk above quota; do not resume/resize VM2 as workaround.

---

## SECURITY BLOCKER — verified 2026-10-14

- GitHub `main=507518d057b4e2a6ec4ff1c5429dd311ef2ecffe`. **PR #477 OPEN, Windows Build RED** at run `38594235925` (Portable Rust SUCCESS): actual same-session native Windows child could re-duplicate its read-only HANDLE to a `PAGE_READWRITE` section asking for `FILE_MAP_WRITE` and successfully create a writable mapping. The direct read-only handle mapping check in #473 was insufficient. Hard gate **failed**; do not weaken tests, merge the red PR, or claim cross-user privilege escalation. Track [#479](https://github.com/faariis7/ClassMesh/issues/479).
- **No approved per-request key bootstrap:** section HANDLE-only integrity assumption is blocked. Compare OS-identity-attested, independently authenticated outbound v12 channel and safe object protection only after strict native negative/positive evidence and independent review. Production IPC v11 ClipboardRead remains failure-only; no live v12 payload or Teacher text response.
- **Next:** threat-model review and inert-only Windows experiments; privileged Session 0→Worker, revocation, key lifecycle, VM2 disk (56.7/56GB) and Mac Data ~12GiB free, physical two-PC/GPU/classroom/accessibility gates remain OPEN.

---

## LIVE VERIFIED — 2026-10-14 after #474 (authoritative checkpoint)

- **GitHub Live:** `main=bdcc88b1f01f836d9c6e1d2a3f02de1c0d63e8eb`, **no open PRs**. #473 (read-only inert pagefile mapping in an actually launched *same-session* child; exact-head CI `38556156734`) and #474 (wrong-target decoy-child mapping fails; exact-head CI `38557805601`) are **merged** with both hosted Portable Rust and Windows Build SUCCESS. Previously merged #463/#464/#466/#468/#470/#471/#472 are not pending tasks.
- **Current work:** Phase **12E18c3** cross-session **security qualification**, **not** production key bootstrap. Same-session inert HANDLE/mapping tests do not validate LocalSystem/Session 0 → interactive Worker transfer, SID/privilege isolation, privileged attacks, revocation, key ownership or a real Service process. See `docs/PHASE12E18C_BOOTSTRAP.md`, Issues #465 and #328.
- **Runtime boundary:** generic Worker→Service IPC v11 minor 11; ClipboardRead returns **unavailable with empty text**. Future v12 named-pipe peer attestation, current controls/grants and HMAC proof are isolated/inactive. No provisioned per-request shared key, authenticated session exchange, cancellable zeroizing overlapped *payload read*, authorized native Worker text read or one-shot Teacher result. Do **not** treat successful connection cancellation or test-only HANDLE duplication as delivery of clipboard text.
- **Next (strict order):** privileged native cross-session *inert* positive/negative and HANDLE lifecycle evidence; reviewed selection of authenticated per-request Service→Worker key bootstrap; exact-v12 negotiation/HMAC/live grants/replay attachment; bounded cancel/drain/zeroize sensitive payload read; Worker Unicode read and Teacher response; VM E2E and separately physical 2-PC/GPU/classroom/Wi-Fi/monitoring/adaptation/accessibility qualification. Exact-head Windows+Portable CI and security review for each small PR.
- **Resources/blocked:** Mac Data approximately **13 GiB free / 97% used**; VM2 is **over** VMPal 56 GB disk limit (56.7 GB used), suspended; VM1 suspended. Do not resume/resize VM2 or remove snapshots before non-destructive storage remediation. Privileged cross-session qualification and all physical acceptance gates remain OPEN.

---

## LIVE VERIFIED — 2026-10-14 (supersedes previous snapshots)

- **main** `8741f88adc1fd9c7b98459dfb07454692016523c`: PR #470 Windows-only inert HANDLE duplication into a separately launched child, same-session round-trip proof (hosted `38548912813` Portable/Windows GREEN), squash `b807d465e980b7207712975b33569dcf36ef5e92`. PR #471 inactive HMAC Service v12 challenge live-authority/grants issuance (reconciled head `97d5df423f3931c04bbdf6ba8db3300e84838cf3`, full hosted `38553728969` green, Synology fmt/Clippy/tests green, security reviewed), squash `8741f88adc1fd9c7b98459dfb07454692016523c`.
- **Active production unchanged:** IPC major/minor still v11 for generic control; ClipboardRead returns unavailable/failure-only. Existing isolated v12 native named pipe, live Worker HANDLE admission, current control policy callback and challenge MAC/grants are **inert security prerequisites**, not a native authenticated clipboard path. No real Service→Worker key bootstrap, zeroizing/panic-safe OS payload I/O, Teacher plaintext result or native clipboard E2E.
- **Current Phase 12E18c:** qualification before selecting/implementing a Service→launched-Worker per-request key transfer. Same-session event duplication #470 is NOT proof that Session-0 LocalSystem can securely bootstrap an interactive Worker. Wrong-target denial, mapping lifetime/revocation, privilege boundary, impersonation/identity, handle re-use and cancellation/replay must pass native negative tests before any exposure. No unproven key/handle over v11 or logs.
- **Physical and resources OPEN:** Mac Data ~13 GiB free, 97% used; VM2 last exceeded 56GB configured virtual limit; no VM resume/resize/snapshot deletion without resource remediation. Two physical Windows PCs, GPU/media, classroom and accessibility/teacher experience remain OPEN. Use exact-head hosted Windows+Portable CI and independent security review for test-only next PR.

---

## VERIFIED 2026-10-14 — Phase 12E18b merged, 12E18c design only

- **Live main:** `d3f1daa9df92aa490cdd71a3f5aec86d1a5e4064`; #468 merged (Squash) after exact-HEAD `d994700` hosted run **38544709117** reported Portable Rust **SUCCESS** and complete Windows Build **SUCCESS**. Earlier #463/#464/#466/#467 merged. Security commentary and explicit no-production gate in PR #468 and Issue #465.
- **Isolated security primitive:** future-v12 OS-random Service challenge nonce, per-request 32-byte caller-provisioned key, domain-separated ring HMAC-SHA256 transcript with exact version and six fields, replay/clock/expiry/permission checks, live Service policy callback, owned nonce/key zeroization; 11 green challenge tests × 30 repeated runs = 330 passing. Synology workspace fmt, Clippy -D warnings and tests pass. This is an **inactive prerequisite only** with no production caller.
- **Current 12E18c:** documented `docs/PHASE12E18C_BOOTSTRAP.md` alternatives and mandatory native cross-session positive/negative tests before any key bootstrap is selected. Windows Session0→Worker session handle inheritance is not assumed. No actual key provisioning, on-wire negotiation, reliable cancellation-safe payload read, Worker→Service text or Teacher result. `ring`'s internal transient HMAC key-expansion memory zeroization is **unproven**; do not claim comprehensive secret erasure.
- **Blockers/open physical gates:** VM2 VMPal 56GB cap exceeded and ~14GiB free on Mac; VM1 and VM2 suspended, so only hosted Windows and Linux Synology tests on this PR. Native clipboard E2E, separate physical Windows PCs, GPU/media, classroom/network/performance/accessibility OPEN. Active generic IPC `IPC_VERSION_MINOR=11` ClipboardRead is still failure-only.

---


## Phase 12E18b in progress — 2026-10-14 (local verified, hosted CI pending)

- GitHub `main` at branch point `4cb0d5551d0bae866212e654a86e4e1bece20543`: #463, #464, #466 and #467 already merged; no need to repeat Phase12E17. Isolated branch `feat/phase12e18b-v12-hmac-gate` adds future-v12 Service challenge and one-attempt HMAC-SHA256 request proof with OS CSPRNG nonce, explicit major/minor, six-part Worker/control request binding, key/nonce clearing, deadline and trusted current Service-grants accessor. Proof is **NOT** a native channel or a production authorization token.
- TDD: plan first `8d609ea`, tests RED compile before production implementation `2086543`. Linux/Synology exact local workspace `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` **PASS** after additional tampering and cross-request negative test. Windows hosted exact-HEAD CI and security review gate **PENDING**; no PR merge claimed here.
- Important threat boundary: 32-byte per-request HMAC key must be securely generated and provisioned by Service to only the launched Worker via a future trusted channel; that producer/transport and actual v12 handshake are **NOT IMPLEMENTED**. `IPC_VERSION_MINOR=11`, ClipboardRead failure-only; no clipboard plaintext is sent, received or displayed. VM2 still suspended at disk quota; VM1 suspended; local VMs are NOT evidence for this branch. Physical two Windows PCs, GPU/media/classroom and accessibility gates remain open.

---


## LATEST VERIFIED LIVE CHECKPOINT — 2026-10-14 after PR #466

- **main `186a592927561775063ecd22ec014e3fddbc537d`**, with #463 bounded/CancelIoEx-drained overlapped future-v12 native **connection**, #464 actual OS-peer + launched Worker HANDLE and six-field control binding, and #466 double-check of **current Service control** with native disconnect on revocation **merged**. Exact-head hosted #466 run #38518184041 **Portable Rust + full Windows Build SUCCESS**; native VM1 44/44, VM2 independent Windows ARM64 44/44; Synology full workspace fmt/Clippy/tests green; security reviewed.
- **Production is still v11 minor 11**, authorized ClipboardRead returns unavailable/empty. The isolated v12 pipe can be allocated, admit a native OS peer, and reject a stale/revoked Service control but is **NOT** connected to a fully authenticated, negotiated, permissioned sensitive payload read. One cannot infer current Service authorization from a caller-provided constant closure, a pipe name, or OS PID.
- **Remaining #465:** independent Service-issued v12 challenge and explicit version-negotiation, current authenticated ClipboardText and ReadClipboard grants at each stage, strict replay/cancel/deadline, owned OVERLAPPED **payload** read and CancelIoEx completion drain **before** wiping in-flight memory, zeroizing buffers and Worker→Teacher one-shot result; real VM2 cross-process Unicode/native clipboard E2E and physical two-PC/GPU/classroom/performance/accessibility gates all OPEN. No secret on legacy v11.

---

## VERIFIED CURRENT STATE — 2026-10-13 (supersedes historical snapshots)

- **main** `32948d2cacebce43cd4e8e3a72ba785e81c28f79` with #455 and #456 merged. #455 dormant future-v12 exact Worker/Service/control admission. #456 makes Win32 OS-observed `PipePeer` opaque (private numeric fields/read-only accessors), tests Windows and forbidden safe external construction. Both exact-head hosted Windows Build and Portable Rust green; #456 run #38463123344 fully SUCCESS.
- **Open PR #457:** head `b79c0814cb6a54d5609cef14ce1e586bfb3d669b`, Windows-only opaque peer bridge, raw numeric API crate-private and Service PID from current process. Local Synology fmt/Clippy/workspace green; exact-head CI #38465284537 pending at this checkpoint. No merge claim until hosted CI both green.
- **Live IPC:** v11 minor 11, authorized ClipboardRead still returns unavailable/empty. No production v12 secret path, real authenticated native sensitive pipe, bounded/cancelled OS reads, live Worker content transfer, Teacher result or Windows VM/physical E2E. All physical/performance/visual-accessibility/2-PC/GPU/classroom gates OPEN; see Issue #328.
- **Next:** enforce launched `SessionProcess` HANDLE liveness before/after exact OS peer checks, create dedicated ACL local overlapped sensitive pipe, authenticated explicit v12 version and per-fragment grants, zeroizing pending/late/cancelled reads and authenticated one-shot Teacher response. Never use PID-only as authentication or legacy generic v11 decoder for secrets.

---

## VERIFIED STATUS — 2026-10-13 (newer authoritative GitHub Live checkpoint)

- **Main:** `75e0e7aec332bad95e44028c5c80908699cb5863`; PRs **#448–#453 merged**. #449 handoff reconciliation; #450 fixes the Windows UDP loopback test-only port bind race; #451 rejects pre-clipboard control wire (<0.3) in inactive v12 Teacher response; #452 enforces current ClipboardText capability and ReadClipboard permission at Service sensitive ingress registration and each fragment, canceling/zeroizing on revocation; #453 reserves an independent, six-field exact-bound v12-sensitive **pipe address only**. #450–#453 passed full exact-head hosted Portable Rust and Windows Build CI and reviews. #452 Synology: 110 Windows-runtime lib unit tests, fmt, workspace Clippy and tests passed. #453 Synology: 8 win32 lib tests, fmt, workspace Clippy and tests passed.
- **Production remains v11 minor 11 and failure-only:** authorized Worker ClipboardRead returns `available=false`, empty text. No live v12-sensitive pipe, handshake/version negotiation, Worker native success or Teacher real clipboard text response. #453 address is not a credential or OS peer authentication.
- **Next:** dedicated LOCAL named-pipe creation under intended-user+LocalSystem ACL, verify OS-observed Worker PID/session plus generation/current authenticated control and grants, authenticated v12 negotiation; bounded cancellable overlapped Windows read and zeroizing ownership, exact sequence/replay/timeout and Teacher delivery, then Windows VM2 and physical qualification. A 2500ms in-memory inbox deadline alone cannot interrupt synchronous `ReadFile`.
- **All physical gates OPEN:** 2-PC #3, interactive 6F #108, 7D/H #153, 8D #276, 9F #281, 10G #288, Phase12B4b/12C4/12D/12E and visual accessibility/native ClipboardText E2E. Hosted CI does not qualify physical hardware. See Issue #328.

---

## PRIOR VERIFIED STATUS — 2026-10-13 (archival snapshot)

- **Main:** `64168439483846ad44d16b4152c23d026fc3bd21`. **Merged:** PRs **#413–#446** plus **#448** (isolated Teacher serializer, exact-head CI #1783 both jobs green, security review recorded) (Phase 12E clipboard). #445/#446 improve reserved-v12 zeroizing encode/decode to avoid secondary secret plaintext allocations; this remains a dormant wire path.
- **Documentation:** PR **#449** supersedes prior docs PR #447 (the branch carrying this verified snapshot); **feature PR #448 has now merged** for an isolated future-v12 authenticated and redacted/zeroizing **Service→Teacher ClipboardReadResponse serializer**, exact HEAD `15f0efcc4db5ae73236941b63ac3ade88f28a2d0`, CI **#1783 Portable Rust+Windows Build SUCCESS**. No production clipboard text path is activated. PR #449 needs fresh green exact-head CI; earlier run #1789 Windows Test failed an unrelated protected-unicast loopback socket bind (WSAEADDRINUSE 10048).
- **Live behavior:** Active Worker→Service IPC **v11 minor 11**, `ClipboardReadResponse { available: false, text_utf8: "" }`. **Do not claim real ClipboardText read success.** Isolated future-v12 zeroizing transport/codec, native Unicode adapter, anti-replay, Service inbox and Teacher encode boundaries still require explicit session/version negotiation, sensitive named-pipe routing, exact identity+sequence checks, cancellation/timeout, and end-to-end Windows validation.
- **Next:** review exact-head #449 after reconciliation and harden Windows UDP loopback port-collision regression in a separate small PR; then implement and test authenticated v12 Worker→Service sensitive path, then guarded native Worker read and Teacher result; record CI and VM2 evidence; separately qualify real hardware. See `docs/WORK_PLAN.md` Active execution checkpoint and Issue #328.
- **Physical gates:** ALL OPEN until proof: two-PC #3, interactive 6F #108, classroom 7D/H #153, Wi-Fi 8D #276, monitoring 9F #281, adaptive network 10G #288, Phase 12B4b/12C4/12D/12E physical/UX/security. Archived dated notes below are not current state.


---

> **Verified current checkpoint — 2026-10-13, main `bc5974a604b1d7d7e5aa7def2a7d93298b6e8390`:** Phase 12E PRs **#413–#446 merged**. #445 removes an intermediate secret plaintext copy in reserved-v12 frame decoding; #446 removes the intermediate encoded payload allocation from the reserved-v12 frame encoder. **#448 is open and in CI** for an isolated, version/identity/permission-gated zeroizing Service→Teacher ClipboardReadResponse serializer; do not claim merge or production activation. Currently deployed command flow still uses **IPC v11 and returns `ClipboardReadResponse { available:false, text_utf8:"" }`** after its authorized Worker request. Win32 Unicode read/write adapters, sensitive v12 result owner/stream, Worker replay guard, single-flight Service inbox and Teacher response builder are **isolated prerequisites**, not yet wired into live Worker/Service pipes or Teacher UX. Implement explicit authenticated v12 negotiation and safe secret transport, then test lifecycle/revocation/timeouts on Windows VM and separately physical classroom machines. No two-PC, media/GPU, accessibility or live clipboard acceptance gate is closed. Older checkpoint lines below are archival.

> **Verified implementation status — 2026-10-12 Saudi local, GitHub Live authoritative:** `main` at `bd8ed6f6257fc3aed2797080f6bdb85498a0d058` contains merged clipboard PRs **#413–#437**. #436 identity-bound v12 Worker text-frame send helper and #437 bounded/zeroizing one-shot Service sensitive inbox both passed exact-head Portable Rust and Windows Build CI and merged. Native Win32 clipboard read and UTF-16/UTF-8 zeroizing codecs exist in isolated units, but **active production v11 Service→Worker clipboard read still yields only unavailable**, and no sensitive text crosses the authenticated pipe or reaches Teacher yet. **Open at this checkpoint:** docs PR #438; no other PR in checked #413–#438 series. Future implementation must negotiate v12 separately, bind native Worker read to authorized control requests, hand off an exact one-shot sensitive Service result, and deliver a validated response to Teacher without secret-bearing generic IPC or logs. Physical 2-PC, classroom, GPU/media, device-control, accessibility and real end-to-end clipboard acceptance gates remain OPEN. Earlier checkpoints below are archival.

> **Verified GitHub Live checkpoint — 2026-10-12 (Saudi local), replaces older dated statements below:** At main `7fa8b1a59198da86eaf899bf1cf21e280745ae98`, Phase 12E clipboard PRs **#413–#427 and #429 are merged**. Implemented groundwork includes guarded clipboard permission/capability authorization, Worker metadata-only read dispatch and failure-only result, bound single-flight correlation, bounded Unicode read/write conversion with zeroizing owners, no-interior-NUL validation, and **isolated (not activated) v12 sensitive read-success payload/frame encoders**. Earlier notes calling PRs #413–#427 pending are **historical** and not current. As of this checkpoint, PR **#428** (hosted Windows cache) and PR **#430** (reserved v12 zeroizing clipboard read-success stream decoder) are open, CI pending; consult their exact live heads before action. **Explicitly not complete:** native Worker Windows clipboard read/write, Service receipt of *sensitive success text*, Teacher clipboard controls/UX, real authenticated end-to-end clipboard exchange, cross-machine acceptance. The v12 success path is not active in the existing v11 generic IPC decoder. **Physical two-PC, GPU/media, classroom, device-control and accessibility acceptance gates remain OPEN.** Do not claim production readiness based solely on Rust/Windows CI or a single ARM64 Windows VM smoke. GitHub Live is authoritative; Phase 12E progress also tracked in Issue #328.

> **Verified current state (2026-10-11, supersedes earlier checkpoints below):** Main `f32039f4b8dd893fa18e409bdfe5e1fc9b495d67` includes merged Phase 12E3a PR #410 and documentation/first-VM evidence PR #412. **Proposed only, not on main:** PR #413 (12E3b portable injected clipboard read/write seam) passed local 199 `classmesh-control` tests, fmt/Clippy and CI #1659 (Portable Rust + Windows Build both green). PR #414 (opt-in responsive Teacher main-window check) passed CI #1661 (both jobs) and exact-artifact Windows 11 ARM64 **VM2** runtime validation: bundle indexed/integrity checked, the strict window gate correctly failed before x64 VC++ runtime was installed, then succeeded `main_window_observed=true` / Session 1 after Microsoft-signed VC++ x64 v14.51.36247.00 install; default mode preserved `main_window_observed=null` in evidence. See PR #414 and Issue #411 comments for artifact IDs, SHA-256, timestamps and snapshot. **Not implemented/qualified:** actual Clipboard Service/Worker execution and authenticated result delivery, Teacher clipboard UI, real staged FileTransfer source/transport/results, GUI accessibility acceptance, or multi-PC/physical media/network gates. Keep physical issues OPEN. No unreviewed PR is considered merged.


> **Follow-up evidence (2026-10-11, after #409):** PR #409 merged `316067a` after CI #1652 passed Portable Rust + Windows Build. Phase 12E3a opaque clipboard dispatch-token PR #410 (`0e7c1ae`) is **IN CI #1653; not yet merged** in this checkpoint. VMPal 0.69 Windows 11 Pro ARM64 VM first-launch of the exact x64 Teacher artifact exposed missing `VCRUNTIME140.dll`; after a verified Microsoft-signed VC++ redistributable installation, the same artifact showed an interactive, responsive Session 1 Teacher window. Classroom, Focus, Presentation, Diagnostics and Device Actions empty-state navigation observed; this proves **single-VM launch/visual empty states**, not authenticated Teacher/Student operation, real FileTransfer or physical GPU/network acceptance. Packaging prerequisite is tracked in Issue #411. Agent skill PR faariis7/agent-skills#5 is merged `a4bead8`. See `docs/AGENT_HANDOFF.md` for evidence and next action; historical physical gates stay OPEN.

> **Verified GitHub checkpoint (2026-10-11, main `780d7ec`):** Phase 12E1 (#407) and E2 (#408) are MERGED; PR #408 head `0a6a65a` passed CI #1650 (Portable Rust + Windows Build), and merged-main CI #1651 passed both jobs. Clipboard protocol bounded validation and central ClipboardWrite dispatch reuse are implemented only; clipboard Service/Worker execution, read-response transport and Teacher UI are **NOT** complete. Phase 12D4b live candidate producer/authenticated Teacher transport/result integration and exact-artifact interactive qualification remain OPEN. **Next executable work:** inspect the existing Phase 6E clipboard dispatch/Worker seams; add one test-led, capability- and permission-gated production integration slice, with explicit failure/correlation tests. See `docs/AGENT_HANDOFF.md` for current handoff. All prior physical/hardware gates remain OPEN. This checkpoint supersedes older Current/Next rows below.

> **Live addendum (2026-10-11):** Phase 12D protocol, Service routing and Windows inbox/outbox readiness through D4a8 are merged. Teacher UI contracts and guarded actions D4b1–D4b5 are merged (#400–#405, latest #405 CI #1642 green; merge `d4385e1`). These are **code/hosted-CI completion only**: there is no claimed live staged-file producer, real end-to-end Teacher transport/result handoff, or exact-artifact physical Windows UI/transfer evidence. Retain all historical physical gates including Phase 4/6F/7D/7H/8D/9F/10G and 12B4b/12C4 as OPEN. Next: safely connect existing authenticated control seams, then qualify on connected Windows hardware. This addendum supersedes older Phase 12 entries.


Last updated: 2026-10-11

This file distinguishes **implemented code**, **hosted-CI validation**, **real-hardware validation still required**, and **future product work**. Architecture documents must not be read as claims that every planned feature is already production-ready.

## Current baseline

`main` includes Phase 4 implementation and qualification tooling through PR #31, Phase 5A from PR #33, Phase 5B from PR #36, Phase 5C1 from PR #39, Phase 5C2 from PR #40, and the Phase 5C3 v0.2 enrollment wire contract from merged PR #41.

Phase 4 physical acceptance remains pending. Issue #3 must remain open until two physical Windows PCs pass the documented qualification.

Phase 5 is complete under Issue #32 through PR #107. Phase 6 implementation is complete through 6E under Issue #108: authenticated input/lifecycle/secure-desktop handling is merged; the focused interactive media path now includes measured and Service-owned H.264 capability evidence/cache validation, peer-bound UDP stream dispatch, production Worker H.264 sending, profile adaptation, and bounded authenticated NACK/keyframe recovery through PR #145 (CI #619 green); the typed bounded clipboard skeleton is merged in PR #116. Phase 6F remains a physical interactive-control validation gate and is not satisfied by hosted CI.

Phase 7 software implementation is complete through 7G: the live protected multicast sender/receiver path, authenticated group-media security, bounded unicast outlier fallback and coordinated/rate-limited recovery are merged through PR #272. PR #273 adds the CI-tested Phase 7H evidence harness and qualification bundle. Physical 7D multicast viability and 7H classroom-scale evidence remain open and cannot be closed by hosted CI.

Phase 8 software comparison/tooling is complete through PR #280. PR #279 provides comparable direct-unicast and dependency-neutral relay synthetic baselines using one encoded rendition and bounded per-receiver queues; PR #280 provides the physical Wi-Fi evidence harness and qualification bundle for 5/10/20/30 receivers. The production Wi-Fi strategy remains deliberately unselected until reviewed physical evidence exists.

Phase 9 monitoring-grid software is complete through 9E, with 9F qualification tooling merged in PR #287. The monitoring path is bounded to low-resolution 2–5 FPS thumbnail work, reuses the GPU-native Worker encode path, suppresses unchanged work with bounded heartbeat freshness, keeps Teacher fan-in bounded/latest-only, and promotes a selected student into the existing interactive path rather than creating a duplicate full-resolution monitoring stream. Classroom-scale physical qualification remains pending.

**Phase 10 Service telemetry diagnostics checkpoint (2026-10-21):** Software #595 and #596 are merged on main; the Service now bounds partial telemetry frames by two seconds and executes the expiry check on the authenticated Worker poll. The candidate `feat/phase10-service-telemetry-feedback-outbox` adds a one-slot, latest-only Service-owned admitted-counter interval handoff after genuine lifecycle, wire/replay, service monotonic-time and counter checks. Baselines are withheld; invalid/stale reports, revocation and Worker replacement discard pending data. A separate direct ingress spoof regression is captured by TDD. The candidate **does not** activate a new Windows IPC pipe, authorize a Teacher, emit a Teacher message, derive network loss/RTT or qualify the physical 10G gate; exact-head CI and Windows checks must precede any merge.

Phase 10 adaptive networking is active under Issue #288. PR #289–#293 have merged the versioned receiver-health sample, stateful per-receiver quality controller, independent cohort planner, physical-gated transport/topology seam, and recovery/latest-frame-wins integration. PR #294 merged evidence-gated optional rendition/SFU eligibility, and PR #296 merged the adaptive-controller synthetic benchmark plus physical evidence harness/qualification bundle. Phase 10 software/tooling is complete; 10G physical execution remains pending and cannot be inferred from CI. Hosted CI must not turn pending Phase 4/7/8/9 physical gates into selected production defaults. On 2026-10-21 the identical CI x64 adaptive benchmark ran successfully under x64 emulation on two different ARM64 Windows 11 VMs (24H2/25H2), with 5/10/20/30 synthetic receivers × 30 rounds, no physical qualification/default selection. The retained outputs and SHA-256 index are in `docs/evidence/phase10g-vm-20261021/`. During evidence review a concrete traversal identifier (`..`) was accepted by the existing 10G physical manifest helper on VM2; the separate `fix/phase10g-physical-evidence-ids` branch adds native RED/GREEN receiver-ID and manifest validation regressions and strict single-component Windows evidence naming. This evidence does NOT close Issue #288.

Phase 11 Teacher UI is active under Issue #298. PR #300 merged the bounded framework-neutral classroom/device-list view model, PR #301 merged the bounded latest-thumbnail monitoring-grid projection, PR #302 merged the focus/remote-control projection that delegates interactive promotion/resume to existing engine coordinators, PR #305 merged presentation start/stop plus stream-state/engine-counter projection on the existing exact-bound Teacher video lifecycle, and PR #308 merged detailed per-device diagnostics plus typed quality/media-path override validation using existing engine contracts and physical gates. PR #311 merged 11F1: the production Windows `eframe/egui` 0.32.3 shell/framework boundary, typed navigation/selection messages/actions, Windows-only UI executable, release-build CI gate and explicit Rust 1.85 Teacher UI validation. Pre-existing dependency-graph MSRV violations discovered by that gate were corrected in prerequisite PRs #312 and #313 without changing persistence/media semantics. PR #315 merged 11F2: the Windows shell now renders the bounded 11A/11B classroom/device-list and monitoring-grid projections directly, authoritative selection remains in `TeacherClassroomViewModel`, control/media status remain independent, and no decoder/network/capture/media-policy ownership moved into egui. PR #317 merged 11F3a Focus: the shell consumes the existing 11C focused-device projection, emits typed interactive/resume actions with source identity captured at click time, uses a one-item bounded pending-action seam, and delegates application back to the existing monitoring/promotion contract while failing closed on stale selection or missing interactive context. PR #319 merged 11F3b Presentation: the shell renders the existing 11D presentation state/raw metrics, Start requires a prepared engine-host runtime context, Stop captures the exact binding at click time and fails closed if it changes, and actual lifecycle mutation remains outside egui through the existing view model/lifecycle. PR #321 merged 11F3c Diagnostics: snapshots are projected through the bounded/validated 11E model before UI storage, override drafts remain explicit rather than implicit defaults, source-bound actions fail closed on stale selection, and every override is revalidated against live `TransportTopologyEvidence`, so unresolved physical transport/topology gates remain blocked. PR #323 merged 11F4a: Windows CI now publishes the exact release `classmesh-teacher-ui.exe` in a dedicated `classmesh-phase11f4-teacher-ui-windows-x64` bundle with a generated SHA-256 index, CI-side bundle validation, and a bounded PowerShell smoke helper that rejects Session 0 and keeps launch evidence separate from visual/accessibility conclusions. The helper's `Help`, `IndexBundle`, and `ValidateBundle` paths also passed on the connected Windows VM under Windows PowerShell 5.1. 11F4b runtime/visual review found one blocking default-size navigation clipping defect at 100% DPI. PR #327 completed 11F4c by removing the duplicated in-app product title from the navigation row, using wrapped navigation, and defining explicit default/minimum viewport sizing. Portable + Windows CI #1315 were green, including the Teacher UI release build, Rust 1.85 MSRV gate and Phase 11F4 artifact upload. The exact PR artifact (`classmesh-teacher-ui.exe` SHA-256 `4bf47f5785b872aba5d5a0ff4e8f91f365462cce5a0ec2fa139cb90c936a27df`) then passed bundle validation and an interactive Session 1 retest on the connected Windows 11 ARM64 VM: all four navigation destinations were fully visible, Tab focus remained obvious, Diagnostics activated by keyboard, Focus/Presentation empty states remained truthful, and a forced narrow-window stress resize did not reintroduce clipping. **Phase 11 is complete. Phase 12 Issue #328 is active with 12A, 12B1 and 12B2 complete; 12B3a is current.** PR #330 merged additive control protocol v0.5, the explicit `SystemActions` capability, closed typed Lock/Restart/Shutdown request+result contracts, bounded result diagnostics, protocol/capability availability checks and portable validation. PRs #331/#332 removed the pre-existing coupling between control `PROTOCOL_VERSION` and media/feedback datagram versions so media remains on v0.4, and PR #337 completed 12A by routing typed system-action requests through the existing `AuthenticatedControlGuard` with non-zero request IDs, explicit v0.5 gating and exact Lock/Restart/Shutdown permissions; Portable + Windows CI #1353 was green. PR #339 completed 12B1 with the portable/injectable system-action execution boundary: execution accepts only an `AuthorizedSystemAction` token produced by the existing privileged dispatch path, deterministic mock/recording coverage is bounded, and result/error mapping is non-sensitive. PR #341 completed 12B2a: IPC minor 0.9 adds the closed typed `LockWorkstation` control value, rejects it on older minors, and routes it through the existing Worker control event without a workstation side effect. PR #343 completed 12B2b: `classmesh-win32` now owns the narrow `WorkstationLocker` / Win32 `LockWorkStation` boundary; the interactive Worker releases tracked remote input before the lock attempt and fails closed without invoking the locker if cleanup fails; hosted tests use recording lockers and never lock CI. PR #345 completed 12B2c: the authenticated control runtime now feeds one bounded capacity-1 Service system-action seam; only an already-authorized Lock can commit to the active Worker through the existing typed IPC path; request/result correlation preserves the original non-zero request ID; fixed diagnostics cover Service/Worker unavailable, backpressure, write failure, reply drop and timeout; and commit/cancel semantics prevent pre-commit timeouts from executing late. Restart/Shutdown remained unavailable. PR #347 completed 12B3a: `classmesh-win32` now exposes the narrow closed Restart/Shutdown power boundary backed by `InitiateSystemShutdownExW`, enables and restores local `SE_SHUTDOWN_NAME` through the current process token, reports only bounded value-free diagnostics, and distinguishes asynchronous Windows acceptance from completion; Portable + Windows CI #1399 was green and hosted tests never invoked the destructive backend. PR #350 completed 12B3b: the existing authorized Service system-action seam now routes only Restart/Shutdown through an injected Service power executor while Lock stays on the interactive Worker path; the original capacity-1 dispatch/reply and commit/cancel behavior remains unchanged, asynchronous Windows acceptance maps only to `Accepted`, synchronous `Completed` claims fail closed, and fixed `system_action.execution_failed` diagnostics cover execution failure; Portable + Windows CI #1406 was green and no destructive backend ran in CI. PR #352 completed 12B4a: Windows CI #1411 built the exact release Service binary, generated and validated a bounded SHA-256 evidence bundle, collected hosted Windows environment/routing preflight evidence, and kept `actions_invoked=false` plus every physical Lock/Restart/Shutdown/disposable-target result explicitly undetermined. The retained artifact ZIP SHA-256 is `b54a5ba9a63da72b002ebcb2d8dc7b9a453e3bb4f7daa5ea7ea6b8a8baf80052`; Service EXE SHA-256 is `c16ac1177abd57005671eb59d6fb500ea024d114f09c4c090a449babde5ab00e`. **12B4b remains an open physical gate.** PR #354 completed 12C1 with additive control protocol v0.6, separate `TeacherMessage` / `OpenTarget` capabilities, bounded message/result diagnostics, a closed app-identity enum, and strict bounded HTTPS target validation; Portable + Windows CI #1422 was green. A security-review regression proved malformed DNS labels were accepted by the first validator draft before the final per-label fail-closed validation was applied. The v0.6 control bump does not change media datagrams, which remain explicitly pinned to media v0.4. No 12C1 permission mapping, Service/Worker routing, Windows execution, UI ownership or production capability advertisement was added. PR #357 completed **12C2a** with dedicated opt-in `SendTeacherMessage` / `OpenTarget` permissions, append-only persisted IDs 15/16, v0.6 + non-zero request correlation + bounded 12C1 validation before exact authenticated dispatch, and stable non-sensitive diagnostics; Portable + Windows CI #1427 was green. **12C2b is complete in PR #359. 12C2c is complete in PR #361 with Portable + Windows CI #1448 green** for bounded exact-Worker Service orchestration plus correlated control results. Windows message display, URL/app activation and capability advertisement remain intentionally disabled. **12C3a is complete in PR #363 with Portable + Windows CI #1456 green** for narrow injectable Windows execution boundaries; **12C3b is complete in PR #365 with Portable + Windows CI #1462 green** for Worker execution integration; **12C4a is complete in PR #369 with Portable + Windows CI #1471 green** for live-Worker-gated capability advertisement plus exact-action negotiated gates; **12C4b implementation merged in PR #371 with Portable + Windows CI #1491 green** for source/session-bound Teacher UI Device Actions and dispatch-handoff revalidation; its exact interactive Windows visual/accessibility qualification remains OPEN. **12D1 merged in PR #373 with Portable + Windows CI #1503 green** for additive v0.7 bounded file-transfer contract/validators without filesystem or Windows side effects. **12D2a is current** for authenticated file-offer admission. Phase 4/6/7/8/9/10 and 12B4b physical qualification remain independent.

The hosted CI baseline covers Portable Rust / Ubuntu rustfmt, Clippy with warnings denied, full workspace tests and `classmesh-lab`, plus Windows workspace Clippy/tests and release builds for the media qualification executables. Hosted runners do not replace real interactive GPU/driver or two-PC validation.

## Phase 4 physical validation gate

Keep Issue #3 open. Run `docs/PHASE4_TWO_PC_QUALIFICATION.md` and `scripts/phase4-two-pc.ps1` on two signed-in Windows PCs before accepting Phase 4. Required evidence includes sustained hardware capture/encode/decode/render, measured healthy-LAN end-to-end latency, a 30-minute soak without growing display delay, recovery under 1/3/5% deterministic impairment, and recorded UDP-vs-QUIC-Datagram benchmark results. Do not select the default one-to-one media transport until that evidence exists.

## Implemented baseline

The repository currently contains the Phase 4 media runtime and qualification tooling: bounded queues/recovery/adaptation primitives; validated media datagrams, reassembly/NACK/retransmission and UDP/multicast primitives; Windows Service/interactive Worker IPC and lifecycle; DXGI Desktop Duplication with recoverable device/access loss; GPU BGRA→NV12 processing; hardware H.264 Media Foundation encode/decode; D3D11 presentation; receiver feedback/recovery; deterministic network impairment tooling; and the UDP/QUIC Datagram benchmark. These remain subject to the physical qualification gate above.

Phase 5A provides generated Protobuf control messages, bounded envelopes, explicit version/capability negotiation, heartbeat/liveness tracking, stable-identity semantics and a 1-RTT-only administrative security baseline.

Phase 5B provides reliable bidirectional QUIC control streams using Quinn/rustls, TLS 1.3, ALPN `classmesh-control/1`, bounded length-prefixed Protobuf framing, connect/I/O/idle/keepalive timeouts, bounded reconnect behavior, and loopback transport coverage. Production client identity remains Phase 5C work.

### Phase 5C1 — merged PR #39

- Stable `PrincipalId` is independent of hostname/IP and credential fingerprints.
- A principal can own multiple credentials during bounded rotation overlap.
- Active, retiring and revoked credential states are explicit.
- Future-issued, expired and revoked credentials do not authenticate.
- Enrollment approval is bound to the exact pending credential.
- Credential fingerprints map back to the stable principal.
- A credential fingerprint cannot silently bind to two principals.

### Phase 5C2 — merged PR #40

- Machine-scope Windows CNG ECDSA P-256 protected key backend.
- Persisted export policy prohibits private-key export.
- Signing and public-key data are exposed without exporting private material.
- Project MSRV remains Rust 1.85; current `rustls-cng` is not an unconditional dependency.

### Phase 5C3 — enrollment, credential binding and mTLS integration in progress

Merged PR #41 provides the protocol v0.2 PKCS#10 enrollment request/receipt/status/result contract, strict request validation, explicit rejection of enrollment on negotiated v0.1, and result binding to the stable `PrincipalId` plus exact CSR SHA-256.

PR #42 adds status-dependent validation before credential persistence/mTLS wiring. Approved terminal results require a bounded certificate chain, 32-byte credential fingerprint, expiry, and the identity/CSR binding fields. Rejected/revoked/expired terminal results may not carry credential material; pending/unspecified statuses are not accepted as terminal results; certificate count, per-certificate DER size and aggregate chain size are bounded. CI #256 passed after the validator was wired into the public control crate.

PR #43 adds explicit bootstrap authority pinning using a SHA-256 certificate fingerprint and binds the bootstrap challenge to the expected stable PrincipalId and fresh client nonce. Discovery metadata is not trusted to select the authority and no TOFU behavior is introduced. CI #260 passed on Synology Portable and Windows.

PR #45 merged bounded authority-side issuance policy; PR #46 merged PKCS#10 proof-of-possession verification; PR #47 merged explicit bounded credential overlap. PR #50 merged verified TLS leaf-certificate fingerprint resolution through `AuthorizationStore` to the stable `PrincipalId`, preserving revocation/expiry/future-issued/disabled-principal checks. CI #285 passed before merge.

PR #51 merged enrolled-QUIC mTLS with CI #288 green. PR #55 then removed the legacy unbounded credential-rotation path, and PR #58 merged safe conversion of validated approved enrollment results into bounded active credentials with CI #307 green.

PR #59 merged bounded X.509 issuance with CI #309 green. It signs verified approved PKCS#10 requests through rcgen's `SigningKey` abstraction, forces end-entity CA/key-usage constraints instead of trusting CSR-requested privilege, and returns the issued leaf DER/fingerprint together with the exact stable PrincipalId + CSR binding.

PR #60 merged the Windows protected rcgen signing provider with CI #311 green. It adapts the persisted non-exportable CNG ECDSA P-256 key to rcgen's `SigningKey` interface, converts the CNG public blob to SEC1 public-point bytes, and converts fixed-width CNG ECDSA signatures to DER without exporting private-key material.

PR #61 merged the protected mTLS-client slice with CI #314 green. It adapts the same CNG key to rustls `SigningKey`/`Signer`, validates certificate/key SPKI consistency with `CertifiedKey::keys_match`, produces a `ResolvesClientCert` without private-key DER, and adds negative tests proving the enrolled server rejects missing or untrusted client certificates.

PR #62 merged live authenticated-credential re-check with CI #316 green. The established peer identity retains both stable `PrincipalId` and the presented credential fingerprint, and privileged authorization re-validates current revocation/expiry/principal-enabled state instead of relying only on handshake-time authentication.

PR #63 merged authenticated Hello identity/session/replay authorization with PR CI #330 green, completing Phase 5D/5E on the authenticated control path.

### Phase 5F — hardening complete

PR #66 merged after CI #338 green and rejects missing or internally inconsistent Hello protocol versions before negotiation/session establishment. PR #69 merged after CI #343 green and adds explicit malformed-Protobuf control-frame regression coverage. PR #70 merged after CI #345 green and validates HelloAck envelope session/request/sequence/version consistency before the client accepts the negotiated control session.

PR #73 merged after CI #354 green and adds versioned, bounded durable persistence for authorization metadata without exporting private keys. PR #75 merged after CI #357 green and replaces the Worker pipe NULL DACL with a per-user SID + LocalSystem ACL while retaining exact PID/session validation and remote-client rejection. PR #77 merged after CI #361 green and rejects reconnect policies that could produce zero-delay retry storms or inverted backoff bounds. PR #79 merged after CI #364 green and rejects zero control I/O timeouts as invalid configuration.

PR #81 merged after CI #367 green and requires each privileged post-handshake command to carry the exact negotiated protocol version before its sequence can be consumed. PR #83 merged as `e36d26b8c606e087a47e408717f409dd8b4ac35f` after CI #372 green and adds bounded full-session reconnect: connection + control stream + Hello are retried only for transport failures, while protocol/authentication/administrative rejections remain terminal. The same configured QUIC endpoint/credential resolver is reused, so reconnect does not require re-enrollment.

PR #86 added the isolated control-frame fuzz harness; PR #88 added stable non-sensitive security diagnostics; PR #91 added malformed established-envelope regression coverage; PR #93/#94 added protected CNG server credentials and durable machine identity; PR #95 added fail-closed Service startup state validation; PR #101 hosted the enrolled QUIC runtime in the Windows Service; PR #103/#104 connected centralized privileged dispatch and the authenticated post-handshake session loop. PR #105–#107 then established the first Phase 6 input slice end-to-end: defined input semantics, stateful Win32 SendInput execution, authenticated bounded Worker IPC, and bounded Service forwarding after live authorization. PR #107 CI #427 was green. PR #111 added exclusive-controller ownership and lifecycle/stuck-input cleanup with CI #436 green. PR #112 added explicit secure-desktop/input-availability diagnostics with CI #441 green. PR #113–#115 established the motion-preserving Interactive profile ladder, authenticated ReceiverFeedback → hysteretic profile-only StreamReconfigure loop, Service→Worker profile delivery, capture-cadence application and configurable GPU H.264 target plumbing. PR #116 merged the typed bounded clipboard skeleton. PR #117 merged the bounded shared profile contract; PR #118 merged explicit StreamOffer validation; PR #119 merged media-failure/control-survival hardening; PR #120 merged independent named-pipe read/write handles; PR #121 merged typed Worker runtime capability IPC; and PR #122 merged generation-bound Service capability state. PR #123 merged after CI #522 green and publishes current-Worker runtime capability evidence into future authenticated Hello capability sets while remaining transport-neutral. DXGI is published only after a real capture backend starts; `H264HardwareEncode` remains false until ADR-0004's bounded real encode validation is implemented. PR #124 merged after CI #526 green and turns authenticated Interactive `StreamOffer` into an explicit `StreamAnswer` preflight without creating media state or claiming a stream exists. PR #125 merged after CI #530 green and exposes real submission-to-output H.264 latency, selected encoder metadata and `MF_LOW_LATENCY` acceptance as reusable benchmark evidence. PR #126 merged after CI #537 green and adds bounded benchmark accumulation plus shared benchmark→presentation target conversion. PR #127 merged after CI #546 green and drives that evidence from the existing diagnostic GPU capture→NV12→hardware-H.264 path with full-sample completion, actual target geometry/FPS class caps and frame-correlated keyframe evidence. PR #128 merged after CI #549 green and proves reset/recovery by draining/dropping the first pipeline, recreating the same selected backend and target, and requiring real encoded output within a bounded submission window. PR #129 merged after CI #556 green and binds that diagnostic evidence to exact DXGI adapter identity, UMD driver version, encoder CLSID and full measured profile. PR #130 merged versioned, bounded, atomic, fail-closed persistence (CI #564 green); PR #131 moved durable machine-level encoder capability ownership under the Service ProgramData boundary (CI #567); PR #132 bound Worker evidence to the current PID/session/generation before Service persistence (CI #572); PR #133–#137 completed the bounded production benchmark, exact durable-cache verification/query and current-generation cache fast path (latest CI #591 green). PR #138–#142 then added peer-bound UDP transport parameters, bounded Service→Worker stream start, production Worker H.264→UDP sending and StreamAnswer acceptance only after successful Worker start IPC (CI #610 green). PR #143–#145 completed bounded NACK/keyframe IPC, Worker retransmit/keyframe application, and authenticated current-session/current-stream Service forwarding (CI #619 green). Dynamic bitrate remains deliberately unclaimed; profile adaptation uses the validated pipeline reset/recreate behavior instead.

### Phase 5D/5E — authenticated authorization and negotiation complete through PR #63

PR #63 merged the authenticated control-session guard with PR CI #330 green. The enrolled server derives identity from the verified QUIC/mTLS connection, binds `Hello.device_id` to that stable PrincipalId, and rejects spoofing before session establishment. Negotiated protocol version and capability intersection are therefore established inside the authenticated Hello path. Privileged envelopes then require the exact established `control_session_id`, a strictly increasing sequence number, current credential validity, and the requested permission. A denied in-session sequence is consumed so the same administrative command cannot be replayed after a later permission grant.

### Phase 7 — wired classroom Teacher Presentation active

Phase 7 is progressing without weakening the still-open Phase 4 and Phase 6F physical gates. PR #154 added the transport-neutral authenticated presentation lifecycle contract. PR #156/#157 added bounded single-owner presentation state, exact authenticated-session cleanup and Service runtime integration. PR #158 hardened the existing shared encoded-frame distributor so one encoded allocation can fan out to bounded independent sinks without a slow sink blocking healthy receivers. PR #159 added bounded multicast membership/probe contracts, administratively scoped IPv4 group validation and explicit join/receive/leave probe outcomes.

PR #160 completed the 7D two-PC diagnostic bundle after CI #666, and the corresponding `main` push CI #667 is green. Hosted CI verifies the tool/contracts but does not establish wired-classroom multicast viability; the physical probe result remains pending.

PR #161 merged the first Phase 7E security slice after CI #675: RFC 9605 SFrame is isolated behind `classmesh-security`, with a pinned security dependency, non-zero monotonic key epochs and CSPRNG-generated keys, authenticated external metadata, bounded frame/AAD sizes and bounded replay protection.

PR #162 merged the bounded 7E receiver/key coordinator: at most 64 receiver principals, live `ReceivePresentation` authorization before registration/key grant, exact principal + epoch acknowledgement, and fail-closed epoch rotation whenever active membership or authorization changes. Per-receiver install state stays independent so a slow receiver does not stall healthy presentation receivers.

PR #163 merged the protocol v0.4 `PresentationKeyGrant`/`PresentationKeyAck` contract, exact 32-byte SFrame key validation and explicit `SframeGroupMedia` capability negotiation after CI #684 passed on Portable and Windows. PR #165 then hardened the generic control framing/QUIC path so process-owned intermediate protobuf payloads and raw send/receive frame buffers are zeroized after use.

PR #166 adds the receiver-side key-install primitive: validated `PresentationKeyGrant.key_material` is imported through `classmesh-security`, the caller-owned protobuf buffer is zeroized on success or failure, and the control-layer installed object retains only presentation/stream/epoch metadata plus derived SFrame decryption/replay state.

PR #167 adds authenticated sender-side session binding and ACK correlation. A grant can be built only from an enrolled server-side `StudentDevice` peer whose stable PrincipalId, exact control-session ID and v0.4 group-media capabilities agree, and the authenticated credential + `ReceivePresentation` permission are rechecked immediately before key issuance. Each issued grant creates one bounded pending ACK record; ACK acceptance uses the authenticated control guard and live `ReceivePresentation` authorization before coordinator installation.

PR #168 makes the sensitive grant itself one-shot over `ControlChannel`: the wrapper is consumed and its decoded protobuf key bytes are zeroized before return on success or transport failure. Receiver-side ACK construction is derived only from the same already-installed grant envelope, preserving exact session/version/request/presentation/stream/epoch correlation after the raw key buffer has been zeroized.

PR #169 wires that receiver contract into the authenticated Student Service session. `SframeGroupMedia` is advertised only with the handler present; a grant must pass negotiated-capability, live `StartPresentation` authorization and exact active Teacher principal/control-session/presentation/stream ownership checks. Within a live presentation, epochs must increase strictly. Every pre-install rejection explicitly zeroizes decoded key bytes, successful install emits the exact correlated ACK, and only derived SFrame receiver/replay state is retained until stop/session teardown. PR #170 adds Teacher-client TLS certificate resolution to the exact caller-selected stable `StudentDevice` PrincipalId. PR #172 completes the Phase 7E Teacher delivery primitive: at most 64 receiver sessions, exact Quinn connection/control-session/version ownership, live TLS identity re-binding before grant and ACK handling, one-shot sensitive grant send, one pending ACK per receiver, fail-closed pending state on ambiguous/failed writes, and ACK acceptance through the caller-owned global authenticated-session sequence guard with live `ReceivePresentation` reauthorization. This completes 7E implementation; production multicast data-plane wiring remains 7F, and physical multicast viability remains separately gated by 7D.

Phase 7F implementation is complete at the security/data-plane boundary: production presentation frames use the canonical fixed-width `CMG1` SFrame associated-data binding over presentation/stream/epoch/frame/timestamp/keyframe metadata, and the security layer exposes an opaque sealed-frame type so transport code requires protected ciphertext. Sender/receiver runtime integration and authenticated per-client feedback are wired end to end in software; this does not establish physical multicast viability or classroom-scale qualification.

PR #174 adds the sender half of the production multicast transport: construction requires successful local multicast-probe evidence; the socket is bound to and explicitly routes multicast through the selected IPv4 interface; TTL is fixed to one hop; only `SealedGroupMediaFrame` is accepted; packet headers derive stream/frame/timestamp/keyframe fields from the authenticated SFrame binding; and the sender retains no multicast retransmission cache. PR #201 connects the encode-once boundary to that sender without introducing another key owner or SFrame counter: H.264 `SharedEncodedFrame` metadata is converted to the canonical group-media binding, sealing is delegated to the existing `GroupMediaCoordinator` (including live authorization/rotation checks), and only the resulting opaque sealed frame reaches multicast packetization. Non-H.264 input, rotation-required state and sender/coordinator epoch drift fail closed. PR #203 adds the bounded multicast fan-out attachment; PR #206/#211 establish one-encoder Teacher fan-out and protected multicast runtime composition; PR #212 preserves queued recovery keyframes under bounded pressure; PR #215 adds fail-fast nonblocking protected multicast send semantics; and PR #220 makes that nonblocking path the live Teacher runtime. Kernel UDP backpressure is a media-local drop with consumed SFrame counter/packet sequence and no implicit retry, while other transport/security failures remain fail-closed. `GroupMediaCoordinator` and authorization ownership stay caller-owned. Hosted CI still does not satisfy the Phase 7D physical multicast or 7H scale gates.

Phase 7G software is complete through PR #272. The merged path includes coordinated stream-wide keyframe recovery, bounded explicit unicast fallback admission, protected UDP-unicast receive/send integration, stable monotonic outlier slots, transactional sender-plan prepare/commit, fail-closed runtime rollback, authenticated fallback-target validation and live Teacher in-process orchestration. Authenticated receiver feedback now reaches rate-limited recovery planning and only granted sanitized keyframe directives are applied to the exact active Teacher sender. The Teacher composition intentionally owns this live sender path in-process; older sanitized Service→Worker sender-action IPC contracts remain available but are not required for the active Teacher composition.

PR #273 begins Phase 7H qualification tooling. The PowerShell harness creates an exact receiver-correlated manifest, rejects duplicate/invalid receiver identifiers, verifies expected per-receiver evidence presence, and always leaves the final PASS/FAIL decision undetermined for human/telemetry review. Windows CI executes an Init → synthetic evidence → ValidateEvidence self-test and publishes `classmesh-phase7h-qualification-windows-x64`. This proves only the harness/bundle, not physical classroom scale.

PR #175 adds the receive-side multicast transport/reassembly boundary. Receiver startup remains probe-gated, joins the selected group/interface with a bounded read timeout, pins the expected Teacher source IPv4 plus protocol v0.4 and stream ID before reassembly, and treats malformed/mismatched packets as media-local drops rather than control-session failures. The existing bounded `ReceiverWindow` provides stale expiry and loss feedback; NACKs are capped to the 64-index control contract. Packet counts that exceed the SFrame sealed-frame ceiling are rejected before receiver-window allocation, and completed ciphertext is size-checked again before exposure. Completed frames are exposed explicitly as unauthenticated group-media ciphertext pending SFrame verification. Authenticated control-channel delivery of that feedback plus Worker-side key/decrypt/render integration remain pending.

A reusable local runtime multicast probe now tests one explicitly selected IPv4 interface with a bounded self-looped datagram: secure random token, exact protocol/tag/stream correlation, administratively scoped group, TTL=1, and explicit join/receive/leave. This evidence is suitable only for deciding whether the local runtime may advertise `UdpMulticast`; it does not prove switch/IGMP behavior between two hosts and cannot close the Phase 7D physical gate.

The Student Service now consumes that evidence fail-closed at startup: `control-runtime.json` may optionally name one local IPv4 `multicast_interface`, and Hello advertises `UdpMulticast` only after that exact interface passes the bounded probe. An absent interface or any unavailable/error outcome disables only the multicast capability; control and transport-neutral presentation capability stay available.

The next local boundary is now explicit as a fixed-width IPC v0.6 `ServicePresentationMulticastStart` contract. It carries exact control-session/request/presentation/stream binding, the already-validated bounded H.264 profile, administratively scoped multicast group/port, one local IPv4 interface, and the expected Teacher IPv4 source. A fixed-width `WorkerPresentationMulticastStartResult` returns `Started`/`Rejected` with exact Worker PID/session and the same request-bound presentation tuple, so a successful pipe write cannot be mistaken for a live multicast receiver. Validation rejects zero correlation fields, non-239/8 groups, zero ports, invalid/local-interface classes, invalid Teacher source classes, malformed reserved bytes/status values, and invalid profiles.\n\nThe Worker-side multicast receive runtime now owns bind/join/leave on a dedicated bounded receive thread. Startup requires an already-installed exact control-session/presentation/stream group-media key binding and returns `Started` only after bind+join succeeds; same-media retries only adopt the new request correlation, conflicting key installs are rejected, and exact key clear drops the matching receiver. Receive outcomes use a 64-entry bounded queue, empty timeout ticks are suppressed, and Worker control IPC remains independent under media pressure. Completed ciphertext can now cross the explicit authenticated-access-unit boundary: only a successful SFrame open/replay check reconstructs the existing `AssembledFrame` metadata plus H.264 plaintext. The previously diagnostic-only Media Foundation H.264 decode + D3D11 presentation lifecycle is now extracted into one reusable Worker runtime while preserving keyframe gating, device-loss recovery, optional rendering and recovery telemetry; the diagnostic receiver uses that same runtime so behavior is not forked. The Worker multicast path now pairs that runtime with the exact key-bound receiver: startup reports `Started` only after decode/render initialization plus bind/join, completed ciphertext must pass SFrame authentication/replay checks before H.264 submission, decode recovery emits one coalesced authenticated keyframe request until a valid authenticated keyframe arrives, unauthenticated/SFrame-rejected ciphertext remains a media-local drop and cannot drive recovery feedback, exact key clear tears down both halves, and socket/window failure cannot leave a partial pipeline alive. Service Teacher Presentation `StreamOffer` dispatch is now wired end-to-end on the Student: `StartPresentation` authorization plus the existing multicast-offer validator must pass; presentation ID is derived only from exact authenticated ownership; the already Worker-confirmed key lease must match the same control-session/presentation/stream/epoch; Teacher source is derived only from the authenticated QUIC peer and the Student interface only from local probe/config. The bounded Service→main dispatch uses a cancel/commit gate so a pre-dispatch timeout cannot start media after an upstream rejection, and `StreamAnswer.accepted=true` is emitted only after an exact current Worker PID/session/control-session/request/presentation/stream `Started` result. Key clear, Worker restart/exit, backpressure, IPv6-only peer source, missing local multicast evidence, stale/miscorrelated result, or Worker rejection all fail closed. Physical Phase 7D multicast viability and 7H classroom-scale qualification remain open.

PR #177 adds the authenticated per-receiver presentation-feedback control contract. Student NACK/keyframe feedback is encoded as uncorrelated control events on the existing session with the caller-owned global sequence. Teacher acceptance requires the exact already-registered StudentDevice PrincipalId + Quinn connection + control-session ID + negotiated version, live TLS identity re-resolution and `ReceivePresentation` authorization, and the exact active stream. Wrong-connection feedback is rejected before replay state changes; structurally valid wrong-stream/correlated feedback consumes its sequence but cannot affect recovery. NACK packet indices remain bounded to 64. Runtime queue/channel wiring and Service-side SFrame verification → Worker render delivery remain pending.

PR #176 adds a dedicated zeroizing local IPC v0.6 contract for the 32-byte presentation group key. Sensitive key bytes are kept out of the generic clonable IPC frame path, caller/input/internal buffers are wiped on success/error/drop, and the existing per-generation ACL/PID/session-validated Worker pipe remains the trust boundary. PR #178 adds the corresponding non-sensitive Worker install result with exact PID/session/control-session/request/presentation/stream/epoch correlation and `Installed`/`Rejected` status. Runtime forwarding and Worker installation are still pending; an upstream Teacher `PresentationKeyAck` must not be emitted merely because the Service wrote bytes to the pipe.

PR #179 adds the portable Worker-owned key/decrypt state that will consume that IPC contract. Successful install retains only the derived SFrame receiver/replay state and non-secret correlation binding. Equal/stale epochs are rejected without replacing the current receiver; a control-session/presentation/stream change requires explicit clear rather than implicit replacement; and completed multicast ciphertext is opened only against the exact installed stream plus canonical frame metadata. Runtime Worker IPC integration and multicast decode/render are still pending.

PR #180 wires presentation-key handling into the Windows Worker runtime. Post-handshake Service→Worker reads now use `SensitiveIpcFrameDecoder`; the Worker IPC event queue is bounded to 128 entries and applies backpressure instead of unbounded buffering or event drops; sensitive installs are processed by the Worker-owned derived SFrame state; and the Worker sends the exact non-secret `Installed`/`Rejected` result only after processing. The local key-clear message carries the exact control-session/request/presentation/stream/epoch and the Worker clears only when all fields match the installed binding, so a delayed cleanup cannot erase a newer presentation. Service-side forwarding and upstream Teacher ACK timing remain pending, as do multicast socket/decode/render runtime wiring.

PR #181 connects the authenticated Student Service to that Worker key runtime without duplicating decryption state in the Service. The control runtime hands one sensitive install through a bounded queue to the Service main loop; the Service writes the zeroizing IPC envelope to the exact live Worker and accepts only an exact PID/session/control-session/request/presentation/stream/epoch result. `Installed` is acknowledged upstream only while that same Worker is still alive. The Service retains non-secret binding metadata only, ignores stale/miscorrelated Worker results, and uses an exact-bound lease to clear the Worker key on presentation stop or control-session teardown. Multicast receive/decode/render runtime and feedback runtime wiring remain pending.

The Phase 7F feedback-runtime prerequisite splits an established `ControlChannel` into independently owned send/receive halves without changing framing, zeroization or I/O timeout semantics. This permits a dedicated receive pump to own each framed QUIC read to completion while the session task independently emits authenticated receiver feedback, avoiding cancellation of a partially read control frame.

The Worker→Service presentation-feedback IPC contract is exact-bound to Worker PID/session plus control-session ID, key-grant request ID, presentation ID and security epoch. The existing bounded `FeedbackMessage` supplies the stream ID. This gives the Service enough non-secret context to reject stale or miscorrelated loss feedback before wrapping it in the authenticated network control envelope.

PR #184 wires that feedback into the established Student control session. The exact PID/session/generation-validated Worker reader publishes into a bounded 64-entry in-process bus; each session filters against its exact installed Worker key lease and live presentation ownership, rechecks the Teacher credential plus `StartPresentation` permission, and emits the existing uncorrelated v0.4 NACK/keyframe envelope using the session-global outbound sequence. The QUIC receive half runs in a dedicated pump so outbound feedback never cancels a partially read framed control message. Per-session lag drops only feedback and does not stall healthy sessions or control liveness.

## Remaining security/control work

- Phase 6F physical interactive-control validation under Issue #108, including degraded/lost media while authenticated control remains responsive; hosted CI cannot close this gate;
- Phase 7D physical wired multicast viability and Phase 7H classroom-scale qualification remain evidence gates; hosted CI cannot close them;
- Phase 8D Wi-Fi strategy, Phase 9F monitoring-grid, Phase 10G adaptive-networking and Phase 12B4b system-action physical execution evidence remain independent physical gates; hosted CI cannot close them;
- final privilege-boundary, dependency and update-chain review before the 1.0 gate.

## Other production work still required

Encoder/runtime hardening still needs bounded async Media Foundation watchdogs, deliberate multi-GPU selection, broader real-hardware device-loss/recovery evidence and long-running leak/driver soak tests. Classroom presentation software fan-out/protection/fallback is implemented; physical multicast viability, classroom-scale qualification and longer soak evidence remain. Installer/update/product work still needs service/firewall installation, signed update/rollback, polished Console/Agent UI, diagnostics export and support bundles.

## Next implementation sequence

1. **Phase 12D1 COMPLETE (#373, CI #1503 green) and 12D2a COMPLETE (#376, CI #1511 green); Phase 12D2b CURRENT.**
2. Land the portable bounded receiver with exact authenticated principal/control-session/transfer binding, one active transfer, sequential <=64 KiB chunks, streaming SHA-256, re-offer/status resume, cancellation and an injectable app-owned sink.
3. Keep `FileTransfer` capability advertisement OFF and keep production filesystem/Windows side effects out until 12D2c Service delivery exists.
4. Then implement **12D2c bounded Service delivery** with exact correlation/backpressure/cancel semantics; 12D3 ReceiveFile pull/recovery follows.
5. **12C4b UI implementation is merged (#371, CI #1491 green)** but Session 1 exact-build Windows runtime/visual acceptance remains an open gate.
6. Keep unrelated Phase 4/6F/7D/7H/8D/9F/10G/12B4b physical gates open; hosted CI must not close them.

**Commercial integration first slice (2026-11-30, separate PR pending):** User approved Core integration. Testing-only Rust ES256 v2 grant consumer in classmesh-security, using independently supplied key and exact device scope/time; verifies shared public vectors and rejects signed malformed claims. Full local workspace fmt/Clippy/tests passed on Mac; Windows/Portable exact-head CI and independent security review remain required. No Service/Teacher gate, storage, production transport, credential changes, installer, release integration or native Windows qualification. See COMMERCIAL_GRANT_ADAPTER.md. Existing release worktrees and PRs untouched.
