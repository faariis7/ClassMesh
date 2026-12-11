## Unified Windows integration checkpoint — 2026-12-07

Use the single candidate against `main` at
`0559455700196bdc54922be764b4539337ee18dc`. The runtime tree comes from
[#818](https://github.com/faariis7/ClassMesh/pull/818) at
`fbd8f61c585a04b17c23a64ef600ebd38aae5ab7`. Git ancestry includes #810,
#811, #812, #813 and #815. The follow-up changes only documentation.

- #814's two behaviors are covered on the established Service route. The
  route delivers authentic correlated initial and terminal replies within
  one completion budget, cancels on pre-commit admission expiry and retires
  after an unknown committed outcome. Retiring the route does not undo a
  committed operation; a reconnect does not authorize replay. #814's
  ARM64 Service run and isolated elevated ACL check remain historical
  evidence for that branch. [Original #814 evidence](https://github.com/faariis7/ClassMesh/blob/6ad1ce9e9172da9923f77109c5247bd7e053206d/docs/TEACHER_RESULT_DEADLINE.md)
- #816's baseline and runbook are retained in the [work plan](WORK_PLAN.md)
  and [Azure qualification procedure](WINDOWS_AZURE_EVALUATION.md). The
  old direct-main Clippy failure is reproduced on main with Rustls 0.23.48.
  The unified workspace and fuzz locks select 0.23.46. Provider selection,
  the warnings-denied lint and the audit policy remain in force. [#816 CI](https://github.com/faariis7/ClassMesh/actions/runs/47699245533)
- Use Preview 0.0.3031 only with evidence for the exact #818 source. Windows
  Build and Portable Rust passed in run 47702562801, attempt 1. Artifact
  16011146152 verified all 51 files and six SBOMs against the authenticated
  job's receipt pin. Archive SHA-256
  `3eeed3d82f84e5e3117f8b90e32dd3f6866e486ac2593ad756fb271e564244f9`.
  Receipt SHA-256
  `45c528bc4ec6ef34666b351d7762e82be1dbb8a4f37e0ac81ab52f4a8f79cd7f`.
  [CI run](https://github.com/faariis7/ClassMesh/actions/runs/47702562801)
- #818 direct full-history Gitleaks and CodeQL passed. The eight earlier
  fingerprints are per-occurrence dispositions for independently checked
  synthetic fixtures. Windows and Portable CI, RustSec, CodeQL, Gitleaks,
  fuzz and artifact verification must be attributed to their exact source.
  [Finding dispositions](evidence/GITLEAKS_HISTORICAL_FINDINGS_2026-12-05.md)
- VM1 ran 18/18 native ARM64 Service route regressions and the isolated
  synthetic Registry/DPAPI coherence proof. The proof confirmed recovery
  after transaction interruption and filtered-user denial, then confirmed
  deletion of its own Registry key and checkpoint files. It did not reboot
  the guest. The Service regressions use loopback mTLS and simulated Worker
  replies. [Native P6 procedure](COMMERCIAL_NATIVE_COHERENT_REGISTRY_LAB.md)

Release approval remains with the exact-head reviewers and #688 acceptance.
The Azure VM Agent executed native checks on #819 in x64 Session 0.
Interactive desktop access remains unavailable. The package is unsigned.
Protected SCM/IPC and actual
Teacher–Student actions require the approved images, local enrollment and
operator window. Physical video/recovery and signed MSI acceptance have
separate procedures. Keep the previous verified artifact for rollback and
retain protected state and release floors. [Release qualification](WINDOWS_FINAL_RELEASE_QUALIFICATION.md)

## Independent review follow-up — 2026-12-07

The completed corrections bind verifier receipt bytes, fence a queued
Teacher interaction and clipboard read to the exact admitted Worker,
enforce consumer admission deadlines and retire only the matching pending
file pull when reply delivery fails. Keep #819 unified. Verify its updated
head on Windows, Portable Rust and the security workflows. Ask for a complete
independent pass against main after reviewing the corrected paths.
Preview 0.0.3032 belongs to the earlier #819 baseline. [Unified PR](https://github.com/faariis7/ClassMesh/pull/819)

Worker retirement discards the old focused capture and requires a fresh
authorized start. Input ownership remains fenced while cleanup is applied to
the original Worker. Inbox idle expiry advances only when more file bytes
are accepted. See the runtime corrections and current qualification limits
in [Implementation status](IMPLEMENTATION_STATUS.md).

## Final Windows integration handoff

Use the advanced qualification procedure for the extended QUIC measurements
and for recording locked-file, low-space and interrupted-upgrade outcomes on
a disposable Windows x64 guest. See the separate commercial handoff contract
before adopting the synthetic stack. [Advanced qualification](WINDOWS_ADVANCED_QUALIFICATION.md)
[Commercial integration contract](COMMERCIAL_TEACHER_SERVICE_CONTRACT.md)

Start from the single release integration candidate. Use the hosted Windows kit receipt and exact CI/CodeQL/RustSec/fuzz results. Keep M2 approvals scoped to the specific signed images and owner window. The other milestone PRs document review and historical lab evidence. [Final release qualification](WINDOWS_FINAL_RELEASE_QUALIFICATION.md)

Use the qualification logs from Draft #781 for fresh, repair, upgrade and uninstall refusal while the hosted runner owns the stopped, disabled Service fixture. Each case saves verbose MSI output and a before/after JSON record. For Stable qualification, obtain both managed Authenticode pins and the separate CMS pin. Reserve VM1 for independently approved exact images and the current owner window.

## Windows M5 handoff

- Parent is M4 Draft [#779](https://github.com/faariis7/ClassMesh/pull/779) at `5dc025ef1474b08ff9f630bcb66d98bd8ecbd9c9`.
- CI publishes explicit unsigned Preview installer artifacts and separate native qualification logs. Check the run for the exact PR head before recording hashes or outcomes.
- The Student MSI stages the same-run protected Service and provisioner plus the indexed Worker. Use the existing protected enrollment and SCM guards for actual activation.
- Follow the [M5 installer and qualification guide](WINDOWS_M5_INSTALLER.md) on a separate disposable Windows x64 environment. Keep active M2 resources outside the run.
- See the [commercial deployment foundation](COMMERCIAL_DEPLOYMENT_FOUNDATION.md) for proposed offline entitlement and diagnostics boundaries.

## Installed M4 handoff

Use the separate M4 candidate stacked on Draft #778. Confirm the exact Windows
artifacts and protected M2 prerequisites before testing. The installed Teacher
uses a fresh authenticated session and explicit new Start after an interrupted
presentation. Verify both transports and record the native restart, sleep,
lock, expiration and leak evidence. The earlier VM1 baseline remains evidence
about its own signed revision. Follow the
[M4 runtime qualification](M4_RUNTIME_RECOVERY_QUALIFICATION.md).

## Trusted Teacher startup handoff

Resume from the unified Draft PR #776. The Windows executable and read-only
probe use the exact same authenticated producer. The independent signer and
candidate policy tools ship in the Phase 6F lab artifact. Do not register
Service, publish protected Windows state or approve a production signer outside
an explicit owner-approved scope. See the
[Teacher lab procedure](../tools/classmesh-lab/WINDOWS_TEACHER_LIVE.md).

VM1 cleanup was verified on 2026-11-26. The exact signed `353c38a8` images
reached protected LocalSystem Service and enrolled Teacher QUIC. The next
runtime regression is a positive Service-token check by the ordinary Worker
in Session 1. The native probe returned Win32 error 5 opening the exact
Service process. Keep Session 0, pipe PID, liveness and LocalSystem checks
when correcting that path. See the
[VM1 run record](WINDOWS_RUNTIME_PLAN.md#protected-vm1-run--2026-11-26).

## Installed Teacher presentation handoff

Use [Draft PR #778](https://github.com/faariis7/ClassMesh/pull/778) to qualify
protected Unicast and Multicast. The existing protected Service, Worker IPC
and transport wire contracts supply the receiver and acknowledgments.
The shared sender implementation in `presentation_multicast_send.rs` now
offers a Unicast-only constructor used by the installed Teacher. Coordinate
its review with [Draft #776](https://github.com/faariis7/ClassMesh/pull/776)
when bringing #778 into the unified candidate. Read the
[two-host procedure](M3_INSTALLED_PRESENTATION_QUALIFICATION.md) for required
provisioning, native status checks, refusal/restart evidence and separate
software-decode smoke scope.

## Unified RC follow-up — 2026-11-25

Resume from [#776](https://github.com/faariis7/ClassMesh/pull/776) and refresh
its live SHA and checks. #777 is the Service/SCM source. Continue integration
work on #776 and keep the source branches intact. The committed start timeout,
Worker fence and exact key lease are in the Service dispatch loop. Targeted native
regressions use `cargo test --locked -p classmesh-service presentation`.

The x64 qualification package is unsigned; record source SHA, attempt and hashes
before using it. Use the [Windows runtime](WINDOWS_RUNTIME_PLAN.md),
[M3 hardware](M3_ASYNC_H264_HARDWARE_QUALIFICATION.md) and
[dependency audit](RUST_DEPENDENCY_AUDIT.md) guides. Leave #688 open until the
authorized physical/runtime evidence is recorded. Independent trust and release
sign-off remain with the corresponding owners.

# ClassMesh Agent Handoff

## ASTRA WORK HANDOFF — 2026-10-31 create-only release signing

- PR #649 merged as `9d20c90edd5d8d5d83df80f66a20780f03dcedbb` after exact-head CI `41141769130` passed both jobs, including Windows signed-manifest verifier test. Separate branch/worktree `codex/phase13-release-signing` at `/Users/ahmed/.codex/worktrees/phase13-release-signing/ClassMesh-phase12` is rebased on that merge; it changes the signer script, native test, Windows CI step and living docs, with no Phase 10/12D4 runtime edits.
- VM1 Windows PowerShell 5.1 RED found missing signer. GREEN used a temporary CurrentUser CodeSigning RSA certificate to sign a copy of exact #644 Service/Worker bundle, then the independent verifier accepted it; zero sequence, changed Worker before signing, pre-existing orphan signature and duplicate signing were rejected. Temporary cert and test directory cleanup was verified with zero leftovers. The signer checks bundle structure, requires a current RSA-2048+ signing key, uses SHA-256 detached CMS and create-only output; interruption can leave an orphan that fails verification.
- Open: this signing branch exact-head CI/review. No production signing certificate, protected verifier pin, Authenticode-signed EXEs, installer, release rollback anchor, clean-machine first launch, in-process policy revocation or physical qualification. Next: complete signing PR, then implement protected pin enrollment and staged exact-byte install once real release signing authority is available.

## Previous ASTRA WORK HANDOFF — 2026-10-31 signed manifest foundation

- Latest merged main `ce6fe692992b788be6cc2fd10399fe1c48aa26ce` from PR #644; exact-head CI `41138625385` Portable Rust + Windows Build passed. Earlier #641 `15fa6b69`, #642 `4dead76a`, #643 `fb229088` merged. Current isolated worktree `/Users/ahmed/.codex/worktrees/phase13-signed-release-manifest/ClassMesh-phase12`, branch `codex/phase13-signed-release-manifest`. Do not alter Phase 10 or concurrent Phase 12D4 PR #645+ files.
- Exact #644 Service/Worker artifact id `13018638145`: VM1 index validation and preflight passed; required runtime `14.51.36231.0`, installed `14.51.36247.0`; both exact EXEs are `NotSigned`. Exact Teacher artifact id `13018093504`: VM1 schema-3 validation/preflight and seven-second Session 1 responsive window PASS; visual accessibility remains undetermined. Artifact hashes and limits are in `PHASE13_SERVICE_WORKER_PREREQUISITES.md`.
- This branch adds `scripts/phase13-release-manifest.ps1`, a bounded fixed-file verifier for detached CMS signed metadata with an independent SHA-256 certificate pin and SHA-2 digest. VM1 Windows PowerShell 5.1 RED lacked verifier; GREEN signed temporary certificate, wrong pin, SHA-1, changed Worker and changed manifest cases pass. CI test runs after Service/Worker bundle staging; exact-head CI and review are pending. Temporary test certificate and files were deleted.
- Security decision: the signer pin must come from trusted administrator/protected installer state, never the bundle. This verifier neither signs current unsigned binaries nor installs them, pins files through installer copy, persists release sequence, or certifies fresh Windows/physical machines. Phase 12 trusted Service remains default-off; in-process policy revocation is open. Next: final native test and CI/review/merge this branch, then protected signer enrollment plus signed release production pipeline and staged exact-byte install, or coordinate a safe Phase 12 reload boundary without touching concurrent runtime files.

## Previous ASTRA WORK HANDOFF — 2026-10-29 exact CI Teacher UI artifact

- Latest main: #642 squash `4dead76a8ba2f6004e9b5a9d03dee455210a5376`; exact-head CI run `40853923424` Portable Rust and Windows Build PASS. #641 previously merged `15fa6b69`. Current branch `codex/phase13-exact-artifact-qualification` only records post-merge evidence; no Phase 10 or production files touched.
- Downloaded exact `classmesh-phase11f4-teacher-ui-windows-x64` artifact id `12889571162` to `/Users/ahmed/Developer/ClassMesh-phase13-artifact-40853923424`. Bundle index SHA-256 `cc6f6eb144d43d8a34b27efb3c627a228443c5d0cd036b6f897e3d61f833d6ab`; EXE SHA-256 `42c813446240afb6ab48923f38fa6c0fdb0cfc1fd91c29274b372adaad3db894`. VM1 copy at `C:\Users\ahmed\ClassMesh-phase13-CI-40853923424` retained.
- VM1 Windows ARM64 non-admin Session 1: unchanged bundle Validate and Preflight PASS (`14.51.36231.0` required, `14.51.36247.0` installed); seven-second Smoke PASS, responsive ClassMesh Teacher window, process cleaned. Evidence JSON observed 2026-10-29T10:18:07Z, SHA-256 `53cb7007052aee6b8eec1d26485d402620e7a5e4ff00e1e68a94925084fa1ec0`. Separate visible desktop launch of same EXE reached Classroom, Focus, Presentation, Device Actions and Diagnostics with Tab/Enter; Alt+F4 closed it. Historical Phase 11 UI closeout remains distinct.
- Open: fresh-clean Windows first-launch; full current-artifact accessibility; signed installer and Service/Worker prerequisite matrix; Phase 12 live in-process revocation; VM2 obsolete saved password; physical classroom and storage gates. Phase 12 trusted Service remains default-off. Next: Phase 13 installer/update foundation or coordinated Phase 12 reload with cancellation of already queued privileged work. Do not alter Phase 10 agent files.

## ASTRA WORK HANDOFF — 2026-10-29 Phase 13 Teacher UI runtime prerequisite

- Latest merged main: #641 squash `15fa6b6927ff4b4bfbc532cdb1146c92fe2816e2`, exact-head CI `40848542126` Portable Rust and Windows Build PASS. #640 previously merged as `952d45b2`, CI `40795113425` PASS. Current branch `codex/phase13-vc-runtime-preflight` in `/Users/ahmed/.codex/worktrees/phase13-vc-runtime-preflight/ClassMesh-phase12` changes only the Teacher UI smoke/packaging script, its focused PowerShell test, CI invocation and living docs; Phase 10 files/worktrees remain untouched.
- Issue #411: bundle schema 2 records the CI host's default MSVC toolset version; `PreflightRuntime` checks the installed x64 VC++ runtime in both Registry views and rejects absent/older/malformed/conflicting versions. `Smoke` now requires a real responsive ClassMesh Teacher window before writing success evidence; `-RequireResponsiveWindow` is accepted for older commands. No auto-install, security trust anchor, or production deployment is claimed.
- TDD PowerShell RED was missing `Parse-VcVersion`; GREEN tests passed on macOS and Windows PowerShell 5.1 VM1. VM1 non-admin Session 1 native bundle test passed Index/Validate/Preflight at 14.44.35207.0 required and 14.51.36247.0 installed; synthetic 14.99 minimum and a wrong-window executable were rejected, with no success evidence. The exact disposable bundle directory was removed. VM2 is stopped with obsolete VMPal password. Hosted exact-head CI and review for this branch are pending.
- Security/reliability limits: Registry presence is a prerequisite diagnostic, not package authenticity; window smoke is not accessibility or real Teacher/Student operation. Fresh clean VM first-launch, signed installer deployment, Service/Worker prerequisite matrix, and physical classroom qualification remain open. Phase 12 trusted Service is still default-off; live in-process revocation remains the highest Phase 12 architecture gap. Next: push one Phase 13 PR, require both exact-head CI gates and review, squash if green, then continue Service-owned live publication/revocation design without touching Phase 10 agent files.

**PR #642 latest evidence:** VM1 built the real x64 release Teacher UI and non-admin Session 1 Smoke observed its responsive ClassMesh Teacher window after 7 seconds. Evidence: `C:\Users\ahmed\ClassMesh-phase13-teacher-real-20261029\evidence\launch-smoke-evidence.json` at 2026-10-29T09:46:24Z; EXE SHA-256 `1d1a43aad52cc63bc06a3fefb9e1f8bec3967d04e2b3b46192da76dc5bf436fc`, importing VCRUNTIME140.dll. The final architecture guard accepts x64/ARM64 and rejects x86 in macOS/VM1 focused tests; reindexed local real-UI bundle passed final-head non-admin Session 1 Smoke on VM1 with responsive window, Arm64, 7 seconds. PR #642 exact-head CI/review still pending. This local build is not the GitHub artifact or fresh-clean Windows evidence.

**Phase 13 cleanup regression:** VM1 Session 1 RED used a wrong-window executable with `-LeaveRunning`; the failed smoke rejected it but left one process alive. GREEN final helper still rejected it and left zero survivors, while a reindexed real Teacher UI bundle again passed a 7-second responsive-window smoke. Only successful smoke can honor `-LeaveRunning`.

**Phase 13 stale-evidence regression:** VM1 RED wrong-window retry left an older `launch-smoke-evidence.json` in place. GREEN clears the helper-owned fixed-name file before checks; the same failed retry left zero processes and no success evidence. A separate final-script real UI rerun passed with a responsive window and fresh evidence.

## ASTRA WORK HANDOFF — 2026-10-31 Phase 13 Service/Worker prerequisites

- Branch `codex/phase13-service-worker-prereq` in `/Users/ahmed/.codex/worktrees/phase12-startup-inspector/ClassMesh-phase12`, rebased on #643 main `fb229088` after its exact-head CI `41136235268` passed both gates; #642 previously merged as `4dead76a8`. Phase 10 files untouched.
- Shared `phase13-vc-runtime.ps1` is hashed into schema-3 Teacher bundle. New Service/Worker artifact includes fixed x64 release executables, shared helper, validation script, guide and schema-1 index. Validator checks fixed names, sizes, SHA-256, separate per-executable runtime minima and PE x64 headers; preflight rejects missing/old x64 VC++ runtime. No install, SCM, firewall, network or production policy mutation. Bundle index is delivery integrity, not signed authority; a future installer must verify release signature and exact installed bytes.
- VM1 Windows ARM64 local x64 release Service and Worker builds PASS; both `dumpbin /dependents` show `VCRUNTIME140.dll` and PE x64. Native Service/Worker bundle Index/Validate/Preflight PASS with toolset `14.44.35207.0`, runtime `14.51.36247.0`; one-byte Worker tamper rejected and restored bundle revalidated. Teacher schema-3 local bundle using prior exact CI EXE passed Index/Validate/Preflight and seven-second non-admin Session 1 responsive-window Smoke. macOS and VM1 focused PowerShell tests PASS. Exact new CI artifact, hosted CI and review pending.
- Open: actual installer, signed update manifest/package hashes, staged rollback, SCM/firewall/Worker deployment, fresh-clean Windows, physical two-PC and Phase 12 in-process revocation. VM2 saved password obsolete. Next: exact-head CI and review, VM1 hosted Service/Worker artifact validation, then signed installer/update authority design.

**Registry value-kind regression:** VM1 HKCU disposable RED failed because the shared record reader was absent; GREEN rejects text `Installed=1`, DWORD `Version`, and accepts only the documented DWORD/REG_SZ kinds. The test deletes its exact HKCU key. Both VM1 bundles reindexed and passed real HKLM preflight after the change. Hosted CI on the final head remains required.

**Per-binary prerequisite regression:** the initial single shared minimum was replaced with schema-2 entries keyed separately to `classmesh-service.exe` and `classmesh-worker.exe`. macOS and VM1 tests reject an absent Worker entry; VM1 native preflight rejected a Service-only `14.99.0.0` minimum while the Worker minimum remained `14.44.35207.0`, then restored the exact index. Final-head hosted CI and exact hosted artifact still pending.

## Previous ASTRA WORK HANDOFF — 2026-10-29 offline startup inspection

- Latest merged main: #640 squash `952d45b2454972d66497440269a03c1b76190df8`, exact-head CI `40795113425` Portable Rust and Windows Build PASS. Merged branch `codex/phase12-startup-inspector` in `/Users/ahmed/.codex/worktrees/phase12-startup-inspector/ClassMesh-phase12` changes only Win32 trusted-policy/installer CLI and these living docs. All Phase 10 worktrees/files are preserved.
- `--verify-startup` acquires the fixed protected lease and verifies the committed policy plus protected identity, active credential/principal, certificate expiry, matching non-exportable CNG key and protected config. It reports the committed epoch on success; no repair, policy publication, Service launch or network binding. The existing `--verify-policy` remains available for ambiguous epoch outcomes even when startup inputs are invalid.
- VM1 x64 elevated trusted-policy suite 9/9 passed: valid installation, altered identity/config, a policy update disabling the installed machine and active lease exclusion. Feature Clippy PASS. Mac workspace tests, Clippy and Rustfmt PASS. Exact-head CI `40848542126` passed and #641 merged as `15fa6b69`. VM2 stopped with obsolete VMPal password.
- Security limits: inspection is point-in-time while the Service is stopped; it does not certify network/Worker readiness, live revocation or physical power-loss behavior. The trusted feature remains default-off. This branch was merged after exact-head gates. The highest remaining Phase 12 gate is Service-owned live publication with cancellation of already queued privileged work; do not simply publish an authorization snapshot.


## ASTRA WORK HANDOFF — 2026-10-29 file-stage power-cut qualification

- Latest merged main at branch start: #639 squash `a8e862e3aa620929c313da0f5a8e77b1750ca99b`, exact-head CI `40416079197` Portable Rust and Windows Build PASS; #638 previously merged as `266a0694`. Active worktree `/Users/ahmed/.codex/worktrees/phase12-stage-powercut/ClassMesh-phase12`, branch `codex/phase12-file-stage-powercut`. It changes only `crates/classmesh-win32/src/trusted_policy.rs` plus these three living status docs; preserve all other worktrees and Phase 10 files.
- Test-only file-stage pause before/after `File::sync_all` enables bounded host-controlled cuts before Registry commit. VM1 x64 admin RED lacked the pre-flush marker; GREEN trusted-policy 9/9 and feature Clippy PASS. Actual VM1 forced cuts `before-file-flush` and `after-file-flush` recovered trusted epoch 1. A third forced cut at final two-stage Registry `before-flush` recovered trusted epoch 1, closing the earlier #639 unrerun window. The cuts preceded a final marker create-only hardening; the final native suite/Clippy passed afterward, with pause/commit ordering unchanged. The earlier #639 Registry `after-flush` cut recovered epoch 2. All recoveries rejected old epoch 1 and staged epoch-2 orphan; three exact test-owned roots, 64-bit Registry keys and three marker files were verified absent. The third boot needed Windows Recovery → Continue. Mac Rustfmt, workspace tests and Clippy PASS. Hosted CI for this branch still pending.
- Security boundary: file creation is immutable/exclusive; the independent Registry record remains the only epoch authority. Interrupted staged blobs are never adopted. These are VM hard-off and process-interruption results, not physical power-loss/storage-controller evidence. VM2 is stopped with obsolete saved password. Trusted Service remains default-off; in-process live reload with in-flight revocation and physical two-PC qualification remain OPEN. Next: push one PR, run exact-head Portable Rust and Windows Build plus security review; squash only after green gates. Then work on Service-owned reload and cancellation without touching Phase 10 agent files.

## Previous ASTRA WORK HANDOFF — 2026-10-27 VM power-cut qualification

- Independent worktree `/Users/ahmed/.codex/worktrees/phase12-powercut-recovery/ClassMesh-phase12`, branch `feat/phase12-vm-powercut-recovery`, rebased on merged #638 main `266a0694b80ce0876b90f61038723db55e948f34`. #638 exact-head CI `40413518841` passed Portable Rust and Windows Build. #633 is also merged as `0a123615`, CI `40051308139` green. No Phase 10 or production Service files changed.
- Added a `cfg(test)`-only, 120-second bounded pause after KTM commit or after `RegFlushKey` + exact readback. Private Windows worker allows only numeric-suffixed disposable `ClassMesh-anchor-probe-install-power-` scopes for setup, pause and recovery. Release builds have no pause hook. The marker contains only the stage name and is not authority.
- VM1 x64 admin RED: without the hook, the requested pause returned normally and never created the marker. GREEN pre-flush: marker observed, host `vmpal stop --force`, reboot, trusted open verified epoch 1 and stale epoch-1 reinstall denied. This cut used the initial single-stage hook; after refactoring to two explicit stages, no second pre-flush hard cut was run. GREEN post-flush on the final hook: marker observed, forced off, Windows entered Recovery, selecting Continue booted; trusted open verified epoch 2 and stale epoch-1/equal epoch-2 reinstalls denied. Both disposable ProgramData roots and 64-bit Registry keys removed and absence verified. Native `trusted_policy::tests` 7/7, Registry tests 5/5, feature Clippy `-D warnings` PASS. Mac workspace tests, Clippy and Rustfmt PASS; hosted CI pending. VM2 was not used (stored VMPal password obsolete).
- These two VM interruption windows show the committed epoch can be inspected after ambiguous outcomes and that the policy/anchor pair remains fail-closed. They do not prove power-loss behavior of physical storage, complete-disk restore resistance, or in-process live revocation. Trusted Service remains default-off. Next: exact-head Windows/Portable CI and review, squash this qualification PR; then address Service-owned publication and cancellation only after Phase 10 file ownership is clear.

## ASTRA WORK HANDOFF — 2026-10-27 committed-epoch inspection

- PR #638 https://github.com/faariis7/ClassMesh/pull/638 merged as `266a0694b80ce0876b90f61038723db55e948f34` after exact-head CI `40413518841` passed Portable Rust and Windows Build. Branch `feat/phase12-verified-epoch-inspection`, worktree `/Users/ahmed/.codex/worktrees/phase12-epoch-recovery/ClassMesh-phase12` is clean and retained.
- Opt-in offline `classmesh-trusted-provision --verify-policy` uses the fixed Windows-rooted `TrustedPolicySession::open_installed` acquisition, exclusive lease and Registry-bound policy verification. Acquisition may flush the Registry record and commit the existing writer-reservation fence without changing the epoch. Absent, altered or mismatched current policy denies; no orphan adoption. Identity/config and full Service startup readiness are not checked. Stop the Service first.
- VM1 x64 admin native RED: old CLI rejected the mode. GREEN: absent fixed namespace denied; disposable epoch 1→2 reported 2; one-byte current blob change denied. Exact test-owned roots and Registry removed and verified absent. VM1 feature Clippy, Mac Rustfmt, workspace tests and Clippy PASS. Default-off, live hot reload with already queued work, physical power interruption and physical two-PC qualification remain OPEN.

## ASTRA WORK HANDOFF — 2026-10-24

- Live `origin/main` at branch creation `ebd32f861a060c232572279a6fc74d070c3d547a`; #618 squash-merged as `4effb46613a8952be9c0d96cbbbf148daa1b5441` after exact-head CI `39850005488` passed Portable Rust and Windows Build. Its VM2 LocalSystem installed-startup and stop/update/restart revocation evidence remains as recorded below. Independent Phase 12F #632 is open and touches only classroom audit files; do not mix it or Phase 10 work into this branch.
- Current worktree `/Users/ahmed/.codex/worktrees/phase12-epoch-recovery/ClassMesh-phase12`, branch `fix/phase12-trusted-input-handle-bounds`. A Windows RED test proved the trusted identity/config reader passed a >64 KiB config file to a callback that ignored the sentinel. It now rejects oversized input from the original exclusive file HANDLE before invoking any callback, and permits exactly the configured size. VM1 x64 native `trusted_policy::tests` 7/7 and feature Clippy `-D warnings` PASS; Mac Rustfmt and diff check PASS. Two abandoned RED/GREEN test fixtures from failed runs were identified and removed by exact path/Registry key, with absence confirmed. Hosted CI and PR are pending at this checkpoint.
- Trust guarantees: fixed OS-rooted NT-relative policy acquisition, protected Registry epoch, bounded original-HANDLE reads and the default-off Service path remain opt-in. No live hot reload, real sudden power-loss or physical two-PC qualification. Threat model excludes malicious administrators/kernel and complete disk/snapshot restore; only policy-file rollback under trusted Windows is covered. Next: exact-head hosted Windows/Portable CI and review, squash this narrow boundary fix, then design an in-process authorized reload with atomic live authorization publication and session revocation without touching concurrent Phase 10 work.

## ASTRA WORK HANDOFF — 2026-10-22

- Live main at branch start `1020b1386365525feedf08c97ded9d1f35fee384` includes Phase 10 #615; current Phase 10 PRs #616/#617 are separate. Phase 12 #569 `c02d40f`, #571 `f7bd34b`, and #573 `c1347f8929da26d783c18164eaffd22793ef5d42` merged. #573 exact-head CI `39256003390` Portable Rust + Windows Build PASS. Current Phase 12 worktree `/Users/ahmed/.codex/worktrees/phase12-service-qualification/ClassMesh-phase12`, branch `feat/phase12-service-lifecycle-qualification` based on main `1020b13`. Preserve all other worktrees.
- PR #618 current batch: `classmesh-win32::trusted_policy::provision_fresh_install` rejects malformed/disabled candidate policy, invalid/expired identity, missing or mismatched CNG key, invalid config, and a pre-existing protected policy root or HKLM Registry anchor before writing. It creates protected startup inputs before protected policy/Registry commit. `classmesh-trusted-provision --fresh <epoch> <policy> <identity> <config>` invokes this path; `--update <epoch> <policy>` invokes the existing exclusive stop/install/restart monotonic updater. Feature remains OFF by default. Creation is ordered, non-atomic; partial orphans are fail-closed and require inspection.
- TDD: VM1 native RED E0425 missing combined operation. A second RED proved old committed policy + missing startup inputs became startable after a failed fresh install; fixed with read-only absent checks on BOTH namespaces and exact `STATUS_OBJECT_NAME_NOT_FOUND` handling for one NT-relative child. VM1 and VM2 native trusted_policy suites 7/7 and feature Clippy PASS after fix; VM1 default Clippy PASS. macOS security 84/84 and identity 4/4 PASS. Initial test PID fixture collision fixed. First PR CI `39846885949` failed default Windows Clippy due missing `sha2`/`rustls` dev dependencies; fixed and verified locally. Second CI `39847580388` ran against the pre-absence-fix head and is not a merge gate. Require fresh exact-head CI after final push.
- VM2 final-head installed lifecycle: previously absent fixed test roots/Registry anchor freshly provisioned; feature Service binary SHA256 `D4E5CEF6F522922BEFBECF89368C844D8775B7DF41EA927FA07BA70F34254A53` reached SCM Running under LocalSystem with configured QUIC/UDP endpoint. After stop, epoch-2 disabled-principal update via the new CLI committed; stale epoch 1 and repeated epoch 2 both rejected. SCM restart stopped with Win32 exit 1 and no UDP endpoint. Disposable service, CNG key, two ProgramData roots, Registry key and test policy input removed; absence verified. This proves VM stop/install/restart revocation, not live hot reload, physical or real power-loss qualification.
- Threat model: protect policy file rollback within trusted Windows; malicious administrator/kernel and complete disk/snapshot restore excluded by user. Registry epoch is independent of replaceable policy file. Rooted HANDLE chain and opt-in Service path from #569/#571 are present. Default activation, live hot reload, real sudden power loss and physical two-PC gates remain OPEN. No production data/settings or Phase 10 code modified. Next: final exact-head hosted CI/security review, Squash #618, then design live revocation and power-loss qualification.

## Previous ASTRA WORK HANDOFF — 2026-10-19

- Live `main` after PR #571 is `f7bd34b58cb4b3bfe6a3f4bef47532186056e1b2`. Phase 12 #569 merged at `c02d40f` after CI `39204535126` PASS; #571 merged after exact-head CI `39253288095` Portable Rust + Windows Build PASS. Earlier #553/#539/#536–538 are merged. Independent Phase 10 through #582 is on main; preserve its worktrees and `apps/classmesh-service/src/control_runtime.rs`.
- #569 supplies OS-rooted NT-relative protected policy installation and reading, independent protected HKLM Registry epoch, create-only immutable blob, bounded original-HANDLE readback, fixed namespace and exclusive lifetime lease. The opt-in Service policy loader is fail closed with no legacy fallback. VM1 default/feature and SCM LocalSystem installer3/reader1/Registry5 PASS; VM2 targeted installer3 PASS, while its old full run aborted at disk capacity. Actual power-loss durability is unproven.
- #571 moves the opt-in Service machine identity and config reads to fixed protected primaries beneath the held trusted ProgramData HANDLE. VM1 adversarial identity/config test 1/1, config differential test 1/1, feature Clippy, portable identity 4/4 and SCM LocalSystem identity test PASS. Additional exact-head VM1 SCM startup test: feature Service binary SHA256 `5938AE0649E36C9A2CAE3A3FA6501E92AB5C62B9EAF2271731E2606C1B3D88A3` with absent installed policy stopped with Win32 exit 1; disposable service deleted, fixed policy root still absent. This is negative startup evidence, not a positive installed lifecycle test. Independent security review found no source blocker.
- PR #573 https://github.com/faariis7/ClassMesh/pull/573, worktree `/Users/ahmed/.codex/worktrees/trusted-startup-provision/ClassMesh-phase12`, branch `feat/phase12-protected-startup-provision`, is rebased onto #571's merged main. Fresh-only `provision_startup_inputs` validates identity/config before side effects, strips unknown fields through canonical encoding, creates a protected `ClassMesh/state` and `ClassMesh/config` tree NT-relative, flushes/reads back original exclusive file HANDLEs, refuses existing/partial roots. Native RED demonstrated persisted unknown secret fields; VM1/VM2 targeted native, genuine SCM LocalSystem and feature Clippy PASS; VM2 combined trusted-policy tests 5/5 and SCM 5/5 PASS; VM1 default package gates and portable identity 4/4 PASS. VM1 provisioning binary SHA256 `4162BF5247DC114F8ED5BC1F658DC1EDA8FC6FAD7EDC824A545EB9B963C8E740`; VM2 `24732B6E042EF84069BDC9E82514D440508462F9DC1A0BAA35F1A59E40594535`. Fixture cleanup verified. Stacked CI `39253399771` passed Portable Rust + Windows Build, but it predates the final merged `main` base and is not the merge gate; require new exact-head CI on the retargeted PR before Squash.
- Threat model approved by user: prevent policy-file rollback within trusted Windows. Malicious administrator/kernel and complete disk or VM snapshot restore are excluded. File and Registry commits are ordered, not atomic; missing committed data denies startup. Tests cover process-exit/orphans, not real sudden power loss. The VMs do not prove two physical PC behavior.
- Open: legacy installation migration or deliberate rejection, positive installed Service/CNG enrollment lifecycle, default production activation, trusted hot reload and in-flight session revocation, actual power-loss recovery, physical two-PC/GPU/media/classroom gates. Feature remains OFF by default. No production data or Phase 10 files changed. Next: final #573 exact-head CI and Squash; then design and test qualified installed Service lifecycle and revocation without broadening the threat model. Preserve all worktrees and VM snapshots.

## QUICK RESUME — 2026-10-16 Phase12E18c4k real SCM LocalSystem native file attestation (CI pending)

Main fa0ae153653abdfb64d44cf44dc593089610ccbc after merged #502. Branch feat/phase12e18c4k-scm-system-policy-handle on Mac /tmp/classmesh-oct16-c4k-local-system-file. Plan-first bb23674, test-first RED 52f33d1 VM1, implementation 5d9357f. Native test compiled actual disposable SCM LocalSystem Session0 service, reuses c4j same HANDLE Win32 owner/DACL/reparse file predicate inside SCM process; on VM1 and VM2 seven witness stages and overall SCM_POLICY_PROBE_PASS, deleted own test service and ProgramData GUID subtree. Added Windows CI Help-only stage. Exact-head Synology workspace fmt/Clippy/tests + full hosted GitHub Portable Rust and Windows Build + security review required before Squash; note no production Service code/path or clipboard enabled. Next: protected production SYSTEM service with pinned ancestor and file handles through validation/parse, independent durable monotonic epoch/rollback, authorized policy publish/reload and Teacher/Worker revoke/cancel, independently authenticated v12 key transport/payload IO and real 2-PC hardware E2E. #477 intentionally Windows RED; #479 section HANDLE route forbidden; v11 ClipboardRead failure-only.

---


## QUICK RESUME — 2026-10-16 Phase12E18c4j true Windows-native authorization file attestation (hosted CI pending)

GitHub main baseline 4ca8f92f61fda64479b07cda85310fad100f48a0 after merged #501. Active branch feat/phase12e18c4j-native-auth-file-attestation; Mac /tmp/classmesh-oct16-c4j-protected-auth-file, native script also copied to Mac ~/Downloads for VMPal share; Windows VM1 DF60038E-4C4D-4DCB-B310-1D2ACAAD798A and VM2 B20645A3-347F-4622-89DF-28283E936612. Plan FIRST 8b6287f, RED test-only missing native script witness 3a2d88b (actually ran VM1 Windows), implementation 3f7b72a, VM1 C# compile error corrected 55806eb, CI help smoke 6da2151. Native disposable ProgramData leaf+folder PROTECTED_FILE_ALLOW, USERS_WRITABLE_FILE_DENIED witness is actually named USER_WRITABLE_FILE_DENIED, USER_WRITABLE_DIRECTORY_DENIED, WRONG_OWNER_DENIED, LEAF_REPARSE_DENIED, MISSING_FILE_DENIED and CLEANUP_COMPLETE all present; independent full test wrapper SECURITY_PROBE_PASS on Windows 11 VM1 and VM2 with admin privileges. Uses SAME opened HANDLE Win32 attrs/OWNER+DACL checks, rejects symlinks, unexpected ACE and null DACL; no actual policy/clipboard files read, cleanup unique test subtree. Native help can be invoked by hosted Windows CI without elevation. No real Service LocalSystem or production file loader, no ancestor race-free path pinning, no persistent anti-rollback, no hot reload. Next production trust path and version anchoring before Service-owned policy publishing and revoke/cancel. All Rust fmt/Clippy/workspace and same-HEAD full hosted Windows Build+Portable Rust + security review required before Squash. #477 intentionally Windows RED, #479 section HANDLE forbidden, v11 clipboard failure-only; 2 physical actual Windows PC E2E still OPEN.

---


## QUICK RESUME — 2026-10-16 Phase12E18c4i stale publisher fence, strict primary candidate (CI pending)

GitHub main 33c0816f106c9f975330a078ee8869d0e6b744f2 (#500 merged). Branch feat/phase12e18c4i-conditional-policy-publish; Mac /tmp/classmesh-oct16-c4i, Synology /tmp/classmesh-c4i-policy-cas. PLAN first 2177c2d, RED E0599 for absent publish_if_version and load_primary_only 9a64735 both cargo101. Implementation in classmesh-control and classmesh-security: CAS rejects stale writer atomically; old unchecked publish completely removed, existing tests migrated; strict current policy file loader never consults .bak; legacy load keeps startup recovery; File metadata measured from open handle. 10 live source tests plus 8 security persistence tests PASS Synology. NO live Service file reload or persistent anti-rollback root, Windows owner/DACL/reparse checks, or production clipboard success. Need fmt/Clippy/workspace & full exact SHA Portable/Windows CI, security review and Squash. Next separate durable trusted update/write+epoch and native Windows protected file/access check, then live Service reload/session revoke, authenticated v12 original Worker OS HANDLE, per-request secure secret, cancellable OVERLAPPED payload read drain/zeroize, real clipboard Teacher result and two physical PCs GPU/media/classroom/accessibility E2E. #477 deliberately RED/#479 section key prohibited, v11 failure-only.

---


## QUICK RESUME — 2026-10-15 Phase12E18c4h Service single live authorization source (CI pending)

Latest GitHub main 08f3124ea5158a27cbd800076dad2788087e6479 (#499 Squash merged; DO NOT repeat). Active branch feat/phase12e18c4h-shared-authorization-publisher on Mac /tmp/classmesh-oct15-c4h-policy-publisher and Synology runner /tmp/classmesh-c4h-authority. PLAN FIRST 7804a96; targeted RED E0432 missing module 1e74c57. Implemented real Service read-side integration: classmesh-control LiveAuthorizationStore atomically publishes versioned whole principal/credential/permission AuthorizationStore via RwLock<Arc<...>>; snapshot clones Arc and releases lock immediately. Windows Service control_runtime now owns ONE canonical store, obtains fresh snapshot for enrolled Hello, fresh credential check after awaited Hello, every later QUIC envelope command including credential verification for heartbeat/non-privileged traffic, and presentation feedback. Concurrent unit tests: policy revoke denies already dispatched real ClipboardAuthorityLease and future same-session privileged command; credential revoke denies; 3 concurrent readers see whole versions; lock poisoning/epoch exhaustion fail-closed. WARNING: no trusted durable reload/publisher command is connected at runtime, so this is not proof actual midflight Service policy revocation: prepare separate reviewed privileged reload and lifecycle, never permit untrusted Worker/Teacher writes or stale snapshot across await. Do NOT enable v11 ClipboardRead success; no v12 authenticated local channel, native Worker HANDLE/pipe trust combined, v12 key bootstrap or real clipboard text, payload IO drain/zeroize or physical 2 Windows PCs E2E. #477 remains deliberately Windows RED, #479 prohibits section HANDLE secrets. Before Squash require fmt, clippy, all workspace tests, hosted Portable+Windows CI exact HEAD and security review. NEXT independently design + implement trusted durable signed/authorized local policy reload plus live session owner revocation; and separately native OS Worker lifetime/pipe binding and authenticated v12 key path.

---



## QUICK RESUME — 2026-10-15 Phase12E18c4g enrolled Teacher live-policy source (CI pending)

Verified GitHub main a5c901ad70e85d0702ca97ca46e95091e7843682 after merged #498; do not redo c4f. Active branch feat/phase12e18c4g-enrolled-clipboard-policy Mac /tmp/classmesh-oct15-c4g-real-authority, Synology Docker runner /tmp/classmesh-c4g-enrolled-policy. Plan-first 06e4099 and test-first 288a737; RED missing new module. Added classmesh-control ClipboardAuthorityLease which consumes the real unique AuthorizedClipboardRead token produced by authenticated dispatcher and samples real AuthorizationStore credential/principal/ReadClipboard plus enrolled control session+current negotiated ClipboardText at each call; explicit current pending session/sequence/request, credential fingerprint and guard original session, deadline and denial poison. First implementation 7/8 targeted tests green; wrong-Guard-session RED caught and fixed by read-only AuthenticatedControlGuard::control_session_id accessor, all 8 GREEN after fix; 3 more negative tests added pending full rerun. **Service production AuthorizationStore remains immutable Arc** so this module is an UNWIRED seam, not an actual live mutable policy publisher; the test harness mutates store independently between checks. No native Worker handle attestation / pipe, authenticated v12/secure per-request key, real clipboard bytes/response, v11 path change or physical two-PC validation. Next: test current-head fmt/clippy/workspace + full hosted Windows and Portable CI, security review and Squash; then separately solve canonical mutable Service policy/session publication without side-channel stale copies and native handle-attested v12 pipe integration, cancellation/drain and physical 2-PC. #477 deliberately Windows RED; #479 read-only section key forbidden.

---



## QUICK RESUME — 2026-10-15 Phase12E18c4f live control/grants gate, tests green, hosted CI pending

Verified GitHub main c7b5f7597dcf65b04225d90c2b17af3e1f36b2a6 after PR #497 Squash merged. Active branch feat/phase12e18c4f-live-control-gate; Mac source /tmp/classmesh-oct15-control-grant-gates, Synology docker runner source /tmp/classmesh-c4f-498. Plan-first 2e06f6b, test-first RED 7c8f783 real cargo test failure E0432 missing module; implementation c8f2774 (then rustfmt/test additions). Synthetic pure-Rust future-v12 gate re-queries caller Service-owned authority for six-field binding, both grants, authenticated control, native client PID/session and original Worker alive at connect/read/each of 64 fragments/delivery. Each error poisons request; poison state is installed BEFORE invoking live authority so even a caught panic cannot leave stale pending authorization. One-shot delivery and deadline. NO Service accessor wired and model cannot verify callback provenance; NO cryptographic authenticated v12, secret transfer, OS HANDLE proof, Teacher result, production v11 path or clipboard bytes. Native earlier SCM trust proofs #491-497 remain merged/tested and must not be repeated. #477 intentionally Windows-RED, #479 section bootstrap forbidden; IPC v11 ClipboardRead failure-only. Need final Synology workspace tests, exact-head full hosted Portable Rust+Windows CI and security review before Squash. NEXT use actual live Service control state/grants in separately reviewed test-only Windows integration; then independent authenticated v12 per-request secret bootstrap and cancellable payload ReadFile/completion drain/zeroization. Physical two PCs/GPU/media/classroom/performance/accessibility real clipboard E2E OPEN.

---



## QUICK RESUME — 2026-10-15 Phase12E18c4e3 post-connection Worker death (test-only)

Verified GitHub main c1a1d60b743f9b5b9bec1e021f3af8aa78cb2ac3 after merged c4e2 PR #496. Active Mac branch feat/phase12e18c4e3-worker-death-revoke in /tmp/classmesh-oct15-c4e3-worker-death. Plan committed FIRST eeed79b; native VM1 RED missing WorkerPipeDeath mode 0018d4a. Implemented opt-in new mode in existing disposable Windows PowerShell/SCM helper: initial authorized LocalSystem Session0 outbound pipe receives true signed-in non-elevated Worker; OS-attested client PID/session plus owned live CreateProcessAsUser HANDLE/birth matches; Worker naturally self-expires after 12s and releases handle; Service checks WaitForSingleObject(original handle) signaled, never treats initial PID as still authorized, writes only protected non-secret DEAD_WORKER_DENIED witness. Observer proves live-admission predicate DENIES original previously matching PID and Service still live. Native separate VM1 and VM2 Windows 11 ARM64 WorkerPipeDeath pass exit0. Initial C# compiler constant-false warning in non-expiry modes fixed with instance readonly bool; after fix WorkerPipePositive + WorkerPipeDecoy + WorkerPipeDeath pass exit0 on BOTH VM1 and VM2. VM1 original Run/Pipe/DenyLocalService/LaunchWorker/CancelConnect modes passed before compiler fix, not subsequently rerun; no claims otherwise. Source in new PR pending hosted full Portable Rust + Windows CI and security review before Squash; production no change.
Security limits: despite true pinned native Worker OS proof and liveness negatives, Service-owned current Teacher six-field control + both clipboard grants, anti-replay/revoke, v12 authenticated key provisioning, cancellation-safe payload ReadFile drain/zeroization and Teacher result remain UNSOLVED. Keep #477 Windows RED OPEN and #479 section route forbidden, production generic IPC v11 ClipboardRead failure-only, two actual physical Windows PCs/GPU/media/classroom/accessibility real clipboard E2E OPEN. Both VMPal Windows VMs are disposable test resources with ample host disk after cleanup; inspect VMPal live before tests.

---



## QUICK RESUME — 2026-10-15 Phase12E18c4e2 native SCM Worker pipe positive and decoy negative

GitHub main was 8bac719e0f23fd9ebfc6c14dfc4135a5b9ab3029 after already merged #495 c4e1. New branch feat/phase12e18c4e2-scm-launched-worker-pipe, Mac /tmp/classmesh-oct15-c4e2-worker-pipe. Plan FIRST e7aa673, RED absent modes f51f313 on actual VM1. Implement test-only WorkerPipePositive and WorkerPipeDecoy within existing scripts/phase12e18c4a-scm-probe.ps1: real SCM LocalSystem Session0 creates protected locally restricted first-instance overlapped outbound pipe; service launches non-elevated Worker using WTSQueryUserToken/CreateProcessAsUser with explicit clean Unicode environment, verifies exact OS client PID+SessionId against original live owned process HANDLE and creation time. Independent Windows ARM64 VM1 AND VM2 each positive and wrong-process same-SID/session decoy negative exit0, no data exchanged. VM1 all 5 old modes Run/Pipe/DenyLocalService/LaunchWorker/CancelConnect exit0 after modification; VM2 tool reboot during first attempt, reconnected verified zero test service/process/folders, reran both new modes PASS. Only non-bearer protected witness, no production IPC, keys, clipboard. Hosted Portable Rust + Windows Build exact-head CI, security review and Squash still needed.
Security limits: native OS process peer binding STILL NOT cryptographic authenticated v12 or binding to current Teacher control/six fields/two grants, anti-replay, remote client negative or truly atomic identity across process replacement. Do not transfer secrets/key over v11, section mappings or unreviewed routes. #477 intentionally remains Windows RED and #479 section-bootstrap blocked. Production v11 ClipboardRead failure-only; payload OVERLAPPED ReadFile cancel/drain/zeroization, actual Worker clipboard read + Teacher result, independent physical 2 Windows PCs/GPU/media/classroom/accessibility/clipboard E2E OPEN. After CI and merge, NEXT test-only fresh Service-owned control/grant revocation and replay on the OS-peer-attested launched Worker session, followed by independent secure per-request v12 key/bootstrap design with security review. VM1/VM2 may be safely stopped after tests; host disk checked ~124 GiB available during VM activity.

---



## QUICK RESUME — 2026-10-15 Phase12E18c4e1 real SCM CancelConnect native green

Baseline main 43e9614a10ac698abb26862261f21e70b332da2b after merged c4d PR #494; do NOT redo. Active branch feat/phase12e18c4e1-overlapped-cancel, Mac local /tmp/classmesh-oct15-c4e1-overlapped. Plan-first 89bf185; RED missing-mode db3cd6a. Test-only genuine SCM LocalSystem Session0 service creates protected unique first-instance outbound pipe with FILE_FLAG_OVERLAPPED and NO client; ConnectNamedPipe pending 997, 750ms no-client wait timeout, exact CancelIoEx and GetOverlappedResult completion drain 995 before closing unmanaged OVERLAPPED/event/pipe. Native VM1+VM2 Windows ARM64 each exit0; SCM alive/responsive then dead exact pinned HANDLE after stop; stale pipe denied. Eight serial VM1 repetitions all PASS. VM1 Run/Pipe/DenyLocalService/LaunchWorker regressions exit0, VM2 LaunchWorker exit0. Only scripts/phase12e18c4a-scm-probe.ps1 and living docs; CI/security review + PR and Squash still pending.
Important limits: NO Worker client connected, current grants/control, authenticated v12, key, clipboard, production protocol change or payload. Kernel cancellation exceptional-path completion still might block the test thread, so this does NOT prove uniformly bounded I/O drain. Next separately test real launched Worker positive native pipe peer PID/session pinned Process HANDLE and same-user decoy negative with safe cancellation, then current grants/anti-replay and authenticated secret provisioning. PR #477 Windows RED intentional, #479 section key forbidden, production v11 ClipboardRead failure-only. Physical two-PC/GPU/media/classroom/UX/accessibility and real clipboard E2E open.

---


Security follow-up before merge: CreateProcessAsUser uses explicit minimal Unicode environment instead of inheriting LocalSystem variables; native VM1+VM2 retest exit0; NEW exact-head CI required.


## QUICK RESUME — 2026-10-15 SCM-launched Worker, local native GREEN, hosted CI pending

Main verified at 3ab9266a131d31b9e37eace5db79a138403b2e71 after already merged #491-#493. c4d branch feat/phase12e18c4d-scm-launched-worker has plan-first commit 2236292, RED absent LaunchWorker mode commit e41855d, followed by implementation. Actual native Windows ARM64 VM1 AND VM2 c4d pass exit0: real SCM LocalSystem Session0 used WTSQueryUserToken and CreateProcessAsUser to launch one non-elevated interactive Worker. Observer verified its real process parent, live owned HANDLE, SID/session/elevation/birth and wrong PID/SID/session/birth negatives; Service stop reaped exact pinned child. VM1 Run/Pipe/DenyLocalService regressions PASS. No clipboard payload, key, v11 change, authenticated v12, Worker-pipe handshake or live grants. Attempt to combine worker-pipe under synchronous ConnectNamedPipe FAILED and temporarily blocked test-only teardown; the uniquely named service/process tree was forcefully cleaned. Revised c4d deliberately tests only real process creation/lifetime; its success does NOT solve the separate securely bounded Worker-pipe control-plane gate. Full Portable + Windows exact-head CI/security review PENDING before Squash. #477 Windows RED, #479 section key forbidden. Next: safely cancellable Service-launched Worker pipe OS identity coupling, current policy both grants and replay, authenticated per-request v12 key transport, payload OVERLAPPED CancelIoEx completion drain zeroization. Physical separate two-PC/GPU/media/classroom/latency/accessibility/clipboard E2E OPEN. Mac ~141GiB free after cleanup, VM2 disk cap 85GB and zero VM snapshots at last check; verify VM state each time.

---



## QUICK RESUME — 2026-10-15 c4c real LocalService wrong-SID ACL negative

Verified main cf21bff170ce713831c94109230d31728b750577 after c4b #492 Squash, CI 38645037954 both Portable+Windows SUCCESS. c4a #491 and c4b #492 already merged, do not redo. Plan-first c4c branch feat/phase12e18c4c-localservice-deny based cleanly on new main, now extends same disposable Windows SCM test-only PowerShell helper with DenyLocalService mode. Before allowed client opens SYSTEM Session0 outbound pipe, a second unique SCM service running **actual LocalService SID S-1-5-19** attempts GENERIC_READ, must observe Win32 ACCESS_DENIED 5; it is an actual separate process/OS token, not caller-supplied spoof metadata. The correct interactive user thereafter opens the same service pipe and matches pinned actual SYSTEM SCM service birth/PID/Session0, first-instance and stale-death negatives. Both VM1 and VM2 Windows ARM64 DenyLocalService **32/32 pass exit0**, original VM1 Run 15/15 and VM2 Pipe 25/25 regressions pass. Test LocalService has ONLY RX permission on protected disposable executable directory; never write, never grant pipe ACL rights. No payload or secrets anywhere.

Next independent gate is real Service-created/launched *non-Administrator interactive Worker* with current user/session/process HANDLE and grant/control lineage; a separate signed-in wrong user's ACL negative and actual remote client attempt not tested yet. This is no authenticated v12/HMAC per-request key/bootstrap, no clipboard plaintext, and no physical multi-PC/GPU/classroom/accessibility proof. Production v11 ClipboardRead failure-only, #477 Windows-RED and #479 section key blocked. c4c PR exact-HEAD full hosted CI/security review pending; update issue #465. Mac storage recovered ~135 GiB, VMPal snapshots 0, VM2 virtual disk limit 85 GB.

---


## QUICK RESUME — 2026-10-15 Phase 12E18c4b real SCM outbound pipe

GitHub main after #491 is 7d3063a5948f0c97c10df6aec04cac462df608d2. #491 Squash merged after fully green Portable Rust + Windows Build CI 38643093596; real SCM LocalSystem Session0 15/15 on VM1 AND VM2; no production changes. The **active** c4b branch feat/phase12e18c4b-scm-native-pipe-acl was plan-committed first as 4f58d16. Extends only scripts/phase12e18c4a-scm-probe.ps1 with Mode Pipe: real Service-created first-instance OUTBOUND pipe, explicit protected SYSTEM+exact-user read DACL, reject remote clients, no payload. Actual Windows VM1 and VM2 ARM64 each passed 25/25 tests: OS pipe server PID/Session0 matches pinned live SCM process+token SID/birth stamp, duplicate first-instance ERROR_ACCESS_DENIED, mismatched interactive server decoy and stale pipe after Service death denied. Native initial RED invalid path (GetLastError 161) was corrected, no assertion relaxation. Mode Run original regression still 15/15 VM1; elevated-only harness and all temp/SCM cleanup enforced.

**Security hold:** This is not a Service-launched ordinary non-admin Worker process, actual wrong-user restricted-token ACL attempt, authenticated v12, active grants/replay/revocation, or secret delivery. An actual SCM PID lookup is not automatically atomic with OpenProcess. Next separately verify OS-trusted launched Worker HANDLE, target user SID in a second nonadmin account, wrong-account/remote attempt, lifecycle/grant/replay, choose independent v12 auth/key provisioning, implement payload OVERLAPPED CancelIoEx completion-drain zeroization. #477 intentionally Windows RED/#479 section-key route BLOCKED; generic v11 ClipboardRead failure-only. Physical 2 Windows PCs/GPU/classroom/performance/accessibility/clipboard E2E OPEN. c4b PR still needs exact-head hosted CI+review before Squash. Mac free ~135 GiB; both VMs available after user-approved cleanup.

---


## QUICK RESUME — 2026-10-15, Phase 12E18c4a native SCM probe WIP

GitHub Live main 7d2c33428c331b4c9c5f45f60d3eddf4d44b8b08 (#490 already merged). New separate feature feat/phase12e18c4a-scm-native after plan-first commit d0491e1. Disposable test-only Windows ServiceBase/SCM LocalSystem Session0 qualification under scripts/phase12e18c4a-scm-probe.ps1; Mode Help inert for CI, Mode Run compiles unique SCM own-process service in protected ProgramData directory, pins OS process HANDLE, checks Session0/native SYSTEM SID and interactive Worker token/SID/session difference, deliberate mismatch and stop/dead-handle negative. Local VM1 Windows ARM64 Run returned 15 PASS with exit 0. This is **native topology evidence only**: no pipe, Service-launched Worker, authenticated v12 or secrets. VM2 independent native and hosted Portable+Windows CI must pass before Squash. Both VMs/test resources now serviceable after user-authorized disk cleanup; 141GiB free Mac, VM2 limit 85 GB, snapshots zero.

**NEXT:** real cross-session outbound named-pipe with explicit target user SID DACL, first-instance and remote-client rejection, OS peer process/token/session, Service-launched Worker actual ownership, stale/reincarnation/ACL/replay/revocation negatives, and separately independently authenticated v12 key channel; no production v11 changes or secrets. #477 Windows RED/#479 section bootstrap forbidden; native payload CancelIoEx completion drain, Teacher result, two physical Windows PCs, GPU/media/classroom/UX/accessibility E2E OPEN. See #465.

---

## QUICK RESUME — 2026-10-15 local, after merged #489

**GitHub Live main=968ac652281151413d6dc5fb745d3d1b85a8734e**. #486 docs, #487 LocalSystem negative native test (run `38636641261` BOTH Portable and Windows green), #488 live OS outbound server HANDLE/creation FILETIME bound (run `38637534664` BOTH green), #489 reject signaled/dead actual `std::process::Child` HANDLE (run `38638656877` BOTH green) **already Squash merged**. Do not repeat. TDD RED before implementation for #488/#489, Windows ARM64 cross-target cargo check + full Synology rustfmt, Clippy -D warnings and workspace tests GREEN. **VM1 native Windows ARM64** #488 8/8 and 160/160 repeats passed; returned to Suspended, no VM1/VM2 snapshot modifications. #489 checked on hosted actual Windows x64; no separate VM1 native c3e execution claimed.

**Actual security barrier remains:** Original adversarial #477 Windows RED (read-only section HANDLE to PAGE_READWRITE source can be re-duplicated writable), #479 section-key bootstrap BLOCKED. Native same-user PID/SID/session/FILETIME/HANDLE tests do **NOT** prove true trusted LocalSystem Session0 Service→interactive Worker, authenticated v12, or eliminate PID race. Need actual privileged native positive/negative process/token/ACL/live launched Worker HANDLE+generation and current Service control/grants. Only then choose independently authenticated outbound secure per-request Worker key delivery. No secrets via generic IPC v11, argv/env/disk/logs. Active `IPC_VERSION_MINOR=11` ClipboardRead failure-only, future v12 no clipboard plaintext or Teacher result. Payload read must use cancellation-safe owned OVERLAPPED buffers, targeted CancelIoEx and completion drain BEFORE free/zeroization.

**Next:** establish a safe privileged Windows Session0→interactive Worker validation harness, test wrong PID/session/user/Worker generation/process death/replay/revocation and Key bootstrap under security review. VM2 suspended at 56.7/56GB guest limit; Mac Data ~12GiB free 98% used, VM1 suspended. No VM2 resume/resize or snapshot deletion. Separate physical two-PC, GPU/media/classroom/latency/UX/accessibility gates OPEN. Older checkpoints historical.

---


## QUICK RESUME — GitHub Live 2026-10-14 after #485

**Source of truth main** `61f02365cf70baddc9e367f1b25b89a43d8c99a7`. #483 merged docs, #484 merged actual same-session Windows OS-attested outbound pipe server PID/session acceptance and wrong expected PID denial (CI `38617974874`, both PASS), #485 merged Windows TokenUser SID query of actual server process, matching and deliberately wrong same-user SID rejection without SID contents in logs (CI `38619466224`, both Portable+Windows PASS). TDD RED cross-target Windows compilation recorded for #485, then Windows ARM64 cross-target GREEN and Synology full fmt/Clippy/tests PASS. No repeat E18c3a/c3b. Windows CI exercised real child processes but **not** privileged LocalSystem Session0→interactive Worker, authenticated Service or physical machines.

**Critical remaining security gate:** #477 is intentionally OPEN/RED: native Windows child escalated FILE_MAP_READ to FILE_MAP_WRITE on a PAGE_READWRITE section, ruling out section HANDLE as a safe per-request key bootstrap (#479). Separate outbound v12 still only a test design: no trusted Service-owned per-request key delivery, no negotiated v12 handshake, no zeroizing cancelled OVERLAPPED payload read, no Worker clipboard read or Teacher result. Production IPC minor 11 ClipboardRead remains failure-only, no secret over generic v11/argv/env/disk/logs. Pinned Service process HANDLE, OS token SID, current launched Worker HANDLE, control session/sequence/request and live both grants still need actual privileged native positive+negative validation.

**Next:** secure Session0 LocalSystem→interactive Worker test environment, independently verify process/token/pipe ownership & revocation/replay, then bounded authentication bootstrap and separately cancel/drain payload read. Keep VM2 suspended over 56GB guest limit and ~16GiB Mac disk free; don't alter snapshots or resize to force testing. Physical two Windows PCs, GPU/media, classroom/latency/performance and accessibility gates remain OPEN. CI+security review before all future Squash. Older snapshots are historical.

---



## QUICK RESUME — authoritative GitHub Live 2026-10-14 after #482

**Main** `6d6b71a0c596eecd010121b36d6ca526813dd2d6`. **Merged, exact-head Portable + full Windows CI green:** #480 (`8b333b2`, run `38601169040`) documents real native security fail; #481 (`4ce3afe`, run `38602651786`) compares an inert zero-filled anonymous `PAGE_READONLY` section created read-only in a **separate same-session child**; #482 (`6d6b71a`, run `38603907410`) demonstrates `VirtualProtect(PAGE_READONLY)` on one parent's view leaves an original `PAGE_READWRITE` section eligible for a new writable view. Local Synology Rustfmt, workspace Clippy `-D warnings` and full tests were green for the corresponding code heads.

**CRITICAL UNMERGED RED SECURITY GATE:** #477 (head `b0d8b91890c62a0b065b808590ebf055e97a0843`) hosted Windows CI `38594235925` FAILED because child-side `DuplicateHandle(FILE_MAP_WRITE)` from a `FILE_MAP_READ` HANDLE to the original `PAGE_READWRITE` anonymous section **produced an actually writable mapping**. Keep #477 OPEN and RED; do NOT weaken its hard assertion, claim cross-user privilege escalation, or use the proposed short-lived section as a secret bootstrap. The #481/#482 green comparison tests are diagnostic findings, NOT an authorization for keys. Blocker #479; design qualification #465; tracking #328.

**Next:** independent security-review of a **different** bootstrap approach, especially an independently authenticated outbound v12 channel with strict Service identity and exact launched Worker HANDLE, SID/session, generation, current control/grants and challenge/replay proof. Before ANY HMAC key transfer demand actual privileged Session 0/LocalSystem→interactive Worker inert positive + negative/teardown tests. Existing v12 named pipe remains inbound-only and has NO authenticated Service→Worker key delivery. **Production generic IPC v11 ClipboardRead still failure-only**; no actual payload, Teacher result, VM2, 2-PC, GPU/classroom/UX/accessibility gates are closed. Mac unavailable and VM2 recorded over its disk quota: do not resume/resize VM2 without resource investigation. Older blocks below archival.

---

## QUICK RESUME — GitHub Live 2026-10-14, after PR #474

**Authoritative main:** `bdcc88b1f01f836d9c6e1d2a3f02de1c0d63e8eb`. **No open PRs**. All #463/#464/#466/#468/#470/#471/#472/#473/#474 merged; do not repeat them. #473 exact-head hosted run `38556156734` **Portable Rust and Windows Build SUCCESS**, #474 run `38557805601` **both SUCCESS**. #473 established only same-session read-only inert section mapping in a spawned child; #474 tested a decoy unable to use the target-only HANDLE number. Neither qualifies LocalSystem Session-0 to interactive launched Worker, real key secrecy, native authorization or payload transfer.

**Current/Next:** Phase **12E18c3** qualification before choosing any real Service→Worker per-request HMAC-key bootstrap. Read the top of `docs/WORK_PLAN.md`, `docs/IMPLEMENTATION_STATUS.md` and `docs/PHASE12E18C_BOOTSTRAP.md`, plus Issues #328/#465. Obtain safe privileged cross-session *inert* positive+wrong-process/wrong-session+revocation/cleanup evidence using an actually owned launched Worker process HANDLE; security-review the outcome before choosing a short-lived targeted memory section or independently authenticated outbound v12 channel. Never put secrets/transferable bearer HANDLEs on generic v11, disk, registry, argv, logs or environment. Existing inbound-only v12 listener cannot send a key/challenge.

**Still absent:** real v12 key provisioning and authenticated version negotiation attached to OS peer/current grants, zeroizing/cancel-safe OVERLAPPED **payload** ReadFile with CancelIoEx completion drain, native Worker Unicode ClipboardRead and a Teacher success result. **Production v11 ClipboardRead remains failure-only/unavailable.** All physical 2-PC/GPU/classroom/Wi-Fi/monitoring/adaptive/security/visual-accessibility gates OPEN. Internal transient HMAC state zeroization in `ring` has NOT been proved simply because caller-owned key data is wiped.

**Resource caution:** Mac Data ~**13 GiB free / 97% used**, VM2 virtual disk **56.7/56 GB**, VM1+VM2 currently suspended. Do not resume VM2, expand disks, erase snapshots or install large guest tooling without first resolving storage. Use Synology and GitHub Windows CI for initial inert code tests; hosted CI does not prove privileged cross-session behavior or physical acceptance.

**Discipline:** GitHub Live first, living plan before coding, narrow test-led PR, Rustfmt/workspace Clippy -D warnings/workspace tests, independent security review and latest-exact-head Portable Rust AND full Windows Build success before routine squash merging. Older handoff notes below are historical, not live state.
---

## QUICK RESUME — verified main after #468 (2026-10-14)

**GitHub Live checkpoint:** `main=d3f1daa9df92aa490cdd71a3f5aec86d1a5e4064`; PR #468 12E18b HMAC challenge helper **squash merged**, exact-head `d994700` run `38544709117` Portable Rust **SUCCESS**, Windows Build **SUCCESS**. PR #463/#464/#466/#467 likewise merged; do NOT repeat E17/E18a. Isolated Service-issued one-shot version- and six-field-bound ring HMAC proof, fresh OS nonce, 2500ms deadline/cancellation, MAC-before-policy, panic-safe owned key wiping; local 11 tests × 30 loops (330 cases) passing, full Synology fmt/Clippy/workspace tests passing. Independent native VM testing was NOT run on #468 because Mac only ~14 GiB free and VMPal VM2 exceeds disk quota.

**Current/Next:** independent 12E18c bootstrap design in `docs/PHASE12E18C_BOOTSTRAP.md`. Before coding Service↔Worker secret transfer, prove actual launched Worker cross-session Handle duplication or alternative separate authenticated v12 control channel with targeted OS PID/session, live SessionProcess HANDLE, replay/timeout/grant revocation and zeroizing cleanup. Existing future-v12 listener is **inbound-only** and not able to send a challenge; do not send the 32-byte key or a bearer-capability handle over legacy v11. Ring HMAC internal transient state zeroization is not confirmed; review before production keys. Native Windows OVERLAPPED payload ReadFile with CancelIoEx + completion drain and Worker clipboard read/Teacher response remain UNSOLVED. v11 is failure-only, native clipboard E2E and physical two-PC/GPU/classroom/accessibility gates OPEN. CI/security review required for every code PR before Squash.

**Resource safety:** VM2 is suspended with virtual disk limit 56 GB exceeded, VM1 suspended, Mac Data volume 97% used (~14 GiB free). No random VM resumption, resizing or snapshot deletion. Source of truth GitHub Live; all earlier dated text is archival.

---


## QUICK RESUME — Phase 12E18b unmerged 2026-10-14 (live branch)

**Baseline:** Latest `main` `4cb0d5551d0bae866212e654a86e4e1bece20543` after merged #463/#464/#466/#467; no open earlier v12 PR. Branch `feat/phase12e18b-v12-hmac-gate` in `/tmp/classmesh-e18b` on Mac has test-first isolated new `ipc_sensitive/v12_challenge.rs`, with `ring` HMAC-SHA256, fresh OS nonce, exact v12 version, all six request/Worker identifiers, one-time proof, deadline, current Service-owned grants and cancel wipe. Plan was committed first `8d609ea`; RED test commit `2086543` produced expected missing-module compilation failure in Synology; implemented and local GREEN, plus tampered transcript/cross-challenge test. Synology all-workspace Rustfmt/Clippy -D warnings/tests PASS on the updated local files. Hosted Portable+Windows CI, security review and merge **NOT YET VERIFIED** in this checkpoint. Verify PR state live; never infer merge.

**Still NOT done:** Secure Service→Worker per-request key provisioning, authenticated v12 native wire/session challenge exchange and live OS peer coupling; owned/cancelled/drained OVERLAPPED **payload** ReadFile and buffer lifetime, zeroization on mid-fragment revocation, real Worker Unicode clipboard read and one authoritative Teacher response. Active v11 stays failure-only and no new secret route exists. VM2 disk cap at 56 GB and ~14 GiB Mac free; do not resume VM2 without storage repair/approval, do not delete VM snapshots. VM1 also remains suspended. Physical 2-PC/GPU/classroom/accessibility/clipboard E2E remain OPEN. Resume with exact-head CI and security review before Squash merge, then separate next PR.


## QUICK RESUME — GitHub Live 2026-10-14 after PR #466

**Source of truth:** `faariis7/ClassMesh` latest `main` `186a592927561775063ecd22ec014e3fddbc537d`; PRs #457/#458/#460/#461/#463/#464/#466 all merged. #463 exact-head CI #38477133947 and #464 #38480088598 Portable Rust and full Windows Build SUCCESS; #466 exact-head run #38518184041 **both PASS**, squash merged to `186a592927561775063ecd22ec014e3fddbc537d`. Security reviews were recorded. Phase12E18a #466 replaces the unsafe stale by-value Service control binding around native v12 ConnectNamedPipe with a Service-supplied current-policy accessor evaluated before and after OS connect. Missing/stale control denies and disconnects the attached peer; actual launched Worker process HANDLE and six-field control matching remain enforced. VM1 native ARM64 library tests **44/44**, VM2 same compiled binary **44/44**; VM1 rustfmt/Clippy -D warnings and Synology full workspace fmt/Clippy/tests PASS. TDD RED compilation evidence before the change recorded. No further Phase12E18a PR pending at this checkpoint.

**Live software:** ClipboardRead on the production generic IPC v11 (minor 11) remains **failure-only/unavailable**. All dedicated v12 named-pipe creation, process/OS peer binding and overlapped connection are **inactive security prerequisites**, NOT authenticated v12 session negotiation or plaintext delivery. Issue **#465** remains open for authenticated Service-issued one-shot challenge/version handshake and trusted **current** ClipboardText+ReadClipboard grants/revocation. Existing generic v11 WorkerHello/ServiceReady and current named-pipe PID do **not** authenticate sensitive data. Next technical gates: replay/expiry and permissions on every fragment, dedicated cancellation-safe owned OVERLAPPED **payload ReadFile** with targeted CancelIoEx and final OS completion drain before zeroization/free, native Worker read, isolated Teacher result only after authenticated authorization. No secret bytes on v11, logs or artifact output.

**Physical/VM evidence:** VM1 and VM2 are independent Windows ARM64 VMs on the Mac; running the same 44 test cases on each is **not** an inter-machine clipboard E2E or physical two-PC classroom/GPU/media/latency/accessibility qualification. All issues #3/#108/#153/#276/#281/#288 and Phase12E gates remain OPEN. VM2 hit VMPal's virtual disk cap; increased limit 49→56 GB but it grew again to 56.7 GB on resume/suspend. **DO NOT resume or enlarge VM2 again until storage diagnosed**: macOS disk had about 15 GiB free after that cycle, 97% used. VM1 currently suspended; use GitHub Windows CI/Synology for further tests until Mac storage is safe. Do not delete existing VM snapshots without explicit permission.

**Engineering rules:** Verify GitHub Live / Issue #328 / Issue #465, update living plan before code, TDD small reversible PRs, fmt/Clippy -D warnings/full workspace tests, native Windows tests where relevant, security review and exact-head hosted Portable+Windows CI green **before** merge. Mark hardware and native clipboard acceptance as OPEN until real evidence. Earlier date-stamped material is archival.

Older date-stamped material below is historical and must not override this block.


---

> **GitHub Live handoff — 2026-10-13, verified main `bc5974a604b1d7d7e5aa7def2a7d93298b6e8390`:** Phase 12E clipboard PRs **#413–#446 are merged**. #445 keeps reserved-v12 sensitive decoding in the original zeroizing allocation; #446 constructs the future-v12 frame directly in one zeroizing output buffer, with Portable Rust and Windows Build CI green on the reconciled head. **PR #448** is open on a separate branch for an **inactive** zeroizing Service→Teacher clipboard-success response serializer; exact-head CI is pending and the change must not be treated as deployed. The **active production Service/Worker IPC remains minor 11, ClipboardRead failure-only**; isolated v12 codecs, native Windows clipboard reader, Worker/Service sensitive inbox and Teacher-response encoder are not wired into a live end-to-end feature. Next technical gate is authenticated explicit v12 negotiation, dedicated Worker→Service sensitive pipe and lifecycle/permission/sequence binding, then native Worker invocation and validated Teacher UX on a Windows VM. Physical two-PC, GPU/media, classroom, accessibility and real clipboard exchange gates remain OPEN. The checkpoint text below is archival.

> **Verified handoff — 2026-10-12 Saudi local, GitHub Live authoritative:** `main` at `bd8ed6f6257fc3aed2797080f6bdb85498a0d058` includes merged Phase 12E clipboard PRs **#413–#437**, including #436's isolated identity-bound future v12 Worker sender and #437's bounded one-shot zeroizing sensitive Service inbox. **Only PR #438 documentation refresh remains open in the checked series**; check GitHub Live before proceeding. Existing production control runs clipboard-read **failure-only over v11**; v12 sensitive frame, stream, Win32 Unicode reader and bound inbox/sender remain isolated, not connected to authenticated Service/Worker and Teacher response. Next: version-negotiated sensitive Worker→Service pipe integration, authorization/identity/sequence/timeout/zeroizing lifecycle tests, then native Worker read event and Teacher UX; verify CI, Windows VM smoke and separate physical two-PC qualification. Do not route clipboard text through generic v11 IPC. All hardware/media/classroom gates remain OPEN. Older dated checkpoints below are historical.

> **Current agent handoff — 2026-10-12 Saudi local; GitHub Live overrides historical content below.** Main `7fa8b1a59198da86eaf899bf1cf21e280745ae98` includes merged clipboard PRs **#413–#427 and #429**. Distinguish three stages: **(1) implemented and merged:** permission+capability guards, metadata-only Worker read with correlated unavailable result, zeroizing/bounded UTF-16 codecs, write NUL rejection and reserved v12 sensitive success **payload/frame** codec; **(2) unmerged:** #428 Windows CI cache, #430 reserved v12 sensitive streaming decoder, both with CI pending on last observation; **(3) not implemented or not qualified:** native Windows clipboard content access, zeroizing sensitive frame integration with authenticated Service/Worker and Teacher, Teacher UI, true E2E classroom session and physical hardware/multi-machine gates. Preserve release/physical gates as OPEN. Before modifying code, inspect live main/heads/PRs/CI and review `docs/WORK_PLAN.md`, `docs/IMPLEMENTATION_STATUS.md`, `docs/ROADMAP.md`, and Issue #328; avoid duplicating already merged phases. Small test-led PRs; no real clipboard success until dedicated sensitive decoder, identity-bound results, cancellation and zeroizing ownership are enforced and Windows/VM tests pass. Historical PR/VM evidence below remains archival, not today's PR state.

> **Latest handoff — 2026-10-11 16:56 UTC, overrides historical status lines below. GitHub Live remains authoritative.**
>
> **Completed:** #410 Phase 12E3a merged into main (`19df0f0`); #412 VM1 Teacher empty-state and documentation evidence merged into main (`f32039f`). VMPal 0.69 agent CLI controls two Windows 11 ARM64 VMs via the Mac; VM1 (`DF60038E-4C4D-4DCB-B310-1D2ACAAD798A`) currently locked, VM2 (`B20645A3-347F-4622-89DF-28283E936612`) confirmed usable for real interactive-window qualification. This is **Mac VMPal CLI/MCP bridge**, not direct native ChatGPT VMPal MCP connectivity.
>
> **Open and CI-green, not merged:** PR #413 12E3b clipboard injection, head `3b1d01e`, CI #1659 Portable Rust/Windows green, local `classmesh-control` 199 tests, fmt/Clippy green; security review tests enforce redacted Debug and non-Clone opaque authorized commands. PR #414 opt-in `-RequireResponsiveWindow` smoke, head `e67f49b`, CI #1661 Portable Rust/Windows green. Require review and user approval before merges into main.
>
> **Windows VM2 real smoke (PR #414):** CI #1661 artifact ID `11707807431` zip SHA `bb1fe7441518214b0b5ccf9c848df088e3a3504b060d9207fba465d076c883f3`; indexed Teacher EXE SHA `20eb252aa902398f9a488f3760d6e4cb57eaf0a5eaa186288fea6b8fb197f298`. `ValidateBundle` passed. Strict `-RequireResponsiveWindow` failed exit 1 when VC++ x64 runtime was absent; after saving snapshot `Before-VC-Redist-PR414-20261011` and installing official Microsoft-signed `vc_redist.x64.exe` (SHA `843068991daaa1f73ad9f6239bce4d0f6a07a51f18c37ea2a867e9beca71295c`, install exit 0), exact same artifact passed strict smoke with `main_window_observed=true`, `session_id=1`, `visual_accessibility_reviewed=null`, `physical_media_transport_qualified=null`. Default smoke passed separately and recorded `main_window_observed=null`. VM2 evidence: `C:\Users\ahmed\ClassMeshTeacherSmokePR414\evidence-strict\launch-smoke-evidence.json`. Detailed durable notes: [PR #414](https://github.com/faariis7/ClassMesh/pull/414), [Issue #411](https://github.com/faariis7/ClassMesh/issues/411).
>
> **Next:** (1) review #413/#414 against current main and seek user merge approval; (2) implement test-led authenticated Service↔Worker clipboard command execution/read-response routing, with capability/permission/sequence/correlation and cancellation cases; (3) resume 12D4b actual staged-file trusted candidate and transport/results; (4) keep all physical issues #3/#108/#153/#276/#281/#288 and 12B4b/12C4 open. Do **not** infer real network/Teacher↔Student integration or accessibility qualification from VM GUI smoke.


> Evidence snapshot: 2026-10-11. **GitHub Live is always authoritative.** Recheck current main, open PRs, Issues, jobs and instructions before work. This file is a checkpoint, not automatic proof that no later change exists.

## Current
- Main verified after documentation PR #409: `316067a7143179a3602a20dd149216b8860eb6e3`. Recheck GitHub Live before changing code.
- Active product Issue: [#328](https://github.com/faariis7/ClassMesh/issues/328), Phase 12 administrative features.
- Clipboard 12E3+ orchestration / Teacher UI **not yet implemented**; existing Phase 6E text-only bounded protocol must be reused.
- Phase 12D Teacher file transfer remains incomplete at the live staged-candidate producer and authenticated transport/result UI integration boundaries.

## Completed
- PR #407 (12E1): existing-wire 64 KiB clipboard text validation and unavailable-response semantics.
- PR #408 (12E2): central privileged ClipboardWrite dispatch calls `validate_write`, preserving validation before authorization/replay checks and explicit WriteClipboard permission.
- PRs #400–#405: bounded Teacher file-transfer UI pending-action/candidate lifecycle contracts; **not** a real end-to-end file-transfer claim.

## In progress
- Phase 12E3a PR #410 is in CI #1653 at this checkpoint (Portable Rust succeeded; Windows Build had not yet completed). Opaque dispatch tokens and their tests are proposed, not merged until all gates pass.

## Next
1. Inspect the current authenticated Teacher/Service post-Hello pipeline and existing clipboard read/write Worker routes.
2. Specify the smallest missing 12E3 slice, exact authorization/capability/sequence/correlation requirements and negative tests; retain a bounded queue and text-only wire.
3. Use test-first implementation on a branch from up-to-date main. Verify Rustfmt, Clippy, workspace tests and Portable Rust + Windows Build CI; review before merge.
4. Return to 12D4b's trusted staged-file producer and actual Teacher transport/result handoff without exposing arbitrary filesystem paths.
5. Execute exact-build interactive Teacher UI qualification on Windows; keep VM evidence distinct from physical PC/GPU/network acceptance.
6. Continue Phase 12F/12G then Phase 13 per ROADMAP, without closing open qualification gates.

## Blocked / deferred
- No second Windows target required yet; cross-VM/multi-PC tests are deliberately deferred.
- Hosted CI and one ARM64 virtual Windows instance do not qualify physical GPU capture, throughput, classroom-scale or two-physical-PC outcomes.
- Production Teacher file-pull candidate source, transport-result path, and clipboard interactive execution are not accepted by existing hosted CI.

## Open PRs
- ClassMesh: [PR #410](https://github.com/faariis7/ClassMesh/pull/410), Phase 12E3a, awaiting CI/review in this snapshot. [PR #409](https://github.com/faariis7/ClassMesh/pull/409) already merged.
- agent-skills: [PR #5](https://github.com/faariis7/agent-skills/pull/5) merged as `a4bead87e34e7180df939787e109bd66bfb6b642` after live 0.69 CLI/guest verification.

## CI status
- [PR #408 CI #1650](https://github.com/faariis7/ClassMesh/actions/runs/38145955105): completed success; Portable Rust and Windows Build jobs passed on head `0a6a65a`.
- [Merged-main CI #1651](https://github.com/faariis7/ClassMesh/actions/runs/38146937198): completed success; Portable Rust and Windows Build jobs passed on `780d7ec`.
- [PR #409 CI #1652](https://github.com/faariis7/ClassMesh/actions/runs/38150139588): Portable Rust + Windows Build completed successfully on `9fd51a8` before squash merge `316067a`.
- PR #410 CI #1653: Portable Rust success, Windows Build still pending as this checkpoint was authored. Verify CI Live before merging; do not substitute earlier green statuses.
- The statuses above apply **only to those exact commits**, not to future PRs.

## VMPal / test evidence
- Mac host observed VMPal 0.69 build 69; `vmpal list --json` confirms Windows VM 1 (`DF60038E-4C4D-4DCB-B310-1D2ACAAD798A`) running with agent control enabled.
- Guest `vmpal exec` succeeded: Windows 11 Pro ARM64 24H2, OS build 26100, PowerShell 5.1.26100.9457, interactive user. `vmpal ui ... status --json` reports authorized USB-HID control; `observe --text` returned desktop text. VMPal Tools 0.48.
- This confirms **CLI bridge access via Remote Desktop Commander**, not a native VMPal MCP connection in this conversation.
- **Exact-build Teacher GUI runtime evidence (2026-10-11):** CI #1646 x64 `classmesh-teacher-ui.exe` SHA-256 `ce9e88e3d724dbf11b92a7aa23eae9da77023c7480aa3c3e2ff02e17676eb75e` initially failed visibly with missing `VCRUNTIME140.dll` on the ARM64 Windows VM. A VMPal snapshot `Before-VC-Redist-ClassMesh-2026-10-11` was taken. Downloaded official Microsoft x64 VC++ redistributable, verified Valid Microsoft Corporation Authenticode signature (SHA-256 `843068991daaa1f73ad9f6239bce4d0f6a07a51f18c37ea2a867e9beca71295c`), installed using `/install /quiet /norestart`, exit 0; x64+ARM64 version `14.51.36247.00` appeared in registry.
- **GUI re-test:** Same executable then showed ClassMesh Teacher in interactive Session 1, `Responding=True`, with truthful empty states and successful VMPal HID navigation of Classroom, Focus, Presentation, Diagnostics and Device Actions; screenshots retained on authorized Mac in `/tmp/classmesh-teacher-{classroom,focus,presentation,diagnostics,actions,tab-focus}-20261011.png`. Process remained responsive on subsequent check. This is a *single-VM visual/launch qualification only*, not authenticated production clipboard, FileTransfer or physical network/GPU evidence. Deployment fix tracked [Issue #411](https://github.com/faariis7/ClassMesh/issues/411).

## Physical gates (OPEN)
- Phase 4 Issue #3: two physical Windows PCs, 1080p30/latency/impairment/soak; UDP vs QUIC Datagram choice remains undecided.
- Phase 6F Issue #108; Phase 7D/7H #153; Phase 8D #276; Phase 9F #281; Phase 10G #288.
- Phase 12B4b safe Lock/destructive power acceptance; Phase 12C4b interactive Teacher UI qualification; Phase 12D4 real file-transfer runtime/visual qualification.

## Next executable task
**12E3b after #410 CI/merge:** consume opaque authorized clipboard read/write tokens through a narrow bounded Service→Worker seam with exact session/request/capability/permission binding, defined read-response correlation, failure/backpressure/cancel tests and injected non-destructive Windows interfaces. No production clipboard claim until such routing exists. No parallel clipboard protocol or shell endpoint.

## Operating rules
- Read `.agents/skills/classmesh-engineering/SKILL.md`, `docs/WORK_PLAN.md`, `docs/IMPLEMENTATION_STATUS.md`, `docs/ROADMAP.md` and affected security/protocol docs.
- The repository root did not contain `AGENTS.md` on 2026-10-11; recheck before later edits.
- Preserve least privilege, bounded queues, explicit replay suppression, existing protocol versioning and no destructive tests on hosted runners or a non-disposable VM.
