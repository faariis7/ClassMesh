# Commercial Core: gated synthetic integration candidate

Owner-approved Core implementation, but not production authority. Consolidates #786/#787/#789/#790 and exact encrypted-blob reference selection. The previous incremental PRs must not merge individually: independent review found their test APIs exposed in default builds. This candidate explicitly gates all commercial APIs behind experimental-commercial-synthetic (default off), adds default compile-fail API checks and explicit opt-in CI test/Clippy after preserving the Windows default-feature native artifact. No runtime routing, production keys, network or installer changes.

## Verification
- Native VM1 Windows 11 ARM64, Rust 1.99: fresh CNG ES256 signature verified by Rust (15 ms synthetic RTT, 1266 ms observation delta); existing PowerShell DPAPI positive/negative tests passed (82663).
- Native isolated Rust DPAPI adapter RED 86278, GREEN 86350; integrated exact ciphertext reference passed 88317 after adding already installed LLVM to process PATH only. Wrong scope, tamper, oversize, old authentic ciphertext, exact committed primary/stage, missing reference and explicit simultaneous reference rollback limitation.
- Independent Codex review 87921 completed; three findings: default feature exposure, refresh with lost retained state, DPAPI rejected output length in Drop.
- RED 89772: default compile-fail test unexpectedly compiled and enrolled refresh API missing. GREEN 89876: four compile-fail tests, explicit fresh vs enrolled time/grant APIs, valid signed anchor rejected if retained state absent, DPAPI output metadata validated before ownership/slicing. Native gated isolated workspace 91407 passed default Win32 compile-fail, opt-in metadata, maximum input, DPAPI+reference and scoped Clippy. No system installation.
- Full Mac default workspace and explicit opt-in suite, lint and fmt: PID 92123 exit 0, 1339 successful test executions across both runs (1170 default workspace, 169 opt-in repeat coverage), zero failures. This is not a count of unique tests or Windows full-workspace evidence.
- Targeted independent re-review 94692: no remaining actionable findings in the three areas; source-only review. Exact-head CI still required. Actual native tests are isolated module evidence, not full Service integration.
- Existing CI native artifact helper from #774 isolated in #788 (no MSRV or dependency changes); this candidate depends on it. Do not bypass the existing MSRV check.

## Remaining
Actual independently protected durable reference/CAS and enrollment authority, OS-authenticated boot/time context, device key and rotation/revocation, trusted persistence and default-off runtime composition; preserve existing local authorization and active session/stop/cleanup. No production endpoint or paid resource. Hardware-backed rollback resistance, whole VM rollback, installer, real Service identity and two-PC qualification remain open.
