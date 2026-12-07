# Core synthetic trusted time adapter

Stacked on #787 (8f4e1bd). Rust verifies exact testing-only ES256 time anchor, pinned key, canonical signed payload, expected challenge/device and independently supplied boot/tick context; 10-second RTT, conservative ceil seconds, 37-day observation window and monotonic floor. Same-boot projection and previous retained floor prevent a fresh signed response reducing time; explicit reboot requires a new challenge and retains previous floor. No protected persistence or authenticated OS boot identity, transport, production clock, runtime admission or fallback. No session interruption.

New synthetic admission and renewal use the conservative issuance lower bound.
A refresh on the same boot retains the greater of the new signed second and
the still-observable prior lower bound at receipt. The independent,
round-trip-adjusted upper bound continues to govern expiry. A reboot requires
fresh signed time, and older records without an issuance bound must refresh.

RED missing module PID 82490. GREEN existing public Windows CNG/GetTickCount64 fixture (PID 82513). Fresh actual VM1 Windows 11 build 26100 PowerShell 5.1 CNG signature generated with ephemeral nonexported key: 15 ms synthetic local signing RTT and 1266 ms tick observation delta; Rust verified fresh fixture through explicit local override (PID 84673), both focused tests passed including validly signed stale, same-boot projection, reboot, duplicate and noncanonical payload. Original public fixture kept as separate segments. Native existing DPAPI tests also passed PID 82663, showing authentic old ciphertext is decryptable but rejected by an independent volatile lab reference; NOT integrated Rust durable protection. Exact hosted CI and independent review required before merge.
