# Historical Gitleaks finding dispositions

[Run 47545886737, attempt 1](https://github.com/faariis7/ClassMesh/actions/runs/47545886737/job/145754288393) on `b468eedbafe54b3d177eb40c0e2be9e02cb368d4` used Gitleaks 8.24.3. The scan emitted eight finding fingerprints across four commits. A ninth `Commit` line came from the GitHub runner image metadata. One finding was reachable from both the unified candidate and Core `main` at `0559455700196bdc54922be764b4539337ee18dc`. The candidate introduced zero additional reachable findings in this scan.

| Historical commit | Location | Rule | Classification and disposition |
| --- | --- | --- | --- |
| `7622039bade290bab04cc3eda2c825b5820a93de` | `crates/classmesh-security/tests/commercial_proof_signature.rs:51` | `generic-api-key` | Hard-coded request operation ID in a synthetic registered device-proof signature test. The verifier binds the operation ID inside the signed intent. |
| `3503d05c92371a9788a60ba789eb0949d521d20f` | `tools/classmesh-lab/src/bin/classmesh-multicast-probe.rs:400` | `generic-api-key` | Multicast packet correlation value in a `#[cfg(test)]` unit test. |
| `788164b94d21a37b9db58b8a4a9c524b018fea2a` | `tools/classmesh-lab/src/bin/classmesh-multicast-probe.rs:397` | `generic-api-key` | A second historical occurrence of the same unit-test packet correlation value. |
| `89b64c671bcca07855e71345f62e6e807fe2e9bb` | `crates/classmesh-security/tests/fixtures/commercial-grants.json:46` | `jwt` | Initial synthetic grant verified under the fixture public key and synthetic organization, license and device identifiers. |
| `89b64c671bcca07855e71345f62e6e807fe2e9bb` | `crates/classmesh-security/tests/fixtures/commercial-grants.json:70` | `jwt` | Renewed synthetic grant verified under the same fixture identity and public key. |
| `89b64c671bcca07855e71345f62e6e807fe2e9bb` | `crates/classmesh-security/tests/fixtures/commercial-grants.json:91` | `jwt` | Legacy synthetic grant verified under the same fixture identity and public key. The fixture retains it for compatibility testing. |
| `89b64c671bcca07855e71345f62e6e807fe2e9bb` | `crates/classmesh-security/tests/fixtures/commercial-grants.json:114` | `jwt` | Perpetual synthetic grant verified under the same fixture identity and public key. |
| `89b64c671bcca07855e71345f62e6e807fe2e9bb` | `crates/classmesh-security/tests/fixtures/commercial-grants.json:117` | `jwt` | Tampered negative test fixture. The ES256 signature failed validation under the fixture public key as expected. |

The original Git objects, the detector fingerprint locations and the fixture's own identity and public key were checked offline. Current uses of the grant fixture are tests and the explicitly synthetic registry lab example. No credential revocation or rotation is indicated for these eight findings. This conclusion is scoped to these occurrences. The output record contains counts, identifiers of commits and paths, and verification results. It contains no matched values or token data.

## Reproduce the detector verification

The local verification on December 5 reproduced eight findings and exit 1 before the exact dispositions. The same scan then returned exit 0 and zero findings. The disposable repository control still reported the multicast value at the same path and line under a new commit. Its exit code was 1.

1. With Gitleaks 8.24.3 and the dispositions file absent, scan the four listed commits using `git` mode with `--log-opts="--no-walk <four commit SHAs>"` and `--redact=100`. Expect exit 1 and eight fingerprints.
2. Repeat with the root `.gitleaksignore` present. Expect exit 0 and zero findings for those commits. Each disposition uses the [upstream exact fingerprint format](https://github.com/gitleaks/gitleaks/blob/v8.24.3/README.md#gitleaksignore) with commit, path, rule and line.
3. In a disposable repository, commit the proven multicast test source at the same path. Copy `.gitleaksignore` into that repository and scan it in redacted Git mode. The new commit must still trigger the detector at the same line. Discard the disposable repository after recording only the result.
4. Run the configured security workflow on the exact candidate branch and inspect both the Gitleaks and CodeQL jobs. Record independent disposition approval separately before promoting the candidate.
