# Native synthetic checkpoint recovery — 2026-12-02

This disposable Windows lab builds on the isolated reference transaction in Core #797. It composes CurrentUser DPAPI ciphertext with a separate administrator-protected Registry reference. The filtered lab token creates and reads the files. The elevated token updates only its unique 64-bit HKLM fixture leaf and never opens the filtered user's paths. A host driver sends only validated SHA-256 digests between the two operations. It uses a test fixture prefix and scope, synthetic generation payloads and existing VMPal authorization. There are no Service, Teacher, installer or Cargo feature changes.

## Commit and interruption checks

1. Confirm both disposable file paths and the Registry leaf are absent. Create the reference fixture with the existing strict ACL. Create both ciphertexts with `CreateNew`, flush each to the OS, and compare exact bytes through the original handle. The test-only bootstrap replaces the placeholder reference with the digest of generation 1 via an exact native transaction, checked `RegFlushKey` and readback.
2. Recover generation 1 even though generation 2 already exists. Start a transaction to advance, then exit the guest writer after staging the candidate reference and reservation. A separate process must reopen the original digest and original reservation. Generation 2 remains ineligible.
3. Advance using the same native exact-reference transaction and checked flush/readback. Reopen the new digest and reservation in another process. The filtered token recovers only matching generation-2 ciphertext. The old ciphertext still decrypts but cannot satisfy the new reference. The filtered token's Registry read and write attempts are denied.
4. With `--restart`, verify an advanced Windows boot time. Reopen the identical generation-2 digest and reservation, then recover the exact staged checkpoint. Remove the stage and require recovery denial despite the authentic old file. Remove only the two specific paths and nonrecursive Registry leaf, then verify absence. An unknown guest outcome leaves the exact scope for inspection after quiescence.

## Reproduce and evidence

Run only on the authorized isolated Windows VM. Hosted CI runs the mocked driver tests and syntax/compile-only probes with no native lab mutations.

```sh
python3 -B -m unittest discover -s scripts/tests -p 'test_commercial_native*.py'
python3 -B scripts/tests/commercial_native_checkpoint_recovery.py --vm DF60038E --restart
```

The host RED initially failed on the missing driver. A second RED failed when the orchestration omitted the filtered-token ACL probe. GREEN: all 24 host tests passed. Actual VM1 (Windows 11 24H2 ARM64 26100.9711, VMPal Tools 0.78) returned `NATIVE_CHECKPOINT_LAB_PASS` and exit 0. Final scope ended in `7e0533c326e6493592563ca35c54738a`. The Windows boot timestamp advanced from `2026-12-01T21:39:13.430939Z` to `2026-12-01T21:40:41.443762Z`. The stage was recovered before and after restart, the authentic-old-only case was denied, and both files and Registry fixture were confirmed absent.

DPAPI uses Windows `.NET ProtectedData` in this lab and the test-only host driver orchestrates the trust boundary. Production adapter integration, authenticated first enrollment, retained-handle parent/link attestation, actual Service identity, separate unprivileged identity, attacks by privileged actors, abrupt power loss, full disk/VM snapshot rollback and production qualification remain open. [Microsoft DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata) · [Microsoft RegFlushKey](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regflushkey)

Independent review of `98f21e8ecd7c34dd9c784f4017b6bb8694906077` found that failed create-only staging could trigger deletion of unconfirmed paths and that the missing-stage case used a separate selector path. The follow-up gates file and key cleanup on acknowledged creation and invokes the regular recovery entry point for the missing-stage case. That entry point must confirm the old file remains authentic and return the specific missing-committed-ciphertext witness and exit 98. The two host regressions failed before the change. A native follow-up reached pre-restart recovery, then VMPal failed to restore sign-in and the driver preserved scope `ClassMesh-commercial-reference-lab-8888ab70e8134fab97c2bcfbda7fa105`. Independent readback, cleanup and another native run require authorized guest access.

Further source review required cleanup to bind to the original file objects across reopening. The lab now records the file identity and exact ciphertext digest at create-only staging, rejects reparse files, and uses only the checked handle to mark an owned file for deletion. An unexpected identity or changed ciphertext is preserved for inspection. A host regression verifies that missing ownership witnesses prevent automatic deletion. The new Windows cleanup paths need native confirmation after authorized sign-in.

The driver records the synthetic stage digests, ownership tokens, reference digests and reservations before operations that could leave the outcome unknown. Cleanup opens files exclusively, and the absence witness requires a native file-not-found result.
