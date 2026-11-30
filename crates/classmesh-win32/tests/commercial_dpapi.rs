#![cfg(all(windows, feature = "experimental-commercial-synthetic"))]
use classmesh_win32::commercial_dpapi::{protect_test_checkpoint, unprotect_test_checkpoint};

#[test]
fn native_dpapi_current_user_exact_device_scope_and_bounds() {
    let maximum = vec![0x42; 65536];
    let maximum_cipher = protect_test_checkpoint("synthetic-device", &maximum).unwrap();
    assert_eq!(
        unprotect_test_checkpoint("synthetic-device", &maximum_cipher)
            .unwrap()
            .as_slice(),
        maximum.as_slice()
    );
    let data = b"synthetic Core grant/time checkpoint";
    let ciphertext = protect_test_checkpoint("synthetic-device", data).unwrap();
    assert_ne!(ciphertext.as_slice(), data);
    assert_eq!(
        unprotect_test_checkpoint("synthetic-device", &ciphertext)
            .unwrap()
            .as_slice(),
        data
    );
    assert!(unprotect_test_checkpoint("other-device", &ciphertext).is_err());
    let mut changed = ciphertext.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    assert!(unprotect_test_checkpoint("synthetic-device", &changed).is_err());
    assert!(protect_test_checkpoint("synthetic-device", &[]).is_err());
    assert!(protect_test_checkpoint("synthetic-device", &vec![0; 65537]).is_err());
    assert!(protect_test_checkpoint("BAD", &[1]).is_err());
    assert!(unprotect_test_checkpoint("synthetic-device", &vec![0; 98305]).is_err());
    // A valid old ciphertext remains decryptable. DPAPI alone is not rollback protection.
    let new = protect_test_checkpoint("synthetic-device", b"synthetic-next").unwrap();
    assert_ne!(new, ciphertext);
    assert_eq!(
        unprotect_test_checkpoint("synthetic-device", &ciphertext)
            .unwrap()
            .as_slice(),
        data
    );
}

#[test]
fn native_dpapi_recovery_uses_exact_independent_ciphertext_reference() {
    use classmesh_security::commercial_protected_reference::{
        BlobSlot, ProtectedReference, select_committed_blob,
    };
    let scope = "synthetic-device";
    let old = protect_test_checkpoint(scope, b"sequence-one").unwrap();
    let current = protect_test_checkpoint(scope, b"sequence-two").unwrap();
    let future = protect_test_checkpoint(scope, b"sequence-three").unwrap();
    let proposed = ProtectedReference::for_candidate(scope, 2, &current).unwrap();
    let reference = ProtectedReference::from_authenticated_parts(
        scope,
        proposed.generation(),
        proposed.digest(),
    )
    .unwrap();
    let a = BlobSlot {
        generation: 1,
        bytes: &old,
    };
    let b = BlobSlot {
        generation: 2,
        bytes: &current,
    };
    let c = BlobSlot {
        generation: 3,
        bytes: &future,
    };
    for (primary, stage) in [(a, b), (b, c)] {
        let exact = select_committed_blob(scope, &reference, Some(primary), Some(stage)).unwrap();
        assert_eq!(
            unprotect_test_checkpoint(scope, exact).unwrap().as_slice(),
            b"sequence-two"
        );
    }
    assert_eq!(
        unprotect_test_checkpoint(scope, &old).unwrap().as_slice(),
        b"sequence-one"
    );
    assert!(select_committed_blob(scope, &reference, Some(a), Some(c)).is_err());
    let mut modified = current.clone();
    modified[0] ^= 1;
    assert!(
        select_committed_blob(
            scope,
            &reference,
            Some(BlobSlot {
                generation: 2,
                bytes: &modified
            }),
            None
        )
        .is_err()
    );
    assert!(select_committed_blob(scope, &reference, None, None).is_err());
    // Explicitly demonstrate the limit if the independent reference is rolled back too.
    let rolled_back = ProtectedReference::for_candidate(scope, 1, &old).unwrap();
    assert_eq!(
        select_committed_blob(scope, &rolled_back, Some(a), None).unwrap(),
        old
    );
}
