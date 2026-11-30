#![cfg(windows)]
use classmesh_win32::commercial_dpapi::{protect_test_checkpoint, unprotect_test_checkpoint};

#[test]
fn native_dpapi_current_user_exact_device_scope_and_bounds() {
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
