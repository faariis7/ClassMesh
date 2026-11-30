#![cfg(feature = "experimental-commercial-synthetic")]
use classmesh_security::commercial_protected_reference::{
    BlobSlot, ProtectedReference, select_committed_blob,
};

#[test]
fn exact_scope_generation_and_ciphertext_recovery() {
    let old = b"old authentic ciphertext";
    let current = b"current authentic bytes";
    let future = b"future uncommitted blob";
    let reference = ProtectedReference::for_candidate("synthetic-device", 2, current).unwrap();
    let a = BlobSlot {
        generation: 1,
        bytes: old,
    };
    let b = BlobSlot {
        generation: 2,
        bytes: current,
    };
    let c = BlobSlot {
        generation: 3,
        bytes: future,
    };
    assert_eq!(
        select_committed_blob("synthetic-device", &reference, Some(a), Some(b)).unwrap(),
        current
    );
    assert_eq!(
        select_committed_blob("synthetic-device", &reference, Some(b), Some(c)).unwrap(),
        current
    );
    assert!(select_committed_blob("synthetic-device", &reference, Some(a), Some(c)).is_err());
    assert!(select_committed_blob("other-device", &reference, Some(b), None).is_err());
    assert!(
        select_committed_blob(
            "synthetic-device",
            &reference,
            Some(BlobSlot {
                generation: 1,
                bytes: current
            }),
            None
        )
        .is_err()
    );
    assert!(
        select_committed_blob(
            "synthetic-device",
            &reference,
            Some(BlobSlot {
                generation: 2,
                bytes: old
            }),
            None
        )
        .is_err()
    );
    assert!(select_committed_blob("synthetic-device", &reference, None, None).is_err());
    assert!(ProtectedReference::for_candidate("synthetic-device", 0, current).is_err());
    assert!(ProtectedReference::for_candidate("synthetic-device", 2, &vec![0; 98305]).is_err());
    assert!(ProtectedReference::for_candidate("synthetic-device", 2, &[]).is_err());
}
