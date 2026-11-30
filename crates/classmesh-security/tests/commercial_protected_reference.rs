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

#[test]
fn synthetic_reference_cas_rejects_stale_writer_and_recovers_after_commit() {
    use classmesh_security::commercial_protected_reference::advance_test_reference;
    let old = b"old authenticated ciphertext";
    let staged = b"next authenticated ciphertext";
    let stale = ProtectedReference::for_candidate("synthetic-device", 1, old).unwrap();
    let mut retained = Some(stale.clone());
    let slot = BlobSlot {
        generation: 2,
        bytes: staged,
    };
    let committed =
        advance_test_reference("synthetic-device", &mut retained, &stale, slot).unwrap();
    assert_eq!(retained.as_ref(), Some(&committed));
    assert_eq!(committed.generation(), 2);
    assert_eq!(
        select_committed_blob(
            "synthetic-device",
            &committed,
            Some(BlobSlot {
                generation: 1,
                bytes: old
            }),
            Some(slot)
        )
        .unwrap(),
        staged
    );
    assert!(
        advance_test_reference(
            "synthetic-device",
            &mut retained,
            &stale,
            BlobSlot {
                generation: 2,
                bytes: b"competing writer"
            }
        )
        .is_err()
    );
    assert_eq!(retained, Some(committed));
}

#[test]
fn synthetic_reference_cas_rejects_missing_scope_and_generation_without_mutation() {
    use classmesh_security::commercial_protected_reference::advance_test_reference;
    let old = ProtectedReference::for_candidate("synthetic-device", 1, b"old").unwrap();
    let mut retained = None;
    let valid = BlobSlot {
        generation: 2,
        bytes: b"next",
    };
    assert!(advance_test_reference("synthetic-device", &mut retained, &old, valid).is_err());
    assert_eq!(retained, None);
    retained = Some(old.clone());
    for (scope, slot) in [
        ("other-device", valid),
        (
            "synthetic-device",
            BlobSlot {
                generation: 1,
                bytes: b"same",
            },
        ),
        (
            "synthetic-device",
            BlobSlot {
                generation: 3,
                bytes: b"skipped",
            },
        ),
        (
            "synthetic-device",
            BlobSlot {
                generation: 2,
                bytes: b"",
            },
        ),
    ] {
        assert!(advance_test_reference(scope, &mut retained, &old, slot).is_err());
        assert_eq!(retained, Some(old.clone()));
    }
    let different = ProtectedReference::for_candidate("synthetic-device", 1, b"other").unwrap();
    assert!(advance_test_reference("synthetic-device", &mut retained, &different, valid).is_err());
    assert_eq!(retained, Some(old));
}

#[test]
fn synthetic_reference_cas_generation_ceiling_is_fail_closed() {
    use classmesh_security::commercial_protected_reference::advance_test_reference;
    let last =
        ProtectedReference::for_candidate("synthetic-device", 9_007_199_254_740_991, b"last")
            .unwrap();
    let mut retained = Some(last.clone());
    assert!(
        advance_test_reference(
            "synthetic-device",
            &mut retained,
            &last,
            BlobSlot {
                generation: 9_007_199_254_740_992,
                bytes: b"next"
            }
        )
        .is_err()
    );
    assert_eq!(retained, Some(last));
}
