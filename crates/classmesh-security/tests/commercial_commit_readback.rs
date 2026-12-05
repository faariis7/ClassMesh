#![cfg(feature = "experimental-commercial-synthetic")]
use classmesh_security::commercial_protected_reference::{
    BlobSlot, CommitReadback, ProtectedReference, classify_test_commit_readback,
};

const SCOPE: &str = "synthetic-device";
const OLD: &[u8] = b"old synthetic sealed bytes";
const NEW: &[u8] = b"new synthetic sealed bytes";

fn slot(generation: u64, bytes: &[u8]) -> BlobSlot<'_> {
    BlobSlot { generation, bytes }
}

#[test]
fn old_or_candidate_readback_requires_exact_committed_ciphertext() {
    let expected = ProtectedReference::for_candidate(SCOPE, 10, OLD).unwrap();
    let next = ProtectedReference::for_candidate(SCOPE, 11, NEW).unwrap();
    assert_eq!(
        classify_test_commit_readback(
            SCOPE,
            &expected,
            &next,
            Some(&expected),
            Some(slot(10, OLD)),
            Some(slot(11, NEW))
        )
        .unwrap(),
        CommitReadback::PreviousVisible
    );
    assert_eq!(
        classify_test_commit_readback(
            SCOPE,
            &expected,
            &next,
            Some(&next),
            Some(slot(10, OLD)),
            Some(slot(11, NEW))
        )
        .unwrap(),
        CommitReadback::CandidateVisible
    );
    assert_eq!(
        classify_test_commit_readback(
            SCOPE,
            &expected,
            &next,
            Some(&next),
            Some(slot(11, NEW)),
            None
        )
        .unwrap(),
        CommitReadback::CandidateVisible
    );
    assert!(
        classify_test_commit_readback(
            SCOPE,
            &expected,
            &next,
            Some(&next),
            Some(slot(10, OLD)),
            None
        )
        .is_err()
    );
    assert!(
        classify_test_commit_readback(
            SCOPE,
            &expected,
            &next,
            Some(&expected),
            None,
            Some(slot(11, NEW))
        )
        .is_err()
    );
}

#[test]
fn ambiguous_or_unrelated_reference_never_permits_fallback() {
    let expected = ProtectedReference::for_candidate(SCOPE, 10, OLD).unwrap();
    let next = ProtectedReference::for_candidate(SCOPE, 11, NEW).unwrap();
    let competing = ProtectedReference::for_candidate(SCOPE, 11, b"competing ciphertext").unwrap();
    let future = ProtectedReference::for_candidate(SCOPE, 12, NEW).unwrap();
    let stale = ProtectedReference::for_candidate(SCOPE, 9, OLD).unwrap();
    let other = ProtectedReference::for_candidate("other-device", 11, NEW).unwrap();
    for observed in [
        None,
        Some(&competing),
        Some(&future),
        Some(&stale),
        Some(&other),
    ] {
        assert!(
            classify_test_commit_readback(
                SCOPE,
                &expected,
                &next,
                observed,
                Some(slot(10, OLD)),
                Some(slot(11, NEW))
            )
            .is_err()
        );
    }
    assert!(
        classify_test_commit_readback(
            SCOPE,
            &expected,
            &future,
            Some(&expected),
            Some(slot(10, OLD)),
            None
        )
        .is_err()
    );
    assert!(
        classify_test_commit_readback(
            SCOPE,
            &expected,
            &other,
            Some(&expected),
            Some(slot(10, OLD)),
            None
        )
        .is_err()
    );
    assert!(
        classify_test_commit_readback(
            SCOPE,
            &next,
            &expected,
            Some(&expected),
            Some(slot(10, OLD)),
            None
        )
        .is_err()
    );
    assert!(
        classify_test_commit_readback(
            "other-device",
            &expected,
            &next,
            Some(&expected),
            Some(slot(10, OLD)),
            None
        )
        .is_err()
    );
}

#[test]
fn matching_generation_with_mutated_ciphertext_does_not_count_as_recovery() {
    let expected = ProtectedReference::for_candidate(SCOPE, 10, OLD).unwrap();
    let next = ProtectedReference::for_candidate(SCOPE, 11, NEW).unwrap();
    assert!(
        classify_test_commit_readback(
            SCOPE,
            &expected,
            &next,
            Some(&next),
            Some(slot(11, OLD)),
            Some(slot(11, b"mutated"))
        )
        .is_err()
    );
}
