#![cfg(feature = "experimental-commercial-synthetic")]
use classmesh_security::commercial_protected_reference::{
    BlobSlot, ProtectedReference, decode_test_reference_record, encode_test_reference_record,
    select_committed_blob,
};

#[test]
fn reference_record_round_trip_is_exact_and_scope_bound() {
    let bytes = b"synthetic sealed bytes";
    let reference = ProtectedReference::for_candidate("synthetic-device", 42, bytes).unwrap();
    let encoded = encode_test_reference_record(&reference);
    let decoded = decode_test_reference_record("synthetic-device", &encoded).unwrap();
    assert_eq!(decoded, reference);
    assert_eq!(encode_test_reference_record(&decoded), encoded);
    assert_eq!(
        select_committed_blob(
            "synthetic-device",
            &decoded,
            Some(BlobSlot {
                generation: 42,
                bytes
            }),
            None
        )
        .unwrap(),
        bytes
    );
    assert!(decode_test_reference_record("other-device", &encoded).is_err());
    assert!(decode_test_reference_record("Synthetic-device", &encoded).is_err());
}

#[test]
fn rejects_noncanonical_or_out_of_range_records() {
    let reference = ProtectedReference::for_candidate("synthetic-device", 42, b"bytes").unwrap();
    let original = encode_test_reference_record(&reference);
    assert!(
        decode_test_reference_record("synthetic-device", &original[..original.len() - 1]).is_err()
    );
    let mut extended = original.to_vec();
    extended.push(0);
    assert!(decode_test_reference_record("synthetic-device", &extended).is_err());
    let mut bad = original;
    bad[0] ^= 1;
    assert!(decode_test_reference_record("synthetic-device", &bad).is_err());
    for len in [0, 65, 1] {
        bad = original;
        bad[8] = len;
        assert!(decode_test_reference_record("synthetic-device", &bad).is_err());
    }
    bad = original;
    bad[9 + 64 - 1] = 1;
    assert!(decode_test_reference_record("synthetic-device", &bad).is_err());
    for generation in [0_u64, 9_007_199_254_740_992, u64::MAX] {
        bad = original;
        bad[73..81].copy_from_slice(&generation.to_be_bytes());
        assert!(decode_test_reference_record("synthetic-device", &bad).is_err());
    }
    bad = original;
    bad[9] = b'X';
    assert!(decode_test_reference_record("synthetic-device", &bad).is_err());
}

#[test]
fn record_round_trip_supports_maximum_scope_and_generation() {
    let scope = "a".repeat(64);
    let reference =
        ProtectedReference::for_candidate(&scope, 9_007_199_254_740_991, b"bytes").unwrap();
    assert_eq!(
        decode_test_reference_record(&scope, &encode_test_reference_record(&reference)).unwrap(),
        reference
    );
}

#[test]
fn record_matches_independent_golden_layout() {
    let mut golden = b"CMREF001\x01a".to_vec();
    golden.extend([0; 63]);
    golden.extend([0, 0, 0, 0, 0, 0, 0, 1]);
    golden.extend([0x5a; 32]);
    assert_eq!(golden.len(), 113);
    let reference = ProtectedReference::from_authenticated_parts("a", 1, [0x5a; 32]).unwrap();
    assert_eq!(encode_test_reference_record(&reference).as_slice(), golden);
    assert_eq!(
        decode_test_reference_record("a", &golden).unwrap(),
        reference
    );
    for bad_scope in ["", "é", "a/b", "a A", "1a", &"a".repeat(65)] {
        assert!(decode_test_reference_record(bad_scope, &golden).is_err());
    }
    for len in [0, 1, 7, 8, 9, 10, 112] {
        assert!(decode_test_reference_record("a", &golden[..len]).is_err());
    }
    golden[10] = 1;
    assert!(decode_test_reference_record("a", &golden).is_err());
}

#[test]
fn record_decoding_is_not_authentication_or_blob_verification() {
    let bytes = b"original sealed bytes";
    let reference = ProtectedReference::for_candidate("a", 1, bytes).unwrap();
    let mut record = encode_test_reference_record(&reference);
    record[112] ^= 1;
    let decoded = decode_test_reference_record("a", &record).unwrap();
    assert_ne!(decoded, reference);
    assert!(
        select_committed_blob(
            "a",
            &decoded,
            Some(BlobSlot {
                generation: 1,
                bytes
            }),
            None
        )
        .is_err()
    );
}
