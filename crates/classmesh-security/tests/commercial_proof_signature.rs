#![cfg(feature = "experimental-commercial-synthetic")]
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use classmesh_security::commercial_grant::{GrantIdentity, GrantRole};
use classmesh_security::commercial_proof_intent::{
    ProofPurpose, TestProofChallenge, TestProofIntent, verify_test_device_proof_signature,
};
use serde_json::Value;

// Public, non-secret request identifier from the Commercial CNG fixture;
// not an API key, authentication credential, or signing key.
const PUBLIC_FIXTURE_OPERATION_ID: &str = "synthetic-operation-0001";

#[test]
fn native_public_cng_vectors_bind_exact_online_proof_to_local_key() {
    let vectors: Value =
        serde_json::from_str(include_str!("fixtures/commercial-native-device-proof.json")).unwrap();
    let sets = vectors.as_array().unwrap();
    assert_eq!(sets.len(), 2);
    let mut accepted = 0;
    let mut other_valid_point = vec![4u8];
    for coordinate in ["x", "y"] {
        other_valid_point.extend(
            URL_SAFE_NO_PAD
                .decode(sets[1]["publicKey"][coordinate].as_str().unwrap())
                .unwrap(),
        );
    }
    for set in sets {
        let mut point = vec![4u8];
        for coordinate in ["x", "y"] {
            point.extend(
                URL_SAFE_NO_PAD
                    .decode(set["publicKey"][coordinate].as_str().unwrap())
                    .unwrap(),
            );
        }
        for proof in set["proofs"].as_array().unwrap() {
            let payload = proof["payload"].as_str().unwrap();
            let fields: Value = serde_json::from_str(payload).unwrap();
            let purpose = if fields[1] == "LEASE_RENEWAL" {
                ProofPurpose::LeaseRenewal
            } else {
                ProofPurpose::InitialGrantRecovery
            };
            let identity = GrantIdentity {
                organization: "synthetic-org",
                license: "synthetic-license",
                device: "synthetic-device",
                role: GrantRole::Student,
                thumbprint: fields[8].as_str().unwrap(),
            };
            let intent = TestProofIntent::Registered {
                identity,
                purpose,
                operation_key: PUBLIC_FIXTURE_OPERATION_ID,
                minimum_term_revision: 1,
            };
            let response = TestProofChallenge {
                challenge_id: fields[7].as_str().unwrap(),
                payload,
                expires_at: 1_800_000_300,
                enrollment_thumbprint: None,
            };
            let signature = URL_SAFE_NO_PAD
                .decode(proof["signature"].as_str().unwrap())
                .unwrap();
            let result = verify_test_device_proof_signature(
                intent,
                response,
                1_800_000_000,
                &point,
                &signature,
            );
            if fields[0] == "ClassMesh:offline-registered-device-proof:v1" {
                assert!(result.is_err());
                continue;
            }
            assert!(result.is_ok());
            accepted += 1;
            if set["provider"] == "Microsoft Software Key Storage Provider" {
                assert!(
                    verify_test_device_proof_signature(
                        intent,
                        response,
                        1_800_000_000,
                        &other_valid_point,
                        &signature
                    )
                    .is_err()
                );
            }
            let mut changed_fields = fields.clone();
            changed_fields[10] = serde_json::json!(URL_SAFE_NO_PAD.encode([3u8; 32]));
            let changed_payload = changed_fields.to_string();
            let changed = TestProofChallenge {
                payload: &changed_payload,
                ..response
            };
            assert!(
                classmesh_security::commercial_proof_intent::prepare_test_device_proof(
                    intent,
                    changed,
                    1_800_000_000
                )
                .is_ok()
            );
            assert!(
                verify_test_device_proof_signature(
                    intent,
                    changed,
                    1_800_000_000,
                    &point,
                    &signature
                )
                .is_err()
            );
            let mut bad_signature = signature.clone();
            bad_signature[0] ^= 1;
            assert!(
                verify_test_device_proof_signature(
                    intent,
                    response,
                    1_800_000_000,
                    &point,
                    &bad_signature
                )
                .is_err()
            );
            assert!(
                verify_test_device_proof_signature(
                    intent,
                    response,
                    1_800_000_000,
                    &point,
                    &signature[..63]
                )
                .is_err()
            );
            let mut wrong_point = point.clone();
            wrong_point[1] ^= 1;
            assert!(
                verify_test_device_proof_signature(
                    intent,
                    response,
                    1_800_000_000,
                    &wrong_point,
                    &signature
                )
                .is_err()
            );
            let mut wrong_format = point.clone();
            wrong_format[0] = 2;
            assert!(
                verify_test_device_proof_signature(
                    intent,
                    response,
                    1_800_000_000,
                    &wrong_format,
                    &signature
                )
                .is_err()
            );
            assert!(
                verify_test_device_proof_signature(
                    intent,
                    response,
                    1_800_000_300,
                    &point,
                    &signature
                )
                .is_err()
            );
        }
    }
    assert_eq!(accepted, 4);
}
