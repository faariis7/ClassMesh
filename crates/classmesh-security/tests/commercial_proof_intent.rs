#![cfg(feature = "experimental-commercial-synthetic")]
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use classmesh_security::commercial_grant::{GrantIdentity, GrantRole};
use classmesh_security::commercial_proof_intent::{
    ProofPurpose, TestProofChallenge, TestProofIntent, prepare_test_device_proof,
};
use serde_json::{Value, json};

const NOW: u64 = 1_800_000_000;
const CHALLENGE: &str = "11111111-1111-4111-8111-111111111111";
const GRANT: &str = "22222222-2222-4222-8222-222222222222";
const OP: &str = "operation-0000000001";

fn identity(thumbprint: &str) -> GrantIdentity<'_> {
    GrantIdentity {
        organization: "org-a",
        license: "lic-a",
        device: "device-a",
        role: GrantRole::Student,
        thumbprint,
    }
}
fn initial(thumbprint: &str, nonce: &str) -> Value {
    json!([
        "ClassMesh:device-enrollment:v1",
        "org-a",
        "lic-a",
        "STUDENT",
        GRANT,
        CHALLENGE,
        "device-a",
        thumbprint,
        nonce,
        NOW + 300
    ])
}
fn registered(thumbprint: &str, nonce: &str) -> Value {
    json!([
        "ClassMesh:registered-device-proof:v1",
        "LEASE_RENEWAL",
        "org-a",
        "lic-a",
        "STUDENT",
        "device-a",
        OP,
        CHALLENGE,
        thumbprint,
        2,
        nonce,
        NOW + 300
    ])
}
fn response<'a>(payload: &'a str, thumbprint: Option<&'a str>) -> TestProofChallenge<'a> {
    TestProofChallenge {
        challenge_id: CHALLENGE,
        payload,
        expires_at: NOW + 300,
        enrollment_thumbprint: thumbprint,
    }
}
fn enrollment(thumbprint: &str) -> TestProofIntent<'_> {
    TestProofIntent::Enrollment {
        identity: identity(thumbprint),
        grant_id: GRANT,
    }
}
fn renewal(thumbprint: &str) -> TestProofIntent<'_> {
    TestProofIntent::Registered {
        identity: identity(thumbprint),
        purpose: ProofPurpose::LeaseRenewal,
        operation_key: OP,
        minimum_term_revision: 2,
    }
}

#[test]
fn matches_commercial_public_enrollment_renewal_and_recovery_vectors() {
    let thumbprint = URL_SAFE_NO_PAD.encode([1u8; 32]);
    let nonce = URL_SAFE_NO_PAD.encode([2u8; 32]);
    let p = initial(&thumbprint, &nonce).to_string();
    let r = prepare_test_device_proof(
        enrollment(&thumbprint),
        response(&p, Some(&thumbprint)),
        NOW,
    )
    .unwrap();
    assert_eq!(r.payload(), p.as_bytes());
    assert_eq!(r.challenge_id(), CHALLENGE);
    assert_eq!(r.expires_at(), NOW + 300);
    let mut v = registered(&thumbprint, &nonce);
    let p = v.to_string();
    assert_eq!(
        prepare_test_device_proof(renewal(&thumbprint), response(&p, None), NOW)
            .unwrap()
            .payload(),
        p.as_bytes()
    );
    v[1] = json!("INITIAL_GRANT_RECOVERY");
    let p = v.to_string();
    let i = TestProofIntent::Registered {
        identity: identity(&thumbprint),
        purpose: ProofPurpose::InitialGrantRecovery,
        operation_key: OP,
        minimum_term_revision: 2,
    };
    assert!(prepare_test_device_proof(i, response(&p, None), NOW).is_ok());
}

#[test]
fn rejects_every_enrollment_binding_and_outer_receipt_change() {
    let thumbprint = URL_SAFE_NO_PAD.encode([1u8; 32]);
    let nonce = URL_SAFE_NO_PAD.encode([2u8; 32]);
    let v = initial(&thumbprint, &nonce);
    for (i, value) in [
        (0, json!("ClassMesh:offline-device-enrollment:v1")),
        (1, json!("other-org")),
        (2, json!("other-license")),
        (3, json!("TEACHER")),
        (4, json!(CHALLENGE)),
        (5, json!(GRANT)),
        (6, json!("other-device")),
        (7, json!(nonce)),
        (8, json!("AB")),
        (9, json!(NOW + 299)),
    ] {
        let mut bad = v.clone();
        bad[i] = value;
        let p = bad.to_string();
        assert!(
            prepare_test_device_proof(
                enrollment(&thumbprint),
                response(&p, Some(&thumbprint)),
                NOW
            )
            .is_err()
        );
    }
    let p = v.to_string();
    for bad in [
        TestProofChallenge {
            challenge_id: GRANT,
            ..response(&p, Some(&thumbprint))
        },
        TestProofChallenge {
            expires_at: NOW + 299,
            ..response(&p, Some(&thumbprint))
        },
        response(&p, None),
        response(&p, Some(&nonce)),
    ] {
        assert!(prepare_test_device_proof(enrollment(&thumbprint), bad, NOW).is_err());
    }
    let formatted = serde_json::to_string_pretty(&v).unwrap();
    assert!(
        prepare_test_device_proof(
            enrollment(&thumbprint),
            response(&formatted, Some(&thumbprint)),
            NOW
        )
        .is_err()
    );
}

#[test]
fn rejects_every_registered_binding_change_and_invalid_time() {
    let thumbprint = URL_SAFE_NO_PAD.encode([1u8; 32]);
    let nonce = URL_SAFE_NO_PAD.encode([2u8; 32]);
    let v = registered(&thumbprint, &nonce);
    for (i, value) in [
        (0, json!("ClassMesh:offline-registered-device-proof:v1")),
        (1, json!("INITIAL_GRANT_RECOVERY")),
        (2, json!("other-org")),
        (3, json!("other-license")),
        (4, json!("TEACHER")),
        (5, json!("other-device")),
        (6, json!("operation-0000000002")),
        (7, json!(GRANT)),
        (8, json!(nonce)),
        (9, json!(1)),
        (10, json!("AB")),
        (11, json!(NOW + 299)),
    ] {
        let mut bad = v.clone();
        bad[i] = value;
        let p = bad.to_string();
        assert!(prepare_test_device_proof(renewal(&thumbprint), response(&p, None), NOW).is_err());
    }
    let p = v.to_string();
    for now in [NOW + 300, NOW - 1, u64::MAX] {
        assert!(prepare_test_device_proof(renewal(&thumbprint), response(&p, None), now).is_err());
    }
    assert!(
        prepare_test_device_proof(renewal(&thumbprint), response(&p, Some(&thumbprint)), NOW)
            .is_err()
    );
    let bad = TestProofIntent::Registered {
        identity: identity(&thumbprint),
        purpose: ProofPurpose::LeaseRenewal,
        operation_key: "bad",
        minimum_term_revision: 2,
    };
    assert!(prepare_test_device_proof(bad, response(&p, None), NOW).is_err());
}

#[test]
fn exact_wire_bytes_and_numeric_canonical_boundaries() {
    let thumbprint = URL_SAFE_NO_PAD.encode([1u8; 32]);
    let nonce = URL_SAFE_NO_PAD.encode([2u8; 32]);
    let exact = format!(
        r#"["ClassMesh:registered-device-proof:v1","LEASE_RENEWAL","org-a","lic-a","STUDENT","device-a","operation-0000000001","11111111-1111-4111-8111-111111111111","{thumbprint}",2,"{nonce}",1800000300]"#
    );
    assert_eq!(registered(&thumbprint, &nonce).to_string(), exact);
    assert_eq!(
        prepare_test_device_proof(renewal(&thumbprint), response(&exact, None), NOW)
            .unwrap()
            .payload(),
        exact.as_bytes()
    );
    for number in [
        "-0",
        "2.0",
        "2e0",
        "9007199254740992",
        "18446744073709551615",
        "null",
    ] {
        let malformed = exact.replace(
            &format!(",2,\"{nonce}\""),
            &format!(",{number},\"{nonce}\""),
        );
        assert_ne!(malformed, exact);
        assert!(
            prepare_test_device_proof(renewal(&thumbprint), response(&malformed, None), NOW)
                .is_err()
        );
    }
    let escaped = exact.replace("org-a", r#"org-\u0061"#);
    assert!(
        prepare_test_device_proof(renewal(&thumbprint), response(&escaped, None), NOW).is_err()
    );
    let long = " ".repeat(4097);
    assert!(prepare_test_device_proof(renewal(&thumbprint), response(&long, None), NOW).is_err());
    let mut extra = registered(&thumbprint, &nonce);
    extra.as_array_mut().unwrap().push(json!("extra"));
    assert!(
        prepare_test_device_proof(
            renewal(&thumbprint),
            response(&extra.to_string(), None),
            NOW
        )
        .is_err()
    );
}

#[test]
fn accepts_only_canonical_local_identity_nonce_and_term_floor() {
    let thumbprint = URL_SAFE_NO_PAD.encode([1u8; 32]);
    let nonce = URL_SAFE_NO_PAD.encode([2u8; 32]);
    let mut alias = nonce.clone();
    alias.pop();
    alias.push('J'); // noncanonical low bits of final base64url character
    let invalid = registered(&thumbprint, &alias).to_string();
    assert!(
        prepare_test_device_proof(renewal(&thumbprint), response(&invalid, None), NOW).is_err()
    );
    let p = registered(&thumbprint, &nonce).to_string();
    let wrong = TestProofIntent::Registered {
        identity: GrantIdentity {
            organization: "Org-a",
            ..identity(&thumbprint)
        },
        purpose: ProofPurpose::LeaseRenewal,
        operation_key: OP,
        minimum_term_revision: 2,
    };
    assert!(prepare_test_device_proof(wrong, response(&p, None), NOW).is_err());
    let oversized = TestProofIntent::Registered {
        identity: identity(&thumbprint),
        purpose: ProofPurpose::LeaseRenewal,
        operation_key: OP,
        minimum_term_revision: 9_007_199_254_740_992,
    };
    assert!(prepare_test_device_proof(oversized, response(&p, None), NOW).is_err());
    let mut higher = registered(&thumbprint, &nonce);
    higher[9] = json!(9_007_199_254_740_991_u64);
    assert!(
        prepare_test_device_proof(
            renewal(&thumbprint),
            response(&higher.to_string(), None),
            NOW
        )
        .is_ok()
    );
    let mut teacher = registered(&thumbprint, &nonce);
    teacher[4] = json!("TEACHER");
    let i = TestProofIntent::Registered {
        identity: GrantIdentity {
            role: GrantRole::Teacher,
            ..identity(&thumbprint)
        },
        purpose: ProofPurpose::LeaseRenewal,
        operation_key: OP,
        minimum_term_revision: 2,
    };
    assert!(prepare_test_device_proof(i, response(&teacher.to_string(), None), NOW).is_ok());
}

#[test]
fn json_receipt_rejects_duplicate_unknown_missing_and_wrong_fields() {
    use classmesh_security::commercial_proof_intent::prepare_test_device_proof_json;
    let thumbprint = URL_SAFE_NO_PAD.encode([1u8; 32]);
    let nonce = URL_SAFE_NO_PAD.encode([2u8; 32]);
    let p = initial(&thumbprint, &nonce).to_string();
    let valid =
        json!({"challengeId":CHALLENGE,"payload":p,"expiresAt":NOW+300,"thumbprint":thumbprint})
            .to_string();
    let prepared =
        prepare_test_device_proof_json(enrollment(&thumbprint), valid.as_bytes(), NOW).unwrap();
    assert_eq!(prepared.payload(), p.as_bytes());
    assert_eq!(prepared.challenge_id(), CHALLENGE);
    assert_eq!(prepared.expires_at(), NOW + 300);
    for field in [
        r#""unknown":true"#,
        r#""challengeId":"11111111-1111-4111-8111-111111111111""#,
        r#""challenge\u0049d":"11111111-1111-4111-8111-111111111111""#,
        r#""thumbprint":null"#,
    ] {
        let duplicate = format!("{{{field},{}", &valid[1..]);
        assert!(
            prepare_test_device_proof_json(enrollment(&thumbprint), duplicate.as_bytes(), NOW)
                .is_err()
        );
    }
    let registered_payload = registered(&thumbprint, &nonce).to_string();
    let registered_json =
        json!({"challengeId":CHALLENGE,"payload":registered_payload,"expiresAt":NOW+300})
            .to_string();
    assert!(
        prepare_test_device_proof_json(renewal(&thumbprint), registered_json.as_bytes(), NOW)
            .is_ok()
    );
    let with_thumb=json!({"challengeId":CHALLENGE,"payload":registered_payload,"expiresAt":NOW+300,"thumbprint":null}).to_string();
    assert!(
        prepare_test_device_proof_json(renewal(&thumbprint), with_thumb.as_bytes(), NOW).is_err()
    );
    assert!(
        prepare_test_device_proof_json(enrollment(&thumbprint), registered_json.as_bytes(), NOW)
            .is_err()
    );
    let missing = json!({"challengeId":CHALLENGE,"expiresAt":NOW+300}).to_string();
    assert!(prepare_test_device_proof_json(renewal(&thumbprint), missing.as_bytes(), NOW).is_err());
    let wrong =
        json!({"challengeId":CHALLENGE,"payload":registered_payload,"expiresAt":"1800000300"})
            .to_string();
    assert!(prepare_test_device_proof_json(renewal(&thumbprint), wrong.as_bytes(), NOW).is_err());
    let bad_number = registered_json.replace("1800000300", "1800000300.0");
    assert!(
        prepare_test_device_proof_json(renewal(&thumbprint), bad_number.as_bytes(), NOW).is_err()
    );
    let oversized = format!("{}{}", registered_json, " ".repeat(8192));
    assert!(
        prepare_test_device_proof_json(renewal(&thumbprint), oversized.as_bytes(), NOW).is_err()
    );
    assert!(prepare_test_device_proof_json(renewal(&thumbprint), b"{}{}", NOW).is_err());
    assert!(prepare_test_device_proof_json(renewal(&thumbprint), &[0xff], NOW).is_err());
}

#[test]
fn json_receipt_requires_object_not_positional_array() {
    use classmesh_security::commercial_proof_intent::prepare_test_device_proof_json;
    let thumbprint = URL_SAFE_NO_PAD.encode([1u8; 32]);
    let nonce = URL_SAFE_NO_PAD.encode([2u8; 32]);
    let p = initial(&thumbprint, &nonce).to_string();
    let array = json!([CHALLENGE, p, NOW + 300, thumbprint]).to_string();
    assert!(
        prepare_test_device_proof_json(enrollment(&thumbprint), array.as_bytes(), NOW).is_err()
    );
    let registered_payload = registered(&thumbprint, &nonce).to_string();
    let array = json!([CHALLENGE, registered_payload, NOW + 300]).to_string();
    assert!(prepare_test_device_proof_json(renewal(&thumbprint), array.as_bytes(), NOW).is_err());
    let object = json!({"challengeId":CHALLENGE,"payload":registered_payload,"expiresAt":NOW+300})
        .to_string();
    let spaced = format!(" \t\r\n{object}");
    assert!(prepare_test_device_proof_json(renewal(&thumbprint), spaced.as_bytes(), NOW).is_ok());
}
