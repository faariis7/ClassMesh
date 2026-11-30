#![cfg(feature = "experimental-commercial-synthetic")]
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use classmesh_security::commercial_checkpoint::{
    AdvanceError, AdvanceResult, GrantCheckpoint, advance_test_grant as refresh_grant,
    initialize_test_grant,
};
use classmesh_security::commercial_grant::{GrantIdentity, GrantRole};
use serde_json::Value;
fn advance_test_grant(
    token: &str,
    kid: &str,
    key: &[u8],
    identity: GrantIdentity<'_>,
    now: u64,
    previous: Option<&GrantCheckpoint>,
) -> Result<AdvanceResult, AdvanceError> {
    match previous {
        None => initialize_test_grant(token, kid, key, identity, now),
        Some(retained) => refresh_grant(token, kid, key, identity, now, Some(retained)),
    }
}

fn fixture() -> Value {
    let mut v: Value =
        serde_json::from_str(include_str!("fixtures/commercial-grants.json")).unwrap();
    for a in v["artifacts"].as_object_mut().unwrap().values_mut() {
        a["token"] = Value::String(
            ["protected", "payload", "signature"]
                .into_iter()
                .map(|k| a["compactSegments"][k].as_str().unwrap())
                .collect::<Vec<_>>()
                .join("."),
        );
    }
    v
}
fn identity() -> GrantIdentity<'static> {
    GrantIdentity {
        organization: "vector-org",
        license: "vector-license",
        device: "vector-device",
        role: GrantRole::Student,
        thumbprint: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    }
}
fn key(v: &Value) -> Vec<u8> {
    let mut out = vec![4];
    for coord in ["x", "y"] {
        out.extend(
            URL_SAFE_NO_PAD
                .decode(v["publicJwk"][coord].as_str().unwrap())
                .unwrap(),
        );
    }
    out
}
fn token<'a>(v: &'a Value, name: &str) -> &'a str {
    v["artifacts"][name]["token"].as_str().unwrap()
}
#[test]
fn authenticated_progression_denies_rollback_expired_and_wrong_identity() {
    let v = fixture();
    let key = key(&v);
    let kid = v["kid"].as_str().unwrap();
    let initial = token(&v, "initial");
    let renewed = token(&v, "renewed");
    assert_eq!(
        refresh_grant(initial, kid, &key, identity(), 1800000000, None),
        Err(AdvanceError::InvalidCheckpoint)
    );
    let AdvanceResult::Accepted(first) =
        advance_test_grant(initial, kid, &key, identity(), 1800000000, None).unwrap()
    else {
        panic!("initial")
    };
    assert_eq!(first.sequence(), 0);
    assert_eq!(
        advance_test_grant(initial, kid, &key, identity(), 1800000000, Some(&first)),
        Ok(AdvanceResult::Unchanged(first.clone()))
    );
    let AdvanceResult::Accepted(second) =
        advance_test_grant(renewed, kid, &key, identity(), 1800000100, Some(&first)).unwrap()
    else {
        panic!("renewed")
    };
    assert_eq!(second.sequence(), 1);
    assert_eq!(second.term_revision(), 1);
    assert_eq!(
        advance_test_grant(initial, kid, &key, identity(), 1800000100, Some(&second)),
        Err(AdvanceError::Rollback)
    );
    assert_eq!(
        advance_test_grant(initial, kid, &key, identity(), 1800172800, None),
        Err(AdvanceError::Expired)
    );
    assert_eq!(
        advance_test_grant(
            initial,
            kid,
            &key,
            GrantIdentity {
                device: "other-device",
                ..identity()
            },
            1800000000,
            Some(&first)
        ),
        Err(AdvanceError::InvalidGrant)
    );
    assert_eq!(
        advance_test_grant(token(&v, "legacy"), kid, &key, identity(), 1800000000, None),
        Err(AdvanceError::InvalidGrant)
    );
}
#[test]
fn same_sequence_requires_original_artifact_or_exact_ecdsa_complement() {
    let v = fixture();
    let key = key(&v);
    let kid = v["kid"].as_str().unwrap();
    let initial = token(&v, "initial");
    let AdvanceResult::Accepted(first) =
        advance_test_grant(initial, kid, &key, identity(), 1800000000, None).unwrap()
    else {
        panic!()
    };
    let parts: Vec<_> = initial.split('.').collect();
    let mut signature = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    let order: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc,
        0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
    ];
    let mut borrow = 0_i16;
    for i in (0..32).rev() {
        let n = i16::from(order[i]) - i16::from(signature[32 + i]) - borrow;
        signature[32 + i] = n.rem_euclid(256) as u8;
        borrow = i16::from(n < 0);
    }
    assert_eq!(borrow, 0);
    let alternative = format!(
        "{}.{}.{}",
        parts[0],
        parts[1],
        URL_SAFE_NO_PAD.encode(signature)
    );
    assert_ne!(alternative, initial);
    assert_eq!(
        advance_test_grant(
            &alternative,
            kid,
            &key,
            identity(),
            1800000000,
            Some(&first)
        ),
        Ok(AdvanceResult::Unchanged(first.clone()))
    );
}

#[test]
fn validly_signed_conflicts_and_cross_scope_checkpoint_are_rejected() {
    use ring::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
    };
    let rng = SystemRandom::new();
    let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let signer =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, document.as_ref(), &rng)
            .unwrap();
    let v = fixture();
    let baseline: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(token(&v, "renewed").split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    let kid = "test-checkpoint";
    let sign = |claims: &Value| {
        let header =
            r#"{"alg":"ES256","kid":"test-checkpoint","typ":"classmesh-test-lease-v2+jwt"}"#;
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = signer.sign(&rng, input.as_bytes()).unwrap();
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
    };
    let now = 1800000100;
    let first_token = sign(&baseline);
    let public_key = signer.public_key().as_ref();
    let AdvanceResult::Accepted(first) =
        advance_test_grant(&first_token, kid, public_key, identity(), now, None).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        advance_test_grant(&first_token, kid, public_key, identity(), now, Some(&first)),
        Ok(AdvanceResult::Unchanged(first.clone()))
    );
    // Same signed claims with an independent ECDSA nonce are not an exact retry.
    let resigned = sign(&baseline);
    assert_ne!(resigned, first_token);
    assert_eq!(
        advance_test_grant(&resigned, kid, public_key, identity(), now, Some(&first)),
        Err(AdvanceError::Conflict)
    );
    let mut conflict = baseline.clone();
    conflict["features"] = serde_json::json!(["classroom.other"]);
    assert_eq!(
        advance_test_grant(
            &sign(&conflict),
            kid,
            public_key,
            identity(),
            now,
            Some(&first)
        ),
        Err(AdvanceError::Conflict)
    );
    let mut next = baseline.clone();
    next["seq"] = serde_json::json!(2);
    assert_eq!(
        advance_test_grant(&sign(&next), kid, public_key, identity(), now, Some(&first)),
        Err(AdvanceError::Conflict)
    );
    next["jti"] = serde_json::json!("33333333-3333-4333-8333-333333333333");
    next["term_revision"] = serde_json::json!(0);
    assert_eq!(
        advance_test_grant(&sign(&next), kid, public_key, identity(), now, Some(&first)),
        Err(AdvanceError::Rollback)
    );
    next["term_revision"] = serde_json::json!(1);
    next["iat"] = serde_json::json!(1800000099);
    next["nbf"] = next["iat"].clone();
    assert_eq!(
        advance_test_grant(&sign(&next), kid, public_key, identity(), now, Some(&first)),
        Err(AdvanceError::Rollback)
    );
    next["iat"] = serde_json::json!(now);
    next["nbf"] = next["iat"].clone();
    next["sub"] = serde_json::json!("other-device");
    assert_eq!(
        advance_test_grant(
            &sign(&next),
            kid,
            public_key,
            GrantIdentity {
                device: "other-device",
                ..identity()
            },
            now,
            Some(&first)
        ),
        Err(AdvanceError::InvalidCheckpoint)
    );
    next["sub"] = serde_json::json!("vector-device");
    let AdvanceResult::Accepted(second) =
        advance_test_grant(&sign(&next), kid, public_key, identity(), now, Some(&first)).unwrap()
    else {
        panic!()
    };
    assert_eq!(second.sequence(), 2);
    assert_ne!(second.artifact_digest(), first.artifact_digest());
}
