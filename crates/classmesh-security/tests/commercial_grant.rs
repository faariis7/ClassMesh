#![cfg(feature = "experimental-commercial-synthetic")]
use classmesh_security::commercial_grant::{
    GrantIdentity, GrantRole, GrantStatus, verify_test_grant,
};
use serde_json::Value;

fn fixture() -> Value {
    let mut v: Value =
        serde_json::from_str(include_str!("fixtures/commercial-grants.json")).unwrap();
    fn compact(v: &Value) -> Value {
        Value::String(
            ["protected", "payload", "signature"]
                .into_iter()
                .map(|k| v[k].as_str().unwrap())
                .collect::<Vec<_>>()
                .join("."),
        )
    }
    for a in v["artifacts"].as_object_mut().unwrap().values_mut() {
        a["token"] = compact(&a["compactSegments"]);
    }
    v["tampered"] = compact(&v["tamperedSegments"]);
    v
}
fn key(v: &Value) -> Vec<u8> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let mut out = vec![4];
    for coordinate in ["x", "y"] {
        out.extend(
            URL_SAFE_NO_PAD
                .decode(v["publicJwk"][coordinate].as_str().unwrap())
                .unwrap(),
        );
    }
    out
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
#[test]
fn commercial_public_vectors_and_exclusive_time_boundaries() {
    let v = fixture();
    let key = key(&v);
    let kid = v["kid"].as_str().unwrap();
    let verify = |name: &str, now| {
        verify_test_grant(
            v["artifacts"][name]["token"].as_str().unwrap(),
            kid,
            &key,
            identity(),
            now,
        )
    };
    assert_eq!(
        verify("initial", 1800000000).unwrap().status(),
        GrantStatus::Active
    );
    assert_eq!(
        verify("initial", 1800086400).unwrap().status(),
        GrantStatus::Grace
    );
    assert_eq!(
        verify("initial", 1800172800).unwrap().status(),
        GrantStatus::Expired
    );
    assert!(verify("renewed", 1800000099).is_err());
    assert_eq!(verify("renewed", 1800000100).unwrap().sequence(), 1);
    assert_eq!(
        verify("perpetual", 1801000000).unwrap().status(),
        GrantStatus::Perpetual
    );
    assert!(verify("legacy", 1800000000).is_err());
}
#[test]
fn commercial_verifier_rejects_wrong_pin_scope_and_encoding() {
    let v = fixture();
    let key = key(&v);
    let kid = v["kid"].as_str().unwrap();
    let token = v["artifacts"]["initial"]["token"].as_str().unwrap();
    let now = 1800000000;
    assert!(
        verify_test_grant(v["tampered"].as_str().unwrap(), kid, &key, identity(), now).is_err()
    );
    assert!(verify_test_grant(token, "test-other", &key, identity(), now).is_err());
    assert!(verify_test_grant(token, kid, &key[..64], identity(), now).is_err());
    assert!(
        verify_test_grant(
            token,
            kid,
            &key,
            GrantIdentity {
                role: GrantRole::Teacher,
                ..identity()
            },
            now
        )
        .is_err()
    );
    assert!(
        verify_test_grant(
            token,
            kid,
            &key,
            GrantIdentity {
                device: "other-device",
                ..identity()
            },
            now
        )
        .is_err()
    );
    assert!(verify_test_grant(&format!("{token}="), kid, &key, identity(), now).is_err());
}

#[test]
fn correctly_signed_but_invalid_claims_are_rejected() {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as b64};
    use ring::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
    };
    let random = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random).unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &random)
        .unwrap();
    let v = fixture();
    let original = v["artifacts"]["initial"]["token"].as_str().unwrap();
    let payload = b64.decode(original.split('.').nth(1).unwrap()).unwrap();
    let baseline: Value = serde_json::from_slice(&payload).unwrap();
    let header = r#"{"alg":"ES256","kid":"test-ephemeral","typ":"classmesh-test-lease-v2+jwt"}"#;
    let sign = |header: &str, payload: &str| {
        let data = format!("{}.{}", b64.encode(header), b64.encode(payload));
        let signature = pair.sign(&random, data.as_bytes()).unwrap();
        format!("{data}.{}", b64.encode(signature.as_ref()))
    };
    let verify = |header: &str, payload: &str| {
        verify_test_grant(
            &sign(header, payload),
            "test-ephemeral",
            pair.public_key().as_ref(),
            identity(),
            1800000000,
        )
    };
    assert!(verify(header, &baseline.to_string()).is_ok());
    assert!(verify(&format!(" \t\n{header}"), &baseline.to_string()).is_ok());
    let positional_header = r#"["ES256","test-ephemeral","classmesh-test-lease-v2+jwt"]"#;
    let mut positional_confirmation = baseline.clone();
    positional_confirmation["cnf"] = serde_json::json!([identity().thumbprint]);
    assert_eq!(
        (
            verify(positional_header, &baseline.to_string()).is_err(),
            verify(header, &positional_confirmation.to_string()).is_err(),
        ),
        (true, true),
        "the protected header and confirmation must both be JSON objects"
    );
    for (field, value) in [
        (
            "iss",
            serde_json::json!("urn:classmesh:production:licensing"),
        ),
        ("aud", serde_json::json!("other")),
        ("v", serde_json::json!(1)),
        ("seq", serde_json::json!(9007199254740992_u64)),
        ("org", serde_json::json!("wrong-org")),
        ("license", serde_json::json!("wrong-license")),
        (
            "cnf",
            serde_json::json!({"jkt":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA"}),
        ),
        ("kind", serde_json::json!("TRIAL")),
        ("features", serde_json::json!(["z", "a"])),
        ("features", serde_json::json!(["a", "a"])),
        ("features", serde_json::json!(["a..b"])),
        ("valid_until", serde_json::json!(1800000000)),
        ("exp", serde_json::json!(1801000000)),
        ("maintenance_until", Value::Null),
        ("unexpected", serde_json::json!(true)),
    ] {
        let mut invalid = baseline.clone();
        invalid[field] = value;
        assert!(verify(header, &invalid.to_string()).is_err(), "{field}");
    }
    let dup = format!("{{\"seq\":0,{}", &baseline.to_string()[1..]);
    assert!(verify(header, &dup).is_err());
    let duplicate_header = r#"{"alg":"ES256","alg":"ES256","kid":"test-ephemeral","typ":"classmesh-test-lease-v2+jwt"}"#;
    assert!(verify(duplicate_header, &baseline.to_string()).is_err());
    assert!(verify(&header.replace("lease-v2", "lease"), &baseline.to_string()).is_err());
    let mut trial = baseline.clone();
    trial["kind"] = serde_json::json!("TRIAL");
    trial["exp"] = trial["valid_until"].clone();
    assert!(verify(header, &trial.to_string()).is_ok());
}
