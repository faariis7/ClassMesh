#![cfg(feature = "experimental-commercial-synthetic")]
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use classmesh_security::commercial_time::{
    TimeCheckpoint, TimeRequest, TimeUncertain, initialize_test_time_anchor,
    refresh_test_time_anchor,
};
fn accept_test_time_anchor(
    token: &str,
    kid: &str,
    key: &[u8],
    request: TimeRequest<'_>,
    previous: Option<&TimeCheckpoint>,
) -> Result<TimeCheckpoint, TimeUncertain> {
    match previous {
        None => initialize_test_time_anchor(token, kid, key, request),
        Some(retained) => refresh_test_time_anchor(token, kid, key, request, Some(retained)),
    }
}
use serde_json::Value;

#[test]
fn actual_windows_cng_vector_and_monotonic_observation() {
    let raw = match std::env::var("CLASSMESH_SYNTHETIC_WINDOWS_TIME_FIXTURE") {
        Ok(path) => std::fs::read_to_string(path).unwrap(),
        Err(_) => include_str!("fixtures/commercial-windows-time.json").into(),
    };
    let v: Value = serde_json::from_str(&raw).unwrap();
    let token = v["segments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s.as_str().unwrap())
        .collect::<Vec<_>>()
        .join(".");
    let header: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(token.split('.').next().unwrap())
            .unwrap(),
    )
    .unwrap();
    let kid = header["kid"].as_str().unwrap();
    let mut key = vec![4];
    for coordinate in ["x", "y"] {
        key.extend(
            URL_SAFE_NO_PAD
                .decode(v["publicKey"][coordinate].as_str().unwrap())
                .unwrap(),
        );
    }
    let r = &v["request"];
    let request = TimeRequest {
        device: r["deviceId"].as_str().unwrap(),
        challenge: r["challenge"].as_str().unwrap(),
        boot: r["bootId"].as_str().unwrap(),
        sent_ms: r["sentTickMs"].as_u64().unwrap(),
        received_ms: r["receivedTickMs"].as_u64().unwrap(),
    };
    let checkpoint = initialize_test_time_anchor(&token, kid, &key, request).unwrap();
    assert!(refresh_test_time_anchor(&token, kid, &key, request, None).is_err());
    let floor = 1800000000 + (request.received_ms - request.sent_ms).div_ceil(1000);
    assert_eq!(checkpoint.floor(), floor);
    let later = checkpoint
        .observe(request.boot, v["observation"]["tickMs"].as_u64().unwrap())
        .unwrap();
    assert_eq!(
        later.floor(),
        floor + (v["observation"]["tickMs"].as_u64().unwrap() - request.received_ms) / 1000
    );
    assert!(later.observe(request.boot, request.received_ms).is_err());
    assert!(later.observe("other", 153829).is_err());
    assert!(
        later
            .observe(request.boot, request.received_ms + 37 * 86400000 + 1)
            .is_err()
    );
    assert!(accept_test_time_anchor(&token, kid, &key, request, Some(&checkpoint)).is_err());
    assert!(
        accept_test_time_anchor(
            &token,
            kid,
            &key,
            TimeRequest {
                device: "other-device",
                ..request
            },
            None
        )
        .is_err()
    );
    assert!(
        accept_test_time_anchor(
            &token,
            kid,
            &key,
            TimeRequest {
                received_ms: request.sent_ms + 10001,
                ..request
            },
            None
        )
        .is_err()
    );
    assert!(accept_test_time_anchor(&format!("{token}="), kid, &key, request, None).is_err());
}

#[test]
fn signed_fresh_challenges_cannot_reduce_retained_time_floor() {
    use ring::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
    };
    let random = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random).unwrap();
    let signer =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &random).unwrap();
    let kid = "test-time-core";
    let header = r#"{"alg":"ES256","kid":"test-time-core","typ":"classmesh-test-time-anchor+jwt"}"#;
    let sign_with_header = |header: &str, payload: &str| {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(payload)
        );
        let sig = signer.sign(&random, input.as_bytes()).unwrap();
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    };
    let sign = |payload: &str| sign_with_header(header, payload);
    let request = TimeRequest {
        device: "test-device",
        challenge: "11111111-1111-4111-8111-111111111111",
        boot: "22222222-2222-4222-8222-222222222222",
        sent_ms: 100,
        received_ms: 200,
    };
    let payload = |r: TimeRequest<'_>, time| {
        format!(
            r#"{{"environment":"testing","deviceId":"{}","challenge":"{}","serverTime":{time}}}"#,
            r.device, r.challenge
        )
    };
    let key = signer.public_key().as_ref();
    let positional_header = r#"["ES256","test-time-core","classmesh-test-time-anchor+jwt"]"#;
    assert!(
        initialize_test_time_anchor(
            &sign_with_header(positional_header, &payload(request, 1000)),
            kid,
            key,
            request,
        )
        .is_err()
    );
    assert!(
        initialize_test_time_anchor(
            &sign_with_header(&format!(" \t\n{header}"), &payload(request, 1000)),
            kid,
            key,
            request,
        )
        .is_ok()
    );
    let first =
        accept_test_time_anchor(&sign(&payload(request, 1000)), kid, key, request, None).unwrap();
    let later = first.observe(request.boot, 2200).unwrap();
    assert_eq!(later.floor(), 1003);
    let next = TimeRequest {
        challenge: "33333333-3333-4333-8333-333333333333",
        sent_ms: 3200,
        received_ms: 4200,
        ..request
    };
    assert!(
        accept_test_time_anchor(&sign(&payload(next, 1002)), kid, key, next, Some(&later)).is_err()
    );
    // Retained floor alone is not sufficient; same-boot projection must hold.
    assert!(
        accept_test_time_anchor(&sign(&payload(next, 1003)), kid, key, next, Some(&later)).is_err()
    );
    assert_eq!(
        accept_test_time_anchor(&sign(&payload(next, 1004)), kid, key, next, Some(&later))
            .unwrap()
            .floor(),
        1005
    );
    let reboot = TimeRequest {
        boot: "44444444-4444-4444-8444-444444444444",
        sent_ms: 0,
        received_ms: 1,
        ..next
    };
    assert!(
        accept_test_time_anchor(
            &sign(&payload(reboot, 1002)),
            kid,
            key,
            reboot,
            Some(&later)
        )
        .is_err()
    );
    assert_eq!(
        accept_test_time_anchor(
            &sign(&payload(reboot, 1003)),
            kid,
            key,
            reboot,
            Some(&later)
        )
        .unwrap()
        .floor(),
        1004
    );
    let bad = payload(request, 1000).replace("\"testing\"", "\"production\"");
    assert!(accept_test_time_anchor(&sign(&bad), kid, key, request, None).is_err());
    let duplicate = payload(request, 1000).replace(
        "\"serverTime\":1000",
        "\"serverTime\":1000,\"serverTime\":1000",
    );
    assert!(accept_test_time_anchor(&sign(&duplicate), kid, key, request, None).is_err());
    let noncanonical = payload(request, 1000).replace(":1000", ": 1000");
    assert!(accept_test_time_anchor(&sign(&noncanonical), kid, key, request, None).is_err());
}

#[test]
fn enrolled_refresh_never_treats_lost_checkpoint_as_fresh() {
    use classmesh_security::commercial_time::refresh_test_time_anchor;
    let request = TimeRequest {
        device: "synthetic-device",
        challenge: "11111111-1111-4111-8111-111111111111",
        boot: "22222222-2222-4222-8222-222222222222",
        sent_ms: 100,
        received_ms: 101,
    };
    assert!(refresh_test_time_anchor("unused", "test-time-core", &[], request, None).is_err());
}
