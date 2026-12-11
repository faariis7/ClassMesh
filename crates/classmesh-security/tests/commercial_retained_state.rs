#![cfg(feature = "experimental-commercial-synthetic")]
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use classmesh_security::{
    commercial_checkpoint::{
        AdvanceResult, GrantCheckpoint, advance_test_grant, initialize_test_grant,
    },
    commercial_grant::{GrantIdentity, GrantRole},
    commercial_protected_reference::{BlobSlot, ProtectedReference},
    commercial_retained_state::{
        TestRetainedSession, encode_test_retained_state, evaluate_test_retained_session,
    },
    commercial_session_veto::{LocalDecision, SessionIntent},
    commercial_time::{TimeCheckpoint, TimeRequest, initialize_test_time_anchor},
};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const NOW: u64 = 1_800_000_000;
const BOOT: &str = "11111111-1111-4111-8111-111111111111";
const CHALLENGE: &str = "22222222-2222-4222-8222-222222222222";
const SCOPE: &str = "vector-device";
fn identity() -> GrantIdentity<'static> {
    GrantIdentity {
        organization: "vector-org",
        license: "vector-license",
        device: SCOPE,
        role: GrantRole::Student,
        thumbprint: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    }
}
fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/commercial-grants.json")).unwrap()
}
fn key(v: &Value) -> Vec<u8> {
    let mut out = vec![4];
    for c in ["x", "y"] {
        out.extend(
            URL_SAFE_NO_PAD
                .decode(v["publicJwk"][c].as_str().unwrap())
                .unwrap(),
        );
    }
    out
}
fn token(v: &Value, name: &str) -> String {
    ["protected", "payload", "signature"]
        .into_iter()
        .map(|k| v["artifacts"][name]["compactSegments"][k].as_str().unwrap())
        .collect::<Vec<_>>()
        .join(".")
}
fn checkpoint(token: &str, kid: &str, key: &[u8]) -> GrantCheckpoint {
    let AdvanceResult::Accepted(cp) =
        initialize_test_grant(token, kid, key, identity(), NOW + 100).unwrap()
    else {
        panic!("expected initial")
    };
    cp
}
fn time(device: &str) -> TimeCheckpoint {
    time_with_request_delay(device, 0)
}

fn time_with_request_delay(device: &str, delay_ms: u64) -> TimeCheckpoint {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let signer =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng).unwrap();
    let header =
        json!({"alg":"ES256","kid":"test-time-session","typ":"classmesh-test-time-anchor+jwt"});
    let payload = format!(
        r#"{{"environment":"testing","deviceId":"{device}","challenge":"{CHALLENGE}","serverTime":{NOW}}}"#
    );
    let signed = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(payload)
    );
    let signature = signer.sign(&rng, signed.as_bytes()).unwrap();
    let compact = format!("{}.{}", signed, URL_SAFE_NO_PAD.encode(signature.as_ref()));
    initialize_test_time_anchor(
        &compact,
        "test-time-session",
        signer.public_key().as_ref(),
        TimeRequest {
            device,
            challenge: CHALLENGE,
            boot: BOOT,
            sent_ms: 1000 - delay_ms,
            received_ms: 1000,
        },
    )
    .unwrap()
}

#[test]
fn retained_renewal_waits_for_the_conservative_issuance_boundary() {
    use classmesh_security::commercial_retained_state::{
        TestRetainedTimeAdvance, prepare_test_retained_update,
    };
    let fixture = fixture();
    let key = key(&fixture);
    let kid = fixture["kid"].as_str().unwrap();
    let initial = token(&fixture, "initial");
    let renewed = token(&fixture, "renewed");
    let clock = time_with_request_delay(SCOPE, 900);
    let grant = checkpoint(&initial, kid, &key);
    let committed = encode_test_retained_state(2, &initial, &grant, &clock, identity()).unwrap();
    let reference = ProtectedReference::for_candidate(SCOPE, 2, &committed).unwrap();
    let evidence = TestRetainedSession {
        identity: identity(),
        grant_kid: kid,
        grant_key: &key,
        reference: Some(&reference),
        primary: Some(BlobSlot {
            generation: 2,
            bytes: &committed,
        }),
        staged: None,
        boot: BOOT,
        tick_ms: 100_999,
    };
    let decode = |_: &str, bytes: &[u8]| Some(Zeroizing::new(bytes.to_vec()));
    let advance = |session| {
        prepare_test_retained_update(session, &renewed, TestRetainedTimeAdvance::Observe, decode)
    };
    assert!(advance(evidence).is_err());
    assert_eq!(
        evaluate_test_retained_session(
            LocalDecision::Allow,
            SessionIntent::StartNew,
            evidence,
            decode
        ),
        LocalDecision::Allow
    );
    assert_eq!(
        advance(TestRetainedSession {
            tick_ms: 101_000,
            ..evidence
        })
        .unwrap()
        .generation(),
        3
    );
}

#[test]
fn one_committed_record_recovers_grant_and_time_without_separate_checkpoints() {
    let v = fixture();
    let key = key(&v);
    let kid = v["kid"].as_str().unwrap();
    let grant = token(&v, "initial");
    let cp = checkpoint(&grant, kid, &key);
    let clock = time(SCOPE).observe(BOOT, 101000).unwrap();
    let bytes = encode_test_retained_state(2, &grant, &cp, &clock, identity()).unwrap();
    let reference = ProtectedReference::for_candidate(SCOPE, 2, &bytes).unwrap();
    let slot = BlobSlot {
        generation: 2,
        bytes: &bytes,
    };
    let e = TestRetainedSession {
        identity: identity(),
        grant_kid: kid,
        grant_key: &key,
        reference: Some(&reference),
        primary: Some(slot),
        staged: None,
        boot: BOOT,
        tick_ms: 101000,
    };
    let eval = |e| {
        evaluate_test_retained_session(LocalDecision::Allow, SessionIntent::StartNew, e, |_, b| {
            Some(Zeroizing::new(b.to_vec()))
        })
    };
    assert_eq!(eval(e), LocalDecision::Allow);
    assert_eq!(
        eval(TestRetainedSession {
            tick_ms: 100999,
            ..e
        }),
        LocalDecision::Deny
    );
    assert_eq!(
        eval(TestRetainedSession { boot: "other", ..e }),
        LocalDecision::Deny
    );
    assert_eq!(
        eval(TestRetainedSession {
            reference: None,
            ..e
        }),
        LocalDecision::Deny
    );
    assert_eq!(
        eval(TestRetainedSession {
            identity: GrantIdentity {
                license: "other-license",
                ..identity()
            },
            ..e
        }),
        LocalDecision::Deny
    );
    let wrong_gen = ProtectedReference::for_candidate(SCOPE, 3, &bytes).unwrap();
    assert_eq!(
        eval(TestRetainedSession {
            reference: Some(&wrong_gen),
            primary: Some(BlobSlot {
                generation: 3,
                bytes: &bytes
            }),
            ..e
        }),
        LocalDecision::Deny
    );
    assert_eq!(
        eval(TestRetainedSession {
            primary: None,
            staged: Some(slot),
            ..e
        }),
        LocalDecision::Allow
    );
    assert!(encode_test_retained_state(0, &grant, &cp, &clock, identity()).is_err());
    assert!(encode_test_retained_state(2, &grant, &cp, &time("other-device"), identity()).is_err());
    let next = token(&v, "renewed");
    assert!(encode_test_retained_state(2, &next, &cp, &clock, identity()).is_err());
    let AdvanceResult::Accepted(newer) =
        advance_test_grant(&next, kid, &key, identity(), NOW + 100, Some(&cp)).unwrap()
    else {
        panic!("renewal")
    };
    assert!(encode_test_retained_state(2, &grant, &newer, &clock, identity()).is_err());
    assert!(encode_test_retained_state(2, &next, &newer, &time(SCOPE), identity()).is_err());
}
#[test]
fn corrupt_committed_record_and_inconsistent_fields_fail_closed() {
    let v = fixture();
    let key = key(&v);
    let kid = v["kid"].as_str().unwrap();
    let grant = token(&v, "initial");
    let cp = checkpoint(&grant, kid, &key);
    let clock = time(SCOPE).observe(BOOT, 101000).unwrap();
    let bytes = encode_test_retained_state(2, &grant, &cp, &clock, identity()).unwrap();
    let mut variants = vec![vec![], vec![0xff], vec![b'a'; 65537]];
    let mut trailing = bytes.to_vec();
    trailing.push(b' ');
    variants.push(trailing);
    let raw: Value = serde_json::from_slice(&bytes).unwrap();
    for (path, value) in [
        ("/version", json!(2)),
        ("/generation", json!(3)),
        ("/grant/sequence", json!(1)),
        ("/time/anchor_ms", json!(101001)),
        ("/time/floor", json!(NOW + 101)),
        ("/time/device", json!("other-device")),
        ("/time/boot", json!("bad")),
    ] {
        let mut changed = raw.clone();
        *changed.pointer_mut(path).unwrap() = value;
        variants.push(serde_json::to_vec(&changed).unwrap());
    }
    for bad in variants {
        // Use a matching external ciphertext commitment so rejection cannot be
        // explained by the digest mismatch alone.
        let cipher = b"opaque";
        let reference = ProtectedReference::for_candidate(SCOPE, 2, cipher).unwrap();
        let e = TestRetainedSession {
            identity: identity(),
            grant_kid: kid,
            grant_key: &key,
            reference: Some(&reference),
            primary: Some(BlobSlot {
                generation: 2,
                bytes: cipher,
            }),
            staged: None,
            boot: BOOT,
            tick_ms: 101000,
        };
        assert_eq!(
            evaluate_test_retained_session(
                LocalDecision::Allow,
                SessionIntent::StartNew,
                e,
                |_, _| Some(Zeroizing::new(bad))
            ),
            LocalDecision::Deny
        );
        for intent in [
            SessionIntent::ContinueExisting,
            SessionIntent::StopOrCleanup,
        ] {
            assert_eq!(
                evaluate_test_retained_session(LocalDecision::Allow, intent, e, |_, _| panic!(
                    "must not decode"
                )),
                LocalDecision::Allow
            );
        }
    }
}

#[test]
fn canonical_single_field_mutations_and_mixed_generation_are_denied() {
    let v = fixture();
    let key = key(&v);
    let kid = v["kid"].as_str().unwrap();
    let grant = token(&v, "initial");
    let cp = checkpoint(&grant, kid, &key);
    let clock = time(SCOPE).observe(BOOT, 101000).unwrap();
    let bytes = encode_test_retained_state(2, &grant, &cp, &clock, identity()).unwrap();
    let text = std::str::from_utf8(&bytes).unwrap();
    let cipher = b"opaque";
    let reference = ProtectedReference::for_candidate(SCOPE, 2, cipher).unwrap();
    let e = TestRetainedSession {
        identity: identity(),
        grant_kid: kid,
        grant_key: &key,
        reference: Some(&reference),
        primary: Some(BlobSlot {
            generation: 2,
            bytes: cipher,
        }),
        staged: None,
        boot: BOOT,
        tick_ms: 101000,
    };
    assert_eq!(
        evaluate_test_retained_session(LocalDecision::Allow, SessionIntent::StartNew, e, |_, _| {
            Some(bytes.clone())
        }),
        LocalDecision::Allow
    );
    for (from, to) in [
        (r#""version":1"#, r#""version":2"#),
        (r#""generation":2"#, r#""generation":3"#),
        (r#""sequence":0"#, r#""sequence":1"#),
        (r#""issued_at":1800000000"#, r#""issued_at":1800000001"#),
        (r#""term_revision":0"#, r#""term_revision":1"#),
        (r#""anchor_ms":1000"#, r#""anchor_ms":101001"#),
        (r#""last_ms":101000"#, r#""last_ms":999"#),
        (r#""floor":1800000100"#, r#""floor":1800000101"#),
        (
            r#""anchor_floor":1800000000"#,
            r#""anchor_floor":9007199254740991"#,
        ),
        (r#""version":1"#, r#""version":1,"version":1"#),
        (r#""version":1"#, r#""version":1,"unknown":0"#),
    ] {
        assert_eq!(text.matches(from).count(), 1, "{from}");
        let changed = text.replacen(from, to, 1);
        assert_eq!(
            evaluate_test_retained_session(
                LocalDecision::Allow,
                SessionIntent::StartNew,
                e,
                |_, _| Some(Zeroizing::new(changed.into_bytes()))
            ),
            LocalDecision::Deny,
            "{to}"
        );
    }
    for intent in [
        SessionIntent::StartNew,
        SessionIntent::ContinueExisting,
        SessionIntent::StopOrCleanup,
    ] {
        assert_eq!(
            evaluate_test_retained_session(LocalDecision::Deny, intent, e, |_, _| panic!(
                "local denial"
            )),
            LocalDecision::Deny
        );
    }
    assert_eq!(
        evaluate_test_retained_session(
            LocalDecision::Allow,
            SessionIntent::StartNew,
            TestRetainedSession { primary: None, ..e },
            |_, _| panic!("no committed bytes")
        ),
        LocalDecision::Deny
    );
    let mut calls = 0;
    assert_eq!(
        evaluate_test_retained_session(
            LocalDecision::Allow,
            SessionIntent::StartNew,
            TestRetainedSession {
                staged: e.primary,
                ..e
            },
            |_, _| {
                calls += 1;
                None
            }
        ),
        LocalDecision::Deny
    );
    assert_eq!(calls, 1);
}

#[test]
fn prepared_update_uses_committed_record_and_adjacent_generation_without_mutation() {
    use classmesh_security::commercial_retained_state::{
        TestRetainedTimeAdvance, prepare_test_retained_update,
    };
    let v = fixture();
    let key = key(&v);
    let kid = v["kid"].as_str().unwrap();
    let old = token(&v, "initial");
    let next = token(&v, "renewed");
    let cp = checkpoint(&old, kid, &key);
    let clock = time(SCOPE).observe(BOOT, 101000).unwrap();
    let bytes = encode_test_retained_state(2, &old, &cp, &clock, identity()).unwrap();
    let reference = ProtectedReference::for_candidate(SCOPE, 2, &bytes).unwrap();
    let slot = BlobSlot {
        generation: 2,
        bytes: &bytes,
    };
    let e = TestRetainedSession {
        identity: identity(),
        grant_kid: kid,
        grant_key: &key,
        reference: Some(&reference),
        primary: Some(slot),
        staged: None,
        boot: BOOT,
        tick_ms: 101000,
    };
    let observation = TestRetainedTimeAdvance::Observe;
    let decode = |_: &str, b: &[u8]| Some(Zeroizing::new(b.to_vec()));
    let updated = prepare_test_retained_update(e, &next, observation, decode).unwrap();
    assert_eq!(updated.generation(), 3);
    let candidate = ProtectedReference::for_candidate(SCOPE, 3, updated.plaintext()).unwrap();
    let future = BlobSlot {
        generation: 3,
        bytes: updated.plaintext(),
    };
    let start = |e| {
        evaluate_test_retained_session(LocalDecision::Allow, SessionIntent::StartNew, e, decode)
    };
    assert_eq!(
        start(TestRetainedSession {
            staged: Some(future),
            ..e
        }),
        LocalDecision::Allow
    );
    assert_eq!(
        start(TestRetainedSession {
            reference: Some(&candidate),
            primary: None,
            staged: Some(future),
            ..e
        }),
        LocalDecision::Allow
    );
    assert_eq!(
        start(TestRetainedSession {
            reference: Some(&candidate),
            ..e
        }),
        LocalDecision::Deny
    );
    let e_new = TestRetainedSession {
        reference: Some(&candidate),
        primary: Some(future),
        ..e
    };
    assert!(prepare_test_retained_update(e_new, &old, observation, decode).is_err());
    assert!(
        prepare_test_retained_update(
            TestRetainedSession {
                tick_ms: 100999,
                ..e
            },
            &next,
            observation,
            decode
        )
        .is_err()
    );
    assert!(
        prepare_test_retained_update(
            TestRetainedSession {
                reference: None,
                ..e
            },
            &next,
            observation,
            |_, _| panic!("no reference")
        )
        .is_err()
    );
    assert!(
        prepare_test_retained_update(
            TestRetainedSession { primary: None, ..e },
            &next,
            observation,
            |_, _| panic!("no exact bytes")
        )
        .is_err()
    );
    let mut calls = 0;
    assert!(
        prepare_test_retained_update(
            TestRetainedSession {
                staged: Some(slot),
                ..e
            },
            &next,
            observation,
            |_, _| {
                calls += 1;
                None
            }
        )
        .is_err()
    );
    assert_eq!(calls, 1);
    let time_only = prepare_test_retained_update(
        TestRetainedSession {
            tick_ms: 102000,
            ..e
        },
        &old,
        observation,
        decode,
    )
    .unwrap();
    let time_ref = ProtectedReference::for_candidate(SCOPE, 3, time_only.plaintext()).unwrap();
    let time_slot = BlobSlot {
        generation: 3,
        bytes: time_only.plaintext(),
    };
    assert_eq!(
        start(TestRetainedSession {
            reference: Some(&time_ref),
            primary: Some(time_slot),
            tick_ms: 101999,
            ..e
        }),
        LocalDecision::Deny
    );
}

#[test]
fn prepared_refresh_requires_signed_fresh_anchor_bound_to_current_context() {
    use classmesh_security::commercial_retained_state::{
        TestRetainedTimeAdvance, prepare_test_retained_update,
    };
    let v = fixture();
    let key = key(&v);
    let kid = v["kid"].as_str().unwrap();
    let old = token(&v, "initial");
    let next = token(&v, "renewed");
    let cp = checkpoint(&old, kid, &key);
    let clock = time(SCOPE).observe(BOOT, 101000).unwrap();
    let bytes = encode_test_retained_state(2, &old, &cp, &clock, identity()).unwrap();
    let encoded = std::str::from_utf8(&bytes).unwrap();
    let time_field = format!(",\"anchor_server_time\":{NOW}");
    assert_eq!(encoded.matches(&time_field).count(), 1);
    let legacy_bytes = Zeroizing::new(encoded.replacen(&time_field, "", 1).into_bytes());
    let reference = ProtectedReference::for_candidate(SCOPE, 2, &legacy_bytes).unwrap();
    let slot = BlobSlot {
        generation: 2,
        bytes: &legacy_bytes,
    };
    let new_boot = "33333333-3333-4333-8333-333333333333";
    let new_challenge = "44444444-4444-4444-8444-444444444444";
    let e = TestRetainedSession {
        identity: identity(),
        grant_kid: kid,
        grant_key: &key,
        reference: Some(&reference),
        primary: Some(slot),
        staged: None,
        boot: new_boot,
        tick_ms: 1000,
    };
    let legacy_on_original_boot = TestRetainedSession {
        boot: BOOT,
        tick_ms: 101000,
        ..e
    };
    for (intent, decision) in [
        (SessionIntent::StartNew, LocalDecision::Deny),
        (SessionIntent::StopOrCleanup, LocalDecision::Allow),
    ] {
        assert_eq!(
            evaluate_test_retained_session(
                LocalDecision::Allow,
                intent,
                legacy_on_original_boot,
                |_, bytes| Some(Zeroizing::new(bytes.to_vec())),
            ),
            decision
        );
    }
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let signer =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng).unwrap();
    let time_kid = "test-time-refresh";
    let signed = |challenge: &str, seconds: u64| {
        let h = json!({"alg":"ES256","kid":time_kid,"typ":"classmesh-test-time-anchor+jwt"});
        let p = format!(
            r#"{{"environment":"testing","deviceId":"{SCOPE}","challenge":"{challenge}","serverTime":{seconds}}}"#
        );
        let unsigned = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(h.to_string()),
            URL_SAFE_NO_PAD.encode(p)
        );
        format!(
            "{}.{}",
            unsigned,
            URL_SAFE_NO_PAD.encode(signer.sign(&rng, unsigned.as_bytes()).unwrap().as_ref())
        )
    };
    let anchor = signed(new_challenge, NOW + 101);
    let stale = signed(new_challenge, NOW + 99);
    let replay = signed(CHALLENGE, NOW + 101);
    let request = TimeRequest {
        device: SCOPE,
        challenge: new_challenge,
        boot: new_boot,
        sent_ms: 1000,
        received_ms: 1000,
    };
    let decode = |_: &str, b: &[u8]| Some(Zeroizing::new(b.to_vec()));
    let update = |tok, request| {
        prepare_test_retained_update(
            e,
            &next,
            TestRetainedTimeAdvance::Refresh {
                token: tok,
                kid: time_kid,
                key: signer.public_key().as_ref(),
                request,
            },
            decode,
        )
    };
    assert!(
        prepare_test_retained_update(e, &next, TestRetainedTimeAdvance::Observe, decode).is_err()
    );
    let candidate = update(&anchor, request).unwrap();
    assert_eq!(candidate.generation(), 3);
    assert!(update(&stale, request).is_err());
    assert!(
        update(
            &replay,
            TimeRequest {
                challenge: CHALLENGE,
                ..request
            }
        )
        .is_err()
    );
    assert!(
        update(
            &anchor,
            TimeRequest {
                boot: BOOT,
                ..request
            }
        )
        .is_err()
    );
    assert!(
        update(
            &anchor,
            TimeRequest {
                device: "other-device",
                ..request
            }
        )
        .is_err()
    );
    assert!(
        update(
            &anchor,
            TimeRequest {
                received_ms: 1001,
                ..request
            }
        )
        .is_err()
    );
    assert!(
        prepare_test_retained_update(
            e,
            &next,
            TestRetainedTimeAdvance::Refresh {
                token: &anchor,
                kid: time_kid,
                key: &[0; 65],
                request
            },
            decode
        )
        .is_err()
    );
    let candidate_ref = ProtectedReference::for_candidate(SCOPE, 3, candidate.plaintext()).unwrap();
    let current = TestRetainedSession {
        reference: Some(&candidate_ref),
        primary: Some(BlobSlot {
            generation: 3,
            bytes: candidate.plaintext(),
        }),
        ..e
    };
    assert_eq!(
        evaluate_test_retained_session(
            LocalDecision::Allow,
            SessionIntent::StartNew,
            current,
            decode
        ),
        LocalDecision::Allow
    );
    assert_eq!(
        evaluate_test_retained_session(
            LocalDecision::Allow,
            SessionIntent::StartNew,
            TestRetainedSession {
                boot: BOOT,
                ..current
            },
            decode
        ),
        LocalDecision::Deny
    );
    let same_boot_clock = time_with_request_delay(SCOPE, 900);
    let same_boot_bytes =
        encode_test_retained_state(2, &old, &cp, &same_boot_clock, identity()).unwrap();
    let same_boot_ref = ProtectedReference::for_candidate(SCOPE, 2, &same_boot_bytes).unwrap();
    let delayed_request = TimeRequest {
        boot: BOOT,
        sent_ms: 99_000,
        received_ms: 101_000,
        ..request
    };
    let same_boot = TestRetainedSession {
        reference: Some(&same_boot_ref),
        primary: Some(BlobSlot {
            generation: 2,
            bytes: &same_boot_bytes,
        }),
        boot: BOOT,
        tick_ms: delayed_request.received_ms,
        ..e
    };
    let renewed = prepare_test_retained_update(
        same_boot,
        &next,
        TestRetainedTimeAdvance::Refresh {
            token: &stale,
            kid: time_kid,
            key: signer.public_key().as_ref(),
            request: delayed_request,
        },
        decode,
    )
    .expect("the same-boot time evidence already proves issuance at the response tick");
    let renewed_ref = ProtectedReference::for_candidate(SCOPE, 3, renewed.plaintext()).unwrap();
    assert_eq!(
        evaluate_test_retained_session(
            LocalDecision::Allow,
            SessionIntent::StartNew,
            TestRetainedSession {
                reference: Some(&renewed_ref),
                primary: Some(BlobSlot {
                    generation: 3,
                    bytes: renewed.plaintext(),
                }),
                ..same_boot
            },
            decode
        ),
        LocalDecision::Allow
    );

    let max =
        encode_test_retained_state(9_007_199_254_740_991, &old, &cp, &clock, identity()).unwrap();
    let max_ref = ProtectedReference::for_candidate(SCOPE, 9_007_199_254_740_991, &max).unwrap();
    assert!(
        prepare_test_retained_update(
            TestRetainedSession {
                reference: Some(&max_ref),
                primary: Some(BlobSlot {
                    generation: 9_007_199_254_740_991,
                    bytes: &max
                }),
                ..e
            },
            &next,
            TestRetainedTimeAdvance::Observe,
            |_, _| panic!("generation exhausted")
        )
        .is_err()
    );
}
