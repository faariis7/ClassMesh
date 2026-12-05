#![cfg(all(windows, feature = "experimental-commercial-synthetic"))]
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use classmesh_security::{
    commercial_checkpoint::{
        AdvanceResult, GrantCheckpoint, advance_test_grant, initialize_test_grant,
    },
    commercial_committed_session::TestCommittedSession,
    commercial_grant::{GrantIdentity, GrantRole},
    commercial_protected_reference::{BlobSlot, ProtectedReference},
    commercial_session_veto::{LocalDecision, SessionIntent},
    commercial_time::{TimeCheckpoint, TimeRequest, initialize_test_time_anchor},
};
use classmesh_win32::commercial_dpapi::{
    evaluate_test_dpapi_session, protect_test_checkpoint, unprotect_test_checkpoint,
};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
};
use serde_json::{Value, json};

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
    serde_json::from_str(include_str!(
        "../../classmesh-security/tests/fixtures/commercial-grants.json"
    ))
    .unwrap()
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
            sent_ms: 1000,
            received_ms: 1000,
        },
    )
    .unwrap()
}

#[test]
fn native_dpapi_session_requires_exact_ciphertext_and_retained_signed_grant() {
    let v = fixture();
    let key = key(&v);
    let kid = v["kid"].as_str().unwrap();
    let old = token(&v, "initial");
    let next = token(&v, "renewed");
    let initial = checkpoint(&old, kid, &key);
    let AdvanceResult::Accepted(retained) =
        advance_test_grant(&next, kid, &key, identity(), NOW + 100, Some(&initial)).unwrap()
    else {
        panic!("renewal")
    };
    let clock = time(SCOPE);
    let old_cipher = protect_test_checkpoint(SCOPE, old.as_bytes()).unwrap();
    let cipher = protect_test_checkpoint(SCOPE, next.as_bytes()).unwrap();
    let alternative = protect_test_checkpoint(SCOPE, next.as_bytes()).unwrap();
    assert_ne!(cipher, alternative);
    assert_eq!(
        unprotect_test_checkpoint(SCOPE, &old_cipher)
            .unwrap()
            .as_slice(),
        old.as_bytes()
    );
    assert_eq!(
        unprotect_test_checkpoint(SCOPE, &alternative)
            .unwrap()
            .as_slice(),
        next.as_bytes()
    );
    let reference = ProtectedReference::for_candidate(SCOPE, 2, &cipher).unwrap();
    let a = BlobSlot {
        generation: 1,
        bytes: &old_cipher,
    };
    let b = BlobSlot {
        generation: 2,
        bytes: &cipher,
    };
    let e = TestCommittedSession {
        identity: identity(),
        grant_kid: kid,
        grant_key: &key,
        reference: Some(&reference),
        primary: Some(a),
        staged: Some(b),
        retained_grant: Some(&retained),
        retained_time: Some(&clock),
        boot: BOOT,
        tick_ms: 101000,
    };
    let start = |e| evaluate_test_dpapi_session(LocalDecision::Allow, SessionIntent::StartNew, e);
    assert_eq!(start(e), LocalDecision::Allow);
    assert_eq!(
        start(TestCommittedSession {
            primary: Some(b),
            staged: None,
            ..e
        }),
        LocalDecision::Allow
    );
    assert_eq!(
        start(TestCommittedSession { staged: None, ..e }),
        LocalDecision::Deny
    );
    assert_eq!(
        start(TestCommittedSession {
            staged: Some(BlobSlot {
                generation: 2,
                bytes: &alternative
            }),
            ..e
        }),
        LocalDecision::Deny
    );
    let wrong_scope = protect_test_checkpoint("other-device", next.as_bytes()).unwrap();
    let wrong_ref = ProtectedReference::for_candidate(SCOPE, 2, &wrong_scope).unwrap();
    assert_eq!(
        start(TestCommittedSession {
            reference: Some(&wrong_ref),
            staged: Some(BlobSlot {
                generation: 2,
                bytes: &wrong_scope
            }),
            ..e
        }),
        LocalDecision::Deny
    );
    let mut damaged = cipher.clone();
    let n = damaged.len() - 1;
    damaged[n] ^= 1;
    let damaged_ref = ProtectedReference::for_candidate(SCOPE, 2, &damaged).unwrap();
    assert_eq!(
        start(TestCommittedSession {
            reference: Some(&damaged_ref),
            staged: Some(BlobSlot {
                generation: 2,
                bytes: &damaged
            }),
            ..e
        }),
        LocalDecision::Deny
    );
    let old_ref = ProtectedReference::for_candidate(SCOPE, 1, &old_cipher).unwrap();
    assert_eq!(
        start(TestCommittedSession {
            reference: Some(&old_ref),
            staged: None,
            ..e
        }),
        LocalDecision::Deny
    );
    assert_eq!(
        start(TestCommittedSession {
            retained_grant: Some(&initial),
            ..e
        }),
        LocalDecision::Deny
    );
    assert_eq!(
        start(TestCommittedSession {
            retained_time: None,
            ..e
        }),
        LocalDecision::Deny
    );
    for intent in [
        SessionIntent::ContinueExisting,
        SessionIntent::StopOrCleanup,
    ] {
        assert_eq!(
            evaluate_test_dpapi_session(
                LocalDecision::Allow,
                intent,
                TestCommittedSession {
                    reference: None,
                    ..e
                }
            ),
            LocalDecision::Allow
        );
        assert_eq!(
            evaluate_test_dpapi_session(LocalDecision::Deny, intent, e),
            LocalDecision::Deny
        );
    }
}

#[test]
fn native_dpapi_coherent_retained_record_rejects_mixed_generation_and_clock() {
    use classmesh_security::commercial_retained_state::{
        TestRetainedSession, encode_test_retained_state,
    };
    use classmesh_win32::commercial_dpapi::evaluate_test_dpapi_retained_session;
    let v = fixture();
    let key = key(&v);
    let kid = v["kid"].as_str().unwrap();
    let grant = token(&v, "initial");
    let cp = checkpoint(&grant, kid, &key);
    let clock = time(SCOPE).observe(BOOT, 101000).unwrap();
    let record = encode_test_retained_state(2, &grant, &cp, &clock, identity()).unwrap();
    let cipher = protect_test_checkpoint(SCOPE, &record).unwrap();
    let reference = ProtectedReference::for_candidate(SCOPE, 2, &cipher).unwrap();
    let e = TestRetainedSession {
        identity: identity(),
        grant_kid: kid,
        grant_key: &key,
        reference: Some(&reference),
        primary: Some(BlobSlot {
            generation: 2,
            bytes: &cipher,
        }),
        staged: None,
        boot: BOOT,
        tick_ms: 101000,
    };
    let start =
        |e| evaluate_test_dpapi_retained_session(LocalDecision::Allow, SessionIntent::StartNew, e);
    assert_eq!(start(e), LocalDecision::Allow);
    assert_eq!(
        start(TestRetainedSession {
            tick_ms: 100999,
            ..e
        }),
        LocalDecision::Deny
    );
    let wrong = ProtectedReference::for_candidate(SCOPE, 3, &cipher).unwrap();
    assert_eq!(
        start(TestRetainedSession {
            reference: Some(&wrong),
            primary: Some(BlobSlot {
                generation: 3,
                bytes: &cipher
            }),
            ..e
        }),
        LocalDecision::Deny
    );
    let older = encode_test_retained_state(1, &grant, &cp, &clock, identity()).unwrap();
    let old_cipher = protect_test_checkpoint(SCOPE, &older).unwrap();
    let a = BlobSlot {
        generation: 1,
        bytes: &old_cipher,
    };
    assert_eq!(
        start(TestRetainedSession {
            primary: Some(a),
            staged: e.primary,
            ..e
        }),
        LocalDecision::Allow
    );
    assert_eq!(
        start(TestRetainedSession {
            primary: Some(a),
            ..e
        }),
        LocalDecision::Deny
    );
    assert_eq!(
        evaluate_test_dpapi_retained_session(
            LocalDecision::Allow,
            SessionIntent::StopOrCleanup,
            TestRetainedSession {
                reference: None,
                ..e
            }
        ),
        LocalDecision::Allow
    );
}

#[test]
fn native_prepared_update_is_not_authoritative_until_exact_reference_changes() {
    use classmesh_security::{
        commercial_protected_reference::{CommitReadback, classify_test_commit_readback},
        commercial_retained_state::{
            TestRetainedSession, TestRetainedTimeAdvance, encode_test_retained_state,
            prepare_test_retained_update,
        },
    };
    use classmesh_win32::commercial_dpapi::evaluate_test_dpapi_retained_session;
    let v = fixture();
    let key = key(&v);
    let kid = v["kid"].as_str().unwrap();
    let old = token(&v, "initial");
    let next = token(&v, "renewed");
    let cp = checkpoint(&old, kid, &key);
    let clock = time(SCOPE).observe(BOOT, 101000).unwrap();
    let record = encode_test_retained_state(2, &old, &cp, &clock, identity()).unwrap();
    let cipher = protect_test_checkpoint(SCOPE, &record).unwrap();
    let reference = ProtectedReference::for_candidate(SCOPE, 2, &cipher).unwrap();
    let primary = BlobSlot {
        generation: 2,
        bytes: &cipher,
    };
    let e = TestRetainedSession {
        identity: identity(),
        grant_kid: kid,
        grant_key: &key,
        reference: Some(&reference),
        primary: Some(primary),
        staged: None,
        boot: BOOT,
        tick_ms: 101000,
    };
    let prepared =
        prepare_test_retained_update(e, &next, TestRetainedTimeAdvance::Observe, |s, b| {
            unprotect_test_checkpoint(s, b).ok()
        })
        .unwrap();
    let staged_cipher = protect_test_checkpoint(SCOPE, prepared.plaintext()).unwrap();
    let staged = BlobSlot {
        generation: prepared.generation(),
        bytes: &staged_cipher,
    };
    let candidate =
        ProtectedReference::for_candidate(SCOPE, staged.generation, staged.bytes).unwrap();
    assert_eq!(
        classify_test_commit_readback(
            SCOPE,
            &reference,
            &candidate,
            Some(&reference),
            Some(primary),
            Some(staged)
        ),
        Ok(CommitReadback::PreviousVisible)
    );
    assert_eq!(
        classify_test_commit_readback(
            SCOPE,
            &reference,
            &candidate,
            Some(&candidate),
            Some(primary),
            Some(staged)
        ),
        Ok(CommitReadback::CandidateVisible)
    );
    assert!(
        classify_test_commit_readback(
            SCOPE,
            &reference,
            &candidate,
            Some(&candidate),
            Some(primary),
            None
        )
        .is_err()
    );
    // After the original grant expires, the staged renewal must not be used
    // until the independent reference changes to the candidate.
    let later = 1000 + 86_401_000;
    let start =
        |e| evaluate_test_dpapi_retained_session(LocalDecision::Allow, SessionIntent::StartNew, e);
    assert_eq!(
        start(TestRetainedSession {
            staged: Some(staged),
            tick_ms: later,
            ..e
        }),
        LocalDecision::Deny
    );
    assert_eq!(
        start(TestRetainedSession {
            reference: Some(&candidate),
            staged: Some(staged),
            tick_ms: later,
            ..e
        }),
        LocalDecision::Allow
    );
}
