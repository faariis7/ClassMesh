#![cfg(feature = "experimental-commercial-synthetic")]
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use classmesh_security::{
    commercial_checkpoint::{AdvanceResult, GrantCheckpoint, initialize_test_grant},
    commercial_committed_session::{TestCommittedSession, evaluate_test_committed_session},
    commercial_grant::{GrantIdentity, GrantRole},
    commercial_protected_reference::{BlobSlot, ProtectedReference},
    commercial_session_veto::{LocalDecision, SessionIntent},
    commercial_time::{TimeCheckpoint, TimeRequest, initialize_test_time_anchor},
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
fn new_session_requires_issuance_at_the_conservative_time_boundary() {
    let fixture = fixture();
    let key = key(&fixture);
    let kid = fixture["kid"].as_str().unwrap();
    let renewed = token(&fixture, "renewed");
    let grant = checkpoint(&renewed, kid, &key);
    let clock = time_with_request_delay(SCOPE, 900);
    let reference = ProtectedReference::for_candidate(SCOPE, 1, renewed.as_bytes()).unwrap();
    let evidence = TestCommittedSession {
        identity: identity(),
        grant_kid: kid,
        grant_key: &key,
        reference: Some(&reference),
        primary: Some(BlobSlot {
            generation: 1,
            bytes: renewed.as_bytes(),
        }),
        staged: None,
        retained_grant: Some(&grant),
        retained_time: Some(&clock),
        boot: BOOT,
        tick_ms: 100_999,
    };
    assert_eq!(
        evaluate_test_committed_session(LocalDecision::Allow, SessionIntent::StartNew, evidence),
        LocalDecision::Deny
    );
    assert_eq!(
        evaluate_test_committed_session(
            LocalDecision::Allow,
            SessionIntent::StartNew,
            TestCommittedSession {
                tick_ms: 101_000,
                ..evidence
            },
        ),
        LocalDecision::Allow
    );
}
#[test]
fn exact_committed_token_and_retained_state_are_required_for_new_session() {
    let v = fixture();
    let key = key(&v);
    let kid = v["kid"].as_str().unwrap();
    let old = token(&v, "initial");
    let next = token(&v, "renewed");
    let cp = checkpoint(&old, kid, &key);
    let clock = time(SCOPE);
    let reference = ProtectedReference::for_candidate(SCOPE, 1, old.as_bytes()).unwrap();
    let slot = BlobSlot {
        generation: 1,
        bytes: old.as_bytes(),
    };
    let evidence = TestCommittedSession {
        identity: identity(),
        grant_kid: kid,
        grant_key: &key,
        reference: Some(&reference),
        primary: Some(slot),
        staged: None,
        retained_grant: Some(&cp),
        retained_time: Some(&clock),
        boot: BOOT,
        tick_ms: 1000,
    };
    let start =
        |e| evaluate_test_committed_session(LocalDecision::Allow, SessionIntent::StartNew, e);
    assert_eq!(start(evidence), LocalDecision::Allow);
    for bad in [
        TestCommittedSession {
            reference: None,
            ..evidence
        },
        TestCommittedSession {
            retained_grant: None,
            ..evidence
        },
        TestCommittedSession {
            retained_time: None,
            ..evidence
        },
        TestCommittedSession {
            primary: None,
            ..evidence
        },
        TestCommittedSession {
            boot: "wrong",
            ..evidence
        },
        TestCommittedSession {
            tick_ms: 999,
            ..evidence
        },
        TestCommittedSession {
            identity: GrantIdentity {
                license: "other-license",
                ..identity()
            },
            ..evidence
        },
        TestCommittedSession {
            primary: Some(BlobSlot {
                generation: 1,
                bytes: next.as_bytes(),
            }),
            ..evidence
        },
        TestCommittedSession {
            tick_ms: 1000 + 172800000,
            ..evidence
        },
    ] {
        assert_eq!(start(bad), LocalDecision::Deny);
    }
    let wrong_clock = time("other-device");
    assert_eq!(
        start(TestCommittedSession {
            retained_time: Some(&wrong_clock),
            ..evidence
        }),
        LocalDecision::Deny
    );
    let next_ref = ProtectedReference::for_candidate(SCOPE, 2, next.as_bytes()).unwrap();
    assert_eq!(
        start(TestCommittedSession {
            reference: Some(&next_ref),
            primary: Some(BlobSlot {
                generation: 2,
                bytes: next.as_bytes()
            }),
            tick_ms: 101000,
            ..evidence
        }),
        LocalDecision::Deny
    );
    assert_eq!(
        start(TestCommittedSession {
            primary: None,
            staged: Some(slot),
            ..evidence
        }),
        LocalDecision::Allow
    );
}
#[test]
fn commercial_evidence_never_overrides_existing_local_authority() {
    let e = TestCommittedSession {
        identity: identity(),
        grant_kid: "",
        grant_key: &[],
        reference: None,
        primary: None,
        staged: None,
        retained_grant: None,
        retained_time: None,
        boot: "",
        tick_ms: 0,
    };
    for intent in [
        SessionIntent::StartNew,
        SessionIntent::ContinueExisting,
        SessionIntent::StopOrCleanup,
    ] {
        assert_eq!(
            evaluate_test_committed_session(LocalDecision::Deny, intent, e),
            LocalDecision::Deny
        );
    }
    for intent in [
        SessionIntent::ContinueExisting,
        SessionIntent::StopOrCleanup,
    ] {
        assert_eq!(
            evaluate_test_committed_session(LocalDecision::Allow, intent, e),
            LocalDecision::Allow
        );
    }
    assert_eq!(
        evaluate_test_committed_session(LocalDecision::Allow, SessionIntent::StartNew, e),
        LocalDecision::Deny
    );
}

#[test]
fn time_boundaries_and_perpetual_maintenance_do_not_change_local_safety() {
    let v = fixture();
    let key = key(&v);
    let kid = v["kid"].as_str().unwrap();
    let clock = time(SCOPE);
    for (name, times) in [
        (
            "initial",
            [
                (86_399, LocalDecision::Allow),
                (86_400, LocalDecision::Deny),
                (172_800, LocalDecision::Deny),
            ],
        ),
        (
            "perpetual",
            [
                (86_399, LocalDecision::Allow),
                (86_400, LocalDecision::Allow),
                (172_800, LocalDecision::Allow),
            ],
        ),
    ] {
        let grant = token(&v, name);
        let cp = checkpoint(&grant, kid, &key);
        let reference = ProtectedReference::for_candidate(SCOPE, 1, grant.as_bytes()).unwrap();
        let e = TestCommittedSession {
            identity: identity(),
            grant_kid: kid,
            grant_key: &key,
            reference: Some(&reference),
            primary: Some(BlobSlot {
                generation: 1,
                bytes: grant.as_bytes(),
            }),
            staged: None,
            retained_grant: Some(&cp),
            retained_time: Some(&clock),
            boot: BOOT,
            tick_ms: 1000,
        };
        for (elapsed, expected) in times {
            let observed = TestCommittedSession {
                tick_ms: 1000 + elapsed * 1000,
                ..e
            };
            assert_eq!(
                evaluate_test_committed_session(
                    LocalDecision::Allow,
                    SessionIntent::StartNew,
                    observed
                ),
                expected
            );
            assert_eq!(
                evaluate_test_committed_session(
                    LocalDecision::Allow,
                    SessionIntent::ContinueExisting,
                    observed
                ),
                LocalDecision::Allow
            );
            assert_eq!(
                evaluate_test_committed_session(
                    LocalDecision::Allow,
                    SessionIntent::StopOrCleanup,
                    observed
                ),
                LocalDecision::Allow
            );
        }
        let other_ref =
            ProtectedReference::for_candidate("other-device", 1, grant.as_bytes()).unwrap();
        for bad in [
            TestCommittedSession {
                reference: Some(&other_ref),
                ..e
            },
            TestCommittedSession {
                grant_key: &[0; 65],
                ..e
            },
            TestCommittedSession {
                grant_kid: "wrong",
                ..e
            },
            TestCommittedSession {
                tick_ms: 1000 + 37 * 86_400_000 + 1,
                ..e
            },
        ] {
            assert_eq!(
                evaluate_test_committed_session(LocalDecision::Allow, SessionIntent::StartNew, bad),
                LocalDecision::Deny
            );
        }
    }
}

#[test]
fn exact_reference_rejects_signature_alias_and_older_retained_grant() {
    use classmesh_security::commercial_checkpoint::advance_test_grant;
    let v = fixture();
    let key = key(&v);
    let kid = v["kid"].as_str().unwrap();
    let old = token(&v, "initial");
    let next = token(&v, "renewed");
    let cp = checkpoint(&old, kid, &key);
    let clock = time(SCOPE);
    let reference = ProtectedReference::for_candidate(SCOPE, 1, old.as_bytes()).unwrap();
    let slot = BlobSlot {
        generation: 1,
        bytes: old.as_bytes(),
    };
    let e = TestCommittedSession {
        identity: identity(),
        grant_kid: kid,
        grant_key: &key,
        reference: Some(&reference),
        primary: Some(slot),
        staged: None,
        retained_grant: Some(&cp),
        retained_time: Some(&clock),
        boot: BOOT,
        tick_ms: 101000,
    };
    let parts: Vec<_> = old.split('.').collect();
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
    let alias = format!(
        "{}.{}.{}",
        parts[0],
        parts[1],
        URL_SAFE_NO_PAD.encode(signature)
    );
    assert_ne!(alias, old);
    assert_eq!(
        advance_test_grant(&alias, kid, &key, identity(), NOW + 100, Some(&cp)),
        Ok(AdvanceResult::Unchanged(cp.clone()))
    );
    let alias_slot = BlobSlot {
        generation: 1,
        bytes: alias.as_bytes(),
    };
    let start =
        |e| evaluate_test_committed_session(LocalDecision::Allow, SessionIntent::StartNew, e);
    assert_eq!(
        start(TestCommittedSession {
            primary: Some(alias_slot),
            ..e
        }),
        LocalDecision::Deny
    );
    assert_eq!(
        start(TestCommittedSession {
            primary: Some(alias_slot),
            staged: Some(slot),
            ..e
        }),
        LocalDecision::Allow
    );
    let AdvanceResult::Accepted(new_cp) =
        advance_test_grant(&next, kid, &key, identity(), NOW + 100, Some(&cp)).unwrap()
    else {
        panic!("renewal")
    };
    assert_eq!(
        start(TestCommittedSession {
            retained_grant: Some(&new_cp),
            ..e
        }),
        LocalDecision::Deny
    );
}

#[test]
fn decoder_only_receives_exact_selected_bytes_and_cannot_trigger_fallback() {
    use classmesh_security::commercial_committed_session::evaluate_test_committed_session_with_decoder;
    use zeroize::Zeroizing;
    let v = fixture();
    let key = key(&v);
    let kid = v["kid"].as_str().unwrap();
    let grant = token(&v, "initial");
    let cp = checkpoint(&grant, kid, &key);
    let clock = time(SCOPE);
    let sealed = b"synthetic opaque ciphertext";
    let reference = ProtectedReference::for_candidate(SCOPE, 2, sealed).unwrap();
    let slot = BlobSlot {
        generation: 2,
        bytes: sealed,
    };
    let wrong = BlobSlot {
        generation: 2,
        bytes: b"other ciphertext",
    };
    let e = TestCommittedSession {
        identity: identity(),
        grant_kid: kid,
        grant_key: &key,
        reference: Some(&reference),
        primary: Some(wrong),
        staged: Some(slot),
        retained_grant: Some(&cp),
        retained_time: Some(&clock),
        boot: BOOT,
        tick_ms: 1000,
    };
    let mut calls = 0;
    assert_eq!(
        evaluate_test_committed_session_with_decoder(
            LocalDecision::Allow,
            SessionIntent::StartNew,
            e,
            |scope, bytes| {
                calls += 1;
                assert_eq!(scope, SCOPE);
                assert_eq!(bytes, sealed);
                Some(Zeroizing::new(grant.as_bytes().to_vec()))
            }
        ),
        LocalDecision::Allow
    );
    assert_eq!(calls, 1);
    for (local, intent, bad, expected) in [
        (
            LocalDecision::Allow,
            SessionIntent::StartNew,
            TestCommittedSession { staged: None, ..e },
            LocalDecision::Deny,
        ),
        (
            LocalDecision::Allow,
            SessionIntent::StartNew,
            TestCommittedSession {
                reference: None,
                ..e
            },
            LocalDecision::Deny,
        ),
        (
            LocalDecision::Allow,
            SessionIntent::StartNew,
            TestCommittedSession {
                retained_time: None,
                ..e
            },
            LocalDecision::Deny,
        ),
        (
            LocalDecision::Allow,
            SessionIntent::StartNew,
            TestCommittedSession {
                retained_grant: None,
                ..e
            },
            LocalDecision::Deny,
        ),
        (
            LocalDecision::Deny,
            SessionIntent::StartNew,
            e,
            LocalDecision::Deny,
        ),
        (
            LocalDecision::Allow,
            SessionIntent::ContinueExisting,
            e,
            LocalDecision::Allow,
        ),
        (
            LocalDecision::Allow,
            SessionIntent::StopOrCleanup,
            e,
            LocalDecision::Allow,
        ),
    ] {
        assert_eq!(
            evaluate_test_committed_session_with_decoder(local, intent, bad, |_, _| panic!(
                "decoder must not run"
            )),
            expected
        );
    }
    calls = 0;
    let duplicate = TestCommittedSession {
        primary: Some(slot),
        ..e
    };
    assert_eq!(
        evaluate_test_committed_session_with_decoder(
            LocalDecision::Allow,
            SessionIntent::StartNew,
            duplicate,
            |_, _| {
                calls += 1;
                None
            }
        ),
        LocalDecision::Deny
    );
    assert_eq!(calls, 1);
    for decoded in [
        vec![],
        vec![0xff],
        vec![b'a'; 65537],
        token(&v, "renewed").into_bytes(),
    ] {
        assert_eq!(
            evaluate_test_committed_session_with_decoder(
                LocalDecision::Allow,
                SessionIntent::StartNew,
                e,
                |_, _| Some(Zeroizing::new(decoded))
            ),
            LocalDecision::Deny
        );
    }
}
