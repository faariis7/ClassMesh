//! Explicit synthetic qualification example. Never installed or run by the Service.
#[cfg(windows)]
mod native {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use classmesh_security::{
        commercial_checkpoint::{AdvanceResult, GrantCheckpoint, initialize_test_grant},
        commercial_grant::{GrantIdentity, GrantRole},
        commercial_protected_reference::{
            BlobSlot, ProtectedReference, encode_test_reference_record,
        },
        commercial_retained_state::{
            TestRetainedSession, TestRetainedTimeAdvance, encode_test_retained_state,
            prepare_test_retained_update,
        },
        commercial_session_veto::{LocalDecision, SessionIntent},
        commercial_time::{TimeCheckpoint, TimeRequest, initialize_test_time_anchor},
    };
    use classmesh_win32::commercial_dpapi::{
        evaluate_test_dpapi_retained_session, protect_test_checkpoint, unprotect_test_checkpoint,
    };
    use ring::{
        rand::SystemRandom,
        signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair},
    };
    use serde_json::{Value, json};
    use std::{fs::File, io::Read};

    const NOW: u64 = 1_800_000_000;
    const BOOT: &str = "11111111-1111-4111-8111-111111111111";
    const CHALLENGE: &str = "22222222-2222-4222-8222-222222222222";
    const SCOPE: &str = "a";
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

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
    fn unhex(s: &str) -> Vec<u8> {
        assert!(
            s.len() & 1 == 0
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    const KID: &str = "test-coherent-registry-lab";
    fn resign(v: &Value, name: &str, signer: &EcdsaKeyPair, rng: &SystemRandom) -> String {
        let old = token(v, name);
        let parts: Vec<_> = old.split('.').collect();
        let mut h: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        let mut claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        h["kid"] = json!(KID);
        claims["sub"] = json!(SCOPE);
        let unsigned = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&h).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
        );
        format!(
            "{}.{}",
            unsigned,
            URL_SAFE_NO_PAD.encode(signer.sign(rng, unsigned.as_bytes()).unwrap().as_ref())
        )
    }
    fn stage() {
        let v = fixture();
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let signer =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng).unwrap();
        let key = signer.public_key().as_ref();
        let old = resign(&v, "initial", &signer, &rng);
        let next = resign(&v, "renewed", &signer, &rng);
        let cp = checkpoint(&old, KID, key);
        let clock = time(SCOPE).observe(BOOT, 101000).unwrap();
        let record = encode_test_retained_state(1, &old, &cp, &clock, identity()).unwrap();
        let primary = protect_test_checkpoint(SCOPE, &record).unwrap();
        let reference = ProtectedReference::for_candidate(SCOPE, 1, &primary).unwrap();
        let evidence = TestRetainedSession {
            identity: identity(),
            grant_kid: KID,
            grant_key: key,
            reference: Some(&reference),
            primary: Some(BlobSlot {
                generation: 1,
                bytes: &primary,
            }),
            staged: None,
            boot: BOOT,
            tick_ms: 101000,
        };
        let candidate = prepare_test_retained_update(
            evidence,
            &next,
            TestRetainedTimeAdvance::Observe,
            |s, b| unprotect_test_checkpoint(s, b).ok(),
        )
        .unwrap();
        assert_eq!(candidate.generation(), 2);
        let staged = protect_test_checkpoint(SCOPE, candidate.plaintext()).unwrap();
        let next_ref = ProtectedReference::for_candidate(SCOPE, 2, &staged).unwrap();
        println!("PUBLIC_KEY={}", hex(key));
        println!("PRIMARY_CIPHER={}", URL_SAFE_NO_PAD.encode(&primary));
        println!("STAGED_CIPHER={}", URL_SAFE_NO_PAD.encode(&staged));
        println!(
            "PRIMARY_RECORD={}",
            hex(&encode_test_reference_record(&reference))
        );
        println!(
            "STAGED_RECORD={}",
            hex(&encode_test_reference_record(&next_ref))
        );
    }
    fn read(scope: &str, generation: u64) -> Option<Vec<u8>> {
        let path = std::env::temp_dir().join(format!("{scope}-g{generation}.bin"));
        let file = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => panic!("read error: {e}"),
        };
        let mut bytes = Vec::new();
        file.take(98_305).read_to_end(&mut bytes).unwrap();
        assert!(!bytes.is_empty() && bytes.len() <= 98_304);
        Some(bytes)
    }
    fn recover(args: &[String]) {
        use classmesh_security::commercial_protected_reference::decode_test_reference_record;
        assert_eq!(args.len(), 4);
        let scope = &args[0];
        let suffix = scope
            .strip_prefix("ClassMesh-commercial-reference-lab-")
            .unwrap();
        assert_eq!(suffix.len(), 32);
        let _ = unhex(suffix);
        let key = unhex(&args[1]);
        assert_eq!(key.len(), 65);
        let record = unhex(&args[2]);
        let reference = decode_test_reference_record(SCOPE, &record).unwrap();
        let primary = read(scope, 1);
        let staged = read(scope, 2);
        let e = TestRetainedSession {
            identity: identity(),
            grant_kid: KID,
            grant_key: &key,
            reference: Some(&reference),
            primary: primary.as_deref().map(|bytes| BlobSlot {
                generation: 1,
                bytes,
            }),
            staged: staged.as_deref().map(|bytes| BlobSlot {
                generation: 2,
                bytes,
            }),
            boot: BOOT,
            tick_ms: 101000,
        };
        let start = |e| {
            evaluate_test_dpapi_retained_session(LocalDecision::Allow, SessionIntent::StartNew, e)
        };
        let late = TestRetainedSession {
            tick_ms: 1000 + 86_401_000,
            ..e
        };
        match args[3].as_str() {
            "initial" => {
                assert_eq!(reference.generation(), 1);
                assert_eq!(start(e), LocalDecision::Allow);
                assert_eq!(start(late), LocalDecision::Deny);
                println!("COHERENT_INITIAL_ONLY")
            }
            "committed" => {
                assert_eq!(reference.generation(), 2);
                assert_eq!(start(late), LocalDecision::Allow);
                assert_eq!(
                    start(TestRetainedSession {
                        staged: None,
                        ..late
                    }),
                    LocalDecision::Deny
                );
                println!("COHERENT_COMMITTED_ONLY")
            }
            "missing" => {
                assert_eq!(reference.generation(), 2);
                assert!(staged.is_none() && primary.is_some());
                assert_eq!(start(e), LocalDecision::Deny);
                assert_eq!(start(late), LocalDecision::Deny);
                println!("COHERENT_MISSING_DENIED")
            }
            _ => panic!("invalid recovery phase"),
        }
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
    pub(super) fn run() {
        let args: Vec<_> = std::env::args().skip(1).collect();
        match args.first().map(String::as_str) {
            Some("stage") if args.len() == 1 => stage(),
            Some("recover") => recover(&args[1..]),
            _ => panic!("explicit lab operation required"),
        }
    }
}
fn main() {
    #[cfg(windows)]
    native::run();
    #[cfg(not(windows))]
    {
        eprintln!("Windows-only synthetic lab");
        std::process::exit(2);
    }
}
