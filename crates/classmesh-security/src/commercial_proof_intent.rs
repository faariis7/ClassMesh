//! Testing-only pre-signing check for the exact online commercial challenge.
//! The caller must supply protected intent, local key identity and trusted time.
//! A prepared payload is not a signature, authorization, or production proof.
use crate::commercial_grant::{GrantIdentity, GrantRole, decode, id, uuid};
use serde_json::Value;

const MAX_SAFE: u64 = 9_007_199_254_740_991;
const MAX_PAYLOAD: usize = 4096;
const MAX_ONLINE_TTL: u64 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofPurpose {
    LeaseRenewal,
    InitialGrantRecovery,
}

#[derive(Clone, Copy)]
pub enum TestProofIntent<'a> {
    Enrollment {
        identity: GrantIdentity<'a>,
        grant_id: &'a str,
    },
    Registered {
        identity: GrantIdentity<'a>,
        purpose: ProofPurpose,
        operation_key: &'a str,
        minimum_term_revision: u64,
    },
}

#[derive(Clone, Copy)]
pub struct TestProofChallenge<'a> {
    pub challenge_id: &'a str,
    pub payload: &'a str,
    pub expires_at: u64,
    pub enrollment_thumbprint: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidProofIntent;

#[derive(Clone, Copy)]
pub struct PreparedTestProof<'a> {
    challenge_id: &'a str,
    payload: &'a str,
    expires_at: u64,
}
impl<'a> PreparedTestProof<'a> {
    pub fn challenge_id(&self) -> &'a str {
        self.challenge_id
    }
    pub fn payload(&self) -> &'a [u8] {
        self.payload.as_bytes()
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}
fn canonical_32(s: &str) -> bool {
    s.len() == 43 && decode(s).is_ok_and(|bytes| bytes.len() == 32)
}
fn operation_valid(s: &str) -> bool {
    (16..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
fn identity_valid(identity: GrantIdentity<'_>) -> bool {
    id(identity.organization)
        && id(identity.license)
        && id(identity.device)
        && canonical_32(identity.thumbprint)
}
fn role_name(role: GrantRole) -> &'static str {
    match role {
        GrantRole::Teacher => "TEACHER",
        GrantRole::Student => "STUDENT",
    }
}
fn purpose_name(purpose: ProofPurpose) -> &'static str {
    match purpose {
        ProofPurpose::LeaseRenewal => "LEASE_RENEWAL",
        ProofPurpose::InitialGrantRecovery => "INITIAL_GRANT_RECOVERY",
    }
}

/// Verify exact compact online payload bytes against independently retained
/// intent and the outer challenge receipt. Never sign a caller-provided
/// arbitrary message or use this function as enrollment/session authority.
/// A JSON HTTP decoder must independently reject unknown or duplicate outer
/// fields before constructing these typed inputs. Offline courier is separate.
pub fn prepare_test_device_proof<'a>(
    intent: TestProofIntent<'_>,
    response: TestProofChallenge<'a>,
    trusted_now: u64,
) -> Result<PreparedTestProof<'a>, InvalidProofIntent> {
    if trusted_now > MAX_SAFE
        || response.expires_at > MAX_SAFE
        || response.expires_at <= trusted_now
        || response.expires_at - trusted_now > MAX_ONLINE_TTL
        || !uuid(response.challenge_id)
        || response.payload.len() > MAX_PAYLOAD
    {
        return Err(InvalidProofIntent);
    }
    let parsed: Value = serde_json::from_str(response.payload).map_err(|_| InvalidProofIntent)?;
    let p = parsed.as_array().ok_or(InvalidProofIntent)?;
    if serde_json::to_string(&parsed).map_err(|_| InvalidProofIntent)? != response.payload {
        return Err(InvalidProofIntent);
    }
    let valid = match intent {
        TestProofIntent::Enrollment { identity, grant_id } => {
            identity_valid(identity)
                && uuid(grant_id)
                && response.enrollment_thumbprint == Some(identity.thumbprint)
                && p.len() == 10
                && p[0].as_str() == Some("ClassMesh:device-enrollment:v1")
                && p[1].as_str() == Some(identity.organization)
                && p[2].as_str() == Some(identity.license)
                && p[3].as_str() == Some(role_name(identity.role))
                && p[4].as_str() == Some(grant_id)
                && p[5].as_str() == Some(response.challenge_id)
                && p[6].as_str() == Some(identity.device)
                && p[7].as_str() == Some(identity.thumbprint)
                && p[8].as_str().is_some_and(canonical_32)
                && p[9].as_u64() == Some(response.expires_at)
        }
        TestProofIntent::Registered {
            identity,
            purpose,
            operation_key,
            minimum_term_revision,
        } => {
            identity_valid(identity)
                && operation_valid(operation_key)
                && minimum_term_revision <= MAX_SAFE
                && response.enrollment_thumbprint.is_none()
                && p.len() == 12
                && p[0].as_str() == Some("ClassMesh:registered-device-proof:v1")
                && p[1].as_str() == Some(purpose_name(purpose))
                && p[2].as_str() == Some(identity.organization)
                && p[3].as_str() == Some(identity.license)
                && p[4].as_str() == Some(role_name(identity.role))
                && p[5].as_str() == Some(identity.device)
                && p[6].as_str() == Some(operation_key)
                && p[7].as_str() == Some(response.challenge_id)
                && p[8].as_str() == Some(identity.thumbprint)
                && p[9]
                    .as_u64()
                    .is_some_and(|revision| (minimum_term_revision..=MAX_SAFE).contains(&revision))
                && p[10].as_str().is_some_and(canonical_32)
                && p[11].as_u64() == Some(response.expires_at)
        }
    };
    if !valid {
        return Err(InvalidProofIntent);
    }
    Ok(PreparedTestProof {
        challenge_id: response.challenge_id,
        payload: response.payload,
        expires_at: response.expires_at,
    })
}

const MAX_RECEIPT_BYTES: usize = 8192;

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EnrollmentReceipt {
    challenge_id: String,
    payload: String,
    expires_at: u64,
    thumbprint: String,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RegisteredReceipt {
    challenge_id: String,
    payload: String,
    expires_at: u64,
}

/// Owned exact original inner payload from a bounded, strictly decoded
/// synthetic outer receipt. This is not a signature or proof of server trust.
pub struct PreparedTestProofOwned {
    challenge_id: String,
    payload: String,
    expires_at: u64,
}
impl PreparedTestProofOwned {
    pub fn challenge_id(&self) -> &str {
        &self.challenge_id
    }
    pub fn payload(&self) -> &[u8] {
        self.payload.as_bytes()
    }
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

/// Decode an exact online synthetic response shape (no unknown, duplicate,
/// missing or nullable fields); then apply the same intent binding. HTTP
/// status, server authentication, trusted time, and key custody are external.
pub fn prepare_test_device_proof_json(
    intent: TestProofIntent<'_>,
    raw: &[u8],
    trusted_now: u64,
) -> Result<PreparedTestProofOwned, InvalidProofIntent> {
    // Derived Serde structs also accept positional arrays. Require an
    // actual JSON object before decoding, while retaining duplicate-field
    // rejection and normal JSON whitespace handling.
    if raw.len() > MAX_RECEIPT_BYTES
        || raw
            .iter()
            .copied()
            .find(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            != Some(b'{')
    {
        return Err(InvalidProofIntent);
    }
    let (challenge_id, payload, expires_at, thumbprint) = match intent {
        TestProofIntent::Enrollment { .. } => {
            let r: EnrollmentReceipt =
                serde_json::from_slice(raw).map_err(|_| InvalidProofIntent)?;
            (r.challenge_id, r.payload, r.expires_at, Some(r.thumbprint))
        }
        TestProofIntent::Registered { .. } => {
            let r: RegisteredReceipt =
                serde_json::from_slice(raw).map_err(|_| InvalidProofIntent)?;
            (r.challenge_id, r.payload, r.expires_at, None)
        }
    };
    prepare_test_device_proof(
        intent,
        TestProofChallenge {
            challenge_id: &challenge_id,
            payload: &payload,
            expires_at,
            enrollment_thumbprint: thumbprint.as_deref(),
        },
        trusted_now,
    )?;
    Ok(PreparedTestProofOwned {
        challenge_id,
        payload,
        expires_at,
    })
}

/// Check an actual raw fixed-width ES256 signature after synthetic preparation.
/// The SEC1 public point must match the independently retained RFC 7638 JWK
/// thumbprint; ring validates the point and signature. This does not prove
/// key custody, non-exportability, provider identity, or server authorization.
pub fn verify_test_device_proof_signature<'a>(
    intent: TestProofIntent<'_>,
    response: TestProofChallenge<'a>,
    trusted_now: u64,
    public_point: &[u8],
    signature: &[u8],
) -> Result<PreparedTestProof<'a>, InvalidProofIntent> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use ring::{
        digest::{SHA256, digest},
        signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey},
    };
    let prepared = prepare_test_device_proof(intent, response, trusted_now)?;
    if public_point.len() != 65 || public_point[0] != 4 || signature.len() != 64 {
        return Err(InvalidProofIntent);
    }
    let identity = match intent {
        TestProofIntent::Enrollment { identity, .. }
        | TestProofIntent::Registered { identity, .. } => identity,
    };
    let x = URL_SAFE_NO_PAD.encode(&public_point[1..33]);
    let y = URL_SAFE_NO_PAD.encode(&public_point[33..65]);
    // RFC 7638 required EC members in lexicographic order. Coordinates are
    // canonical base64url only, so neither can introduce JSON syntax.
    let jwk = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    let thumbprint = URL_SAFE_NO_PAD.encode(digest(&SHA256, jwk.as_bytes()).as_ref());
    if thumbprint != identity.thumbprint {
        return Err(InvalidProofIntent);
    }
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public_point)
        .verify(prepared.payload(), signature)
        .map_err(|_| InvalidProofIntent)?;
    Ok(prepared)
}
