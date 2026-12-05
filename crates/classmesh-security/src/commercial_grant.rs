//! Testing-only commercial grant verification. Not local control authorization,
//! a protected checkpoint, trusted time source, or a production trust store.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

const MAX_SAFE: u64 = 9_007_199_254_740_991;
const DAY: u64 = 86_400;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum GrantRole {
    Teacher,
    Student,
}
#[derive(Clone, Copy)]
pub struct GrantIdentity<'a> {
    pub organization: &'a str,
    pub license: &'a str,
    pub device: &'a str,
    pub role: GrantRole,
    pub thumbprint: &'a str,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantStatus {
    Active,
    Grace,
    Expired,
    Perpetual,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantError {
    Invalid,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTestGrant {
    status: GrantStatus,
    sequence: u64,
    term_revision: u64,
    issued_at: u64,
    grant_id: String,
}
impl VerifiedTestGrant {
    pub fn status(&self) -> GrantStatus {
        self.status
    }
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn term_revision(&self) -> u64 {
        self.term_revision
    }
    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }
    pub(crate) fn grant_id(&self) -> &str {
        &self.grant_id
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    kid: String,
    typ: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Confirmation {
    jkt: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "UPPERCASE")]
enum Kind {
    Annual,
    Trial,
    Perpetual,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    iss: String,
    aud: String,
    sub: String,
    iat: u64,
    nbf: u64,
    jti: String,
    org: String,
    license: String,
    role: GrantRole,
    cnf: Confirmation,
    seat: u64,
    plan: String,
    revision: u64,
    features: Vec<String>,
    kind: Kind,
    v: u64,
    seq: u64,
    term_revision: u64,
    valid_until: Option<u64>,
    exp: Option<u64>,
    maintenance_until: Option<u64>,
}
pub(crate) fn decode(s: &str) -> Result<Vec<u8>, GrantError> {
    if s.is_empty() {
        return Err(GrantError::Invalid);
    }
    let data = URL_SAFE_NO_PAD.decode(s).map_err(|_| GrantError::Invalid)?;
    if URL_SAFE_NO_PAD.encode(&data) != s {
        return Err(GrantError::Invalid);
    }
    Ok(data)
}

pub(crate) fn decode_json_object<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GrantError> {
    // Derived Serde structs accept positional arrays. Compact JWS headers are objects.
    let first = bytes
        .iter()
        .copied()
        .find(|byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n'));
    if first != Some(b'{') {
        return Err(GrantError::Invalid);
    }
    serde_json::from_slice(bytes).map_err(|_| GrantError::Invalid)
}
pub(crate) fn id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}
pub(crate) fn uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b[14] == b'4'
        && b"89ab".contains(&b[19])
        && b.iter().enumerate().all(|(i, x)| {
            if [8, 13, 18, 23].contains(&i) {
                *x == b'-'
            } else {
                x.is_ascii_digit() || (b'a'..=b'f').contains(x)
            }
        })
}
fn feature(s: &str) -> bool {
    s.len() <= 128
        && s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && s.split(['.', '_', '-']).all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}
/// Verify a v2 synthetic grant against an independently supplied P-256 SEC1
/// uncompressed key and expected identity. The caller must supply trusted time
/// and enforce protected rollback/revocation separately. Never authorizes a session.
pub fn verify_test_grant(
    token: &str,
    kid: &str,
    public_key: &[u8],
    expected: GrantIdentity<'_>,
    trusted_now: u64,
) -> Result<VerifiedTestGrant, GrantError> {
    let invalid = GrantError::Invalid;
    if token.len() > 65_536
        || trusted_now > MAX_SAFE
        || !kid.starts_with("test-")
        || kid.len() > 128
        || public_key.len() != 65
        || public_key[0] != 4
    {
        return Err(invalid);
    }
    let mut parts = token.split('.');
    let header_text = parts.next().ok_or(invalid)?;
    let payload_text = parts.next().ok_or(invalid)?;
    let signature_text = parts.next().ok_or(invalid)?;
    if parts.next().is_some() {
        return Err(invalid);
    }
    let header: Header = decode_json_object(&decode(header_text)?)?;
    if header.alg != "ES256" || header.kid != kid {
        return Err(invalid);
    }
    let payload = decode(payload_text)?;
    let signature = decode(signature_text)?;
    if signature.len() != 64 {
        return Err(invalid);
    }
    let signed_len = header_text.len() + 1 + payload_text.len();
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public_key)
        .verify(&token.as_bytes()[..signed_len], &signature)
        .map_err(|_| invalid)?;
    // Struct parsing rejects duplicate/unknown fields; shape separately
    // distinguishes an absent conditional field from explicit null.
    let c: Claims = serde_json::from_slice(&payload).map_err(|_| invalid)?;
    let shape: serde_json::Value = serde_json::from_slice(&payload).map_err(|_| invalid)?;
    let shape = shape.as_object().ok_or(invalid)?;
    if c.iss != "urn:classmesh:testing:licensing"
        || c.aud != "urn:classmesh:testing:device"
        || c.v != 2
        || c.iat != c.nbf
        || c.iat > trusted_now
        || ![c.seq, c.term_revision, c.seat, c.revision]
            .into_iter()
            .all(|n| n <= MAX_SAFE)
        || c.seat == 0
        || c.revision == 0
        || !uuid(&c.jti)
        || ![&c.org, &c.license, &c.sub, &c.plan]
            .into_iter()
            .all(|s| id(s))
        || c.org != expected.organization
        || c.license != expected.license
        || c.sub != expected.device
        || c.role != expected.role
        || !shape.get("cnf").is_some_and(serde_json::Value::is_object)
        || c.cnf.jkt != expected.thumbprint
        || decode(&c.cnf.jkt)?.len() != 32
        || c.features.len() > 256
        || !c.features.iter().all(|s| feature(s))
        || !c.features.windows(2).all(|w| w[0] < w[1])
    {
        return Err(invalid);
    }
    let status = match c.kind {
        Kind::Perpetual => {
            if header.typ != "classmesh-test-perpetual-v2+jwt"
                || shape.contains_key("valid_until")
                || shape.contains_key("exp")
                || c.maintenance_until.is_none_or(|n| n > MAX_SAFE)
            {
                return Err(invalid);
            }
            GrantStatus::Perpetual
        }
        Kind::Annual | Kind::Trial => {
            let end = c.valid_until.ok_or(invalid)?;
            let grace = c.exp.ok_or(invalid)?;
            if header.typ != "classmesh-test-lease-v2+jwt"
                || shape.contains_key("maintenance_until")
                || end <= c.iat
                || end - c.iat > 30 * DAY
                || grace < end
                || grace > MAX_SAFE
                || grace - end > 7 * DAY
                || (matches!(c.kind, Kind::Trial) && grace != end)
            {
                return Err(invalid);
            }
            if trusted_now < end {
                GrantStatus::Active
            } else if trusted_now < grace {
                GrantStatus::Grace
            } else {
                GrantStatus::Expired
            }
        }
    };
    Ok(VerifiedTestGrant {
        status,
        sequence: c.seq,
        term_revision: c.term_revision,
        issued_at: c.iat,
        grant_id: c.jti,
    })
}
