//! In-memory synthetic grant advancement. The caller must independently
//! authenticate, persist and protect the prior checkpoint and trusted time.
//! This is not the Windows storage adapter or local session authorization.
use crate::commercial_grant::{
    GrantIdentity, GrantRole, GrantStatus, VerifiedTestGrant, verify_test_grant,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantCheckpoint {
    organization: String,
    license: String,
    device: String,
    role: GrantRole,
    thumbprint: String,
    sequence: u64,
    term_revision: u64,
    issued_at: u64,
    grant_id: String,
    artifact_digest: [u8; 32],
}
// Private wire adapter: the public checkpoint itself is not deserializable.
#[derive(Serialize, Deserialize)]
#[serde(remote = "GrantCheckpoint", deny_unknown_fields)]
pub(crate) struct GrantCheckpointWire {
    organization: String,
    license: String,
    device: String,
    role: GrantRole,
    thumbprint: String,
    sequence: u64,
    term_revision: u64,
    issued_at: u64,
    grant_id: String,
    artifact_digest: [u8; 32],
}
impl GrantCheckpoint {
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
    pub fn term_revision(&self) -> u64 {
        self.term_revision
    }
    pub(crate) fn issued_at(&self) -> u64 {
        self.issued_at
    }
    pub fn artifact_digest(&self) -> &[u8; 32] {
        &self.artifact_digest
    }
    pub(crate) fn matches_verified_artifact(
        &self,
        token: &str,
        verified: &VerifiedTestGrant,
    ) -> bool {
        self.artifact_digest == hash(token.as_bytes())
            && self.sequence == verified.sequence()
            && self.term_revision == verified.term_revision()
            && self.issued_at == verified.issued_at()
            && self.grant_id == verified.grant_id()
    }
    pub(crate) fn matches_exact_artifact(&self, token: &str, time_floor: u64) -> bool {
        self.issued_at <= time_floor && self.artifact_digest == hash(token.as_bytes())
    }
    pub(crate) fn matches(&self, identity: GrantIdentity<'_>) -> bool {
        self.organization == identity.organization
            && self.license == identity.license
            && self.device == identity.device
            && self.role == identity.role
            && self.thumbprint == identity.thumbprint
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdvanceResult {
    Accepted(GrantCheckpoint),
    Unchanged(GrantCheckpoint),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdvanceError {
    InvalidGrant,
    Expired,
    InvalidCheckpoint,
    Rollback,
    Conflict,
}
fn hash(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(digest(&SHA256, bytes).as_ref());
    out
}
// Only called after ring verified the exact original compact ES256 signature.
// RFC 7518 P-256 signatures are fixed-width (r,s); the one ECDSA s-complement
// has the same signed bytes and r. Recognize this encoding equivalence only,
// not arbitrary re-signing or a substitute signature verifier.
fn equivalent_digest(token: &str) -> Option<[u8; 32]> {
    const ORDER: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc,
        0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
    ];
    let (signed, encoded) = token.rsplit_once('.')?;
    let mut signature: [u8; 64] = URL_SAFE_NO_PAD.decode(encoded).ok()?.try_into().ok()?;
    let s: [u8; 32] = signature[32..].try_into().ok()?;
    if s == [0; 32] || s >= ORDER {
        return None;
    }
    let mut borrow = 0_i16;
    for i in (0..32).rev() {
        let n = i16::from(ORDER[i]) - i16::from(s[i]) - borrow;
        signature[32 + i] = n.rem_euclid(256) as u8;
        borrow = i16::from(n < 0);
    }
    if borrow != 0 {
        return None;
    }
    Some(hash(
        format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature)).as_bytes(),
    ))
}
/// A missing checkpoint is permissible only for explicit fresh synthetic
/// enrollment. Never interpret storage failure/deletion as fresh enrollment.
/// The expected identity, key and time are independently supplied by caller.
fn advance_inner(
    token: &str,
    kid: &str,
    key: &[u8],
    identity: GrantIdentity<'_>,
    trusted_now: u64,
    previous: Option<&GrantCheckpoint>,
) -> Result<AdvanceResult, AdvanceError> {
    let verified = verify_test_grant(token, kid, key, identity, trusted_now)
        .map_err(|_| AdvanceError::InvalidGrant)?;
    if verified.status() == GrantStatus::Expired {
        return Err(AdvanceError::Expired);
    }
    if previous.is_some_and(|p| !p.matches(identity)) {
        return Err(AdvanceError::InvalidCheckpoint);
    }
    let candidate = GrantCheckpoint {
        organization: identity.organization.into(),
        license: identity.license.into(),
        device: identity.device.into(),
        role: identity.role,
        thumbprint: identity.thumbprint.into(),
        sequence: verified.sequence(),
        term_revision: verified.term_revision(),
        issued_at: verified.issued_at(),
        grant_id: verified.grant_id().into(),
        artifact_digest: hash(token.as_bytes()),
    };
    if let Some(old) = previous {
        if candidate.sequence < old.sequence
            || candidate.term_revision < old.term_revision
            || candidate.issued_at < old.issued_at
        {
            return Err(AdvanceError::Rollback);
        }
        if candidate.sequence == old.sequence {
            if candidate.grant_id != old.grant_id
                || candidate.term_revision != old.term_revision
                || candidate.issued_at != old.issued_at
                || (candidate.artifact_digest != old.artifact_digest
                    && equivalent_digest(token) != Some(old.artifact_digest))
            {
                return Err(AdvanceError::Conflict);
            }
            return Ok(AdvanceResult::Unchanged(old.clone()));
        }
        if candidate.grant_id == old.grant_id {
            return Err(AdvanceError::Conflict);
        }
    }
    Ok(AdvanceResult::Accepted(candidate))
}

/// Explicit fresh synthetic enrollment, not a recovery path.
pub fn initialize_test_grant(
    token: &str,
    kid: &str,
    key: &[u8],
    identity: GrantIdentity<'_>,
    trusted_now: u64,
) -> Result<AdvanceResult, AdvanceError> {
    advance_inner(token, kid, key, identity, trusted_now, None)
}
/// Enrolled advancement requires retained state. Missing state fails closed.
pub fn advance_test_grant(
    token: &str,
    kid: &str,
    key: &[u8],
    identity: GrantIdentity<'_>,
    trusted_now: u64,
    previous: Option<&GrantCheckpoint>,
) -> Result<AdvanceResult, AdvanceError> {
    let retained = previous.ok_or(AdvanceError::InvalidCheckpoint)?;
    advance_inner(token, kid, key, identity, trusted_now, Some(retained))
}
