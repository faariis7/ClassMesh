//! Exact selection of a synthetic encrypted checkpoint against a separately
//! authenticated and retained reference. This module does not authenticate
//! that reference, implement durable CAS, or authorize runtime activity.
use ring::digest::{Context, SHA256};

const MAX_GENERATION: u64 = 9_007_199_254_740_991;
const MAX_BLOB: usize = 98_304;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidReference;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectedReference {
    scope: String,
    generation: u64,
    digest: [u8; 32],
}
#[derive(Clone, Copy)]
pub struct BlobSlot<'a> {
    pub generation: u64,
    pub bytes: &'a [u8],
}
fn scope_valid(scope: &str) -> bool {
    !scope.is_empty()
        && scope.len() <= 64
        && scope.as_bytes()[0].is_ascii_lowercase()
        && scope
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}
fn commitment(scope: &str, generation: u64, bytes: &[u8]) -> Result<[u8; 32], InvalidReference> {
    if !scope_valid(scope)
        || generation == 0
        || generation > MAX_GENERATION
        || bytes.is_empty()
        || bytes.len() > MAX_BLOB
    {
        return Err(InvalidReference);
    }
    let mut hash = Context::new(&SHA256);
    hash.update(b"ClassMesh:commercial:testing:protected-reference:v1\0");
    hash.update(&(scope.len() as u32).to_be_bytes());
    hash.update(scope.as_bytes());
    hash.update(&generation.to_be_bytes());
    hash.update(&(bytes.len() as u32).to_be_bytes());
    hash.update(bytes);
    let mut digest = [0; 32];
    digest.copy_from_slice(hash.finish().as_ref());
    Ok(digest)
}
impl ProtectedReference {
    /// Candidate commitment only. Must be committed by a separately trusted
    /// writer after ciphertext staging and flush, never from recovery inputs.
    pub fn for_candidate(
        scope: &str,
        generation: u64,
        bytes: &[u8],
    ) -> Result<Self, InvalidReference> {
        Ok(Self {
            scope: scope.into(),
            generation,
            digest: commitment(scope, generation, bytes)?,
        })
    }
    /// Reconstruct the reference read from an independent trusted source.
    /// This does not itself validate the provenance of that source.
    pub fn from_authenticated_parts(
        scope: &str,
        generation: u64,
        digest: [u8; 32],
    ) -> Result<Self, InvalidReference> {
        if !scope_valid(scope) || generation == 0 || generation > MAX_GENERATION {
            return Err(InvalidReference);
        }
        Ok(Self {
            scope: scope.into(),
            generation,
            digest,
        })
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}
/// Select only the exact committed primary or stage, before decryption.
/// There is no recovery mode for a missing reference or a mismatched scope.
pub fn select_committed_blob<'a>(
    scope: &str,
    reference: &ProtectedReference,
    primary: Option<BlobSlot<'a>>,
    staged: Option<BlobSlot<'a>>,
) -> Result<&'a [u8], InvalidReference> {
    if scope != reference.scope {
        return Err(InvalidReference);
    }
    for candidate in [primary, staged].into_iter().flatten() {
        if candidate.generation == reference.generation
            && commitment(scope, candidate.generation, candidate.bytes)
                .is_ok_and(|d| d == reference.digest)
        {
            return Ok(candidate.bytes);
        }
    }
    Err(InvalidReference)
}

/// Model an enrolled reference compare-and-swap in a synthetic, exclusively
/// borrowed memory cell. The caller must already have authenticated the old
/// reference and authorized and durably staged the candidate. This is NOT a
/// durable CAS, an enrollment path, or a proof of staging/authorization.
/// A real backend must prevent a competing writer from replacing the
/// committed stage and must resolve unknown commit outcomes by authenticated
/// read-back, not by resetting state.
pub fn advance_test_reference(
    scope: &str,
    retained: &mut Option<ProtectedReference>,
    expected: &ProtectedReference,
    staged: BlobSlot<'_>,
) -> Result<ProtectedReference, InvalidReference> {
    if retained.as_ref() != Some(expected)
        || expected.scope != scope
        || expected.generation.checked_add(1) != Some(staged.generation)
    {
        return Err(InvalidReference);
    }
    let candidate = ProtectedReference::for_candidate(scope, staged.generation, staged.bytes)?;
    *retained = Some(candidate.clone());
    Ok(candidate)
}

/// Fixed testing-only reference record, separate from the policy epoch format.
pub const TEST_REFERENCE_RECORD_LEN: usize = 113;
const TEST_REFERENCE_RECORD_MAGIC: &[u8; 8] = b"CMREF001";

/// Canonical representation for a future independently authenticated backend.
/// Encoding does not persist, authenticate or authorize the reference.
pub fn encode_test_reference_record(
    reference: &ProtectedReference,
) -> [u8; TEST_REFERENCE_RECORD_LEN] {
    let mut record = [0; TEST_REFERENCE_RECORD_LEN];
    record[..8].copy_from_slice(TEST_REFERENCE_RECORD_MAGIC);
    let scope = reference.scope.as_bytes();
    record[8] = scope.len() as u8;
    record[9..9 + scope.len()].copy_from_slice(scope);
    record[73..81].copy_from_slice(&reference.generation.to_be_bytes());
    record[81..].copy_from_slice(&reference.digest);
    record
}

/// Parse an exact record only from an independently authenticated authority.
/// A well-formed record is NOT proof of integrity, freshness or provenance.
/// The expected scope must be supplied independently, not read from the record.
pub fn decode_test_reference_record(
    expected_scope: &str,
    bytes: &[u8],
) -> Result<ProtectedReference, InvalidReference> {
    if bytes.len() != TEST_REFERENCE_RECORD_LEN
        || !scope_valid(expected_scope)
        || &bytes[..8] != TEST_REFERENCE_RECORD_MAGIC
        || usize::from(bytes[8]) != expected_scope.len()
    {
        return Err(InvalidReference);
    }
    let scope_end = 9 + expected_scope.len();
    if &bytes[9..scope_end] != expected_scope.as_bytes()
        || bytes[scope_end..73].iter().any(|&byte| byte != 0)
    {
        return Err(InvalidReference);
    }
    let generation = u64::from_be_bytes(bytes[73..81].try_into().map_err(|_| InvalidReference)?);
    let digest = bytes[81..].try_into().map_err(|_| InvalidReference)?;
    ProtectedReference::from_authenticated_parts(expected_scope, generation, digest)
}

/// Classification of an independently authenticated read-back in the lab.
/// Neither outcome is a durable commit receipt or permission to retry or
/// authorize a session; the caller must retain an exclusive recovery fence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitReadback {
    PreviousVisible,
    CandidateVisible,
}

/// Classify an uncertain synthetic commit using the exact expected and
/// candidate reference and matching ciphertext. Missing or unrelated state
/// cannot be interpreted as an enrollment, successful commit, or rollback.
/// The caller must supply a separately authenticated, flushed read-back
/// under exclusive writer/recovery ownership. This function cannot establish
/// those properties, or authenticate the intent pair or the blob slots.
pub fn classify_test_commit_readback(
    scope: &str,
    expected: &ProtectedReference,
    candidate: &ProtectedReference,
    observed: Option<&ProtectedReference>,
    primary: Option<BlobSlot<'_>>,
    staged: Option<BlobSlot<'_>>,
) -> Result<CommitReadback, InvalidReference> {
    if expected.scope != scope
        || candidate.scope != scope
        || expected.generation.checked_add(1) != Some(candidate.generation)
    {
        return Err(InvalidReference);
    }
    let actual = observed.ok_or(InvalidReference)?;
    let result = if actual == expected {
        CommitReadback::PreviousVisible
    } else if actual == candidate {
        CommitReadback::CandidateVisible
    } else {
        return Err(InvalidReference);
    };
    select_committed_blob(scope, actual, primary, staged)?;
    Ok(result)
}
