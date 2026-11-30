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
