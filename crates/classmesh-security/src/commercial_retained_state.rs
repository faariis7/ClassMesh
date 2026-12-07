//! Default-off coherent retained-state representation. The independent
//! reference and trusted decoder are prerequisites, not established here.
//! This does not implement enrollment, durable commit, or runtime authority.
//! Public checkpoint types cannot be deserialized directly.
//! ```compile_fail
//! let _: classmesh_security::commercial_checkpoint::GrantCheckpoint =
//!     serde_json::from_str("{}").unwrap();
//! ```
//! ```compile_fail
//! let _: classmesh_security::commercial_time::TimeCheckpoint =
//!     serde_json::from_str("{}").unwrap();
//! ```

use crate::commercial_checkpoint::{
    AdvanceResult, GrantCheckpoint, GrantCheckpointWire, advance_test_grant,
};
use crate::commercial_committed_session::eligible_decoded_grant;
use crate::commercial_grant::{GrantIdentity, verify_test_grant};
use crate::commercial_protected_reference::{BlobSlot, ProtectedReference, select_committed_blob};
use crate::commercial_session_veto::{
    EligibilityObservation, LocalDecision, SessionIntent, compose_test_session_decision,
};
use crate::commercial_time::{
    TimeCheckpoint, TimeCheckpointWire, TimeRequest, refresh_test_time_anchor,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const MAX_RECORD: usize = 65_536;
const MAX_GENERATION: u64 = 9_007_199_254_740_991;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidRetainedState;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record<'a> {
    version: u8,
    generation: u64,
    #[serde(borrow)]
    token: &'a str,
    #[serde(with = "GrantCheckpointWire")]
    grant: GrantCheckpoint,
    #[serde(with = "TimeCheckpointWire")]
    time: TimeCheckpoint,
}

fn consistent(record: &Record<'_>, identity: GrantIdentity<'_>) -> bool {
    record.version == 1
        && (1..=MAX_GENERATION).contains(&record.generation)
        && !record.token.is_empty()
        && record.token.len() <= MAX_RECORD
        && record.grant.matches(identity)
        && record.time.valid_retained_for_device(identity.device)
        && record
            .grant
            .matches_exact_artifact(record.token, record.time.floor())
}

/// Prepare a bounded canonical plaintext from already verified, coherently
/// retained checkpoints. This is not a commit or an authorization to advance.
/// The caller must independently enforce monotonic update and durable staging.
pub fn encode_test_retained_state(
    generation: u64,
    token: &str,
    grant: &GrantCheckpoint,
    time: &TimeCheckpoint,
    identity: GrantIdentity<'_>,
) -> Result<Zeroizing<Vec<u8>>, InvalidRetainedState> {
    let record = Record {
        version: 1,
        generation,
        token,
        grant: grant.clone(),
        time: time.clone(),
    };
    if !consistent(&record, identity) {
        return Err(InvalidRetainedState);
    }
    let bytes = Zeroizing::new(serde_json::to_vec(&record).map_err(|_| InvalidRetainedState)?);
    if bytes.len() > MAX_RECORD {
        return Err(InvalidRetainedState);
    }
    Ok(bytes)
}

/// Caller supplies independently authenticated reference, expected identity,
/// pinned grant key, and OS boot/tick observation. Both checkpoints are
/// recovered from one selected record; none can be separately substituted.
#[derive(Clone, Copy)]
pub struct TestRetainedSession<'a> {
    pub identity: GrantIdentity<'a>,
    pub grant_kid: &'a str,
    pub grant_key: &'a [u8],
    pub reference: Option<&'a ProtectedReference>,
    pub primary: Option<BlobSlot<'a>>,
    pub staged: Option<BlobSlot<'a>>,
    pub boot: &'a str,
    pub tick_ms: u64,
}

fn read_record<'a>(
    bytes: &'a [u8],
    generation: u64,
    identity: GrantIdentity<'_>,
) -> Option<Record<'a>> {
    if bytes.is_empty() || bytes.len() > MAX_RECORD {
        return None;
    }
    let record: Record<'_> = serde_json::from_slice(bytes).ok()?;
    let canonical = Zeroizing::new(serde_json::to_vec(&record).ok()?);
    if canonical.as_slice() != bytes
        || record.generation != generation
        || !consistent(&record, identity)
    {
        return None;
    }
    Some(record)
}

fn evaluate(
    e: TestRetainedSession<'_>,
    decode: impl FnOnce(&str, &[u8]) -> Option<Zeroizing<Vec<u8>>>,
) -> Option<()> {
    let reference = e.reference?;
    let exact = select_committed_blob(e.identity.device, reference, e.primary, e.staged).ok()?;
    let bytes = decode(e.identity.device, exact)?;
    let record = read_record(&bytes, reference.generation(), e.identity)?;
    let now = record
        .time
        .observe_for_device(e.identity.device, e.boot, e.tick_ms)
        .ok()?;
    eligible_decoded_grant(
        record.token,
        e.grant_kid,
        e.grant_key,
        e.identity,
        &now,
        &record.grant,
    )
}

/// Select once, decode once, fail closed on invalid data. The decoder is
/// trusted local code, not caller-controlled input. Decoded record provenance
/// requires the independent authenticated reference and correct decoder.
/// No production trust or durable time advancement is implied.
pub fn evaluate_test_retained_session(
    local: LocalDecision,
    intent: SessionIntent,
    evidence: TestRetainedSession<'_>,
    decode: impl FnOnce(&str, &[u8]) -> Option<Zeroizing<Vec<u8>>>,
) -> LocalDecision {
    if local == LocalDecision::Deny || intent != SessionIntent::StartNew {
        return local;
    }
    let observation = if evaluate(evidence, decode).is_some() {
        EligibilityObservation::Eligible
    } else {
        EligibilityObservation::Unknown
    };
    compose_test_session_decision(local, intent, observation)
}

/// Observe the existing verified clock, or verify a fresh signed anchor.
/// Refresh is explicit; a lost or invalid retained record is never enrollment.
#[derive(Clone, Copy)]
pub enum TestRetainedTimeAdvance<'a> {
    Observe,
    Refresh {
        token: &'a str,
        kid: &'a str,
        key: &'a [u8],
        request: TimeRequest<'a>,
    },
}

/// Candidate only. The caller must protect, stage, flush, and commit under
/// the same independently authenticated exclusive reference/recovery fence.
/// Creating or reading this value never commits or grants local authority.
pub struct PreparedTestRetainedState {
    generation: u64,
    plaintext: Zeroizing<Vec<u8>>,
}

impl PreparedTestRetainedState {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn plaintext(&self) -> &[u8] {
        &self.plaintext
    }
}

/// Prepare an enrolled update from exactly one committed record. No retries,
/// writes, enrollment, or clock fallback. The existing grant is verified at
/// its retained time (including expired signed grants); the replacement
/// must satisfy the existing monotonic advancement checks at the new floor.
/// An unchanged grant keeps its exact original compact representation.
pub fn prepare_test_retained_update(
    e: TestRetainedSession<'_>,
    next_token: &str,
    advance: TestRetainedTimeAdvance<'_>,
    decode: impl FnOnce(&str, &[u8]) -> Option<Zeroizing<Vec<u8>>>,
) -> Result<PreparedTestRetainedState, InvalidRetainedState> {
    let reference = e.reference.ok_or(InvalidRetainedState)?;
    let generation = reference
        .generation()
        .checked_add(1)
        .filter(|g| *g <= MAX_GENERATION)
        .ok_or(InvalidRetainedState)?;
    let exact = select_committed_blob(e.identity.device, reference, e.primary, e.staged)
        .map_err(|_| InvalidRetainedState)?;
    let bytes = decode(e.identity.device, exact).ok_or(InvalidRetainedState)?;
    let old =
        read_record(&bytes, reference.generation(), e.identity).ok_or(InvalidRetainedState)?;
    let verified = verify_test_grant(
        old.token,
        e.grant_kid,
        e.grant_key,
        e.identity,
        old.time.floor(),
    )
    .map_err(|_| InvalidRetainedState)?;
    if !old.grant.matches_verified_artifact(old.token, &verified) {
        return Err(InvalidRetainedState);
    }
    let time = match advance {
        TestRetainedTimeAdvance::Observe => old.time,
        TestRetainedTimeAdvance::Refresh {
            token,
            kid,
            key,
            request,
        } => {
            if request.device != e.identity.device
                || request.boot != e.boot
                || request.received_ms > e.tick_ms
            {
                return Err(InvalidRetainedState);
            }
            refresh_test_time_anchor(token, kid, key, request, Some(&old.time))
                .map_err(|_| InvalidRetainedState)?
        }
    }
    .observe_for_device(e.identity.device, e.boot, e.tick_ms)
    .map_err(|_| InvalidRetainedState)?;
    let (token, grant) = match advance_test_grant(
        next_token,
        e.grant_kid,
        e.grant_key,
        e.identity,
        time.floor(),
        Some(&old.grant),
    )
    .map_err(|_| InvalidRetainedState)?
    {
        AdvanceResult::Accepted(g) => {
            if g.issued_at() > time.issuance_time().ok_or(InvalidRetainedState)? {
                return Err(InvalidRetainedState);
            }
            (next_token, g)
        }
        AdvanceResult::Unchanged(g) => (old.token, g),
    };
    let plaintext = encode_test_retained_state(generation, token, &grant, &time, e.identity)?;
    Ok(PreparedTestRetainedState {
        generation,
        plaintext,
    })
}
