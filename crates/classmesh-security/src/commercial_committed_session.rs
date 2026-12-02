//! Default-off composition of the synthetic session veto with an exact
//! committed synthetic grant representation and retained grant/time checkpoints.
//! This is not the DPAPI adapter, a protected-state reader or a runtime gate.
//! The public fixture path commits compact grant bytes directly. The decoder
//! path selects exact committed ciphertext before one trusted local decode.

use crate::commercial_checkpoint::{AdvanceResult, GrantCheckpoint, advance_test_grant};
use crate::commercial_grant::{GrantIdentity, GrantStatus, verify_test_grant};
use crate::commercial_protected_reference::{BlobSlot, ProtectedReference, select_committed_blob};
use crate::commercial_session_veto::{
    EligibilityObservation, LocalDecision, SessionIntent, compose_test_session_decision,
};
use crate::commercial_time::TimeCheckpoint;
use zeroize::Zeroizing;

const MAX_GRANT_BYTES: usize = 65_536;

/// Test inputs only. Caller must independently authenticate and coherently
/// recover the retained reference, checkpoints, expected identity, key and
/// boot/tick under its trusted recovery boundary. Public fields do not prove
/// any of that provenance, freshness of revocation, or device-key custody.
/// This fixture uses the device identifier as reference scope; the real
/// namespace and protected-state encoding remain separate design work.
#[derive(Clone, Copy)]
pub struct TestCommittedSession<'a> {
    pub identity: GrantIdentity<'a>,
    pub grant_kid: &'a str,
    pub grant_key: &'a [u8],
    pub reference: Option<&'a ProtectedReference>,
    pub primary: Option<BlobSlot<'a>>,
    pub staged: Option<BlobSlot<'a>>,
    pub retained_grant: Option<&'a GrantCheckpoint>,
    pub retained_time: Option<&'a TimeCheckpoint>,
    pub boot: &'a str,
    pub tick_ms: u64,
}

fn eligible(
    e: TestCommittedSession<'_>,
    decode: impl FnOnce(&str, &[u8]) -> Option<Zeroizing<Vec<u8>>>,
) -> Option<()> {
    let bytes = select_committed_blob(e.identity.device, e.reference?, e.primary, e.staged).ok()?;
    let retained = e.retained_grant?;
    let now = e
        .retained_time?
        .observe_for_device(e.identity.device, e.boot, e.tick_ms)
        .ok()?
        .floor();
    let decoded = decode(e.identity.device, bytes)?;
    if decoded.is_empty() || decoded.len() > MAX_GRANT_BYTES {
        return None;
    }
    let token = std::str::from_utf8(&decoded).ok()?;
    // A valid newer signed grant is not yet the committed grant checkpoint.
    // There is no implicit enrollment, advancement or retry in this path.
    if !matches!(
        advance_test_grant(
            token,
            e.grant_kid,
            e.grant_key,
            e.identity,
            now,
            Some(retained)
        )
        .ok()?,
        AdvanceResult::Unchanged(_)
    ) {
        return None;
    }
    let verified = verify_test_grant(token, e.grant_kid, e.grant_key, e.identity, now).ok()?;
    // No new grace policy is introduced by the lab. Grace is not affirmative
    // eligibility for this experimental composition until policy is approved.
    matches!(
        verified.status(),
        GrantStatus::Active | GrantStatus::Perpetual
    )
    .then_some(())
}

/// Never upgrades a local denial, and never adds a commercial veto to
/// continuation, stop or cleanup. Missing or inconsistent evidence denies
/// only a locally permitted new test session. No writes, keys or transport.
pub fn evaluate_test_committed_session(
    local: LocalDecision,
    intent: SessionIntent,
    evidence: TestCommittedSession<'_>,
) -> LocalDecision {
    evaluate_test_committed_session_with_decoder(local, intent, evidence, |_, bytes| {
        (bytes.len() <= MAX_GRANT_BYTES).then(|| Zeroizing::new(bytes.to_vec()))
    })
}

/// Synthetic decoder seam for a trusted local implementation such as
/// CurrentUser DPAPI. The closure is trusted code, not a source of
/// authenticated state: it must decode exactly its input for this scope.
/// A caller-supplied decoder that substitutes bytes is outside the model.
/// Only exact selected bytes are passed once, after basic retained-state
/// and time checks. Decode failure never retries another slot. Decoded
/// data is bounded and zeroized on drop; no production authorization.
pub fn evaluate_test_committed_session_with_decoder(
    local: LocalDecision,
    intent: SessionIntent,
    evidence: TestCommittedSession<'_>,
    decode: impl FnOnce(&str, &[u8]) -> Option<Zeroizing<Vec<u8>>>,
) -> LocalDecision {
    if local == LocalDecision::Deny || intent != SessionIntent::StartNew {
        return local;
    }
    let observed = if eligible(evidence, decode).is_some() {
        EligibilityObservation::Eligible
    } else {
        EligibilityObservation::Unknown
    };
    compose_test_session_decision(local, intent, observed)
}
