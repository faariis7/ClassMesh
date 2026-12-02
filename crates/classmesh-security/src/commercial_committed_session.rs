//! Default-off composition of the synthetic session veto with an exact
//! committed *public test grant* and retained grant/time checkpoints.
//! This is not the DPAPI adapter, a protected-state reader or a runtime gate.
//! Real ciphertext must be selected and authenticated before decoding state;
//! this model deliberately commits the public compact grant bytes directly.

use crate::commercial_checkpoint::{AdvanceResult, GrantCheckpoint, advance_test_grant};
use crate::commercial_grant::{GrantIdentity, GrantStatus, verify_test_grant};
use crate::commercial_protected_reference::{BlobSlot, ProtectedReference, select_committed_blob};
use crate::commercial_session_veto::{
    EligibilityObservation, LocalDecision, SessionIntent, compose_test_session_decision,
};
use crate::commercial_time::TimeCheckpoint;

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

fn eligible(e: TestCommittedSession<'_>) -> Option<()> {
    let bytes = select_committed_blob(e.identity.device, e.reference?, e.primary, e.staged).ok()?;
    let token = std::str::from_utf8(bytes).ok()?;
    let now = e
        .retained_time?
        .observe_for_device(e.identity.device, e.boot, e.tick_ms)
        .ok()?
        .floor();
    // A valid newer signed grant is not yet the committed grant checkpoint.
    // There is no implicit enrollment, advancement or retry in this path.
    if !matches!(
        advance_test_grant(
            token,
            e.grant_kid,
            e.grant_key,
            e.identity,
            now,
            e.retained_grant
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
    if local == LocalDecision::Deny || intent != SessionIntent::StartNew {
        return local;
    }
    let observed = if eligible(evidence).is_some() {
        EligibilityObservation::Eligible
    } else {
        EligibilityObservation::Unknown
    };
    compose_test_session_decision(local, intent, observed)
}
