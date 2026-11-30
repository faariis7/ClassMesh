//! Synthetic composition contract only; not connected to runtime authorization.
//! A commercial observation may veto a locally permitted new session, never
//! grant local privileges or veto continuation, stop or cleanup. The caller
//! must classify the operation and derive eligibility from independently
//! authenticated, current protected state. These test types are not evidence.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalDecision {
    Deny,
    Allow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionIntent {
    StartNew,
    ContinueExisting,
    StopOrCleanup,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EligibilityObservation {
    Eligible,
    Ineligible,
    Unknown,
}

/// This model does not authorize an operation or determine grant freshness.
/// An unverified or unavailable commercial observation is not affirmative
/// eligibility. Existing operations still require the existing local decision.
pub fn compose_test_session_decision(
    local: LocalDecision,
    intent: SessionIntent,
    observed: EligibilityObservation,
) -> LocalDecision {
    if intent == SessionIntent::StartNew && observed != EligibilityObservation::Eligible {
        LocalDecision::Deny
    } else {
        local
    }
}
