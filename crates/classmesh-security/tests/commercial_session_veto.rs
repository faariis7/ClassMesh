#![cfg(feature = "experimental-commercial-synthetic")]
use classmesh_security::commercial_session_veto::{
    EligibilityObservation, LocalDecision, SessionIntent, compose_test_session_decision,
};

#[test]
fn commercial_gate_never_upgrades_local_denial() {
    for intent in [
        SessionIntent::StartNew,
        SessionIntent::ContinueExisting,
        SessionIntent::StopOrCleanup,
    ] {
        for observed in [
            EligibilityObservation::Eligible,
            EligibilityObservation::Ineligible,
            EligibilityObservation::Unknown,
        ] {
            assert_eq!(
                compose_test_session_decision(LocalDecision::Deny, intent, observed),
                LocalDecision::Deny
            );
        }
    }
}

#[test]
fn new_sessions_require_affirmative_commercial_eligibility() {
    for observed in [
        EligibilityObservation::Ineligible,
        EligibilityObservation::Unknown,
    ] {
        assert_eq!(
            compose_test_session_decision(LocalDecision::Allow, SessionIntent::StartNew, observed),
            LocalDecision::Deny
        );
    }
    assert_eq!(
        compose_test_session_decision(
            LocalDecision::Allow,
            SessionIntent::StartNew,
            EligibilityObservation::Eligible
        ),
        LocalDecision::Allow
    );
}

#[test]
fn eligibility_loss_does_not_veto_existing_session_or_stop_cleanup() {
    for intent in [
        SessionIntent::ContinueExisting,
        SessionIntent::StopOrCleanup,
    ] {
        for observed in [
            EligibilityObservation::Eligible,
            EligibilityObservation::Ineligible,
            EligibilityObservation::Unknown,
        ] {
            assert_eq!(
                compose_test_session_decision(LocalDecision::Allow, intent, observed),
                LocalDecision::Allow
            );
        }
    }
}
