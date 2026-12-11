//! The owning authenticated Teacher control-session receiver drives the native UI.
//!
//! This module does not enroll credentials, create a QUIC endpoint, connect a
//! socket or mint authority. A caller supplies an *already authenticated*
//! StudentDevice control session and the trusted roster-bound receiver owner.
//! Exactly one reader owns that session. It never turns Hello/reconnect alone
//! into a live playback UI state.

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::time::{Duration, Instant};

use classmesh_control::live_authorization::LiveAuthorizationStore;
use classmesh_control::teacher_playback_receive::{
    TeacherControlSequenceGuard, receive_guarded_authenticated_teacher_control_on_split,
};
use classmesh_control::{DEFAULT_HEARTBEAT_INTERVAL, client_session::ClientControlSession};
use classmesh_protocol::{
    Capability, ControlRole,
    control_wire::{
        ControlEnvelope, TeacherInteractionKind, TeacherInteractionState, control_envelope,
    },
    teacher_interaction,
};

use crate::connected_command::{
    QueuedTeacherUiAction, TeacherCommandSendError, TeacherCommandSender, TeacherControlRoute,
    next_installed_action, next_queued_teacher_ui_action, verify_current_student,
};
use crate::installed_presentation::InstalledPresentation;
use crate::presentation_view::{PresentationUiStatus, PresentationUpdate};
use crate::receiver_playback_session::{
    TeacherPlaybackSessionError, TeacherPlaybackSessionEvent, TeacherPlaybackSessionOwner,
};
use crate::ui_egui::TeacherUiControlEvent;
use crate::ui_shell::{TeacherInteractionUiContext, TeacherUiAction};

#[derive(Debug)]
pub enum TeacherConnectedPlaybackError {
    /// No playback UI authority without actual v0.8 negotiated capability.
    NotNegotiated,
    /// An old or substituted QUIC control session cannot bind to this owner.
    SessionMismatch,
    /// Real transport, peer authorization or replay failure; retire the route.
    Receive(Box<TeacherPlaybackSessionError>),
    /// No event was delivered. Drop this runtime's sole event sender so the
    /// native window sees terminal disconnect rather than partial readiness.
    WindowBusy,
    WindowDisconnected,
    /// Existing GUI action sender was dropped: a dead window cannot retain an
    /// apparently healthy authenticated control path.
    ActionChannelClosed,
    /// Creating the isolated network owner thread's Tokio event loop failed;
    /// the GUI must remain offline rather than treating that as a connection.
    RuntimeInitialization(std::io::Error),
    /// The UI is not allowed to mint control authority before a genuine
    /// verified playback observation established its exact source/session.
    NotBootstrapped,
    Command(TeacherCommandSendError),
    Presentation(std::io::Error),
    /// Keep the cancelled sender owned until the installed Teacher exits.
    SenderRetirementTimeout(std::thread::JoinHandle<std::io::Result<()>>),
    Reconnect,
    Recovery(String),
}

pub(crate) fn send_window_event(
    sender: &SyncSender<TeacherUiControlEvent>,
    event: TeacherUiControlEvent,
) -> Result<(), TeacherConnectedPlaybackError> {
    match sender.try_send(event) {
        Ok(()) => Ok(()),
        Err(TrySendError::Full(_)) => Err(TeacherConnectedPlaybackError::WindowBusy),
        Err(TrySendError::Disconnected(_)) => {
            Err(TeacherConnectedPlaybackError::WindowDisconnected)
        }
    }
}

fn publish_presentation(
    events: &SyncSender<TeacherUiControlEvent>,
    control_session_id: u64,
    result: std::io::Result<Option<PresentationUpdate>>,
) -> Result<(), TeacherConnectedPlaybackError> {
    let update = match result {
        Ok(None) => return Ok(()),
        Ok(Some(update)) => update,
        Err(error) => {
            let text = match error.kind() {
                std::io::ErrorKind::TimedOut => {
                    "The Student did not confirm the presentation operation in time."
                }
                std::io::ErrorKind::PermissionDenied => {
                    "Presentation authorization or its authenticated route ended."
                }
                std::io::ErrorKind::Interrupted => {
                    "The Teacher sender did not stop in time. The control session was retired."
                }
                _ => "The presentation session ended. See the local diagnostics.",
            };
            send_window_event(
                events,
                TeacherUiControlEvent::Presentation {
                    control_session_id,
                    update: PresentationUpdate::idle(PresentationUiStatus::Failed(text)),
                },
            )?;
            return Err(TeacherConnectedPlaybackError::Presentation(error));
        }
    };
    send_window_event(
        events,
        TeacherUiControlEvent::Presentation {
            control_session_id,
            update,
        },
    )
}

/// Drive the *existing* enrolled QUIC session, forwarding genuine verified
/// playback observations and returning unrelated authenticated messages to
/// the caller's original central dispatcher.
///
/// First visible auth/binding context is published only after a successful
/// authenticated live playback read and carries the exact negotiated session.
/// No fabricated playback, service availability or reconnect outcome is
/// delivered. If backpressure or transport/authentication fails, this
/// function returns an error and drops its **owned** event sender; the caller
/// must also retire the underlying client session/route. A replacement
/// session must use a fresh sender/owner and newly validated enrollment.
///
/// This deliberately does NOT run inside the shipped offline Teacher binary:
/// a caller must first obtain reviewed mTLS credentials, roster/source binding
/// and an existing authenticated client session from the real provisioning
/// owner. This is not a local-test shortcut or an enrollment implementation.
pub async fn drive_authenticated_teacher_playback(
    owner: &mut TeacherPlaybackSessionOwner,
    session: &mut ClientControlSession,
    authorization: &LiveAuthorizationStore,
    events: SyncSender<TeacherUiControlEvent>,
    mut dispatch_other: impl FnMut(ControlEnvelope) -> ControlFlow<()>,
    wall_clock_ms: impl Fn() -> u64,
    monotonic_now: impl Fn() -> Instant,
) -> Result<(), TeacherConnectedPlaybackError> {
    let binding = owner.binding();
    if session.established.control_session_id != binding.control_session_id {
        return Err(TeacherConnectedPlaybackError::SessionMismatch);
    }
    let negotiated = &session.established.negotiated;
    if negotiated.version.major != 0
        || negotiated.version.minor < 8
        || !negotiated
            .capabilities
            .contains(&Capability::ReceiverPlaybackDiagnostics)
    {
        return Err(TeacherConnectedPlaybackError::NotNegotiated);
    }

    let context = TeacherInteractionUiContext {
        source_id: owner.source_id(),
        control_session_id: binding.control_session_id,
        version: negotiated.version,
        capabilities: negotiated.capabilities.clone(),
    };
    let mut bootstrapped = false;
    loop {
        let read = owner
            .receive_next(session, authorization, &wall_clock_ms, &monotonic_now)
            .await
            .map_err(|err| TeacherConnectedPlaybackError::Receive(Box::new(err)))?;
        match read {
            TeacherPlaybackSessionEvent::OtherControl(envelope) => {
                if dispatch_other(envelope).is_break() {
                    return Ok(());
                }
            }
            TeacherPlaybackSessionEvent::Playback {
                verified,
                received_at,
                ..
            } => {
                if !bootstrapped {
                    send_window_event(
                        &events,
                        TeacherUiControlEvent::VerifiedBootstrap {
                            context: context.clone(),
                            binding,
                            source_id: owner.source_id(),
                            verified,
                            received_at,
                        },
                    )?;
                    bootstrapped = true;
                    continue;
                }
                send_window_event(
                    &events,
                    TeacherUiControlEvent::VerifiedPlayback {
                        source_id: owner.source_id(),
                        verified,
                        received_at,
                    },
                )?;
            }
        }
    }
}

/// The only dispatcher-visible outcomes of the owned duplex control runtime.
/// `CommandWritten` means a QUIC write completed, NEVER Service execution.
#[derive(Debug)]
pub enum TeacherDuplexDispatch {
    OtherControl(ControlEnvelope),
    LocalAction(TeacherUiAction),
    CommandWritten(u64),
}

/// Correlates only genuine authenticated responses with writes on this session.
#[derive(Default)]
struct PendingTeacherResults(BTreeMap<u64, TeacherInteractionKind>);

impl PendingTeacherResults {
    fn record(&mut self, request_id: u64, kind: TeacherInteractionKind) -> bool {
        if request_id == 0 || self.0.len() >= 64 || self.0.contains_key(&request_id) {
            return false;
        }
        self.0.insert(request_id, kind);
        true
    }

    fn can_send(&self) -> bool {
        self.0.len() < 64
    }

    fn verify(
        &mut self,
        envelope: &ControlEnvelope,
        session_id: u64,
    ) -> Option<TeacherInteractionState> {
        if envelope.control_session_id != session_id
            || envelope.request_id == 0
            || envelope.sequence == 0
        {
            return None;
        }
        let Some(control_envelope::Payload::TeacherInteractionResult(result)) = &envelope.payload
        else {
            return None;
        };
        let expected = self.0.get(&envelope.request_id)?;
        if teacher_interaction::validate_result(result).is_err() || result.kind != *expected as i32
        {
            return None;
        }
        let state = TeacherInteractionState::try_from(result.state).ok()?;
        if state != TeacherInteractionState::Accepted {
            self.0.remove(&envelope.request_id);
        }
        Some(state)
    }
}

/// Run real Teacher GUI observations and actions on one existing enrolled QUIC
/// connection and one sole replay-guarded network reader. The already-proven
/// Hello/control session is consumed; no new certificate, source roster, or
/// transport listener can be created here.
///
/// A single receive future remains pinned across all action-mailbox polls.
/// Dropping a partially read length-prefixed QUIC frame just to write an
/// action could desynchronize the next read, so this runtime only drops it
/// when retiring the ENTIRE connection. The caller owns independently
/// approved enrollment/provisioning and must never substitute a fake session.
/// The shipped offline Teacher UI does not invoke this path automatically.
///
/// The external dispatcher receives non-playback control envelopes untouched,
/// local-only UI actions untouched, and notification of a network write. No
/// action receipt claims remote authorization, ack, or Worker execution.
pub async fn drive_authenticated_teacher_duplex(
    owner: &mut TeacherPlaybackSessionOwner,
    session: ClientControlSession,
    authorization: &LiveAuthorizationStore,
    events: SyncSender<TeacherUiControlEvent>,
    mut actions: Receiver<TeacherUiAction>,
    dispatch: impl FnMut(TeacherDuplexDispatch) -> ControlFlow<()>,
    clocks: (impl Fn() -> u64, impl Fn() -> Instant),
) -> Result<(), TeacherConnectedPlaybackError> {
    run_teacher_session(
        (TeacherControlRoute::from(&*owner), Some(owner)),
        session,
        authorization,
        events,
        &mut actions,
        (dispatch, None),
        clocks,
    )
    .await
}

/// Drive the same authenticated command runtime without an active presentation.
/// A trusted provisioning caller supplies the expected route and enrolled session.
pub async fn drive_authenticated_teacher_control(
    route: TeacherControlRoute,
    session: ClientControlSession,
    authorization: &LiveAuthorizationStore,
    events: SyncSender<TeacherUiControlEvent>,
    mut actions: Receiver<TeacherUiAction>,
    dispatch: impl FnMut(TeacherDuplexDispatch) -> ControlFlow<()>,
    clocks: (impl Fn() -> u64, impl Fn() -> Instant),
) -> Result<(), TeacherConnectedPlaybackError> {
    run_teacher_session(
        (route, None),
        session,
        authorization,
        events,
        &mut actions,
        (dispatch, None),
        clocks,
    )
    .await
}

pub(crate) async fn drive_installed_teacher_control(
    presentation: InstalledPresentation,
    session: ClientControlSession,
    events: SyncSender<TeacherUiControlEvent>,
    actions: &mut Receiver<TeacherUiAction>,
    generation: u64,
) -> Result<(), TeacherConnectedPlaybackError> {
    let route = presentation.binding.route;
    let authorization = std::sync::Arc::clone(&presentation.binding.authorization);
    let clock = std::sync::Arc::clone(&presentation.binding.clock);
    run_teacher_session(
        (route, None),
        session,
        &authorization,
        events,
        actions,
        (
            |_| ControlFlow::Continue(()),
            Some((generation, presentation)),
        ),
        (|| clock(), Instant::now),
    )
    .await
}

async fn run_teacher_session(
    (route, mut playback): (
        TeacherControlRoute,
        Option<&mut TeacherPlaybackSessionOwner>,
    ),
    session: ClientControlSession,
    authorization: &LiveAuthorizationStore,
    events: SyncSender<TeacherUiControlEvent>,
    actions: &mut Receiver<TeacherUiAction>,
    dispatch: (
        impl FnMut(TeacherDuplexDispatch) -> ControlFlow<()>,
        Option<(u64, InstalledPresentation)>,
    ),
    clocks: (impl Fn() -> u64, impl Fn() -> Instant),
) -> Result<(), TeacherConnectedPlaybackError> {
    let connection = session.connection.clone();
    let (dispatch, mut presentation) = dispatch;
    let result = run_teacher_session_inner(
        (route, playback.as_deref_mut()),
        session,
        authorization,
        events.clone(),
        actions,
        (dispatch, presentation.as_mut()),
        clocks,
    )
    .await;
    let reconnect_on_close = connection.close_reason().is_some_and(|cause| {
        classmesh_control::quic::ControlTransportError::Connection(cause).can_reconnect()
    });
    connection.close(0u32.into(), b"Teacher control session retired");
    if let Some((_, presentation)) = &mut presentation {
        // Retire UI authority immediately, even if native capture is still exiting.
        let _ = send_window_event(&events, TeacherUiControlEvent::Disconnected);
        presentation.retire().await?;
        if let Err(TeacherConnectedPlaybackError::Presentation(error)) = &result
            && (reconnect_on_close || error.kind() == std::io::ErrorKind::TimedOut)
        {
            return Err(TeacherConnectedPlaybackError::Reconnect);
        }
    }
    if let Some(owner) = playback {
        owner.retire_exact(owner.source_id(), owner.binding());
    }
    result
}

async fn run_teacher_session_inner(
    (route, mut playback): (
        TeacherControlRoute,
        Option<&mut TeacherPlaybackSessionOwner>,
    ),
    session: ClientControlSession,
    authorization: &LiveAuthorizationStore,
    events: SyncSender<TeacherUiControlEvent>,
    actions: &mut Receiver<TeacherUiAction>,
    (mut dispatch, mut presentation): (
        impl FnMut(TeacherDuplexDispatch) -> ControlFlow<()>,
        Option<&mut (u64, InstalledPresentation)>,
    ),
    clocks: (impl Fn() -> u64, impl Fn() -> Instant),
) -> Result<(), TeacherConnectedPlaybackError> {
    let control_session_id = route.control_session_id();
    if !route.is_active() {
        return Err(TeacherConnectedPlaybackError::Receive(Box::new(
            TeacherPlaybackSessionError::Retired,
        )));
    }
    if session.established.control_session_id != control_session_id {
        return Err(TeacherConnectedPlaybackError::SessionMismatch);
    }
    let negotiated = &session.established.negotiated;
    let can_playback = playback.is_some()
        && negotiated
            .capabilities
            .contains(&Capability::ReceiverPlaybackDiagnostics);
    let can_command = teacher_interaction::teacher_message_available(
        negotiated.version,
        &negotiated.capabilities,
    ) || teacher_interaction::open_target_available(
        negotiated.version,
        &negotiated.capabilities,
    );
    let can_present = presentation.as_ref().is_some_and(|(_, controller)| {
        matches!(
            controller.availability(&session.established),
            PresentationUiStatus::Ready(_)
        )
    });
    if negotiated.role != ControlRole::Teacher
        || negotiated.version.major != 0
        || negotiated.version.minor < 8
        || (!can_playback && !can_command && !can_present)
    {
        return Err(TeacherConnectedPlaybackError::NotNegotiated);
    }
    let context = TeacherInteractionUiContext {
        source_id: route.source_id(),
        control_session_id,
        version: negotiated.version,
        capabilities: negotiated.capabilities.clone(),
    };
    // Presentation and commands negotiate independently. Both require the
    // current enrolled StudentDevice before they can publish GUI authority.
    // The command and presentation senders revalidate the current peer.
    if can_command || can_present {
        verify_current_student(
            route.expected_student(),
            &session.connection,
            authorization,
            (clocks.0)(),
        )
        .map_err(TeacherConnectedPlaybackError::Command)?;
        let event = match &presentation {
            Some((generation, _)) => {
                TeacherUiControlEvent::InstalledConnected(*generation, context.clone())
            }
            None => TeacherUiControlEvent::Authenticated(context.clone()),
        };
        send_window_event(&events, event)?;
    }
    if let Some((_, presentation)) = &presentation {
        publish_presentation(
            &events,
            control_session_id,
            Ok(Some(presentation.availability(&session.established).into())),
        )?;
    }
    let mut split = session.into_split();
    let mut reader_guard = TeacherControlSequenceGuard::default();
    let mut command_sender = TeacherCommandSender::default();
    let mut pending_results = PendingTeacherResults::default();
    let mut tick = tokio::time::interval(Duration::from_millis(15));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let started = (clocks.1)();
    let mut heartbeat = tokio::time::interval_at(
        tokio::time::Instant::now() + DEFAULT_HEARTBEAT_INTERVAL,
        DEFAULT_HEARTBEAT_INTERVAL,
    );
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut playback_bootstrapped = false;

    loop {
        // Keep this SAME in-flight read future alive across the whole inner
        // action loop. It owns the only receive half and replay ledger.
        let incoming = receive_guarded_authenticated_teacher_control_on_split(
            &split.connection,
            &split.established,
            &mut split.receiver,
            authorization,
            route.expected_student(),
            &clocks.0,
            &mut reader_guard,
        );
        tokio::pin!(incoming);
        let received = loop {
            tokio::select! {
                biased;
                frame = &mut incoming => break frame,
                _ = heartbeat.tick() => {
                    let elapsed = (clocks.1)().saturating_duration_since(started);
                    let time_us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
                    command_sender.send_heartbeat_on_split(
                        route, (&split.connection, &split.established), &mut split.sender,
                        authorization, time_us, &clocks.0,
                    ).await.map_err(TeacherConnectedPlaybackError::Command)?;
                }
                _ = tick.tick() => {
                    if let Some((_, presentation)) = &mut presentation {
                        let observation = presentation.poll(&mut command_sender, (&split.connection, &split.established), &mut split.sender).await;
                        publish_presentation(&events, control_session_id, observation)?;
                    }
                    let action = match &presentation {
                        Some((generation, _)) => next_installed_action(actions, *generation),
                        None => next_queued_teacher_ui_action(actions),
                    };
                    match action {
                        QueuedTeacherUiAction::Empty => {}
                        QueuedTeacherUiAction::Closed => {

                            return Err(TeacherConnectedPlaybackError::ActionChannelClosed);
                        }
                        QueuedTeacherUiAction::Local(TeacherUiAction::Presentation(action)) if presentation.is_some() => {
                            let (_, controller) = presentation.as_mut().expect("installed presentation");
                            let observation = controller.action(
                                action, &mut command_sender, (&split.connection, &split.established), &mut split.sender,
                            ).await;
                            publish_presentation(&events, control_session_id, observation)?;
                        }
                        QueuedTeacherUiAction::Local(local) => {
                            if dispatch(TeacherDuplexDispatch::LocalAction(local)).is_break() {

                                return Ok(());
                            }
                        }
                        QueuedTeacherUiAction::Interaction(action) => {
                            if !can_command {

                                return Err(TeacherConnectedPlaybackError::NotBootstrapped);
                            }
                            // Refuse before writing: every transmitted request must
                            // retain a correlation slot for its real Worker ACK.
                            if !pending_results.can_send() {

                                return Err(TeacherConnectedPlaybackError::NotBootstrapped);
                            }
                            match command_sender.send_control_on_split(
                                route,
                                (&split.connection, &split.established),
                                &mut split.sender,
                                authorization,
                                &action,
                                &clocks.0,
                            ).await {
                                Ok(request_id) => {
                                    let kind = teacher_interaction::validate_request(&action.request)
                                        .map_err(|_| TeacherConnectedPlaybackError::NotBootstrapped)?;
                                    if !pending_results.record(request_id, kind) {

                                        return Err(TeacherConnectedPlaybackError::NotBootstrapped);
                                    }
                                    send_window_event(&events, TeacherUiControlEvent::CommandWritten {
                                        control_session_id,
                                        request_id,
                                    })?;
                                    // This is only successful transmission. Service
                                    // authorization and ACK must arrive separately.
                                    if dispatch(TeacherDuplexDispatch::CommandWritten(request_id)).is_break() {

                                        return Ok(());
                                    }
                                }
                                Err(error) => {

                                    return Err(TeacherConnectedPlaybackError::Command(error));
                                }
                            }
                        }
                    }
                }
            }
        };
        // The in-flight read has just completed: stop borrowing the sole
        // receive half/guard and hand its privately verified proof to owner.
        let verified = match received {
            Ok(verified) => verified,
            Err(error) => {
                return Err(TeacherConnectedPlaybackError::Receive(Box::new(
                    TeacherPlaybackSessionError::Receive(error),
                )));
            }
        };
        if let Some((_, presentation)) = &mut presentation {
            let observation = presentation
                .reply(
                    &verified,
                    &mut command_sender,
                    (&split.connection, &split.established),
                    &mut split.sender,
                )
                .await;
            publish_presentation(&events, control_session_id, observation)?;
        }
        let event = match playback.as_deref_mut() {
            Some(owner) => owner
                .accept_guarded_verified(verified, (clocks.1)())
                .map_err(|error| TeacherConnectedPlaybackError::Receive(Box::new(error)))?,
            None if verified.receiver_playback().is_some() => continue,
            None => TeacherPlaybackSessionEvent::OtherControl(verified.into_envelope()),
        };
        match event {
            TeacherPlaybackSessionEvent::OtherControl(envelope) => {
                if let Some(state) = pending_results.verify(&envelope, control_session_id) {
                    send_window_event(
                        &events,
                        TeacherUiControlEvent::CommandResult {
                            control_session_id,
                            request_id: envelope.request_id,
                            state,
                        },
                    )?;
                }
                if dispatch(TeacherDuplexDispatch::OtherControl(envelope)).is_break() {
                    return Ok(());
                }
            }
            TeacherPlaybackSessionEvent::Playback {
                verified,
                received_at,
                ..
            } => {
                let binding = playback
                    .as_deref()
                    .expect("playback event requires its owner")
                    .binding();
                let ui_event = if playback_bootstrapped {
                    TeacherUiControlEvent::VerifiedPlayback {
                        source_id: route.source_id(),
                        verified,
                        received_at,
                    }
                } else {
                    TeacherUiControlEvent::VerifiedBootstrap {
                        context: context.clone(),
                        binding,
                        source_id: route.source_id(),
                        verified,
                        received_at,
                    }
                };
                send_window_event(&events, ui_event)?;
                playback_bootstrapped = true;
            }
        }
    }
}

#[cfg(test)]
mod correlated_result_tests {
    use super::*;
    use classmesh_protocol::control_wire::{ProtocolVersion, TeacherInteractionResult};

    fn response(
        session: u64,
        request: u64,
        kind: TeacherInteractionKind,
        state: TeacherInteractionState,
    ) -> ControlEnvelope {
        ControlEnvelope {
            control_session_id: session,
            sequence: 9,
            request_id: request,
            protocol_version: Some(ProtocolVersion { major: 0, minor: 8 }),
            payload: Some(control_envelope::Payload::TeacherInteractionResult(
                TeacherInteractionResult {
                    kind: kind as i32,
                    state: state as i32,
                    diagnostic: String::new(),
                },
            )),
        }
    }

    #[test]
    fn pending_limit_blocks_before_network_write_and_reopens_after_terminal_ack() {
        let mut pending = PendingTeacherResults::default();
        for id in 1..=64 {
            assert!(pending.can_send());
            assert!(pending.record(id, TeacherInteractionKind::Message));
        }
        assert!(
            !pending.can_send(),
            "a 65th write must not leave an untracked command"
        );
        assert_eq!(
            pending.verify(
                &response(
                    21,
                    1,
                    TeacherInteractionKind::Message,
                    TeacherInteractionState::Completed
                ),
                21
            ),
            Some(TeacherInteractionState::Completed)
        );
        assert!(pending.can_send());
    }

    #[test]
    fn request_and_session_correlation_prevents_false_ack() {
        let mut pending = PendingTeacherResults::default();
        assert!(pending.record(7, TeacherInteractionKind::Message));
        assert_eq!(
            pending.verify(
                &response(
                    22,
                    7,
                    TeacherInteractionKind::Message,
                    TeacherInteractionState::Completed
                ),
                21
            ),
            None
        );
        assert_eq!(
            pending.verify(
                &response(
                    21,
                    8,
                    TeacherInteractionKind::Message,
                    TeacherInteractionState::Completed
                ),
                21
            ),
            None
        );
        assert_eq!(
            pending.verify(
                &response(
                    21,
                    7,
                    TeacherInteractionKind::OpenTarget,
                    TeacherInteractionState::Completed
                ),
                21
            ),
            None
        );
        assert_eq!(
            pending.verify(
                &response(
                    21,
                    7,
                    TeacherInteractionKind::Message,
                    TeacherInteractionState::Accepted
                ),
                21
            ),
            Some(TeacherInteractionState::Accepted)
        );
        assert_eq!(
            pending.verify(
                &response(
                    21,
                    7,
                    TeacherInteractionKind::Message,
                    TeacherInteractionState::Completed
                ),
                21
            ),
            Some(TeacherInteractionState::Completed)
        );
        assert_eq!(
            pending.verify(
                &response(
                    21,
                    7,
                    TeacherInteractionKind::Message,
                    TeacherInteractionState::Completed
                ),
                21
            ),
            None
        );
    }
}
