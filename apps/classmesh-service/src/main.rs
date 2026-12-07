// A failed OS liveness query cannot authorize retaining an IPC binding.
// Keep this policy platform-neutral so its fail-close behavior is testable
// without installing a privileged Windows Service.
#[cfg(any(windows, test))]
fn worker_probe_requires_recovery<E>(probe: Result<bool, E>) -> bool {
    !matches!(probe, Ok(true))
}

// The polling path may release the only process handle only when the OS
// confirms exit. A failed initial liveness probe is NOT proof of exit, even
// after TerminateProcess was attempted: terminate can fail or race with exit.
// Retaining the handle blocks a second Worker launch until exit is observable.
#[cfg(any(windows, test))]
fn worker_poll_exit_confirmed<E>(
    initial_probe: Result<bool, E>,
    post_termination_probe: Option<Result<bool, E>>,
) -> bool {
    let initial_failed = initial_probe.is_err();
    worker_probe_requires_recovery(initial_probe)
        && (!initial_failed || post_termination_probe.is_some_and(worker_stop_may_release_handle))
}

// A failed post-termination probe must retain ownership of the process handle.
#[cfg(any(windows, test))]
fn worker_stop_may_release_handle<E>(probe: Result<bool, E>) -> bool {
    matches!(probe, Ok(false))
}

// A failed launch retains ownership until the OS confirms exit.
#[cfg(any(windows, test))]
fn worker_failed_launch_must_retain<E>(probe: Result<bool, E>) -> bool {
    !worker_stop_may_release_handle(probe)
}

// Service shutdown must revoke orphaned IPC even when the Worker handle
// has already been cleared by a previous recovery path.
#[cfg(any(windows, test))]
fn orphaned_ipc_requires_cleanup(process_present: bool) -> bool {
    !process_present
}

// A stop for a stale session must not tear down a different live Worker.
// When the process handle is gone, however, its IPC generation is orphaned.
#[cfg(any(windows, test))]
fn stop_requires_orphan_cleanup(current_session: Option<u32>) -> bool {
    current_session.is_none()
}

#[cfg(windows)]
mod control_runtime;
#[cfg(any(windows, test))]
mod dispatch_commit;
#[cfg(windows)]
pub mod file_transfer_storage;
#[cfg(windows)]
pub mod monitoring;
#[cfg(windows)]
mod presentation_receiver_bridge;
#[cfg(windows)]
mod system_action_power;
#[cfg(windows)]
mod telemetry_native;

#[cfg(windows)]
mod windows_service_app {
    // Reuse the same fail-closed policies covered by native/portable tests.
    use super::{
        orphaned_ipc_requires_cleanup, stop_requires_orphan_cleanup,
        worker_failed_launch_must_retain, worker_launch_slot_available, worker_poll_exit_confirmed,
        worker_stop_may_release_handle,
    };
    use std::ffi::OsString;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
    use std::sync::{Arc, mpsc};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use classmesh_codec_win::capability_cache::DurableEncoderCapabilityCache;
    use classmesh_codec_win::{EncoderBenchmarkResult, EncoderCapabilityCacheKey};
    use classmesh_control::clipboard_read_correlation::{
        ClipboardReadBinding, ClipboardReadCorrelation, ClipboardWorkerBinding,
    };
    use classmesh_control::file_transfer_receiver::{
        FileTransferPeer, FileTransferReceiver, ReceiveError,
    };
    use classmesh_control::file_transfer_source::{
        FileSourceId, FileTransferSourceFrame, FileTransferSourceSession,
    };
    use classmesh_control::receiver_telemetry_service_lifecycle::ReceiverTelemetryCurrentWorker;
    use classmesh_control::receiver_telemetry_service_runtime::ReceiverTelemetryServiceRuntime;
    use classmesh_control::system_action_execution::{
        SystemActionExecutionError, SystemActionExecutionOutcome, SystemActionExecutor,
    };
    use classmesh_identity_win::{CngMachineKey, DurableMachineIdentity};
    use classmesh_protocol::control_wire::{
        FileTransferCancel, FileTransferState, FileTransferStatus, InputEvent, StreamReconfigure,
        SystemAction, TeacherInteractionKind, TeacherInteractionState,
    };
    use classmesh_protocol::feedback::FeedbackMessage;
    #[cfg(not(feature = "experimental-trusted-policy"))]
    use classmesh_security::persistence::DurableAuthorizationState;
    use classmesh_security::{CredentialFingerprint, PrincipalId};
    use classmesh_video::{Codec, EncoderClass, EncoderProbeResult};
    use sha2::{Digest, Sha256};

    use classmesh_win32::{
        NamedPipeServer, SessionProcess, Win32SystemPowerController, launch_worker_in_session,
        session_user_sid, worker_pipe_name,
    };
    use classmesh_windows_runtime::clipboard_read_send::send_read_metadata;
    use classmesh_windows_runtime::ipc::{
        IpcControlCommand, IpcFrame, IpcFrameDecoder, IpcMessage, ServiceClipboardReadRequest,
        ServicePresentationMulticastStart, ServicePresentationUnicastStart,
        ServiceReceiverTelemetryGrant, ServiceTeacherInteractionRequest, ServiceUdpStreamStart,
        WorkerClipboardReadFailure, WorkerPresentationKeyInstallResult,
        WorkerPresentationKeyInstallStatus, WorkerPresentationMulticastStartResult,
        WorkerPresentationMulticastStartStatus, WorkerPresentationUnicastStartResult,
        WorkerPresentationUnicastStartStatus, WorkerTeacherInteractionResult,
    };
    use classmesh_windows_runtime::ipc_sensitive::{
        PresentationKeyInstallBinding, SensitivePresentationKeyInstall,
    };
    use classmesh_windows_runtime::worker::{
        WorkerProcess, WorkerRestartDecision, WorkerRestartPolicy, WorkerWatchdog,
    };
    use classmesh_windows_runtime::{SessionEvent, SessionId, SessionSupervisor, SupervisorAction};
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType, SessionChangeParam, SessionChangeReason,
    };
    use windows_service::service_control_handler::{
        self, ServiceControlHandlerResult, ServiceStatusHandle,
    };
    use windows_service::service_dispatcher;

    const SERVICE_NAME: &str = "ClassMeshService";
    const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;
    const STATE_DIRECTORY: &str = "ClassMesh\\state";
    #[cfg(not(feature = "experimental-trusted-policy"))]
    const CONFIG_DIRECTORY: &str = "ClassMesh\\config";
    #[cfg(not(feature = "experimental-trusted-policy"))]
    const MACHINE_IDENTITY_FILE: &str = "machine-identity.json";
    #[cfg(not(feature = "experimental-trusted-policy"))]
    const AUTHORIZATION_FILE: &str = "authorization.json";
    const ENCODER_CAPABILITY_CACHE_FILE: &str = "encoder-capability.json";
    #[cfg(not(feature = "experimental-trusted-policy"))]
    const CONTROL_RUNTIME_CONFIG_FILE: &str = "control-runtime.json";
    const FILE_INBOX_DIRECTORY: &str = "file-inbox";
    const FILE_OUTBOX_DIRECTORY: &str = "file-outbox";
    const INPUT_QUEUE_CAPACITY: usize = 256;
    const SYSTEM_ACTION_DISPATCH_QUEUE_CAPACITY: usize = 1;
    const MAX_SYSTEM_ACTIONS_PER_TICK: usize = 1;
    const TEACHER_INTERACTION_DISPATCH_QUEUE_CAPACITY: usize = 1;
    const CLIPBOARD_READ_DISPATCH_QUEUE_CAPACITY: usize = 1;
    const WORKER_CLIPBOARD_READ_RESULT_QUEUE_CAPACITY: usize = 4;
    const CLIPBOARD_READ_PENDING_TIMEOUT: Duration = Duration::from_millis(2_500);
    const WORKER_TEACHER_INTERACTION_RESULT_QUEUE_CAPACITY: usize = 4;
    const MAX_TEACHER_INTERACTIONS_PER_TICK: usize = 1;
    const FILE_TRANSFER_DISPATCH_QUEUE_CAPACITY: usize = 1;
    const MAX_FILE_TRANSFERS_PER_TICK: usize = 1;
    const FOCUSED_MEDIA_QUEUE_CAPACITY: usize = 4;
    const FOCUSED_MEDIA_FEEDBACK_QUEUE_CAPACITY: usize = 32;
    const PRESENTATION_KEY_INSTALL_QUEUE_CAPACITY: usize = 1;
    const PRESENTATION_KEY_CLEAR_QUEUE_CAPACITY: usize = 1;
    const PRESENTATION_MULTICAST_START_QUEUE_CAPACITY: usize = 1;
    const PRESENTATION_UNICAST_START_QUEUE_CAPACITY: usize = 1;
    const WORKER_PRESENTATION_KEY_RESULT_QUEUE_CAPACITY: usize = 4;
    const WORKER_PRESENTATION_MULTICAST_RESULT_QUEUE_CAPACITY: usize = 4;
    const WORKER_PRESENTATION_UNICAST_RESULT_QUEUE_CAPACITY: usize = 4;
    const MAX_INPUT_EVENTS_PER_TICK: usize = 64;
    const FILE_RECEIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
    const MEDIA_RECONFIGURE_RETRY: Duration = Duration::from_millis(250);
    const MAX_MEDIA_RECONFIGURE_ATTEMPTS: u8 = 4;

    use crate::control_runtime::{
        AdministrativeDispatchChannels, ClipboardReadDispatch, ClipboardReadDispatchChannels,
        ClipboardReadDispatchOutcome, ControlRuntime, ControlRuntimeConfig, ControlRuntimeDispatch,
        ControlRuntimeState, FileTransferDispatch, FileTransferDispatchChannels,
        FileTransferDispatchOutcome, FileTransferDispatchPayload, FileTransferOutboundPayload,
        FileTransferPullOwner, FocusedMediaDispatchChannels, FocusedMediaFeedback,
        FocusedMediaReconfigure, FocusedMediaStart, InputAvailability, InputDispatch,
        InputDispatchChannels, InputOwnership, MediaStartCommit,
        PRESENTATION_WORKER_TERMINAL_TIMEOUT, PresentationDispatchChannels,
        PresentationFeedbackBus, PresentationKeyInstallDispatch,
        PresentationMulticastStartDispatch, PresentationUnicastStartDispatch, SystemActionDispatch,
        SystemActionDispatchChannels, SystemActionDispatchOutcome, TeacherInteractionDispatch,
        TeacherInteractionDispatchChannels, TeacherInteractionDispatchOutcome,
        WorkerCapabilityState, WorkerRouteBinding,
    };
    use crate::file_transfer_storage::{
        WindowsFileTransferInboxSink, WindowsFileTransferOutboxSource,
    };
    use crate::presentation_receiver_bridge::{
        key_from_confirmed_grant, multicast_ack, multicast_start_identity,
        service_receiver_telemetry_poll_tick, unicast_ack, unicast_start_identity,
    };
    use crate::system_action_power::ServicePowerSystemActionExecutor;
    use crate::telemetry_native::ServiceTelemetryReader;

    windows_service::define_windows_service!(ffi_service_main, service_main);

    #[derive(Debug, Clone, Copy)]
    enum RuntimeEvent {
        Stop,
        Session(SessionEvent),
        Sleep,
        Wake,
    }

    #[derive(Debug, Clone, Copy)]
    enum WorkerManagerEvent {
        Running(SessionId),
        RestartScheduled(SessionId),
        GiveUp(SessionId),
        None,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum WorkerControlSendError {
        Unavailable,
        WriteFailed,
    }

    #[derive(Debug)]
    struct PendingClipboardRead {
        binding: ClipboardReadBinding,
        started: Instant,
        reply_tx: tokio::sync::oneshot::Sender<ClipboardReadDispatchOutcome>,
    }

    impl PendingClipboardRead {
        fn matches(&self, reply: &WorkerClipboardReadFailure) -> bool {
            self.binding.control_session_id == reply.control_session_id
                && self.binding.control_sequence == reply.control_sequence
                && self.binding.request_id == reply.request_id
                && self.binding.worker.process_id == reply.process_id
                && self.binding.worker.session_id == reply.session_id
                && self.binding.worker.generation == reply.worker_generation
        }
    }

    #[derive(Debug)]
    struct PendingTeacherInteraction {
        expected_process_id: u32,
        expected_session_id: u32,
        control_session_id: u64,
        request_id: u64,
        expected_kind: TeacherInteractionKind,
        reply_tx: tokio::sync::mpsc::Sender<TeacherInteractionDispatchOutcome>,
        accepted_seen: bool,
    }

    impl PendingTeacherInteraction {
        fn matches(&self, result: &WorkerTeacherInteractionResult) -> bool {
            result.process_id == self.expected_process_id
                && result.session_id == self.expected_session_id
                && result.control_session_id == self.control_session_id
                && result.request_id == self.request_id
                && TeacherInteractionKind::try_from(result.result.kind) == Ok(self.expected_kind)
        }
    }

    /// Preserve an exact Worker-bound request after Accepted. Only an actual
    /// Worker Completed/Rejected/Failed response retires the correlation.
    fn route_worker_teacher_result(
        pending: &mut Option<PendingTeacherInteraction>,
        result: WorkerTeacherInteractionResult,
    ) {
        let Some(current) = pending.as_mut() else {
            eprintln!("ClassMesh Service ignored stale Worker Teacher interaction result");
            return;
        };
        if !current.matches(&result) {
            eprintln!("ClassMesh Service ignored miscorrelated Worker Teacher interaction result");
            return;
        }
        if classmesh_protocol::teacher_interaction::validate_result(&result.result).is_err() {
            eprintln!("ClassMesh Service ignored malformed Worker Teacher interaction result");
            return;
        }
        let state = TeacherInteractionState::try_from(result.result.state);
        let is_accepted = state == Ok(TeacherInteractionState::Accepted);
        if is_accepted && current.accepted_seen {
            // A duplicate progress event is not a new action, nor a final ACK.
            return;
        }
        let is_terminal = matches!(
            state,
            Ok(TeacherInteractionState::Completed
                | TeacherInteractionState::Rejected
                | TeacherInteractionState::Failed)
        );
        if current
            .reply_tx
            .try_send(TeacherInteractionDispatchOutcome::Result(result.result))
            .is_err()
        {
            // An undeliverable result may not be silently reported as success.
            *pending = None;
            return;
        }
        if is_terminal {
            *pending = None;
        } else if is_accepted {
            current.accepted_seen = true;
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct PendingFilePull {
        principal_id: PrincipalId,
        control_session_id: u64,
        request_id: u64,
        transfer_id: [u8; 16],
    }

    impl PendingFilePull {
        fn matches(
            self,
            principal_id: PrincipalId,
            control_session_id: u64,
            request_id: u64,
            transfer_id: &[u8],
        ) -> bool {
            self.principal_id == principal_id
                && self.control_session_id == control_session_id
                && self.request_id == request_id
                && self.transfer_id.as_slice() == transfer_id
        }
    }

    struct PendingFileReceive {
        peer: FileTransferPeer,
        transfer_id: Vec<u8>,
        route_live: Arc<AtomicBool>,
        last_progress: Instant,
        next_offset: u64,
    }

    impl PendingFileReceive {
        fn matches(&self, peer: FileTransferPeer, transfer_id: &[u8]) -> bool {
            self.peer == peer && self.transfer_id == transfer_id
        }

        fn is_obsolete(&self, now: Instant) -> bool {
            !self.route_live.load(Ordering::Acquire)
                || now.duration_since(self.last_progress) >= FILE_RECEIVE_IDLE_TIMEOUT
        }

        fn observe_progress(&mut self, next_offset: u64, now: Instant) {
            if next_offset > self.next_offset {
                self.last_progress = now;
                self.next_offset = next_offset;
            }
        }

        fn cancel(self, receiver: &mut FileTransferReceiver<WindowsFileTransferInboxSink>) {
            let _ = receiver.cancel(
                self.peer,
                &FileTransferCancel {
                    transfer_id: self.transfer_id,
                },
            );
        }
    }

    fn take_matching_file_pull(
        slot: &mut Option<PendingFilePull>,
        principal_id: PrincipalId,
        control_session_id: u64,
        request_id: u64,
        transfer_id: &[u8],
    ) -> Option<PendingFilePull> {
        slot.filter(|pending| {
            pending.matches(principal_id, control_session_id, request_id, transfer_id)
        })?;
        slot.take()
    }

    #[derive(Debug)]
    struct PendingPresentationKeyInstall {
        expected_process_id: u32,
        expected_session_id: u32,
        binding: PresentationKeyInstallBinding,
        expected_worker_generation: u64,
        reply_tx: tokio::sync::oneshot::Sender<Result<PresentationKeyInstallBinding, String>>,
    }

    impl PendingPresentationKeyInstall {
        fn matches(&self, result: &WorkerPresentationKeyInstallResult) -> bool {
            result.process_id == self.expected_process_id
                && result.session_id == self.expected_session_id
                && result.control_session_id == self.binding.control_session_id
                && result.request_id == self.binding.request_id
                && result.presentation_id == self.binding.presentation_id
                && result.stream_id == self.binding.stream_id
                && result.epoch == self.binding.epoch
        }
    }

    fn presentation_start_failure(worker_current: bool, elapsed: Duration) -> Option<&'static str> {
        if !worker_current {
            return Some("control.presentation.worker_exited");
        }
        if elapsed >= PRESENTATION_WORKER_TERMINAL_TIMEOUT {
            return Some("control.presentation.worker_start_unresponsive");
        }
        None
    }

    fn admit_presentation_start(
        slot_busy: bool,
        commit: &MediaStartCommit,
        reply: &tokio::sync::oneshot::Sender<Result<(), String>>,
    ) -> Result<(), &'static str> {
        if slot_busy {
            return Err("control.presentation.worker_busy");
        }
        if reply.is_closed() || !commit.try_commit() {
            return Err("control.presentation.start_cancelled");
        }
        Ok(())
    }

    fn live_presentation_start_worker(
        confirmed: Option<(
            PresentationKeyInstallBinding,
            ReceiverTelemetryCurrentWorker,
        )>,
        requested: PresentationKeyInstallBinding,
        current: Option<ReceiverTelemetryCurrentWorker>,
    ) -> Result<ReceiverTelemetryCurrentWorker, &'static str> {
        let worker = current.ok_or("control.presentation.worker_unavailable")?;
        if confirmed != Some((requested, worker)) {
            return Err("control.presentation.worker_key_not_installed");
        }
        Ok(worker)
    }

    #[derive(Debug)]
    struct CommittedPresentationStart {
        worker: ReceiverTelemetryCurrentWorker,
        committed_at: Instant,
        reply_tx: tokio::sync::oneshot::Sender<Result<(), String>>,
    }

    impl CommittedPresentationStart {
        fn fail_if_unresolved(
            &self,
            live_worker: Option<ReceiverTelemetryCurrentWorker>,
            now: Instant,
            fence: impl FnOnce(ReceiverTelemetryCurrentWorker),
        ) -> Option<&'static str> {
            let reason = presentation_start_failure(
                live_worker == Some(self.worker),
                now.saturating_duration_since(self.committed_at),
            )?;
            fence(self.worker);
            Some(reason)
        }

        fn reply(self, result: Result<(), String>) {
            let _ = self.reply_tx.send(result);
        }
    }

    #[derive(Debug)]
    struct PendingPresentationMulticastStart {
        start: ServicePresentationMulticastStart,
        key_binding: PresentationKeyInstallBinding,
        committed: CommittedPresentationStart,
    }

    impl PendingPresentationMulticastStart {
        fn matches(&self, result: &WorkerPresentationMulticastStartResult) -> bool {
            result.process_id == self.committed.worker.process_id
                && result.session_id == self.committed.worker.session_id
                && result.control_session_id == self.start.control_session_id
                && result.request_id == self.start.request_id
                && result.presentation_id == self.start.presentation_id
                && result.stream_id == self.start.stream_id
        }

        fn matches_key_binding(&self, binding: PresentationKeyInstallBinding) -> bool {
            // Never let an old grant (or epoch) tear down an authorized start
            // for a newer key using the same media presentation/stream.
            self.key_binding == binding
        }
    }

    #[derive(Debug)]
    struct PendingPresentationUnicastStart {
        start: ServicePresentationUnicastStart,
        key_binding: PresentationKeyInstallBinding,
        committed: CommittedPresentationStart,
    }

    impl PendingPresentationUnicastStart {
        fn matches(&self, result: &WorkerPresentationUnicastStartResult) -> bool {
            result.process_id == self.committed.worker.process_id
                && result.session_id == self.committed.worker.session_id
                && result.control_session_id == self.start.control_session_id
                && result.request_id == self.start.request_id
                && result.presentation_id == self.start.presentation_id
                && result.stream_id == self.start.stream_id
        }

        fn matches_key_binding(&self, binding: PresentationKeyInstallBinding) -> bool {
            // Never let an old grant (or epoch) tear down an authorized start
            // for a newer key using the same media presentation/stream.
            self.key_binding == binding
        }
    }

    #[derive(Debug)]
    struct WorkerInteractionResultChannels {
        teacher_interaction_result_tx: mpsc::SyncSender<WorkerTeacherInteractionResult>,
        clipboard_read_result_tx: mpsc::SyncSender<WorkerClipboardReadFailure>,
    }

    #[derive(Debug)]
    struct WorkerManager {
        executable: Option<PathBuf>,
        process: Option<SessionProcess>,
        pipe: Option<NamedPipeServer>,
        capabilities: Arc<WorkerCapabilityState>,
        encoder_capability_cache: Arc<DurableEncoderCapabilityCache>,
        presentation_key_result_tx: mpsc::SyncSender<WorkerPresentationKeyInstallResult>,
        presentation_multicast_result_tx: mpsc::SyncSender<WorkerPresentationMulticastStartResult>,
        presentation_unicast_result_tx: mpsc::SyncSender<WorkerPresentationUnicastStartResult>,
        teacher_interaction_result_tx: mpsc::SyncSender<WorkerTeacherInteractionResult>,
        clipboard_read_result_tx: mpsc::SyncSender<WorkerClipboardReadFailure>,
        presentation_feedback: PresentationFeedbackBus,
        watchdog: WorkerWatchdog,
        pending_restart: Option<(SessionId, Instant)>,
        generation: u64,
        clock: Instant,
    }

    impl WorkerManager {
        fn new(
            capabilities: Arc<WorkerCapabilityState>,
            encoder_capability_cache: Arc<DurableEncoderCapabilityCache>,
            presentation_key_result_tx: mpsc::SyncSender<WorkerPresentationKeyInstallResult>,
            presentation_multicast_result_tx: mpsc::SyncSender<
                WorkerPresentationMulticastStartResult,
            >,
            presentation_unicast_result_tx: mpsc::SyncSender<WorkerPresentationUnicastStartResult>,
            interaction_results: WorkerInteractionResultChannels,
            presentation_feedback: PresentationFeedbackBus,
        ) -> Self {
            let executable = std::env::current_exe().ok().map(|service| {
                service.parent().map_or_else(
                    || PathBuf::from("classmesh-worker.exe"),
                    |dir| dir.join("classmesh-worker.exe"),
                )
            });
            Self {
                executable,
                process: None,
                pipe: None,
                capabilities,
                encoder_capability_cache,
                presentation_key_result_tx,
                presentation_multicast_result_tx,
                presentation_unicast_result_tx,
                teacher_interaction_result_tx: interaction_results.teacher_interaction_result_tx,
                clipboard_read_result_tx: interaction_results.clipboard_read_result_tx,
                presentation_feedback,
                watchdog: WorkerWatchdog::new(WorkerRestartPolicy::default()),
                pending_restart: None,
                generation: 0,
                clock: Instant::now(),
            }
        }

        fn launch(&mut self, session: SessionId) -> WorkerManagerEvent {
            if !worker_launch_slot_available(self.process.is_some(), self.pipe.is_some()) {
                eprintln!(
                    "refusing Worker launch: previous process or IPC pipe remains owned; stop and revoke it first"
                );
                return WorkerManagerEvent::GiveUp(session);
            }
            let now_us = self.now_us();
            let Some(executable) = self.executable.as_deref() else {
                eprintln!("cannot resolve classmesh-worker.exe next to the service binary");
                let decision = self.watchdog.launch_failed(session);
                return self.apply_restart_decision(decision);
            };

            let worker_generation = self.generation.saturating_add(1);
            self.generation = worker_generation;
            let pipe_name = worker_pipe_name(std::process::id(), session.0, worker_generation);
            let user_sid = match session_user_sid(session.0) {
                Ok(sid) => sid,
                Err(error) => {
                    eprintln!(
                        "failed to resolve Worker user SID for session {}: {error}",
                        session.0
                    );
                    let decision = self.watchdog.launch_failed(session);
                    return self.apply_restart_decision(decision);
                }
            };
            let mut pipe = match NamedPipeServer::create_worker_pipe(&pipe_name, &user_sid) {
                Ok(pipe) => pipe,
                Err(error) => {
                    eprintln!(
                        "failed to create Worker IPC pipe for session {}: {error}",
                        session.0
                    );
                    let decision = self.watchdog.launch_failed(session);
                    return self.apply_restart_decision(decision);
                }
            };

            let extra_args = [OsString::from("--pipe"), OsString::from(&pipe_name)];
            match launch_worker_in_session(session.0, executable, &extra_args) {
                Ok(process) => {
                    let process_id = process.process_id();
                    if let Err(error) = pipe.accept_expected(process_id, session.0) {
                        eprintln!(
                            "Worker IPC peer validation failed for pid {process_id}, session {}: {error}",
                            session.0
                        );
                        self.quarantine_failed_launch(process);
                        let decision = self.watchdog.launch_failed(session);
                        return self.apply_restart_decision(decision);
                    }

                    if let Err(error) = process
                        .send_service_identity(&pipe)
                        .map_err(|error| error.to_string())
                        .and_then(|()| authenticate_worker(&pipe, process_id, session))
                    {
                        eprintln!(
                            "Worker IPC handshake failed for pid {process_id}, session {}: {error}",
                            session.0
                        );
                        self.quarantine_failed_launch(process);
                        let decision = self.watchdog.launch_failed(session);
                        return self.apply_restart_decision(decision);
                    }

                    match pipe.try_clone() {
                        Ok(reader) => {
                            let (reader_start_tx, reader_start_rx) = std::sync::mpsc::channel();
                            let capability_reader = spawn_worker_capability_reader(
                                reader,
                                WorkerCapabilityReaderRuntime {
                                    capabilities: Arc::clone(&self.capabilities),
                                    encoder_capability_cache: Arc::clone(
                                        &self.encoder_capability_cache,
                                    ),
                                    presentation_key_result_tx: self
                                        .presentation_key_result_tx
                                        .clone(),
                                    presentation_multicast_result_tx: self
                                        .presentation_multicast_result_tx
                                        .clone(),
                                    presentation_unicast_result_tx: self
                                        .presentation_unicast_result_tx
                                        .clone(),
                                    teacher_interaction_result_tx: self
                                        .teacher_interaction_result_tx
                                        .clone(),
                                    clipboard_read_result_tx: self.clipboard_read_result_tx.clone(),
                                    presentation_feedback: self.presentation_feedback.clone(),
                                },
                                WorkerCapabilityReaderIdentity {
                                    generation: worker_generation,
                                    process_id,
                                    session_id: session.0,
                                },
                                reader_start_rx,
                            );
                            if let Err(error) = capability_reader {
                                eprintln!(
                                    "Worker capability reader thread could not start for pid {process_id}: {error}"
                                );
                                self.quarantine_failed_launch(process);
                                let decision = self.watchdog.launch_failed(session);
                                return self.apply_restart_decision(decision);
                            }
                            self.capabilities
                                .activate(worker_generation, process_id, session.0);
                            // The reader must not observe EOF or a report before its
                            // generation is active; otherwise an early clear can be lost.
                            if reader_start_tx.send(()).is_err() {
                                eprintln!(
                                    "Worker capability reader exited before activation for pid {process_id}; refusing Worker activation"
                                );
                                let _ = self.capabilities.clear_report_if_current(
                                    worker_generation,
                                    process_id,
                                    session.0,
                                );
                                self.quarantine_failed_launch(process);
                                let decision = self.watchdog.launch_failed(session);
                                return self.apply_restart_decision(decision);
                            }
                        }
                        Err(error) => {
                            eprintln!(
                                "Worker capability IPC reader unavailable for pid {process_id}, session {}; refusing unaudited Worker activation: {error}",
                                session.0
                            );
                            self.quarantine_failed_launch(process);
                            let decision = self.watchdog.launch_failed(session);
                            return self.apply_restart_decision(decision);
                        }
                    }

                    eprintln!(
                        "ClassMesh Worker {process_id} launched and IPC-bound in Windows session {}",
                        process.session_id()
                    );
                    self.watchdog.launched(WorkerProcess {
                        session,
                        process_id,
                        launched_at_us: now_us,
                    });
                    self.pipe = Some(pipe);
                    self.process = Some(process);
                    self.pending_restart = None;
                    WorkerManagerEvent::Running(session)
                }
                Err(error) => {
                    eprintln!("failed to launch Worker for session {}: {error}", session.0);
                    let decision = self.watchdog.launch_failed(session);
                    self.apply_restart_decision(decision)
                }
            }
        }

        fn quarantine_failed_launch(&mut self, mut process: SessionProcess) {
            let pid = process.process_id();
            if let Err(error) = process.terminate(1) {
                eprintln!("failed to terminate rejected Worker {pid}: {error}");
            }
            self.capabilities.clear();
            self.pipe = None;
            if worker_failed_launch_must_retain(process.is_running()) {
                eprintln!(
                    "rejected Worker {pid} exit unconfirmed; retaining handle and blocking relaunch"
                );
                self.process = Some(process);
            }
        }

        fn stop(&mut self, session: SessionId) {
            if self
                .pending_restart
                .is_some_and(|(pending, _)| pending == session)
            {
                self.pending_restart = None;
            }
            self.watchdog.stopped_intentionally(session);

            if !self
                .process
                .as_ref()
                .is_some_and(|process| process.session_id() == session.0)
            {
                if stop_requires_orphan_cleanup(
                    self.process.as_ref().map(SessionProcess::session_id),
                ) {
                    self.capabilities.clear();
                    self.pipe = None;
                }
                return;
            }

            // A revoked or unobservable Worker must never receive even a
            // graceful shutdown frame through an untrusted/stale pipe.
            if self.current_authenticated_receiver_worker().is_some()
                && let Some(pipe) = self.pipe.as_ref()
                && let Err(error) = send_control(pipe, IpcControlCommand::Shutdown)
            {
                eprintln!("failed to request graceful Worker shutdown: {error}");
            }

            if let Some(process) = self.process.as_mut() {
                for _ in 0..25 {
                    match process.is_running() {
                        Ok(false) => break,
                        Ok(true) => thread::sleep(Duration::from_millis(10)),
                        Err(error) => {
                            eprintln!("Worker shutdown liveness probe failed: {error}");
                            break;
                        }
                    }
                }
                if process.is_running().unwrap_or(true)
                    && let Err(error) = process.terminate(0)
                {
                    eprintln!(
                        "failed to terminate Worker {} for session {}: {error}",
                        process.process_id(),
                        session.0
                    );
                }
            }

            // Revocation is unconditional, but do not lose the owned process
            // handle if termination failed or the OS cannot confirm exit.
            // Keeping it blocks relaunch rather than orphaning a live Worker.
            let exited = self
                .process
                .as_mut()
                .is_some_and(|process| worker_stop_may_release_handle(process.is_running()));
            self.capabilities.clear();
            self.pipe = None;
            if exited {
                self.process = None;
            } else {
                eprintln!(
                    "Worker exit unconfirmed; retaining process ownership and refusing relaunch"
                );
            }
        }

        fn fence_presentation_worker(&mut self, expected: ReceiverTelemetryCurrentWorker) {
            let Some(process) = self.process.as_mut().filter(|process| {
                self.generation == expected.worker_generation
                    && process.process_id() == expected.process_id
                    && process.session_id() == expected.session_id
            }) else {
                return;
            };
            self.capabilities.clear();
            if let Some(mut pipe) = self.pipe.take()
                && let Err(error) = pipe.disconnect()
            {
                eprintln!("ClassMesh Service could not disconnect retired Worker IPC: {error}");
            }
            if let Err(error) = process.terminate(1) {
                eprintln!(
                    "ClassMesh Service could not terminate retired Presentation Worker: {error}"
                );
            }
        }

        fn stop_any(&mut self) {
            self.pending_restart = None;
            let session = self
                .process
                .as_ref()
                .map(|process| SessionId(process.session_id()));
            if let Some(session) = session {
                self.stop(session);
            } else if orphaned_ipc_requires_cleanup(self.process.is_some()) {
                // An absent process must not leave an authenticated reader
                // generation or a live pipe behind during Service shutdown.
                // Do not send Shutdown: there is no owned Worker to receive it.
                self.capabilities.clear();
                self.pipe = None;
            }
        }

        fn send_control(
            &self,
            session: SessionId,
            command: IpcControlCommand,
        ) -> Result<(), WorkerControlSendError> {
            // A session match alone does not authorize a command: the process
            // may have exited or its capability-reader generation may have
            // been revoked while the pipe handle remains open.
            if !self
                .current_authenticated_receiver_worker()
                .is_some_and(|peer| peer.session_id == session.0)
            {
                eprintln!(
                    "refusing Worker IPC command for session {}; live authenticated peer binding is unavailable",
                    session.0
                );
                return Err(WorkerControlSendError::Unavailable);
            }

            let Some(pipe) = self.pipe.as_ref() else {
                eprintln!("Worker IPC pipe is unavailable for session {}", session.0);
                return Err(WorkerControlSendError::Unavailable);
            };
            if let Err(error) = send_control(pipe, command) {
                eprintln!("failed to send Worker IPC command: {error}");
                return Err(WorkerControlSendError::WriteFailed);
            }
            Ok(())
        }

        fn send_input(&self, event: &InputEvent) -> Result<(), String> {
            // Input shares the same authenticated process/session/generation
            // admission as control messages. Process liveness alone is not
            // sufficient after a capability revocation or reader teardown.
            if self.current_authenticated_receiver_worker().is_none() {
                return Err(
                    "refusing Worker input: authenticated IPC peer binding is unavailable"
                        .to_owned(),
                );
            }
            let pipe = self
                .pipe
                .as_ref()
                .ok_or_else(|| "Worker IPC pipe is unavailable for input dispatch".to_owned())?;
            send_input(pipe, event)
        }

        /// The Worker is still the OS-observed peer that passed the pipe
        /// handshake and belongs to the current Service-managed generation.
        /// Never derive this identity from a Worker telemetry report.
        fn current_authenticated_receiver_worker(&self) -> Option<ReceiverTelemetryCurrentWorker> {
            let process = self.process.as_ref()?;
            if self.pipe.is_none() || !process.is_running().ok()? {
                return None;
            }
            let process_id = process.process_id();
            let session_id = process.session_id();
            if !self
                .capabilities
                .is_current(self.generation, process_id, session_id)
            {
                return None;
            }
            Some(ReceiverTelemetryCurrentWorker {
                process_id,
                session_id,
                worker_generation: self.generation,
            })
        }

        fn owns_worker_binding(&self, binding: WorkerRouteBinding) -> bool {
            self.current_authenticated_receiver_worker()
                .is_some_and(|worker| {
                    binding.matches(
                        worker.worker_generation,
                        worker.process_id,
                        worker.session_id,
                    )
                })
        }

        /// Optional authenticated v11 grant, sent once after correlated
        /// protected start; playback reports use the separate native pipe.
        fn offer_receiver_telemetry(
            &self,
            binding: classmesh_control::receiver_telemetry::ReceiverTelemetryBinding,
            reader: &mut ServiceTelemetryReader,
        ) -> Result<(), String> {
            // Inactive by default until the dedicated native cross-process
            // transport has been explicitly qualified on the target machine.
            // This Service-only switch never weakens Worker/Teacher trust.
            if std::env::var("CLASSMESH_ENABLE_PHASE10_TELEMETRY").as_deref() != Ok("1") {
                return Ok(());
            }
            let Some(peer) = self.current_authenticated_receiver_worker() else {
                return Err("telemetry Worker not authenticated".to_owned());
            };
            if !self.capabilities.receiver_telemetry_grant_supported(
                peer.worker_generation,
                peer.process_id,
                peer.session_id,
            ) {
                return Ok(()); // old Worker has not opted into v11 type 34
            }
            if binding.process_id != peer.process_id
                || binding.session_id != peer.session_id
                || binding.worker_generation != peer.worker_generation
            {
                return Err("telemetry grant Worker mismatch".to_owned());
            }
            let process = self
                .process
                .as_ref()
                .ok_or_else(|| "telemetry Worker unavailable".to_owned())?;
            let sid = session_user_sid(peer.session_id)
                .map_err(|error| format!("telemetry session SID: {error}"))?;
            let identity = reader.arm(binding, process, &sid).map_err(str::to_owned)?;
            let grant = ServiceReceiverTelemetryGrant {
                service_process_id: identity.service_process_id,
                worker_process_id: binding.process_id,
                worker_session_id: binding.session_id,
                worker_generation: binding.worker_generation,
                receiver_generation: binding.receiver_generation,
                control_session_id: binding.control_session_id,
                start_request_id: binding.request_id,
                presentation_id: binding.presentation_id,
                stream_id: binding.stream_id,
                epoch: binding.epoch,
            };
            let result = (|| {
                let frame = IpcFrame::service_receiver_telemetry_grant(grant)
                    .map_err(|error| format!("telemetry grant: {error:?}"))?;
                let bytes = frame
                    .encode()
                    .map_err(|error| format!("telemetry encoding: {error:?}"))?;
                self.pipe
                    .as_ref()
                    .ok_or_else(|| "telemetry control IPC unavailable".to_owned())?
                    .write_all(&bytes)
                    .map_err(|error| format!("telemetry grant IPC: {error}"))
            })();
            if result.is_err() {
                reader.retire();
            }
            result
        }

        fn send_presentation_key_install(
            &self,
            install: SensitivePresentationKeyInstall,
        ) -> Result<(u32, u32, PresentationKeyInstallBinding), String> {
            let binding = install.binding();
            let process = self
                .process
                .as_ref()
                .ok_or_else(|| "no interactive Worker is running".to_owned())?;
            if !process
                .is_running()
                .map_err(|error| format!("Worker key-install liveness probe failed: {error}"))?
            {
                return Err("interactive Worker exited before key install".to_owned());
            }
            let pipe = self
                .pipe
                .as_ref()
                .ok_or_else(|| "Worker IPC pipe is unavailable for key install".to_owned())?;
            let encoded = install
                .encode()
                .map_err(|error| format!("failed to encode Worker key install: {error:?}"))?;
            pipe.write_all(&encoded)
                .map_err(|error| format!("Worker key-install IPC write failed: {error}"))?;
            Ok((process.process_id(), process.session_id(), binding))
        }

        fn clear_presentation_key(
            &self,
            binding: PresentationKeyInstallBinding,
        ) -> Result<(), String> {
            let process = self
                .process
                .as_ref()
                .ok_or_else(|| "no interactive Worker is running".to_owned())?;
            if !process
                .is_running()
                .map_err(|error| format!("Worker key-clear liveness probe failed: {error}"))?
            {
                return Err("interactive Worker exited before key clear".to_owned());
            }
            let pipe = self
                .pipe
                .as_ref()
                .ok_or_else(|| "Worker IPC pipe is unavailable for key clear".to_owned())?;
            let clear = classmesh_windows_runtime::ipc::ServicePresentationKeyClear {
                control_session_id: binding.control_session_id,
                request_id: binding.request_id,
                presentation_id: binding.presentation_id,
                stream_id: binding.stream_id,
                epoch: binding.epoch,
            };
            let frame = IpcFrame::service_presentation_key_clear(clear)
                .map_err(|error| format!("failed to build Worker key clear: {error:?}"))?;
            pipe.write_all(
                &frame
                    .encode()
                    .map_err(|error| format!("failed to encode Worker key clear: {error:?}"))?,
            )
            .map_err(|error| format!("Worker key-clear IPC write failed: {error}"))
        }

        fn send_presentation_multicast_start(
            &mut self,
            start: ServicePresentationMulticastStart,
            worker: ReceiverTelemetryCurrentWorker,
        ) -> Result<(), String> {
            if self.current_authenticated_receiver_worker() != Some(worker) {
                return Err("authenticated Worker IPC changed before Presentation start".to_owned());
            }
            let pipe = self.pipe.as_ref().expect("authenticated Worker has a pipe");
            if let Err(error) = send_presentation_multicast_start(pipe, start) {
                // The peer may have received part of the frame before the write failed.
                self.fence_presentation_worker(worker);
                return Err(error);
            }
            Ok(())
        }

        fn send_presentation_unicast_start(
            &mut self,
            start: ServicePresentationUnicastStart,
            worker: ReceiverTelemetryCurrentWorker,
        ) -> Result<(), String> {
            if self.current_authenticated_receiver_worker() != Some(worker) {
                return Err("authenticated Worker IPC changed before Presentation start".to_owned());
            }
            let pipe = self.pipe.as_ref().expect("authenticated Worker has a pipe");
            if let Err(error) = send_presentation_unicast_start(pipe, start) {
                // The peer may have received part of the frame before the write failed.
                self.fence_presentation_worker(worker);
                return Err(error);
            }
            Ok(())
        }

        fn send_clipboard_read(
            &self,
            request: ServiceClipboardReadRequest,
        ) -> Result<ClipboardWorkerBinding, WorkerControlSendError> {
            if request.worker_generation != self.generation || self.generation == 0 {
                return Err(WorkerControlSendError::Unavailable);
            }
            let process = self
                .process
                .as_ref()
                .ok_or(WorkerControlSendError::Unavailable)?;
            if !process.is_running().unwrap_or(false) {
                return Err(WorkerControlSendError::Unavailable);
            }
            let pipe = self
                .pipe
                .as_ref()
                .ok_or(WorkerControlSendError::Unavailable)?;
            send_read_metadata(request, self.generation, |frame| pipe.write_all(frame))
                .map_err(|_| WorkerControlSendError::WriteFailed)?;
            Ok(ClipboardWorkerBinding {
                process_id: process.process_id(),
                session_id: process.session_id(),
                generation: self.generation,
            })
        }

        fn send_teacher_interaction(
            &self,
            request: ServiceTeacherInteractionRequest,
        ) -> Result<(u32, u32), WorkerControlSendError> {
            let process = self
                .process
                .as_ref()
                .ok_or(WorkerControlSendError::Unavailable)?;
            if !process.is_running().unwrap_or(false) {
                return Err(WorkerControlSendError::Unavailable);
            }
            let pipe = self
                .pipe
                .as_ref()
                .ok_or(WorkerControlSendError::Unavailable)?;
            let frame = IpcFrame::service_teacher_interaction_request(&request)
                .map_err(|_| WorkerControlSendError::WriteFailed)?;
            let encoded = frame
                .encode()
                .map_err(|_| WorkerControlSendError::WriteFailed)?;
            pipe.write_all(&encoded)
                .map_err(|_| WorkerControlSendError::WriteFailed)?;
            Ok((process.process_id(), process.session_id()))
        }

        fn clear_focused_profile(&self) -> Result<(), String> {
            let process = self
                .process
                .as_ref()
                .ok_or_else(|| "no interactive Worker is running".to_owned())?;
            if !process
                .is_running()
                .map_err(|error| format!("Worker media-reset liveness probe failed: {error}"))?
            {
                return Err("interactive Worker exited before media reset".to_owned());
            }
            let pipe = self
                .pipe
                .as_ref()
                .ok_or_else(|| "Worker IPC pipe is unavailable for media reset".to_owned())?;
            send_control(pipe, IpcControlCommand::ClearFocusedProfile)
        }

        fn send_udp_stream_start(&self, start: ServiceUdpStreamStart) -> Result<u32, String> {
            let process = self
                .process
                .as_ref()
                .ok_or_else(|| "no interactive Worker is running".to_owned())?;
            if !process
                .is_running()
                .map_err(|error| format!("Worker UDP media liveness probe failed: {error}"))?
            {
                return Err("interactive Worker exited before UDP media start".to_owned());
            }
            let pipe = self
                .pipe
                .as_ref()
                .ok_or_else(|| "Worker IPC pipe is unavailable for UDP media start".to_owned())?;
            send_udp_stream_start(pipe, start)?;
            Ok(process.process_id())
        }

        fn send_media_feedback(&self, feedback: &FeedbackMessage) -> Result<(), String> {
            let process = self
                .process
                .as_ref()
                .ok_or_else(|| "no interactive Worker is running".to_owned())?;
            if !process
                .is_running()
                .map_err(|error| format!("Worker media-feedback liveness probe failed: {error}"))?
            {
                return Err("interactive Worker exited before media feedback".to_owned());
            }
            let pipe = self
                .pipe
                .as_ref()
                .ok_or_else(|| "Worker IPC pipe is unavailable for media feedback".to_owned())?;
            send_media_feedback(pipe, feedback)
        }

        fn send_stream_reconfigure(&self, reconfigure: &StreamReconfigure) -> Result<u32, String> {
            let process = self
                .process
                .as_ref()
                .ok_or_else(|| "no interactive Worker is running".to_owned())?;
            if !process
                .is_running()
                .map_err(|error| format!("Worker media liveness probe failed: {error}"))?
            {
                return Err("interactive Worker exited before media reconfigure".to_owned());
            }
            let pipe = self
                .pipe
                .as_ref()
                .ok_or_else(|| "Worker IPC pipe is unavailable for media reconfigure".to_owned())?;
            send_stream_reconfigure(pipe, reconfigure)?;
            Ok(process.process_id())
        }

        fn release_input(&self) -> Result<(), String> {
            let process = self
                .process
                .as_ref()
                .ok_or_else(|| "no interactive Worker is running".to_owned())?;
            if !process
                .is_running()
                .map_err(|error| format!("Worker input-release liveness probe failed: {error}"))?
            {
                return Err("interactive Worker exited before input release".to_owned());
            }
            let pipe = self
                .pipe
                .as_ref()
                .ok_or_else(|| "Worker IPC pipe is unavailable for input release".to_owned())?;
            send_control(pipe, IpcControlCommand::ReleaseInput)
        }

        fn poll(&mut self) -> WorkerManagerEvent {
            let mut unconfirmed_worker = None;
            let exited = self.process.as_mut().and_then(|process| {
                let probe = process.is_running();
                let probe_failed = probe.is_err();
                let post_termination_probe = if let Err(error) = &probe {
                    eprintln!(
                        "Worker liveness probe failed: {error}; revoking IPC and attempting termination"
                    );
                    if let Err(terminate_error) = process.terminate(1) {
                        eprintln!(
                            "Worker termination after failed liveness probe: {terminate_error}"
                        );
                    }
                    // A failed termination or liveness query may leave the
                    // process alive. Re-probe before releasing its only handle.
                    Some(process.is_running())
                } else {
                    None
                };
                let exit_confirmed = worker_poll_exit_confirmed(probe, post_termination_probe);
                if probe_failed && !exit_confirmed {
                    unconfirmed_worker = Some(SessionId(process.session_id()));
                }
                exit_confirmed.then_some((SessionId(process.session_id()), process.process_id()))
            });

            if let Some(session) = unconfirmed_worker {
                // Never schedule a replacement for a Worker we still own but
                // cannot prove has exited. Unconditionally revoke authority,
                // preserve the process handle, and fail pending Teacher ACKs.
                self.capabilities.clear();
                self.pipe = None;
                self.pending_restart = None;
                eprintln!(
                    "Worker exit unconfirmed in session {}; retaining handle and blocking relaunch",
                    session.0
                );
                return WorkerManagerEvent::GiveUp(session);
            }

            if let Some((session, process_id)) = exited {
                eprintln!(
                    "ClassMesh Worker {process_id} exited from session {}",
                    session.0
                );
                self.capabilities.clear();
                self.pipe = None;
                self.process = None;
                let decision =
                    self.watchdog
                        .exited_unexpectedly(self.now_us(), session, process_id);
                return self.apply_restart_decision(decision);
            }

            if let Some((session, due)) = self.pending_restart
                && Instant::now() >= due
            {
                self.pending_restart = None;
                return self.launch(session);
            }

            WorkerManagerEvent::None
        }

        fn apply_restart_decision(
            &mut self,
            decision: WorkerRestartDecision,
        ) -> WorkerManagerEvent {
            match decision {
                WorkerRestartDecision::RelaunchAfter { session, delay_us } => {
                    let delay = Duration::from_micros(delay_us);
                    let due = Instant::now()
                        .checked_add(delay)
                        .unwrap_or_else(Instant::now);
                    self.pending_restart = Some((session, due));
                    eprintln!(
                        "Worker restart scheduled for session {} in {} ms",
                        session.0,
                        delay.as_millis()
                    );
                    WorkerManagerEvent::RestartScheduled(session)
                }
                WorkerRestartDecision::GiveUp { session } => {
                    self.pending_restart = None;
                    eprintln!(
                        "Worker restart limit reached for session {}; media remains unavailable while service/control stays alive",
                        session.0
                    );
                    WorkerManagerEvent::GiveUp(session)
                }
                WorkerRestartDecision::Ignore => WorkerManagerEvent::None,
            }
        }

        fn now_us(&self) -> u64 {
            u64::try_from(self.clock.elapsed().as_micros()).unwrap_or(u64::MAX)
        }
    }

    #[derive(Clone)]
    struct WorkerCapabilityReaderRuntime {
        capabilities: Arc<WorkerCapabilityState>,
        encoder_capability_cache: Arc<DurableEncoderCapabilityCache>,
        presentation_key_result_tx: mpsc::SyncSender<WorkerPresentationKeyInstallResult>,
        presentation_multicast_result_tx: mpsc::SyncSender<WorkerPresentationMulticastStartResult>,
        presentation_unicast_result_tx: mpsc::SyncSender<WorkerPresentationUnicastStartResult>,
        teacher_interaction_result_tx: mpsc::SyncSender<WorkerTeacherInteractionResult>,
        clipboard_read_result_tx: mpsc::SyncSender<WorkerClipboardReadFailure>,
        presentation_feedback: PresentationFeedbackBus,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct WorkerCapabilityReaderIdentity {
        generation: u64,
        process_id: u32,
        session_id: u32,
    }

    fn spawn_worker_capability_reader(
        pipe: NamedPipeServer,
        runtime: WorkerCapabilityReaderRuntime,
        identity: WorkerCapabilityReaderIdentity,
        start_rx: std::sync::mpsc::Receiver<()>,
    ) -> std::io::Result<thread::JoinHandle<()>> {
        let WorkerCapabilityReaderRuntime {
            capabilities,
            encoder_capability_cache,
            presentation_key_result_tx,
            presentation_multicast_result_tx,
            presentation_unicast_result_tx,
            teacher_interaction_result_tx,
            clipboard_read_result_tx,
            presentation_feedback,
        } = runtime;
        let WorkerCapabilityReaderIdentity {
            generation,
            process_id: expected_process_id,
            session_id: expected_session_id,
        } = identity;
        thread::Builder::new().name("classmesh-worker-capability-reader".into()).spawn(move || {
            if start_rx.recv().is_err() {
                return;
            }
            let mut decoder = IpcFrameDecoder::default();
            let mut buffer = [0_u8; 4096];

            loop {
                let read = match pipe.read(&mut buffer) {
                    Ok(0) => {
                        let _ = capabilities.clear_report_if_current(
                            generation,
                            expected_process_id,
                            expected_session_id,
                        );
                        return;
                    }
                    Err(error) => {
                        let _ = capabilities.clear_report_if_current(
                            generation,
                            expected_process_id,
                            expected_session_id,
                        );
                        eprintln!(
                            "Worker capability IPC read failed for pid {expected_process_id}: {error}"
                        );
                        return;
                    }
                    Ok(read) => read,
                };
                let frames = match decoder.push_bytes(&buffer[..read]) {
                    Ok(frames) => frames,
                    Err(error) => {
                        let _ = capabilities.clear_report_if_current(
                            generation,
                            expected_process_id,
                            expected_session_id,
                        );
                        eprintln!(
                            "Worker capability IPC frame rejected for pid {expected_process_id}: {error:?}"
                        );
                        return;
                    }
                };

                for frame in frames {
                    match frame.message() {
                        Ok(IpcMessage::WorkerCapabilities(report))
                            if report.process_id == expected_process_id
                                && report.session_id == expected_session_id =>
                        {
                            if capabilities.apply_report(
                                generation,
                                report.process_id,
                                report.session_id,
                                report.dxgi_capture(),
                                report.h264_hardware_encode(),
                                report.receiver_telemetry_grant_v11(),
                            ) {
                                eprintln!(
                                    "ClassMesh Worker capabilities updated: pid={}, session={}, dxgi={}, h264_hw={}",
                                    report.process_id,
                                    report.session_id,
                                    report.dxgi_capture(),
                                    report.h264_hardware_encode()
                                );
                            } else {
                                eprintln!(
                                    "Stale Worker capability report ignored for pid {} session {}",
                                    report.process_id, report.session_id
                                );
                                return;
                            }
                        }
                        Ok(IpcMessage::WorkerCapabilities(report)) => {
                            let _ = capabilities.clear_report_if_current(
                                generation,
                                expected_process_id,
                                expected_session_id,
                            );
                            eprintln!(
                                "Worker capability identity mismatch: expected pid {} session {}, received pid {} session {}",
                                expected_process_id,
                                expected_session_id,
                                report.process_id,
                                report.session_id
                            );
                            return;
                        }
                        Ok(IpcMessage::WorkerEncoderCacheQuery(query))
                            if query.process_id == expected_process_id
                                && query.session_id == expected_session_id =>
                        {
                            if !capabilities.is_current(
                                generation,
                                query.process_id,
                                query.session_id,
                            ) {
                                eprintln!(
                                    "Stale Worker encoder cache query ignored for pid {} session {}",
                                    query.process_id, query.session_id
                                );
                                return;
                            }
                            let key = EncoderCapabilityCacheKey {
                                adapter_identity: query.adapter_identity,
                                driver_version: query.driver_version,
                                encoder_clsid: query.encoder_clsid,
                                width: query.width,
                                height: query.height,
                                target_fps: query.target_fps,
                                bitrate_bps: query.bitrate_bps,
                            };
                            let (hit, qualified) = match encoder_capability_cache.load_exact(&key) {
                                Ok(Some(verified))
                                    if verified.class != EncoderClass::Unsupported =>
                                {
                                    (true, true)
                                }
                                Ok(Some(_)) | Ok(None) => (false, false),
                                Err(error) => {
                                    eprintln!(
                                        "Encoder capability cache query failed closed and will re-probe: {error}"
                                    );
                                    (false, false)
                                }
                            };
                            if !capabilities.apply_h264_qualification(
                                generation,
                                expected_process_id,
                                expected_session_id,
                                qualified,
                            ) {
                                eprintln!(
                                    "Encoder cache query became stale before runtime publication for pid {expected_process_id}"
                                );
                                return;
                            }
                            let response = classmesh_windows_runtime::ipc::IpcFrame::service_encoder_cache_result(
                                classmesh_windows_runtime::ipc::ServiceEncoderCacheResult {
                                    process_id: expected_process_id,
                                    session_id: expected_session_id,
                                    hit,
                                    qualified,
                                },
                            );
                            let response = match response {
                                Ok(response) => response,
                                Err(error) => {
                                    eprintln!(
                                        "Encoder cache result IPC construction failed: {error:?}"
                                    );
                                    return;
                                }
                            };
                            let encoded = match response.encode() {
                                Ok(encoded) => encoded,
                                Err(error) => {
                                    eprintln!(
                                        "Encoder cache result IPC encoding failed: {error:?}"
                                    );
                                    return;
                                }
                            };
                            if let Err(error) = pipe.write_all(&encoded) {
                                let _ = capabilities.clear_report_if_current(
                                    generation,
                                    expected_process_id,
                                    expected_session_id,
                                );
                                eprintln!(
                                    "Encoder cache result IPC write failed for pid {expected_process_id}: {error}"
                                );
                                return;
                            }
                            eprintln!(
                                "ClassMesh Service encoder cache query resolved for pid {expected_process_id}: hit={hit} qualified={qualified}"
                            );
                        }
                        Ok(IpcMessage::WorkerEncoderCacheQuery(query)) => {
                            let _ = capabilities.clear_report_if_current(
                                generation,
                                expected_process_id,
                                expected_session_id,
                            );
                            eprintln!(
                                "Worker encoder cache query identity mismatch: expected pid {} session {}, received pid {} session {}",
                                expected_process_id,
                                expected_session_id,
                                query.process_id,
                                query.session_id
                            );
                            return;
                        }
                        Ok(IpcMessage::WorkerEncoderEvidence(evidence))
                            if evidence.process_id == expected_process_id
                                && evidence.session_id == expected_session_id =>
                        {
                            if !capabilities.is_current(
                                generation,
                                evidence.process_id,
                                evidence.session_id,
                            ) {
                                eprintln!(
                                    "Stale Worker encoder evidence ignored for pid {} session {}",
                                    evidence.process_id, evidence.session_id
                                );
                                return;
                            }
                            match encoder_evidence_parts(evidence) {
                                Ok((key, result)) => {
                                    if let Err(error) = encoder_capability_cache.save(&key, &result)
                                    {
                                        eprintln!(
                                            "Worker encoder evidence rejected by durable cache validation: {error}"
                                        );
                                    } else {
                                        match encoder_capability_cache.load_exact(&key) {
                                            Ok(Some(verified)) => {
                                                let qualified =
                                                    verified.class != EncoderClass::Unsupported;
                                                if capabilities.apply_h264_qualification(
                                                    generation,
                                                    expected_process_id,
                                                    expected_session_id,
                                                    qualified,
                                                ) {
                                                    eprintln!(
                                                        "ClassMesh Service persisted and verified measured H264 encoder evidence for pid {expected_process_id} session {expected_session_id}: qualified={qualified}"
                                                    );
                                                } else {
                                                    eprintln!(
                                                        "Measured H264 evidence became stale before runtime publication for pid {expected_process_id}"
                                                    );
                                                    return;
                                                }
                                            }
                                            Ok(None) => {
                                                eprintln!(
                                                    "Persisted H264 evidence did not reload with its exact cache key; runtime capability remains disabled"
                                                );
                                            }
                                            Err(error) => {
                                                eprintln!(
                                                    "Persisted H264 evidence failed exact reload; runtime capability remains disabled: {error}"
                                                );
                                            }
                                        }
                                    }
                                }
                                Err(error) => {
                                    eprintln!("Worker encoder evidence rejected: {error}");
                                }
                            }
                        }
                        Ok(IpcMessage::WorkerEncoderEvidence(evidence)) => {
                            eprintln!(
                                "Worker encoder evidence identity mismatch: expected pid {} session {}, received pid {} session {}",
                                expected_process_id,
                                expected_session_id,
                                evidence.process_id,
                                evidence.session_id
                            );
                            return;
                        }
                        Ok(IpcMessage::WorkerTeacherInteractionResult(result))
                            if result.process_id == expected_process_id
                                && result.session_id == expected_session_id =>
                        {
                            if !capabilities.is_current(
                                generation,
                                result.process_id,
                                result.session_id,
                            ) {
                                eprintln!("Stale Worker Teacher interaction result ignored");
                                return;
                            }
                            if teacher_interaction_result_tx.send(result).is_err() {
                                return;
                            }
                        }
                        Ok(IpcMessage::WorkerTeacherInteractionResult(result)) => {
                            eprintln!(
                                "Worker Teacher interaction identity mismatch: expected pid {} session {}, received pid {} session {}",
                                expected_process_id,
                                expected_session_id,
                                result.process_id,
                                result.session_id
                            );
                            return;
                        }
                        Ok(IpcMessage::WorkerPresentationKeyInstallResult(result))
                            if result.process_id == expected_process_id
                                && result.session_id == expected_session_id =>
                        {
                            if !capabilities.is_current(
                                generation,
                                result.process_id,
                                result.session_id,
                            ) {
                                eprintln!(
                                    "Stale Worker presentation-key result ignored for pid {} session {}",
                                    result.process_id, result.session_id
                                );
                                return;
                            }
                            if presentation_key_result_tx.send(result).is_err() {
                                return;
                            }
                        }
                        Ok(IpcMessage::WorkerPresentationKeyInstallResult(result)) => {
                            let _ = capabilities.clear_report_if_current(
                                generation,
                                expected_process_id,
                                expected_session_id,
                            );
                            eprintln!(
                                "Worker presentation-key result identity mismatch: expected pid {} session {}, received pid {} session {}",
                                expected_process_id,
                                expected_session_id,
                                result.process_id,
                                result.session_id
                            );
                            return;
                        }
                        Ok(IpcMessage::WorkerPresentationMulticastStartResult(result))
                            if result.process_id == expected_process_id
                                && result.session_id == expected_session_id =>
                        {
                            if !capabilities.is_current(
                                generation,
                                result.process_id,
                                result.session_id,
                            ) {
                                eprintln!(
                                    "Stale Worker presentation-multicast result ignored for pid {} session {}",
                                    result.process_id, result.session_id
                                );
                                return;
                            }
                            if presentation_multicast_result_tx.send(result).is_err() {
                                return;
                            }
                        }
                        Ok(IpcMessage::WorkerPresentationMulticastStartResult(result)) => {
                            let _ = capabilities.clear_report_if_current(
                                generation,
                                expected_process_id,
                                expected_session_id,
                            );
                            eprintln!(
                                "Worker presentation-multicast result identity mismatch: expected pid {} session {}, received pid {} session {}",
                                expected_process_id,
                                expected_session_id,
                                result.process_id,
                                result.session_id
                            );
                            return;
                        }
                        Ok(IpcMessage::WorkerPresentationUnicastStartResult(result))
                            if result.process_id == expected_process_id
                                && result.session_id == expected_session_id =>
                        {
                            if !capabilities.is_current(
                                generation,
                                result.process_id,
                                result.session_id,
                            ) {
                                eprintln!(
                                    "Stale Worker presentation-unicast result ignored for pid {} session {}",
                                    result.process_id, result.session_id
                                );
                                return;
                            }
                            if presentation_unicast_result_tx.send(result).is_err() {
                                return;
                            }
                        }
                        Ok(IpcMessage::WorkerPresentationUnicastStartResult(result)) => {
                            let _ = capabilities.clear_report_if_current(
                                generation,
                                expected_process_id,
                                expected_session_id,
                            );
                            eprintln!(
                                "Worker presentation-unicast result identity mismatch: expected pid {} session {}, received pid {} session {}",
                                expected_process_id,
                                expected_session_id,
                                result.process_id,
                                result.session_id
                            );
                            return;
                        }
                        Ok(IpcMessage::WorkerPresentationFeedback(report))
                            if report.process_id == expected_process_id
                                && report.session_id == expected_session_id =>
                        {
                            if !capabilities.is_current(
                                generation,
                                report.process_id,
                                report.session_id,
                            ) {
                                eprintln!(
                                    "Stale Worker presentation feedback ignored for pid {} session {}",
                                    report.process_id, report.session_id
                                );
                                return;
                            }
                            let _ = presentation_feedback.publish(report);
                        }
                        Ok(IpcMessage::WorkerPresentationFeedback(report)) => {
                            let _ = capabilities.clear_report_if_current(
                                generation,
                                expected_process_id,
                                expected_session_id,
                            );
                            eprintln!(
                                "Worker presentation feedback identity mismatch: expected pid {} session {}, received pid {} session {}",
                                expected_process_id,
                                expected_session_id,
                                report.process_id,
                                report.session_id
                            );
                            return;
                        }
                        Ok(IpcMessage::WorkerClipboardReadFailure(reply))
                            if reply.matches_active_worker(
                                expected_process_id,
                                expected_session_id,
                                generation,
                            ) =>
                        {
                            if !capabilities.is_current(
                                generation,
                                reply.process_id,
                                reply.session_id,
                            ) {
                                return;
                            }
                            // Metadata-only failure, over the authenticated Worker pipe.
                            // The coordinator still must match the pending command exactly.
                            if clipboard_read_result_tx.try_send(reply).is_err() {
                                eprintln!(
                                    "ClassMesh dropped Worker clipboard result due to bounded queue"
                                );
                            }
                        }
                        Ok(IpcMessage::WorkerClipboardReadFailure(_)) => {
                            // Wrong process/session/generation: invalidate the
                            // active Worker capability report and fail closed.
                            let _ = capabilities.clear_report_if_current(
                                generation,
                                expected_process_id,
                                expected_session_id,
                            );
                            eprintln!("ClassMesh Worker clipboard read failure identity mismatch");
                            return;
                        }
                        Ok(unexpected) => {
                            let _ = capabilities.clear_report_if_current(
                                generation,
                                expected_process_id,
                                expected_session_id,
                            );
                            eprintln!(
                                "Unexpected Worker→Service IPC message after handshake: {unexpected:?}"
                            );
                            return;
                        }
                        Err(error) => {
                            let _ = capabilities.clear_report_if_current(
                                generation,
                                expected_process_id,
                                expected_session_id,
                            );
                            eprintln!(
                                "Invalid Worker→Service IPC message after handshake: {error:?}"
                            );
                            return;
                        }
                    }
                }
            }
        })
    }

    fn authenticate_worker(
        pipe: &NamedPipeServer,
        expected_process_id: u32,
        expected_session: SessionId,
    ) -> Result<(), String> {
        let hello = read_one_frame(pipe)?;
        match hello
            .message()
            .map_err(|error| format!("invalid Worker hello: {error:?}"))?
        {
            IpcMessage::WorkerHello {
                process_id,
                session_id,
            } if process_id == expected_process_id && session_id == expected_session.0 => {}
            message => {
                return Err(format!(
                    "unexpected Worker hello identity/message: {message:?}"
                ));
            }
        }

        let ready = IpcFrame::service_ready()
            .encode()
            .map_err(|error| format!("failed to encode ServiceReady: {error:?}"))?;
        pipe.write_all(&ready)
            .map_err(|error| format!("failed to send ServiceReady: {error}"))
    }

    fn read_one_frame(pipe: &NamedPipeServer) -> Result<IpcFrame, String> {
        let mut decoder = IpcFrameDecoder::default();
        let mut buffer = [0_u8; 4096];
        loop {
            let read = pipe
                .read(&mut buffer)
                .map_err(|error| format!("Worker IPC read failed: {error}"))?;
            if read == 0 {
                return Err("Worker IPC pipe closed during handshake".to_owned());
            }
            let mut frames = decoder
                .push_bytes(&buffer[..read])
                .map_err(|error| format!("Worker IPC frame error: {error:?}"))?;
            if !frames.is_empty() {
                return Ok(frames.remove(0));
            }
        }
    }

    fn send_control(pipe: &NamedPipeServer, command: IpcControlCommand) -> Result<(), String> {
        let bytes = IpcFrame::control(command)
            .encode()
            .map_err(|error| format!("failed to encode Worker control frame: {error:?}"))?;
        pipe.write_all(&bytes)
            .map_err(|error| format!("Worker IPC write failed: {error}"))
    }

    fn send_input(pipe: &NamedPipeServer, event: &InputEvent) -> Result<(), String> {
        let bytes = IpcFrame::input_event(event)
            .encode()
            .map_err(|error| format!("failed to encode Worker input frame: {error:?}"))?;
        pipe.write_all(&bytes)
            .map_err(|error| format!("Worker input IPC write failed: {error}"))
    }

    fn send_udp_stream_start(
        pipe: &NamedPipeServer,
        start: ServiceUdpStreamStart,
    ) -> Result<(), String> {
        let bytes = IpcFrame::service_udp_stream_start(start)
            .map_err(|error| format!("failed to build Worker UDP media frame: {error:?}"))?
            .encode()
            .map_err(|error| format!("failed to encode Worker UDP media frame: {error:?}"))?;
        pipe.write_all(&bytes)
            .map_err(|error| format!("Worker UDP media IPC write failed: {error}"))
    }

    fn send_presentation_multicast_start(
        pipe: &NamedPipeServer,
        start: ServicePresentationMulticastStart,
    ) -> Result<(), String> {
        let bytes = IpcFrame::service_presentation_multicast_start(start)
            .map_err(|error| {
                format!("failed to build Worker presentation multicast frame: {error:?}")
            })?
            .encode()
            .map_err(|error| {
                format!("failed to encode Worker presentation multicast frame: {error:?}")
            })?;
        pipe.write_all(&bytes)
            .map_err(|error| format!("Worker presentation multicast IPC write failed: {error}"))
    }

    fn send_presentation_unicast_start(
        pipe: &NamedPipeServer,
        start: ServicePresentationUnicastStart,
    ) -> Result<(), String> {
        let bytes = IpcFrame::service_presentation_unicast_start(start)
            .map_err(|error| {
                format!("failed to build Worker presentation unicast frame: {error:?}")
            })?
            .encode()
            .map_err(|error| {
                format!("failed to encode Worker presentation unicast frame: {error:?}")
            })?;
        pipe.write_all(&bytes)
            .map_err(|error| format!("Worker presentation unicast IPC write failed: {error}"))
    }

    fn send_media_feedback(
        pipe: &NamedPipeServer,
        feedback: &FeedbackMessage,
    ) -> Result<(), String> {
        let bytes = IpcFrame::service_media_feedback(feedback)
            .map_err(|error| format!("failed to build Worker media feedback frame: {error:?}"))?
            .encode()
            .map_err(|error| format!("failed to encode Worker media feedback frame: {error:?}"))?;
        pipe.write_all(&bytes)
            .map_err(|error| format!("Worker media feedback IPC write failed: {error}"))
    }

    fn send_stream_reconfigure(
        pipe: &NamedPipeServer,
        reconfigure: &StreamReconfigure,
    ) -> Result<(), String> {
        let bytes = IpcFrame::stream_reconfigure(reconfigure)
            .encode()
            .map_err(|error| format!("failed to encode Worker media frame: {error:?}"))?;
        pipe.write_all(&bytes)
            .map_err(|error| format!("Worker media IPC write failed: {error}"))
    }

    fn program_data_state_dir() -> Result<PathBuf, String> {
        let program_data = std::env::var_os("ProgramData")
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                "ProgramData is unavailable; refusing to start control runtime".to_owned()
            })?;
        Ok(PathBuf::from(program_data).join(STATE_DIRECTORY))
    }

    fn encoder_evidence_parts(
        evidence: classmesh_windows_runtime::ipc::WorkerEncoderEvidence,
    ) -> Result<(EncoderCapabilityCacheKey, EncoderBenchmarkResult), String> {
        let class = match evidence.encoder_class {
            0 => EncoderClass::Unsupported,
            1 => EncoderClass::Compatibility,
            2 => EncoderClass::Presentation1080p30,
            3 => EncoderClass::Presentation1080p60,
            value => return Err(format!("unsupported encoder class {value}")),
        };
        let output_frames = usize::try_from(evidence.output_frames)
            .map_err(|_| "encoder output frame count is not representable".to_owned())?;
        let dropped_or_missing = usize::try_from(evidence.dropped_or_missing)
            .map_err(|_| "encoder missing frame count is not representable".to_owned())?;
        Ok((
            EncoderCapabilityCacheKey {
                adapter_identity: evidence.adapter_identity,
                driver_version: evidence.driver_version,
                encoder_clsid: evidence.encoder_clsid,
                width: evidence.width,
                height: evidence.height,
                target_fps: evidence.target_fps,
                bitrate_bps: evidence.bitrate_bps,
            },
            EncoderBenchmarkResult {
                probe: EncoderProbeResult {
                    backend: evidence.backend,
                    codec: Codec::H264,
                    advertised_hardware: evidence.advertised_hardware,
                    gpu_native_input: evidence.gpu_native_input,
                    low_latency_accepted: evidence.low_latency_accepted,
                    sustained_fps: evidence.sustained_fps,
                    p50_encode_ms: evidence.p50_encode_ms,
                    p95_encode_ms: evidence.p95_encode_ms,
                    reset_ok: evidence.reset_ok,
                    dynamic_bitrate_ok: evidence.dynamic_bitrate_ok,
                    keyframe_request_ok: evidence.keyframe_request_ok,
                },
                class,
                output_frames,
                dropped_or_missing,
            },
        ))
    }

    fn encoder_capability_cache() -> Result<DurableEncoderCapabilityCache, String> {
        Ok(DurableEncoderCapabilityCache::new(
            program_data_state_dir()?.join(ENCODER_CAPABILITY_CACHE_FILE),
        ))
    }

    fn file_receive_status(transfer_id: &[u8], error: &ReceiveError) -> FileTransferStatus {
        let state = match error {
            ReceiveError::HashMismatch | ReceiveError::SinkFailure => FileTransferState::Failed,
            _ => FileTransferState::Rejected,
        };
        FileTransferStatus {
            transfer_id: transfer_id.to_vec(),
            state: state as i32,
            next_offset: 0,
            diagnostic: classmesh_control::diagnostics::file_transfer_receive_diagnostic_code(
                error,
            )
            .to_owned(),
        }
    }

    fn unix_time_ms() -> Result<u64, String> {
        let duration = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "system clock is before the Unix epoch".to_owned())?;
        u64::try_from(duration.as_millis())
            .map_err(|_| "system clock cannot be represented in milliseconds".to_owned())
    }

    #[cfg(feature = "experimental-trusted-policy")]
    type PolicySessionLease = classmesh_win32::trusted_policy::TrustedPolicySession;
    #[cfg(not(feature = "experimental-trusted-policy"))]
    type PolicySessionLease = ();

    fn load_control_state() -> Result<(ControlRuntimeState, PolicySessionLease), String> {
        // Acquire the fixed Windows-rooted namespace before extracting policy.
        // Errors do not enter the legacy path or repair/create missing state.
        #[cfg(feature = "experimental-trusted-policy")]
        let mut policy_lease = PolicySessionLease::open_installed()
            .map_err(|error| format!("trusted policy startup rejected: {error}"))?;
        #[cfg(not(feature = "experimental-trusted-policy"))]
        let policy_lease = ();
        #[cfg(not(feature = "experimental-trusted-policy"))]
        let state_dir = program_data_state_dir()?;
        #[cfg(not(feature = "experimental-trusted-policy"))]
        let identity_path = state_dir.join(MACHINE_IDENTITY_FILE);
        #[cfg(not(feature = "experimental-trusted-policy"))]
        let authorization_path = state_dir.join(AUTHORIZATION_FILE);

        #[cfg(feature = "experimental-trusted-policy")]
        let identity = policy_lease
            .read_machine_identity(|reader| DurableMachineIdentity::parse_from_reader(reader))
            .map_err(|error| format!("trusted machine identity acquisition rejected: {error}"))?
            .map_err(|error| format!("machine identity state rejected: {error}"))?;
        #[cfg(not(feature = "experimental-trusted-policy"))]
        let identity = DurableMachineIdentity::new(&identity_path)
            .load()
            .map_err(|error| format!("machine identity state rejected: {error}"))?
            .ok_or_else(|| {
                format!(
                    "machine identity state is missing at {}",
                    identity_path.display()
                )
            })?;
        #[cfg(feature = "experimental-trusted-policy")]
        let authorization = policy_lease
            .take_authorization()
            .map_err(|error| format!("trusted authorization extraction failed: {error}"))?;
        #[cfg(not(feature = "experimental-trusted-policy"))]
        let authorization = DurableAuthorizationState::new(&authorization_path)
            .load()
            .map_err(|error| format!("authorization state rejected: {error}"))?
            .ok_or_else(|| {
                format!(
                    "authorization state is missing at {}",
                    authorization_path.display()
                )
            })?;

        let now_unix_ms = unix_time_ms()?;
        if identity.not_after_unix_ms <= now_unix_ms {
            return Err(
                "machine certificate is expired; refusing control runtime startup".to_owned(),
            );
        }

        let leaf = identity
            .certificate_chain_der
            .first()
            .ok_or_else(|| "machine certificate chain is empty".to_owned())?;
        let fingerprint = CredentialFingerprint(Sha256::digest(leaf).into());
        let expected_principal = PrincipalId(identity.principal_id);
        let authorized_principal = authorization
            .principal_for_credential(fingerprint, now_unix_ms)
            .ok_or_else(|| {
                "machine leaf certificate is not an active authorized credential".to_owned()
            })?;
        if authorized_principal != expected_principal {
            return Err("machine identity principal does not match authorization state".to_owned());
        }

        let key = CngMachineKey::open(identity.cng_key_name.clone())
            .map_err(|error| format!("protected CNG machine key is unavailable: {error}"))?;
        if key
            .export_policy()
            .map_err(|error| format!("failed to verify CNG export policy: {error}"))?
            != 0
        {
            return Err(
                "CNG machine key is exportable; refusing control runtime startup".to_owned(),
            );
        }

        Ok((
            ControlRuntimeState {
                identity,
                authorization,
                key,
            },
            policy_lease,
        ))
    }

    fn load_control_config(
        _policy_lease: &PolicySessionLease,
    ) -> Result<ControlRuntimeConfig, String> {
        #[cfg(feature = "experimental-trusted-policy")]
        return _policy_lease
            .read_control_config(parse_trusted_control_config)
            .map_err(|error| format!("trusted control config acquisition rejected: {error}"))?;

        #[cfg(not(feature = "experimental-trusted-policy"))]
        {
            let program_data = std::env::var_os("ProgramData")
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    "ProgramData is unavailable; refusing to start control runtime".to_owned()
                })?;
            let path = PathBuf::from(program_data)
                .join(CONFIG_DIRECTORY)
                .join(CONTROL_RUNTIME_CONFIG_FILE);
            ControlRuntimeConfig::load(&path)
                .map_err(|error| format!("control runtime config rejected: {error}"))
        }
    }

    /// Parse the same bounded v1 shape used during protected provisioning.
    /// The reader comes from the retained OS-rooted HANDLE chain.
    #[cfg(feature = "experimental-trusted-policy")]
    fn parse_trusted_control_config(
        reader: &mut dyn std::io::Read,
    ) -> Result<ControlRuntimeConfig, String> {
        // Keep the legacy loader compiled for the differential contract test
        // without opening any path in the trusted startup path.
        let _legacy_contract = ControlRuntimeConfig::load
            as fn(&std::path::Path) -> Result<ControlRuntimeConfig, String>;
        let parsed = classmesh_win32::trusted_policy::parse_control_config(reader)
            .map_err(|error| format!("control runtime config rejected: {error}"))?;
        Ok(ControlRuntimeConfig {
            bind_address: parsed.bind_address,
            multicast_interface: parsed.multicast_interface,
        })
    }

    #[cfg(all(test, feature = "experimental-trusted-policy"))]
    #[test]
    fn trusted_config_parser_matches_existing_version_one_contract() {
        use std::io::Cursor;
        let path = std::env::temp_dir().join(format!(
            "classmesh-trusted-config-{}.json",
            std::process::id()
        ));
        for bytes in [
            br#"{"version":1,"bind_address":"127.0.0.1:52000","multicast_interface":null}"#
                .as_slice(),
            br#"{"version":1,"bind_address":"0.0.0.0:5151","multicast_interface":"192.0.2.9"}"#,
            br#"{"version":2,"bind_address":"127.0.0.1:52000","multicast_interface":null}"#,
            br#"{"version":1,"bind_address":"127.0.0.1:0","multicast_interface":null}"#,
            br#"{"version":1,"bind_address":"127.0.0.1:52000","multicast_interface":"bad"}"#,
        ] {
            std::fs::write(&path, bytes).unwrap();
            let existing = ControlRuntimeConfig::load(&path);
            let trusted = parse_trusted_control_config(&mut Cursor::new(bytes));
            assert_eq!(existing.is_ok(), trusted.is_ok());
            if let (Ok(existing), Ok(trusted)) = (existing, trusted) {
                assert_eq!(existing.bind_address, trusted.bind_address);
                assert_eq!(existing.multicast_interface, trusted.multicast_interface);
            }
        }
        std::fs::remove_file(path).unwrap();
        assert!(parse_trusted_control_config(&mut Cursor::new(vec![b' '; 64 * 1024 + 1])).is_err());
    }

    pub fn run() -> windows_service::Result<()> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
    }

    fn service_main(_arguments: Vec<OsString>) {
        if let Err(error) = run_service() {
            // Event Log integration comes later. Avoid panicking inside the SCM callback thread.
            eprintln!("ClassMesh service failed: {error}");
        }
    }

    fn run_service() -> windows_service::Result<()> {
        let (event_tx, event_rx) = mpsc::channel::<RuntimeEvent>();
        let handler_tx = event_tx.clone();

        let event_handler = move |control_event| -> ServiceControlHandlerResult {
            match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    let _ = handler_tx.send(RuntimeEvent::Stop);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::SessionChange(change) => {
                    if let Some(event) = map_session_change(change) {
                        let _ = handler_tx.send(RuntimeEvent::Session(event));
                    }
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::PowerEvent(windows_service::service::PowerEventParam::Suspend) => {
                    let _ = handler_tx.send(RuntimeEvent::Sleep);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::PowerEvent(
                    windows_service::service::PowerEventParam::ResumeAutomatic
                    | windows_service::service::PowerEventParam::ResumeSuspend
                    | windows_service::service::PowerEventParam::ResumeCritical,
                ) => {
                    let _ = handler_tx.send(RuntimeEvent::Wake);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };

        let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)?;
        // Declared before ControlRuntime: its Drop stops/joins the runtime
        // before this exclusive install lease is released, including errors.
        let (control_state, _policy_lease) = match load_control_state() {
            Ok(state) => state,
            Err(error) => {
                eprintln!("ClassMesh control identity state failed closed: {error}");
                set_stopped_with_exit(&status_handle, 1)?;
                return Ok(());
            }
        };
        let control_config = match load_control_config(&_policy_lease) {
            Ok(config) => config,
            Err(error) => {
                eprintln!("ClassMesh control runtime configuration failed: {error}");
                set_stopped_with_exit(&status_handle, 2)?;
                return Ok(());
            }
        };
        let (input_tx, input_rx) = mpsc::sync_channel::<InputDispatch>(INPUT_QUEUE_CAPACITY);
        let input_owner = Arc::new(InputOwnership::default());
        let input_availability = Arc::new(AtomicU8::new(InputAvailability::Unavailable as u8));
        let input_channels = InputDispatchChannels {
            event_tx: input_tx,
            owner: Arc::clone(&input_owner),
            availability: Arc::clone(&input_availability),
        };
        let (system_action_tx, system_action_rx) =
            mpsc::sync_channel::<SystemActionDispatch>(SYSTEM_ACTION_DISPATCH_QUEUE_CAPACITY);
        let system_action_channels = SystemActionDispatchChannels {
            tx: system_action_tx,
        };
        let (teacher_interaction_tx, teacher_interaction_rx) =
            mpsc::sync_channel::<TeacherInteractionDispatch>(
                TEACHER_INTERACTION_DISPATCH_QUEUE_CAPACITY,
            );
        let teacher_interaction_channels = TeacherInteractionDispatchChannels {
            tx: teacher_interaction_tx,
        };
        let (clipboard_read_tx, clipboard_read_rx) =
            mpsc::sync_channel::<ClipboardReadDispatch>(CLIPBOARD_READ_DISPATCH_QUEUE_CAPACITY);
        let clipboard_read_channels = ClipboardReadDispatchChannels {
            tx: clipboard_read_tx,
        };
        let (file_transfer_tx, file_transfer_rx) =
            mpsc::sync_channel::<FileTransferDispatch>(FILE_TRANSFER_DISPATCH_QUEUE_CAPACITY);
        let file_pull_owner = FileTransferPullOwner::default();
        let file_transfer_channels = FileTransferDispatchChannels {
            tx: file_transfer_tx,
            pull_owner: file_pull_owner.clone(),
        };
        let administrative_channels = AdministrativeDispatchChannels {
            system_actions: system_action_channels,
            teacher_interactions: teacher_interaction_channels,
            clipboard_reads: clipboard_read_channels,
            file_transfers: file_transfer_channels,
        };
        let (media_start_tx, media_start_rx) =
            mpsc::sync_channel::<FocusedMediaStart>(FOCUSED_MEDIA_QUEUE_CAPACITY);
        let (media_reconfigure_tx, media_reconfigure_rx) =
            mpsc::sync_channel::<FocusedMediaReconfigure>(FOCUSED_MEDIA_QUEUE_CAPACITY);
        let (media_feedback_tx, media_feedback_rx) =
            mpsc::sync_channel::<FocusedMediaFeedback>(FOCUSED_MEDIA_FEEDBACK_QUEUE_CAPACITY);
        let (presentation_key_install_tx, presentation_key_install_rx) =
            mpsc::sync_channel::<PresentationKeyInstallDispatch>(
                PRESENTATION_KEY_INSTALL_QUEUE_CAPACITY,
            );
        let (presentation_key_clear_tx, presentation_key_clear_rx) =
            mpsc::sync_channel::<PresentationKeyInstallBinding>(
                PRESENTATION_KEY_CLEAR_QUEUE_CAPACITY,
            );
        let (presentation_multicast_start_tx, presentation_multicast_start_rx) =
            mpsc::sync_channel::<PresentationMulticastStartDispatch>(
                PRESENTATION_MULTICAST_START_QUEUE_CAPACITY,
            );
        let (presentation_unicast_start_tx, presentation_unicast_start_rx) =
            mpsc::sync_channel::<PresentationUnicastStartDispatch>(
                PRESENTATION_UNICAST_START_QUEUE_CAPACITY,
            );
        let presentation_channels = PresentationDispatchChannels {
            key_install_tx: presentation_key_install_tx,
            key_clear_tx: presentation_key_clear_tx,
            multicast_start_tx: presentation_multicast_start_tx,
            unicast_start_tx: presentation_unicast_start_tx,
        };
        let (worker_presentation_key_result_tx, worker_presentation_key_result_rx) =
            mpsc::sync_channel::<WorkerPresentationKeyInstallResult>(
                WORKER_PRESENTATION_KEY_RESULT_QUEUE_CAPACITY,
            );
        let (worker_presentation_multicast_result_tx, worker_presentation_multicast_result_rx) =
            mpsc::sync_channel::<WorkerPresentationMulticastStartResult>(
                WORKER_PRESENTATION_MULTICAST_RESULT_QUEUE_CAPACITY,
            );
        let (worker_presentation_unicast_result_tx, worker_presentation_unicast_result_rx) =
            mpsc::sync_channel::<WorkerPresentationUnicastStartResult>(
                WORKER_PRESENTATION_UNICAST_RESULT_QUEUE_CAPACITY,
            );
        let (worker_teacher_interaction_result_tx, worker_teacher_interaction_result_rx) =
            mpsc::sync_channel::<WorkerTeacherInteractionResult>(
                WORKER_TEACHER_INTERACTION_RESULT_QUEUE_CAPACITY,
            );
        let (worker_clipboard_read_result_tx, worker_clipboard_read_result_rx) =
            mpsc::sync_channel::<WorkerClipboardReadFailure>(
                WORKER_CLIPBOARD_READ_RESULT_QUEUE_CAPACITY,
            );
        let released_media_session_floor = Arc::new(AtomicU64::new(0));
        let media_owner = Arc::new(AtomicU64::new(0));
        let media_channels = FocusedMediaDispatchChannels {
            start_tx: media_start_tx,
            reconfigure_tx: media_reconfigure_tx,
            feedback_tx: media_feedback_tx,
            released_session_floor: Arc::clone(&released_media_session_floor),
            owner: Arc::clone(&media_owner),
        };
        let encoder_capability_cache = match encoder_capability_cache() {
            Ok(cache) => Arc::new(cache),
            Err(error) => {
                eprintln!("ClassMesh encoder capability cache path failed: {error}");
                set_stopped_with_exit(&status_handle, 3)?;
                return Ok(());
            }
        };
        eprintln!(
            "ClassMesh Service encoder capability cache ready at {}",
            encoder_capability_cache.path().display()
        );

        let state_root = match program_data_state_dir() {
            Ok(path) => path,
            Err(error) => {
                eprintln!("ClassMesh file transfer state path failed: {error}");
                set_stopped_with_exit(&status_handle, 4)?;
                return Ok(());
            }
        };
        let inbox_root = state_root.join(FILE_INBOX_DIRECTORY);
        let outbox_root = state_root.join(FILE_OUTBOX_DIRECTORY);
        if let Err(error) =
            fs::create_dir_all(&inbox_root).and_then(|()| fs::create_dir_all(&outbox_root))
        {
            eprintln!("ClassMesh file transfer storage preparation failed: {error}");
            set_stopped_with_exit(&status_handle, 4)?;
            return Ok(());
        }
        let mut file_receiver =
            FileTransferReceiver::new(WindowsFileTransferInboxSink::new(inbox_root));
        let mut file_source =
            FileTransferSourceSession::new(WindowsFileTransferOutboxSource::new(outbox_root));

        let worker_capabilities = Arc::new(WorkerCapabilityState::default());
        let presentation_feedback = PresentationFeedbackBus::default();
        let control_dispatch = ControlRuntimeDispatch::new(
            input_channels,
            administrative_channels,
            media_channels,
            presentation_channels,
            presentation_feedback.clone(),
            Arc::clone(&worker_capabilities),
            true,
        );
        let mut control_runtime =
            match ControlRuntime::start(control_state, control_config, control_dispatch) {
                Ok(runtime) => runtime,
                Err(error) => {
                    eprintln!("ClassMesh control runtime failed to start: {error}");
                    set_stopped_with_exit(&status_handle, 3)?;
                    return Ok(());
                }
            };
        eprintln!(
            "ClassMesh enrolled control listener ready on {}",
            control_runtime.local_address()
        );
        set_running(&status_handle)?;

        let mut supervisor = SessionSupervisor::default();
        let mut workers = WorkerManager::new(
            Arc::clone(&worker_capabilities),
            Arc::clone(&encoder_capability_cache),
            worker_presentation_key_result_tx,
            worker_presentation_multicast_result_tx,
            worker_presentation_unicast_result_tx,
            WorkerInteractionResultChannels {
                teacher_interaction_result_tx: worker_teacher_interaction_result_tx,
                clipboard_read_result_tx: worker_clipboard_read_result_tx,
            },
            presentation_feedback.clone(),
        );
        let mut power_executor = ServicePowerSystemActionExecutor::new(Win32SystemPowerController);
        let mut desired_focused_start: Option<ServiceUdpStreamStart> = None;
        let mut desired_focused_reconfigure: Option<StreamReconfigure> = None;
        let mut desired_focused_control_session_id: Option<u64> = None;
        let mut desired_focused_worker: Option<WorkerRouteBinding> = None;
        let mut desired_focused_epoch: Option<u64> = None;
        let mut focused_reconfigure_worker_pid: Option<u32> = None;
        let mut focused_profile_clear_pending: Option<WorkerRouteBinding> = None;
        let mut focused_media_session_floor = 0_u64;
        let mut focused_reconfigure_attempts = 0_u8;
        let mut focused_clear_attempts = 0_u8;
        let mut next_media_reconfigure_attempt = Instant::now();
        let mut next_worker_poll = Instant::now();
        let mut pending_teacher_interaction: Option<PendingTeacherInteraction> = None;
        let mut pending_clipboard_read: Option<PendingClipboardRead> = None;
        let mut clipboard_correlation = ClipboardReadCorrelation::default();
        let clipboard_clock = Instant::now();
        let mut pending_file_pull: Option<PendingFilePull> = None;
        let mut pending_file_receive: Option<PendingFileReceive> = None;
        let mut confirmed_presentation_worker_key = None;
        let mut pending_presentation_key_install: Option<PendingPresentationKeyInstall> = None;
        let mut pending_presentation_multicast_start: Option<PendingPresentationMulticastStart> =
            None;
        let mut pending_presentation_unicast_start: Option<PendingPresentationUnicastStart> = None;
        // Passive diagnostics only: exact protected key / verified Worker
        // lifetime is now driven by real Service start/revoke events. No new
        // Worker→Service report transport or adaptive quality promotion.
        let mut receiver_telemetry_runtime = ReceiverTelemetryServiceRuntime::default();
        let mut native_receiver_telemetry = ServiceTelemetryReader::new();
        loop {
            if pending_file_receive
                .as_ref()
                .is_some_and(|pending| pending.is_obsolete(Instant::now()))
                && let Some(pending) = pending_file_receive.take()
            {
                pending.cancel(&mut file_receiver);
            }
            if let Some(pending) = pending_file_pull
                && !file_pull_owner.is_owner(pending.control_session_id)
            {
                let peer = FileTransferPeer {
                    principal: pending.principal_id,
                    control_session_id: pending.control_session_id,
                };
                let _ = file_source.cancel(peer, &pending.transfer_id);
                pending_file_pull = None;
            }

            for _ in 0..MAX_SYSTEM_ACTIONS_PER_TICK {
                let dispatch = match system_action_rx.try_recv() {
                    Ok(dispatch) => dispatch,
                    Err(mpsc::TryRecvError::Empty | mpsc::TryRecvError::Disconnected) => break,
                };

                if dispatch.request_id == 0 {
                    let _ = dispatch
                        .reply_tx
                        .send(SystemActionDispatchOutcome::Cancelled);
                    continue;
                }

                let outcome = match system_action_worker_command(dispatch.action.action()) {
                    Some(command) => {
                        // Do not resolve a queued Lock against a replacement Worker.
                        let session = bound_system_action_session(dispatch.worker, |binding| {
                            supervisor.active_session() == Some(SessionId(binding.session_id))
                                && workers.owns_worker_binding(binding)
                        });
                        match session {
                            Some(session) => dispatch
                                .commit
                                .dispatch(|| {
                                    worker_system_action_outcome(
                                        workers.send_control(session, command),
                                    )
                                })
                                .unwrap_or(SystemActionDispatchOutcome::Cancelled),
                            None => SystemActionDispatchOutcome::WorkerUnavailable,
                        }
                    }
                    None => dispatch
                        .commit
                        .dispatch(|| {
                            power_system_action_outcome(power_executor.execute(dispatch.action))
                        })
                        .unwrap_or(SystemActionDispatchOutcome::Cancelled),
                };
                let _ = dispatch.reply_tx.send(outcome);
            }

            for _ in 0..MAX_FILE_TRANSFERS_PER_TICK {
                let dispatch = match file_transfer_rx.try_recv() {
                    Ok(dispatch) => dispatch,
                    Err(mpsc::TryRecvError::Empty | mpsc::TryRecvError::Disconnected) => break,
                };
                if dispatch.control_session_id == 0
                    || dispatch.request_id == 0
                    || !dispatch.route_live.load(Ordering::Acquire)
                    || !dispatch.commit.try_commit()
                {
                    let _ = dispatch
                        .reply_tx
                        .send(FileTransferDispatchOutcome::Cancelled);
                    continue;
                }
                let peer = FileTransferPeer {
                    principal: dispatch.principal_id(),
                    control_session_id: dispatch.control_session_id,
                };
                let transfer_id = dispatch.payload().transfer_id().to_vec();
                let outcome = match dispatch.payload() {
                    FileTransferDispatchPayload::Offer(offer) => file_receiver
                        .offer(peer, offer)
                        .map(FileTransferDispatchOutcome::Status)
                        .unwrap_or_else(|error| {
                            FileTransferDispatchOutcome::Status(file_receive_status(
                                &transfer_id,
                                &error,
                            ))
                        }),
                    FileTransferDispatchPayload::Chunk(chunk) => file_receiver
                        .chunk(peer, chunk)
                        .map(FileTransferDispatchOutcome::Status)
                        .unwrap_or_else(|error| {
                            FileTransferDispatchOutcome::Status(file_receive_status(
                                &transfer_id,
                                &error,
                            ))
                        }),
                    FileTransferDispatchPayload::Finish(finish) => file_receiver
                        .finish(peer, finish)
                        .map(FileTransferDispatchOutcome::Status)
                        .unwrap_or_else(|error| {
                            FileTransferDispatchOutcome::Status(file_receive_status(
                                &transfer_id,
                                &error,
                            ))
                        }),
                    FileTransferDispatchPayload::Cancel(cancel) => file_receiver
                        .cancel(peer, cancel)
                        .map(FileTransferDispatchOutcome::Status)
                        .unwrap_or_else(|error| {
                            FileTransferDispatchOutcome::Status(file_receive_status(
                                &transfer_id,
                                &error,
                            ))
                        }),
                    FileTransferDispatchPayload::PullRequest(request) => {
                        if pending_file_pull.is_some()
                            || !file_pull_owner.try_acquire(dispatch.control_session_id)
                        {
                            FileTransferDispatchOutcome::SourceUnavailable
                        } else {
                            let source_id = <[u8; 16]>::try_from(request.source_id.as_slice())
                                .ok()
                                .and_then(|value| FileSourceId::new(value).ok());
                            match source_id.and_then(|source_id| {
                                file_source
                                    .offer(peer, &request.transfer_id, source_id)
                                    .ok()
                                    .map(|offer| (source_id, offer))
                            }) {
                                Some((_source_id, offer)) => {
                                    let mut exact_transfer_id = [0_u8; 16];
                                    exact_transfer_id.copy_from_slice(&request.transfer_id);
                                    pending_file_pull = Some(PendingFilePull {
                                        principal_id: dispatch.principal_id(),
                                        control_session_id: dispatch.control_session_id,
                                        request_id: dispatch.request_id,
                                        transfer_id: exact_transfer_id,
                                    });
                                    FileTransferDispatchOutcome::Outbound(
                                        FileTransferOutboundPayload::Offer(offer),
                                    )
                                }
                                None => {
                                    let _ = file_pull_owner.release(dispatch.control_session_id);
                                    FileTransferDispatchOutcome::SourceUnavailable
                                }
                            }
                        }
                    }
                    FileTransferDispatchPayload::Status(status) => {
                        let Some(pending) = pending_file_pull else {
                            let _ = dispatch
                                .reply_tx
                                .send(FileTransferDispatchOutcome::NoResponse);
                            continue;
                        };
                        if !pending.matches(
                            dispatch.principal_id(),
                            dispatch.control_session_id,
                            dispatch.request_id,
                            &status.transfer_id,
                        ) {
                            let _ = dispatch
                                .reply_tx
                                .send(FileTransferDispatchOutcome::NoResponse);
                            continue;
                        }

                        match FileTransferState::try_from(status.state) {
                            Ok(FileTransferState::Accepted | FileTransferState::Progress) => {
                                match file_source.next(
                                    peer,
                                    &status.transfer_id,
                                    status.next_offset,
                                ) {
                                    Ok(FileTransferSourceFrame::Chunk(chunk)) => {
                                        FileTransferDispatchOutcome::Outbound(
                                            FileTransferOutboundPayload::Chunk(chunk),
                                        )
                                    }
                                    Ok(FileTransferSourceFrame::Finish(finish)) => {
                                        FileTransferDispatchOutcome::Outbound(
                                            FileTransferOutboundPayload::Finish(finish),
                                        )
                                    }
                                    Err(_) => {
                                        let outbound = file_source
                                            .cancel(peer, &status.transfer_id)
                                            .ok()
                                            .map(FileTransferOutboundPayload::Cancel);
                                        let _ =
                                            file_pull_owner.release(dispatch.control_session_id);
                                        pending_file_pull = None;
                                        outbound.map_or(
                                            FileTransferDispatchOutcome::NoResponse,
                                            FileTransferDispatchOutcome::Outbound,
                                        )
                                    }
                                }
                            }
                            Ok(FileTransferState::Completed) => {
                                let _ = file_source.complete(peer, &status.transfer_id);
                                let _ = file_pull_owner.release(dispatch.control_session_id);
                                pending_file_pull = None;
                                FileTransferDispatchOutcome::NoResponse
                            }
                            Ok(
                                FileTransferState::Rejected
                                | FileTransferState::Cancelled
                                | FileTransferState::Failed,
                            ) => {
                                let _ = file_source.cancel(peer, &status.transfer_id);
                                let _ = file_pull_owner.release(dispatch.control_session_id);
                                pending_file_pull = None;
                                FileTransferDispatchOutcome::NoResponse
                            }
                            Ok(FileTransferState::Unspecified) | Err(_) => {
                                FileTransferDispatchOutcome::NoResponse
                            }
                        }
                    }
                };
                if let FileTransferDispatchOutcome::Status(status) = &outcome {
                    let matches_pending = pending_file_receive
                        .as_ref()
                        .is_some_and(|pending| pending.matches(peer, &transfer_id));
                    match FileTransferState::try_from(status.state) {
                        Ok(FileTransferState::Accepted) if !matches_pending => {
                            pending_file_receive = Some(PendingFileReceive {
                                peer,
                                transfer_id: transfer_id.clone(),
                                route_live: Arc::clone(&dispatch.route_live),
                                last_progress: Instant::now(),
                                next_offset: status.next_offset,
                            });
                        }
                        Ok(FileTransferState::Progress) => {
                            if let Some(pending) = pending_file_receive
                                .as_mut()
                                .filter(|pending| pending.matches(peer, &transfer_id))
                            {
                                pending.observe_progress(status.next_offset, Instant::now());
                            }
                        }
                        Ok(FileTransferState::Completed | FileTransferState::Cancelled)
                            if matches_pending =>
                        {
                            pending_file_receive = None;
                        }
                        _ => {}
                    }
                }
                if dispatch.reply_tx.send(outcome).is_err() {
                    if let Some(pending) = take_matching_file_pull(
                        &mut pending_file_pull,
                        peer.principal,
                        peer.control_session_id,
                        dispatch.request_id,
                        &transfer_id,
                    ) {
                        let _ = file_source.cancel(peer, &pending.transfer_id);
                        let _ = file_pull_owner.release(pending.control_session_id);
                    }
                    if pending_file_receive
                        .as_ref()
                        .is_some_and(|pending| pending.matches(peer, &transfer_id))
                        && let Some(pending) = pending_file_receive.take()
                    {
                        pending.cancel(&mut file_receiver);
                    }
                }
            }

            if let Some(pending) = pending_clipboard_read.as_ref() {
                let obsolete = pending.reply_tx.is_closed()
                    || pending.started.elapsed() >= CLIPBOARD_READ_PENDING_TIMEOUT
                    || pending.binding.worker.generation != workers.generation
                    || !workers.process.as_ref().is_some_and(|process| {
                        process.process_id() == pending.binding.worker.process_id
                            && process.session_id() == pending.binding.worker.session_id
                            && process.is_running().unwrap_or(false)
                    });
                if obsolete {
                    let pending = pending_clipboard_read.take().expect("pending checked");
                    clipboard_correlation.cancel_session(pending.binding.control_session_id);
                    let _ = pending
                        .reply_tx
                        .send(ClipboardReadDispatchOutcome::WorkerUnavailable);
                }
            }

            while let Ok(reply) = worker_clipboard_read_result_rx.try_recv() {
                let Some(pending) = pending_clipboard_read.as_ref() else {
                    continue;
                };
                let binding = ClipboardReadBinding {
                    control_session_id: reply.control_session_id,
                    control_sequence: reply.control_sequence,
                    request_id: reply.request_id,
                    worker: ClipboardWorkerBinding {
                        process_id: reply.process_id,
                        session_id: reply.session_id,
                        generation: reply.worker_generation,
                    },
                };
                if !pending.matches(&reply)
                    || clipboard_correlation
                        .complete(
                            binding,
                            u64::try_from(clipboard_clock.elapsed().as_millis())
                                .unwrap_or(u64::MAX),
                        )
                        .is_err()
                {
                    // Mismatch leaves the outstanding operation pending.
                    continue;
                }
                let pending = pending_clipboard_read.take().expect("exact read matched");
                let _ = pending
                    .reply_tx
                    .send(ClipboardReadDispatchOutcome::Unavailable);
            }

            while let Ok(dispatch) = clipboard_read_rx.try_recv() {
                if dispatch.control_session_id == 0
                    || dispatch.control_sequence == 0
                    || dispatch.request_id == 0
                {
                    let _ = dispatch
                        .reply_tx
                        .send(ClipboardReadDispatchOutcome::Cancelled);
                    continue;
                }
                if pending_clipboard_read.is_some() {
                    let _ = dispatch
                        .reply_tx
                        .send(ClipboardReadDispatchOutcome::Backpressure);
                    continue;
                }
                if !workers.owns_worker_binding(dispatch.worker) {
                    let _ = dispatch
                        .reply_tx
                        .send(ClipboardReadDispatchOutcome::WorkerUnavailable);
                    continue;
                }
                if !dispatch.commit.try_commit() {
                    let _ = dispatch
                        .reply_tx
                        .send(ClipboardReadDispatchOutcome::Cancelled);
                    continue;
                }
                let worker = ClipboardWorkerBinding {
                    process_id: dispatch.worker.process_id,
                    session_id: dispatch.worker.session_id,
                    generation: dispatch.worker.generation,
                };
                let binding = ClipboardReadBinding {
                    control_session_id: dispatch.control_session_id,
                    control_sequence: dispatch.control_sequence,
                    request_id: dispatch.request_id,
                    worker,
                };
                if clipboard_correlation
                    .register(
                        binding,
                        u64::try_from(clipboard_clock.elapsed().as_millis()).unwrap_or(u64::MAX),
                    )
                    .is_err()
                {
                    let _ = dispatch
                        .reply_tx
                        .send(ClipboardReadDispatchOutcome::Backpressure);
                    continue;
                }
                let request = ServiceClipboardReadRequest {
                    control_session_id: binding.control_session_id,
                    control_sequence: binding.control_sequence,
                    request_id: binding.request_id,
                    worker_generation: binding.worker.generation,
                };
                match workers.send_clipboard_read(request) {
                    Ok(actual) if actual == worker => {
                        pending_clipboard_read = Some(PendingClipboardRead {
                            binding,
                            started: Instant::now(),
                            reply_tx: dispatch.reply_tx,
                        });
                    }
                    _ => {
                        clipboard_correlation.cancel_session(binding.control_session_id);
                        let _ = dispatch
                            .reply_tx
                            .send(ClipboardReadDispatchOutcome::WorkerUnavailable);
                    }
                }
            }

            if pending_teacher_interaction
                .as_ref()
                .is_some_and(|pending| pending.reply_tx.is_closed())
            {
                pending_teacher_interaction = None;
            }

            while let Ok(result) = worker_teacher_interaction_result_rx.try_recv() {
                route_worker_teacher_result(&mut pending_teacher_interaction, result);
            }

            for _ in 0..MAX_TEACHER_INTERACTIONS_PER_TICK {
                let dispatch = match teacher_interaction_rx.try_recv() {
                    Ok(dispatch) => dispatch,
                    Err(mpsc::TryRecvError::Empty | mpsc::TryRecvError::Disconnected) => break,
                };
                let expected_kind = match classmesh_protocol::teacher_interaction::validate_request(
                    &dispatch.request,
                ) {
                    Ok(kind) => kind,
                    Err(_) => {
                        let _ = dispatch
                            .reply_tx
                            .try_send(TeacherInteractionDispatchOutcome::Cancelled);
                        continue;
                    }
                };
                if dispatch.control_session_id == 0 || dispatch.request_id == 0 {
                    let _ = dispatch
                        .reply_tx
                        .try_send(TeacherInteractionDispatchOutcome::Cancelled);
                    continue;
                }
                if InputAvailability::load(input_availability.as_ref()) != InputAvailability::Ready
                    || !workers.owns_worker_binding(dispatch.worker)
                {
                    let _ = dispatch
                        .reply_tx
                        .try_send(TeacherInteractionDispatchOutcome::WorkerUnavailable);
                    continue;
                }
                if pending_teacher_interaction.is_some() {
                    let _ = dispatch
                        .reply_tx
                        .try_send(TeacherInteractionDispatchOutcome::Backpressure);
                    continue;
                }
                if !dispatch.commit.try_commit() {
                    let _ = dispatch
                        .reply_tx
                        .try_send(TeacherInteractionDispatchOutcome::Cancelled);
                    continue;
                }
                let request = ServiceTeacherInteractionRequest {
                    control_session_id: dispatch.control_session_id,
                    request_id: dispatch.request_id,
                    request: dispatch.request,
                };
                match workers.send_teacher_interaction(request) {
                    Ok((process_id, session_id)) => {
                        pending_teacher_interaction = Some(PendingTeacherInteraction {
                            expected_process_id: process_id,
                            expected_session_id: session_id,
                            control_session_id: dispatch.control_session_id,
                            request_id: dispatch.request_id,
                            expected_kind,
                            reply_tx: dispatch.reply_tx,
                            accepted_seen: false,
                        });
                    }
                    Err(WorkerControlSendError::Unavailable) => {
                        let _ = dispatch
                            .reply_tx
                            .try_send(TeacherInteractionDispatchOutcome::WorkerUnavailable);
                    }
                    Err(WorkerControlSendError::WriteFailed) => {
                        let _ = dispatch
                            .reply_tx
                            .try_send(TeacherInteractionDispatchOutcome::WriteFailed);
                    }
                }
            }

            while let Ok(binding) = presentation_key_clear_rx.try_recv() {
                if confirmed_presentation_worker_key
                    .is_some_and(|(confirmed, _)| confirmed == binding)
                {
                    confirmed_presentation_worker_key = None;
                }
                // A revoked protected grant must also retire the corresponding
                // in-process telemetry lifetime; stale clear is exact-match.
                receiver_telemetry_runtime.revoke_matching_key(key_from_confirmed_grant(binding));
                // A clear may race an in-flight install ACK. Retire the exact
                // pending grant before processing Worker results this tick.
                retire_matching_pending(
                    &mut pending_presentation_key_install,
                    |pending| pending.binding == binding,
                    |pending| {
                        let _ = pending
                            .reply_tx
                            .send(Err("control.presentation.key_cleared".to_owned()));
                    },
                );
                let start_worker = pending_presentation_multicast_start
                    .as_ref()
                    .filter(|pending| pending.matches_key_binding(binding))
                    .map(|pending| pending.committed.worker)
                    .or_else(|| {
                        pending_presentation_unicast_start
                            .as_ref()
                            .filter(|pending| pending.matches_key_binding(binding))
                            .map(|pending| pending.committed.worker)
                    });
                if let Err(error) = workers.clear_presentation_key(binding) {
                    eprintln!("ClassMesh Service presentation-key lifecycle clear failed: {error}");
                    if let Some(worker) = start_worker {
                        workers.fence_presentation_worker(worker);
                    }
                }
                retire_matching_pending(
                    &mut pending_presentation_multicast_start,
                    |pending| pending.matches_key_binding(binding),
                    |pending| {
                        pending
                            .committed
                            .reply(Err("control.presentation.key_cleared".to_owned()))
                    },
                );
                retire_matching_pending(
                    &mut pending_presentation_unicast_start,
                    |pending| pending.matches_key_binding(binding),
                    |pending| {
                        pending
                            .committed
                            .reply(Err("control.presentation.key_cleared".to_owned()))
                    },
                );
            }

            if pending_presentation_key_install
                .as_ref()
                .is_some_and(|pending| pending.reply_tx.is_closed())
                && let Some(pending) = pending_presentation_key_install.take()
                && let Some(worker) =
                    workers
                        .current_authenticated_receiver_worker()
                        .filter(|worker| {
                            worker.process_id == pending.expected_process_id
                                && worker.session_id == pending.expected_session_id
                                && worker.worker_generation == pending.expected_worker_generation
                        })
                && let Err(error) = workers.clear_presentation_key(pending.binding)
            {
                eprintln!(
                    "ClassMesh Service could not clear abandoned Worker presentation key: {error}"
                );
                workers.fence_presentation_worker(worker);
            }

            while let Ok(result) = worker_presentation_key_result_rx.try_recv() {
                let Some(pending) = pending_presentation_key_install.as_ref() else {
                    eprintln!(
                        "ClassMesh Service ignored stale Worker presentation-key result without a pending install"
                    );
                    continue;
                };
                if !pending.matches(&result) {
                    eprintln!(
                        "ClassMesh Service ignored miscorrelated Worker presentation-key result"
                    );
                    continue;
                }
                let Some(peer) = workers
                    .current_authenticated_receiver_worker()
                    .filter(|worker| {
                        worker.process_id == pending.expected_process_id
                            && worker.session_id == pending.expected_session_id
                            && worker.worker_generation == pending.expected_worker_generation
                    })
                else {
                    let pending = pending_presentation_key_install
                        .take()
                        .expect("pending install presence checked");
                    let _ = pending
                        .reply_tx
                        .send(Err("control.presentation.worker_exited".to_owned()));
                    continue;
                };

                let pending = pending_presentation_key_install
                    .take()
                    .expect("pending install presence checked");
                match result.status {
                    WorkerPresentationKeyInstallStatus::Installed => {
                        // The existing pending authorized key-grant and Worker
                        // install ACK matched. Only an OS-authenticated current
                        // Worker incarnation can confirm telemetry ownership.
                        confirmed_presentation_worker_key = Some((pending.binding, peer));
                        if let Err(error) = receiver_telemetry_runtime
                            .confirm_key_installed(key_from_confirmed_grant(pending.binding), peer)
                        {
                            eprintln!(
                                "ClassMesh Phase10 receiver key admission stayed disabled: {error:?}"
                            );
                        }
                        if pending.reply_tx.send(Ok(pending.binding)).is_err() {
                            confirmed_presentation_worker_key = None;
                            receiver_telemetry_runtime
                                .revoke_matching_key(key_from_confirmed_grant(pending.binding));
                            if let Err(error) = workers.clear_presentation_key(pending.binding) {
                                eprintln!("ClassMesh Service abandoned key clear failed: {error}");
                                workers.fence_presentation_worker(peer);
                            }
                        }
                    }
                    WorkerPresentationKeyInstallStatus::Rejected => {
                        let _ = pending
                            .reply_tx
                            .send(Err("control.presentation.worker_rejected".to_owned()));
                    }
                }
            }

            while let Ok(dispatch) = presentation_key_install_rx.try_recv() {
                if dispatch.reply_tx.is_closed() {
                    continue;
                }
                if InputAvailability::load(input_availability.as_ref()) != InputAvailability::Ready
                {
                    let _ = dispatch
                        .reply_tx
                        .send(Err("control.presentation.worker_unavailable".to_owned()));
                    continue;
                }
                if pending_presentation_key_install.is_some() {
                    let _ = dispatch
                        .reply_tx
                        .send(Err("control.presentation.worker_busy".to_owned()));
                    continue;
                }
                // Named-pipe writes can fail after partial delivery. Retire
                // stale telemetry authority BEFORE attempting a new key
                // install, not only after a successful write/Worker ACK.
                confirmed_presentation_worker_key = None;
                receiver_telemetry_runtime.key_install_started();
                match workers.send_presentation_key_install(dispatch.install) {
                    Ok((process_id, session_id, binding)) => {
                        pending_presentation_key_install = Some(PendingPresentationKeyInstall {
                            expected_process_id: process_id,
                            expected_session_id: session_id,
                            expected_worker_generation: workers.generation,
                            binding,
                            reply_tx: dispatch.reply_tx,
                        });
                    }
                    Err(error) => {
                        eprintln!("ClassMesh Service presentation-key dispatch failed: {error}");
                        let _ = dispatch
                            .reply_tx
                            .send(Err("control.presentation.worker_unavailable".to_owned()));
                    }
                }
            }

            while let Ok(result) = worker_presentation_multicast_result_rx.try_recv() {
                let Some(pending) = pending_presentation_multicast_start.as_ref() else {
                    eprintln!(
                        "ClassMesh Service ignored stale Worker presentation-multicast result without a pending start"
                    );
                    continue;
                };
                if !pending.matches(&result) {
                    eprintln!(
                        "ClassMesh Service ignored miscorrelated Worker presentation-multicast result"
                    );
                    continue;
                }
                if pending.committed.reply_tx.is_closed() {
                    // Keep the slot until exact key clearing or the watchdog fences it.
                    continue;
                }
                let Some(peer) = workers
                    .current_authenticated_receiver_worker()
                    .filter(|worker| *worker == pending.committed.worker)
                else {
                    // The recovery path fences an IPC-disconnected incarnation
                    // before any replacement start can be admitted.
                    continue;
                };

                let pending = pending_presentation_multicast_start
                    .take()
                    .expect("pending multicast start presence checked");
                match result.status {
                    WorkerPresentationMulticastStartStatus::Started => {
                        if pending.committed.reply_tx.send(Ok(())).is_err() {
                            workers.fence_presentation_worker(peer);
                            receiver_telemetry_runtime.worker_changed();
                            continue;
                        }
                        match receiver_telemetry_runtime.activate_correlated_start(
                            multicast_start_identity(pending.start, peer, pending.key_binding),
                            peer,
                            multicast_ack(result),
                        ) {
                            Ok(binding) => {
                                if let Err(error) = workers.offer_receiver_telemetry(
                                    binding,
                                    &mut native_receiver_telemetry,
                                ) {
                                    eprintln!(
                                        "ClassMesh Phase10 multicast diagnostic pipe unavailable: {error}"
                                    );
                                }
                            }
                            Err(error) => eprintln!(
                                "ClassMesh Phase10 multicast receiver admission stayed disabled: {error:?}"
                            ),
                        }
                    }
                    WorkerPresentationMulticastStartStatus::Rejected => {
                        pending
                            .committed
                            .reply(Err("control.presentation.worker_rejected".to_owned()));
                    }
                }
            }

            while let Ok(result) = worker_presentation_unicast_result_rx.try_recv() {
                let Some(pending) = pending_presentation_unicast_start.as_ref() else {
                    eprintln!(
                        "ClassMesh Service ignored stale Worker presentation-unicast result without a pending start"
                    );
                    continue;
                };
                if !pending.matches(&result) {
                    eprintln!(
                        "ClassMesh Service ignored miscorrelated Worker presentation-unicast result"
                    );
                    continue;
                }
                if pending.committed.reply_tx.is_closed() {
                    // Keep the slot until exact key clearing or the watchdog fences it.
                    continue;
                }
                let Some(peer) = workers
                    .current_authenticated_receiver_worker()
                    .filter(|worker| *worker == pending.committed.worker)
                else {
                    // The recovery path fences an IPC-disconnected incarnation
                    // before any replacement start can be admitted.
                    continue;
                };

                let pending = pending_presentation_unicast_start
                    .take()
                    .expect("pending unicast start presence checked");
                match result.status {
                    WorkerPresentationUnicastStartStatus::Started => {
                        if pending.committed.reply_tx.send(Ok(())).is_err() {
                            workers.fence_presentation_worker(peer);
                            receiver_telemetry_runtime.worker_changed();
                            continue;
                        }
                        match receiver_telemetry_runtime.activate_correlated_start(
                            unicast_start_identity(pending.start, peer, pending.key_binding),
                            peer,
                            unicast_ack(result),
                        ) {
                            Ok(binding) => {
                                if let Err(error) = workers.offer_receiver_telemetry(
                                    binding,
                                    &mut native_receiver_telemetry,
                                ) {
                                    eprintln!(
                                        "ClassMesh Phase10 unicast diagnostic pipe unavailable: {error}"
                                    );
                                }
                            }
                            Err(error) => eprintln!(
                                "ClassMesh Phase10 unicast receiver admission stayed disabled: {error:?}"
                            ),
                        }
                    }
                    WorkerPresentationUnicastStartStatus::Rejected => {
                        pending
                            .committed
                            .reply(Err("control.presentation.worker_rejected".to_owned()));
                    }
                }
            }

            // A vanished caller is never a reason to free a committed slot.
            // A live Worker with no terminal result is fenced before we fail it;
            // the watchdog cannot relaunch until the owned process has exited.
            if let Some(reason) =
                pending_presentation_multicast_start
                    .as_ref()
                    .and_then(|pending| {
                        pending.committed.fail_if_unresolved(
                            workers.current_authenticated_receiver_worker(),
                            Instant::now(),
                            |worker| workers.fence_presentation_worker(worker),
                        )
                    })
            {
                receiver_telemetry_runtime.worker_changed();
                pending_presentation_multicast_start
                    .take()
                    .expect("failure requires a pending start")
                    .committed
                    .reply(Err(reason.to_owned()));
            }

            if let Some(reason) = pending_presentation_unicast_start
                .as_ref()
                .and_then(|pending| {
                    pending.committed.fail_if_unresolved(
                        workers.current_authenticated_receiver_worker(),
                        Instant::now(),
                        |worker| workers.fence_presentation_worker(worker),
                    )
                })
            {
                receiver_telemetry_runtime.worker_changed();
                pending_presentation_unicast_start
                    .take()
                    .expect("failure requires a pending start")
                    .committed
                    .reply(Err(reason.to_owned()));
            }

            while let Ok(dispatch) = presentation_multicast_start_rx.try_recv() {
                if let Err(reason) = admit_presentation_start(
                    pending_presentation_multicast_start.is_some()
                        || pending_presentation_unicast_start.is_some(),
                    &dispatch.commit,
                    &dispatch.reply_tx,
                ) {
                    let _ = dispatch.reply_tx.send(Err(reason.to_owned()));
                    continue;
                }
                let worker = match live_presentation_start_worker(
                    confirmed_presentation_worker_key,
                    dispatch.key_binding,
                    workers.current_authenticated_receiver_worker(),
                ) {
                    Ok(worker) => worker,
                    Err(reason) => {
                        let _ = dispatch.reply_tx.send(Err(reason.to_owned()));
                        continue;
                    }
                };
                match workers.send_presentation_multicast_start(dispatch.start, worker) {
                    Ok(()) => {
                        pending_presentation_multicast_start =
                            Some(PendingPresentationMulticastStart {
                                key_binding: dispatch.key_binding,
                                start: dispatch.start,
                                committed: CommittedPresentationStart {
                                    worker,
                                    committed_at: Instant::now(),
                                    reply_tx: dispatch.reply_tx,
                                },
                            });
                    }
                    Err(error) => {
                        eprintln!(
                            "ClassMesh Service presentation-multicast dispatch failed: {error}"
                        );
                        let _ = dispatch
                            .reply_tx
                            .send(Err("control.presentation.worker_unavailable".to_owned()));
                    }
                }
            }

            while let Ok(dispatch) = presentation_unicast_start_rx.try_recv() {
                if let Err(reason) = admit_presentation_start(
                    pending_presentation_multicast_start.is_some()
                        || pending_presentation_unicast_start.is_some(),
                    &dispatch.commit,
                    &dispatch.reply_tx,
                ) {
                    let _ = dispatch.reply_tx.send(Err(reason.to_owned()));
                    continue;
                }
                let worker = match live_presentation_start_worker(
                    confirmed_presentation_worker_key,
                    dispatch.key_binding,
                    workers.current_authenticated_receiver_worker(),
                ) {
                    Ok(worker) => worker,
                    Err(reason) => {
                        let _ = dispatch.reply_tx.send(Err(reason.to_owned()));
                        continue;
                    }
                };
                match workers.send_presentation_unicast_start(dispatch.start, worker) {
                    Ok(()) => {
                        pending_presentation_unicast_start =
                            Some(PendingPresentationUnicastStart {
                                key_binding: dispatch.key_binding,
                                start: dispatch.start,
                                committed: CommittedPresentationStart {
                                    worker,
                                    committed_at: Instant::now(),
                                    reply_tx: dispatch.reply_tx,
                                },
                            });
                    }
                    Err(error) => {
                        eprintln!(
                            "ClassMesh Service presentation-unicast dispatch failed: {error}"
                        );
                        let _ = dispatch
                            .reply_tx
                            .send(Err("control.presentation.worker_unavailable".to_owned()));
                    }
                }
            }

            input_owner.cleanup(|worker| {
                if workers.owns_worker_binding(worker)
                    && let Err(error) = workers.release_input()
                {
                    InputAvailability::Unavailable.store(input_availability.as_ref());
                    eprintln!("ClassMesh Service input cleanup failed: {error}");
                }
            });

            for _ in 0..MAX_INPUT_EVENTS_PER_TICK {
                match input_rx.try_recv() {
                    Ok(dispatch) => {
                        if !dispatch.has_live_owner()
                            || InputAvailability::load(input_availability.as_ref())
                                != InputAvailability::Ready
                            || !workers.owns_worker_binding(dispatch.worker)
                        {
                            continue;
                        }
                        if let Err(error) = workers.send_input(&dispatch.event) {
                            InputAvailability::Unavailable.store(input_availability.as_ref());
                            eprintln!("ClassMesh Service input dispatch failed: {error}");
                            break;
                        }
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => break,
                }
            }

            let released_floor = released_media_session_floor.load(Ordering::Acquire);
            focused_media_session_floor = focused_media_session_floor.max(released_floor);
            if released_session_invalidates_desired(
                focused_media_session_floor,
                desired_focused_control_session_id,
            ) || desired_focused_worker
                .is_some_and(|worker| !workers.owns_worker_binding(worker))
                || desired_focused_epoch
                    .is_some_and(|epoch| epoch != workers.capabilities.media_epoch())
            {
                desired_focused_start = None;
                desired_focused_reconfigure = None;
                desired_focused_control_session_id = None;
                focused_profile_clear_pending = desired_focused_worker.take();
                desired_focused_epoch = None;
                focused_reconfigure_worker_pid = None;
                focused_clear_attempts = 0;
                focused_reconfigure_attempts = 0;
                next_media_reconfigure_attempt = Instant::now();
            }

            while let Ok(dispatch) = media_start_rx.try_recv() {
                if dispatch.reply_tx.is_closed() {
                    continue;
                }
                if dispatch.control_session_id <= focused_media_session_floor
                    || media_owner.load(Ordering::Acquire) != dispatch.control_session_id
                    || !workers.owns_worker_binding(dispatch.worker)
                    || dispatch.media_epoch != workers.capabilities.media_epoch()
                    || InputAvailability::load(input_availability.as_ref())
                        != InputAvailability::Ready
                {
                    let _ = dispatch
                        .reply_tx
                        .send(Err("control.media.start_stale".to_owned()));
                    continue;
                }
                match dispatch
                    .commit
                    .dispatch(|| workers.send_udp_stream_start(dispatch.start))
                {
                    Some(Ok(process_id)) => {
                        desired_focused_start = Some(dispatch.start);
                        desired_focused_reconfigure = None;
                        desired_focused_control_session_id = Some(dispatch.control_session_id);
                        desired_focused_worker = Some(dispatch.worker);
                        desired_focused_epoch = Some(dispatch.media_epoch);
                        focused_reconfigure_worker_pid = None;
                        focused_profile_clear_pending = None;
                        focused_reconfigure_attempts = 0;
                        focused_clear_attempts = 0;
                        next_media_reconfigure_attempt = Instant::now();
                        let _ = dispatch.reply_tx.send(Ok(()));
                        eprintln!(
                            "ClassMesh Service started focused UDP media on Worker {process_id}"
                        );
                    }
                    None => {
                        let _ = dispatch
                            .reply_tx
                            .send(Err("control.media.start_cancelled".to_owned()));
                    }
                    Some(Err(error)) => {
                        desired_focused_start = None;
                        desired_focused_reconfigure = None;
                        desired_focused_control_session_id = None;
                        desired_focused_worker = None;
                        desired_focused_epoch = None;
                        focused_profile_clear_pending = Some(dispatch.worker);
                        focused_clear_attempts = 0;
                        next_media_reconfigure_attempt = Instant::now();
                        eprintln!("ClassMesh Service UDP media start failed: {error}");
                        let _ = dispatch
                            .reply_tx
                            .send(Err("control.media.worker_unavailable".to_owned()));
                    }
                }
            }

            while let Ok(dispatch) = media_reconfigure_rx.try_recv() {
                if focused_reconfigure_is_stale(
                    dispatch.control_session_id,
                    focused_media_session_floor,
                    desired_focused_control_session_id,
                ) {
                    continue;
                }
                desired_focused_reconfigure = Some(dispatch.reconfigure);
                focused_reconfigure_worker_pid = None;
                focused_reconfigure_attempts = 0;
                focused_clear_attempts = 0;
                next_media_reconfigure_attempt = Instant::now();
            }

            while let Ok(dispatch) = media_feedback_rx.try_recv() {
                if focused_feedback_is_stale(
                    dispatch.control_session_id,
                    dispatch.feedback.stream_id(),
                    focused_media_session_floor,
                    desired_focused_control_session_id,
                    desired_focused_start,
                ) {
                    continue;
                }
                if !desired_focused_worker.is_some_and(|worker| workers.owns_worker_binding(worker))
                {
                    continue;
                }
                if let Err(error) = workers.send_media_feedback(&dispatch.feedback) {
                    eprintln!(
                        "ClassMesh Service dropped media recovery feedback; control remains active: {error}"
                    );
                }
            }

            if let Some(retired_worker) = focused_profile_clear_pending {
                if !workers.owns_worker_binding(retired_worker) {
                    focused_profile_clear_pending = None;
                } else if Instant::now() >= next_media_reconfigure_attempt {
                    match workers.clear_focused_profile() {
                        Ok(()) => {
                            focused_profile_clear_pending = None;
                            focused_clear_attempts = 0;
                            eprintln!("ClassMesh Service cleared focused Worker profile");
                        }
                        Err(error) => {
                            focused_clear_attempts = focused_clear_attempts.saturating_add(1);
                            if focused_clear_attempts >= MAX_MEDIA_RECONFIGURE_ATTEMPTS {
                                focused_profile_clear_pending = None;
                                eprintln!(
                                    "ClassMesh Service focused media reset abandoned after {} attempts: {error}",
                                    focused_clear_attempts
                                );
                            } else {
                                eprintln!(
                                    "ClassMesh Service will retry focused media reset ({}/{}): {error}",
                                    focused_clear_attempts, MAX_MEDIA_RECONFIGURE_ATTEMPTS
                                );
                                next_media_reconfigure_attempt = Instant::now()
                                    .checked_add(MEDIA_RECONFIGURE_RETRY)
                                    .unwrap_or_else(Instant::now);
                            }
                        }
                    }
                }
            }

            if focused_profile_clear_pending.is_none()
                && let Some(reconfigure) = desired_focused_reconfigure.as_ref()
                && let Some(worker) = desired_focused_worker
                && workers.owns_worker_binding(worker)
                && focused_reconfigure_worker_pid != Some(worker.process_id)
                && Instant::now() >= next_media_reconfigure_attempt
            {
                match workers.send_stream_reconfigure(reconfigure) {
                    Ok(process_id) => {
                        eprintln!(
                            "ClassMesh Service applied focused profile to Worker {process_id}"
                        );
                        focused_reconfigure_worker_pid = Some(process_id);
                        focused_reconfigure_attempts = 0;
                    }
                    Err(error) => {
                        focused_reconfigure_attempts =
                            focused_reconfigure_attempts.saturating_add(1);
                        if focused_reconfigure_attempts >= MAX_MEDIA_RECONFIGURE_ATTEMPTS {
                            focused_reconfigure_worker_pid = Some(worker.process_id);
                            eprintln!(
                                "ClassMesh Service focused media reconfigure abandoned after {} attempts: {error}",
                                focused_reconfigure_attempts
                            );
                        } else {
                            eprintln!(
                                "ClassMesh Service will retry focused media reconfigure ({}/{}): {error}",
                                focused_reconfigure_attempts, MAX_MEDIA_RECONFIGURE_ATTEMPTS
                            );
                            focused_reconfigure_worker_pid = None;
                            next_media_reconfigure_attempt = Instant::now()
                                .checked_add(MEDIA_RECONFIGURE_RETRY)
                                .unwrap_or_else(Instant::now);
                        }
                    }
                }
            }

            match event_rx.recv_timeout(Duration::from_millis(5)) {
                Ok(RuntimeEvent::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Ok(RuntimeEvent::Sleep) => {
                    let action = supervisor.suspend_for_sleep();
                    handle_supervisor_action(
                        action,
                        &mut supervisor,
                        &mut workers,
                        input_availability.as_ref(),
                    );
                }
                Ok(RuntimeEvent::Wake) => {
                    let action = supervisor.resume_after_sleep();
                    handle_supervisor_action(
                        action,
                        &mut supervisor,
                        &mut workers,
                        input_availability.as_ref(),
                    );
                }
                Ok(RuntimeEvent::Session(event)) => {
                    let prior_worker = workers.current_authenticated_receiver_worker();
                    let action = supervisor.on_event(event);
                    handle_supervisor_action(
                        action,
                        &mut supervisor,
                        &mut workers,
                        input_availability.as_ref(),
                    );
                    if workers.current_authenticated_receiver_worker() != prior_worker {
                        // Session stop/replacement may run synchronously without
                        // producing a later WorkerManager::poll event.
                        fail_pending_teacher_interaction_on_session_worker_change(
                            &mut pending_teacher_interaction,
                            true,
                        );
                        confirmed_presentation_worker_key = None;
                        receiver_telemetry_runtime.worker_changed();
                        retire_presentation_on_worker_change(
                            &mut pending_presentation_key_install,
                            true,
                            |pending| {
                                let _ = pending
                                    .reply_tx
                                    .send(Err("control.presentation.worker_restarted".to_owned()));
                            },
                        );
                        retire_presentation_on_worker_change(
                            &mut pending_presentation_multicast_start,
                            true,
                            |pending| {
                                pending
                                    .committed
                                    .reply(Err("control.presentation.worker_restarted".to_owned()))
                            },
                        );
                        retire_presentation_on_worker_change(
                            &mut pending_presentation_unicast_start,
                            true,
                            |pending| {
                                pending
                                    .committed
                                    .reply(Err("control.presentation.worker_restarted".to_owned()))
                            },
                        );
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }

            if !control_runtime.is_running() {
                eprintln!("ClassMesh control runtime exited unexpectedly; stopping service");
                break;
            }

            if Instant::now() >= next_worker_poll {
                let event = workers.poll();
                fail_pending_teacher_interaction_on_worker_change(
                    &mut pending_teacher_interaction,
                    event,
                );
                if !matches!(event, WorkerManagerEvent::None) {
                    confirmed_presentation_worker_key = None;
                    receiver_telemetry_runtime.worker_changed();
                    if let Some(pending) = pending_presentation_key_install.take() {
                        let _ = pending
                            .reply_tx
                            .send(Err("control.presentation.worker_restarted".to_owned()));
                    }
                    if let Some(pending) = pending_presentation_multicast_start.take() {
                        pending
                            .committed
                            .reply(Err("control.presentation.worker_restarted".to_owned()));
                    }
                    if let Some(pending) = pending_presentation_unicast_start.take() {
                        pending
                            .committed
                            .reply(Err("control.presentation.worker_restarted".to_owned()));
                    }
                }
                if matches!(event, WorkerManagerEvent::Running(_)) {
                    focused_reconfigure_worker_pid = None;
                    focused_reconfigure_attempts = 0;
                    focused_clear_attempts = 0;
                    next_media_reconfigure_attempt = Instant::now();
                }
                handle_worker_event(
                    event,
                    &mut supervisor,
                    &mut workers,
                    input_availability.as_ref(),
                );
                // Poll every 250ms from the Service's monotonic clock, even
                // when no new Worker telemetry bytes are available. This
                // does not activate a telemetry pipe or authorize a report.
                if let Err(error) = service_receiver_telemetry_poll_tick(
                    &mut receiver_telemetry_runtime,
                    workers.current_authenticated_receiver_worker(),
                    Instant::now(),
                ) {
                    eprintln!("ClassMesh receiver telemetry partial frame retired: {error:?}");
                }
                next_worker_poll = Instant::now()
                    .checked_add(Duration::from_millis(250))
                    .unwrap_or_else(Instant::now);
            }
            // Only the serialized privileged Service loop may admit
            // complete reports; the reader thread contributes best-effort
            // fixed-size bytes, not authorization or telemetry conclusions.
            native_receiver_telemetry.drain(
                &mut receiver_telemetry_runtime,
                workers.current_authenticated_receiver_worker(),
            );
            // A complete, OS-authenticated Worker sample now has a bounded
            // one-slot handoff to the independently authorized Teacher control
            // channel. No raw Worker bytes or network-RTT guesses are sent.
            if let Some(peer) = workers.current_authenticated_receiver_worker()
                && let Ok(Some(sample)) = receiver_telemetry_runtime
                    .take_diagnostic_after_verified_peer(peer, Instant::now())
                && native_receiver_telemetry.is_armed_for(sample.binding)
                && receiver_telemetry_runtime.diagnostic_still_current_after_verified_peer(
                    peer,
                    sample,
                    Instant::now(),
                )
            {
                let _ = presentation_feedback.publish_playback(sample);
            }
        }

        InputAvailability::Unavailable.store(input_availability.as_ref());
        workers.stop_any();
        control_runtime.stop();
        set_stopped(&status_handle)
    }

    fn released_session_invalidates_desired(
        released_floor: u64,
        desired_session: Option<u64>,
    ) -> bool {
        desired_session.is_some_and(|desired| desired <= released_floor)
    }

    fn focused_reconfigure_is_stale(
        control_session_id: u64,
        released_floor: u64,
        desired_session: Option<u64>,
    ) -> bool {
        control_session_id <= released_floor || desired_session != Some(control_session_id)
    }

    fn focused_feedback_is_stale(
        control_session_id: u64,
        stream_id: u32,
        released_floor: u64,
        desired_session: Option<u64>,
        desired_start: Option<ServiceUdpStreamStart>,
    ) -> bool {
        if control_session_id <= released_floor || desired_session != Some(control_session_id) {
            return true;
        }
        match desired_start {
            Some(start) => start.stream_id != stream_id,
            None => true,
        }
    }

    fn set_running(handle: &ServiceStatusHandle) -> windows_service::Result<()> {
        handle.set_service_status(ServiceStatus {
            service_type: SERVICE_TYPE,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP
                | ServiceControlAccept::SHUTDOWN
                | ServiceControlAccept::SESSION_CHANGE
                | ServiceControlAccept::POWER_EVENT,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        })
    }

    fn set_stopped(handle: &ServiceStatusHandle) -> windows_service::Result<()> {
        set_stopped_with_exit(handle, 0)
    }

    fn set_stopped_with_exit(
        handle: &ServiceStatusHandle,
        exit_code: u32,
    ) -> windows_service::Result<()> {
        handle.set_service_status(ServiceStatus {
            service_type: SERVICE_TYPE,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(exit_code),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        })
    }

    fn map_session_change(change: SessionChangeParam) -> Option<SessionEvent> {
        let session = SessionId(change.notification.session_id);
        match change.reason {
            SessionChangeReason::ConsoleConnect => Some(SessionEvent::ConsoleConnect(session)),
            SessionChangeReason::ConsoleDisconnect => {
                Some(SessionEvent::ConsoleDisconnect(session))
            }
            SessionChangeReason::RemoteConnect => Some(SessionEvent::RemoteConnect(session)),
            SessionChangeReason::RemoteDisconnect => Some(SessionEvent::RemoteDisconnect(session)),
            SessionChangeReason::SessionLogon => Some(SessionEvent::Logon(session)),
            SessionChangeReason::SessionLogoff => Some(SessionEvent::Logoff(session)),
            SessionChangeReason::SessionLock => Some(SessionEvent::Lock(session)),
            SessionChangeReason::SessionUnlock => Some(SessionEvent::Unlock(session)),
            SessionChangeReason::SessionCreate
            | SessionChangeReason::SessionTerminate
            | SessionChangeReason::SessionRemoteControl => None,
        }
    }

    fn system_action_worker_command(action: SystemAction) -> Option<IpcControlCommand> {
        match action {
            SystemAction::Lock => Some(IpcControlCommand::LockWorkstation),
            SystemAction::Restart | SystemAction::Shutdown | SystemAction::Unspecified => None,
        }
    }

    fn bound_system_action_session(
        admitted: Option<WorkerRouteBinding>,
        owns_binding: impl FnOnce(WorkerRouteBinding) -> bool,
    ) -> Option<SessionId> {
        admitted
            .filter(|binding| owns_binding(*binding))
            .map(|binding| SessionId(binding.session_id))
    }

    fn worker_system_action_outcome(
        result: Result<(), WorkerControlSendError>,
    ) -> SystemActionDispatchOutcome {
        match result {
            Ok(()) => SystemActionDispatchOutcome::Accepted,
            Err(WorkerControlSendError::Unavailable) => {
                SystemActionDispatchOutcome::WorkerUnavailable
            }
            Err(WorkerControlSendError::WriteFailed) => SystemActionDispatchOutcome::WriteFailed,
        }
    }

    fn power_system_action_outcome(
        result: Result<SystemActionExecutionOutcome, SystemActionExecutionError>,
    ) -> SystemActionDispatchOutcome {
        match result {
            Ok(SystemActionExecutionOutcome::Accepted) => SystemActionDispatchOutcome::Accepted,
            Ok(SystemActionExecutionOutcome::Completed) => {
                SystemActionDispatchOutcome::ExecutionFailed
            }
            Err(SystemActionExecutionError::Unavailable) => {
                SystemActionDispatchOutcome::Unsupported
            }
            Err(SystemActionExecutionError::Failed) => SystemActionDispatchOutcome::ExecutionFailed,
        }
    }

    fn handle_supervisor_action(
        action: SupervisorAction,
        supervisor: &mut SessionSupervisor,
        workers: &mut WorkerManager,
        input_availability: &AtomicU8,
    ) {
        match action {
            SupervisorAction::None => {}
            SupervisorAction::LaunchWorker(session) => {
                InputAvailability::Starting.store(input_availability);
                let event = workers.launch(session);
                handle_worker_event(event, supervisor, workers, input_availability);
            }
            SupervisorAction::StopWorker(session) => {
                InputAvailability::Unavailable.store(input_availability);
                workers.stop(session);
                supervisor.mark_worker_stopped(session);
            }
            SupervisorAction::SuspendMedia(session) => {
                suspend_worker_media(session, workers, input_availability);
            }
            SupervisorAction::ResumeMedia(session) => {
                let resumed = workers
                    .send_control(session, IpcControlCommand::ResumeMedia)
                    .is_ok();
                let availability = if resumed {
                    InputAvailability::Ready
                } else {
                    if let Some(worker) = workers.current_authenticated_receiver_worker()
                        && worker.session_id == session.0
                    {
                        workers.fence_presentation_worker(worker);
                    }
                    InputAvailability::Unavailable
                };
                availability.store(input_availability);
            }
            SupervisorAction::ReplaceWorker {
                old_session,
                new_session,
            } => {
                InputAvailability::Starting.store(input_availability);
                workers.stop(old_session);
                let event = workers.launch(new_session);
                handle_worker_event(event, supervisor, workers, input_availability);
            }
        }
    }

    // A synchronous session transition can revoke the Worker without a poll event.
    // Retire presentation operations on that same transition, not 250ms later.
    // Exact-match revocation must not cancel a newer grant for the same stream.
    fn retire_matching_pending<T>(
        pending: &mut Option<T>,
        matches: impl FnOnce(&T) -> bool,
        cancel: impl FnOnce(T),
    ) {
        if pending.as_ref().is_some_and(matches)
            && let Some(operation) = pending.take()
        {
            cancel(operation);
        }
    }

    fn retire_presentation_on_worker_change<T>(
        pending: &mut Option<T>,
        worker_changed: bool,
        cancel: impl FnOnce(T),
    ) {
        if worker_changed && let Some(operation) = pending.take() {
            cancel(operation);
        }
    }

    // A synchronous Session stop/replacement can revoke the authenticated Worker
    // without a subsequent WorkerManager poll event. Retire its outstanding ACK
    // before any result from the former Worker can be routed.
    fn fail_pending_teacher_interaction_on_session_worker_change(
        pending: &mut Option<PendingTeacherInteraction>,
        worker_changed: bool,
    ) {
        if !worker_changed {
            return;
        }
        if let Some(pending) = pending.take() {
            let _ = pending
                .reply_tx
                .try_send(TeacherInteractionDispatchOutcome::WorkerUnavailable);
        }
    }

    fn fail_pending_teacher_interaction_on_worker_change(
        pending: &mut Option<PendingTeacherInteraction>,
        event: WorkerManagerEvent,
    ) {
        if matches!(event, WorkerManagerEvent::None) {
            return;
        }
        if let Some(pending) = pending.take() {
            let _ = pending
                .reply_tx
                .try_send(TeacherInteractionDispatchOutcome::WorkerUnavailable);
        }
    }

    fn suspend_worker_media(
        session: SessionId,
        workers: &mut WorkerManager,
        input_availability: &AtomicU8,
    ) {
        InputAvailability::Suspended.store(input_availability);
        workers.capabilities.retire_media();
        if workers
            .send_control(session, IpcControlCommand::SuspendMedia)
            .is_err()
            && let Some(worker) = workers.current_authenticated_receiver_worker()
            && worker.session_id == session.0
        {
            workers.fence_presentation_worker(worker);
        }
    }

    fn handle_worker_event(
        event: WorkerManagerEvent,
        supervisor: &mut SessionSupervisor,
        workers: &mut WorkerManager,
        input_availability: &AtomicU8,
    ) {
        match event {
            WorkerManagerEvent::Running(session) => {
                if supervisor.mark_worker_running(session)
                    == SupervisorAction::SuspendMedia(session)
                {
                    suspend_worker_media(session, workers, input_availability);
                } else if supervisor.worker_state()
                    == classmesh_windows_runtime::WorkerState::Running(session)
                {
                    InputAvailability::Ready.store(input_availability);
                }
            }
            WorkerManagerEvent::RestartScheduled(session) => {
                InputAvailability::Starting.store(input_availability);
                let _ = supervisor.worker_crashed(session);
            }
            WorkerManagerEvent::GiveUp(session) => {
                InputAvailability::Unavailable.store(input_availability);
                supervisor.mark_worker_stopped(session);
            }
            WorkerManagerEvent::None => {}
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn file_receive_status_maps_failures_to_bounded_states() {
            let id = vec![7_u8; 16];

            let rejected = file_receive_status(&id, &ReceiveError::NonSequentialChunk);
            assert_eq!(rejected.transfer_id, id);
            assert_eq!(rejected.state, FileTransferState::Rejected as i32);
            assert_eq!(rejected.next_offset, 0);
            assert_eq!(rejected.diagnostic, "file_transfer.non_sequential_chunk");
            assert_eq!(
                classmesh_protocol::file_transfer::validate_status(&rejected),
                Ok(())
            );

            let failed = file_receive_status(&id, &ReceiveError::HashMismatch);
            assert_eq!(failed.state, FileTransferState::Failed as i32);
            assert_eq!(failed.diagnostic, "file_transfer.hash_mismatch");
            assert_eq!(
                classmesh_protocol::file_transfer::validate_status(&failed),
                Ok(())
            );
        }

        #[test]
        fn pending_file_pull_requires_exact_principal_session_request_and_transfer() {
            let pending = PendingFilePull {
                principal_id: PrincipalId([7; 32]),
                control_session_id: 77,
                request_id: 44,
                transfer_id: [9; 16],
            };

            assert!(pending.matches(PrincipalId([7; 32]), 77, 44, &[9; 16]));
            assert!(!pending.matches(PrincipalId([8; 32]), 77, 44, &[9; 16]));
            assert!(!pending.matches(PrincipalId([7; 32]), 78, 44, &[9; 16]));
            assert!(!pending.matches(PrincipalId([7; 32]), 77, 45, &[9; 16]));
            assert!(!pending.matches(PrincipalId([7; 32]), 77, 44, &[8; 16]));
        }

        #[test]
        fn inbound_receive_cleanup_is_scoped_and_time_bounded() {
            let peer = FileTransferPeer {
                principal: PrincipalId([8; 32]),
                control_session_id: 77,
            };
            let route_live = Arc::new(AtomicBool::new(true));
            let now = Instant::now();
            let pending = PendingFileReceive {
                peer,
                transfer_id: vec![9; 16],
                route_live: Arc::clone(&route_live),
                last_progress: now,
                next_offset: 0,
            };
            assert!(pending.matches(peer, &[9; 16]));
            assert!(!pending.matches(peer, &[8; 16]));
            assert!(!pending.matches(
                FileTransferPeer {
                    control_session_id: 78,
                    ..peer
                },
                &[9; 16]
            ));
            assert!(!pending.is_obsolete(now));
            assert!(pending.is_obsolete(now + FILE_RECEIVE_IDLE_TIMEOUT));
            let mut pending = pending;
            pending.observe_progress(0, now + Duration::from_secs(1));
            assert!(pending.is_obsolete(now + FILE_RECEIVE_IDLE_TIMEOUT));
            pending.observe_progress(1, now + Duration::from_secs(1));
            assert!(!pending.is_obsolete(now + FILE_RECEIVE_IDLE_TIMEOUT));
            route_live.store(false, Ordering::Release);
            assert!(pending.is_obsolete(now));
        }

        #[test]
        fn undeliverable_file_pull_retires_only_its_own_source() {
            let pending = PendingFilePull {
                principal_id: PrincipalId([7; 32]),
                control_session_id: 77,
                request_id: 44,
                transfer_id: [9; 16],
            };
            let mut slot = Some(pending);
            assert!(
                take_matching_file_pull(&mut slot, pending.principal_id, 77, 43, &[9; 16])
                    .is_none()
            );
            assert_eq!(slot, Some(pending));
            assert_eq!(
                take_matching_file_pull(&mut slot, pending.principal_id, 77, 44, &[9; 16]),
                Some(pending)
            );
            assert!(slot.is_none());
        }

        #[test]
        fn pending_clipboard_read_requires_exact_worker_sequence_and_session() {
            use classmesh_windows_runtime::ipc::ClipboardReadFailureReason;
            let (tx, _rx) = tokio::sync::oneshot::channel();
            let pending = PendingClipboardRead {
                binding: ClipboardReadBinding {
                    control_session_id: 77,
                    control_sequence: 101,
                    request_id: 19,
                    worker: ClipboardWorkerBinding {
                        process_id: 42,
                        session_id: 7,
                        generation: 4,
                    },
                },
                started: Instant::now(),
                reply_tx: tx,
            };
            let valid = WorkerClipboardReadFailure {
                process_id: 42,
                session_id: 7,
                control_session_id: 77,
                control_sequence: 101,
                request_id: 19,
                worker_generation: 4,
                reason: ClipboardReadFailureReason::Unavailable,
            };
            assert!(pending.matches(&valid));
            for malformed in [
                WorkerClipboardReadFailure {
                    process_id: 43,
                    ..valid
                },
                WorkerClipboardReadFailure {
                    session_id: 8,
                    ..valid
                },
                WorkerClipboardReadFailure {
                    control_session_id: 78,
                    ..valid
                },
                WorkerClipboardReadFailure {
                    control_sequence: 102,
                    ..valid
                },
                WorkerClipboardReadFailure {
                    request_id: 20,
                    ..valid
                },
                WorkerClipboardReadFailure {
                    worker_generation: 5,
                    ..valid
                },
            ] {
                assert!(!pending.matches(&malformed));
            }
        }

        #[test]
        fn pending_teacher_interaction_requires_exact_action_kind() {
            let (reply_tx, _reply_rx) = tokio::sync::mpsc::channel(2);
            let pending = PendingTeacherInteraction {
                expected_process_id: 42,
                expected_session_id: 7,
                control_session_id: 77,
                request_id: 44,
                expected_kind: TeacherInteractionKind::Message,
                reply_tx,
                accepted_seen: false,
            };
            let exact = WorkerTeacherInteractionResult {
                process_id: 42,
                session_id: 7,
                control_session_id: 77,
                request_id: 44,
                result: classmesh_protocol::control_wire::TeacherInteractionResult {
                    kind: TeacherInteractionKind::Message as i32,
                    state: classmesh_protocol::control_wire::TeacherInteractionState::Accepted
                        as i32,
                    diagnostic: String::new(),
                },
            };
            assert!(pending.matches(&exact));

            let mut wrong = exact;
            wrong.result.kind = TeacherInteractionKind::OpenTarget as i32;
            assert!(!pending.matches(&wrong));
        }

        #[test]
        fn teacher_progress_keeps_exact_pending_after_accepted_then_relays_completed() {
            use classmesh_protocol::control_wire::{
                TeacherInteractionResult, TeacherInteractionState,
            };
            let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel(2);
            let mut pending = Some(PendingTeacherInteraction {
                expected_process_id: 42,
                expected_session_id: 7,
                control_session_id: 77,
                request_id: 44,
                expected_kind: TeacherInteractionKind::Message,
                reply_tx,
                accepted_seen: false,
            });
            let worker = |state| WorkerTeacherInteractionResult {
                process_id: 42,
                session_id: 7,
                control_session_id: 77,
                request_id: 44,
                result: TeacherInteractionResult {
                    kind: TeacherInteractionKind::Message as i32,
                    state: state as i32,
                    diagnostic: String::new(),
                },
            };
            route_worker_teacher_result(&mut pending, worker(TeacherInteractionState::Accepted));
            assert!(
                pending.is_some(),
                "Accepted is interim; do not consume pending request"
            );
            assert!(
                matches!(reply_rx.try_recv(), Ok(TeacherInteractionDispatchOutcome::Result(result)) if result.state == TeacherInteractionState::Accepted as i32)
            );
            route_worker_teacher_result(&mut pending, worker(TeacherInteractionState::Accepted));
            assert!(
                matches!(
                    reply_rx.try_recv(),
                    Err(tokio::sync::mpsc::error::TryRecvError::Empty)
                ),
                "duplicate Accepted must not become a second UI ACK"
            );
            let mut wrong = worker(TeacherInteractionState::Completed);
            wrong.request_id = 45;
            route_worker_teacher_result(&mut pending, wrong);
            assert!(pending.is_some());
            assert!(
                matches!(
                    reply_rx.try_recv(),
                    Err(tokio::sync::mpsc::error::TryRecvError::Empty)
                ),
                "wrong request cannot complete a message"
            );
            route_worker_teacher_result(&mut pending, worker(TeacherInteractionState::Completed));
            assert!(
                pending.is_none(),
                "Completed is terminal and retires request"
            );
            assert!(
                matches!(reply_rx.try_recv(), Ok(TeacherInteractionDispatchOutcome::Result(result)) if result.state == TeacherInteractionState::Completed as i32)
            );
        }

        #[test]
        fn teacher_progress_worker_failure_is_terminal_without_forged_completion() {
            use classmesh_protocol::control_wire::{
                TeacherInteractionResult, TeacherInteractionState,
            };
            let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel(2);
            let mut pending = Some(PendingTeacherInteraction {
                expected_process_id: 42,
                expected_session_id: 7,
                control_session_id: 77,
                request_id: 44,
                expected_kind: TeacherInteractionKind::Message,
                reply_tx,
                accepted_seen: false,
            });
            route_worker_teacher_result(
                &mut pending,
                WorkerTeacherInteractionResult {
                    process_id: 42,
                    session_id: 7,
                    control_session_id: 77,
                    request_id: 44,
                    result: TeacherInteractionResult {
                        kind: TeacherInteractionKind::Message as i32,
                        state: TeacherInteractionState::Rejected as i32,
                        diagnostic: "worker.rejected".to_owned(),
                    },
                },
            );
            assert!(pending.is_none());
            assert!(
                matches!(reply_rx.try_recv(), Ok(TeacherInteractionDispatchOutcome::Result(result)) if result.state == TeacherInteractionState::Rejected as i32)
            );
        }

        #[test]
        fn worker_change_fails_pending_teacher_interaction_instead_of_hanging() {
            let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel(2);
            let mut pending = Some(PendingTeacherInteraction {
                expected_process_id: 42,
                expected_session_id: 7,
                control_session_id: 77,
                request_id: 44,
                expected_kind: TeacherInteractionKind::Message,
                reply_tx,
                accepted_seen: false,
            });

            fail_pending_teacher_interaction_on_worker_change(
                &mut pending,
                WorkerManagerEvent::RestartScheduled(SessionId(7)),
            );

            assert!(pending.is_none());
            assert_eq!(
                reply_rx.try_recv(),
                Ok(TeacherInteractionDispatchOutcome::WorkerUnavailable)
            );
        }

        #[test]
        fn clear_matching_pending_install_retires_ack_before_late_completion() {
            let mut pending = Some((11_u8, "install"));
            let mut cancelled = Vec::new();
            retire_matching_pending(&mut pending, |p| p.0 == 11, |p| cancelled.push(p));
            assert!(pending.is_none());
            assert_eq!(cancelled, vec![(11, "install")]);
            // No pending slot remains for a late Installed result to complete.
            assert!(pending.take().is_none());
        }

        #[test]
        fn clear_stale_grant_preserves_new_pending_install() {
            let mut pending = Some((12_u8, "new grant"));
            retire_matching_pending(
                &mut pending,
                |p| p.0 == 11,
                |_| panic!("wrong grant revoked"),
            );
            assert_eq!(pending, Some((12, "new grant")));
        }

        #[test]
        fn synchronous_session_revocation_retires_all_presentation_operations() {
            let mut key_install = Some(1_u8);
            let mut multicast = Some(2_u8);
            let mut unicast = Some(3_u8);
            let mut cancelled = Vec::new();
            retire_presentation_on_worker_change(&mut key_install, true, |id| cancelled.push(id));
            retire_presentation_on_worker_change(&mut multicast, true, |id| cancelled.push(id));
            retire_presentation_on_worker_change(&mut unicast, true, |id| cancelled.push(id));
            assert_eq!(cancelled, vec![1, 2, 3]);
            assert!(key_install.is_none() && multicast.is_none() && unicast.is_none());
        }

        #[test]
        fn unchanged_session_keeps_presentation_operations_pending() {
            let mut pending = Some(7_u8);
            retire_presentation_on_worker_change(&mut pending, false, |_| panic!("cancelled"));
            assert_eq!(pending, Some(7));
        }

        #[test]
        fn synchronous_session_worker_revocation_retires_ack_and_rejects_late_completion() {
            use classmesh_protocol::control_wire::{
                TeacherInteractionResult, TeacherInteractionState,
            };
            let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel(2);
            let mut pending = Some(PendingTeacherInteraction {
                expected_process_id: 42,
                expected_session_id: 7,
                control_session_id: 77,
                request_id: 44,
                expected_kind: TeacherInteractionKind::Message,
                reply_tx,
                accepted_seen: false,
            });
            // Session supervisor synchronously stops/replaces the Worker. Poll
            // may return None afterwards, so revocation must be immediate.
            fail_pending_teacher_interaction_on_session_worker_change(&mut pending, true);
            assert!(pending.is_none());
            assert_eq!(
                reply_rx.try_recv(),
                Ok(TeacherInteractionDispatchOutcome::WorkerUnavailable)
            );
            route_worker_teacher_result(
                &mut pending,
                WorkerTeacherInteractionResult {
                    process_id: 42,
                    session_id: 7,
                    control_session_id: 77,
                    request_id: 44,
                    result: TeacherInteractionResult {
                        kind: TeacherInteractionKind::Message as i32,
                        state: TeacherInteractionState::Completed as i32,
                        diagnostic: String::new(),
                    },
                },
            );
            assert!(pending.is_none());
            assert!(matches!(
                reply_rx.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected)
            ));
        }

        #[test]
        fn unchanged_session_worker_preserves_outstanding_teacher_ack() {
            let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel(2);
            let mut pending = Some(PendingTeacherInteraction {
                expected_process_id: 42,
                expected_session_id: 7,
                control_session_id: 77,
                request_id: 44,
                expected_kind: TeacherInteractionKind::Message,
                reply_tx,
                accepted_seen: false,
            });
            fail_pending_teacher_interaction_on_session_worker_change(&mut pending, false);
            assert!(pending.is_some());
            assert!(matches!(
                reply_rx.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ));
        }

        #[test]
        fn no_worker_change_keeps_pending_teacher_interaction() {
            let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel(2);
            let mut pending = Some(PendingTeacherInteraction {
                expected_process_id: 42,
                expected_session_id: 7,
                control_session_id: 77,
                request_id: 44,
                expected_kind: TeacherInteractionKind::Message,
                reply_tx,
                accepted_seen: false,
            });

            fail_pending_teacher_interaction_on_worker_change(
                &mut pending,
                WorkerManagerEvent::None,
            );

            assert!(pending.is_some());
            assert!(matches!(
                reply_rx.try_recv(),
                Err(tokio::sync::mpsc::error::TryRecvError::Empty)
            ));
        }

        fn pending_key_install(
            binding: PresentationKeyInstallBinding,
        ) -> PendingPresentationKeyInstall {
            let (reply_tx, _reply_rx) = tokio::sync::oneshot::channel();
            PendingPresentationKeyInstall {
                expected_process_id: 42,
                expected_session_id: 7,
                expected_worker_generation: 2,
                binding,
                reply_tx,
            }
        }

        fn key_result(
            binding: PresentationKeyInstallBinding,
        ) -> WorkerPresentationKeyInstallResult {
            WorkerPresentationKeyInstallResult {
                process_id: 42,
                session_id: 7,
                control_session_id: binding.control_session_id,
                request_id: binding.request_id,
                presentation_id: binding.presentation_id,
                stream_id: binding.stream_id,
                epoch: binding.epoch,
                status: WorkerPresentationKeyInstallStatus::Installed,
            }
        }

        #[test]
        fn worker_key_result_requires_exact_process_session_and_install_binding() {
            let binding = PresentationKeyInstallBinding {
                control_session_id: 77,
                request_id: 44,
                presentation_id: 55,
                stream_id: 7,
                epoch: 3,
            };
            let pending = pending_key_install(binding);
            let exact = key_result(binding);
            assert!(pending.matches(&exact));

            let mut wrong = exact;
            wrong.process_id = 43;
            assert!(!pending.matches(&wrong));
            wrong = exact;
            wrong.session_id = 8;
            assert!(!pending.matches(&wrong));
            wrong = exact;
            wrong.control_session_id = 78;
            assert!(!pending.matches(&wrong));
            wrong = exact;
            wrong.request_id = 45;
            assert!(!pending.matches(&wrong));
            wrong = exact;
            wrong.presentation_id = 56;
            assert!(!pending.matches(&wrong));
            wrong = exact;
            wrong.stream_id = 8;
            assert!(!pending.matches(&wrong));
            wrong = exact;
            wrong.epoch = 4;
            assert!(!pending.matches(&wrong));
        }

        fn multicast_start() -> ServicePresentationMulticastStart {
            ServicePresentationMulticastStart {
                control_session_id: 77,
                request_id: 88,
                presentation_id: 55,
                stream_id: 7,
                width: 1920,
                height: 1080,
                fps: 30,
                bitrate_kbps: 5_000,
                group: std::net::Ipv4Addr::new(239, 10, 20, 30),
                port: 50_000,
                interface: std::net::Ipv4Addr::new(192, 0, 2, 10),
                teacher_source: std::net::Ipv4Addr::new(192, 0, 2, 44),
            }
        }

        #[test]
        fn worker_multicast_result_requires_exact_process_session_and_start_binding() {
            let start = multicast_start();
            let (reply_tx, _reply_rx) = tokio::sync::oneshot::channel();
            let pending = PendingPresentationMulticastStart {
                key_binding: PresentationKeyInstallBinding {
                    control_session_id: start.control_session_id,
                    request_id: 999,
                    presentation_id: start.presentation_id,
                    stream_id: start.stream_id,
                    epoch: 77,
                },
                start,
                committed: committed_start(reply_tx),
            };
            let exact = WorkerPresentationMulticastStartResult {
                process_id: 42,
                session_id: 7,
                control_session_id: start.control_session_id,
                request_id: start.request_id,
                presentation_id: start.presentation_id,
                stream_id: start.stream_id,
                status: WorkerPresentationMulticastStartStatus::Started,
            };
            assert!(pending.matches(&exact));

            let mut wrong = exact;
            wrong.process_id = 43;
            assert!(!pending.matches(&wrong));
            wrong = exact;
            wrong.session_id = 8;
            assert!(!pending.matches(&wrong));
            wrong = exact;
            wrong.control_session_id = 78;
            assert!(!pending.matches(&wrong));
            wrong = exact;
            wrong.request_id = 89;
            assert!(!pending.matches(&wrong));
            wrong = exact;
            wrong.presentation_id = 56;
            assert!(!pending.matches(&wrong));
            wrong = exact;
            wrong.stream_id = 8;
            assert!(!pending.matches(&wrong));
        }

        #[test]
        fn presentation_committed_start_without_terminal_result_requests_worker_recovery() {
            let just_before_deadline =
                PRESENTATION_WORKER_TERMINAL_TIMEOUT - Duration::from_millis(1);
            assert_eq!(presentation_start_failure(true, just_before_deadline), None);
            assert_eq!(
                presentation_start_failure(true, PRESENTATION_WORKER_TERMINAL_TIMEOUT),
                Some("control.presentation.worker_start_unresponsive")
            );
            assert_eq!(
                presentation_start_failure(false, Duration::ZERO),
                Some("control.presentation.worker_exited")
            );
        }

        fn committed_start(
            reply_tx: tokio::sync::oneshot::Sender<Result<(), String>>,
        ) -> CommittedPresentationStart {
            CommittedPresentationStart {
                worker: ReceiverTelemetryCurrentWorker {
                    process_id: 42,
                    session_id: 7,
                    worker_generation: 2,
                },
                committed_at: Instant::now(),
                reply_tx,
            }
        }

        #[test]
        fn presentation_dispatch_rejects_abandoned_queued_and_overlapping_starts() {
            let commit = MediaStartCommit::pending(Duration::from_secs(1));
            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
            assert_eq!(
                admit_presentation_start(true, &commit, &reply_tx),
                Err("control.presentation.worker_busy")
            );
            drop(reply_rx);
            assert_eq!(
                admit_presentation_start(false, &commit, &reply_tx),
                Err("control.presentation.start_cancelled")
            );
            assert!(commit.try_commit(), "dispatch must not have committed");
        }

        #[test]
        fn presentation_dispatch_rejects_cleared_replaced_and_old_incarnation_keys() {
            let worker = committed_start(tokio::sync::oneshot::channel().0).worker;
            let key = PresentationKeyInstallBinding {
                control_session_id: 77,
                request_id: 99,
                presentation_id: 55,
                stream_id: 7,
                epoch: 8,
            };
            let current = Some(worker);
            assert_eq!(
                live_presentation_start_worker(Some((key, worker)), key, current),
                Ok(worker)
            );
            assert_eq!(
                live_presentation_start_worker(None, key, current),
                Err("control.presentation.worker_key_not_installed")
            );
            let replaced = PresentationKeyInstallBinding {
                epoch: key.epoch + 1,
                ..key
            };
            assert_eq!(
                live_presentation_start_worker(Some((replaced, worker)), key, current),
                Err("control.presentation.worker_key_not_installed")
            );
            let new_worker = ReceiverTelemetryCurrentWorker {
                worker_generation: worker.worker_generation + 1,
                ..worker
            };
            assert_eq!(
                live_presentation_start_worker(Some((key, worker)), key, Some(new_worker)),
                Err("control.presentation.worker_key_not_installed")
            );
        }

        #[test]
        fn presentation_committed_slot_survives_reply_close_and_fences_missing_terminal() {
            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
            let pending = committed_start(reply_tx);
            drop(reply_rx);
            let worker = pending.worker;
            let now = pending.committed_at;
            assert_eq!(
                pending.fail_if_unresolved(Some(worker), now, |_| panic!("healthy Worker")),
                None
            );

            let mut fenced = None;
            assert_eq!(
                pending.fail_if_unresolved(
                    Some(worker),
                    now + PRESENTATION_WORKER_TERMINAL_TIMEOUT,
                    |old| fenced = Some(old)
                ),
                Some("control.presentation.worker_start_unresponsive")
            );
            assert_eq!(fenced, Some(worker));

            fenced = None;
            assert_eq!(
                pending.fail_if_unresolved(None, now, |old| fenced = Some(old)),
                Some("control.presentation.worker_exited")
            );
            assert_eq!(fenced, Some(worker));
        }

        #[test]
        fn pending_multicast_start_is_invalidated_by_exact_key_lifecycle_binding() {
            let start = multicast_start();
            let (reply_tx, _reply_rx) = tokio::sync::oneshot::channel();
            let pending = PendingPresentationMulticastStart {
                key_binding: PresentationKeyInstallBinding {
                    control_session_id: start.control_session_id,
                    request_id: 999,
                    presentation_id: start.presentation_id,
                    stream_id: start.stream_id,
                    epoch: 77,
                },
                start,
                committed: committed_start(reply_tx),
            };
            let exact_media_binding = PresentationKeyInstallBinding {
                control_session_id: start.control_session_id,
                request_id: 999,
                presentation_id: start.presentation_id,
                stream_id: start.stream_id,
                epoch: 77,
            };
            assert!(pending.matches_key_binding(exact_media_binding));

            for wrong in [
                // Replacing the key under the same presentation/stream must
                // not let an earlier grant's clear cancel the new start.
                PresentationKeyInstallBinding {
                    request_id: exact_media_binding.request_id + 1,
                    ..exact_media_binding
                },
                PresentationKeyInstallBinding {
                    epoch: exact_media_binding.epoch + 1,
                    ..exact_media_binding
                },
                PresentationKeyInstallBinding {
                    control_session_id: start.control_session_id + 1,
                    ..exact_media_binding
                },
                PresentationKeyInstallBinding {
                    presentation_id: start.presentation_id + 1,
                    ..exact_media_binding
                },
                PresentationKeyInstallBinding {
                    stream_id: start.stream_id + 1,
                    ..exact_media_binding
                },
            ] {
                assert!(!pending.matches_key_binding(wrong));
            }
        }

        #[test]
        fn pending_unicast_start_clear_requires_exact_key_grant_not_just_media_identity() {
            let start = ServicePresentationUnicastStart {
                control_session_id: 77,
                request_id: 88,
                presentation_id: 55,
                stream_id: 7,
                width: 640,
                height: 360,
                fps: 15,
                bitrate_kbps: 1_000,
                port: 50_001,
                teacher_source: std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 21)),
            };
            let key_binding = PresentationKeyInstallBinding {
                control_session_id: start.control_session_id,
                request_id: 900,
                presentation_id: start.presentation_id,
                stream_id: start.stream_id,
                epoch: 4,
            };
            let (reply_tx, _reply_rx) = tokio::sync::oneshot::channel();
            let pending = PendingPresentationUnicastStart {
                start,
                key_binding,
                committed: committed_start(reply_tx),
            };
            assert!(pending.matches_key_binding(key_binding));
            assert!(!pending.matches_key_binding(PresentationKeyInstallBinding {
                request_id: 901,
                ..key_binding
            }));
            assert!(!pending.matches_key_binding(PresentationKeyInstallBinding {
                epoch: 5,
                ..key_binding
            }));
        }

        #[test]
        fn system_action_routing_exposes_only_lock_to_the_worker() {
            assert_eq!(
                system_action_worker_command(SystemAction::Lock),
                Some(IpcControlCommand::LockWorkstation)
            );
            assert_eq!(system_action_worker_command(SystemAction::Restart), None);
            assert_eq!(system_action_worker_command(SystemAction::Shutdown), None);
            assert_eq!(
                system_action_worker_command(SystemAction::Unspecified),
                None
            );
        }

        #[test]
        fn worker_system_action_preserves_its_admitted_binding() {
            let binding = WorkerRouteBinding {
                generation: 7,
                process_id: 17,
                session_id: 3,
            };
            assert_eq!(
                bound_system_action_session(Some(binding), |observed| observed == binding),
                Some(SessionId(3))
            );
            assert_eq!(bound_system_action_session(None, |_| unreachable!()), None);
            assert_eq!(bound_system_action_session(Some(binding), |_| false), None);
        }

        #[test]
        fn power_executor_results_preserve_asynchronous_acceptance_semantics() {
            assert_eq!(
                power_system_action_outcome(Ok(SystemActionExecutionOutcome::Accepted)),
                SystemActionDispatchOutcome::Accepted
            );
            assert_eq!(
                power_system_action_outcome(Ok(SystemActionExecutionOutcome::Completed)),
                SystemActionDispatchOutcome::ExecutionFailed,
                "Service power actions must never fabricate synchronous completion"
            );
            assert_eq!(
                power_system_action_outcome(Err(SystemActionExecutionError::Unavailable)),
                SystemActionDispatchOutcome::Unsupported
            );
            assert_eq!(
                power_system_action_outcome(Err(SystemActionExecutionError::Failed)),
                SystemActionDispatchOutcome::ExecutionFailed
            );
        }

        #[test]
        fn worker_control_failures_map_to_bounded_system_action_outcomes() {
            assert_eq!(
                worker_system_action_outcome(Ok(())),
                SystemActionDispatchOutcome::Accepted
            );
            assert_eq!(
                worker_system_action_outcome(Err(WorkerControlSendError::Unavailable)),
                SystemActionDispatchOutcome::WorkerUnavailable
            );
            assert_eq!(
                worker_system_action_outcome(Err(WorkerControlSendError::WriteFailed)),
                SystemActionDispatchOutcome::WriteFailed
            );
        }

        #[test]
        fn released_session_floor_rejects_stale_profile_updates() {
            assert!(focused_reconfigure_is_stale(7, 7, None));
            assert!(focused_reconfigure_is_stale(6, 7, None));
            assert!(focused_reconfigure_is_stale(8, 7, None));
        }

        #[test]
        fn only_the_current_session_can_reconfigure_its_active_profile() {
            assert!(focused_reconfigure_is_stale(8, 7, Some(9)));
            assert!(focused_reconfigure_is_stale(9, 7, Some(8)));
            assert!(!focused_reconfigure_is_stale(9, 7, Some(9)));
        }

        #[test]
        fn media_feedback_requires_current_session_and_stream() {
            let start = ServiceUdpStreamStart {
                stream_id: 7,
                destination: "127.0.0.1:9000".parse().expect("destination"),
                width: 1280,
                height: 720,
                fps: 30,
                bitrate_kbps: 2_500,
            };
            assert!(!focused_feedback_is_stale(9, 7, 8, Some(9), Some(start)));
            assert!(focused_feedback_is_stale(8, 7, 8, Some(9), Some(start)));
            assert!(focused_feedback_is_stale(9, 8, 8, Some(9), Some(start)));
            assert!(focused_feedback_is_stale(9, 7, 8, Some(10), Some(start)));
            assert!(focused_feedback_is_stale(9, 7, 8, Some(9), None));
        }

        #[test]
        fn release_invalidates_only_same_or_older_desired_session() {
            assert!(released_session_invalidates_desired(9, Some(9)));
            assert!(released_session_invalidates_desired(9, Some(8)));
            assert!(!released_session_invalidates_desired(9, Some(10)));
            assert!(!released_session_invalidates_desired(9, None));
        }
    }
}

#[cfg(windows)]
fn main() -> windows_service::Result<()> {
    windows_service_app::run()
}

#[cfg(not(windows))]
fn main() {
    eprintln!("classmesh-service is supported only on Windows");
}

// Never replace an owned Worker handle: doing so would orphan its process and IPC.
#[cfg(any(windows, test))]
fn worker_launch_slot_available(process_present: bool, pipe_present: bool) -> bool {
    !process_present && !pipe_present
}

#[cfg(test)]
mod worker_probe_tests {
    #[test]
    fn launch_refuses_live_or_orphaned_worker_resources() {
        assert!(super::worker_launch_slot_available(false, false));
        assert!(!super::worker_launch_slot_available(true, false));
        assert!(!super::worker_launch_slot_available(false, true));
        assert!(!super::worker_launch_slot_available(true, true));
    }

    #[test]
    fn stop_retains_process_handle_until_exit_is_observed() {
        assert!(!super::worker_stop_may_release_handle(Ok::<bool, &str>(
            true
        )));
        assert!(!super::worker_stop_may_release_handle(Err::<bool, &str>(
            "access denied"
        )));
        assert!(super::worker_stop_may_release_handle(Ok::<bool, &str>(
            false
        )));
    }

    #[test]
    fn failed_launch_retains_process_when_exit_is_unconfirmed() {
        assert!(super::worker_failed_launch_must_retain(Ok::<bool, &str>(
            true
        )));
        assert!(super::worker_failed_launch_must_retain(Err::<bool, &str>(
            "denied"
        )));
        assert!(!super::worker_failed_launch_must_retain(Ok::<bool, &str>(
            false
        )));
    }

    #[test]
    fn orphaned_ipc_is_revoked_without_a_worker_handle() {
        assert!(super::orphaned_ipc_requires_cleanup(false));
        assert!(!super::orphaned_ipc_requires_cleanup(true));
    }

    #[test]
    fn stopping_without_process_revokes_orphan_but_preserves_other_session() {
        assert!(super::stop_requires_orphan_cleanup(None));
        assert!(!super::stop_requires_orphan_cleanup(Some(2)));
        assert!(!super::stop_requires_orphan_cleanup(Some(1)));
    }

    #[test]
    fn worker_poll_keeps_handle_until_os_confirms_exit_after_probe_failure() {
        // A failed liveness query does not prove the child terminated.
        // Releasing its handle would make a second Worker launch possible.
        assert!(!super::worker_poll_exit_confirmed(
            Err::<bool, &str>("access denied"),
            None,
        ));
        assert!(!super::worker_poll_exit_confirmed(
            Err::<bool, &str>("access denied"),
            Some(Ok(true)),
        ));
        assert!(!super::worker_poll_exit_confirmed(
            Err::<bool, &str>("access denied"),
            Some(Err("recheck denied")),
        ));
        assert!(super::worker_poll_exit_confirmed(
            Err::<bool, &str>("access denied"),
            Some(Ok(false)),
        ));
        assert!(super::worker_poll_exit_confirmed(
            Ok::<bool, &str>(false),
            None,
        ));
        assert!(!super::worker_poll_exit_confirmed(
            Ok::<bool, &str>(true),
            None,
        ));
    }

    #[test]
    fn liveness_probe_failure_is_fail_closed() {
        assert!(super::worker_probe_requires_recovery(Err("access denied")));
        assert!(super::worker_probe_requires_recovery(Ok::<bool, &str>(
            false
        )));
        assert!(!super::worker_probe_requires_recovery(Ok::<bool, &str>(
            true
        )));
    }
}
