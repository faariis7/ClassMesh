use classmesh_core::MediaState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentationBindingView {
    pub presentation_id: u64,
    pub stream_id: u32,
    pub epoch: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentationProfileView {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_bps: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PresentationMetricsView {
    pub captured_frames: u64,
    pub submitted_frames: u64,
    pub rate_dropped_frames: u64,
    pub pool_dropped_frames: u64,
    pub encoded_frames: u64,
    pub encoded_bytes: u64,
    pub keyframes: u64,
    pub keyframe_requests: u64,
    pub multicast_queued: usize,
    pub multicast_dropped: u64,
    pub unicast_outliers: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PresentationRuntimeSnapshot {
    pub binding: Option<PresentationBindingView>,
    pub profile: Option<PresentationProfileView>,
    pub metrics: PresentationMetricsView,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentationViewState {
    pub media_state: MediaState,
    pub binding: Option<PresentationBindingView>,
    pub profile: Option<PresentationProfileView>,
    pub metrics: PresentationMetricsView,
}

#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresentationEgress {
    Idle,
    Sent(std::time::Instant),
    Backpressure(std::time::Instant),
    Recovering,
}

#[cfg(any(windows, test))]
impl PresentationEgress {
    pub(crate) fn at(self, now: std::time::Instant) -> Self {
        match self {
            Self::Sent(at) | Self::Backpressure(at)
                if now.saturating_duration_since(at) >= std::time::Duration::from_secs(2) =>
            {
                Self::Idle
            }
            _ => self,
        }
    }
}

#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresentationUiStatus {
    Unavailable(&'static str),
    Ready(classmesh_protocol::control_wire::MediaTransport),
    Reserving,
    InstallingKey,
    PreparingReceiver,
    StartingCapture,
    Capture(PresentationEgress),
    Stopping,
    Failed(&'static str),
    Disconnected,
}

#[cfg(windows)]
#[derive(Debug, Clone)]
pub struct PresentationUpdate {
    pub status: PresentationUiStatus,
    pub snapshot: Option<PresentationRuntimeSnapshot>,
}

#[cfg(windows)]
impl PresentationUpdate {
    pub(crate) fn idle(status: PresentationUiStatus) -> Self {
        Self {
            status,
            snapshot: Some(PresentationRuntimeSnapshot::default()),
        }
    }
}

#[cfg(windows)]
impl From<PresentationUiStatus> for PresentationUpdate {
    fn from(status: PresentationUiStatus) -> Self {
        Self {
            status,
            snapshot: None,
        }
    }
}

/// A local presentation replacement retires diagnostics bound to the former
/// stream/epoch. Preserve reports already bound to the incoming presentation
/// when authenticated events arrive before the snapshot update.
#[cfg(any(windows, test))]
#[must_use]
pub(crate) fn presentation_change_retires_playback(
    previous: Option<PresentationBindingView>,
    incoming: Option<PresentationBindingView>,
    playback: PresentationBindingView,
) -> bool {
    previous != incoming && incoming != Some(playback)
}

#[derive(Debug, Default)]
pub struct TeacherPresentationViewModel;

impl TeacherPresentationViewModel {
    #[must_use]
    pub fn state(snapshot: PresentationRuntimeSnapshot) -> PresentationViewState {
        let media_state = match snapshot.binding {
            None => MediaState::Idle,
            Some(_) if snapshot.profile.is_some() && snapshot.metrics.encoded_frames > 0 => {
                MediaState::Streaming
            }
            Some(_) => MediaState::Starting,
        };

        PresentationViewState {
            media_state,
            binding: snapshot.binding,
            profile: snapshot.profile,
            metrics: snapshot.metrics,
        }
    }
}

#[cfg(windows)]
impl TeacherPresentationViewModel {
    #[must_use]
    pub fn state_from_lifecycle(
        lifecycle: &crate::TeacherVideoEngineLifecycle,
    ) -> PresentationViewState {
        Self::state(lifecycle.presentation_snapshot())
    }

    pub fn start(
        lifecycle: &mut crate::TeacherVideoEngineLifecycle,
        runtime: classmesh_worker::presentation_multicast_send::PresentationMulticastSendRuntime,
        unicast_queue_capacity: usize,
    ) -> Result<(), crate::TeacherVideoEngineLifecycleError> {
        lifecycle.start(runtime, unicast_queue_capacity)
    }

    pub fn stop(
        lifecycle: &mut crate::TeacherVideoEngineLifecycle,
    ) -> Result<bool, crate::TeacherVideoEngineLifecycleError> {
        let Some(binding) = lifecycle.active_binding() else {
            return Ok(false);
        };
        lifecycle.stop(binding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presentation_egress_expires_and_backpressure_recovery_and_restart_replace_it() {
        use std::time::{Duration, Instant};
        let now = Instant::now();
        let mut egress = PresentationEgress::Idle;
        assert_eq!(egress.at(now), PresentationEgress::Idle);
        egress = PresentationEgress::Sent(now);
        assert_eq!(egress.at(now + Duration::from_secs(1)), egress);
        assert_eq!(
            egress.at(now + Duration::from_secs(2)),
            PresentationEgress::Idle
        );
        let blocked = PresentationEgress::Backpressure(now + Duration::from_secs(1));
        assert_eq!(blocked.at(now + Duration::from_secs(2)), blocked);
        assert_eq!(
            blocked.at(now + Duration::from_secs(3)),
            PresentationEgress::Idle
        );
        assert_eq!(
            PresentationEgress::Recovering.at(now + Duration::from_secs(5)),
            PresentationEgress::Recovering
        );
        assert_eq!(
            PresentationEgress::Idle.at(now + Duration::from_secs(5)),
            PresentationEgress::Idle
        );
    }

    fn active_snapshot(encoded_frames: u64) -> PresentationRuntimeSnapshot {
        PresentationRuntimeSnapshot {
            binding: Some(PresentationBindingView {
                presentation_id: 700,
                stream_id: 800,
                epoch: 4,
            }),
            profile: Some(PresentationProfileView {
                width: 1280,
                height: 720,
                fps: 30,
                bitrate_bps: 2_500_000,
            }),
            metrics: PresentationMetricsView {
                captured_frames: encoded_frames.saturating_add(2),
                submitted_frames: encoded_frames.saturating_add(1),
                encoded_frames,
                encoded_bytes: encoded_frames.saturating_mul(1_024),
                multicast_queued: 1,
                multicast_dropped: 3,
                unicast_outliers: 2,
                ..PresentationMetricsView::default()
            },
        }
    }

    #[test]
    fn presentation_change_retires_only_mismatched_receiver_playback() {
        let old = PresentationBindingView {
            presentation_id: 25,
            stream_id: 12,
            epoch: 2,
        };
        let newer = PresentationBindingView { epoch: 3, ..old };
        assert!(!presentation_change_retires_playback(
            Some(old),
            Some(old),
            old
        ));
        assert!(presentation_change_retires_playback(
            Some(old),
            Some(newer),
            old
        ));
        assert!(presentation_change_retires_playback(Some(old), None, old));
        // An authenticated new presentation may already be selected before
        // the local status snapshot arrives; do not erase the newer sample.
        assert!(!presentation_change_retires_playback(
            Some(old),
            Some(newer),
            newer
        ));
        assert!(!presentation_change_retires_playback(None, None, old));
    }

    #[test]
    fn idle_projection_has_no_fabricated_binding_or_profile() {
        let state = TeacherPresentationViewModel::state(PresentationRuntimeSnapshot::default());
        assert_eq!(state.media_state, MediaState::Idle);
        assert_eq!(state.binding, None);
        assert_eq!(state.profile, None);
        assert_eq!(state.metrics, PresentationMetricsView::default());
    }

    #[test]
    fn active_runtime_without_encoded_output_projects_starting() {
        let snapshot = active_snapshot(0);
        let state = TeacherPresentationViewModel::state(snapshot);
        assert_eq!(state.media_state, MediaState::Starting);
        assert_eq!(state.binding, snapshot.binding);
        assert_eq!(state.profile, snapshot.profile);
    }

    #[test]
    fn encoded_output_projects_streaming_without_inventing_drop_policy() {
        let snapshot = active_snapshot(12);
        let state = TeacherPresentationViewModel::state(snapshot);
        assert_eq!(state.media_state, MediaState::Streaming);
        assert_eq!(state.metrics.multicast_dropped, 3);
        assert_eq!(state.metrics.multicast_queued, 1);
        assert_eq!(state.metrics.unicast_outliers, 2);
    }

    #[test]
    fn active_binding_remains_starting_when_profile_is_not_ready() {
        let mut snapshot = active_snapshot(0);
        snapshot.profile = None;
        let state = TeacherPresentationViewModel::state(snapshot);
        assert_eq!(state.media_state, MediaState::Starting);
        assert_eq!(state.binding, snapshot.binding);
        assert_eq!(state.profile, None);
    }

    #[cfg(windows)]
    #[test]
    fn idle_windows_lifecycle_projects_idle_and_stop_is_noop() {
        let mut lifecycle = crate::TeacherVideoEngineLifecycle::default();
        let state = TeacherPresentationViewModel::state_from_lifecycle(&lifecycle);
        assert_eq!(state.media_state, MediaState::Idle);
        assert_eq!(state.binding, None);
        assert_eq!(state.profile, None);
        assert!(matches!(
            TeacherPresentationViewModel::stop(&mut lifecycle),
            Ok(false)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn windows_view_contract_delegates_to_existing_lifecycle() {
        use classmesh_worker::presentation_multicast_send::PresentationMulticastSendRuntime;

        fn assert_contract(
            lifecycle: &mut crate::TeacherVideoEngineLifecycle,
            runtime: PresentationMulticastSendRuntime,
        ) {
            let _: PresentationViewState =
                TeacherPresentationViewModel::state_from_lifecycle(lifecycle);
            let _: Result<(), crate::TeacherVideoEngineLifecycleError> =
                TeacherPresentationViewModel::start(lifecycle, runtime, 2);
            let _: Result<bool, crate::TeacherVideoEngineLifecycleError> =
                TeacherPresentationViewModel::stop(lifecycle);
        }

        let _ = assert_contract
            as fn(&mut crate::TeacherVideoEngineLifecycle, PresentationMulticastSendRuntime);
    }
}
