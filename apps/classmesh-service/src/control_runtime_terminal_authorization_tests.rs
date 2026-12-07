//! Exercise the actual established Service loop over ephemeral loopback mTLS.
//! Only the in-process Worker dispatch is simulated; no SCM, installed trust,
//! input injection or external communication.
use super::*;
use classmesh_control::ControlHello;
use classmesh_control::handshake::client_hello;
use classmesh_control::quic::{accept, connect, enrolled_client_config};
use classmesh_protocol::ControlRole;
use classmesh_protocol::control_wire::{
    Heartbeat, MediaHealth as WireMediaHealth, OpenTarget, TeacherMessage, open_target,
    teacher_interaction_request,
};
use classmesh_security::{CredentialFingerprint, CredentialRecord, Principal, PrincipalKind};
use rcgen::generate_simple_self_signed;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug)]
enum PolicyChange {
    Unchanged,
    Expired,
    Revoked,
    PermissionRemoved,
}

#[derive(Clone, Copy, Debug)]
enum MissingReply {
    Silent,
    Dropped,
    DroppedAfterAccepted,
    DisconnectedBeforeCommit,
    UncommittedTimeout,
}

async fn assert_heartbeat_ack(
    channel: &mut ControlChannel,
    session: &EstablishedControlSession,
    sequence: u64,
) {
    channel
        .send(&ControlEnvelope {
            control_session_id: session.control_session_id,
            sequence,
            protocol_version: Some(WireProtocolVersion {
                major: u32::from(session.negotiated.version.major),
                minor: u32::from(session.negotiated.version.minor),
            }),
            request_id: 0,
            payload: Some(control_envelope::Payload::Heartbeat(Heartbeat {
                control_session_id: session.control_session_id,
                monotonic_time_us: sequence,
                media: WireMediaHealth::Idle as i32,
            })),
        })
        .await
        .unwrap();
    let ack = channel.receive().await.unwrap();
    assert_eq!(ack.control_session_id, session.control_session_id);
    assert!(
        matches!(ack.payload, Some(control_envelope::Payload::HeartbeatAck(ack))
        if ack.heartbeat_sequence == sequence)
    );
}

async fn serve_fixture(
    connection: &quinn::Connection,
    config: &ServerHelloConfig,
    initial: &AuthorizationStore,
    runtime: EstablishedSessionRuntime<'_>,
) {
    let mut channel = ControlChannel::accept(connection, DEFAULT_IO_TIMEOUT)
        .await
        .unwrap();
    let (session, peer) = server_hello_enrolled(
        connection,
        &mut channel,
        config,
        initial,
        unix_time_ms().unwrap(),
    )
    .await
    .unwrap();
    run_established_session(connection, channel, &session, peer, runtime).await;
}

fn loopback_fixture(
    permissions: BTreeSet<Permission>,
) -> (Endpoint, Endpoint, Principal, AuthorizationStore) {
    let service_cert = generate_simple_self_signed(vec!["classmesh.local".to_owned()]).unwrap();
    let teacher_cert = generate_simple_self_signed(vec!["teacher.classmesh".to_owned()]).unwrap();
    let teacher_der = CertificateDer::from(teacher_cert.cert);
    let server_der = CertificateDer::from(service_cert.cert);
    let fingerprint = CredentialFingerprint(Sha256::digest(teacher_der.as_ref()).into());
    let principal = PrincipalId([77; 32]);
    let mut initial = AuthorizationStore::default();
    let teacher = Principal {
        id: principal,
        kind: PrincipalKind::Teacher,
        enabled: true,
        permissions,
        credentials: BTreeMap::from([(fingerprint, CredentialRecord::active(fingerprint, 1))]),
    };
    initial.upsert(teacher.clone()).unwrap();
    let provider = rustls::crypto::ring::default_provider();
    let mut teacher_roots = RootCertStore::empty();
    teacher_roots.add(teacher_der.clone()).unwrap();
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(teacher_roots),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()
    .unwrap();
    let server_key = CertifiedKey::from_der(
        vec![server_der.clone()],
        PrivatePkcs8KeyDer::from(service_cert.signing_key.serialize_der()).into(),
        &provider,
    )
    .unwrap();
    let server = Endpoint::server(
        enrolled_server_config_with_resolver(
            Arc::new(SingleCertAndKey::from(server_key)),
            verifier,
        )
        .unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let mut service_roots = RootCertStore::empty();
    service_roots.add(server_der).unwrap();
    let teacher_key = CertifiedKey::from_der(
        vec![teacher_der],
        PrivatePkcs8KeyDer::from(teacher_cert.signing_key.serialize_der()).into(),
        &provider,
    )
    .unwrap();
    let mut client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(
        enrolled_client_config(service_roots, Arc::new(SingleCertAndKey::from(teacher_key)))
            .unwrap(),
    );
    (server, client, teacher, initial)
}

fn run_case(kind: TeacherInteractionKind, change: PolicyChange, accepted_first: bool) {
    run_interaction(kind, change, accepted_first, None);
}

fn run_interaction(
    kind: TeacherInteractionKind,
    change: PolicyChange,
    accepted_first: bool,
    missing_reply: Option<MissingReply>,
) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        tokio::time::timeout(TEACHER_INTERACTION_COMPLETION_WAIT + Duration::from_secs(12), async {
            let (server, client, teacher, initial) = loopback_fixture(BTreeSet::from([
                Permission::SendTeacherMessage, Permission::OpenTarget,
            ]));
            let authorization = LiveAuthorizationStore::new(initial.clone());
            let principal = teacher.id;
            let fingerprint = *teacher.credentials.keys().next().unwrap();
            let permission = match kind {
                TeacherInteractionKind::Message => Permission::SendTeacherMessage,
                TeacherInteractionKind::OpenTarget => Permission::OpenTarget,
                TeacherInteractionKind::Unspecified => panic!("invalid test kind"),
            };
            let address = server.local_addr().unwrap();
            let (client_conn, server_conn) = tokio::try_join!(
                connect(&client, address, "classmesh.local"), accept(&server)
            ).unwrap();
            let concurrent = if matches!(missing_reply, Some(MissingReply::Silent)) {
                Some(tokio::try_join!(
                    connect(&client, address, "classmesh.local"), accept(&server)
                ).unwrap())
            } else {
                None
            };
            let (dispatch_tx, dispatch_rx) = mpsc::sync_channel(1);
            let teacher_interactions = TeacherInteractionDispatchChannels { tx: dispatch_tx };
            let input = InputDispatchState {
                channels: InputDispatchChannels {
                    event_tx: mpsc::sync_channel(1).0,
                    cleanup_tx: mpsc::sync_channel(1).0,
                    availability: Arc::new(AtomicU8::new(InputAvailability::Ready as u8)),
                },
                owner: Arc::new(AtomicU64::new(0)),
            };
            let system_actions = SystemActionDispatchChannels { tx: mpsc::sync_channel(1).0 };
            let clipboard_reads = ClipboardReadDispatchChannels { tx: mpsc::sync_channel(1).0 };
            let file_transfers = FileTransferDispatchChannels {
                tx: mpsc::sync_channel(1).0,
                pull_owner: FileTransferPullOwner::default(),
            };
            let media = FocusedMediaDispatchChannels {
                start_tx: mpsc::sync_channel(1).0,
                reconfigure_tx: mpsc::sync_channel(1).0,
                feedback_tx: mpsc::sync_channel(1).0,
                released_session_floor: Arc::new(AtomicU64::new(0)),
                owner: Arc::new(AtomicU64::new(0)),
            };
            let presentation_dispatch = PresentationDispatchChannels {
                key_install_tx: mpsc::sync_channel(1).0,
                key_clear_tx: mpsc::sync_channel(1).0,
                multicast_start_tx: mpsc::sync_channel(1).0,
                unicast_start_tx: mpsc::sync_channel(1).0,
            };
            let presentation_feedback = PresentationFeedbackBus::default();
            let worker_capabilities = WorkerCapabilityState::default();
            worker_capabilities.activate(1, 55, 1);
            let presentation = PresentationDispatchState::default();
            let capabilities = BTreeSet::from([Capability::TeacherMessage, Capability::OpenTarget]);
            let config = ServerHelloConfig {
                local_version: PROTOCOL_VERSION,
                local_capabilities: capabilities.clone(),
                control_session_id: 77,
            };
            let runtime = EstablishedSessionRuntime {
                authorization: &authorization, input: &input, system_actions: &system_actions,
                teacher_interactions: &teacher_interactions, clipboard_reads: &clipboard_reads,
                file_transfers: &file_transfers, media: &media, presentation_dispatch: &presentation_dispatch,
                presentation_feedback: &presentation_feedback, worker_capabilities: &worker_capabilities,
                admitted_worker: worker_capabilities.active_worker(), presentation: &presentation, multicast_interface: None,
            };
            let server_future = serve_fixture(&server_conn, &config, &initial, runtime);
            let concurrent_server_future = async {
                if let Some((_, connection)) = &concurrent {
                    let config = ServerHelloConfig {
                        control_session_id: 78,
                        local_version: PROTOCOL_VERSION,
                        local_capabilities: config.local_capabilities.clone(),
                    };
                    serve_fixture(connection, &config, &initial, runtime).await;
                }
            };
            let client_future = async {
                let mut channel = ControlChannel::open(&client_conn, DEFAULT_IO_TIMEOUT).await.unwrap();
                let hello = ControlHello {
                    principal_id: principal,
                    role: ControlRole::Teacher,
                    version: PROTOCOL_VERSION,
                    capabilities,
                    hostname: "terminal-auth-test".to_owned(),
                    app_version: "0.0.1".to_owned(),
                };
                let session = client_hello(&mut channel, &hello).await.unwrap();
                let action = match kind {
                    TeacherInteractionKind::Message => teacher_interaction_request::Action::Message(
                        TeacherMessage { text_utf8: "synthetic lesson".to_owned() }),
                    TeacherInteractionKind::OpenTarget => teacher_interaction_request::Action::OpenTarget(
                        OpenTarget { target: Some(open_target::Target::HttpsUrl("https://example.com/lesson".to_owned())) }),
                    TeacherInteractionKind::Unspecified => unreachable!(),
                };
                channel.send(&ControlEnvelope {
                    control_session_id: session.control_session_id,
                    sequence: 2,
                    protocol_version: Some(WireProtocolVersion {
                        major: u32::from(session.negotiated.version.major),
                        minor: u32::from(session.negotiated.version.minor),
                    }),
                    request_id: 91,
                    payload: Some(control_envelope::Payload::TeacherInteractionRequest(
                        TeacherInteractionRequest { action: Some(action) })),
                }).await.unwrap();
                let dispatch = tokio::time::timeout(Duration::from_secs(3), async {
                    loop {
                        match dispatch_rx.try_recv() {
                            Ok(value) => break value,
                            Err(mpsc::TryRecvError::Empty) => tokio::time::sleep(Duration::from_millis(2)).await,
                            Err(mpsc::TryRecvError::Disconnected) => panic!("dispatch queue closed"),
                        }
                    }
                }).await.unwrap();
                assert_eq!(dispatch.request_id, 91);
                if matches!(missing_reply, Some(MissingReply::DisconnectedBeforeCommit)) {
                    client_conn.close(0_u32.into(), b"fixture disconnect before commit");
                    dispatch.reply_tx.closed().await;
                    assert!(!dispatch.commit.try_commit(), "route teardown must cancel an uncommitted request");
                    assert!(matches!(dispatch_rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
                    return;
                }
                if matches!(missing_reply, Some(MissingReply::UncommittedTimeout)) {
                    let response = channel.receive().await.unwrap();
                    assert_eq!(response.request_id, 91);
                    assert!(matches!(response.payload, Some(control_envelope::Payload::TeacherInteractionResult(result))
                        if result.state == TeacherInteractionState::Failed as i32
                            && result.diagnostic == "teacher_interaction.service_timeout"));
                    assert!(!dispatch.commit.try_commit());
                    assert_heartbeat_ack(&mut channel, &session, 3).await;
                    client_conn.close(0_u32.into(), b"uncommitted deadline checked");
                    return;
                }
                assert!(dispatch.commit.try_commit());
                if accepted_first {
                    dispatch.reply_tx.send(TeacherInteractionDispatchOutcome::Result(TeacherInteractionResult {
                        kind: kind as i32, state: TeacherInteractionState::Accepted as i32, diagnostic: String::new(),
                    })).await.unwrap();
                    let accepted = channel.receive().await.unwrap();
                    assert_eq!(accepted.request_id, 91);
                    assert!(matches!(accepted.payload, Some(control_envelope::Payload::TeacherInteractionResult(r))
                        if r.state == TeacherInteractionState::Accepted as i32 && r.kind == kind as i32));
                    dispatch.reply_tx.send(TeacherInteractionDispatchOutcome::Result(TeacherInteractionResult {
                        kind: kind as i32, state: TeacherInteractionState::Accepted as i32, diagnostic: String::new(),
                    })).await.unwrap();
                    assert_heartbeat_ack(&mut channel, &session, 3).await;
                }
                if let Some(missing_reply) = missing_reply {
                    let mut concurrent_session = None;
                    let held_reply = match missing_reply {
                        MissingReply::Silent => {
                            assert_heartbeat_ack(&mut channel, &session, 3).await;
                            let (connection, _) = concurrent.as_ref().unwrap();
                            let mut channel = ControlChannel::open(connection, DEFAULT_IO_TIMEOUT).await.unwrap();
                            let session = client_hello(&mut channel, &hello).await.unwrap();
                            assert_eq!(session.control_session_id, 78);
                            assert_heartbeat_ack(&mut channel, &session, 2).await;
                            assert!(client_conn.close_reason().is_none());
                            concurrent_session = Some((connection, channel, session));
                            Some(dispatch.reply_tx)
                        }
                        MissingReply::Dropped | MissingReply::DroppedAfterAccepted => {
                            drop(dispatch.reply_tx);
                            None
                        }
                        MissingReply::DisconnectedBeforeCommit | MissingReply::UncommittedTimeout => unreachable!(),
                    };
                    let mut sequence = 4;
                    let mut concurrent_sequence = 3;
                    let closed = tokio::time::timeout(
                        TEACHER_INTERACTION_COMPLETION_WAIT + Duration::from_secs(2),
                        async {
                            if held_reply.is_none() {
                                return client_conn.closed().await;
                            }
                            loop {
                                tokio::select! {
                                    biased;
                                    closed = client_conn.closed() => break closed,
                                    _ = tokio::time::sleep(classmesh_control::DEFAULT_HEARTBEAT_INTERVAL) => {
                                        assert_heartbeat_ack(&mut channel, &session, sequence).await;
                                        sequence += 1;
                                        if let Some((_, channel, session)) = &mut concurrent_session {
                                            assert_heartbeat_ack(channel, session, concurrent_sequence).await;
                                            concurrent_sequence += 1;
                                        }
                                    }
                                }
                            }
                        },
                    )
                    .await
                    .expect("a committed interaction without a Worker result must retire its route");
                    assert!(matches!(closed, quinn::ConnectionError::ApplicationClosed(close)
                        if close.error_code == SERVICE_RECONNECT_CODE.into()
                            && close.reason.as_ref() == b"Teacher interaction result unknown"));
                    assert!(channel.receive().await.is_err(), "an unknown result must not be an ACK");
                    if let Some(reply) = held_reply {
                        reply.closed().await;
                        assert!(reply.try_send(TeacherInteractionDispatchOutcome::Result(
                            TeacherInteractionResult {
                                kind: kind as i32,
                                state: TeacherInteractionState::Completed as i32,
                                diagnostic: String::new(),
                            },
                        )).is_err(), "the retired correlation must reject late results");
                    }
                    assert!(dispatch.commit.is_committed());
                    assert!(!dispatch.commit.try_commit(), "the expired route must not reopen the commit");
                    assert!(matches!(dispatch_rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
                    if let Some((connection, mut channel, session)) = concurrent_session {
                        assert_heartbeat_ack(&mut channel, &session, concurrent_sequence).await;
                        connection.close(0_u32.into(), b"concurrent fixture finished");

                        let (reconnected, server_side) = tokio::try_join!(
                            connect(&client, address, "classmesh.local"), accept(&server)
                        ).unwrap();
                        let config = ServerHelloConfig {
                            control_session_id: 79,
                            local_version: PROTOCOL_VERSION,
                            local_capabilities: hello.capabilities.clone(),
                        };
                        tokio::join!(serve_fixture(&server_side, &config, &initial, runtime), async {
                            let mut channel = ControlChannel::open(&reconnected, DEFAULT_IO_TIMEOUT).await.unwrap();
                            let session = client_hello(&mut channel, &hello).await.unwrap();
                            assert_eq!(session.control_session_id, 79);
                            assert_heartbeat_ack(&mut channel, &session, 2).await;
                            assert!(matches!(dispatch_rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
                            reconnected.close(0_u32.into(), b"reconnect fixture finished");
                        });
                    }
                    return;
                }
                if !accepted_first && matches!(change, PolicyChange::Unchanged) {
                    dispatch.reply_tx.send(TeacherInteractionDispatchOutcome::Result(TeacherInteractionResult {
                        kind: TeacherInteractionKind::OpenTarget as i32,
                        state: TeacherInteractionState::Completed as i32,
                        diagnostic: String::new(),
                    })).await.unwrap();
                    // Withhold the matching reply until the control route handles a new frame.
                    assert_heartbeat_ack(&mut channel, &session, 3).await;
                    tokio::time::sleep(TEACHER_INTERACTION_REPLY_TIMEOUT + Duration::from_millis(20)).await;
                    assert_heartbeat_ack(&mut channel, &session, 4).await;
                }
                let mut changed = teacher;
                match change {
                    PolicyChange::Unchanged => {},
                    PolicyChange::Expired => changed.credentials.get_mut(&fingerprint).unwrap().expires_at_unix_ms = Some(unix_time_ms().unwrap()),
                    PolicyChange::Revoked => changed.credentials.get_mut(&fingerprint).unwrap().revoke(unix_time_ms().unwrap()),
                    PolicyChange::PermissionRemoved => { assert!(changed.permissions.remove(&permission)); },
                }
                let mut next = initial.clone();
                next.upsert(changed).unwrap();
                authorization.publish_if_version(1, next).unwrap();
                dispatch.reply_tx.send(TeacherInteractionDispatchOutcome::Result(TeacherInteractionResult {
                    kind: kind as i32, state: TeacherInteractionState::Completed as i32, diagnostic: String::new(),
                })).await.unwrap();
                let reply = channel.receive().await;
                if matches!(change, PolicyChange::Unchanged) {
                    let response = reply.unwrap();
                    assert_eq!(response.request_id, 91);
                    assert!(matches!(response.payload, Some(control_envelope::Payload::TeacherInteractionResult(r))
                        if r.state == TeacherInteractionState::Completed as i32 && r.kind == kind as i32));
                    client_conn.close(0_u32.into(), b"authorized test complete");
                } else {
                    assert!(reply.is_err(), "unauthorized Teacher received terminal result after {change:?}: {reply:?}");
                    let closed = client_conn.closed().await;
                    assert!(matches!(closed, quinn::ConnectionError::ApplicationClosed(close)
                        if close.reason.as_ref() == b"Teacher interaction authorization revoked"),
                        "expected explicit authorization retirement");
                }
            };
            tokio::join!(server_future, client_future, concurrent_server_future);
        }).await.expect("bounded actual Service loop");
    });
}

#[test]
fn terminal_interaction_rechecks_live_credential_and_exact_permission() {
    run_case(
        TeacherInteractionKind::Message,
        PolicyChange::Unchanged,
        true,
    );
    run_case(TeacherInteractionKind::Message, PolicyChange::Expired, true);
    run_case(TeacherInteractionKind::Message, PolicyChange::Revoked, true);
    run_case(
        TeacherInteractionKind::Message,
        PolicyChange::PermissionRemoved,
        true,
    );
    run_case(
        TeacherInteractionKind::OpenTarget,
        PolicyChange::PermissionRemoved,
        true,
    );
}

#[test]
fn immediate_interaction_result_rechecks_after_worker_wait() {
    run_case(
        TeacherInteractionKind::Message,
        PolicyChange::Unchanged,
        false,
    );
    run_case(
        TeacherInteractionKind::Message,
        PolicyChange::Expired,
        false,
    );
    run_case(
        TeacherInteractionKind::OpenTarget,
        PolicyChange::PermissionRemoved,
        false,
    );
}

#[test]
fn silent_committed_interaction_retires_actual_service_route() {
    run_interaction(
        TeacherInteractionKind::Message,
        PolicyChange::Unchanged,
        false,
        Some(MissingReply::Silent),
    );
}

#[test]
fn dropped_committed_interaction_retires_actual_service_route() {
    run_interaction(
        TeacherInteractionKind::Message,
        PolicyChange::Unchanged,
        false,
        Some(MissingReply::Dropped),
    );
}

#[test]
fn disconnected_interaction_cancels_uncommitted_work() {
    run_interaction(
        TeacherInteractionKind::Message,
        PolicyChange::Unchanged,
        false,
        Some(MissingReply::DisconnectedBeforeCommit),
    );
}

#[test]
fn lost_terminal_reply_after_accepted_retires_the_route() {
    run_interaction(
        TeacherInteractionKind::Message,
        PolicyChange::Unchanged,
        true,
        Some(MissingReply::DroppedAfterAccepted),
    );
}

#[test]
fn teacher_admission_expiry_cancels_before_commit_on_actual_route() {
    run_interaction(
        TeacherInteractionKind::Message,
        PolicyChange::Unchanged,
        false,
        Some(MissingReply::UncommittedTimeout),
    );
}

#[derive(Clone, Copy)]
enum MediaOfferKind {
    Focused,
    PresentationUnicast,
    PresentationMulticast,
}

async fn fixture_send(
    channel: &mut ControlChannel,
    session: &EstablishedControlSession,
    sequence: u64,
    payload: control_envelope::Payload,
) {
    fixture_send_correlated(channel, session, sequence, sequence, payload).await;
}

async fn fixture_send_correlated(
    channel: &mut ControlChannel,
    session: &EstablishedControlSession,
    sequence: u64,
    request_id: u64,
    payload: control_envelope::Payload,
) {
    channel
        .send(&ControlEnvelope {
            control_session_id: session.control_session_id,
            sequence,
            request_id,
            protocol_version: Some(WireProtocolVersion {
                major: u32::from(session.negotiated.version.major),
                minor: u32::from(session.negotiated.version.minor),
            }),
            payload: Some(payload),
        })
        .await
        .unwrap();
}

async fn fixture_dispatch<T>(rx: &mpsc::Receiver<T>) -> T {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match rx.try_recv() {
                Ok(value) => return value,
                Err(mpsc::TryRecvError::Empty) => {
                    tokio::time::sleep(Duration::from_millis(2)).await
                }
                Err(mpsc::TryRecvError::Disconnected) => panic!("fixture dispatch queue closed"),
            }
        }
    })
    .await
    .expect("the established loop must dispatch the authorized fixture")
}

#[derive(Clone, Copy)]
enum MediaReplyCase {
    Silent,
    Dropped,
    Delayed,
    Disconnected,
    Revoked,
    WorkerReplaced,
    Stopped,
    KeyRevoked,
    KeyDisconnected,
}

fn run_media_fixture(kind: MediaOfferKind, reply_case: MediaReplyCase) {
    use classmesh_control::stream::{
        UDP_UNICAST_PARAMETERS_VERSION, udp_multicast_transport_parameters,
    };
    use classmesh_protocol::control_wire::{
        PresentationKeyGrant, PresentationStart, PresentationStop, StreamOffer, VideoCodec,
        VideoProfile, control_envelope::Payload,
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (server, client, teacher, initial) = loopback_fixture(BTreeSet::from([
            Permission::ViewInteractive, Permission::StartPresentation,
        ]));
        let address = server.local_addr().unwrap();
        let (client_conn, server_conn) = tokio::try_join!(
            connect(&client, address, "classmesh.local"), accept(&server)
        ).unwrap();
        let authorization = LiveAuthorizationStore::new(initial.clone());
        let input = InputDispatchState {
            channels: InputDispatchChannels {
                event_tx: mpsc::sync_channel(1).0,
                cleanup_tx: mpsc::sync_channel(1).0,
                availability: Arc::new(AtomicU8::new(InputAvailability::Ready as u8)),
            },
            owner: Arc::new(AtomicU64::new(0)),
        };
        let system_actions = SystemActionDispatchChannels { tx: mpsc::sync_channel(1).0 };
        let teacher_interactions = TeacherInteractionDispatchChannels { tx: mpsc::sync_channel(1).0 };
        let clipboard_reads = ClipboardReadDispatchChannels { tx: mpsc::sync_channel(1).0 };
        let file_transfers = FileTransferDispatchChannels {
            tx: mpsc::sync_channel(1).0,
            pull_owner: FileTransferPullOwner::default(),
        };
        let (start_tx, focused_rx) = mpsc::sync_channel(1);
        let media = FocusedMediaDispatchChannels {
            start_tx,
            reconfigure_tx: mpsc::sync_channel(1).0,
            feedback_tx: mpsc::sync_channel(1).0,
            released_session_floor: Arc::new(AtomicU64::new(0)),
            owner: Arc::new(AtomicU64::new(0)),
        };
        let (key_install_tx, key_rx) = mpsc::sync_channel(1);
        let (key_clear_tx, key_clear_rx) = mpsc::sync_channel(1);
        let (multicast_start_tx, multicast_rx) = mpsc::sync_channel(1);
        let (unicast_start_tx, unicast_rx) = mpsc::sync_channel(1);
        let presentation_dispatch = PresentationDispatchChannels {
            key_install_tx, key_clear_tx, multicast_start_tx, unicast_start_tx,
        };
        let presentation_feedback = PresentationFeedbackBus::default();
        let worker_capabilities = WorkerCapabilityState::default();
        worker_capabilities.activate(1, 55, 1);
        let presentation = PresentationDispatchState::default();
        let capabilities = BTreeSet::from([
            Capability::TeacherPresentation, Capability::SframeGroupMedia,
            Capability::UdpUnicast, Capability::UdpMulticast,
        ]);
        let config = ServerHelloConfig {
            local_version: PROTOCOL_VERSION,
            local_capabilities: capabilities.clone(),
            control_session_id: 77,
        };
        let runtime = EstablishedSessionRuntime {
            authorization: &authorization, input: &input, system_actions: &system_actions,
            teacher_interactions: &teacher_interactions, clipboard_reads: &clipboard_reads,
            file_transfers: &file_transfers, media: &media, presentation_dispatch: &presentation_dispatch,
            presentation_feedback: &presentation_feedback, worker_capabilities: &worker_capabilities,
            admitted_worker: worker_capabilities.active_worker(), presentation: &presentation,
            multicast_interface: Some(Ipv4Addr::new(192, 0, 2, 1)),
        };
        let service = serve_fixture(&server_conn, &config, &initial, runtime);
        let client_fixture = async {
            let hello = ControlHello {
                principal_id: teacher.id, role: ControlRole::Teacher, version: PROTOCOL_VERSION,
                capabilities, hostname: "media-start-fixture".into(), app_version: "0.0.1".into(),
            };
            let mut channel = ControlChannel::open(&client_conn, DEFAULT_IO_TIMEOUT).await.unwrap();
            let session = client_hello(&mut channel, &hello).await.unwrap();
            let presentation = !matches!(kind, MediaOfferKind::Focused);
            let stream_id = 7;
            let mut sequence = 2;
            if presentation {
                fixture_send(&mut channel, &session, sequence, Payload::PresentationStart(PresentationStart {
                    presentation_id: 42, stream_id,
                })).await;
                assert!(matches!(channel.receive().await.unwrap().payload, Some(Payload::PresentationStatus(status))
                    if status.state == WirePresentationState::Starting as i32));
                sequence += 1;
                fixture_send(&mut channel, &session, sequence, Payload::PresentationKeyGrant(PresentationKeyGrant {
                    presentation_id: 42, stream_id, epoch: 1, key_material: vec![7; 32],
                })).await;
                let key = fixture_dispatch(&key_rx).await;
                if matches!(reply_case, MediaReplyCase::KeyRevoked) {
                    let mut teacher = teacher.clone();
                    assert!(teacher.permissions.remove(&Permission::StartPresentation));
                    let mut updated = initial.clone();
                    updated.upsert(teacher).unwrap();
                    authorization.publish_if_version(1, updated).unwrap();
                    key.reply_tx.send(Ok(key.install.binding())).unwrap();
                    assert!(channel.receive().await.is_err(), "revoked Teacher must receive no key ACK");
                    assert!(matches!(client_conn.closed().await, quinn::ConnectionError::ApplicationClosed(close)
                        if close.reason.as_ref() == b"presentation key authorization revoked"));
                    return;
                }
                key.reply_tx.send(Ok(key.install.binding())).unwrap();
                if matches!(reply_case, MediaReplyCase::KeyDisconnected) {
                    server_conn.close(0_u32.into(), b"fixture closed with key ACK queued");
                    assert!(channel.receive().await.is_err());
                    return;
                }
                assert!(matches!(channel.receive().await.unwrap().payload, Some(Payload::PresentationKeyAck(_))));
                sequence += 1;
            }
            let (transport, transport_parameters) = match kind {
                MediaOfferKind::PresentationMulticast => (WireMediaTransport::UdpMulticast,
                    udp_multicast_transport_parameters(Ipv4Addr::new(239, 10, 20, 30), 50_000).unwrap().to_vec()),
                _ => (WireMediaTransport::UdpUnicast, vec![UDP_UNICAST_PARAMETERS_VERSION, 0xc3, 0x50]),
            };
            let offer = StreamOffer {
                stream_id,
                kind: if presentation { WireStreamKind::TeacherPresentation } else { WireStreamKind::Interactive } as i32,
                transport: transport as i32,
                profile: Some(VideoProfile { width: 1280, height: 720, fps: 30, bitrate_kbps: 2_500, codec: VideoCodec::H264 as i32 }),
                transport_parameters,
            };
            fixture_send(&mut channel, &session, sequence, Payload::StreamOffer(offer.clone())).await;
            let (commit, mut reply) = match kind {
                MediaOfferKind::Focused => {
                    let dispatch = fixture_dispatch(&focused_rx).await;
                    (dispatch.commit, dispatch.reply_tx)
                }
                MediaOfferKind::PresentationUnicast => {
                    let dispatch = fixture_dispatch(&unicast_rx).await;
                    (dispatch.commit, dispatch.reply_tx)
                }
                MediaOfferKind::PresentationMulticast => {
                    let dispatch = fixture_dispatch(&multicast_rx).await;
                    (dispatch.commit, dispatch.reply_tx)
                }
            };
            assert!(commit.try_commit());
            match reply_case {
                MediaReplyCase::Silent => {
                    let mut heartbeat_sequence = sequence + 1;
                    let closed = tokio::time::timeout(Duration::from_secs(20), async {
                        loop {
                            tokio::select! {
                                biased;
                                cause = client_conn.closed() => break cause,
                                _ = tokio::time::sleep(DEFAULT_HEARTBEAT_INTERVAL) => {
                                    assert_heartbeat_ack(&mut channel, &session, heartbeat_sequence).await;
                                    heartbeat_sequence += 1;
                                }
                            }
                        }
                    }).await.expect("a committed media start with a silent dispatcher must have a control-side bound");
                    assert!(matches!(closed, quinn::ConnectionError::ApplicationClosed(close)
                        if close.reason.as_ref() == b"media start result unknown" && close.error_code == SERVICE_RECONNECT_CODE.into()));
                    assert!(channel.receive().await.is_err(), "unknown startup must emit no StreamAnswer");
                    assert!(reply.send(Ok(())).is_err(), "the retired route must ignore late confirmation");
                    assert!(!commit.try_commit());
                }
                MediaReplyCase::Dropped => {
                    drop(reply);
                    assert!(channel.receive().await.is_err(), "a dropped committed reply has no known result");
                    let closed = client_conn.closed().await;
                    assert!(matches!(closed, quinn::ConnectionError::ApplicationClosed(close)
                        if close.reason.as_ref() == b"media start result unknown"));
                }
                MediaReplyCase::Delayed => {
                    fixture_send_correlated(&mut channel, &session, sequence + 1, sequence, Payload::StreamOffer(offer)).await;
                    assert_heartbeat_ack(&mut channel, &session, sequence + 2).await;
                    tokio::time::sleep(MEDIA_START_ADMISSION_TIMEOUT + Duration::from_millis(40)).await;
                    reply.send(Ok(())).unwrap();
                    let answer = channel.receive().await.unwrap();
                    assert_eq!(answer.request_id, sequence);
                    assert!(matches!(answer.payload, Some(Payload::StreamAnswer(answer)) if answer.accepted && answer.stream_id == stream_id));
                    assert_heartbeat_ack(&mut channel, &session, sequence + 3).await;
                    client_conn.close(0_u32.into(), b"confirmed media fixture complete");
                }
                MediaReplyCase::Disconnected => {
                    client_conn.close(0_u32.into(), b"media fixture disconnected");
                    reply.closed().await;
                    assert!(reply.send(Ok(())).is_err());
                }
                MediaReplyCase::Revoked => {
                    let mut teacher = teacher.clone();
                    assert!(teacher.permissions.remove(&Permission::StartPresentation));
                    let mut updated = initial.clone();
                    updated.upsert(teacher).unwrap();
                    authorization.publish_if_version(1, updated).unwrap();
                    reply.send(Ok(())).unwrap();
                    assert!(channel.receive().await.is_err(), "revoked Teacher must receive no StreamAnswer");
                    assert!(matches!(client_conn.closed().await, quinn::ConnectionError::ApplicationClosed(close)
                        if close.reason.as_ref() == b"media start authorization revoked"));
                }
                MediaReplyCase::WorkerReplaced => {
                    worker_capabilities.activate(2, 56, 1);
                    assert!(channel.receive().await.is_err());
                    assert!(reply.send(Ok(())).is_err(), "the stale Worker result must be dropped");
                }
                MediaReplyCase::KeyRevoked | MediaReplyCase::KeyDisconnected =>
                    unreachable!("key case ends before the media offer"),
                MediaReplyCase::Stopped => {
                    fixture_send(&mut channel, &session, sequence + 1, Payload::PresentationStop(PresentationStop {
                        presentation_id: 42,
                    })).await;
                    let status = channel.receive().await.unwrap();
                    assert_eq!(status.request_id, sequence + 1);
                    assert!(matches!(status.payload, Some(Payload::PresentationStatus(status))
                        if status.state == WirePresentationState::Stopped as i32));
                    assert!(reply.send(Ok(())).is_err());
                    assert_heartbeat_ack(&mut channel, &session, sequence + 2).await;
                    client_conn.close(0_u32.into(), b"stop fixture finished");
                }
            }
            assert!(matches!(focused_rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
            assert!(matches!(unicast_rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
            assert!(matches!(multicast_rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
        };
        tokio::time::timeout(Duration::from_secs(28), async { tokio::join!(service, client_fixture); })
            .await.expect("bounded loopback fixture");
        if matches!(kind, MediaOfferKind::Focused) {
            assert!(!media.is_owner(77));
            assert_eq!(media.released_session_floor.load(Ordering::Acquire), 77);
        } else {
            assert!(presentation.owner().is_none());
            let key = key_clear_rx.try_recv().expect("exact key must be queued for clear");
            assert_eq!((key.control_session_id, key.presentation_id, key.stream_id, key.epoch), (77, 42, 7, 1));
        }
        if matches!(reply_case, MediaReplyCase::Silent) && matches!(kind, MediaOfferKind::Focused) {
            let recovered_config = ServerHelloConfig {
                local_version: config.local_version,
                local_capabilities: config.local_capabilities.clone(),
                control_session_id: 78,
            };
            let (reconnected, server_side) = tokio::try_join!(
                connect(&client, address, "classmesh.local"), accept(&server)
            ).unwrap();
            tokio::join!(serve_fixture(&server_side, &recovered_config, &initial, runtime), async {
                let mut channel = ControlChannel::open(&reconnected, DEFAULT_IO_TIMEOUT).await.unwrap();
                let session = client_hello(&mut channel, &ControlHello {
                    principal_id: teacher.id, role: ControlRole::Teacher, version: PROTOCOL_VERSION,
                    capabilities: config.local_capabilities, hostname: "media-reconnect-fixture".into(), app_version: "0.0.1".into(),
                }).await.unwrap();
                assert_eq!(session.control_session_id, 78);
                assert_heartbeat_ack(&mut channel, &session, 2).await;
                assert!(matches!(focused_rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
                reconnected.close(0_u32.into(), b"fresh route checked");
            });
        }
    });
}

#[test]
fn focused_start_silent_dispatch_retires_established_route() {
    run_media_fixture(MediaOfferKind::Focused, MediaReplyCase::Silent);
}

#[test]
fn unicast_start_silent_dispatch_retires_established_route() {
    run_media_fixture(MediaOfferKind::PresentationUnicast, MediaReplyCase::Silent);
}

#[test]
fn multicast_start_silent_dispatch_retires_established_route() {
    run_media_fixture(
        MediaOfferKind::PresentationMulticast,
        MediaReplyCase::Silent,
    );
}

#[test]
fn media_starts_preserve_real_delayed_replies_and_ignore_duplicate_dispatch() {
    for kind in [
        MediaOfferKind::Focused,
        MediaOfferKind::PresentationUnicast,
        MediaOfferKind::PresentationMulticast,
    ] {
        run_media_fixture(kind, MediaReplyCase::Delayed);
    }
}

#[test]
fn media_start_dropped_committed_reply_has_no_stream_answer() {
    run_media_fixture(MediaOfferKind::Focused, MediaReplyCase::Dropped);
}

#[test]
fn presentation_start_disconnect_releases_session_and_key() {
    run_media_fixture(
        MediaOfferKind::PresentationUnicast,
        MediaReplyCase::Disconnected,
    );
}

#[test]
fn presentation_start_rechecks_exact_permission_before_answer() {
    run_media_fixture(
        MediaOfferKind::PresentationMulticast,
        MediaReplyCase::Revoked,
    );
}

#[test]
fn presentation_start_ignores_result_after_worker_generation_changes() {
    run_media_fixture(
        MediaOfferKind::PresentationUnicast,
        MediaReplyCase::WorkerReplaced,
    );
}

#[test]
fn presentation_stop_retires_pending_start_without_blocking_control() {
    run_media_fixture(
        MediaOfferKind::PresentationMulticast,
        MediaReplyCase::Stopped,
    );
}

#[test]
fn presentation_key_ack_rechecks_permission_after_worker_install() {
    run_media_fixture(
        MediaOfferKind::PresentationUnicast,
        MediaReplyCase::KeyRevoked,
    );
}

#[test]
fn confirmed_key_is_cleared_when_route_closes_before_ack_delivery() {
    run_media_fixture(
        MediaOfferKind::PresentationUnicast,
        MediaReplyCase::KeyDisconnected,
    );
}
