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
            let service_cert = generate_simple_self_signed(vec!["classmesh.local".to_owned()]).unwrap();
            let teacher_cert = generate_simple_self_signed(vec!["teacher.classmesh".to_owned()]).unwrap();
            let teacher_der = CertificateDer::from(teacher_cert.cert);
            let server_der = CertificateDer::from(service_cert.cert);
            let fingerprint = CredentialFingerprint(Sha256::digest(teacher_der.as_ref()).into());
            let principal = PrincipalId([77; 32]);
            let mut initial = AuthorizationStore::default();
            let permission = match kind {
                TeacherInteractionKind::Message => Permission::SendTeacherMessage,
                TeacherInteractionKind::OpenTarget => Permission::OpenTarget,
                TeacherInteractionKind::Unspecified => panic!("invalid test kind"),
            };
            let teacher = Principal {
                id: principal,
                kind: PrincipalKind::Teacher,
                enabled: true,
                permissions: BTreeSet::from([Permission::SendTeacherMessage, Permission::OpenTarget]),
                credentials: BTreeMap::from([(fingerprint, CredentialRecord::active(fingerprint, 1))]),
            };
            initial.upsert(teacher.clone()).unwrap();
            let authorization = LiveAuthorizationStore::new(initial.clone());
            let provider = rustls::crypto::ring::default_provider();
            let mut teacher_roots = RootCertStore::empty();
            teacher_roots.add(teacher_der.clone()).unwrap();
            let verifier = WebPkiClientVerifier::builder_with_provider(
                Arc::new(teacher_roots), Arc::new(rustls::crypto::ring::default_provider()),
            ).build().unwrap();
            let server_key = CertifiedKey::from_der(
                vec![server_der.clone()],
                PrivatePkcs8KeyDer::from(service_cert.signing_key.serialize_der()).into(),
                &provider,
            ).unwrap();
            let server = Endpoint::server(
                enrolled_server_config_with_resolver(Arc::new(SingleCertAndKey::from(server_key)), verifier).unwrap(),
                "127.0.0.1:0".parse().unwrap(),
            ).unwrap();
            let mut service_roots = RootCertStore::empty();
            service_roots.add(server_der).unwrap();
            let teacher_key = CertifiedKey::from_der(
                vec![teacher_der],
                PrivatePkcs8KeyDer::from(teacher_cert.signing_key.serialize_der()).into(),
                &provider,
            ).unwrap();
            let mut client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            client.set_default_client_config(enrolled_client_config(
                service_roots, Arc::new(SingleCertAndKey::from(teacher_key)),
            ).unwrap());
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
                admitted_worker: Some(1), presentation: &presentation, multicast_interface: None,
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
                        MissingReply::DisconnectedBeforeCommit => unreachable!(),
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
