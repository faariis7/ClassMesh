//! Real enrolled Service loop over ephemeral localhost mTLS. The source
//! dispatch is simulated; no real file, installed Service or external peer.
use super::*;
use classmesh_control::ControlHello;
use classmesh_control::handshake::client_hello;
use classmesh_control::quic::{accept, connect, enrolled_client_config};
use classmesh_protocol::ControlRole;
use classmesh_protocol::control_wire::{FileDestinationPolicy, FileSourcePolicy};
use classmesh_security::{CredentialFingerprint, CredentialRecord, Principal, PrincipalKind};
use rcgen::generate_simple_self_signed;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scenario {
    Authorized,
    RevokeBeforeAccept,
    RevokeDuringAccept,
    RevokeBeforeProgress,
    RevokeDuringProgress,
    ExpireDuringOffer,
    RevokeDuringOffer,
    TerminalCleanup,
}

async fn next_dispatch(rx: &mpsc::Receiver<FileTransferDispatch>) -> FileTransferDispatch {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match rx.try_recv() {
                Ok(value) => break value,
                Err(mpsc::TryRecvError::Empty) => {
                    tokio::time::sleep(Duration::from_millis(2)).await
                }
                Err(mpsc::TryRecvError::Disconnected) => panic!("dispatch queue closed"),
            }
        }
    })
    .await
    .expect("bounded file dispatch")
}

async fn require_retirement(
    reply: Result<ControlEnvelope, ControlTransportError>,
    connection: &quinn::Connection,
    scenario: Scenario,
) {
    assert!(
        reply.is_err(),
        "revoked file receiver got a response in {scenario:?}"
    );
    let closed = connection.closed().await;
    assert!(
        matches!(closed, quinn::ConnectionError::ApplicationClosed(close)
        if close.reason.as_ref() == b"file pull authorization revoked"),
        "expected explicit authorization retirement"
    );
}

fn run_case(scenario: Scenario) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(12), async {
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
                permissions: BTreeSet::from([Permission::ReceiveFile, Permission::SendFile]),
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
            let teacher_interactions = TeacherInteractionDispatchChannels { tx: mpsc::sync_channel(1).0 };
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
            let (file_tx, file_rx) = mpsc::sync_channel(1);
            let file_transfers = FileTransferDispatchChannels {
                tx: file_tx,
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
            let capabilities = BTreeSet::from([Capability::FileTransfer]);
            let config = ServerHelloConfig {
                local_version: PROTOCOL_VERSION,
                local_capabilities: capabilities.clone(),
                control_session_id: 77,
            };
            let server_future = async {
                let mut channel = ControlChannel::accept(&server_conn, DEFAULT_IO_TIMEOUT).await.unwrap();
                let (session, peer) = server_hello_enrolled(
                    &server_conn, &mut channel, &config, &initial, unix_time_ms().unwrap(),
                ).await.unwrap();
                run_established_session(
                    &server_conn, channel, &session, peer,
                    EstablishedSessionRuntime {
                        authorization: &authorization, input: &input, system_actions: &system_actions,
                        teacher_interactions: &teacher_interactions, clipboard_reads: &clipboard_reads,
                        file_transfers: &file_transfers, media: &media, presentation_dispatch: &presentation_dispatch,
                        presentation_feedback: &presentation_feedback, worker_capabilities: &worker_capabilities,
                        admitted_worker: worker_capabilities.active_worker(), presentation: &presentation, multicast_interface: None,
                    }
                ).await;
            };
            let client_future = async {
                let mut channel = ControlChannel::open(&client_conn, DEFAULT_IO_TIMEOUT).await.unwrap();
                let hello = ControlHello {
                    principal_id: principal, role: ControlRole::Teacher, version: PROTOCOL_VERSION,
                    capabilities, hostname: "synthetic-file-auth".to_owned(), app_version: "0.0.1".to_owned(),
                };
                let session = client_hello(&mut channel, &hello).await.unwrap();
                let id = vec![6;16];
                let envelope = |sequence, payload| ControlEnvelope {
                    control_session_id: session.control_session_id, sequence, request_id: 91,
                    protocol_version: Some(WireProtocolVersion {
                        major: u32::from(session.negotiated.version.major),
                        minor: u32::from(session.negotiated.version.minor),
                    }), payload: Some(payload),
                };
                let revoke = |expired: bool| {
                    let mut changed = teacher.clone();
                    if expired {
                        changed.credentials.get_mut(&fingerprint).unwrap().expires_at_unix_ms = Some(unix_time_ms().unwrap());
                    } else {
                        assert!(changed.permissions.remove(&Permission::ReceiveFile));
                        assert!(changed.permissions.contains(&Permission::SendFile));
                    }
                    let mut next = initial.clone();
                    next.upsert(changed).unwrap();
                    authorization.publish_if_version(1, next).unwrap();
                };
                channel.send(&envelope(2, control_envelope::Payload::FileTransferPullRequest(FileTransferPullRequest {
                    transfer_id: id.clone(), source_id: vec![5;16], source: FileSourcePolicy::AppOutbox as i32,
                }))).await.unwrap();
                let dispatch = next_dispatch(&file_rx).await;
                assert_eq!(dispatch.request_id, 91);
                assert!(matches!(dispatch.payload(), FileTransferDispatchPayload::PullRequest(_)));
                assert!(dispatch.commit.try_commit());
                if matches!(scenario, Scenario::ExpireDuringOffer | Scenario::RevokeDuringOffer) {
                    revoke(scenario == Scenario::ExpireDuringOffer);
                }
                let offer = FileTransferOffer {
                    transfer_id: id.clone(), filename: "synthetic.bin".to_owned(), total_size: 6,
                    sha256: Sha256::digest(b"abcdef").to_vec(), destination: FileDestinationPolicy::AppInbox as i32,
                };
                dispatch.reply_tx.send(FileTransferDispatchOutcome::Outbound(FileTransferOutboundPayload::Offer(offer.clone()))).unwrap();
                let reply = channel.receive().await;
                if matches!(scenario, Scenario::ExpireDuringOffer | Scenario::RevokeDuringOffer) {
                    require_retirement(reply, &client_conn, scenario).await;
                    return;
                }
                let response = reply.unwrap();
                assert_eq!(response.request_id, 91);
                assert_eq!(response.payload, Some(control_envelope::Payload::FileTransferOffer(offer)));

                if matches!(scenario, Scenario::RevokeBeforeAccept | Scenario::TerminalCleanup) {
                    revoke(false);
                }
                let state = if scenario == Scenario::TerminalCleanup { FileTransferState::Cancelled } else { FileTransferState::Accepted };
                channel.send(&envelope(3, control_envelope::Payload::FileTransferStatus(FileTransferStatus {
                    transfer_id: id.clone(), state: state as i32, next_offset: 0, diagnostic: String::new(),
                }))).await.unwrap();

                if scenario == Scenario::RevokeBeforeAccept {
                    let reply = tokio::select! {
                        r = channel.receive() => r,
                        _ = next_dispatch(&file_rx) => panic!("revoked Accepted reached source dispatcher"),
                    };
                    require_retirement(reply, &client_conn, scenario).await;
                    return;
                }
                let dispatch = next_dispatch(&file_rx).await;
                assert_eq!(dispatch.request_id, 91);
                assert!(matches!(dispatch.payload(), FileTransferDispatchPayload::Status(s) if s.state == state as i32));
                assert!(dispatch.commit.try_commit());
                if scenario == Scenario::TerminalCleanup {
                    dispatch.reply_tx.send(FileTransferDispatchOutcome::NoResponse).unwrap();
                    client_conn.close(0_u32.into(), b"cleanup routed");
                    return;
                }
                if scenario == Scenario::RevokeDuringAccept { revoke(false); }
                let chunk = FileTransferChunk {transfer_id: id.clone(),offset:0,content:b"abc".to_vec()};
                dispatch.reply_tx.send(FileTransferDispatchOutcome::Outbound(FileTransferOutboundPayload::Chunk(chunk.clone()))).unwrap();
                let reply = channel.receive().await;
                if scenario == Scenario::RevokeDuringAccept {
                    require_retirement(reply, &client_conn, scenario).await;
                    return;
                }
                let response=reply.unwrap();
                assert_eq!(response.request_id,91);
                assert_eq!(response.payload,Some(control_envelope::Payload::FileTransferChunk(chunk)));

                // A real continuation ACK, after receiving the first chunk.
                if scenario == Scenario::RevokeBeforeProgress { revoke(false); }
                channel.send(&envelope(4, control_envelope::Payload::FileTransferStatus(FileTransferStatus {
                    transfer_id: id.clone(), state: FileTransferState::Progress as i32,
                    next_offset: 3, diagnostic: String::new(),
                }))).await.unwrap();
                if scenario == Scenario::RevokeBeforeProgress {
                    let reply = tokio::select! {
                        r = channel.receive() => r,
                        _ = next_dispatch(&file_rx) => panic!("revoked Progress reached source dispatcher"),
                    };
                    require_retirement(reply, &client_conn, scenario).await;
                    return;
                }
                let dispatch = next_dispatch(&file_rx).await;
                assert_eq!(dispatch.request_id, 91);
                assert!(matches!(dispatch.payload(), FileTransferDispatchPayload::Status(s)
                    if s.state == FileTransferState::Progress as i32 && s.next_offset == 3));
                assert!(dispatch.commit.try_commit());
                if scenario == Scenario::RevokeDuringProgress { revoke(false); }
                let chunk = FileTransferChunk {transfer_id: id.clone(),offset:3,content:b"def".to_vec()};
                dispatch.reply_tx.send(FileTransferDispatchOutcome::Outbound(FileTransferOutboundPayload::Chunk(chunk.clone()))).unwrap();
                let reply=channel.receive().await;
                if scenario == Scenario::RevokeDuringProgress {
                    require_retirement(reply, &client_conn, scenario).await;
                    return;
                }
                let response=reply.unwrap();
                assert_eq!(response.request_id,91);
                assert_eq!(response.payload,Some(control_envelope::Payload::FileTransferChunk(chunk)));
                client_conn.close(0_u32.into(),b"authorized test complete");
            };
            tokio::join!(server_future, client_future);
        }).await.expect("bounded actual Service loop");
    });
}

#[test]
fn file_pull_authorization_keeps_valid_offer_and_chunk_and_routes_terminal_cleanup() {
    run_case(Scenario::Authorized);
    run_case(Scenario::TerminalCleanup);
}

#[test]
fn file_pull_authorization_denies_offer_after_expiry_or_permission_removal() {
    run_case(Scenario::ExpireDuringOffer);
    run_case(Scenario::RevokeDuringOffer);
}

#[test]
fn file_pull_authorization_denies_accepted_and_progress_before_or_after_dispatch() {
    run_case(Scenario::RevokeBeforeAccept);
    run_case(Scenario::RevokeDuringAccept);
    run_case(Scenario::RevokeBeforeProgress);
    run_case(Scenario::RevokeDuringProgress);
}
