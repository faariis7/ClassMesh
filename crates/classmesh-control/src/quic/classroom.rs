//! Local, certificate-authenticated control transport qualification.
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, UdpSocket as StdUdpSocket};
use std::time::Instant;

use classmesh_network::impairment::{ImpairmentConfig, ImpairmentDecision, ImpairmentEngine};
use classmesh_protocol::control_wire::{
    PresentationStart, PresentationState, PresentationStatus, PresentationStop,
    control_envelope::Payload,
};
use tokio::net::UdpSocket;
use tokio::task::JoinSet;

use super::tests::{TestResult, enrolled_loopback_endpoints, heartbeat, heartbeat_ack};
use super::*;

const STUDENTS: u64 = 30;
const RELAY_CAPACITY: usize = 1_024;
const RELAY_LATENCY_US: u64 = 8_000;
const IMPAIRMENT: ImpairmentConfig = ImpairmentConfig {
    loss_basis_points: 300,
    reorder_basis_points: 1500,
    jitter_max_us: 12_000,
    reorder_extra_delay_us: 25_000,
    seed: 31,
};

#[derive(Clone, Copy)]
struct Workload {
    cycles: u64,
    rounds: u64,
    spacing: Duration,
    presentation: bool,
}

#[derive(Default)]
struct Samples {
    setup: Vec<u128>,
    control: Vec<u128>,
    presentation: Vec<u128>,
}

#[derive(Default)]
struct RelayStats {
    forwarded: u64,
    overtaken: u64,
    overflow: u64,
    peak: usize,
    largest_sent: [u64; 2],
}

async fn relay(
    front: UdpSocket,
    back: UdpSocket,
    expected_client: SocketAddr,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
) -> TestResult {
    let started = Instant::now();
    let mut engine = ImpairmentEngine::new(IMPAIRMENT)?;
    let mut stats = RelayStats::default();
    let mut pending = BTreeMap::<(u64, u64), (usize, Vec<u8>)>::new();
    let mut buffers = [vec![0; 65_536], vec![0; 65_536]];
    let [from_client, from_server] = &mut buffers;
    let mut shutting_down = false;
    while !shutting_down || !pending.is_empty() {
        let deadline = pending
            .first_key_value()
            .map(|(&(due, _), _)| due)
            .unwrap_or_default();
        let (direction, length) = tokio::select! {
            packet = front.recv_from(from_client), if !shutting_down => {
                let (length, source) = packet?;
                if source != expected_client {
                    continue;
                }
                (0, length)
            }
            length = back.recv(from_server), if !shutting_down => (1, length?),
            () = tokio::time::sleep_until(
                tokio::time::Instant::from_std(
                    started + Duration::from_micros(deadline)
                )
            ), if !pending.is_empty() => {
                let ((_, ordinal), (direction, data)) = pending.pop_first().unwrap();
                if direction == 0 {
                    back.send(&data).await?;
                } else {
                    front.send_to(&data, expected_client).await?;
                }
                stats.forwarded += 1;
                stats.overtaken += u64::from(ordinal < stats.largest_sent[direction]);
                stats.largest_sent[direction] = stats.largest_sent[direction].max(ordinal);
                continue;
            }
            _ = &mut shutdown, if !shutting_down => {
                shutting_down = true;
                continue;
            }
        };
        let now = u64::try_from(started.elapsed().as_micros())? + RELAY_LATENCY_US;
        if let ImpairmentDecision::DeliverAt { due_us, .. } = engine.plan(now) {
            if pending.len() == RELAY_CAPACITY {
                stats.overflow += 1;
            } else {
                let buffer = if direction == 0 {
                    &*from_client
                } else {
                    &*from_server
                };
                pending.insert(
                    (due_us, engine.packets_seen()),
                    (direction, buffer[..length].to_vec()),
                );
                stats.peak = stats.peak.max(pending.len());
            }
        }
    }
    println!(
        "classroom_relay seed={} received={} forwarded={} loss={} delayed_for_reorder={} overtaken={} overflow={} peak_queue={} queued_at_shutdown={}",
        IMPAIRMENT.seed,
        engine.packets_seen(),
        stats.forwarded,
        engine.packets_dropped(),
        engine.packets_reordered(),
        stats.overtaken,
        stats.overflow,
        stats.peak,
        pending.len(),
    );
    assert!(stats.forwarded > 0 && engine.packets_dropped() > 0 && stats.overtaken > 0);
    assert_eq!(stats.overflow, 0);
    assert_eq!(
        engine.packets_seen(),
        stats.forwarded + engine.packets_dropped() + stats.overflow
    );
    Ok(())
}

fn messages(session: u64, round: u64, presentation: bool) -> Vec<ControlEnvelope> {
    let count = if presentation { 3 } else { 1 };
    let mut request = heartbeat();
    request.control_session_id = session;
    request.sequence = round * count + 1;
    let Some(Payload::Heartbeat(payload)) = &mut request.payload else {
        unreachable!();
    };
    payload.control_session_id = session;
    let mut requests = vec![request.clone()];
    if presentation {
        let presentation_id = round + 1;
        request.sequence += 1;
        request.request_id = request.sequence;
        request.payload = Some(Payload::PresentationStart(PresentationStart {
            presentation_id,
            stream_id: presentation_id,
        }));
        requests.push(request.clone());
        request.sequence += 1;
        request.request_id = request.sequence;
        request.payload = Some(Payload::PresentationStop(PresentationStop {
            presentation_id,
        }));
        requests.push(request);
    }
    requests
}

// The peer exercises production serialization and transport. Presentation status is
// generated by the loopback fixture and does not attest Service or Worker execution.
fn reply(request: &ControlEnvelope) -> ControlEnvelope {
    let payload = match request.payload.as_ref().unwrap() {
        Payload::Heartbeat(_) => {
            let Some(Payload::HeartbeatAck(mut ack)) = heartbeat_ack().payload else {
                unreachable!();
            };
            ack.heartbeat_sequence = request.sequence;
            Payload::HeartbeatAck(ack)
        }
        Payload::PresentationStart(start) => Payload::PresentationStatus(PresentationStatus {
            presentation_id: start.presentation_id,
            stream_id: start.stream_id,
            state: PresentationState::Active.into(),
            diagnostic: String::new(),
        }),
        Payload::PresentationStop(stop) => Payload::PresentationStatus(PresentationStatus {
            presentation_id: stop.presentation_id,
            stream_id: stop.presentation_id,
            state: PresentationState::Stopped.into(),
            diagnostic: String::new(),
        }),
        _ => panic!("unexpected loopback message"),
    };
    ControlEnvelope {
        payload: Some(payload),
        ..request.clone()
    }
}

async fn accept_cycle(
    server: &Endpoint,
    first_id: u64,
    students: u64,
    work: Workload,
) -> TestResult<Vec<Connection>> {
    let mut peers = JoinSet::new();
    for _ in 0..students {
        let endpoint = server.clone();
        peers.spawn(async move {
            let connection = accept(&endpoint).await?;
            let mut channel = ControlChannel::accept(&connection, DEFAULT_IO_TIMEOUT).await?;
            let mut session = None;
            for round in 0..work.rounds {
                let first = channel.receive().await?;
                let id = *session.get_or_insert(first.control_session_id);
                assert!((first_id..first_id + students).contains(&id));
                let mut expected = messages(id, round, work.presentation).into_iter();
                assert_eq!(first, expected.next().unwrap());
                if id == first_id && round == 0 {
                    sleep(Duration::from_millis(25)).await;
                }
                channel.send(&reply(&first)).await?;
                for request in expected {
                    let actual = channel.receive().await?;
                    assert_eq!(actual, request);
                    channel.send(&reply(&actual)).await?;
                }
            }
            Ok::<_, ControlTransportError>((
                session.expect("cycle exchanges at least one request"),
                connection,
            ))
        });
    }
    let mut ids = (first_id..first_id + students).collect::<std::collections::BTreeSet<_>>();
    let mut connections = Vec::new();
    while let Some(result) = peers.join_next().await {
        let (id, connection) = result??;
        assert!(ids.remove(&id), "duplicate loopback session");
        connections.push(connection);
    }
    assert!(
        ids.is_empty(),
        "every peer should own a distinct loopback session"
    );
    Ok(connections)
}

async fn client_peer(
    endpoint: Endpoint,
    address: SocketAddr,
    session: u64,
    work: Workload,
) -> TestResult<(Samples, usize, Connection)> {
    let started = Instant::now();
    let connection = connect(&endpoint, address, "classmesh.local").await?;
    let mut samples = Samples {
        setup: vec![started.elapsed().as_micros()],
        ..Default::default()
    };
    let mut channel = ControlChannel::open(&connection, DEFAULT_IO_TIMEOUT).await?;
    let started = tokio::time::Instant::now();
    let mut peak = 0;
    for round in 0..work.rounds {
        tokio::time::sleep_until(started + work.spacing * u32::try_from(round)?).await;
        let requests = messages(session, round, work.presentation);
        let mut sent = Vec::with_capacity(requests.len());
        for request in &requests {
            sent.push(Instant::now());
            channel.send(request).await?;
        }
        for (request, sent) in requests.iter().zip(sent) {
            let ack = channel.receive().await?;
            assert_eq!(ack, reply(request));
            if let Some(Payload::HeartbeatAck(payload)) = ack.payload {
                assert_eq!(payload.heartbeat_sequence, request.sequence);
                let elapsed = sent.elapsed();
                if !work.spacing.is_zero() && elapsed >= Duration::from_secs(1) {
                    println!(
                        "classroom_outlier session={session} round={} latency_us={} rtt_us={} connection_packets_lost={}",
                        round + 1,
                        elapsed.as_micros(),
                        connection.rtt().as_micros(),
                        connection.stats().path.lost_packets,
                    );
                }
                samples.control.push(elapsed.as_micros());
            } else {
                samples.presentation.push(sent.elapsed().as_micros());
            }
        }
        peak = peak.max(endpoint.open_connections());
    }
    Ok((samples, peak, connection))
}

fn report_latency(profile: &str, students: u64, name: &str, values: &mut [u128]) {
    values.sort_unstable();
    let percentile = |p: usize| values[(values.len() * p).div_ceil(100) - 1];
    println!(
        "classroom_latency profile={profile} students={students} kind={name} samples={} p50_us={} p95_us={} p99_us={} max_us={}",
        values.len(),
        percentile(50),
        percentile(95),
        percentile(99),
        values[values.len() - 1],
    );
}

async fn classroom(students: u64, work: Workload, impaired: bool) -> TestResult {
    let (server, client) = enrolled_loopback_endpoints()?;
    let server_addr = server.local_addr()?;
    let client_addr = client.local_addr()?;
    let mut sockets = vec![server_addr, client_addr];
    let mut relay_task = None;
    let address = if impaired {
        let front = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let back = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        back.connect(server_addr).await?;
        let address = front.local_addr()?;
        sockets.extend([address, back.local_addr()?]);
        let (shutdown, receiver) = tokio::sync::oneshot::channel();
        relay_task = Some((
            shutdown,
            tokio::spawn(relay(front, back, client_addr, receiver)),
        ));
        address
    } else {
        server_addr
    };

    let profile = if impaired { "impaired" } else { "clean" };
    let started = Instant::now();
    let mut samples = Samples::default();
    let mut peak_connections = 0;
    for cycle in 0..work.cycles {
        let first_id = cycle * students + 1;
        let exchange = async {
            let connect_cycle = async {
                let mut peers = JoinSet::new();
                for session in first_id..first_id + students {
                    peers.spawn(client_peer(client.clone(), address, session, work));
                }
                let mut connections = Vec::new();
                while let Some(result) = peers.join_next().await {
                    let (peer_samples, peak, connection) = result??;
                    connections.push(connection);
                    samples.setup.extend(peer_samples.setup);
                    samples.control.extend(peer_samples.control);
                    samples.presentation.extend(peer_samples.presentation);
                    peak_connections = peak_connections.max(peak);
                }
                Ok::<_, Box<dyn Error + Send + Sync>>(connections)
            };
            let (servers, clients) = tokio::try_join!(
                accept_cycle(&server, first_id, students, work),
                connect_cycle
            )?;
            // Each fixture owner closes its end after the verified exchange.
            // A dropped QUIC close packet must not turn cleanup into a peer idle timeout.
            for connection in servers.into_iter().chain(clients) {
                connection.close(0_u32.into(), b"classroom cycle complete");
            }
            tokio::join!(client.wait_idle(), server.wait_idle());
            assert_eq!(client.open_connections(), 0);
            assert_eq!(server.open_connections(), 0);
            Ok::<_, Box<dyn Error + Send + Sync>>(())
        };
        let budget = Duration::from_secs(15) + work.spacing * u32::try_from(work.rounds)?;
        timeout(budget, exchange).await.map_err(|_| {
            format!(
                "classroom {profile} cycle {} exceeded {budget:?}",
                cycle + 1
            )
        })??;
        if !work.spacing.is_zero() {
            println!(
                "classroom_cycle profile={profile} cycle={} elapsed_ms={} open_after=0",
                cycle + 1,
                started.elapsed().as_millis()
            );
        }
    }
    assert_eq!(peak_connections, students as usize);
    assert_eq!(samples.setup.len() as u64, students * work.cycles);
    assert_eq!(
        samples.control.len() as u64,
        students * work.cycles * work.rounds
    );
    report_latency(profile, students, "setup", &mut samples.setup);
    report_latency(profile, students, "control", &mut samples.control);
    if work.presentation {
        assert_eq!(samples.presentation.len(), samples.control.len() * 2);
        report_latency(profile, students, "presentation", &mut samples.presentation);
    }
    println!(
        "classroom_loopback profile={profile} students={students} cycles={} wall_ms={} peak_open={peak_connections} open_after=0",
        work.cycles,
        started.elapsed().as_millis()
    );
    if let Some((shutdown, task)) = relay_task {
        shutdown.send(()).expect("relay still running at teardown");
        timeout(DEFAULT_IO_TIMEOUT, task).await???;
    }
    drop((server, client));
    for address in &sockets {
        timeout(Duration::from_secs(2), async {
            while StdUdpSocket::bind(address).is_err() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await?;
    }
    println!(
        "classroom_cleanup profile={profile} rebound_udp={}",
        sockets.len()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrolled_loopback_reconnects_at_classroom_scales() -> TestResult {
    let short = Workload {
        cycles: 4,
        rounds: 8,
        spacing: Duration::ZERO,
        presentation: false,
    };
    for students in [2, 5, 10, 20, STUDENTS] {
        classroom(students, short, false).await?;
    }
    classroom(
        STUDENTS,
        Workload {
            cycles: 2,
            rounds: 4,
            presentation: true,
            ..short
        },
        true,
    )
    .await?;
    if let Some(rounds) = std::env::var_os("CLASSMESH_CLASSROOM_SOAK_SECONDS") {
        let rounds: u64 = rounds.to_str().ok_or("invalid soak duration")?.parse()?;
        assert!(
            (30..=300).contains(&rounds),
            "use 30 to 300 seconds per cycle"
        );
        let soak = Workload {
            cycles: 6,
            rounds,
            spacing: Duration::from_secs(1),
            presentation: true,
        };
        for impaired in [false, true] {
            classroom(STUDENTS, soak, impaired).await?;
        }
    }
    Ok(())
}
