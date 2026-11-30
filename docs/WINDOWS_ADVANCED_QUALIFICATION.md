# ClassMesh advanced qualification

## Local transport and classroom scales

Run `cargo test --locked -p classmesh-control enrolled_loopback_reconnects_at_classroom_scales -- --nocapture`. Each scale opens real certificate-authenticated QUIC connections on loopback, sends eight framed requests per connection, waits for correlated acknowledgments, and closes both endpoints' connections. In every cycle one peer waits 25 ms before its first response. The test joins all channel owners and checks that active connections return to zero after four cycles at each scale. Test endpoints share disposable certificate material.

On the macOS arm64 engineering host, 268 connections completed and carried 2,144 correlated responses. Setup p95 ranged from 8.3 ms at two endpoints to 67.6 ms at 30. Control p95 was 27.8 ms at two endpoints and 1.2 ms at 30. At the smaller scale the deliberately delayed peer is visible in the aggregate p95. Maximum control time was 28.9 ms. At 30 endpoints the test observed 30 open connections and zero after teardown.

To exercise the media packet queue, generate an AUD-delimited 180-frame 1280×720 H.264 test pattern at 60 fps. Run `classmesh-recorded-media-udp` into the existing `classmesh-network-impairment-proxy` with both addresses on IPv4 loopback. Bind a UDP collector before the run and count forwarded packets separately. Use seed 31 and five seconds. The baseline used queue capacity 256. The pressure profile used queue capacity 4 with `--loss-bp 700 --reorder-bp 2500 --jitter-ms 24 --reorder-delay-ms 25`.

| Profile | Input datagrams | Collector received | Impairment drops | Queue drops | Peak / final queue |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | 4,223 | 4,223 | 0 | 0 | 47 / 0 |
| Pressure | 4,223 | 417 | 308 | 3,498 | 4 / 0 |

Peak proxy RSS was 2,211,840 bytes and 2,195,456 bytes respectively. Packet counts and transport acknowledgments describe loopback transport. Record physical H.264 playback, actual Teacher commands, Worker termination, Windows HANDLE counts and long-running resource recovery under their respective lab procedures.

## Preview installer and preflight

Hosted MSI fixtures create an unreachable Visual C++ minimum using WiX file search and leave the runner's installed DLLs in place. Corrupt repair media exercises the native database failure path, checks installed executable hashes and ARP records, then repairs using the original package. The registered-Service cases and major-upgrade rollback remain covered by the native lifecycle.

The Stable-channel test packages contain disposable inert PE files. Their install and removal check that Preview's registration and binaries stay intact under separate channel identities. Stable signed deployment still requires the approved publisher, timestamp and CMS flow.

On the authorized disposable Windows x64 snapshot, capture MSI verbose logs and SHA-256 inventories outside the guest. Exercise low space on a dedicated disposable volume, locked files and interrupted major upgrade followed by reboot. After each interruption, require one complete known version and matching product registration, then verify original configuration ownership and policy epochs. Use the [installation guide](WINDOWS_M5_INSTALLER.md) and [recovery guide](M4_RUNTIME_RECOVERY_QUALIFICATION.md).

Run the read-only launcher `Diagnose` mode with the independently obtained bundle pin; optionally specify `-ExpectedUdpPorts` with the planned bind ports. The report records session and elevation, host and process architecture, free disk, GPU driver versions, active interface count, occupied requested ports, installed roles, executable signature statuses and the VC runtime. An occupied port is an observation and may belong to the expected Service. Verify actual OpenGL support in the ordinary interactive smoke. [Quickstart](WINDOWS_MVP_QUICKSTART.md)
