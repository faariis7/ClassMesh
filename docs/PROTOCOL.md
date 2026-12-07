# ClassMesh Protocol Baseline v0.4

This document describes the protocol intent currently represented by `classmesh-protocol`, `classmesh-network` and the `.proto` schemas. It is **not** a frozen wire-compatibility promise yet.

## 1. Separation of planes

ClassMesh never treats video delivery as the device connection itself.

### Control plane

Transport: reliable QUIC streams protected by TLS 1.3, with mutually authenticated enrolled identities once enrollment is established.

Carries:

- authentication/enrollment;
- heartbeat and device status;
- capability negotiation;
- stream offer/answer/reconfiguration;
- network/decoder feedback;
- input events;
- negotiated text clipboard messages;
- NACK/keyframe requests;
- file transfer and future administrative messages.

Messages are schema-driven with Protocol Buffers. See `proto/classmesh_control.proto`.

### QUIC control transport runtime

Phase 5B carries control envelopes on a long-lived reliable bidirectional QUIC stream.

Current transport bounds:

- after Hello/session establishment, the in-process control channel may be split into independently owned send/receive halves; this is a runtime ownership primitive only and does not change the single reliable QUIC stream, framing, TLS protection, or wire protocol;

- ALPN: `classmesh-control/1`;
- frame prefix: 4-byte unsigned big-endian payload length;
- maximum encoded Protobuf payload: 256 KiB;
- malformed zero-length/oversized frames are rejected before payload allocation;
- connect and control I/O operations have explicit timeouts;
- QUIC idle timeout and keepalive are bounded independently from application heartbeat;
- reconnect attempts use bounded exponential backoff;
- application 0-RTT remains disabled.

The current server TLS helper is explicitly **pre-enrollment**: it authenticates the server certificate but does not yet require a client certificate. Phase 5C replaces this bootstrap mode with enrolled mutual authentication.

### Enrollment wire contract (v0.2)

Protocol minor 0.2 introduces the first enrollment messages. The pre-enrollment connection must already trust the intended ClassMesh authority/server certificate through explicit configuration or pinning; LAN discovery is never a trust anchor.

The flow is intentionally based on standard PKCS#10 rather than a custom key-proof format:

1. the enrolling peer creates a protected local key and a DER PKCS#10 CSR signed by that key;
2. `EnrollmentRequest` carries the stable `PrincipalId`, requested role, CSR, a fresh 32-byte client nonce and a display label;
3. the authority returns an opaque `enrollment_id` plus `csr_sha256` so approval/status is bound to the exact CSR;
4. the client polls with `EnrollmentStatusRequest` while teacher/admin approval is pending;
5. an approved `EnrollmentResult` carries a leaf-first DER certificate chain and SHA-256 fingerprint of the leaf certificate.

The client nonce is for deduplication/correlation, not authentication. The credential fingerprint never defines or replaces the stable `PrincipalId`. Rejected, revoked and expired states are explicit. Authority-side issuance must match the approved stable PrincipalId and exact CSR SHA-256 and use a bounded, non-expired validity window. Phase 5C3 now verifies PKCS#10 proof-of-possession, issues bounded end-entity X.509 credentials, supports protected Windows CNG signing without private-key export, and uses enrolled mutual TLS with verified certificate→stable PrincipalId resolution and live credential re-check.

### Reliable control envelope

Phase 5 uses a `ControlEnvelope` around control messages. The envelope carries a control-session ID, a monotonically increasing application sequence, negotiated protocol version, optional request ID, and a typed Protobuf payload. The sequence/request fields are application semantics for duplicate/replay suppression and correlation; they do not replace QUIC/TLS integrity.

A `Hello` / `HelloAck` exchange explicitly negotiates the protocol minor version and shared capabilities. A major-version mismatch is rejected rather than silently downgraded. On enrolled sessions, the claimed `Hello.device_id` must match the stable PrincipalId resolved from the verified mTLS credential; application identity claims never override TLS-authenticated identity.

After establishment, privileged control messages must use the exact established `control_session_id` and a strictly increasing application sequence on the ordered QUIC control stream. Permission checks re-validate the current credential/principal state for each privileged command; revoked, expired, future-issued, or disabled identities therefore stop authorizing even on an already-established transport.

Application heartbeat tracks device/control liveness independently from `MediaHealth`. The initial policy is a 2-second heartbeat interval, suspect after 6 seconds, and offline after 10 seconds. Peer monotonic timestamps are diagnostic only and are never directly compared across machines.

### Teacher Presentation lifecycle contract (v0.3)

Protocol minor 0.3 adds the transport-neutral Phase 7 presentation lifecycle contract. `CAPABILITY_TEACHER_PRESENTATION` is negotiated independently from media transport capabilities.

- `PresentationStart` binds a non-zero presentation ID to a non-zero media stream ID that fits the existing 32-bit media packet header.
- `PresentationStop` names the presentation to stop.
- `PresentationStatus` reports lifecycle state without selecting a transport; status IDs/state are validated and its free-form diagnostic is bounded to 1 KiB.
- Start/stop are correlated privileged commands with non-zero `request_id` and require `Permission::StartPresentation` on the authenticated peer.
- v0.2 sessions cannot dispatch the new lifecycle commands.
- The lifecycle contract does **not** choose UDP multicast, UDP unicast, QUIC Datagram, WebRTC, or any fallback. Media negotiation remains in `StreamOffer` and the Phase 4 UDP-vs-QUIC-Datagram decision remains physically gated.
- This schema/authorization slice does not claim a production presentation runtime exists; runtime ownership, cleanup, shared encoded output, multicast security and scale validation remain later Phase 7 slices.

### Group-media key contract (v0.4)

Protocol minor 0.4 adds the sensitive control-wire contract used by the Phase 7E SFrame coordinator. It does not enable production multicast by itself.

- `CAPABILITY_SFRAME_GROUP_MEDIA` is negotiated explicitly in addition to `CAPABILITY_TEACHER_PRESENTATION`; peers that only understand the v0.3 lifecycle contract must not receive a group key.
- `PresentationKeyGrant` binds a non-zero presentation ID, a non-zero 32-bit-compatible stream ID, a non-zero security epoch, and exactly 32 bytes of SFrame base-key material.
- `PresentationKeyAck` acknowledges only the exact presentation/stream/epoch installed by the receiver.
- The receiving PrincipalId is deliberately absent from the payload. Runtime delivery must bind the grant to the exact authenticated control peer/session selected by the authorization-gated coordinator rather than trusting a serialized recipient identity.
- Key grant/ack use a non-zero `ControlEnvelope.request_id`. The Phase 7E binding layer records exactly one pending ACK correlation per issued grant and matches request ID + presentation ID + stream ID + epoch.
- Sender-side key delivery binds to the exact TLS-authenticated StudentDevice and control session. A server-side enrolled peer can bind directly from the enrolled handshake result; for the current Teacher→Student Service client topology, the Teacher resolves the TLS-verified Student Service server certificate through the live authorization store and requires that stable Principal to be a `StudentDevice` and exactly match the caller-selected receiver. Both paths require negotiated v0.4, `TeacherPresentation`, and `SframeGroupMedia`. Immediately before issuing the grant, the authenticated credential is re-resolved and `ReceivePresentation` is re-authorized so a credential revoked after Hello cannot receive a key.
- ACK acceptance reuses the authenticated-session guard, so exact session/version/monotonic sequence and live credential state are checked again, then `ReceivePresentation` is re-authorized before the coordinator marks the receiver installed.
- A mismatched correlated ACK may consume its otherwise valid in-session sequence but never installs the key; the pending record remains usable for a later correctly correlated higher sequence.
- Raw key material must not be logged or durably persisted. Sensitive grant envelopes zeroize their wire key buffer on drop, in addition to the generic transport-buffer zeroization and receiver-side decoded-key zeroization.
- The Student Service is deliberately not used as the grant sender because that runtime authenticates a Teacher client. The Teacher-side delivery primitive owns a bounded set of at most 64 selected receivers, pins each receiver to the exact Quinn connection stable ID + control-session ID + negotiated version, and re-resolves the TLS certificate to the exact expected stable `StudentDevice` PrincipalId before grant or ACK handling. Quinn's stable connection ID is only an in-process transport-ownership token, never identity. A grant's pending ACK is recorded before the asynchronous send so an ambiguous/failed write remains fail-closed; there is no automatic retransmit/history. ACK acceptance uses the caller-owned global authenticated-session guard, so sequence/replay state is not split per feature; correlation failure leaves the pending ACK intact, while a successful exact ACK marks the coordinator installed and clears only that receiver's pending record. This completes the v0.4 Phase 7E control primitive but does not enable production multicast by itself.
- Phase 7F group-media frames authenticate a canonical 40-byte `CMG1` SFrame binding: big-endian presentation ID, 32-bit stream ID, security epoch, frame ID and media timestamp, plus the keyframe bit and three zero-reserved bytes. SFrame sealing happens before ClassMesh UDP packetization, so packet sequence/index values are not part of this binding. This is media-plane authenticated metadata, not a new control message or protocol-minor negotiation; the existing v0.4 key contract remains unchanged.
- The Phase 7F multicast sender packetizes only sealed group-media ciphertext with the existing ClassMesh media datagram header. Header stream/frame/timestamp/keyframe fields are copied from the sealed frame's authenticated binding. Multicast sequence numbers remain transport metadata outside SFrame AAD, and the sender deliberately provides no multicast-group retransmission path; per-client loss recovery belongs to authenticated control/fallback handling.
- The Phase 7F multicast receiver requires exact v0.4 media headers and the configured stream before bounded reassembly. Expected source IPv4 is only a pre-authentication media filter. Completed frame bytes remain ciphertext until the installed SFrame receiver validates the canonical presentation/stream/epoch/frame/timestamp/keyframe binding. Receiver loss feedback is bounded to at most 64 missing packet indices per NACK and is intended for the authenticated control plane; it is not a multicast retransmission request.
- Protected unicast and multicast reassembly emit ciphertext candidates without advancing the presentation frame ID watermark. Worker orders playback using the last frame ID admitted under the installed SFrame key and binding. Only a successful SFrame open advances the watermark. A new key epoch or cleared presentation binding starts with no authenticated watermark.
- A Teacher Presentation `StreamOffer` selects UDP multicast only when `TeacherPresentation`, `SframeGroupMedia`, and `UdpMulticast` were all negotiated. Multicast transport parameters are exactly 7 bytes: version `1`, one administratively scoped IPv4 group (`239.0.0.0/8`), and a non-zero big-endian UDP port. The Teacher source address is not serialized and must be bound from the authenticated QUIC peer; the Student interface is not serialized and remains a local probe/configuration decision.
- Phase 7F presentation NACK and keyframe feedback reuses the existing reliable authenticated control session as uncorrelated (`request_id = 0`) events. Each event carries the live control-session ID, negotiated protocol version and caller-owned global sequence. Teacher acceptance is bound to the exact registered StudentDevice connection/session and live `ReceivePresentation` authorization plus the active stream ID. These messages never authorize multicast-group retransmission; later recovery/fallback policy consumes accepted per-client feedback separately.
- The local Windows Service→Worker IPC contract for group-media keys is versioned separately at IPC v0.6. Secret-bearing install frames require the zeroizing decoder and carry exact control-session/request/presentation/stream/epoch binding plus 32 key bytes. The Worker returns a non-secret result bound to its exact PID/session and that same correlation. `Installed` means derived SFrame receiver state was constructed inside the Worker; a successful pipe write alone is never sufficient. Local key cleanup carries the exact control-session/request/presentation/stream/epoch binding and is applied only when it matches the Worker’s installed key state. Worker presentation feedback uses a separate non-secret bounded IPC message carrying exact PID/session/control-session/request/presentation/epoch correlation plus the existing bounded `FeedbackMessage`; its embedded stream ID must be non-zero. These local IPC messages do not change network protocol v0.4 negotiation.
- Presentation multicast startup also uses a non-sensitive fixed-width IPC v0.6 message. It binds the exact control-session/request/presentation/stream to the validated H.264 profile plus an administratively scoped IPv4 group/non-zero port, one explicitly selected local IPv4 interface, and the expected Teacher IPv4 source. The Worker returns a separate fixed-width non-sensitive `Started`/`Rejected` result bound to its exact PID/session and the same control-session/request/presentation/stream correlation. A Service pipe write alone never means multicast startup succeeded. These messages carry no hostname, certificate identity, arbitrary socket address, key material, or network-protocol negotiation state; runtime must derive the Teacher source from the authenticated QUIC peer and the interface from local probe/configuration evidence before constructing them. A Teacher Presentation `StreamOffer` is accepted only after live `StartPresentation` authorization, exact presentation ownership, exact Worker-confirmed key binding, bounded Service dispatch and an exact current-Worker `Started` result. The dispatch uses a cancel/commit state so a timeout before the Service commits the Worker write cannot later start media after a rejected `StreamAnswer`; after commit, the Service waits within the control route's absolute completion budget. If the exact result is unavailable when that budget expires, the Service retires the route without sending a fabricated `StreamAnswer`. Teardown releases the owned presentation and clears the matching Worker key.
- Worker multicast presentation startup is fail-closed behind an already-installed group-media key whose control-session/presentation/stream binding matches the start request. `Started` is emitted only after both the reusable Media Foundation/D3D11 presentation runtime initializes and the Worker binds the UDP socket + joins the exact configured group/interface; partial startup is torn down and reported as `Rejected`. Same-media retries may adopt only the new request correlation while both runtimes remain healthy. Exact presentation-key clear tears down receiver and decode/render together. Receive outcomes cross a bounded local queue; empty timeout ticks are not queued, and queue pressure may drop media-local outcomes rather than block Worker control IPC.
- Completed multicast ciphertext becomes a decoder-eligible H.264 access unit only after the Worker’s installed SFrame receiver authenticates the canonical presentation/stream/epoch/frame/timestamp/keyframe binding and accepts its replay state. The resulting access unit reuses the existing bounded `AssembledFrame` shape and preserves only the verified transport metadata plus authenticated plaintext; failed authentication or replay rejection produces no access unit. SFrame authentication/binding/replay failure remains a media-local drop and cannot itself drive decoder recovery or control feedback. Decoder keyframe-wait/recovery may emit at most one pending authenticated `RequestKeyframe` until a valid authenticated keyframe arrives.
- The Student Service forwards at most one pending presentation-key install through a bounded local dispatch path. The network `PresentationKeyAck` is constructed from the Worker-confirmed non-secret binding only after exact PID/session and all correlation fields match; the Service does not derive a duplicate SFrame receiver for ACK construction. Stale or miscorrelated Worker results are ignored, and the exact-bound local clear path handles stop/session teardown without broadening network protocol v0.4.
- Phase 7F runtime feedback preserves one reliable QUIC control stream while splitting its in-process send/receive ownership. A dedicated receive pump owns each framed read to completion. Exact-bound Worker feedback is emitted only for the matching installed key lease and active presentation after live Teacher credential/`StartPresentation` reauthorization; network feedback remains an uncorrelated (`request_id = 0`) event with the session-global outbound sequence. A bounded per-session lag may drop feedback, but it does not alter control framing or authorize multicast retransmission.

### System-action contract (v0.5)

Protocol minor 0.5 adds the typed administrative system-action contract without changing the media datagram wire contract.

- `CAPABILITY_SYSTEM_ACTIONS` is negotiated explicitly; an older v0.4 peer can continue negotiating v0.4 and never gains system-action availability.
- `SystemActionRequest` is a closed enum with only Lock, Restart and Shutdown. Unspecified/unknown values fail closed; the payload cannot carry an executable path, command line, shell fragment or arbitrary arguments.
- Requests are correlated privileged commands with a non-zero `ControlEnvelope.request_id`, exact established protocol/session/sequence validation and explicit action permissions: Lock→`LockDevice`, Restart→`RestartDevice`, Shutdown→`ShutdownDevice`.
- Structurally invalid or unsupported requests fail before sequence consumption where possible. An otherwise-valid authorization denial consumes its application sequence so it cannot be replayed after a later permission grant.
- `SystemActionResult` uses closed result states and a diagnostic bounded to 1 KiB. Runtime failure diagnostics are stable/non-sensitive rather than raw Win32 values.
- Production routing remains bounded: the Service processes one capacity-1 dispatch seam with commit/cancel semantics; interactive Lock is routed through typed Worker IPC while Restart/Shutdown execute behind the narrow Service-side Windows power boundary. Hosted tests inject non-destructive backends.
- Raising the control protocol to v0.5 did not raise media packet versions. `MEDIA_PROTOCOL_VERSION` remains explicitly pinned to media v0.4 for protected multicast/unicast, probes, generic UDP and feedback datagrams.

### Teacher-interaction contract (v0.6)

Protocol minor 0.6 adds portable Teacher-message and typed open-target contracts. PR #354 establishes the wire/validation boundary only; authorization, Service/Worker routing and Windows execution remain later slices.

- `CAPABILITY_TEACHER_MESSAGE` and `CAPABILITY_OPEN_TARGET` are separate negotiated capabilities so a peer can advertise only the interaction types it can actually service.
- `TeacherMessage.text_utf8` is display-only, non-empty after trimming, bounded to 4 KiB of UTF-8 bytes, and rejects control characters except newline, carriage return and tab.
- `OpenTarget` is a one-of: an HTTPS URL bounded to 2 KiB or a closed `AppIdentity` (`DefaultBrowser`, `Calculator`, `TextEditor`). There is no executable path, raw command line, shell fragment, environment expansion or arbitrary-argument field.
- HTTPS validation accepts only the exact `https://` scheme, rejects credentials, whitespace/control characters and backslashes, validates bracketed IPv6 or strict ASCII host labels, and rejects invalid/zero ports. Unknown/unspecified app identities fail closed.
- `TeacherInteractionResult` has closed kind/state enums and a diagnostic bounded to 1 KiB; request/result correlation is carried by the non-zero control-envelope `request_id` once privileged dispatch is enabled.
- Availability helpers require control protocol v0.6 plus the exact corresponding capability. The current Service intentionally does not advertise either new capability until the later bounded routing/execution boundary can truthfully service it.
- The control minor bump to v0.6 does not alter media datagrams; media continues to use its independent v0.4 wire version.

### Phase 6E clipboard skeleton

Clipboard support is deliberately narrow and opt-in:

- capability negotiation uses `CAPABILITY_CLIPBOARD_TEXT`; an unknown or unnegotiated capability never grants permission;
- the wire contract is text-only UTF-8 using `ClipboardReadRequest`, `ClipboardReadResponse` and `ClipboardWrite`;
- clipboard text is bounded to **64 KiB of UTF-8 bytes**, well below the 256 KiB control-envelope ceiling;
- clipboard reads are request/response operations and require a non-zero `request_id` for correlation;
- read and write are independent privileges: `Permission::ReadClipboard` and `Permission::WriteClipboard`;
- oversized clipboard writes are rejected before the privileged application sequence is consumed;
- empty clipboard text is valid and represents an explicit clear;
- binary clipboard objects, files, shell commands and arbitrary serialized objects are not part of this skeleton.

The schema/security skeleton does not by itself advertise production clipboard execution. A runtime must advertise the negotiated capability only when its interactive-session clipboard implementation exists and must preserve these authorization and size checks.

### Media plane

Carries encoded real-time media. Initial native transport work is UDP/datagram based with explicit packet framing. Future backends may include QUIC Datagram and WebRTC without changing the capture/codec engine.

Teacher-presentation fan-out is topology dependent:

- managed wired LAN: encrypted multicast cohort when viable;
- wired/wireless outliers: unicast;
- large Wi-Fi/routed/browser deployment: optional SFU/WebRTC cohort after benchmark evidence.

## 2. Native media datagram

The v0.1 fixed ClassMesh media header is 40 bytes. Payload budget is currently **1200 bytes** to stay conservative below common Internet/LAN MTUs and leave room for IP/UDP/security encapsulation.

All multi-byte integer fields are encoded in network byte order (big endian).

| Offset | Size | Field |
|---:|---:|---|
| 0 | 4 | magic `CMV1` |
| 4 | 1 | protocol major |
| 5 | 1 | protocol minor |
| 6 | 2 | flags |
| 8 | 4 | stream ID |
| 12 | 8 | frame ID |
| 20 | 4 | packet sequence |
| 24 | 2 | packet index within frame |
| 26 | 2 | packet count for frame |
| 28 | 8 | media timestamp in microseconds |
| 36 | 2 | payload length |
| 38 | 2 | reserved, zero in v0.1 |

Current flags:

- keyframe;
- frame start;
- frame end;
- retransmit;
- FEC (reserved for later implementation).

A datagram whose declared payload length, packet index/count or maximum payload is invalid is rejected before frame assembly.

## 3. Frame packetization and assembly

Encoded H.264 frames are split into bounded datagrams. The current prototype packetizer is codec-agnostic at this layer; H.264-specific RTP/NAL optimizations can be introduced once the hardware encoder output format is proven.

Receiver behavior:

1. accept reordering within a small active-frame window;
2. track packet sequence gaps independently from frame completeness;
3. request NACK only while the frame remains useful;
4. drop stale incomplete frames instead of accumulating latency;
5. request a new keyframe after useful retransmission time has expired;
6. never mark the device offline just because a video frame was lost.

## 4. Bounded recovery caches

Retransmission data is both count- and time-bounded. ClassMesh does not turn UDP media into an unlimited reliable queue.

The rule is:

> Recover a recent frame if recovery can still help live playback; otherwise abandon old media and return to the newest decodable frame/keyframe.

This protects latency during congestion and receiver stalls.

## 5. Keyframe requests

Many receivers can experience the same loss burst. ClassMesh coalesces receiver requests through a keyframe coordinator and enforces a minimum IDR interval. Ten receivers asking simultaneously must not cause ten large keyframes.

## 6. Adaptation signals

Current policy primitives accept:

- RTT;
- packet loss;
- jitter;
- decoder FPS;
- queue delay;
- estimated throughput;
- wired/wireless topology;
- multicast viability.

Production policy will add hysteresis and historical windows. A single sample crossing a threshold must not cause protocol flapping.

Phase 6 focused interactive adaptation uses authenticated `ReceiverFeedback` on the established control session to drive a hysteretic profile decision. A profile-only `StreamReconfigure` sets `transport` to `MEDIA_TRANSPORT_UNSPECIFIED` and leaves `transport_parameters` empty, which means the receiver keeps the stream's current media transport. This deliberately does not select the one-to-one UDP-vs-QUIC-Datagram default while Phase 4 Issue #3 remains physically unqualified.

Interactive stream establishment is explicit rather than inferred. An authenticated peer with `ViewInteractive` may send `StreamOffer`; the Service validates the bounded H.264 profile, stream kind, explicit transport, transport-parameter size, and—critically—that the requested transport capability was negotiated in the established Hello. The Service answers with `StreamAnswer` using the same request correlation. A rejected offer is an ordinary preflight result and does not by itself imply that the authenticated control session is offline.

Until production media dispatch/sender ownership exists, a structurally valid offer still receives `accepted=false` with the stable diagnostic `control.stream.runtime_not_ready`. This prevents negotiation code from claiming a stream exists before the Worker has actually created its media runtime. `supported_transports` is derived only from transports already negotiated for that control session; it never invents UDP, QUIC Datagram, or WebRTC support from capture/codec capabilities.

## 7. Monitoring vs presentation

The media protocol does not force every workload to use the same codec profile.

- Monitoring: low resolution, 2–5 FPS, change-aware; still-image techniques may be appropriate.
- Interactive: adaptive H.264 real-time unicast.
- Teacher presentation: H.264 hardware video path, encode once per rendition and fan out efficiently.

Dirty-rectangle optimization is valuable for monitoring. It is not a prerequisite for full-motion H.264 presentation because the video codec already performs temporal compression.

## 8. Service/Worker local IPC

The machine service and interactive user-session Worker communicate over a local-only authenticated IPC endpoint. The exact Windows transport is expected to be Named Pipes unless measurement or platform constraints justify another local transport.

The framing prototype uses:

- magic `CMIP`;
- protocol major/minor;
- typed message ID;
- bounded payload length (currently maximum 1 MiB).

The parser is incremental for stream-oriented pipe reads and rejects oversized input before unbounded allocation.

Security requirements before production:

- restrictive pipe ACL tied to expected service/worker principals;
- peer process/session validation;
- nonce/challenge handshake bound to the launched Worker;
- no trust solely because a peer is local;
- protocol/message validation after authentication as well.

See `proto/classmesh_ipc.proto`.

## 9. Media security

Security framing is deliberately **not invented ad hoc** in the prototype packet header.

- QUIC Datagram media uses QUIC protection when selected.
- WebRTC uses standard DTLS-SRTP.
- Direct RTP/UDP/multicast must use an established authenticated secure-media construction/group-key design before production.
- Multicast session keys are distributed only over an authenticated control session and rotate between presentation sessions/membership changes according to the final reviewed scheme.

Until that work is complete, native UDP packetization is a transport prototype, not a production-secure media channel.

## 10. Compatibility/versioning

Protocol compatibility requires equal major versions. Within one major version, the negotiated minor version is the lower of the two advertised minor versions, and features are enabled only through negotiated shared capabilities. Protobuf field numbers are append-only: existing field numbers are not repurposed, removed fields are reserved when the schema stabilizes, and unknown fields/unsupported capabilities must not imply authorization.

The QUIC control ALPN is versioned independently from media transport. Initial production control data uses 1-RTT only; 0-RTT application data is disabled until ClassMesh defines a replay-safe application profile.

Before 1.0, every public wire field needs documented backward/forward compatibility rules plus malformed-input tests/fuzzing.