# ezvpn Architecture

`ezvpn` provides full-network tunneling using direct IP-over-QUIC. It creates a TUN device and routes IP traffic directly through encrypted iroh QUIC connections, eliminating double-encryption overhead while preserving TLS 1.3 security.

The primary deployment model is remote access to private resources without
opening inbound ports on the VPN server. In practice that usually means running
an `ezvpn` server inside a private network, such as a home LAN or an AWS VPC,
so a remote client can reach the devices on that LAN, or private AWS resources
and hosts in private/egress-only subnets. Split routing to explicit private prefixes is the main design target.
Full-tunnel default routing is supported, for IPv4, IPv6 or both at once (a
dual-stack full tunnel, `0.0.0.0/0` plus `::/0`), but remains more experimental
because it interacts with broad host routes and the underlay bypass routes
needed for iroh server and relay addresses.

Three design principles shape the architecture:

- **Easy setup over configuration flexibility.** The friction points of
  conventional VPNs are engineered away rather than configured around: the
  server needs no open inbound port and no known or static IP (clients dial its
  iroh `EndpointId`; no port forwarding, no dynamic DNS), and client VPN IPs
  are always assigned dynamically, so there is no subnet planning or
  address-collision management as with static-IP VPNs like WireGuard.
- **Temporary split-tunnel access, not a permanent overlay.** Clients get
  ephemeral, dynamic IPs and can reach only the server's network; there is no
  client-to-client connectivity (see "Client Isolation" below). The shape is
  WireGuard's remote-access one, without the open port: one server per site,
  which clients dial in to, and the devices behind it run no VPN software and
  keep their own addresses. A client either routes the site's prefixes through
  the server and reaches those devices at their original IPs, or routes
  nothing and reaches the server host alone at its VPN IP. This is a different
  principle than Tailscale, where every device that belongs to the tailnet
  runs its own node and gets a stable IP so peers can address one another. For
  a permanent VPN bridging two sites with stable subnets, WireGuard is the
  right tool. The README's "Deployment Model" section has the comparison.
- **Single responsibility: tunneling only.** Firewall, forwarding/NAT, and DNS
  configuration are managed outside the VPN connector. The mobile apps' split
  DNS is the one deliberate exception: iOS applies it in-app
  (`NEDNSSettings`) because that is the only way to accomplish it there, and
  Android forwards DNS in-tunnel (see "Android Split DNS" below) because the
  platform has no per-domain DNS for VPNs at all.

Anonymity is not a design goal. iroh's relay/discovery infrastructure can
observe connection metadata when it is used for signaling or for carrying
encrypted traffic. The tunneled payload is still end-to-end encrypted by
QUIC/TLS 1.3, so relay operators cannot decrypt the VPN data.

Full tunnel does not change this, and its design leaves traffic off the tunnel
on purpose. Some examples, not a complete list:

- The underlay bypass (see "Underlay Bypass Routes") pins every resolved relay
  address and every published server address off the tunnel for all of the
  host's traffic, for the whole session (the Apple app: those known at
  connect). A relay behind a CDN or a Cloudflare Tunnel resolves to front-end
  addresses it shares with unrelated sites, which then see the client's own
  IP. The Android app applies no bypass and takes only itself off the VPN
  instead.
- The local network stays off the tunnel, so a LAN DNS resolver is queried
  over the LAN; the desktop client and the macOS app do not manage DNS.
- An address family left unrouted, or one the server does not assign, goes out
  directly.
- There is no kill switch: the desktop client tears TUN and routes down when a
  session ends, so traffic goes direct while it reconnects and after it stops.
  The mobile session reconnects in place, keeping the apps' tunnel up
  meanwhile.

The user-facing version is
[Full tunnel does not hide you](https://flexaccess.dev/ezvpn/cli#not-anonymity).

## VPN Mode

> **Note:** VPN mode requires root/admin privileges. On Windows, you also need `wintun.dll` from https://www.wintun.net/ (official WireGuard project) — download the zip, extract, and copy `wintun/bin/amd64/wintun.dll` to the same directory as the executable (or any directory in the system PATH).

### Architecture Overview

```mermaid
graph TB
    subgraph "Client Side"
        A[Applications]
        B[TUN Device<br/>tun0: 10.0.0.2<br/>fd00::2]
        D[iroh Endpoint]
    end

    subgraph "Transport"
        E[iroh Connection<br/>NAT Traversal + Relay]
    end

    subgraph "Server Side"
        F[iroh Endpoint]
        H[TUN Device<br/>tun0: 10.0.0.1<br/>fd00::1]
        I[Target Network<br/>LAN / Internet]
    end

    A -->|IP packets| B
    B -->|read & frame| D
    D <-->|iroh QUIC| E
    E <-->|iroh QUIC| F
    F -->|write & unframe| H
    H -->|forward| I

    style B fill:#FFE0B2
    style H fill:#FFE0B2
    style E fill:#BBDEFB
```

**IPv6 Dual-Stack Support:**

VPN mode supports optional IPv6 alongside IPv4. When `network6` is configured on the server, clients receive both an IPv4 address and an IPv6 address. This enables:
- Native IPv6 connectivity through the VPN tunnel
- Dual-stack applications (IPv4 and IPv6 simultaneously)
- IPv4-only operation when `network6` is not configured

IPv4 is optional: the server can run IPv6-only with `network6` and no `network`.

**Note:** VPN mode is not intended for stable client-to-client communications. Client IPs are dynamically assigned and may change between sessions.

### Key Components

```mermaid
graph LR
    subgraph "ezvpn crate"
        A[VpnServer / VpnClient]
        C[TUN Device<br/>tun crate]
        D[IP Pool<br/>address management]
        E[Signaling<br/>handshake & framing]
        F[VpnLock<br/>single instance]
    end

    A --> C
    A --> D
    A --> E
    A --> F

    style C fill:#FFE0B2
    style E fill:#BBDEFB
```

### Connection Flow

```mermaid
sequenceDiagram
    participant C as Client
    participant CI as Client iroh
    participant SI as Server iroh
    participant S as Server

    Note over S: Server startup
    S->>S: Create TUN device (tun0)
    S->>S: Assign gateway IP(s) (10.0.0.1, fd00::1 in sequential IPv6 mode)

    Note over C: User runs ezvpn client
    C->>C: Acquire VPN lock
    C->>C: Generate session device_id
    C->>CI: Create iroh endpoint

    CI->>SI: Connect via iroh (NAT traversal)
    SI-->>CI: Connection established

    Note over C,S: VPN Handshake Phase
    C->>S: AuthInit {version}
    S-->>C: ServerProof {public_key, signature of the TLS session}
    C->>C: Verify the key is the pinned server_fingerprint and proves this session
    C->>S: VpnHandshake {device_id, auth: public_key + signature of the TLS session}
    S->>S: Verify key is among the authorized clients, signature valid for this session
    S->>S: Allocate IP(s) from pool(s)
    S-->>C: VpnHandshakeResponse {assigned_ip, network, server_ip, ...}
    S->>S: Store client (EndpointId, device_id)

    Note over C,S: TUN Device Setup
    C->>C: Create TUN device (tun0, fixed MTU 1280)
    C->>C: Assign IP(s) (10.0.0.2, fd00::2)
    C->>C: Configure routes

    Note over C,S: Direct IP Tunnel Active
    loop Packet Flow
        C->>C: Application sends packet
        C->>C: TUN captures packet
        C->>S: Raw IP packet as one QUIC datagram (encrypted, no framing)
        S->>S: TUN injects packet
        S->>S: Forward to destination
    end
```

**`VpnHandshakeResponse` Fields:**

The response includes different address fields depending on the server's address configuration:

| Mode | Fields in Response |
|------|-------------------|
| IPv4-only | `assigned_ip`, `network`, `server_ip` |
| IPv6-only | `assigned_ip6`, `network6`, `server_ip6` |
| Dual-stack | All six fields when both pools allocate: `assigned_ip`, `network`, `server_ip`, `assigned_ip6`, `network6`, `server_ip6` |

The `network`/`network6` fields carry the server's host prefixes (`server_ip/32` / `server_ip6/128`), not the configured VPN subnets: the gateway is the only in-VPN destination a client can reach, so only it is advertised for routing (see "Client Isolation").

When `network6` is configured on the server, clients normally receive IPv6 addresses alongside IPv4 (dual-stack) or IPv6-only if `network` is omitted. In dual-stack mode, if one address pool is exhausted, the server can still accept the client with the other address family.

### Fixed Protocol Constants (No Tuning Knobs)

MTU and QUIC transport settings are fixed protocol constants, WireGuard/Tailscale-style. They are not configurable, not negotiated, and not carried in the handshake; both sides derive identical values from constants in the code:

- **MTU**: the inner TUN MTU is `VPN_MTU = 1280` (`src/config/mod.rs`) on client, server, and iOS — the IPv6 minimum link MTU and the same fixed value Tailscale uses, mobile-safe on essentially any real path. It is deliberately not negotiated or derived from live path measurements — a fixed constant is trivially deterministic across reconnects. The data path maps each IP packet to one unreliable QUIC datagram, so the datagram size is capped by the live path MTU: a packet that exceeds the current `max_datagram_size()` is **dropped, not fragmented** (counted by `packets_dropped_too_large`), WireGuard-style — the inner flow retransmits and adapts. `QUIC_INITIAL_MTU` is 1330: the 1280-byte inner MTU plus noq's conservative 50-byte bound for the QUIC short header, connection ID, packet number, AEAD tag, and DATAGRAM frame encoding. This follows the WireGuard/Tailscale pattern of a conservative fixed inner MTU plus explicit encapsulation headroom without assuming a 1500-byte underlay. DPLPMTUD remains enabled with its 1200-byte minimum and probes upward toward the real PMTU.
- **Transport**: both endpoints build a fixed QUIC transport config from `build_quic_transport_config` (`src/transport/mod.rs`), alike except for the streams each grants the other: a tunnel has one stream, the control stream its client opens, so a server grants its client one bidirectional stream, a client grants its server none, and neither grants unidirectional ones (QUIC's default is 100 of each kind from either end). The rest is the same at both ends: Cubic congestion control, 8 MB connection/stream receive and send windows (`QUIC_WINDOW_SIZE`), a 4 MB datagram receive buffer, a 256 KiB datagram send buffer, an ACK-frequency threshold of one ACK per 16 packets (`QUIC_ACK_ELICITING_THRESHOLD` — each IP packet is one QUIC packet, so at >100k packets/s the default ACK-every-other-packet is a first-order CPU cost on both ends), 15 s keep-alive, and 30 s idle timeout. Cubic replaced paced BBRv3 on measurement: through the tunnel with one inner TCP flow, on a LAN path and on emulated 40 ms paths (clean, 0.5% random loss, and a 200 Mbit/s bottleneck with a ~1.4 BDP queue), Cubic moved 11–51% more in every case and filled the bottleneck (89% vs 75–80%). BBRv3's one gain was a shorter queue at that bottleneck in the server→client direction (80 vs 148 ms loaded RTT; barely any client→server, and more loaded latency than Cubic on the LAN). Its premise for a tunnel — that the outer controller's loss response multiplies the inner TCP's — did not show: under random loss the inner TCP's own response caps the flow whichever controller runs outside. BBRv3 stays selectable with `--congestion-control bbr3`. Sends wait for room in the bounded queue (via a space-checked fast path) so QUIC's pacer regulates TUN reads instead of the non-blocking API silently evicting old datagrams. QUIC datagrams are enabled — they carry the IP data path. Because nothing is negotiated, there is no transport dictation in the handshake and no reconnect-to-upgrade step.
  - **Congestion-control override**: the one transport setting that is not a compile-time constant. `server start` / `client start` accept `--congestion-control <cubic|bbr3|new-reno>` and `--congestion-initial-window <BYTES>` (`CongestionConfig` in `src/transport/mod.rs`), so an alternative controller or initial window can be measured on a real path without a rebuild. They are intentionally CLI-only — never config-file keys — and are latched process-wide in a `OnceLock` before any endpoint is created, so every transport config the process builds (reconnects, the relay probe, additional endpoints) uses the same settings. A global rather than a threaded parameter because `build_quic_transport_config` is also reached from the iOS/Windows FFI entry points, which parse no CLI arguments and should not carry a testing knob in their API. Congestion control is sender-local and unnegotiated, so the two ends may legitimately run different settings. The initial window is bounded by `CONGESTION_INITIAL_WINDOW_MIN`/`_MAX` (two `QUIC_INITIAL_MTU` packets up to `QUIC_WINDOW_SIZE`) at parse time, because noq applies the value verbatim without clamping; every other controller parameter keeps its noq default.
- **Server queues**: each client has a byte-budgeted data queue (`CLIENT_QUEUE_BYTES`, 16 MiB of queued datagrams, each charged its payload plus a small fixed overhead) and an independent writer that awaits that connection's QUIC send capacity. A datagram that would exceed the budget is dropped, only for that client (WireGuard-style, counted by `packets_dropped_full`), so one slow client never head-of-line blocks the TUN reader or other clients. The budget is sized for the inner TCP, not for memory alone: when a client's QUIC drain is slower than the kernel feeds the server TUN this queue is the bottleneck buffer, and Linux lets one TCP socket keep up to 4 MiB in flight (`tcp_wmem` autotuning), so a queue smaller than that loses segments on every burst — the earlier 1024-packet (~1.4 MB) queue tail-dropped tens to hundreds of segments per 10 s server→client run on a LAN pair and cost about 19% of download throughput (measured 2026-10-21: ~1010 → ~1200 Mbit/s with the drops gone, matching the client→server direction, where the client TUN reader awaits QUIC directly and never drops). Counting bytes rather than packets keeps a backlog of tiny packets (pure ACKs) bounded by the same budget. Each client's queued datagrams are copied into that client's own arena (`ClientDatagramQueue::arena`), not one shared by the TUN reader: a queued `Bytes` keeps its whole 64 KiB arena chunk alive, so a shared arena would let a slow client's small packets, interleaved with other clients' traffic, pin a chunk each and retain far more than the budget charges them; per-client arenas keep actual retention near the budget. The aggregate client-to-TUN writer queue is 512 packets; control publications use a separate bounded channel.

### Direct IP over QUIC Integration

The VPN mode maps each raw IP packet **directly to one unreliable, unordered QUIC datagram** (TLS 1.3) — a WireGuard-style data path: no retransmission, no ordering, and no head-of-line blocking. This reverses an earlier reliable-stream design (`ezvpn/6`): mapping packets onto datagrams is accepted with its trade-offs (a datagram is capped by the live path MTU, so an oversized packet is dropped rather than resegmented — see "Fixed Protocol Constants") in exchange for eliminating the stream's head-of-line-blocking cost. The handshake bi-stream stays open as a **reliable control channel** carrying only server-address publications. This still avoids the double encryption overhead of running WireGuard inside QUIC.

**Key Design Decisions:**
- **Data path (datagrams)**: the datagram body is the raw IP packet — no framing, no type byte, no offload metadata. QUIC preserves datagram boundaries, and control traffic rides a separate stream, so no disambiguation is needed (`prepare_ip_datagrams` + `send_datagram_batch` / `Connection::read_datagram` in `src/tunnel/stream.rs`). A GSO super-frame cannot fit in a datagram, so offload-tagged packets are software-segmented into per-MSS packets first, each sent as its own datagram; **GSO metadata is never forwarded on the wire, and GSO is not negotiated** (each side's TUN offload is a purely local concern — local read-GRO / write-batching).
- **Control path (stream)**: server address publications are framed `[len: u32 BE][0x01][json]` on the reliable bi-stream (`encode_server_addrs_frame` / `read_frame`); reliability matters there (add-only bypass routes), and the open stream keeps QUIC keep-alive/liveness working. A body larger than `MAX_FRAME_BODY` or a corrupt length is a protocol violation that tears the connection down, since stream framing cannot resynchronize.
- **Security**: Relies on iroh/QUIC's built-in encryption (TLS 1.3, with an ML-KEM-1024 key exchange), and on ML-DSA-87 keys proven in both directions (see "Mutual Authentication").
- **Efficiency**: Zero-copy forwarding where possible between TUN and QUIC buffers; on receive, consecutive same-flow TCP packets are re-coalesced into the local kernel TUN via GSO writes where the platform supports it.
- **Identification**: Clients identify via a random `u64` `device_id` generated at startup, allowing multiple sessions per iroh endpoint.
- **Reconnects**: The server automatically manages session limits and cleanup, allowing seamless reconnects from the same device ID.

**Device ID Generation:**

The `device_id` is generated at startup with `rand::rng().random::<u64>()`. It is a random session identifier, not an authentication secret; security relies on the server's and the client's authentication keypairs.

**Security Considerations:**

The `device_id` is used **purely for session tracking** within an already-authenticated iroh connection—it is NOT used for access control. Security relies on:
1. QUIC/TLS 1.3 encryption with an ML-KEM-1024 key exchange
2. The server's and the client's public-key authentication (see "Mutual Authentication")

Clients are keyed by `(EndpointId, device_id)`, so an attacker cannot hijack a session by guessing a `device_id` without also possessing the victim's iroh private key and an authorized client keypair.

**Collision Handling:**

The 64-bit ID space provides a ~2^32 birthday bound for collisions, which is sufficient for session tracking across reasonable client counts (thousands of concurrent sessions). Unpredictability is not a security requirement since `device_id` only differentiates sessions from the same authenticated endpoint. Random generation avoids predictable collision patterns and makes accidental collisions unlikely in practice.

### Segmentation Offload (GSO/GRO)

A datagram can only carry a single ~MTU-sized packet, so no coalesced super-frame ever crosses the wire — offload is a **purely local TUN concern** and is not negotiated between peers. `virtio_net_hdr` metadata (the 10-byte Linux TUN `IFF_VNET_HDR` format, parsed/serialized in `src/tunnel/offload.rs`) exists only between each side and its own kernel.

**Egress (TUN read → datagrams):** on a GSO-capable Linux TUN the kernel hands the reader coalesced TCP super-frames tagged with a `virtio_net_hdr`. Because a super-frame cannot fit in one datagram, `prepare_ip_datagrams` always software-segments it (`materialize_offload_into` → `segment_tcp_gso_into`) into plain per-MSS packets with recomputed checksums, each sent as its own datagram. A packet with no offload metadata is sent as one datagram directly.

**Ingress (datagrams → TUN write):** each received datagram is a single plain packet. On a GSO-capable Linux TUN the writer re-coalesces consecutive same-flow TCP packets from the write batch into a kernel GSO super-frame (`plan_tun_write_groups` / `assemble_tcp_gso_superframe`) so the kernel performs TSO — one write syscall instead of N. On platforms without TUN offload (macOS/Windows) each packet is written individually.

**Checksums:** the coalesced TCP checksum field holds the folded (not complemented) pseudo-header sum per the Linux `CHECKSUM_PARTIAL` convention, so the receiving kernel/NIC completes it per segment under TSO.

### Throughput Design

- **Bounded paced batch sends**: the client TUN reader (one call per batch of TUN reads, see below) and the server's per-client writers (one call per `recv_many` batch) queue datagrams through `send_datagram_batch` in `stream.rs`. One `try_send_many_datagrams` (the non-evicting batch queue carried by the noq and iroh forks) queues the longest prefix the send buffer holds and reports how many that was; when not even the next datagram fits, that datagram awaits `send_datagram_wait`, applying QUIC backpressure directly. The connection's state lock is shared with its driver, which holds it while it builds packets, so taking it once per run instead of several times per datagram keeps the producer from serializing against the driver (`max_datagram_size()` is likewise read once per batch). The evicting `send_many_datagrams` is never used: the send buffer charges each queued datagram its frame struct on top of its payload, so `datagram_send_buffer_space()`, exact for a single datagram, cannot size a run that is guaranteed to fit. The server TUN reader feeds a bounded queue per client and each independent writer drains it, preserving client isolation. Unguarded non-waiting sends are never used — they silently evict older queued datagrams while reporting success.
- **Batched TUN reads**: the client TUN reader blocks for one packet, then drains what the TUN already has queued (`try_read_buf`, up to `DATAGRAM_SEND_BATCH` (64) datagrams) and sends the batch with one `send_datagram_batch`: one `max_datagram_size()` read and one send-buffer check per batch instead of three lock acquisitions per packet. On Linux a GSO super-frame fills a batch by itself; it matters on TUNs with no offload (macOS utun, Windows, Android), which hand over one packet per read.
- **Batched datagram reads**: the client and server receive paths drain up to `DATAGRAM_READ_BATCH` (64) datagrams per `read_many_datagrams` call, one connection-lock acquisition per burst instead of per packet.
- **Batched TUN writes**: the TUN writer drains up to `WRITE_BATCH_SIZE` (256) inbound packets per `recv_many` to amortize task wakeups, then coalesces same-flow runs into kernel GSO writes where supported.
- **Datagram arena**: per-datagram `Bytes` are split off a long-lived 64 KB `BytesMut` (`copy_packet_to_arena`), so the allocator is hit once per arena chunk instead of once per datagram. Inbound datagrams arrive as owned `Bytes` from `read_many_datagrams` and cross the TUN-writer channel with no copy.
- **Zero-copy sends**: `Bytes` flow from the arena to the QUIC datagram send without copying.
- **Full-size UDP socket buffers**: iroh asks for 7 MiB socket buffers, which Linux silently caps at `net.core.rmem_max`/`wmem_max` (about 208 KiB by default); a buffer that small overflows under bulk traffic (UDP `RcvbufErrors`), and the loss lands on the congestion controller and the inner TCP flow. The netwatch fork (see `[patch.crates-io]` in `Cargo.toml`) sets the buffers with `SO_RCVBUFFORCE`/`SO_SNDBUFFORCE` first, which bypass the cap for a process with `CAP_NET_ADMIN` — ezvpn runs as root for the TUN device — and falls back to the capped options otherwise. It sits in netwatch's socket bind, so the sockets it rebinds after network changes keep the full size too.
- **Accurate RTT samples on fast paths**: the noq fork stamps each received batch as it is read (upstream stamps a whole receive cycle with the instant its driver poll began) and makes BBRv3 (`--congestion-control bbr3`) skip a non-positive RTT sample. Upstream, a cycle that outlasted a round trip could stamp an ACK before the packet it acknowledges was sent; the saturating `Instant` subtraction read that as a zero RTT, which the 10 s min-RTT filter held, zeroing the BDP estimate and leaving the congestion window to the ACK-aggregation term alone. On a sub-millisecond LAN path this swung the window between tens of kilobytes and hundreds of megabytes.
- **No false MTU black holes under congestion loss**: QUIC resets a path's MTU to the 1200-byte minimum when it sees several loss bursts that no later delivery of the same size explains, and at 1200 the datagram limit falls below the 1280-byte inner MTU, so every full-size packet is dropped as too large (`packets_dropped_too_large`) until discovery probes back up after a 60 s cooldown. Upstream's detector compares against a single remembered size, and stops learning from deliveries once one larger packet has been acknowledged; tunnel packets differ by a few bytes (packet-number length, coalesced frames), so ordinary congestion loss tripped it — a sustained 1 Gbit/s download between two multi-queue Linux VMs stalled to zero within a minute, for a minute at a time. The noq fork's detector keeps the newest delivery of each of a few sizes and discounts a burst followed by a delivery at least as large; a real black hole, where nothing of the lost size arrives afterwards, is still detected.
- **macOS utun fast path**: Darwin TUN splitting duplicates the `utun` fd and drives it with `AsyncFd` directly. Reads fill the packet arena with the 4-byte address-family prefix still attached, then strip that prefix by slicing; writes use `writev([prefix, packet])` so the IP packet does not need to be copied into a temporary header-prepended buffer.
- **Two runtime worker threads**: the CLI's Tokio runtime runs two workers (`RUNTIME_WORKER_THREADS` in `src/main.rs`; `TOKIO_WORKER_THREADS` overrides it for measurement) rather than one per core. One connection's data path is a chain of tasks — TUN reader, QUIC connection driver, its sending task (see below), endpoint driver, TUN writer — that hand packets on to each other, most of them through the connection's lock, so it gains little from more cores at once, and on a wide runtime the chain spreads over idle workers, where each handoff is a cross-thread wake and a contended lock. Between two 6-vCPU Linux VMs one tunnel moved 2.4 Gbit/s on one worker, 2.3 on two, 2.06 on three and 1.68 on six; a server with three busy clients moved as much in aggregate on two workers as on six (about 3 Gbit/s), and on one its downloads dropped to 1.9. Those numbers predate the sending task; with it, one tunnel with four TCP flows moved 3.9 Gbit/s each way on two workers and 3.4 down / 3.3 up on three. [Benchmarks](Benchmarks.md) describes the two VMs.
- **Linux: a connected UDP socket per busy peer (netwatch fork)**: on a multi-queue NIC with XPS configured the kernel picks the transmit queue of each datagram sent on an unconnected socket from the CPU the sending thread is on. The QUIC driver moves between runtime workers, so consecutive batches left on different queues and overtook each other, and virtio steers the peer's replies to whichever queue last transmitted, so both directions reordered. The inner TCP flow reads reordering as loss: between two 6-queue virtio VMs a transfer showed about 10,000 out-of-order events and 1,000 retransmits per 6 s and ran at 1.0 Gbit/s; with XPS disabled it ran at 1.65 Gbit/s with none, and with the process pinned to one CPU at 1.68 Gbit/s with about 100 retransmits and a few dozen out-of-order events per run. Whether XPS is set up, and how queues map to CPUs, is the NIC driver's choice; these guests' `virtio_net` gave each of its six queues one CPU. The kernel remembers a socket's transmit queue only while it holds a cached route, which a `connect(2)`ed UDP socket does, so the netwatch fork's per-peer connected sockets (the ones the macOS entry below describes, up to 64 on Linux) keep a peer's datagrams on one queue with XPS left as the driver set it. The main socket stays unconnected and shares its port with them through `SO_REUSEPORT`.
- **32 datagrams per UDP send (noq fork)**: a transmit is one send (`sendmsg` with UDP GSO on Linux, `WSASendMsg` with `UDP_SEND_MSG_SIZE` on Windows), so its trip through the network stack is shared by the datagrams in it, and with `tx-udp-segmentation` on it also reaches the NIC (on a VM, the host) as one buffer. Upstream's connection driver caps a transmit at 10 datagrams whatever the socket takes; the fork's caps it at 32. Between two virtio Linux guests with the offload on, one tunnel went from 2.2 to about 3.0 Gbit/s down and 2.8 up for the same CPU, level with Tailscale on the same pair, and with the offload off from 1.8/1.9 to 2.0/2.2; a Windows client's upload went from 1.33 to 1.64 Gbit/s. macOS takes one datagram per send and is unaffected. A batch larger than one UDP payload (65,507 bytes) fails with `EMSGSIZE` and is dropped whole and silently, and a batch also has to fit a frame of iroh's relay protocol (about 65,500 bytes): 32 datagrams fit both at any MTU up to 2046, and MTU discovery stops at 1452. For a larger MTU the fork's protocol layer also bounds a batch in bytes, at one UDP payload. Filling the payload exactly measured 3–5% faster; raising the cap for that would need the byte bound to respect the relay frame as well. The pacer still decides how much may leave at once, so slow paths send as before.
- **macOS: a connected UDP socket per busy peer (netwatch fork)**: XNU charges every UDP send that names a destination 25–40 µs of per-datagram PCB connect/disconnect, which `sendmsg_x` batching does not amortize and only a `connect(2)`ed socket avoids; because the QUIC driver then held the connection lock across each send (it no longer does, see below), the TUN reader waited out every one of them. The netwatch fork opens a connected socket per busy peer beside the unconnected main socket, and the noq fork adds the matching `UdpSocketState::send_connected`. The design, the kernel behaviour it relies on and the measurements are in [flexaccess-iroh's docs](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/nat-traversal-and-transport.md) under "Performance characteristics"; on an M2 Mac VM it took upload from 136 to 230 Mbit/s and download from 550 to 1000.
- **macOS utun reader**: the utun fd's socket buffers are raised from 512 KiB to 4 MiB (`UTUN_SOCKET_BUFFER_SIZE`) so a TCP sender's burst queues instead of hitting `ENOBUFS`, which the TCP stack treats as congestion. Between batches the reader polls the fd for up to 100 µs (`TUN_DRAIN_SPIN`) before parking: a park and wake per packet costs tens of microseconds and the kernel's utun output serializes against the reader on the socket lock, which capped uploads at 230 Mbit/s on the VM above; polling lifts them to about 470 Mbit/s. Polling holds a worker thread, so it is gated on the outbound TUN byte rate (`TUN_SPIN_MIN_RATE`, 10 MB/s over 20 ms windows), which a download's ACK stream stays well under.
- **macOS utun backlog**: the kernel moves a packet from the utun interface's send queue to the socket the reader reads only while fewer than `UTUN_OPT_MAX_PENDING_PACKETS` wait there, and that defaults to 1. Every `read` therefore emptied the socket and had to wake the interface's starter thread for the next packet: one thread handoff per packet, however much was queued. During an upload on the M2 Mac VM the interface queue held 700 packets and was dropping on overflow while the reader found the socket empty ten times per packet, and each successful `read` took 7–9 µs against 0.35 µs for an empty one. The reader now sets the limit to 32 (`UTUN_MAX_PENDING_PACKETS` in `src/net/device.rs`), so the starter thread delivers a run per wakeup: 450 → about 700 Mbit/s by itself. The limit stays small because the kernel counts the waiting packets by walking the socket's queue, under its lock, on every `read` and before every packet it adds (`ctl_getenqueuepacketcount` in XNU): 8 to 128 measured alike, 256 slower, and 1024 fell to 210 Mbit/s with 39 µs per `read`. With a backlog in place the polling above no longer changes throughput or CPU on that VM; it is kept because iOS has not been measured.
- **UDP sends outside the connection lock (noq fork)**: upstream's connection driver builds and sends its transmits in one critical section, so the connection's lock is held across every send syscall. On macOS, where each datagram is its own `sendmsg` of 6–7 µs, the driver held the lock for a whole batch (about 430 µs for 64 packets) and the TUN reader, which takes the same lock to queue the next batch, spent a third of its time waiting for it. The fork's driver takes the sender and its buffer out of the connection state, drops the lock for the send, and re-takes it to build the next transmit; only the driver task ever touches those fields. With the backlog above, a macOS upload went from about 700 to 800–950 Mbit/s (the low end over an IPv6 direct path, the high end over IPv4); between two Linux VMs, where a GSO batch is one send, it measured the same before and after (2.0 Gbit/s each way). On Windows it is not done: with the lock released a Windows client's download fell from 1.19 to 1.01 Gbit/s (upload unchanged), so there the driver holds the lock across the send, as upstream does (`SEND_UNLOCKED` in the fork).
- **Encryption and send in a task of their own (noq fork)**: a connection's driver built each transmit, encrypted it and sent it, one after the other, so one task carried the connection's whole send path. Between the two Linux VMs that task took 69% of the sending side's CPU and was saturated, while the process as a whole used 1.3 of its two workers: packet building was 24% of the task's time, AES-GCM 27% and the send syscall 12%. The fork's protocol layer can leave a 1-RTT packet in the clear and record what protects it, with the keys current as it was built, so that a key update in between does not reach it. The fork's driver then queues each transmit for a second task of the connection, which encrypts and sends them in order, outside the connection lock. The queue holds two transmits beside the one being sent and the driver stops building when it is full, which is how a socket that would block still holds the connection back. With the offload on, one tunnel went from 3537 to 3996 Mbit/s down and from 3069 to 3992 up with four TCP flows, and from 3139 / 3076 to 3939 / 4015 with one (medians of ten rounds on 2026-11-27, v0.0.75 against v0.0.76, on the pair that [Benchmarks](Benchmarks.md) describes; Tailscale read 3807 / 3704 and 3235 / 3234 in the same rounds). CPU per bit is unchanged for downloads and 7–9% lower for uploads; at a fixed 500 Mbit/s it is 6–9% higher, the price of waking a second task for small batches. The receiving side is then the slower one: under four flows its datagram buffer overflows at times (0–2200 inner TCP retransmits per 10 s run where there were 0–300, none of them lost by QUIC), and a ping during a download took 5.4 ms where it took 2.6. Only where a send takes a batch of datagrams: on macOS, with one datagram per send, the hand-over is paid per packet and an upload fell from about 900 to 510 Mbit/s, so there the driver keeps sending itself (see the entry above), and on Windows it keeps the connection lock across the send as before. A sender need not wake every task that waits on its socket (iroh's wakes the last to ask), so the driver has a sending task that waits for the socket try again each time the driver itself is polled, and the task ends with the driver rather than wait for a wake-up that may not come.
- **The direct path first, a relay path best effort (iroh fork)**: iroh's sender hands each transmit to the UDP socket or, on a relay path, to a queue (256 transmits) that its relay actor empties into the relay's connection. Upstream discards a transmit that either cannot take and reports it sent. The fork returns a full UDP socket's backpressure to noq instead, which keeps the transmit and retries it: the socket drains in microseconds, and a discard there would only come back as loss. A transmit the relay queue cannot take is still discarded. That queue is shared by all of the endpoint's connections, and noq retries the transmit it kept before it builds anything else for the connection, so waiting for a slot held a connection's direct-path packets behind one packet for its relay path, and any other connection's as soon as it had a relay packet of its own to send. Behind that queue iroh's relay actor likewise drops what a relay connection's own queue (64) cannot take. A tunnel that stays on a relay, on a network that leaves it no direct path, therefore loses packets under load where a direct one is paced, through a self-hosted relay with no rate limit as through the public ones, which limit rates as well. An inner packet lost this way is not sent again by the tunnel, which carries each one in an unreliable QUIC datagram: inner TCP retransmits it, and an inner UDP application gets it back only if it retries itself. That is the intended order: a relay is the fallback, and it must never slow a direct path down.

### IP Pool Management

```mermaid
graph TB
    subgraph "IPv4 Pool (Server)"
        A[Network: 10.0.0.0/24]
        B[Server IP: 10.0.0.1]
        C[Available: 10.0.0.2 - 10.0.0.254]
        D[Allocated Set<br/>tracks in-use IPs]
    end

    subgraph "IPv6 Pool (Optional)"
        A6[Network: fd00::/64]
        B6[Server IP: fd00::1]
        C6[Available: fd00::2 onwards]
        D6[Allocated Set<br/>one IPv6 per client]
    end

    subgraph "Allocation"
        E[Client connects]
        F[Find first available IPv4]
        F6[Find first available IPv6]
        G[Mark as allocated]
        H[Return to client]
    end

    subgraph "Release"
        I[Client disconnects]
        J[Return IPs to pools]
    end

    E --> F
    E -.->|if IPv6 enabled| F6
    F --> C
    F6 --> C6
    F --> G
    F6 --> G
    G --> D
    G -.-> D6
    G --> H

    I --> J
    J --> D
    J -.-> D6

    style B fill:#FFE0B2
    style B6 fill:#FFE0B2
    style D fill:#BBDEFB
    style D6 fill:#BBDEFB
```

When both `network` and `network6` are configured, each client normally receives both an IPv4 and IPv6 address. If one family is exhausted in dual-stack mode, the server can still allocate the other family; if all configured pools are exhausted, the connection is rejected. If `network` is omitted, the IPv4 pool is not created and the server runs IPv6-only. The default IPv6 strategy allocates sequential /128 client addresses with release/reuse behavior similar to IPv4; `ip6_strategy = "node-id"` instead derives stable client IPv6 addresses from client iroh node IDs, derives the server IPv6 address from the server `EndpointId`, and rejects duplicate derived addresses. With a /64, sequential IPv6 pool exhaustion is not a practical concern for normal deployments.

### Platform-Specific Details

| Platform | TUN Device | Route Configuration | Privileges |
|----------|------------|---------------------|------------|
| Linux | `/dev/net/tun` | `ip route add` | CAP_NET_ADMIN or root |
| macOS | `utunX` | `route add` | root |
| Windows | `wintun.dll` | IP Helper API: `CreateIpForwardEntry2`/`DeleteIpForwardEntry2` (VPN routes and underlay bypass host routes), `GetBestRoute2`/`GetIpForwardTable2` (underlay next hop) | Administrator |

**TUN subnet route.** A TUN configured with an address and netmask has the
whole subnet routed onto it on every platform, as Linux does on its own. macOS
needs help for IPv4: utun is point-to-point, so the kernel installs only a host
route to the destination and ignores the netmask. `TunDevice::create`
(`configure_macos_ipv4` in `src/net/device.rs`) assigns the address,
destination and netmask with one `SIOCAIFADDR`, then adds the subnet route with
an `RTM_ADD` on the `PF_ROUTE` routing socket; the route goes away with the
interface. Without it a macOS server, whose destination is its own address, has
no route back to its clients. The `tun` crate's own macOS IPv4 setup is
bypassed: its per-field ioctls leave a classful netmask, and its routing step
runs `route add` with the destination as gateway, which the kernel rejects for
the server's own address while `route` still exits 0. IPv6 needs nothing, since
the kernel adds the prefix route for an `inet6` address. Clients use a host mask
(see "Client Isolation"), so no client gets a subnet route.

The GUI clients build on this same per-platform TUN/route code. On Apple the OS
hands the extension a `utun` fd (`docs/Apple-App.md`); on Android the
`VpnService` hands the core its `establish()`ed tun fd and owns routes/DNS
itself (`docs/Android-App.md`); on Windows the native GUI P/Invokes
`ezvpn.dll`, which drives the desktop `VpnClient` (wintun + `netsh`) in-process
(`docs/Windows-App.md`).

#### Android Split DNS (In-Tunnel Forwarder)

Android's `VpnService` has no per-domain DNS: `addDnsServer` replaces the
resolvers for every name, and an app cannot bind port 53. The Android app
therefore implements match domains the way Tailscale's MagicDNS does: the VPN's
DNS server is a proxy address routed into the tun (`198.18.0.53` /
`fd7e:7a00:d45::53`), and the client data path (`src/tunnel/dns_proxy.rs`)
intercepts UDP/53 to it, forwards matched names to the tunnel's resolvers
(ordinary sockets — the OS routes them back through the tunnel) and everything
else to the underlying network's resolvers through `protect()`ed sockets the
service hands over, rewriting DNS ids per in-flight query and writing answers
back into the tun. TCP SYNs to the proxy's 53/853 get a RST; oversized answers
are truncated (TC). The hook is a `None` on every non-Android caller of
`run_tunnel`; the design and limits are in `docs/Android-App.md`.

### Split-Tunnel Overlap Standby (Client)

Routing a subnet the host is on into the tunnel would cut off on-link hosts,
including the gateway carrying the tunnel's own underlay. So while a configured
split-tunnel route overlaps a network the host is currently on, the client
stands by: the session stays up, but its split-tunnel routes are withdrawn
until no route overlaps. The Apple and Android apps do the same (see
[Network overlap standby](Apple-App.md#network-overlap-standby) and
[Network changes and overlap standby](Android-App.md#network-changes-and-overlap-standby)).
On Android each change establishes a new interface, and the running session
moves onto its fd (`TunSwaps`).

On-link subnets are enumerated in `net/local_networks.rs` (skipping loopback,
point-to-point — which covers tun/utun — not-running interfaces, and IPv6
link-local). `connect()` checks them after the handshake, so only address
families the server actually assigned count, and before installing the
split-tunnel routes: on a conflict it brings the session up without them. Every
reconnect attempt decides afresh. The status reports the conflict as `standby`
(`split-tunnel route <cidr> overlaps current network <cidr> on <iface>`, the
Apple app's wording), with `state` still `connected` and `routes`/`routes6`
listing what is actually installed, which is nothing on standby.

**Mid-session watch (the come-home case).** While any non-exempt route is
configured, `connect()` polls the on-link networks every 5 s beside
`run_tunnel` (`LocalNetworkWatch`: one `getifaddrs` sweep; polling by design —
the event-driven watcher crates poll on macOS anyway, the prioritized
platform) and re-runs the check when the set changes. A conflict withdraws the
split-tunnel routes (`SplitRoutes`); its end installs them again. The QUIC
session, the TUN device, the gateway host routes and the underlay bypass routes
are untouched either way, so resuming needs no reconnect. Should the routes fail
to install on resume, the client closes the session and surfaces that error.

**Full-tunnel carve-out (desktop, Apple and Android apps):** default routes and
the `/1` half-routes they expand to (`prefix_len <= 1`) are exempt. Full tunnel
relies on connected-route specificity plus the bypass set below; only a
*specific* routed prefix overlapping an on-link subnet counts. When one does,
standby withdraws every configured route, the exempt ones too, as the Apple app
does. Android's VPN routing table has no connected routes, so the Android app
adds the on-link subnets under a full-tunnel route to its bypass set instead.

**Gateway host-route exemption (all platforms):** the check covers only the
*configured* split-tunnel routes. The server-advertised gateway host prefix
(`/32`/`/128`), which is always routed, is not checked, and standby keeps it on
desktop. In the very rare case where the server's VPN gateway IP falls inside an
on-link subnet, the more-specific host route shadows that single local address
for the duration of the session (the rest of the subnet is unaffected). The fix
is server-side: choose a VPN `network` prefix unlikely to collide with the LANs
clients connect from.

### Underlay Bypass Routes

iroh's QUIC transport may reach the server (or a relay) over a public address
that happens to fall inside one of the client's routed VPN prefixes — most
commonly the server's public IPv6 when a broad IPv6 CIDR is routed. Without
intervention the VPN route would capture the transport's own underlay packets
and feed them back into the tunnel, deadlocking the connection. To prevent this,
`ezvpn` installs a host-specific (`/32`/`/128`) **bypass route** for each such
peer address, pinned to the underlay default gateway captured before the VPN
routes were installed (`BypassRouteManager` in `tunnel/client.rs`).

The trigger is purely topological: *any* underlay address the transport may use
that overlaps a routed prefix needs the bypass, independent of how that address
is reachable. An ingress+egress server address and an egress-only one (reached
via stateful NAT/hole-punching) both form direct paths that self-capture without
the bypass — reachability only governs whether a direct path forms at all, not
whether a candidate address needs pinning.

**Only global-scope addresses are bypassed.** Private-scope candidates
(RFC1918/ULA/link-local — the server's LAN addresses) are never bypassed, even
when a routed prefix covers them — the same filter the iOS client applies to
its `excludedRoutes` (`overlapping_underlay_excludes`). This is sound because
of the overlap check above: a session only routes while no specific routed
prefix overlaps the local network (every client stands by), so a
private-scope server address inside a
routed prefix is unreachable off-tunnel anyway; and in full tunnel the
connected LAN route is more specific than the installed `/1` halves, so the
local network needs no pinned route either. Bypassing such an address would
only blackhole a real tunnel destination that shares the server's LAN address
(e.g. a DNS server on the VPN host). Residual self-capture — iroh probing a
private candidate into the tunnel — dies in the data path: `run_tunnel` drops
TUN packets carrying a local iroh UDP port, so the probe never validates.

**Two address sources, no path-snapshot watch.** The client learns the addresses
to bypass from exactly two sources:

1. **Eager relay bootstrap (one-time, client-side).** Before the VPN routes are
   installed, the client resolves its full relay set (configured relay URLs, or
   the default relay map) for both families and pins each address a VPN route
   would capture. This guarantees the relay fallback path survives route
   installation, with no startup race to wait on (`add_iroh_bypass_routes`).
2. **Server-published candidate addresses (server-driven).** The server's own
   candidate underlay addresses (`endpoint.addr().ip_addrs()`) reach the client
   in the handshake response (seeded into the manager at onboarding, before VPN
   routes go in) and then ongoing over the data path — every
   `SERVER_ADDR_PUBLISH_INTERVAL` (30s) for loss tolerance, and promptly whenever
   `Endpoint::watch_addr()` reports a change. The client merges each set into the
   manager. These addresses are authoritative: they need no DNS and no
   path-selection race, so they pre-empt the self-capture of a server address
   iroh has discovered but not yet selected for the active path. See "Server
   Address Publication" below.

The client deliberately does **not** watch iroh's per-connection path snapshots
to discover addresses. That watch was unreliable — it blocked on inline relay
DNS and only ever saw the latest coalesced snapshot, so a server address that
appeared transiently was missed — and is fully superseded by the server's
authoritative publication. See "Server Address Publication" below.

**The bypass manager is add-only.** A bypass route, once installed, is kept until
the connection closes (each route guard's `Drop` removes it). A published set
that omits an address never removes its route: the published set can fluctuate as
the server's discovered addresses change, and removing on first absence would
cause add/remove churn, self-capturing the address into the tunnel in between —
the exact failure the bypass exists to prevent. A bypass route only pins one
peer's underlay address (the server's transport address) off the tunnel, so
keeping a no-longer-listed one for the session is harmless.

**Application is best-effort and per-address, not a transaction.**
`BypassRouteManager::update` adds each required address independently: a
committed bypass is kept, and a failure to add one address is logged and skipped
rather than aborting the rest. The required set is the full resolved relay map
(both address families) plus the server's published candidate addresses, so a
single address that transiently cannot be pinned — e.g. a relay whose per-IP
route is briefly a gateway-less cloned entry during startup — must not block
pinning the endpoint iroh actually selected. In a full tunnel an aborted batch
would leave the live transport captured into the tunnel and stall the connection.

**Gateway resolution falls back to the captured default gateway.** A bypass must
be pinned to a real next-hop gateway; a gateway-less (link-scope) host route
would black-hole the address. When the freshly queried per-IP route either
resolves through the VPN tunnel itself (a direct path discovered *after* the VPN
routes went up) or resolves via a physical interface but yields no next-hop
gateway (a transient cloned-route state), `ezvpn` re-pins via the underlay
default gateway captured while the routing table was still pristine
(`resolve_bypass_route_info` in `net/device.rs`). Only if no usable captured
gateway exists is the bypass refused.

Both the best-effort application and the gateway fallback live in the
cross-platform layer (`update` and `resolve_bypass_route_info`); the
per-platform code (`add_bypass_route_impl`) only issues the single host-route
add, so the behavior is identical on Linux, macOS, and Windows.

Only addresses iroh *may use* for transport are ever bypassed: the manager's
required set is the resolved relay set plus the server's published candidate
underlay addresses — never arbitrary destinations. That candidate set is the
server's full address enumeration (both families, **public and private** — a peer
on the same private network reaches the server over its private address), so it
legitimately includes private/LAN addresses; which one a given client actually
uses depends on where it connects from. The server **excludes its own VPN overlay
addresses** (its tun-subnet gateway, e.g. `10.99.0.1` / `fd11:…::1`) from the set:
those are overlay, never underlay transport, so pinning them off the tunnel would
be wrong (`server_candidate_addrs` in `tunnel/server.rs`). A bypass pins **only those transport
endpoints, not the rest of the routed prefix**: other hosts inside the same CIDR
still route through the VPN normally. In a full tunnel (`0.0.0.0/0`/`::/0`) the
server and relay addresses are always covered and thus always pinned; in a split
tunnel only an endpoint that overlaps a routed CIDR is — typically zero bypass
routes, or just the server's own host address per overlapping prefix. The
membership test is a pure per-IP prefix check (`ip_covered_by_vpn_routes` in
`tunnel/client.rs`), so the common split-tunnel triggers are: the client sits
inside the same private network as the server (the routed private prefix
contains the server's LAN address, which is precisely the address iroh selects
for transport there), or a routed IPv6 CIDR is broad enough to contain the
server's public IPv6.

**Caveat (user-visible).** As a consequence, the one address used for tunnel
transport is reachable only over the underlay, not through the VPN, while the
client is connected. If that same host also exposes resources meant to be reached
*through* the tunnel, those must be addressed by their **VPN-internal IP** (the
in-subnet server/peer address, e.g. `10.x` / `fd11:…`) — not by the public
address that doubles as the tunnel underlay endpoint.

The most confusing instance is the **VPN server itself**: because the pinned
address is the server's *own* transport endpoint, an identical-looking public
address (e.g. an egress-only IPv6) is reachable through the tunnel on *any other*
host but **not** on the VPN server, where it is pinned to the underlay. This
asymmetry reads as a bug but is expected — the server's address doubles as the
tunnel underlay endpoint, so reach the server by its VPN-internal subnet IP
instead. This is documented for end users in
[Bypass routes for the tunnel's own traffic](https://flexaccess.dev/ezvpn/cli#bypass-routes).

### Server Address Publication

The server is the authoritative source of its own underlay addresses, so it
publishes them to each connected client instead of having the client guess from
iroh path snapshots. The candidate IP set comes from `endpoint.addr()`, minus the
server's own VPN overlay addresses (iroh enumerates every local interface,
including the server's tun, so its overlay gateway is filtered out — see
`server_candidate_addrs`). It reaches the client two ways:

- **At onboarding, in the handshake response** (`VpnHandshakeResponse.server_addrs`,
  reliable bi-stream). The client seeds these into its bypass manager during
  setup — alongside the eager relay bootstrap, before VPN routes are installed —
  so a direct server address that a VPN route would capture is pinned
  immediately, with no wait for the first periodic publication.
- **Ongoing, over the control stream** (`ServerAddrsMsg`, frame type `0x01`). A
  per-connection task (`run_server_addr_publisher`) sends it once immediately on
  connect, then every `SERVER_ADDR_PUBLISH_INTERVAL` (30s), and promptly on any
  `Endpoint::watch_addr()` change. It rides the reliable bi-stream that stays
  open as the control channel (IP traffic goes over datagrams), enqueued
  non-blocking — a full queue skips the tick rather than wait — and
  self-terminates when the connection closes.

The client feeds every received set (handshake or control frame) into its bypass
manager (add-only, filtered to VPN-covered IPs); a publication skipped under
queue pressure is recovered by the next tick, and addresses discovered after
onboarding arrive over the control stream.

The message is its own frame *type*: a client that installs no capturing routes
simply ignores `0x01` frames.

### Direct-Path Exclusion (Client)

iroh offers every server address as a direct-path candidate, the addresses of
other VPNs on the server included, so a client on the same overlay (e.g.
Tailscale, `100.64.0.0/10`) can end up tunnelled inside it. That is a valid
deployment as often as a mistake, and an overlay is not recognizable by address
(it shares ranges with CGNAT and ordinary LANs) or visible at path selection
(iroh knows the socket address, not the interface), so the client never blocks
it on its own. Instead `exclude_direct_paths` (`[iroh]` in the TOML,
`--exclude-direct-path`, `exclude_direct_paths` in the FFI config JSON) lists
networks to keep off.

A non-empty list installs `ExcludingPathSelector`
(`src/transport/path_selector.rs`) through iroh's `path_selector` hook, which
iroh publishes only under its `unstable-custom-transports` feature (the feature
makes the selector types public; the selection machinery is the same one every
endpoint runs). iroh's default selector is not public, so ours reproduces its
rules — direct paths before the relay, lowest RTT with a 3 ms IPv6 advantage,
and a 5 ms margin before a same-tier switch — and skips any direct path whose
remote IP (IPv4-mapped addresses canonicalized) is in an excluded network. An
excluded current path is left as soon as any allowed path (the relay included)
has stats; with none, the selector returns no selection, which iroh treats as
"keep the current path", so an excluded path can keep carrying the tunnel
until an allowed one appears. Before iroh's first selection the connection
runs on whatever path it was dialed over. iroh keeps probing the excluded
addresses. An empty list keeps iroh's default selector.

### Security Model

The security model is private-resource access, not anonymity. Public-key
authentication of the server and of the client, and QUIC/TLS encryption,
protect the tunnel from unauthorized peers and keep VPN payloads confidential
from iroh relays. The key exchange (ML-KEM-1024) and both authentication
signatures (ML-DSA-87) are post-quantum algorithms, chosen so that traffic
recorded today stays confidential, and authentication unforgeable, against a
future quantum computer, as far as those algorithms hold: they resist the
attacks known today, which is not a proof that none will be found. The cryptography is the shared layer's:
[flexaccess-iroh's cryptography notes](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/cryptography.md) list what is and is not
post-quantum (the key exchange of an endpoint's TLS to its relays is, with no
classical one to fall back to; the relays' certificates, ECDSA or RSA from the
public web PKI, and iroh's Ed25519 endpoint ids are not).
Relays and discovery services may still see metadata such as participating
endpoints, timing, volume, and relay use when they are involved.

```mermaid
graph TB
    subgraph "Authentication"
        A[Server and client keypairs<br/>ML-DSA-87, flexaccess-keys format]
        B[Server proven before the client sends its key<br/>client verified before IP assignment]
    end

    subgraph "Encryption"
        C[Iroh QUIC<br/>TLS 1.3, ML-KEM-1024]
        E[Forward Secrecy]
    end

    subgraph "Isolation"
        F[Single Instance Lock<br/>prevents conflicts]
        G[Session Keys<br/>per-connection]
    end

    A --> B
    C --> E

    style E fill:#C8E6C9
    style F fill:#FFF9C4
```

#### Local Control Endpoint

Each running instance serves a local status endpoint (Unix domain socket in the
runtime directory; Windows named pipe). The protocol is **request-free and
read-only**: on connect, the listener writes one JSON status snapshot and
closes — a connection cannot send anything the daemon acts on.

Because of that, the endpoint is deliberately **world-connectable** so
`status`/`list` work without sudo:

- Unix: the runtime directory is `0755` (world-traversable, root-writable only)
  and the socket is `0666` (`connect(2)` needs write permission on the socket
  inode).
- Windows: the pipe is created outbound-only (`PIPE_ACCESS_OUTBOUND`) and the
  querier opens it read-only, which the default pipe DACL grants to Everyone.

Mutation is out-of-band and privileged. On Unix, `client stop` reads the PID
from the lock file and sends SIGTERM, which requires root (signaling a
root-owned process). Windows has no SIGTERM, and a client's lock file cannot be
read while the client holds it, so there each client serves a second pipe,
`\\.\pipe\ezvpn-client-<instance>-stop`, whose protected DACL grants access to
SYSTEM and Administrators only. `client stop` connects (which needs an elevated
prompt), writes a stop byte, and waits for the client to close the connection,
which it does once it has shut down and before it releases its instance lock,
then for its status endpoint to go away; no status query precedes the request.
The client
creates the pipe's first instance with `FILE_FLAG_FIRST_PIPE_INSTANCE`, which
fails if any other process holds the name, and only callers the DACL admits can
add instances. An unprivileged process that takes the name first can keep a
client from serving the pipe (it then stops on Ctrl-C only), but it can never
stop the client, and closing the connection alone does not make `client stop`
report a stop. A request goes to the process serving the pipe at
that moment, and the name is case-insensitive like the status pipe's. The
accepted trade-off is that any local user can read VPN status metadata
(endpoint IDs, assigned IPs, connection state) — comparable to what `ifconfig`
and the routing table already reveal locally.

#### ALPN and Protocol Versioning

The protocol version is checked at two different layers. Both checks use the one number `VPN_PROTOCOL_VERSION` in `src/tunnel/signaling.rs`. The ALPN string and the user-facing version string are built from it. Starting with v0.0.78, `ezvpn --version` and the startup log print it after the package version (`X.Y.Z (protocol N)`). The C FFI exposes it as `ezvpn_protocol_version()` and JNI as `EzvpnNative.protocolVersion()`, which the apps show next to the core version, so the user can check that a client and a server match.

- **ALPN/format version** — the advertised ALPN is the fixed value `ezvpn/N`, where `N` is the protocol version. A peer whose ALPN does not match exactly (e.g. the Ed25519-authenticated `ezvpn/8`, the token-authenticated `ezvpn/7`, or the token-bearing `ezvpn/4/<token>` of older builds) is rejected during QUIC ALPN negotiation, before any application streams are opened. It carries no embedded secret; access control rests on the server's and the client's authentication keypairs.
- **Wire protocol version** — `VPN_PROTOCOL_VERSION` is also carried inside the application handshake. A peer that negotiates a matching ALPN but sends a mismatched wire protocol version is rejected during the handshake exchange, not during QUIC negotiation. The version check runs **before** authentication, on the first message each side reads: the server checks the client's `AuthInit` before it proves anything, and the client checks the server's `ServerProof` before it looks at the proof.

#### Mutual Authentication

The server and every client hold an ML-DSA-87 keypair in the shared
[flexaccess-keys](https://github.com/flexaccessdev/flexaccess-keys) format
(`mldsa87-sec:` / `mldsa87-pub:` tokens, a public key's SHA-384 as a
`mldsa87-id:` public key ID or a `SHA384:` server fingerprint, key
files, and the client and server key CLI all live there — this
repo only parses, signs, and verifies). The server keeps its own key in a file
(`[auth] auth_key_file`) and its authorized clients, one `mldsa87-id:`
public key ID each, in an ssh-`authorized_keys`-style file
(`[auth] authorized_clients_file`). The file must exist but may hold no
client, so that a server can be set up before its first one: it then runs,
warns at startup and refuses every client. A client
pins the server's key by its fingerprint (`[auth] server_fingerprint`), which
the server logs at startup.

A private token and a public key ID each end in a 4-byte checksum, so a
mistyped one is refused where it is read: the key files and the
authorized-clients file at startup, `--auth-key`, and in the apps the config's
`auth_key` and `ezvpn_client_public_key_id` / `clientPublicKeyId`, which
validate a pasted key. Those two say which it was, a mistyped key or text that
is no key, and report the key library failing on a well-formed key as neither:
an app that re-derives its stored keys' IDs must not take that for a key that
is not one and drop it. The fingerprint carries none: a mistyped one names no
key, so the server's proof fails.

The transcript is the shared one in
[flexaccess-iroh](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/cryptography.md): a proof is an
ML-DSA-87 signature of bytes both ends export from the connection's own TLS
session (RFC 8446 §7.5), under a label of its direction and the context string
`ezvpn-auth-v1` (`src/auth.rs`), so a proof verifies on that one connection
only, never in the other direction, and never for another FlexAccess
application sharing the key format. A proof is accepted only on a session whose
key exchange was ML-KEM-1024. Neither proof rests on iroh's Ed25519 endpoint
ids: the server's id locates it, and the client's stays **ephemeral**.

On the handshake stream (`src/tunnel/signaling.rs`):

1. The client opens the stream with an `AuthInit`, which carries the protocol
   version and nothing about the client. (A QUIC stream reaches the peer only
   with its first bytes, so the client has to write something.)
2. The server answers with its `ServerProof`: its public key and its proof.
3. The client checks that the key is the one its `server_fingerprint` names and
   that the proof verifies. If not, or if what arrived cannot be a proof
   (unreadable, or longer than one may be), it closes the connection and ends with a
   permanent `AuthenticationFailed("server key not proven…")` — it has sent
   neither its key, its proof, nor anything else, so a server that is not the
   pinned one learns only what iroh's own handshake showed it (the client's
   ephemeral endpoint id).
   The close carries the application code `CLOSE_SERVER_KEY_NOT_PROVEN`, by
   which a server logs that a client rejected its proof; a close's reason text
   comes from a peer that has not authenticated and is never logged.
4. The client sends its `VpnHandshake` with its public key and its proof. The
   server (`verify_client_auth`, `src/tunnel/server.rs`) checks that the public
   key parses, that its public key ID is in the authorized-clients set, and
   that the signature is its proof of this connection.

Each failure is logged with its specific reason, but the wire rejection stays
generic (`"Public-key authentication failed"`). Verification happens before the
connection count is incremented and before any IP is allocated.

`max_clients` therefore counts authenticated sessions only, and a connection
that has not authenticated is bounded separately. It has `HANDSHAKE_TIMEOUT`
(10 s, `src/transport/mod.rs`) from arriving to send its `AuthInit`, take the
server's proof, deliver its handshake message and take the reply, one deadline
for the whole exchange, after which the server drops it. At most `MAX_PENDING_HANDSHAKES` (64, `src/tunnel/server.rs`)
connections are in that state at once, and one arriving beyond them is refused
at once, for its client to retry: the server keeps accepting while every place
is taken, because a connection it left unaccepted would wait in the QUIC
stack's own queue (65,536 attempts, with no deadline) behind whatever had been
abandoned there. Without the deadline a connection would last as long as it
acknowledged the server's keep-alives, holding what it had sent. The receive
buffers allow each 8 MiB of stream data and 4 MiB of datagrams, about 770 MiB
for the 64. That is the buffers' own count and an estimate of the memory, not
a ceiling on it: a queued datagram is charged its payload, and keeps the whole
received batch it arrived in allocated.

A client that is turned away (a key that is not authorized, a full server)
is waited on, within the same deadline, until it has the reply: the server
drops the connection next, and a client that never saw the reason would take
the close for a network failure and connect again. The two rejections differ
for the client: a refused key ends it, while "Server full" is marked `retry`
in the response and goes through the reconnect loop like a lost connection,
since room comes back as clients leave. A reply that fails or runs
out of time ends the connection before it becomes
a session, and the addresses assigned for it go back to the pools. The pools
count holders for this (`Lease`): a reconnecting client is given the address
it already has, so its older connection and a newer handshake can hold one
address at once, and it is free for another client only when the last of them
has let go.

Whether it is free at once depends on how the client left (`Release` in
`server.rs`). A client that closed its connection is done with its address. One
that closed it with `CLOSE_CLIENT_SUSPENDED`, or that was lost, may be back
under the same iroh identity with its interface, and its apps' connections,
still on that address, so the address is kept for it for up to 24 h
(`KEPT_ADDRESS_HOLD`). Other clients get addresses that were given up, then new
ones, and one that is kept, the oldest first, only when the pool has no other: a
kept address never makes the server refuse a client. An address assigned in a
handshake whose reply failed is kept too, without telling a returning client from
a new one. So in a pool with no other address left, a client that never got
through can cost a suspended one its address, which then reconfigures its
interface once when it resumes. The mobile session suspends
itself while unused on iOS (see [Apple-App.md](Apple-App.md#idle-suspend-ios)).
Desktop clients take a new identity with each process, so for them this matters
only between reconnects.

The client bounds its side of the handshake with the same timeout and treats
running out as a recoverable error, so a server that accepts a connection and
never answers is retried rather than waited on.

### Client Isolation

Inter-client traffic is dropped unconditionally on the server, in userspace, with no config flag and no firewall / `ip_forward` dependency.

The primary reason it is mandatory: client IPs are dynamic and constantly change — dynamically assigning non-overlapping client IPs is a core feature of this VPN — so only the server's VPN IP is stable. Any allow/deny policy keyed on client IPs would be unmanageable, so the safe default is to forbid all client-to-client traffic outright.

In `handle_client_data` (`src/tunnel/server.rs`), after the anti-spoofing source check, the inbound packet's destination IP is looked up in `ip_to_endpoint` / `ip6_to_endpoint`. A hit means the destination is another VPN client (or self), so the packet is dropped (counted by `packets_inter_client_blocked`) instead of being written to the TUN for the kernel to forward back out. Only client-assigned IPs live in those maps, so the server/gateway VPN IP and all external/internet destinations are unaffected — the gateway is the only in-VPN peer a client can reach. The drop is on the inbound side, so client→client packets never reach the TUN and the TUN reader never sees them.

**Host-prefix advertisement.** Because the gateway is the only reachable in-VPN
peer, the handshake's `network`/`network6` fields carry only the server's host
prefix (`server_ip/32` / `server_ip6/128`) — never the full VPN subnet. The
client configures its TUN with a host mask and explicitly routes the advertised
prefixes through the tunnel (`run_once` in `src/tunnel/client.rs`; the explicit
route is what makes the gateway reachable on Windows, where the TUN has no
point-to-point destination route, and for IPv6 on every platform). Client-side
this means traffic to other clients' VPN IPs is not even routed into the tunnel
by default — it would only be dropped server-side — and the tunnel never claims
an on-link subnet route that could shadow LAN addressing on the client.

**Pinging your own assigned IP** no longer enters the tunnel on any platform:
with only the gateway's host prefix routed, a self-ping matches no tunnel route
and is handled by local delivery (Linux's `local`-table route; macOS's own-address
host route via `lo0`). Before host-prefix advertisement, macOS sent self-pings
out the tunnel via the on-link subnet route, where the isolation check dropped
them — that quirk is gone along with the subnet route. Pinging your own VPN IP
has no real use case anyway, but it now behaves the same everywhere.

### Auto-Reconnect and Connection Health

VPN mode includes automatic reconnection when a connection attempt fails or the tunnel connection drops. This handles scenarios like server restarts, a server that is not up yet when the client starts (boot order, maintenance), or network partitions.

**Configuration:**
- `auto_reconnect = true` (default): Retry every failed connection attempt — the first one included — and every lost connection with backoff
- `auto_reconnect = false`: Exit on the first failed attempt or drop
- `max_reconnect_attempts`: Cap on consecutive retries before giving up (unlimited if not set); a successful connection resets the count, so the cap is per outage

**Reconnect policy** (`VpnClient::run_with_reconnect`, `src/tunnel/client.rs`):
- Every recoverable failure (`ConnectionLost` / `Network` / `Signaling` — see `VpnError::is_recoverable`) is retried. The first attempt is no different from any later one: a server that is down or not up yet is the ordinary case, not an error to exit on.
- Permanent errors (`AuthenticationFailed` / `Config` / `TunDevice` / `ServerConfigChanged`, …) never retry — the same credential and config would fail the same way every time.
- A long outage costs one bounded connect (`CONNECT_TIMEOUT`, 30 s) per attempt on the endpoint the client already holds, once a minute at the backoff cap. The desktop client has no event that cuts a backoff step short (no network-path or foreground signal), so the server's return is noticed up to a minute late.
- The mobile apps' first connect (`MobileSession::connect`, behind `ezvpn_connect` and the Android `connect`) retries the same way on its one endpoint, until it succeeds, fails for good, or the app ends it through its `ConnectCancel` (`ezvpn_connect_cancel`, on a stop during the connect). The mobile apps have no attempt cap.
- By design, the retries begin once the endpoint is up: an endpoint that cannot start (it never comes online, as with no network at start or no relay reachable) fails the start at once, on every client alike (the CLI, the Windows app's `ezvpn_start`, `MobileSession::connect`), with the startup relay probe's reason. The retry covers a server that is down or not up yet, which is what a client started at a time of its own choosing meets. A start before any network is up is left to each app's own way of coming back on: the system retries an on-demand start on Apple (see [Apple-App.md](Apple-App.md#connect-on-demand)) and the always-on start on Android, and the Windows app tries its sign-in resume again for a while (see [Windows-App.md](Windows-App.md)).
- On Android a change of the underlying networks during a connect that is still retrying ends it and connects again on the networks as they are: the endpoint takes them at its start, and a connect afresh holds an interface with their resolvers (`EzvpnVpnService.restartConnect`).
- The Apple app's fd-based session (`MobileSession::run`, `src/tunnel/mobile.rs`) runs the same backoff in place: it reconnects on the same endpoint, device id and utun fd, and reports progress through `ezvpn_run`'s event callback, which the extension shows as `reasserting`. If the server hands back different network settings (a restarted server re-allocated the address), the fd's interface is stale: the loop ends with `EZVPN_EVENT_RECONFIGURE` and the extension connects afresh and re-applies them. The Android service (`src/ffi_android.rs`) runs the same loop and polls its events through `state`: `reconnecting` shows as *Reconnecting…*, and `reconfigure` makes it stop the handle and connect afresh on a new interface.
- On iOS that session is suspended while nothing uses the tunnel, and one that is lost then, or cannot be connected again, waits for the next packet instead of the backoff alone (see [Apple-App.md](Apple-App.md#idle-suspend-ios)).
- The loop publishes its progress through `ClientStatusHandle::set_reconnecting` (failed attempts, last error, next attempt due) into the `ClientStatus` snapshot — `failed_attempts`, `last_error`, `next_attempt_secs` — which `ezvpn client status` prints on a `Reconnecting:` line while down and the Windows app reads through `ezvpn_status`.
- When the loop ends for good — retries used up (`MaxReconnectAttemptsExceeded`, which carries the last attempt's error), a permanent error, or a lost session with `auto_reconnect` off — the CLI process exits. The Windows FFI, whose process lives on, marks the status `"stopped"` with a `stop_reason` (`ClientStatusHandle::set_stopped`) and fires the final `EZVPN_EVENT_ENDED` through `ezvpn_start`'s event callback, so the app never reads the last `"disconnected"` as a reconnect still on its way. The same callback reports `CONNECTED` and `RECONNECTING` (`ClientStatusHandle::set_events`).

**Health Monitoring:**

Peer liveness is checked at two layers:

- **QUIC keep-alive** (15s interval) keeps NAT mappings warm and exercises the path.
- **QUIC idle timeout** (30s) closes a connection whose peer has gone silent;
  the client awaits `Connection::closed()`.
- **Application heartbeat** on the control stream: the client sends a `Ping`
  every 10s and the server's per-client session echoes it as a `Pong`. The
  client ends the tunnel after 30s without a `Pong`, and the server closes a
  connection after 30s without a `Ping`. QUIC keep-alive only proves that
  something acknowledges packets at the transport layer; a client has been seen
  sitting "connected" through the relay after a server restart until reconnected
  by hand. The heartbeat is answered by the session itself, so it fails whenever
  that session is gone.
- TUN read/write errors, datagram read errors, and control-stream read/write
  errors also end the tunnel. Any of these (if enabled) triggers a reconnect.

These values live in `src/transport/mod.rs` (`QUIC_KEEP_ALIVE_INTERVAL`,
`QUIC_IDLE_TIMEOUT`, `HEARTBEAT_INTERVAL`, `HEARTBEAT_TIMEOUT`).

**Data path (datagrams):**

Each IP packet is one unreliable QUIC datagram whose body is the raw IP packet —
no length prefix, type byte, or offload metadata. Datagram boundaries are
preserved by QUIC, and the only other traffic (control frames) rides a separate
stream, so no in-band framing is needed. A packet exceeding the connection's
current `max_datagram_size()` is dropped, not fragmented (`prepare_ip_datagrams` in
`stream.rs`).

**Control channel (stream framing):**

The handshake bi-stream stays open and carries server-address publications and the heartbeat.
Each frame is a `u32` big-endian length prefix, then `[0x01]` (`DataMessageType::ServerAddrs`),
then a JSON body. Heartbeat frames are `[0x02]` (`Ping`, client → server) or
`[0x03]` (`Pong`, server → client) followed by a `u64` big-endian sequence number
that the `Pong` echoes. An announced body length of zero or above `MAX_FRAME_BODY` is a
protocol violation and ends the connection (a byte stream cannot resynchronize
past a corrupt length).

**Implementation locations** (search by symbol name; line numbers may shift):
- Type enum: `DataMessageType` in `signaling.rs`
- Datagram data path: `prepare_ip_datagrams()` + `send_datagram_batch()` in `stream.rs`; receive via `Connection::read_datagram()`
- Control framing: `encode_server_addrs_frame()` / `encode_heartbeat_frame()` / `classify()` / `read_frame()` / `write_frames()` in `stream.rs`
- Client send (outbound): TUN reader task in `client.rs` - `send_datagram_batch()` on the connection
- Client receive (inbound): datagram task in `client.rs` - `Connection::read_datagram()`; control task - `read_frame()` then `classify()`
- Client liveness: task awaiting `Connection::closed()` or `run_heartbeat()` in `client.rs`
- Server heartbeat: `run_heartbeat_responder()` in `server.rs`
- Server send: TUN reader task in `server.rs` - `queue_client_datagrams()` to each destination client's independent writer
- Server receive: `handle_client_data()` in `server.rs` - `Connection::read_datagram()`

**Compatibility note:** Peers must speak the same framing version; there is no backward compatibility at 0.0.x.

**Connection Check:**

```mermaid
sequenceDiagram
    participant Q as QUIC Connection
    participant VPN as VPN Loop
    participant RC as Reconnect Logic

    loop Every 15s
        Q->>Q: Keep-alive ping
    end

    Note over Q: Peer silent past idle timeout (30s)
    Q-->>VPN: Connection::closed() resolves
    VPN-->>RC: VpnError::ConnectionLost

    alt auto_reconnect = true
        RC->>RC: Calculate backoff delay
        RC->>RC: Wait (1s, 2s, 4s... up to 60s)
        RC->>VPN: Reconnect
    else auto_reconnect = false
        RC->>RC: Exit with error
    end
```

**Reconnection Backoff** (`BACKOFF_*` in `src/tunnel/client.rs`):
- Base delay: 1 second
- Exponential growth: 1s → 2s → 4s → … → 32s → 60s
- Maximum delay: 60 seconds. The early steps catch a server restart within a minute or two; past them the doubling settles at the cap, so a server that stays down for hours or days is probed once a minute for as long as it takes, while its return is still noticed within a minute. A cap of several minutes would save little and read as a hang to anyone watching.
- Jitter: 0-500ms added to prevent thundering herd
- Counter reset: a tunnel that came up resets the consecutive-failure count, so the drop that ends it is the first failure of a fresh series (1s backoff)

### Relay-Only Server (Testing)

`server start --relay-only` leaves the server's endpoint without direct paths,
so every client reaches it through a relay: a way to test the relay path without
blocking UDP. It works with the default relays, which are rate-limited, as well
as with custom ones. It is a flag only, not a config file setting.

### Relay Failover (Server, Custom Relays)

Implemented in the shared
[flexaccess-iroh](https://github.com/flexaccessdev/flexaccess-iroh) crate
(`flexaccess_iroh::relay_failover::fail_over_home_relay`), run by
`VpnServer::run` alongside its accept loop; the design is documented once in
[flexaccess-iroh/docs/relay-failover.md](https://github.com/flexaccessdev/flexaccess-iroh/blob/main/docs/relay-failover.md).
A custom-relay server is dialable from off the LAN only while it is
**registered on its home relay** (n0 address lookup is off; clients dial by
relay hint, and a relay forwards QUIC Initials only to endpoints connected to
it). iroh re-homes on its own when a relay is really down, but not when the
relay keeps answering net-report probes while relay connections to it fail
(relays behind Cloudflare tunnels that reset idle WebSockets): net_report keeps
preferring it, the relay connection never re-establishes, and the server is
registered nowhere until the process restarts.

The failover watches `Endpoint::home_relay_status()`. After 60 s
(`RELAY_OUTAGE_FAILOVER`) without a connected home relay it takes the wedged
relay **out of the endpoint's relay map**; the forced net report can only
prefer a relay still in the map, so the endpoint homes on another configured
relay **in place**: same node id, same sockets, same direct paths, same
established connections, same TUN device. Nothing is rebuilt. The removed
relay is probed every 90 s (`RELAY_RESTORE_INTERVAL`) and put back once it is
connectable again. Relays that failed the **startup** probe are handled the
same way: the probe runs beside the endpoint as it comes online and takes them
out of the relay map (`CreatedEndpoint::relays`, which `run` receives and the
failover waits for), and the failover restores them, so a process that starts
during such an outage still comes online on the relay that works. That probe
can outlast the start by up to its 10 s timeout, so each endpoint's creator
keeps a `PendingCloses` and waits for it after closing the endpoint
(`close_and_finish` in `transport/endpoint.rs`): the close stops the probe,
and the probe's own endpoints must be closed before the runtime goes.

A reconnect at any point resets the outage clock. Non-home relays are connected
on demand and dropped after a minute idle, which is normal and never counts as
an outage. With the default relays the failover is pending forever:
reachability there rests on n0 publishing/resolution, not on one relay
registration. A custom relay set should therefore hold at least two distinct
relays. A single one is accepted as reduced-redundancy mode
(`RelayConfig::is_single_relay`, a warning at startup): there is nothing to
move onto, so the failover only nudges the endpoint into a fresh net report
and iroh keeps retrying that relay.

Whether the custom relays serve QUIC address discovery is one setting for all
of them (`relay_quic_addr_discovery`, on by default as in iroh), carried in
`RelayConfig` and built with `RelayConfig::from_settings` from the config
file, the CLI and both FFI configs. Relays behind an HTTP-only front such as
a Cloudflare Tunnel cannot serve it, and with it left on every start waits
out iroh's 3 s probe timeout.

The failover is shared with tunnel-rs and flextunnel through that crate: fix it
there, tag a release, and bump the tag here. Until flexaccess-iroh v0.0.7 this
was a watchdog that rebuilt the endpoint (dropping every connection) after a
`network_change()` nudge that did nothing on a stable host; both are gone.

### Client Network Consistency Check (Reconnect)

On reconnect the client compares the server's network params (`assigned_ip`, `network`, `gateway`, and the IPv6 trio) against the params established on the first successful handshake. A change to *just* the assigned client IP (`assigned_ip` / `assigned_ip6`) is not fatal: the client logs a warning, adopts the new IP as the baseline, and rebuilds the TUN device and routes for the new address (every `connect()` builds these fresh anyway). This is what a server restart that reassigns a different IP looks like. A change to any other field (`network`, `gateway`, or the IPv6 trio) is a fatal `VpnError::ServerConfigChanged` that quits the program instead of reconfiguring into inconsistent routing / TUN state. The stable per-process `device_id` (generated once in `VpnClient::new`) means the server normally re-assigns the same IP, so reassignment is the exception, not the norm. See `check_params_against` / `NetworkParams::non_ip_fields_eq` in `src/tunnel/client.rs`.

---
