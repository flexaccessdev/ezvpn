# Apple App

A native SwiftUI GUI client for iOS and macOS that connects to an `ezvpn` server
built from this repo. The packet-tunnel provider ships as a Network Extension —
an **app extension on iOS** and a **system extension on macOS** (the packaging
Apple requires for Developer ID distribution outside the App Store). macOS is
distributed as a signed, notarized Developer ID `.dmg` (no Apple Developer
account needed to run it); iOS installs only via a development-signed build to a
registered device (no App Store or TestFlight).

The Apple client is split across two repositories:

- **This repo (`ezvpn`)** — the Rust core, packaged as `libezvpn.xcframework`
  (static-library slices for `aarch64-apple-ios` and `aarch64-apple-darwin`)
  plus a small C FFI. This is where the Apple Network Extension Rust code and
  build script live.
- **[`ezvpn-apple`](https://github.com/flexaccessdev/ezvpn-apple)** — the Swift Xcode
  project: a SwiftUI app and the packet-tunnel provider (`NEPacketTunnelProvider`,
  app extension on iOS / system extension on macOS) that links
  `libezvpn.xcframework` (consumed via a Swift package binary target).
  Build/sign/run instructions live in that repo's README.

## Scope

In scope:

- **Dual-stack split tunnel** — IPv4, IPv6, or both, to explicit routed
  prefixes. Both route lists are optional and independent.
- **Experimental full tunnel** — `0.0.0.0/0` for IPv4, `::/0` for IPv6, or
  both, as in the desktop CLI. The overlap check exempts them (see
  [Split-Tunnel Overlap Standby](Architecture.md#split-tunnel-overlap-standby-client)),
  and the underlay bypass below keeps the relay and server addresses known at
  connect out of the tunnel (not ones learned later in the session). On iOS,
  configure tunnel DNS servers too.
- **Optional tunnel DNS (iOS only)** — applied in-app by the extension via
  `NEDNSSettings`, including conditional forwarding with `matchDomains` because
  iOS ignores installed DNS profiles while a VPN is active. The macOS build
  leaves the system's DNS configuration untouched.
- **Optional underlay bypass** — automatically carves the few server underlay
  addresses that overlap a routed prefix back out of the tunnel (see below).
- **Native Apple testing** — a Packet Tunnel Provider does not run in the iOS
  Simulator; the macOS build runs natively rather than through Catalyst.

Out of scope (by design):

- **App Store / TestFlight** submission — iOS is development-signed only. macOS
  *is* distributed outside the App Store via a Developer ID-signed, notarized
  `.dmg` (the tunnel ships as a system extension).

## How it reuses the core

The app-extension data plane is the **same** portable code the desktop client
uses. It differs in who owns the tunnel device and routing table:

| Concern | Desktop CLI | iOS/macOS app extension |
|---|---|---|
| TUN device | created by `ezvpn` (`TunDevice::create`) | created by the OS; `ezvpn` wraps the handed-over fd (`TunDevice::from_raw_fd`) |
| Routing / IP / MTU | `ip`/`route`/`netsh` | `NEPacketTunnelNetworkSettings` (extension) |
| Underlay bypass | `BypassRouteManager` host routes | `NEIPv4Settings`/`NEIPv6Settings` `excludedRoutes` |
| Single-instance lock, control socket | yes | not used (the OS owns the extension lifecycle) |

The Darwin `utun` fast path (4-byte address-family-prefixed frames) is shared
via the `target_vendor = "apple"` cfg, so the read/write hot path is identical.
The mobile and desktop clients share the handshake (`perform_handshake`) and
packet loop (`run_tunnel`). IP packets travel in QUIC datagrams.

Key source in this repo:

- `src/tunnel/mobile.rs` — `MobileSession` (connect → handshake → run) and the
  network-config it returns to the extension (shared with the Android
  `VpnService`, see `docs/Android-App.md`).
- `src/ffi.rs` — the C entry points.
- `src/net/device.rs` — `TunDevice::from_raw_fd` and the shared Darwin fd I/O.
- `ios/ezvpn.h` — the C header (also the authoritative JSON config/result shapes).
- `build-apple.sh` — builds the iOS device and native macOS arm64 slices and
  bundles them into `libezvpn.xcframework` (with the header) in `dist/apple`.

## C interface

The extension drives the tunnel with three calls (full signatures and JSON
shapes in [`ios/ezvpn.h`](../ios/ezvpn.h)):

1. `ezvpn_connect(config_json, cancel, out_buf, out_len)` — create an iroh
   endpoint, connect, handshake. A server that is down or not up yet is
   retried with the desktop backoff, as the CLI retries its first attempt;
   a permanent error (a refused key) returns at once, and `stopTunnel` ends
   the retries with `ezvpn_connect_cancel(cancel)` (the cancel comes from
   `ezvpn_connect_cancel_new`). Returns an opaque handle and writes the
   assigned network config (IPv4 and/or IPv6 addresses, gateway, MTU, and the
   computed `excluded_routes`/`excluded_routes6`) as JSON.
2. `ezvpn_run(handle, utun_fd, on_event, ctx)` — start the packet loop on
   the OS-provided `utun` fd (obtained after the extension applies the network
   settings). A lost session (server restart, heartbeat or idle timeout) is
   reconnected in place with backoff; `on_event` reports `RECONNECTING` /
   `RECONNECTED` (the extension toggles `reasserting`), `ENDED` (the extension
   cancels the tunnel with the reason), or `RECONFIGURE` (the server handed
   back different network settings: the extension stops the handle, connects
   afresh and re-applies them).
3. `ezvpn_stop(handle)` — tear down and free the handle.

With `suspend_when_idle` in the config, `ezvpn_suspend(handle)` says that nobody
is waiting for the tunnel (see [Idle suspend](#idle-suspend-ios)).

Plus one optional debug readout: `ezvpn_conn_path(handle, out_buf, out_len)` —
a point-in-time JSON snapshot of the live iroh path(s) (direct/relay, RTT,
which is selected), mirroring `ezvpn client status`. The app surfaces it as the
"Connection path" sheet; callable any time between connect and stop, empty
while no path is established, with `suspended` true if that is because the
session is suspended.

```
EzvpnApp (SwiftUI)            PacketTunnel (NEPacketTunnelProvider)
  installs VPN config  ──VPN──▶  startTunnel:
  start/stop                       ezvpn_connect(json) ──▶ libezvpn
                                   setTunnelNetworkSettings   (iroh connect
                                   ezvpn_run(utun_fd) ─────▶   + handshake
                                  stopTunnel: ezvpn_stop        + packet loop)
```

## Underlay bypass in the Apple app

If a routed prefix covers an address iroh's own transport uses — the server's
public underlay address (e.g. its egress-only GUA IPv6 inside a routed cloud
prefix) or, with broad/full-tunnel routes, a relay IP — the OS would route iroh's
own QUIC packets into the tunnel and the connection would self-capture and
stall.

The core computes the bypass set automatically at connect, mirroring the
desktop bootstrap (`add_iroh_bypass_routes`): it resolves every relay the
endpoint may use (the configured relay URLs, or the default relay map) and adds
the server's handshake-advertised underlay candidate addresses (`server_addrs`),
then intersects that candidate set with the effective routed prefixes — the
configured routes plus the server's advertised gateway host prefixes (`/32`,
`/128`), which the extension always routes. The assigned address itself has a
host mask, so it adds no on-link subnet; the gateway gets its own host route
(`ipv4InterfaceRoutes` / `ipv6InterfaceRoutes` in the extension). Each **global-scope** overlap (public IPv4, GUA IPv6 — e.g. an
AWS egress-only address) is returned as a host route (`/32` / `/128`) and the
extension applies them as `excludedRoutes`, so the OS keeps those packets on
the underlay (Wi-Fi/cellular).

Private-scope server addresses (RFC1918/ULA/link-local) are **never** bypassed:
the app routes only while no *specific* routed prefix overlaps the local
network (it stands by otherwise), so such an address inside one is unreachable
off-tunnel; under a full
tunnel the device's on-link subnet stays off the tunnel, so an address there
needs no bypass either. Bypassing them would only blackhole real tunnel
destinations that share the server's LAN address (e.g. a DNS server running on
the VPN host). The residual self-capture risk is
handled in the data path: the tunnel loop drops TUN packets carrying a local
iroh UDP port, so a probe toward such an address dies before encapsulation and
iroh never validates that path.

This is the declarative Network Extension equivalent of the desktop
`BypassRouteManager`.
Only the static handshake-time set is used; dynamic mid-session address updates
are not handled (re-applying `NEPacketTunnelNetworkSettings` mid-session is
disruptive).

**Caveat** (same as desktop — see
[Bypass routes](https://flexaccess.dev/ezvpn/cli#bypass-routes) and
`docs/Architecture.md`): a bypassed server underlay IP is reachable only over the
underlay while connected. To reach the server *through* the tunnel, use its
VPN-internal gateway IP, not the public address that doubles as the transport
endpoint.

## Network overlap standby

The extension runs the desktop client's overlap check (see
[Split-Tunnel Overlap Standby](Architecture.md#split-tunnel-overlap-standby-client))
when it applies a session's network settings, and again on every path update
(`NWPathMonitor`). A conflict puts the tunnel on **standby**, as on desktop,
whether the tunnel is starting or already running. On
standby the interface carries the session's addresses and MTU only: no
included or excluded routes and no DNS, so the local network works normally.
When no route overlaps any more, the extension applies the full settings. On
macOS the QUIC session stays up throughout, so resuming takes no reconnect, and
the core's in-place reconnect keeps running while on standby. On iOS the session
is suspended seconds after standby begins (see
[Idle suspend](#idle-suspend-ios)), and opens again with the first packet after
it.

The OS shows standby as reasserting. The app tells it apart from a reconnect by
the `standby` reason in the runtime-configuration reply (provider message byte
`0`), which it polls while the tunnel is reasserting, and shows *Standby* with
that reason. A session the server makes reconnect afresh (`RECONFIGURE`) on an
overlapping network comes up on standby too.

Darwin still sends replies from the tunnel's own address back through the
tunnel on standby, so a Mac keeps answering pings to its VPN address. Only
traffic the device starts follows the (now empty) tunnel routes.

## Idle suspend (iOS)

A connected session is never quiet: iroh pings every path every 5 s from both
ends, the relay connection is pinged about every 15 s by both of its ends, the
NAT mapping is probed again every 20–26 s, and the heartbeat runs every 10 s.
Over a minute with no traffic that came to about 300 packets and 120 CPU
wakeups. On a phone each one brings the radio out of its low-power state, where
cellular then keeps it for several seconds, so an unused tunnel would hold it up
all day. Longer intervals would not end that, since the relay's pings are the
relay's.

So the iOS extension sets `suspend_when_idle`, and the core closes the session
and its iroh endpoint while nothing uses the tunnel. No socket or timer is left,
only the wait for a packet on the `utun`. The interface and its routes stay, and
the OS shows the tunnel as connected.

- **When**: after 2 min without a packet in either direction
  (`IDLE_SUSPEND_AFTER`), or 5 s (`QUIET_SUSPEND_AFTER`) once the extension has
  called `ezvpn_suspend`, which it does when the device goes to sleep and when
  [standby](#network-overlap-standby) begins. Multicast, broadcast and
  link-local packets are not use (`tunnel/idle.rs`).
- **Resume**: the next packet into the tunnel opens a new endpoint under the same
  key and device id, which dials the paths the last session had, without waiting
  to come online first, and is itself the first packet sent. This took 40–60 ms
  to a server a few milliseconds away; it is a few round trips, and some 3 s when
  no such path is known. Names the endpoint resolves fall back on their last
  answer (`transport/dns.rs`), since the system's resolver is one that only the
  tunnel reaches when the profile sends all DNS into it (DNS servers without
  match domains) or a full tunnel captures the network's resolver. With match
  domains, the endpoint goes on using the network's own resolver.
- **Address**: the server keeps it for the client (see
  [Architecture.md](Architecture.md#mutual-authentication)), so the interface
  settings still hold. If it cannot, the resume ends in the usual
  `RECONFIGURE`.
- **Lost sessions**: one lost while unused (the device slept through it) is left
  suspended, and opens again with the next packet. Only packets count as use, so
  this includes one lost right after a resume that took more than 5 s. One that
  cannot be connected again reports `RECONNECTING` as ever, but makes each
  further attempt only when a packet asks for the tunnel.
- **The cost**: a suspended device cannot be reached from the server's side, as a
  WireGuard peer without a persistent keepalive cannot.

It is off on macOS, and on Android, whose service does not set it.

## Connect on demand

A profile's *Connect on demand* switch (off by default) keeps the tunnel on
once it is turned on, the way the Android system's Always-on VPN and
WireGuard's On-Demand setting do: after a reboot, after the system stops the
extension, and across networks.

- The profile carries a single Connect On Demand rule for any network
  (`NEOnDemandRuleConnect`, `interfaceTypeMatch = .any`), saved with it.
  Per-SSID or per-interface rules are not offered.
- Turning the tunnel on arms the rule (`isOnDemandEnabled`) once the start is
  under way. On macOS that app-initiated start is what hands the system
  extension the secrets it keeps for the system's own starts, so the system
  never starts a newly armed tunnel before it has them.
- Turning it off in the app disarms the rule first and then stops the tunnel,
  so the system does not bring it straight back. So does turning another
  tunnel on (one tunnel is on at a time). An edit that restarts a running
  tunnel disarms and re-arms it, and turning the switch off disarms it.
- An armed tunnel counts as on in the app's toggles while it is down between
  networks, shown as *On demand*.
- The system retries a start that fails, including one that fails for good
  (a refused key, a fingerprint mismatch), until the tunnel is turned off.
  That is the system's on-demand behavior, as in WireGuard's apps; the last
  error stays on the tunnel's detail.
- On iOS the profile's secrets are readable after the first unlock since boot
  (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`), so a start before
  that fails until the device is unlocked once.

## Building

From this repo:

```sh
./build-apple.sh release
```

This builds the `aarch64-apple-ios` and `aarch64-apple-darwin` slices and bundles them into
`dist/apple/libezvpn.xcframework` alongside the header. The CI release workflow
zips it into the `libezvpn-apple.xcframework.zip` release asset, which `ezvpn-apple`
downloads by default (pinned by URL+checksum in its Swift package). For local
FFI dev, `ezvpn-apple` links this `dist/apple` build directly via a committed symlink
when `EZVPN_LOCAL_XCFRAMEWORK=1` (exactly) — see that repo's README.

Then follow the [`ezvpn-apple`](https://github.com/flexaccessdev/ezvpn-apple) README
to generate the Xcode project, set your signing team, and run on a device or Mac.
Building from source uses the Network Extension (`packet-tunnel-provider`)
capability, which requires a paid Apple Developer account (non-wildcard App IDs
under your own team). Running the prebuilt, notarized macOS `.dmg` from the
`ezvpn-apple` releases needs no Apple Developer account.
