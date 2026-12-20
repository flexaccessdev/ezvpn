# Android App

A native Kotlin/Jetpack Compose client for Android that connects to an `ezvpn`
server built from this repo. The tunnel runs in a `VpnService` in the app's
own process; there is no Play Store packaging or signing — it is a sideloaded
debug/release APK built from source.

The Android client is split across two repositories:

- **This repo (`ezvpn`)** — the Rust core, packaged as `libezvpn.so` per ABI
  (`arm64-v8a` for phones, `x86_64` for emulators on x86 hosts; the app is
  64-bit only) plus a small JNI surface. This is
  where the Android Rust code, the in-tunnel split-DNS forwarder, and the build
  script live.
- **[`ezvpn-android`](https://github.com/flexaccessdev/ezvpn-android)** — the
  Gradle project: a Compose app, the `VpnService`, and a pure-Kotlin
  `tunnelcore` module (IP/CIDR math, profile model and validation, the
  interface plan) with JVM unit tests. Build/install/run instructions live in
  that repo's README.

## Scope

In scope:

- **Dual-stack split tunnel** — IPv4, IPv6, or both, to explicit routed
  prefixes. Both route lists are optional and independent.
- **Experimental full tunnel** — `0.0.0.0/0` for IPv4, `::/0` for IPv6, or
  both, as in the desktop CLI and the Apple app. The overlap standby exempts them, and
  Android's VPN routing table holds only the routes the app gives it, so the
  on-link subnets under a full-tunnel route are excluded (`excludeRoute`) to
  keep the local network off the tunnel. The app also takes itself off the VPN
  (`addDisallowedApplication`), so the core's own transport (discovery,
  addresses learned mid-session) never enters the tunnel, as the Apple
  provider's traffic never does; the app's UI has nothing to reach through the
  tunnel. The core's underlay bypass is then not applied, since it would only
  route other apps' traffic to the relay and server addresses around the
  tunnel. Configure tunnel DNS servers too: a resolver off the local subnet (a
  carrier's, on cellular) is otherwise reached through the tunnel. The
  on-link subnets are read again on every network change, a new subnet on the
  same network included, and the interface is rebuilt when they differ (see
  [Network changes and overlap standby](#network-changes-and-overlap-standby)).
- **Optional tunnel DNS, including split DNS (match domains)** — the same
  profile fields as iOS. Android has no per-domain DNS for VPNs, so match
  domains are implemented by an in-tunnel forwarder in the Rust core (see
  [Split DNS on Android](#split-dns-on-android)); without match domains the
  servers are handed to the OS and answer every name.
- **Optional underlay bypass** — the few server underlay addresses that overlap
  a routed prefix are carved back out of the tunnel (see below).
- **Always-on VPN** — the service accepts the system's always-on start and
  connects the last-used profile.
- **In-place reconnect** — a lost session (server restart, heartbeat or idle
  timeout) is reconnected on the same interface, as in the Apple app; the
  app shows *Reconnecting…* meanwhile.
- **Network changes and overlap standby** — the session rides through a
  network change, and while a split-tunnel route overlaps the network the
  device is on it stands by instead of routing it, as in the Apple app and the
  desktop client (see
  [Network changes and overlap standby](#network-changes-and-overlap-standby)).
- **On-device testing** — developed and tested on an adb-connected arm64
  Android emulator (a `VpnService` cannot run on the JVM); the app's
  end-to-end suite drives it against throwaway servers.

Out of scope (by design):

- **Play Store distribution**, Play signing, and Android TV/Auto form factors.

## How it reuses the core

The Android data plane is the same portable code the desktop client and the
Apple extension use (`src/tunnel/mobile.rs`, `MobileSession`): the OS owns the
tun interface, addresses, routes, DNS, and MTU; Rust is handed the fd.

| Concern | Desktop CLI | Android `VpnService` |
|---|---|---|
| TUN device | created by `ezvpn` (`TunDevice::create`) | created by the OS (`Builder.establish()`); `ezvpn` wraps the fd (`TunDevice::from_raw_fd`) |
| Routing / IP / MTU / DNS | `ip`/`route`/`netsh`, OS resolver config | `VpnService.Builder` (`addAddress`, `addRoute`, `addDnsServer`, `setMtu`) |
| Underlay bypass | `BypassRouteManager` host routes | `Builder.excludeRoute` for the bypass `/32`s and `/128`s |
| Split DNS | OS conditional forwarding ([Split DNS](https://flexaccess.dev/ezvpn/cli#split-dns)) | in-tunnel forwarder (`src/tunnel/dns_proxy.rs`) |
| Single-instance lock, control socket | yes | not used (one `VpnService`; the app and service share a process) |

Key source in this repo:

- `src/tunnel/mobile.rs` — `MobileSession` (connect → handshake → run) and the
  network config it returns, shared with the Apple extension.
- `src/ffi.rs` — the shared connect/run/stop bodies and JSON shapes.
- `src/ffi_android.rs` — the JNI entry points bound to the Kotlin object
  `dev.flexaccess.ezvpn.EzvpnNative` (the symbol names encode that class name;
  it must not move even if the `applicationId` changes).
- `src/tunnel/dns_proxy.rs` — the Android-only split-DNS forwarder.
- `src/net/device.rs` — `TunDevice::from_raw_fd` for Android (the `tun` crate's
  `raw_fd` configuration; no offload — `VpnService` tun devices have none).
- `build-android.sh` — builds `libezvpn.so` for the host's own ABI with
  `cargo ndk` into `dist/android/jniLibs/<abi>/libezvpn.so`; the release
  workflow builds each ABI on a runner with its CPU and zips the merged tree as
  `libezvpn-android.zip` (the release asset the app downloads by URL +
  sha256).

## JNI interface

`EzvpnNative` (Kotlin, in the app) ↔ `src/ffi_android.rs`. The surface
follows flextunnel's (`crates/flextunnel-ffi/src/android.rs` in
`../flextunnel`): a failure throws `IllegalStateException` with the message the
C ABI would write to its buffer, and no native thread calls into the JVM — the
service polls instead.

| Kotlin | Purpose |
|---|---|
| `init(context)` | once per process, from `Application.onCreate`: logcat logging (tag `ezvpn`) and the JVM/context registration that iroh's Android DNS and interface discovery (`hickory-resolver`, `netwatch`, via `ndk-context`) need — without it the first connect aborts the process |
| `generateClientKey()` / `clientPublicKeyId(secret)` | the shared FlexAccess ML-DSA-87 key format, never reimplemented in Kotlin: the key document (`created`, `public_key_id`, `secret_key`) and what the core makes of a secret key: `{"public_key_id":"mldsa87-id:…"}`, or `{"refused":"mistyped"}` / `{"refused":"malformed"}` for text that is not a key. `clientPublicKeyId` throws only when the key library fails on a well-formed key, which says nothing about the key: the app must not drop a stored key over it |
| `connect(configJson, cancel)` → handle | connect + handshake (blocks; off the main thread). A server that is down or not up yet is retried with the desktop backoff, as the CLI retries its first attempt; a permanent error throws at once |
| `connectCancelNew()` / `connectCancel(cancel)` / `connectCancelFree(cancel)` | the cancel `connect` takes: `connectCancel` from any thread ends its retries (it throws "Connect cancelled"); free it once that connect has returned |
| `networkConfig(handle)` | the network-config JSON that connect returned |
| `run(handle, tunFd)` | start the data loop on the `establish()`ed fd (dup'ed before it returns), with the in-place reconnect on |
| `state(handle)` | `{"state":"up"\|"reconnecting"\|"ended"\|"reconfigure","message":…}`: the run loop's latest event — the C ABI's `EZVPN_EVENT_*`, kept for polling. `ended` and `reconfigure` are final |
| `connPath(handle)` | the live iroh path / custom-relay snapshot JSON (blocks on the relay health checks) |
| `stop(handle)` | abort, close, free — exactly once, never concurrently with another call on the handle |

The config and result JSON are the shapes documented in
[`ios/ezvpn.h`](../ios/ezvpn.h), plus one Android-only config object:

```json
"dns_proxy": {
  "addresses": ["198.18.0.53", "fd7e:7a00:d45::53"],
  "match_domains": ["corp.example"],
  "servers": ["10.0.0.53"],
  "fallback_servers": ["192.168.1.1", "fe80::1%5"],
  "fallback_fds": [41, 42]
}
```

```
ezvpn app (Compose)          EzvpnVpnService (same process)
  TunnelsManager.connect ──▶  startService → worker thread:
                                cancel = EzvpnNative.connectCancelNew()
                              connect thread:
                                EzvpnNative.connect(json, cancel) ──▶ libezvpn (iroh connect + handshake, retried)
                              worker thread, once connect returns:
                                EzvpnNative.connectCancelFree(cancel)
                                TunnelPlan.from(netConfig)    (tunnelcore: routes, bypass, DNS, families)
                                Builder…establish() → fd
                                EzvpnNative.run(handle, fd) ─▶ data loop (+ DNS forwarder)
                                every second: EzvpnNative.state(handle)
  state: StateFlow  ◀──────── onConnected / onReconnecting / onDisconnected
  disconnect ───────────────▶ before a handle: EzvpnNative.connectCancel(cancel)
                              with one: EzvpnNative.stop(handle); close fd
```

`connect` blocks for the handshake, retrying while the server is unreachable,
and runs on its own thread; everything that touches the session (the connect
continuation, stop, the state poll, path queries) is serialized on one worker
thread so a handle is never stopped twice. A disconnect that lands while a
connect is in flight cancels it through its `cancel` (`connect` then throws
"Connect cancelled"); a handle that the connect returns all the same, once the
session was stopped, is stopped on the worker. `reconnecting` shows as *Reconnecting…*; `reconfigure` (the
server handed back different addresses) makes the service stop the handle and
connect afresh on a new interface, like the Apple extension; `ended` tears the
session down. No foreground notification is used: the system binds the
`VpnService` while its interface is established, which keeps the process alive
(the WireGuard app relies on the same).

## Underlay bypass in the Android app

Same computation as the Apple app: `connect` returns `excluded_routes` /
`excluded_routes6`, the global-scope relay and server underlay addresses a
routed prefix would capture. The app installs them with
`VpnService.Builder.excludeRoute` (API 33+; the app's `minSdk` is 34), a throw
route inside the routed prefix that wins by longest match, so the routed
prefixes stay whole. The detail screen shows both the routes and the bypass
set.

An address family the server did not assign is explicitly `allowFamily`'d:
a `VpnService` blocks every family it has no address for by default, which is
the wrong default for a split tunnel.

## Split DNS on Android

`VpnService.Builder` offers only `addDnsServer` (resolvers for *all* names of
every app the VPN applies to) and `addSearchDomain`. There is no equivalent of
iOS `NEDNSSettings.matchDomains`, and an app cannot bind port 53. So when a
profile names match domains the app does what Tailscale's MagicDNS does:

1. It tells the OS the VPN's DNS server is a **proxy address** inside the
   tunnel — `198.18.0.53` and/or `fd7e:7a00:d45::53` (RFC 2544 benchmarking
   space and a ULA, so they never collide with a real network) — and routes
   that address as a host route into the interface, for whichever families the
   server assigned.
2. The data path intercepts UDP packets to `<proxy>:53` before they reach the
   server (`DnsIntercept::wants`, a few byte compares per outbound packet),
   parses the first question name, and forwards the query:
   - names equal to or under a match domain → the profile's DNS servers,
     through ordinary sockets — the resolvers sit inside a tunnel route, so the
     OS routes the query into the tun and through the tunnel like any app
     traffic;
   - everything else → the underlying network's resolvers (read from the
     physical network's `LinkProperties` before `establish()`), through UDP
     sockets the service `protect()`ed and handed over as fds, so they never
     loop into the VPN even under a wide route.
3. The answer is written back into the tun as a UDP packet from `<proxy>:53`
   with the client's original DNS id restored (ids are rewritten per in-flight
   query so one upstream socket per family multiplexes every app's queries).

TCP DNS is not proxied: a SYN to `<proxy>:53` (a stub retrying a truncated
answer) or `<proxy>:853` (Android's opportunistic DNS-over-TLS probe) gets a
RST so the stub falls back at once; an answer that would not fit the tunnel MTU
is returned truncated (TC) with the question only. With no fallback resolvers
known, every name goes to the profile's servers — all-DNS-through-tunnel rather
than broken resolution.

The forwarder is restarted with each in-place reconnect, on `dup`s of the same
protected sockets.

This is a workaround for a platform limitation and is **Android-only**: the
`dns_proxy` config object is absent on every other platform, the OS keeps doing
conditional forwarding there (iOS via `NEDNSSettings`, desktop via OS resolver
configuration, see [Split DNS](https://flexaccess.dev/ezvpn/cli#split-dns)), and nothing in the forwarder
runs unless the object is present.

## Network changes and overlap standby

The session rides through network changes and stands by on an overlap, as the
Apple app ([Network overlap standby](Apple-App.md#network-overlap-standby)) and
the desktop client
([Split-Tunnel Overlap Standby](Architecture.md#split-tunnel-overlap-standby-client))
do.

- **A network change during a connect starts it again.** A connect still
  waiting for the server took the networks as they were when it began (its
  endpoint, and for a connect afresh the held interface's resolvers), and
  `networkChanged` needs a running handle. So a change of the underlying
  networks meanwhile (compared with a snapshot from the connect's start,
  since registering the callback reports the current networks too) cancels
  the connect and begins it again.
- **Network changes keep the session.** A `ConnectivityManager` callback
  reports every network that appears or goes away and every change to one's
  link properties. A second after the last of a burst, the service tells the
  core (`networkChanged`, which calls iroh's `Endpoint::network_change`:
  Android gives native code no way to watch the networks, so iroh re-probes
  its paths only when told) and re-plans the interface for the networks the
  device is on now.
- **Overlap standby.** After the handshake, and again on every network
  change, the service checks the on-link subnets of the current
  Wi-Fi/Ethernet networks against the configured prefixes of the families the
  server assigned. While one overlaps, the session stands by: its interface
  carries the session's addresses and MTU only, with no routes, no bypass and
  no DNS, so the local network works normally. The app shows *Standby* in
  yellow with the reason (`split-tunnel route <cidr> overlaps current network
  <cidr> on <iface>`, the desktop and Apple wording). Once no route overlaps,
  the full interface comes back. The QUIC session stays up throughout, so
  resuming takes no handshake, and the core's in-place reconnect keeps
  running on standby. A session that starts on an overlapping network, or
  that the server makes reconnect afresh on one, comes up on standby.
  Full-tunnel routes (`/0`, `/1`) are exempt.
- **A new interface for each change.** Android changes a VPN interface's
  routes only by `establish()`ing a new one, with a new fd (the old interface
  is taken down). So standby, resume and a full tunnel's new on-link
  exclusions each establish the new interface and move the running session
  onto it with `swapTun`: the core swaps the TUN reader and writer under the
  running loop (`TunSwaps` in `run_tunnel`), while the QUIC connection, its
  streams and the inbound queue carry on. Packets in flight on the old
  interface at the swap are lost, as on any route change.
- **Split DNS connects afresh on new resolvers.** The in-tunnel forwarder
  gets the underlying network's resolvers at connect. When a network change
  brings other resolvers, the service connects afresh, holding the routes as
  for a `reconfigure`, so that the forwarder gets the new ones. A profile
  without match domains never does this.

## Secrets

The shared key list and each profile's own copy of its auth key
and relay token are AES-GCM-encrypted under an `AndroidKeyStore` key in a
private `SharedPreferences` file (the Keychain's counterpart). Public keys
are re-derived from the secret on load, never stored.

## Building

```bash
# The Android NDK (ANDROID_NDK_HOME / ANDROID_NDK_ROOT, else the newest under
# the SDK's ndk/, else Homebrew's android-ndk cask) and cargo-ndk
cargo install cargo-ndk
./build-android.sh              # release, the host's own ABI
./build-android.sh debug
```

Each ABI is built on a host with the same CPU, never cross-arch: `arm64-v8a`
on an arm64 Mac (macvm, CI's `macos-latest`), `x86_64` on x86_64 Linux (the
workstation, CI's `ubuntu-latest`). From the workstation the arm64 `.so` is
built on macvm's copy of this tree and fetched back:

```bash
ci/unix/remote.sh -H macvm run ./build-android.sh release
ci/unix/remote.sh -H macvm fetch dist/android/jniLibs/arm64-v8a dist/android/jniLibs/arm64-v8a
```

The app's `scripts/run-device.sh` does that for the device's ABI. Output:
`dist/android/jniLibs/<abi>/libezvpn.so`. The release workflow builds both ABIs
and publishes the merged `libezvpn-android.zip`; the app's Gradle build
downloads it by tag + sha256 (`scripts/bump-jnilibs.sh <tag>` in the app repo
pins a new one). For local FFI development the app links
`../ezvpn/dist/android/jniLibs` directly when `EZVPN_LOCAL_JNILIBS=1`.

Verify with the Android target's clippy, on the host of that ABI (the module
is `cfg`-gated, so the host clippy never type-checks it), or both mobile CI
jobs with `ci/unix/mobile.sh`:

```bash
cargo ndk -t x86_64 --platform 34 clippy --lib -- -D warnings      # here
ci/unix/remote.sh -H macvm run ci/unix/mobile.sh                    # Apple + arm64-v8a
```
