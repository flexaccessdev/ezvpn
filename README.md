# ezvpn

**Cross-platform, post-quantum IP-over-QUIC VPN with NAT traversal via iroh.**

`ezvpn` creates a TUN interface and routes IP packets through encrypted iroh
QUIC connections. Clients dial the server by its stable iroh `EndpointId`, so
they do not need the server's current IP address and the server does not need
open inbound ports. Relay fallback is used when a direct path is unavailable.
Connections are post-quantum resistant: an ML-KEM-1024 key exchange protects
the traffic end to end, direct or relayed, and both ends authenticate with
ML-DSA-87 keys ([what post-quantum covers](https://flexaccess.dev/post-quantum)).

Watch a server and a client being set up side by side, from install to the
first ping through the tunnel: [flexaccess.dev/ezvpn#demo](https://flexaccess.dev/ezvpn#demo).
The user guides live on [flexaccess.dev](https://flexaccess.dev/ezvpn); see
[Documentation](#documentation).

> [!WARNING]
> While `ezvpn` remains in the `0.0.x` series, there is no backward
> compatibility between protocol versions. A client and a server work together
> when they speak the same protocol version, whatever their release numbers;
> the release number itself is never compared. `ezvpn --version` prints it
> (`ezvpn X.Y.Z (protocol N)`), and the apps show it next to the core version
> (`core X.Y.Z · protocol N`). In the source it is `VPN_PROTOCOL_VERSION` in
> `src/tunnel/signaling.rs`, also the number in the `ezvpn/<n>` ALPN. When a
> release changes the protocol, follow
> [Upgrade both ends together](https://flexaccess.dev/ezvpn/server#upgrades).

> [!NOTE]
> The CLI requires root or Administrator privileges to create TUN devices and
> routes. The Windows app runs as the user: the `EzvpnService` Windows service
> its installer registers holds that privilege and runs the tunnel. The macOS,
> iOS, and Android apps use the operating system's VPN permissions.

## Project Scope

The goal of `ezvpn` is easy VPN setup without the configuration complexity that
has always been the bottleneck and friction point of VPN tunnels. It removes
the two classic pain points:

- **No inbound port to open on the server, and no server IP to know or keep
  stable.** Clients dial the server's stable iroh `EndpointId`, with
  hole-punching and relay fallback, so home-hosted servers behind dynamic IPs,
  NAT/CGNAT, or carrier restrictions need no port forwarding and no dynamic DNS.
- **No VPN subnet IP planning.** The server assigns client VPN IPs dynamically,
  so there is nothing to keep collision-free by hand, unlike static-IP VPNs
  such as WireGuard.

`ezvpn` is meant for temporary split-tunnel access to the server's network, not
a permanent overlay network. A typical deployment is a small `ezvpn` server
inside a private network, such as a home LAN or an AWS VPC, where clients need
to reach the devices on that LAN or private AWS resources and instances in
private/egress-only subnets.

What it deliberately is not:

- **Not a site-to-site or client-to-client network.** Within the VPN address
  pool a client can reach only the server; packets to other clients' VPN IPs
  are dropped in userspace before they reach the TUN device. That is what lets
  client IPs stay dynamic with no stale-IP or collision bookkeeping. For a
  permanent VPN that bridges two sites with stable subnets, use WireGuard.
- **Not an anonymity network.** With the default iroh relay/discovery
  infrastructure, relay operators can observe connection metadata. The VPN
  payload stays end-to-end encrypted over QUIC/TLS 1.3. A full tunnel does not
  hide you either: relay and server addresses, the local network and any
  address family left unrouted go around the tunnel, and nothing blocks
  traffic once the tunnel is torn down. These are examples only; see
  [Full tunnel does not hide you](https://flexaccess.dev/ezvpn/cli#not-anonymity).
- **Not tuned for a tunnel that stays on a relay.** The direct path comes
  first: it is the one `ezvpn` is built and measured for, and a relay is the
  last resort, for the few networks that leave no direct path (some
  carrier-grade NATs, UDP blocked outright). A relayed tunnel works, as best
  effort. The public default relays limit the rate of what they carry.
  [Relays of your own](https://flexaccess.dev/relays/self-hosting)
  need not, yet even through one with no limit a packet the relay connection
  cannot take at once is dropped rather than queued, so that a slow relay never
  holds up a direct path. The tunnel does not send it again: TCP inside the
  tunnel retransmits, and a UDP application gets it back only if it retries
  itself.
  `ezvpn client status` shows the path in use (`Direct ... (selected)` or
  `Relay ... (selected)`).
- **Not a firewall, NAT, or DNS manager.** The server and desktop client do one
  thing, tunneling; forwarding/NAT, firewall, and DNS stay with the OS. The
  mobile apps are the deliberate exception: iOS applies split DNS in-app
  (`NEDNSSettings`) because that is the only way to accomplish it there, and
  Android forwards DNS in-tunnel because the platform has no per-domain DNS for
  VPNs at all.

The CLI, the Windows app, the Apple app and the Android app support
experimental full-tunnel routing (`0.0.0.0/0` and `::/0`). Route both for a
dual-stack full tunnel, as with a WireGuard client's `AllowedIPs = 0.0.0.0/0,
::/0`; the server then needs `network6`, and its host forwards and NATs both
families. See [Full tunnel](https://flexaccess.dev/ezvpn/cli#full-tunnel).

## Deployment Model

`ezvpn` follows the WireGuard remote-access model without the open port: one
`ezvpn` server runs on one device at a site, and remote clients dial in to it.
That device and the clients are the only machines that run `ezvpn`. There are
two ways to use it:

- **Reach a whole site through one gateway device.** Run the server on an
  always-on host at the site that forwards IP packets, and have clients route
  the site's prefixes with `--route` / `--route6`. A remote client then reaches
  every device on the site at its original address. Setup:
  [Reach the whole site LAN](https://flexaccess.dev/ezvpn/site-gateway).
- **Reach one device by its VPN address.** Run the server on the device you
  want to reach and connect with no `--route` at all. The client reaches that
  device at the server's VPN IP and nothing past it, so there is no forwarding
  or NAT to set up.

| | WireGuard (remote access) | `ezvpn` | Tailscale |
|---|---|---|---|
| Where the VPN software runs | One gateway per site, plus each remote client | One server per site, plus each remote client | Every device that belongs to the tailnet |
| How a device at the site is addressed | Its original LAN IP, through the gateway | Its original LAN IP, through the server | Its own tailnet IP |
| Reaching the gateway | An open UDP port, and a static IP or dynamic DNS | No open port and no known IP; clients dial the server's `EndpointId` | No open port |
| Client VPN addresses | Static, planned by you | Dynamic, assigned by the server | Stable, assigned by the coordination service |
| Client-to-client and site-to-site | Yes, if you configure it | No | Yes |

## Features

- Full subnet routing, not just single-port forwarding
- Post-quantum end-to-end encryption via QUIC/TLS 1.3 through iroh: an
  ML-KEM-1024 key exchange and AES-256-GCM, direct or relayed
- NAT traversal with relay fallback, and optional custom relays with in-place
  server failover
- Mutual public-key authentication with post-quantum signatures (ML-DSA-87)
  in the shared
  [flexaccess-keys](https://github.com/flexaccessdev/flexaccess-keys) format:
  a client pins the fingerprint of the server's key, and the server lists its
  authorized clients by their keys' `mldsa87-id:` public key IDs in an
  ssh-`authorized_keys`-style file
- Optional dual-stack VPN operation with IPv4, IPv6, or both
- Split tunneling through repeatable `--route` and `--route6`
- Auto-reconnect using QUIC keep-alive and idle-timeout health checks
- Automatic Linux TUN GSO offload with software segmentation fallback
- The CLI on Linux, macOS, and Windows, and native clients for iOS/macOS,
  Android, and Windows

## Install

Linux and macOS (prebuilt for Linux `amd64`/`arm64` and Apple Silicon macOS):

```bash
curl -sSL https://flexaccessdev.github.io/ezvpn/install.sh | sudo bash
```

Windows, from an elevated PowerShell (also needs `wintun.dll` from
<https://www.wintun.net/> next to `ezvpn.exe` or on the system `PATH`):

```powershell
irm https://flexaccessdev.github.io/ezvpn/install.ps1 | iex
```

Specific releases, prereleases, and the Windows details are in
[Install ezvpn](https://flexaccess.dev/ezvpn/server#install).

The server's key and the CLI clients' keys are made with
[`flexaccess-keys`](https://github.com/flexaccessdev/flexaccess-keys); the apps
generate their own client key. Install it on the server and on each client.
On the server, generate its key and print the fingerprint every client pins as
its `server_fingerprint`; on a client, generate a key and print its
public key ID to add to the server's authorized-clients file:

```bash
curl -sSL https://flexaccessdev.github.io/flexaccess-keys/install.sh | bash   # Linux, macOS
irm https://flexaccessdev.github.io/flexaccess-keys/install.ps1 | iex          # Windows PowerShell

# server
flexaccess-keys generate-server-key -o vpn-server-auth.key
flexaccess-keys show-server-key --private-key-file vpn-server-auth.key
#   → SHA384:…

# client
flexaccess-keys generate-client-key -o client.key
flexaccess-keys show-client-key --private-key-file client.key
#   → mldsa87-id:…   (add " alice laptop" after it on the server to name the client)
```

## Documentation

User guides, on [flexaccess.dev/ezvpn](https://flexaccess.dev/ezvpn):

- [Set up a server](https://flexaccess.dev/ezvpn/server) — install, server
  identity, authorized clients, the server config, relays and address
  lookup, restarts, upgrades, and the server command reference
- [Reach the whole site LAN](https://flexaccess.dev/ezvpn/site-gateway) — IP
  forwarding, firewall rules, and a return path by NAT or routing
- [Run it as a service](https://flexaccess.dev/ezvpn/service) — systemd,
  launchd, Windows services, logs, and multiple instances
- [Connect with the CLI](https://flexaccess.dev/ezvpn/cli) — client options and
  config, split and full tunnels, bypass routes, reconnect behavior, runtime
  controls, split DNS, and the client command reference
- [The macOS and iOS app](https://flexaccess.dev/ezvpn/apple),
  [The Windows app](https://flexaccess.dev/ezvpn/windows),
  [The Android app](https://flexaccess.dev/ezvpn/android)

The annotated example configs, [`vpn_server.toml.example`](vpn_server.toml.example)
and [`vpn_client.toml.example`](vpn_client.toml.example), list every setting.

## Building From Source

```bash
cargo install --path .
```

Or build a release binary directly:

```bash
cargo build --release
```

The native apps link the Rust core built here: `./build-apple.sh`
(`libezvpn.xcframework`), `./build-android.sh` (one `libezvpn.so` per ABI), and
`./build-windows.ps1` (`ezvpn.dll`). See the app docs below.

## Development Docs

- [`docs/Architecture.md`](docs/Architecture.md) — internals and flow
  diagrams: the wire protocol, fixed MTU and transport constants, GSO,
  throughput design, client isolation, routing and bypass routes, reconnect
  and relay failover
- [`docs/Benchmarks.md`](docs/Benchmarks.md) — measured throughput and the
  setup behind it ([`scripts/bench`](scripts/bench/README.md) has the scripts)
- [`docs/Apple-App.md`](docs/Apple-App.md),
  [`docs/Android-App.md`](docs/Android-App.md),
  [`docs/Windows-App.md`](docs/Windows-App.md) — how each native app reuses the
  core, its FFI, and build steps
- [`docs/Desktop-Overlap-and-Network-Change.md`](docs/Desktop-Overlap-and-Network-Change.md)
  — why the desktop client stands by while a split-tunnel route overlaps its
  local network, and what was left out
- [`docs/Roadmap.md`](docs/Roadmap.md) — plans
- The iroh transport layer shared with the other FlexAccess tools (relays and
  address lookup, relay failover) is documented once in
  [flexaccess-iroh](https://github.com/flexaccessdev/flexaccess-iroh/tree/main/docs);
  the guides for using relays are on the website:
  [Relays](https://flexaccess.dev/relays) and
  [Self-host a relay](https://flexaccess.dev/relays/self-hosting).

## Apple App

[`ezvpn-apple`](https://github.com/flexaccessdev/ezvpn-apple) is a native SwiftUI
GUI client for iOS and macOS that connects to an `ezvpn` server built from this
repo (dual-stack split tunnel, experimental full tunnel, optional tunnel DNS on
iOS only including split-DNS match domains; no App Store distribution). The
packet-tunnel provider ships as an app extension on iOS and a system extension
on macOS; macOS is distributed as a signed, notarized Developer ID `.dmg` (no
Apple Developer account needed to run it), while iOS must be built and signed
under your own team (no TestFlight, no Simulator). The Rust core builds into `libezvpn.xcframework` here
(`./build-apple.sh`, released as `libezvpn-apple.xcframework.zip`), which the
Swift app consumes via a Swift package binary target.

See [`docs/Apple-App.md`](docs/Apple-App.md) for scope, how it reuses the core, the C
interface, and build steps, and [the user guide](https://flexaccess.dev/ezvpn/apple)
for using the app.

## Android App

[`ezvpn-android`](https://github.com/flexaccessdev/ezvpn-android) is a native
Kotlin/Compose client for Android that connects to an `ezvpn` server built from
this repo (dual-stack split tunnel, experimental full tunnel, optional tunnel
DNS including split-DNS match domains via an in-tunnel forwarder, always-on
support; no Play Store distribution). The tunnel runs in a `VpnService` that is handed the
OS tun fd, like the Apple extension. The Rust core builds into one
`libezvpn.so` per ABI here (`./build-android.sh`, released as
`libezvpn-android.zip`), which the app loads through a small JNI surface.

See [`docs/Android-App.md`](docs/Android-App.md) for scope, how it reuses the
core, the JNI interface, the split-DNS forwarder, and build steps, and
[the user guide](https://flexaccess.dev/ezvpn/android) for using the app.

## Windows App

[`ezvpn-windows`](https://github.com/flexaccessdev/ezvpn-windows) is a native
WinUI 3 GUI client for Windows that connects to an `ezvpn` server built from this
repo (dual-stack split tunnel; no in-app split DNS, Store packaging, or code
signing). The Rust core builds into `ezvpn.dll` here (`./build-windows.ps1`,
released as `ezvpn-windows.dll.zip`), which the .NET app P/Invokes.
Unlike the Apple extension (which is handed a `utun` fd), the Windows FFI
wraps the desktop `VpnClient`, which creates the wintun adapter and routes
itself and so needs Administrator, plus `wintun.dll` alongside `ezvpn.dll`.
The app is therefore split in two: the unelevated WinUI app keeps the profiles
and keys, and asks the `EzvpnService` Windows service (LocalSystem), which
hosts `ezvpn.dll`, to start and stop the tunnel over a named pipe.

See [`docs/Windows-App.md`](docs/Windows-App.md) for scope, how it reuses the
core, the C interface, and build steps, and
[the user guide](https://flexaccess.dev/ezvpn/windows) for using the app.

## Related Projects

- [flextunnel](https://github.com/flexaccessdev/flextunnel) — the app layer
  that runs beside ezvpn, the network layer: SOCKS5/HTTP proxies and port
  forwards to chosen TCP services, over the same transport and with the same
  keys. It needs no root and isn't a VPN, so it runs next to ezvpn or another
  VPN, on a phone as well. See
  [flexaccess.dev/flextunnel](https://flexaccess.dev/flextunnel).
- [flexaccess-keys](https://github.com/flexaccessdev/flexaccess-keys) — the
  shared FlexAccess authentication key format and its client and server key
  CLI, where the server's and the CLI clients' `ezvpn` keys
  are generated. `ezvpn` links against the library only to parse, sign, and
  verify; that repo is authoritative for the token format, fingerprints and
  file parsing rules.
- [flexaccess-iroh](https://github.com/flexaccessdev/flexaccess-iroh) — the
  shared iroh transport layer: relays, address lookup, the relay probe and
  failover.

## License

MIT — see [LICENSE](LICENSE).
