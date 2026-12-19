# Windows App

A native Windows GUI client that connects to an `ezvpn` server built from this
repo. Like the Apple client, the Windows client is split across two repositories:

- **This repo (`ezvpn`)** — the Rust core, packaged as `ezvpn.dll` (a C-ABI
  `cdylib`) plus a small C FFI (`src/ffi_windows.rs`, header `windows/ezvpn.h`).
  This is where the Windows FFI Rust code and build script live.
- **[`ezvpn-windows`](https://github.com/flexaccessdev/ezvpn-windows)** — the .NET
  solution: an unelevated **WinUI 3** app and the `EzvpnService` Windows
  service that hosts `ezvpn.dll` (P/Invoked) and runs the tunnel. Build/run/install
  instructions, and what the service will do and for whom, live in that repo's
  README.

The app is distributed as an unsigned x64 MSI.

## Scope

In scope:

- **Dual-stack split tunnel** — IPv4, IPv6, or both, to explicit routed
  prefixes. Both route lists are optional and independent.
- **Experimental full tunnel** — configure `0.0.0.0/0` for IPv4 or `::/0`
  for IPv6.
- **Automatic reconnect** — reuses the desktop client's `run_with_reconnect`
  loop (exponential backoff, network-consistency check).
- **Automatic underlay bypass** — the desktop `BypassRouteManager` carves the
  few server/relay underlay addresses that overlap a routed prefix back out of
  the tunnel.
- **Back on at sign-in** — the app remembers the profile that connected last
  until the user disconnects it, and the MSI starts the app at every sign-in
  to turn it back on (`ezvpn_start` again; a start that fails while the
  network comes up is tried again for a while). The tunnel still lasts only
  as long as the app's pipe connection, so it is up after sign-in, not before:
  a start before sign-in would need the service to hold the profile's secrets,
  which stay in the user's own Credential Manager vault. Details in the app
  repo's `AGENTS.md`.

Always out of scope (never part of this project):

- **In-app split DNS** — DNS is configured outside the tunnel (see
  `docs/Architecture.md`).
- **MSIX / Microsoft Store packaging** and **code signing** — the installer is
  a plain, unsigned MSI.

## How it reuses the core — and why the FFI differs from Apple's

The data plane is the **same** portable code the desktop CLI uses. The key
difference from the Apple app is **who owns the TUN device**:

| Concern | Apple app extension | Windows service (`ezvpn.dll`) |
|---|---|---|
| TUN device | created by the OS; `ezvpn` wraps the handed-over `utun` fd (`TunDevice::from_raw_fd`) | created by `ezvpn` itself (wintun via `TunDevice::create`) |
| FFI shape | fd-based: `ezvpn_connect` → `ezvpn_run(utun_fd)` → `ezvpn_stop` | `VpnClient`-based: `ezvpn_start` → `ezvpn_status` → `ezvpn_stop` |
| Routing / IP / MTU | `NEPacketTunnelNetworkSettings` (extension) | `netsh` (inside `VpnClient`) |
| Underlay bypass | `excludedRoutes` computed at connect | live `BypassRouteManager` host routes |
| Single-instance lock, control socket | not used | reused from the desktop client |

There is **no Windows equivalent of `NEPacketTunnelProvider`** that hands an app
a ready TUN fd. So the Windows FFI wraps the desktop
[`VpnClient`](../src/tunnel/client.rs) — which already creates the wintun
adapter, installs routes, auto-reconnects, and publishes a status snapshot on
Windows — instead of the slim fd-driven `MobileSession`. That also means the FFI is
a *start / status / stop* shape rather than *connect / run(fd) / stop*, and the
service reads status **in-process** rather than over the desktop client's
named-pipe control endpoint.

Key source in this repo:

- `src/ffi_windows.rs` — the C entry points (`ezvpn_start`, `ezvpn_status`,
  `ezvpn_conn_path`, `ezvpn_stop`, `ezvpn_init_logging`).
- `src/tunnel/client.rs` — the `VpnClient` the FFI drives (`VpnClient::new`,
  `run_with_reconnect`, `status_handle`).
- `src/control.rs` — the `StatusSnapshot` / `ClientStatus` the FFI serializes.
- `windows/ezvpn.h` — the C header (also the authoritative JSON config/status
  shapes).
- `build-windows.ps1` — builds `ezvpn.dll` and stages it with the header in
  `dist/windows`.

## C interface

The app drives the tunnel with these calls (full signatures and JSON shapes in
[`windows/ezvpn.h`](../windows/ezvpn.h)):

1. `ezvpn_start(config_json, on_event, ctx, out_buf, out_len)` — parse the
   config, create an iroh endpoint and a `VpnClient`, and spawn its
   reconnecting run loop on a background thread. Returns an opaque handle once
   *started* (not yet *connected*). `on_event` reports each state change as it
   happens: `CONNECTED`, `RECONNECTING` (with the error), and the final
   `ENDED` (with the reason) once the run loop stops trying — retries used up,
   a non-recoverable error, or a lost session with auto-reconnect off.
2. `ezvpn_status(handle, out_buf, out_len)` — snapshot the live client status
   (state, assigned IPs, gateway, routes, bypass addresses, retry progress) as
   JSON, for the live details the events don't carry (uptime, the next
   retry's countdown). Cheap enough to poll: it leaves out the connection
   path and custom-relay health. After `ENDED` its `state` is `"stopped"`
   with the same reason in `stop_reason`.
3. `ezvpn_conn_path(handle, out_buf, out_len)` — on demand (the app's
   "Connection path…" button, as on Apple and Android): every iroh path with
   the selected one marked, plus each custom relay's `/healthz` result. Same
   JSON as the Apple/Android `ezvpn_conn_path`; not for polling, since it makes
   the relay health requests.
4. `ezvpn_stop(handle)` — signal the loop to stop, wait for the route/adapter
   teardown to finish, and free the handle.

```
Ezvpn.App (WinUI 3, as the user)          Ezvpn.Service (LocalSystem)
  profiles + keys ── start(config) ──▶      ezvpn_start(json, on_event) ──▶ ezvpn.dll
  state changes   ◀── events ──────────     on_event(CONNECTED | RECONNECTING | ENDED)
  poll (1 s)      ── status ───────────▶    ezvpn_status()       (iroh connect + handshake
  on demand       ── conn_path ────────▶    ezvpn_conn_path()     + wintun + routes + reconnect)
  disconnect/quit ── stop / pipe closes ▶   ezvpn_stop()
```

The tunnel runs **in-process** in the service; the app talks to the service
over a named pipe (`\\.\pipe\ProtectedPrefix\Administrators\ezvpn\service`),
whose protocol is `ezvpn-windows`' own. This repo's FFI knows nothing of it:
its caller is the service.

## Prerequisites & privileges

- The process that loads `ezvpn.dll` must run **elevated**: creating the wintun
  adapter and editing the routing table require it. In `ezvpn-windows` that is
  the `EzvpnService` service (LocalSystem), which the MSI registers; the app
  itself is `asInvoker` and never elevated.
- **`wintun.dll`** (from [wintun.net](https://www.wintun.net/), the official
  WireGuard project) must sit next to `ezvpn.dll` or on `PATH`. The
  `ezvpn-windows` MSI bundles it.

## Building

From this repo, in PowerShell:

```powershell
./build-windows.ps1            # release build (default), x86_64-pc-windows-msvc
./build-windows.ps1 -Profile debug
./build-windows.ps1 -Target aarch64-pc-windows-msvc
```

This stages `dist/windows/ezvpn.dll` (+ `ezvpn.dll.lib`, `ezvpn.h`). The CI
release workflow zips it into an `ezvpn-windows.dll.zip` release asset, which
`ezvpn-windows` downloads by default (pinned by URL + checksum). For local FFI
dev, set `EZVPN_LOCAL_DLL=1` when building `ezvpn-windows` to link this
`dist/windows` build directly.

Then follow the
[`ezvpn-windows`](https://github.com/flexaccessdev/ezvpn-windows) README to build
and run the app or the MSI installer.
