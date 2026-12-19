# Desktop overlap refusal and network-change handling

The desktop client (Linux, macOS, Windows) refuses to route a subnet the host
is on. It checks this in two places:

- **When it connects:** `connect()` refuses to start if a configured
  split-tunnel route overlaps an on-link subnet. Because the check runs in
  `connect()`, every reconnect attempt is checked too.
- **While a session runs:** a watcher polls the on-link subnets. If such an
  overlap appears, it stops the session. This is the "come-home" case: you
  arrive home with the VPN to home still up.

Both end with the same error, which cannot be retried
(`VpnError::RouteOverlapsLocalNetwork`), so the client exits rather than
reconnecting. Because the refusal exists, the client also never adds bypass
routes for private-scope addresses (RFC1918, ULA, link-local).

This document records why it was built this way and what was left out. How
it works is in [`Architecture.md`](Architecture.md):
[Split-Tunnel Overlap Refusal (Client)](Architecture.md#split-tunnel-overlap-refusal-client)
and [Underlay Bypass Routes](Architecture.md#underlay-bypass-routes). The
user-facing text is in
[Bypass routes](https://flexaccess.dev/ezvpn/cli#bypass-routes). Open
questions are tracked in
[#143](https://github.com/flexaccessdev/ezvpn/issues/143).

Code: `src/net/local_networks.rs` (lists the on-link subnets and checks for
overlap), `VpnClient::connect` and `spawn_local_network_overlap_watch` in
`src/tunnel/client.rs` (the two checks), and `private_scope` in
`BypassRouteManager::update` (the bypass filter).

## Why refuse instead of bypass

Routing the local subnet into the tunnel cuts off the hosts on that subnet.
That includes the gateway that carries the tunnel's own traffic. The desktop
client used to work around this by adding more bypass routes. The iOS app
(`splitTunnelConflict` in ezvpn-apple `Packages/TunnelCore`) routes nothing while
a route overlaps the local network (it stands by), and the desktop client now
refuses to start in that case.

Refusing also gives the client a guarantee: in any session that routes, a
private-scope server address inside a *specific* routed prefix cannot be
reached outside the tunnel. A full tunnel is the exception (see below): the
on-link subnet stays off it, so an address there is reached directly and needs
no bypass route either. So the bypass routes can skip private-scope addresses,
as iOS already did. As a result, a service that shares the VPN host's LAN
address, such as a DNS server on the VPN host, can be reached through the
tunnel.

Both exempt full tunnel. Default routes and the `/1` half-routes they expand
to are never refused: the connected LAN route is more specific than they are,
so local traffic stays local, and a check without the exemption would refuse
every full-tunnel session. Only a *specific* routed prefix that overlaps an
on-link subnet is refused.

## Where desktop differs from iOS

- **The watcher polls instead of using `NWPathMonitor`.** The policy is the same
  on both: a plain network change, such as one café to another, does not end
  the session, and only a routed subnet that becomes on-link does. The Apple app
  runs the check on each `NWPathMonitor` update; the desktop client polls (see
  [Why the watcher polls](#why-the-watcher-polls)). If the tunnel breaks, the
  desktop reconnect loop dials again, and the connect-time check runs on the new
  network.
- **This is for networks you move between, not routed cloud prefixes.** With
  a routed global IPv6 cloud prefix (an AWS-style deployment), the client
  never sits inside that subnet, so the overlap cannot happen on-link.

## Why the watcher polls

The watcher calls `local_networks()` every 5 s (one `getifaddrs` call). It
compares the result with the last one and runs the overlap check again when
the set of subnets changes.

The `if-watch` crate was rejected. Its event-driven backends exist only on
Linux (netlink) and Windows. On macOS, the platform that matters most here
because laptops move between networks, it polls every 10 s anyway. Linux
matters least: its main use is stationary machines. Polling directly behaves
the same on every OS and needs no new dependency.

If 5 s ever proves too slow, the event sources to switch to are a `PF_ROUTE`
socket or `SCDynamicStore` on macOS, and `NotifyIpInterfaceChange` on Windows.
On Linux, netlink is only worth it if a mobile Linux use case appears.

The client's own tun device never triggers the check. `local_networks()` skips
point-to-point interfaces, which covers tun and utun. The connect-time check
runs before the tun device is created. The watcher also skips the tun by
name, in case wintun does not report itself as point-to-point (see
[#143](https://github.com/flexaccessdev/ezvpn/issues/143)).

On a conflict, the watcher records the error and closes the QUIC connection.
`run_tunnel` then shuts down through its normal cleanup path. Racing
`run_tunnel` with `select!` would leak the tasks it spawns, because they are
aborted only when it exits normally.

## Not built

- **Pause and resume (`--wait-on-overlap`, always-on).** Instead of exiting
  on a conflict, the client would remove the tunnel and routes but keep the
  process and the watcher running. It would reconnect by itself when the
  conflicting subnet goes away: VPN routing off at home and back on when
  away, with nothing for the user to do. The watcher is already the building
  block for this. Whether it is needed, given the restart behavior of service
  managers, is open in
  [#143](https://github.com/flexaccessdev/ezvpn/issues/143). The Apple app does this
  already, without a flag (see
  [Network overlap standby](Apple-App.md#network-overlap-standby)).
- **Ending a session after a network change with no overlap.** A QUIC
  session that survives a network change keeps its bypass routes. Those were
  pinned to the old network's gateway, which is captured once per `connect()`
  (on Windows, each next hop comes from `GetBestRoute2`). Whether that causes
  real problems is open in
  [#143](https://github.com/flexaccessdev/ezvpn/issues/143). If it does, the
  fix is to end the session as a `ConnectionLost("network changed")`, which
  can be retried.
