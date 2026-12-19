# Desktop overlap standby and network-change handling

The desktop client (Linux, macOS, Windows, and the Windows app, which runs it)
never routes a subnet the host is on. While a configured split-tunnel route
overlaps an on-link subnet, the tunnel **stands by**: the session stays up, but
its split-tunnel routes are withdrawn. It checks this in two places:

- **When it connects:** `connect()` brings the session up without its
  split-tunnel routes if one overlaps an on-link subnet. Every reconnect attempt
  decides afresh.
- **While a session runs:** a watch polls the on-link subnets. When an overlap
  appears, it withdraws the routes; when it goes away, it installs them again.
  This is the "come-home" case: you arrive home with the VPN to home still up,
  and the home LAN keeps working, then routes through the tunnel again once you
  leave.

`ezvpn client status` shows the reason on a `Standby:` line, and its JSON
carries it as `standby`, while `state` stays `connected` and `routes`/`routes6`
are empty. Because standby exists, the client also never adds bypass routes for
private-scope addresses (RFC1918, ULA, link-local).

This document records why it was built this way and what was left out. How
it works is in [`Architecture.md`](Architecture.md):
[Split-Tunnel Overlap Standby (Client)](Architecture.md#split-tunnel-overlap-standby-client)
and [Underlay Bypass Routes](Architecture.md#underlay-bypass-routes). The
user-facing text is in
[Bypass routes](https://flexaccess.dev/ezvpn/cli#bypass-routes). Open
questions are tracked in
[#143](https://github.com/flexaccessdev/ezvpn/issues/143).

Code: `src/net/local_networks.rs` (lists the on-link subnets and checks for
overlap), `VpnClient::connect`, `SplitRoutes` and `LocalNetworkWatch` in
`src/tunnel/client.rs` (the two checks and the route switch), and
`private_scope` in `BypassRouteManager::update` (the bypass filter).

## Why stand by instead of bypass or refuse

Routing the local subnet into the tunnel cuts off the hosts on that subnet.
That includes the gateway that carries the tunnel's own traffic. The desktop
client used to work around this by adding more bypass routes, and later refused
to start, or ended the session, on an overlap. Refusing was safe, but it left
the user to reconnect by hand after leaving the network, and a client run by a
service manager would restart into the same refusal. Standing by keeps the
safety and removes the chore: the tunnel routes again on its own. The Apple app
(`splitTunnelConflict` in ezvpn-apple `Packages/TunnelCore`) does the same.

Standby keeps the guarantee refusal gave: in any session that routes, a
private-scope server address inside a *specific* routed prefix cannot be
reached outside the tunnel. A full tunnel is the exception (see below): the
on-link subnet stays off it, so an address there is reached directly and needs
no bypass route either. So the bypass routes can skip private-scope addresses,
as iOS does. As a result, a service that shares the VPN host's LAN address,
such as a DNS server on the VPN host, can be reached through the tunnel.

Both exempt full tunnel. Default routes and the `/1` half-routes they expand
to never cause standby: the connected LAN route is more specific than they are,
so local traffic stays local, and a check without the exemption would stand by
in every full-tunnel session. Only a *specific* routed prefix that overlaps an
on-link subnet counts. When one does, standby withdraws every configured route,
the exempt ones too, as the Apple app does.

## Where desktop differs from the Apple app

- **The watch polls instead of using `NWPathMonitor`.** The policy is the same
  on both: a plain network change, such as one café to another, does not end
  the session, and only a routed subnet that becomes on-link puts it on standby.
  The Apple app runs the check on each `NWPathMonitor` update; the desktop
  client polls (see [Why the watch polls](#why-the-watch-polls)), so standby
  can begin up to 5 s after the network appears. If the tunnel breaks, the
  desktop reconnect loop dials again, and the connect-time check runs on the new
  network.
- **Standby keeps the gateway host routes.** The Apple app's standby leaves the
  interface with no routes at all; the desktop client keeps the server's
  `/32`/`/128` gateway routes, which no on-link subnet can need.
- **No DNS to withdraw.** The desktop client configures no DNS (split DNS is
  the OS resolver's job there), so standby only touches routes.
- **This is for networks you move between, not routed cloud prefixes.** With
  a routed global IPv6 cloud prefix (an AWS-style deployment), the client
  never sits inside that subnet, so the overlap cannot happen on-link.

## Why the watch polls

The watch calls `local_networks()` every 5 s (one `getifaddrs` call). It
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
runs before the tun device is created. The watch also skips the tun by name,
in case wintun does not report itself as point-to-point (see
[#143](https://github.com/flexaccessdev/ezvpn/issues/143)).

The watch runs in `connect()` itself, polled beside `run_tunnel` in one
`select!` loop that always polls `run_tunnel` to completion, rather than in a
task of its own. So the route guards stay owned by `connect()` and drop with
it, and dropping `run_tunnel` early, which would leak the tasks it spawns, never
happens.

## Not built

- **Ending a session after a network change with no overlap.** A QUIC
  session that survives a network change keeps its bypass routes. Those were
  pinned to the old network's gateway, which is captured once per `connect()`
  (on Windows, each next hop comes from `GetBestRoute2`). Standby makes this
  more common, since a session now survives coming home and leaving again.
  Bypass routes cover only global-scope server and relay addresses a routed
  prefix captures, so a split tunnel to private prefixes has none. Whether it
  causes real problems is open in
  [#143](https://github.com/flexaccessdev/ezvpn/issues/143). If it does, the
  fix is to end the session as a `ConnectionLost("network changed")`, which
  can be retried.
- **Checking that a withdrawn route is gone.** Standby removes the routes the
  same best-effort way a disconnect does: a failed delete is logged, and the
  status still reports standby with no routes. The usual cause of a failure
  is a route someone already deleted, which is harmless. Any other cause
  would leave the overlapping route in place, sending traffic for that local
  network into the tunnel until the session ends, and the next poll would not
  retry. If that shows up, the fix is to make route removal fallible: a
  withdrawal that fails would close the session instead.
