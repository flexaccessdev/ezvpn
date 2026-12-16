# Roadmap

Work that is planned but not scheduled. Each entry says what the problem is
today and what the change would be.

## Apple app: standby on a network overlap

**Today:** when the device moves onto a network whose subnet a split-tunnel
route overlaps, the app disconnects the tunnel (`handlePathUpdate` in
ezvpn-apple's `PacketTunnelProvider`). The tunnel then stays off. Leaving that
network does not bring it back, so the user has to connect again by hand, and
can be without the VPN for a while before noticing. Coming home with the VPN to
home still on, then going out again, hits this every time.

**The change:** go to a standby state instead of disconnecting. The tunnel gives
up its routes, so the local network works normally, but the provider keeps
running and watching the network. Once no route overlaps, it connects again
without the user doing anything. The app shows standby as its own state, with
the overlap as the reason, and the user can still turn the tunnel off from it.

Whether the desktop client should do the same (`--wait-on-overlap`) is an open
question in [#143](https://github.com/flexaccessdev/ezvpn/issues/143).
