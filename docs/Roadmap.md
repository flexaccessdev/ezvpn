# Roadmap

Work that is planned but not scheduled. Each entry says what the problem is
today and what the change would be.

## Come back on after a reboot: the Apple and Windows apps

**Today.** Every client stays on while it runs: a dropped session reconnects
in place, a split-tunnel route that overlaps the current network stands by and
resumes, and the mobile apps keep the session through network changes. What
differs is whether the VPN comes back on by itself when the process that ran
it is gone:

- Android: yes. The service accepts the system's Always-on VPN start (at boot,
  and after its process is killed), and the system's *Block connections
  without VPN* covers the time it is down. See
  [Android-App.md](Android-App.md).
- CLI: yes, when it runs under the system's service manager (systemd, launchd
  or a Windows service), as the
  [service guide](https://flexaccess.dev/ezvpn/service) shows.
- Apple apps (iOS and macOS): no. The profile has no Connect On Demand rules,
  so after a reboot, or after the system stops the extension, the VPN stays
  off until it is turned on again.
- Windows app: no. `EzvpnService` starts at boot but starts a tunnel only when
  the app asks, so after a reboot the VPN stays off.

WireGuard's apps cover all three: Android's Always-on VPN, a per-tunnel
On-Demand setting on iOS and macOS (Connect On Demand rules), and an
auto-start service per active tunnel on Windows.

**Change.**

- Apple: an On-Demand switch on the profile that sets a Connect On Demand rule
  for any network, plus turning that rule off on a manual disconnect, so the
  OS does not bring the tunnel straight back. Per-SSID or per-interface rules
  are not part of this.
- Windows: `EzvpnService` remembers which profile was on and starts it again
  at boot, until the user turns it off.

Both rely on a first connect that waits out a server that is not up yet (the
OS starts the tunnel at boot, when the server may still be down), which the
mobile session now does. A start at boot can also come before any network is
up, which today fails the endpoint's start at once (see "Reconnect policy" in
[Architecture.md](Architecture.md)): coming back on at boot also needs to
wait for a network first.
