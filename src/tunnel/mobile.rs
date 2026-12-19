//! Slim mobile connect path (iOS/macOS Network Extension, Android VpnService).
//!
//! Mobile VPNs run inside an OS-managed container — a `NEPacketTunnelProvider`
//! app extension on Apple platforms, a `VpnService` on Android — that owns the
//! tunnel interface. Unlike the desktop [`crate::tunnel::client::VpnClient`],
//! this path:
//!
//! - does **not** create a tun device or configure routes/IP/MTU — the
//!   extension owns that via `NEPacketTunnelNetworkSettings` (the Android
//!   service via `VpnService.Builder`), then hands us the tunnel's fd;
//! - does **not** install OS bypass routes itself. Instead [`MobileSession::connect`]
//!   computes the underlay-bypass set the desktop `BypassRouteManager` would pin
//!   (every relay IP plus the server's handshake-advertised candidate underlay
//!   addresses, filtered to the **global-scope** ones a routed prefix would
//!   capture — including the server's advertised host prefix, which the
//!   extension always routes) and [`MobileSession::network_config`] returns them as
//!   host routes (`/32` / `/128`) for the extension to apply as
//!   `excludedRoutes` (`VpnService.Builder.excludeRoute` on Android). Private-scope server addresses
//!   (RFC1918/ULA/link-local)
//!   are never bypassed: the app stands by while a specific routed prefix
//!   overlaps the local network, so they are unreachable off-tunnel inside one
//!   (a full tunnel leaves the on-link subnet off the tunnel), and bypassing
//!   them would blackhole tunnel destinations sharing the server's LAN address
//!   (see
//!   [`crate::tunnel::client::overlapping_underlay_excludes`]). This is the
//!   static, handshake-time equivalent of the desktop bootstrap bypass; the
//!   server's periodic mid-session address publications are not applied
//!   (re-plumbing `NEPacketTunnelNetworkSettings` mid-session is disruptive);
//! - does **not** take the single-instance lock or open a control socket.
//!
//! It reuses the portable data plane wholesale: the same handshake
//! ([`crate::tunnel::client::perform_handshake`]) and data-stream loop
//! ([`crate::tunnel::client::run_tunnel`]).
//!
//! The flow is two-phase because the extension needs the server-assigned
//! addresses (IPv4 and/or IPv6), MTU, and excluded routes to build its network
//! settings *before* it can produce the tun fd:
//!
//! 1. [`MobileSession::connect`] — create an iroh endpoint, connect, handshake.
//!    A recoverable failure (a server down or not up yet) is retried with the
//!    desktop backoff on the same endpoint, as the desktop client retries its
//!    first attempt, until it succeeds, fails for good, or the caller ends it
//!    through its [`ConnectCancel`].
//! 2. read [`MobileSession::network_config`], apply it as
//!    `NEPacketTunnelNetworkSettings` / `VpnService.Builder`, obtain the fd.
//! 3. [`MobileSession::run`] — drive the tunnel over that fd until it ends.
//!
//! When the caller passes [`SessionEvents`] to `run` (the Apple extension
//! and the Android service both do), a lost session is reconnected in place, like
//! the desktop client's reconnect loop: same endpoint, same device id, the
//! current tun fd, retried with the desktop backoff until it succeeds or the caller stops
//! the handle. If the server hands back different network parameters (a
//! restarted server re-allocates addresses), the fd's interface settings no
//! longer match, so `run` ends with [`VpnError::ServerConfigChanged`] and the
//! extension re-applies them through a fresh connect.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{Arc, Mutex};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr, EndpointId};
use rand::RngExt;
use tokio::sync::{Notify, watch};

use crate::auth::{ClientKey, Fingerprint};
use crate::config::VPN_MTU;
use crate::error::{VpnError, VpnResult};
use crate::ffi_common::lock_ignoring_poison;
use crate::net::device::TunDevice;
use crate::transport::endpoint::{
    PendingCloses, RelayConfig, close_and_finish, close_failed_start, connect_with_timeout,
    create_client_endpoint,
};
use crate::tunnel::client::{
    HandshakeKeys, ServerInfo, TunSwaps, calculate_backoff, collect_local_iroh_udp_ports,
    collect_relay_ips, overlapping_underlay_excludes, perform_handshake, run_tunnel,
};
use crate::tunnel::dns_proxy::DnsProxyConfig;

/// Progress of the in-place reconnect loop in [`MobileSession::run`].
#[derive(Debug, Clone)]
pub enum SessionEvent {
    /// The session was lost, or a reconnect attempt failed; the loop is
    /// retrying. Carries the reason.
    Reconnecting(String),
    /// A new session is up with unchanged network parameters; the tunnel
    /// carries traffic again.
    Reconnected,
}

/// Receiver of [`SessionEvent`]s, called from the runtime. Passing one to
/// [`MobileSession::run`] enables the reconnect loop.
pub type SessionEvents = Arc<dyn Fn(SessionEvent) + Send + Sync>;

/// Connection parameters supplied by the mobile app (built from the FFI JSON).
#[derive(Debug)]
pub struct MobileConfig {
    /// Server's iroh endpoint id (node id), as a string.
    pub server_node_id: String,
    /// Fingerprint of the server's authentication key (`SHA384:...`), which
    /// the server must prove on every connection before the client sends
    /// anything else.
    pub server_fingerprint: Fingerprint,
    /// Client authentication keypair; its public key ID must be in the
    /// server's authorized-clients file.
    pub client_key: ClientKey,
    /// Relay configuration (custom relays double as dial hints).
    pub relay_config: RelayConfig,
    /// IPv4 prefixes routed through the tunnel (the split-tunnel `includedRoutes`).
    /// Used to compute which server underlay addresses overlap and must be
    /// bypassed.
    pub routes: Vec<Ipv4Net>,
    /// IPv6 prefixes routed through the tunnel.
    pub routes6: Vec<Ipv6Net>,
    /// Server addresses whose direct paths must never carry the tunnel (see
    /// [`crate::transport::path_selector`]).
    pub exclude_direct_paths: Vec<IpNet>,
    /// Android only: the in-tunnel split-DNS forwarder (see
    /// [`crate::tunnel::dns_proxy`]). `None` everywhere else.
    pub dns_proxy: Option<DnsProxyConfig>,
}

/// The network parameters the extension (or VpnService) needs to configure the
/// tunnel interface.
///
/// Each family is optional, mirroring the server's assignment: IPv4-only,
/// IPv6-only, or dual-stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileNetworkConfig {
    /// Assigned client VPN IPv4 address.
    pub assigned_ip: Option<Ipv4Addr>,
    /// Netmask for the assigned IPv4 address. Always the host mask
    /// (`255.255.255.255`): the server advertises only its own host prefix.
    pub netmask: Option<Ipv4Addr>,
    /// VPN IPv4 gateway (the server's VPN address). The extension must add it
    /// as an included `/32` route — the interface subnet does not cover it.
    pub gateway: Option<Ipv4Addr>,
    /// Assigned client VPN IPv6 address.
    pub assigned_ip6: Option<Ipv6Addr>,
    /// Prefix length for the assigned IPv6 address. Always `128`.
    pub prefix_len6: Option<u8>,
    /// VPN IPv6 gateway (the server's VPN address). The extension must add it
    /// as an included `/128` route.
    pub gateway6: Option<Ipv6Addr>,
    /// Fixed tunnel MTU ([`VPN_MTU`]).
    pub mtu: u16,
    /// IPv4 server underlay addresses (`/32`) to exclude from the tunnel because
    /// they overlap a routed prefix (would otherwise self-capture).
    pub excluded_routes: Vec<String>,
    /// IPv6 server underlay addresses (`/128`) to exclude, same reason.
    pub excluded_routes6: Vec<String>,
}

/// One connected, handshaked server session: what a reconnect replaces.
struct Link {
    connection: Connection,
    /// Send half of the control stream (the handshake bi-stream, kept open).
    data_send: SendStream,
    /// Receive half of the control stream.
    data_recv: RecvStream,
    server_info: ServerInfo,
    /// IPv4 underlay `/32`s (relay + server addresses) overlapping a routed
    /// prefix (computed at connect, see [`MobileSession::connect`]).
    excluded_routes: Vec<String>,
    /// IPv6 underlay `/128`s overlapping a routed prefix.
    excluded_routes6: Vec<String>,
}

impl Link {
    fn network_config(&self) -> MobileNetworkConfig {
        let info = &self.server_info;
        MobileNetworkConfig {
            assigned_ip: info.assigned_ip,
            netmask: info.network.map(|n| n.netmask()),
            gateway: info.server_ip,
            assigned_ip6: info.assigned_ip6,
            prefix_len6: info.network6.map(|n| n.prefix_len()),
            gateway6: info.server_ip6,
            mtu: VPN_MTU,
            excluded_routes: self.excluded_routes.clone(),
            excluded_routes6: self.excluded_routes6.clone(),
        }
    }
}

/// A connected, handshaked-but-not-yet-running mobile tunnel session.
pub struct MobileSession {
    endpoint: Endpoint,
    /// What the endpoint's creation left running (its startup relay probe),
    /// to be waited for once the endpoint is closed (see
    /// [`close_and_finish`]).
    closes: PendingCloses,
    /// Server address dialed on connect and on every reconnect.
    server_addr: EndpointAddr,
    server_fingerprint: Fingerprint,
    client_key: ClientKey,
    relay_config: RelayConfig,
    routes: Vec<Ipv4Net>,
    routes6: Vec<Ipv6Net>,
    /// Random per-session id, kept across reconnects like the desktop client's.
    device_id: u64,
    link: Link,
    /// The live connection, replaced on every reconnect, for on-demand path
    /// snapshots (`ezvpn_conn_path`) while [`Self::run`] owns the session.
    current_connection: Arc<Mutex<Connection>>,
    /// Forwarder configuration handed to `run_tunnel` by [`Self::run`].
    dns_proxy: Option<DnsProxyConfig>,
}

impl MobileSession {
    /// Create an iroh endpoint, connect to the server, and perform the
    /// handshake. The endpoint identity is ephemeral (a fresh key per session),
    /// so the server may assign a different IP on each connect — acceptable for
    /// the MVP.
    ///
    /// A recoverable failure is retried with [`calculate_backoff`] on the
    /// same endpoint, like the desktop client's first attempt: a server that
    /// is down or not up yet is the ordinary case (the OS may start the
    /// tunnel before the server is back). Each retry first tells the endpoint
    /// the network may have changed (`Endpoint::network_change`), so one made
    /// while the network was still coming up starts over from the network as
    /// it is. A permanent error (a refused key, a
    /// bad config) is returned at once, and `cancel` ends the connect, the
    /// endpoint's start and the attempt in flight included, with
    /// [`VpnError::Cancelled`].
    ///
    /// A connect that fails leaves no endpoint behind: it is closed, and the
    /// closes are waited for (bounded, see [`close_failed_start`]), before
    /// the error is returned, since the caller's runtime ends with it.
    pub async fn connect(cfg: MobileConfig, cancel: &ConnectCancel) -> VpnResult<Self> {
        let server_id: EndpointId = cfg
            .server_node_id
            .parse()
            .map_err(|e| VpnError::config_with_source("Invalid server node ID", e))?;

        let closes = PendingCloses::new();
        // The endpoint waits for a relay to come online: cancellable too.
        let created = tokio::select! {
            biased;
            () = cancel.cancelled() => None,
            created = create_client_endpoint(
                &cfg.relay_config,
                &cfg.exclude_direct_paths,
                &closes,
            ) => Some(created),
        };
        let Some(created) = created else {
            close_failed_start(None, &closes).await;
            return Err(VpnError::Cancelled);
        };
        let endpoint = match created {
            Ok(endpoint) => endpoint,
            Err(e) => {
                close_failed_start(None, &closes).await;
                return Err(VpnError::Signaling(format!(
                    "Failed to create iroh endpoint: {e}"
                )));
            }
        };

        let mut addr = EndpointAddr::new(server_id);
        for url in cfg.relay_config.custom_urls() {
            addr = addr.with_relay_url(url.clone());
        }

        // Random per-session id, like the desktop client. The server keys IP
        // allocation by (endpoint id, device id).
        let device_id: u64 = rand::rng().random();
        let attempts = async {
            let mut failures = 0u32;
            loop {
                match establish(
                    &endpoint,
                    addr.clone(),
                    device_id,
                    HandshakeKeys {
                        client_key: &cfg.client_key,
                        server_fingerprint: &cfg.server_fingerprint,
                    },
                    &cfg.relay_config,
                    &cfg.routes,
                    &cfg.routes6,
                )
                .await
                {
                    Ok(link) => return Ok(link),
                    Err(e) if e.is_recoverable() => {
                        failures = failures.saturating_add(1);
                        let delay = calculate_backoff(failures);
                        log::warn!(
                            "{e}; connecting again in {:.1}s (attempt {failures})",
                            delay.as_secs_f64()
                        );
                        tokio::time::sleep(delay).await;
                        // An endpoint made as the device's network came up
                        // (an on-demand start at boot) can keep a broken view
                        // of it, direct paths and relay alike, until iroh
                        // re-reads the interfaces: seen on iOS, where no later
                        // network change came to do it.
                        endpoint.network_change().await;
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        let attempts = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(VpnError::Cancelled),
            result = attempts => result,
        };
        let link = match attempts {
            Ok(link) => link,
            Err(e) => {
                close_failed_start(Some(endpoint), &closes).await;
                return Err(e);
            }
        };

        Ok(Self {
            current_connection: Arc::new(Mutex::new(link.connection.clone())),
            endpoint,
            closes,
            server_addr: addr,
            server_fingerprint: cfg.server_fingerprint,
            client_key: cfg.client_key,
            relay_config: cfg.relay_config,
            routes: cfg.routes,
            routes6: cfg.routes6,
            device_id,
            link,
            dns_proxy: cfg.dns_proxy,
        })
    }

    /// The live iroh connection, kept current across reconnects, for
    /// on-demand path snapshots (`ezvpn_conn_path`) after [`Self::run`] has
    /// consumed the session.
    pub fn connection_cell(&self) -> Arc<Mutex<Connection>> {
        self.current_connection.clone()
    }

    /// A clone of the endpoint, used for live custom-relay health snapshots.
    pub fn endpoint(&self) -> Endpoint {
        self.endpoint.clone()
    }

    /// What the endpoint's creation left running (clones share one set), for
    /// a caller that closes the [`endpoint`](Self::endpoint) clone itself
    /// after [`Self::run`] has consumed the session.
    pub fn closes(&self) -> PendingCloses {
        self.closes.clone()
    }

    /// The network parameters for the extension's tunnel settings, for whichever
    /// families the server assigned (IPv4, IPv6, or both).
    pub fn network_config(&self) -> VpnResult<MobileNetworkConfig> {
        Ok(self.link.network_config())
    }

    /// Drive the tunnel over the OS-provided tun fd until it ends
    /// (peer close, heartbeat or idle timeout, or a fatal I/O error). Consumes
    /// the session.
    ///
    /// Each fd put in `tun_fds` replaces the one in use, on the running
    /// session and for every reconnect after it (the Android service
    /// establishes a new interface to change its routes). A replacement that
    /// cannot be wrapped ends the session with that error.
    ///
    /// With `events`, a recoverable loss is reconnected in place instead (see
    /// the module docs), reporting progress through `events`; `run` then ends
    /// only on a non-recoverable error — including
    /// [`VpnError::ServerConfigChanged`] when the new session's network
    /// parameters differ from the ones applied to the fd. The Android DNS
    /// forwarder, when configured, restarts with each new session.
    ///
    /// The two `run_tunnel` bypass hooks are `None`: the dynamic in-data-path
    /// bypass-route manager and server-address publisher channel are not used.
    /// Overlapping server underlay addresses are instead excluded statically, up
    /// front, by the extension's `NEPacketTunnelNetworkSettings` (computed in
    /// [`Self::connect`], see module docs).
    pub async fn run(
        self,
        tun_fd: OwnedFd,
        events: Option<SessionEvents>,
        tun_fds: Option<TunFdSlot>,
    ) -> VpnResult<()> {
        let applied = self.link.network_config();
        let local_iroh_udp_ports: Arc<HashSet<u16>> =
            Arc::new(collect_local_iroh_udp_ports(&self.endpoint));
        let mut link = self.link;
        let mut tun_fd = tun_fd;
        loop {
            // A replacement handed over while no tunnel ran (between
            // reconnect attempts): the newest wins.
            if let Some(fd) = tun_fds.as_ref().and_then(TunFdSlot::take) {
                tun_fd = fd;
            }
            // `run_tunnel` consumes the device; wrap a fresh dup of the
            // current fd for each session.
            let tun = TunDevice::from_raw_fd(tun_fd.as_raw_fd(), VPN_MTU)?;
            let dns_proxy = self
                .dns_proxy
                .as_ref()
                .map(DnsProxyConfig::try_clone)
                .transpose()
                .map_err(|e| {
                    VpnError::tun_device_with_source("Failed to dup the DNS proxy sockets", e)
                })?;
            let (swapper, swaps) = TunSwaps::channel();
            let connection = link.connection.clone();
            let tunnel = run_tunnel(
                tun,
                link.connection,
                link.data_send,
                link.data_recv,
                None,
                None,
                local_iroh_udp_ports.clone(),
                dns_proxy,
                tun_fds.is_some().then_some(swaps),
            );
            tokio::pin!(tunnel);
            // A replacement that could not be wrapped: the session is closed
            // and this error returned instead of the loss the close causes.
            let mut swap_error: Option<VpnError> = None;
            let result = loop {
                // Polled to completion, never dropped early: `run_tunnel`
                // aborts its spawned tasks only on its own exit.
                let fd = tokio::select! {
                    result = &mut tunnel => break result,
                    fd = next_fd(tun_fds.as_ref()), if swap_error.is_none() => fd,
                };
                match TunDevice::from_raw_fd(fd.as_raw_fd(), VPN_MTU)
                    .and_then(|device| swapper.swap(device))
                {
                    Ok(_) => {
                        log::info!("Tunnel moved to a new tun fd");
                        tun_fd = fd;
                    }
                    Err(e) => {
                        log::error!("Cannot move the tunnel to the new tun fd: {e}");
                        connection.close(0u32.into(), b"client tun swap failed");
                        swap_error = Some(e);
                    }
                }
            };
            if let Some(e) = swap_error {
                return Err(e);
            }
            let lost = match result {
                Ok(()) => return Ok(()),
                Err(e) => e,
            };
            let Some(events) = &events else {
                return Err(lost);
            };
            if !lost.is_recoverable() {
                return Err(lost);
            }
            log::warn!("Session lost: {lost}; reconnecting");
            events(SessionEvent::Reconnecting(lost.to_string()));

            let mut failures = 0u32;
            link = loop {
                failures = failures.saturating_add(1);
                let delay = calculate_backoff(failures);
                tokio::time::sleep(delay).await;
                match establish(
                    &self.endpoint,
                    self.server_addr.clone(),
                    self.device_id,
                    HandshakeKeys {
                        client_key: &self.client_key,
                        server_fingerprint: &self.server_fingerprint,
                    },
                    &self.relay_config,
                    &self.routes,
                    &self.routes6,
                )
                .await
                {
                    Ok(link) => break link,
                    Err(e) if e.is_recoverable() => {
                        log::warn!("Reconnect attempt {failures} failed: {e}");
                        events(SessionEvent::Reconnecting(e.to_string()));
                    }
                    Err(e) => return Err(e),
                }
            };

            let params = link.network_config();
            if params != applied {
                // The interface was configured for the old parameters. Release
                // the new session's lease now; the caller reconnects afresh.
                link.connection.close(0u32.into(), b"client reconfiguring");
                return Err(VpnError::ServerConfigChanged(format!(
                    "network parameters changed on reconnect (was {applied:?}, now {params:?})"
                )));
            }
            if let Ok(mut current) = self.current_connection.lock() {
                *current = link.connection.clone();
            }
            log::info!("Session reconnected");
            events(SessionEvent::Reconnected);
        }
    }

    /// Close the iroh endpoint, tearing down the connection, and wait for
    /// what its creation left running. Used when the app stops the tunnel
    /// before [`Self::run`] (or to force teardown).
    pub async fn close(self) {
        close_and_finish(&self.endpoint, &self.closes).await;
    }
}

/// Ends a [`MobileSession::connect`] still in progress: its backoff wait or
/// the attempt in flight. Clones share one state; cancelling before the
/// connect starts makes it return at once.
#[derive(Clone)]
pub struct ConnectCancel(Arc<watch::Sender<bool>>);

impl Default for ConnectCancel {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(false)))
    }
}

impl ConnectCancel {
    /// End the connect. Safe from any thread, and more than once.
    pub fn cancel(&self) {
        self.0.send_replace(true);
    }

    async fn cancelled(&self) {
        // The sender lives in `self`, so the wait ends only by a cancel.
        let _ = self.0.subscribe().wait_for(|cancelled| *cancelled).await;
    }
}

/// The newest replacement tun fd for [`MobileSession::run`], not yet taken.
/// Putting one closes any it replaces, so fds handed over faster than the
/// loop takes them (interfaces rebuilt during a reconnect's backoff) never
/// pile up.
#[derive(Clone, Default)]
pub struct TunFdSlot(Arc<(Mutex<Option<OwnedFd>>, Notify)>);

impl TunFdSlot {
    /// Hand over `fd`, closing a replacement still waiting.
    pub fn put(&self, fd: OwnedFd) {
        let old = lock_ignoring_poison(&self.0.0).replace(fd);
        drop(old);
        self.0.1.notify_one();
    }

    fn take(&self) -> Option<OwnedFd> {
        lock_ignoring_poison(&self.0.0).take()
    }

    /// Wait for the next replacement. `notify_one` keeps a permit when no one
    /// waits, so one put between the `take` and the wait is not missed.
    async fn next(&self) -> OwnedFd {
        loop {
            if let Some(fd) = self.take() {
                return fd;
            }
            self.0.1.notified().await;
        }
    }
}

/// The next replacement fd; pending forever without a slot, so a `select!`
/// branch on it never fires then.
async fn next_fd(fds: Option<&TunFdSlot>) -> OwnedFd {
    match fds {
        Some(slot) => slot.next().await,
        None => std::future::pending().await,
    }
}

/// Dial the server and handshake: one [`Link`], with its underlay bypass set.
async fn establish(
    endpoint: &Endpoint,
    addr: EndpointAddr,
    device_id: u64,
    keys: HandshakeKeys<'_>,
    relay_config: &RelayConfig,
    routes: &[Ipv4Net],
    routes6: &[Ipv6Net],
) -> VpnResult<Link> {
    let connection = connect_with_timeout(endpoint, addr).await?;
    let (server_info, data_send, data_recv) =
        perform_handshake(&connection, device_id, keys).await?;

    // `perform_handshake` already guarantees at least one family was
    // assigned, so IPv4-only, IPv6-only, and dual-stack all pass here.

    // Compute the underlay bypass set, mirroring the desktop bootstrap
    // (`add_iroh_bypass_routes`): every relay IP the endpoint may use plus
    // the server's candidate underlay addresses, filtered to the
    // global-scope ones a routed prefix would capture and would therefore
    // self-capture the transport (private-scope addresses are never
    // bypassed — see `overlapping_underlay_excludes`). The filter includes
    // the server's advertised host prefixes, which the extension always
    // routes even with no configured prefixes. Applied by the extension as
    // `excludedRoutes` (see module docs).
    let mut candidates: Vec<IpAddr> = collect_relay_ips(endpoint, relay_config)
        .await
        .into_iter()
        .collect();
    candidates.extend(server_info.server_addrs.iter().copied());
    candidates.sort();
    candidates.dedup();

    let mut routed4 = routes.to_vec();
    routed4.extend(server_info.network);
    let mut routed6 = routes6.to_vec();
    routed6.extend(server_info.network6);

    let (excluded_routes, excluded_routes6) =
        overlapping_underlay_excludes(&candidates, &routed4, &routed6);
    if !excluded_routes.is_empty() || !excluded_routes6.is_empty() {
        log::info!(
            "Bypassing overlapping underlay addresses (reachable only off-tunnel; \
             reach the server through the tunnel via its VPN gateway IP): v4={:?} v6={:?}",
            excluded_routes,
            excluded_routes6
        );
    }

    log::info!(
        "mobile handshake OK: ip={:?} net={:?} gw={:?} ip6={:?} net6={:?} gw6={:?} mtu={}",
        server_info.assigned_ip,
        server_info.network,
        server_info.server_ip,
        server_info.assigned_ip6,
        server_info.network6,
        server_info.server_ip6,
        VPN_MTU
    );

    Ok(Link {
        connection,
        data_send,
        data_recv,
        server_info,
        excluded_routes,
        excluded_routes6,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn connect_cancel_ends_a_wait_from_before_or_during() {
        let early = ConnectCancel::default();
        early.cancel();
        tokio::time::timeout(Duration::from_secs(1), early.cancelled())
            .await
            .expect("a cancel before the wait ends it at once");

        let late = ConnectCancel::default();
        let clone = late.clone();
        let wait = tokio::spawn(async move { clone.cancelled().await });
        tokio::task::yield_now().await;
        assert!(!wait.is_finished(), "no cancel yet");
        late.cancel();
        late.cancel();
        tokio::time::timeout(Duration::from_secs(1), wait)
            .await
            .expect("a cancel during the wait ends it")
            .unwrap();
    }
}
