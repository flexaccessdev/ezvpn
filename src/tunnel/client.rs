//! VPN client implementation.
//!
//! The VPN client connects to a VPN server via iroh, performs handshake
//! to receive IP assignment, configures the TUN device, and manages the
//! IP-over-QUIC tunnel. IP packets are framed and sent directly over the
//! encrypted iroh QUIC connection for automatic NAT traversal.

// On iOS and Android only the portable data plane (run_tunnel + the handshake)
// is used; VpnClient, routing, the bypass manager and the reconnect wrapper are
// all desktop-only (they need the gated-out control/runtime modules) and compile
// here as dead code. Silence the resulting unused-import / dead-code noise on
// the mobile targets rather than finely gating every line.
#![cfg_attr(
    any(target_os = "ios", target_os = "android"),
    allow(unused_imports, dead_code)
)]

use crate::net::buffer::uninitialized_vec;
// Not mobile-gated: `perform_handshake` is the shared connect path, used by the
// mobile session too.
use crate::auth::{ClientKey, Fingerprint};
use crate::config::VPN_MTU;
#[cfg(not(any(target_os = "ios", target_os = "android")))]
use crate::config::VpnClientConfig;
#[cfg(not(any(target_os = "ios", target_os = "android")))]
use crate::control::{ClientConnectedInfo, ClientStatusHandle};
use crate::error::{VpnError, VpnResult};
use crate::net::device::{
    BypassRouteGuard, Route6Guard, RouteGuard, TunConfig, TunDevice, TunReader, TunWriter,
    UnderlayGateway, add_bypass_route, add_routes, add_routes6_with_src, query_default_gateway,
};
#[cfg(not(any(target_os = "ios", target_os = "android")))]
use crate::net::local_networks::{
    LocalNetwork, has_overlap_checked_routes, local_networks, standby_reason,
};
#[cfg(not(any(target_os = "ios", target_os = "android")))]
use crate::runtime::{LockRole, VpnLock};
use crate::transport::endpoint::{RelayConfig, connect_with_timeout};
use crate::transport::paths::watch_connection_paths;
use crate::transport::{HANDSHAKE_TIMEOUT, HEARTBEAT_INTERVAL, HEARTBEAT_TIMEOUT};
use crate::tunnel::dns_proxy::{self, DnsProxyConfig};
use crate::tunnel::idle::{Activity, UseTracking, is_background_noise};
use crate::tunnel::offload::VirtioNetHdr;
use crate::tunnel::signaling::{
    AuthInit, CLOSE_SERVER_KEY_NOT_PROVEN, ClientAuthPayload, DataMessageType, MAX_HANDSHAKE_SIZE,
    ServerAddrsMsg, ServerProof, VpnHandshake, VpnHandshakeResponse, read_message, write_message,
};
use crate::tunnel::stream::{
    DATAGRAM_READ_BATCH, DATAGRAM_SEND_BATCH, DatagramSendOutcome, FRAME_ARENA_CHUNK, Frame,
    MAX_FRAME_BODY, classify, encode_heartbeat_frame, prepare_ip_datagrams, read_frame,
    send_datagram_batch, write_frames,
};
use bytes::{Bytes, BytesMut};
use ipnet::{Ipv4Net, Ipv6Net};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayUrl};
use rand::{Rng, RngExt};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::ReadBuf;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Maximum number of inbound packets drained from the TUN-writer channel per
/// batched TUN write.
const WRITE_BATCH_SIZE: usize = 256;

/// Channel buffer size for inbound packets queued to the TUN writer task.
///
/// Decouples datagram receipt from TUN write syscalls so the inbound reader
/// keeps draining the connection's datagrams while the writer task issues
/// per-packet TUN writes.
const INBOUND_TUN_CHANNEL_SIZE: usize = 512;

/// Channel buffer size for server-published candidate-address sets handed from
/// the inbound frame loop to the bypass-route manager. Tiny: publications are
/// infrequent (every [`crate::transport::SERVER_ADDR_PUBLISH_INTERVAL`]) and a
/// dropped one is recovered by the next periodic publish.
const SERVER_ADDR_CHANNEL_SIZE: usize = 8;

/// Timeout for resolving relay URLs via DNS.
const RESOLVE_RELAY_TIMEOUT: Duration = Duration::from_secs(5);

/// A decoded inbound packet queued for the dedicated TUN writer task.
pub(crate) struct InboundTunWrite {
    pub(crate) packet: Bytes,
    pub(crate) offload: Option<VirtioNetHdr>,
}

/// Enqueue a decoded inbound packet on the TUN writer channel.
///
/// Mirrors the server's `enqueue_tun_write`: the common, uncontended case takes
/// the lock-free `try_send` fast path and only `.await`s when the channel is
/// full (backpressure), avoiding a guaranteed task wake-up per received packet.
/// Returns `false` if the channel is closed.
pub(crate) async fn enqueue_inbound_tun_write(
    tx: &mpsc::Sender<InboundTunWrite>,
    req: InboundTunWrite,
) -> bool {
    match tx.try_send(req) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(req)) => tx.send(req).await.is_ok(),
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}

/// VPN client instance.
///
/// Desktop-only: holds the single-instance lock and the control-socket status
/// handle. On iOS the connect path lives in [`crate::tunnel::mobile`] and drives an
/// OS-provided utun fd instead.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
pub struct VpnClient {
    /// Client configuration.
    config: VpnClientConfig,
    /// Client's unique device ID.
    device_id: u64,
    /// Single-instance lock.
    _lock: VpnLock,
    /// Live status published to the control socket.
    status: ClientStatusHandle,
    /// Network parameters established on the first successful handshake. Used to
    /// detect server config changes across reconnects (see
    /// [`VpnClient::check_config_consistency`]). Mutable because a pure
    /// assigned-IP reassignment adopts the new IP as the baseline rather than
    /// quitting.
    established_params: std::sync::Mutex<Option<NetworkParams>>,
}

/// Information received from the VPN server after successful handshake.
///
/// At least one of IPv4 or IPv6 must be configured:
/// - IPv4-only: `assigned_ip`, `network`, `server_ip` are set; IPv6 fields are None
/// - IPv6-only: `assigned_ip6`, `network6`, `server_ip6` are set; IPv4 fields are None
/// - Dual-stack: Both IPv4 and IPv6 fields are set
#[non_exhaustive]
pub struct ServerInfo {
    /// Assigned VPN IP for this client (IPv4). None for IPv6-only mode.
    pub assigned_ip: Option<Ipv4Addr>,
    /// VPN network CIDR (IPv4). None for IPv6-only mode.
    pub network: Option<Ipv4Net>,
    /// Server's VPN IP (gateway, IPv4). None for IPv6-only mode.
    pub server_ip: Option<Ipv4Addr>,
    /// Assigned IPv6 VPN address for this client. None for IPv4-only mode.
    pub assigned_ip6: Option<Ipv6Addr>,
    /// IPv6 VPN network CIDR. None for IPv4-only mode.
    pub network6: Option<Ipv6Net>,
    /// Server's IPv6 VPN address (gateway). None for IPv4-only mode.
    pub server_ip6: Option<Ipv6Addr>,
    /// Server's candidate iroh underlay addresses, delivered in the handshake so
    /// the client can bypass-route any a VPN route would capture at onboarding
    /// (rather than waiting for the first periodic data-path publication). Empty
    /// when the server has not yet discovered any, or is an older build.
    pub server_addrs: Vec<IpAddr>,
}

/// Network parameters that define the client's TUN device and routing identity.
///
/// Captured from the first successful handshake and compared against every
/// later reconnect. A change to just the assigned client IP(s) is rebuilt in
/// place (the next `connect()` builds a fresh TUN device and routes for the new
/// address); a change to any other field — network, gateway, or the IPv6 trio —
/// makes the client quit instead (see
/// [`VpnClient::check_config_consistency`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct NetworkParams {
    assigned_ip: Option<Ipv4Addr>,
    network: Option<Ipv4Net>,
    server_ip: Option<Ipv4Addr>,
    assigned_ip6: Option<Ipv6Addr>,
    network6: Option<Ipv6Net>,
    server_ip6: Option<Ipv6Addr>,
}

impl NetworkParams {
    fn from_server_info(info: &ServerInfo) -> Self {
        Self {
            assigned_ip: info.assigned_ip,
            network: info.network,
            server_ip: info.server_ip,
            assigned_ip6: info.assigned_ip6,
            network6: info.network6,
            server_ip6: info.server_ip6,
        }
    }

    /// True when every field except the assigned client IP(s) matches `other`.
    ///
    /// If this holds for two non-equal params, the only difference is the
    /// assigned IPv4/IPv6 address, which is rebuilt in place rather than treated
    /// as a fatal server config change.
    fn non_ip_fields_eq(&self, other: &Self) -> bool {
        self.network == other.network
            && self.server_ip == other.server_ip
            && self.network6 == other.network6
            && self.server_ip6 == other.server_ip6
    }
}

impl std::fmt::Display for NetworkParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn opt<T: std::fmt::Display>(v: &Option<T>) -> String {
            v.as_ref()
                .map_or_else(|| "none".to_string(), |x| x.to_string())
        }
        write!(
            f,
            "ip={} net={} gw={} ip6={} net6={} gw6={}",
            opt(&self.assigned_ip),
            opt(&self.network),
            opt(&self.server_ip),
            opt(&self.assigned_ip6),
            opt(&self.network6),
            opt(&self.server_ip6),
        )
    }
}

/// Record or compare `info`'s network parameters against `established`.
///
/// Sets the baseline on first call (returns `Ok`). On later calls:
/// - identical params → `Ok`;
/// - only the assigned client IP(s) changed → adopt the new params as the
///   baseline and return `Ok`, so the caller rebuilds the TUN device and routes
///   for the new address (this is what a server restart that reassigns the IP
///   looks like);
/// - any other field changed (network, gateway, IPv6 trio) →
///   [`VpnError::ServerConfigChanged`], a non-recoverable error that quits.
///
/// Factored out of [`VpnClient::check_config_consistency`] so the set-once /
/// compare flow can be unit-tested without a live connection.
fn check_params_against(
    established: &std::sync::Mutex<Option<NetworkParams>>,
    info: &ServerInfo,
) -> VpnResult<()> {
    let params = NetworkParams::from_server_info(info);
    let mut baseline = established
        .lock()
        .expect("established_params mutex poisoned");

    let Some(prev) = baseline.as_ref() else {
        // First successful handshake: record the baseline.
        *baseline = Some(params);
        return Ok(());
    };

    if *prev == params {
        return Ok(());
    }

    if prev.non_ip_fields_eq(&params) {
        // Pure IP reassignment (e.g. server restart). Rebuild for the new
        // address instead of quitting, and adopt it as the new baseline so the
        // next reconnect compares against the address actually in use.
        log::warn!(
            "Server reassigned VPN IP on reconnect (was [{prev}], now [{params}]); \
             rebuilding TUN device and routes for the new address"
        );
        *baseline = Some(params);
        return Ok(());
    }

    Err(VpnError::ServerConfigChanged(format!(
        "VPN config changed on reconnect (was [{prev}], now [{params}]); \
         quitting to avoid inconsistent routing/TUN state"
    )))
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
impl VpnClient {
    /// Create a new VPN client.
    ///
    /// Acquires a single-instance lock for the given `instance` name (only one
    /// VPN client per instance) and generates a random `device_id` (u64) for
    /// session identification. The device_id allows the server to distinguish
    /// multiple sessions from the same iroh endpoint.
    pub fn new(config: VpnClientConfig, instance: &str) -> VpnResult<Self> {
        config.validate().map_err(VpnError::config)?;

        // Acquire single-instance lock scoped to the instance name
        let lock = VpnLock::acquire(LockRole::Client, instance)?;

        // Generate random device ID (unique per session)
        let device_id: u64 = rand::rng().random();
        log::info!("Generated device ID: {:016x}", device_id);

        let status = ClientStatusHandle::new(
            instance.to_string(),
            config.server_node_id.clone(),
            device_id,
        );

        Ok(Self {
            config,
            device_id,
            _lock: lock,
            status,
            established_params: std::sync::Mutex::new(None),
        })
    }

    /// Compare the server's network parameters against the established session.
    ///
    /// On the first successful handshake this records the baseline. On every
    /// later reconnect it compares the new parameters against that baseline:
    /// - a change to just the assigned client IP(s) — e.g. the server restarted
    ///   and handed out a different address — is allowed; the caller goes on to
    ///   build a fresh TUN device and routes for the new address, and the new
    ///   address becomes the baseline;
    /// - a change to any other field returns [`VpnError::ServerConfigChanged`]
    ///   (a non-recoverable error that quits the program) rather than silently
    ///   reconfiguring routing/TUN state for an inconsistent configuration.
    fn check_config_consistency(&self, info: &ServerInfo) -> VpnResult<()> {
        check_params_against(&self.established_params, info)
    }

    /// A cloneable handle to this client's live status, for the control socket.
    pub fn status_handle(&self) -> ClientStatusHandle {
        self.status.clone()
    }

    /// Connect to the VPN server and establish the tunnel.
    ///
    /// # Arguments
    /// * `endpoint` - The iroh endpoint to use for the connection
    /// * `relay_config` - With the default relays, internet discovery is on and
    ///   the server's home relay is resolvable by endpoint ID. With custom
    ///   relays, discovery is off and the configured relays are attached as dial
    ///   hints so the server is still reachable. In both modes iroh attempts hole
    ///   punching for direct P2P, falling back to relay transport if needed.
    pub async fn connect(&self, endpoint: &Endpoint, relay_config: &RelayConfig) -> VpnResult<()> {
        let endpoint_addr = self.resolve_server_addr(relay_config)?;

        // Client and server each build their fixed transport config (see
        // crate::transport), so nothing is negotiated or upgraded here.
        let connection = connect_with_timeout(endpoint, endpoint_addr).await?;

        log::info!("Connected to server, performing handshake...");

        // Perform handshake on the first bi-stream; it stays open as the
        // control stream afterwards.
        let (server_info, data_send, data_recv) = self.perform_handshake(&connection).await?;

        // Monitor and report connection path changes (e.g., relay -> direct)
        let _path_watcher = watch_connection_paths(&connection, "Connection");

        log::info!("Handshake successful:");
        // Log IPv4 info if provided
        if let Some(ip) = server_info.assigned_ip {
            log::info!("  Assigned IP: {}", ip);
        }
        if let Some(net) = server_info.network {
            log::info!("  Network: {}", net);
        }
        if let Some(gw) = server_info.server_ip {
            log::info!("  Gateway: {}", gw);
        }
        // Log IPv6 info if provided
        if let Some(ip6) = server_info.assigned_ip6 {
            log::info!("  Assigned IPv6: {}", ip6);
        }
        if let Some(net6) = server_info.network6 {
            log::info!("  Network6: {}", net6);
        }
        if let Some(gw6) = server_info.server_ip6 {
            log::info!("  Gateway6: {}", gw6);
        }
        // Log mode
        if server_info.assigned_ip.is_none() {
            log::info!("  Mode: IPv6-only");
        } else if server_info.assigned_ip6.is_some() {
            log::info!("  Mode: dual-stack");
        } else {
            log::info!("  Mode: IPv4-only");
        }
        log::info!("  MTU (fixed): {}", VPN_MTU);

        // If this is a reconnect and the server's network parameters changed,
        // quit rather than rebuild for a new config — unless only the assigned
        // IP changed, in which case we fall through and rebuild the TUN device
        // and routes below for the new address. Done before creating any TUN
        // device or routes so nothing is set up on the fatal path.
        self.check_config_consistency(&server_info)?;

        // Stand by when a configured split-tunnel route overlaps a network
        // this host is currently on (Apple app parity; see "Split-Tunnel
        // Overlap Standby (Client)" in docs/Architecture.md): the session
        // comes up, but its split-tunnel routes stay out until no route
        // overlaps. Checked after the handshake so only families the server
        // actually assigned count — a route for an unassigned family is never
        // installed (see `will_add_routes` below). Default routes and their /1
        // halves are exempt: full tunnel is supported.
        let overlap_routes4: &[Ipv4Net] = if server_info.assigned_ip.is_some() {
            &self.config.routes
        } else {
            &[]
        };
        let overlap_routes6: &[Ipv6Net] = if server_info.assigned_ip6.is_some() {
            &self.config.routes6
        } else {
            &[]
        };
        // An enumeration failure fails open, like iOS: no overlap is seen.
        let start_locals = local_networks().unwrap_or_default();
        let mut standby = standby_reason(overlap_routes4, overlap_routes6, &start_locals);

        // Create TUN device
        let tun_device = self.create_tun_device(&server_info)?;

        // Bootstrap the iroh bypasses BEFORE adding VPN routes: the relay set is
        // known up front and the server's candidate underlay addresses arrived in
        // the handshake, so both the relay fallback and the server's direct path
        // are protected the moment VPN routes go in — no blocking wait on path
        // discovery, and no 30s gap until the first periodic publish. The spawned
        // task then applies the server's ongoing published address sets; until any
        // address lands, traffic rides the already-bypassed relay, so VPN routes
        // never black-hole iroh.
        let will_add_routes = (server_info.assigned_ip.is_some() && !self.config.routes.is_empty())
            || (server_info.assigned_ip6.is_some() && !self.config.routes6.is_empty());
        // Hold the bypass-manager task in an abort-on-drop guard: route
        // installation below can early-return via `?` before `run_tunnel` takes
        // ownership, and a dropped bare handle would leak the task rather than
        // abort it. The guard is disarmed only when ownership passes onward.
        let bypass_handles = if will_add_routes {
            Some(
                self.add_iroh_bypass_routes(
                    endpoint,
                    tun_device.name(),
                    relay_config,
                    &server_info.server_addrs,
                )
                .await,
            )
        } else {
            None
        };
        let (bypass_route_guard, server_addr_tx, bypass_collected) = match bypass_handles {
            Some(h) => (
                Some(AbortOnDropTask::new(h.task)),
                Some(h.server_addr_tx),
                Some(h.collected),
            ),
            None => (None, None, None),
        };

        // Route the advertised networks — the server's host prefixes (/32 and
        // /128) — through the TUN so the gateway is reachable on every
        // platform. The point-to-point destination already covers the IPv4
        // gateway on macOS/Linux (route-add tolerates the pre-existing route),
        // but not on Windows, and nothing else routes the IPv6 gateway.
        let _gateway_route_guard: Option<RouteGuard> = match server_info.network {
            Some(net) => Some(add_routes(tun_device.name(), &[net]).await?),
            None => None,
        };
        let _gateway_route6_guard: Option<Route6Guard> =
            match (server_info.assigned_ip6, server_info.network6) {
                (Some(ip6), Some(net6)) => {
                    Some(add_routes6_with_src(tun_device.name(), &[net6], ip6).await?)
                }
                _ => None,
            };

        // The configured routes through the VPN, for the families the server
        // assigned (their guards remove them on drop), unless the session
        // starts on standby.
        let mut split_routes = SplitRoutes {
            tun_name: tun_device.name().to_string(),
            routes4: overlap_routes4,
            routes6: overlap_routes6,
            src6: server_info.assigned_ip6,
            guard4: None,
            guard6: None,
        };
        if let Some(reason) = &standby {
            log::warn!(
                "Standing by: {reason}; split-tunnel routes withheld until no route overlaps"
            );
        } else {
            split_routes.install().await?;
        }
        let (active_routes, active_routes6) = split_routes.applied();

        let offload_status = tun_device.offload_status();
        let local_gso_enabled = offload_status.enabled;
        // GSO is a purely local TUN concern now (the datagram wire never carries
        // offload super-frames). It only affects local read GRO / write batching.
        if local_gso_enabled {
            log::debug!("Local TUN GSO/offload enabled");
        } else {
            let reason = offload_status.reason.as_deref().unwrap_or("unknown reason");
            log::info!("Local TUN GSO/offload disabled: {}", reason);
        }

        log::info!("VPN tunnel established!");
        log::info!("  TUN device: {}", tun_device.name());
        if let Some(ip) = server_info.assigned_ip {
            log::info!("  Client IP: {}", ip);
        }
        if let Some(ip6) = server_info.assigned_ip6 {
            log::info!("  Client IPv6: {}", ip6);
        }

        // Publish connected status for the control socket. The probe captures a
        // clone of the connection so `status` reports live iroh path info
        // (direct/relay). A second probe reports the bypass addresses the manager
        // has collected (intended bypasses), when a manager is running.
        let status_conn = connection.clone();
        let status_relay_config = relay_config.clone();
        let bypass_probe: Option<crate::control::BypassRoutesProbe> =
            bypass_collected.map(|collected| {
                let probe: crate::control::BypassRoutesProbe = Arc::new(move || {
                    let set = collected.lock().expect("collected lock poisoned");
                    set.iter().map(|ip| ip.to_string()).collect()
                });
                probe
            });
        self.status.set_connected(
            ClientConnectedInfo {
                assigned_ip: server_info.assigned_ip.map(|ip| ip.to_string()),
                network: server_info.network.map(|n| n.to_string()),
                gateway: server_info.server_ip.map(|ip| ip.to_string()),
                assigned_ip6: server_info.assigned_ip6.map(|ip| ip.to_string()),
                network6: server_info.network6.map(|n| n.to_string()),
                gateway6: server_info.server_ip6.map(|ip| ip.to_string()),
                mtu: VPN_MTU,
                routes: active_routes,
                routes6: active_routes6,
                standby: standby.clone(),
            },
            Arc::new(move || {
                let conn = status_conn.clone();
                let relay_config = status_relay_config.clone();
                Box::pin(async move {
                    crate::transport::paths::connection_snapshot(&conn, &relay_config).await
                })
            }),
            bypass_probe,
        );

        // Drop any tunneled UDP packets that target this endpoint's own iroh
        // socket ports. This prevents recursive self-encapsulation loops.
        let local_iroh_udp_ports = Arc::new(collect_local_iroh_udp_ports(endpoint));
        if !local_iroh_udp_ports.is_empty() {
            log::debug!(
                "Filtering tunneled traffic for {} local iroh UDP port(s)",
                local_iroh_udp_ports.len()
            );
        }

        // Watch the on-link networks underneath the running session — the
        // come-home case: the routed subnet appears on-link, and routing it
        // into the tunnel would cut off the LAN (see
        // docs/Desktop-Overlap-and-Network-Change.md). Polled here, beside
        // `run_tunnel` rather than in a task of its own, so the split-route
        // guards stay owned by this call and drop with it. Skipped when every
        // configured route is full-tunnel-exempt: nothing could ever conflict.
        let mut local_watch = has_overlap_checked_routes(overlap_routes4, overlap_routes6)
            .then(|| LocalNetworkWatch::new(start_locals, tun_device.name().to_string()));
        let standby_conn = connection.clone();
        // A resume whose routes failed to install: the session is closed and
        // this error surfaced instead of the `ConnectionLost` the close causes.
        let mut resume_error: Option<VpnError> = None;

        // Run the VPN packet loop (IP packets as QUIC datagrams).
        // Hand the still-armed guard to `run_tunnel`, which disarms it only
        // after its own setup can no longer return early (past
        // `tun_device.split()`); until then the guard keeps aborting the bypass
        // task on any early exit. `run_tunnel` aborts the task when the VPN ends.
        let tunnel = run_tunnel(
            tun_device,
            connection,
            data_send,
            data_recv,
            bypass_route_guard,
            server_addr_tx,
            local_iroh_udp_ports,
            None,
            None,
            None,
        );
        tokio::pin!(tunnel);
        let result = loop {
            // Polled to completion, never dropped early: `run_tunnel` aborts
            // its spawned tasks only on its own exit.
            let locals = tokio::select! {
                result = &mut tunnel => break result,
                locals = async {
                    match local_watch.as_mut() {
                        Some(watch) => watch.changed().await,
                        None => std::future::pending().await,
                    }
                } => locals,
            };
            let reason = standby_reason(overlap_routes4, overlap_routes6, &locals);
            if reason == standby {
                continue;
            }
            if reason.is_some() != standby.is_some() {
                if let Some(reason) = &reason {
                    log::warn!("Standing by: {reason}; withdrawing split-tunnel routes");
                    split_routes.withdraw().await;
                } else {
                    log::info!("Resuming: no route overlaps the local networks now");
                    if let Err(e) = split_routes.install().await {
                        log::error!("Could not restore the split-tunnel routes: {e}");
                        resume_error = Some(e);
                        local_watch = None;
                        standby_conn.close(0u32.into(), b"split-tunnel routes not restored");
                        continue;
                    }
                }
            }
            standby = reason;
            let (routes, routes6) = split_routes.applied();
            self.status.set_standby(standby.clone(), routes, routes6);
        };

        // Session ended; reflect disconnection (reconnect, if enabled, will
        // publish a fresh connected status).
        self.status.set_disconnected();

        match resume_error {
            Some(e) => Err(e),
            None => result,
        }
    }

    /// Resolve the server's `EndpointAddr`, with the custom relays (if any) as
    /// dial hints.
    ///
    /// The hints' role depends on the relay mode. With the **default** relays,
    /// internet discovery is on and the server's home relay is resolvable from
    /// its published record by endpoint ID (there are no custom hints to add).
    /// With **custom** relays, internet discovery is disabled, so these hints are
    /// how the client reaches the server at all: iroh dials every configured
    /// relay and the handshake succeeds via whichever one the server is homed on,
    /// while it still attempts hole punching for direct P2P.
    fn resolve_server_addr(&self, relay_config: &RelayConfig) -> VpnResult<EndpointAddr> {
        // Parse server endpoint ID
        let server_id: EndpointId = self.config.server_node_id.parse().map_err(|e| {
            VpnError::config_with_source(
                format!("Invalid server node ID: {}", self.config.server_node_id),
                e,
            )
        })?;

        log::info!("Connecting to VPN server: {}", server_id);

        let mut addr = EndpointAddr::new(server_id);
        let relay_urls = relay_config.custom_urls();
        for relay_url in relay_urls {
            addr = addr.with_relay_url(relay_url.clone());
        }
        if !relay_urls.is_empty() {
            log::info!("Using {} relay hint(s) for connection", relay_urls.len());
        }
        Ok(addr)
    }

    /// Perform VPN handshake with the server, returning the assigned network
    /// parameters and the bi-stream, which stays open as the control stream.
    async fn perform_handshake(
        &self,
        connection: &iroh::endpoint::Connection,
    ) -> VpnResult<(ServerInfo, SendStream, RecvStream)> {
        let keys = HandshakeKeys {
            client_key: &self.config.client_key,
            server_fingerprint: &self.config.server_fingerprint,
        };
        perform_handshake(connection, self.device_id, keys).await
    }

    /// Create and configure the TUN device.
    fn create_tun_device(&self, server_info: &ServerInfo) -> VpnResult<TunDevice> {
        // Build TUN config based on what the server provided.
        // Match includes all fields explicitly to be defensive against future validation changes
        // in perform_handshake and avoid implicit assumptions about grouped fields.
        let mut tun_config = match (
            server_info.assigned_ip,
            server_info.network,
            server_info.server_ip,
            server_info.assigned_ip6,
            server_info.network6,
            server_info.server_ip6,
        ) {
            // Dual-stack: both IPv4 and IPv6
            (Some(ip4), Some(net4), Some(gw4), Some(ip6), Some(net6), Some(_gw6)) => {
                TunConfig::new(ip4, net4.netmask(), gw4)
                    .with_mtu(VPN_MTU)
                    .with_ipv6(ip6, net6.prefix_len())?
            }
            // IPv4-only
            (Some(ip4), Some(net4), Some(gw4), None, None, None) => {
                TunConfig::new(ip4, net4.netmask(), gw4).with_mtu(VPN_MTU)
            }
            // IPv6-only
            (None, None, None, Some(ip6), Some(net6), Some(_gw6)) => {
                TunConfig::ipv6_only(ip6, net6.prefix_len(), VPN_MTU)?
            }
            // Invalid: should be caught earlier in perform_handshake
            _ => {
                return Err(VpnError::Signaling(
                    "Invalid server info: need at least one complete IP configuration".into(),
                ));
            }
        };
        // GSO is a local TUN concern (never negotiated on the datagram wire);
        // request it and let the device layer enable it where the platform
        // supports it.
        tun_config = tun_config.with_gso(true);

        TunDevice::create(tun_config)
    }

    /// Eagerly bypass the iroh relay IPs, then spawn the manager fed by the
    /// server's published address set.
    ///
    /// The relay set is known up front (configured relay URLs, or the default
    /// relay map when none are configured), so it needs no path discovery: we
    /// resolve every relay (IPv4 and IPv6) and install a bypass for each address
    /// that a VPN route would otherwise capture, *before* the caller installs the
    /// VPN routes. This guarantees the relay fallback path survives VPN route
    /// installation. The server's direct underlay addresses are then learned from
    /// the set the server publishes over the data path; until they land, traffic
    /// simply rides the (already-bypassed) relay, so there is no startup race.
    ///
    /// The underlay default gateway is captured here, while the routing table is
    /// still pristine, so a server address learned later can be re-pinned via it.
    ///
    /// Returns the manager task handle (caller aborts it on shutdown; the task
    /// owns all bypass route guards and drops them when the data path ends) plus
    /// the sender the data path uses to feed published address sets in.
    async fn add_iroh_bypass_routes(
        &self,
        endpoint: &Endpoint,
        vpn_tun_name: &str,
        relay_config: &RelayConfig,
        initial_server_addrs: &[IpAddr],
    ) -> BypassRouteHandles {
        // Bypass routes are only needed for iroh peer IPs that a VPN route would
        // otherwise capture, so hand the manager the prefixes about to be installed.
        let vpn_routes4 = self.config.routes.clone();
        let vpn_routes6 = self.config.routes6.clone();

        // Capture the underlay default gateway now, while the routing table is
        // still pristine (the caller installs VPN routes only after this returns).
        // A direct iroh path discovered later would otherwise resolve through the
        // tunnel and be impossible to bypass. Only query a family that actually
        // has VPN routes, since only those can capture an iroh peer IP.
        let underlay_gw4 = if vpn_routes4.is_empty() {
            None
        } else {
            capture_underlay_gateway(false).await
        };
        let underlay_gw6 = if vpn_routes6.is_empty() {
            None
        } else {
            capture_underlay_gateway(true).await
        };

        // Shared set of intended bypasses, surfaced in client status; the manager
        // writes it, the status probe reads it.
        let collected = Arc::new(Mutex::new(BTreeSet::new()));
        let mut manager = BypassRouteManager::new(
            vpn_tun_name.to_string(),
            HashMap::new(),
            vpn_routes4,
            vpn_routes6,
            underlay_gw4,
            underlay_gw6,
            collected.clone(),
        );

        // Eagerly bypass the bootstrap set before the caller installs VPN routes:
        // every relay IP (both families), plus the server's candidate underlay
        // addresses carried in the handshake response. Seeding the server's
        // addresses here means a direct server address a VPN route would capture
        // is pinned at onboarding, instead of waiting for the first periodic
        // data-path publication. `update` filters to addresses actually covered by
        // a VPN route, so publishing extra (e.g. private/LAN) addresses is safe.
        let mut bootstrap_ips = collect_relay_ips(endpoint, relay_config).await;
        bootstrap_ips.extend(initial_server_addrs.iter().copied());
        if !bootstrap_ips.is_empty() {
            manager.update(bootstrap_ips).await;
        }

        // Channel feeding the manager the set the server periodically publishes
        // over the data path (see `run_server_addr_publisher` on the server). This
        // is the sole ongoing source of bypass routes: the server's own candidate
        // underlay addresses are authoritative (no DNS, no path-selection race),
        // so the client no longer watches iroh path snapshots to discover them.
        let (server_addr_tx, server_addr_rx) =
            mpsc::channel::<HashSet<IpAddr>>(SERVER_ADDR_CHANNEL_SIZE);

        // Spawn the manager: it applies each server-published address set
        // add-only (filtered to VPN-covered IPs) until the data path ends.
        let handle = tokio::spawn(async move {
            run_bypass_route_manager(manager, server_addr_rx).await;
        });

        BypassRouteHandles {
            task: handle,
            server_addr_tx,
            collected,
        }
    }
}

/// What a client authenticates a connection with.
#[derive(Clone, Copy)]
pub(crate) struct HandshakeKeys<'a> {
    /// The client's own key, proven to the server once the server's proof
    /// checked out.
    pub client_key: &'a ClientKey,
    /// The fingerprint of the key the server must prove first.
    pub server_fingerprint: &'a Fingerprint,
}

/// Perform the VPN handshake on `connection` and return the server-assigned
/// network parameters plus the stream halves of the handshake bi-stream, which
/// stays open as the control stream. The exchange is bounded by
/// [`HANDSHAKE_TIMEOUT`].
///
/// Shared by the desktop [`VpnClient`] and the mobile connect path
/// ([`crate::tunnel::mobile`]): both open a bi-stream with an [`AuthInit`],
/// check the server's [`ServerProof`] against `keys.server_fingerprint`, and
/// only then send a [`VpnHandshake`] and parse the [`VpnHandshakeResponse`].
/// The `device_id` keys the server's idempotent IP allocation;
/// `keys.client_key` signs the connection's TLS session, so the credential
/// proves nothing on any other connection.
pub(crate) async fn perform_handshake(
    connection: &Connection,
    device_id: u64,
    keys: HandshakeKeys<'_>,
) -> VpnResult<(ServerInfo, SendStream, RecvStream)> {
    handshake_within(
        HANDSHAKE_TIMEOUT,
        exchange_handshake(connection, device_id, keys),
    )
    .await
}

/// Give a handshake `exchange` up after `limit`, as a recoverable error: the
/// caller drops the connection and the reconnect loop tries again. Without
/// it a server that accepts a connection and never answers keeps the client
/// waiting for as long as the connection's keep-alives are acknowledged.
async fn handshake_within<T>(
    limit: Duration,
    exchange: impl Future<Output = VpnResult<T>>,
) -> VpnResult<T> {
    tokio::time::timeout(limit, exchange).await.map_err(|_| {
        VpnError::Signaling(format!(
            "Timed out waiting for the server's handshake response after {}s",
            limit.as_secs()
        ))
    })?
}

/// The handshake itself: what [`perform_handshake`] bounds.
async fn exchange_handshake(
    connection: &Connection,
    device_id: u64,
    keys: HandshakeKeys<'_>,
) -> VpnResult<(ServerInfo, SendStream, RecvStream)> {
    // Open the bidirectional stream used for the handshake and, once the
    // response is in, as the control stream. A stream reaches the server only
    // with its first bytes, and those say nothing about this client.
    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .map_err(|e| VpnError::Signaling(format!("Failed to open stream: {}", e)))?;
    write_message(&mut send, &AuthInit::new().encode()?).await?;

    // The server proves its key first. Nothing about this client, its key
    // and proof included, is sent to a server that has not proven the pinned
    // key on this very connection.
    // What arrives and is no proof (too long, unreadable, another version) is
    // as final as a proof that does not verify: only a failed read is a
    // network error worth a retry.
    let proof = read_message(&mut recv, MAX_HANDSHAKE_SIZE)
        .await
        .and_then(|proof| ServerProof::decode(&proof));
    let unproven = match proof {
        Ok(proof)
            if crate::auth::verify_server_proof(
                keys.server_fingerprint,
                connection,
                &proof.public_key,
                &proof.signature,
            ) =>
        {
            None
        }
        Ok(_) => Some(format!(
            "the server did not prove the key with fingerprint {} on this connection. \
             Check server_fingerprint against the fingerprint the server logs at startup.",
            keys.server_fingerprint
        )),
        Err(VpnError::Signaling(why)) => Some(why),
        Err(e) => return Err(e),
    };
    if let Some(why) = unproven {
        connection.close(CLOSE_SERVER_KEY_NOT_PROVEN.into(), b"server key not proven");
        return Err(VpnError::AuthenticationFailed(format!(
            "server key not proven: {why}"
        )));
    }

    // Send handshake. GSO is not negotiated (IP packets ride datagrams, which
    // never carry offload super-frames); each side's TUN offload is local.
    let signature = crate::auth::sign_client_proof(keys.client_key, connection)
        .map_err(|e| VpnError::Signaling(format!("Failed to prove the client key: {e:#}")))?;
    let handshake = VpnHandshake::new(
        device_id,
        ClientAuthPayload {
            public_key: keys.client_key.public_str(),
            signature,
        },
    );

    write_message(&mut send, &handshake.encode()?).await?;

    // Read response
    let response_data = read_message(&mut recv, MAX_HANDSHAKE_SIZE).await?;
    let response = VpnHandshakeResponse::decode(&response_data)?;

    if !response.accepted {
        let reason = response
            .reject_reason
            .unwrap_or_else(|| "Unknown".to_string());
        // A full server has room again once a client leaves; a refused key
        // stays refused.
        if response.retry {
            return Err(VpnError::Signaling(format!(
                "Server turned the connection away for now: {reason}"
            )));
        }
        return Err(VpnError::AuthenticationFailed(reason));
    }

    // Extract IPv4 info (optional, for IPv4-only or dual-stack)
    // All three IPv4 fields must be present together or all absent for consistency
    let (assigned_ip, network, server_ip) =
        match (response.assigned_ip, response.network, response.server_ip) {
            (Some(ip), Some(net), Some(gw)) => (Some(ip), Some(net), Some(gw)),
            (None, None, None) => (None, None, None),
            _ => {
                return Err(VpnError::Signaling(
                    "Server response has incomplete IPv4 configuration: \
                     assigned_ip, network, and server_ip must all be present or all absent"
                        .into(),
                ));
            }
        };

    // Extract IPv6 info (optional, for IPv6-only or dual-stack)
    // All three IPv6 fields must be present together or all absent for consistency
    let (assigned_ip6, network6, server_ip6) = match (
        response.assigned_ip6,
        response.network6,
        response.server_ip6,
    ) {
        (Some(ip), Some(net), Some(gw)) => (Some(ip), Some(net), Some(gw)),
        (None, None, None) => (None, None, None),
        _ => {
            return Err(VpnError::Signaling(
                "Server response has incomplete IPv6 configuration: \
                     assigned_ip6, network6, and server_ip6 must all be present or all absent"
                    .into(),
            ));
        }
    };

    // At least one of IPv4 or IPv6 must be provided
    if assigned_ip.is_none() && assigned_ip6.is_none() {
        return Err(VpnError::Signaling(
            "Server response missing both IPv4 and IPv6 configuration".into(),
        ));
    }

    // Keep the stream open: it stays as the control channel (ServerAddrs).
    Ok((
        ServerInfo {
            assigned_ip,
            network,
            server_ip,
            assigned_ip6,
            network6,
            server_ip6,
            server_addrs: response.server_addrs,
        },
        send,
        recv,
    ))
}

/// Replacement TUN halves for a running [`run_tunnel`]: the newest reader and
/// writer sent take over from the ones in use, while the connection, its
/// streams and the inbound queue carry on. The Android service needs this: it
/// changes the interface's routes (overlap standby, a full tunnel's local
/// exclusions) only by establishing a new interface, with a new fd. Packets
/// in flight on the old device at the swap are lost, as on any route change.
pub(crate) struct TunSwaps {
    readers: mpsc::UnboundedReceiver<TunReader>,
    writers: mpsc::UnboundedReceiver<TunWriter>,
}

/// The sending side of [`TunSwaps`].
#[cfg(any(target_os = "ios", target_os = "macos", target_os = "android"))]
pub(crate) struct TunSwapSender {
    readers: mpsc::UnboundedSender<TunReader>,
    writers: mpsc::UnboundedSender<TunWriter>,
}

#[cfg(any(target_os = "ios", target_os = "macos", target_os = "android"))]
impl TunSwaps {
    pub(crate) fn channel() -> (TunSwapSender, TunSwaps) {
        let (readers_tx, readers) = mpsc::unbounded_channel();
        let (writers_tx, writers) = mpsc::unbounded_channel();
        (
            TunSwapSender {
                readers: readers_tx,
                writers: writers_tx,
            },
            TunSwaps { readers, writers },
        )
    }
}

#[cfg(any(target_os = "ios", target_os = "macos", target_os = "android"))]
impl TunSwapSender {
    /// Hand `device` to the running tunnel. False once that tunnel has ended
    /// (its receivers are gone), in which case `device` is dropped.
    pub(crate) fn swap(&self, device: TunDevice) -> VpnResult<bool> {
        let (reader, writer) = device.split()?;
        Ok(self.readers.send(reader).is_ok() && self.writers.send(writer).is_ok())
    }
}

/// Run the VPN packet processing loop over the iroh QUIC connection.
///
/// Each IP packet maps directly to one unreliable QUIC datagram (see
/// [`crate::tunnel::stream`]); the handshake bi-stream (`data_send`/`data_recv`)
/// stays open only as the control channel for server-address publications. This
/// function shovels packets between the TUN device and datagrams, and drains
/// control frames off the stream. Peer liveness is detected by the application
/// heartbeat (a `Ping` every [`HEARTBEAT_INTERVAL`], ended after
/// [`HEARTBEAT_TIMEOUT`] without a `Pong`) and by `Connection::closed()` (QUIC
/// keep-alive + idle timeout).
///
/// `dns_proxy` enables the Android in-tunnel split-DNS forwarder
/// ([`crate::tunnel::dns_proxy`]): packets to its proxy address are diverted
/// from the outbound path to the forwarder task, whose replies enter the TUN
/// writer channel like inbound packets. Every other caller passes `None`.
///
/// `tun_swaps` lets the caller move the tunnel onto another TUN device while
/// the connection and its streams carry on (see [`TunSwaps`]); only the
/// mobile session passes it.
///
/// `use_tracking` records when the tunnel was last used, for a session that is
/// suspended while it is not; only the mobile session passes it.
#[allow(clippy::too_many_arguments)] // one optional hook per platform concern; a struct would only rename them
pub(crate) async fn run_tunnel(
    tun_device: TunDevice,
    connection: Connection,
    data_send: SendStream,
    data_recv: RecvStream,
    bypass_route_guard: Option<AbortOnDropTask>,
    server_addr_tx: Option<mpsc::Sender<HashSet<IpAddr>>>,
    local_iroh_udp_ports: Arc<HashSet<u16>>,
    dns_proxy: Option<DnsProxyConfig>,
    tun_swaps: Option<TunSwaps>,
    use_tracking: Option<UseTracking>,
) -> VpnResult<()> {
    // Split TUN device. This is the last point setup can return early, so the
    // bypass guard stays armed across it; once the split succeeds we disarm it
    // into a bare handle that the cleanup path below aborts when the VPN ends.
    let (tun_reader, tun_writer) = tun_device.split()?;
    crate::transport::paths::spawn_path_stats_logger(connection.clone(), "client");
    let bypass_route_task = bypass_route_guard.map(AbortOnDropTask::disarm);
    let local_gso_enabled = tun_reader.offload_status().enabled;
    debug_assert_eq!(local_gso_enabled, tun_writer.offload_status().enabled);
    let (reader_swaps, writer_swaps) = match tun_swaps {
        Some(TunSwaps { readers, writers }) => (Some(readers), Some(writers)),
        None => (None, None),
    };
    let (activity, first_packet) = match use_tracking {
        Some(UseTracking { activity, first }) => (Some(activity), first),
        None => (None, None),
    };

    // IP packets ride datagrams; the client writes only heartbeat `Ping`s on
    // the stream (heartbeat task below), and the control task hands it each
    // `Pong` the server echoes.
    let (pong_tx, pong_rx) = mpsc::channel::<u64>(4);

    // Create channel for inbound packets to decouple frame receipt from TUN
    // write syscalls. The TUN writer task owns the TunWriter.
    let (tun_write_tx, mut tun_write_rx) =
        mpsc::channel::<InboundTunWrite>(INBOUND_TUN_CHANNEL_SIZE);

    // Android split-DNS forwarder (see `dns_proxy`): the outbound task hands it
    // packets for the proxy address; it answers through the TUN writer channel.
    let (dns_intercept, dns_proxy_handle) = match dns_proxy {
        Some(cfg) => {
            let (intercept, rx) = dns_proxy::intercept_channel(&cfg);
            let handle = tokio::spawn(dns_proxy::run_dns_proxy(cfg, rx, tun_write_tx.clone()));
            (Some(intercept), Some(handle))
        }
        None => (None, None),
    };

    // Spawn outbound task (TUN -> unreliable QUIC datagrams, see
    // `pump_tun_outbound`), moving to each replacement reader the caller
    // swaps in. Returns a disconnect reason on a fatal TUN error (connection
    // loss is caught by the liveness task).
    let conn_out = connection.clone();
    let local_iroh_udp_ports_out = local_iroh_udp_ports.clone();
    let activity_out = activity.clone();
    let mut outbound_handle: tokio::task::JoinHandle<Option<String>> = tokio::spawn(async move {
        if let Some(packet) = first_packet
            && let Err(e) = conn_out.send_datagram_wait(packet).await
        {
            // Dropped like any other packet that cannot be sent.
            log::debug!("Could not send the packet that resumed the session: {e}");
        }
        let mut tun_reader = tun_reader;
        let mut swaps = reader_swaps;
        loop {
            let pump = pump_tun_outbound(
                &mut tun_reader,
                &conn_out,
                &local_iroh_udp_ports_out,
                dns_intercept.as_ref(),
                activity_out.as_deref(),
            );
            let Some(rx) = swaps.as_mut() else {
                return pump.await;
            };
            // `biased`: a waiting replacement is taken before the old reader
            // is polled again, and the newest of several wins.
            let next = tokio::select! {
                biased;
                next = rx.recv() => next,
                reason = pump => return reason,
            };
            match next {
                Some(reader) => {
                    log::info!("TUN reader replaced");
                    tun_reader = reader;
                }
                None => swaps = None,
            }
        }
    });

    // Spawn dedicated TUN writer task (see `pump_tun_writes`), moving to each
    // replacement writer the caller swaps in; the channel stays.
    let mut tun_writer_handle: tokio::task::JoinHandle<Option<String>> = tokio::spawn(async move {
        let mut tun_writer = tun_writer;
        let mut swaps = writer_swaps;
        loop {
            let pump = pump_tun_writes(&mut tun_writer, &mut tun_write_rx);
            let Some(rx) = swaps.as_mut() else {
                return pump.await;
            };
            let next = tokio::select! {
                biased;
                next = rx.recv() => next,
                reason = pump => return reason,
            };
            match next {
                Some(writer) => {
                    log::info!("TUN writer replaced");
                    tun_writer = writer;
                }
                None => swaps = None,
            }
        }
    });

    // Spawn data-inbound task (unreliable datagrams -> TUN writer channel).
    // Each datagram body is a raw IP packet (no offload metadata); they are
    // drained in batches, one connection lock per burst. Returns a disconnect
    // reason when the connection ends.
    let conn_in = connection.clone();
    let mut inbound_handle: tokio::task::JoinHandle<Option<String>> = tokio::spawn(async move {
        let mut datagrams = vec![Bytes::new(); DATAGRAM_READ_BATCH];
        loop {
            match conn_in.read_many_datagrams(&mut datagrams).await {
                Ok(count) => {
                    if let Some(activity) = &activity {
                        activity.touch();
                    }
                    for packet in datagrams[..count].iter_mut().map(std::mem::take) {
                        let req = InboundTunWrite {
                            packet,
                            offload: None,
                        };
                        if !enqueue_inbound_tun_write(&tun_write_tx, req).await {
                            log::trace!("TUN writer channel closed");
                            return None;
                        }
                    }
                }
                Err(e) => {
                    log::debug!("Datagram read ended: {}", e);
                    return Some(format!("datagram read ended: {}", e));
                }
            }
        }
    });

    // Spawn control task (reliable stream -> bypass-route manager). The stream
    // carries the server's periodic candidate-address publications, handed to
    // the bypass-route manager (add-only, filtered to VPN-covered IPs there),
    // and heartbeat `Pong`s, handed to the heartbeat. Returns a disconnect
    // reason when the stream ends.
    let mut data_recv = data_recv;
    let mut control_handle: tokio::task::JoinHandle<Option<String>> = tokio::spawn(async move {
        // Sink for server-published candidate addresses; `None` when no bypass
        // manager is running (the VPN installs no capturing routes).
        let server_addr_tx = server_addr_tx;
        // Frame receive buffer, sized once for the largest legal frame body.
        let mut frame_buf = vec![0u8; MAX_FRAME_BODY];
        loop {
            let body_len = match read_frame(&mut data_recv, &mut frame_buf).await {
                Ok(Some(len)) => len,
                Ok(None) => {
                    log::debug!("Control stream finished by peer");
                    return Some("control stream closed by peer".to_string());
                }
                Err(e) => {
                    log::debug!("Control stream read ended: {}", e);
                    return Some(e.to_string());
                }
            };

            match classify(&frame_buf[..body_len]) {
                Ok(Frame::Pong(seq)) => {
                    // A full channel means pongs are already pending, which
                    // proves liveness just as well.
                    let _ = pong_tx.try_send(seq);
                }
                Ok(Frame::Ping(_)) => log::trace!("Ignoring unexpected Ping from server"),
                Ok(Frame::ServerAddrs(body)) => {
                    // `try_send` so the loop never blocks — a dropped update is
                    // recovered by the next periodic publish.
                    if let Some(ref tx) = server_addr_tx {
                        match ServerAddrsMsg::decode(body) {
                            Ok(msg) => {
                                let ips: HashSet<IpAddr> = msg.addrs.into_iter().collect();
                                if let Err(e) = tx.try_send(ips) {
                                    log::trace!("Dropping server addrs update: {}", e);
                                }
                            }
                            Err(e) => log::warn!("Invalid server addrs frame: {}", e),
                        }
                    }
                }
                Err(e) => {
                    // The length prefix already delimited the frame, so an
                    // unknown type is skippable without losing sync.
                    log::trace!("Ignoring undecodable control frame: {}", e);
                }
            }
        }
    });

    // Spawn liveness task: QUIC keep-alive + idle timeout drive
    // `Connection::closed()`, and the application heartbeat ends the session
    // when the server's session stops answering, whatever the transport does.
    let conn_close = connection.clone();
    let mut liveness_handle: tokio::task::JoinHandle<Option<String>> = tokio::spawn(async move {
        tokio::select! {
            reason = conn_close.closed() => {
                log::info!("QUIC connection closed: {}", reason);
                Some(format!("connection closed: {}", reason))
            }
            reason = run_heartbeat(data_send, pong_rx) => {
                log::warn!("{}", reason);
                Some(reason)
            }
        }
    });

    // Wait for any task to complete (or error), then clean up all tasks
    let (first_task, first_result, remaining) = tokio::select! {
        result = &mut outbound_handle => {
            ("outbound", result, vec![("inbound", inbound_handle), ("control", control_handle), ("liveness", liveness_handle), ("tun-writer", tun_writer_handle)])
        }
        result = &mut inbound_handle => {
            ("inbound", result, vec![("outbound", outbound_handle), ("control", control_handle), ("liveness", liveness_handle), ("tun-writer", tun_writer_handle)])
        }
        result = &mut control_handle => {
            ("control", result, vec![("outbound", outbound_handle), ("inbound", inbound_handle), ("liveness", liveness_handle), ("tun-writer", tun_writer_handle)])
        }
        result = &mut liveness_handle => {
            ("liveness", result, vec![("outbound", outbound_handle), ("inbound", inbound_handle), ("control", control_handle), ("tun-writer", tun_writer_handle)])
        }
        result = &mut tun_writer_handle => {
            ("tun-writer", result, vec![("outbound", outbound_handle), ("inbound", inbound_handle), ("control", control_handle), ("liveness", liveness_handle)])
        }
    };

    // Abort remaining tasks to ensure they stop
    for (_, handle) in &remaining {
        handle.abort();
    }

    // Abort the bypass route monitoring task if it exists
    if let Some(ref task) = bypass_route_task {
        task.abort();
    }
    if let Some(task) = &dns_proxy_handle {
        task.abort();
    }

    // Await all remaining handles to ensure cleanup (aborted tasks return Cancelled)
    let mut all_results = vec![(first_task, first_result)];
    for (name, handle) in remaining {
        all_results.push((name, handle.await));
    }

    // Wait for bypass route task to clean up (guards will be dropped)
    if let Some(task) = bypass_route_task {
        let _ = task.await;
    }

    // Build comprehensive reason from all task results
    let mut reasons = Vec::new();
    for (name, result) in &all_results {
        match result {
            Ok(Some(error_reason)) => {
                // Task exited with an error reason
                reasons.push(error_reason.clone());
            }
            Ok(None) => {
                // Task completed normally (channel closed, etc.)
                reasons.push(format!("{} task ended", name));
            }
            Err(e) if e.is_cancelled() => {
                // Expected for aborted tasks, don't include in reason
            }
            Err(e) if e.is_panic() => {
                reasons.push(format!("{} task panicked: {}", name, e));
            }
            Err(e) => {
                reasons.push(format!("{} task failed: {}", name, e));
            }
        }
    }

    let reason = if reasons.is_empty() {
        "all tasks cancelled".to_string()
    } else {
        reasons.join("; ")
    };
    log::debug!("VPN loop ended: {}", reason);

    // Any task ending means connection is lost
    Err(VpnError::ConnectionLost(reason))
}
/// The outbound half of [`run_tunnel`] (TUN -> unreliable QUIC datagrams)
/// over one TUN reader, until a fatal TUN error, whose disconnect reason it
/// returns. Each TUN packet maps to one datagram; an offload super-frame is
/// software-segmented into per-MSS packets, each its own datagram. Dropping
/// it mid-batch (a TUN swap) loses at most the batch being built.
async fn pump_tun_outbound(
    tun_reader: &mut TunReader,
    conn: &Connection,
    local_iroh_udp_ports: &HashSet<u16>,
    dns_intercept: Option<&dns_proxy::DnsIntercept>,
    activity: Option<&Activity>,
) -> Option<String> {
    let mut read_storage = uninitialized_vec(tun_reader.buffer_size());
    // Arena that per-datagram `Bytes` are split off, amortizing allocations
    // across packets; scratch for software-segmenting offload super-frames.
    let mut arena = BytesMut::with_capacity(FRAME_ARENA_CHUNK);
    let mut seg_scratch: Vec<u8> = Vec::new();
    let mut pending: Vec<Bytes> = Vec::new();
    let mut dropped_too_large: u64 = 0;
    let mut warned_too_large = false;
    // Persistent ReadBuf: tracks the initialized region across iterations so
    // the TUN reader only zeroes the buffer once instead of on every read.
    let mut packet_buf = ReadBuf::uninit(&mut read_storage);
    // Byte-rate gate for polling between batches (see TUN_DRAIN_SPIN).
    let mut window_start = std::time::Instant::now();
    let mut window_bytes: u64 = 0;
    let mut spin = Duration::ZERO;
    loop {
        // Block for one packet, then drain what the TUN already has queued
        // (up to DATAGRAM_SEND_BATCH datagrams) and send it all as one
        // batch. See DATAGRAM_SEND_BATCH for why one lock per batch matters.
        packet_buf.clear();
        if let Err(e) = tun_reader.read_buf(&mut packet_buf).await {
            return Some(tun_read_failed(&e, dropped_too_large));
        }
        if packet_buf.filled().is_empty() {
            continue;
        }
        // Takes the connection lock: once per batch, not per packet.
        let max_size = conn.max_datagram_size();
        let mut outcome = DatagramSendOutcome::default();
        // Polling between packets is what keeps the reader awake, but a
        // trickle arriving just inside each budget must not hold the batch
        // open for 64 budgets: TUN_DRAIN_BATCH_MAX caps the batch's age.
        let batch_start = std::time::Instant::now();
        let mut reads = 0usize;
        // Whether this batch still has to show that the tunnel is in use.
        let mut unused = activity;
        loop {
            reads += 1;
            window_bytes += packet_buf.filled().len() as u64;
            match tun_reader.split_frame(packet_buf.filled()) {
                Ok((offload, packet)) => {
                    if packet_has_local_iroh_udp_port(packet, local_iroh_udp_ports) {
                        log::debug!(
                            "Dropped self-encapsulated iroh UDP packet from TUN ({} bytes)",
                            packet_buf.filled().len()
                        );
                    } else if let Some(intercept) = dns_intercept
                        && intercept.wants(packet)
                    {
                        intercept.capture(packet);
                    } else {
                        if let Some(activity) = unused
                            && !is_background_noise(packet)
                        {
                            activity.touch();
                            unused = None;
                        }
                        prepare_ip_datagrams(
                            max_size,
                            &mut arena,
                            &mut seg_scratch,
                            &mut pending,
                            offload.as_ref(),
                            packet,
                            &mut outcome,
                        );
                    }
                }
                Err(e) => log::warn!("Failed to parse TUN frame: {}", e),
            }
            // Bound on reads, not on `pending`: filtered, intercepted,
            // malformed and oversized packets add nothing to it, and a
            // TUN that stays readable must not keep this task from
            // yielding.
            if reads >= DATAGRAM_SEND_BATCH {
                break;
            }
            packet_buf.clear();
            let budget = spin.min(TUN_DRAIN_BATCH_MAX.saturating_sub(batch_start.elapsed()));
            match tun_reader.try_read_buf_within(&mut packet_buf, budget) {
                // The TUN is drained: send what we have.
                None => break,
                Some(Ok(())) if packet_buf.filled().is_empty() => break,
                Some(Ok(())) => {}
                Some(Err(e)) => return Some(tun_read_failed(&e, dropped_too_large)),
            }
        }
        if !pending.is_empty() {
            // A terminal error is already counted in `outcome`; the
            // connection's liveness is watched elsewhere.
            let _ = send_datagram_batch(conn, &pending, &mut outcome).await;
            pending.clear();
        }
        let elapsed = window_start.elapsed();
        if elapsed >= TUN_SPIN_RATE_WINDOW {
            let rate = window_bytes * 1000 / (elapsed.as_millis() as u64).max(1);
            spin = if rate >= TUN_SPIN_MIN_RATE {
                TUN_DRAIN_SPIN
            } else {
                Duration::ZERO
            };
            window_start = std::time::Instant::now();
            window_bytes = 0;
        }
        if outcome.dropped_too_large > 0 {
            dropped_too_large += outcome.dropped_too_large;
            if !warned_too_large {
                warned_too_large = true;
                log::warn!(
                    "Dropping packet(s) exceeding the current QUIC datagram size \
                     (the discovered path MTU is too small); the inner flow \
                     adapts. Further such drops are counted silently."
                );
            }
        }
    }
}

/// The TUN writer half of [`run_tunnel`] over one TUN writer: drains `rx`
/// until it closes, or returns the disconnect reason once too many
/// consecutive writes have failed. Batched channel receives reduce task
/// wakeups; `write_batch` coalesces consecutive same-flow TCP segments into
/// GSO super-frames on Linux, and otherwise issues one TUN write per packet
/// (utun/wintun have no batching API). `recv_many` is cancel-safe, so a TUN
/// swap that drops this mid-receive loses nothing still queued.
async fn pump_tun_writes(
    tun_writer: &mut TunWriter,
    rx: &mut mpsc::Receiver<InboundTunWrite>,
) -> Option<String> {
    const MAX_TUN_WRITE_FAILURES: u32 = 10;
    let mut consecutive_tun_failures = 0u32;
    // Track a write result; returns the disconnect reason once too
    // many consecutive writes have failed.
    let mut note_write_result = |result: VpnResult<()>| -> Option<String> {
        match result {
            Ok(()) => {
                consecutive_tun_failures = 0;
                None
            }
            Err(e) => {
                consecutive_tun_failures += 1;
                if consecutive_tun_failures >= MAX_TUN_WRITE_FAILURES {
                    log::error!(
                        "Too many consecutive TUN write failures ({}), disconnecting: {}",
                        consecutive_tun_failures,
                        e
                    );
                    return Some(format!("TUN write failures exceeded: {}", e));
                }
                log::warn!(
                    "Failed to write to TUN ({}/{}): {}",
                    consecutive_tun_failures,
                    MAX_TUN_WRITE_FAILURES,
                    e
                );
                None
            }
        }
    };
    let mut batch: Vec<InboundTunWrite> = Vec::with_capacity(WRITE_BATCH_SIZE);
    // Run buffer of consecutive metadata-less packets, flushed
    // through write_batch so same-flow TCP segments coalesce into
    // GSO super-frames on Linux (one TUN write instead of N).
    let mut plain_run: Vec<Bytes> = Vec::with_capacity(WRITE_BATCH_SIZE);
    loop {
        let count = rx.recv_many(&mut batch, WRITE_BATCH_SIZE).await;
        if count == 0 {
            log::trace!("TUN writer task exiting");
            return None;
        }
        for req in batch.drain(..) {
            let Some(meta) = req.offload else {
                plain_run.push(req.packet);
                continue;
            };
            if !plain_run.is_empty() {
                let result = tun_writer.write_batch(&plain_run).await;
                plain_run.clear();
                if let Some(reason) = note_write_result(result) {
                    return Some(reason);
                }
            }
            let result = tun_writer.write_packet(Some(&meta), &req.packet).await;
            if let Some(reason) = note_write_result(result) {
                return Some(reason);
            }
        }
        if !plain_run.is_empty() {
            let result = tun_writer.write_batch(&plain_run).await;
            plain_run.clear();
            if let Some(reason) = note_write_result(result) {
                return Some(reason);
            }
        }
    }
}

/// Send a `Ping` every [`HEARTBEAT_INTERVAL`] and return the disconnect reason
/// once no `Pong` has arrived for [`HEARTBEAT_TIMEOUT`] (or the stream fails).
/// Any `Pong` counts: the stream is reliable and ordered, so a late reply still
/// proves the server's session is alive.
async fn run_heartbeat(mut send: SendStream, mut pong_rx: mpsc::Receiver<u64>) -> String {
    let mut ticker = tokio::time::interval(HEARTBEAT_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let deadline = tokio::time::sleep(HEARTBEAT_TIMEOUT);
    tokio::pin!(deadline);
    let mut seq: u64 = 0;
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                seq += 1;
                let mut frame = vec![encode_heartbeat_frame(DataMessageType::Ping, seq)];
                if let Err(e) = write_frames(&mut send, &mut frame).await {
                    return format!("heartbeat send failed: {e}");
                }
            }
            // A closed channel disables this arm: the control task ended, which
            // ends the tunnel anyway.
            Some(pong_seq) = pong_rx.recv() => {
                log::trace!("Heartbeat pong {pong_seq}");
                deadline.as_mut().reset(tokio::time::Instant::now() + HEARTBEAT_TIMEOUT);
            }
            _ = &mut deadline => {
                return format!(
                    "heartbeat timed out: no reply from the server in {}s",
                    HEARTBEAT_TIMEOUT.as_secs()
                );
            }
        }
    }
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
impl VpnClient {
    /// Connect to the VPN server and keep it connected: retry every
    /// recoverable failure with exponential backoff.
    ///
    /// Wraps [`Self::connect`] in a reconnect loop. Every recoverable failure
    /// (see [`VpnError::is_recoverable`]) — a connection attempt that fails,
    /// the **first one included**, or an established tunnel that drops — is
    /// retried after a backoff that starts at 1s and doubles to
    /// [`BACKOFF_MAX_MS`] (60s). A server that is down, or not up yet, is the
    /// ordinary case (boot order, maintenance), not a reason to exit: the
    /// client waits it out and connects when the server appears. A long outage
    /// is cheap to sit through — one bounded connect
    /// ([`crate::transport::endpoint::CONNECT_TIMEOUT`]) a minute once the
    /// backoff has reached its cap — while still noticing the server's return
    /// within a minute.
    ///
    /// The loop publishes its progress through the status handle
    /// ([`ClientStatusHandle::set_reconnecting`]: failed attempts, last error,
    /// next attempt due), so `ezvpn client status` shows a backoff step as
    /// waiting, not stuck.
    ///
    /// # Arguments
    /// * `endpoint` - The iroh endpoint to use for connections
    /// * `relay_config` - Selects the relay map and whether internet discovery
    ///   is used; custom relays are attached as dial hints (see [`Self::connect`]).
    /// * `max_attempts` - Cap on consecutive retries — attempts after a
    ///   failure, before the next success — after which the loop gives up with
    ///   [`VpnError::MaxReconnectAttemptsExceeded`] (`None` = unlimited). A
    ///   successful connection resets the count, so the cap is per outage:
    ///   - `Some(1)` = one retry per outage, then give up
    ///   - `Some(3)` = up to three retries per outage
    ///
    /// # Error Handling
    /// Only recoverable errors trigger retries:
    /// - `ConnectionLost`, `Network`, `Signaling` → retry with backoff
    /// - `AuthenticationFailed`, `Config`, `TunDevice`, `ServerConfigChanged`,
    ///   etc. → exit immediately: the same credential and config would fail
    ///   the same way every time.
    pub async fn run_with_reconnect(
        &self,
        endpoint: &Endpoint,
        relay_config: &RelayConfig,
        max_attempts: Option<NonZeroU32>,
    ) -> VpnResult<()> {
        // Consecutive failed attempts in the current outage; 0 until the first
        // failure, and reset by a tunnel that came up (see below).
        let mut failures = 0u32;

        loop {
            if failures == 0 {
                log::info!("Connecting to VPN server...");
            } else {
                log::info!("VPN reconnection attempt #{}", failures + 1);
            }

            match self.connect(endpoint, relay_config).await {
                Ok(()) => {
                    // Graceful exit (shouldn't normally happen)
                    log::info!("VPN connection ended gracefully");
                    return Ok(());
                }
                Err(e) if e.is_recoverable() => {
                    // `ConnectionLost` is only ever produced by a tunnel that
                    // was fully up (`run_vpn_loop`): the outage before it, if
                    // any, ended with that connection, and this drop opens a
                    // new one with the drop as its first failure.
                    if matches!(e, VpnError::ConnectionLost(_)) {
                        failures = 0;
                    }
                    failures = failures.saturating_add(1);

                    // The cap counts retries, not failures: `max` retries are
                    // granted, the failure after them ends the session.
                    if let Some(max) = max_attempts
                        && failures > max.get()
                    {
                        self.status.set_final_failure(failures, e.to_string());
                        let err = VpnError::MaxReconnectAttemptsExceeded {
                            attempts: max,
                            last_error: e.to_string(),
                        };
                        log::error!("{err}");
                        return Err(err);
                    }

                    let delay = calculate_backoff(failures);
                    log::warn!(
                        "{e}; reconnecting in {:.1}s (attempt {failures}{})",
                        delay.as_secs_f64(),
                        if let Some(max) = max_attempts {
                            format!("/{max}")
                        } else {
                            String::new()
                        }
                    );
                    self.status.set_reconnecting(
                        failures,
                        e.to_string(),
                        std::time::Instant::now() + delay,
                    );

                    tokio::time::sleep(delay).await;
                }
                Err(e) => {
                    // Fatal error - don't retry
                    log::error!("Fatal VPN error (not retrying): {}", e);
                    return Err(e);
                }
            }
        }
    }
}

// ============================================================================
// Bypass Route Management
// ============================================================================

/// Manages bypass routes dynamically based on connection path changes.
///
/// Tracks active bypass routes in a HashMap keyed by IP address (not socket address).
/// This is because bypass routes are per-IP, not per-port - multiple socket addresses
/// on the same IP should share a single bypass route.
struct BypassRouteManager {
    /// Currently active bypass route guards, keyed by IP address.
    /// Dropping a guard removes the corresponding route.
    active_routes: HashMap<IpAddr, BypassRouteGuard>,
    /// Name of the VPN TUN interface; bypass routes must never resolve through it.
    vpn_tun_name: String,
    /// IPv4 VPN route prefixes about to be (or already) installed. A bypass route
    /// is only needed for an iroh peer IP that falls within one of these prefixes;
    /// any other IP is already routed correctly by the OS.
    vpn_routes4: Vec<Ipv4Net>,
    /// IPv6 VPN route prefixes (same role as `vpn_routes4`).
    vpn_routes6: Vec<Ipv6Net>,
    /// IPv4 underlay default gateway, captured before VPN routes were installed.
    /// Used to bypass a peer IP whose route resolves through the tunnel because
    /// it was discovered only after the VPN routes went up. `None` if there are
    /// no IPv4 VPN routes or the capture failed.
    underlay_gw4: Option<UnderlayGateway>,
    /// IPv6 underlay default gateway (same role as `underlay_gw4`).
    underlay_gw6: Option<UnderlayGateway>,
    /// All VPN-covered addresses this manager has been asked to bypass this
    /// session (intended bypasses), shared with the status handle for debugging.
    /// Add-only and superset of the applied `active_routes`: an entry here may
    /// have failed to install as an OS route, so it is *collected*, not *applied*.
    collected: Arc<Mutex<BTreeSet<IpAddr>>>,
}

impl BypassRouteManager {
    fn new(
        vpn_tun_name: String,
        active_routes: HashMap<IpAddr, BypassRouteGuard>,
        vpn_routes4: Vec<Ipv4Net>,
        vpn_routes6: Vec<Ipv6Net>,
        underlay_gw4: Option<UnderlayGateway>,
        underlay_gw6: Option<UnderlayGateway>,
        collected: Arc<Mutex<BTreeSet<IpAddr>>>,
    ) -> Self {
        Self {
            active_routes,
            vpn_tun_name,
            vpn_routes4,
            vpn_routes6,
            underlay_gw4,
            underlay_gw6,
            collected,
        }
    }

    /// Update bypass routes based on a new set of required IP addresses.
    ///
    /// Add-only: a bypass route, once installed, is kept until the manager is
    /// dropped on connection close (each guard's `Drop` removes its route). iroh
    /// flaps an underlay peer in and out of successive path snapshots, so
    /// removing a route the instant a peer drops from one snapshot caused
    /// add/remove churn — between cycles the peer was self-captured into the VPN
    /// tunnel (its address falls within a VPN route prefix), which broke the very
    /// direct path the bypass exists to protect. A bypass route only pins one
    /// iroh peer's underlay address (the server's transport address) off the
    /// tunnel, so keeping a no-longer-listed one for the rest of the session is
    /// harmless; never tearing it down mid-session is what keeps the path stable.
    ///
    /// Scope: `required_ips` only ever contains the addresses iroh uses for
    /// transport (the relays resolved at startup, plus the server's candidate
    /// underlay addresses it publishes over the data path), filtered to those
    /// covered by a VPN route. So a bypass pins *only that one transport
    /// endpoint*, never other hosts in the routed prefix; the rest still tunnels.
    ///
    /// Private-scope addresses (RFC1918/ULA/link-local — the server's LAN
    /// addresses) are never bypassed, even when a routed prefix covers them
    /// (same filter as the iOS `overlapping_underlay_excludes`). The
    /// connect-time overlap refusal guarantees a session only starts when no
    /// specific routed prefix overlaps the local network, so such an address
    /// is unreachable off-tunnel anyway — and in full tunnel the connected
    /// LAN route is more specific than the installed `/1` halves, so the
    /// local network needs no pinned route either. Bypassing one would only
    /// blackhole a real tunnel destination that shares the server's LAN
    /// address (e.g. a DNS server on the VPN host). Residual self-capture
    /// (iroh probing such an address into the tunnel) dies in the data path:
    /// `run_tunnel` drops TUN packets carrying a local iroh UDP port.
    ///
    /// User-visible caveat: the pinned address is reachable only over the
    /// underlay, not through the VPN, so a resource on that same host must be
    /// addressed by its VPN-internal IP. Documented in `docs/Architecture.md`
    /// ("Underlay Bypass Routes") and the user guide,
    /// https://flexaccess.dev/ezvpn/cli#bypass-routes.
    async fn update(&mut self, required_ips: HashSet<IpAddr>) {
        // Only bypass iroh peer IPs that a VPN route would otherwise capture.
        // An IP outside every VPN route prefix is already routed correctly by
        // the OS, so a bypass route is unnecessary; on some platforms (e.g. a
        // macOS `route get` with no usable gateway) it would even install a
        // link-scope host route that black-holes the IP for all future runs.
        let required_ips: HashSet<IpAddr> = required_ips
            .into_iter()
            .filter(|ip| {
                if private_scope(ip) {
                    log::debug!(
                        "Skipping bypass route for {} (private scope; kept in tunnel)",
                        ip
                    );
                    return false;
                }
                let needed = self.ip_covered_by_vpn_routes(*ip);
                if !needed {
                    log::debug!(
                        "Skipping bypass route for {} (not covered by any VPN route)",
                        ip
                    );
                }
                needed
            })
            .collect();

        // Record the intended (VPN-covered) bypasses for status/debugging, before
        // attempting to install them — so an address that fails to apply still
        // shows up as collected. Add-only, mirroring `active_routes`.
        if !required_ips.is_empty() {
            let mut collected = self.collected.lock().expect("collected lock poisoned");
            collected.extend(required_ips.iter().copied());
        }

        let to_add: Vec<IpAddr> = required_ips
            .iter()
            .filter(|ip| !self.active_routes.contains_key(ip))
            .copied()
            .collect();

        // Best-effort, per-IP: commit each success and log-and-skip each failure.
        // A single failure must NOT abort the rest — the eager set is the whole
        // resolved relay map (both families), so one relay whose route is briefly
        // a gateway-less cloned entry during startup churn would otherwise block
        // bypassing the relay iroh actually selected (and, in a full tunnel, let
        // that live relay be captured into the tunnel, killing connectivity).
        // Add-only: a committed route is kept until the manager drops (each
        // guard's `Drop` removes it), so skipping a failure never disturbs an
        // already-working route.
        for ip in to_add {
            let socket_addr = SocketAddr::new(ip, 443); // bypass routes are per-IP
            let underlay_fallback = match ip {
                IpAddr::V4(_) => self.underlay_gw4.as_ref(),
                IpAddr::V6(_) => self.underlay_gw6.as_ref(),
            };
            match add_bypass_route(socket_addr, Some(&self.vpn_tun_name), underlay_fallback).await {
                Ok(guard) => {
                    log::info!("Added bypass route for iroh address {}", ip);
                    self.active_routes.insert(ip, guard);
                }
                Err(err) => {
                    log::warn!(
                        "Failed to add bypass route for {} (skipping; other routes unaffected): {}",
                        ip,
                        err
                    );
                }
            }
        }
    }

    /// Whether `ip` falls within any VPN route prefix and therefore needs a
    /// bypass route to keep its underlay traffic off the VPN tunnel.
    fn ip_covered_by_vpn_routes(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.vpn_routes4.iter().any(|net| net.contains(&v4)),
            IpAddr::V6(v6) => self.vpn_routes6.iter().any(|net| net.contains(&v6)),
        }
    }
}

/// Query the underlay default gateway for one address family, logging the
/// outcome. Returns `None` if there is no default route or the platform is
/// unsupported, in which case a later in-tunnel bypass simply falls back to the
/// existing refuse behavior.
async fn capture_underlay_gateway(is_ipv6: bool) -> Option<UnderlayGateway> {
    let family = if is_ipv6 { "IPv6" } else { "IPv4" };
    match query_default_gateway(is_ipv6).await {
        Ok(gw) => {
            log::debug!(
                "Captured {} underlay default gateway for bypass fallback",
                family
            );
            Some(gw)
        }
        Err(e) => {
            log::debug!(
                "No {} underlay default gateway captured ({}); in-tunnel bypasses will be refused",
                family,
                e
            );
            None
        }
    }
}

/// Handles produced by [`VpnClient::add_iroh_bypass_routes`]: the manager task
/// (aborted on shutdown; it owns all route guards and drops them when the data
/// path ends) and the sender the data path uses to feed the server's
/// periodically published candidate addresses into the manager.
struct BypassRouteHandles {
    task: JoinHandle<()>,
    server_addr_tx: mpsc::Sender<HashSet<IpAddr>>,
    /// Shared set of VPN-covered addresses the manager has collected (intended
    /// bypasses), surfaced in client status. See `BypassRouteManager::collected`.
    collected: Arc<Mutex<BTreeSet<IpAddr>>>,
}

/// Aborts the wrapped task on drop unless it is disarmed first.
///
/// The bypass-manager task is spawned during connection setup, but its lifetime
/// is owned by `run_tunnel` (which aborts and awaits it on exit). Between the
/// spawn and that hand-off, route installation can fail and early-return;
/// dropping a bare `JoinHandle` only *detaches* the task, leaking it — along with
/// its route guards — until the data path eventually ends. This guard aborts on
/// drop so a setup error tears the task down.
pub(crate) struct AbortOnDropTask(Option<JoinHandle<()>>);

impl AbortOnDropTask {
    fn new(handle: JoinHandle<()>) -> Self {
        Self(Some(handle))
    }

    /// Take the handle, disarming the guard, to hand ownership to `run_tunnel`.
    fn disarm(mut self) -> JoinHandle<()> {
        self.0.take().expect("handle taken exactly once")
    }
}

impl Drop for AbortOnDropTask {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

/// Poll interval for the mid-session on-link network watch. One `getifaddrs`
/// sweep per poll — cheap at this cadence — and it bounds how long a newly
/// conflicting subnet (arriving home with the VPN still up) goes unnoticed.
/// Polling is deliberate: the event-driven watcher crates are event-driven
/// only on the deprioritized platforms and would poll on macOS anyway (see
/// "Why the watcher polls" in docs/Desktop-Overlap-and-Network-Change.md).
#[cfg(not(any(target_os = "ios", target_os = "android")))]
const LOCAL_NETWORK_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// The configured split-tunnel routes of one session, installed while the
/// tunnel routes and withdrawn while it stands by. Their guards remove what
/// is installed on drop.
#[cfg(not(any(target_os = "ios", target_os = "android")))]
struct SplitRoutes<'a> {
    tun_name: String,
    /// The IPv4 routes, empty when the server assigned no IPv4 address.
    routes4: &'a [Ipv4Net],
    /// The IPv6 routes, empty when the server assigned no IPv6 address.
    routes6: &'a [Ipv6Net],
    /// The assigned IPv6 address, the IPv6 routes' source (it keeps source
    /// address selection right when the host has several IPv6 addresses).
    src6: Option<Ipv6Addr>,
    guard4: Option<RouteGuard>,
    guard6: Option<Route6Guard>,
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
impl SplitRoutes<'_> {
    /// Add the routes not installed yet. A family whose routes fail to add is
    /// rolled back by `add_routes*`; the other stays as it was.
    async fn install(&mut self) -> VpnResult<()> {
        if self.guard4.is_none() && !self.routes4.is_empty() {
            self.guard4 = Some(add_routes(&self.tun_name, self.routes4).await?);
        }
        if let Some(src6) = self.src6
            && self.guard6.is_none()
            && !self.routes6.is_empty()
        {
            self.guard6 = Some(add_routes6_with_src(&self.tun_name, self.routes6, src6).await?);
        }
        Ok(())
    }

    /// Remove the installed routes. The guards run the OS route commands as
    /// they drop, so they drop off the async runtime.
    async fn withdraw(&mut self) {
        let guards = (self.guard4.take(), self.guard6.take());
        if let Err(e) = tokio::task::spawn_blocking(move || drop(guards)).await {
            log::warn!("Withdrawing the split-tunnel routes failed: {e}");
        }
    }

    /// The configured routes now directed through the tunnel, for the status.
    fn applied(&self) -> (Vec<String>, Vec<String>) {
        let list =
            |installed: bool, routes: Vec<String>| if installed { routes } else { Vec::new() };
        (
            list(
                self.guard4.is_some(),
                self.routes4.iter().map(ToString::to_string).collect(),
            ),
            list(
                self.guard6.is_some(),
                self.routes6.iter().map(ToString::to_string).collect(),
            ),
        )
    }
}

/// Polls the on-link networks and reports them when they change. Polling is
/// deliberate (see [`LOCAL_NETWORK_POLL_INTERVAL`]).
#[cfg(not(any(target_os = "ios", target_os = "android")))]
struct LocalNetworkWatch {
    last: Vec<LocalNetwork>,
    tun_name: String,
}

#[cfg(not(any(target_os = "ios", target_os = "android")))]
impl LocalNetworkWatch {
    /// Start from `start`, the networks the session's standby decision saw.
    fn new(start: Vec<LocalNetwork>, tun_name: String) -> Self {
        Self {
            last: start,
            tun_name,
        }
    }

    /// Wait for the next poll at which the on-link networks differ from the
    /// last ones reported, and return them. Cancel-safe: dropping it between
    /// polls loses nothing.
    async fn changed(&mut self) -> Vec<LocalNetwork> {
        loop {
            tokio::time::sleep(LOCAL_NETWORK_POLL_INTERVAL).await;
            // A failed enumeration keeps the last networks, and with them
            // the standby decision, until a later poll succeeds.
            let Some(mut locals) = local_networks() else {
                continue;
            };
            // The enumerator already excludes the client's own tun by the
            // point-to-point flag (macOS/Linux); filtering by device name as
            // well covers platforms where the flag mapping is less certain
            // (wintun).
            locals.retain(|l| l.interface != self.tun_name);
            if locals != self.last {
                log::debug!("On-link networks changed: {:?}", locals);
                self.last = locals.clone();
                return locals;
            }
        }
    }
}

/// Run the bypass route manager task.
///
/// The caller (`add_iroh_bypass_routes`) has already captured the underlay
/// gateway and bootstrapped the relay bypasses into `manager`. From there the
/// only source of new bypass routes is the candidate-address set the server
/// publishes over the data path: those addresses are authoritative (no DNS, no
/// path-selection race), so the client no longer watches iroh path snapshots.
///
/// Add-only: routes are kept until this task ends. It runs until the sender is
/// dropped — i.e. the data path's inbound loop exits on connection close —
/// after which `manager` is dropped and all guards (routes) are removed.
async fn run_bypass_route_manager(
    mut manager: BypassRouteManager,
    mut server_addr_rx: mpsc::Receiver<HashSet<IpAddr>>,
) {
    // Server-published candidates are authoritative, so apply each set directly;
    // `update` filters to VPN-covered IPs and only ever adds.
    while let Some(ips) = server_addr_rx.recv().await {
        manager.update(ips).await;
    }

    log::debug!("Bypass route manager task ending (data path closed)");
    // When this function returns, manager is dropped, which drops all guards
    // and removes all bypass routes.
}

/// Resolve every relay the endpoint may use to its IP addresses, for the eager
/// startup bypass. The relay set is the configured relay URLs, or — when none
/// are configured — the default relay map, so the client can bootstrap its own
/// relay bypasses without waiting on path discovery. Both IPv4 and IPv6
/// addresses are returned; the caller's `update` keeps only those a VPN route
/// would capture. Unresolvable relays are skipped; the connection still rides
/// whichever relay it selects (its IP is covered when resolvable here, and the
/// server's published address set covers the direct underlay path).
pub(crate) async fn collect_relay_ips(
    endpoint: &Endpoint,
    relay_config: &RelayConfig,
) -> HashSet<IpAddr> {
    let mut ips = HashSet::new();
    let relay_map = relay_config.relay_mode().relay_map();
    // Resolve relays concurrently so startup isn't serialized across the whole
    // (default) relay map.
    let resolved = futures::future::join_all(relay_map.urls::<Vec<_>>().into_iter().map(
        |url| async move {
            let result = resolve_relay_url(endpoint, &url).await;
            (url, result)
        },
    ))
    .await;
    for (url, result) in resolved {
        match result {
            Ok(addrs) => ips.extend(addrs.into_iter().map(|addr| addr.ip())),
            Err(()) => log::debug!("Eager relay bypass: could not resolve relay {}", url),
        }
    }
    ips
}

/// Resolve a relay URL to socket addresses using the endpoint's DNS resolver.
///
/// Handles both IP-literal URLs (e.g., `https://192.168.1.1:443`) and hostname URLs.
/// IP-literals are returned directly without DNS lookup.
///
/// Returns:
/// - `Ok(addresses)` on successful resolution (may be empty if host has no addresses)
/// - `Err(())` if DNS resolution failed; the caller simply skips this relay (the
///   other relays it resolves are unaffected). There is no retry — the connection
///   still rides whichever relay it selects, and the server's published address
///   set covers the direct underlay path.
async fn resolve_relay_url(
    endpoint: &Endpoint,
    relay_url: &RelayUrl,
) -> Result<Vec<SocketAddr>, ()> {
    // Extract host from relay URL
    let Some(host) = relay_url.host_str() else {
        log::warn!("Relay URL {} has no host", relay_url);
        return Ok(Vec::new()); // Not a DNS failure, just no host
    };
    let port = relay_url.port().unwrap_or(443);

    // Handle IP-literal URLs without DNS lookup
    if let Ok(ip) = host.parse::<IpAddr>() {
        let socket_addr = SocketAddr::new(ip, port);
        log::debug!("Relay URL {} is IP-literal: {}", relay_url, socket_addr);
        return Ok(vec![socket_addr]);
    }

    // Try to resolve the hostname with a reasonable timeout
    let resolver = match endpoint.dns_resolver() {
        Ok(resolver) => resolver,
        Err(e) => {
            log::warn!(
                "DNS resolver unavailable for relay URL {}: {}",
                relay_url,
                e
            );
            return Err(()); // Signal DNS failure
        }
    };
    match resolver.lookup_ipv4_ipv6(host, RESOLVE_RELAY_TIMEOUT).await {
        Ok(addrs) => {
            let socket_addrs: Vec<SocketAddr> = addrs.map(|ip| SocketAddr::new(ip, port)).collect();
            log::debug!(
                "Resolved relay {} to {} address(es)",
                relay_url,
                socket_addrs.len()
            );
            Ok(socket_addrs)
        }
        Err(e) => {
            log::warn!("Failed to resolve relay URL {}: {}", relay_url, e);
            Err(()) // Signal DNS failure
        }
    }
}

/// Backoff constants for reconnection delay calculation.
///
/// Base 1s, doubling per consecutive failed attempt, capped at
/// [`BACKOFF_MAX_MS`] (60s). The early steps (1s, 2s, 4s, …) catch a server
/// restart within a minute or two; past them the doubling settles at the cap,
/// so a server that stays down for hours or days is probed once a minute for
/// as long as it takes. Each probe is one bounded connect on the endpoint the
/// client already holds, so an outage of any length is cheap to sit through
/// while still noticing the server's return within a minute — a wait of
/// several minutes saves little and reads as a hang to anyone watching. The
/// Apple fd-based session's in-place reconnect (`MobileSession::run`) uses the
/// same schedule. Jitter keeps the retry herd spread out.
const BACKOFF_BASE_MS: u64 = 1000; // 1 second
const BACKOFF_MAX_MS: u64 = 60_000; // 60 seconds
const BACKOFF_JITTER_MS: u64 = 500;

/// Calculate exponential backoff delay with jitter.
///
/// Uses exponential backoff: `base * 2^(attempt-1)`, capped at max.
/// Adds random jitter (0-500ms) to prevent thundering herd.
/// The cap is applied after adding jitter to ensure the total never exceeds MAX_MS.
pub(crate) fn calculate_backoff(attempt: u32) -> Duration {
    calculate_backoff_with_rng(attempt, &mut rand::rng())
}

/// Calculate exponential backoff delay with a custom RNG.
///
/// This is the testable version that accepts an RNG parameter.
/// Production code should use `calculate_backoff()` which uses `rand::rng()`.
///
/// # Arguments
/// * `attempt` - Current attempt number (1-based)
/// * `rng` - Random number generator for jitter
fn calculate_backoff_with_rng(attempt: u32, rng: &mut impl Rng) -> Duration {
    // Exponential backoff: 1s, 2s, 4s, ..., 32s, 60s, 60s, ...
    let multiplier = 2_u64.saturating_pow(attempt.saturating_sub(1));
    let base_delay_ms = BACKOFF_BASE_MS.saturating_mul(multiplier);

    // Add jitter to prevent thundering herd (unbiased via random_range)
    let jitter_ms = rng.random_range(0..BACKOFF_JITTER_MS);

    // Cap total delay (base + jitter) to MAX_MS
    let total_ms = base_delay_ms.saturating_add(jitter_ms).min(BACKOFF_MAX_MS);

    Duration::from_millis(total_ms)
}

/// Collect local UDP ports bound by the iroh endpoint.
pub(crate) fn collect_local_iroh_udp_ports(endpoint: &Endpoint) -> HashSet<u16> {
    endpoint.addr().ip_addrs().map(|addr| addr.port()).collect()
}

/// True for addresses that are only ever reachable on a directly attached
/// network: RFC1918 / link-local IPv4, ULA / link-local IPv6. Global (GUA /
/// public) addresses are NOT private scope — including e.g. an AWS egress-only
/// GUA IPv6, which the transport genuinely uses and must stay on the underlay.
fn private_scope(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_private() || a.is_link_local(),
        IpAddr::V6(a) => a.is_unique_local() || a.is_unicast_link_local(),
    }
}

/// The *global-scope* underlay addresses in `server_addrs` that fall within a
/// routed prefix, as host CIDRs. These would self-capture (the tunnel would
/// route iroh's own transport packets to the server back into itself); on iOS
/// they are applied as `excludedRoutes` so the OS keeps them on the underlay.
/// With broad/full-tunnel routes the relay IPs and the server's public
/// addresses (including an egress-only GUA IPv6) are the transport's own
/// destinations, so the carve-out is what keeps the session alive.
///
/// Private-scope addresses (RFC1918/ULA/link-local — the server's LAN
/// addresses) are deliberately NEVER excluded, even when a routed prefix covers
/// them: both clients refuse to start when a *specific* routed prefix overlaps
/// the local network, so such an address inside one is unreachable off-tunnel,
/// and under a full tunnel the on-link subnet stays off the tunnel, so an
/// address there needs no exclusion either. Excluding it would only blackhole
/// a real tunnel destination that shares the server's LAN address (e.g. a DNS
/// server on the VPN host).
/// The residual self-capture risk (iroh probing that address into the tunnel)
/// is handled in the data path: `run_tunnel` drops TUN packets carrying a local
/// iroh UDP port, so the probe dies before encapsulation and the path never
/// validates.
///
/// Returns `(IPv4 /32 strings, IPv6 /128 strings)`. Uses the same
/// `ipnet::contains` membership test as the desktop `BypassRouteManager`.
///
/// Only the iOS connect path consumes this (desktop applies the same
/// `private_scope` filter inside `BypassRouteManager::update`), so it is dead
/// code on non-iOS builds outside the unit tests.
#[cfg_attr(
    not(any(target_os = "ios", target_os = "android", test)),
    allow(dead_code)
)]
pub(crate) fn overlapping_underlay_excludes(
    server_addrs: &[IpAddr],
    routes4: &[Ipv4Net],
    routes6: &[Ipv6Net],
) -> (Vec<String>, Vec<String>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for ip in server_addrs {
        if private_scope(ip) {
            continue;
        }
        match ip {
            IpAddr::V4(a) if routes4.iter().any(|n| n.contains(a)) => v4.push(format!("{a}/32")),
            IpAddr::V6(a) if routes6.iter().any(|n| n.contains(a)) => v6.push(format!("{a}/128")),
            _ => {}
        }
    }
    (v4, v6)
}

/// How long the TUN reader keeps polling for the next packet before it parks
/// between batches, on platforms whose reader supports it (macOS utun), while
/// the TUN is delivering at least [`TUN_SPIN_MIN_RATE`].
///
/// Parking on the reactor and being woken per packet costs tens of
/// microseconds per packet, and the kernel's utun output path serializes
/// against the reader, so a reader that sleeps between packets caps an upload
/// at a fraction of what the utun can carry (measured: 230 Mbit/s parked,
/// 500 Mbit/s polling, on the same Mac). Polling occupies a worker thread,
/// though, so it is only worth it for a bulk flow; the byte-rate gate keeps
/// a download's ACK stream, which is many packets but few bytes, from
/// triggering it and taking CPU from the receive path.
const TUN_DRAIN_SPIN: Duration = Duration::from_micros(100);

/// Longest a batch stays open collecting packets before it is sent. Polling
/// is per packet gap (one shared budget per batch ends it after a few packets
/// of a dense flow and brings the park-and-wake back, measured 435 → 345
/// Mbit/s), so this caps the latency a trickle arriving just inside each
/// budget could otherwise add: 64 gaps of up to [`TUN_DRAIN_SPIN`].
const TUN_DRAIN_BATCH_MAX: Duration = Duration::from_millis(1);

/// Outbound TUN byte rate (bytes/s) above which the reader polls between
/// batches (see [`TUN_DRAIN_SPIN`]): 10 MB/s, about 80 Mbit/s. An ACK stream
/// for a 1 Gbit/s download is under 3 MB/s.
const TUN_SPIN_MIN_RATE: u64 = 10 * 1024 * 1024;

/// Window over which the outbound TUN byte rate is measured for the gate.
const TUN_SPIN_RATE_WINDOW: Duration = Duration::from_millis(20);

/// Log a fatal TUN read error and build the outbound task's disconnect reason.
fn tun_read_failed(e: &VpnError, dropped_too_large: u64) -> String {
    log::error!("TUN read error: {}", e);
    if dropped_too_large > 0 {
        log::debug!(
            "Outbound task dropped {} oversized packet(s) this session",
            dropped_too_large
        );
    }
    format!("TUN read error: {}", e)
}

/// Return true if packet is UDP and either source/destination port matches a blocked port.
#[inline]
fn packet_has_local_iroh_udp_port(packet: &[u8], blocked_ports: &HashSet<u16>) -> bool {
    if blocked_ports.is_empty() {
        return false;
    }
    let Some((src_port, dst_port)) = extract_udp_ports(packet) else {
        return false;
    };
    blocked_ports.contains(&src_port) || blocked_ports.contains(&dst_port)
}

/// Extract UDP source/destination ports from an IPv4/IPv6 packet.
///
/// For IPv6, only packets with UDP as the first next-header are parsed.
#[inline]
fn extract_udp_ports(packet: &[u8]) -> Option<(u16, u16)> {
    const IPV4_MIN_HEADER_BYTES: usize = 20;
    const IPV6_MIN_HEADER_BYTES: usize = 40;

    if packet.len() < IPV4_MIN_HEADER_BYTES {
        return None;
    }

    match packet[0] >> 4 {
        4 => {
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            if ihl < IPV4_MIN_HEADER_BYTES || packet.len() < ihl + 8 {
                return None;
            }
            if packet[9] != 17 {
                return None;
            }
            let src = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
            let dst = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
            Some((src, dst))
        }
        6 => {
            if packet.len() < IPV6_MIN_HEADER_BYTES + 8 {
                return None;
            }
            if packet[6] != 17 {
                return None;
            }
            let src = u16::from_be_bytes([packet[40], packet[41]]);
            let dst = u16::from_be_bytes([packet[42], packet[43]]);
            Some((src, dst))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha8Rng;

    #[test]
    fn overlapping_excludes_bypasses_public_but_never_private_underlay_addresses() {
        let server_addrs: Vec<IpAddr> = [
            "192.168.1.5",   // private v4, inside routed prefix -> kept in tunnel (DNS case)
            "44.230.20.120", // public v4, inside routed prefix  -> bypassed
            "8.8.8.8",       // public v4, outside routes        -> dropped
            "fd12::5",       // ULA v6, inside routed prefix     -> kept in tunnel
            "2606:4700::1",  // public (GUA) v6, inside routed prefix -> bypassed
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
        let routes4: Vec<Ipv4Net> = vec![
            "192.168.0.0/16".parse().unwrap(),
            "44.230.20.0/24".parse().unwrap(),
        ];
        let routes6: Vec<Ipv6Net> = vec![
            "fd12::/16".parse().unwrap(),
            "2606:4700::/32".parse().unwrap(),
        ];

        let (v4, v6) = overlapping_underlay_excludes(&server_addrs, &routes4, &routes6);
        assert_eq!(v4, vec!["44.230.20.120/32".to_string()]);
        assert_eq!(v6, vec!["2606:4700::1/128".to_string()]);
    }

    #[test]
    fn overlapping_excludes_full_tunnel_bypasses_only_global_addresses() {
        // Default routes cover everything. The public v4 and the egress-only
        // GUA v6 must be carved out (the transport uses them), but the server's
        // LAN address stays tunneled or it would blackhole LAN destinations
        // that share it (e.g. a DNS server on the VPN host).
        let server_addrs: Vec<IpAddr> = [
            "10.22.33.10",
            "44.230.20.120",
            "2600:1f14:abc::1",
            "fd12::5",
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
        let routes4: Vec<Ipv4Net> = vec!["0.0.0.0/0".parse().unwrap()];
        let routes6: Vec<Ipv6Net> = vec!["::/0".parse().unwrap()];

        let (v4, v6) = overlapping_underlay_excludes(&server_addrs, &routes4, &routes6);
        assert_eq!(v4, vec!["44.230.20.120/32".to_string()]);
        assert_eq!(v6, vec!["2600:1f14:abc::1/128".to_string()]);
    }

    #[test]
    fn overlapping_excludes_empty_when_no_routes_or_no_overlap() {
        let server_addrs: Vec<IpAddr> = ["192.168.1.5", "fd12::5"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();

        // No routes at all.
        assert_eq!(
            overlapping_underlay_excludes(&server_addrs, &[], &[]),
            (Vec::new(), Vec::new())
        );

        // Routes that don't contain the server addresses.
        let routes4: Vec<Ipv4Net> = vec!["10.0.0.0/8".parse().unwrap()];
        let routes6: Vec<Ipv6Net> = vec!["fd99::/16".parse().unwrap()];
        assert_eq!(
            overlapping_underlay_excludes(&server_addrs, &routes4, &routes6),
            (Vec::new(), Vec::new())
        );
    }

    fn bypass_manager(routes4: &[&str], routes6: &[&str]) -> BypassRouteManager {
        BypassRouteManager::new(
            "utun0".to_string(),
            HashMap::new(),
            routes4.iter().map(|s| s.parse().unwrap()).collect(),
            routes6.iter().map(|s| s.parse().unwrap()).collect(),
            None,
            None,
            Arc::new(Mutex::new(BTreeSet::new())),
        )
    }

    #[test]
    fn test_ip_covered_only_when_inside_vpn_route() {
        let mgr = bypass_manager(&["172.31.0.0/16"], &["2600:1f13:adc:a000::/56"]);

        // Inside a VPN route prefix -> needs a bypass.
        assert!(mgr.ip_covered_by_vpn_routes("172.31.5.6".parse().unwrap()));
        assert!(mgr.ip_covered_by_vpn_routes("2600:1f13:adc:a001::1".parse().unwrap()));

        // Public iroh underlay addresses outside every prefix -> no bypass
        // (these are the addresses that previously got a black-holing route).
        assert!(!mgr.ip_covered_by_vpn_routes("44.230.20.120".parse().unwrap()));
        assert!(!mgr.ip_covered_by_vpn_routes("2a01:4ff:1f0:e599::1".parse().unwrap()));
    }

    #[test]
    fn test_ip_never_covered_with_no_vpn_routes() {
        let mgr = bypass_manager(&[], &[]);
        assert!(!mgr.ip_covered_by_vpn_routes("172.31.5.6".parse().unwrap()));
        assert!(!mgr.ip_covered_by_vpn_routes("2600:1f13:adc:a001::1".parse().unwrap()));
    }

    /// Regression: `update` is add-only. A route already in `active_routes` must
    /// survive successive snapshots that omit it (no churn / premature removal);
    /// it is only dropped when the manager itself is dropped. Locks in the fix
    /// for the bypass-route add/remove churn.
    ///
    /// Snapshots use addresses *not* covered by the manager's VPN routes so
    /// `update` performs no real OS route operations (covered IPs are filtered
    /// before `add_bypass_route`); the retained entry is pre-seeded with a
    /// non-owning guard so the manager can drop without touching the system.
    #[tokio::test]
    async fn test_update_is_add_only_keeps_routes_across_snapshots() {
        let mut mgr = bypass_manager(&["172.31.0.0/16"], &["2600:1f13:adc:a000::/56"]);

        // An already-installed bypass route (e.g. the server's underlay IPv6).
        let pinned: IpAddr = "2600:1f13:adc:a0b1::1".parse().unwrap();
        mgr.active_routes
            .insert(pinned, BypassRouteGuard::test_unowned(pinned));

        // A snapshot that no longer lists the pinned peer (only uncovered IPs,
        // which are filtered out -> no real route ops): it must stay.
        mgr.update(HashSet::from(["44.230.20.120".parse().unwrap()]))
            .await;
        assert!(
            mgr.active_routes.contains_key(&pinned),
            "pinned route removed when absent from snapshot (churn regression)"
        );

        // An empty snapshot must also not remove it.
        mgr.update(HashSet::new()).await;
        assert!(
            mgr.active_routes.contains_key(&pinned),
            "pinned route removed on empty snapshot"
        );

        // Re-listing it must not duplicate or churn it; still exactly one entry.
        mgr.update(HashSet::from([pinned])).await;
        assert_eq!(mgr.active_routes.len(), 1);
        assert!(mgr.active_routes.contains_key(&pinned));
    }

    /// Private-scope addresses (the server's LAN addresses) are never
    /// bypassed, even when a routed prefix covers them — the desktop adoption
    /// of the iOS `overlapping_underlay_excludes` filter, sound now that the
    /// connect-time overlap refusal exists. The filter runs before
    /// `add_bypass_route`, so covered private addresses trigger no real OS
    /// route operations and are not even recorded as intended bypasses.
    #[tokio::test]
    async fn test_update_never_bypasses_private_scope_addresses() {
        let mut mgr = bypass_manager(&["172.31.0.0/16", "0.0.0.0/1"], &["fd12::/16", "::/1"]);

        mgr.update(HashSet::from([
            "172.31.5.6".parse().unwrap(),  // RFC1918, inside routed prefix
            "10.22.33.10".parse().unwrap(), // RFC1918, inside the /1 half-route
            "169.254.7.8".parse().unwrap(), // IPv4 link-local
            "fd12::5".parse().unwrap(),     // ULA, inside routed prefix
            "fe80::1".parse().unwrap(),     // IPv6 link-local
        ]))
        .await;

        assert!(
            mgr.active_routes.is_empty(),
            "private-scope address bypassed"
        );
        assert!(
            mgr.collected.lock().unwrap().is_empty(),
            "private-scope address recorded as intended bypass"
        );
    }

    #[test]
    fn test_backoff_exponential_growth() {
        // Use seeded RNG for deterministic tests
        let mut rng = ChaCha8Rng::seed_from_u64(12345);

        // Attempt 1: base = 1000ms
        let d1 = calculate_backoff_with_rng(1, &mut rng);
        assert!(d1.as_millis() >= 1000 && d1.as_millis() < 1500);

        // Attempt 2: base = 2000ms
        let d2 = calculate_backoff_with_rng(2, &mut rng);
        assert!(d2.as_millis() >= 2000 && d2.as_millis() < 2500);

        // Attempt 3: base = 4000ms
        let d3 = calculate_backoff_with_rng(3, &mut rng);
        assert!(d3.as_millis() >= 4000 && d3.as_millis() < 4500);

        // Attempt 5: base = 16000ms
        let d5 = calculate_backoff_with_rng(5, &mut rng);
        assert!(d5.as_millis() >= 16000 && d5.as_millis() < 16500);

        // Attempt 6: base = 32s, the last step under the 60s cap
        let d6 = calculate_backoff_with_rng(6, &mut rng);
        assert!(d6.as_millis() >= 32_000 && d6.as_millis() < 32_500);
    }

    #[test]
    fn test_backoff_capped_at_max() {
        let mut rng = ChaCha8Rng::seed_from_u64(12345);

        // Attempt 7+: base = 64s exceeds the cap, so the result is exactly
        // the 60s cap regardless of jitter. Hardcoded so a drift of
        // BACKOFF_MAX_MS fails this test.
        let d7 = calculate_backoff_with_rng(7, &mut rng);
        assert_eq!(d7, Duration::from_millis(60_000));

        let d10 = calculate_backoff_with_rng(10, &mut rng);
        assert_eq!(d10, Duration::from_millis(60_000));

        // Very high attempts (past where 2^n saturates) stay capped
        let d100 = calculate_backoff_with_rng(100, &mut rng);
        assert_eq!(d100, Duration::from_millis(60_000));
        let dmax = calculate_backoff_with_rng(u32::MAX, &mut rng);
        assert_eq!(dmax, Duration::from_millis(60_000));
    }

    #[test]
    fn test_backoff_jitter_within_range() {
        // Run multiple times with same seed to verify jitter is applied
        for seed in 0..10 {
            let mut rng = ChaCha8Rng::seed_from_u64(seed);
            let d = calculate_backoff_with_rng(1, &mut rng);
            // Base is 1000ms, jitter is 0-499ms
            assert!(d.as_millis() >= 1000 && d.as_millis() < 1500);
        }
    }

    #[test]
    fn test_backoff_attempt_zero_treated_as_one() {
        let mut rng = ChaCha8Rng::seed_from_u64(12345);
        // Attempt 0 uses saturating_sub(1) = 0, so multiplier = 2^0 = 1
        let d0 = calculate_backoff_with_rng(0, &mut rng);
        assert!(d0.as_millis() >= 1000 && d0.as_millis() < 1500);
    }

    /// A dual-stack `ServerInfo` for config-change tests.
    fn sample_server_info() -> ServerInfo {
        ServerInfo {
            assigned_ip: Some("10.0.0.2".parse().unwrap()),
            network: Some("10.0.0.0/24".parse().unwrap()),
            server_ip: Some("10.0.0.1".parse().unwrap()),
            assigned_ip6: Some("fd00::2".parse().unwrap()),
            network6: Some("fd00::/64".parse().unwrap()),
            server_ip6: Some("fd00::1".parse().unwrap()),
            server_addrs: Vec::new(),
        }
    }

    #[test]
    fn network_params_maps_server_info_fields() {
        let info = sample_server_info();
        let p = NetworkParams::from_server_info(&info);
        assert_eq!(p.assigned_ip, info.assigned_ip);
        assert_eq!(p.network, info.network);
        assert_eq!(p.server_ip, info.server_ip);
        assert_eq!(p.assigned_ip6, info.assigned_ip6);
        assert_eq!(p.network6, info.network6);
        assert_eq!(p.server_ip6, info.server_ip6);
    }

    #[test]
    fn network_params_eq_ignores_non_routing_fields() {
        let a = sample_server_info();
        let mut b = sample_server_info();
        // Fields not part of the routing/TUN identity must not affect equality.
        b.server_addrs = vec!["203.0.113.9".parse().unwrap()];
        assert_eq!(
            NetworkParams::from_server_info(&a),
            NetworkParams::from_server_info(&b)
        );
    }

    #[test]
    fn network_params_detects_each_change() {
        let base = NetworkParams::from_server_info(&sample_server_info());

        let mut net = sample_server_info();
        net.network = Some("10.0.1.0/24".parse().unwrap());
        assert_ne!(base, NetworkParams::from_server_info(&net));

        let mut net6 = sample_server_info();
        net6.network6 = Some("fd00:1::/64".parse().unwrap());
        assert_ne!(base, NetworkParams::from_server_info(&net6));

        let mut ip = sample_server_info();
        ip.assigned_ip = Some("10.0.0.3".parse().unwrap());
        assert_ne!(base, NetworkParams::from_server_info(&ip));

        let mut gw = sample_server_info();
        gw.server_ip = Some("10.0.0.254".parse().unwrap());
        assert_ne!(base, NetworkParams::from_server_info(&gw));
    }

    #[test]
    fn network_params_display_is_readable() {
        let p = NetworkParams::from_server_info(&sample_server_info());
        let s = p.to_string();
        assert!(s.contains("ip=10.0.0.2"));
        assert!(s.contains("net=10.0.0.0/24"));
        assert!(s.contains("gw=10.0.0.1"));
    }

    #[test]
    fn check_params_first_call_records_baseline() {
        let established = std::sync::Mutex::new(None);
        assert!(check_params_against(&established, &sample_server_info()).is_ok());
        assert!(established.lock().unwrap().is_some());
    }

    #[test]
    fn check_params_identical_reconnect_is_ok() {
        let established = std::sync::Mutex::new(None);
        check_params_against(&established, &sample_server_info()).expect("baseline");
        // A second identical handshake must be accepted.
        assert!(check_params_against(&established, &sample_server_info()).is_ok());
    }

    #[test]
    fn check_params_changed_reconnect_quits() {
        let established = std::sync::Mutex::new(None);
        check_params_against(&established, &sample_server_info()).expect("baseline");

        let mut changed = sample_server_info();
        changed.network = Some("10.0.9.0/24".parse().unwrap());
        let err = check_params_against(&established, &changed).expect_err("must reject");
        assert!(matches!(err, VpnError::ServerConfigChanged(_)));
        assert!(!err.is_recoverable());
    }

    #[test]
    fn check_params_ip_reassignment_rebuilds_and_adopts_baseline() {
        let established = std::sync::Mutex::new(None);
        check_params_against(&established, &sample_server_info()).expect("baseline");

        // Only the assigned IPs change (server restart re-handing addresses).
        let mut reassigned = sample_server_info();
        reassigned.assigned_ip = Some("10.0.0.42".parse().unwrap());
        reassigned.assigned_ip6 = Some("fd00::42".parse().unwrap());
        // Must NOT quit: this rebuilds for the new address.
        check_params_against(&established, &reassigned).expect("IP reassignment is allowed");

        // The new address becomes the baseline, so reconnecting with the same
        // reassigned address is a no-op...
        check_params_against(&established, &reassigned).expect("new baseline accepted");
        // ...while reverting to the original IP is itself just another allowed
        // reassignment (not a fatal change).
        check_params_against(&established, &sample_server_info())
            .expect("reverting the IP is also a reassignment");
    }

    #[test]
    fn check_params_non_ip_change_still_quits_even_with_ip_change() {
        let established = std::sync::Mutex::new(None);
        check_params_against(&established, &sample_server_info()).expect("baseline");

        // IP changed AND gateway changed: the non-IP change makes it fatal.
        let mut changed = sample_server_info();
        changed.assigned_ip = Some("10.0.0.42".parse().unwrap());
        changed.server_ip = Some("10.0.0.254".parse().unwrap());
        let err = check_params_against(&established, &changed).expect_err("must reject");
        assert!(matches!(err, VpnError::ServerConfigChanged(_)));
    }

    /// A loopback endpoint configured as a tunnel's `side` is, with no relays.
    async fn loopback_endpoint(side: iroh::endpoint::Side) -> Endpoint {
        Endpoint::builder(iroh::endpoint::presets::Empty)
            .relay_mode(iroh::RelayMode::Disabled)
            .transport_config(crate::transport::build_quic_transport_config(side).unwrap())
            .crypto_provider(flexaccess_iroh::crypto::crypto_provider())
            .alpns(vec![crate::tunnel::signaling::VPN_ALPN.to_vec()])
            .bind()
            .await
            .unwrap()
    }

    /// A server that takes the connection and never answers the handshake is
    /// given up on when the limit is up, with an error the reconnect loop
    /// retries.
    #[tokio::test]
    async fn test_handshake_gives_up_on_a_silent_server() {
        const LIMIT: Duration = Duration::from_millis(300);

        let server = loopback_endpoint(iroh::endpoint::Side::Server).await;
        let client = loopback_endpoint(iroh::endpoint::Side::Client).await;
        let acceptor = server.clone();
        let silent = tokio::spawn(async move {
            let incoming = acceptor.accept().await.expect("incoming connection");
            let conn = incoming.await.expect("accept connection");
            let _stream = conn.accept_bi().await;
            conn.closed().await;
        });

        let conn = client
            .connect(server.addr(), crate::tunnel::signaling::VPN_ALPN)
            .await
            .expect("connect to server");
        let key = crate::auth::test_support::client_key(42);
        let pinned = crate::auth::test_support::server_key(1).fingerprint();
        let keys = HandshakeKeys {
            client_key: &key,
            server_fingerprint: &pinned,
        };
        let exchange = exchange_handshake(&conn, 1, keys);
        let result =
            tokio::time::timeout(Duration::from_secs(5), handshake_within(LIMIT, exchange))
                .await
                .expect("the handshake waited past its limit");
        let err = result.err().expect("a handshake the server never answered");
        assert!(
            matches!(err, VpnError::Signaling(ref m) if m.contains("Timed out waiting")),
            "{err:?}"
        );
        assert!(err.is_recoverable());

        conn.close(0u32.into(), b"done");
        silent.await.expect("server task");
        client.close().await;
        server.close().await;
    }

    /// A server that is full is tried again; one that refuses the key is not.
    #[tokio::test]
    async fn test_a_full_server_is_retried_and_a_refused_key_is_not() {
        use crate::tunnel::signaling::VpnHandshakeResponse;

        for full in [true, false] {
            let server = loopback_endpoint(iroh::endpoint::Side::Server).await;
            let client = loopback_endpoint(iroh::endpoint::Side::Client).await;
            let server_key = crate::auth::test_support::server_key(1);
            let pinned = server_key.fingerprint();
            let acceptor = server.clone();
            let rejecting = tokio::spawn(async move {
                let incoming = acceptor.accept().await.expect("incoming connection");
                let conn = incoming.await.expect("accept connection");
                let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
                // The server proves its key, then turns the client away.
                read_message(&mut recv, MAX_HANDSHAKE_SIZE)
                    .await
                    .expect("auth init");
                let proof = ServerProof::new(
                    server_key.public_str(),
                    crate::auth::sign_server_proof(&server_key, &conn).expect("server proof"),
                );
                write_message(&mut send, &proof.encode().unwrap())
                    .await
                    .expect("send the proof");
                read_message(&mut recv, MAX_HANDSHAKE_SIZE)
                    .await
                    .expect("handshake");
                let response = if full {
                    VpnHandshakeResponse::rejected_for_now("Server full")
                } else {
                    VpnHandshakeResponse::rejected("Public-key authentication failed")
                };
                write_message(&mut send, &response.encode().unwrap())
                    .await
                    .expect("reply");
                conn.closed().await;
            });

            let conn = client
                .connect(server.addr(), crate::tunnel::signaling::VPN_ALPN)
                .await
                .expect("connect to server");
            let key = crate::auth::test_support::client_key(42);
            let keys = HandshakeKeys {
                client_key: &key,
                server_fingerprint: &pinned,
            };
            let exchange = exchange_handshake(&conn, 1, keys);
            let err = tokio::time::timeout(Duration::from_secs(5), exchange)
                .await
                .expect("the handshake was never answered")
                .err()
                .expect("a rejected handshake");
            if full {
                assert!(
                    matches!(err, VpnError::Signaling(ref m) if m.contains("Server full")),
                    "{err:?}"
                );
            } else {
                assert!(matches!(err, VpnError::AuthenticationFailed(_)), "{err:?}");
            }
            assert_eq!(err.is_recoverable(), full, "{err:?}");

            conn.close(0u32.into(), b"done");
            rejecting.await.expect("server task");
            client.close().await;
            server.close().await;
        }
    }

    /// What arrives in place of a proof and cannot be one (unreadable, another
    /// version, longer than a proof may be) ends the client like a proof that
    /// does not verify, where it used to be retried for ever, and the server
    /// is told by the close code.
    #[tokio::test]
    async fn test_an_unreadable_server_proof_is_final() {
        use crate::tunnel::signaling::VPN_PROTOCOL_VERSION;

        let server_key = crate::auth::test_support::server_key(1);
        let pinned = server_key.fingerprint();
        let mut other_version = ServerProof::new(server_key.public_str(), String::new());
        other_version.version = VPN_PROTOCOL_VERSION + 1;
        let framed = |message: &[u8]| [&(message.len() as u32).to_be_bytes(), message].concat();
        let too_long = (MAX_HANDSHAKE_SIZE as u32 + 1).to_be_bytes().to_vec();
        for frame in [
            framed(b"not a proof"),
            framed(&other_version.encode().unwrap()),
            too_long,
        ] {
            let server = loopback_endpoint(iroh::endpoint::Side::Server).await;
            let client = loopback_endpoint(iroh::endpoint::Side::Client).await;
            let acceptor = server.clone();
            let proving = tokio::spawn(async move {
                let incoming = acceptor.accept().await.expect("incoming connection");
                let conn = incoming.await.expect("accept connection");
                let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
                read_message(&mut recv, MAX_HANDSHAKE_SIZE)
                    .await
                    .expect("auth init");
                send.write_all(&frame).await.expect("send the proof");
                conn.closed().await
            });

            let conn = client
                .connect(server.addr(), crate::tunnel::signaling::VPN_ALPN)
                .await
                .expect("connect to server");
            let key = crate::auth::test_support::client_key(42);
            let keys = HandshakeKeys {
                client_key: &key,
                server_fingerprint: &pinned,
            };
            let exchange = exchange_handshake(&conn, 1, keys);
            let err = tokio::time::timeout(Duration::from_secs(5), exchange)
                .await
                .expect("the handshake was never answered")
                .err()
                .expect("an unreadable proof");
            assert!(
                matches!(err, VpnError::AuthenticationFailed(ref m) if m.starts_with("server key not proven")),
                "{err:?}"
            );
            assert!(!err.is_recoverable(), "{err:?}");

            let closed = proving.await.expect("server task");
            assert!(
                matches!(
                    closed,
                    iroh::endpoint::ConnectionError::ApplicationClosed(ref close)
                        if close.error_code == CLOSE_SERVER_KEY_NOT_PROVEN.into()
                ),
                "{closed:?}"
            );
            client.close().await;
            server.close().await;
        }
    }
}
