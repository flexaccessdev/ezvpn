//! C FFI surface for the fd-based mobile clients: the iOS and macOS Network
//! Extension app extensions link it directly, and the Android JNI layer
//! ([`crate::ffi_android`]) wraps the same handle and lifecycle.
//!
//! The extension links `libezvpn.a` and drives the tunnel in three calls:
//!
//! 1. [`ezvpn_connect`] — parse the JSON config, create an iroh endpoint,
//!    connect, and handshake, retrying while the server is unreachable until
//!    [`ezvpn_connect_cancel`] ends it. Returns an opaque handle and writes
//!    the assigned network config (IPv4 and/or IPv6, as JSON) to the caller's
//!    buffer so the extension can build `NEPacketTunnelNetworkSettings`.
//! 2. [`ezvpn_run`] — hand back the tun fd (obtained after applying the
//!    network settings); spawns the data-stream loop on the embedded runtime.
//!    Its optional exit callback reports a loop that ends on its own (server
//!    gone, heartbeat timeout, fatal I/O error) so the extension can tear the
//!    tunnel down instead of staying "connected" over a dead session.
//! 3. [`ezvpn_stop`] — abort the loop, close the endpoint, free the handle.
//!
//! [`ezvpn_suspend`] tells a tunnel configured with `suspend_when_idle` that
//! nobody is waiting for it, so that it need not wait out the idle time.
//!
//! [`ezvpn_conn_path`] is an optional debug readout: an on-demand snapshot of
//! the live iroh path(s) (relay/direct), mirroring `ezvpn client status`.
//!
//! All functions are null-safe and never unwind across the FFI boundary (the
//! release profile is `panic = "abort"`, so a panic terminates the extension
//! process rather than crossing into Swift/Kotlin).
//!
//! ## Config JSON (input to `ezvpn_connect`)
//!
//! `routes`/`routes6` are the split-tunnel prefixes; they drive the
//! overlapping-server-address bypass. `auth_key` (the client's
//! `mldsa87-sec:...` secret key, whose public key ID must be in the
//! server's authorized-clients file), `server_node_id` and `server_fingerprint`
//! (the `SHA384:...` fingerprint of the server's authentication key, as the
//! server logs it at startup; the server has to prove that key on every
//! connection before the client sends it anything, its own key included) are
//! required; `relay_urls`, `relay_auth_token`, `relay_quic_addr_discovery`,
//! `routes`, and `routes6` are all optional.
//! `relay_auth_token` is the shared bearer token for the custom relays (sent as
//! `Authorization: Bearer <token>`); it is only valid together with
//! `relay_urls` and is rejected with the default relays.
//! `relay_quic_addr_discovery` says whether the custom relays serve QUIC
//! address discovery, all of them or none (absent or null: true); false is for
//! relays behind a Cloudflare Tunnel or another HTTP-only front, which
//! otherwise delay each connect by up to 3 s. Like the token, it is rejected
//! with the default relays, whichever value it has.
//! `suspend_when_idle` (default false) closes the session while nothing uses
//! the tunnel and opens it again on the next packet the device sends into it
//! (see [`crate::tunnel::mobile`]); it is rejected together with `dns_proxy`.
//!
//! ```json
//! {
//!   "server_node_id": "<iroh endpoint id>",
//!   "server_fingerprint": "SHA384:...",
//!   "auth_key": "mldsa87-sec:...",
//!   "relay_urls": ["https://relay.example/"],
//!   "relay_auth_token": "<optional shared relay bearer token>",
//!   "relay_quic_addr_discovery": null,
//!   "routes": ["10.0.0.0/8"],
//!   "routes6": ["fd00::/8"],
//!   "suspend_when_idle": false
//! }
//! ```
//!
//! ## Result JSON (output of `ezvpn_connect` on success)
//!
//! Per-family fields are `null` when that family was not assigned (IPv4-only,
//! IPv6-only, or dual-stack). `excluded_routes`/`excluded_routes6` are the
//! server underlay host routes (`/32` / `/128`) the extension must exclude from
//! the tunnel.
//!
//! `netmask`/`prefix_len6` are host masks (`255.255.255.255` / `128`): the
//! server advertises only its own host prefix, not the VPN subnet. The
//! extension must therefore add `gateway`/`gateway6` as *included* host routes
//! (`/32` / `/128`) alongside its configured split-tunnel routes — the
//! interface subnet no longer covers the gateway.
//!
//! ```json
//! {
//!   "assigned_ip": "10.0.0.2", "netmask": "255.255.255.255", "gateway": "10.0.0.1",
//!   "assigned_ip6": "fd00::2", "prefix_len6": 128, "gateway6": "fd00::1",
//!   "mtu": 1280,
//!   "excluded_routes": ["192.168.1.5/32"], "excluded_routes6": []
//! }
//! ```

use std::ffi::{CStr, c_char, c_int, c_void};
use std::net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::BorrowedFd;
use std::ptr;
use std::sync::{Arc, Mutex};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::Deserialize;

use crate::error::{VpnError, VpnResult};
pub use crate::ffi_common::{EZVPN_SECRET_KEY_MALFORMED, EZVPN_SECRET_KEY_MISTYPED};
use crate::ffi_common::{EventTarget, EzvpnEventCallback, lock_ignoring_poison, write_cstr};
use crate::transport::endpoint::{PendingCloses, RelayConfig, close_endpoint};
use crate::transport::paths::connection_snapshot;
use crate::tunnel::dns_proxy::DnsProxyConfig;
use crate::tunnel::idle::SuspendHint;
use crate::tunnel::mobile::{
    ConnectCancel, LiveCell, MobileConfig, MobileSession, SessionEvent, SessionEvents,
};

/// Callback run on the embedded runtime when the data loop started by
/// [`EzvpnHandle::run`] ends on its own (peer close, idle timeout, fatal I/O
/// error, or — with reconnect enabled — a non-recoverable error or changed
/// network parameters). Never invoked once [`EzvpnHandle::stop`] has been called — the
/// caller initiated that and needs no notification — even if the loop happens
/// to end on its own at the same moment.
pub(crate) type ExitHook = Box<dyn FnOnce(&VpnResult<()>) + Send + 'static>;

/// Upper bound on the graceful endpoint close in [`EzvpnHandle::stop`]. The
/// CONNECTION_CLOSE goes out immediately; this only caps how long the
/// teardown thread waits for the peer's acknowledgement, and for the startup
/// relay probe's endpoints to close, before dropping the runtime.
const STOP_CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Opaque handle owned by the app side. Created by [`ezvpn_connect`], freed by
/// [`ezvpn_stop`].
pub struct EzvpnHandle {
    runtime: tokio::runtime::Runtime,
    /// The connected session, taken by [`ezvpn_run`].
    session: Option<MobileSession>,
    /// The running tunnel task, present after [`ezvpn_run`].
    task: Option<tokio::task::JoinHandle<VpnResult<()>>>,
    /// Set by [`EzvpnHandle::stop`] before the task is aborted; the task checks
    /// it before running the [`ExitHook`], so a loop that ends concurrently
    /// with `stop` stays silent as documented.
    ///
    /// Callbacks hold the lock while they run, so `stop` (which takes it to set
    /// the flag) waits for any in-flight callback before the caller may release
    /// its context. A callback must therefore never call `stop` synchronously.
    stopped: Arc<Mutex<bool>>,
    /// The session's endpoint and connection as they are now (replaced on a
    /// reconnect, none while suspended), kept so [`ezvpn_conn_path`] can
    /// snapshot the paths, and [`EzvpnHandle::stop`] close the endpoint
    /// gracefully, after `ezvpn_run` consumed the session.
    live: LiveCell,
    /// What the endpoints' creation and closes left running (a startup relay
    /// probe, a slow close), waited for in [`EzvpnHandle::stop`].
    closes: PendingCloses,
    /// Takes [`ezvpn_suspend`]'s hints, with `suspend_when_idle`.
    suspend: Option<SuspendHint>,
    /// Configured custom relays, retained so [`ezvpn_conn_path`] can probe their
    /// `/healthz` on demand.
    relay_config: RelayConfig,
    /// Feeds replacement tun fds to the running loop ([`EzvpnHandle::swap_tun`]),
    /// present after [`ezvpn_run`].
    #[cfg(target_os = "android")]
    tun_fds: Option<crate::tunnel::mobile::TunFdSlot>,
}

#[derive(Deserialize)]
struct FfiConfig {
    server_node_id: String,
    /// Fingerprint of the server's authentication key (`SHA384:...`), which
    /// the server must prove before the client sends anything else.
    server_fingerprint: String,
    /// The client's secret key (`mldsa87-sec:...`); the app stores it in the
    /// iOS keychain and passes it here at start.
    auth_key: String,
    #[serde(default)]
    relay_urls: Vec<String>,
    /// Optional shared bearer token for the custom relays. Only valid with
    /// `relay_urls`; rejected with the default relays.
    #[serde(default)]
    relay_auth_token: Option<String>,
    /// Whether the custom relays serve QUIC address discovery, all of them or
    /// none; absent or null keeps the default, on. Only valid with
    /// `relay_urls`; rejected with the default relays.
    #[serde(default)]
    relay_quic_addr_discovery: Option<bool>,
    /// IPv4 routed prefixes (CIDR strings); used for overlap-bypass computation.
    #[serde(default)]
    routes: Vec<String>,
    /// IPv6 routed prefixes (CIDR strings).
    #[serde(default)]
    routes6: Vec<String>,
    /// Networks (CIDR strings) whose server addresses path selection skips as
    /// direct paths, e.g. another VPN's range (see `transport::path_selector`).
    #[serde(default)]
    exclude_direct_paths: Vec<String>,
    /// Android only: the in-tunnel split-DNS forwarder. Absent (or null) on
    /// every other platform, which get conditional forwarding from the OS.
    #[serde(default)]
    dns_proxy: Option<FfiDnsProxy>,
    /// Close the session while nothing uses the tunnel, and open it again on
    /// the next packet. Off unless asked for; rejected with `dns_proxy`.
    #[serde(default)]
    suspend_when_idle: bool,
}

/// The `dns_proxy` object of the config JSON (see [`crate::tunnel::dns_proxy`]).
#[derive(Deserialize)]
struct FfiDnsProxy {
    /// Proxy IP literals the app points the VPN's DNS at (≤ 1 per family).
    addresses: Vec<String>,
    /// Domain suffixes resolved through the tunnel.
    #[serde(default)]
    match_domains: Vec<String>,
    /// The tunnel's resolver IP literals (port 53).
    servers: Vec<String>,
    /// The underlying network's resolver IP literals (port 53); an IPv6
    /// link-local one carries its scope as `fe80::1%<ifindex>`.
    #[serde(default)]
    fallback_servers: Vec<String>,
    /// UDP socket fds the `VpnService` has `protect()`ed, at most one per
    /// family, for the fallback upstreams. `dup`ed here; the app keeps and
    /// closes its own.
    #[serde(default)]
    fallback_fds: Vec<i32>,
}

/// Parse a resolver literal with an optional `%<scope id>` suffix into a port-53
/// socket address.
fn parse_resolver(raw: &str) -> Result<SocketAddr, String> {
    let (host, scope) = match raw.split_once('%') {
        Some((h, s)) => (
            h,
            s.trim().parse::<u32>().map_err(|_| {
                format!("invalid resolver scope in {raw:?} (expected a numeric interface index)")
            })?,
        ),
        None => (raw, 0),
    };
    let ip: IpAddr = host
        .trim()
        .parse()
        .map_err(|_| format!("invalid resolver address {raw:?}"))?;
    Ok(match ip {
        IpAddr::V4(_) if scope != 0 => {
            return Err(format!(
                "invalid resolver address {raw:?} (IPv4 addresses take no scope)"
            ));
        }
        IpAddr::V4(v4) => SocketAddr::V4(SocketAddrV4::new(v4, crate::tunnel::dns_proxy::DNS_PORT)),
        IpAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(
            v6,
            crate::tunnel::dns_proxy::DNS_PORT,
            0,
            scope,
        )),
    })
}

fn parse_dns_proxy(raw: FfiDnsProxy) -> Result<DnsProxyConfig, String> {
    let addresses = raw
        .addresses
        .iter()
        .map(|a| {
            a.trim()
                .parse::<IpAddr>()
                .map_err(|_| format!("invalid dns_proxy address {a:?}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if addresses.is_empty() {
        return Err("dns_proxy.addresses must not be empty".to_string());
    }
    let servers = raw
        .servers
        .iter()
        .map(|s| parse_resolver(s))
        .collect::<Result<Vec<_>, _>>()?;
    if servers.is_empty() {
        return Err("dns_proxy.servers must not be empty".to_string());
    }
    let fallback_servers = raw
        .fallback_servers
        .iter()
        .map(|s| parse_resolver(s))
        .collect::<Result<Vec<_>, _>>()?;
    let mut fallback_sockets = Vec::new();
    for fd in raw.fallback_fds {
        // SAFETY: the app passes fds of sockets it owns and keeps open across
        // this call; we only take our own dup.
        let owned = unsafe { BorrowedFd::borrow_raw(fd) }
            .try_clone_to_owned()
            .map_err(|e| format!("cannot dup dns_proxy fallback fd {fd}: {e}"))?;
        fallback_sockets.push(std::net::UdpSocket::from(owned));
    }
    Ok(DnsProxyConfig {
        addresses,
        match_domains: raw.match_domains,
        servers,
        fallback_servers,
        fallback_sockets,
    }
    .normalized())
}

/// Parse CIDR strings into typed prefixes, failing on the first malformed entry
/// so a typo in `routes`/`routes6` is rejected before tunnel setup.
fn parse_routes<T>(raw: &[String], label: &str) -> Result<Vec<T>, String>
where
    T: std::str::FromStr,
    <T as std::str::FromStr>::Err: std::fmt::Display,
{
    raw.iter()
        .map(|s| {
            s.parse::<T>()
                .map_err(|e| format!("invalid {label} '{s}': {e}"))
        })
        .collect()
}

/// Initialize logging. Safe to call multiple times; subsequent calls are no-ops.
///
/// Reads `RUST_LOG` (defaults to `info,iroh=warn,tracing=warn`). The output goes
/// to stderr, which the system captures into the unified log / Console. Android
/// discards stderr: its JNI `init` routes `log` to logcat instead.
///
/// # Safety
/// No arguments; always safe to call.
#[unsafe(no_mangle)]
pub extern "C" fn ezvpn_init_logging() {
    let _ = crate::logging::try_init();
}

/// The VPN protocol version this library speaks ([`crate::tunnel::signaling::VPN_PROTOCOL_VERSION`]),
/// for the app to show next to the core version: a client connects to a server
/// only when the two numbers match, which `ezvpn --version` prints server-side.
#[unsafe(no_mangle)]
pub extern "C" fn ezvpn_protocol_version() -> u16 {
    crate::tunnel::signaling::VPN_PROTOCOL_VERSION
}

/// Generate a fresh client authentication keypair. Writes
/// `{"created":"<UTC>","public_key_id":"mldsa87-id:...","secret_key":"mldsa87-sec:..."}`
/// to `out_buf`. The app stores the secret key in the keychain and shows the
/// public key ID (never a secret) for the user to add to the server's
/// authorized-clients file. The document fits in 512 bytes.
///
/// Returns 1 on success, 0 if `out_buf` is too small or key generation failed
/// (the system RNG was unavailable). On the too-small return `out_buf` holds a
/// **truncated prefix of the document, secret-key material included**, so the
/// caller should zero the buffer before retrying with a larger one.
///
/// # Safety
/// `out_buf` must point to at least `out_len` writable bytes (may be null only
/// if `out_len` is 0).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ezvpn_generate_client_key(out_buf: *mut c_char, out_len: usize) -> c_int {
    match crate::ffi_common::generate_client_key_json() {
        Ok(json) => {
            if unsafe { write_cstr(out_buf, out_len, &json) } {
                1
            } else {
                0
            }
        }
        Err(msg) => {
            unsafe { write_cstr(out_buf, out_len, &msg) };
            0
        }
    }
}

/// Derive the public key ID (`mldsa87-id:...`) of a stored secret key, so
/// the app can display it unmasked without persisting it separately: this is
/// also the validator for a pasted key. The secret is trimmed first. Returns
/// - 1 with the public key ID (81 bytes: give it 128) in `out_buf`;
/// - [`EZVPN_SECRET_KEY_MISTYPED`] or [`EZVPN_SECRET_KEY_MALFORMED`] for text
///   that is not a key, with a message in `out_buf` that repeats nothing of
///   it. The return value alone says which, whatever fits in `out_buf`;
/// - 0 for anything else, none of which says the secret is not a key: a null
///   `secret_key`, the key library failing on a well-formed key (each with a
///   message in `out_buf`), or an `out_buf` too small for the ID, which then
///   holds the truncated ID rather than a diagnostic.
///
/// # Safety
/// - `secret_key` may be null; otherwise it must point to readable bytes up to
///   and including a NUL terminator. Null and non-UTF-8 secrets are reported
///   (0 and [`EZVPN_SECRET_KEY_MALFORMED`]), not undefined behavior.
/// - `out_buf` must point to at least `out_len` writable bytes (may be null only
///   if `out_len` is 0).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ezvpn_client_public_key_id(
    secret_key: *const c_char,
    out_buf: *mut c_char,
    out_len: usize,
) -> c_int {
    if secret_key.is_null() {
        unsafe { write_cstr(out_buf, out_len, "secret_key is null") };
        return 0;
    }
    let secret = match unsafe { CStr::from_ptr(secret_key) }.to_str() {
        Ok(secret) => secret,
        Err(_) => {
            unsafe { write_cstr(out_buf, out_len, "secret_key is not valid UTF-8") };
            return EZVPN_SECRET_KEY_MALFORMED;
        }
    };
    match crate::ffi_common::client_public_key_id(secret) {
        Ok(id) => {
            if unsafe { write_cstr(out_buf, out_len, &id) } {
                1
            } else {
                0
            }
        }
        Err(error) => {
            unsafe { write_cstr(out_buf, out_len, error.message()) };
            error.status()
        }
    }
}

/// Opaque cancel for an [`ezvpn_connect`] in progress. Made by
/// [`ezvpn_connect_cancel_new`], freed by [`ezvpn_connect_cancel_free`].
pub struct EzvpnConnectCancel(ConnectCancel);

/// A cancel to pass to [`ezvpn_connect`]. Free it with
/// [`ezvpn_connect_cancel_free`] once that connect has returned.
#[unsafe(no_mangle)]
pub extern "C" fn ezvpn_connect_cancel_new() -> *mut EzvpnConnectCancel {
    Box::into_raw(Box::new(EzvpnConnectCancel(ConnectCancel::default())))
}

/// End the [`ezvpn_connect`] given `cancel`: its backoff wait or the attempt
/// in flight; it then returns null with "Connect cancelled". Callable from
/// any thread while that connect blocks, and more than once. Null is a no-op.
///
/// # Safety
/// `cancel` must be null or a pointer from [`ezvpn_connect_cancel_new`] not
/// yet passed to [`ezvpn_connect_cancel_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ezvpn_connect_cancel(cancel: *const EzvpnConnectCancel) {
    // SAFETY: the caller guarantees `cancel` is null or live.
    if let Some(cancel) = unsafe { cancel.as_ref() } {
        cancel.0.cancel();
    }
}

/// Free a cancel. Null is a no-op.
///
/// # Safety
/// `cancel` must be null or a pointer from [`ezvpn_connect_cancel_new`], freed
/// once, after the [`ezvpn_connect`] it was given to has returned and no
/// [`ezvpn_connect_cancel`] on it is still running.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ezvpn_connect_cancel_free(cancel: *mut EzvpnConnectCancel) {
    if !cancel.is_null() {
        // SAFETY: the caller guarantees ownership and no other use.
        drop(unsafe { Box::from_raw(cancel) });
    }
}

/// Connect to the server and perform the handshake.
///
/// Once the endpoint is up, a recoverable failure (the server down or not up
/// yet) is retried with the desktop backoff, so this blocks until the connect
/// succeeds, fails for good (a refused key, a bad config), or `cancel` (may
/// be null: nothing can end the retries then) is cancelled. An endpoint that
/// cannot start (no network, no relay reachable) fails at once, as on the
/// desktop.
///
/// Returns a non-null handle on success and writes the network-config JSON to
/// `out_buf`. On failure returns null and writes the error message to `out_buf`.
/// If `out_buf` is too small to hold the full network-config JSON, that is
/// treated as a failure (null is returned and no handle is leaked); the caller
/// should retry with a larger buffer.
///
/// # Safety
/// - `config_json` must be a valid, NUL-terminated UTF-8 C string.
/// - `cancel` must be null or a pointer from [`ezvpn_connect_cancel_new`],
///   kept alive until this returns.
/// - `out_buf` must point to at least `out_len` writable bytes (may be null only
///   if `out_len` is 0).
/// - The returned pointer must be freed exactly once with [`ezvpn_stop`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ezvpn_connect(
    config_json: *const c_char,
    cancel: *const EzvpnConnectCancel,
    out_buf: *mut c_char,
    out_len: usize,
) -> *mut EzvpnHandle {
    // SAFETY: the caller guarantees `cancel` is null or live until return;
    // the clone shares its state.
    let cancel = unsafe { cancel.as_ref() }
        .map(|c| c.0.clone())
        .unwrap_or_default();
    if config_json.is_null() {
        unsafe { write_cstr(out_buf, out_len, "config_json is null") };
        return ptr::null_mut();
    }
    let json = match unsafe { CStr::from_ptr(config_json) }.to_str() {
        Ok(s) => s,
        Err(_) => {
            unsafe { write_cstr(out_buf, out_len, "config_json is not valid UTF-8") };
            return ptr::null_mut();
        }
    };

    match connect_inner(json, &cancel) {
        Ok((handle, result_json)) => {
            // Refuse to hand back a handle if the network-config JSON did not fit:
            // a truncated config is unparseable, and silently succeeding would
            // strand the connection. The caller must retry with a larger buffer.
            if unsafe { write_cstr(out_buf, out_len, &result_json) } {
                Box::into_raw(Box::new(handle))
            } else {
                // Stopped as a handle given back would be, not dropped: the
                // server has assigned this session an address, which only a
                // graceful close frees at once, and the startup relay probe
                // may still be running on the runtime.
                Box::new(handle).stop();
                unsafe {
                    write_cstr(
                        out_buf,
                        out_len,
                        "out_buf too small for network-config JSON",
                    )
                };
                ptr::null_mut()
            }
        }
        Err(msg) => {
            unsafe { write_cstr(out_buf, out_len, &msg) };
            ptr::null_mut()
        }
    }
}

/// The shared connect path behind [`ezvpn_connect`] and the Android JNI
/// `connect`: parse the config JSON, connect + handshake on a fresh runtime
/// (retrying until `cancel`, see [`MobileSession::connect`]), and render the
/// network-config JSON. Errors are ready-to-display messages.
pub(crate) fn connect_inner(
    json: &str,
    cancel: &ConnectCancel,
) -> Result<(EzvpnHandle, String), String> {
    let cfg: FfiConfig =
        serde_json::from_str(json).map_err(|e| format!("invalid config JSON: {e}"))?;

    let relay_config = RelayConfig::from_settings(
        &cfg.relay_urls,
        cfg.relay_auth_token,
        cfg.relay_quic_addr_discovery,
    )
    .map_err(|e| format!("{e:#}"))?;
    let server_fingerprint = crate::auth::parse_fingerprint(&cfg.server_fingerprint)
        .map_err(|e| format!("invalid server_fingerprint: {e:#}"))?;
    let client_key = crate::auth::ClientKey::from_secret_str(cfg.auth_key.trim())
        .map_err(|e| format!("invalid auth key: {e:#}"))?;
    let ios_config = MobileConfig {
        server_node_id: cfg.server_node_id,
        server_fingerprint,
        client_key,
        relay_config: relay_config.clone(),
        routes: parse_routes::<Ipv4Net>(&cfg.routes, "IPv4 route")?,
        routes6: parse_routes::<Ipv6Net>(&cfg.routes6, "IPv6 route")?,
        exclude_direct_paths: parse_routes::<IpNet>(
            &cfg.exclude_direct_paths,
            "excluded direct-path network",
        )?,
        dns_proxy: cfg.dns_proxy.map(parse_dns_proxy).transpose()?,
        suspend_when_idle: cfg.suspend_when_idle,
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime: {e}"))?;

    let session = runtime
        .block_on(MobileSession::connect(ios_config, cancel))
        .map_err(|e| e.to_string())?;

    let net = session
        .network_config()
        .map_err(|e| format!("network config unavailable: {e}"))?;

    // Optional fields serialize to JSON `null` when a family was not assigned,
    // letting the extension detect IPv4-only / IPv6-only / dual-stack.
    let result_json = serde_json::json!({
        "assigned_ip": net.assigned_ip.map(|x| x.to_string()),
        "netmask": net.netmask.map(|x| x.to_string()),
        "gateway": net.gateway.map(|x| x.to_string()),
        "assigned_ip6": net.assigned_ip6.map(|x| x.to_string()),
        "prefix_len6": net.prefix_len6,
        "gateway6": net.gateway6.map(|x| x.to_string()),
        "mtu": net.mtu,
        "excluded_routes": net.excluded_routes,
        "excluded_routes6": net.excluded_routes6,
    })
    .to_string();

    let live = session.live();
    let closes = session.closes();
    let suspend = session.suspend_hint();
    Ok((
        EzvpnHandle {
            runtime,
            session: Some(session),
            task: None,
            stopped: Arc::new(Mutex::new(false)),
            live,
            closes,
            suspend,
            relay_config,
            #[cfg(target_os = "android")]
            tun_fds: None,
        },
        result_json,
    ))
}

/// Snapshot the live connection's iroh path(s) as JSON into `out_buf`,
/// mirroring `ezvpn client status`:
///
/// ```json
/// { "paths": [
///     {"kind":"direct","display":"Direct 1.2.3.4:52186 (rtt 1ms)","selected":true},
///     {"kind":"relay","display":"Relay https://relay.example/ (rtt 42ms)","selected":false}
/// ], "custom_relays": [
///     {"url":"https://relay.example/","working":true,"error":null}
/// ], "suspended": false }
/// ```
///
/// A **point-in-time** snapshot of how the client currently reaches the server,
/// showing *all* discovered paths (not just the selected one); `kind` is
/// `"direct"`, `"relay"`, or `"other"` (a forward-compatible catch-all) and
/// `selected` marks the path iroh routes over right now. The array is **empty**
/// while the connection is down. `suspended` says that there is none because
/// nothing uses the tunnel (`suspend_when_idle`); the relays are then not
/// probed.
///
/// Returns `1` on success (full JSON written), `0` if `out_buf` was too small
/// (the JSON is truncated; retry with a larger buffer), and `-1` for a null
/// handle. `out_buf` is always NUL-terminated when usable (non-null,
/// `out_len > 0`): the null-handle return writes an empty string.
///
/// # Safety
/// `handle` must be null (refused with `-1`) or a valid pointer returned by
/// [`ezvpn_connect`] and not yet passed to [`ezvpn_stop`]. `out_buf` must point
/// to at least `out_len` writable bytes (may be null only if `out_len` is 0).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ezvpn_conn_path(
    handle: *const EzvpnHandle,
    out_buf: *mut c_char,
    out_len: usize,
) -> c_int {
    if handle.is_null() {
        unsafe { write_cstr(out_buf, out_len, "") };
        return -1;
    }
    let handle = unsafe { &*handle };
    let json = handle.conn_path_json();
    if unsafe { write_cstr(out_buf, out_len, &json) } {
        1
    } else {
        0
    }
}

impl EzvpnHandle {
    /// The [`ezvpn_conn_path`] JSON document for this session.
    pub(crate) fn conn_path_json(&self) -> String {
        // The relay health check performs on-demand HTTP, so drive the async
        // snapshot on the embedded runtime. Called from the app's own thread
        // (never a runtime worker), so `block_on` is safe and does not stall
        // the running tunnel task.
        let (connection, suspended) = {
            let live = lock_ignoring_poison(&self.live);
            (live.connection.clone(), live.suspended)
        };
        let snapshot = connection.map(|connection| {
            self.runtime
                .block_on(connection_snapshot(&connection, &self.relay_config))
        });
        let mut document = crate::ffi_common::conn_path_document(snapshot);
        document["suspended"] = suspended.into();
        document.to_string()
    }

    /// The shared body of [`ezvpn_suspend`].
    pub(crate) fn suspend(&self) {
        if let Some(suspend) = &self.suspend {
            suspend.hint();
        }
    }

    /// The shared body of [`ezvpn_run`]: `dup` the tun fd synchronously, then
    /// spawn the data loop on the embedded runtime. `on_exit`, when given, runs
    /// on the runtime once the loop ends on its own (see [`ExitHook`]);
    /// `events`, when given, enables the in-place reconnect loop
    /// ([`MobileSession::run`]).
    pub(crate) fn run(
        &mut self,
        tun_fd: c_int,
        on_exit: Option<ExitHook>,
        events: Option<SessionEvents>,
    ) -> Result<(), String> {
        let Some(session) = self.session.take() else {
            return Err("no pending session (already running or never connected)".to_string());
        };

        // Take our own owned dup now, on the caller's thread, so the library
        // holds a valid fd regardless of when the caller closes its copy. The
        // dup is moved into the task and closed when the tunnel ends.
        let owned_fd = match unsafe { BorrowedFd::borrow_raw(tun_fd) }.try_clone_to_owned() {
            Ok(fd) => fd,
            Err(e) => {
                // Put the session back so the handle can still be stopped/freed.
                self.session = Some(session);
                return Err(format!("failed to dup tun fd: {e}"));
            }
        };

        #[cfg(target_os = "android")]
        let tun_fds_rx = {
            let slot = crate::tunnel::mobile::TunFdSlot::default();
            self.tun_fds = Some(slot.clone());
            Some(slot)
        };
        #[cfg(not(target_os = "android"))]
        let tun_fds_rx = None;
        let stopped = self.stopped.clone();
        // Like the exit hook, events stay silent once `stop` has been called,
        // and run under the lock so `stop` waits for one in flight.
        let events = events.map(|events| {
            let stopped = stopped.clone();
            Arc::new(move |event| {
                let stopped = lock_ignoring_poison(&stopped);
                if !*stopped {
                    events(event);
                }
            }) as SessionEvents
        });
        let task = self.runtime.spawn(async move {
            // `run` owns `owned_fd` (and each replacement) and dups it again
            // into a TunDevice per session.
            let result = session.run(owned_fd, events, tun_fds_rx).await;
            // `stop` sets the flag before aborting, so a loop that ends on its
            // own in the same instant still honors "stop never notifies"; the
            // hook runs under the lock so `stop` waits for it.
            if let Some(hook) = on_exit {
                let stopped = lock_ignoring_poison(&stopped);
                if !*stopped {
                    hook(&result);
                }
            }
            result
        });
        self.task = Some(task);
        Ok(())
    }

    /// Move the running loop onto `tun_fd`, a new interface's fd (see
    /// [`MobileSession::run`]). The fd is `dup`ed before this returns, so the
    /// caller may close its copy, and the previous interface's, right after.
    /// Fails before [`EzvpnHandle::run`]; after the loop ended the fd is only
    /// dropped (the app learns of the end from `state`). Android only: the
    /// Apple extension changes its routes in place.
    #[cfg(target_os = "android")]
    pub(crate) fn swap_tun(&self, tun_fd: c_int) -> Result<(), String> {
        let Some(tun_fds) = &self.tun_fds else {
            return Err("the tunnel is not running".to_string());
        };
        // SAFETY: the app passes the fd of the interface it just established
        // and keeps it open across this call; we only take our own dup.
        let owned_fd = unsafe { BorrowedFd::borrow_raw(tun_fd) }
            .try_clone_to_owned()
            .map_err(|e| format!("failed to dup tun fd: {e}"))?;
        tun_fds.put(owned_fd);
        Ok(())
    }

    /// Tell iroh the device's networks may have changed, so it re-reads its
    /// interfaces and re-probes paths at once. Android needs this from the app:
    /// it gives native code no way to watch the networks itself. Returns at
    /// once; the work runs on the embedded runtime. Android only: iroh watches
    /// the networks itself on Apple platforms.
    #[cfg(target_os = "android")]
    pub(crate) fn network_change(&self) {
        let endpoint = lock_ignoring_poison(&self.live).endpoint.clone();
        if let Some(endpoint) = endpoint {
            self.runtime
                .spawn(async move { endpoint.network_change().await });
        }
    }

    /// The shared body of [`ezvpn_stop`]: abort the loop (if any), close the
    /// iroh endpoint gracefully, and shut the runtime down — all without
    /// blocking the caller. Consumes (frees) the handle.
    ///
    /// The graceful close matters: merely dropping the endpoint sends nothing,
    /// so the server would only notice the client is gone at the QUIC idle
    /// timeout (30 s) and keep the address lease until then. `Endpoint::close`
    /// sends CONNECTION_CLOSE, so the server frees the lease immediately. It
    /// needs the runtime alive to drive the socket, so the teardown runs on a
    /// short-lived thread that owns the runtime, bounded by
    /// [`STOP_CLOSE_TIMEOUT`].
    pub(crate) fn stop(self: Box<Self>) {
        // Silence the exit hook and events first: the abort below only lands
        // at the task's next await point, and the loop may already be past its
        // last. Taking the lock waits out a callback already running, so none
        // runs after this returns.
        *lock_ignoring_poison(&self.stopped) = true;
        let EzvpnHandle {
            runtime,
            session,
            task,
            live,
            closes,
            ..
        } = *self;
        if let Some(task) = &task {
            task.abort();
        }
        drop(session);

        let teardown = move || {
            let started = std::time::Instant::now();
            log::info!("ezvpn stop: closing endpoint");
            // The timeout's timer must be created inside the runtime context
            // (`tokio::time::timeout` registers it eagerly), so build it in the
            // async block rather than on this plain thread.
            // The endpoint's close also stops a startup relay probe still
            // running, whose probe endpoints then close; both are waited for
            // so that the runtime does not go with them half closed.
            let close = runtime.block_on(async {
                tokio::time::timeout(STOP_CLOSE_TIMEOUT, async {
                    // First the loop, which may be opening an endpoint or
                    // closing one: what it leaves is then all there is.
                    if let Some(task) = task {
                        let _ = task.await;
                    }
                    let live = std::mem::take(&mut *lock_ignoring_poison(&live));
                    drop(live.connection);
                    if let Some(endpoint) = live.endpoint {
                        close_endpoint(endpoint, &closes).await;
                    }
                    closes.finished().await;
                })
                .await
            });
            match close {
                Ok(()) => log::info!("ezvpn stop: endpoint closed in {:?}", started.elapsed()),
                Err(_) => {
                    log::warn!("ezvpn stop: endpoint close timed out after {STOP_CLOSE_TIMEOUT:?}")
                }
            }
            runtime.shutdown_background();
        };
        if let Err(e) = std::thread::Builder::new()
            .name("ezvpn-stop".into())
            .spawn(teardown)
        {
            // No thread available: give up on the graceful close rather than
            // block the caller (the server falls back to its idle timeout).
            log::warn!("ezvpn stop: cannot spawn teardown thread ({e}); closing ungracefully");
        }
    }
}

/// [`ezvpn_run`] event: the session was lost (or a reconnect attempt failed)
/// and the library is reconnecting; `message` is the reason.
pub const EZVPN_EVENT_RECONNECTING: c_int = 1;
/// [`ezvpn_run`] event: reconnected with unchanged network settings; traffic
/// flows again. `message` is null.
pub const EZVPN_EVENT_RECONNECTED: c_int = 2;
/// [`ezvpn_run`] event (final): the tunnel ended and will not reconnect —
/// a non-recoverable error such as rejected authentication. `message` is the
/// reason, or null for a clean end.
pub const EZVPN_EVENT_ENDED: c_int = 3;
/// [`ezvpn_run`] event (final): the server handed back different network
/// settings on reconnect (e.g. a restarted server re-allocated the address).
/// The applied interface settings are stale: stop this handle and connect
/// afresh. `message` describes the change.
pub const EZVPN_EVENT_RECONFIGURE: c_int = 4;

/// Start the tunnel data loop on `tun_fd` (the extension's `utun` fd).
///
/// Spawns the loop on the embedded runtime and returns immediately: `0` on
/// success, `-1` on error (null handle, no pending session, fd dup failure, or
/// already running).
///
/// This `dup`s `tun_fd` **synchronously before returning**, so the caller may
/// close its own copy as soon as `ezvpn_run` returns — there is no race with the
/// spawned task picking the fd up.
///
/// A lost session (server restart, heartbeat or idle timeout) is reconnected in
/// place with backoff, reusing `tun_fd`, for as long as the handle runs.
/// `on_event`, when non-null, is called from library threads with its progress
/// (`EZVPN_EVENT_*`); a final `ENDED` or `RECONFIGURE` means the loop is over.
/// No event is delivered once [`ezvpn_stop`] has returned: it waits for a
/// callback already in progress. The callback must therefore not call
/// [`ezvpn_stop`] itself (dispatch it to another thread). The handle must
/// still be passed to [`ezvpn_stop`] after a final event.
///
/// # Safety
/// `handle` must be a valid pointer returned by [`ezvpn_connect`] and not yet
/// passed to [`ezvpn_stop`]. `tun_fd` must be a valid open file descriptor.
/// `ctx` must remain valid for `on_event` until [`ezvpn_stop`] is called on
/// this handle, and `on_event` must be safe to call from any thread.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ezvpn_run(
    handle: *mut EzvpnHandle,
    tun_fd: c_int,
    on_event: Option<EzvpnEventCallback>,
    ctx: *mut c_void,
) -> c_int {
    if handle.is_null() {
        return -1;
    }
    let handle = unsafe { &mut *handle };
    let target = on_event.map(|callback| EventTarget { callback, ctx });
    let events: SessionEvents = Arc::new(move |event| {
        let Some(target) = target else { return };
        match event {
            SessionEvent::Reconnecting(reason) => {
                target.emit(EZVPN_EVENT_RECONNECTING, Some(&reason))
            }
            SessionEvent::Reconnected => target.emit(EZVPN_EVENT_RECONNECTED, None),
        }
    });
    let hook = target.map(|target| {
        Box::new(move |result: &VpnResult<()>| match result {
            Ok(()) => target.emit(EZVPN_EVENT_ENDED, None),
            Err(e @ VpnError::ServerConfigChanged(_)) => {
                target.emit(EZVPN_EVENT_RECONFIGURE, Some(&e.to_string()))
            }
            Err(e) => target.emit(EZVPN_EVENT_ENDED, Some(&e.to_string())),
        }) as ExitHook
    });
    match handle.run(tun_fd, hook, Some(events)) {
        Ok(()) => 0,
        Err(e) => {
            log::error!("ezvpn_run: {e}");
            -1
        }
    }
}

/// Say that nobody is waiting for the tunnel: the device is going to sleep, or
/// no route leads into the tunnel any more. A session configured with
/// `suspend_when_idle` is then suspended once the tunnel has carried nothing
/// for 5 s instead of 2 min; the next packet the device sends into the tunnel
/// opens it again as usual, and ends the effect of this call. Returns at once.
/// A no-op for a null handle, without `suspend_when_idle`, and before
/// [`ezvpn_run`] (then heeded once it runs).
///
/// # Safety
/// `handle` must be null or a valid pointer returned by [`ezvpn_connect`] and
/// not yet passed to [`ezvpn_stop`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ezvpn_suspend(handle: *const EzvpnHandle) {
    // SAFETY: the caller guarantees `handle` is null or live.
    if let Some(handle) = unsafe { handle.as_ref() } {
        handle.suspend();
    }
}

/// Stop the tunnel and free the handle.
///
/// Aborts the running loop (if any) and shuts down the embedded runtime. After
/// this call `handle` is invalid and must not be used again.
///
/// # Safety
/// `handle` must be a valid pointer returned by [`ezvpn_connect`] and not
/// already freed. Passing null is a safe no-op.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ezvpn_stop(handle: *mut EzvpnHandle) {
    if handle.is_null() {
        return;
    }
    unsafe { Box::from_raw(handle) }.stop();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ffi_common::test_support::{check_key_exports, check_refused_secret_keys, cstr};

    // Makes a key, which is aws-lc's work: C code that Miri cannot call.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn key_exports_honor_buffer_contracts() {
        check_key_exports(ezvpn_generate_client_key, ezvpn_client_public_key_id);
    }

    #[test]
    fn public_key_id_export_refuses_bad_secrets() {
        check_refused_secret_keys(ezvpn_client_public_key_id);
    }

    #[test]
    fn connect_cancel_lifecycle() {
        let cancel = ezvpn_connect_cancel_new();
        assert!(!cancel.is_null());
        unsafe {
            ezvpn_connect_cancel(cancel);
            ezvpn_connect_cancel(cancel);
            ezvpn_connect_cancel_free(cancel);
            ezvpn_connect_cancel(ptr::null());
            ezvpn_connect_cancel_free(ptr::null_mut());
        }
    }

    #[test]
    fn null_handle_is_refused() {
        let mut buf = vec![0x55 as c_char; 4];
        assert_eq!(
            unsafe { ezvpn_conn_path(ptr::null(), buf.as_mut_ptr(), buf.len()) },
            -1
        );
        assert_eq!(cstr(&buf), "");
        unsafe { ezvpn_suspend(ptr::null()) };
        unsafe { ezvpn_stop(ptr::null_mut()) };
    }
}
