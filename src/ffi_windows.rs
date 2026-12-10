//! C FFI surface for the native Windows client (`ezvpn-windows`, whose service
//! hosts the DLL).
//!
//! Unlike the Apple FFI ([`crate::ffi`]), which is *fd-based* — the OS
//! (`NEPacketTunnelProvider`) creates the `utun` device and hands Rust a file
//! descriptor via [`ezvpn_run`](crate::ffi::ezvpn_run) — Windows has no
//! OS-provided TUN fd. The wintun adapter and the routing table are owned by the
//! app itself, which the desktop [`crate::tunnel::client::VpnClient`] already
//! does in full on Windows (wintun via the `tun` crate, routes via `netsh`,
//! auto-reconnect, single-instance lock). So this FFI wraps `VpnClient`, not the
//! slim fd path, and is a *start / status / stop* shape:
//!
//! 1. [`ezvpn_start`] — parse the JSON config, create an iroh endpoint and a
//!    `VpnClient`, and spawn its reconnecting run loop on a background thread.
//!    Returns an opaque handle. The tunnel keeps running until [`ezvpn_stop`],
//!    or until the run loop ends on its own (retries used up, a
//!    non-recoverable error, or a lost session with auto-reconnect off). Its
//!    optional `on_event` callback reports each state change as it happens —
//!    connected, reconnecting, and the final ended — so the app learns of the
//!    end at once rather than by polling.
//! 2. [`ezvpn_status`] — snapshot the live client status (assigned IPs, routes,
//!    bypass addresses, retry progress) as JSON — the desktop control
//!    endpoint's [`StatusSnapshot`], read in-process (no named pipe), minus the
//!    connection path and custom-relay health so it is cheap to poll for the
//!    live details (uptime, the next retry's countdown).
//! 3. [`ezvpn_conn_path`] — on demand (the GUI's "Connection path…" dialog, as
//!    on Apple and Android): every iroh path plus custom-relay health. Never
//!    polled, since it makes a `/healthz` request per custom relay.
//! 4. [`ezvpn_stop`] — signal the loop to stop, wait for the routes/TUN teardown
//!    to complete (the run future's `Drop` removes routes and closes wintun)
//!    and, for a bounded time, for the endpoint's graceful close, then free the
//!    handle.
//!
//! All functions are null-safe and never unwind across the FFI boundary (the
//! release profile is `panic = "abort"`, so a panic terminates the host process
//! rather than crossing into .NET).
//!
//! The tunnel creates the wintun adapter and edits the routing table, so the
//! host process must run **elevated** (in `ezvpn-windows` that is its
//! LocalSystem `EzvpnService`, not the unelevated GUI), and `wintun.dll` must
//! sit next to `ezvpn.dll` or on `PATH`.
//!
//! ## Config JSON (input to `ezvpn_start`)
//!
//! `auth_key` (the client's `mldsa87-sec:...` secret key, whose public key ID
//! must be in the server's authorized-clients file), `server_node_id` and
//! `server_fingerprint` (the `SHA384:...` fingerprint of the server's
//! authentication key, as the server logs it at startup; the server has to
//! prove that key on every connection before the client sends it anything, its
//! own key included) are required; `max_reconnect_attempts` may be null. `relay_urls`, `relay_auth_token`,
//! `relay_quic_addr_discovery`, `routes`, `routes6`, `exclude_direct_paths`,
//! `instance`, and `auto_reconnect` are all optional (with
//! the defaults shown). `relay_auth_token` is the shared bearer token for the
//! custom relays (sent as `Authorization: Bearer <token>`); it is only valid
//! together with `relay_urls` and is rejected with the default relays.
//! `relay_quic_addr_discovery` says whether the custom relays serve QUIC
//! address discovery, all of them or none (absent or null: true); false is for
//! relays behind a Cloudflare Tunnel or another HTTP-only front, which
//! otherwise delay each start by up to 3 s. Like the token, it is rejected
//! with the default relays, whichever value it has.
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
//!   "instance": "default",
//!   "auto_reconnect": true,
//!   "max_reconnect_attempts": null
//! }
//! ```
//!
//! ## Status JSON (output of `ezvpn_status`)
//!
//! The serialized [`StatusSnapshot::Client`](crate::control::StatusSnapshot),
//! e.g. `{"role":"client","instance":"default","state":"connected",
//! "assigned_ip":"10.0.0.2","gateway":"10.0.0.1","routes":["10.0.0.1/32"],
//! "connection":null,"custom_relays":[],...}` — `connection` and
//! `custom_relays` are always empty here (see [`ezvpn_conn_path`]). `state` is
//! `"disconnected"` while connecting/reconnecting, `"connected"` once the
//! handshake succeeds, and `"stopped"` once the run loop has ended for good,
//! with `stop_reason` saying why (the same text as the `ENDED` event). While
//! down, `failed_attempts` (consecutive failures in the current outage),
//! `last_error`, and `next_attempt_secs` (seconds until the reconnect loop
//! tries again; `0` while an attempt is in progress) say how far the retry
//! loop has got — a backoff step can be up to 60s once a long outage has
//! pushed it to the cap.

use std::ffi::{CStr, c_char, c_int, c_void};
use std::num::NonZeroU32;
use std::ptr;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::Deserialize;
use tokio::sync::Notify;

use crate::config::VpnClientConfig;
use crate::control::{ClientEvent, ClientStatusHandle};
pub use crate::ffi_common::{EZVPN_SECRET_KEY_MALFORMED, EZVPN_SECRET_KEY_MISTYPED};
use crate::ffi_common::{EventTarget, EzvpnEventCallback, lock_ignoring_poison, write_cstr};
use crate::transport::endpoint::{
    ENDPOINT_CLOSE_TIMEOUT, PendingCloses, RelayConfig, close_and_finish, close_failed_start,
    create_client_endpoint,
};
use crate::tunnel::client::VpnClient;

/// How long the worker thread, and so [`ezvpn_stop`], waits for the endpoint's
/// graceful close once the tunnel is torn down. The CONNECTION_CLOSE goes out
/// at once; this caps the wait for the server's acknowledgement and for the
/// startup relay probe's endpoints to close. iroh's close has no deadline of
/// its own, and the network may be what is gone. A slower close is cut short:
/// the runtime goes with the worker thread, and with it every task of the
/// session.
///
/// The shared crate's 5 s rather than the CLI's 3 s: with a connection attempt
/// in flight to a server that does not answer, iroh's close takes about 3 s
/// by itself (it waits out the attempt's drain period), and a bound of 3 s
/// would cut that ordinary case off every time.
const STOP_CLOSE_TIMEOUT: std::time::Duration = ENDPOINT_CLOSE_TIMEOUT;

/// Opaque handle owned by the .NET side. Created by [`ezvpn_start`], freed by
/// [`ezvpn_stop`].
pub struct EzvpnHandle {
    /// The background thread running the tunnel's tokio runtime. Joined by
    /// [`ezvpn_stop`] after the shutdown signal so teardown completes before the
    /// handle is freed. `Option` so `stop` can take and join it.
    worker: Option<thread::JoinHandle<()>>,
    /// Signals the run loop to stop; `notify_one` is sync-callable from
    /// [`ezvpn_stop`] outside any async context.
    shutdown: Arc<Notify>,
    /// Clone of the client's live status handle, read by [`ezvpn_status`].
    status: ClientStatusHandle,
    /// Set by [`ezvpn_stop`] before it signals the loop; `on_event` checks it,
    /// under the lock, before every call, so no event follows `ezvpn_stop` and
    /// `ezvpn_stop` waits out a callback in flight.
    stopped: Arc<Mutex<bool>>,
}

/// `on_event` code: a connection attempt failed, or the session was lost, and
/// the run loop will try again; `message` is the error. Poll [`ezvpn_status`]
/// for the attempt count and the countdown to the next try.
pub const EZVPN_EVENT_RECONNECTING: c_int = 1;
/// `on_event` code: the tunnel is up (first connection or a reconnect);
/// `message` is null.
pub const EZVPN_EVENT_CONNECTED: c_int = 2;
/// `on_event` code (final): the run loop has ended and will not try again —
/// retries used up, a non-recoverable error, or a lost session with
/// auto-reconnect off; `message` is the reason, or null for an end without an
/// error. The tunnel is already torn down; still pass the handle to
/// [`ezvpn_stop`] to free it.
pub const EZVPN_EVENT_ENDED: c_int = 3;

/// Config JSON accepted by [`ezvpn_start`]. Mirror of the Apple FFI config plus
/// the desktop-only start options (`instance`, `auto_reconnect`,
/// `max_reconnect_attempts`).
#[derive(Deserialize)]
struct FfiWinConfig {
    server_node_id: String,
    /// Fingerprint of the server's authentication key (`SHA384:...`), which
    /// the server must prove before the client sends anything else.
    server_fingerprint: String,
    /// The client's secret key (`mldsa87-sec:...`); the GUI stores it and
    /// passes it here at start.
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
    #[serde(default)]
    routes: Vec<String>,
    #[serde(default)]
    routes6: Vec<String>,
    /// Networks (CIDR strings) whose server addresses path selection skips as
    /// direct paths, e.g. another VPN's range (see `transport::path_selector`).
    #[serde(default)]
    exclude_direct_paths: Vec<String>,
    #[serde(default = "default_instance")]
    instance: String,
    #[serde(default = "default_true")]
    auto_reconnect: bool,
    #[serde(default)]
    max_reconnect_attempts: Option<u32>,
}

fn default_instance() -> String {
    "default".to_string()
}

fn default_true() -> bool {
    true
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
/// Reads `RUST_LOG` (defaults to `info,iroh=warn,tracing=warn`). Output goes to
/// stderr, which the host process can capture.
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
/// to `out_buf`. The GUI stores the secret key and shows the public key ID
/// (never a secret) for the user to add to the server's authorized-clients
/// file. The document fits in 512 bytes.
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
/// the GUI can display it unmasked without persisting it separately: this is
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

/// Start the VPN client and its reconnecting run loop.
///
/// Returns a non-null handle once setup (iroh endpoint online + client
/// single-instance lock) succeeds; the tunnel then runs in the background until
/// [`ezvpn_stop`] or until the run loop ends on its own. On a setup failure
/// returns null and writes the error message to `out_buf`.
///
/// This returns as soon as the client has *started* — not once it has
/// *connected*. `on_event`, when non-null, is called from library threads with
/// each state change (`EZVPN_EVENT_*`); a final `ENDED` means the run loop is
/// over. No event is delivered once [`ezvpn_stop`] has been called: it waits
/// for a callback already in progress, so the callback must not call
/// [`ezvpn_stop`] itself, nor block on a thread that might (post the event to
/// the UI thread asynchronously instead). The handle must still be passed to
/// [`ezvpn_stop`] after `ENDED`.
///
/// # Safety
/// - `config_json` must be a valid, NUL-terminated UTF-8 C string.
/// - `ctx` must remain valid for `on_event` until [`ezvpn_stop`] is called on
///   the returned handle, and `on_event` must be safe to call from any thread.
/// - `out_buf` must point to at least `out_len` writable bytes (may be null only
///   if `out_len` is 0).
/// - The returned pointer must be freed exactly once with [`ezvpn_stop`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ezvpn_start(
    config_json: *const c_char,
    on_event: Option<EzvpnEventCallback>,
    ctx: *mut c_void,
    out_buf: *mut c_char,
    out_len: usize,
) -> *mut EzvpnHandle {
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

    let target = on_event.map(|callback| EventTarget { callback, ctx });
    match start_inner(json, target) {
        Ok(handle) => Box::into_raw(Box::new(handle)),
        Err(msg) => {
            unsafe { write_cstr(out_buf, out_len, &msg) };
            ptr::null_mut()
        }
    }
}

fn start_inner(json: &str, target: Option<EventTarget>) -> Result<EzvpnHandle, String> {
    let cfg: FfiWinConfig =
        serde_json::from_str(json).map_err(|e| format!("invalid config JSON: {e}"))?;

    let server_fingerprint = crate::auth::parse_fingerprint(&cfg.server_fingerprint)
        .map_err(|e| format!("invalid server_fingerprint: {e:#}"))?;
    let client_key = crate::auth::ClientKey::from_secret_str(cfg.auth_key.trim())
        .map_err(|e| format!("invalid auth key: {e:#}"))?;

    let config = VpnClientConfig {
        server_node_id: cfg.server_node_id,
        server_fingerprint,
        client_key,
        routes: parse_routes::<Ipv4Net>(&cfg.routes, "IPv4 route")?,
        routes6: parse_routes::<Ipv6Net>(&cfg.routes6, "IPv6 route")?,
    };

    let exclude_direct_paths =
        parse_routes::<IpNet>(&cfg.exclude_direct_paths, "excluded direct-path network")?;
    let relay_config = RelayConfig::from_settings(
        &cfg.relay_urls,
        cfg.relay_auth_token,
        cfg.relay_quic_addr_discovery,
    )
    .map_err(|e| format!("{e:#}"))?;
    let instance = cfg.instance;
    let auto_reconnect = cfg.auto_reconnect;
    let max_attempts = cfg.max_reconnect_attempts.and_then(NonZeroU32::new);

    let shutdown = Arc::new(Notify::new());
    let shutdown_worker = Arc::clone(&shutdown);
    let stopped = Arc::new(Mutex::new(false));
    let stopped_worker = Arc::clone(&stopped);

    // The worker thread owns a dedicated multi-thread runtime and drives the
    // whole tunnel lifetime. Separate workers keep UDP receive/QUIC pacing from
    // being starved by TUN and route-management work; the workload is a handful
    // of hot tasks (TUN reader, QUIC driver, datagram writer), so a small fixed
    // pool suffices and avoids one-thread-per-core on the GUI client. Setup
    // success/failure is reported back over a one-shot channel so `ezvpn_start`
    // can surface a lock-held / offline error synchronously before returning;
    // after that the loop runs until shutdown.
    let (setup_tx, setup_rx) = mpsc::channel::<Result<ClientStatusHandle, String>>();

    let worker = thread::Builder::new()
        .name("ezvpn-tunnel".to_string())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = setup_tx.send(Err(format!("failed to build tokio runtime: {e}")));
                    return;
                }
            };

            // The session, up to the tunnel's teardown. A session that ran
            // hands back its endpoint, still open, for the close below, and
            // its client, for the single-instance lock it holds; a start
            // that failed has cleaned up after itself (bounded) and hands
            // back nothing.
            let session = runtime.block_on(async move {
                // The startup relay probe can outlast the start. What it
                // leaves running is kept in `closes` and waited for after the
                // endpoint's close, on every way out: the runtime ends with
                // the session.
                let closes = PendingCloses::new();
                let endpoint = match create_client_endpoint(
                    &relay_config,
                    &exclude_direct_paths,
                    &closes,
                )
                .await
                {
                    Ok(e) => e,
                    Err(e) => {
                        let _ = setup_tx.send(Err(format!("failed to create iroh endpoint: {e}")));
                        close_failed_start(None, &closes).await;
                        return None;
                    }
                };

                let client = match VpnClient::new(config, &instance) {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = setup_tx.send(Err(format!("failed to create VPN client: {e}")));
                        close_failed_start(Some(endpoint), &closes).await;
                        return None;
                    }
                };

                let status = client.status_handle();
                if let Some(target) = target {
                    status.set_events(Arc::new(move |event: &ClientEvent| {
                        let stopped = lock_ignoring_poison(&stopped_worker);
                        if *stopped {
                            return;
                        }
                        match event {
                            ClientEvent::Reconnecting(error) => {
                                target.emit(EZVPN_EVENT_RECONNECTING, Some(error))
                            }
                            ClientEvent::Connected => target.emit(EZVPN_EVENT_CONNECTED, None),
                            ClientEvent::Stopped(reason) => {
                                target.emit(EZVPN_EVENT_ENDED, reason.as_deref())
                            }
                        }
                    }));
                }

                // Hand the status handle back; setup is done from here on.
                if setup_tx.send(Ok(status.clone())).is_err() {
                    // The starter gave up (dropped the receiver); nothing to run.
                    close_failed_start(Some(endpoint), &closes).await;
                    return None;
                }

                // Race the run loop against the shutdown signal. When shutdown
                // wins, the run future is dropped here, which runs the
                // RouteGuard / TUN `Drop`s (removing routes, closing wintun)
                // before this block returns.
                tokio::select! {
                    result = run_client(&client, &endpoint, &relay_config, auto_reconnect, max_attempts) => {
                        // The loop ended on its own and has already torn the
                        // tunnel down: say so in the status and to `on_event`,
                        // or the app would read the last "disconnected" as a
                        // reconnect still on its way.
                        let reason = match result {
                            Ok(()) => {
                                log::info!("VPN client ended");
                                None
                            }
                            Err(e) => {
                                log::error!("VPN client exited: {e}");
                                Some(e.to_string())
                            }
                        };
                        status.set_stopped(reason);
                    }
                    _ = shutdown_worker.notified() => {
                        log::info!("Stop requested; tearing down tunnel");
                    }
                }

                Some((client, endpoint, closes))
            });
            let Some((client, endpoint, closes)) = session else {
                return;
            };

            // The tunnel is down. Close the endpoint so the server frees this
            // client's session now, then wait for what the startup relay
            // probe left running. `ezvpn_stop` joins this thread, so the wait
            // is bounded. The endpoint is dropped in there too, on the
            // runtime it lives on.
            let closed = runtime.block_on(async move {
                tokio::time::timeout(STOP_CLOSE_TIMEOUT, close_and_finish(&endpoint, &closes)).await
            });
            if closed.is_err() {
                log::warn!(
                    "Closing the endpoint took longer than {STOP_CLOSE_TIMEOUT:?}; cut short"
                );
            }
            // The runtime ends here, on this thread, and is not kept for a
            // slower close: the stop that dropped the run future left the
            // tunnel's tasks detached (`run_tunnel` aborts them only on its
            // own way out), and the TUN reader among them holds the wintun
            // adapter. Dropping the runtime waits for its workers, so every
            // task is gone, and the adapter and bypass routes with them,
            // before `ezvpn_stop` returns.
            drop(runtime);
            // Only now the single-instance lock: until here the old adapter
            // and routes were still there for another start of this instance
            // (from another thread or process) to run into.
            drop(client);
        })
        .map_err(|e| format!("failed to spawn tunnel thread: {e}"))?;

    match setup_rx.recv() {
        Ok(Ok(status)) => Ok(EzvpnHandle {
            worker: Some(worker),
            shutdown,
            status,
            stopped,
        }),
        Ok(Err(msg)) => {
            // Setup failed inside the worker; it has already returned.
            let _ = worker.join();
            Err(msg)
        }
        Err(_) => {
            // Worker died before reporting (e.g. panic in debug builds).
            let _ = worker.join();
            Err("tunnel thread exited before setup completed".to_string())
        }
    }
}

/// Drive the client, with or without auto-reconnect. Factored out so the
/// `select!` arm stays readable.
async fn run_client(
    client: &VpnClient,
    endpoint: &iroh::Endpoint,
    relay_config: &RelayConfig,
    auto_reconnect: bool,
    max_attempts: Option<NonZeroU32>,
) -> crate::error::VpnResult<()> {
    if auto_reconnect {
        client
            .run_with_reconnect(endpoint, relay_config, max_attempts)
            .await
    } else {
        client.connect(endpoint, relay_config).await
    }
}

/// Snapshot the live client status as JSON into `out_buf`.
///
/// Cheap enough to poll: the connection path (`connection`) and custom-relay
/// health (`custom_relays`) are left out — `connection` is `null` and
/// `custom_relays` empty — because the relay health check is an HTTP request.
/// Fetch those on demand with [`ezvpn_conn_path`].
///
/// Returns `1` on success (full JSON written), `0` if `out_buf` was too small
/// (the JSON is truncated; retry with a larger buffer), and `-1` for a null
/// handle. `out_buf` is always NUL-terminated when usable (non-null,
/// `out_len > 0`); the null-handle return writes an empty string.
///
/// # Safety
/// `handle` must be null (refused with `-1`) or a valid pointer returned by
/// [`ezvpn_start`] and not yet passed to [`ezvpn_stop`]. `out_buf` must point to
/// at least `out_len` writable bytes (may be null only if `out_len` is 0).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ezvpn_status(
    handle: *const EzvpnHandle,
    out_buf: *mut c_char,
    out_len: usize,
) -> c_int {
    if handle.is_null() {
        unsafe { write_cstr(out_buf, out_len, "") };
        return -1;
    }
    let handle = unsafe { &*handle };
    let json = match serde_json::to_string(&handle.status.snapshot_without_connection()) {
        Ok(j) => j,
        Err(e) => format!("{{\"error\":\"failed to serialize status: {e}\"}}"),
    };
    if unsafe { write_cstr(out_buf, out_len, &json) } {
        1
    } else {
        0
    }
}

/// Snapshot the live connection's iroh path(s) and custom-relay health as JSON
/// into `out_buf` — the same document as the Apple/Android `ezvpn_conn_path`:
///
/// ```json
/// { "paths": [
///     {"kind":"direct","display":"Direct 1.2.3.4:52186 (rtt 1ms)","selected":true},
///     {"kind":"relay","display":"Relay https://relay.example/ (rtt 42ms)","selected":false}
/// ], "custom_relays": [
///     {"url":"https://relay.example/","working":true,"error":null}
/// ] }
/// ```
///
/// A point-in-time snapshot for an on-demand "connection path" view, showing
/// every discovered path; `selected` marks the one iroh routes over. Both
/// arrays are empty while the tunnel is down. Probes each custom relay's
/// `/healthz`, so call it on demand, not on a polling timer.
///
/// Returns `1` on success (full JSON written), `0` if `out_buf` was too small
/// (the JSON is truncated; retry with a larger buffer), and `-1` for a null
/// handle. `out_buf` is always NUL-terminated when usable (non-null,
/// `out_len > 0`); the null-handle return writes an empty string.
///
/// # Safety
/// `handle` must be null (refused with `-1`) or a valid pointer returned by
/// [`ezvpn_start`] and not yet passed to [`ezvpn_stop`]. `out_buf` must point to
/// at least `out_len` writable bytes (may be null only if `out_len` is 0).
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
    // The relay health check is async HTTP. The worker thread's runtime is
    // busy driving the tunnel and can't be reused from here, so spin up a
    // short-lived runtime for this one snapshot. Called on demand from the
    // .NET side, never on a runtime worker, so this does not block the tunnel.
    let snapshot = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt.block_on(handle.status.connection_snapshot()),
        Err(e) => {
            let json = format!("{{\"error\":\"failed to build runtime: {e}\"}}");
            return if unsafe { write_cstr(out_buf, out_len, &json) } {
                1
            } else {
                0
            };
        }
    };
    let json = crate::ffi_common::conn_path_json(snapshot);
    if unsafe { write_cstr(out_buf, out_len, &json) } {
        1
    } else {
        0
    }
}

/// Stop the tunnel and free the handle.
///
/// Silences `on_event` (waiting out a callback in flight), signals the run
/// loop to stop and **waits** for the worker thread to finish its teardown
/// (routes removed, wintun adapter closed, single-instance lock released)
/// before returning, so a subsequent [`ezvpn_start`] for the same instance
/// does not race a half-released lock. It then waits up to 5 s for the
/// endpoint's graceful close; a close that takes longer (the network is
/// gone, say) is cut short. The session's runtime and tasks are gone once
/// this returns, and the lock is released last. After this call `handle` is
/// invalid and must not be used again. Passing null is a safe no-op.
///
/// # Safety
/// `handle` must be a valid pointer returned by [`ezvpn_start`] and not already
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ezvpn_stop(handle: *mut EzvpnHandle) {
    if handle.is_null() {
        return;
    }
    let mut handle = unsafe { Box::from_raw(handle) };
    *lock_ignoring_poison(&handle.stopped) = true;
    handle.shutdown.notify_one();
    if let Some(worker) = handle.worker.take() {
        let _ = worker.join();
    }
    // `handle` (Box) drops here, freeing the allocation.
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
    fn null_handle_is_refused() {
        let mut buf = vec![0x55 as c_char; 4];
        assert_eq!(
            unsafe { ezvpn_status(ptr::null(), buf.as_mut_ptr(), buf.len()) },
            -1
        );
        assert_eq!(cstr(&buf), "");
        let mut buf = vec![0x55 as c_char; 4];
        assert_eq!(
            unsafe { ezvpn_conn_path(ptr::null(), buf.as_mut_ptr(), buf.len()) },
            -1
        );
        assert_eq!(cstr(&buf), "");
        unsafe { ezvpn_stop(ptr::null_mut()) };
    }
}
