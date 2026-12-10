/*
 * ezvpn.h — C interface to ezvpn.dll for the native Windows client (ezvpn-windows).
 *
 * Build the DLL with build-windows.ps1 (produces dist/windows/ezvpn.dll and a
 * copy of this header). The .NET app P/Invokes these symbols; this header is the
 * authoritative ABI + JSON-shape reference.
 *
 * Unlike the Apple FFI (ios/ezvpn.h), which hands Rust an OS-created utun fd,
 * this DLL wraps the desktop VpnClient: it creates and owns the wintun adapter
 * and the routing table itself. The host process must therefore run ELEVATED
 * (in ezvpn-windows, its LocalSystem EzvpnService), and wintun.dll (from https://www.wintun.net/) must sit next
 * to ezvpn.dll or on PATH.
 *
 * Lifecycle:
 *
 *   1. ezvpn_init_logging()                       (optional; once at startup)
 *   2. ezvpn_start(configJson, on_event, ctx, buf, len) -> handle (or NULL on
 *        setup error; on error `buf` holds the error message). Returns once the
 *        client has STARTED, not once it has CONNECTED; on_event reports
 *        CONNECTED, RECONNECTING and the final ENDED as they happen.
 *   3. ezvpn_status(handle, buf, len)             (poll for live details)
 *      ezvpn_conn_path(handle, buf, len)          (on demand: paths + relay health)
 *   4. ezvpn_stop(handle)                          (stops the tunnel, waits for
 *        route/adapter teardown, frees the handle)
 *
 * All functions are NULL-safe and never unwind into .NET (release builds are
 * panic = "abort", so a panic terminates the host process instead).
 *
 * The DLL is not made to be unloaded: keep it loaded for the life of the
 * process (no FreeLibrary). Helper threads of the wintun reader can outlive
 * ezvpn_stop for a moment.
 */
#ifndef EZVPN_H
#define EZVPN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque session handle. Created by ezvpn_start, freed by ezvpn_stop. */
typedef struct EzvpnHandle EzvpnHandle;

/*
 * ezvpn_start event codes, passed to the on_event callback.
 *
 * RECONNECTING : a connection attempt failed, or the session was lost, and the
 *                run loop will try again; message is the error. Poll
 *                ezvpn_status for the attempt count and the next try's countdown.
 * CONNECTED    : the tunnel is up (first connection or a reconnect); message
 *                is NULL.
 * ENDED        : final. The run loop has ended and will not try again —
 *                retries used up ("Gave up after N reconnect attempt(s): ..."),
 *                a non-recoverable error (e.g. rejected authentication), or a
 *                lost session with auto_reconnect off. message is the reason, or
 *                NULL for an end without an error. The tunnel is already torn
 *                down; the handle must still be passed to ezvpn_stop.
 */
#define EZVPN_EVENT_RECONNECTING 1
#define EZVPN_EVENT_CONNECTED    2
#define EZVPN_EVENT_ENDED        3

/*
 * Event callback for ezvpn_start. ctx is the caller's pointer, passed back
 * verbatim; event is an EZVPN_EVENT_* code; message is NUL-terminated and valid
 * only for the duration of the call, or NULL. Called from library threads.
 */
typedef void (*ezvpn_event_cb)(void *ctx, int event, const char *message);

/*
 * Initialize logging (stderr). Honors RUST_LOG, defaults to
 * "info,iroh=warn,tracing=warn". Idempotent; safe to call more than once.
 */
void ezvpn_init_logging(void);

/*
 * The VPN protocol version this library speaks. A client connects to a server
 * only when the two match; show it next to the core version so the user can
 * compare it with what `ezvpn --version` prints on the server, e.g.
 * "0.0.77 (protocol 8)".
 */
uint16_t ezvpn_protocol_version(void);

/*
 * Generate a fresh client authentication keypair.
 *
 * out_buf/out_len : caller buffer. On success receives
 *   {"created":"<UTC>","public_key_id":"mldsa87-id:...",
 *    "secret_key":"mldsa87-sec:..."}
 *   Store the secret key and pass it back as the config's auth_key; show the
 *   public key ID (never a secret) so the user can add it to the server's
 *   authorized-clients file. The document fits in 512 bytes.
 *
 * Returns 1 on success, 0 if out_buf is too small or key generation failed
 * (system RNG unavailable, in which case out_buf holds the error message).
 * On the too-small return out_buf holds a TRUNCATED PREFIX OF THE DOCUMENT,
 * secret-key material included — zero the buffer before retrying with a larger
 * one so no partial secret is left in memory.
 */
int ezvpn_generate_client_key(char *out_buf, size_t out_len);

/*
 * ezvpn_client_public_key_id's return values for text that is not a secret
 * key: one that was mistyped (it has a secret key's shape, and its checksum
 * does not match), and anything else (another prefix, characters that are not
 * base64url or not UTF-8, or another length).
 */
#define EZVPN_SECRET_KEY_MISTYPED 2
#define EZVPN_SECRET_KEY_MALFORMED 3

/*
 * Derive the public key ID ("mldsa87-id:...") of a stored secret key, so
 * the GUI can display it without persisting it separately: this is also the
 * validator for a pasted key. The secret is trimmed first.
 *
 * secret_key : NUL-terminated "mldsa87-sec:..." token.
 * out_buf/out_len : receives the public key ID or a message. Always
 *   NUL-terminated.
 *
 * Returns
 *   1  with the public key ID (81 bytes: give it 128) in out_buf;
 *   EZVPN_SECRET_KEY_MISTYPED or EZVPN_SECRET_KEY_MALFORMED  for text that is
 *      not a key, with a message in out_buf that repeats nothing of it. The
 *      return value alone says which, whatever fits in out_buf;
 *   0  for anything else, none of which says the secret is not a key: a null
 *      secret_key, the key library failing on a well-formed key (each with a
 *      message in out_buf), or an out_buf too small for the ID, which then
 *      holds the truncated ID — no diagnostic text — so retry with a larger
 *      buffer. Never drop a stored key over a 0.
 */
int ezvpn_client_public_key_id(const char *secret_key, char *out_buf, size_t out_len);

/*
 * Start the VPN client and its (optionally reconnecting) run loop.
 *
 * config_json : NUL-terminated UTF-8 JSON, e.g.
 *   {"server_node_id":"<id>","server_fingerprint":"SHA384:...",
 *    "auth_key":"mldsa87-sec:...",
 *    "relay_urls":[],"relay_auth_token":null,
 *    "relay_quic_addr_discovery":null,
 *    "routes":["10.0.0.0/8"],"routes6":["fd00::/8"],
 *    "instance":"default","auto_reconnect":true,"max_reconnect_attempts":null}
 *   auth_key is the client's ML-DSA-87 secret key; its public key ID
 *   ("mldsa87-id:...", from ezvpn_client_public_key_id) must be in the
 *   server's authorized-clients file, while the handshake sends the full
 *   public key ("mldsa87-pub:...") with its proof. server_fingerprint is the
 *   fingerprint of the server's authentication key, as the server logs it at
 *   startup: the server has to prove that key on every connection before the
 *   client sends it anything, its own key included. Both and server_node_id
 *   are required;
 *   max_reconnect_attempts may be null. relay_urls, relay_auth_token,
 *   relay_quic_addr_discovery, routes, routes6, exclude_direct_paths,
 *   instance, and auto_reconnect are optional.
 *   relay_auth_token is the shared bearer token sent to the custom relays as
 *   "Authorization: Bearer <token>"; it is valid ONLY together with relay_urls
 *   and is rejected with the default relays.
 *   relay_quic_addr_discovery says whether the custom relays serve QUIC
 *   address discovery, all of them or none (absent or null: true). Pass false
 *   for relays behind a Cloudflare Tunnel or another HTTP-only front, which
 *   otherwise delay each start by up to 3 s. Like the token, it is valid ONLY
 *   together with relay_urls, whichever value it has.
 *   routes/routes6 are the split-tunnel prefixes routed through the tunnel; the
 *   server's advertised gateway host prefix is always routed in addition.
 *   exclude_direct_paths lists networks (CIDR strings, e.g. "100.64.0.0/10")
 *   whose server addresses path selection skips as direct paths, to keep
 *   the tunnel off another VPN; it moves to another direct path or the relay.
 *   A preference, not a block: with no allowed path at all, the current one
 *   is kept.
 * on_event/ctx : optional (on_event may be NULL) state-change callback, see
 *   EZVPN_EVENT_*. No event is delivered once ezvpn_stop has been called: it
 *   waits for a callback already in progress, so the callback must not call
 *   ezvpn_stop itself nor block on a thread that might — post the event to the
 *   UI thread asynchronously. ctx must stay valid until ezvpn_stop.
 * out_buf/out_len : caller buffer. On failure receives the error message
 *   (always NUL-terminated; may be truncated to fit). Untouched contents on
 *   success are irrelevant — read status via ezvpn_status.
 *
 * Returns a non-NULL handle once setup (iroh endpoint online + single-instance
 * lock acquired) succeeds; the tunnel then runs in the background until
 * ezvpn_stop, or until the run loop ends on its own (ENDED). Returns NULL on a
 * setup failure (bad config, offline endpoint, or another instance already
 * running). A non-NULL return means STARTED, not CONNECTED — wait for the
 * CONNECTED event (or state == "connected" in ezvpn_status).
 */
EzvpnHandle *ezvpn_start(const char *config_json, ezvpn_event_cb on_event, void *ctx,
                         char *out_buf, size_t out_len);

/*
 * Snapshot the live client status as JSON into out_buf. This is the serialized
 * client StatusSnapshot (the same one `ezvpn client status` prints), e.g.:
 *   {"role":"client","instance":"default","state":"connected",
 *    "server_node_id":"<id>","device_id":"...","connected_since_secs":42,
 *    "mode":"dual-stack","assigned_ip":"10.0.0.2","network":"10.0.0.1/32",
 *    "gateway":"10.0.0.1","assigned_ip6":"fd00::2","network6":"fd00::1/128",
 *    "gateway6":"fd00::1","mtu":1280,
 *    "routes":["10.0.0.1/32"],"routes6":["fd00::1/128"],
 *    "connection":null,"custom_relays":[],"bypass_addrs":[]}
 * `state` is "disconnected" while connecting/reconnecting, "connected" once
 * the handshake succeeds, and "stopped" once the run loop has ended for good,
 * with stop_reason the same text as the ENDED event (null otherwise, or for an
 * end without an error). Per-family fields are null when unassigned. While
 * down, failed_attempts (consecutive failures in the current outage),
 * last_error, and next_attempt_secs (seconds until the reconnect loop tries
 * again; 0 while an attempt is in progress, null when none is pending) say how
 * far the retry loop has got — a backoff step can be up to 60s once a long
 * outage has pushed it to the cap.
 *
 * Cheap enough to poll: connection is always null and custom_relays always
 * empty here, because the relay health check is an HTTP request. Fetch the
 * paths and relay health on demand with ezvpn_conn_path.
 *
 * Returns 1 on success (full JSON written), 0 if out_buf was too small (the JSON
 * is truncated; retry larger), and -1 for a NULL handle. out_buf is always
 * NUL-terminated when usable (non-NULL, out_len > 0); the NULL-handle return
 * writes an empty string.
 */
int ezvpn_status(const EzvpnHandle *handle, char *out_buf, size_t out_len);

/*
 * Snapshot how the running tunnel reaches the server, as JSON into out_buf —
 * the same document as the Apple/Android ezvpn_conn_path, for an on-demand
 * "connection path" view:
 *   {"paths":[
 *      {"kind":"direct","display":"Direct 1.2.3.4:52186 (rtt 1ms)","selected":true},
 *      {"kind":"relay","display":"Relay https://relay.example/ (rtt 42ms)","selected":false}],
 *    "custom_relays":[{"url":"https://relay.example/","working":true,"error":null}]}
 * paths lists every discovered path; kind is "direct", "relay", or "other"
 * (forward-compatible catch-all), and selected marks the one iroh routes over
 * right now. Both arrays are empty while the tunnel is down.
 *
 * custom_relays reports each configured custom relay's health from a GET of its
 * /healthz endpoint, made (in parallel) by this call. working is true on a 2xx,
 * false when unreachable/timed-out/non-2xx, and null if the check could not
 * run; error carries the failure detail. The array is empty with the default
 * relays. /healthz is unauthenticated: it confirms the relay is up, not that a
 * relay_auth_token is accepted. Because of these requests, call this on user
 * demand, not on a polling timer.
 *
 * Returns 1 on success (full JSON written), 0 if out_buf was too small (the JSON
 * is truncated; retry larger), and -1 for a NULL handle. out_buf is always
 * NUL-terminated when usable (non-NULL, out_len > 0); the NULL-handle return
 * writes an empty string.
 */
int ezvpn_conn_path(const EzvpnHandle *handle, char *out_buf, size_t out_len);

/*
 * Stop the tunnel and free the handle. Signals the run loop to stop and WAITS
 * for the worker to finish teardown (routes removed, wintun adapter closed,
 * single-instance lock released) before returning, so a subsequent ezvpn_start
 * for the same instance does not race a half-released lock. It then waits up
 * to 5 s for the endpoint's graceful close; a close that takes longer (the
 * network is gone, say) is cut short. The lock is released last, once the
 * adapter and routes are gone. After this call the handle is invalid. Passing
 * NULL is a safe no-op.
 */
void ezvpn_stop(EzvpnHandle *handle);

#ifdef __cplusplus
}
#endif

#endif /* EZVPN_H */
