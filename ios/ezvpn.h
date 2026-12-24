/*
 * ezvpn.h — C interface to libezvpn for Apple Network Extension app extensions.
 *
 * Build the library with ./build-apple.sh (produces
 * dist/apple/libezvpn.xcframework, which embeds a copy of this header).
 *
 * Lifecycle (call from your NEPacketTunnelProvider):
 *
 *   1. ezvpn_connect(configJson, cancel, buf, len) -> handle (or NULL on error)
 *        Retries while the server is unreachable; ezvpn_connect_cancel(cancel)
 *        from stopTunnel ends it. On success `buf` holds the network-config
 *        JSON; use it to build NEPacketTunnelNetworkSettings, then
 *        setTunnelNetworkSettings. On error `buf` holds the error message.
 *   2. ezvpn_run(handle, utunFd, onEvent, ctx) -> 0 on success, -1 on error
 *        Pass the utun file descriptor obtained after the settings apply.
 *        A lost session is reconnected in place; onEvent reports progress
 *        (reasserting) and the final end or a needed reconfigure.
 *   3. ezvpn_suspend(handle)                (optional: device going to sleep)
 *   4. ezvpn_stop(handle)                   (in stopTunnel / on teardown)
 *
 * All functions are NULL-safe and never unwind into Swift.
 */
#ifndef EZVPN_H
#define EZVPN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque session handle. Created by ezvpn_connect, freed by ezvpn_stop. */
typedef struct EzvpnHandle EzvpnHandle;

/*
 * Opaque cancel for an ezvpn_connect in progress. Created by
 * ezvpn_connect_cancel_new, freed by ezvpn_connect_cancel_free.
 */
typedef struct EzvpnConnectCancel EzvpnConnectCancel;

/*
 * Initialize logging (stderr -> unified log / Console). Honors RUST_LOG,
 * defaults to "info". Idempotent; safe to call more than once.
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
 *   Store the secret key in the keychain and pass it back as the config's
 *   auth_key; show the public key ID (never a secret) so the user can add it
 *   to the server's authorized-clients file. The document fits in 512 bytes.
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
 * the app can display it without persisting it separately: this is also the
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

/* A cancel to pass to ezvpn_connect. Free it once that connect has returned. */
EzvpnConnectCancel *ezvpn_connect_cancel_new(void);

/*
 * End the ezvpn_connect given `cancel`: its backoff wait or the attempt in
 * flight; it then returns NULL with "Connect cancelled". Callable from any
 * thread while that connect blocks, and more than once. NULL is a no-op.
 */
void ezvpn_connect_cancel(const EzvpnConnectCancel *cancel);

/*
 * Free a cancel: once, after the ezvpn_connect it was given to has returned
 * and no ezvpn_connect_cancel on it is still running. NULL is a no-op.
 */
void ezvpn_connect_cancel_free(EzvpnConnectCancel *cancel);

/*
 * Connect to the server and perform the handshake.
 *
 * Once the endpoint is up, a recoverable failure (the server down or not up
 * yet) is retried with backoff, as the desktop client retries its first
 * attempt, so this blocks until the connect succeeds, fails for good (a
 * refused key, a bad config), or `cancel` is cancelled. An endpoint that
 * cannot start (it never comes online: no network, no relay reachable) fails
 * at once, as on the desktop: a caller starting before the device has a
 * network waits for one itself. `cancel` may be NULL, but then
 * nothing can end the retries; keep it alive until this returns.
 *
 * config_json : NUL-terminated UTF-8 JSON, e.g.
 *   {"server_node_id":"<id>","server_fingerprint":"SHA384:...",
 *    "auth_key":"mldsa87-sec:...",
 *    "relay_urls":[],"relay_auth_token":null,
 *    "relay_quic_addr_discovery":null,
 *    "routes":["10.0.0.0/8"],"routes6":["fd00::/8"]}
 *   auth_key is the client's ML-DSA-87 secret key; its public key ID
 *   ("mldsa87-id:...", from ezvpn_client_public_key_id) must be in the
 *   server's authorized-clients file, while the handshake sends the full
 *   public key ("mldsa87-pub:...") with its proof. server_fingerprint is the
 *   fingerprint of the server's authentication key, as the server logs it at
 *   startup: the server has to prove that key on every connection before the
 *   client sends it anything, its own key included. Both and server_node_id
 *   are required;
 *   relay_urls, relay_auth_token, relay_quic_addr_discovery, routes, routes6,
 *   exclude_direct_paths, and suspend_when_idle are optional.
 *   An optional "dns_proxy" object is accepted only by the Android build (the
 *   in-tunnel split-DNS forwarder, see docs/Android-App.md); Apple callers
 *   must not send it.
 *   relay_auth_token is the shared bearer token sent to the custom relays as
 *   "Authorization: Bearer <token>"; it is valid ONLY together with relay_urls
 *   and is rejected with the default relays.
 *   relay_quic_addr_discovery says whether the custom relays serve QUIC
 *   address discovery, all of them or none (absent or null: true). Pass false
 *   for relays behind a Cloudflare Tunnel or another HTTP-only front, which
 *   otherwise delay each connect by up to 3 s. Like the token, it is valid
 *   ONLY together with relay_urls, whichever value it has.
 *   routes/routes6 are the split-tunnel prefixes; they are used to compute which
 *   server underlay addresses overlap and must be excluded from the tunnel.
 *   Only global-scope (public) addresses are ever excluded; the server's
 *   private/LAN addresses stay tunneled (the app must refuse to start when a
 *   routed prefix overlaps the local network, so they are unreachable
 *   off-tunnel anyway, and excluding them would blackhole tunnel destinations
 *   that share the server's LAN address, e.g. a DNS server on the VPN host).
 *   exclude_direct_paths lists networks (CIDR strings, e.g. "100.64.0.0/10")
 *   whose server addresses path selection skips as direct paths, to keep
 *   the tunnel off another VPN; it moves to another direct path or the relay.
 *   A preference, not a block: with no allowed path at all, the current one
 *   is kept.
 *   suspend_when_idle (absent: false) suspends the session while nothing uses
 *   the tunnel: after 2 min without traffic, or 5 s once ezvpn_suspend has been
 *   called, the connection and its sockets are closed and nothing runs any
 *   more. The next packet the device sends into the tunnel opens a new
 *   connection, which costs it a second or two, and the interface settings
 *   stay as they are. No event reports either; one follows only if the server
 *   cannot be reached then. Multicast, broadcast and link-local packets do not
 *   count as use. A suspended device cannot be reached from the server's side.
 * out_buf/out_len : caller buffer. On success receives the network-config JSON
 *   (per-family fields are null when that family was not assigned):
 *   {"assigned_ip":"10.0.0.2","netmask":"255.255.255.255","gateway":"10.0.0.1",
 *    "assigned_ip6":"fd00::2","prefix_len6":128,"gateway6":"fd00::1","mtu":1280,
 *    "excluded_routes":["192.168.1.5/32"],"excluded_routes6":[]}
 *   netmask/prefix_len6 are host masks (the server advertises only its own
 *   host prefix, not the VPN subnet); the extension must add gateway/gateway6
 *   as included /32 + /128 routes alongside its split-tunnel routes.
 *   On failure receives an error message. Always NUL-terminated.
 *   If out_buf is too small to hold the full network-config JSON, this is
 *   treated as a failure (returns NULL, no handle leaked) — retry with a larger
 *   buffer. (Error messages may still be truncated to fit.)
 *
 * Returns a non-NULL handle on success, NULL on failure.
 */
EzvpnHandle *ezvpn_connect(const char *config_json, const EzvpnConnectCancel *cancel,
                           char *out_buf, size_t out_len);

/*
 * Events reported by ezvpn_run's callback. RECONNECTING and RECONNECTED may
 * repeat; ENDED and RECONFIGURE are final (the loop is over, but the handle
 * must still be passed to ezvpn_stop).
 *
 *   RECONNECTING  the session was lost (server restart, heartbeat or idle
 *                 timeout) or a reconnect attempt failed; retrying with
 *                 backoff. message = reason.
 *   RECONNECTED   a new session is up with unchanged network settings; the
 *                 tunnel carries traffic again. message = NULL.
 *   ENDED         the tunnel ended for good (e.g. authentication rejected).
 *                 message = reason, or NULL for a clean end.
 *   RECONFIGURE   the server handed back different network settings (e.g. a
 *                 restarted server re-allocated the address): the applied
 *                 settings are stale; ezvpn_stop and connect afresh.
 *                 message = the change.
 */
#define EZVPN_EVENT_RECONNECTING 1
#define EZVPN_EVENT_RECONNECTED  2
#define EZVPN_EVENT_ENDED        3
#define EZVPN_EVENT_RECONFIGURE  4

/*
 * Called on a library thread for each ezvpn_run event. `ctx` is the pointer
 * given to ezvpn_run; `message` is valid only during the call, or NULL. Never
 * called once ezvpn_stop has returned: ezvpn_stop waits for a callback in
 * progress, so the callback must not call ezvpn_stop itself (dispatch it to
 * another queue).
 */
typedef void (*ezvpn_event_cb)(void *ctx, int event, const char *message);

/*
 * Start the tunnel data loop on the given utun fd. The library dups the fd
 * synchronously before returning, so the caller may close its own copy as soon
 * as this returns. Returns 0 on success, -1 on error (NULL handle, no pending
 * session, fd dup failure, or already running).
 *
 * A lost session is reconnected in place on the same fd for as long as the
 * handle runs. on_event may be NULL. When set, `ctx` must stay valid until
 * ezvpn_stop is called on this handle.
 */
int ezvpn_run(EzvpnHandle *handle, int tun_fd, ezvpn_event_cb on_event, void *ctx);

/*
 * Snapshot the live connection's iroh path(s) as JSON into out_buf, mirroring
 * `ezvpn client status`:
 *   {"paths":[
 *     {"kind":"direct","display":"Direct 1.2.3.4:52186 (rtt 1ms)","selected":true},
 *     {"kind":"relay","display":"Relay https://relay.example/ (rtt 42ms)","selected":false}],
 *   "custom_relays":[{"url":"https://relay.example/","working":true,"error":null}],
 *   "suspended":false}
 * A point-in-time snapshot of how the client currently reaches the server,
 * showing ALL discovered paths (not just the selected one). kind is "direct",
 * "relay", or "other" (forward-compatible catch-all); selected marks the path
 * iroh routes over right now. The paths array is EMPTY while the connection is
 * down, so only offer this while the tunnel is up. suspended is true when that
 * is because nothing uses the tunnel (suspend_when_idle); the relays are then
 * not checked.
 *
 * custom_relays reports each configured custom relay's health from an on-demand
 * GET of its /healthz endpoint (checked in parallel, only when this snapshot is
 * requested). working is true on a 2xx, false when unreachable/timed-out/non-2xx,
 * and null if the check could not run; error carries the failure detail. The
 * array is empty when the default relays are used. /healthz is unauthenticated:
 * it confirms the relay is up, not that a relay_auth_token is accepted.
 *
 * Returns 1 on success (full JSON written), 0 if out_buf was too small (the
 * JSON is truncated; retry larger), and -1 for a NULL handle. out_buf is always
 * NUL-terminated when usable (non-NULL, out_len > 0); the NULL-handle return
 * writes an empty string.
 */
int ezvpn_conn_path(const EzvpnHandle *handle, char *out_buf, size_t out_len);

/*
 * Say that nobody is waiting for the tunnel: the device is going to sleep, or
 * no route leads into the tunnel any more. With suspend_when_idle the session
 * is then suspended once the tunnel has carried nothing for 5 s, instead of
 * 2 min, until it is used again. Returns at once. A no-op without
 * suspend_when_idle and for a NULL handle.
 */
void ezvpn_suspend(const EzvpnHandle *handle);

/*
 * Stop the tunnel and free the handle. After this call the handle is invalid.
 * Passing NULL is a safe no-op.
 */
void ezvpn_stop(EzvpnHandle *handle);

#ifdef __cplusplus
}
#endif

#endif /* EZVPN_H */
