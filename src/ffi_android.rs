//! JNI surface for the Android app (`../ezvpn-android`).
//!
//! Kotlin reaches native code only through JNI, so this module exposes the
//! fd-based lifecycle of [`crate::ffi`] as the `external fun`s of one Kotlin
//! object, `dev.flexaccess.ezvpn.EzvpnNative` — the symbol names below encode
//! that class, and renaming it on either side breaks the link at load time. It
//! adds nothing of its own to the tunnel: every entry point converts Java
//! strings, calls the same safe Rust the C ABI calls ([`connect_inner`],
//! [`EzvpnHandle`]'s methods), and converts the result back. The JSON shapes
//! are the ones `ios/ezvpn.h` documents, plus the Android-only `dns_proxy`
//! config object (see [`crate::tunnel::dns_proxy`]).
//!
//! The `VpnService` plays the part the `NEPacketTunnelProvider` plays on Apple
//! platforms: it owns the tun interface, addresses, routes and MTU
//! (`VpnService.Builder`), calls `connect` to learn the assigned addresses and
//! the bypass set, `establish()`es the interface, then hands the fd to `run`.
//!
//! A lost session is reconnected in place, as on Apple platforms. Where the C
//! ABI reports that through a callback, this surface keeps the latest event
//! for the service to poll with `state` from its session thread: no native
//! thread ever calls into the JVM, and every call on a handle comes from that
//! one thread.
//!
//! Failures throw `java.lang.IllegalStateException` carrying the message the C
//! ABI would write to its buffer. Handles cross as `jlong` (the raw
//! `*mut AndroidSession`). As with the C ABI, `stop` must be called exactly
//! once per successful `connect`, and never concurrently with another call on
//! the same handle — the app's service serializes them.
//!
//! Never unwinds into the JVM: jni's `with_env` catches a panic and the error
//! policy below turns it into an exception (and the release profile is
//! `panic = "abort"` anyway).

use std::ffi::c_void;
use std::sync::{Arc, Mutex};

use jni::errors::ErrorPolicy;
use jni::objects::{JClass, JObject, JString};
use jni::strings::JNIString;
use jni::sys::{jint, jlong, jstring};
use jni::{Env, EnvUnowned, jni_str};
use serde_json::json;

use crate::error::{VpnError, VpnResult};
use crate::ffi::{ExitHook, EzvpnHandle, connect_inner};
use crate::ffi_common::lock_ignoring_poison;
use crate::tunnel::mobile::{ConnectCancel, SessionEvent, SessionEvents};

/// Whether `init` has registered the app context. Held across the check, the
/// registration and the update, so two concurrent `init`s cannot both reach
/// ndk-context's unsynchronized global write (which also panics on a second
/// registration); later calls are no-ops.
static ANDROID_CONTEXT: Mutex<bool> = Mutex::new(false);

/// One session as the Kotlin side holds it: the shared handle, the
/// network-config JSON its connect returned, and the run loop's state.
struct AndroidSession {
    handle: Box<EzvpnHandle>,
    network_config: String,
    state: Arc<Mutex<RunState>>,
}

/// What `state` reports: the run loop's latest event.
#[derive(Clone, Debug, PartialEq)]
enum RunState {
    /// Connected and not yet running, or running with traffic flowing.
    Up,
    /// The session was lost and the core is reconnecting in place.
    Reconnecting(String),
    /// The loop ended for good; `None` for a clean end.
    Ended(Option<String>),
    /// The server handed back different network settings: the interface is
    /// stale, so the service stops this handle and connects afresh.
    Reconfigure(String),
}

impl RunState {
    fn to_json(&self) -> String {
        let (state, message) = match self {
            RunState::Up => ("up", None),
            RunState::Reconnecting(m) => ("reconnecting", Some(m.as_str())),
            RunState::Ended(m) => ("ended", m.as_deref()),
            RunState::Reconfigure(m) => ("reconfigure", Some(m.as_str())),
        };
        json!({ "state": state, "message": message }).to_string()
    }

    /// The state a finished run loop leaves behind.
    fn from_exit(result: &VpnResult<()>) -> Self {
        match result {
            Ok(()) => RunState::Ended(None),
            Err(e @ VpnError::ServerConfigChanged(_)) => RunState::Reconfigure(e.to_string()),
            Err(e) => RunState::Ended(Some(e.to_string())),
        }
    }

    /// The state after a reconnect-loop event.
    fn from_event(event: SessionEvent) -> Self {
        match event {
            SessionEvent::Reconnecting(reason) => RunState::Reconnecting(reason),
            SessionEvent::Reconnected => RunState::Up,
        }
    }
}

/// A native method's failure: the message for the Kotlin side, or a JNI error.
#[derive(Debug)]
enum NativeError {
    Failed(String),
    Jni(jni::errors::Error),
}

impl std::fmt::Display for NativeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NativeError::Failed(message) => f.write_str(message),
            NativeError::Jni(e) => write!(f, "JNI error: {e}"),
        }
    }
}

impl std::error::Error for NativeError {}

impl From<jni::errors::Error> for NativeError {
    fn from(e: jni::errors::Error) -> Self {
        NativeError::Jni(e)
    }
}

impl From<String> for NativeError {
    fn from(message: String) -> Self {
        NativeError::Failed(message)
    }
}

type NativeResult<T> = Result<T, NativeError>;

/// A `jstring` return value, `null` by default — what a method that threw
/// returns.
struct RawString(jstring);

impl Default for RawString {
    fn default() -> Self {
        RawString(std::ptr::null_mut())
    }
}

/// Throw `IllegalStateException(message)` for any error, and for a panic,
/// then return the type's default (`0`, `null`).
struct ThrowIllegalState;

impl<T: Default> ErrorPolicy<T, NativeError> for ThrowIllegalState {
    type Captures<'unowned_env_local: 'native_method, 'native_method> = ();

    fn on_error<'unowned_env_local: 'native_method, 'native_method>(
        env: &mut Env<'unowned_env_local>,
        _cap: &mut Self::Captures<'unowned_env_local, 'native_method>,
        err: NativeError,
    ) -> jni::errors::Result<T> {
        throw(env, &err.to_string());
        Ok(T::default())
    }

    fn on_panic<'unowned_env_local: 'native_method, 'native_method>(
        env: &mut Env<'unowned_env_local>,
        _cap: &mut Self::Captures<'unowned_env_local, 'native_method>,
        payload: Box<dyn std::any::Any + Send + 'static>,
    ) -> jni::errors::Result<T> {
        let message = payload
            .downcast_ref::<&'static str>()
            .map(|s| (*s).to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "non-string panic payload".to_string());
        throw(env, &format!("ezvpn panicked: {message}"));
        Ok(T::default())
    }
}

/// Throw `IllegalStateException(message)`, unless an exception is already
/// pending (that one reaches Kotlin instead).
fn throw(env: &mut Env<'_>, message: &str) {
    if env.exception_check() {
        return;
    }
    match env.throw_new(
        jni_str!("java/lang/IllegalStateException"),
        JNIString::new(message),
    ) {
        // jni reports the exception it just threw as pending: that is success.
        Ok(()) | Err(jni::errors::Error::JavaException) => {}
        Err(e) => log::error!("cannot throw IllegalStateException({message}): {e}"),
    }
}

/// `init(context: Context)`: one-time process setup, from
/// `Application.onCreate` before anything else. Routes `log` output to logcat
/// (tag `ezvpn`; stderr is discarded on Android) and registers the JVM and
/// application context with `ndk-context`, which iroh's dependencies
/// (hickory's system DNS lookup, netwatch's interface enumeration) use to
/// reach `ConnectivityManager` — without it the first connect aborts the
/// process. Idempotent.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_flexaccess_ezvpn_EzvpnNative_init<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    context: JObject<'caller>,
) {
    unowned_env
        .with_env(|env| -> NativeResult<()> {
            let filter = std::env::var("RUST_LOG")
                .unwrap_or_else(|_| crate::logging::DEFAULT_LOG_FILTER.to_string());
            android_logger::init_once(
                android_logger::Config::default()
                    .with_max_level(log::LevelFilter::Trace)
                    .with_tag("ezvpn")
                    .with_filter(android_logger::FilterBuilder::new().parse(&filter).build()),
            );
            // A panic while holding it aborts the process (panic = "abort"),
            // so a poisoned lock never holds a half-done registration.
            let mut registered = lock_ignoring_poison(&ANDROID_CONTEXT);
            if *registered {
                return Ok(());
            }
            let vm = env.get_java_vm()?;
            // The global ref must outlive every later JNI call through
            // ndk-context, i.e. the process: leak it on purpose.
            let context = env.new_global_ref(&context)?.into_raw();
            // SAFETY: both pointers are valid for the life of the process (the
            // JVM's by construction, the context's through the leaked global
            // ref), and the lock held since the check makes this the only
            // registration.
            unsafe {
                ndk_context::initialize_android_context(
                    vm.get_raw().cast::<c_void>(),
                    context.cast::<c_void>(),
                )
            };
            *registered = true;
            Ok(())
        })
        .resolve::<ThrowIllegalState>()
}

/// `protocolVersion(): Int` — the VPN protocol version this library speaks
/// (`ezvpn_protocol_version`), shown next to the core version so the user can
/// match it against the server's `ezvpn --version`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_flexaccess_ezvpn_EzvpnNative_protocolVersion<'caller>(
    _unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> jint {
    jint::from(crate::tunnel::signaling::VPN_PROTOCOL_VERSION)
}

/// `generateClientKey(): String` — the
/// `{"created":…,"public_key_id":…,"secret_key":…}` document.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_flexaccess_ezvpn_EzvpnNative_generateClientKey<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> jstring {
    unowned_env
        .with_env(|env| -> NativeResult<RawString> {
            let json = crate::ffi_common::generate_client_key_json()?;
            new_string(env, &json)
        })
        .resolve::<ThrowIllegalState>()
        .0
}

/// `clientPublicKeyId(secret: String): String` — what the core makes of a
/// secret key, trimmed first, which makes this the validator for a pasted
/// key too: `{"public_key_id":"mldsa87-id:…"}`, or `{"refused":"mistyped"}`
/// (a secret key's shape whose checksum does not match) or
/// `{"refused":"malformed"}` (not a secret key) for text that is not a key.
/// Throws only when the key library fails on a well-formed key, which says
/// nothing about the key.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_flexaccess_ezvpn_EzvpnNative_clientPublicKeyId<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    secret: JString<'caller>,
) -> jstring {
    unowned_env
        .with_env(|env| -> NativeResult<RawString> {
            let secret = get_string(env, &secret, "secret")?;
            let document = crate::ffi_common::client_public_key_id_json(&secret)?;
            new_string(env, &document)
        })
        .resolve::<ThrowIllegalState>()
        .0
}

/// `connectCancelNew(): Long` — a cancel to pass to `connect`. Free it with
/// `connectCancelFree` once that connect has returned.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_flexaccess_ezvpn_EzvpnNative_connectCancelNew<'caller>(
    _unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> jlong {
    Box::into_raw(Box::new(ConnectCancel::default())) as jlong
}

/// `connectCancel(cancel: Long)` — end the `connect` given `cancel`: its
/// backoff wait or the attempt in flight; that call then throws "Connect
/// cancelled". Callable from any thread, and more than once. `0` is a no-op.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_flexaccess_ezvpn_EzvpnNative_connectCancel<'caller>(
    _unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    cancel: jlong,
) {
    if let Some(cancel) = cancel_ref(cancel) {
        cancel.cancel();
    }
}

/// `connectCancelFree(cancel: Long)` — free a cancel, once its `connect` has
/// returned and no `connectCancel` on it is running. `0` is a no-op.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_flexaccess_ezvpn_EzvpnNative_connectCancelFree<'caller>(
    _unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    cancel: jlong,
) {
    if cancel != 0 {
        // SAFETY: the Kotlin side passes back a value `connectCancelNew`
        // returned, once, after its last use.
        drop(unsafe { Box::from_raw(cancel as *mut ConnectCancel) });
    }
}

/// Borrow the cancel behind a `jlong`; `0` is none.
fn cancel_ref<'a>(cancel: jlong) -> Option<&'a ConnectCancel> {
    // SAFETY: a nonzero value is a live cancel from `connectCancelNew`, not
    // yet freed (the Kotlin side's contract).
    unsafe { (cancel as *const ConnectCancel).as_ref() }
}

/// `connect(configJson: String, cancel: Long): Long` — connect and handshake;
/// returns the handle. A server that is unreachable is retried with backoff,
/// so this blocks until the connect succeeds, fails for good (throws), or
/// `cancel` (from `connectCancelNew`; `0` for none) is cancelled: call it off
/// the main thread. The network-config JSON is then `networkConfig(handle)`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_flexaccess_ezvpn_EzvpnNative_connect<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    config_json: JString<'caller>,
    cancel: jlong,
) -> jlong {
    unowned_env
        .with_env(|env| -> NativeResult<jlong> {
            let json = get_string(env, &config_json, "configJson")?;
            let cancel = cancel_ref(cancel).cloned().unwrap_or_default();
            let (handle, network_config) = connect_inner(&json, &cancel)?;
            let session = AndroidSession {
                handle: Box::new(handle),
                network_config,
                state: Arc::new(Mutex::new(RunState::Up)),
            };
            Ok(Box::into_raw(Box::new(session)) as jlong)
        })
        .resolve::<ThrowIllegalState>()
}

/// `networkConfig(handle: Long): String` — the network-config JSON `connect`
/// returned (`ios/ezvpn.h`'s `ezvpn_connect` result).
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_flexaccess_ezvpn_EzvpnNative_networkConfig<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
) -> jstring {
    unowned_env
        .with_env(|env| -> NativeResult<RawString> {
            let json = session_ref(handle)?.network_config.clone();
            new_string(env, &json)
        })
        .resolve::<ThrowIllegalState>()
        .0
}

/// `run(handle: Long, tunFd: Int)` — start the data loop on the fd from
/// `VpnService.Builder.establish()`; throws when it cannot start (no pending
/// session, dup failure). The fd is `dup`ed before this returns, so the caller
/// may close its `ParcelFileDescriptor` right after. Progress is `state`'s.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_flexaccess_ezvpn_EzvpnNative_run<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
    tun_fd: jint,
) {
    unowned_env
        .with_env(|_env| -> NativeResult<()> {
            let session = session_mut(handle)?;
            let on_event = session.state.clone();
            let events: SessionEvents = Arc::new(move |event| {
                *lock_ignoring_poison(&on_event) = RunState::from_event(event);
            });
            let on_exit = session.state.clone();
            let hook: ExitHook = Box::new(move |result| {
                match result {
                    Ok(()) => log::info!("tunnel loop ended"),
                    Err(e) => log::warn!("tunnel loop ended: {e}"),
                }
                *lock_ignoring_poison(&on_exit) = RunState::from_exit(result);
            });
            Ok(session.handle.run(tun_fd, Some(hook), Some(events))?)
        })
        .resolve::<ThrowIllegalState>()
}

/// `swapTun(handle: Long, tunFd: Int)` — move the running loop onto the fd of
/// a newly `establish()`ed interface: the service rebuilds the interface to
/// change its routes (overlap standby and resume, a full tunnel's local
/// exclusions), and the session carries on over the new one. The fd is
/// `dup`ed before this returns, so the caller may close its
/// `ParcelFileDescriptor`, and the previous one, right after. Throws before
/// `run`; once the loop has ended the fd is only dropped, and `state` reports
/// the end.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_flexaccess_ezvpn_EzvpnNative_swapTun<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
    tun_fd: jint,
) {
    unowned_env
        .with_env(|_env| -> NativeResult<()> { Ok(session_ref(handle)?.handle.swap_tun(tun_fd)?) })
        .resolve::<ThrowIllegalState>()
}

/// `networkChanged(handle: Long)` — tell iroh the device's networks changed,
/// so it re-reads its interfaces and re-probes paths now rather than at the
/// next failure: Android gives native code no way to watch the networks, so
/// the service forwards its `ConnectivityManager` callbacks. Returns at once.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_flexaccess_ezvpn_EzvpnNative_networkChanged<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
) {
    unowned_env
        .with_env(|_env| -> NativeResult<()> {
            session_ref(handle)?.handle.network_change();
            Ok(())
        })
        .resolve::<ThrowIllegalState>()
}

/// `state(handle: Long): String` — the run loop's latest state as
/// `{"state":"up"|"reconnecting"|"ended"|"reconfigure","message":…}`.
/// `reconnecting` may come and go; `ended` and `reconfigure` are final (the
/// handle must still be stopped). `message` is the reason, or null for `up`
/// and a clean `ended`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_flexaccess_ezvpn_EzvpnNative_state<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
) -> jstring {
    unowned_env
        .with_env(|env| -> NativeResult<RawString> {
            let json = lock_ignoring_poison(&session_ref(handle)?.state).to_json();
            new_string(env, &json)
        })
        .resolve::<ThrowIllegalState>()
        .0
}

/// `connPath(handle: Long): String` — the `ezvpn_conn_path` JSON snapshot
/// (paths and custom-relay health). Blocks on the custom relays' health
/// checks: call it off the main thread.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_flexaccess_ezvpn_EzvpnNative_connPath<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
) -> jstring {
    unowned_env
        .with_env(|env| -> NativeResult<RawString> {
            let json = session_ref(handle)?.handle.conn_path_json();
            new_string(env, &json)
        })
        .resolve::<ThrowIllegalState>()
        .0
}

/// `stop(handle: Long)` — abort the loop, close the endpoint, free the
/// handle. `0` is a no-op; the handle is invalid afterwards.
#[unsafe(no_mangle)]
pub extern "system" fn Java_dev_flexaccess_ezvpn_EzvpnNative_stop<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    handle: jlong,
) {
    unowned_env
        .with_env(|_env| -> NativeResult<()> {
            if handle != 0 {
                // SAFETY: the Kotlin side passes back a value `connect`
                // returned and never uses it after `stop` (see the module
                // docs).
                let session = unsafe { Box::from_raw(handle as *mut AndroidSession) };
                session.handle.stop();
            }
            Ok(())
        })
        .resolve::<ThrowIllegalState>()
}

/// Borrow the session behind a `jlong`; `0` is an error.
fn session_ref<'a>(handle: jlong) -> NativeResult<&'a AndroidSession> {
    if handle == 0 {
        return Err(NativeError::Failed("null handle".to_string()));
    }
    // SAFETY: a nonzero value is a live session from `connect` (see the module
    // docs for the contract).
    Ok(unsafe { &*(handle as *const AndroidSession) })
}

/// Borrow the session behind a `jlong` mutably; `0` is an error.
fn session_mut<'a>(handle: jlong) -> NativeResult<&'a mut AndroidSession> {
    if handle == 0 {
        return Err(NativeError::Failed("null handle".to_string()));
    }
    // SAFETY: as above; the Kotlin side serializes the calls on one handle, so
    // this borrow is the only one.
    Ok(unsafe { &mut *(handle as *mut AndroidSession) })
}

/// Copy a Java string argument out; null is an error naming `what`.
fn get_string(env: &Env<'_>, s: &JString<'_>, what: &str) -> NativeResult<String> {
    if s.is_null() {
        return Err(NativeError::Failed(format!("{what} is null")));
    }
    Ok(s.try_to_string(env)?)
}

/// A new Java string for a return value.
fn new_string(env: &mut Env<'_>, s: &str) -> NativeResult<RawString> {
    Ok(RawString(JString::from_str(env, s)?.into_raw()))
}
