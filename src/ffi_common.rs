//! Key, connection-path and event-callback helpers shared by the platform FFI
//! surfaces ([`crate::ffi`] for Apple, [`crate::ffi_windows`] for Windows).
//!
//! Both GUI apps generate and inspect client keys themselves (they have no
//! `flexaccess-keys` CLI to hand the user), and the two FFI modules compile for
//! disjoint targets — so the logic lives here once instead of being copied into
//! each and left to drift.
//!
//! Errors are returned as ready-to-write messages: every caller does nothing
//! with them but copy them into the caller's output buffer. A secret key
//! that yields no public key ID also says which kind of failure it was
//! ([`SecretKeyError`]).

use std::ffi::{CString, c_char, c_int, c_void};
use std::sync::Mutex;

use crate::auth::ClientKey;
use crate::transport::paths::{ConnPathKind, ConnectionSnapshot};

/// C event callback both FFI surfaces take (`ezvpn_run` on Apple,
/// `ezvpn_start` on Windows): `ctx` is the caller's pointer, passed back
/// verbatim; `event` is one of that surface's `EZVPN_EVENT_*` codes; `message`
/// is NUL-terminated and valid only for the duration of the call, or null.
pub type EzvpnEventCallback = extern "C" fn(ctx: *mut c_void, event: c_int, message: *const c_char);

/// The caller's callback and opaque `ctx`, moved onto the threads that report
/// events. The caller guarantees `ctx` stays valid until its `ezvpn_stop`.
#[derive(Clone, Copy)]
pub struct EventTarget {
    pub callback: EzvpnEventCallback,
    pub ctx: *mut c_void,
}
// SAFETY: the pointer is never dereferenced here, only handed back to the
// caller's callback, whose contract covers calls from any thread.
unsafe impl Send for EventTarget {}
unsafe impl Sync for EventTarget {}

impl EventTarget {
    pub fn emit(self, event: c_int, message: Option<&str>) {
        match message {
            None => (self.callback)(self.ctx, event, std::ptr::null()),
            Some(m) => {
                // Our messages carry no interior NUL; fall back rather than drop
                // the event if one ever does.
                let msg = CString::new(m).unwrap_or_else(|_| CString::from(c"(unprintable)"));
                (self.callback)(self.ctx, event, msg.as_ptr());
            }
        }
    }
}

/// Write `s` (always NUL-terminated) into the caller buffer. Returns `true` if
/// the full string fit, `false` if it was truncated or the buffer was unusable.
///
/// # Safety
/// Unless `buf` is null or `len` is 0 (then nothing is written), `buf` must be
/// valid for writes of `len` bytes, and those bytes must not overlap `s`. The
/// FFI exports pass on their own `out_buf`/`out_len` contract.
#[cfg(any(
    test,
    target_os = "ios",
    target_os = "macos",
    target_os = "windows",
    target_os = "android"
))]
pub(crate) unsafe fn write_cstr(buf: *mut c_char, len: usize, s: &str) -> bool {
    if buf.is_null() || len == 0 {
        return false;
    }
    let bytes = s.as_bytes();
    // Reserve one byte for the trailing NUL.
    let copy = bytes.len().min(len - 1);
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf.cast::<u8>(), copy);
        *buf.add(copy) = 0;
    }
    copy == bytes.len()
}

/// Lock FFI state that stays valid whatever a panicking holder left behind —
/// an FFI handle's stop flag, or the Android session's last run state —
/// recovering it from a callback that panicked. Event callbacks run under the
/// stop flag's lock and skip once it is set, so `ezvpn_stop` (which sets it)
/// waits out a callback in flight and none runs after it.
pub fn lock_ignoring_poison<T>(state: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Generate a fresh client keypair and render the key document both FFI
/// surfaces hand back:
/// `{"created":"<UTC>","public_key_id":"mldsa87-id:...","secret_key":"mldsa87-sec:..."}`
///
/// The document fits in 512 bytes. The only failure is an unavailable system
/// RNG.
pub fn generate_client_key_json() -> Result<String, String> {
    let key = ClientKey::generate().map_err(|e| format!("{e:#}"))?;
    Ok(serde_json::json!({
        "created": rfc3339_utc(std::time::SystemTime::now()),
        "public_key_id": crate::auth::public_key_id(&key.public_key()),
        "secret_key": key.secret_str(),
    })
    .to_string())
}

/// `ezvpn_client_public_key_id`'s return value for a secret key that was
/// mistyped: it has a secret key's shape, and its checksum does not match.
pub const EZVPN_SECRET_KEY_MISTYPED: c_int = 2;

/// `ezvpn_client_public_key_id`'s return value for text that is not a secret
/// key: another prefix, characters that are not base64url (or not UTF-8), or
/// another length.
pub const EZVPN_SECRET_KEY_MALFORMED: c_int = 3;

/// Why [`client_public_key_id`] has no ID for a secret key, with a message
/// that repeats nothing of the key. The first two say the text is not a key
/// (the key library's `Error::Token`, whose kind says which); the last says
/// nothing about it, so an app must not drop a stored key over it.
#[derive(Debug, PartialEq, Eq)]
pub enum SecretKeyError {
    /// A secret key's shape whose checksum does not match: it was mistyped.
    Mistyped(String),
    /// Not a secret key: another prefix, characters that are not base64url,
    /// or another length.
    Malformed(String),
    /// A well-formed secret key the key library failed to expand.
    Failed(String),
}

impl SecretKeyError {
    pub fn message(&self) -> &str {
        match self {
            Self::Mistyped(message) | Self::Malformed(message) | Self::Failed(message) => message,
        }
    }

    /// What `ezvpn_client_public_key_id` returns for it: 0 for a failure that
    /// says nothing about the key.
    pub fn status(&self) -> c_int {
        match self {
            Self::Mistyped(_) => EZVPN_SECRET_KEY_MISTYPED,
            Self::Malformed(_) => EZVPN_SECRET_KEY_MALFORMED,
            Self::Failed(_) => 0,
        }
    }
}

/// Derive the public key ID (`mldsa87-id:...`, 81 bytes) of a stored
/// secret key, trimmed first, so an app can display it without persisting it
/// separately. It is the apps' validator for a pasted key too.
pub fn client_public_key_id(secret: &str) -> Result<String, SecretKeyError> {
    use crate::auth::AuthError;
    use crate::flexaccess_keys::{Error, TokenErrorKind};

    match ClientKey::from_secret_str(secret.trim()) {
        Ok(key) => Ok(crate::auth::public_key_id(&key.public_key())),
        // The text is not a key, and the key library says how.
        Err(AuthError::PrivateKey(Error::Token(refusal))) => {
            let message = format!("invalid secret key: {refusal}");
            Err(match refusal.kind() {
                TokenErrorKind::Mistyped => SecretKeyError::Mistyped(message),
                _ => SecretKeyError::Malformed(message),
            })
        }
        // Anything else is the key library failing on a well-formed key.
        Err(e) => Err(SecretKeyError::Failed(format!(
            "could not read the secret key: {e}"
        ))),
    }
}

/// Format a timestamp as an RFC 3339 UTC instant, to the second.
fn rfc3339_utc(time: std::time::SystemTime) -> String {
    let seconds = time
        .duration_since(std::time::UNIX_EPOCH)
        .map(|since_epoch| since_epoch.as_secs())
        .unwrap_or(0);
    let (year, month, day) = civil_from_days((seconds / 86_400) as i64);
    let seconds_of_day = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds_of_day / 3600,
        (seconds_of_day % 3600) / 60,
        seconds_of_day % 60
    )
}

/// The proleptic Gregorian date of a day counted from 1970-01-01.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_index + 2) / 5 + 1) as u32;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    } as u32;
    let year = year_of_era as i64 + era * 400;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// What the Android surface's `clientPublicKeyId` hands back for `secret`:
/// `{"public_key_id":"mldsa87-id:..."}`, or `{"refused":"mistyped"}` or
/// `{"refused":"malformed"}` for text that is not a key. The error is the key
/// library failing on a well-formed key, the one case the JNI throws for.
#[cfg(any(target_os = "android", test))]
pub fn client_public_key_id_json(secret: &str) -> Result<String, String> {
    let document = match client_public_key_id(secret) {
        Ok(id) => serde_json::json!({ "public_key_id": id }),
        Err(SecretKeyError::Mistyped(_)) => serde_json::json!({ "refused": "mistyped" }),
        Err(SecretKeyError::Malformed(_)) => serde_json::json!({ "refused": "malformed" }),
        Err(SecretKeyError::Failed(message)) => return Err(message),
    };
    Ok(document.to_string())
}

/// Render the connection-path document both FFI surfaces hand back
/// (`ezvpn_conn_path`): every path with its kind (`"direct"`, `"relay"`, or
/// `"other"`), display line and whether iroh routes over it right now, plus
/// the custom-relay health. `None` (disconnected) renders empty arrays.
pub fn conn_path_json(snapshot: Option<ConnectionSnapshot>) -> String {
    conn_path_document(snapshot).to_string()
}

/// [`conn_path_json`]'s document, for an interface that adds to it.
pub fn conn_path_document(snapshot: Option<ConnectionSnapshot>) -> serde_json::Value {
    let (paths, custom_relays) = match snapshot {
        Some(s) => (s.paths, s.custom_relays),
        None => (Vec::new(), Vec::new()),
    };
    let paths: Vec<_> = paths
        .into_iter()
        .map(|p| {
            let kind = match p.kind {
                ConnPathKind::Direct => "direct",
                ConnPathKind::Relay => "relay",
                ConnPathKind::Other => "other",
            };
            serde_json::json!({ "kind": kind, "display": p.display, "selected": p.selected })
        })
        .collect();
    serde_json::json!({ "paths": paths, "custom_relays": custom_relays })
}

/// Test helpers for the FFI surfaces, written from the C caller's side.
#[cfg(test)]
pub(crate) mod test_support {
    use std::ffi::{CStr, c_char};

    /// The NUL-terminated string at the start of `buf`; panics if `buf` holds no
    /// NUL, which reads only inside the buffer (unlike `CStr::from_ptr`).
    pub fn cstr(buf: &[c_char]) -> &str {
        // SAFETY: `c_char` and `u8` have the same size and alignment.
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), buf.len()) };
        CStr::from_bytes_until_nul(bytes)
            .expect("no NUL inside the buffer")
            .to_str()
            .expect("not UTF-8")
    }

    /// Drive one FFI surface's exported key functions through their buffer
    /// contracts with a real key: the 512 bytes the header asks for, a buffer
    /// of exactly the right size, one byte short, and room for only the NUL.
    ///
    /// An ML-DSA-87 key is made and read by aws-lc, C code that Miri cannot
    /// call, so the callers leave this one out under Miri; what Miri checks
    /// of these exports is [`check_refused_secret_keys`].
    #[cfg(any(target_os = "ios", target_os = "macos", target_os = "windows"))]
    pub fn check_key_exports(
        generate: unsafe extern "C" fn(*mut c_char, usize) -> std::ffi::c_int,
        public_key_id: unsafe extern "C" fn(*const c_char, *mut c_char, usize) -> std::ffi::c_int,
    ) {
        use std::ffi::CString;
        const FILL: c_char = 0x55;

        let mut doc = vec![FILL; 512];
        assert_eq!(unsafe { generate(doc.as_mut_ptr(), doc.len()) }, 1);
        let doc: serde_json::Value = serde_json::from_str(cstr(&doc)).unwrap();
        let secret = CString::new(doc["secret_key"].as_str().unwrap()).unwrap();
        let id = doc["public_key_id"].as_str().unwrap();
        assert!(id.starts_with("mldsa87-id:"), "{id}");

        // The 128 bytes the header asks for.
        let mut asked = vec![FILL; 128];
        assert_eq!(
            unsafe { public_key_id(secret.as_ptr(), asked.as_mut_ptr(), asked.len()) },
            1
        );
        assert_eq!(cstr(&asked), id);

        let mut exact = vec![FILL; id.len() + 1];
        assert_eq!(
            unsafe { public_key_id(secret.as_ptr(), exact.as_mut_ptr(), exact.len()) },
            1
        );
        assert_eq!(cstr(&exact), id);

        // One byte short: truncated, and the NUL still lands inside.
        let mut short = vec![FILL; id.len()];
        assert_eq!(
            unsafe { public_key_id(secret.as_ptr(), short.as_mut_ptr(), short.len()) },
            0
        );
        assert_eq!(cstr(&short), &id[..id.len() - 1]);

        // The same key with a character mistyped: refused as such, whatever
        // fits in the buffer, in words that repeat nothing of it.
        let body = secret
            .to_str()
            .unwrap()
            .strip_prefix("mldsa87-sec:")
            .unwrap();
        let wrong = if body.starts_with('A') { 'B' } else { 'A' };
        let mistyped = CString::new(format!("mldsa87-sec:{wrong}{}", &body[1..])).unwrap();
        for len in [128, 8, 0] {
            let mut out = vec![FILL; len];
            let buf = if len == 0 {
                std::ptr::null_mut()
            } else {
                out.as_mut_ptr()
            };
            assert_eq!(
                unsafe { public_key_id(mistyped.as_ptr(), buf, len) },
                super::EZVPN_SECRET_KEY_MISTYPED
            );
            if len == 128 {
                assert!(cstr(&out).contains("checksum does not match"));
                assert!(!cstr(&out).contains(&body[1..]));
            }
        }

        let mut nul_only = vec![FILL; 1];
        assert_eq!(
            unsafe { generate(nul_only.as_mut_ptr(), nul_only.len()) },
            0
        );
        assert_eq!(nul_only[0], 0);
        assert_eq!(unsafe { generate(std::ptr::null_mut(), 0) }, 0);
        assert_eq!(
            unsafe { public_key_id(secret.as_ptr(), std::ptr::null_mut(), 0) },
            0
        );
    }

    /// Drive one FFI surface's public-key-ID export through the secrets it
    /// has no ID for without reading a key: none (which says nothing about a
    /// key), and one that is not UTF-8 and one that is no key (malformed), the
    /// return value saying which whatever fits in the buffer. No key is
    /// made or read, so this runs under Miri too, where each buffer being
    /// allocated at exactly the length passed makes a write past `out_len` (or
    /// a read past the secret's NUL) undefined behavior it reports.
    #[cfg(any(target_os = "ios", target_os = "macos", target_os = "windows"))]
    pub fn check_refused_secret_keys(
        public_key_id: unsafe extern "C" fn(*const c_char, *mut c_char, usize) -> std::ffi::c_int,
    ) {
        const FILL: c_char = 0x55;

        let mut err = vec![FILL; 128];
        assert_eq!(
            unsafe { public_key_id(std::ptr::null(), err.as_mut_ptr(), err.len()) },
            0
        );
        assert_eq!(cstr(&err), "secret_key is null");
        let not_utf8 = [0xffu8 as c_char, 0];
        assert_eq!(
            unsafe { public_key_id(not_utf8.as_ptr(), err.as_mut_ptr(), err.len()) },
            super::EZVPN_SECRET_KEY_MALFORMED
        );
        assert_eq!(cstr(&err), "secret_key is not valid UTF-8");
        assert_eq!(
            unsafe { public_key_id(c"not-a-key".as_ptr(), err.as_mut_ptr(), err.len()) },
            super::EZVPN_SECRET_KEY_MALFORMED
        );
        assert!(
            cstr(&err).starts_with("invalid secret key"),
            "{}",
            cstr(&err)
        );

        // An error message that does not fit is cut, with its NUL inside, and
        // the return value still says why.
        let mut short = vec![FILL; 8];
        assert_eq!(
            unsafe { public_key_id(c"not-a-key".as_ptr(), short.as_mut_ptr(), short.len()) },
            super::EZVPN_SECRET_KEY_MALFORMED
        );
        assert_eq!(cstr(&short), "invalid");
        assert_eq!(
            unsafe { public_key_id(c"not-a-key".as_ptr(), std::ptr::null_mut(), 0) },
            super::EZVPN_SECRET_KEY_MALFORMED
        );
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::cstr;
    use super::*;
    use crate::transport::paths::{ConnPath, CustomRelayStatus};
    use std::ffi::CStr;

    #[test]
    fn formats_utc_instants() {
        let at =
            |seconds| rfc3339_utc(std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds));
        assert_eq!(at(0), "1970-01-01T00:00:00Z");
        // A leap day, and the last second of a year.
        assert_eq!(at(1_709_210_096), "2024-02-29T12:34:56Z");
        assert_eq!(at(1_735_689_599), "2024-12-31T23:59:59Z");
    }

    // Every buffer below is allocated at exactly the length passed, so under
    // Miri a write past it is reported rather than landing in spare capacity.
    #[test]
    fn write_cstr_stays_inside_the_buffer() {
        const FILL: c_char = 0x55;

        let mut exact = vec![FILL; 7];
        assert!(unsafe { write_cstr(exact.as_mut_ptr(), exact.len(), "abcdef") });
        assert_eq!(cstr(&exact), "abcdef");

        let mut short = vec![FILL; 7];
        assert!(!unsafe { write_cstr(short.as_mut_ptr(), short.len(), "abcdefg") });
        assert_eq!(cstr(&short), "abcdef");

        let mut nul_only = vec![FILL; 1];
        assert!(!unsafe { write_cstr(nul_only.as_mut_ptr(), nul_only.len(), "abc") });
        assert_eq!(nul_only[0], 0);
        assert!(unsafe { write_cstr(nul_only.as_mut_ptr(), nul_only.len(), "") });

        // Unusable buffers are left alone.
        let mut untouched = vec![FILL; 4];
        assert!(!unsafe { write_cstr(untouched.as_mut_ptr(), 0, "abc") });
        assert_eq!(untouched, vec![FILL; 4]);
        assert!(!unsafe { write_cstr(std::ptr::null_mut(), 8, "abc") });
    }

    type Seen = Mutex<Vec<(c_int, Option<String>)>>;

    extern "C" fn record(ctx: *mut c_void, event: c_int, message: *const c_char) {
        // SAFETY: the test below passes a `Seen` that outlives every emit.
        let seen = unsafe { &*ctx.cast::<Seen>() };
        let message = (!message.is_null()).then(|| {
            unsafe { CStr::from_ptr(message) }
                .to_str()
                .unwrap()
                .to_owned()
        });
        seen.lock().unwrap().push((event, message));
    }

    #[test]
    fn event_target_hands_back_ctx_and_message() {
        let seen: Seen = Mutex::new(Vec::new());
        let target = EventTarget {
            callback: record,
            ctx: (&raw const seen).cast_mut().cast(),
        };
        target.emit(1, None);
        target.emit(2, Some("connected"));
        target.emit(3, Some("bad\0nul"));
        // The run loop reports from its own thread.
        std::thread::scope(|s| {
            s.spawn(move || target.emit(4, Some("from worker")));
        });
        assert_eq!(
            seen.into_inner().unwrap(),
            vec![
                (1, None),
                (2, Some("connected".to_owned())),
                (3, Some("(unprintable)".to_owned())),
                (4, Some("from worker".to_owned())),
            ]
        );
    }

    #[test]
    fn conn_path_document_shape() {
        let json = conn_path_json(Some(ConnectionSnapshot {
            description: String::new(),
            paths: vec![
                ConnPath {
                    kind: ConnPathKind::Direct,
                    display: "Direct 10.0.0.1:4000 (rtt 1ms)".into(),
                    selected: true,
                },
                ConnPath {
                    kind: ConnPathKind::Relay,
                    display: "Relay https://relay.example/ (rtt 40ms)".into(),
                    selected: false,
                },
            ],
            custom_relays: vec![CustomRelayStatus {
                url: "https://relay.example/".into(),
                working: Some(false),
                error: Some("timeout".into()),
            }],
        }));
        let doc: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(doc["paths"][0]["kind"], "direct");
        assert_eq!(doc["paths"][0]["selected"], true);
        assert_eq!(doc["paths"][1]["kind"], "relay");
        assert_eq!(doc["custom_relays"][0]["working"], false);
        assert_eq!(doc["custom_relays"][0]["error"], "timeout");

        let empty: serde_json::Value = serde_json::from_str(&conn_path_json(None)).unwrap();
        assert_eq!(
            empty,
            serde_json::json!({ "paths": [], "custom_relays": [] })
        );
    }

    // The two tests below make a key, which is aws-lc's work: C code that Miri
    // cannot call.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn generated_document_round_trips() {
        let json = generate_client_key_json().unwrap();
        // What the FFI headers tell a caller to allocate.
        assert!(json.len() < 512, "{} bytes", json.len());
        let doc: serde_json::Value = serde_json::from_str(&json).unwrap();
        let secret = doc["secret_key"].as_str().unwrap();
        let id = doc["public_key_id"].as_str().unwrap();
        assert!(doc["created"].as_str().is_some_and(|c| !c.is_empty()));
        assert!(doc.get("public_key").is_none());
        // The advertised public key ID is the one the secret actually derives,
        // and listing it admits that key on a server.
        let derived = client_public_key_id(secret).unwrap();
        assert_eq!(derived, id);
        // The length the headers give for the public key ID, inside what
        // they tell a caller to allocate for it alone.
        assert!(id.starts_with("mldsa87-id:"), "{id}");
        assert_eq!(derived.len(), 81);
        let key = ClientKey::from_secret_str(secret).unwrap();
        let clients = crate::flexaccess_keys::parse_authorized_clients(id, "test").unwrap();
        assert!(clients.contains(&key.public_key()));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn public_key_id_tolerates_whitespace() {
        let json = generate_client_key_json().unwrap();
        let doc: serde_json::Value = serde_json::from_str(&json).unwrap();
        let secret = doc["secret_key"].as_str().unwrap();
        assert_eq!(
            client_public_key_id(&format!("  {secret}\n")).unwrap(),
            doc["public_key_id"].as_str().unwrap()
        );
    }

    /// A secret key that yields no public key ID says whether it was mistyped
    /// or is no key at all, which is how the apps validate one, in a message
    /// that repeats nothing of it, on both surfaces' renderings.
    #[test]
    #[cfg_attr(miri, ignore)]
    fn a_refused_secret_key_says_whether_it_was_mistyped() {
        let json = generate_client_key_json().unwrap();
        let doc: serde_json::Value = serde_json::from_str(&json).unwrap();
        let secret = doc["secret_key"].as_str().unwrap();
        let id = doc["public_key_id"].as_str().unwrap();
        let body = secret.strip_prefix("mldsa87-sec:").unwrap();
        let mistyped = |at: usize| {
            let wrong = if body.as_bytes()[at] == b'A' {
                "B"
            } else {
                "A"
            };
            format!("mldsa87-sec:{}{wrong}{}", &body[..at], &body[at + 1..])
        };
        let refused = |text: &str| {
            let error = client_public_key_id(text).unwrap_err();
            let message = error.message();
            assert!(message.starts_with("invalid secret key: "), "{message}");
            assert!(!message.contains(body), "{message}");
            (error.status(), client_public_key_id_json(text).unwrap())
        };

        assert_eq!(
            client_public_key_id_json(&format!(" {secret}\n")).unwrap(),
            serde_json::json!({ "public_key_id": id }).to_string()
        );
        for text in [mistyped(0), mistyped(20), mistyped(body.len() - 1)] {
            let (status, document) = refused(&text);
            assert_eq!(status, EZVPN_SECRET_KEY_MISTYPED);
            assert_eq!(document, r#"{"refused":"mistyped"}"#);
            let message = client_public_key_id(&text).unwrap_err();
            assert!(
                message.message().contains("checksum does not match"),
                "{message:?}"
            );
        }
        for text in [
            "",
            "nope",
            "mldsa87-sec:",
            body,
            &format!("ed25519-sec:{body}"),
            id,
            // No checksum, four characters too many, not base64url.
            &format!("mldsa87-sec:{}", "A".repeat(43)),
            &format!("{secret}AAAA"),
            &format!("mldsa87-sec:{}", "!".repeat(48)),
        ] {
            let (status, document) = refused(text);
            assert_eq!(status, EZVPN_SECRET_KEY_MALFORMED, "{text}");
            assert_eq!(document, r#"{"refused":"malformed"}"#, "{text}");
        }
    }

    /// Text that is no key is malformed without a key being read, so this one
    /// runs under Miri too.
    #[test]
    fn public_key_id_calls_what_is_no_key_malformed() {
        for secret in [
            "not-a-key",
            "ed25519-sec:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            let error = client_public_key_id(secret).unwrap_err();
            assert!(matches!(error, SecretKeyError::Malformed(_)), "{error:?}");
            assert!(error.message().starts_with("invalid secret key: "));
            assert_eq!(
                client_public_key_id_json(secret).unwrap(),
                r#"{"refused":"malformed"}"#
            );
        }
    }
}
