//! `ezvpn client stop` on Windows: a named pipe per client instance.
//!
//! Windows has no SIGTERM, so each client serves the pipe
//! `\\.\pipe\ezvpn-client-<instance>-stop`. `client stop` connects, writes
//! [`STOP_REQUEST`], and waits for the client to close the connection, which
//! it does once it has shut down. The pipe's protected DACL grants access to
//! SYSTEM and the Administrators group only, so stopping a client needs an
//! elevated prompt, as it needs root on Unix.
//!
//! The client creates the pipe's first instance with
//! `FILE_FLAG_FIRST_PIPE_INSTANCE`, which fails when any other process holds
//! the name already, and only callers the DACL lets in can add instances. An
//! unprivileged process that takes the name first can keep a client from
//! serving the pipe (it then stops on Ctrl-C only), but it can never stop the
//! client, and closing the connection does not make `client stop` report a
//! stop: that also waits for the client's status endpoint to go away. Like
//! the status pipe, the name is case-insensitive.

use crate::runtime::{LockRole, runtime_base_name, validate_instance_name};
use std::ffi::c_void;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use windows_sys::Win32::Foundation::{ERROR_PIPE_BUSY, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};

/// The byte `client stop` writes to ask for a stop.
const STOP_REQUEST: u8 = b's';

/// Protected DACL: full access for SYSTEM and the Administrators group, and
/// nothing for anyone else (an unelevated administrator's token holds the
/// Administrators SID for deny only).
const STOP_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

/// How long the client waits for a connected caller's request byte.
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(1);

/// How long `client stop` retries while every pipe instance is busy.
const BUSY_RETRY: Duration = Duration::from_millis(50);
const BUSY_RETRIES: u32 = 40;

/// The stop pipe's name for a client instance.
fn stop_pipe_name(instance: &str) -> String {
    format!(
        r"\\.\pipe\{}-stop",
        runtime_base_name(LockRole::Client, instance)
    )
}

fn invalid_instance(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, e.to_string())
}

/// Create an instance of the stop pipe `name` with [`STOP_PIPE_SDDL`]; with
/// `first`, fail unless it is the pipe's first instance.
fn create_instance(name: &str, first: bool) -> io::Result<NamedPipeServer> {
    let sddl: Vec<u16> = STOP_PIPE_SDDL
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: `sddl` is NUL-terminated; on success `descriptor` points to a
    // LocalAlloc'd security descriptor, freed below.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    // SAFETY: `attributes` is a valid SECURITY_ATTRIBUTES whose descriptor
    // stays allocated until after the call.
    let created = unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .create_with_security_attributes_raw(name, (&raw mut attributes).cast::<c_void>())
    };
    // SAFETY: allocated by the conversion above, and no longer used.
    unsafe { LocalFree(descriptor) };
    created
}

/// A client instance's stop pipe. Dropping it closes the pipe, and with it the
/// connections of the `client stop` calls waiting for the client to exit, so
/// the client keeps it until it has shut down.
pub struct StopListener {
    requested: Arc<Notify>,
    task: JoinHandle<()>,
}

impl StopListener {
    /// Create the stop pipe of client `instance` and serve it. Must run inside
    /// a Tokio runtime. Fails when another process holds the pipe's name.
    pub fn listen(instance: &str) -> io::Result<Self> {
        validate_instance_name(instance).map_err(invalid_instance)?;
        let name = stop_pipe_name(instance);
        // The first instance is created here, so that the pipe exists once
        // this returns.
        let first = create_instance(&name, true)?;
        let requested = Arc::new(Notify::new());
        let task = tokio::spawn(serve(name, first, Arc::clone(&requested)));
        Ok(Self { requested, task })
    }

    /// Resolve once a `client stop` asks this client to stop.
    pub async fn requested(&self) {
        self.requested.notified().await;
    }

    /// Close the pipe, and the waiting callers' connections, and wait until
    /// they are closed: a client that has shut down calls this before it
    /// releases its instance lock, so that a client started next can create
    /// the pipe.
    pub async fn close(mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }
}

impl Drop for StopListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Accept connections on the stop pipe `name`. A connection that sends
/// [`STOP_REQUEST`] wakes [`StopListener::requested`] and is kept open until
/// the task ends, which tells its `client stop` that the client is gone.
async fn serve(name: String, mut server: NamedPipeServer, requested: Arc<Notify>) {
    let mut waiting = Vec::new();
    loop {
        // A caller that connects and leaves before this returns makes it fail;
        // that instance is dropped like any other that brings no request.
        let connect = server.connect().await;
        let mut connected = server;
        // Create the next instance before serving this one, so that the pipe
        // never disappears between connections.
        let next = create_instance(&name, false);
        let mut request = [0u8; 1];
        if connect.is_ok()
            && let Ok(Ok(1)) =
                tokio::time::timeout(REQUEST_READ_TIMEOUT, connected.read(&mut request)).await
            && request[0] == STOP_REQUEST
        {
            requested.notify_one();
            waiting.push(connected);
        }
        match next {
            Ok(next) => server = next,
            Err(e) => {
                log::warn!(
                    "Stop pipe instance creation failed, `ezvpn client stop` will not reach this client: {e}"
                );
                break;
            }
        }
    }
    // Keep the waiting callers' connections until the task is aborted.
    let _waiting = waiting;
    std::future::pending::<()>().await;
}

/// A stop request sent by [`request_stop`].
pub struct PendingStop {
    client: NamedPipeClient,
}

impl PendingStop {
    /// Wait up to `within` for the pipe's server to close the connection,
    /// which the client does once it has shut down; `false` when it is still
    /// open then. Whoever serves the pipe can close it, so the caller confirms
    /// the exit another way.
    pub async fn closed(mut self, within: Duration) -> bool {
        let mut buf = [0u8; 16];
        tokio::time::timeout(within, async {
            // The client never writes: a read ends at its close.
            while let Ok(n) = self.client.read(&mut buf).await
                && n > 0
            {}
        })
        .await
        .is_ok()
    }
}

/// Ask client `instance` to stop. `Ok(None)` when no client of that instance
/// serves a stop pipe; `ErrorKind::PermissionDenied` when the caller is not
/// elevated.
pub async fn request_stop(instance: &str) -> io::Result<Option<PendingStop>> {
    validate_instance_name(instance).map_err(invalid_instance)?;
    let name = stop_pipe_name(instance);
    let mut retries = 0;
    let mut client = loop {
        match ClientOptions::new().open(&name) {
            Ok(client) => break client,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e)
                if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && retries < BUSY_RETRIES =>
            {
                retries += 1;
                tokio::time::sleep(BUSY_RETRY).await;
            }
            Err(e) => return Err(e),
        }
    };
    client.write_all(&[STOP_REQUEST]).await?;
    Ok(Some(PendingStop { client }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_pipe_names_differ_by_instance() {
        assert_eq!(stop_pipe_name("work"), r"\\.\pipe\ezvpn-client-work-stop");
        assert_ne!(stop_pipe_name("alpha"), stop_pipe_name("beta"));
    }

    #[tokio::test]
    async fn request_stop_without_a_client_finds_none() {
        assert!(request_stop("stoptest_nobody").await.unwrap().is_none());
    }

    // What an unprivileged process can do: create the name first, with the
    // default DACL. The client must refuse to serve it rather than share it.
    #[tokio::test]
    async fn a_pipe_another_process_created_first_is_refused() {
        let instance = format!("stopsquat_{}", std::process::id());
        let _squatter = ServerOptions::new()
            .create(stop_pipe_name(&instance))
            .unwrap();
        assert!(StopListener::listen(&instance).is_err());
    }

    // Connecting takes an elevated prompt: the DACL grants SYSTEM and
    // Administrators only.
    #[tokio::test]
    #[ignore = "needs an elevated prompt"]
    async fn request_stop_wakes_the_client_and_waits_for_it_to_exit() {
        let instance = format!("stoptest_{}", std::process::id());
        let listener = StopListener::listen(&instance).unwrap();
        let pending = request_stop(&instance)
            .await
            .unwrap()
            .expect("client found");
        tokio::time::timeout(Duration::from_secs(5), listener.requested())
            .await
            .expect("the stop request reached the client");

        // A second request while the first client is still shutting down
        // reaches it too.
        let second = request_stop(&instance)
            .await
            .unwrap()
            .expect("client found");
        tokio::time::timeout(Duration::from_secs(5), listener.requested())
            .await
            .expect("the second stop request reached the client");

        let exit = tokio::spawn(pending.closed(Duration::from_secs(5)));
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !exit.is_finished(),
            "reported an exit while the client runs"
        );
        listener.close().await;
        assert!(exit.await.unwrap(), "the client's exit was not seen");
        assert!(second.closed(Duration::from_millis(100)).await);
        assert!(request_stop(&instance).await.unwrap().is_none());
    }
}
