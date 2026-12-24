//! When a mobile tunnel counts as unused, so its session can be suspended.
//!
//! A connected session is never quiet by itself: iroh pings every path every
//! 5 s from both ends, the relay connection is pinged every 15 s or so by both
//! of its ends, the NAT mapping is probed again every 20-26 s, and the
//! application heartbeat runs every 10 s. On a phone each of these brings the
//! radio, and often the whole device, out of its low-power state, and on
//! cellular the radio then stays up for some 10 s more: an idle session keeps
//! it up all day. Slowing the timers down would not end that, since the relay's
//! own ping is not ours to slow. So while nothing uses the tunnel the mobile
//! session closes its connection and its endpoint, and the next packet the
//! device sends opens them again (see [`crate::tunnel::mobile`]). As with
//! WireGuard without a persistent keepalive, a device that has been quiet for a
//! while cannot be reached from the other end until it sends something.

// Only the mobile session uses this; the tests run everywhere.
#![cfg_attr(
    not(any(target_os = "ios", target_os = "macos", target_os = "android")),
    allow(dead_code)
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::watch;
use tokio::time::Instant;

/// How long the tunnel must have carried nothing before its session is
/// suspended. Opening it again costs the next packet a second or two, so this
/// has to outlast the pauses of someone using the device.
pub const IDLE_SUSPEND_AFTER: Duration = Duration::from_secs(120);

/// The same once the app has said that nobody is waiting for the tunnel
/// ([`SuspendHint::hint`]): long enough only not to cut off a transfer.
/// Also how recently the tunnel must have been used for a lost session to be
/// connected again at once, rather than when it is next used.
pub const QUIET_SUSPEND_AFTER: Duration = Duration::from_secs(5);

/// When the tunnel last carried a packet, in either direction. Written once
/// per batch by the data path, so it has to be cheap.
#[derive(Debug)]
pub(crate) struct Activity {
    start: Instant,
    /// Milliseconds from `start` to the last packet.
    last: AtomicU64,
}

impl Activity {
    /// Counts as used now, so before any hint to come.
    pub(crate) fn new() -> Self {
        Self {
            start: Instant::now(),
            last: AtomicU64::new(0),
        }
    }

    pub(crate) fn touch(&self) {
        let elapsed = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last.store(elapsed, Ordering::Relaxed);
    }

    pub(crate) fn last(&self) -> Instant {
        self.start + Duration::from_millis(self.last.load(Ordering::Relaxed))
    }
}

/// What a session that can be suspended adds to the data path.
pub(crate) struct UseTracking {
    pub(crate) activity: Arc<Activity>,
    /// The packet that ended the suspension, to be sent ahead of the rest.
    pub(crate) first: Option<Bytes>,
}

/// The app's word that nobody is waiting for the tunnel: the device is going
/// to sleep, or no route leads into the tunnel. Clones share one state.
#[derive(Clone, Debug)]
pub struct SuspendHint(Arc<watch::Sender<Option<Instant>>>);

impl Default for SuspendHint {
    fn default() -> Self {
        Self(Arc::new(watch::Sender::new(None)))
    }
}

impl SuspendHint {
    /// Suspend after [`QUIET_SUSPEND_AFTER`] instead of
    /// [`IDLE_SUSPEND_AFTER`], until the tunnel is used again.
    pub fn hint(&self) {
        self.0.send_replace(Some(Instant::now()));
    }

    /// Wait until the tunnel has been unused for long enough to suspend it,
    /// counted from this call at the earliest: a session that has just been
    /// connected first gets to carry what waits for it.
    pub(crate) async fn unused(&self, activity: &Activity) {
        // The sender lives in `self`, so `changed` below never fails.
        let mut hints = self.0.subscribe();
        let start = Instant::now();
        loop {
            let last = activity.last();
            let hinted = hints.borrow_and_update().is_some_and(|at| at >= last);
            let limit = if hinted {
                QUIET_SUSPEND_AFTER
            } else {
                IDLE_SUSPEND_AFTER
            };
            tokio::select! {
                _ = hints.changed() => {}
                () = tokio::time::sleep_until(last.max(start) + limit) => {
                    if activity.last() == last {
                        return;
                    }
                }
            }
        }
    }
}

/// Whether `packet` is one the device sends of its own accord and no one on
/// the other side answers: multicast, broadcast and link-local traffic (mDNS,
/// neighbor and router discovery, group membership). It neither keeps a
/// session up nor opens a suspended one.
pub(crate) fn is_background_noise(packet: &[u8]) -> bool {
    match destination(packet) {
        Some(IpAddr::V4(ip)) => {
            ip.is_multicast() || ip.is_broadcast() || ip.is_link_local() || ip.is_unspecified()
        }
        Some(IpAddr::V6(ip)) => {
            ip.is_multicast() || ip.is_unicast_link_local() || ip.is_unspecified()
        }
        None => true,
    }
}

fn destination(packet: &[u8]) -> Option<IpAddr> {
    match packet.first()? >> 4 {
        4 => {
            let octets: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
            Some(Ipv4Addr::from(octets).into())
        }
        6 => {
            let octets: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
            Some(Ipv6Addr::from(octets).into())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet_to(ip: &str) -> Vec<u8> {
        match ip.parse().unwrap() {
            IpAddr::V4(ip) => {
                let mut packet = vec![0u8; 20];
                packet[0] = 0x45;
                packet[16..20].copy_from_slice(&ip.octets());
                packet
            }
            IpAddr::V6(ip) => {
                let mut packet = vec![0u8; 40];
                packet[0] = 0x60;
                packet[24..40].copy_from_slice(&ip.octets());
                packet
            }
        }
    }

    #[test]
    fn only_traffic_someone_answers_counts_as_use() {
        for used in ["10.0.0.1", "8.8.8.8", "fd00::1", "2001:db8::1"] {
            assert!(!is_background_noise(&packet_to(used)), "{used}");
        }
        for noise in [
            "224.0.0.251",
            "239.255.255.250",
            "255.255.255.255",
            "169.254.1.1",
            "ff02::2",
            "ff02::fb",
            "fe80::1",
        ] {
            assert!(is_background_noise(&packet_to(noise)), "{noise}");
        }
        assert!(is_background_noise(&[]));
        assert!(is_background_noise(&[0x45; 10]));
        assert!(is_background_noise(&[0x60; 39]));
    }

    #[tokio::test(start_paused = true)]
    async fn an_unused_tunnel_is_suspended_after_the_idle_time() {
        let activity = Activity::new();
        let start = Instant::now();
        SuspendHint::default().unused(&activity).await;
        assert!(start.elapsed() >= IDLE_SUSPEND_AFTER);
        assert!(start.elapsed() < IDLE_SUSPEND_AFTER + Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn each_packet_starts_the_idle_time_over() {
        let activity = Activity::new();
        let hint = SuspendHint::default();
        let start = Instant::now();
        tokio::select! {
            () = hint.unused(&activity) => panic!("suspended while in use"),
            () = async {
                for _ in 0..10 {
                    tokio::time::sleep(IDLE_SUSPEND_AFTER / 2).await;
                    activity.touch();
                }
            } => {}
        }
        let last = start.elapsed();
        hint.unused(&activity).await;
        assert!(start.elapsed() - last >= IDLE_SUSPEND_AFTER - Duration::from_millis(1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_hint_suspends_a_quiet_tunnel_at_once() {
        let activity = Activity::new();
        let hint = SuspendHint::default();
        let start = Instant::now();
        let waiting = {
            let hint = hint.clone();
            tokio::spawn(async move { hint.unused(&activity).await })
        };
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert!(!waiting.is_finished());
        hint.hint();
        waiting.await.unwrap();
        assert!(start.elapsed() < Duration::from_secs(31));
    }

    /// As when the hint comes before the tunnel runs, or during a reconnect.
    #[tokio::test(start_paused = true)]
    async fn a_hint_from_before_the_wait_counts() {
        let activity = Activity::new();
        let hint = SuspendHint::default();
        tokio::time::sleep(Duration::from_secs(1)).await;
        hint.hint();
        tokio::time::sleep(QUIET_SUSPEND_AFTER * 2).await;
        let start = Instant::now();
        hint.unused(&activity).await;
        assert!(start.elapsed() >= QUIET_SUSPEND_AFTER, "no time to be used");
        assert!(start.elapsed() < QUIET_SUSPEND_AFTER * 2);
    }

    #[tokio::test(start_paused = true)]
    async fn use_after_a_hint_takes_it_back() {
        let activity = Arc::new(Activity::new());
        let hint = SuspendHint::default();
        let waiting = {
            let (hint, activity) = (hint.clone(), activity.clone());
            tokio::spawn(async move { hint.unused(&activity).await })
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        hint.hint();
        tokio::time::sleep(Duration::from_secs(1)).await;
        activity.touch();
        tokio::time::sleep(QUIET_SUSPEND_AFTER * 2).await;
        assert!(!waiting.is_finished(), "the hint outlived the traffic");
        let start = Instant::now();
        waiting.await.unwrap();
        assert!(start.elapsed() > IDLE_SUSPEND_AFTER / 2);
    }
}
