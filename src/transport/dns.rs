//! The DNS resolver of a mobile session, which outlives its endpoints.

// Only the mobile session uses this; the tests run everywhere.
#![cfg_attr(
    not(any(target_os = "ios", target_os = "macos", target_os = "android")),
    allow(dead_code)
)]

use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::FutureExt;
use futures::future::BoxFuture;
use iroh::dns::{BoxIter, DnsError, DnsResolver, Resolver, TxtRecordData};

use crate::ffi_common::lock_ignoring_poison;

/// How long a name that has been resolved before may take to resolve again
/// before its last answer is used instead. Below iroh's own 3 s limit on a
/// lookup, which would otherwise end it first.
const REMEMBERED_AFTER: Duration = Duration::from_secs(1);

/// For a name with no earlier answer: iroh's limit applies, not this one.
const FIRST_ANSWER_LIMIT: Duration = Duration::from_secs(10);

/// The system's resolver, falling back on the last answer each name had.
///
/// A suspended session opens its new endpoint with the tunnel's interface
/// already in place. If the profile sends all DNS into the tunnel (DNS servers
/// without match domains), or a full tunnel captures the network's resolver,
/// the system's resolver is then one that only the tunnel reaches, and the
/// endpoint needs an answer to bring the tunnel up. Every name it looks up was
/// resolved before the tunnel first came up, so that answer is still at hand;
/// the same goes for a network whose resolver has yet to come up.
///
/// Conditional forwarding does not need this: the servers for match domains
/// are not the system's default resolver, the only one iroh reads. Nor do
/// iroh's public fallback resolvers cover it: they are asked only once the
/// system's have timed out, which takes longer than iroh gives a lookup, and a
/// full tunnel captures them too.
pub fn remembering_resolver() -> DnsResolver {
    DnsResolver::custom(RememberingResolver {
        system: DnsResolver::new(),
        answers: Arc::default(),
    })
}

#[derive(Debug, Default)]
struct Answers {
    v4: Mutex<HashMap<String, Vec<Ipv4Addr>>>,
    v6: Mutex<HashMap<String, Vec<Ipv6Addr>>>,
    txt: Mutex<HashMap<String, Vec<TxtRecordData>>>,
}

#[derive(Debug)]
struct RememberingResolver {
    system: DnsResolver,
    answers: Arc<Answers>,
}

/// Resolve `host` with `lookup`, which is given how long it may take, and
/// remember the answer; or answer from memory if that fails.
async fn resolve<T, F>(
    remembered: &Mutex<HashMap<String, Vec<T>>>,
    host: String,
    lookup: impl FnOnce(String, Duration) -> F,
) -> Result<BoxIter<T>, DnsError>
where
    T: Clone + Send + 'static,
    F: Future<Output = Result<Vec<T>, DnsError>>,
{
    let last = get(remembered, &host);
    let limit = if last.is_some() {
        REMEMBERED_AFTER
    } else {
        FIRST_ANSWER_LIMIT
    };
    let answer = match (lookup(host.clone(), limit).await, last) {
        (Ok(answer), _) => {
            if !answer.is_empty() {
                lock_ignoring_poison(remembered).insert(host, answer.clone());
            }
            answer
        }
        (Err(e), Some(last)) => {
            log::debug!("DNS: {host} did not resolve ({e}); using its last answer");
            last
        }
        (Err(e), None) => return Err(e),
    };
    Ok(Box::new(answer.into_iter()))
}

fn get<K, V, Q>(map: &Mutex<HashMap<K, V>>, key: &Q) -> Option<V>
where
    K: Eq + Hash + std::borrow::Borrow<Q>,
    V: Clone,
    Q: Eq + Hash + ?Sized,
{
    lock_ignoring_poison(map).get(key).cloned()
}

impl Resolver for RememberingResolver {
    fn lookup_ipv4(&self, host: String) -> BoxFuture<'static, Result<BoxIter<Ipv4Addr>, DnsError>> {
        let (system, answers) = (self.system.clone(), self.answers.clone());
        async move {
            resolve(&answers.v4, host, |host, limit| async move {
                let found = system.lookup_ipv4(host, limit).await?;
                Ok(found
                    .filter_map(|ip| match ip {
                        IpAddr::V4(ip) => Some(ip),
                        IpAddr::V6(_) => None,
                    })
                    .collect())
            })
            .await
        }
        .boxed()
    }

    fn lookup_ipv6(&self, host: String) -> BoxFuture<'static, Result<BoxIter<Ipv6Addr>, DnsError>> {
        let (system, answers) = (self.system.clone(), self.answers.clone());
        async move {
            resolve(&answers.v6, host, |host, limit| async move {
                let found = system.lookup_ipv6(host, limit).await?;
                Ok(found
                    .filter_map(|ip| match ip {
                        IpAddr::V6(ip) => Some(ip),
                        IpAddr::V4(_) => None,
                    })
                    .collect())
            })
            .await
        }
        .boxed()
    }

    fn lookup_txt(
        &self,
        host: String,
    ) -> BoxFuture<'static, Result<BoxIter<TxtRecordData>, DnsError>> {
        let (system, answers) = (self.system.clone(), self.answers.clone());
        async move {
            resolve(&answers.txt, host, |host, limit| async move {
                Ok(system.lookup_txt(host, limit).await?.collect())
            })
            .await
        }
        .boxed()
    }

    fn clear_cache(&self) {
        self.system.clear_cache();
    }

    fn reset(&self) -> Box<dyn Resolver> {
        // The new network's resolvers, with what is remembered kept: it is
        // for when they do not answer.
        Box::new(Self {
            system: DnsResolver::new(),
            answers: self.answers.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn ask(
        remembered: &Mutex<HashMap<String, Vec<Ipv4Addr>>>,
        answer: Option<Vec<Ipv4Addr>>,
    ) -> Result<Vec<Ipv4Addr>, DnsError> {
        resolve(
            remembered,
            "relay.example".to_string(),
            |_, limit| async move {
                match answer {
                    Some(answer) => Ok(answer),
                    None => {
                        // A resolver that does not answer takes all the time
                        // it is given.
                        let never = std::future::pending::<()>();
                        let _ = tokio::time::timeout(limit, never).await;
                        DnsResolver::with_nameserver(([127, 0, 0, 1], 9).into())
                            .lookup_ipv4("relay.example", Duration::ZERO)
                            .await
                            .map(|_| Vec::new())
                    }
                }
            },
        )
        .await
        .map(Iterator::collect)
    }

    #[tokio::test(start_paused = true)]
    async fn the_last_answer_stands_in_for_a_resolver_that_is_gone() {
        let remembered = Mutex::default();
        let first = Ipv4Addr::new(192, 0, 2, 1);
        let second = Ipv4Addr::new(192, 0, 2, 2);

        assert!(
            ask(&remembered, None).await.is_err(),
            "nothing to fall back on"
        );
        assert_eq!(ask(&remembered, Some(vec![first])).await.unwrap(), [first]);

        let asked = tokio::time::Instant::now();
        assert_eq!(ask(&remembered, None).await.unwrap(), [first]);
        assert!(
            asked.elapsed() < Duration::from_secs(2),
            "within iroh's limit"
        );

        // A newer answer replaces it, an empty one does not.
        assert_eq!(
            ask(&remembered, Some(vec![second])).await.unwrap(),
            [second]
        );
        assert!(ask(&remembered, Some(vec![])).await.unwrap().is_empty());
        assert_eq!(ask(&remembered, None).await.unwrap(), [second]);
    }
}
