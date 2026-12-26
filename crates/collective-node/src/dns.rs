//! Non-blocking background DNS resolver for `collective-node`.
//!
//! Keeps `mio::Poll` completely free of blocking `getaddrinfo` calls: relay
//! hostnames, HTTP proxy hostnames, advertised DDNS hostnames, and RFC 7050
//! `ipv4only.arpa` NAT64 prefix probes all run on a small bounded worker pool
//! and wake the poll loop on completion.
//!
//! Dropping [`Resolver`] never blocks waiting on a stuck OS `getaddrinfo` call:
//! workers detach cleanly and exit as soon as their current call returns.

use std::collections::{HashSet, VecDeque};
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

use crate::netif;

/// Maximum concurrent OS `getaddrinfo` calls per node (prevents thread-exhaustion
/// while ensuring one hung query cannot head-of-line block other lookups).
const MAX_WORKERS: usize = 4;

/// What to resolve off the event loop
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Query {
    Relay(String),
    Proxy(String),
    Advertise(Vec<String>),
    Nat64,
}

/// Completed lookup delivered back to the event loop
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    Relay(String, Vec<SocketAddr>),
    Proxy(Vec<SocketAddr>),
    Advertise(Vec<SocketAddr>),
    Nat64(Option<[u8; 12]>),
}

struct State {
    queue: VecDeque<Query>,
    in_flight: HashSet<Query>,
    results: VecDeque<Resolution>,
    workers: usize,
    idle: usize,
    stopped: bool,
}

/// Callback invoked whenever a new [`Resolution`] is ready to drain
pub type WakeFn = Arc<dyn Fn() + Send + Sync>;

/// Pluggable host->addrs function (defaults to `std::net::ToSocketAddrs`,
/// overridable in unit tests to simulate slow/hanging DNS servers).
type LookupFn = Arc<dyn Fn(&str) -> Vec<SocketAddr> + Send + Sync>;
type Nat64Fn = Arc<dyn Fn() -> Option<[u8; 12]> + Send + Sync>;

/// Bounded, deduplicating background DNS resolver
pub struct Resolver {
    state: Arc<(Mutex<State>, Condvar)>,
    wake: WakeFn,
    lookup: LookupFn,
    nat64: Nat64Fn,
    stop: Arc<AtomicBool>,
}

impl Resolver {
    pub fn new(wake: WakeFn) -> Resolver {
        Self::with_backends(
            wake,
            Arc::new(|host| {
                host.to_socket_addrs()
                    .map(|iter| iter.collect())
                    .unwrap_or_default()
            }),
            Arc::new(netif::detect_nat64_prefix),
        )
    }

    fn with_backends(wake: WakeFn, lookup: LookupFn, nat64: Nat64Fn) -> Resolver {
        Resolver {
            state: Arc::new((
                Mutex::new(State {
                    queue: VecDeque::new(),
                    in_flight: HashSet::new(),
                    results: VecDeque::new(),
                    workers: 0,
                    idle: 0,
                    stopped: false,
                }),
                Condvar::new(),
            )),
            wake,
            lookup,
            nat64,
            stop: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Enqueues a relay `HOST:PORT` lookup (or delivers immediately if already an IP literal).
    pub fn resolve_relay(&self, host: String) {
        if let Ok(a) = host.parse::<SocketAddr>() {
            self.push_immediate(Resolution::Relay(host, vec![a]));
            return;
        }
        self.enqueue(Query::Relay(host));
    }

    /// Enqueues an HTTP proxy `HOST:PORT` lookup (or delivers immediately if already an IP literal).
    pub fn resolve_proxy(&self, host: String) {
        if let Ok(a) = host.parse::<SocketAddr>() {
            self.push_immediate(Resolution::Proxy(vec![a]));
            return;
        }
        self.enqueue(Query::Proxy(host));
    }

    /// Enqueues resolution for all configured `advertise` entries (`IP:PORT` or `HOST:PORT`).
    pub fn resolve_advertise(&self, entries: Vec<String>) {
        if entries.is_empty() {
            return;
        }
        // Fast path: every entry is already an IP literal
        if entries.iter().all(|e| e.parse::<SocketAddr>().is_ok()) {
            let addrs = entries
                .iter()
                .filter_map(|e| e.parse::<SocketAddr>().ok())
                .collect();
            self.push_immediate(Resolution::Advertise(addrs));
            return;
        }
        self.enqueue(Query::Advertise(entries));
    }

    /// Enqueues an RFC 7050 `ipv4only.arpa` NAT64 prefix detection probe.
    pub fn detect_nat64(&self) {
        self.enqueue(Query::Nat64);
    }

    /// Drains all completed resolutions without blocking.
    pub fn drain(&self) -> Vec<Resolution> {
        let mut st = self.state.0.lock().unwrap();
        st.results.drain(..).collect()
    }

    fn push_immediate(&self, res: Resolution) {
        self.state.0.lock().unwrap().results.push_back(res);
        (self.wake)();
    }

    fn enqueue(&self, q: Query) {
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().unwrap();
        if st.stopped || !st.in_flight.insert(q.clone()) {
            return;
        }
        st.queue.push_back(q);
        let need_worker = st.idle == 0 && st.workers < MAX_WORKERS;
        if need_worker {
            st.workers += 1;
        }
        cv.notify_one();
        drop(st);

        if need_worker {
            let state = self.state.clone();
            let wake = self.wake.clone();
            let lookup = self.lookup.clone();
            let nat64 = self.nat64.clone();
            let stop = self.stop.clone();
            let _ = thread::Builder::new()
                .name("collective-dns".into())
                .spawn(move || worker_loop(state, wake, lookup, nat64, stop));
        }
    }
}

impl Drop for Resolver {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let (lock, cv) = &*self.state;
        let mut st = lock.lock().unwrap();
        st.stopped = true;
        st.queue.clear();
        cv.notify_all();
        // Workers are intentionally detached so a hung OS `getaddrinfo` cannot
        // block `Node::stop()` / `Drop`.
    }
}

fn worker_loop(
    state: Arc<(Mutex<State>, Condvar)>,
    wake: WakeFn,
    lookup: LookupFn,
    nat64: Nat64Fn,
    stop: Arc<AtomicBool>,
) {
    let (lock, cv) = &*state;
    loop {
        let query = {
            let mut st = lock.lock().unwrap();
            loop {
                if st.stopped || stop.load(Ordering::SeqCst) {
                    st.workers = st.workers.saturating_sub(1);
                    return;
                }
                if let Some(q) = st.queue.pop_front() {
                    break q;
                }
                st.idle += 1;
                st = cv.wait(st).unwrap();
                st.idle = st.idle.saturating_sub(1);
            }
        };

        let res = match &query {
            Query::Relay(host) => Resolution::Relay(host.clone(), lookup(host)),
            Query::Proxy(host) => Resolution::Proxy(lookup(host)),
            Query::Advertise(entries) => {
                let mut addrs = Vec::new();
                for e in entries {
                    if let Ok(a) = e.parse::<SocketAddr>() {
                        addrs.push(a);
                    } else if let Some(a) = lookup(e).into_iter().next() {
                        addrs.push(a);
                    }
                }
                Resolution::Advertise(addrs)
            }
            Query::Nat64 => Resolution::Nat64(nat64()),
        };

        let should_wake = {
            let mut st = lock.lock().unwrap();
            st.in_flight.remove(&query);
            if st.stopped || stop.load(Ordering::SeqCst) {
                st.workers = st.workers.saturating_sub(1);
                return;
            }
            st.results.push_back(res);
            true
        };
        if should_wake {
            wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::time::{Duration, Instant};

    #[test]
    fn literal_resolves_immediately_without_spawning() {
        let wakes = Arc::new(AtomicUsize::new(0));
        let w = wakes.clone();
        let r = Resolver::new(Arc::new(move || {
            w.fetch_add(1, Ordering::SeqCst);
        }));
        r.resolve_relay("127.0.0.1:7700".into());
        assert_eq!(wakes.load(Ordering::SeqCst), 1);
        assert_eq!(r.state.0.lock().unwrap().workers, 0);
        assert_eq!(
            r.drain(),
            vec![Resolution::Relay(
                "127.0.0.1:7700".into(),
                vec!["127.0.0.1:7700".parse().unwrap()]
            )]
        );
    }

    #[test]
    fn hung_lookup_does_not_block_other_queries_or_drop() {
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let gate = Arc::new(Mutex::new(Some(rx)));
        let slow_calls = Arc::new(AtomicUsize::new(0));
        let sc = slow_calls.clone();
        let g = gate.clone();

        let wakes = Arc::new(AtomicUsize::new(0));
        let w = wakes.clone();

        let r = Resolver::with_backends(
            Arc::new(move || {
                w.fetch_add(1, Ordering::SeqCst);
            }),
            Arc::new(move |host| {
                if host == "hung.example:7700" {
                    sc.fetch_add(1, Ordering::SeqCst);
                    if let Some(rx) = g.lock().unwrap().take() {
                        let _ = rx.recv_timeout(Duration::from_secs(5));
                    }
                    Vec::new()
                } else if host == "fast.example:7700" {
                    vec!["203.0.113.7:7700".parse().unwrap()]
                } else {
                    Vec::new()
                }
            }),
            Arc::new(|| Some([0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0])),
        );

        // Enqueue a hung lookup twice (deduplicated) + a fast lookup + NAT64
        r.resolve_relay("hung.example:7700".into());
        r.resolve_relay("hung.example:7700".into());
        r.resolve_relay("fast.example:7700".into());
        r.detect_nat64();

        // Fast lookup and NAT64 complete promptly despite the hung query
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut got = Vec::new();
        while Instant::now() < deadline && got.len() < 2 {
            got.extend(r.drain());
            thread::sleep(Duration::from_millis(10));
        }
        assert!(got.contains(&Resolution::Relay(
            "fast.example:7700".into(),
            vec!["203.0.113.7:7700".parse().unwrap()]
        )));
        assert!(got.contains(&Resolution::Nat64(Some([
            0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0
        ]))));
        // Deduplication ensured only one slow query ran
        assert_eq!(slow_calls.load(Ordering::SeqCst), 1);

        // Dropping Resolver returns immediately even while `hung.example` is blocked!
        let t0 = Instant::now();
        drop(r);
        assert!(
            t0.elapsed() < Duration::from_millis(200),
            "drop blocked on hung DNS lookup"
        );
        let _ = tx.send(());
    }
}
