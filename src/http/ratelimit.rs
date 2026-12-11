//! Per-IP sliding-window rate limiter and authentication brute-force guard.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED_PEERS: usize = 8192;

#[derive(Debug, Default)]
struct PeerWindow {
    requests: VecDeque<Instant>,
    auth_failures: VecDeque<Instant>,
}

impl PeerWindow {
    fn last_activity(&self) -> Option<Instant> {
        match (
            self.requests.back().copied(),
            self.auth_failures.back().copied(),
        ) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
    }
}

/// Thread-safe per-IP sliding-window limiter for HTTP and SSH endpoints.
#[derive(Debug)]
pub struct RateLimiter {
    max_requests_per_min: u32,
    max_auth_failures_per_min: u32,
    peers: Mutex<HashMap<String, PeerWindow>>,
}

impl RateLimiter {
    /// Creates a new limiter (`0` disables the corresponding limit).
    pub fn new(max_requests_per_min: u32, max_auth_failures_per_min: u32) -> Arc<Self> {
        Arc::new(Self {
            max_requests_per_min,
            max_auth_failures_per_min,
            peers: Mutex::new(HashMap::new()),
        })
    }

    /// Checks and records an incoming request for `peer_key`, returning `Err(retry_after_secs)` if limited.
    pub fn check_request(&self, peer_key: &str) -> std::result::Result<(), u64> {
        let now = Instant::now();
        let mut map = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        ensure_capacity(&mut map, peer_key, now);
        let win = map.entry(peer_key.to_string()).or_default();
        prune_deque(&mut win.requests, now);
        prune_deque(&mut win.auth_failures, now);

        if self.max_auth_failures_per_min > 0
            && win.auth_failures.len() >= self.max_auth_failures_per_min as usize
        {
            return Err(retry_after(&win.auth_failures, now));
        }

        if self.max_requests_per_min > 0 && win.requests.len() >= self.max_requests_per_min as usize
        {
            return Err(retry_after(&win.requests, now));
        }

        win.requests.push_back(now);
        Ok(())
    }

    /// Returns whether `peer_key` is currently blocked due to excessive authentication failures.
    pub fn is_auth_blocked(&self, peer_key: &str) -> bool {
        if self.max_auth_failures_per_min == 0 {
            return false;
        }
        let now = Instant::now();
        let mut map = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        let Some(win) = map.get_mut(peer_key) else {
            return false;
        };
        prune_deque(&mut win.auth_failures, now);
        win.auth_failures.len() >= self.max_auth_failures_per_min as usize
    }

    /// Records a failed authentication attempt for `peer_key`.
    pub fn record_auth_failure(&self, peer_key: &str) {
        if self.max_auth_failures_per_min == 0 {
            return;
        }
        let now = Instant::now();
        let mut map = self.peers.lock().unwrap_or_else(|e| e.into_inner());
        ensure_capacity(&mut map, peer_key, now);
        let win = map.entry(peer_key.to_string()).or_default();
        prune_deque(&mut win.auth_failures, now);
        win.auth_failures.push_back(now);
    }

    /// Returns the number of currently tracked peer entries.
    pub fn tracked_peers(&self) -> usize {
        self.peers.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

fn ensure_capacity(map: &mut HashMap<String, PeerWindow>, peer_key: &str, now: Instant) {
    if map.len() < MAX_TRACKED_PEERS || map.contains_key(peer_key) {
        return;
    }
    prune_stale(map, now);
    while map.len() >= MAX_TRACKED_PEERS {
        let oldest = map
            .iter()
            .min_by_key(|(_, win)| win.last_activity())
            .map(|(k, _)| k.clone());
        match oldest {
            Some(k) => {
                map.remove(&k);
            }
            None => break,
        }
    }
}

fn prune_deque(q: &mut VecDeque<Instant>, now: Instant) {
    while let Some(&front) = q.front() {
        if now.duration_since(front) >= WINDOW {
            q.pop_front();
        } else {
            break;
        }
    }
}

fn prune_stale(map: &mut HashMap<String, PeerWindow>, now: Instant) {
    map.retain(|_, win| {
        prune_deque(&mut win.requests, now);
        prune_deque(&mut win.auth_failures, now);
        !win.requests.is_empty() || !win.auth_failures.is_empty()
    });
}

fn retry_after(q: &VecDeque<Instant>, now: Instant) -> u64 {
    q.front()
        .map(|&oldest| {
            WINDOW
                .saturating_sub(now.duration_since(oldest))
                .as_secs()
                .max(1)
        })
        .unwrap_or(60)
}
