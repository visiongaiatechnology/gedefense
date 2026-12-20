//! Monotonic VGT5 replay cache (anti-replay + anti-rollback).

use std::collections::{HashSet, VecDeque};

/// Bounded ID-based replay cache (FIFO eviction, spec §3) plus a monotonic
/// high-water timestamp. The high-water mark rejects a backwards clock step and
/// old timestamps even after their ID left the bounded FIFO; the documented
/// ±30 s window stays the outer freshness bound.
#[derive(Clone, Debug)]
pub struct ReplayCache {
    seen: HashSet<String>,
    order: VecDeque<String>,
    cap: usize,
    high_ts: Option<u64>,
}
impl ReplayCache {
    pub fn new(cap: usize) -> Self {
        ReplayCache {
            seen: HashSet::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
            high_ts: None,
        }
    }
    /// Monotonic acceptance: reject timestamps older than the newest accepted
    /// one, then apply the bounded ID cache.
    pub fn check_and_insert_at(&mut self, id: &str, ts: u64) -> bool {
        if self.high_ts.is_some_and(|high| ts < high) {
            return false;
        }
        if !self.check_and_insert(id) {
            return false;
        }
        self.high_ts = Some(self.high_ts.map_or(ts, |high| high.max(ts)));
        true
    }
    /// Returns `true` on first sight, `false` for a replayed ID.
    pub fn check_and_insert(&mut self, id: &str) -> bool {
        if self.seen.contains(id) {
            return false;
        }
        if self.order.len() >= self.cap {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        self.seen.insert(id.to_string());
        self.order.push_back(id.to_string());
        true
    }
    pub fn len(&self) -> usize {
        self.order.len()
    }
}
