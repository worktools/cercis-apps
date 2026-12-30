//! Sliding-window login brute-force rate limiter protecting both control-plane
//! (`/api/v1/auth/login`) and per-application (`/_cercis/auth/login`) endpoints.

use std::collections::BTreeMap;
use std::sync::Mutex;

use cercis_core::{CercisError, Result, now_ms};

const WINDOW_MS: i64 = 5 * 60 * 1_000; // 5 minutes
const MAX_FAILED_ATTEMPTS: usize = 10;
const MAX_TRACKED_BUCKETS: usize = 4096;

pub struct LoginRateLimiter {
    buckets: Mutex<BTreeMap<String, Vec<i64>>>,
}

impl Default for LoginRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl LoginRateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(BTreeMap::new()),
        }
    }

    /// Check whether `key` is currently rate-limited before verifying credentials.
    pub fn check_allowed(&self, scope: &str, key: &str) -> Result<()> {
        let now = now_ms();
        let cutoff = now - WINDOW_MS;
        let full_key = format!("{scope}:{key}");
        let mut map = self.buckets.lock().expect("rate limiter mutex");
        if let Some(times) = map.get_mut(&full_key) {
            times.retain(|&ts| ts > cutoff);
            if times.len() >= MAX_FAILED_ATTEMPTS {
                return Err(CercisError::new(
                    "E_RATE_LIMITED",
                    "too many failed login attempts; please wait a few minutes before retrying",
                ));
            }
        }
        Ok(())
    }

    /// Record a failed login attempt for `(scope, key)`.
    pub fn record_failure(&self, scope: &str, key: &str) {
        let now = now_ms();
        let cutoff = now - WINDOW_MS;
        let full_key = format!("{scope}:{key}");
        let mut map = self.buckets.lock().expect("rate limiter mutex");
        if map.len() >= MAX_TRACKED_BUCKETS && !map.contains_key(&full_key) {
            map.retain(|_, v| {
                v.retain(|&ts| ts > cutoff);
                !v.is_empty()
            });
        }
        let entry = map.entry(full_key).or_default();
        entry.retain(|&ts| ts > cutoff);
        entry.push(now);
    }

    /// Clear recorded failures for `(scope, key)` after a successful login.
    pub fn clear(&self, scope: &str, key: &str) {
        let full_key = format!("{scope}:{key}");
        let mut map = self.buckets.lock().expect("rate limiter mutex");
        map.remove(&full_key);
    }
}
