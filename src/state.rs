//! Shared application state: configuration, identity store, repo backend, deterministic clock
//! & retry backoff, and byte-bounded caches.

use crate::config::Config;
use crate::repo::RepoBackend;
use crate::repo::github::{GitHub, GitHubSlot};
use crate::runtime::{Backoff, Clock, ExponentialBackoff, SystemClock};
use crate::store::Store;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

/// Hard cap on cached `/changes` payloads (32 MB, 2000 entries).
pub const CHANGES_CACHE_MAX_ENTRIES: usize = 2000;
pub const CHANGES_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;
/// Hard cap on cached repo-size totals (2000 entries, 256 KB).
pub const SIZE_CACHE_MAX_ENTRIES: usize = 2000;
pub const SIZE_CACHE_MAX_BYTES: usize = 256 * 1024;

struct CacheInner<V> {
    map: HashMap<String, (V, usize)>,
    order: VecDeque<String>,
    used_bytes: usize,
}

/// FIFO cache bounded by both entry count and approximate byte footprint.
/// Never exceeds `max_entries` or `max_bytes`, and recovers cleanly from mutex poisoning.
pub struct BoundedCache<V> {
    inner: Mutex<CacheInner<V>>,
    max_entries: usize,
    max_bytes: usize,
}

impl<V: Clone> BoundedCache<V> {
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        assert!(max_entries > 0, "cache max_entries must be > 0");
        assert!(max_bytes > 0, "cache max_bytes must be > 0");
        Self {
            inner: Mutex::new(CacheInner {
                map: HashMap::new(),
                order: VecDeque::new(),
                used_bytes: 0,
            }),
            max_entries,
            max_bytes,
        }
    }

    fn lock_clean(&self) -> std::sync::MutexGuard<'_, CacheInner<V>> {
        match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => {
                let mut g = poisoned.into_inner();
                g.map.clear();
                g.order.clear();
                g.used_bytes = 0;
                g
            }
        }
    }

    pub fn get(&self, key: &str) -> Option<V> {
        let g = self.lock_clean();
        g.map.get(key).map(|(v, _)| v.clone())
    }

    pub fn insert(&self, key: String, value: V, entry_bytes: usize) {
        let cost = key.len().saturating_add(entry_bytes);
        if cost > self.max_bytes {
            return;
        }
        let mut g = self.lock_clean();
        if let Some((_, old_cost)) = g.map.remove(&key) {
            g.used_bytes = g.used_bytes.saturating_sub(old_cost);
        }
        while g.map.len() >= self.max_entries || g.used_bytes.saturating_add(cost) > self.max_bytes
        {
            let Some(oldest) = g.order.pop_front() else {
                break;
            };
            if let Some((_, evicted_cost)) = g.map.remove(&oldest) {
                g.used_bytes = g.used_bytes.saturating_sub(evicted_cost);
            }
        }
        if g.map.len() < self.max_entries && g.used_bytes.saturating_add(cost) <= self.max_bytes {
            g.used_bytes = g.used_bytes.saturating_add(cost);
            g.order.push_back(key.clone());
            g.map.insert(key, (value, cost));
        }
        assert!(
            g.map.len() <= self.max_entries,
            "cache entry bound violated"
        );
        assert!(g.used_bytes <= self.max_bytes, "cache byte bound violated");
    }

    pub fn used_bytes(&self) -> usize {
        self.lock_clean().used_bytes
    }

    pub fn len(&self) -> usize {
        self.lock_clean().map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lock_clean().map.is_empty()
    }
}

pub struct AppState {
    pub cfg: Config,
    pub store: Store,
    pub backend: Arc<dyn RepoBackend>,
    /// Present with the GitHub backend (empty until first-run setup creates the App);
    /// used for admin sign-in and App setup.
    pub github_slot: Option<Arc<GitHubSlot>>,
    pub clock: Arc<dyn Clock>,
    pub backoff: Arc<dyn Backoff>,
    /// `/changes` responses never change for a given (repo, since, head, format).
    /// Never stores per-agent `pending_reviews` data.
    pub changes_cache: BoundedCache<(String, String)>,
    /// Total tree size per commit, for the repo size limit.
    pub size_cache: BoundedCache<u64>,
}

pub type Shared = Arc<AppState>;

impl AppState {
    pub fn now(&self) -> i64 {
        self.clock.now()
    }

    /// The GitHub App or OAuth client, once configured.
    pub fn github(&self) -> Option<Arc<GitHub>> {
        self.github_slot.as_ref().and_then(|s| s.get())
    }

    /// GitHub backend without an App or OAuth client yet: waiting for first-run setup.
    pub fn needs_app_setup(&self) -> bool {
        self.github_slot.as_ref().is_some_and(|s| s.get().is_none())
    }

    pub fn new(
        cfg: Config,
        store: Store,
        backend: Arc<dyn RepoBackend>,
        github_slot: Option<Arc<GitHubSlot>>,
    ) -> Shared {
        Self::new_with_runtime(
            cfg,
            store,
            backend,
            github_slot,
            Arc::new(SystemClock),
            Arc::new(ExponentialBackoff),
        )
    }

    pub fn new_with_runtime(
        cfg: Config,
        store: Store,
        backend: Arc<dyn RepoBackend>,
        github_slot: Option<Arc<GitHubSlot>>,
        clock: Arc<dyn Clock>,
        backoff: Arc<dyn Backoff>,
    ) -> Shared {
        Arc::new(AppState {
            cfg,
            store,
            backend,
            github_slot,
            clock,
            backoff,
            changes_cache: BoundedCache::new(CHANGES_CACHE_MAX_ENTRIES, CHANGES_CACHE_MAX_BYTES),
            size_cache: BoundedCache::new(SIZE_CACHE_MAX_ENTRIES, SIZE_CACHE_MAX_BYTES),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_cache_enforces_entry_and_byte_limits() {
        let cache: BoundedCache<String> = BoundedCache::new(4, 100);
        // Oversized item is skipped without panicking.
        cache.insert("huge".into(), "x".repeat(200), 200);
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.used_bytes(), 0);

        for i in 0..10 {
            let k = format!("k{i}");
            let v = "a".repeat(30);
            cache.insert(k, v, 30);
            assert!(cache.len() <= 4);
            assert!(cache.used_bytes() <= 100);
        }
        assert!(cache.get("k9").is_some());
        assert!(cache.get("k0").is_none());
    }
}
