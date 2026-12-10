//! Injectable runtime primitives (`Clock`, `Backoff`, deterministic PRNG) so time-dependent
//! and retry paths run deterministically in tests and simulation.

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

/// Wall-clock source (Unix seconds).
pub trait Clock: Send + Sync {
    fn now(&self) -> i64;
}

/// Real system clock.
#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
}

/// Deterministic clock for tests and simulation.
#[derive(Debug)]
pub struct ManualClock(AtomicI64);

impl ManualClock {
    pub fn new(unix_secs: i64) -> Self {
        assert!(unix_secs >= 0, "unix timestamp must be non-negative");
        Self(AtomicI64::new(unix_secs))
    }

    pub fn advance(&self, delta_secs: i64) -> i64 {
        assert!(delta_secs >= 0, "manual clock must move forward");
        self.0.fetch_add(delta_secs, Ordering::SeqCst) + delta_secs
    }

    pub fn set(&self, unix_secs: i64) {
        assert!(unix_secs >= 0, "unix timestamp must be non-negative");
        self.0.store(unix_secs, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Retry backoff delay provider for compare-and-swap commit retries.
pub trait Backoff: Send + Sync {
    fn delay(&self, attempt: u32) -> Duration;
}

/// Production exponential backoff with jitter (100ms << attempt, half-to-full range).
#[derive(Debug, Default)]
pub struct ExponentialBackoff;

impl Backoff for ExponentialBackoff {
    fn delay(&self, attempt: u32) -> Duration {
        let shift = attempt.min(10);
        let base = 100u64 << shift;
        let jitter = rand::random::<u64>() % (base / 2 + 1);
        Duration::from_millis(base / 2 + jitter)
    }
}

/// Zero-delay backoff for deterministic simulation and fast tests.
#[derive(Debug, Default)]
pub struct ZeroBackoff;

impl Backoff for ZeroBackoff {
    fn delay(&self, _attempt: u32) -> Duration {
        Duration::ZERO
    }
}

/// Small deterministic xorshift64* PRNG for simulation and tests.
#[derive(Debug, Clone)]
pub struct SeededRng(u64);

impl SeededRng {
    pub fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn gen_range(&mut self, upper: usize) -> usize {
        assert!(upper > 0, "upper bound must be > 0");
        (self.next_u64() as usize) % upper
    }

    pub fn gen_bool(&mut self, pct: u64) -> bool {
        assert!(pct <= 100, "percentage must be <= 100");
        (self.next_u64() % 100) < pct
    }

    pub fn chance(&mut self, numerator: u64, denominator: u64) -> bool {
        assert!(denominator > 0, "denominator must be > 0");
        (self.next_u64() % denominator) < numerator
    }
}
