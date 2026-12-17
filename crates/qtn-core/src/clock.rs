//! BFT monotonic wall-clock milliseconds, 2-second economic slots, and `ChainClock` modes.
//!
//! - **Simplex / physical wall-clock mode (`genesis_unix_ms > 0`)**: block `height` advances
//!   contiguously (`1, 2, 3, ...`) while `timestamp_unix_ms` is strictly monotonic
//!   (`ts > parent_ts`). Economic time (base emission, 1-hour `GasRateState` windows, 24-hour
//!   `EmissionEmaState` epochs, 30-day decay steps, and wall-slot `StrongBeacon` rounds) advances
//!   by deterministic 2-second wall slots [`wall_slot`] (`floor((ts - genesis_unix_ms) / 2000)`).
//!   Burst blocks inside the same 2-second slot emit `0` slots (`emission_slots == 0`), and
//!   downtime catch-up is capped at [`MAX_EMISSION_SLOTS_PER_BLOCK`] (`1,800` slots = `1 h`).
//! - **Legacy single-host [`ChainClock::WallClock`] mode**: advances height to `max(prev + 1, slot)`
//!   with run-ahead bounded by [`MAX_RUN_AHEAD_SLOTS`]; when `genesis_unix_ms > 0`, emission still
//!   follows [`wall_slot_emission_slots`].
//! - **[`ChainClock::Manual`] (`genesis_unix_ms == 0`)**: clockless unit tests & deterministic
//!   simulations (`height = prev + 1`, `emission_slots = clamp(delta_h, 1, 1800)`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Protocol baseline economic slot length (`2,000 ms`).
pub const SLOT_MS: u64 = 2_000;
/// Minimum strictly positive timestamp increment between adjacent blocks (`1 ms`).
pub const MIN_BLOCK_TIMESTAMP_STEP_MS: u64 = 1;
/// Steady-state Simplex pacing target (`2,000 ms` when idle; bursts advance at [`MIN_BURST_PACE_MS`]).
pub const TARGET_SIMPLEX_PACE_MS: u64 = 2_000;
/// Minimum burst pacing interval (`250 ms`) when high-priority transactions are queued.
pub const MIN_BURST_PACE_MS: u64 = 250;
/// Maximum positive future clock skew tolerated during live BFT `Notarize` voting (`5,000 ms`).
/// Covers global WAN NTP jitter (`< 50 ms`) while preventing a malicious Leader from advancing
/// consensus time more than 5 seconds ahead of honest validators.
pub const MAX_FUTURE_CLOCK_SKEW_MS: u64 = 5_000;
/// Maximum number of slots block production may run ahead of the wall clock (`10 min`).
pub const MAX_RUN_AHEAD_SLOTS: u64 = 300;
/// Maximum number of elapsed 2-second slots one block pays emission for (`1,800` = `1 h`;
/// downtime beyond that is not back-paid).
pub const MAX_EMISSION_SLOTS_PER_BLOCK: u64 = 1_800;

/// Current UNIX time in milliseconds.
pub fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// `Instant`-anchored monotonic wall-clock guard that prevents small NTP backward slews from
/// stepping backward while detecting and recovering from anomalous forward UTC clock jumps
/// (`R2-TB-07`, `B22`).
#[derive(Clone, Debug)]
pub struct MonotonicWallClock {
    anchor_steady_ms: u64,
    anchor_unix_ms: u64,
    last_returned_ms: u64,
    jump_events: u64,
    last_drift_ms: u64,
    next_warning_ms: u64,
}

/// Threshold above which a divergence between `SystemTime` and monotonic `Instant` elapsed time
/// is classified as a wall-clock step/jump rather than normal NTP slew (`2,500 ms`).
pub const CLOCK_JUMP_DETECT_THRESHOLD_MS: u64 = MAX_FUTURE_CLOCK_SKEW_MS / 2;

impl MonotonicWallClock {
    pub fn new(initial_unix_ms: u64, initial_steady_ms: u64) -> Self {
        Self {
            anchor_steady_ms: initial_steady_ms,
            anchor_unix_ms: initial_unix_ms,
            last_returned_ms: initial_unix_ms,
            jump_events: 0,
            last_drift_ms: 0,
            next_warning_ms: 0,
        }
    }

    /// Advances the clock using a fresh `(sys_unix_ms, steady_ms)` sample.
    ///
    /// - Under normal operation (`|sys_unix_ms - steady_predicted| <= CLOCK_JUMP_DETECT_THRESHOLD_MS`),
    ///   smoothly follows `sys_unix_ms` clamped to `>= last_returned_ms` (absorbs sub-2.5 s NTP slews).
    /// - If `sys_unix_ms` spikes sharply forward and is later corrected back down by NTP (so
    ///   `sys_unix_ms + MAX_FUTURE_CLOCK_SKEW_MS < last_returned_ms`), re-anchors to the corrected
    ///   system UTC time instead of pinning the process at the stale future spike (`B22`, `R2-TB-07`).
    /// - Returns `(unix_ms, jumped)` where `jumped == true` signals operators/logs of a step event.
    pub fn sample(&mut self, sys_unix_ms: u64, steady_ms: u64) -> (u64, bool) {
        let elapsed = steady_ms.saturating_sub(self.anchor_steady_ms);
        let predicted = self.anchor_unix_ms.saturating_add(elapsed);
        let drift = sys_unix_ms.abs_diff(predicted);
        if drift > CLOCK_JUMP_DETECT_THRESHOLD_MS {
            self.jump_events = self.jump_events.saturating_add(1);
            self.last_drift_ms = drift;
            // Re-anchor steady baseline to current system UTC:
            self.anchor_steady_ms = steady_ms;
            self.anchor_unix_ms = sys_unix_ms;
            if sys_unix_ms.saturating_add(MAX_FUTURE_CLOCK_SKEW_MS) < self.last_returned_ms {
                // Recovery after an anomalous forward jump was corrected by NTP (`B22`):
                // release the stale future pin immediately so live proposals/voting resume cleanly.
                self.last_returned_ms = sys_unix_ms;
                return (sys_unix_ms, true);
            }
            let out = self.last_returned_ms.max(sys_unix_ms);
            self.last_returned_ms = out;
            return (out, true);
        }
        let out = self.last_returned_ms.max(sys_unix_ms);
        self.last_returned_ms = out;
        (out, false)
    }

    #[inline]
    pub fn jump_events(&self) -> u64 {
        self.jump_events
    }
}

pub const CLOCK_WARNING_INTERVAL_MS: u64 = 30_000;
static CLOCK_JUMPS: AtomicU64 = AtomicU64::new(0);
static LAST_DRIFT_MS: AtomicU64 = AtomicU64::new(0);

/// Host-wide jump count and absolute drift of the last jump, in milliseconds.
pub fn clock_health() -> (u64, u64) {
    (
        CLOCK_JUMPS.load(Ordering::Relaxed),
        LAST_DRIFT_MS.load(Ordering::Relaxed),
    )
}

/// Monotonicity-protected local UNIX wall clock in milliseconds backed by `Instant` drift
/// detection so small NTP backward slews never regress time, while anomalous forward UTC jumps
/// recover once NTP corrects the host clock instead of permanently pinning the process (`B22`).
pub fn monotonic_unix_now_ms() -> u64 {
    static STATE: OnceLock<(Instant, Mutex<MonotonicWallClock>)> = OnceLock::new();
    let (epoch_inst, lock) = STATE.get_or_init(|| {
        let inst = Instant::now();
        let now = unix_now_ms();
        (inst, Mutex::new(MonotonicWallClock::new(now, 0)))
    });
    let mut guard = lock.lock().unwrap();
    let sys_ms = unix_now_ms();
    let steady_ms = epoch_inst.elapsed().as_millis() as u64;
    let (out, jumped) = guard.sample(sys_ms, steady_ms);
    if jumped {
        let jumps = guard.jump_events();
        CLOCK_JUMPS.store(jumps, Ordering::Relaxed);
        LAST_DRIFT_MS.store(guard.last_drift_ms, Ordering::Relaxed);
        if steady_ms >= guard.next_warning_ms {
            guard.next_warning_ms = steady_ms.saturating_add(CLOCK_WARNING_INTERVAL_MS);
            drop(guard);
            eprintln!(
                "[qtn-clock] WARNING: host UTC clock jump detected (sys_ms={sys_ms}, steady_ms={steady_ms}, returned={out}, jumps={jumps})"
            );
        }
    }
    out
}

/// Deterministic integer 2-second wall-clock slot index relative to `genesis_unix_ms`:
/// `floor(max(0, timestamp_unix_ms - genesis_unix_ms) / SLOT_MS)`.
#[inline]
pub const fn wall_slot(genesis_unix_ms: u64, timestamp_unix_ms: u64) -> u64 {
    timestamp_unix_ms.saturating_sub(genesis_unix_ms) / SLOT_MS
}

/// Deterministic number of elapsed 2-second wall-clock slots settled by a BFT block at
/// `new_timestamp_unix_ms` following a parent at `prev_timestamp_unix_ms` (`0..=MAX_EMISSION_SLOTS_PER_BLOCK`).
///
/// Burst blocks produced within the same 2-second wall-clock slot naturally yield `0` base emission
/// slots, eliminating fast-block inflation while preserving contiguous `1, 2, 3, ...` block heights.
#[inline]
pub fn wall_slot_emission_slots(
    genesis_unix_ms: u64,
    prev_timestamp_unix_ms: u64,
    new_timestamp_unix_ms: u64,
) -> u64 {
    wall_slot(genesis_unix_ms, new_timestamp_unix_ms)
        .saturating_sub(wall_slot(genesis_unix_ms, prev_timestamp_unix_ms))
        .min(MAX_EMISSION_SLOTS_PER_BLOCK)
}

/// How block heights advance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ChainClock {
    /// `height = prev + 1` (unit tests, simulations).
    #[default]
    Manual,
    /// `height = max(prev + 1, slot(now))`, `slot = (now - genesis) / SLOT_MS`.
    WallClock { genesis_unix_ms: u64 },
}

impl ChainClock {
    /// Rebuilds the clock from its persisted genesis time (`0` = [`ChainClock::Manual`]).
    pub fn from_genesis_ms(genesis_unix_ms: u64) -> Self {
        if genesis_unix_ms == 0 {
            Self::Manual
        } else {
            Self::WallClock { genesis_unix_ms }
        }
    }

    /// Persisted genesis time (`0` for [`ChainClock::Manual`]).
    pub fn genesis_unix_ms(&self) -> u64 {
        match self {
            Self::Manual => 0,
            Self::WallClock { genesis_unix_ms } => *genesis_unix_ms,
        }
    }

    /// Wall-clock slot at `now_ms` (`None` in manual mode).
    pub fn slot_at(&self, now_ms: u64) -> Option<u64> {
        match self {
            Self::Manual => None,
            Self::WallClock { genesis_unix_ms } => {
                Some(now_ms.saturating_sub(*genesis_unix_ms) / SLOT_MS)
            }
        }
    }

    /// Height of the next block produced at `now_ms` after a block at `prev_height`.
    pub fn next_height(&self, prev_height: u64, now_ms: u64) -> Result<u64, String> {
        let next = prev_height.checked_add(1).ok_or("height overflow")?;
        match self.slot_at(now_ms) {
            None => Ok(next),
            Some(slot) => {
                if next > slot.saturating_add(MAX_RUN_AHEAD_SLOTS) {
                    return Err(format!(
                        "BLOCK_RATE_LIMITED: block #{} would run more than {} slots ahead of wall-clock slot #{}; retry shortly",
                        next, MAX_RUN_AHEAD_SLOTS, slot
                    ));
                }
                Ok(next.max(slot))
            }
        }
    }
}

impl ChainClock {
    /// Checks a height pinned in advance (e.g. a certificate whose SMT proof was built for it):
    /// manual mode needs `prev + 1`; wall-clock mode needs `prev < h <= slot(now) + run-ahead`.
    pub fn check_height(&self, prev_height: u64, height: u64, now_ms: u64) -> Result<(), String> {
        let next = prev_height.checked_add(1).ok_or("height overflow")?;
        match self.slot_at(now_ms) {
            None if height == next => Ok(()),
            None => Err(format!(
                "BLOCK_HEIGHT_MISMATCH: manual clock expects block #{}, got #{}",
                next, height
            )),
            Some(slot) => {
                if height < next {
                    return Err(format!(
                        "BLOCK_HEIGHT_MISMATCH: block #{} is not after #{}",
                        height, prev_height
                    ));
                }
                if height > slot.saturating_add(MAX_RUN_AHEAD_SLOTS) {
                    return Err(format!(
                        "BLOCK_RATE_LIMITED: block #{} would run more than {} slots ahead of wall-clock slot #{}; retry shortly",
                        height, MAX_RUN_AHEAD_SLOTS, slot
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Number of slots a block at `new_height` (after `prev_height`) pays emission for:
/// `clamp(new - prev, 1, MAX_EMISSION_SLOTS_PER_BLOCK)`.
pub fn emission_slots(prev_height: u64, new_height: u64) -> u64 {
    new_height
        .saturating_sub(prev_height)
        .clamp(1, MAX_EMISSION_SLOTS_PER_BLOCK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_heights_run_ahead_cap_and_emission_slots() {
        assert_eq!(ChainClock::Manual.next_height(7, 123), Ok(8));
        let g = 1_000_000;
        let c = ChainClock::WallClock { genesis_unix_ms: g };
        // Idle chain: the next block lands in the current slot.
        assert_eq!(c.next_height(3, g + 100 * SLOT_MS + 1), Ok(100));
        // Burst within one slot: heights run ahead by one per block ...
        assert_eq!(c.next_height(100, g + 100 * SLOT_MS), Ok(101));
        // ... but never more than MAX_RUN_AHEAD_SLOTS ahead of the clock.
        let err = c
            .next_height(100 + MAX_RUN_AHEAD_SLOTS, g + 100 * SLOT_MS)
            .unwrap_err();
        assert!(err.contains("BLOCK_RATE_LIMITED"));
        assert_eq!(emission_slots(10, 11), 1);
        assert_eq!(emission_slots(10, 40), 30);
        assert_eq!(emission_slots(0, 10_000_000), MAX_EMISSION_SLOTS_PER_BLOCK);
        // Pinned heights: anything after `prev` up to the run-ahead cap (manual: exactly prev+1).
        assert!(c.check_height(100, 101, g + 500 * SLOT_MS).is_ok());
        assert!(c.check_height(100, 100, g + 500 * SLOT_MS).is_err());
        assert!(c.check_height(100, 500 + MAX_RUN_AHEAD_SLOTS + 1, g + 500 * SLOT_MS).is_err());
        assert!(ChainClock::Manual.check_height(7, 8, 0).is_ok());
        assert!(ChainClock::Manual.check_height(7, 9, 0).is_err());
        assert_eq!(ChainClock::from_genesis_ms(0), ChainClock::Manual);
        assert_eq!(ChainClock::from_genesis_ms(g).genesis_unix_ms(), g);

        // Wall-slot decoupled emission: 5 burst blocks within one 2s slot pay exactly 1 slot total.
        let mut total = 0;
        let ts_seq = [g, g + 2_000, g + 2_250, g + 2_500, g + 2_750, g + 3_999];
        for pair in ts_seq.windows(2) {
            total += wall_slot_emission_slots(g, pair[0], pair[1]);
        }
        assert_eq!(total, 1);
        assert_eq!(
            wall_slot_emission_slots(g, g, g + 10_000 * SLOT_MS),
            MAX_EMISSION_SLOTS_PER_BLOCK
        );
    }
}
