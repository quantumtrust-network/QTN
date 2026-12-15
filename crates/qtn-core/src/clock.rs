//! Wall-clock slot heights.
//!
//! In [`ChainClock::WallClock`] mode a block's height is the index of the 2-second slot it was
//! produced in (`height = max(prev + 1, slot(now))`). Every block-denominated parameter (24h
//! epochs, 1h Gas windows, 14/28-day unbonding, MTC expiry heights) therefore keeps its wall-clock
//! meaning even though the single-host devnet only produces a block when there is work to do, and
//! emission is paid per ELAPSED slot (capped per block) instead of per request.
//!
//! Bursts may run at most [`MAX_RUN_AHEAD_SLOTS`] ahead of the wall clock; beyond that, block
//! production is refused (`BLOCK_RATE_LIMITED`) until time catches up. [`ChainClock::Manual`]
//! (`height = prev + 1`) is used by unit tests and simulations.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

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

/// Monotonicity-protected local UNIX wall clock in milliseconds (never steps backward across
/// local NTP adjustments within a running process).
pub fn monotonic_unix_now_ms() -> u64 {
    static LAST_UNIX_MS: AtomicU64 = AtomicU64::new(0);
    let now = unix_now_ms();
    LAST_UNIX_MS.fetch_max(now, Ordering::Relaxed).max(now)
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
