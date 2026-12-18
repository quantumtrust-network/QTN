//! Deterministic per-master policy. All coordinates are finalized chain inputs.
//! A budget is an aggregate. The order/target owning each hold must be checked
//! by the caller (Protocol 21 reconciles pending holds against the queue).
use super::VetKdIdentityScope;
use crate::{
    threshold::{Id, MASTER_LIMIT},
    time_util::days_from_civil,
};
use cbor2::Cbor;

pub const ATTEMPTS: u64 = 5;
pub const BASE_ENQUEUE_GAS: u64 = 5;
pub const MAINTENANCE: u64 = 4096;
pub const IDENTITY_CAP: u64 = MASTER_LIMIT / 4 * 3;
pub const BEACON_ROUNDS: u64 = 1 << 17;
pub const PULSE_SECONDS: u64 = 600;

/// Explicit opt-in. The default legacy CLI continues to mean exact seconds.
pub fn public_pulse(earliest: u64) -> Result<u64, String> {
    earliest
        .div_ceil(PULSE_SECONDS)
        .checked_mul(PULSE_SECONDS)
        .ok_or_else(|| "TIMELOCK_OVERFLOW".into())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Beacon { first: u64 },
    Utc { first_year: u16 },
    Height { start: u64, end: u64 },
    Identity,
}

impl Purpose {
    /// Half-open interval. No wall-clock/height conversion is allowed.
    pub fn range(self) -> Result<Option<std::ops::Range<u64>>, String> {
        let range = match self {
            Self::Identity => return Ok(None),
            Self::Height { start, end } if start < end => start..end,
            Self::Beacon { first } if first != 0 => {
                first..first.checked_add(BEACON_ROUNDS).ok_or("ROUND_OVERFLOW")?
            }
            Self::Utc { first_year } if (1970..=9996).contains(&first_year) => {
                let jan = |year| days_from_civil(year, 1, 1) as u64 * 86_400;
                jan(i64::from(first_year))..jan(i64::from(first_year) + 3)
            }
            _ => return Err("INVALID_MASTER_RANGE".into()),
        };
        Ok(Some(range))
    }

    pub fn check_scope(self, scope: &VetKdIdentityScope) -> Result<(), String> {
        use VetKdIdentityScope::*;
        let coordinate = match (self, scope) {
            (Self::Beacon { .. }, BeaconRound { round }) => *round,
            (Self::Utc { .. }, TimeLockUnixSec { unlock_unix_secs }) => *unlock_unix_secs,
            (Self::Height { .. }, TimeLock { unlock_height }) => *unlock_height,
            (Self::Identity, AccountPrivate { .. } | VerifiedDomain { .. }) => return Ok(()),
            _ => return Err("KEY_SCOPE_MISMATCH".into()),
        };
        if !self.range()?.is_some_and(|r| r.contains(&coordinate)) {
            return Err("KEY_SCOPE_MISMATCH".into());
        }
        Ok(())
    }
}

/// Source of a hold. Free space is always recomputed, never incremented.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Free,
    Scheduled,
    Targeted,
    Maintenance,
    Recovery,
    NewIdentity,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MasterBudget {
    #[cbor(key = 1)]
    pub key_id: Id,
    #[cbor(key = 2)]
    pub used: u64,
    #[cbor(key = 3)]
    pub scheduled: u64,
    #[cbor(key = 4)]
    pub targeted: u64,
    #[cbor(key = 5)]
    pub pending: u64,
    #[cbor(key = 6)]
    pub maintenance: u64,
    #[cbor(key = 7)]
    pub recovery: u64,
    #[cbor(key = 8)]
    pub used_new: u64,
    #[cbor(key = 9)]
    pub pending_new: u64,
}

impl MasterBudget {
    pub fn legacy(key_id: Id, used: u64, pending: u64) -> Result<Self, String> {
        let mut b = Self {
            key_id,
            used,
            pending,
            scheduled: 0,
            targeted: 0,
            maintenance: 0,
            recovery: 0,
            used_new: 0,
            pending_new: 0,
        };
        b.maintenance = MAINTENANCE.min(b.free()?);
        Ok(b)
    }

    pub fn prepare(key_id: Id, purpose: Purpose) -> Result<Self, String> {
        let mut b = Self::legacy(key_id, 0, 0)?;
        let range = purpose.range()?;
        match purpose {
            Purpose::Beacon { .. } => b.scheduled = ATTEMPTS * BEACON_ROUNDS,
            Purpose::Utc { .. } => {
                let range = range.ok_or("INVALID_MASTER_RANGE")?;
                b.scheduled = (range.end - range.start) / PULSE_SECONDS * ATTEMPTS;
            }
            Purpose::Identity => b.recovery = MASTER_LIMIT - IDENTITY_CAP - MAINTENANCE,
            Purpose::Height { .. } => {}
        }
        b.free()?;
        Ok(b)
    }

    pub fn free(&self) -> Result<u64, String> {
        if *self.key_id == [0; 32]
            || self.used_new > self.used
            || self.pending_new > self.pending
            || self
                .used_new
                .checked_add(self.pending_new)
                .is_none_or(|n| n > IDENTITY_CAP)
        {
            return Err("INVALID_MASTER_BUDGET".into());
        }
        [
            self.used,
            self.scheduled,
            self.targeted,
            self.pending,
            self.maintenance,
            self.recovery,
        ]
        .into_iter()
        .try_fold(MASTER_LIMIT, |n, v| n.checked_sub(v))
        .ok_or_else(|| "NO_UNRESERVED_CAPACITY".into())
    }

    pub fn plan_identity_successor(&self) -> Result<bool, String> {
        self.free()?;
        Ok(100 * self.used_new >= 60 * MASTER_LIMIT)
    }

    pub fn should_switch_identity(&self) -> Result<bool, String> {
        Ok(self.free()? < ATTEMPTS || IDENTITY_CAP - self.used_new - self.pending_new < ATTEMPTS)
    }

    /// Either commit the complete transition or leave all fields untouched.
    fn apply(&mut self, f: impl FnOnce(&mut Self) -> Result<(), String>) -> Result<(), String> {
        self.free()?;
        let mut next = self.clone();
        f(&mut next)?;
        next.free()?;
        *self = next;
        Ok(())
    }

    pub fn reserve(&mut self, from_recovery: bool) -> Result<(), String> {
        self.apply(|b| {
            if from_recovery {
                b.recovery = b
                    .recovery
                    .checked_sub(ATTEMPTS)
                    .ok_or("NO_UNRESERVED_CAPACITY")?;
            }
            b.targeted += ATTEMPTS;
            Ok(())
        })
    }

    pub fn hold(&mut self, source: Source, n: u64) -> Result<(), String> {
        if !(1..=ATTEMPTS).contains(&n) {
            return Err("INVALID_ATTEMPT_COUNT".into());
        }
        self.apply(|b| {
            let from = match source {
                Source::Scheduled => Some(&mut b.scheduled),
                Source::Targeted => Some(&mut b.targeted),
                Source::Recovery => Some(&mut b.recovery),
                Source::Maintenance => Some(&mut b.maintenance),
                Source::NewIdentity => {
                    b.pending_new += n;
                    None
                }
                Source::Free => None,
            };
            if let Some(bucket) = from {
                *bucket = bucket.checked_sub(n).ok_or("NO_UNRESERVED_CAPACITY")?;
            }
            b.pending += n;
            Ok(())
        })
    }

    pub fn authorize(&mut self, source: Source) -> Result<u64, String> {
        self.apply(|b| {
            b.pending = b.pending.checked_sub(1).ok_or("UNRESERVED_ATTEMPT")?;
            if source == Source::NewIdentity {
                b.pending_new = b.pending_new.checked_sub(1).ok_or("UNRESERVED_ATTEMPT")?;
                b.used_new += 1;
            }
            b.used += 1;
            Ok(())
        })?;
        Ok(self.used)
    }

    /// Return only the *unused* attempts. The caller selects the destination
    /// from the order's immutable source, expiry and settlement outcome.
    pub fn release(&mut self, source: Source, destination: Source, n: u64) -> Result<(), String> {
        if n > ATTEMPTS
            || !matches!(
                (source, destination),
                (Source::Free, Source::Free)
                    | (Source::Maintenance, Source::Maintenance)
                    | (Source::Recovery, Source::Recovery)
                    | (
                        Source::Targeted,
                        Source::Targeted | Source::Free | Source::Recovery
                    )
                    | (Source::Scheduled, Source::Scheduled | Source::Free)
                    | (Source::NewIdentity, Source::Free | Source::Recovery)
            )
        {
            return Err("INVALID_RETURN_BUCKET".into());
        }
        self.apply(|b| {
            b.pending = b.pending.checked_sub(n).ok_or("UNRESERVED_ATTEMPT")?;
            if source == Source::NewIdentity {
                b.pending_new = b.pending_new.checked_sub(n).ok_or("UNRESERVED_ATTEMPT")?;
            }
            match destination {
                Source::Maintenance => b.maintenance += n,
                Source::Recovery => b.recovery += n,
                Source::Scheduled => b.scheduled += n,
                Source::Targeted => b.targeted += n,
                Source::Free => {}
                Source::NewIdentity => unreachable!(),
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn last_five_and_reservation() {
        let mut b = MasterBudget::legacy(Id::new([1; 32]), MASTER_LIMIT - 10, 0).unwrap();
        b.maintenance = 0;
        b.scheduled = 5;
        b.reserve(false).unwrap();
        let snapshot = b.clone();
        assert!(b.hold(Source::Free, 5).is_err());
        assert_eq!(b, snapshot);
        b.hold(Source::Targeted, 5).unwrap();
        for _ in 0..2 {
            b.authorize(Source::Targeted).unwrap();
        }
        b.release(Source::Targeted, Source::Free, 3).unwrap();
        assert_eq!(
            (b.used, b.scheduled, b.pending, b.free().unwrap()),
            (MASTER_LIMIT - 8, 5, 0, 3)
        );
        let mut last = MasterBudget::legacy(b.key_id, MASTER_LIMIT - 1, 1).unwrap();
        assert_eq!(last.authorize(Source::Free).unwrap(), MASTER_LIMIT);
        assert!(last.authorize(Source::Free).is_err());
        last.pending = u64::MAX;
        assert!(last.free().is_err());
    }

    #[test]
    fn calendar_boundaries_and_purpose_isolation() {
        let id = Id::new([2; 32]);
        let a = Purpose::Utc { first_year: 2027 };
        let b = Purpose::Utc { first_year: 2030 };
        let utc = |unlock_unix_secs| VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs };
        let end = a.range().unwrap().unwrap().end;
        assert_eq!(end, 1_893_456_000);
        assert_eq!(public_pulse(end - 299).unwrap(), end);
        assert_eq!(public_pulse(end).unwrap(), end);
        assert!(public_pulse(u64::MAX).is_err());
        a.check_scope(&utc(end - 299)).unwrap();
        assert!(a.check_scope(&utc(end)).is_err());
        b.check_scope(&utc(end)).unwrap();
        assert!(b
            .check_scope(&VetKdIdentityScope::TimeLock { unlock_height: end })
            .is_err());
        assert_eq!(
            MasterBudget::prepare(id, a).unwrap().free().unwrap(),
            255_360
        );
        assert_eq!(
            MasterBudget::prepare(id, b).unwrap().free().unwrap(),
            255_360
        );
        assert_eq!(
            MasterBudget::prepare(id, Purpose::Utc { first_year: 2029 })
                .unwrap()
                .free()
                .unwrap(),
            256_080
        );
        let beacon = Purpose::Beacon { first: 1 };
        let mut budget = MasterBudget::prepare(id, beacon).unwrap();
        assert_eq!(budget.scheduled, 655_360);
        budget.hold(Source::Scheduled, 5).unwrap();
        budget.release(Source::Scheduled, Source::Free, 5).unwrap();
        assert_eq!(
            (budget.used, budget.pending, budget.scheduled),
            (0, 0, 655_355)
        );
    }

    #[test]
    fn planning_counts_only_finalized_business() {
        let mut b = MasterBudget::prepare(Id::new([3; 32]), Purpose::Identity).unwrap();
        b.hold(Source::Maintenance, 1).unwrap();
        b.authorize(Source::Maintenance).unwrap();
        assert_eq!(
            (b.used, b.maintenance, b.free().unwrap()),
            (1, 4095, IDENTITY_CAP)
        );
        b.used_new = 629_145;
        b.used += b.used_new;
        b.hold(Source::NewIdentity, 5).unwrap();
        assert!(!b.plan_identity_successor().unwrap());
        b.authorize(Source::NewIdentity).unwrap();
        assert!(b.plan_identity_successor().unwrap());
        b.release(Source::NewIdentity, Source::Free, 4).unwrap();
        b.used_new = IDENTITY_CAP - 5;
        b.used = 1 + b.used_new;
        b.hold(Source::NewIdentity, 5).unwrap();
        assert!(b.should_switch_identity().unwrap());
        let held = b.clone();
        assert!(b.hold(Source::NewIdentity, 5).is_err());
        assert_eq!(b, held);
        b.release(Source::NewIdentity, Source::Recovery, 5).unwrap();
        assert_eq!(b.free().unwrap(), 0);
    }
}
