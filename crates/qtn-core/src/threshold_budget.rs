//! Genesis-committed activation and K0 migration. Old snapshots omit the
//! optional policy completely. No local node flag can change its meaning.
use super::{Accounting, Call, Id, PendingSyscallEntry, Slot, MASTER_LIMIT};
use crate::pq_vetkd::lifecycle::{MasterBudget, Source, ATTEMPTS, BASE_ENQUEUE_GAS, MAINTENANCE};
use cbor2::Cbor;

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdPolicy {
    #[cbor(key = 1)]
    activation_height: u64,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    live: Option<Holds>,
}

// U and the epoch cursors remain authoritative in Accounting. Never maintain
// a second writable copy. VK is a checked, independently provable projection.
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
struct Holds {
    #[cbor(key = 1)]
    pending: u64,
    #[cbor(key = 2)]
    maintenance: u64,
}

impl VetKdPolicy {
    pub fn at_height(height: u64) -> Result<Self, String> {
        if height == 0 {
            return Err("INVALID_VETKD_ACTIVATION_HEIGHT".into());
        }
        Ok(Self {
            activation_height: height,
            live: None,
        })
    }
}

fn pending_attempts<'a>(calls: impl IntoIterator<Item = &'a Call>, key: Id) -> Result<u64, String> {
    calls.into_iter().try_fold(0u64, |pending, call| {
        if !matches!(call, Call::VetKdDerive { .. }) {
            return Ok(pending);
        }
        let e = call.execution().ok_or("missing vetKD execution")?;
        if e.context.key_id != key || e.context.key_slot != Slot::VetKd {
            return Err("UNKNOWN_MASTER".into());
        }
        pending
            .checked_add(e.remaining()?)
            .ok_or_else(|| "VETKD_PENDING_OVERFLOW".into())
    })
}

impl PendingSyscallEntry {
    fn remaining(&self) -> Result<u64, String> {
        ATTEMPTS
            .checked_sub(u64::from(self.next_attempt))
            .ok_or_else(|| "INVALID_ATTEMPT_COUNT".into())
    }
}

impl Accounting {
    pub fn vetkd_budget(&self) -> Result<Option<MasterBudget>, String> {
        let Some(policy) = &self.vetkd_policy else {
            return Ok(None);
        };
        if policy.activation_height == 0 {
            return Err("INVALID_VETKD_ACTIVATION_HEIGHT".into());
        }
        let Some(held) = &policy.live else {
            return Ok(None);
        };
        let mut b =
            MasterBudget::legacy(self.master.master_key_id, self.master.used, held.pending)?;
        if held.maintenance > b.maintenance {
            return Err("INVALID_MASTER_BUDGET".into());
        }
        b.maintenance = held.maintenance;
        Ok(Some(b))
    }

    pub fn vetkd_active(&self) -> bool {
        self.vetkd_policy.as_ref().is_some_and(|p| p.live.is_some())
    }

    pub(crate) fn active_vetkd_master(&self) -> Option<Id> {
        self.vetkd_active().then_some(self.master.master_key_id)
    }

    pub(crate) fn vetkd_due(&self, height: u64) -> bool {
        self.vetkd_policy
            .as_ref()
            .is_some_and(|p| height >= p.activation_height)
    }

    fn store_holds(&mut self, b: &MasterBudget) {
        self.vetkd_policy.as_mut().expect("configured policy").live = Some(Holds {
            pending: b.pending,
            maintenance: b.maintenance,
        });
    }

    pub(crate) fn begin_vetkd_block(&mut self, height: u64, calls: &[Call]) -> Result<(), String> {
        if !self.vetkd_due(height) || self.vetkd_active() {
            return Ok(());
        }
        // The parent queue is immutable. At block start calls strictly past
        // expiry have just settled. Calls at the inclusive deadline still own
        // their remaining attempts until the ordinary command pass.
        let live = calls.iter().filter(|q| {
            q.execution()
                .is_none_or(|e| height <= e.context.expires_at_height)
        });
        let pending = pending_attempts(live, self.master.master_key_id)?;
        // Unfunded legacy promises cannot be manufactured. Stop accepting new
        // work and let old calls settle/expire before migrating the remainder.
        if pending
            > MASTER_LIMIT
                .checked_sub(self.master.used)
                .ok_or("INVALID_MASTER_BUDGET")?
        {
            return Ok(());
        }
        let budget = MasterBudget::legacy(self.master.master_key_id, self.master.used, pending)?;
        self.store_holds(&budget);
        Ok(())
    }

    pub(crate) fn verify_vetkd_queue(&self, height: u64, calls: &[Call]) -> Result<(), String> {
        if let Some(b) = self.vetkd_budget()? {
            if !self.vetkd_due(height) || pending_attempts(calls, b.key_id)? != b.pending {
                return Err("VETKD_QUEUE_BUDGET_MISMATCH".into());
            }
        }
        Ok(())
    }

    pub(crate) fn hold_vetkd(&mut self, height: u64, maintenance: bool) -> Result<(), String> {
        if !self.vetkd_due(height) {
            return Ok(());
        }
        let mut b = self.vetkd_budget()?.ok_or("VETKD_MIGRATION_DRAINING")?;
        if self.master.retired || self.master.used == MASTER_LIMIT {
            return Err("MASTER_EXHAUSTED".into());
        }
        b.hold(
            if maintenance {
                Source::Maintenance
            } else {
                Source::Free
            },
            ATTEMPTS,
        )?;
        self.store_holds(&b);
        Ok(())
    }

    pub(super) fn authorize_hold(&mut self, e: &PendingSyscallEntry) -> Result<(), String> {
        if let Some(mut b) = self.vetkd_budget()? {
            b.authorize(if e.self_test.is_some() {
                Source::Maintenance
            } else {
                Source::Free
            })?;
            self.store_holds(&b);
        }
        Ok(())
    }

    pub(crate) fn settle_vetkd(&mut self, e: &PendingSyscallEntry) -> Result<(), String> {
        if e.context.key_slot != Slot::VetKd {
            return Ok(());
        }
        if let Some(mut b) = self.vetkd_budget()? {
            let bucket = if e.self_test.is_some() && self.vetkd_due(e.context.enqueued_height) {
                Source::Maintenance
            } else {
                Source::Free
            };
            b.release(bucket, bucket, e.remaining()?)?;
            if b.maintenance > MAINTENANCE {
                return Err("INVALID_MASTER_BUDGET".into());
            }
            self.store_holds(&b);
        }
        Ok(())
    }

    pub(super) fn vetkd_base_fee(&self, height: u64) -> Option<u64> {
        self.vetkd_due(height).then_some(BASE_ENQUEUE_GAS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{account_id::AccountId, pq_vetkd::PqTransportPublicKey};
    use serde_bytes::ByteBuf;
    use std::sync::Arc;

    fn order(a: &Accounting, h: u64) -> Call {
        let caller = AccountId::from_bytes([7; 16]);
        let mut call = Call::VetKdDerive {
            call_id: h,
            enqueued_height: h,
            caller_account: caller,
            enforced_scope: "test".into(),
            identity: "x".into(),
            ciphertext: None,
            tpk: PqTransportPublicKey {
                rho_tpk: Id::new([1; 32]),
                b_tpk_packed: Arc::new(ByteBuf::new()),
            },
            paid_gas: 50,
            execution: None,
        };
        call.enqueue(
            "test",
            a,
            &[0; crate::ring::PK_BYTES],
            None,
            u64::MAX,
            (caller, Id::new([0; 32])),
        )
        .unwrap();
        call
    }

    #[test]
    fn legacy_migration_preserves_usage_and_actual_remaining_attempts() {
        let mut a = Accounting::genesis([2; 32]);
        a.master.used = 19;
        a.vetkd_epoch_used.insert(1, 19);
        let legacy = cbor2::to_canonical_vec(&a).unwrap();
        let mut old = order(&a, 9);
        assert_eq!(old.refundable_gas().unwrap(), 50);
        old.execution_mut().as_mut().unwrap().next_attempt = 2;
        a.vetkd_policy = Some(VetKdPolicy::at_height(10).unwrap());
        a.begin_vetkd_block(9, &[]).unwrap();
        assert!(!a.vetkd_active());
        a.begin_vetkd_block(10, std::slice::from_ref(&old)).unwrap();
        let b = a.vetkd_budget().unwrap().unwrap();
        assert_eq!((b.used, b.pending, b.maintenance), (19, 3, 4096));
        assert!(a.verify_vetkd_queue(10, &[]).is_err());
        a.settle_vetkd(old.execution().unwrap()).unwrap();
        a.verify_vetkd_queue(10, &[]).unwrap();
        assert_eq!(a.vetkd_epoch_used[&1], 19);
        a.vetkd_policy = None;
        assert_eq!(cbor2::to_canonical_vec(&a).unwrap(), legacy);
    }

    #[test]
    fn migration_skips_only_past_deadline_calls_and_marks_the_activation_block() {
        let mut a = Accounting::genesis([3; 32]);
        a.master.used = MASTER_LIMIT - ATTEMPTS;
        let first = order(&a, 1);
        let second = order(&a, 2);
        let deadline = first.execution().unwrap().context.expires_at_height;
        let calls = [first, second];
        a.vetkd_policy = Some(VetKdPolicy::at_height(deadline).unwrap());
        a.begin_vetkd_block(deadline, &calls).unwrap();
        assert!(a.vetkd_due(deadline));
        assert_eq!(a.active_vetkd_master(), None);
        assert!(a.hold_vetkd(deadline, false).is_err());
        a.settle_vetkd(calls[0].execution().unwrap()).unwrap();
        a.begin_vetkd_block(deadline + 1, &calls).unwrap();
        assert_eq!(a.active_vetkd_master(), Some(a.master.master_key_id));
        let b = a.vetkd_budget().unwrap().unwrap();
        assert_eq!(
            (b.pending, b.maintenance, b.free().unwrap()),
            (ATTEMPTS, 0, 0)
        );
        a.verify_vetkd_queue(deadline + 1, &calls[1..]).unwrap();
    }

    #[test]
    fn base_fee_retries_expiry_and_last_five_compete() {
        let mut a = Accounting::genesis([3; 32]);
        a.master.used = MASTER_LIMIT - MAINTENANCE - 5;
        a.vetkd_policy = Some(VetKdPolicy::at_height(1).unwrap());
        a.begin_vetkd_block(1, &[]).unwrap();
        let before = a.clone();
        a.hold_vetkd(1, false).unwrap();
        let held = a.clone();
        assert!(a.hold_vetkd(1, false).is_err());
        assert_eq!(a, held);
        let mut call = order(&a, 1);
        assert_eq!(call.refundable_gas().unwrap(), 45);
        a.settle_vetkd(call.execution().unwrap()).unwrap();
        assert_eq!(a, before);
        a.hold_vetkd(2, false).unwrap();
        for (i, refund) in [40, 30, 20, 10, 0].into_iter().enumerate() {
            a.authorize_hold(call.execution().unwrap()).unwrap();
            a.master.used += 1;
            call.execution_mut().as_mut().unwrap().next_attempt = i as u8 + 1;
            assert_eq!(call.refundable_gas().unwrap(), refund);
            a.verify_vetkd_queue(2, std::slice::from_ref(&call))
                .unwrap();
        }
    }
}
