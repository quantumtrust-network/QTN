//! Protocol 21 consensus. Only finalized, authenticated actions can advance a call.
//! Network I/O, clocks and the keeper of signing material are outside this module.
use crate::{
    account_id::AccountId,
    chain_kernel::{QueuedThresholdSyscall as Call, ThresholdSyscallReceipt as Receipt},
    committee::{CommitteeEpochState, L2SignerRegistration, ThresholdKeySlot as Slot},
    p2p_node::{verify_threshold_vote, VETKD_BASE_SESSION_LIMIT},
    pq_vetkd::AggregatedEncryptedVetKdShare,
    ring::{PK_BYTES, SIG_BYTES},
    x509::assemble_x509_certificate_der,
};
use cbor2::Cbor;
use fips204::{
    ml_dsa_65,
    traits::{SerDes, Verifier},
};
use qtn_zk::threshold::{batch_slots, hash, Hash, VERSION};
use serde_bytes::{ByteArray, ByteBuf, Bytes};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
#[path = "threshold_ceremony.rs"]
mod ceremony;
pub use ceremony::*;
#[path = "threshold_budget.rs"]
mod budget;
pub use budget::VetKdPolicy;
pub type Id = ByteArray<32>;
pub const TTL: u64 = 150;
pub const ATTEMPT_TTL: u64 = 30;
pub const MASTER_LIMIT: u64 = 1 << 20;
pub const MAX_PENDING: usize = 1024;
pub type Votes = BTreeMap<u32, ByteBuf>;
mod slot_wire {
    use super::Slot;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    pub fn serialize<S: Serializer>(slot: &Slot, s: S) -> Result<S::Ok, S::Error> {
        slot.tag_byte().serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Slot, D::Error> {
        match u8::deserialize(d)? {
            1 => Ok(Slot::Root),
            2 => Ok(Slot::Ica),
            3 => Ok(Slot::VetKd),
            _ => Err(serde::de::Error::custom("unknown key slot")),
        }
    }
}
mod slot_map {
    use super::{BTreeMap, Slot};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    pub fn serialize<S: Serializer, V: Serialize>(
        v: &BTreeMap<Slot, V>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        v.iter()
            .map(|(k, v)| (k.tag_byte(), v))
            .collect::<BTreeMap<_, _>>()
            .serialize(s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>, V: Deserialize<'de>>(
        d: D,
    ) -> Result<BTreeMap<Slot, V>, D::Error> {
        BTreeMap::<u8, V>::deserialize(d)?
            .into_iter()
            .map(|(k, v)| {
                Ok((
                    match k {
                        1 => Slot::Root,
                        2 => Slot::Ica,
                        3 => Slot::VetKd,
                        _ => return Err(serde::de::Error::custom("unknown slot")),
                    },
                    v,
                ))
            })
            .collect()
    }
}
pub type Headers = BTreeMap<u32, Id>;

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct MasterUsage {
    #[cbor(key = 1)]
    pub master_key_id: Id,
    #[cbor(key = 2)]
    pub used: u64,
    #[cbor(key = 3)]
    pub limit: u64,
    #[cbor(key = 4)]
    pub retired: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct Accounting {
    #[cbor(key = 1)]
    pub master: MasterUsage,
    #[cbor(key = 2)]
    // Disjoint, maximally coalesced inclusive ranges. Gaps stay usable.
    pub spent_bundles: BTreeMap<(u8, Id, u64), BTreeMap<u64, u64>>,
    #[cbor(key = 3)]
    pub retired_masters: BTreeMap<Id, MasterUsage>,
    #[cbor(key = 4)]
    #[serde(with = "slot_map")]
    pub rotation_seq: BTreeMap<Slot, u64>,
    #[cbor(key = 5)]
    pub signed_genesis: bool,
    #[cbor(key = 6)]
    #[serde(with = "slot_map")]
    pub crls: BTreeMap<Slot, crate::orders::CrlHead>,
    #[cbor(key = 7)]
    #[serde(with = "slot_map")]
    pub ceremonies: BTreeMap<Slot, CeremonyState>,
    #[cbor(key = 8)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vetkd_epoch_used: BTreeMap<u64, u64>,
    /// Per-epoch authorized `PQ-vetKD` perturbation slot capacity (`R2-VK-03`, `V04`).
    /// Defaults to `DEFAULT_PERTURBATION_POOL_SLOTS` (`64`) when absent; raised on-chain by
    /// quorum-signed `ReplenishVetKdPerturbationPool` ceremonies.
    #[cbor(key = 9)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vetkd_epoch_capacity: BTreeMap<u64, u64>,
    /// Opt-in consensus policy, fixed in the signed genesis snapshot.
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vetkd_policy: Option<VetKdPolicy>,
}

const MAX_SPENT_RANGES: usize = 4096;
const BUNDLE_END: u64 = 0xffff_ffff_0000_0001;

impl Accounting {
    pub fn bundle_spent(&self, c: &OrderContext, epoch: u64, id: u64) -> bool {
        self.spent_bundles
            .get(&(c.key_slot.tag_byte(), c.key_id, epoch))
            .and_then(|ranges| ranges.range(..=id).next_back())
            .is_some_and(|(_, end)| id <= *end)
    }
    pub fn can_allocate(&self, c: &OrderContext, epoch: u64, id: u64) -> bool {
        if !(1..BUNDLE_END).contains(&id)
            || epoch == 0
            || c.key_slot == Slot::VetKd
            || self.bundle_spent(c, epoch, id)
        {
            return false;
        }
        self.spent_bundles
            .get(&(c.key_slot.tag_byte(), c.key_id, epoch))
            .is_none_or(|ranges| {
                ranges.len() < MAX_SPENT_RANGES
                    || ranges.contains_key(&(id + 1))
                    || ranges
                        .range(..id)
                        .next_back()
                        .is_some_and(|(_, v)| *v == id - 1)
            })
    }
    fn consume_bundle(&mut self, c: &OrderContext, epoch: u64, id: u64) -> Result<(), String> {
        if !self.can_allocate(c, epoch, id) {
            return Err("spent or invalid bundle".into());
        }
        let ranges = self
            .spent_bundles
            .entry((c.key_slot.tag_byte(), c.key_id, epoch))
            .or_default();
        let lo = ranges
            .range(..id)
            .next_back()
            .filter(|(_, end)| **end == id - 1)
            .map_or(id, |(&start, _)| start);
        let hi = ranges.get(&(id + 1)).copied().unwrap_or(id);
        ranges.remove(&(id + 1));
        ranges.insert(lo, hi);
        Ok(())
    }
    pub fn replace_retired_master(&mut self, new: Id) -> Result<(), String> {
        let old = &self.master;
        if self.vetkd_policy.is_some()
            || !old.retired
            || new == old.master_key_id
            || *new == [0; 32]
            || self.retired_masters.contains_key(&new)
        {
            return Err("master is active or replacement was already used".into());
        }
        self.retired_masters.insert(old.master_key_id, old.clone());
        self.vetkd_epoch_used.clear();
        self.vetkd_epoch_capacity.clear();
        self.master = MasterUsage {
            master_key_id: new,
            used: 0,
            limit: MASTER_LIMIT,
            retired: false,
        };
        Ok(())
    }

    pub fn genesis(master: Hash) -> Self {
        Self {
            master: MasterUsage {
                master_key_id: ByteArray::new(master),
                used: 0,
                limit: MASTER_LIMIT,
                retired: false,
            },
            spent_bundles: BTreeMap::new(),
            retired_masters: BTreeMap::new(),
            signed_genesis: false,
            crls: BTreeMap::new(),
            ceremonies: BTreeMap::new(),
            rotation_seq: BTreeMap::new(),
            vetkd_epoch_used: BTreeMap::new(),
            vetkd_epoch_capacity: BTreeMap::new(),
            vetkd_policy: None,
        }
    }
    /// Returns the total authorized single-use perturbation slot capacity for `epoch` (`R2-VK-03`, `V04`).
    pub fn vetkd_epoch_pool_capacity(&self, epoch: u64) -> u64 {
        self.vetkd_epoch_capacity
            .get(&epoch)
            .copied()
            .unwrap_or(crate::pq_vetkd::DEFAULT_PERTURBATION_POOL_SLOTS as u64)
    }
    /// Returns the remaining unallocated perturbation slots for `epoch` (`R2-VK-03`, `V04`).
    pub fn vetkd_epoch_remaining_slots(&self, epoch: u64) -> u64 {
        let used = self.vetkd_epoch_used.get(&epoch).copied().unwrap_or(0);
        self.vetkd_epoch_pool_capacity(epoch).saturating_sub(used)
    }
    pub fn validate(&self, master: Hash) -> Result<(), String> {
        self.vetkd_budget()?;
        if *self.master.master_key_id != master
            || self.master.limit != MASTER_LIMIT
            || self.master.used > MASTER_LIMIT
            || self.retired_masters.iter().any(|(id, m)| {
                m.master_key_id != *id
                    || !m.retired
                    || m.used > m.limit
                    || m.limit != MASTER_LIMIT
                    || id == &self.master.master_key_id
            })
            || self
                .spent_bundles
                .iter()
                .any(|(&(slot, _, epoch), ranges)| {
                    let mut next = 1;
                    !matches!(slot, 1 | 2)
                        || epoch == 0
                        || ranges.is_empty()
                        || ranges.len() > MAX_SPENT_RANGES
                        || ranges.iter().any(|(&start, &end)| {
                            let bad = start < next || end < start || end >= BUNDLE_END;
                            next = end.saturating_add(2);
                            bad
                        })
                })
            || self.crls.contains_key(&Slot::VetKd)
            || self
                .vetkd_epoch_used
                .iter()
                .any(|(&ep, &cnt)| ep == 0 || cnt == 0 || cnt > self.vetkd_epoch_pool_capacity(ep))
            || self.vetkd_epoch_capacity.iter().any(|(&ep, &cap)| {
                ep == 0
                    || cap < crate::pq_vetkd::DEFAULT_PERTURBATION_POOL_SLOTS as u64
                    || cap > MASTER_LIMIT
            })
            || self
                .vetkd_epoch_used
                .values()
                .try_fold(0u64, |acc, &v| acc.checked_add(v))
                .is_none_or(|sum| sum > self.master.used)
            || !self.signed_genesis && !self.ceremonies.is_empty()
            || self.ceremonies.iter().any(|(&slot, s)| {
                s.sequence == 0
                    || s.active_epoch > s.sequence
                    || s.passed_rotation.as_ref().is_some_and(|p| {
                        s.active_epoch == 0
                            || p.target.slot != slot
                            || s.active_epoch.checked_add(1) != Some(p.target.epoch)
                            || p.target.sequence != s.sequence
                            || p.target.rotation.is_none()
                            || *p.receipt == [0; 32]
                    })
            })
        {
            return Err("invalid threshold accounting".into());
        }
        Ok(())
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct OrderContext {
    #[cbor(key = 1)]
    pub version: u8,
    #[cbor(key = 2)]
    pub chain_id: String,
    #[cbor(key = 3)]
    #[serde(with = "slot_wire")]
    pub key_slot: Slot,
    #[cbor(key = 4)]
    pub key_id: Id,
    #[cbor(key = 5)]
    pub call_id: u64,
    #[cbor(key = 6)]
    pub enqueued_height: u64,
    #[cbor(key = 7)]
    pub expires_at_height: u64,
    #[cbor(key = 8)]
    pub request_digest: Id,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct AttemptContext {
    #[cbor(key = 1)]
    pub order: OrderContext,
    #[cbor(key = 2)]
    pub exec_epoch: u64,
    #[cbor(key = 3)]
    pub roster_root: Id,
    #[cbor(key = 4)]
    pub attempt: u8,
    #[cbor(key = 5)]
    pub authorization_id: Id,
    #[cbor(key = 6)]
    pub policy_version: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct BatchContext {
    #[cbor(key = 1)]
    pub attempt: AttemptContext,
    #[cbor(key = 2)]
    pub bundle_id: u64,
    #[cbor(key = 3)]
    pub manifest_root: Id,
    #[cbor(key = 4)]
    pub batch_idx: u32,
    #[cbor(key = 5)]
    pub slot_indices: Vec<u8>,
    #[cbor(key = 6)]
    pub mpc_material_root: Id,
}

impl BatchContext {
    pub fn is_last(&self) -> bool {
        self.slot_indices.last().copied() == Some(qtn_zk::threshold::SLOTS as u8 - 1)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SigningDecision {
    #[cbor(key = 1)]
    pub batch: BatchContext,
    #[cbor(key = 2)]
    pub senders: Vec<u32>,
    #[cbor(key = 3)]
    pub participants: Vec<u32>,
    #[cbor(key = 4)]
    pub headers: Headers,
    #[cbor(key = 5)]
    pub ready_root: Id,
    #[cbor(key = 6)]
    pub previous_result_digest: Id,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdDecision {
    #[cbor(key = 1)]
    pub attempt: AttemptContext,
    #[cbor(key = 2)]
    pub session_id: u64,
    #[cbor(key = 3)]
    pub signers: Vec<u32>,
    #[cbor(key = 4)]
    pub pair_version_root: Id,
    #[cbor(key = 5)]
    pub use_index: u64,
    #[cbor(key = 6)]
    #[serde(default)]
    pub slot_id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct Manifest {
    #[cbor(key = 1)]
    pub bundle_id: u64,
    #[cbor(key = 2)]
    pub holders: Vec<u32>,
    #[cbor(key = 3)]
    pub width: u8,
    #[cbor(key = 4)]
    pub slots_root: Id,
    #[cbor(key = 5)]
    pub bind_transcript_root: Id,
    #[cbor(key = 6)]
    pub prep_id: Id,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct DeliveryReady {
    #[cbor(key = 1)]
    pub headers: Headers,
    #[cbor(key = 2)]
    pub signature: ByteBuf,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SigningAttempt {
    #[cbor(key = 1)]
    pub batch: BatchContext,
    #[cbor(key = 2)]
    pub manifest: Manifest,
    #[cbor(key = 3)]
    pub senders: Vec<u32>,
    #[cbor(key = 4)]
    pub participants: Vec<u32>,
    #[cbor(key = 5)]
    pub lock: Option<SigningDecision>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct PendingSyscallEntry {
    #[cbor(key = 1)]
    pub context: OrderContext,
    #[cbor(key = 2)]
    pub debited_account: AccountId,
    #[cbor(key = 3)]
    pub paid_gas: u64,
    #[cbor(key = 4)]
    pub next_attempt: u8,
    #[cbor(key = 5)]
    pub attempt_deadline: u64,
    #[cbor(key = 6)]
    pub previous: Id,
    #[cbor(key = 7)]
    pub signing: Option<SigningAttempt>,
    #[cbor(key = 8)]
    pub derivation: Option<VetKdDecision>,
    #[cbor(key = 9)]
    pub valid_through: u64,
    #[cbor(key = 10)]
    pub spec: Option<crate::orders::AuthorizedOrderSpec>,
    #[cbor(key = 11)]
    pub fee_digest: Id,
    #[cbor(key = 12)]
    pub crl: Option<crate::orders::CrlOrder>,
    #[cbor(key = 13)]
    pub self_test: Option<TestTarget>,
    #[cbor(key = 14)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beacon_round: Option<u64>,
    /// Frozen SHA3-256 commitment over `NS_BEACON_BUF` entries for `beacon_round` at derivation
    /// enqueue time, bound into `OrderContext.request_digest` (`R2-TB-01`, `V07`).
    #[cbor(key = 15)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beacon_seed_set_root: Option<Id>,
    #[cbor(key = 16)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vetkd_base_fee: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct SigningReceipt {
    #[cbor(key = 1)]
    pub slot: u8,
    #[cbor(key = 2)]
    pub checks_root: Id,
    #[cbor(key = 3)]
    pub open_winner: Votes,
    #[cbor(key = 4)]
    pub signature: ByteBuf,
    #[cbor(key = 5)]
    pub release_ack: Votes,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdAggregatedReceipt {
    #[cbor(key = 1)]
    pub contributions_root: Id,
    #[cbor(key = 2)]
    pub aggregate: AggregatedEncryptedVetKdShare,
    #[cbor(key = 3)]
    pub witnesses: Votes,
    /// Per-signer signed `MaskClaim.output_digest` certified by the witnesses (`V05`), preventing a
    /// Byzantine poisoner from answering a post-delivery challenge with an honest substitute share.
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub output_digests: BTreeMap<u32, Id>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum Action {
    AuthorizeCommitteeSelfTest {
        #[cbor(key = 9)]
        grant: TestGrant,
    },
    BeginSigningAttempt {
        #[cbor(key = 1)]
        manifest: Manifest,
        #[cbor(key = 2)]
        votes: Votes,
    },
    LockSigningBatch {
        #[cbor(key = 3)]
        headers: Headers,
        #[cbor(key = 4)]
        ready: BTreeMap<u32, DeliveryReady>,
        #[cbor(key = 2)]
        votes: Votes,
    },
    RecordBatchRejection {
        #[cbor(key = 5)]
        checks_root: Id,
        #[cbor(key = 2)]
        votes: Votes,
    },
    AuthorizeVetKdAttempt {
        #[cbor(key = 6)]
        signers: Vec<u32>,
        #[cbor(key = 2)]
        votes: Votes,
    },
    CloseThresholdAttempt {
        #[cbor(key = 2)]
        votes: Votes,
    },
    DeliverSigningReceipt {
        #[cbor(key = 7)]
        signing: SigningReceipt,
    },
    DeliverVetKdReceipt {
        #[cbor(key = 8)]
        derivation: VetKdAggregatedReceipt,
    },
}
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct Command {
    #[cbor(key = 1)]
    pub call_id: u64,
    #[cbor(key = 2)]
    pub action: Action,
}

/// Computes the signature-invariant `"ReadyRoot"` commitment over `(signer_id, &row.headers)`
/// (`RFC-004` §3.3), allowing `DeliveryReady.signature` to be detached into `SysOpWitnessEntry`
/// without altering `SigningDecision.ready_root` or `LockSelection` digests.
pub fn compute_ready_root(ready: &BTreeMap<u32, DeliveryReady>) -> Result<Hash, String> {
    let rows: Vec<(u32, &Headers)> = ready.iter().map(|(&id, row)| (id, &row.headers)).collect();
    hash("ReadyRoot", &rows)
}

/// Computes the vote-signature-invariant `"TestPassed"` receipt proof (`RFC-004` §3.3).
pub fn compute_test_passed_proof(
    test: &TestTarget,
    call_id: u64,
    h: u64,
    action: &Action,
) -> Result<Id, String> {
    match action {
        Action::DeliverSigningReceipt { signing: x } => {
            let open_ids: Vec<u32> = x.open_winner.keys().copied().collect();
            let ack_ids: Vec<u32> = x.release_ack.keys().copied().collect();
            Ok(Id::new(hash(
                "TestPassed",
                &(
                    test,
                    call_id,
                    h,
                    0u8,
                    x.slot,
                    x.checks_root,
                    &x.signature,
                    open_ids,
                    ack_ids,
                ),
            )?))
        }
        Action::DeliverVetKdReceipt { derivation: x } => {
            let witness_ids: Vec<u32> = x.witnesses.keys().copied().collect();
            Ok(Id::new(hash(
                "TestPassed",
                &(
                    test,
                    call_id,
                    h,
                    1u8,
                    x.contributions_root,
                    &x.aggregate,
                    &x.output_digests,
                    witness_ids,
                ),
            )?))
        }
        _ => Err("unexpected action for CommitteeTestPassed proof".into()),
    }
}

fn votes_to_sorted_ids(v: &Votes) -> Vec<u32> {
    v.keys().copied().collect()
}

fn reattach_votes(ids: &[u32], sigs: &[ByteBuf]) -> Result<Votes, String> {
    if ids.len() != sigs.len() {
        return Err("THRESHOLD_WITNESS_MISMATCH: voter_ids length differs from vote_sigs".into());
    }
    let mut out = Votes::new();
    for (&id, sig) in ids.iter().zip(sigs.iter()) {
        if out.insert(id, sig.clone()).is_some() {
            return Err("THRESHOLD_WITNESS_MISMATCH: duplicate voter_id in canonical command".into());
        }
    }
    Ok(out)
}

fn empty_votes_for_ids(ids: &[u32]) -> Votes {
    ids.iter().map(|&id| (id, ByteBuf::new())).collect()
}

/// Signature-stripped `TestGrant` stored inside [`CanonicalThresholdCommand`] (`RFC-004` §3.3).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CanonicalTestGrant {
    #[cbor(key = 1)]
    pub target: TestTarget,
    #[cbor(key = 2)]
    pub ciphertext: Option<crate::pq_vetkd::PqVetKdCiphertext>,
    #[cbor(key = 3)]
    pub voter_ids: Vec<u32>,
}

/// Signature-stripped `SigningReceipt` keeping the finalized X.509/CRL `signature` while moving
/// transient `open_winner` and `release_ack` quorum vote signatures into [`ThresholdActionWitness`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CanonicalSigningReceipt {
    #[cbor(key = 1)]
    pub slot: u8,
    #[cbor(key = 2)]
    pub checks_root: Id,
    #[cbor(key = 3)]
    pub open_winner_ids: Vec<u32>,
    #[cbor(key = 4)]
    pub signature: ByteBuf,
    #[cbor(key = 5)]
    pub release_ack_ids: Vec<u32>,
}

/// Signature-stripped `VetKdAggregatedReceipt` keeping `aggregate` and `output_digests` while
/// moving transient `witnesses` vote signatures into [`ThresholdActionWitness`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CanonicalVetKdReceipt {
    #[cbor(key = 1)]
    pub contributions_root: Id,
    #[cbor(key = 2)]
    pub aggregate: AggregatedEncryptedVetKdShare,
    #[cbor(key = 3)]
    pub witness_ids: Vec<u32>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub output_digests: BTreeMap<u32, Id>,
}

/// Signature-stripped threshold state-machine action (`RFC-004` §3.3).
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum CanonicalThresholdAction {
    AuthorizeCommitteeSelfTest {
        #[cbor(key = 9)]
        grant: CanonicalTestGrant,
    },
    BeginSigningAttempt {
        #[cbor(key = 1)]
        manifest: Manifest,
        #[cbor(key = 2)]
        voter_ids: Vec<u32>,
    },
    LockSigningBatch {
        #[cbor(key = 3)]
        headers: Headers,
        #[cbor(key = 4)]
        ready_headers: BTreeMap<u32, Headers>,
        #[cbor(key = 2)]
        voter_ids: Vec<u32>,
    },
    RecordBatchRejection {
        #[cbor(key = 5)]
        checks_root: Id,
        #[cbor(key = 2)]
        voter_ids: Vec<u32>,
    },
    AuthorizeVetKdAttempt {
        #[cbor(key = 6)]
        signers: Vec<u32>,
        #[cbor(key = 2)]
        voter_ids: Vec<u32>,
    },
    CloseThresholdAttempt {
        #[cbor(key = 2)]
        voter_ids: Vec<u32>,
    },
    DeliverSigningReceipt {
        #[cbor(key = 7)]
        signing: CanonicalSigningReceipt,
    },
    DeliverVetKdReceipt {
        #[cbor(key = 8)]
        derivation: CanonicalVetKdReceipt,
    },
}

/// Detached transient `ML-DSA-65` vote / ready signatures for a [`CanonicalThresholdCommand`].
#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum ThresholdActionWitness {
    VotesOnly {
        #[cbor(key = 1)]
        vote_sigs: Vec<ByteBuf>,
    },
    LockSigningBatch {
        #[cbor(key = 1)]
        vote_sigs: Vec<ByteBuf>,
        #[cbor(key = 2)]
        ready_sigs: Vec<ByteBuf>,
    },
    DeliverSigningReceipt {
        #[cbor(key = 3)]
        open_winner_sigs: Vec<ByteBuf>,
        #[cbor(key = 4)]
        release_ack_sigs: Vec<ByteBuf>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct CanonicalThresholdCommand {
    #[cbor(key = 1)]
    pub call_id: u64,
    #[cbor(key = 2)]
    pub action: CanonicalThresholdAction,
}

impl Command {
    pub fn split_witness(&self) -> (CanonicalThresholdCommand, ThresholdActionWitness) {
        let (action, witness) = match &self.action {
            Action::AuthorizeCommitteeSelfTest { grant } => (
                CanonicalThresholdAction::AuthorizeCommitteeSelfTest {
                    grant: CanonicalTestGrant {
                        target: grant.target.clone(),
                        ciphertext: grant.ciphertext.clone(),
                        voter_ids: votes_to_sorted_ids(&grant.votes),
                    },
                },
                ThresholdActionWitness::VotesOnly {
                    vote_sigs: grant.votes.values().cloned().collect(),
                },
            ),
            Action::BeginSigningAttempt { manifest, votes } => (
                CanonicalThresholdAction::BeginSigningAttempt {
                    manifest: manifest.clone(),
                    voter_ids: votes_to_sorted_ids(votes),
                },
                ThresholdActionWitness::VotesOnly {
                    vote_sigs: votes.values().cloned().collect(),
                },
            ),
            Action::LockSigningBatch {
                headers,
                ready,
                votes,
            } => (
                CanonicalThresholdAction::LockSigningBatch {
                    headers: headers.clone(),
                    ready_headers: ready
                        .iter()
                        .map(|(&id, row)| (id, row.headers.clone()))
                        .collect(),
                    voter_ids: votes_to_sorted_ids(votes),
                },
                ThresholdActionWitness::LockSigningBatch {
                    vote_sigs: votes.values().cloned().collect(),
                    ready_sigs: ready.values().map(|r| r.signature.clone()).collect(),
                },
            ),
            Action::RecordBatchRejection { checks_root, votes } => (
                CanonicalThresholdAction::RecordBatchRejection {
                    checks_root: *checks_root,
                    voter_ids: votes_to_sorted_ids(votes),
                },
                ThresholdActionWitness::VotesOnly {
                    vote_sigs: votes.values().cloned().collect(),
                },
            ),
            Action::AuthorizeVetKdAttempt { signers, votes } => (
                CanonicalThresholdAction::AuthorizeVetKdAttempt {
                    signers: signers.clone(),
                    voter_ids: votes_to_sorted_ids(votes),
                },
                ThresholdActionWitness::VotesOnly {
                    vote_sigs: votes.values().cloned().collect(),
                },
            ),
            Action::CloseThresholdAttempt { votes } => (
                CanonicalThresholdAction::CloseThresholdAttempt {
                    voter_ids: votes_to_sorted_ids(votes),
                },
                ThresholdActionWitness::VotesOnly {
                    vote_sigs: votes.values().cloned().collect(),
                },
            ),
            Action::DeliverSigningReceipt { signing } => (
                CanonicalThresholdAction::DeliverSigningReceipt {
                    signing: CanonicalSigningReceipt {
                        slot: signing.slot,
                        checks_root: signing.checks_root,
                        open_winner_ids: votes_to_sorted_ids(&signing.open_winner),
                        signature: signing.signature.clone(),
                        release_ack_ids: votes_to_sorted_ids(&signing.release_ack),
                    },
                },
                ThresholdActionWitness::DeliverSigningReceipt {
                    open_winner_sigs: signing.open_winner.values().cloned().collect(),
                    release_ack_sigs: signing.release_ack.values().cloned().collect(),
                },
            ),
            Action::DeliverVetKdReceipt { derivation } => (
                CanonicalThresholdAction::DeliverVetKdReceipt {
                    derivation: CanonicalVetKdReceipt {
                        contributions_root: derivation.contributions_root,
                        aggregate: derivation.aggregate.clone(),
                        witness_ids: votes_to_sorted_ids(&derivation.witnesses),
                        output_digests: derivation.output_digests.clone(),
                    },
                },
                ThresholdActionWitness::VotesOnly {
                    vote_sigs: derivation.witnesses.values().cloned().collect(),
                },
            ),
        };
        (
            CanonicalThresholdCommand {
                call_id: self.call_id,
                action,
            },
            witness,
        )
    }
}

impl CanonicalThresholdCommand {
    pub fn reattach_witness(&self, w: &ThresholdActionWitness) -> Result<Command, String> {
        let action = match (&self.action, w) {
            (
                CanonicalThresholdAction::AuthorizeCommitteeSelfTest { grant },
                ThresholdActionWitness::VotesOnly { vote_sigs },
            ) => Action::AuthorizeCommitteeSelfTest {
                grant: TestGrant {
                    target: grant.target.clone(),
                    ciphertext: grant.ciphertext.clone(),
                    votes: reattach_votes(&grant.voter_ids, vote_sigs)?,
                },
            },
            (
                CanonicalThresholdAction::BeginSigningAttempt {
                    manifest,
                    voter_ids,
                },
                ThresholdActionWitness::VotesOnly { vote_sigs },
            ) => Action::BeginSigningAttempt {
                manifest: manifest.clone(),
                votes: reattach_votes(voter_ids, vote_sigs)?,
            },
            (
                CanonicalThresholdAction::LockSigningBatch {
                    headers,
                    ready_headers,
                    voter_ids,
                },
                ThresholdActionWitness::LockSigningBatch {
                    vote_sigs,
                    ready_sigs,
                },
            ) => {
                if ready_headers.len() != ready_sigs.len() {
                    return Err("THRESHOLD_WITNESS_MISMATCH: ready_sigs count mismatch".into());
                }
                let ready = ready_headers
                    .iter()
                    .zip(ready_sigs.iter())
                    .map(|((&id, hdrs), sig)| {
                        (
                            id,
                            DeliveryReady {
                                headers: hdrs.clone(),
                                signature: sig.clone(),
                            },
                        )
                    })
                    .collect();
                Action::LockSigningBatch {
                    headers: headers.clone(),
                    ready,
                    votes: reattach_votes(voter_ids, vote_sigs)?,
                }
            }
            (
                CanonicalThresholdAction::RecordBatchRejection {
                    checks_root,
                    voter_ids,
                },
                ThresholdActionWitness::VotesOnly { vote_sigs },
            ) => Action::RecordBatchRejection {
                checks_root: *checks_root,
                votes: reattach_votes(voter_ids, vote_sigs)?,
            },
            (
                CanonicalThresholdAction::AuthorizeVetKdAttempt { signers, voter_ids },
                ThresholdActionWitness::VotesOnly { vote_sigs },
            ) => Action::AuthorizeVetKdAttempt {
                signers: signers.clone(),
                votes: reattach_votes(voter_ids, vote_sigs)?,
            },
            (
                CanonicalThresholdAction::CloseThresholdAttempt { voter_ids },
                ThresholdActionWitness::VotesOnly { vote_sigs },
            ) => Action::CloseThresholdAttempt {
                votes: reattach_votes(voter_ids, vote_sigs)?,
            },
            (
                CanonicalThresholdAction::DeliverSigningReceipt { signing },
                ThresholdActionWitness::DeliverSigningReceipt {
                    open_winner_sigs,
                    release_ack_sigs,
                },
            ) => Action::DeliverSigningReceipt {
                signing: SigningReceipt {
                    slot: signing.slot,
                    checks_root: signing.checks_root,
                    open_winner: reattach_votes(&signing.open_winner_ids, open_winner_sigs)?,
                    signature: signing.signature.clone(),
                    release_ack: reattach_votes(&signing.release_ack_ids, release_ack_sigs)?,
                },
            },
            (
                CanonicalThresholdAction::DeliverVetKdReceipt { derivation },
                ThresholdActionWitness::VotesOnly { vote_sigs },
            ) => Action::DeliverVetKdReceipt {
                derivation: VetKdAggregatedReceipt {
                    contributions_root: derivation.contributions_root,
                    aggregate: derivation.aggregate.clone(),
                    witnesses: reattach_votes(&derivation.witness_ids, vote_sigs)?,
                    output_digests: derivation.output_digests.clone(),
                },
            },
            _ => return Err("THRESHOLD_WITNESS_MISMATCH: action/witness variant mismatch".into()),
        };
        Ok(Command {
            call_id: self.call_id,
            action,
        })
    }

    pub fn into_witness_free_command(&self) -> Command {
        let action = match &self.action {
            CanonicalThresholdAction::AuthorizeCommitteeSelfTest { grant } => {
                Action::AuthorizeCommitteeSelfTest {
                    grant: TestGrant {
                        target: grant.target.clone(),
                        ciphertext: grant.ciphertext.clone(),
                        votes: empty_votes_for_ids(&grant.voter_ids),
                    },
                }
            }
            CanonicalThresholdAction::BeginSigningAttempt {
                manifest,
                voter_ids,
            } => Action::BeginSigningAttempt {
                manifest: manifest.clone(),
                votes: empty_votes_for_ids(voter_ids),
            },
            CanonicalThresholdAction::LockSigningBatch {
                headers,
                ready_headers,
                voter_ids,
            } => Action::LockSigningBatch {
                headers: headers.clone(),
                ready: ready_headers
                    .iter()
                    .map(|(&id, hdrs)| {
                        (
                            id,
                            DeliveryReady {
                                headers: hdrs.clone(),
                                signature: ByteBuf::new(),
                            },
                        )
                    })
                    .collect(),
                votes: empty_votes_for_ids(voter_ids),
            },
            CanonicalThresholdAction::RecordBatchRejection {
                checks_root,
                voter_ids,
            } => Action::RecordBatchRejection {
                checks_root: *checks_root,
                votes: empty_votes_for_ids(voter_ids),
            },
            CanonicalThresholdAction::AuthorizeVetKdAttempt { signers, voter_ids } => {
                Action::AuthorizeVetKdAttempt {
                    signers: signers.clone(),
                    votes: empty_votes_for_ids(voter_ids),
                }
            }
            CanonicalThresholdAction::CloseThresholdAttempt { voter_ids } => {
                Action::CloseThresholdAttempt {
                    votes: empty_votes_for_ids(voter_ids),
                }
            }
            CanonicalThresholdAction::DeliverSigningReceipt { signing } => {
                Action::DeliverSigningReceipt {
                    signing: SigningReceipt {
                        slot: signing.slot,
                        checks_root: signing.checks_root,
                        open_winner: empty_votes_for_ids(&signing.open_winner_ids),
                        signature: signing.signature.clone(),
                        release_ack: empty_votes_for_ids(&signing.release_ack_ids),
                    },
                }
            }
            CanonicalThresholdAction::DeliverVetKdReceipt { derivation } => {
                Action::DeliverVetKdReceipt {
                    derivation: VetKdAggregatedReceipt {
                        contributions_root: derivation.contributions_root,
                        aggregate: derivation.aggregate.clone(),
                        witnesses: empty_votes_for_ids(&derivation.witness_ids),
                        output_digests: derivation.output_digests.clone(),
                    },
                }
            }
        };
        Command {
            call_id: self.call_id,
            action,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct GatewayOrder {
    #[cbor(key = 1)]
    pub request: crate::chain_kernel::SignedPasskeyTx,
    #[cbor(key = 2)]
    pub fee: Option<crate::chain_kernel::SignedPasskeyTx>,
}
pub struct Roster<'a> {
    pub state: &'a CommitteeEpochState,
    pub registrations: &'a BTreeMap<AccountId, L2SignerRegistration>,
}
impl Roster<'_> {
    pub fn root(&self) -> Result<Id, String> {
        let s = self.state;
        let t = s.threshold;
        let member_ids: Vec<u32> = s.members.keys().copied().collect();
        if s.epoch == 0
            || crate::committee::validate_committee_membership_for_slot(s.key_slot, &s.members, t)
                .is_err()
            || !s.share_commitments.keys().eq(s.members.keys())
        {
            return Err("invalid committee shape".into());
        }
        if s.key_slot == Slot::VetKd
            && (t > crate::pq_vetkd::MAX_VETKD_THRESHOLD
                || member_ids.len() > 31
                || crate::pq_vetkd::lagrange_mp12_at_zero(&member_ids).is_err())
        {
            return Err("invalid committee shape".into());
        }
        if s.key_slot != Slot::VetKd
            && (t > crate::bitsliced_mpc::MAX_SIGNING_THRESHOLD || member_ids.len() > 22)
        {
            return Err("invalid committee shape".into());
        }
        let mut auth = BTreeSet::new();
        let mut kem = BTreeSet::new();
        let mut rows = Vec::new();
        for (i, account) in &s.members {
            let r = self
                .registrations
                .get(account)
                .ok_or("missing registration")?;
            let ek = s.transport_keys.get(i).unwrap_or(&r.kem_ek);
            if r.account != *account || !auth.insert(&r.auth_pk) || !kem.insert(ek) {
                return Err("duplicate committee key".into());
            }
            rows.push((i, account, &r.auth_pk, ek, s.share_commitments[i]));
        }
        Ok(ByteArray::new(hash(
            "Roster",
            &(s.key_slot.tag_byte(), s.epoch, t, rows),
        )?))
    }
    fn member(&self, i: u32) -> Result<&[u8; PK_BYTES], String> {
        self.state
            .members
            .get(&i)
            .and_then(|a| self.registrations.get(a))
            .filter(|r| r.active)
            .map(|r| &*r.auth_pk)
            .ok_or_else(|| "inactive or unknown member".into())
    }
    fn group(&self, ids: &[u32], exact: bool) -> Result<(), String> {
        let t = self.state.threshold;
        if ids.len() < t || (exact && ids.len() != t) || ids.windows(2).any(|w| w[0] >= w[1]) {
            return Err("invalid signer set".into());
        }
        for &id in ids {
            self.member(id)?;
        }
        Ok(())
    }
    pub(crate) fn check(
        &self,
        domain: &str,
        digest: Hash,
        votes: &Votes,
        allowed: Option<&[u32]>,
        all: bool,
    ) -> Result<(), String> {
        self.check_with_mode(domain, digest, votes, allowed, all, false)
    }

    pub(crate) fn check_with_mode(
        &self,
        domain: &str,
        digest: Hash,
        votes: &Votes,
        allowed: Option<&[u32]>,
        all: bool,
        witness_free: bool,
    ) -> Result<(), String> {
        if votes.len() < self.state.threshold
            || (all && allowed.is_none_or(|a| a.len() != votes.len()))
        {
            return Err("insufficient votes".into());
        }
        for (&i, sig) in votes {
            if allowed.is_some_and(|a| !a.contains(&i)) {
                return Err("ineligible vote".into());
            }
            let pk = self.member(i)?;
            if !witness_free {
                verify_threshold_vote(i, domain, &digest, sig, pk)?;
            }
        }
        Ok(())
    }
    pub fn pair_root(&self) -> Result<Id, String> {
        pair_version_root(self.state)
    }
}

pub(crate) fn pair_version_root(s: &CommitteeEpochState) -> Result<Id, String> {
    let n = s.members.len();
    let expected_pairs = n.saturating_mul(n.saturating_sub(1)) / 2;
    if s.key_slot != Slot::VetKd
        || n < 2
        || !s
            .pair_versions
            .keys()
            .eq(s.pairwise_seed_commitments.keys())
        || s.pair_versions.values().any(|&v| v == 0)
        || s.pairwise_seed_commitments.len() != expected_pairs
        || s.pairwise_seed_commitments
            .values()
            .any(|x| qtn_zk::poseidon::bytes_to_digest(x).is_err())
        || s.pairwise_seed_commitments
            .keys()
            .any(|&(a, b)| a == 0 || a >= b || !s.members.contains_key(&a) || !s.members.contains_key(&b))
    {
        return Err("incomplete pair commitments".into());
    }
    Ok(ByteArray::new(hash(
        "PairVersions",
        &(s.epoch, &s.pair_versions, &s.pairwise_seed_commitments),
    )?))
}

impl Call {
    /// Paid vetKD calls retain the larger of the enqueue floor and the
    /// per-attempt charge. Successful delivery never uses this refund path.
    pub fn refundable_gas(&self) -> Result<u64, String> {
        let spent = match self {
            Self::VetKdDerive {
                execution: Some(e), ..
            } if e.self_test.is_none() && e.beacon_round.is_none() => u64::from(e.next_attempt)
                .checked_mul(crate::chain_kernel::GAS_COST_PQ_VETKD / 5)
                .ok_or("vetKD charge overflow")?
                .max(e.vetkd_base_fee.unwrap_or(0)),
            _ => 0,
        };
        self.paid_gas()
            .checked_sub(spent)
            .ok_or_else(|| "invalid threshold prepayment".into())
    }
    pub fn execution(&self) -> Option<&PendingSyscallEntry> {
        match self {
            Self::VetKdDerive { execution, .. } | Self::ThresholdX509Sign { execution, .. } => {
                execution.as_ref()
            }
        }
    }
    pub(crate) fn execution_mut(&mut self) -> &mut Option<PendingSyscallEntry> {
        match self {
            Self::VetKdDerive { execution, .. } | Self::ThresholdX509Sign { execution, .. } => {
                execution
            }
        }
    }
    pub fn order_digest(
        &self,
        ctx: &OrderContext,
        debited: AccountId,
        spec: &Option<crate::orders::AuthorizedOrderSpec>,
        valid_through: u64,
        fee_digest: Id,
    ) -> Result<Id, String> {
        let mut body = self.clone();
        *body.execution_mut() = None;
        Ok(ByteArray::new(hash(
            "Request",
            &(
                VERSION,
                &ctx.chain_id,
                ctx.key_slot.tag_byte(),
                ctx.key_id,
                ctx.expires_at_height,
                debited,
                body,
                spec,
                valid_through,
                fee_digest,
            ),
        )?))
    }
    pub(crate) fn enqueue(
        &mut self,
        chain: &str,
        usage: &Accounting,
        ica: &[u8; PK_BYTES],
        spec: Option<crate::orders::AuthorizedOrderSpec>,
        valid_through: u64,
        fee: (AccountId, Id),
    ) -> Result<(), String> {
        let (key_slot, key_id) = match self {
            Self::VetKdDerive { .. } => {
                if usage.master.retired || usage.master.used >= usage.master.limit {
                    return Err("MASTER_EXHAUSTED".into());
                }
                (Slot::VetKd, usage.master.master_key_id)
            }
            Self::ThresholdX509Sign { .. } => (
                Slot::Ica,
                ByteArray::new(hash("IssuerKey", &Bytes::new(ica))?),
            ),
        };
        let (payer, fee_digest) = fee;
        let mut context = OrderContext {
            version: VERSION,
            chain_id: chain.into(),
            key_slot,
            key_id,
            call_id: self.call_id(),
            enqueued_height: self.enqueued_height(),
            expires_at_height: self
                .enqueued_height()
                .checked_add(TTL)
                .ok_or("threshold deadline overflow")?,
            request_digest: ByteArray::new([0; 32]),
        };
        context.request_digest =
            self.order_digest(&context, payer, &spec, valid_through, fee_digest)?;
        *self.execution_mut() = Some(PendingSyscallEntry {
            context,
            debited_account: payer,
            paid_gas: self.paid_gas(),
            next_attempt: 0,
            attempt_deadline: 0,
            previous: ByteArray::new([0; 32]),
            signing: None,
            derivation: None,
            valid_through,
            spec,
            fee_digest,
            crl: None,
            self_test: None,
            beacon_round: None,
            beacon_seed_set_root: None,
            vetkd_base_fee: if key_slot == Slot::VetKd {
                usage.vetkd_base_fee(self.enqueued_height())
            } else {
                None
            },
        });
        Ok(())
    }
    pub(crate) fn enqueue_strong_beacon(
        chain: &str,
        call_id: u64,
        h: u64,
        round: u64,
        seed_set_root: [u8; 32],
        usage: &Accounting,
    ) -> Result<Self, String> {
        if round == 0 {
            return Err("invalid zero StrongBeacon round".into());
        }
        if usage.master.retired || usage.master.used >= usage.master.limit {
            return Err("MASTER_EXHAUSTED".into());
        }
        let payer = AccountId::GATEWAY_PROPOSER;
        let enforced_scope = crate::pq_vetkd::VetKdIdentityScope::BeaconRound { round }
            .canonical_scope_for_chain(chain);
        let identity = crate::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY.to_string();
        let (tpk, _tsk) =
            crate::pq_vetkd::derive_public_transport_keypair(chain, &enforced_scope, &identity);
        let key_id = usage.master.master_key_id;
        let seed_root_id = Id::new(seed_set_root);
        let context = OrderContext {
            version: VERSION,
            chain_id: chain.into(),
            key_slot: Slot::VetKd,
            key_id,
            call_id,
            enqueued_height: h,
            expires_at_height: h.checked_add(TTL).ok_or("deadline overflow")?,
            request_digest: Id::new(hash(
                "StrongBeaconRequest",
                &(chain, call_id, h, key_id, round, seed_root_id),
            )?),
        };
        let e = PendingSyscallEntry {
            context,
            debited_account: payer,
            paid_gas: 0,
            next_attempt: 0,
            attempt_deadline: 0,
            previous: Id::new([0; 32]),
            signing: None,
            derivation: None,
            valid_through: u64::MAX,
            spec: None,
            fee_digest: Id::new([0; 32]),
            crl: None,
            self_test: None,
            beacon_round: Some(round),
            beacon_seed_set_root: Some(seed_root_id),
            vetkd_base_fee: None,
        };
        Ok(Self::VetKdDerive {
            call_id,
            enqueued_height: h,
            caller_account: payer,
            enforced_scope,
            identity,
            ciphertext: None,
            tpk,
            paid_gas: 0,
            execution: Some(e),
        })
    }
    pub(crate) fn enqueue_crl(
        chain: &str,
        call_id: u64,
        h: u64,
        slot: Slot,
        key: &ByteBuf,
        order: crate::orders::CrlOrder,
    ) -> Result<Self, String> {
        let payer = AccountId::GATEWAY_PROPOSER;
        let key_id = Id::new(hash("IssuerKey", key)?);
        let context = OrderContext {
            version: VERSION,
            chain_id: chain.into(),
            key_slot: slot,
            key_id,
            call_id,
            enqueued_height: h,
            expires_at_height: h.checked_add(TTL).ok_or("deadline overflow")?,
            request_digest: Id::new(hash(
                "CrlRequest",
                &(chain, call_id, h, slot.tag_byte(), key_id, &order),
            )?),
        };
        let e = PendingSyscallEntry {
            context,
            debited_account: payer,
            paid_gas: 0,
            next_attempt: 0,
            attempt_deadline: 0,
            previous: Id::new([0; 32]),
            signing: None,
            derivation: None,
            valid_through: u64::MAX,
            spec: None,
            fee_digest: Id::new([0; 32]),
            crl: Some(order),
            self_test: None,
            beacon_round: None,
            beacon_seed_set_root: None,
            vetkd_base_fee: None,
        };
        Ok(Self::ThresholdX509Sign {
            call_id,
            enqueued_height: h,
            caller_account: payer,
            signer_quorum: vec![],
            serial_be: ByteBuf::new(),
            tbs_der: ByteBuf::new(),
            paid_gas: 0,
            execution: Some(e),
        })
    }
    pub fn validate_pending(
        &self,
        chain: &str,
        usage: &Accounting,
        ica: &[u8; PK_BYTES],
    ) -> Result<(), String> {
        let e = self.execution().ok_or("missing protocol state")?;
        let c = &e.context;
        let base_fee = if matches!(self, Self::VetKdDerive { .. })
            && e.self_test.is_none()
            && e.beacon_round.is_none()
        {
            usage.vetkd_base_fee(c.enqueued_height)
        } else {
            None
        };
        if e.vetkd_base_fee != base_fee
            || c.call_id == 0
            || c.call_id >= VETKD_BASE_SESSION_LIMIT
            || e.current().is_some() != (e.attempt_deadline != 0)
            || e.attempt_deadline > c.expires_at_height.min(e.valid_through)
            || (e.current().is_some() && e.attempt_deadline <= c.enqueued_height)
        {
            return Err("invalid pending position".into());
        }
        if let Some(s) = &e.signing {
            let b = &s.batch;
            let a = &b.attempt;
            let m = &s.manifest;
            if c.key_slot == Slot::VetKd {
                return Err("vetKD cannot contain a signing attempt".into());
            }
            let ordered = |ids: &[u32]| {
                ids.iter()
                    .all(|&id| id > 0 && id <= qtn_zk::poseidon::MAX_HEADER_NODE_ID)
                    && ids.windows(2).all(|p| p[0] < p[1])
            };
            let material = if b.batch_idx == 0 {
                m.prep_id
            } else {
                Id::new(hash("NextMaterial", &(m.prep_id, b.batch_idx, e.previous))?)
            };
            let selected = s.lock.is_some() || b.batch_idx != 0;
            if a.order != *c
                || a.policy_version != VERSION
                || a.attempt.checked_add(1) != Some(e.next_attempt)
                || m.holders.len() < 2
                || m.holders.len() > crate::committee::MAX_COMMITTEE_MEMBERS
                || !ordered(&m.holders)
                || b.mpc_material_root != material
                || (selected
                    && (s.senders.len() < 2
                        || s.senders.len() > m.holders.len()
                        || s.participants.len() < s.senders.len()
                        || !ordered(&s.senders)
                        || !ordered(&s.participants)
                        || s.senders
                            .iter()
                            .chain(&s.participants)
                            .any(|i| !m.holders.contains(i))))
                || (!selected && (!s.senders.is_empty() || !s.participants.is_empty()))
                || b.bundle_id != m.bundle_id
                || !usage.bundle_spent(c, a.exec_epoch, b.bundle_id)
                || b.slot_indices != batch_slots(c.key_slot.tag_byte(), m.width, b.batch_idx)?
                || *b.manifest_root
                    != hash(
                        "BundleManifest",
                        &(&c.chain_id, a.exec_epoch, a.roster_root, m),
                    )?
                || s.lock.as_ref().is_some_and(|l| {
                    l.batch != *b
                        || l.senders != s.senders
                        || l.participants != s.participants
                        || !l.headers.keys().eq(l.senders.iter())
                        || l.previous_result_digest != e.previous
                })
            {
                return Err("invalid signing lock".into());
            }
        }
        if let Some(test) = &e.self_test {
            return self.validate_test(chain, usage, e, test);
        }
        if let Some(order) = &e.crl {
            if !usage.signed_genesis
                || e.valid_through != u64::MAX
                || self.caller_account() != AccountId::GATEWAY_PROPOSER
                || e.debited_account != self.caller_account()
                || *e.fee_digest != [0; 32]
                || c.version != VERSION
                || c.chain_id != chain
                || c.call_id != self.call_id()
                || c.enqueued_height != self.enqueued_height()
                || c.enqueued_height.checked_add(TTL) != Some(c.expires_at_height)
                || c.key_slot == Slot::VetKd
                || e.spec.is_some()
                || e.derivation.is_some()
                || !matches!(self,Self::ThresholdX509Sign{serial_be,tbs_der,paid_gas:0,..} if serial_be.is_empty()&&tbs_der.is_empty())
                || e.paid_gas != 0
                || e.next_attempt > 12
                || e.signing
                    .as_ref()
                    .is_some_and(|s| s.batch.attempt.order != *c)
                || *c.request_digest
                    != hash(
                        "CrlRequest",
                        &(
                            chain,
                            c.call_id,
                            c.enqueued_height,
                            c.key_slot.tag_byte(),
                            c.key_id,
                            order,
                        ),
                    )?
            {
                return Err("invalid CRL authorization".into());
            }
            return Ok(());
        }
        if let Some(round) = e.beacon_round {
            let expected_scope = crate::pq_vetkd::VetKdIdentityScope::BeaconRound { round }
                .canonical_scope_for_chain(chain);
            let expected_id = crate::pq_vetkd::DEFAULT_STRONG_BEACON_IDENTITY;
            let (expected_tpk, _tsk) = crate::pq_vetkd::derive_public_transport_keypair(
                chain,
                &expected_scope,
                expected_id,
            );
            if round == 0
                || e.valid_through != u64::MAX
                || self.caller_account() != AccountId::GATEWAY_PROPOSER
                || e.debited_account != self.caller_account()
                || *e.fee_digest != [0; 32]
                || c.version != VERSION
                || c.chain_id != chain
                || c.call_id != self.call_id()
                || c.enqueued_height != self.enqueued_height()
                || c.enqueued_height.checked_add(TTL) != Some(c.expires_at_height)
                || c.key_slot != Slot::VetKd
                || c.key_id != usage.master.master_key_id
                || e.spec.is_some()
                || e.crl.is_some()
                || e.signing.is_some()
                || e.paid_gas != 0
                || e.next_attempt > 5
                || !matches!(
                    self,
                    Self::VetKdDerive {
                        enforced_scope,
                        identity,
                        ciphertext: None,
                        tpk,
                        paid_gas: 0,
                        ..
                    } if enforced_scope == &expected_scope
                        && identity == expected_id
                        && tpk == &expected_tpk
                )
                || *c.request_digest
                    != hash(
                        "StrongBeaconRequest",
                        &(
                            chain,
                            c.call_id,
                            c.enqueued_height,
                            c.key_id,
                            round,
                            e.beacon_seed_set_root
                                .unwrap_or_else(|| Id::new([0u8; 32])),
                        ),
                    )?
            {
                return Err("invalid StrongBeacon authorization".into());
            }
            if let Some(d) = &e.derivation {
                if d.use_index == 0
                    || d.use_index > usage.master.used
                    || d.attempt.order != *c
                    || d.attempt.attempt.checked_add(1) != Some(e.next_attempt)
                    || d.session_id != (c.call_id | ((d.attempt.attempt as u64) << 56))
                {
                    return Err("invalid derivation decision".into());
                }
            }
            return Ok(());
        }
        if c.version != VERSION
            || c.chain_id != chain
            || c.call_id != self.call_id()
            || c.call_id == 0
            || c.call_id >= VETKD_BASE_SESSION_LIMIT
            || c.enqueued_height != self.enqueued_height()
            || c.enqueued_height.checked_add(TTL) != Some(c.expires_at_height)
            || e.debited_account.is_system_reserved()
            || e.paid_gas != self.paid_gas()
            || e.attempt_deadline > c.expires_at_height
            || c.request_digest
                != self.order_digest(
                    c,
                    e.debited_account,
                    &e.spec,
                    e.valid_through,
                    e.fee_digest,
                )?
        {
            return Err("invalid order context".into());
        }
        match self {
            Self::VetKdDerive { .. } => {
                if c.key_slot != Slot::VetKd
                    || self.paid_gas() != crate::chain_kernel::GAS_COST_PQ_VETKD
                    || c.key_id != usage.master.master_key_id
                    || e.next_attempt > 5
                    || e.signing.is_some()
                    || e.spec.is_some()
                {
                    return Err("invalid vetKD order".into());
                }
                if let Some(d) = &e.derivation {
                    if d.use_index == 0
                        || d.use_index > usage.master.used
                        || d.attempt.order != *c
                        || d.attempt.attempt.checked_add(1) != Some(e.next_attempt)
                        || d.session_id != (c.call_id | ((d.attempt.attempt as u64) << 56))
                    {
                        return Err("invalid derivation decision".into());
                    }
                }
            }
            Self::ThresholdX509Sign {
                tbs_der, serial_be, ..
            } => {
                let spec = e.spec.as_ref().ok_or("missing order specification")?;
                if c.key_slot != Slot::Ica
                    || *c.key_id != hash("IssuerKey", &Bytes::new(ica))?
                    || e.next_attempt > 12
                    || e.derivation.is_some()
                    || (usage.signed_genesis
                        && !crate::orders::required_domains(
                            spec.profile,
                            &spec.dns_sans,
                            &spec.email_sans,
                            &spec.uri_sans,
                        )?
                        .is_empty()
                        && (spec.caa_valid_through_secs < spec.issued_secs
                            || spec.caa_valid_through_secs - spec.issued_secs
                                > crate::pki_chain::CAA_MAX_AGE_SECS))
                    || spec.registration.serial_bytes != *serial_be
                    || crate::orders::build_canonical_order_tbs_v2(c, spec)? != **tbs_der
                {
                    return Err("invalid signing order".into());
                }
            }
        }
        Ok(())
    }
}

impl SigningAttempt {
    /// The rejection digest and manifest fix the only possible successor.
    pub fn next_batch(&self, previous: Id) -> Result<BatchContext, String> {
        let mut next = self.batch.clone();
        next.batch_idx = next.batch_idx.checked_add(1).ok_or("batch overflow")?;
        next.slot_indices = batch_slots(
            next.attempt.order.key_slot.tag_byte(),
            self.manifest.width,
            next.batch_idx,
        )?;
        next.mpc_material_root = Id::new(hash(
            "NextMaterial",
            &(self.manifest.prep_id, next.batch_idx, previous),
        )?);
        Ok(next)
    }

    /// Delivery coverage does not authorize an arbitrary subset of recipients.
    /// Members explicitly approve the exact proposed S, M and receipt root.
    pub fn selection_digest(
        &self,
        headers: &Headers,
        ready: &BTreeMap<u32, DeliveryReady>,
    ) -> Result<Hash, String> {
        hash(
            "LockSelection",
            &(
                &self.batch,
                headers,
                ready.keys().copied().collect::<Vec<_>>(),
                Id::new(compute_ready_root(ready)?),
            ),
        )
    }
}

impl Command {
    /// Full revalidation still occurs during proposal execution. This path has
    /// no access to the ledger outside the named order and its committee.
    pub fn preflight(
        &self,
        h: u64,
        call: &Call,
        r: &Roster<'_>,
        usage: &Accounting,
        crl_tbs: Option<&[u8]>,
        master: &crate::pq_vetkd::PqVetKdMasterPublicKey,
    ) -> Result<(), String> {
        if self.call_id != call.call_id() {
            return Err("wrong order".into());
        }
        let mut pending = call.execution().ok_or("inactive order")?.clone();
        let mut staged = usage.clone();
        if let Some(rcpt) = pending.advance(h, call, r, &mut staged, &self.action, crl_tbs)? {
            let current_master = if r.state.key_slot == Slot::VetKd {
                master.for_epoch(r.state)?
            } else {
                std::borrow::Cow::Borrowed(master)
            };
            let master = current_master.as_ref();
            if let Some(t) = &pending.self_test {
                call.finish_test(t, &mut staged, master, h, &self.action)?;
            } else if let (
                Call::VetKdDerive {
                    enforced_scope,
                    identity,
                    tpk,
                    ..
                },
                Receipt::VetKdDerived {
                    aggregated_share, ..
                },
            ) = (call, &rcpt)
            {
                let (pub_tpk, pub_tsk) = crate::pq_vetkd::derive_public_transport_keypair(
                    &pending.context.chain_id,
                    enforced_scope,
                    identity,
                );
                if tpk == &pub_tpk {
                    crate::pq_vetkd::client_recover_and_verify_identity_key(
                        master,
                        &pub_tsk,
                        enforced_scope,
                        identity,
                        aggregated_share,
                    )?;
                }
            }
        }
        Ok(())
    }
    pub fn pool_key(&self) -> (u64, u8) {
        match &self.action {
            Action::AuthorizeCommitteeSelfTest { grant } => {
                (self.call_id, grant.target.slot.tag_byte())
            }
            _ => (self.call_id, 0),
        }
    }
    pub fn priority(&self) -> u8 {
        match self.action {
            Action::DeliverSigningReceipt { .. } | Action::DeliverVetKdReceipt { .. } => 3,
            Action::RecordBatchRejection { .. } | Action::LockSigningBatch { .. } => 2,
            Action::CloseThresholdAttempt { .. } => 1,
            _ => 0,
        }
    }
}

impl PendingSyscallEntry {
    pub fn authorization(
        &self,
        r: &Roster<'_>,
        allocation: &impl serde::Serialize,
    ) -> Result<AttemptContext, String> {
        let root = r.root()?;
        let id = hash(
            "Authorization",
            &(
                &self.context,
                r.state.epoch,
                root,
                self.next_attempt,
                self.previous,
                allocation,
            ),
        )?;
        Ok(AttemptContext {
            order: self.context.clone(),
            exec_epoch: r.state.epoch,
            roster_root: root,
            attempt: self.next_attempt,
            authorization_id: ByteArray::new(id),
            policy_version: VERSION,
        })
    }
    pub fn current(&self) -> Option<&AttemptContext> {
        self.signing
            .as_ref()
            .map(|s| &s.batch.attempt)
            .or_else(|| self.derivation.as_ref().map(|d| &d.attempt))
    }
    pub fn close(&mut self) -> Result<(), String> {
        if self.current().is_none() {
            return Err("no open attempt".into());
        }
        self.previous = ByteArray::new(hash("Closed", &self)?);
        self.signing = None;
        self.derivation = None;
        self.attempt_deadline = 0;
        Ok(())
    }
    /// Apply to a staged ledger only. The block executor discards all staged
    /// changes on any error, including same-block contention for the last use.
    pub(crate) fn advance(
        &mut self,
        h: u64,
        call: &Call,
        r: &Roster<'_>,
        usage: &mut Accounting,
        action: &Action,
        crl_tbs: Option<&[u8]>,
    ) -> Result<Option<Receipt>, String> {
        self.advance_with_mode(h, call, r, usage, action, crl_tbs, false)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn advance_with_mode(
        &mut self,
        h: u64,
        call: &Call,
        r: &Roster<'_>,
        usage: &mut Accounting,
        action: &Action,
        crl_tbs: Option<&[u8]>,
        witness_free: bool,
    ) -> Result<Option<Receipt>, String> {
        let c = &self.context;
        if h <= c.enqueued_height
            || h > c.expires_at_height
            || h > self.valid_through
            || r.state.key_slot != c.key_slot
        {
            return Err("order not executable".into());
        }
        if let Some(a) = self.current() {
            if a.exec_epoch != r.state.epoch
                || a.roster_root != r.root()?
                || h > self.attempt_deadline
            {
                return Err("stale attempt".into());
            }
        }
        if let Some(test) = &self.self_test {
            if test.epoch != r.state.epoch
                || test.roster_root != r.root()?
                || test.slot != c.key_slot
            {
                return Err("mismatched self-test roster".into());
            }
        } else {
            usage.require_active(Some(r.state), c.key_slot)?;
        }
        match action {
            Action::AuthorizeCommitteeSelfTest { .. } => {
                return Err("self-test grant must allocate a new order".into())
            }
            Action::AuthorizeVetKdAttempt { signers, votes } => {
                if c.key_slot != Slot::VetKd
                    || self.current().is_some()
                    || self.next_attempt >= 5
                    || h >= c.expires_at_height.min(self.valid_through)
                    || usage.master.retired
                    || usage.master.master_key_id != c.key_id
                    || usage.master.used >= usage.master.limit
                {
                    return Err("vetKD authorization refused".into());
                }
                let pairs = r.pair_root()?;
                let a = self.authorization(r, &(signers, pairs))?;
                r.group(signers, true)?;
                r.check_with_mode(
                    "AuthorizeVetKdAttempt",
                    *a.authorization_id,
                    votes,
                    None,
                    false,
                    witness_free,
                )?;
                let exec_epoch = a.exec_epoch;
                let slot_id = *usage.vetkd_epoch_used.get(&exec_epoch).unwrap_or(&0);
                // `V04` / `R2-VK-03`: Reject authorization BEFORE mutating `master.used` or
                // `vetkd_epoch_used` if the epoch's offline perturbation slot capacity is exhausted!
                let capacity = usage.vetkd_epoch_pool_capacity(exec_epoch);
                if slot_id >= capacity {
                    return Err(format!(
                        "VETKD_PERTURBATION_POOL_EXHAUSTED: epoch={exec_epoch} slot_id={slot_id} >= capacity={capacity}; replenish pool or rotate epoch"
                    ));
                }
                let next = usage
                    .master
                    .used
                    .checked_add(1)
                    .ok_or("master usage overflow")?;
                let next_epoch_used = slot_id
                    .checked_add(1)
                    .ok_or("epoch perturbation slot usage overflow")?;
                let deadline = h
                    .checked_add(ATTEMPT_TTL)
                    .ok_or("attempt deadline overflow")?
                    .min(c.expires_at_height)
                    .min(self.valid_through);
                usage.authorize_hold(self)?;
                self.derivation = Some(VetKdDecision {
                    session_id: c.call_id | ((self.next_attempt as u64) << 56),
                    attempt: a,
                    signers: signers.clone(),
                    pair_version_root: pairs,
                    use_index: next,
                    slot_id,
                });
                usage.master.used = next;
                usage.vetkd_epoch_used.insert(exec_epoch, next_epoch_used);
                self.next_attempt += 1;
                self.attempt_deadline = deadline;
            }
            Action::BeginSigningAttempt { manifest: m, votes } => {
                if c.key_slot == Slot::VetKd
                    || self.current().is_some()
                    || self.next_attempt >= 12
                    || h >= c.expires_at_height.min(self.valid_through)
                    || *c.key_id != hash("IssuerKey", &r.state.public_key_bytes)?
                {
                    return Err("signing authorization refused".into());
                }
                let a = self.authorization(r, m)?;
                r.group(&m.holders, false)?;
                r.check_with_mode(
                    "BeginSigningAttempt",
                    *a.authorization_id,
                    votes,
                    Some(&m.holders),
                    false,
                    witness_free,
                )?;
                let slots = batch_slots(c.key_slot.tag_byte(), m.width, 0)?;
                let root = ByteArray::new(hash(
                    "BundleManifest",
                    &(&a.order.chain_id, a.exec_epoch, a.roster_root, m),
                )?);
                let deadline = h
                    .checked_add(ATTEMPT_TTL)
                    .ok_or("attempt deadline overflow")?
                    .min(c.expires_at_height)
                    .min(self.valid_through);
                usage.consume_bundle(c, a.exec_epoch, m.bundle_id)?;
                self.signing = Some(SigningAttempt {
                    batch: BatchContext {
                        attempt: a,
                        bundle_id: m.bundle_id,
                        manifest_root: root,
                        batch_idx: 0,
                        slot_indices: slots,
                        mpc_material_root: m.prep_id,
                    },
                    manifest: m.clone(),
                    senders: vec![],
                    participants: vec![],
                    lock: None,
                });
                self.next_attempt += 1;
                self.attempt_deadline = deadline;
            }
            Action::LockSigningBatch {
                headers,
                ready,
                votes,
            } => {
                let s = self.signing.as_mut().ok_or("no signing attempt")?;
                if s.lock.is_some() || h >= self.attempt_deadline {
                    return Err("batch already locked or expired".into());
                }
                let senders: Vec<_> = headers.keys().copied().collect();
                let participants: Vec<_> = ready.keys().copied().collect();
                r.group(&senders, true)?;
                r.group(&participants, false)?;
                if !senders
                    .iter()
                    .chain(&participants)
                    .all(|i| s.manifest.holders.contains(i))
                    || (!s.senders.is_empty()
                        && (s.senders != senders || s.participants != participants))
                {
                    return Err("incompatible participant set".into());
                }
                r.check_with_mode(
                    "LockSelection",
                    s.selection_digest(headers, ready)?,
                    votes,
                    Some(&participants),
                    true,
                    witness_free,
                )?;
                for (&id, row) in ready {
                    if row.headers.keys().any(|i| !s.manifest.holders.contains(i))
                        || headers.iter().any(|(i, d)| row.headers.get(i) != Some(d))
                    {
                        return Err("header coverage mismatch".into());
                    }
                    let pk = r.member(id)?;
                    if !witness_free {
                        let digest = hash("DeliveryReady", &(&s.batch, id, &row.headers))?;
                        verify_threshold_vote(
                            id,
                            "DeliveryReady",
                            &digest,
                            &row.signature,
                            pk,
                        )?;
                    }
                }
                s.senders = senders.clone();
                s.participants = participants.clone();
                s.lock = Some(SigningDecision {
                    batch: s.batch.clone(),
                    senders,
                    participants,
                    headers: headers.clone(),
                    ready_root: ByteArray::new(compute_ready_root(ready)?),
                    previous_result_digest: self.previous,
                });
            }
            Action::RecordBatchRejection { checks_root, votes } => {
                let s = self.signing.as_mut().ok_or("no signing attempt")?;
                let d = s.lock.as_ref().ok_or("unlocked batch")?;
                r.group(&d.senders, true)?;
                let result = hash("BatchRejected", &(d, checks_root))?;
                r.check_with_mode(
                    "BatchRejected",
                    result,
                    votes,
                    Some(&s.participants),
                    true,
                    witness_free,
                )?;
                self.previous = ByteArray::new(result);
                s.lock = None;
                if h >= c.expires_at_height.min(self.valid_through) || s.batch.is_last() {
                    self.close()?;
                } else {
                    // Only a finalized unanimous rejection renews the per-batch
                    // budget. The original order and authorization still bound it.
                    self.attempt_deadline = h
                        .checked_add(ATTEMPT_TTL)
                        .ok_or("batch deadline overflow")?
                        .min(c.expires_at_height)
                        .min(self.valid_through);
                    s.batch = s.next_batch(self.previous)?;
                }
            }
            Action::CloseThresholdAttempt { votes } => {
                r.check_with_mode(
                    "CloseThresholdAttempt",
                    hash("CloseThresholdAttempt", &self)?,
                    votes,
                    None,
                    false,
                    witness_free,
                )?;
                self.close()?;
            }
            Action::DeliverSigningReceipt { signing: x } => {
                let s = self.signing.as_ref().ok_or("missing signing attempt")?;
                let d = s.lock.as_ref().ok_or("no lock")?;
                r.group(&d.senders, true)?;
                if !s.batch.slot_indices.contains(&x.slot) {
                    return Err("winner outside batch".into());
                }
                let decision = ByteArray::new(hash("SigningDecision", d)?);
                let open = hash("OpenWinner", &(decision, x.slot, x.checks_root))?;
                r.check_with_mode(
                    "OpenWinner",
                    open,
                    &x.open_winner,
                    Some(&s.participants),
                    true,
                    witness_free,
                )?;
                let Call::ThresholdX509Sign {
                    serial_be, tbs_der, ..
                } = call
                else {
                    return Err("wrong result type".into());
                };
                let tbs_der = if self.crl.is_some() {
                    crl_tbs.ok_or("CRL TBS not reconstructed")?
                } else {
                    tbs_der.as_slice()
                };
                let sig: &[u8; SIG_BYTES] = x
                    .signature
                    .as_ref()
                    .try_into()
                    .map_err(|_| "invalid signature length")?;
                let pk = ml_dsa_65::PublicKey::try_from_bytes(
                    r.state
                        .public_key_bytes
                        .as_ref()
                        .try_into()
                        .map_err(|_| "bad issuer key")?,
                )
                .map_err(|_| "bad issuer key")?;
                if !pk.verify(tbs_der, sig, call.signing_context()) {
                    return Err("FIPS 204 verification failed".into());
                }
                let ack = hash(
                    "ReleaseAck",
                    &(
                        decision,
                        x.slot,
                        Bytes::new(&Sha256::digest(tbs_der)),
                        Bytes::new(&Sha256::digest(sig)),
                    ),
                )?;
                r.check_with_mode(
                    "ReleaseAck",
                    ack,
                    &x.release_ack,
                    Some(&s.participants),
                    false,
                    witness_free,
                )?;
                if let Some(test) = &self.self_test {
                    return Ok(Some(Receipt::CommitteeTestPassed {
                        call_id: c.call_id,
                        completed_height: h,
                        proof: compute_test_passed_proof(test, c.call_id, h, action)?,
                    }));
                }
                if let Some(crl) = &self.crl {
                    if usage
                        .crls
                        .get(&c.key_slot)
                        .is_some_and(|old| crl.number <= old.number || crl.this_update < old.issued)
                    {
                        return Err("stale CRL".into());
                    }
                    usage.crls.insert(
                        c.key_slot,
                        crate::orders::CrlHead {
                            call_id: c.call_id,
                            number: crl.number,
                            issued: crl.this_update,
                            revocations: crl.revocations,
                        },
                    );
                    return Ok(Some(Receipt::CrlPublished {
                        call_id: c.call_id,
                        completed_height: h,
                        crl: crl.clone(),
                        signature: x.signature.clone(),
                    }));
                }
                return Ok(Some(Receipt::X509CertificateIssued {
                    call_id: c.call_id,
                    completed_height: h,
                    serial_hex: hex::encode(serial_be),
                    cert_der: ByteBuf::from(assemble_x509_certificate_der(tbs_der, sig)),
                    winning_slot: x.slot as usize,
                }));
            }
            Action::DeliverVetKdReceipt { derivation: x } => {
                let d = self.derivation.as_ref().ok_or("no vetKD decision")?;
                let Call::VetKdDerive {
                    enforced_scope,
                    identity,
                    ..
                } = call
                else {
                    return Err("wrong result type".into());
                };
                r.group(&d.signers, true)?;
                if d.use_index > usage.master.used || r.pair_root()? != d.pair_version_root {
                    return Err("invalid usage or pair root".into());
                }
                // `R2-VK-04`: Enforce exact `share_count == r.state.threshold` on settlement!
                x.aggregate.validate_for_threshold(r.state.threshold)?;
                if !x.output_digests.keys().copied().eq(d.signers.iter().copied()) {
                    return Err("vetKD receipt output_digests must match authorized signers".into());
                }
                let result = hash(
                    "VetKdAggregatedReceipt",
                    &(d, x.contributions_root, &x.output_digests, &x.aggregate),
                )?;
                r.check_with_mode(
                    "VetKdAggregatedReceipt",
                    result,
                    &x.witnesses,
                    None,
                    false,
                    witness_free,
                )?;
                return Ok(Some(Receipt::VetKdDerived {
                    call_id: c.call_id,
                    completed_height: h,
                    enforced_scope: enforced_scope.clone(),
                    identity: identity.clone(),
                    aggregated_share: x.aggregate.clone(),
                }));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p_node::sign_threshold_vote;
    use fips204::traits::KeyGen;
    use zeroize::Zeroizing;
    type Keys = BTreeMap<u32, Zeroizing<[u8; 4032]>>;
    fn members(
        slot: Slot,
    ) -> (
        CommitteeEpochState,
        BTreeMap<AccountId, L2SignerRegistration>,
        Keys,
    ) {
        let mut registrations = BTreeMap::new();
        let mut keys = Keys::new();
        let mut members = BTreeMap::new();
        let mut shares = Headers::new();
        let mut pairs = BTreeMap::new();
        for id in 1..=13 {
            let account = AccountId::from_bytes([id as u8; 16]);
            let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[id as u8; 32]);
            keys.insert(id, Zeroizing::new(sk.into_bytes()));
            registrations.insert(
                account,
                L2SignerRegistration {
                    account,
                    auth_pk: ByteArray::new(pk.into_bytes()),
                    kem_ek: ByteBuf::from(vec![id as u8; 1184]),
                    endpoint_hint: String::new(),
                    registered_height: 1,
                    active: true,
                    key_lock_until_height: 0,
                },
            );
            members.insert(id, account);
            let share_com = qtn_zk::compute_share_commitment(
                slot.tag_byte(),
                slot.share_profile(),
                1,
                id,
                &vec![(id as u64) % qtn_zk::Q_MLDSA; slot.share_profile().num_coeffs()],
                &[id as u8; 32],
            )
            .unwrap();
            shares.insert(id, ByteArray::new(share_com));
            for j in 1..id {
                let mut ctx = [0u8; 32];
                ctx[0] = slot.tag_byte();
                ctx[1..5].copy_from_slice(&j.to_le_bytes());
                ctx[5..9].copy_from_slice(&id.to_le_bytes());
                let pair_root =
                    qtn_zk::vetkd_air::pair::derive(&ctx, &[(j * 13 + id) as u8; 32]);
                pairs.insert((j, id), ByteArray::new(pair_root));
            }
        }
        (
            CommitteeEpochState {
                key_slot: slot,
                epoch: 1,
                threshold: 9,
                public_key_bytes: ByteBuf::from(vec![44; 1952]),
                members,
                share_commitments: shares,
                pending_reshare: None,
                pair_versions: pairs.keys().map(|&k| (k, 1)).collect(),
                pairwise_seed_commitments: pairs,
                transport_keys: BTreeMap::new(),
                active_signing_disputes: BTreeMap::new(),
            },
            registrations,
            keys,
        )
    }
    fn sign(domain: &str, d: &Hash, ids: &[u32], keys: &Keys) -> Votes {
        ids.iter()
            .map(|&i| (i, sign_threshold_vote(i, domain, d, &keys[&i]).unwrap()))
            .collect()
    }
    fn base_call() -> Call {
        Call::ThresholdX509Sign {
            call_id: 1,
            enqueued_height: 1,
            caller_account: AccountId::from_bytes([10; 16]),
            signer_quorum: vec![],
            serial_be: ByteBuf::from(vec![9; 16]),
            tbs_der: ByteBuf::from(vec![1, 2, 3]),
            paid_gas: 120,
            execution: None,
        }
    }
    #[test]
    fn only_one_batch_can_lock_and_every_ready_row_must_cover_the_same_headers() {
        let (state, registrations, keys) = members(Slot::Ica);
        let r = Roster {
            state: &state,
            registrations: &registrations,
        };
        let holders: Vec<_> = (1..=13).collect();
        use crate::signing_batch::{SignedHeader, SlotLeaf};
        use crate::threshold_history::FraudEvidence;
        use qtn_zk::delivery::Tree;
        let leaves: Vec<_> = (0..qtn_zk::threshold::SLOTS as u8)
            .map(|slot| SlotLeaf {
                slot,
                w1: ByteArray::new([slot; crate::ring::W1_BYTES]),
                nonces: state.share_commitments.clone(),
            })
            .collect();
        let tree = Tree::new(
            "SigningSlots",
            &leaves
                .iter()
                .map(|l| cbor2::to_canonical_vec(l).unwrap())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let m = Manifest {
            bundle_id: 7,
            holders: holders.clone(),
            width: 2,
            slots_root: tree.root(),
            bind_transcript_root: ByteArray::new([4; 32]),
            prep_id: ByteArray::new([5; 32]),
        };
        let mut call = base_call();
        let mut usage = Accounting::genesis([12; 32]);
        call.enqueue(
            "test",
            &usage,
            &[44; 1952],
            None,
            151,
            (call.caller_account(), Id::new([22; 32])),
        )
        .unwrap();
        let mut e = call.execution().unwrap().clone();
        let a = e.authorization(&r, &m).unwrap();
        let action = Action::BeginSigningAttempt {
            manifest: m,
            votes: sign("BeginSigningAttempt", &a.authorization_id, &holders, &keys),
        };
        e.advance(2, &call, &r, &mut usage, &action, None).unwrap();
        let s = e.signing.as_ref().unwrap();
        // Two identity-signed conflicting headers are replayable evidence even
        // if the sender was excluded from the eventual lock.
        use crate::threshold_history::{
            EvidenceRecord, HeaderClaim, HeaderEvidence, History, Record,
        };
        let mut history = History::default();
        let members = Record::committee(2, &state, &registrations).unwrap();
        let batch = Record::new(
            2,
            EvidenceRecord::Batch {
                signing: s.clone(),
                roster: members.id,
                mu: ByteArray::new([42; 64]),
            },
        )
        .unwrap();
        let anchor = batch.id;
        history.put(members);
        history.put(batch);
        let claim = |v| {
            let mut header = HeaderClaim {
                commitments: vec![Id::new([3; 32]); 31],
                ciphertext_root: Id::new([v; 32]),
                proof_digest: Id::new([4; 32]),
                signature: ByteBuf::new(),
            };
            header.signature = sign_threshold_vote(
                13,
                "SignAndShareHeader",
                &header.digest(s, 13, &ByteArray::new([42; 64])).unwrap().1,
                &keys[&13],
            )
            .unwrap();
            header
        };
        let mut header = claim(3);
        header.commitments[0] = state.share_commitments[&13];
        header.commitments[1] = state.share_commitments[&13];
        header.commitments[16] = state.share_commitments[&13];
        let malformed = ByteBuf::from(vec![0; 64]);
        header.proof_digest = Id::new(hash("ShareProof", &malformed).unwrap());
        let signed = |h: &HeaderClaim| SignedHeader {
            sender: 13,
            commitments: h.commitments.clone(),
            ciphertext_root: h.ciphertext_root,
            signature: sign_threshold_vote(
                13,
                "SignAndShareHeader",
                &h.digest(s, 13, &ByteArray::new([42; 64])).unwrap().1,
                &keys[&13],
            )
            .unwrap(),
            proof: malformed.clone(),
        };
        let verify = |signed, corrupt_path| {
            let mut paths = vec![tree.path(0).unwrap(), tree.path(1).unwrap()];
            if corrupt_path {
                paths[1].clear();
            }
            let evidence = FraudEvidence::InvalidShareProof {
                anchor,
                signed,
                leaves: leaves[..2].to_vec(),
                paths,
            };
            FraudEvidence::verify(
                "test",
                8,
                &history,
                &cbor2::to_canonical_vec(&evidence).unwrap(),
            )
        };
        assert_eq!(
            verify(signed(&header), false).unwrap().culprit,
            state.members[&13]
        );
        for size in [
            qtn_zk::threshold::MAX_PROOF,
            qtn_zk::threshold::MAX_PROOF + 1,
        ] {
            let mut padded = signed(&header);
            padded.proof = ByteBuf::from(vec![0; size]);
            let mut claim = header.clone();
            claim.proof_digest = Id::new(hash("ShareProof", &padded.proof).unwrap());
            padded.signature = signed(&claim).signature;
            assert_eq!(verify(padded, false).unwrap().culprit, state.members[&13]);
        }
        // A missing proof is normal. A signed false defense for this precise
        // header is evidence, while a reporter changing the bytes is not.
        let mut optimistic = header.clone();
        optimistic.proof_digest = Id::new(hash("ShareProof", &ByteBuf::new()).unwrap());
        let mut empty = signed(&optimistic);
        empty.proof.clear();
        assert!(verify(empty.clone(), false).is_err());
        let mut defense = crate::signing_batch::ShareDefense {
            proof: malformed.clone(),
            signature: ByteBuf::new(),
        };
        let original = optimistic
            .digest(s, 13, &ByteArray::new([42; 64]))
            .unwrap()
            .1;
        defense.signature = sign_threshold_vote(
            13,
            "SignAndShareDefense",
            &defense.digest(original).unwrap(),
            &keys[&13],
        )
        .unwrap();
        let check_defense = |response| {
            let evidence = FraudEvidence::InvalidSigningDefense {
                anchor,
                signed: empty.clone(),
                defense: response,
                leaves: leaves[..2].to_vec(),
                paths: vec![tree.path(0).unwrap(), tree.path(1).unwrap()],
            };
            FraudEvidence::verify(
                "test",
                8,
                &history,
                &cbor2::to_canonical_vec(&evidence).unwrap(),
            )
        };
        assert_eq!(
            check_defense(defense.clone()).unwrap().culprit,
            state.members[&13]
        );
        defense.proof[0] ^= 1;
        assert!(check_defense(defense).is_err());
        let mut altered = signed(&header);
        altered.proof.pop();
        assert!(verify(altered, false).is_err());
        for pos in [0, 1, 16] {
            let mut wrong = header.clone();
            wrong.commitments[pos] = Id::new([4; 32]);
            assert!(verify(signed(&wrong), true).is_err());
            assert_eq!(
                verify(signed(&wrong), false).unwrap().culprit,
                state.members[&13]
            );
        }
        let mut report = HeaderEvidence {
            version: 21,
            batch_anchor: anchor,
            sender: 13,
            first: claim(4),
            second: Some(claim(5)),
            replay: None,
        };
        let wire = cbor2::to_canonical_vec(&report).unwrap();
        let verdict = HeaderEvidence::verify("test", 8, &history, &wire).unwrap();
        assert_eq!(verdict.culprit, state.members[&13]);
        assert!(HeaderEvidence::verify("other", 8, &history, &wire).is_err());
        report.second = Some(report.first.clone());
        assert!(HeaderEvidence::verify(
            "test",
            8,
            &history,
            &cbor2::to_canonical_vec(&report).unwrap()
        )
        .is_err());
        history.put(Record::new(8, EvidenceRecord::Slash { event: verdict.id }).unwrap());
        assert!(HeaderEvidence::verify("test", 9, &history, &wire).is_err());
        let all = state.share_commitments.clone();
        let mut ready = BTreeMap::new();
        for i in 1..=9 {
            let d = hash("DeliveryReady", &(&s.batch, i as u32, &all)).unwrap();
            ready.insert(
                i,
                DeliveryReady {
                    headers: all.clone(),
                    signature: sign_threshold_vote(i, "DeliveryReady", &d, &keys[&i]).unwrap(),
                },
            );
        }
        let selected = s.clone();
        let lock = |first: u32| {
            let headers = (first..first + 9).map(|i| (i, all[&i])).collect();
            let msg = selected.selection_digest(&headers, &ready).unwrap();
            let votes = sign("LockSelection", &msg, &holders[..9], &keys);
            Action::LockSigningBatch {
                headers,
                ready: ready.clone(),
                votes,
            }
        };
        let mut injected = lock(1);
        if let Action::LockSigningBatch { ready, .. } = &mut injected {
            let digest = hash("DeliveryReady", &(&selected.batch, 10u32, &all)).unwrap();
            ready.insert(
                10,
                DeliveryReady {
                    headers: all.clone(),
                    signature: sign_threshold_vote(10, "DeliveryReady", &digest, &keys[&10])
                        .unwrap(),
                },
            );
        }
        assert!(e
            .advance(3, &call, &r, &mut usage, &injected, None)
            .is_err());
        let mut wrong = lock(1);
        if let Action::LockSigningBatch { headers, .. } = &mut wrong {
            headers.insert(8, ByteArray::new([77; 32]));
        }
        assert!(e.advance(3, &call, &r, &mut usage, &wrong, None).is_err());
        e.advance(3, &call, &r, &mut usage, &lock(1), None).unwrap();
        assert!(e.advance(4, &call, &r, &mut usage, &lock(2), None).is_err());
        assert!(e.advance(4, &call, &r, &mut usage, &lock(1), None).is_err());
        {
            use crate::threshold_history::BroadcastFrame;
            let signing = e.signing.clone().unwrap();
            let decision =
                Id::new(hash("SigningDecision", signing.lock.as_ref().unwrap()).unwrap());
            let roster = Record::committee(2, &state, &registrations).unwrap().id;
            let locked = Record::new(
                3,
                EvidenceRecord::Batch {
                    signing,
                    roster,
                    mu: ByteArray::new([42; 64]),
                },
            )
            .unwrap();
            let locked_id = locked.id;
            history.put(locked);
            let frame = |sender, value| {
                let mut f = BroadcastFrame {
                    decision,
                    sender,
                    round: 9,
                    payload_digest: Id::new([value; 32]),
                    signature: ByteBuf::new(),
                };
                f.signature = sign_threshold_vote(
                    sender,
                    "SigningBroadcast",
                    &f.digest().unwrap(),
                    &keys[&sender],
                )
                .unwrap();
                f
            };
            let verify_pair = |anchor, first_frame, second_frame| {
                let report = FraudEvidence::MpcEquivocation {
                    anchor,
                    first_frame,
                    second_frame,
                };
                FraudEvidence::verify(
                    "test",
                    8,
                    &history,
                    &cbor2::to_canonical_vec(&report).unwrap(),
                )
            };
            let v = verify_pair(locked_id, frame(1, 1), frame(1, 2)).unwrap();
            assert_eq!(v.culprit, state.members[&1]);
            assert_eq!(
                v.id,
                verify_pair(locked_id, frame(1, 2), frame(1, 1)).unwrap().id
            );
            assert!(verify_pair(anchor, frame(1, 1), frame(1, 2)).is_err());
            assert!(verify_pair(locked_id, frame(1, 1), frame(1, 1)).is_err());
            assert!(verify_pair(locked_id, frame(1, 1), frame(2, 2)).is_err());
            assert!(verify_pair(locked_id, frame(13, 1), frame(13, 2)).is_err());
            let mut forged = frame(1, 2);
            forged.signature[0] ^= 1;
            assert!(verify_pair(locked_id, frame(1, 1), forged).is_err());
        }
        let d = e.signing.as_ref().unwrap().lock.as_ref().unwrap();
        let checks_root = ByteArray::new([25; 32]);
        let result = hash("BatchRejected", &(d, checks_root)).unwrap();
        let votes = sign("BatchRejected", &result, &holders[..9], &keys);
        e.advance(
            4,
            &call,
            &r,
            &mut usage,
            &Action::RecordBatchRejection { checks_root, votes },
            None,
        )
        .unwrap();
        assert_eq!(e.attempt_deadline, 4 + ATTEMPT_TTL);
        assert_eq!(e.signing.as_ref().unwrap().batch.slot_indices, vec![2, 3]);
        assert!(e.advance(5, &call, &r, &mut usage, &lock(2), None).is_err());
        e.close().unwrap();
        assert!(usage.bundle_spent(&e.context, state.epoch, 7));
        assert!(e.advance(6, &call, &r, &mut usage, &action, None).is_err());
    }

    #[test]
    fn crl_and_self_test_restore_check_the_same_bundle_invariants() {
        let (state, regs, keys) = members(Slot::Ica);
        let mut usage = Accounting::genesis([44; 32]);
        usage.signed_genesis = true;
        usage.ceremonies.entry(Slot::Ica).or_default().active_epoch = state.epoch;
        let issuer = crate::pki_chain::QuantumTrustPkiBlockchain::genesis_dns().0;
        let crl =
            crate::orders::CrlOrder::prepare(&issuer, [42; 20], 1_750_000_000, 1, &[]).unwrap();
        let mut call =
            Call::enqueue_crl("test", 17, 10, Slot::Ica, &state.public_key_bytes, crl).unwrap();
        let r = Roster {
            state: &state,
            registrations: &regs,
        };
        let manifest = Manifest {
            bundle_id: 9,
            holders: (1..=9).collect(),
            width: 2,
            slots_root: Id::new([1; 32]),
            bind_transcript_root: Id::new([2; 32]),
            prep_id: Id::new([3; 32]),
        };
        let mut e = call.execution().unwrap().clone();
        let a = e.authorization(&r, &manifest).unwrap();
        let votes = sign(
            "BeginSigningAttempt",
            &a.authorization_id,
            &manifest.holders,
            &keys,
        );
        let before = usage.clone();
        e.advance(
            11,
            &call,
            &r,
            &mut usage,
            &Action::BeginSigningAttempt { manifest, votes },
            None,
        )
        .unwrap();
        *call.execution_mut() = Some(e.clone());
        let pk = state.public_key_bytes.as_slice().try_into().unwrap();
        call.validate_pending("test", &usage, pk).unwrap();
        assert!(call.validate_pending("test", &before, pk).is_err());
        for corruption in 0..4 {
            let mut bad = e.clone();
            let s = bad.signing.as_mut().unwrap();
            match corruption {
                0 => bad.attempt_deadline = bad.context.expires_at_height + 1,
                1 => s.batch.slot_indices.swap(0, 1),
                2 => s.manifest.bundle_id += 1,
                _ => s.participants = vec![1],
            }
            *call.execution_mut() = Some(bad);
            assert!(call.validate_pending("test", &usage, pk).is_err());
        }
    }

    #[test]
    fn sparse_spending_and_retirement_survive_canonical_cbor() {
        let mut a = Accounting::genesis([44; 32]);
        let mut call = base_call();
        call.enqueue(
            "test",
            &a,
            &[33; PK_BYTES],
            None,
            151,
            (call.caller_account(), Id::new([22; 32])),
        )
        .unwrap();
        let c = &call.execution().unwrap().context;
        for id in [BUNDLE_END - 1, 3, 1, 2] {
            a.consume_bundle(c, 1, id).unwrap();
        }
        assert!(!a.can_allocate(c, 1, 2));
        assert!(a.can_allocate(c, 1, 4));
        assert!(!a.can_allocate(c, 1, BUNDLE_END));
        a.consume_bundle(c, 2, 2).unwrap();
        let ranges = &a.spent_bundles[&(c.key_slot.tag_byte(), c.key_id, 1)];
        assert_eq!(ranges.len(), 2);
        assert_eq!(ranges[&1], 3);
        a.rotation_seq.insert(Slot::VetKd, 1);
        a.master.retired = true;
        a.replace_retired_master(Id::new([45; 32])).unwrap();
        a.master.retired = true;
        assert!(a.replace_retired_master(Id::new([44; 32])).is_err());
        let bytes = cbor2::to_canonical_vec(&a).unwrap();
        assert!(!bytes.windows(5).any(|w| w == b"VetKd"));
        let restored: Accounting = cbor2::from_slice(&bytes).unwrap();
        assert_eq!(restored, a);
        restored.validate([45; 32]).unwrap();
    }

    #[test]
    fn release_needs_unanimous_open_and_threshold_ack_at_deadline() {
        release_with_context(false);
    }

    #[test]
    fn signed_genesis_and_rotation_require_dedicated_test_and_frozen_roster() {
        release_with_context(true);
    }

    fn release_with_context(is_test: bool) {
        use crate::committee::{CommitteeEpochPhase, ReshareSession};
        use fips204::traits::Signer;
        let master = crate::pq_vetkd::PqVetKdMasterPublicKey {
            version: 3,
            rho_a: Id::new([11; 32]),
            b_packed: ByteBuf::new(),
            mpk_digest: Id::new([0; 32]),
            threshold: 9,
            num_parties: 13,
            dealer_count: 5,
        };
        let (mut state, regs, keys) = members(Slot::Ica);
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[91; 32]);
        let pk = pk.into_bytes();
        state.public_key_bytes = ByteBuf::from(pk.to_vec());
        let r = Roster {
            state: &state,
            registrations: &regs,
        };
        let mut usage = Accounting::genesis([44; 32]);
        let mut call = if is_test {
            usage.signed_genesis = true;
            assert!(usage.require_active(Some(&state), Slot::Ica).is_err());
            let target = TestTarget::next("test", &usage, &state, &regs, 1).unwrap();
            let mut grant = TestGrant {
                target,
                ciphertext: None,
                votes: Votes::new(),
            };
            let ids: Vec<_> = (1..=9).collect();
            grant.votes = sign(
                "AuthorizeCommitteeSelfTest",
                &grant.digest().unwrap(),
                &ids[..8],
                &keys,
            );
            assert!(grant
                .verify("test", 1, &usage, &state, &regs, &master)
                .is_err());
            grant.votes = sign(
                "AuthorizeCommitteeSelfTest",
                &grant.digest().unwrap(),
                &ids,
                &keys,
            );
            grant
                .verify("test", 1, &usage, &state, &regs, &master)
                .unwrap();
            assert!(grant
                .verify("foreign", 1, &usage, &state, &regs, &master)
                .is_err());
            let call = grant.enqueue("test", 1, 1, &mut usage).unwrap();
            assert!(grant
                .verify("test", 1, &usage, &state, &regs, &master)
                .is_err());
            call.validate_pending("test", &usage, &pk).unwrap();
            call
        } else {
            base_call()
        };
        if !is_test {
            call.enqueue(
                "test",
                &usage,
                &pk,
                None,
                151,
                (call.caller_account(), Id::new([22; 32])),
            )
            .unwrap();
        }
        let mut e = call.execution().unwrap().clone();
        let holders: Vec<_> = (1..=10).collect();
        let manifest = Manifest {
            bundle_id: 3,
            holders: holders.clone(),
            width: 2,
            slots_root: Id::new([1; 32]),
            bind_transcript_root: Id::new([2; 32]),
            prep_id: Id::new([3; 32]),
        };
        let a = e.authorization(&r, &manifest).unwrap();
        let votes = sign(
            "BeginSigningAttempt",
            &a.authorization_id,
            &holders[..9],
            &keys,
        );
        let begin = Action::BeginSigningAttempt { manifest, votes };
        let mut expired = e.clone();
        expired.valid_through = 121;
        assert!(expired
            .advance(121, &call, &r, &mut usage, &begin, None)
            .is_err());
        assert!(!usage.bundle_spent(&e.context, state.epoch, 3));
        e.advance(121, &call, &r, &mut usage, &begin, None).unwrap();
        if is_test {
            let mut staged = call.clone();
            *staged.execution_mut() = Some(e.clone());
            staged.validate_pending("test", &usage, &pk).unwrap();
            staged
                .execution_mut()
                .as_mut()
                .unwrap()
                .signing
                .as_mut()
                .unwrap()
                .batch
                .slot_indices
                .clear();
            assert!(staged.validate_pending("test", &usage, &pk).is_err());
        }
        for batch in 0..=u64::from(is_test) {
            let headers: Headers = (1..=9).map(|i| (i, Id::new([i as u8; 32]))).collect();
            let b = &e.signing.as_ref().unwrap().batch;
            let ready = holders
                .iter()
                .map(|&i| {
                    let msg = hash("DeliveryReady", &(b, i, &headers)).unwrap();
                    (
                        i,
                        DeliveryReady {
                            headers: headers.clone(),
                            signature: sign_threshold_vote(i, "DeliveryReady", &msg, &keys[&i])
                                .unwrap(),
                        },
                    )
                })
                .collect();
            let selection = e
                .signing
                .as_ref()
                .unwrap()
                .selection_digest(&headers, &ready)
                .unwrap();
            let votes = sign("LockSelection", &selection, &holders, &keys);
            e.advance(
                122 + 2 * batch,
                &call,
                &r,
                &mut usage,
                &Action::LockSigningBatch {
                    headers,
                    ready,
                    votes,
                },
                None,
            )
            .unwrap();
            if is_test && batch == 0 {
                let d = e.signing.as_ref().unwrap().lock.as_ref().unwrap();
                let checks_root = Id::new([31; 32]);
                let result = hash("BatchRejected", &(d, checks_root)).unwrap();
                let votes = sign("BatchRejected", &result, &holders, &keys);
                let reject = Action::RecordBatchRejection { checks_root, votes };
                for width in [1, 2, 4, 8, 16] {
                    let mut last = e.clone();
                    let s = last.signing.as_mut().unwrap();
                    s.manifest.width = width;
                    for idx in 0..(16 / width) {
                        s.batch.batch_idx = idx as u32;
                        s.batch.slot_indices =
                            qtn_zk::threshold::batch_slots(1, width, idx as u32).unwrap();
                        assert_eq!(s.batch.is_last(), (idx + 1) * width == 16);
                    }
                    let lock = s.lock.as_mut().unwrap();
                    lock.batch = s.batch.clone();
                    let digest = hash("BatchRejected", &(lock, checks_root)).unwrap();
                    let votes = sign("BatchRejected", &digest, &holders, &keys);
                    assert!(last.valid_through > 123 && last.context.expires_at_height > 123);
                    last.advance(
                        123,
                        &call,
                        &r,
                        &mut usage,
                        &Action::RecordBatchRejection { checks_root, votes },
                        None,
                    )
                    .unwrap();
                    assert!(last.signing.is_none());
                }
                let mut final_slot = e.clone();
                final_slot.valid_through = 123;
                final_slot
                    .advance(123, &call, &r, &mut usage, &reject, None)
                    .unwrap();
                assert!(final_slot.signing.is_none());
                e.advance(123, &call, &r, &mut usage, &reject, None)
                    .unwrap();
            }
        }
        let winner = e.signing.as_ref().unwrap().batch.slot_indices[0];
        assert_eq!(winner, if is_test { 2 } else { 0 });
        let d = e.signing.as_ref().unwrap().lock.as_ref().unwrap();
        let decision = Id::new(hash("SigningDecision", d).unwrap());
        let checks_root = Id::new([123; 32]);
        let open = hash("OpenWinner", &(decision, winner, checks_root)).unwrap();
        let Call::ThresholdX509Sign { tbs_der, .. } = &call else {
            panic!()
        };
        let sig = sk.try_sign(tbs_der, call.signing_context()).unwrap();
        let ack = hash(
            "ReleaseAck",
            &(
                decision,
                winner,
                Bytes::new(&Sha256::digest(tbs_der)),
                Bytes::new(&Sha256::digest(sig)),
            ),
        )
        .unwrap();
        let mut x = SigningReceipt {
            slot: winner,
            checks_root,
            signature: ByteBuf::from(sig.to_vec()),
            open_winner: sign("OpenWinner", &open, &holders, &keys),
            release_ack: sign("ReleaseAck", &ack, &holders[..9], &keys),
        };
        let mut submit = |h, signing| {
            e.advance(
                h,
                &call,
                &r,
                &mut usage,
                &Action::DeliverSigningReceipt { signing },
                None,
            )
        };
        let v = x.open_winner.remove(&10).unwrap();
        assert!(submit(150, x.clone()).is_err());
        x.open_winner.insert(10, v);
        let v = x.release_ack.remove(&9).unwrap();
        assert!(submit(150, x.clone()).is_err());
        x.release_ack.insert(9, v);
        x.signature[100] ^= 1;
        assert!(submit(150, x.clone()).is_err());
        x.signature[100] ^= 1;
        assert!(submit(152, x.clone()).is_err());
        if is_test {
            let mut wrong = x.clone();
            wrong.signature = ByteBuf::from(sk.try_sign(tbs_der, b"").unwrap().to_vec());
            assert_eq!(
                submit(151, wrong).unwrap_err(),
                "FIPS 204 verification failed"
            );
            let done = submit(151, x.clone()).unwrap().unwrap();
            let test = e.self_test.as_ref().unwrap();
            let action = Action::DeliverSigningReceipt { signing: x };
            assert_eq!(
                call.finish_test(test, &mut usage, &master, 151, &action)
                    .unwrap(),
                done
            );
            usage.require_active(Some(&state), Slot::Ica).unwrap();
            assert!(TestTarget::next("test", &usage, &state, &regs, 152).is_err());

            let rotation = Id::new([99; 32]);
            state.pending_reshare = Some(ReshareSession {
                rotation_id: Some(rotation),
                target_epoch: 2,
                attempt: 1,
                target_threshold: 9,
                target_members: state.members.clone(),
                new_share_commitments: state.share_commitments.clone(),
                transport_keys: state
                    .members
                    .iter()
                    .map(|(&i, a)| (i, regs[a].kem_ek.clone()))
                    .collect(),
                phase: CommitteeEpochPhase::SelfTest {
                    deadline_height: 500,
                },
                qualified_dealers: (1..=9).collect(),
                dealings: BTreeMap::new(),
                complaints: vec![],
                target_pairs: BTreeMap::new(),
                target_pair_versions: BTreeMap::new(),
                test_message_digest: Id::new([98; 32]),
            });
            let target = TestTarget::next("test", &usage, &state, &regs, 152).unwrap();
            assert_ne!(target.challenge, test.challenge);
            assert!(TestTarget::next("test", &usage, &state, &regs, 501).is_err());
            let next = TestGrant {
                target: target.clone(),
                ciphertext: None,
                votes: Votes::new(),
            }
            .enqueue("test", 152, 2, &mut usage)
            .unwrap();
            assert_eq!(
                target
                    .resolve("test", &usage, &state, &regs, 153)
                    .unwrap()
                    .epoch,
                2
            );
            assert!(TestTarget::check_pass("test", &usage, &state, &regs, 153, &[0; 32]).is_err());
            // Model the activation guard after the receipt verification tested above.
            let Receipt::CommitteeTestPassed { proof, .. } = next
                .finish_test(&target, &mut usage, &master, 160, &action)
                .unwrap()
            else {
                panic!()
            };
            assert!(usage.active(Slot::Ica, 1));
            assert!(!usage.active(Slot::Ica, 2));
            TestTarget::check_pass("test", &usage, &state, &regs, 161, &proof[..]).unwrap();
            assert!(TestTarget::check_pass("test", &usage, &state, &regs, 161, &[0; 32]).is_err());
            state
                .pending_reshare
                .as_mut()
                .unwrap()
                .new_share_commitments
                .insert(1, Id::new([91; 32]));
            assert!(
                TestTarget::check_pass("test", &usage, &state, &regs, 161, &proof[..]).is_err()
            );
            return;
        }
        assert!(matches!(
            submit(151, x).unwrap(),
            Some(Receipt::X509CertificateIssued { .. })
        ));
    }

    #[test]
    fn rotation_requires_active_quorum_complete_target_and_fresh_sequence() {
        let (state, regs, keys) = members(Slot::VetKd);
        let roster = Roster {
            state: &state,
            registrations: &regs,
        };
        let transport = (1..=13)
            .map(|i| {
                let (ek, _) = qtn_zk::ml_kem_768_keygen_from_seed([i as u8; 32], [21; 32]);
                (i, ByteBuf::from(ek.to_vec()))
            })
            .collect();
        let pairs = state
            .pairwise_seed_commitments
            .keys()
            .map(|&k| {
                let ctx = hash("test-pair-rot", &k).unwrap();
                let seed = hash("test-pair-seed", &k).unwrap();
                (k, Id::new(qtn_zk::vetkd_air::pair::derive(&ctx, &seed)))
            })
            .collect();
        let mut consent = RotationConsent {
            pair_versions: state.pair_versions.clone(),
            transport,
            pairs,
            reserve_digest: Id::new([4; 32]),
            old_votes: Votes::new(),
            joining_votes: Votes::new(),
        };
        let digest = consent
            .rotation_id("test", 1, &roster, &state.members, 9)
            .unwrap();
        let ids: Vec<_> = (1..=13).collect();
        consent.old_votes = sign("Rotation", &digest, &ids[..9], &keys);
        assert!(consent
            .verify("test", 1, &roster, &state.members, 9)
            .is_err());
        consent.joining_votes = sign("JoinRotation", &digest, &ids, &keys);
        assert_eq!(
            consent
                .verify("test", 1, &roster, &state.members, 9)
                .unwrap(),
            digest
        );
        assert!(consent
            .verify("test", 2, &roster, &state.members, 9)
            .is_err());
        consent.pairs.remove(&(1, 13));
        assert!(consent
            .verify("test", 1, &roster, &state.members, 9)
            .is_err());
    }

    #[test]
    fn mask_evidence_requires_both_signed_headers_and_an_authenticated_session_opening() {
        use crate::{
            pq_vetkd::protocol::MaskClaim,
            threshold_history::{EvidenceRecord, FraudEvidence, History, Record},
        };
        let (state, regs, keys) = members(Slot::VetKd);
        let mut call = base_call();
        let usage = Accounting::genesis([31; 32]);
        call.enqueue(
            "test",
            &usage,
            &[44; 1952],
            None,
            151,
            (call.caller_account(), Id::new([22; 32])),
        )
        .unwrap();
        let mut e = call.execution().unwrap().clone();
        e.context.key_id = usage.master.master_key_id;
        e.context.key_slot = Slot::VetKd;
        let ids: Vec<u32> = (1..=9).collect();
        let roster = Roster {
            state: &state,
            registrations: &regs,
        };
        let pair_root = roster.pair_root().unwrap();
        let d = VetKdDecision {
            attempt: e.authorization(&roster, &(&ids, pair_root)).unwrap(),
            session_id: 1,
            use_index: 4,
            slot_id: 3,
            signers: ids,
            pair_version_root: pair_root,
        };
        let decision = hash("VetKdDecision", &d).unwrap();
        let make = |id, aux_tag, output| {
            let mut claim = MaskClaim {
                node: id,
                commitments: vec![state.share_commitments[&id], Id::new(aux_tag), Id::new([4; 32])],
                output_digest: Id::new(output),
                proof_digest: Id::new([2; 32]),
                signature: ByteBuf::new(),
                delta_z_digest: Id::new([6; 32]),
                is_dispute_proof: true,
            };
            claim.signature = sign_threshold_vote(
                id,
                "VetKdShare",
                &claim.message(decision, 1, 4).unwrap(),
                &keys[&id],
            )
            .unwrap();
            claim
        };
        let members_rec = Record::committee(2, &state, &regs).unwrap();
        let entry = Record::new(
            2,
            EvidenceRecord::Derivation {
                derivation: d,
                input_digest: Id::new([77; 32]),
                roster: members_rec.id,
            },
        )
        .unwrap();
        let anchor = entry.id;
        let mut history = History::default();
        history.put(members_rec);
        history.put(entry);

        // Wrong commitment length (!= 3) or wrong root commitment is rejected (`V07`).
        let mut bad_layout = make(2, [7; 32], [1; 32]);
        bad_layout.commitments.push(Id::new([8; 32]));
        let bad_wire = cbor2::to_canonical_vec(&FraudEvidence::VetKdShareEquivocation {
            anchor,
            left: make(2, [7; 32], [1; 32]),
            right: bad_layout,
        })
        .unwrap();
        assert!(FraudEvidence::verify("test", 3, &history, &bad_wire).is_err());

        let double = |aux_tag, output| {
            cbor2::to_canonical_vec(&FraudEvidence::VetKdShareEquivocation {
                anchor,
                left: make(2, [7; 32], [1; 32]),
                right: make(2, aux_tag, output),
            })
            .unwrap()
        };
        assert!(FraudEvidence::verify("test", 3, &history, &double([7; 32], [1; 32])).is_err());
        // A regenerated proof can change its auxiliary commitment while
        // authenticating the same semantic output. Only different outputs conflict.
        assert!(FraudEvidence::verify("test", 3, &history, &double([9; 32], [1; 32])).is_err());
        let divergent = double([9; 32], [3; 32]);
        let verdict = FraudEvidence::verify("test", 3, &history, &divergent).unwrap();
        assert_eq!(verdict.culprit, state.members[&2]);
        history.put(Record::new(3, EvidenceRecord::Slash { event: verdict.id }).unwrap());
        assert!(FraudEvidence::verify("test", 4, &history, &divergent).is_err());
    }
    #[test]
    fn master_budget_is_global_and_spent_before_delivery() {
        let (state, registrations, keys) = members(Slot::VetKd);
        let r = Roster {
            state: &state,
            registrations: &registrations,
        };
        let mut usage = Accounting::genesis([12; 32]);
        usage.master.used = MASTER_LIMIT - 13;
        let mut counts = [0; 13];
        for first in 0..13 {
            let mut ids: Vec<_> = (0..9).map(|x| 1 + (first + x) % 13).collect();
            ids.sort();
            for &i in &ids {
                counts[(i - 1) as usize] += 1;
            }
            let mut call = base_call();
            call.enqueue(
                "test",
                &usage,
                &[44; 1952],
                None,
                151,
                (call.caller_account(), Id::new([22; 32])),
            )
            .unwrap();
            let mut e = call.execution().unwrap().clone();
            e.context.call_id = first as u64 + 1;
            e.context.key_id = usage.master.master_key_id;
            e.context.key_slot = Slot::VetKd;
            let a = e
                .authorization(&r, &(&ids, r.pair_root().unwrap()))
                .unwrap();
            let votes = sign("AuthorizeVetKdAttempt", &a.authorization_id, &ids, &keys);
            let cmd = Action::AuthorizeVetKdAttempt {
                signers: ids,
                votes,
            };
            let mut other = e.clone();
            e.advance(2, &call, &r, &mut usage, &cmd, None).unwrap();
            let d = e.derivation.as_ref().unwrap();
            assert_eq!(d.use_index, MASTER_LIMIT - 12 + first as u64);
            assert_eq!(d.session_id, first as u64 + 1);
            let before = usage.clone();
            e.close().unwrap();
            assert_eq!(before, usage);
            if first == 12 {
                assert!(other.advance(2, &call, &r, &mut usage, &cmd, None).is_err());
            }
        }
        assert_eq!(counts, [9; 13]);
        assert_eq!(usage.master.used, MASTER_LIMIT);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct RotationConsent {
    #[cbor(key = 1)]
    pub transport: BTreeMap<u32, ByteBuf>,
    #[cbor(key = 2)]
    pub pairs: BTreeMap<(u32, u32), Id>,
    #[cbor(key = 3)]
    pub reserve_digest: Id,
    #[cbor(key = 4)]
    pub old_votes: Votes,
    #[cbor(key = 5)]
    pub joining_votes: Votes,
    #[cbor(key = 6)]
    pub pair_versions: BTreeMap<(u32, u32), u64>,
}

impl RotationConsent {
    /// Joining members sign the entire target, including every pair root.
    /// This supplies both endpoints' signatures for each individual pair.
    pub fn rotation_id(
        &self,
        chain: &str,
        seq: u64,
        current: &Roster<'_>,
        target: &BTreeMap<u32, AccountId>,
        threshold: usize,
    ) -> Result<Id, String> {
        let state = current.state;
        if target.len() < 2
            || threshold < 2
            || threshold > target.len()
            || !target.keys().eq(self.transport.keys())
            || seq == 0
        {
            return Err("invalid rotation shape".into());
        }
        if state.key_slot == Slot::VetKd
            && (threshold > crate::pq_vetkd::MAX_VETKD_THRESHOLD || target.len() > 31)
        {
            return Err("invalid rotation shape".into());
        }
        crate::committee::validate_committee_membership(target, threshold)?;
        let mut keys = BTreeSet::new();
        let mut transports = BTreeSet::new();
        let mut rows = Vec::new();
        for (&i, &acct) in target {
            let reg = current
                .registrations
                .get(&acct)
                .ok_or("unknown candidate")?;
            let key = &self.transport[&i];
            if !reg.active
                || !keys.insert(&reg.auth_pk)
                || !transports.insert(key)
                || key == &reg.kem_ek
                || state.transport_keys.values().any(|old| old == key)
            {
                return Err("invalid or reused candidate identity".into());
            }
            crate::committee::validate_ml_kem_768_ek(key)?;
            rows.push((i, acct, &reg.auth_pk, key));
        }
        if state.key_slot == Slot::VetKd {
            let expected_pairs = target.len().saturating_mul(target.len().saturating_sub(1)) / 2;
            if self.pairs.len() != expected_pairs
                || !self.pair_versions.keys().eq(self.pairs.keys())
                || self.pair_versions.values().any(|&v| v == 0)
                || self.pairs.iter().any(|(&(i, j), root)| {
                    i == 0
                        || i >= j
                        || !target.contains_key(&i)
                        || !target.contains_key(&j)
                        || qtn_zk::poseidon::bytes_to_digest(root).is_err()
                        || state.pairwise_seed_commitments.get(&(i, j)) == Some(root)
                })
            {
                return Err("incomplete or repeated pair roots".into());
            }
        } else if !self.pairs.is_empty() || !self.pair_versions.is_empty() {
            return Err("unexpected pair roots".into());
        }
        let next = state.epoch.checked_add(1).ok_or("epoch overflow")?;
        Ok(Id::new(hash(
            "Rotation",
            &(
                VERSION,
                chain,
                state.key_slot.tag_byte(),
                &state.public_key_bytes,
                state.epoch,
                next,
                seq,
                current.root()?,
                rows,
                threshold,
                &self.pairs,
                &self.pair_versions,
                self.reserve_digest,
            ),
        )?))
    }
    pub fn verify(
        &self,
        chain: &str,
        seq: u64,
        current: &Roster<'_>,
        target: &BTreeMap<u32, AccountId>,
        threshold: usize,
    ) -> Result<Id, String> {
        let digest = self.rotation_id(chain, seq, current, target, threshold)?;
        current.check("Rotation", *digest, &self.old_votes, None, false)?;
        if !self.joining_votes.keys().eq(target.keys()) {
            return Err("missing target consent".into());
        }
        for (&i, signature) in &self.joining_votes {
            verify_threshold_vote(
                i,
                "JoinRotation",
                &digest,
                signature,
                &current.registrations[&target[&i]].auth_pk,
            )?;
        }
        Ok(digest)
    }
}
