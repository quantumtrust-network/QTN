//! Offline routing over locally pinned, already approved MPKs. This is not a
//! verifier for a remote publication or for a DKG readiness certificate.
use super::{
    lifecycle::{public_pulse, MasterBudget, Purpose},
    *,
};

type Key = [u8; 32];

#[derive(Clone)]
struct Entry {
    purpose: Purpose,
    generation: u64,
    mpk: ValidatedVetKdMpk,
}

/// A single-chain append-only view. Old identity keys remain addressable by
/// K and can never become default again. Active selection never guesses K.
pub struct PinnedDirectory {
    chain: String,
    rho: Key,
    version: u64,
    entries: BTreeMap<Key, Entry>,
    identity: Option<Key>,
    utc: BTreeMap<u64, Key>,
    height: BTreeMap<u64, Key>,
    beacon: BTreeMap<u64, Key>,
}

impl PinnedDirectory {
    pub fn new(chain: &str, genesis: &ValidatedVetKdMpk) -> Result<Self, String> {
        vetkd_bind_chain_scope(chain, "check")?;
        Ok(Self {
            chain: chain.into(),
            rho: *genesis.raw_mpk().rho_a,
            version: 0,
            entries: BTreeMap::new(),
            identity: None,
            utc: BTreeMap::new(),
            height: BTreeMap::new(),
            beacon: BTreeMap::new(),
        })
    }

    /// Import a pinned publication. Generation can skip aborted issuances.
    /// Callers must establish freshness of the first snapshot independently.
    pub fn publish(
        &mut self,
        version: u64,
        generation: u64,
        purpose: Purpose,
        expected: Key,
        mpk: ValidatedVetKdMpk,
    ) -> Result<(), String> {
        if version <= self.version || generation == 0 {
            return Err("STALE_VETKD_DIRECTORY".into());
        }
        if expected != mpk.master_key_id()
            || *mpk.raw_mpk().rho_a != self.rho
            || self.entries.contains_key(&expected)
        {
            return Err("INVALID_VETKD_MASTER".into());
        }
        let index = match purpose {
            Purpose::Utc { .. } => Some(&mut self.utc),
            Purpose::Beacon { .. } => Some(&mut self.beacon),
            Purpose::Height { .. } => Some(&mut self.height),
            Purpose::Identity => None,
        };
        if let Some(index) = index {
            let range = purpose.range()?.ok_or("INVALID_MASTER_RANGE")?;
            if let Some((_, last)) = index.last_key_value() {
                let prev = &self.entries[last];
                let end = prev.purpose.range()?.ok_or("INVALID_MASTER_RANGE")?.end;
                if generation <= prev.generation {
                    return Err("STALE_VETKD_DIRECTORY".into());
                }
                if range.start < end {
                    return Err("OVERLAPPING_VETKD_DIRECTORY".into());
                }
            }
            index.insert(range.start, expected);
        } else if self.identity.is_some() {
            return Err("IDENTITY_SWITCH_REQUIRES_BUDGET".into());
        } else {
            self.identity = Some(expected);
        }
        self.entries.insert(
            expected,
            Entry {
                purpose,
                generation,
                mpk,
            },
        );
        self.version = version;
        Ok(())
    }

    /// Optional audit for clients that require all intervals between their
    /// first and last pins. Sparse clients may leave gaps, which never route.
    pub fn verify_contiguous(&self) -> Result<(), String> {
        for index in [&self.utc, &self.height, &self.beacon] {
            let mut expected = None;
            for (start, key) in index {
                if expected.is_some_and(|end| end != *start) {
                    return Err("NONCONTIGUOUS_VETKD_DIRECTORY".into());
                }
                expected = Some(
                    self.entries[key]
                        .purpose
                        .range()?
                        .ok_or("INVALID_MASTER_RANGE")?
                        .end,
                );
            }
        }
        Ok(())
    }

    /// Apply a freshly authenticated budget and a ready successor together.
    pub fn switch_identity(
        &mut self,
        version: u64,
        generation: u64,
        previous: &MasterBudget,
        expected: Key,
        successor: ValidatedVetKdMpk,
    ) -> Result<(), String> {
        let old = self.identity.ok_or("MASTER_NOT_READY")?;
        if *previous.key_id != old
            || generation <= self.entries[&old].generation
            || !previous.plan_identity_successor()?
            || !previous.should_switch_identity()?
        {
            return Err("PREMATURE_IDENTITY_SWITCH".into());
        }
        self.identity = None;
        if let Err(e) = self.publish(version, generation, Purpose::Identity, expected, successor) {
            self.identity = Some(old);
            return Err(e);
        }
        Ok(())
    }

    pub fn for_extraction(
        &self,
        key: Key,
        scope: &VetKdIdentityScope,
    ) -> Result<&ValidatedVetKdMpk, String> {
        let entry = self.entries.get(&key).ok_or("UNKNOWN_MASTER")?;
        entry.purpose.check_scope(scope)?;
        Ok(&entry.mpk)
    }

    pub fn select(&self, scope: &VetKdIdentityScope) -> Result<&ValidatedVetKdMpk, String> {
        let find = |map: &BTreeMap<u64, Key>, n: u64| map.range(..=n).next_back().map(|(_, k)| *k);
        let key = match scope {
            VetKdIdentityScope::TimeLock { unlock_height } => find(&self.height, *unlock_height),
            VetKdIdentityScope::TimeLockUnixSec { unlock_unix_secs } => {
                find(&self.utc, *unlock_unix_secs)
            }
            VetKdIdentityScope::BeaconRound { round } => find(&self.beacon, *round),
            VetKdIdentityScope::AccountPrivate { .. }
            | VetKdIdentityScope::VerifiedDomain { .. } => self.identity,
        }
        .ok_or("MASTER_NOT_READY")?;
        self.for_extraction(key, scope)
            .map_err(|_| "MASTER_NOT_READY".into())
    }

    pub fn seal_public_pulse<R: Rng>(
        &self,
        earliest: u64,
        plaintext: &[u8],
        rng: &mut R,
    ) -> Result<VetKdEnvelope, String> {
        let scope = VetKdIdentityScope::TimeLockUnixSec {
            unlock_unix_secs: public_pulse(earliest)?,
        };
        self.select(&scope)?.seal(
            &self.chain,
            scope,
            DEFAULT_PUBLIC_TIMELOCK_IDENTITY,
            plaintext,
            rng,
        )
    }

    pub fn open(
        &self,
        sk: &VetKdDerivedIdentityKeyV3,
        env: VetKdEnvelope,
    ) -> Result<Vec<u8>, String> {
        self.for_extraction(*env.master_key_id, &env.scope)?
            .open(&self.chain, sk, env)
    }
}
