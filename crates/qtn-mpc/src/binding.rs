//! Offline transcript validation for NonceBind and DkgBind. Dealer polynomials
//! omit their zero constant. Authenticated low evaluations are separate inputs.
use qtn_core::{
    p2p_node::verify_threshold_vote,
    ring::PK_BYTES,
    threshold::{Id, Votes},
};
use qtn_zk::{
    field_ext::lagrange_weights_at,
    threshold::{bind_scalars, hash, Bind, Hash, Opening, Position, MASKS, SLOTS},
};
use serde_bytes::Bytes;
use std::collections::BTreeMap;

/// Bound memory to one vector per hash. Encoding the entire vetKD dealer
/// matrix as millions of individual CBOR integers in every process can
/// exhaust a shared host before the proof stage even starts.
fn row_digests(rows: &BTreeMap<u32, Vec<u64>>) -> Result<BTreeMap<u32, Id>, String> {
    rows.iter()
        .map(|(&id, row)| {
            let mut bytes = Vec::with_capacity(row.len() * 8);
            for value in row {
                bytes.extend_from_slice(&value.to_be_bytes());
            }
            Ok((id, Id::new(hash("BindRow", &(id, Bytes::new(&bytes)))?)))
        })
        .collect()
}

pub struct Freeze {
    pub chain: String,
    pub slot: u8,
    pub key: Id,
    pub epoch: u64,
    pub number: u64,
    pub dkg: bool,
    pub participants: Vec<u32>,
    pub dealers: Vec<u32>,
    pub low_root: Id,
    pub output_root: Id,
    pub delivery_roots: BTreeMap<u32, Id>,
    pub commitments: BTreeMap<u32, Vec<Id>>,
    pub coins: BTreeMap<u32, Id>,
}
type Keys = BTreeMap<u32, [u8; PK_BYTES]>;
fn unanimous(
    ids: &[u32],
    keys: &Keys,
    votes: &Votes,
    purpose: &str,
    msg: &Hash,
) -> Result<(), String> {
    if !votes.keys().copied().eq(ids.iter().copied()) {
        return Err("missing confirmation".into());
    }
    for (&id, v) in votes {
        verify_threshold_vote(id, purpose, msg, v, keys.get(&id).ok_or("unknown signer")?)?;
    }
    Ok(())
}
impl Freeze {
    fn f(&self) -> usize {
        if self.slot == 1 {
            5
        } else {
            4
        }
    }
    pub fn commitment(&self, id: u32, coin: &Id) -> Result<Id, String> {
        Ok(Id::new(hash(
            "BindCommit",
            &(
                21u8,
                &self.chain,
                self.slot,
                self.key,
                self.epoch,
                self.number,
                self.dkg,
                id,
                coin,
            ),
        )?))
    }
    pub fn digest(&self) -> Result<Hash, String> {
        let n = 3 * self.f() + 1;
        let p = &self.participants;
        let pos = Position {
            slot: self.slot,
            epoch: self.epoch,
            bundle: self.number,
            sender: 1,
        };
        pos.profile()?;
        if self.chain.is_empty()
            || self.slot == 3 && !self.dkg
            || p.len() < 2 * self.f() + 1
            || p.len() > n
            || (self.dkg && p.len() != n)
            || p[0] == 0
            || p[p.len() - 1] > n as u32
            || p.windows(2).any(|w| w[0] >= w[1])
            || self.dealers.len() <= self.f()
            || self.dealers.iter().any(|i| !p.contains(i))
            || self.dealers.windows(2).any(|w| w[0] >= w[1])
            || !self.delivery_roots.keys().eq(self.dealers.iter())
            || !self.commitments.keys().eq(p.iter())
            || !self.coins.keys().eq(p.iter())
            || self
                .commitments
                .values()
                .any(|v| v.len() != MASKS + if self.dkg { 1 } else { SLOTS })
        {
            return Err("invalid frozen transcript".into());
        }
        for commitment in self.commitments.values().flatten() {
            let _ = qtn_zk::poseidon::bytes_to_digest(commitment)?;
        }
        hash(
            "BindFreeze",
            &(
                21u8,
                &self.chain,
                self.slot,
                self.key,
                self.epoch,
                self.number,
                self.dkg,
                p,
                &self.dealers,
                self.low_root,
                self.output_root,
                &self.delivery_roots,
                &self.commitments,
                &self.coins,
            ),
        )
    }
    /// The caller journals the freeze digest before revealing its contribution.
    /// Consuming the freeze prevents a second challenge in the same session.
    pub fn reveal(
        self,
        keys: &Keys,
        votes: &Votes,
        reveals: &BTreeMap<u32, Id>,
    ) -> Result<Frozen, String> {
        let root = self.digest()?;
        unanimous(&self.participants, keys, votes, "BindFreeze", &root)?;
        if !reveals.keys().eq(self.participants.iter()) {
            return Err("incomplete coin".into());
        }
        for (&i, x) in reveals {
            if self.commitment(i, x)? != self.coins[&i] {
                return Err("bad coin opening".into());
            }
        }
        Ok(Frozen {
            coin: hash("BindCoin", &(Bytes::new(&root), reveals))?,
            root,
            freeze: self,
        })
    }
}
pub struct Frozen {
    coin: Hash,
    root: Hash,
    freeze: Freeze,
}
/// Each vector contains six consecutive channels, then the 2f non-constant
/// coefficients in increasing T degree and the canonical ring coordinates.
pub struct Checks {
    pub dealers: BTreeMap<u32, Vec<u64>>,
    pub low: BTreeMap<u32, Vec<u64>>,
    pub final_points: BTreeMap<u32, Vec<u64>>,
    pub mac_root: Id,
}
impl Frozen {
    pub fn scalars(&self) -> Result<Vec<Vec<u64>>, String> {
        let f = &self.freeze;
        let profile = Position {
            slot: f.slot,
            epoch: f.epoch,
            bundle: f.number,
            sender: 1,
        }
        .profile()?;
        Ok(bind_scalars(self.coin, profile, f.dkg))
    }
    fn check(&self, c: &Checks) -> Result<Hash, String> {
        let f = &self.freeze;
        let p = &f.participants;
        let profile = Position {
            slot: f.slot,
            epoch: f.epoch,
            bundle: f.number,
            sender: 1,
        }
        .profile()?;
        let width = profile.num_coeffs();
        let modulus = profile.modulus();
        let degree = f.f();
        if !c.low.keys().eq(p.iter())
            || !c.final_points.keys().eq(p.iter())
            || !c.dealers.keys().eq(f.dealers.iter())
            || c.low
                .values()
                .chain(c.final_points.values())
                .any(|v| v.len() != MASKS * width || v.iter().any(|&x| x >= modulus))
            || c.dealers
                .values()
                .any(|v| v.len() != MASKS * width * 2 * degree || v.iter().any(|&x| x >= modulus))
        {
            return Err("incomplete folded deal".into());
        }
        let basis = &p[..=degree];
        let m = modulus as u128;
        for &id in p {
            let weights = lagrange_weights_at(basis, id, modulus)?;
            for index in 0..MASKS * width {
                let expected = basis
                    .iter()
                    .zip(&weights)
                    .fold(0u128, |s, (j, &w)| s + c.low[j][index] as u128 * w as u128)
                    % m;
                if expected != c.low[&id][index] as u128 {
                    return Err("inconsistent low sharing".into());
                }
                let mut lifted = expected;
                let start = index / width * 2 * degree * width + index % width;
                for deal in c.dealers.values() {
                    let mut v = 0u128;
                    for k in (0..2 * degree).rev() {
                        v = (v + deal[start + k * width] as u128) * id as u128 % m;
                    }
                    lifted = (lifted + v) % m;
                }
                if lifted != c.final_points[&id][index] as u128 {
                    return Err("degree lift mismatch".into());
                }
            }
        }
        hash(
            "BindChecks",
            &(
                Bytes::new(&self.root),
                Bytes::new(&self.coin),
                c.mac_root,
                row_digests(&c.dealers)?,
                row_digests(&c.low)?,
                row_digests(&c.final_points)?,
            ),
        )
    }
    /// Consume the checked inputs in this call. The callback can approve
    /// the digest but cannot substitute different rows before confirmation.
    pub(crate) fn confirm_with(
        self,
        c: Checks,
        keys: &Keys,
        approve: impl FnOnce(&Hash) -> Result<Votes, String>,
    ) -> Result<Checked, String> {
        let digest = self.check(&c)?;
        let votes = approve(&digest)?;
        unanimous(
            &self.freeze.participants,
            keys,
            &votes,
            "BindChecks",
            &digest,
        )?;
        Ok(Checked {
            frozen: self,
            transcript: digest,
            points: c.final_points,
        })
    }

    /// Every participant signs the same checked transcript after its own MAC
    /// verification and checking its private dealer deliveries.
    pub fn confirm(self, c: Checks, keys: &Keys, votes: &Votes) -> Result<Checked, String> {
        self.confirm_with(c, keys, |_| Ok(votes.clone()))
    }
    pub fn checks_digest(&self, c: &Checks) -> Result<Hash, String> {
        self.check(c)
    }
}
pub struct Checked {
    frozen: Frozen,
    transcript: Hash,
    points: BTreeMap<u32, Vec<u64>>,
}
impl Checked {
    fn statement<R>(
        &self,
        id: u32,
        run: impl FnOnce(Bind<'_>) -> Result<R, String>,
    ) -> Result<R, String> {
        let f = &self.frozen.freeze;
        let pos = Position {
            slot: f.slot,
            epoch: f.epoch,
            bundle: f.number,
            sender: id,
        };
        let commitments: Vec<_> = f
            .commitments
            .get(&id)
            .ok_or("unknown participant")?
            .iter()
            .map(|v| **v)
            .collect();
        let folded: Vec<_> = self.points[&id]
            .chunks_exact(pos.profile()?.num_coeffs())
            .map(|p| p.to_vec())
            .collect();
        run(Bind {
            pos,
            dkg: f.dkg,
            freeze: self.frozen.root,
            coin: self.frozen.coin,
            transcript: self.transcript,
            commitments: &commitments,
            folded: &folded,
        })
    }
    pub fn prove(&self, id: u32, values: &[Opening]) -> Result<Vec<u8>, String> {
        self.statement(id, |s| s.prove(values))
    }
    pub fn verify_all(&self, proofs: &BTreeMap<u32, Vec<u8>>) -> Result<Hash, String> {
        if !proofs.keys().eq(self.frozen.freeze.participants.iter()) {
            return Err("incomplete offline proofs".into());
        }
        for (&id, proof) in proofs {
            self.statement(id, |s| s.verify(proof))?;
        }
        Ok(self.transcript)
    }
}

#[test]
fn missing_dealer_or_adaptive_change_does_not_pass_freeze() {
    let z = Id::new([0; 32]);
    let p: Vec<_> = (1..=9).collect();
    let d: Vec<_> = (1..=5).collect();
    let mut f = Freeze {
        chain: "x".into(),
        slot: 2,
        key: z,
        epoch: 1,
        number: 2,
        dkg: false,
        participants: p.clone(),
        dealers: d.clone(),
        low_root: z,
        output_root: z,
        delivery_roots: d.iter().map(|&id| (id, z)).collect(),
        commitments: p.iter().map(|&id| (id, vec![z; MASKS + SLOTS])).collect(),
        coins: p.iter().map(|&id| (id, z)).collect(),
    };
    let digest = f.digest().unwrap();
    f.commitments.get_mut(&1).unwrap()[0] = Id::new([255; 32]);
    assert!(f.digest().is_err());
    f.commitments.get_mut(&1).unwrap()[0] = z;
    f.participants.pop();
    assert!(f.digest().is_err());
    f.participants.push(9);
    let frozen = Frozen {
        freeze: f,
        coin: [9; 32],
        root: digest,
    };
    let low: BTreeMap<_, _> = p
        .iter()
        .map(|&id| (id, vec![id as u64; 6 * 1280]))
        .collect();
    let mut c = Checks {
        dealers: d.iter().map(|&id| (id, vec![0; 6 * 1280 * 8])).collect(),
        final_points: low.clone(),
        low,
        mac_root: z,
    };
    assert!(frozen.check(&c).is_ok());
    c.low.get_mut(&9).unwrap()[42] += 1;
    c.final_points.get_mut(&9).unwrap()[42] += 1;
    assert!(frozen.check(&c).is_err());
    c.dealers.remove(&2);
    assert!(frozen.check(&c).is_err());
}

#[test]
fn bind_rows_commit_to_positions_lengths_and_full_width_values() {
    let rows = |id, v| row_digests(&BTreeMap::from([(id, v)])).unwrap()[&id];
    let reference = rows(1, vec![1, 2]);
    assert_ne!(reference, rows(2, vec![1, 2]));
    assert_ne!(reference, rows(1, vec![2, 1]));
    assert_ne!(reference, rows(1, vec![1, 2, 0]));
    assert_ne!(reference, rows(1, vec![1 + (1u64 << 40), 2]));
    let packed = [1u64.to_be_bytes(), 2u64.to_be_bytes()].concat();
    assert_eq!(
        *reference,
        hash("BindRow", &(1u32, Bytes::new(&packed))).unwrap()
    );
}
