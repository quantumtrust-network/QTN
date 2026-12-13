//! Protocol 21 commitments and transcript-derived statements over the existing hiding AIRs.
//! Callers supply the finalized context digest, never the expanded weights.
use crate::{field_ext::*, mldsa_air::*, poseidon::*, vetkd_air::*};
use p3_field::PrimeField64;
use p3_goldilocks::Goldilocks;
use serde::{de::DeserializeOwned, Serialize};
use serde_bytes::{ByteArray, Bytes};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroize;

pub const VERSION: u8 = 21;
pub const SLOTS: usize = 18;
pub const MASKS: usize = 6;
pub const MAX_PROOF: usize = 512 * 1024;
pub type Hash = [u8; 32];
type Header = [Goldilocks; 4];

pub fn hash(domain: &str, value: &impl Serialize) -> Result<Hash, String> {
    if !domain.is_ascii() || domain.is_empty() || domain.len() > u16::MAX as usize {
        return Err("invalid threshold domain".into());
    }
    let mut h = Sha3_256::new();
    h.update(b"QTN-THRESHOLD-21|");
    h.update((domain.len() as u16).to_be_bytes());
    h.update(domain.as_bytes());
    let encoded =
        zeroize::Zeroizing::new(cbor2::to_canonical_vec(value).map_err(|e| e.to_string())?);
    h.update(encoded.as_slice());
    Ok(h.finalize().into())
}

pub fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8], limit: usize) -> Result<T, String> {
    if bytes.len() > limit {
        return Err("threshold object too large".into());
    }
    let object: T = cbor2::from_slice(bytes).map_err(|e| e.to_string())?;
    if cbor2::to_canonical_vec(&object).map_err(|e| e.to_string())? != bytes {
        return Err("noncanonical threshold object".into());
    }
    Ok(object)
}

#[derive(Clone, Copy, Debug)]
pub struct Position {
    pub slot: u8,
    pub epoch: u64,
    pub bundle: u64,
    pub sender: u32,
}

#[derive(Clone, Copy, Debug)]
pub enum Block {
    Secret,
    Nonce(u8),
    Mask(u8),
    DkgMask(u8),
    Quotient(u8),
    Delivery(u8, u32),
}
impl Position {
    pub fn profile(self) -> Result<ShareProfile, String> {
        let profile = ShareProfile::from_key_slot_tag(self.slot)?;
        if !(1..=64).contains(&self.sender)
            || self.epoch >= Goldilocks::ORDER_U64
            || self.bundle >= Goldilocks::ORDER_U64
        {
            return Err("invalid threshold position".into());
        }
        Ok(profile)
    }
    pub fn header(self, block: Block) -> Result<Header, String> {
        let profile = self.profile()?;
        let (tag, i) = match block {
            Block::Secret => {
                return share_commitment_header(self.slot, profile, self.epoch, self.sender)
            }
            Block::DkgMask(i) if i < 6 => (b"QDRM", i),
            _ if self.slot == 3 => return Err("not an ML-DSA slot".into()),
            Block::Nonce(i) if i < 18 => (b"QNON", i),
            Block::Mask(i) if i < 6 => (b"QNRM", i),
            Block::Quotient(i) if i < 18 => (b"QSGQ", i),
            Block::Delivery(i, j) if i < 18 && (1..=64).contains(&j) => {
                let h = (u32::from_be_bytes(*b"QSSU") as u64) << 32
                    | (self.slot as u64) << 24
                    | (VERSION as u64) << 16
                    | (self.sender as u64) << 8
                    | j as u64;
                return Ok([h, self.epoch, self.bundle, i as u64].map(Goldilocks::new));
            }
            _ => return Err("invalid threshold block".into()),
        };
        let h = (u32::from_be_bytes(*tag) as u64) << 32 | (self.slot as u64) << 24 | VERSION as u64;
        Ok([
            h,
            self.epoch,
            self.bundle,
            (self.sender as u64) << 32 | i as u64,
        ]
        .map(Goldilocks::new))
    }
    pub fn commit(self, block: Block, opening: &Opening) -> Result<Hash, String> {
        compute_poseidon_commitment(
            self.header(block)?,
            &opening.coeffs,
            self.profile()?,
            &opening.salt,
        )
    }
}

pub struct Opening {
    pub coeffs: Vec<u64>,
    pub salt: Hash,
}
impl Drop for Opening {
    fn drop(&mut self) {
        self.coeffs.zeroize();
        self.salt.zeroize();
    }
}

enum Relation {
    Ml(Vec<StatementBlockMeta>, MlDsaPublicStatement),
    Vet(Vec<StatementBlockMeta>, VetKdPublicStatement),
}
impl Relation {
    fn ml(meta: Vec<StatementBlockMeta>, alpha: Fq6, gamma: Fq6, target: Fq6) -> Self {
        let stmt = MlDsaPublicStatement {
            num_blocks: meta.len(),
            stmt_digest: compute_statement_digest(&meta),
            target_grand_sum: target,
            alpha,
            gamma,
        };
        Self::Ml(meta, stmt)
    }
    fn prove(self, values: &[Opening]) -> Result<Vec<u8>, String> {
        match self {
            Self::Ml(meta, s) if meta.len() == values.len() => {
                let w: Vec<_> = meta
                    .into_iter()
                    .zip(values)
                    .map(|(meta, o)| MlDsaBlockWitness {
                        meta,
                        coeffs: o.coeffs.clone(),
                        salt: o.salt,
                    })
                    .collect();
                prove_mldsa_linear_relation(&w, &s)
            }
            Self::Vet(meta, s) if meta.len() == values.len() => {
                let w: Vec<_> = meta
                    .into_iter()
                    .zip(values)
                    .map(|(meta, o)| VetKdBlockWitness {
                        meta,
                        coeffs: o.coeffs.clone(),
                        salt: o.salt,
                    })
                    .collect();
                prove_vetkd_linear_relation(&w, &s)
            }
            _ => Err("incorrect number of openings".into()),
        }
    }
    fn verify(self, proof: &[u8]) -> Result<(), String> {
        if proof.len() > MAX_PROOF || proof.is_empty() {
            return Err("invalid proof length".into());
        }
        match self {
            Self::Ml(_, s) => verify_mldsa_linear_relation(proof, &s),
            Self::Vet(_, s) => verify_vetkd_linear_relation(proof, &s),
        }
    }
}

pub(crate) fn strict_postcard<T: DeserializeOwned + Serialize>(
    bytes: &[u8],
) -> Result<T, postcard::Error> {
    let (v, rest) = postcard::take_from_bytes(bytes)?;
    if !rest.is_empty() || postcard::to_allocvec(&v)? != bytes {
        return Err(postcard::Error::DeserializeBadEncoding);
    }
    Ok(v)
}

fn digests(v: &[Hash]) -> Vec<ByteArray<32>> {
    v.iter().copied().map(ByteArray::new).collect()
}

/// One participant's 18+6 NonceBind or 1+6 DkgBind. The six public vectors must
/// come independently from the authenticated low openings and all frozen deals.
pub struct Bind<'a> {
    pub pos: Position,
    pub dkg: bool,
    pub freeze: Hash,
    pub coin: Hash,
    pub transcript: Hash,
    pub commitments: &'a [Hash],
    pub folded: &'a [Vec<u64>],
}
pub fn bind_scalars(coin: Hash, profile: ShareProfile, dkg: bool) -> Vec<Vec<u64>> {
    let mut stream = FsChallengeStream::from_seed(coin);
    (0..MASKS)
        .map(|_| {
            (0..if dkg { 1 } else { SLOTS })
                .map(|_| stream.sample_mod(profile.modulus()))
                .collect()
        })
        .collect()
}
impl Bind<'_> {
    pub fn prove(&self, w: &[Opening]) -> Result<Vec<u8>, String> {
        self.relation()?.prove(w)
    }
    pub fn verify(&self, proof: &[u8]) -> Result<(), String> {
        self.relation()?.verify(proof)
    }
    fn relation(&self) -> Result<Relation, String> {
        let pos = self.pos;
        let profile = pos.profile()?;
        let n = if self.dkg { 1 } else { SLOTS };
        if self.commitments.len() != n + MASKS
            || self.folded.len() != MASKS
            || self.folded.iter().any(|v| {
                v.len() != profile.num_coeffs() || v.iter().any(|&x| x >= profile.modulus())
            })
        {
            return Err("invalid binding dimensions or coefficient".into());
        }
        let mut metas = Vec::new();
        for (i, c) in self.commitments.iter().enumerate() {
            let block = match (self.dkg, i < n) {
                (true, true) => Block::Secret,
                (true, false) => Block::DkgMask((i - n) as u8),
                (false, true) => Block::Nonce(i as u8),
                (false, false) => Block::Mask((i - n) as u8),
            };
            metas.push(StatementBlockMeta {
                header: pos.header(block)?,
                commitment: bytes_to_digest(c)?,
                weight: Fq6::ZERO.to_goldilocks(),
            });
        }
        let mut fs = FsChallengeStream::from_seed(hash(
            if self.dkg { "DkgBind" } else { "NonceBind" },
            &(
                VERSION,
                pos.slot,
                pos.epoch,
                pos.bundle,
                pos.sender,
                Bytes::new(&self.freeze),
                Bytes::new(&self.coin),
                Bytes::new(&self.transcript),
                digests(self.commitments),
                self.folded,
            ),
        )?);
        let theta = bind_scalars(self.coin, profile, self.dkg);
        if profile == ShareProfile::MlDsa65 {
            let (a, g) = (fs.sample_fq6(), fs.sample_fq6());
            let mut target = Fq6::ZERO;
            let mut weights = vec![Fq6::ZERO; n + MASKS];
            for c in 0..MASKS {
                let eta = fs.sample_fq6();
                weights[n + c] = eta;
                target = target.add(eta.mul(Fq6::eval_mldsa_share(&self.folded[c], a, g)));
                for s in 0..n {
                    weights[s] = weights[s].add(eta.scale(theta[c][s]));
                }
            }
            for (meta, w) in metas.iter_mut().zip(weights) {
                meta.weight = w.to_goldilocks();
            }
            return Ok(Relation::ml(metas, a, g, target));
        }
        let mut weights = vec![[0u64; 3]; n + MASKS];
        let mut target = [0; 3];
        let alphas = std::array::from_fn(|_| fs.sample_qc_nonzero());
        let gammas = std::array::from_fn(|_| fs.sample_qc_nonzero());
        for j in 0..3 {
            for c in 0..MASKS {
                let eta = fs.sample_qc_nonzero();
                weights[n + c][j] = eta;
                weights[0][j] = add_qc(weights[0][j], mul_qc(eta, theta[c][0]));
                target[j] = add_qc(
                    target[j],
                    mul_qc(
                        eta,
                        eval_vetkd_share_qc(&self.folded[c], alphas[j], gammas[j]),
                    ),
                );
            }
        }
        for (meta, w) in metas.iter_mut().zip(weights) {
            meta.weight = qc_triple_to_limbs(w);
        }
        let stmt = VetKdPublicStatement {
            num_blocks: metas.len(),
            stmt_digest: compute_statement_digest(&metas),
            target_grand_sum: target,
            alphas,
            gammas,
        };
        Ok(Relation::Vet(metas, stmt))
    }
}

pub fn batch_slots(slot: u8, width: u8, batch: u32) -> Result<Vec<u8>, String> {
    if !matches!((slot, width), (1, 1 | 2 | 5) | (2, 1 | 2 | 6)) {
        return Err("invalid batch width".into());
    }
    let start = batch
        .checked_mul(width as u32)
        .filter(|&x| x < 18)
        .ok_or("invalid batch")? as u8;
    Ok((start..(start + width).min(18)).collect())
}

/// Challenges are reconstructed by qtn-core from the authorized message, ctx and
/// manifest. Positions follow C, then (Y, quotient, D_1 ... D_n) for each slot.
pub struct SignAndShare<'a> {
    pub pos: Position,
    pub width: u8,
    pub batch: u32,
    pub context: Hash,
    pub ciphertext_root: Hash,
    pub challenges: &'a [[u64; 256]],
    pub commitments: &'a [Hash],
}
/// Classify *authenticated* proof bytes only. The caller must have matched the
/// exact signed digest and reconstructed all public inputs from finalized state.
/// A verifier/configuration fault must never produce a slashing verdict.
pub(crate) fn signed_mismatch<E: std::fmt::Debug>(
    bytes: &[u8],
    degree: usize,
    verify: impl FnOnce(
        &crate::stark_config::QtnStarkProof,
    ) -> Result<(), p3_uni_stark::VerificationError<E>>,
) -> Result<bool, String> {
    use p3_uni_stark::{InvalidProofShapeError as Shape, VerificationError as Error};
    if bytes.len() > MAX_PROOF {
        // Callers authenticate the exact proof digest and its statement first.
        return Ok(true);
    }
    let Ok(proof) = strict_postcard::<crate::stark_config::QtnStarkProof>(bytes) else {
        return Ok(true);
    };
    if proof.degree_bits != degree {
        return Ok(true);
    }
    match verify(&proof) {
        Ok(()) => Ok(false),
        Err(Error::InvalidProofShape(
            Shape::PreprocessedVerifierKeyInconsistency
            | Shape::InstanceCountMismatch
            | Shape::PublicValuesLengthMismatch { .. },
        )) => Err("invalid verifier configuration".into()),
        Err(
            Error::InvalidProofShape(_)
            | Error::InvalidOpeningArgument(_)
            | Error::OodEvaluationMismatch { .. }
            | Error::InvalidOodPowWitness
            | Error::RandomizationError,
        ) => Ok(true),
        Err(_) => Err("inconclusive proof verification".into()),
    }
}

impl SignAndShare<'_> {
    pub fn prove(&self, w: &[Opening]) -> Result<Vec<u8>, String> {
        self.relation()?.prove(w)
    }
    pub fn verify(&self, proof: &[u8]) -> Result<(), String> {
        self.relation()?.verify(proof)
    }
    /// Only use after verifying the signature over the original proof digest.
    pub fn proves_mismatch(&self, bytes: &[u8]) -> Result<bool, String> {
        let Relation::Ml(_, statement) = self.relation()? else {
            return Err("wrong evidence domain".into());
        };
        let rows = (statement.num_blocks * MLDSA_ROWS_PER_BLOCK + 1)
            .next_power_of_two()
            .max(512);
        signed_mismatch(bytes, rows.ilog2() as usize + 1, |proof| {
            p3_uni_stark::verify(
                &crate::stark_config::verifier_stark_config(),
                &MlDsaLinearAir::new(),
                proof,
                &statement.to_public_values(),
            )
        })
    }
    fn relation(&self) -> Result<Relation, String> {
        let p = self.pos;
        let slots = batch_slots(p.slot, self.width, self.batch)?;
        let n = if p.slot == 1 { 16 } else { 13 };
        let d = (n - 1) / 3;
        let basis: Vec<_> = (1..=d + 1).map(|i| i as u32).collect();
        if p.sender > n as u32
            || self.challenges.len() != slots.len()
            || self.commitments.len() != 1 + slots.len() * (n + 2)
            || self.challenges.iter().flatten().any(|&x| x >= Q_MLDSA)
        {
            return Err("invalid signing statement".into());
        }
        let c: Vec<_> = self.challenges.iter().map(|c| c.as_slice()).collect();
        let seed = hash(
            "SignAndShare",
            &(
                VERSION,
                p.slot,
                p.epoch,
                p.bundle,
                p.sender,
                self.width,
                self.batch,
                Bytes::new(&self.context),
                Bytes::new(&self.ciphertext_root),
                c,
                digests(self.commitments),
            ),
        )?;
        let mut fs = FsChallengeStream::from_seed(seed);
        let (a, g) = (fs.sample_fq6(), fs.sample_fq6());
        let mut blocks = vec![(Block::Secret, Fq6::ZERO)];
        for (s, c) in slots.into_iter().zip(self.challenges) {
            let (ws, wy, wq) = Fq6::eval_sign_dispute_weights(c, a);
            let mu = fs.sample_fq6();
            blocks[0].1 = blocks[0].1.add(mu.mul(ws));
            blocks.push((Block::Nonce(s), mu.mul(wy)));
            blocks.push((Block::Quotient(s), mu.mul(wq)));
            let mut w: Vec<_> = lagrange_weights_at(&basis, 0, Q_MLDSA)?
                .into_iter()
                .map(|l| mu.mul(wy).neg().scale(l))
                .collect();
            for x in d + 2..=n {
                let mx = fs.sample_fq6();
                for (wr, l) in w
                    .iter_mut()
                    .zip(lagrange_weights_at(&basis, x as u32, Q_MLDSA)?)
                {
                    *wr = wr.sub(mx.scale(l));
                }
                w.push(mx);
            }
            for (i, v) in w.into_iter().enumerate() {
                blocks.push((Block::Delivery(s, i as u32 + 1), v));
            }
        }
        let mut metas = Vec::new();
        for ((block, weight), com) in blocks.into_iter().zip(self.commitments) {
            metas.push(StatementBlockMeta {
                header: p.header(block)?,
                commitment: bytes_to_digest(com)?,
                weight: weight.to_goldilocks(),
            });
        }
        Ok(Relation::ml(metas, a, g, Fq6::ZERO))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn headers_tail_and_slot_domains() {
        let p = Position {
            slot: 1,
            epoch: 1 << 40,
            bundle: 1 << 60,
            sender: 16,
        };
        assert_ne!(
            p.header(Block::Nonce(0)).unwrap(),
            Position { epoch: 0, ..p }.header(Block::Nonce(0)).unwrap()
        );
        assert_ne!(
            p.header(Block::Nonce(0)).unwrap(),
            p.header(Block::Mask(0)).unwrap()
        );
        assert!(Position {
            bundle: Goldilocks::ORDER_U64,
            ..p
        }
        .header(Block::Nonce(0))
        .is_err());
        assert!(p.header(Block::Delivery(18, 1)).is_err());
        assert_eq!(batch_slots(1, 5, 3).unwrap(), vec![15, 16, 17]);
        assert!(batch_slots(2, 5, 0).is_err());
        assert!(batch_slots(2, 6, 3).is_err());
    }
    #[test]
    fn bind_proofs_require_the_frozen_coin_and_all_six_openings() {
        for (slot, dkg) in [(2, true), (3, true), (2, false)] {
            let pos = Position {
                slot,
                epoch: 1,
                bundle: 10,
                sender: 3,
            };
            let profile = pos.profile().unwrap();
            let n = if dkg { 1 } else { SLOTS };
            let mut commitments = Vec::new();
            let mut openings = Vec::new();
            for i in 0..n + 6 {
                let o = Opening {
                    coeffs: vec![i as u64 + 13; profile.num_coeffs()],
                    salt: [i as u8; 32],
                };
                let block = match (dkg, i < n) {
                    (true, true) => Block::Secret,
                    (true, false) => Block::DkgMask((i - n) as u8),
                    (false, true) => Block::Nonce(i as u8),
                    (false, false) => Block::Mask((i - n) as u8),
                };
                commitments.push(pos.commit(block, &o).unwrap());
                openings.push(o);
            }
            let theta = bind_scalars([7; 32], profile, dkg);
            let folded: Vec<_> = (0..6)
                .map(|c| {
                    let v = (0..n).fold(openings[n + c].coeffs[0] as u128, |x, s| {
                        x + (theta[c][s] as u128) * (s + 13) as u128
                    });
                    vec![(v % profile.modulus() as u128) as u64; profile.num_coeffs()]
                })
                .collect();
            let mut bind = Bind {
                pos,
                dkg,
                freeze: [8; 32],
                coin: [7; 32],
                transcript: [6; 32],
                commitments: &commitments,
                folded: &folded,
            };
            let t = Instant::now();
            let proof = bind.prove(&openings).unwrap();
            let elapsed = t.elapsed();
            let v = Instant::now();
            bind.verify(&proof).unwrap();
            eprintln!(
                "Bind {slot} dkg={dkg} prove={elapsed:?} verify={:?} bytes={}",
                v.elapsed(),
                proof.len()
            );
            bind.coin[0] ^= 1;
            assert!(bind.verify(&proof).is_err());
            bind.coin[0] ^= 1;
            openings[n + 5].coeffs[0] ^= 1;
            assert!(bind.prove(&openings).is_err());
        }
    }

    #[test]
    fn sign_and_share_hides_the_constant_and_checks_every_point() {
        for slot in [2, 1] {
            let pos = Position {
                slot,
                epoch: 3,
                bundle: 7,
                sender: 1,
            };
            let n = if slot == 2 { 13 } else { 16 };
            let mut w = Vec::new();
            let mut commitments = Vec::new();
            let mut push = |block, value| {
                let o = Opening {
                    coeffs: vec![value; 1280],
                    salt: [value as u8; 32],
                };
                commitments.push(pos.commit(block, &o).unwrap());
                w.push(o);
            };
            push(Block::Secret, 3);
            let mut challenges = [[0; 256]; 2];
            for s in 0..2u8 {
                challenges[s as usize][0] = s as u64 + 1;
                push(Block::Nonce(s), 5);
                push(Block::Quotient(s), 0);
                for j in 1..=n {
                    push(
                        Block::Delivery(s, j),
                        5 + 3 * (s as u64 + 1) + (j as u64).pow((n - 1) / 3),
                    );
                }
            }
            let mut stmt = SignAndShare {
                pos,
                width: 2,
                batch: 0,
                context: [10; 32],
                ciphertext_root: [11; 32],
                challenges: &challenges,
                commitments: &commitments,
            };
            let t = Instant::now();
            let proof = stmt.prove(&w).unwrap();
            let elapsed = t.elapsed();
            let v = Instant::now();
            stmt.verify(&proof).unwrap();
            eprintln!(
                "SignAndShare {n} prove={elapsed:?} verify={:?} bytes={}",
                v.elapsed(),
                proof.len()
            );
            assert!(!stmt.proves_mismatch(&proof).unwrap());
            assert!(stmt.proves_mismatch(&proof[..proof.len() - 2]).unwrap());
            let mut bad: crate::stark_config::QtnStarkProof = strict_postcard(&proof).unwrap();
            bad.degree_bits += 1;
            assert!(stmt
                .proves_mismatch(&postcard::to_allocvec(&bad).unwrap())
                .unwrap());
            stmt.ciphertext_root[0] ^= 1;
            assert!(stmt.verify(&proof).is_err());
            assert!(stmt.proves_mismatch(&proof).unwrap());
            stmt.ciphertext_root[0] ^= 1;
            let last = w.last_mut().unwrap();
            last.coeffs[8] += 1;
            let mut forged = commitments.clone();
            *forged.last_mut().unwrap() = pos.commit(Block::Delivery(1, n), last).unwrap();
            stmt.commitments = &forged;
            assert!(stmt.prove(&w).is_err());
        }
    }
}
