//! Protocol 21 commitments and transcript-derived statements over the KoalaBear + LogUp hiding AIRs.
//! Callers supply the finalized context digest, never the expanded weights.

use crate::{
    field_ext::*,
    mldsa_air::*,
    poseidon::*,
    stark_config::{Val, AIR_ID_DKG_BIND, AIR_ID_NONCE_BIND, AIR_ID_SIGN_AND_SHARE},
    vetkd_air::*,
};
use serde::{de::DeserializeOwned, Serialize};
use serde_bytes::{ByteArray, Bytes};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroize;

pub const VERSION: u8 = 21;
// Protocol 21 uses the low version nibble in QSSU's 20-bit metadata.
// Preserve the original release encoding. Revisit this layout on a version bump.
const _: () = assert!(VERSION == 21);
const DELIVERY_VERSION: u32 = (VERSION & 0x0f) as u32;
pub const SLOTS: usize = 16;
pub const MASKS: usize = 6;
pub const MAX_PROOF: usize = 2 * 1024 * 1024;
pub type Hash = [u8; 32];
type Header = [Val; 8];

/// Initialize the same domain-separated digest used by `hash`. Streaming
/// callers must supply the identical deterministic CBOR encoding.
pub fn hash_prefix(domain: &str) -> Result<Sha3_256, String> {
    if !domain.is_ascii() || domain.is_empty() || domain.len() > u16::MAX as usize {
        return Err("invalid threshold domain".into());
    }
    let mut h = Sha3_256::new();
    h.update(b"QTN-THRESHOLD-21|");
    h.update((domain.len() as u16).to_be_bytes());
    h.update(domain.as_bytes());
    Ok(h)
}

pub fn hash(domain: &str, value: &impl Serialize) -> Result<Hash, String> {
    let mut h = hash_prefix(domain)?;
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
        if !(1..=crate::poseidon::MAX_HEADER_NODE_ID).contains(&self.sender) {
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
            Block::Nonce(i) if (i as usize) < SLOTS => (b"QNON", i),
            Block::Mask(i) if i < 6 => (b"QNRM", i),
            Block::Quotient(i) if (i as usize) < SLOTS => (b"QSGQ", i),
            Block::Delivery(i, j)
                if (i as usize) < SLOTS && (1..=crate::poseidon::MAX_HEADER_NODE_ID).contains(&j) =>
            {
                return Ok(encode_header_8(
                    ascii_tag4(b"QSSU"),
                    self.slot,
                    (DELIVERY_VERSION << 16) | j,
                    self.epoch,
                    self.bundle,
                    self.sender,
                    i as u32,
                ));
            }
            _ => return Err("invalid threshold block".into()),
        };
        Ok(encode_header_8(
            ascii_tag4(tag),
            self.slot,
            VERSION as u32,
            self.epoch,
            self.bundle,
            self.sender,
            i as u32,
        ))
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
    Ml(u8, Vec<StatementBlockMeta>, MlDsaPublicStatement),
    Vet(u8, Vec<StatementBlockMeta>, VetKdPublicStatement),
}

impl Relation {
    fn ml(air_id: u8, meta: Vec<StatementBlockMeta>, alpha: Fq6, gamma: Fq6, target: Fq6) -> Self {
        let stmt = MlDsaPublicStatement {
            num_blocks: meta.len(),
            stmt_digest: compute_statement_digest(&meta),
            target_grand_sum: target,
            alpha,
            gamma,
        };
        Self::Ml(air_id, meta, stmt)
    }

    fn prove(self, values: &[Opening]) -> Result<Vec<u8>, String> {
        match self {
            Self::Ml(air_id, meta, s) if meta.len() == values.len() => {
                let w: Vec<_> = meta
                    .into_iter()
                    .zip(values)
                    .map(|(meta, o)| MlDsaBlockWitness {
                        meta,
                        coeffs: o.coeffs.clone(),
                        salt: o.salt,
                    })
                    .collect();
                prove_mldsa_linear_relation_with_id(air_id, &w, &s)
            }
            Self::Vet(air_id, meta, s) if meta.len() == values.len() => {
                let w: Vec<_> = meta
                    .into_iter()
                    .zip(values)
                    .map(|(meta, o)| VetKdBlockWitness {
                        meta,
                        coeffs: o.coeffs.clone(),
                        salt: o.salt,
                    })
                    .collect();
                prove_vetkd_linear_relation_with_id(air_id, &w, &s)
            }
            _ => Err("incorrect number of openings".into()),
        }
    }

    fn verify(self, proof: &[u8]) -> Result<(), String> {
        if proof.len() > MAX_PROOF || proof.is_empty() {
            return Err("invalid proof length".into());
        }
        match self {
            Self::Ml(air_id, _, s) => verify_mldsa_linear_relation_with_id(air_id, proof, &s),
            Self::Vet(air_id, _, s) => verify_vetkd_linear_relation_with_id(air_id, proof, &s),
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

/// One participant's 16+6 NonceBind or 1+6 DkgBind. The six public vectors must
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
        let air_id = if self.dkg {
            AIR_ID_DKG_BIND
        } else {
            AIR_ID_NONCE_BIND
        };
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
                weight: Fq6::ZERO.to_koalabear(),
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
                meta.weight = w.to_koalabear();
            }
            return Ok(Relation::ml(air_id, metas, a, g, target));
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
        Ok(Relation::Vet(air_id, metas, stmt))
    }
}

pub fn batch_slots(slot: u8, width: u8, batch: u32) -> Result<Vec<u8>, String> {
    if !matches!((slot, width), (1 | 2, 1 | 2 | 4 | 8 | 16)) {
        return Err("invalid batch width".into());
    }
    let start = batch
        .checked_mul(width as u32)
        .filter(|&x| (x as usize) < SLOTS)
        .ok_or("invalid batch")? as u8;
    Ok((start..(start + width).min(SLOTS as u8)).collect())
}

/// Challenges are reconstructed by qtn-core from the authorized message, ctx and
/// manifest. Positions follow C, then `(Y, quotient, D_{m_0} ... D_{m_{n-1}})` for each slot
/// across the active committee's strictly ordered `members` (`1..=65,535`, supporting dynamic
/// non-contiguous `NodeId > 20`).
pub struct SignAndShare<'a> {
    pub pos: Position,
    pub width: u8,
    pub batch: u32,
    pub members: &'a [u32],
    pub threshold: usize,
    pub context: Hash,
    pub ciphertext_root: Hash,
    pub challenges: &'a [[u64; 256]],
    pub commitments: &'a [Hash],
}

impl SignAndShare<'_> {
    pub fn prove(&self, w: &[Opening]) -> Result<Vec<u8>, String> {
        self.relation()?.prove(w)
    }

    /// Generates only the `MlDsaKoalaAir` main trace and `Poseidon2KoalaSubAir` trace (without
    /// running `HidingFriPcs` LDE / FRI proving) and returns `(main_rows, poseidon2_rows)`,
    /// enabling benchmarks to separate trace generation from full STARK proving (`A02`).
    pub fn generate_traces_only(&self, values: &[Opening]) -> Result<(usize, usize), String> {
        let Relation::Ml(_, meta, s) = self.relation()? else {
            return Err("expected MlDsa relation".into());
        };
        if meta.len() != values.len() {
            return Err("incorrect number of openings".into());
        }
        let w: Vec<_> = meta
            .into_iter()
            .zip(values)
            .map(|(meta, o)| MlDsaBlockWitness {
                meta,
                coeffs: o.coeffs.clone(),
                salt: o.salt,
            })
            .collect();
        let (main_mat, p2_mat, grand_sum, stmt_digest) =
            generate_mldsa_koala_traces(&w, s.alpha, s.gamma)?;
        if stmt_digest != s.stmt_digest || grand_sum != s.target_grand_sum {
            return Err("MLDSA_TRACE_STATEMENT_MISMATCH".into());
        }
        Ok((main_mat.height(), p2_mat.height()))
    }

    pub fn verify(&self, proof: &[u8]) -> Result<(), String> {
        self.relation()?.verify(proof)
    }

    /// Only use after verifying the signature over the original proof digest.
    pub fn proves_mismatch(&self, bytes: &[u8]) -> Result<bool, String> {
        let Relation::Ml(air_id, _, statement) = self.relation()? else {
            return Err("wrong evidence domain".into());
        };
        classify_mldsa_linear_relation_mismatch(air_id, bytes, &statement, MAX_PROOF)
    }

    fn relation(&self) -> Result<Relation, String> {
        let p = self.pos;
        let slots = batch_slots(p.slot, self.width, self.batch)?;
        let n = self.members.len();
        if n < 2
            || n > 64
            || self.threshold < 2
            || self.threshold > n
            || self
                .members
                .iter()
                .any(|&id| !(1..=crate::poseidon::MAX_HEADER_NODE_ID).contains(&id))
            || self.members.windows(2).any(|w| w[0] >= w[1])
            || !self.members.contains(&p.sender)
        {
            return Err("invalid signing roster or threshold".into());
        }
        let d = (self.threshold - 1) / 2;
        if d + 1 > n
            || self.challenges.len() != slots.len()
            || self.commitments.len() != 1 + slots.len() * (n + 2)
            || self.challenges.iter().flatten().any(|&x| x >= Q_MLDSA)
        {
            return Err("invalid signing statement".into());
        }
        let basis = &self.members[..=d];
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
                self.threshold as u32,
                self.members,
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
            let mut w: Vec<_> = lagrange_weights_at(basis, 0, Q_MLDSA)?
                .into_iter()
                .map(|l| mu.mul(wy).neg().scale(l))
                .collect();
            for &member_id in &self.members[d + 1..] {
                let mx = fs.sample_fq6();
                for (wr, l) in w
                    .iter_mut()
                    .zip(lagrange_weights_at(basis, member_id, Q_MLDSA)?)
                {
                    *wr = wr.sub(mx.scale(l));
                }
                w.push(mx);
            }
            for (&member_id, v) in self.members.iter().zip(w) {
                blocks.push((Block::Delivery(s, member_id), v));
            }
        }
        let mut metas = Vec::new();
        for ((block, weight), com) in blocks.into_iter().zip(self.commitments) {
            metas.push(StatementBlockMeta {
                header: p.header(block)?,
                commitment: bytes_to_digest(com)?,
                weight: weight.to_koalabear(),
            });
        }
        Ok(Relation::ml(AIR_ID_SIGN_AND_SHARE, metas, a, g, Fq6::ZERO))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stark_config::ZkStarkProofV3;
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
            Position {
                epoch: p.epoch | (1 << 62),
                ..p
            }
            .header(Block::Nonce(0))
            .unwrap()
        );
        assert_ne!(
            p.header(Block::Nonce(0)).unwrap(),
            p.header(Block::Mask(0)).unwrap()
        );
        assert!(Position { sender: 0, ..p }
            .header(Block::Nonce(0))
            .is_err());
        assert!(Position {
            sender: crate::poseidon::MAX_HEADER_NODE_ID + 1,
            ..p
        }
        .header(Block::Nonce(0))
        .is_err());
        assert!(Position {
            sender: 1024,
            ..p
        }
        .header(Block::Nonce(0))
        .is_ok());
        use p3_field::PrimeField32;
        for j in [1, 256, 65535] {
            let h = p.header(Block::Delivery(15, j)).unwrap();
            assert_eq!(h[1].as_canonical_u32(), 0x15_0000 | j);
            assert_eq!(h[7].as_canonical_u32(), (16 << 16) | 15);
        }
        assert!(p.header(Block::Delivery(0, 65536)).is_err());
        assert!(p.header(Block::Delivery(16, 1)).is_err());
        assert_eq!(batch_slots(1, 4, 3).unwrap(), vec![12, 13, 14, 15]);
        assert_eq!(batch_slots(2, 8, 1).unwrap(), vec![8, 9, 10, 11, 12, 13, 14, 15]);
        assert!(batch_slots(2, 5, 0).is_err());
        assert!(batch_slots(2, 4, 4).is_err());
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
                "Bind (KoalaBear V3) slot={slot} dkg={dkg} prove={elapsed:?} verify={:?} bytes={}",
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
        let cases: &[(u8, usize, Vec<u32>)] = &[
            (2, 9, (1..=13).collect()),
            (1, 11, (1..=16).collect()),
            (2, 3, vec![3, 9, 17, 25, 42]),
        ];
        for (slot, threshold, members) in cases {
            let slot = *slot;
            let threshold = *threshold;
            let n = members.len();
            let d = (threshold - 1) / 2;
            let pos = Position {
                slot,
                epoch: 3,
                bundle: 7,
                sender: members[0],
            };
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
                for &j in members {
                    push(
                        Block::Delivery(s, j),
                        5 + 3 * (s as u64 + 1) + (j as u64).pow(d as u32),
                    );
                }
            }
            let mut stmt = SignAndShare {
                pos,
                width: 2,
                batch: 0,
                members,
                threshold,
                context: [10; 32],
                ciphertext_root: [11; 32],
                challenges: &challenges,
                commitments: &commitments,
            };
            // Warm up preprocessed table once before timing steady-state latency.
            let _ = stmt.prove(&w).unwrap();

            let tr_t = Instant::now();
            let (main_rows, p2_rows) = stmt.generate_traces_only(&w).unwrap();
            let trace_elapsed = tr_t.elapsed();

            let t = Instant::now();
            let proof = stmt.prove(&w).unwrap();
            let elapsed = t.elapsed();
            let v = Instant::now();
            stmt.verify(&proof).unwrap();
            let v_elapsed = v.elapsed();
            eprintln!(
                "SignAndShare (KoalaBear V3, B=2, n={n}, t={threshold}, main_rows={main_rows}, p2_rows={p2_rows}) trace_gen={trace_elapsed:?} full_prove={elapsed:?} verify={v_elapsed:?} bytes={}",
                proof.len()
            );
            assert!(!stmt.proves_mismatch(&proof).unwrap());
            assert!(stmt.proves_mismatch(&proof[..proof.len() - 2]).unwrap());

            let mut bad_env: ZkStarkProofV3 = decode(&proof, MAX_PROOF).unwrap();
            bad_env.air_id = AIR_ID_DKG_BIND;
            assert!(stmt
                .proves_mismatch(&cbor2::to_canonical_vec(&bad_env).unwrap())
                .unwrap());

            let mut bad_fri: ZkStarkProofV3 = decode(&proof, MAX_PROOF).unwrap();
            let last_idx = bad_fri.fri_proof_bytes.len() - 1;
            bad_fri.fri_proof_bytes[last_idx] ^= 0xFF;
            assert!(stmt
                .proves_mismatch(&cbor2::to_canonical_vec(&bad_fri).unwrap())
                .unwrap());

            stmt.ciphertext_root[0] ^= 1;
            assert!(stmt.verify(&proof).is_err());
            assert!(stmt.proves_mismatch(&proof).unwrap());
            stmt.ciphertext_root[0] ^= 1;
            let last = w.last_mut().unwrap();
            last.coeffs[8] += 1;
            let mut forged = commitments.clone();
            let last_member = *members.last().unwrap();
            *forged.last_mut().unwrap() = pos.commit(Block::Delivery(1, last_member), last).unwrap();
            stmt.commitments = &forged;
            assert!(stmt.prove(&w).is_err());
        }
    }
}
