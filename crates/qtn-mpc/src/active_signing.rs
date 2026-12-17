//! Unified Honest-Majority Malicious-Secure Multi-Host Signing & `HighBits` Circuit (`TS-03`, `X-01`).
//!
//! Bridges [`LocalMpcParticipant`] (`Auth<Fq6>` over `Commonware` signed/AEAD links) directly onto
//! [`qtn_core::bitsliced_mpc::MaliciousBitslicedMpcEngine`] (128-way bit-sliced `DN07` PRSS +
//! Pre-Open `BGIN19` `dZK` + `KOS19` cross-domain parity check + `GF(2^128)` SPDZ MAC):
//! - Generates Boolean material on demand without pre-allocated binary triples or daBits.
//! - Batches authenticated field openings within the 256 KiB payload limit.

use super::fast_fq::KOS_BLIND_BYTES;
use super::*;
use qtn_core::{
    bitsliced_mpc::{
        build_bucket_shifts_and_limits, build_envelope_shifts_and_limits,
        MaliciousBitslicedMpcEngine, PackedShareBits,
    },
    dkg::PqKeyTranscript,
    ring::*,
    signer::{release_gate_accepts, CombinedThresholdSignature},
    threshold::{Id, SigningDecision, Votes},
};
use rand::SeedableRng;
use rand_chacha::ChaCha12Rng;
use sha3::{Digest, Sha3_256};
use std::cell::RefCell;
use std::collections::VecDeque;

type Word = Auth<Fq6>;

const KOS_ROWS: usize = 128;

/// Structured telemetry for online active-secure threshold signing (`S05`):
/// Byte and round counters cover the bit-sliced callbacks, including local rows.
/// They exclude separate field exchanges, inventory generation, binding and release.
/// Preparation time here measures local work inside `check_batch`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OnlineSignTelemetry {
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub rounds: u32,
    pub preparation_us: u64,
    pub precomputed_slots: usize,
    /// From the first binary check through transcript confirmation, excluding release.
    pub mpc_elapsed_us: u64,
    pub evaluated_slots: usize,
    pub accepted_slot: Option<usize>,
}

static LAST_ONLINE_SIGN_TELEMETRY: std::sync::Mutex<Option<OnlineSignTelemetry>> =
    std::sync::Mutex::new(None);

/// Returns the most recent [`OnlineSignTelemetry`] captured by [`check_batch`] (`S05`).
pub fn last_online_sign_telemetry() -> Option<OnlineSignTelemetry> {
    LAST_ONLINE_SIGN_TELEMETRY
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}
const KOS_CARRY_BITS: usize = 22;

/// Preprocessing resource plan for a multi-slot signing batch (`TS-03`).
///
/// Boolean `AND` triples and cross-domain bit masks are generated on the fly from committed
/// `DN07` PRSS streams and verified via `BGIN19` `dZK` + `KOS19` integer-sum checks (`0` queued
/// `binary_triples`, `0` queued `dabits`). Only `slots * L * 256` authenticated `Auth<Fq6>` input
/// masks are staged in [`Inventory`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourcePlan {
    pub input_masks: usize,
    pub binary_triples: usize,
    pub dabits: usize,
}

impl ResourcePlan {
    pub fn for_batch(slots: usize, extra_candidates: usize) -> Result<Self, String> {
        if !(1..=qtn_zk::threshold::SLOTS).contains(&slots) {
            return Err("invalid batch length".into());
        }
        let _ = slots
            .checked_add(extra_candidates)
            .ok_or("candidate count overflow")?;
        let z = slots
            .checked_mul(L * 256)
            .ok_or("input mask count overflow")?;
        Ok(Self {
            input_masks: z,
            binary_triples: 0,
            dabits: 0,
        })
    }
}

/// Secret authenticated input masks for one party (`Zeroize` on consumption / drop).
pub struct Inventory {
    session: Hash,
    started: bool,
    alpha: Zeroizing<Fq6>,
    blind: Zeroizing<Fq6>,
    z0_2d: Zeroizing<Fq6>,
    masks: VecDeque<Word>,
}

// Extract each field while the queue element is still live. Volatile
// zeroization happens before moving the head, including on early abort.
impl<F: Scalar> Auth<F> {
    fn extract(&mut self) -> Self {
        let out = Self {
            x: self.x,
            mac: self.mac,
        };
        self.x.zeroize();
        self.mac.zeroize();
        out
    }
}

fn consume<T, U>(queue: &mut VecDeque<T>, extract: impl FnOnce(&mut T) -> U) -> Option<U> {
    let out = extract(queue.front_mut()?);
    drop(queue.pop_front());
    Some(out)
}

fn guarded<T: MpcTransport, R>(
    p: &mut LocalMpcParticipant<T>,
    f: impl FnOnce(&mut LocalMpcParticipant<T>) -> Result<R, String>,
) -> Result<R, String> {
    if p.failed {
        return Err("aborted MPC session".into());
    }
    let result = f(p);
    if result.is_err() {
        p.failed = true;
    }
    result
}

fn sample_nonzero_fq6(rng: &mut ChaCha20Rng) -> Fq6 {
    loop {
        let v = Fq6::sample(rng);
        if v != Fq6::ZERO {
            return v;
        }
    }
}

/// `256 * (Q - 1)^2 < 2^64`: one block of products fits in `u64` lanes.
const KOS_POWER_BLOCK: usize = 256;

/// Returns `(sum psi^(k+1) * u_k, sum chi^(k+1) * u_k * (1 - u_k))` over canonical `F_q`
/// shares `u_k`, identical modulo `Q` to stepping `psi^k` and `chi^k` element by element.
/// A power table turns each element into twelve `u64` multiply-adds; each block is then
/// lifted by a single `Fq6` product instead of two products per element.
fn kos_power_sums<'a>(values: impl Iterator<Item = &'a u32>, psi: Fq6, chi: Fq6) -> (Fq6, Fq6) {
    let q = Q as u64;
    let powers = |step: Fq6| {
        let mut table = Vec::with_capacity(KOS_POWER_BLOCK);
        let mut p = step;
        for _ in 0..KOS_POWER_BLOCK {
            table.push(p);
            p = p.mul(step);
        }
        table
    };
    let (psi_table, chi_table) = (powers(psi), powers(chi));
    let psi_block = psi_table[KOS_POWER_BLOCK - 1];
    let chi_block = chi_table[KOS_POWER_BLOCK - 1];
    let (mut psi_scale, mut chi_scale) = (Fq6::ONE, Fq6::ONE);
    let (mut deg, mut booleanity) = (Fq6::ZERO, Fq6::ZERO);
    let (mut deg_lanes, mut bool_lanes) = ([0u64; 6], [0u64; 6]);
    let mut pos = 0;
    for &u in values {
        let u = u64::from(u);
        debug_assert!(u < q);
        let defect = (u * (q + 1 - u)) % q;
        for c in 0..6 {
            deg_lanes[c] += psi_table[pos].0[c] * u;
            bool_lanes[c] += chi_table[pos].0[c] * defect;
        }
        pos += 1;
        if pos == KOS_POWER_BLOCK {
            deg = deg.add(Fq6(deg_lanes.map(|x| x % q)).mul(psi_scale));
            booleanity = booleanity.add(Fq6(bool_lanes.map(|x| x % q)).mul(chi_scale));
            psi_scale = psi_scale.mul(psi_block);
            chi_scale = chi_scale.mul(chi_block);
            deg_lanes = [0; 6];
            bool_lanes = [0; 6];
            pos = 0;
        }
    }
    if pos > 0 {
        deg = deg.add(Fq6(deg_lanes.map(|x| x % q)).mul(psi_scale));
        booleanity = booleanity.add(Fq6(bool_lanes.map(|x| x % q)).mul(chi_scale));
    }
    (deg, booleanity)
}

impl Inventory {
    pub fn initialize<T: MpcTransport>(p: &mut LocalMpcParticipant<T>) -> Result<Self, String> {
        guarded(p, |p| {
            let (alpha, blind, z0_2d, _) = p.prepare_base_fq_masks(None, 0)?;
            Ok(Self {
                session: p.session,
                started: false,
                alpha: Zeroizing::new(alpha),
                blind: Zeroizing::new(blind),
                z0_2d: Zeroizing::new(z0_2d),
                masks: VecDeque::new(),
            })
        })
    }

    /// Generates `(alpha, blind, z0_2d)` and `masks` base-field authenticated input masks
    /// in a single honest-majority PRSS + multi-king DN07 + fixed-`alpha` batch check (6 exchanges).
    pub fn prepare<T: MpcTransport>(
        p: &mut LocalMpcParticipant<T>,
        masks: usize,
    ) -> Result<Self, String> {
        guarded(p, |p| {
            let (alpha, blind, z0_2d, prepared) = p.prepare_base_fq_masks(None, masks)?;
            let mut queue = VecDeque::new();
            queue.try_reserve_exact(masks).map_err(|_| "mask capacity")?;
            queue.extend(prepared);
            Ok(Self {
                session: p.session,
                started: false,
                alpha: Zeroizing::new(alpha),
                blind: Zeroizing::new(blind),
                z0_2d: Zeroizing::new(z0_2d),
                masks: queue,
            })
        })
    }

    pub fn replenish<T: MpcTransport>(
        &mut self,
        p: &mut LocalMpcParticipant<T>,
        _triples: usize,
        _bits: usize,
        masks: usize,
    ) -> Result<(), String> {
        guarded(p, |p| {
            if p.session != self.session || self.started || p.failed {
                return Err("incompatible preprocessing".into());
            }
            if masks == 0 {
                return Ok(());
            }
            self.masks
                .try_reserve_exact(masks)
                .map_err(|_| "mask capacity")?;
            let (_, _, _, prepared) = p.prepare_base_fq_masks(Some(*self.alpha), masks)?;
            self.masks.extend(prepared);
            Ok(())
        })
    }
}

/// Material made before the ledger assigns an order. This type has no
/// serialization, cloning or reset operation. Only the original group can
/// bind it to one finalized decision, in a distinct online session.
pub struct Prepared {
    owner: u32,
    group: Vec<u32>,
    f: usize,
    material: Hash,
    root: Hash,
    inventory: Inventory,
}

impl Prepared {
    pub fn make<T: MpcTransport>(p: LocalMpcParticipant<T>, slots: usize) -> Result<Self, String> {
        Self::make_with_transport(p, slots).map(|(prep, _)| prep)
    }

    pub fn make_with_transport<T: MpcTransport>(
        mut p: LocalMpcParticipant<T>,
        slots: usize,
    ) -> Result<(Self, T), String> {
        let budget = ResourcePlan::for_batch(slots, 32 * slots)?;
        let inventory = Inventory::prepare(&mut p, budget.input_masks)?;
        let root = p.transcript();
        Ok((
            Self {
                owner: p.id,
                group: p.ids,
                f: p.f,
                material: p.session,
                root,
                inventory,
            },
            p.transport,
        ))
    }

    pub fn root(&self) -> Hash {
        self.root
    }

    pub fn bind<T: MpcTransport>(
        self,
        p: &mut LocalMpcParticipant<T>,
        material: Hash,
        d: &SigningDecision,
    ) -> Result<Inventory, String> {
        guarded(p, |p| {
            if self.owner != p.id
                || self.group != p.ids
                || self.f != p.f
                || self.material != material
                || self.inventory.session != material
                || p.failed
                || p.round != 0
                || p.session == material
                || hash("SigningDecision", d)? != p.session
                || d.participants != p.ids
                || self.inventory.masks.len() != d.batch.slot_indices.len() * L * 256
            {
                return Err("incompatible offline inventory".into());
            }
            let context = hash(
                "InventoryDecision",
                &(Id::new(material), Id::new(self.root), Id::new(p.session)),
            )?;
            let confirmed = p.broadcast(21, &context)?;
            if confirmed.iter().any(|r| r.as_slice() != context) {
                p.failed = true;
                return Err("preprocessing transcript disagreement".into());
            }
            let mut inventory = self.inventory;
            inventory.session = p.session;
            Ok(inventory)
        })
    }
}

/// Bridges `words_fq` (`N <= 11,264` degree-`<= f` `F_q` shares at `x_p = p.ids[idx]`) into
/// maliciously verified 23-bit dealer Boolean bit-planes + public mod-`Q` offsets `\Delta_j`
/// using `RS[2f + 1, f + 1]` degree-`f` / Schwartz-Zippel Booleanity checks and a 128-row `KOS19`
/// wraparound-free integer carry-mask parity check. For fixed discrepancies and ideal rows,
/// parity misses a data-bit mismatch with probability `2^-128`. Power sums incur a degree factor.
#[allow(clippy::type_complexity)]
fn kos19_verified_dealer_masks<T, FEx>(
    p_cell: &RefCell<&mut LocalMpcParticipant<T>>,
    engine: &mut MaliciousBitslicedMpcEngine<'_, FEx>,
    words_fq: &[u32],
) -> Result<
    (
        Vec<Vec<PackedShareBits>>,
        Vec<u32>,
        PackedShareBits,
        Vec<u8>,
    ),
    String,
>
where
    T: MpcTransport,
    FEx: FnMut(u8, BTreeMap<u32, Vec<u8>>) -> Result<BTreeMap<u32, Zeroizing<Vec<u8>>>, String>,
{
    let n = words_fq.len();
    let m_data = 23 * n;
    let m_carry = KOS_ROWS * KOS_CARRY_BITS;
    let m_total = m_data + m_carry;
    if (m_data as u64) + ((1u64 << KOS_CARRY_BITS) - 1) >= Q as u64 {
        return Err("KOS19 batch width exceeds wraparound-free Q_MLDSA bound".into());
    }

    let num_dealers = engine.num_dealers;
    let is_dealer = engine.my_idx < num_dealers;
    let is_core = engine.is_core();

    let mut my_data_u32 = Zeroizing::new(vec![0u32; if is_dealer { n } else { 0 }]);
    let mut my_carry_u32 = Zeroizing::new(vec![0u32; if is_dealer { KOS_ROWS } else { 0 }]);

    let my_combined_planes = if is_dealer {
        for v in my_data_u32.iter_mut() {
            *v = engine.rng.random_range(0..(Q as u32));
        }
        for v in my_carry_u32.iter_mut() {
            *v = engine.rng.random_range(0..(1u32 << KOS_CARRY_BITS));
        }
        let zero_carry = PackedShareBits::zeros(KOS_ROWS, true);
        let combined: Vec<PackedShareBits> = (0..23)
            .map(|b| {
                let dp = PackedShareBits::from_local_bits(n, true, |j| ((my_data_u32[j] >> b) & 1) != 0);
                if b < KOS_CARRY_BITS {
                    let cp = PackedShareBits::from_local_bits(KOS_ROWS, true, |r| {
                        ((my_carry_u32[r] >> b) & 1) != 0
                    });
                    PackedShareBits::concat(&[&dp, &cp], true)
                } else {
                    PackedShareBits::concat(&[&dp, &zero_carry], true)
                }
            })
            .collect();
        Some(combined)
    } else {
        None
    };

    // 1. Deal Boolean data + carry bit-planes in ONE `deal_core_bit_planes` call (`mul_tape`
    //    records `(U, U, U)` so Pre-Open `BGIN19` `dZK` proves every Boolean bit lies in `{0, 1}`).
    let combined_planes =
        engine.deal_core_bit_planes(my_combined_planes.as_deref(), 23, n + KOS_ROWS)?;
    let dealer_data_planes: Vec<Vec<PackedShareBits>> = combined_planes
        .iter()
        .map(|planes| planes.iter().map(|p| p.slice(0, n)).collect())
        .collect();
    let dealer_carry_planes: Vec<Vec<PackedShareBits>> = combined_planes
        .iter()
        .map(|planes| {
            planes[..KOS_CARRY_BITS]
                .iter()
                .map(|p| p.slice(n, KOS_ROWS))
                .collect()
        })
        .collect();
    drop(combined_planes);

    // 2. Deal individual `F_q` bit shares via PRSS (`32 B` seed to `f` basis peers, `3 B/bit` to
    //    `t - 1 - f` rest peers, chunked to `<= 256 KiB` per exchange).
    let my_bits_i32 = if is_dealer {
        let mut bits_i32 = Zeroizing::new(Vec::with_capacity(m_total));
        for j in 0..n {
            let w = my_data_u32[j];
            for b in 0..23 {
                bits_i32.push(((w >> b) & 1) as i32);
            }
        }
        for r in 0..KOS_ROWS {
            let c = my_carry_u32[r];
            for t in 0..KOS_CARRY_BITS {
                bits_i32.push(((c >> t) & 1) as i32);
            }
        }
        Some(bits_i32)
    } else {
        None
    };
    drop(my_data_u32);
    drop(my_carry_u32);

    let mut arith_bits: Vec<Zeroizing<Vec<u32>>> = (0..num_dealers)
        .map(|_| Zeroizing::new(vec![0u32; m_total]))
        .collect();
    // The first chunk also carries the dealers' `(r_deg, z0_2d)` blind rows and every party's
    // 32-byte coin commitment: 87,300 * 3 + 36 + 32 = 261,968 B <= 256 KiB.
    const BIT_DEAL_CHUNK: usize = 87_300;
    let m_roster = engine.roster.len();
    let (pending_coin, my_coin_commit, my_blind_rows, blind_dealers) = {
        let mut p = p_cell.borrow_mut();
        let (pending, commit) = p.coin_commit()?;
        (pending, commit, p.kos_blind_rows()?, p.f + 1)
    };
    if blind_dealers != num_dealers || my_blind_rows.is_some() != is_dealer {
        return Err("KOS19 dealer set mismatch".into());
    }
    let mut coin_commits: Vec<Vec<u8>> = Vec::with_capacity(m_roster);
    let mut r_deg = Fq6::ZERO;
    let mut z0_2d = Fq6::ZERO;
    let mut off = 0usize;
    let mut phase_cursor: u8 = 0xB0;
    while off < m_total {
        let first_chunk = off == 0;
        let clen = (m_total - off).min(BIT_DEAL_CHUNK);
        let mut out_pkts: Vec<Vec<u8>> = (0..m_roster).map(|_| Vec::new()).collect();
        let my_self = if let Some(ref bits) = my_bits_i32 {
            Some(engine.fq_ctx.deal_prss_encode(
                engine.my_idx,
                &bits[off..off + clen],
                engine.f,
                &mut engine.rng,
                &mut out_pkts,
            )?)
        } else {
            None
        };
        if first_chunk {
            for (p, pkt) in out_pkts.iter_mut().enumerate() {
                if let Some(rows) = &my_blind_rows {
                    pkt.extend_from_slice(&rows[p]);
                }
                pkt.extend_from_slice(&my_coin_commit);
            }
        }
        let mut out_map: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
        for (&id, pkt) in engine.roster.iter().zip(out_pkts) {
            out_map.insert(id, pkt);
        }
        let ph = phase_cursor;
        phase_cursor = phase_cursor.wrapping_add(1);
        let in_map = (engine.exchange_fn)(ph, out_map)?;
        let mut my_self_opt = my_self;
        for d in 0..m_roster {
            let full = &in_map[&engine.roster[d]];
            let trailer_len = match (first_chunk, d < num_dealers) {
                (false, _) => 0,
                (true, true) => KOS_BLIND_BYTES + 32,
                (true, false) => 32,
            };
            let body = full
                .len()
                .checked_sub(trailer_len)
                .ok_or("INVALID_KOS19_ARITH_BIT_DEAL_LEN")?;
            let (pkt, trailer) = full.split_at(body);
            if first_chunk {
                let (blinds, commit) = trailer.split_at(trailer.len() - 32);
                if !blinds.is_empty() {
                    r_deg = r_deg.add(Fq6::read(&blinds[..Fq6::SIZE])?);
                    z0_2d = z0_2d.add(Fq6::read(&blinds[Fq6::SIZE..])?);
                }
                coin_commits.push(commit.to_vec());
            }
            if d < num_dealers {
                let mut cursor = 0usize;
                let decoded = Zeroizing::new(engine.fq_ctx.deal_prss_decode(
                    d,
                    engine.my_idx,
                    clen,
                    engine.f,
                    if d == engine.my_idx {
                        my_self_opt.take()
                    } else {
                        None
                    },
                    pkt,
                    &mut cursor,
                )?);
                if cursor != pkt.len() {
                    return Err("INVALID_KOS19_ARITH_BIT_DEAL_LEN".into());
                }
                for (i, &v) in decoded.iter().enumerate() {
                    arith_bits[d][off + i] = v as u32;
                }
            } else if !pkt.is_empty() {
                return Err("INVALID_KOS19_ARITH_BIT_DEAL_LEN".into());
            }
        }
        off += clen;
    }
    drop(my_bits_i32);

    // 3. Verify `deg <= f` (`RS[2f+1, f+1]`), Booleanity `u * (u - 1) == 0` in `F_{q^6}`, and
    //    128-row `KOS19` cross-domain integer parity sums! Every Boolean plane, arithmetic bit
    //    and blind is fixed, so reveal the coin committed with the first arithmetic chunk.
    let mut coin = p_cell
        .borrow_mut()
        .coin_reveal(Fq6::DOMAIN, pending_coin, &coin_commits)?;
    let psi_step = sample_nonzero_fq6(&mut coin);
    let chi_step = sample_nonzero_fq6(&mut coin);
    let kos_seed: [u8; 32] = coin.random();

    let q_u64 = Q as u64;
    let (deg_sum, bool_sum) =
        kos_power_sums(arith_bits.iter().flat_map(|row| row.iter()), psi_step, chi_step);
    let deg_acc = r_deg.add(deg_sum);
    let bool_acc = z0_2d.add(bool_sum);

    let mut kos_rng = ChaCha12Rng::from_seed(kos_seed);
    let mut arith_sums_u64 = vec![0u64; num_dealers * KOS_ROWS];
    let mut bool_parities: Vec<PackedShareBits> = (0..num_dealers)
        .map(|d| dealer_carry_planes[d][0].clone())
        .collect();

    for d in 0..num_dealers {
        for r in 0..KOS_ROWS {
            let mut c_sum = 0u64;
            let base = m_data + r * KOS_CARRY_BITS;
            for t in 0..KOS_CARRY_BITS {
                c_sum += (arith_bits[d][base + t] as u64) << t;
            }
            arith_sums_u64[d * KOS_ROWS + r] = c_sum;
        }
    }

    for j in 0..n {
        let word_idx = j >> 7;
        let lane_shift = j & 127;
        for b in 0..23 {
            let k = 23 * j + b;
            let col_mask: u128 = kos_rng.random();
            for d in 0..num_dealers {
                let u_k = arith_bits[d][k] as u64;
                if u_k != 0 {
                    let dst_slice = &mut arith_sums_u64[d * KOS_ROWS..(d + 1) * KOS_ROWS];
                    let mut m = col_mask;
                    while m != 0 {
                        let r = m.trailing_zeros() as usize;
                        dst_slice[r] += u_k;
                        m &= m - 1;
                    }
                }
                if is_core {
                    let src_planes = &dealer_data_planes[d][b].planes[word_idx];
                    let dst_planes = &mut bool_parities[d].planes[0];
                    for pl in 0..src_planes.len() {
                        if ((src_planes[pl] >> lane_shift) & 1) != 0 {
                            dst_planes[pl] ^= col_mask;
                        }
                    }
                }
            }
        }
    }

    // Open `deg_acc` (18 B) + all `num_dealers * 128` base-field KOS19 sums (3 B each) + the
    // `bool_acc` commitment (32 B) in ONE broadcast, then reveal `bool_acc` alongside base-field `deltas`!
    let kos_sums_mod_q: Vec<u64> = arith_sums_u64.iter().map(|&s| s % q_u64).collect();
    let (opened_kos, bool_root, bool_commits) = {
        let mut p = p_cell.borrow_mut();
        p.open_kos_deg_and_commit_bool(deg_acc, &kos_sums_mod_q, bool_acc)?
    };

    let max_legal_sum = (m_data as u64) + ((1u64 << KOS_CARRY_BITS) - 1);
    let mut expected_kos_bits = Vec::with_capacity(num_dealers * KOS_ROWS);
    for zq in opened_kos {
        if zq > max_legal_sum {
            return Err("KOS19_CARRY_SUM_OUT_OF_RANGE".into());
        }
        expected_kos_bits.push((zq & 1) as u8);
    }

    // 4. Collapse `num_dealers` verified 23-bit masks in `F_q` (`0` rounds) and open base-field
    //    `\Delta = (W - M) mod Q` (3 B/elem) together with the `bool_acc` reveal!
    let mut delta_shares = Zeroizing::new(Vec::with_capacity(n));
    for j in 0..n {
        let mut mask_sum = 0u64;
        for d in 0..num_dealers {
            let mut w_d = 0u64;
            for b in 0..23 {
                w_d += (arith_bits[d][23 * j + b] as u64) << b;
            }
            mask_sum += w_d;
        }
        let m_mod_q = mask_sum % q_u64;
        let diff = ((words_fq[j] as u64) + q_u64 - m_mod_q) % q_u64;
        delta_shares.push(diff);
    }
    drop(arith_bits);

    let delta_u32 = {
        let mut p = p_cell.borrow_mut();
        p.open_deltas_and_verify_bool(&delta_shares, bool_acc, &bool_root, &bool_commits)?
    };

    let parity_refs: Vec<&PackedShareBits> = bool_parities.iter().collect();
    let kos_bool_packed = PackedShareBits::concat(&parity_refs, is_core);
    Ok((
        dealer_data_planes,
        delta_u32,
        kos_bool_packed,
        expected_kos_bits,
    ))
}

#[cfg(test)]
fn high_bits_words<T: MpcTransport>(
    p: &mut LocalMpcParticipant<T>,
    words: &[Word],
) -> Result<Vec<u8>, String> {
    if words.is_empty() || words.len() > K * 256 {
        return Err("invalid high-bit batch".into());
    }
    let mut words_fq = Zeroizing::new(Vec::with_capacity(words.len()));
    for w in words {
        if w.x.0[0] >= Q_MLDSA {
            return Err("outside prime field".into());
        }
        words_fq.push(w.x.0[0] as u32);
    }
    let my_id = p.id;
    let ids = p.ids.clone();
    let f = p.f;
    let session = p.session;
    let p_cell = RefCell::new(p);

    let mut transcript_hasher = Sha3_256::new();
    transcript_hasher.update(b"QTN-ACTIVE-HIGHBITS-V4|");
    transcript_hasher.update(session);

    let mut engine =
        MaliciousBitslicedMpcEngine::bootstrap(my_id, &ids, f, 0, |phase, mut per_peer| {
            let mut out_vec = Vec::with_capacity(ids.len());
            for &id in &ids {
                out_vec.push(Zeroizing::new(per_peer.remove(&id).unwrap_or_default()));
            }
            let incoming = p_cell
                .borrow_mut()
                .exchange(Binary::DOMAIN, phase, out_vec)?;
            let mut map = BTreeMap::new();
            for (&id, pkt) in ids.iter().zip(incoming) {
                map.insert(id, pkt);
            }
            Ok(map)
        })?;

    let (dealer_data_planes, delta_u32, kos_bool_packed, expected_kos_bits) =
        kos19_verified_dealer_masks(&p_cell, &mut engine, &words_fq)?;
    let num_dealers = engine.num_dealers;
    let is_core = engine.is_core();
    let s_w_bits_26 = engine.csa_sum_dealer_bits(dealer_data_planes, 26)?;
    let w1_planes =
        engine.reconstruct_sum_high_bits_mod_q(&s_w_bits_26, num_dealers, &delta_u32)?;
    drop(s_w_bits_26);

    let all_out = PackedShareBits::concat(
        &[
            &kos_bool_packed,
            &w1_planes[0],
            &w1_planes[1],
            &w1_planes[2],
            &w1_planes[3],
        ],
        is_core,
    );
    let opened = engine.authenticate_and_open_bits_with_spdz_mac(session, 1, &all_out, false)?;
    drop(engine);

    let kos_len = expected_kos_bits.len();
    if opened[..kos_len] != expected_kos_bits[..] {
        return Err("KOS19_CROSS_DOMAIN_PARITY_MISMATCH".into());
    }
    let w1_bits = &opened[kos_len..];
    transcript_hasher.update(w1_bits);
    let commit_digest: [u8; 32] = transcript_hasher.finalize().into();
    let bcast = p_cell
        .borrow_mut()
        .broadcast(Binary::DOMAIN, &commit_digest)?;
    if bcast.iter().any(|r| r.as_slice() != commit_digest) {
        return Err("HIGHBITS_TRANSCRIPT_DISAGREEMENT".into());
    }

    let n = words.len();
    let mut result = vec![0u8; n];
    for b in 0..4 {
        for j in 0..n {
            result[j] |= (w1_bits[b * n + j] & 1) << b;
        }
    }
    Ok(result)
}

/// Projection onto the base limb is linear because A and the Shamir points
/// are in F_q. Retain full extension MACs on z until the winning open.
fn append_check_words(tr: &PqKeyTranscript, z: &[Word], ct: &[Poly; K], words: &mut Vec<u32>) {
    let input = Zeroizing::new(std::array::from_fn(|i| {
        Poly(std::array::from_fn(|j| z[i * 256 + j].x.0[0] as i32))
    }));
    let applied = Zeroizing::new(mat_vec_mul(&tr.a_hat, &input));
    for (a, c) in applied.iter().zip(ct) {
        words.extend(
            a.0.iter()
                .zip(&c.0)
                .map(|(&x, &y)| mod_q(x as i64 - y as i64) as u32),
        );
    }
}

pub struct Winner {
    evaluated_slots: usize,
    pub slot: u8,
    pub checks_root: Id,
    decision: Id,
    high: [u8; W1_BYTES],
    z: Vec<Word>,
    challenge: [u8; CTILDE_BYTES],
    ct: [Poly; K],
    ct0: [Poly; K],
}

impl Drop for Winner {
    fn drop(&mut self) {
        for w in &mut self.z {
            let _ = w.extract();
        }
    }
}

fn valid_transcript(tr: &PqKeyTranscript) -> bool {
    tr.t_full
        .iter()
        .all(|p| p.0.iter().all(|x| (0..Q).contains(x)))
        && power2round_vec(&tr.t_full) == (tr.t1, tr.t0)
        && pk_encode(&tr.rho, &tr.t1) == tr.pk_bytes
        && compute_tr(&tr.pk_bytes) == tr.tr
        && expand_a(&tr.rho) == tr.a_hat
}

fn validate_signing_input(d: &SigningDecision, tr: &PqKeyTranscript) -> Result<(), String> {
    let slot = d.batch.attempt.order.key_slot;
    if !matches!(
        slot,
        qtn_core::committee::ThresholdKeySlot::Root | qtn_core::committee::ThresholdKeySlot::Ica
    ) {
        return Err("not a signing key".into());
    }
    if ![1u8, 2, 4, 8, 16].into_iter().any(|w| {
        qtn_zk::threshold::batch_slots(slot.tag_byte(), w, d.batch.batch_idx)
            .is_ok_and(|s| s == d.batch.slot_indices)
    }) || tr.threshold < 2
        || tr.threshold > tr.num_parties
        || tr.num_parties > qtn_core::committee::MAX_COMMITTEE_MEMBERS
        || d.senders.len() != tr.threshold
        || d.participants.len() < tr.threshold
        || *d.batch.attempt.order.key_id
            != hash("IssuerKey", &serde_bytes::Bytes::new(&tr.pk_bytes))?
        || !valid_transcript(tr)
    {
        return Err("inconsistent signing transcript, issuer or slots".into());
    }
    Ok(())
}

impl Winner {
    /// Check the public key, internal transcript, context and exact message
    /// before recording a permit or opening any response.
    pub fn check_context(
        &self,
        tr: &PqKeyTranscript,
        msg: &[u8],
        ctx: &[u8],
    ) -> Result<(), String> {
        if ctx.len() > 255
            || !valid_transcript(tr)
            || compute_c_tilde(&compute_mu(&tr.tr, msg, ctx), &self.high) != self.challenge
        {
            return Err("winner transcript or message mismatch".into());
        }
        let c = sample_in_ball(&self.challenge);
        if (0..K).any(|i| {
            poly_mul(&c, &tr.t_full[i]) != self.ct[i] || poly_mul(&c, &tr.t0[i]) != self.ct0[i]
        }) {
            return Err("winner key mismatch".into());
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<Hash, String> {
        hash("OpenWinner", &(self.decision, self.slot, self.checks_root))
    }
}

/// Evaluates all candidate slots in `d.batch.slot_indices` using [`MaliciousBitslicedMpcEngine`].
/// A MAC, `dZK`, `KOS19`, or deterministic carry-envelope violation poisons the session and is
/// never interpreted as an honest rejection (`TS-03`).
#[allow(clippy::too_many_arguments)]
pub fn check_batch<T: MpcTransport>(
    p: &mut LocalMpcParticipant<T>,
    inv: &mut Inventory,
    d: &SigningDecision,
    tr: &PqKeyTranscript,
    msg: &[u8],
    ctx: &[u8],
    w1: &[[u8; W1_BYTES]],
    mut inputs: Zeroizing<Vec<Vec<u64>>>,
) -> Result<Option<Winner>, String> {
    guarded(p, |p| {
        validate_signing_input(d, tr)?;
        let decision = hash("SigningDecision", d)?;
        if inv.started
            || p.failed
            || inv.session != decision
            || p.session != decision
            || p.ids != d.participants
            || inputs.len() != w1.len()
            || inputs.len() != d.batch.slot_indices.len()
            || ctx.len() > 255
            || inputs
                .iter()
                .any(|r| r.len() != L * 256 || r.iter().any(|&x| x >= Q_MLDSA))
        {
            return Err("incompatible signing material".into());
        }
        inv.started = true;

        let preparation_start = std::time::Instant::now();
        let total_slots = inputs.len();
        let mu = compute_mu(&tr.tr, msg, ctx);
        let mut slot_zs: Vec<Vec<Word>> = Vec::with_capacity(total_slots);
        let mut slot_challenges = Vec::with_capacity(total_slots);
        let mut slot_cts = Vec::with_capacity(total_slots);
        let mut slot_ct0s = Vec::with_capacity(total_slots);
        let mut slot_w1_polys = Vec::with_capacity(total_slots);
        let mut preparation = preparation_start.elapsed();
        let bytes_sent_cell = std::cell::Cell::new(0u64);
        let bytes_recv_cell = std::cell::Cell::new(0u64);
        let rounds_cell = std::cell::Cell::new(0u32);
        let my_id = p.id;
        let ids = p.ids.clone();
        let f = p.f;
        let session = p.session;
        let p_cell = RefCell::new(p);

        let mut transcript_hasher = Sha3_256::new();
        transcript_hasher.update(b"QTN-ACTIVE-SIGN-CHECK-V4|");
        transcript_hasher.update(session);

        let mut engine =
            MaliciousBitslicedMpcEngine::bootstrap(my_id, &ids, f, 0, |phase, mut per_peer| {
                let mut out_vec = Vec::with_capacity(ids.len());
                let mut sent_this_round = 0u64;
                for &id in &ids {
                    let pkt = per_peer.remove(&id).unwrap_or_default();
                    sent_this_round = sent_this_round.saturating_add(pkt.len() as u64);
                    out_vec.push(Zeroizing::new(pkt));
                }
                bytes_sent_cell.set(bytes_sent_cell.get().saturating_add(sent_this_round));
                rounds_cell.set(rounds_cell.get().saturating_add(1));
                let incoming = p_cell
                    .borrow_mut()
                    .exchange(Binary::DOMAIN, phase, out_vec)?;
                let mut recv_this_round = 0u64;
                let mut map = BTreeMap::new();
                for (&id, pkt) in ids.iter().zip(incoming) {
                    recv_this_round = recv_this_round.saturating_add(pkt.len() as u64);
                    map.insert(id, pkt);
                }
                bytes_recv_cell.set(bytes_recv_cell.get().saturating_add(recv_this_round));
                Ok(map)
            })?;

        const MICRO_BATCH: usize = 4;
        let mut winning_idx: Option<usize> = None;
        let mut evaluated_slots = 0usize;
        let mut batch_start = 0usize;
        while batch_start < total_slots {
            let batch_end = (batch_start + MICRO_BATCH).min(total_slots);
            let batch_slots = batch_end - batch_start;
            evaluated_slots += batch_slots;
            let z_wires = batch_slots * L * 256;
            let v_wires = batch_slots * K * 256;
            let mut words_fq = Zeroizing::new(Vec::with_capacity(z_wires + v_wires));
            // Never open even masked inputs for a later wave after a hit.
            let wave_start = std::time::Instant::now();
            let mut masks = Vec::with_capacity(z_wires);
            let mut deltas = Zeroizing::new(Vec::with_capacity(z_wires));
            for &v in inputs[batch_start..batch_end].iter().flatten() {
                let mask = consume(&mut inv.masks, Auth::extract).ok_or("exhausted input masks")?;
                if mask.x.0[1..] != [0; 5] || mask.x.0[0] >= Q_MLDSA {
                    return Err("non-base-field input mask".into());
                }
                deltas.push((v + Q_MLDSA - mask.x.0[0]) % Q_MLDSA);
                masks.push(mask);
            }
            inputs[batch_start..batch_end]
                .iter_mut()
                .for_each(Zeroize::zeroize);
            let opened = p_cell.borrow_mut().open_base_fq(&deltas)?;
            for (rel, bytes) in w1[batch_start..batch_end].iter().enumerate() {
                let challenge = compute_c_tilde(&mu, bytes);
                let c = sample_in_ball(&challenge);
                slot_challenges.push(challenge);
                slot_cts.push(std::array::from_fn(|i| poly_mul(&c, &tr.t_full[i])));
                slot_ct0s.push(std::array::from_fn(|i| poly_mul(&c, &tr.t0[i])));
                slot_w1_polys.push(w1_decode(bytes));
                let mut z = Vec::with_capacity(L * 256);
                for i in rel * L * 256..(rel + 1) * L * 256 {
                    let w = masks[i].add(&Auth {
                        x: Fq6::from_base(opened[i]),
                        mac: super::fast_fq::fq6_scale_u64(*inv.alpha, opened[i]),
                    });
                    words_fq.push(w.x.0[0] as u32);
                    z.push(w);
                }
                slot_zs.push(z);
            }
            drop(masks);
            for s in batch_start..batch_end {
                append_check_words(tr, &slot_zs[s], &slot_cts[s], &mut words_fq);
            }

            preparation += wave_start.elapsed();
            let (dealer_data_planes, delta_u32, kos_bool_packed, expected_kos_bits) =
                kos19_verified_dealer_masks(&p_cell, &mut engine, &words_fq)?;
            drop(words_fq);
            let zv_bits_24 =
                engine.reconstruct_masked_mod_q_bits(dealer_data_planes, &delta_u32)?;
            let is_core = engine.is_core();

            let z_planes: Vec<PackedShareBits> = (0..23)
                .map(|b| zv_bits_24[b].slice(0, z_wires))
                .collect();
            let v_planes: Vec<PackedShareBits> = (0..23)
                .map(|b| zv_bits_24[b].slice(z_wires, v_wires))
                .collect();
            drop(zv_bits_24);

            let mut z_shifts = Vec::with_capacity(z_wires);
            let mut z_bounds = Vec::with_capacity(z_wires);
            let mut env_shifts_all = Vec::with_capacity(v_wires);
            let mut env_bounds_all = Vec::with_capacity(v_wires);
            let mut r0_shifts_all = Vec::with_capacity(v_wires);
            let mut r0_bounds_all = Vec::with_capacity(v_wires);
            let mut hint_shifts_all = Vec::with_capacity(v_wires);
            let mut hint_bounds_all = Vec::with_capacity(v_wires);

            let z_shift_u32 = (GAMMA1 - BETA - 1) as u32;
            let z_lim_u32 = (2 * (GAMMA1 - BETA) - 1) as u32;
            let r0_lim_u32 = (2 * (GAMMA2 - BETA) - 1) as u32;
            let two_g2 = 2 * GAMMA2;

            for rel in 0..batch_slots {
                let s = batch_start + rel;
                let expected_w1 = &slot_w1_polys[s];
                let (env_shifts, env_limits) = build_envelope_shifts_and_limits(expected_w1);
                let (bucket_shifts, bucket_limits) = build_bucket_shifts_and_limits(expected_w1);
                let ct0 = &slot_ct0s[s];

                z_shifts.resize(z_shifts.len() + L * 256, z_shift_u32);
                z_bounds.resize(z_bounds.len() + L * 256, z_lim_u32);

                for &sh in &env_shifts {
                    env_shifts_all.push(mod_q(sh as i64) as u32);
                }
                env_bounds_all.extend_from_slice(&env_limits);

                for k_idx in 0..K {
                    for &w1_c in &expected_w1[k_idx].0 {
                        r0_shifts_all.push(mod_q(
                            -(w1_c as i64) * (two_g2 as i64) + (GAMMA2 - BETA - 1) as i64,
                        ) as u32);
                    }
                }
                r0_bounds_all.resize(r0_bounds_all.len() + K * 256, r0_lim_u32);

                for k_idx in 0..K {
                    for n_idx in 0..256 {
                        let idx = k_idx * 256 + n_idx;
                        hint_shifts_all.push(mod_q(
                            ct0[k_idx].0[n_idx] as i64 + bucket_shifts[idx] as i64,
                        ) as u32);
                    }
                }
                hint_bounds_all.extend_from_slice(&bucket_limits);
            }

            let (z_lt, env_lt, r0_lt, hint_lt) = engine.signing_intervals_for_batch(
                &z_planes,
                &z_shifts,
                &z_bounds,
                &v_planes,
                &env_shifts_all,
                &env_bounds_all,
                &r0_shifts_all,
                &r0_bounds_all,
                &hint_shifts_all,
                &hint_bounds_all,
            )?;
            drop(z_planes);
            drop(v_planes);

            let mut tree_vecs: Vec<PackedShareBits> = Vec::with_capacity(2 * batch_slots);
            let mut diff_vecs: Vec<PackedShareBits> = Vec::with_capacity(batch_slots);
            let mut ct0_oks: Vec<bool> = Vec::with_capacity(batch_slots);
            for rel in 0..batch_slots {
                let s = batch_start + rel;
                let z_slice = z_lt.slice(rel * L * 256, L * 256);
                let env_slice = env_lt.slice(rel * K * 256, K * 256);
                let r0_slice = r0_lt.slice(rel * K * 256, K * 256);
                let h_same_slice = hint_lt.slice(rel * K * 256, K * 256);

                tree_vecs.push(env_slice);
                tree_vecs.push(PackedShareBits::concat(&[&z_slice, &r0_slice], is_core));
                diff_vecs.push(engine.not_packed(&h_same_slice));
                ct0_oks.push(vec_inf_norm(&slot_ct0s[s]) < GAMMA2);
            }
            let (tree_outs, hint_outs) =
                engine.signing_reductions(tree_vecs, &diff_vecs, OMEGA as u32)?;

            let zr0_parts: Vec<PackedShareBits> = (0..batch_slots)
                .map(|rel| tree_outs.slice(2 * rel + 1, 1))
                .collect();
            let zr0_refs: Vec<&PackedShareBits> = zr0_parts.iter().collect();
            let zr0_lhs = PackedShareBits::concat(&zr0_refs, is_core);
            let accept_raw = engine.and_batch_packed(&zr0_lhs, &hint_outs)?;

            let zero_1 = PackedShareBits::zeros(1, is_core);
            let mut dec_parts: Vec<PackedShareBits> = Vec::with_capacity(1 + 2 * batch_slots);
            dec_parts.push(kos_bool_packed);
            for rel in 0..batch_slots {
                dec_parts.push(tree_outs.slice(2 * rel, 1));
                dec_parts.push(if ct0_oks[rel] {
                    accept_raw.slice(rel, 1)
                } else {
                    zero_1.clone()
                });
            }
            let dec_refs: Vec<&PackedShareBits> = dec_parts.iter().collect();
            let all_open_bits = PackedShareBits::concat(&dec_refs, is_core);
            let opened = engine.authenticate_and_open_bits_with_spdz_mac(
                session,
                (batch_start as u64) + 1,
                &all_open_bits,
                false,
            )?;

            let kos_len = expected_kos_bits.len();
            if opened[..kos_len] != expected_kos_bits[..] {
                return Err("KOS19_CROSS_DOMAIN_PARITY_MISMATCH".into());
            }
            let dec_opened = &opened[kos_len..];
            transcript_hasher.update(dec_opened);

            for rel in 0..batch_slots {
                if dec_opened[2 * rel] == 0 {
                    return Err("CARRY_ENVELOPE_VIOLATION_POISONED_SHARE".into());
                }
                if winning_idx.is_none() && dec_opened[2 * rel + 1] == 1 {
                    winning_idx = Some(batch_start + rel);
                }
            }
            // Auth::drop wipes both the value and MAC. Do not keep rejected
            // candidates alive through later waves or transcript confirmation.
            for idx in batch_start..batch_end {
                if Some(idx) != winning_idx {
                    slot_zs[idx].clear();
                }
            }
            if winning_idx.is_some() {
                break;
            }
            batch_start = batch_end;
        }
        drop(engine);

        let commit_digest: [u8; 32] = transcript_hasher.finalize().into();
        let confirmed = p_cell
            .borrow_mut()
            .broadcast(Binary::DOMAIN, &commit_digest)?;
        if confirmed.iter().any(|r| r.as_slice() != commit_digest) {
            return Err("SIGN_CHECK_TRANSCRIPT_DISAGREEMENT".into());
        }
        let checks_root = Id::new(p_cell.borrow().transcript());
        // `p_cell` (a `RefCell<&mut _>`, no drop glue) releases its borrow after this last use.
        if let Ok(mut guard) = LAST_ONLINE_SIGN_TELEMETRY.lock() {
            *guard = Some(OnlineSignTelemetry {
                bytes_sent: bytes_sent_cell.get(),
                bytes_received: bytes_recv_cell.get(),
                rounds: rounds_cell.get(),
                preparation_us: preparation.as_micros().min(u64::MAX as u128) as u64,
                precomputed_slots: evaluated_slots,
                mpc_elapsed_us: preparation_start
                    .elapsed()
                    .saturating_sub(preparation)
                    .as_micros()
                    .min(u64::MAX as u128) as u64,
                evaluated_slots,
                accepted_slot: winning_idx.map(|i| d.batch.slot_indices[i] as usize),
            });
        }

        if let Some(win_i) = winning_idx {
            let win_z = slot_zs.swap_remove(win_i);
            return Ok(Some(Winner {
                evaluated_slots,
                slot: d.batch.slot_indices[win_i],
                decision: Id::new(decision),
                high: w1[win_i],
                checks_root,
                z: win_z,
                challenge: slot_challenges[win_i],
                ct: slot_cts[win_i],
                ct0: slot_ct0s[win_i],
            }));
        }

        Ok(None)
    })
}

/// The durable barrier must re-check current authorization and sync the
/// OpenWinner record after verifying the complete vote set.
#[allow(clippy::too_many_arguments)]
pub fn release_winner<T: MpcTransport>(
    p: &mut LocalMpcParticipant<T>,
    inv: Inventory,
    w: Winner,
    votes: &Votes,
    tr: &PqKeyTranscript,
    msg: &[u8],
    ctx: &[u8],
    barrier: impl FnOnce(Hash) -> Result<(), String>,
) -> Result<CombinedThresholdSignature, String> {
    guarded(p, |p| {
        w.check_context(tr, msg, ctx)?;
        if !inv.started
            || inv.session != p.session
            || *w.decision != p.session
            || *w.checks_root != p.transcript()
            || !votes.keys().eq(p.ids.iter())
        {
            return Err("missing unanimous winner permit".into());
        }
        let digest = w.digest()?;
        for (&id, vote) in votes {
            verify_threshold_vote(id, "OpenWinner", &digest, vote, &p.keys[&id])?;
        }
        barrier(digest)?;
        let revealed =
            p.checked_open_base_fq_with_blind(*inv.alpha, *inv.blind, *inv.z0_2d, &w.z)?;
        p.failed = true; // Single release, including failed independent verification.
        let z = Zeroizing::new(std::array::from_fn(|j| {
            Poly(std::array::from_fn(|i| revealed[256 * j + i] as i32))
        }));
        let lhs = mat_vec_mul(&tr.a_hat, &z);
        let neg = std::array::from_fn(|i| Poly::ZERO.sub(&w.ct0[i]));
        let v = std::array::from_fn(|i| lhs[i].sub(&w.ct[i]).add(&w.ct0[i]));
        let (hint, weight) = make_hint_vec(&neg, &v);
        if weight > OMEGA {
            return Err("invalid hint weight".into());
        }
        let signature = Zeroizing::new(sig_encode(&w.challenge, &z, &hint));
        if !release_gate_accepts(tr, msg, ctx, &signature) {
            return Err("FIPS 204 verification failed".into());
        }
        Ok(CombinedThresholdSignature {
            signature: *signature,
            winning_slot: w.slot as usize,
            evaluated_slots: w.evaluated_slots,
        })
    })
}

#[test]
fn accounting_covers_all_three_comparisons_and_rejected_candidates() {
    let base = ResourcePlan::for_batch(1, 0).unwrap();
    assert_eq!(base.input_masks, 1280);
    assert_eq!(base.dabits, 0);
    assert_eq!(base.binary_triples, 0);
    let full = ResourcePlan::for_batch(4, 15).unwrap();
    assert_eq!(full.input_masks, 4 * 1280);
    assert_eq!(full.binary_triples, 0);
    assert_eq!(full.dabits, 0);
    assert!(ResourcePlan::for_batch(1, usize::MAX).is_err());
    assert!(ResourcePlan::for_batch(17, 0).is_err());
}

#[test]
fn kos_power_sums_match_stepwise_powers() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x4b05);
    let (psi, chi) = (sample_nonzero_fq6(&mut rng), sample_nonzero_fq6(&mut rng));
    let q = Q as u64;
    for len in [
        0,
        1,
        KOS_POWER_BLOCK - 1,
        KOS_POWER_BLOCK,
        KOS_POWER_BLOCK + 1,
        3 * KOS_POWER_BLOCK + 17,
    ] {
        // Mostly bits, plus arbitrary canonical values as a cheating dealer could deal.
        let values: Vec<u32> = (0..len)
            .map(|i| {
                if i % 7 == 3 {
                    rng.random_range(0..Q as u32)
                } else {
                    rng.random_range(0..2)
                }
            })
            .collect();
        let (mut psi_pow, mut chi_pow) = (psi, chi);
        let (mut deg, mut booleanity) = (Fq6::ZERO, Fq6::ZERO);
        for &u in &values {
            let u = u64::from(u);
            deg = deg.add(psi_pow.scale(u));
            booleanity = booleanity.add(chi_pow.scale((u * (q + 1 - u)) % q));
            psi_pow = psi_pow.mul(psi);
            chi_pow = chi_pow.mul(chi);
        }
        assert_eq!(kos_power_sums(values.iter(), psi, chi), (deg, booleanity));
    }
}

/// End-to-end online circuit test over 9 signed links (`TS-03` unified engine).
#[test]
fn full_slot_over_nine_signed_links_checks_and_releases_one_winner() {
    signing_vector(None);
}

#[test]
fn poisoned_signing_inputs_abort_without_open_winner() {
    signing_vector(Some("inconsistent degree-d opening"));
    signing_vector(Some("CARRY_ENVELOPE_VIOLATION_POISONED_SHARE"));
}

#[cfg(test)]
fn signing_vector(expected_abort: Option<&'static str>) {
    use fips204::{
        ml_dsa_65,
        traits::{KeyGen, SerDes},
    };
    use qtn_core::{
        committee::ThresholdKeySlot,
        dkg::run_distributed_keygen,
        shamir::{lagrange_coefficients, share_poly_vec},
        threshold::{AttemptContext, BatchContext, OrderContext},
    };
    use std::sync::{mpsc::channel, Arc, Barrier};
    let mut rng = ChaCha20Rng::seed_from_u64(21);
    let (tr, replicas) = run_distributed_keygen("online-test", 9, 13, &mut rng);
    let msg = b"protocol 21 circuit vector";
    let ids: Vec<u32> = (1..=9).collect();
    let lambdas = lagrange_coefficients(&ids);
    let w1 = [0u8; W1_BYTES];
    let challenge = sample_in_ball(&compute_c_tilde(&compute_mu(&tr.tr, msg, b""), &w1));
    let z = Zeroizing::new(std::array::from_fn::<_, L, _>(|k| {
        ids.iter().fold(Poly::ZERO, |a, id| {
            a.add(&poly_mul(&challenge, &replicas[id].s1_share[k]).scale(lambdas[id]))
        })
    }));
    let mut inputs = share_poly_vec(&z, 5, 9, &mut rng);
    // A single bad local evaluation breaks the RS check. A sender giving
    // every recipient an equally shifted constant preserves the degree but
    // violates the public carry envelope. Neither path may yield a winner.
    for (&id, local) in &mut inputs {
        if expected_abort.is_some_and(|reason| id == 1 || reason.starts_with("CARRY_")) {
            local[0].0[0] = mod_q(local[0].0[0] as i64 + 1);
        }
    }
    let tr = Arc::new(tr);
    let id = Id::new([7; 32]);
    let decision = SigningDecision {
        batch: BatchContext {
            attempt: AttemptContext {
                order: OrderContext {
                    version: 21,
                    chain_id: "online-test".into(),
                    key_slot: ThresholdKeySlot::Ica,
                    key_id: Id::new(
                        hash("IssuerKey", &serde_bytes::Bytes::new(&tr.pk_bytes)).unwrap(),
                    ),
                    call_id: 1,
                    enqueued_height: 1,
                    expires_at_height: 151,
                    request_digest: id,
                },
                exec_epoch: 1,
                roster_root: id,
                attempt: 0,
                authorization_id: id,
                policy_version: 21,
            },
            bundle_id: 1,
            manifest_root: id,
            batch_idx: 0,
            slot_indices: vec![0],
            mpc_material_root: id,
        },
        senders: ids.clone(),
        participants: ids.clone(),
        headers: BTreeMap::new(),
        ready_root: id,
        previous_result_digest: id,
    };
    validate_signing_input(&decision, &tr).unwrap();
    for slots in [vec![], vec![0, 0], vec![1, 0], vec![16], (0..5).collect()] {
        let mut corrupt = decision.clone();
        corrupt.batch.slot_indices = slots;
        assert!(validate_signing_input(&corrupt, &tr).is_err());
    }
    let mut bad_key = decision.clone();
    bad_key.batch.attempt.order.key_id = id;
    assert!(validate_signing_input(&bad_key, &tr).is_err());
    let mut inconsistent = (*tr).clone();
    inconsistent.tr[0] ^= 1;
    assert!(validate_signing_input(&decision, &inconsistent).is_err());
    let session = hash("SigningDecision", &decision).unwrap();
    let (channels, receivers): (Vec<_>, Vec<_>) = (0..9).map(|_| channel()).unzip();
    let barrier = Arc::new(Barrier::new(9));
    let mut pks = BTreeMap::new();
    let mut sks = Vec::new();
    for &i in &ids {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[i as u8; 32]);
        pks.insert(i, pk.into_bytes());
        sks.push(Zeroizing::new(sk.into_bytes()));
    }
    let mut threads = Vec::new();
    for ((i, rx), sk) in ids.into_iter().zip(receivers).zip(sks) {
        let link = super::tests::Link {
            channels: channels.clone(),
            rx,
            barrier: barrier.clone(),
        };
        let mut p = LocalMpcParticipant::new(i, 4, session, pks.clone(), sk, link).unwrap();
        let input = Zeroizing::new(vec![inputs[&i]
            .iter()
            .flat_map(|x| x.0.map(|v| v as u64))
            .collect()]);
        let tr = Arc::clone(&tr);
        let decision = decision.clone();
        threads.push(std::thread::spawn(move || {
            let mut inv = Inventory::initialize(&mut p).unwrap();
            let plan = ResourcePlan::for_batch(1, 32).unwrap();
            let mut shared_rng = ChaCha20Rng::seed_from_u64(71);
            let alpha = *inv.alpha;
            for _ in 0..plan.input_masks {
                inv.masks.push_back(Auth::public(
                    alpha,
                    Fq6::from_base(shared_rng.random_range(0..Q_MLDSA)),
                ));
            }
            let boundary = [
                0,
                1,
                GAMMA2 - 1,
                GAMMA2,
                GAMMA2 + 1,
                3 * GAMMA2,
                3 * GAMMA2 + 1,
                Q - 1 - GAMMA2,
                Q - GAMMA2,
                Q - 1,
            ];
            let boundary_words = boundary.map(|x| Auth::public(alpha, Fq6::at(x as u32)));
            let observed = high_bits_words(&mut p, &boundary_words).unwrap();
            assert_eq!(observed, boundary.map(|x| decompose(x).0 as u8));

            let start = std::time::Instant::now();
            let before = p.round;
            let log = p.record_broadcasts();
            let checked = check_batch(&mut p, &mut inv, &decision, &tr, msg, b"", &[w1], input);
            let frames = log.take();
            assert!(!frames.is_empty());
            assert!(frames.iter().all(|row| *row.decision == session && row.verify(&p.keys[&row.sender]).is_ok()));
            if let Some(reason) = expected_abort {
                assert_eq!(checked.err().as_deref(), Some(reason));
                assert!(p.failed);
                return None;
            }
            let winner = checked.unwrap().expect("accepting test vector");
            assert_eq!(winner.slot, 0);
            assert!(winner.check_context(&tr, b"changed", b"").is_err());
            assert!(winner.check_context(&tr, msg, b"x").is_err());
            assert!(winner.check_context(&tr, msg, &[0; 256]).is_err());
            assert!(inv.masks.is_empty());
            let check_rounds = p.round - before;
            assert!(
                check_rounds < 256,
                "TS-03: unified bitsliced check_batch must run in < 256 rounds (was 555+ per slot), got {check_rounds}"
            );
            let vote =
                sign_threshold_vote(i, "OpenWinner", &winner.digest().unwrap(), &p.sk).unwrap();
            let permits = p.all(Binary::DOMAIN, 7, &vote).unwrap();
            let votes = p
                .ids
                .iter()
                .copied()
                .zip(
                    permits
                        .iter()
                        .map(|v| serde_bytes::ByteBuf::from(v.to_vec())),
                )
                .collect();
            let out =
                release_winner(&mut p, inv, winner, &votes, &tr, msg, b"", |_| Ok(())).unwrap();
            assert!(p.failed);
            if i == 1 {
                eprintln!(
                    "nine-party unified online vector: {} exchanges, {:?}",
                    p.round - before,
                    start.elapsed()
                );
            }
            assert!(release_gate_accepts(&tr, msg, b"", &out.signature));
            Some(out.signature)
        }));
    }
    let signatures: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    assert!(signatures.windows(2).all(|p| p[0] == p[1]));
}

#[test]
fn high_bits_correction_matches_every_fips_residue() {
    for x in 0..Q {
        let u = x + GAMMA2 - 1;
        let h = u >> 19;
        let carry = (((u >> 9) & 1023) + h + 1) >> 10;
        assert_eq!((h + carry) & 15, decompose(x).0);
    }
}

#[test]
fn extraction_clears_live_inventory_storage() {
    let mut a = Auth {
        x: Binary(12),
        mac: Binary(99),
    };
    let value = a.extract();
    assert!(value.x == Binary(12) && value.mac == Binary(99));
    assert!(a.x == Binary(0) && a.mac == Binary(0));
}

#[test]
fn release_mismatch_poisons_before_permit_or_io() {
    struct NoIo;
    impl MpcTransport for NoIo {
        fn exchange(&mut self, _: Vec<Packet>) -> Result<Vec<Packet>, String> {
            panic!("unexpected wire output")
        }
    }
    let mut rng = ChaCha20Rng::seed_from_u64(54);
    let (tr, _) = qtn_core::dkg::run_distributed_keygen("context-test", 9, 13, &mut rng);
    let session = [1; 32];
    let mut p = LocalMpcParticipant::new(
        1,
        4,
        session,
        (1..=9).map(|i| (i, [1; PK_BYTES])).collect(),
        Zeroizing::new([0; 4032]),
        NoIo,
    )
    .unwrap();
    let inventory = || Inventory {
        session,
        started: true,
        alpha: Zeroizing::new(Fq6::ZERO),
        blind: Zeroizing::new(Fq6::ZERO),
        z0_2d: Zeroizing::new(Fq6::ZERO),
        masks: VecDeque::new(),
    };
    let high = [0; W1_BYTES];
    let challenge = compute_c_tilde(&compute_mu(&tr.tr, b"authorized", b""), &high);
    let c = sample_in_ball(&challenge);
    let root = Id::new(p.transcript());
    let winner = || Winner {
        evaluated_slots: 1,
        slot: 0,
        decision: Id::new(session),
        checks_root: root,
        high,
        z: Vec::new(),
        challenge,
        ct: std::array::from_fn(|i| poly_mul(&c, &tr.t_full[i])),
        ct0: std::array::from_fn(|i| poly_mul(&c, &tr.t0[i])),
    };
    let err = release_winner(
        &mut p,
        inventory(),
        winner(),
        &Votes::new(),
        &tr,
        b"changed",
        b"",
        |_| panic!("unexpected barrier"),
    )
    .err()
    .unwrap();
    assert!(err.contains("mismatch"));
    assert!(p.failed);
    assert_eq!(p.round, 0);
    let err = release_winner(
        &mut p,
        inventory(),
        winner(),
        &Votes::new(),
        &tr,
        b"authorized",
        b"",
        |_| panic!("unexpected barrier"),
    )
    .err()
    .unwrap();
    assert!(err.contains("aborted"));
}
