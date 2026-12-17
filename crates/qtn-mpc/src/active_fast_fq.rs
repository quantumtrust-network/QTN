//! Fast honest-majority (`t >= 2f + 1`) active-secure `F_q` / `Fq6` primitives
//! for threshold ML-DSA-65 input mask preparation, KOS19 openings and winner release:
//! - PRSS + Vandermonde extraction for `F_q` masks and double-random `(r_f, r_{2f})` `Fq6` pairs,
//! - Multi-king DN07 multiplication with transcript-bound echo against king equivocation,
//! - Single batched RS degree-`<= f` check + fixed-`alpha` Schwartz-Zippel MAC check (`2^-138`),
//! - Canonical 3-byte `F_q` base-field openings and rushing-proof commit-and-reveal degree-`2f` openings.

use super::*;
use qtn_zk::field_ext::lagrange_weights_at;
use sha3::{Digest, Sha3_256};

/// One dealer's `(r_deg, z0_2d)` evaluations for a single peer in a `KOS19` check.
pub(crate) const KOS_BLIND_BYTES: usize = 2 * Fq6::SIZE;

const PHASE_OPEN_BASE_FQ: u8 = 14;
const PHASE_OPEN2D_COMMIT: u8 = 15;
const PHASE_OPEN2D_REVEAL: u8 = 16;
const PHASE_PRSS_DEAL: u8 = 17;
const PHASE_DN07_TO_KINGS: u8 = 18;
const PHASE_DN07_FROM_KINGS: u8 = 19;
const PHASE_KOS_DEG_AND_COMMIT: u8 = 22;
const PHASE_KOS_DELTA_AND_REVEAL: u8 = 23;

#[inline]
pub(crate) fn write_fq(x: u64, out: &mut Vec<u8>) {
    // Clamp noncanonical values to Q_MLDSA so decoding always rejects them.
    out.extend_from_slice(&x.min(Q_MLDSA).to_be_bytes()[5..]);
}

#[inline]
pub(crate) fn read_fq(b: &[u8]) -> Result<u64, String> {
    if b.len() != 3 {
        return Err("bad Fq length".into());
    }
    let v = u64::from(u32::from_be_bytes([0, b[0], b[1], b[2]]));
    if v >= Q_MLDSA {
        return Err("noncanonical Fq scalar".into());
    }
    Ok(v)
}

#[inline]
pub(crate) fn fq6_scale_u64(v: Fq6, s: u64) -> Fq6 {
    debug_assert!(s < Q_MLDSA);
    Fq6(v.0.map(|x| (x * s) % Q_MLDSA))
}

fn split_prss_basis_and_rest(m: usize, dealer_idx: usize, deg: usize) -> (Vec<usize>, Vec<usize>) {
    assert!(deg < m);
    let mut basis = Vec::with_capacity(deg);
    let mut rest = Vec::with_capacity(m - 1 - deg);
    for p in 0..m {
        if p == dealer_idx {
            continue;
        }
        if basis.len() < deg {
            basis.push(p);
        } else {
            rest.push(p);
        }
    }
    (basis, rest)
}

fn vandermonde_matrix(rows: usize, cols: usize) -> Vec<Vec<u64>> {
    let mut mat = vec![vec![0u64; cols]; rows];
    for c in 0..cols {
        let x = (c as u64 + 1) % Q_MLDSA;
        let mut pow = 1u64;
        for row in &mut mat {
            row[c] = pow;
            pow = (pow * x) % Q_MLDSA;
        }
    }
    mat
}

fn rs_check_and_eval_fq_slices(
    ids: &[u32],
    f: usize,
    points: &[&[u8]],
    count: usize,
) -> Result<Zeroizing<Vec<u64>>, String> {
    let n = ids.len();
    if points.len() != n || points.iter().any(|p| p.len() != 3 * count) {
        return Err("wrong base-field opening length".into());
    }
    let basis = &ids[..=f];
    let check_rows: Vec<Vec<u64>> = ids[f + 1..]
        .iter()
        .map(|&x| lagrange_weights_at(basis, x, Q_MLDSA))
        .collect::<Result<_, _>>()?;
    let zero_row = lagrange_weights_at(basis, 0, Q_MLDSA)?;
    let mut out = Zeroizing::new(Vec::with_capacity(count));
    let mut line = Zeroizing::new(vec![0u64; n]);
    let mut valid = true;
    for i in 0..count {
        let off = 3 * i;
        for (dst, p) in line.iter_mut().zip(points) {
            *dst = read_fq(&p[off..off + 3])?;
        }
        for (row, &expected) in check_rows.iter().zip(&line[f + 1..]) {
            let acc: u64 = row
                .iter()
                .zip(line.iter())
                .map(|(&w, &v)| w * v)
                .sum::<u64>()
                % Q_MLDSA;
            valid &= acc == expected;
        }
        let val: u64 = zero_row
            .iter()
            .zip(line.iter())
            .map(|(&w, &v)| w * v)
            .sum::<u64>()
            % Q_MLDSA;
        out.push(val);
    }
    if !valid {
        return Err("inconsistent degree-d opening".into());
    }
    Ok(out)
}

fn rs_check_and_eval_fq6_one(ids: &[u32], f: usize, vals: &[Fq6]) -> Result<Fq6, String> {
    let basis = &ids[..=f];
    let check_rows: Vec<Vec<u64>> = ids[f + 1..]
        .iter()
        .map(|&x| lagrange_weights_at(basis, x, Q_MLDSA))
        .collect::<Result<_, _>>()?;
    let zero_row = lagrange_weights_at(basis, 0, Q_MLDSA)?;
    let eval = |row: &[u64]| -> Fq6 {
        let mut acc = [0u64; 6];
        for (&w, v) in row.iter().zip(vals.iter()) {
            for k in 0..6 {
                acc[k] += w * v.0[k];
            }
        }
        Fq6(acc.map(|x| x % Q_MLDSA))
    };
    let mut valid = true;
    for (row, &expected) in check_rows.iter().zip(&vals[f + 1..]) {
        valid &= eval(row) == expected;
    }
    if !valid {
        return Err("inconsistent degree-d opening".into());
    }
    Ok(eval(&zero_row))
}

fn eval_degree_2d_fq6_with_weights(
    vals: &[Fq6],
    basis_len: usize,
    check_rows: &[Vec<u64>],
    zero_row: &[u64],
) -> Result<Fq6, String> {
    let eval = |row: &[u64]| -> Fq6 {
        let mut acc = [0u64; 6];
        for (&w, v) in row.iter().zip(vals.iter()) {
            for k in 0..6 {
                acc[k] += w * v.0[k];
            }
        }
        Fq6(acc.map(|x| x % Q_MLDSA))
    };
    for (row, &expected) in check_rows.iter().zip(&vals[basis_len..]) {
        if eval(row) != expected {
            return Err("inconsistent degree-2d Fq6 opening".into());
        }
    }
    Ok(eval(zero_row))
}

fn eval_degree_2d_fq6(ids: &[u32], f: usize, vals: &[Fq6]) -> Result<Fq6, String> {
    let basis_len = 2 * f + 1;
    let basis = &ids[..basis_len];
    let check_rows: Vec<Vec<u64>> = ids[basis_len..]
        .iter()
        .map(|&x| lagrange_weights_at(basis, x, Q_MLDSA))
        .collect::<Result<_, _>>()?;
    let zero_row = lagrange_weights_at(basis, 0, Q_MLDSA)?;
    eval_degree_2d_fq6_with_weights(vals, basis_len, &check_rows, &zero_row)
}

impl<T: MpcTransport> LocalMpcParticipant<T> {
    /// Opens canonical base-field `F_q` shares using 3 bytes/element with RS degree-`<= f` checks.
    pub(crate) fn open_base_fq(&mut self, shares: &[u64]) -> Result<Zeroizing<Vec<u64>>, String> {
        Ok(self.open_base_fq_with_trailer(shares, &[])?.0)
    }

    /// [`Self::open_base_fq`] that appends `trailer` (at most 1 KiB) to this party's last chunk
    /// and returns every party's trailer in roster order (none when `trailer` is empty).
    fn open_base_fq_with_trailer(
        &mut self,
        shares: &[u64],
        trailer: &[u8],
    ) -> Result<(Zeroizing<Vec<u64>>, Vec<Vec<u8>>), String> {
        if shares.is_empty() || shares.iter().any(|&x| x >= Q_MLDSA) || trailer.len() > 1024 {
            return Err("invalid base-field opening input".into());
        }
        let chunk_len = (256 * 1024 - trailer.len()) / 3;
        let last = (shares.len() - 1) / chunk_len;
        let mut out = Zeroizing::new(Vec::with_capacity(shares.len()));
        let mut trailers = Vec::new();
        for (i, chunk) in shares.chunks(chunk_len).enumerate() {
            let extra = if i == last { trailer } else { &[] };
            let data_len = 3 * chunk.len();
            let mut bytes = Zeroizing::new(Vec::with_capacity(data_len + extra.len()));
            for &v in chunk {
                write_fq(v, &mut bytes);
            }
            bytes.extend_from_slice(extra);
            let points = self.broadcast_phased(Fq6::DOMAIN, PHASE_OPEN_BASE_FQ, &bytes)?;
            self.failed = true;
            if points.iter().any(|p| p.len() != bytes.len()) {
                return Err("wrong base-field opening length".into());
            }
            let slices: Vec<&[u8]> = points.iter().map(|p| &p[..data_len]).collect();
            let opened = rs_check_and_eval_fq_slices(&self.ids, self.f, &slices, chunk.len())?;
            out.extend_from_slice(&opened);
            if !extra.is_empty() {
                trailers = points.iter().map(|p| p[data_len..].to_vec()).collect();
            }
            self.failed = false;
        }
        Ok((out, trailers))
    }

    /// Rushing-proof 2-round commit-and-reveal opening of a degree-`<= 2f` `Fq6` sharing.
    pub(crate) fn commit_and_open_degree_2d_fq6(&mut self, share: Fq6) -> Result<Fq6, String> {
        let old_root = self.root;
        let mut my_bytes = Zeroizing::new(Vec::with_capacity(Fq6::SIZE));
        share.write(&mut my_bytes);
        let my_com = hash(
            "MpcOpen2dCommit",
            &(Bytes::new(&old_root), self.id, Bytes::new(&my_bytes)),
        )?;
        let commits = self.broadcast_phased(Fq6::DOMAIN, PHASE_OPEN2D_COMMIT, &my_com)?;
        let reveals = self.broadcast_phased(Fq6::DOMAIN, PHASE_OPEN2D_REVEAL, &my_bytes)?;
        self.failed = true;
        let mut vals = Zeroizing::new(Vec::with_capacity(self.ids.len()));
        for ((&peer_id, com), rev) in self.ids.iter().zip(&commits).zip(&reveals) {
            if com.len() != 32 || rev.len() != Fq6::SIZE {
                return Err("invalid degree-2d commit or reveal length".into());
            }
            let expected = hash(
                "MpcOpen2dCommit",
                &(Bytes::new(&old_root), peer_id, Bytes::new(rev)),
            )?;
            if com.as_slice() != expected {
                return Err(format!("bad degree-2d commitment opening from peer {peer_id}"));
            }
            vals.push(Fq6::read(rev)?);
        }
        let val = eval_degree_2d_fq6(&self.ids, self.f, &vals)?;
        self.failed = false;
        Ok(val)
    }

    /// Opens base-field `Auth<Fq6>` shares (3 B/elem) and checks their `Fq6` SPDZ MACs in 4 rounds
    /// total (1 base open carrying the coin commitment + 1 coin reveal + 2 rushing-proof
    /// commit-and-reveal degree-`2f` check) using a pre-staged degree-`<= f` `blind` and
    /// degree-`<= 2f` zero share `z0_2d`. The MAC shares and the RS-checked opening are fixed
    /// before the coin is revealed, so committing alongside the opening keeps the challenge fresh.
    pub(crate) fn checked_open_base_fq_with_blind(
        &mut self,
        alpha: Fq6,
        blind: Fq6,
        z0_2d: Fq6,
        values: &[Auth<Fq6>],
    ) -> Result<Zeroizing<Vec<u64>>, String> {
        if values.is_empty() {
            return Err("empty opening".into());
        }
        let mut points = Zeroizing::new(Vec::with_capacity(values.len()));
        for v in values {
            if v.x.0[1..] != [0; 5] || v.x.0[0] >= Q_MLDSA {
                self.failed = true;
                return Err("non-prime-field response".into());
            }
            points.push(v.x.0[0]);
        }
        let (pending_coin, my_coin_commit) = self.coin_commit()?;
        let (public, coin_commits) = self.open_base_fq_with_trailer(&points, &my_coin_commit)?;
        let result: Result<(), String> = (|| {
            let mut coin = self.coin_reveal(Fq6::DOMAIN, pending_coin, &coin_commits)?;
            let mut sum = Zeroizing::new(Fq6::ZERO);
            for (v, &x) in values.iter().zip(public.iter()) {
                let res = v.mac.sub(fq6_scale_u64(alpha, x));
                *sum = sum.add(Fq6::sample(&mut coin).mul(res));
            }
            let masked_2f = sum.mul(blind).add(z0_2d);
            if self.commit_and_open_degree_2d_fq6(masked_2f)? != Fq6::ZERO {
                return Err("MAC check failed".into());
            }
            Ok(())
        })();
        if result.is_err() {
            self.failed = true;
        }
        result?;
        Ok(public)
    }

    /// The first `f + 1` parties deal one `KOS19` check's `deg <= f` random mask `r_deg` and
    /// degree-`2f` zero sharing `z0_2d`. A dealer gets the `KOS_BLIND_BYTES` evaluations for
    /// every roster position, everyone else `None`. The rows ride on an existing dealing
    /// exchange, and each receiver sums the dealers' rows addressed to it.
    pub(crate) fn kos_blind_rows(&mut self) -> Result<Option<Vec<Zeroizing<Vec<u8>>>>, String> {
        if self.participant_index()? > self.f {
            return Ok(None);
        }
        let mut deg_coeffs = Zeroizing::new(vec![Fq6::ZERO; self.f + 1]);
        for c in deg_coeffs.iter_mut() {
            *c = Fq6::sample(&mut self.rng);
        }
        let mut z0_coeffs = Zeroizing::new(vec![Fq6::ZERO; 2 * self.f + 1]);
        for c in &mut z0_coeffs[1..] {
            *c = Fq6::sample(&mut self.rng);
        }
        let rows = self
            .ids
            .iter()
            .map(|&peer_id| {
                let mut buf = Zeroizing::new(Vec::with_capacity(KOS_BLIND_BYTES));
                evaluate(&deg_coeffs, peer_id).write(&mut buf);
                evaluate(&z0_coeffs, peer_id).write(&mut buf);
                buf
            })
            .collect();
        Ok(Some(rows))
    }

    /// Opens `deg_acc` (18 B `Fq6`) + `kos_sums` (3 B `F_q` each) while piggybacking the 32 B
    /// rushing-proof commitment to `bool_acc` in one broadcast round.
    pub(crate) fn open_kos_deg_and_commit_bool(
        &mut self,
        deg_acc: Fq6,
        kos_sums: &[u64],
        bool_acc: Fq6,
    ) -> Result<(Vec<u64>, Hash, Vec<Vec<u8>>), String> {
        let payload_len = Fq6::SIZE + 3 * kos_sums.len() + 32;
        if payload_len > 256 * 1024 || kos_sums.iter().any(|&v| v >= Q_MLDSA) {
            return Err("invalid KOS opening payload".into());
        }
        let old_root = self.root;
        let mut bool_bytes = Zeroizing::new(Vec::with_capacity(Fq6::SIZE));
        bool_acc.write(&mut bool_bytes);
        let bool_com = hash(
            "MpcOpen2dCommit",
            &(Bytes::new(&old_root), self.id, Bytes::new(&bool_bytes)),
        )?;
        let mut payload = Zeroizing::new(Vec::with_capacity(payload_len));
        deg_acc.write(&mut payload);
        for &v in kos_sums {
            write_fq(v, &mut payload);
        }
        payload.extend_from_slice(&bool_com);

        let rows = self.broadcast_phased(Fq6::DOMAIN, PHASE_KOS_DEG_AND_COMMIT, &payload)?;
        self.failed = true;
        if rows.iter().any(|r| r.len() != payload_len) {
            return Err("wrong KOS opening length".into());
        }
        let mut deg_vals = Zeroizing::new(Vec::with_capacity(self.ids.len()));
        let mut kos_slices = Vec::with_capacity(self.ids.len());
        let mut peer_commits = Vec::with_capacity(self.ids.len());
        let kos_end = Fq6::SIZE + 3 * kos_sums.len();
        for row in &rows {
            deg_vals.push(Fq6::read(&row[..Fq6::SIZE])?);
            kos_slices.push(&row[Fq6::SIZE..kos_end]);
            peer_commits.push(row[kos_end..].to_vec());
        }
        let _deg_opened = rs_check_and_eval_fq6_one(&self.ids, self.f, &deg_vals)?;
        let kos_opened = rs_check_and_eval_fq_slices(&self.ids, self.f, &kos_slices, kos_sums.len())?;
        self.failed = false;
        Ok((kos_opened.to_vec(), old_root, peer_commits))
    }

    /// Opens base-field `delta_shares` (3 B/elem) while piggybacking the `bool_acc` reveal on
    /// the first chunk, checking commitment + degree-`2f` zero test before returning deltas.
    pub(crate) fn open_deltas_and_verify_bool(
        &mut self,
        delta_shares: &[u64],
        bool_acc: Fq6,
        old_root: &Hash,
        peer_commits: &[Vec<u8>],
    ) -> Result<Vec<u32>, String> {
        if delta_shares.is_empty()
            || delta_shares.iter().any(|&v| v >= Q_MLDSA)
            || peer_commits.len() != self.ids.len()
        {
            return Err("invalid delta opening input".into());
        }
        const DELTA_CHUNK: usize = (256 * 1024 - Fq6::SIZE) / 3;
        let mut out = Vec::with_capacity(delta_shares.len());
        for (chunk_idx, chunk) in delta_shares.chunks(DELTA_CHUNK).enumerate() {
            let with_bool = chunk_idx == 0;
            let extra = if with_bool { Fq6::SIZE } else { 0 };
            let mut payload = Zeroizing::new(Vec::with_capacity(3 * chunk.len() + extra));
            for &v in chunk {
                write_fq(v, &mut payload);
            }
            if with_bool {
                bool_acc.write(&mut payload);
            }
            let rows = self.broadcast_phased(Fq6::DOMAIN, PHASE_KOS_DELTA_AND_REVEAL, &payload)?;
            self.failed = true;
            if rows.iter().any(|r| r.len() != payload.len()) {
                return Err("wrong delta opening length".into());
            }
            let data_end = 3 * chunk.len();
            if with_bool {
                let mut bool_vals = Zeroizing::new(Vec::with_capacity(self.ids.len()));
                for ((&peer_id, com), row) in self.ids.iter().zip(peer_commits).zip(&rows) {
                    let rev = &row[data_end..];
                    let expected = hash(
                        "MpcOpen2dCommit",
                        &(Bytes::new(old_root), peer_id, Bytes::new(rev)),
                    )?;
                    if com.as_slice() != expected {
                        return Err(format!("bad KOS bool commit from peer {peer_id}"));
                    }
                    bool_vals.push(Fq6::read(rev)?);
                }
                let phi_zero = eval_degree_2d_fq6(&self.ids, self.f, &bool_vals)?;
                if phi_zero != Fq6::ZERO {
                    return Err("KOS19_ARITH_BOOLEANITY_SACRIFICE_FAILED".into());
                }
            }
            let slices: Vec<&[u8]> = rows.iter().map(|r| &r[..data_end]).collect();
            let opened = rs_check_and_eval_fq_slices(&self.ids, self.f, &slices, chunk.len())?;
            out.extend(opened.iter().map(|&v| v as u32));
            self.failed = false;
        }
        Ok(out)
    }

    /// Honest-majority PRSS + multi-king DN07 + single batched fixed-`alpha` MAC check.
    ///
    /// When `existing_alpha` is `None`, jointly generates `(alpha, blind, z0_2d)` plus `count`
    /// authenticated base-field `F_q` masks (`Auth<Fq6>` with `x ∈ F_q`, `mac = alpha * x ∈ Fq6`)
    /// in 6 exchanges (3 exchanges when `count == 0`).
    /// When `existing_alpha` is `Some(alpha)`, generates `count` authenticated base-field masks
    /// under `alpha` in 6 exchanges. The challenge coin is committed in the first dealing
    /// exchange and revealed only after every share and king output is fixed.
    pub(crate) fn prepare_base_fq_masks(
        &mut self,
        existing_alpha: Option<Fq6>,
        count: usize,
    ) -> Result<(Fq6, Fq6, Fq6, Vec<Auth<Fq6>>), String> {
        let t = self.ids.len();
        let f = self.f;
        let k = t.checked_sub(f).ok_or("invalid honest-majority threshold")?;
        if t < 2 * f + 1 || k == 0 {
            return Err("honest majority required".into());
        }
        let my_idx = self.participant_index()?;
        let init_mode = existing_alpha.is_none();
        let n_ext_solo = if init_mode { 4 } else { 2 };
        let n_dr = if count > 0 { count + 1 } else { 0 };
        let k_base = count.div_ceil(k);
        let k_ext = (n_ext_solo + n_dr).div_ceil(k);
        let vand = vandermonde_matrix(k, t);

        let (my_basis_f, my_rest_f) = split_prss_basis_and_rest(t, my_idx, f);
        let (my_basis_2f, my_rest_2f) = split_prss_basis_and_rest(t, my_idx, 2 * f);

        // Precompute our dealer Lagrange weights for PRSS encoding.
        let mut xs_f = Vec::with_capacity(f + 1);
        xs_f.push(0u32);
        for &bp in &my_basis_f {
            xs_f.push(self.ids[bp]);
        }
        let w_self_f = lagrange_weights_at(&xs_f, self.ids[my_idx], Q_MLDSA)?;
        let w_rest_f: Vec<(usize, Vec<u64>)> = my_rest_f
            .iter()
            .map(|&tp| Ok::<_, String>((tp, lagrange_weights_at(&xs_f, self.ids[tp], Q_MLDSA)?)))
            .collect::<Result<_, _>>()?;

        let mut xs_2f = Vec::with_capacity(2 * f + 1);
        xs_2f.push(self.ids[my_idx]);
        for &bp in &my_basis_2f {
            xs_2f.push(self.ids[bp]);
        }
        let w0_2f = lagrange_weights_at(&xs_2f, 0, Q_MLDSA)?;
        let w_rest_2f: Vec<(usize, Vec<u64>)> = my_rest_2f
            .iter()
            .map(|&tp| Ok::<_, String>((tp, lagrange_weights_at(&xs_2f, self.ids[tp], Q_MLDSA)?)))
            .collect::<Result<_, _>>()?;

        // The 256-byte margin covers three PRSS seeds, the `z0_2d` share and the coin commitment.
        let bytes_per_k = 3 + 18 + if my_rest_2f.is_empty() { 0 } else { 18 };
        let max_k_chunk = ((256 * 1024 - 256) / bytes_per_k).max(1);
        let total_k = k_base.max(k_ext);

        let mut xs = Zeroizing::new(Vec::with_capacity(count));
        let mut ext_f = Zeroizing::new(Vec::with_capacity(n_ext_solo + n_dr));
        let mut ext_2f = Zeroizing::new(Vec::with_capacity(n_ext_solo + n_dr));
        let mut z0_2d = Fq6::ZERO;
        let (pending_coin, my_coin_commit) = self.coin_commit()?;
        let mut coin_commits: Vec<Vec<u8>> = Vec::with_capacity(t);

        let mut c_start = 0usize;
        while c_start < total_k {
            let cb = k_base.saturating_sub(c_start).min(max_k_chunk);
            let ce = k_ext.saturating_sub(c_start).min(max_k_chunk);
            let first_chunk = c_start == 0;
            let include_z0 = init_mode && first_chunk;
            let mut out: Vec<Zeroizing<Vec<u8>>> = (0..t)
                .map(|_| Zeroizing::new(Vec::new()))
                .collect();

            // 1a. Deal `cb` base-field F_q degree-f shares via PRSS.
            let mut my_base_self = Zeroizing::new(vec![0u64; cb]);
            if cb > 0 {
                let mut secrets = Zeroizing::new(vec![0u64; cb]);
                for s in secrets.iter_mut() {
                    *s = self.rng.random_range(0..Q_MLDSA);
                }
                let mut basis_evals: Vec<Zeroizing<Vec<u64>>> = Vec::with_capacity(f);
                for &bp in &my_basis_f {
                    let seed: [u8; 32] = self.rng.random();
                    out[bp].extend_from_slice(&seed);
                    let mut prng = ChaCha20Rng::from_seed(seed);
                    let mut ev = Zeroizing::new(vec![0u64; cb]);
                    for v in ev.iter_mut() {
                        *v = prng.random_range(0..Q_MLDSA);
                    }
                    basis_evals.push(ev);
                }
                for j in 0..cb {
                    let mut acc = w_self_f[0] * secrets[j];
                    for b in 0..f {
                        acc += w_self_f[1 + b] * basis_evals[b][j];
                    }
                    my_base_self[j] = acc % Q_MLDSA;
                }
                for (tp, w_tp) in &w_rest_f {
                    let dst = &mut out[*tp];
                    dst.reserve(3 * cb);
                    for j in 0..cb {
                        let mut acc = w_tp[0] * secrets[j];
                        for b in 0..f {
                            acc += w_tp[1 + b] * basis_evals[b][j];
                        }
                        write_fq(acc % Q_MLDSA, dst);
                    }
                }
            }

            // 1b. Deal `ce` double-random Fq6 pairs (degree 2f + degree f sharing the same secret) via PRSS.
            let mut my_ext_2f_self = Zeroizing::new(vec![Fq6::ZERO; ce]);
            let mut my_ext_f_self = Zeroizing::new(vec![Fq6::ZERO; ce]);
            if ce > 0 {
                for v in my_ext_2f_self.iter_mut() {
                    *v = Fq6::sample(&mut self.rng);
                }
                let mut basis_2f_evals: Vec<Zeroizing<Vec<Fq6>>> = Vec::with_capacity(2 * f);
                for &bp in &my_basis_2f {
                    let seed: [u8; 32] = self.rng.random();
                    out[bp].extend_from_slice(&seed);
                    let mut prng = ChaCha20Rng::from_seed(seed);
                    let mut ev = Zeroizing::new(vec![Fq6::ZERO; ce]);
                    for v in ev.iter_mut() {
                        *v = Fq6::sample(&mut prng);
                    }
                    basis_2f_evals.push(ev);
                }
                let mut secrets = Zeroizing::new(vec![Fq6::ZERO; ce]);
                for j in 0..ce {
                    let mut acc = [0u64; 6];
                    for c in 0..6 {
                        acc[c] = w0_2f[0] * my_ext_2f_self[j].0[c];
                    }
                    for b in 0..2 * f {
                        let w = w0_2f[1 + b];
                        let src = &basis_2f_evals[b][j].0;
                        for c in 0..6 {
                            acc[c] += w * src[c];
                        }
                    }
                    secrets[j] = Fq6(acc.map(|x| x % Q_MLDSA));
                }
                for (tp, w_tp) in &w_rest_2f {
                    let dst = &mut out[*tp];
                    dst.reserve(Fq6::SIZE * ce);
                    for j in 0..ce {
                        let mut acc = [0u64; 6];
                        for c in 0..6 {
                            acc[c] = w_tp[0] * my_ext_2f_self[j].0[c];
                        }
                        for b in 0..2 * f {
                            let w = w_tp[1 + b];
                            let src = &basis_2f_evals[b][j].0;
                            for c in 0..6 {
                                acc[c] += w * src[c];
                            }
                        }
                        Fq6(acc.map(|x| x % Q_MLDSA)).write(dst);
                    }
                }
                drop(basis_2f_evals);

                let mut basis_f_evals: Vec<Zeroizing<Vec<Fq6>>> = Vec::with_capacity(f);
                for &bp in &my_basis_f {
                    let seed: [u8; 32] = self.rng.random();
                    out[bp].extend_from_slice(&seed);
                    let mut prng = ChaCha20Rng::from_seed(seed);
                    let mut ev = Zeroizing::new(vec![Fq6::ZERO; ce]);
                    for v in ev.iter_mut() {
                        *v = Fq6::sample(&mut prng);
                    }
                    basis_f_evals.push(ev);
                }
                for j in 0..ce {
                    let mut acc = [0u64; 6];
                    for c in 0..6 {
                        acc[c] = w_self_f[0] * secrets[j].0[c];
                    }
                    for b in 0..f {
                        let w = w_self_f[1 + b];
                        let src = &basis_f_evals[b][j].0;
                        for c in 0..6 {
                            acc[c] += w * src[c];
                        }
                    }
                    my_ext_f_self[j] = Fq6(acc.map(|x| x % Q_MLDSA));
                }
                for (tp, w_tp) in &w_rest_f {
                    let dst = &mut out[*tp];
                    dst.reserve(Fq6::SIZE * ce);
                    for j in 0..ce {
                        let mut acc = [0u64; 6];
                        for c in 0..6 {
                            acc[c] = w_tp[0] * secrets[j].0[c];
                        }
                        for b in 0..f {
                            let w = w_tp[1 + b];
                            let src = &basis_f_evals[b][j].0;
                            for c in 0..6 {
                                acc[c] += w * src[c];
                            }
                        }
                        Fq6(acc.map(|x| x % Q_MLDSA)).write(dst);
                    }
                }
            }

            // 1c. Piggyback the single degree-2f zero share `z0_2d` for release_winner.
            let mut my_z0_self = Fq6::ZERO;
            if include_z0 {
                if my_idx < f + 1 {
                    let mut coeffs = Zeroizing::new(vec![Fq6::ZERO; 2 * f + 1]);
                    for c in &mut coeffs[1..] {
                        *c = Fq6::sample(&mut self.rng);
                    }
                    for (p_idx, &peer_id) in self.ids.iter().enumerate() {
                        let v = evaluate(&coeffs, peer_id);
                        if p_idx == my_idx {
                            my_z0_self = v;
                        } else {
                            v.write(&mut out[p_idx]);
                        }
                    }
                } else {
                    for p_idx in 0..t {
                        if p_idx != my_idx {
                            Fq6::ZERO.write(&mut out[p_idx]);
                        }
                    }
                }
            }

            // 1d. Every party, including itself, gets the same coin commitment as a trailer.
            if first_chunk {
                for pkt in out.iter_mut() {
                    pkt.extend_from_slice(&my_coin_commit);
                }
            }

            // Round 1 exchange!
            let incoming = self.exchange(Fq6::DOMAIN, PHASE_PRSS_DEAL, out)?;
            self.failed = true;

            let mut dealt_base: Vec<Zeroizing<Vec<u64>>> = Vec::with_capacity(t);
            let mut dealt_ext_2f: Vec<Zeroizing<Vec<Fq6>>> = Vec::with_capacity(t);
            let mut dealt_ext_f: Vec<Zeroizing<Vec<Fq6>>> = Vec::with_capacity(t);

            for (d, full) in incoming.iter().enumerate() {
                let pkt = if first_chunk {
                    let body = full
                        .len()
                        .checked_sub(32)
                        .ok_or("missing PRSS coin commitment")?;
                    coin_commits.push(full[body..].to_vec());
                    &full[..body]
                } else {
                    &full[..]
                };
                if d == my_idx {
                    if !pkt.is_empty() {
                        return Err("unexpected self PRSS payload".into());
                    }
                    dealt_base.push(std::mem::take(&mut my_base_self));
                    dealt_ext_2f.push(std::mem::take(&mut my_ext_2f_self));
                    dealt_ext_f.push(std::mem::take(&mut my_ext_f_self));
                    if include_z0 && d < f + 1 {
                        z0_2d = z0_2d.add(my_z0_self);
                    }
                    continue;
                }
                let (d_basis_f, _) = split_prss_basis_and_rest(t, d, f);
                let (d_basis_2f, _) = split_prss_basis_and_rest(t, d, 2 * f);
                let in_basis_f = d_basis_f.contains(&my_idx);
                let in_basis_2f = d_basis_2f.contains(&my_idx);
                let mut off = 0usize;

                let base_row = if cb == 0 {
                    Zeroizing::new(Vec::new())
                } else if in_basis_f {
                    if off + 32 > pkt.len() {
                        return Err("truncated PRSS base seed".into());
                    }
                    let seed: [u8; 32] = pkt[off..off + 32].try_into().unwrap();
                    off += 32;
                    let mut prng = ChaCha20Rng::from_seed(seed);
                    let mut row = Zeroizing::new(vec![0u64; cb]);
                    for v in row.iter_mut() {
                        *v = prng.random_range(0..Q_MLDSA);
                    }
                    row
                } else {
                    if off + 3 * cb > pkt.len() {
                        return Err("truncated PRSS base slice".into());
                    }
                    let mut row = Zeroizing::new(Vec::with_capacity(cb));
                    for chunk in pkt[off..off + 3 * cb].chunks_exact(3) {
                        row.push(read_fq(chunk)?);
                    }
                    off += 3 * cb;
                    row
                };

                let (ext_2f_row, ext_f_row) = if ce == 0 {
                    (Zeroizing::new(Vec::new()), Zeroizing::new(Vec::new()))
                } else {
                    let row_2f = if in_basis_2f {
                        if off + 32 > pkt.len() {
                            return Err("truncated PRSS ext-2f seed".into());
                        }
                        let seed: [u8; 32] = pkt[off..off + 32].try_into().unwrap();
                        off += 32;
                        let mut prng = ChaCha20Rng::from_seed(seed);
                        let mut row = Zeroizing::new(vec![Fq6::ZERO; ce]);
                        for v in row.iter_mut() {
                            *v = Fq6::sample(&mut prng);
                        }
                        row
                    } else {
                        if off + Fq6::SIZE * ce > pkt.len() {
                            return Err("truncated PRSS ext-2f slice".into());
                        }
                        let mut row = Zeroizing::new(Vec::with_capacity(ce));
                        for chunk in pkt[off..off + Fq6::SIZE * ce].chunks_exact(Fq6::SIZE) {
                            row.push(Fq6::read(chunk)?);
                        }
                        off += Fq6::SIZE * ce;
                        row
                    };
                    let row_f = if in_basis_f {
                        if off + 32 > pkt.len() {
                            return Err("truncated PRSS ext-f seed".into());
                        }
                        let seed: [u8; 32] = pkt[off..off + 32].try_into().unwrap();
                        off += 32;
                        let mut prng = ChaCha20Rng::from_seed(seed);
                        let mut row = Zeroizing::new(vec![Fq6::ZERO; ce]);
                        for v in row.iter_mut() {
                            *v = Fq6::sample(&mut prng);
                        }
                        row
                    } else {
                        if off + Fq6::SIZE * ce > pkt.len() {
                            return Err("truncated PRSS ext-f slice".into());
                        }
                        let mut row = Zeroizing::new(Vec::with_capacity(ce));
                        for chunk in pkt[off..off + Fq6::SIZE * ce].chunks_exact(Fq6::SIZE) {
                            row.push(Fq6::read(chunk)?);
                        }
                        off += Fq6::SIZE * ce;
                        row
                    };
                    (row_2f, row_f)
                };

                if include_z0 {
                    if off + Fq6::SIZE > pkt.len() {
                        return Err("truncated PRSS z0_2d".into());
                    }
                    let z = Fq6::read(&pkt[off..off + Fq6::SIZE])?;
                    off += Fq6::SIZE;
                    if d < f + 1 {
                        z0_2d = z0_2d.add(z);
                    } else if z != Fq6::ZERO {
                        return Err("non-zero z0_2d from inactive dealer".into());
                    }
                }
                if off != pkt.len() {
                    return Err("trailing bytes in PRSS packet".into());
                }
                dealt_base.push(base_row);
                dealt_ext_2f.push(ext_2f_row);
                dealt_ext_f.push(ext_f_row);
            }

            // Vandermonde extraction (`t` dealers -> `k = t - f` uniform independent shares).
            for j in 0..cb {
                for row in &vand {
                    if xs.len() >= count {
                        break;
                    }
                    let mut acc = 0u64;
                    for d in 0..t {
                        acc += row[d] * dealt_base[d][j];
                    }
                    xs.push(acc % Q_MLDSA);
                }
            }
            let target_ext = n_ext_solo + n_dr;
            for j in 0..ce {
                for row in &vand {
                    if ext_f.len() >= target_ext {
                        break;
                    }
                    let mut acc_f = [0u64; 6];
                    let mut acc_2f = [0u64; 6];
                    for d in 0..t {
                        let w = row[d];
                        let vf = &dealt_ext_f[d][j].0;
                        let v2 = &dealt_ext_2f[d][j].0;
                        for c in 0..6 {
                            acc_f[c] += w * vf[c];
                            acc_2f[c] += w * v2[c];
                        }
                    }
                    ext_f.push(Fq6(acc_f.map(|x| x % Q_MLDSA)));
                    ext_2f.push(Fq6(acc_2f.map(|x| x % Q_MLDSA)));
                }
            }
            self.failed = false;
            c_start += max_k_chunk;
        }

        let (alpha, blind, r_deg, r_mac, dr_off) = if init_mode {
            (ext_f[0], ext_f[1], ext_f[2], ext_f[3], 4usize)
        } else {
            (existing_alpha.unwrap(), Fq6::ZERO, ext_f[0], ext_f[1], 2usize)
        };

        if count == 0 {
            // Round 2: reveal the coin committed in Round 1.
            let mut coin = self.coin_reveal(Fq6::DOMAIN, pending_coin, &coin_commits)?;
            let mut deg_acc = r_deg;
            if init_mode {
                let pa = Fq6::sample(&mut coin);
                let pb = Fq6::sample(&mut coin);
                deg_acc = deg_acc.add(pa.mul(alpha)).add(pb.mul(blind));
            }
            let _ = self.open(&[deg_acc])?;
            return Ok((alpha, blind, z0_2d, Vec::new()));
        }

        // Rounds 2 & 3: Multi-king DN07 multiplication for `alpha * xs[0..count]` and `alpha * r_mac`.
        let n_mul = count + 1;
        let r_f = &ext_f[dr_off..dr_off + n_mul];
        let r_2f = &ext_2f[dr_off..dr_off + n_mul];

        let mut m_local = Zeroizing::new(Vec::with_capacity(n_mul));
        for i in 0..count {
            m_local.push(fq6_scale_u64(alpha, xs[i]).add(r_2f[i]));
        }
        m_local.push(alpha.mul(r_mac).add(r_2f[count]));

        let basis_len = 2 * f + 1;
        let basis_2f = &self.ids[..basis_len];
        let check_rows_2f: Vec<Vec<u64>> = self.ids[basis_len..]
            .iter()
            .map(|&x| lagrange_weights_at(basis_2f, x, Q_MLDSA))
            .collect::<Result<_, _>>()?;
        let zero_row_2f = lagrange_weights_at(basis_2f, 0, Q_MLDSA)?;

        let max_stripe = (256 * 1024) / Fq6::SIZE;
        let max_batch_muls = max_stripe * t;
        let mut m_open = Zeroizing::new(vec![Fq6::ZERO; n_mul]);
        let mut echo_hasher = Sha3_256::new();

        for batch_off in (0..n_mul).step_by(max_batch_muls) {
            let batch_len = (n_mul - batch_off).min(max_batch_muls);
            let base = batch_len / t;
            let rem = batch_len % t;
            let stripe = |p: usize| -> (usize, usize) {
                let s = p * base + p.min(rem);
                let len = base + usize::from(p < rem);
                (batch_off + s, batch_off + s + len)
            };

            // Round 2: send each king its stripe of `m_local`.
            let mut to_kings: Vec<Zeroizing<Vec<u8>>> = (0..t)
                .map(|p| {
                    if p == my_idx {
                        Zeroizing::new(Vec::new())
                    } else {
                        let (s, e) = stripe(p);
                        let mut buf = Zeroizing::new(Vec::with_capacity((e - s) * Fq6::SIZE));
                        for &v in &m_local[s..e] {
                            v.write(&mut buf);
                        }
                        buf
                    }
                })
                .collect();
            let king_in = self.exchange(Fq6::DOMAIN, PHASE_DN07_TO_KINGS, std::mem::take(&mut to_kings))?;
            self.failed = true;

            let (my_s, my_e) = stripe(my_idx);
            let my_len = my_e - my_s;
            let mut my_reconstructed = Zeroizing::new(Vec::with_capacity(my_len * Fq6::SIZE));
            let mut col = Zeroizing::new(vec![Fq6::ZERO; t]);
            for (p, pkt) in king_in.iter().enumerate() {
                if p == my_idx {
                    if !pkt.is_empty() {
                        return Err("unexpected self king payload".into());
                    }
                } else if pkt.len() != my_len * Fq6::SIZE {
                    return Err("wrong DN07 king share length".into());
                }
            }
            for i in 0..my_len {
                for (p, pkt) in king_in.iter().enumerate() {
                    col[p] = if p == my_idx {
                        m_local[my_s + i]
                    } else {
                        Fq6::read(&pkt[i * Fq6::SIZE..(i + 1) * Fq6::SIZE])?
                    };
                }
                let val = eval_degree_2d_fq6_with_weights(
                    &col,
                    basis_len,
                    &check_rows_2f,
                    &zero_row_2f,
                )?;
                m_open[my_s + i] = val;
                val.write(&mut my_reconstructed);
            }
            self.failed = false;

            // Round 3: each king broadcasts its reconstructed stripe to all other peers.
            let from_kings: Vec<Zeroizing<Vec<u8>>> = (0..t)
                .map(|p| {
                    if p == my_idx {
                        Zeroizing::new(Vec::new())
                    } else {
                        my_reconstructed.clone()
                    }
                })
                .collect();
            let king_out = self.exchange(Fq6::DOMAIN, PHASE_DN07_FROM_KINGS, from_kings)?;
            self.failed = true;
            for (p, pkt) in king_out.iter().enumerate() {
                let (s, e) = stripe(p);
                let len = e - s;
                if p == my_idx {
                    if !pkt.is_empty() {
                        return Err("unexpected self king broadcast".into());
                    }
                    echo_hasher.update(&my_reconstructed[..]);
                } else {
                    if pkt.len() != len * Fq6::SIZE {
                        return Err("wrong DN07 king broadcast length".into());
                    }
                    echo_hasher.update(&pkt[..]);
                    for (j, chunk) in pkt.chunks_exact(Fq6::SIZE).enumerate() {
                        m_open[s + j] = Fq6::read(chunk)?;
                    }
                }
            }
            self.failed = false;
        }

        // Bind all reconstructed king values into `self.root` before the coin reveal so any king
        // equivocation diverges `self.root` and aborts immediately in the reveal exchange.
        let m_digest: [u8; 32] = echo_hasher.finalize().into();
        self.root = hash(
            "MpcDn07Echo",
            &(Bytes::new(&self.root), self.round, Bytes::new(&m_digest)),
        )?;

        let mut macs = Zeroizing::new(Vec::with_capacity(count));
        for i in 0..count {
            macs.push(m_open[i].sub(r_f[i]));
        }
        let mac_r = m_open[count].sub(r_f[count]);
        drop(m_local);
        drop(m_open);
        drop(ext_f);
        drop(ext_2f);

        // Round 4: reveal the coin committed in Round 1. Every share and king output is now fixed,
        // and the hidden seeds keep the challenges unpredictable until this exchange.
        let mut coin = self.coin_reveal(Fq6::DOMAIN, pending_coin, &coin_commits)?;
        let mut deg_acc = r_deg;
        if init_mode {
            let pa = Fq6::sample(&mut coin);
            let pb = Fq6::sample(&mut coin);
            deg_acc = deg_acc.add(pa.mul(alpha)).add(pb.mul(blind));
        }
        let prm = Fq6::sample(&mut coin);
        let pmr = Fq6::sample(&mut coin);
        deg_acc = deg_acc.add(prm.mul(r_mac)).add(pmr.mul(mac_r));

        let mut v_masked = r_mac;
        let mut m_masked = mac_r;
        for i in 0..count {
            let psi_x = Fq6::sample(&mut coin);
            let psi_m = Fq6::sample(&mut coin);
            let chi = Fq6::sample(&mut coin);
            deg_acc = deg_acc
                .add(fq6_scale_u64(psi_x, xs[i]))
                .add(psi_m.mul(macs[i]));
            v_masked = v_masked.add(fq6_scale_u64(chi, xs[i]));
            m_masked = m_masked.add(chi.mul(macs[i]));
        }

        // Round 5: RS degree-<= f check of ALL shares + masked linear combination `v_masked`.
        let opened = self.open(&[deg_acc, v_masked])?;
        let v_pub = opened[1];

        // Round 6: degree-<= f check that `mac_r - alpha*r_mac + sum chi_i*(mac_i - alpha*x_i) == 0`.
        // Executes strictly after Round 5 verified degree-<= f for all shares, so any error is
        // purely additive and independent of `alpha`.
        let mac_check = m_masked.sub(alpha.mul(v_pub));
        if self.open(&[mac_check])?[0] != Fq6::ZERO {
            self.failed = true;
            return Err("MAC check failed".into());
        }

        let out = xs
            .iter()
            .zip(macs.iter())
            .map(|(&x, &mac)| Auth {
                x: Fq6::from_base(x),
                mac,
            })
            .collect();
        Ok((alpha, blind, z0_2d, out))
    }
}
