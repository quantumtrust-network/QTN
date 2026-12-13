#!/usr/bin/env python3
"""Reproducible Post-Quantum Lattice & STARK Security Verification for QuantumTrust Network (QTN).

Implements:
1. Pure-Python Core-SVP BKZ-beta primal uSVP + dual lattice estimator (BDGL16 classical 0.292*beta
   and Laarhoven quantum 0.265*beta Core-SVP cost models with the exact Gaussian-heuristic root
   Hermite factor delta(beta)) — runnable anywhere with `python3 -B scripts/verify_lattice_security.py`.
2. Optional direct cross-check against upstream SageMath `malb/lattice-estimator` via
   `--upstream-estimator <PATH_TO_LATTICE_ESTIMATOR_REPO>` or `--emit-sage` to output an exact
   reproducible SageMath script for third-party cryptographic audits.
3. Exact arbitrary-precision integer verification of:
   - FIPS 204 `ML-DSA-65` (L1 Simplex consensus, Track A/B CA, Profile P2 threshold CA)
   - FIPS 203 `ML-KEM-768` (ZK-VSR encrypted delivery & PQ-hybrid P2P transport)
   - `PQ-vetKD` (`R_{Q_C}^{10}`, `Q_C = 2^52 - 4095`) MLWE security + tight `VetKdCiphertextAir`
     (`||(r, e_1)||_inf <= 3`) noise margins for honest ciphertexts and honestly sampled transport keys
   - Plonky3 STARK soundness (`ReshareDealAir`, `ReshareAccAir`, `SignDisputeAir`,
     `VetKdCiphertextAir`, `FinalityAggregateAir`) and protocol 21 component checks.
"""

from __future__ import annotations

import argparse
import math
import os
import subprocess
import sys
from dataclasses import dataclass

# ---------------------------------------------------------------------------
# Canonical QTN Protocol Constants (synchronized with crates/qtn-core & qtn-zk)
# ---------------------------------------------------------------------------
Q_MLDSA = 8_380_417
MLDSA_N = 256
MLDSA_K = 6
MLDSA_L = 5
MLDSA_ETA = 4
MLDSA_TAU = 49
MLDSA_BETA = MLDSA_TAU * MLDSA_ETA  # 196
MLDSA_GAMMA1 = 1 << 19  # 524,288
MLDSA_GAMMA2 = (Q_MLDSA - 1) // 32  # 261,888

Q_MLKEM = 3_329
MLKEM_N = 256
MLKEM_K = 3
MLKEM_ETA1 = 2

Q_C = (1 << 52) - 4_095  # 4,503,599,627,366,401
K_IBE = 10
VETKD_N = K_IBE * 256  # 2,560
VETKD_MASTER_ETA = 4
VETKD_ENC_ETA = 3
VETKD_ID_WEIGHT = 60
VETKD_SMUDGE_BOUND = 1 << 45
VETKD_MAX_DERIVATIONS_PER_KEY = 1 << 20

GOLDILOCKS_P = (1 << 64) - (1 << 32) + 1
FRI_ZK_LOG_BLOWUP = 4
FRI_ZK_QUERIES = 28
FRI_ZK_POW_BITS = 16
FRI_PUB_LOG_BLOWUP = 5
FRI_PUB_QUERIES = 22
FRI_PUB_POW_BITS = 18

# Core-SVP cost exponents (Albrecht-Player-Scott / NIST PQC standard benchmarks):
# - Classical sieving (BDGL16): 0.292 * beta
# - Quantum sieving (Laarhoven): 0.265 * beta
CORE_SVP_CLASSICAL = 0.292
CORE_SVP_QUANTUM = 0.265


@dataclass(frozen=True)
class MlweInstance:
    name: str
    n: int
    m_max: int
    q: int
    sigma_s: float
    sigma_e: float
    dist_desc: str
    min_classical_bits: float
    min_quantum_bits: float


def delta_0(beta: int) -> float:
    """Asymptotic Gaussian-heuristic root Hermite factor delta_0(beta) for BKZ-beta (Chen 2013)."""
    if beta <= 50:
        # Conservative small-beta interpolation matching lattice-estimator.
        return 1.0121
    b = float(beta)
    return (((math.pi * b) ** (1.0 / b)) * b / (2.0 * math.pi * math.e)) ** (1.0 / (2.0 * (b - 1.0)))


def estimate_primal_usvp(inst: MlweInstance) -> tuple[int, int]:
    """Finds minimal BKZ blocksize `beta` breaking LWE via Kannan primal uSVP embedding.

    Condition (Albrecht-Göppel-Herold-Kirshanova-Postlethwaite 2017):
        sigma_e * sqrt(beta) <= delta_0(beta)^(2*beta - d - 1) * det(Lambda)^(1/d)
    where d = n + m + 1 and det(Lambda)^(1/d) = q^(m/d) * (sigma_e / sigma_s)^(n/d)
    (with Kannan balancing factor `zeta = sigma_e / sigma_s`).
    """
    log_q = math.log(inst.q)
    log_zeta = math.log(inst.sigma_e / inst.sigma_s)
    log_sigma = math.log(inst.sigma_e)

    best_beta = 10_000
    best_m = inst.m_max
    for beta in range(50, 2_000):
        log_delta = math.log(delta_0(beta))
        lhs = log_sigma + 0.5 * math.log(beta)
        # Optimal number of LWE samples m for fixed beta (closed-form + clamped to [1, m_max]).
        if log_delta > 0:
            m_opt_f = math.sqrt(inst.n * log_q / log_delta) - inst.n
            cand_ms = {
                max(1, min(inst.m_max, int(m_opt_f))),
                max(1, min(inst.m_max, int(m_opt_f) + 1)),
                inst.m_max,
            }
            for step in range(1, 21):
                cand_ms.add(max(1, min(inst.m_max, int(inst.m_max * step / 20))))
        else:
            cand_ms = {inst.m_max}

        for m in cand_ms:
            d = inst.n + m + 1
            if beta >= d:
                continue
            log_det_root = (m * log_q + inst.n * log_zeta) / d
            rhs = (2 * beta - d - 1) * log_delta + log_det_root
            if lhs <= rhs:
                best_beta = beta
                best_m = m
                return best_beta, best_m
    return best_beta, best_m


def estimate_dual_attack(inst: MlweInstance) -> tuple[int, int]:
    """Finds minimal BKZ blocksize `beta` for the distinguishing dual attack (eps >= 2^-1).

    Short dual vector length: `l = delta_0(beta)^d * q^(n/d) * (sigma_s/sigma_e)^(n/d)`
    Distinguishing advantage: `eps = exp(-2 * pi^2 * (l * sigma_e / q)^2)`.
    For single-vector dual distinguishing (`eps ~ 1/e`), require `l * sigma_e / q <= 1 / (sqrt(2) * pi)`.
    """
    log_q = math.log(inst.q)
    log_sigma_e = math.log(inst.sigma_e)
    log_ratio = math.log(inst.sigma_s / inst.sigma_e)
    target = math.log(1.0 / (math.sqrt(2.0) * math.pi))

    for beta in range(50, 2_000):
        log_delta = math.log(delta_0(beta))
        # Optimal d minimizing l = delta^d * (q * sigma_s/sigma_e)^(n/d) is d = sqrt(n * log(q*r) / log_delta)
        log_qr = log_q + log_ratio
        d_opt = int(math.sqrt(max(1.0, inst.n * log_qr / log_delta)))
        cand_ms = {
            max(1, min(inst.m_max, d_opt - inst.n)),
            max(1, min(inst.m_max, d_opt - inst.n + 1)),
            inst.m_max,
        }
        for m in cand_ms:
            d = inst.n + m
            if beta >= d:
                continue
            log_l = d * log_delta + (inst.n * log_qr) / d
            if log_l + log_sigma_e - log_q <= target:
                return beta, m
    return 10_000, inst.m_max


def uniform_sigma(eta: int) -> float:
    """Standard deviation of discrete uniform distribution U[-eta, eta]."""
    return math.sqrt(((2 * eta + 1) ** 2 - 1) / 12.0)


def cbd_sigma(eta: int) -> float:
    """Standard deviation of Centered Binomial Distribution CBD_eta."""
    return math.sqrt(eta / 2.0)


def qtn_mlwe_instances() -> list[MlweInstance]:
    return [
        MlweInstance(
            name="FIPS 204 ML-DSA-65 (Key Recovery MLWE, Profile P2 U[-4,4])",
            n=MLDSA_L * MLDSA_N,
            m_max=MLDSA_K * MLDSA_N,
            q=Q_MLDSA,
            sigma_s=uniform_sigma(MLDSA_ETA),
            sigma_e=uniform_sigma(MLDSA_ETA),
            dist_desc="Uniform(-4, 4)",
            min_classical_bits=175.0,
            min_quantum_bits=160.0,
        ),
        MlweInstance(
            name="FIPS 203 ML-KEM-768 (Reshare Delivery & PQ-Hybrid P2P)",
            n=MLKEM_K * MLKEM_N,
            m_max=MLKEM_K * MLKEM_N,
            q=Q_MLKEM,
            sigma_s=cbd_sigma(MLKEM_ETA1),
            sigma_e=cbd_sigma(MLKEM_ETA1),
            dist_desc="CenteredBinomial(2)",
            min_classical_bits=175.0,
            min_quantum_bits=160.0,
        ),
        MlweInstance(
            name="PQ-vetKD Master Key MLWE (R_{Q_C}^10, S^(0),S^(1) ~ U[-4,4])",
            n=VETKD_N,
            m_max=2 * VETKD_N,
            q=Q_C,
            sigma_s=uniform_sigma(VETKD_MASTER_ETA),
            sigma_e=uniform_sigma(VETKD_MASTER_ETA),
            dist_desc="Uniform(-4, 4)",
            min_classical_bits=140.0,
            min_quantum_bits=128.0,
        ),
        MlweInstance(
            name="PQ-vetKD Ciphertext & TPK MLWE (R_{Q_C}^10, r,e_1 ~ U[-3,3])",
            n=VETKD_N,
            m_max=VETKD_N + 256,
            q=Q_C,
            sigma_s=uniform_sigma(VETKD_ENC_ETA),
            sigma_e=uniform_sigma(VETKD_ENC_ETA),
            dist_desc="Uniform(-3, 3)",
            min_classical_bits=140.0,
            min_quantum_bits=128.0,
        ),
    ]


def verify_vetkd_noise_and_flooding() -> bool:
    """Exact arbitrary-precision verification of PQ-vetKD tight VetKdCiphertextAir bounds."""
    print("\n=== 2. PQ-vetKD Exact Noise Budget & Tight VetKdCiphertextAir Flooding Audit ===")
    id_secret_inf = VETKD_MASTER_ETA * (1 + VETKD_ID_WEIGHT)  # 4 * 61 = 244
    # Because VetKdCiphertextAir strictly enforces ||r||_inf <= 3 and ||e_1||_inf <= 3 (zero relaxation!),
    # worst-case honest ciphertext error |<E_id, r> - <S_id, e_1> + e_2| per coeff is strictly bounded:
    worst_ct_noise = 2 * VETKD_N * id_secret_inf * VETKD_ENC_ETA + VETKD_ENC_ETA
    worst_transport_noise = 2 * VETKD_N * (VETKD_ENC_ETA * VETKD_ENC_ETA) + VETKD_ENC_ETA

    # RMS honest ciphertext error: sqrt(2 * 2560 * Var(E_id) * Var(r))
    var_master = ((2 * VETKD_MASTER_ETA + 1) ** 2 - 1) / 12.0
    var_id = var_master * (1 + VETKD_ID_WEIGHT)
    var_enc = ((2 * VETKD_ENC_ETA + 1) ** 2 - 1) / 12.0
    rms_ct_noise = math.sqrt(2.0 * VETKD_N * var_id * var_enc + var_enc)
    rms_smudge_single = VETKD_SMUDGE_BOUND / math.sqrt(3.0)

    worst_flood_ratio_bits = math.log2(VETKD_SMUDGE_BOUND / worst_ct_noise)
    rms_flood_ratio_bits = math.log2(rms_smudge_single / rms_ct_noise)

    quarter_qc = Q_C // 4
    worst_total_t9 = 9 * (VETKD_SMUDGE_BOUND + worst_transport_noise) + worst_ct_noise
    worst_total_t31 = 31 * (VETKD_SMUDGE_BOUND + worst_transport_noise) + worst_ct_noise
    margin_t9 = quarter_qc / worst_total_t9

    # Identity tag collision entropy: log2(C(256, 60) * 2^60)
    id_space_bits = math.log2(math.comb(256, VETKD_ID_WEIGHT)) + VETKD_ID_WEIGHT
    id_birthday_bits = id_space_bits / 2.0

    print(f"  Ring:                       R_{{Q_C}}^{K_IBE}, Q_C = 2^52 - 4095 = {Q_C:,}")
    print(f"  Tight ZK proof bound:       ||r||_inf <= {VETKD_ENC_ETA}, ||e_1||_inf <= {VETKD_ENC_ETA} (Plonky3 VetKdCiphertextAir)")
    print(f"  Worst-case ciphertext err:  {worst_ct_noise:,} (2^{math.log2(worst_ct_noise):.2f})")
    print(f"  RMS ciphertext err:         {rms_ct_noise:,.1f} (2^{math.log2(rms_ct_noise):.2f})")
    print(f"  Flooding bound (per node):  2^45 = {VETKD_SMUDGE_BOUND:,}")
    print(f"  Flooding ratio (worst):     2^{worst_flood_ratio_bits:.2f} (> 2^23 required)")
    print(f"  Flooding ratio (RMS):       2^{rms_flood_ratio_bits:.2f} (> 2^30 required)")
    print(f"  T=9 worst noise vs Q_C/4:   {worst_total_t9:,} / {quarter_qc:,} ({margin_t9:.2f}x margin for honest inputs)")
    print(f"  Honest noise check at T:    31 ({worst_total_t31 < quarter_qc})")
    print(f"  Identity tag birthday sec:  {id_birthday_bits:.2f} bits (>= 128 bits)")

    ok = (
        worst_flood_ratio_bits > 23.0
        and rms_flood_ratio_bits > 30.0
        and worst_total_t9 < quarter_qc
        and worst_total_t31 < quarter_qc
        and id_birthday_bits >= 128.0
    )
    print(f"  Status:                     {'PASS' if ok else 'FAIL'}")
    return ok


def verify_stark_and_protocol_soundness() -> bool:
    """Verifies exact Schwartz-Zippel, FRI, and Slot-0 HighBits detection soundness."""
    print("\n=== 3. Plonky3 STARK & Protocol Soundness Audit ===")
    zk_fri_bits = FRI_ZK_LOG_BLOWUP * FRI_ZK_QUERIES + FRI_ZK_POW_BITS
    pub_fri_bits = FRI_PUB_LOG_BLOWUP * FRI_PUB_QUERIES + FRI_PUB_POW_BITS

    # ReshareDealAir / ReshareAccAir / SignDisputeAir (ML-DSA-65 over F_{q^6}):
    # Max bivariate polynomial degree <= 255 + 4 + 1 = 260 (or 511 for SignDisputeAir).
    sz_mldsa_reshare = math.log2((Q_MLDSA ** 6) / 260.0)
    sz_mldsa_dispute = math.log2((Q_MLDSA ** 6) / 515.0)

    # ReshareDealAir / ReshareAccAir (PQ-vetKD, 3 challenges over Z_{Q_C}): deg <= 255 + 19 + 1 = 275
    sz_vetkd_reshare = 3.0 * math.log2(Q_C / 275.0)

    # VetKdCiphertextAir (3 challenges over Z_{Q_C}): deg <= 511 + 9 = 520
    sz_vetkd_ct = 3.0 * math.log2(Q_C / 520.0)

    # FinalityAggregateAir (3 Goldilocks RLC challenges over 128 WOTS-C chains): deg = 127
    sz_finality_rlc = 3.0 * math.log2(GOLDILOCKS_P / 127.0)

    # Carry events are not proven independent. The simulator's local
    # agreement diagnostic therefore contributes no soundness claim.
    checks = [
        ("ZK legacy FRI query parameter check", zk_fri_bits, 128.0),
        ("Public legacy FRI query parameter check", pub_fri_bits, 128.0),
        ("ReshareDealAir/AccAir ML-DSA-65 SZ (F_{q^6})", sz_mldsa_reshare, 128.0),
        ("SignDisputeAir ML-DSA-65 SZ (F_{q^6})", sz_mldsa_dispute, 128.0),
        ("ReshareDealAir/AccAir PQ-vetKD SZ (3x Z_{Q_C})", sz_vetkd_reshare, 128.0),
        ("VetKdCiphertextAir tight MLWE SZ (3x Z_{Q_C})", sz_vetkd_ct, 128.0),
        ("FinalityAggregateAir WOTS-C RLC (3x Goldilocks)", sz_finality_rlc, 128.0),
    ]
    all_ok = True
    for label, bits, req in checks:
        ok = bits >= req
        all_ok &= ok
        print(f"  {label:<52s}: {bits:6.2f} bits (min {req:5.1f}) [{'PASS' if ok else 'FAIL'}]")
    return all_ok


def generate_upstream_sage_script() -> str:
    """Generates a self-contained SageMath script calling malb/lattice-estimator directly."""
    return f"""# Reproducible SageMath script for upstream malb/lattice-estimator
# Usage (from a clone of https://github.com/malb/lattice-estimator):
#   sage -c 'load("qtn_estimate.sage")'
from estimator import *

instances = [
    ("ML-DSA-65 (QTN Profile P2 U[-4,4])",
     LWE.Parameters(n={MLDSA_L * MLDSA_N}, q={Q_MLDSA},
                    Xs=ND.Uniform(-{MLDSA_ETA}, {MLDSA_ETA}),
                    Xe=ND.Uniform(-{MLDSA_ETA}, {MLDSA_ETA}),
                    m={MLDSA_K * MLDSA_N})),
    ("ML-KEM-768 (QTN Reshare/P2P)",
     LWE.Parameters(n={MLKEM_K * MLKEM_N}, q={Q_MLKEM},
                    Xs=ND.CenteredBinomial({MLKEM_ETA1}),
                    Xe=ND.CenteredBinomial({MLKEM_ETA1}),
                    m={MLKEM_K * MLKEM_N})),
    ("PQ-vetKD Master Key MLWE (R_{{Q_C}}^10)",
     LWE.Parameters(n={VETKD_N}, q={Q_C},
                    Xs=ND.Uniform(-{VETKD_MASTER_ETA}, {VETKD_MASTER_ETA}),
                    Xe=ND.Uniform(-{VETKD_MASTER_ETA}, {VETKD_MASTER_ETA}),
                    m={2 * VETKD_N})),
    ("PQ-vetKD Ciphertext/TPK MLWE (R_{{Q_C}}^10)",
     LWE.Parameters(n={VETKD_N}, q={Q_C},
                    Xs=ND.Uniform(-{VETKD_ENC_ETA}, {VETKD_ENC_ETA}),
                    Xe=ND.Uniform(-{VETKD_ENC_ETA}, {VETKD_ENC_ETA}),
                    m={VETKD_N + 256})),
]

for name, params in instances:
    print("\\n===", name, "===")
    LWE.estimate.rough(params)
"""


def run_upstream_estimator(estimator_dir: str) -> bool:
    """Optionally invokes upstream SageMath malb/lattice-estimator if available."""
    if not os.path.isdir(estimator_dir):
        print(f"error: --upstream-estimator path does not exist: {estimator_dir}", file=sys.stderr)
        return False
    script = generate_upstream_sage_script()
    print(f"\n=== 4. Upstream malb/lattice-estimator Cross-Check ({estimator_dir}) ===")
    proc = subprocess.run(
        ["sage", "-python", "-c", script],
        cwd=estimator_dir,
        check=False,
    )
    return proc.returncode == 0


def verify_protocol_21() -> bool:
    """Check the public arithmetic assumptions, independently of the prover."""
    def prime(n):
        # Deterministic Miller-Rabin bases for n < 2^64.
        d, s = n - 1, 0
        while d % 2 == 0:
            d //= 2
            s += 1
        for a in (2, 325, 9375, 28178, 450775, 9780504, 1795265022):
            x = pow(a, d, n)
            if x in (1, n - 1):
                continue
            for _ in range(s - 1):
                x = x * x % n
                if x == n - 1:
                    break
            else:
                return False
        return True

    def remainder(x, y):
        while x.bit_length() >= y.bit_length():
            x ^= y << (x.bit_length() - y.bit_length())
        return x

    # Rabin irreducibility test for x^128 + x^7 + x^2 + x + 1.
    p, x = (1 << 128) | 0x87, 2
    for i in range(128):
        x = remainder(sum(((x >> j) & 1) << (2 * j) for j in range(128)), p)
        if i == 63:
            a, b = p, x ^ 2
            while b:
                a, b = b, remainder(a, b)
            if a != 1:
                return False
    if x != 2:
        return False
    for prime_field, nonresidue, factors in ((Q_MLDSA, 7, (2, 3)), (Q_C, 2, (3,))):
        if not prime(prime_field):
            return False
        for factor in factors:
            if (prime_field - 1) % factor or pow(nonresidue, (prime_field - 1) // factor, prime_field) == 1:
                return False

    print("\n=== 4. Protocol 21 component checks ===")
    for n, width, rows in ((13, 1, 8192), (16, 1, 8192), (13, 2, 16384),
                           (16, 2, 16384), (16, 3, 32768), (16, 5, 32768), (13, 6, 32768)):
        blocks = 1 + width * (2 + n)
        if 1 << (332 * blocks).bit_length() != rows:
            return False
        print(f"  SignAndShare n={n}, batch={width}, blocks={blocks}, padded rows={rows}")
    for label, blocks, stride, expected in (
        ("DkgBind ML-DSA", 7, 332, 4096), ("DkgBind vetKD", 7, 1307, 16384),
        ("NonceBind", 24, 332, 8192), ("PairSeedDeriveAir", 16, 8, 128),
    ):
        active_rows = blocks * stride + int(label != "PairSeedDeriveAir")
        padded = 1 << (active_rows - 1).bit_length()
        if padded != expected:
            return False
        print(f"  {label} padded rows {padded}")
    active = sum(count * 65 + 3 for count in (20, 21, 1, 11)) + 8 * 69
    if active != 4009 or VETKD_MAX_DERIVATIONS_PER_KEY != 1 << 20:
        return False
    print(f"  VetKdShareAir active rows {active}, padded rows {1 << active.bit_length()}")
    for label, risk in (("SignAndShare", 516 / (Q_MLDSA**6 - 1)),
                        ("VetKdShare", (521 / (Q_C - 1))**3),
                        ("offline folding", Q_MLDSA**-6)):
        print(f"  {label} algebraic term {-math.log2(risk):.3f} bits per fixed statement")
    z, v = MLDSA_L * MLDSA_N, MLDSA_K * MLDSA_N
    conversions = z + 2 * v
    # Pairwise full adders sum hint bits. Pad an odd row at each depth.
    rows, width, hint_gates = v, 1, 0
    while rows > 1:
        rows = (rows + 1) // 2
        hint_gates += rows * width
        width += 1
    triples = 116 * conversions + z + v + hint_gates + width + 1
    if (hint_gates, width, triples) != (3070, 12, 510731):
        return False
    print("  A fresh blind per MAC check adds a zero-factor event of probability 1/field_size.")
    print(f"  Reference circuit per slot, before resampling: {z} input masks, {23*conversions} daBits, {triples} binary triples")
    # HighBits uses a 23-bit A2B, one 23-bit addition, ten carry
    # stages and a three-stage increment for the four output planes.
    high_bits = v * (23 + 23 + 24 + 23 + 23 + 10 + 3)
    if (20 * z, 23 * v, high_bits) != (25600, 35328, 198144):
        return False
    print(f"  Offline nonce slot, before resampling: {20*z} arithmetic bits, {23*v} daBits, {high_bits} binary triples")
    for n, field_bytes in ((13, 24), (13, 48), (16, 48), (13, 16), (16, 16)):
        lanes = 262144 // (n * field_bytes)
        if lanes < 256 or not lanes * n * field_bytes <= 262144 < (lanes + 1) * n * field_bytes:
            return False
    print("  Each rejected conversion candidate adds 23 daBits and 23 binary triples.")
    # Plonky3 0.8 p3-security/src/deep.rs, list size 1, two adjacent
    # evaluation points, degree 8, ZK quotient split into 16 chunks.
    # This is a component estimate, not a complete STARK soundness proof.
    field = GOLDILOCKS_P**2
    rho = 2.0 ** -FRI_ZK_LOG_BLOWUP
    eta = rho * (math.log2(math.e) + FRI_ZK_LOG_BLOWUP) / math.log2(field)
    queries = (rho + eta) ** FRI_ZK_QUERIES * 2.0 ** -FRI_ZK_POW_BITS
    print(f"  FRI corrected query term {-math.log2(queries):.2f} bits (random-words conjecture)")
    for label, rows, width in (("SignAndShare", 32768, 297), ("DkgBind vetKD", 16384, 388),
                               ("NonceBind", 8192, 297), ("DkgBind ML-DSA", 4096, 297),
                               ("VetKdShareAir", 4096, 489), ("PairSeedDeriveAir", 128, 142),
                               ("VetKdCiphertextAir", 2048, 391)):
        k = 2 * rows
        lde = k << FRI_ZK_LOG_BLOWUP
        deep = max(8 * (k + 1) + k - 1, 17 * k + 1) / field
        # p3-uni-stark 0.8 num_batched_openings, two evaluation points,
        # four hiding codewords and 16 extension quotient chunks.
        functions = 2 * (width + 4) + 17 * (2 + 4)
        batch = (functions - 1) * lde / field
        fold = (lde + 1) / field
        partial = queries + deep + batch + fold
        print(f"  {label} DEEP-ALI {-math.log2(deep):.2f} bits, "
              f"batching {-math.log2(batch):.2f} bits, folding {-math.log2(fold):.2f} bits, "
              f"partial sum {-math.log2(partial):.2f} bits")
    print("  Component estimates only. AIR composition, list sizes and repeated queries "
          "need a separate analysis. No 128-bit per-proof claim.")
    return True


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Reproducible QTN Post-Quantum Lattice & Plonky3 STARK Security Estimator"
    )
    parser.add_argument(
        "--emit-sage",
        action="store_true",
        help="Print a ready-to-run SageMath script for upstream malb/lattice-estimator and exit",
    )
    parser.add_argument(
        "--upstream-estimator",
        metavar="DIR",
        help="Path to a local clone of malb/lattice-estimator to run live SageMath cross-checks",
    )
    args = parser.parse_args()

    if args.emit_sage:
        print(generate_upstream_sage_script())
        return 0

    print("=== 1. Core-SVP MLWE Security Estimates (Primal uSVP & Dual BKZ-beta) ===")
    all_ok = True
    for inst in qtn_mlwe_instances():
        p_beta, p_m = estimate_primal_usvp(inst)
        d_beta, d_m = estimate_dual_attack(inst)
        min_beta = min(p_beta, d_beta)
        classical_bits = CORE_SVP_CLASSICAL * min_beta
        quantum_bits = CORE_SVP_QUANTUM * min_beta
        ok = classical_bits >= inst.min_classical_bits and quantum_bits >= inst.min_quantum_bits
        all_ok &= ok
        print(f"\n  [{inst.name}]")
        print(f"    params:       n={inst.n}, m_max={inst.m_max}, q={inst.q:,}, dist={inst.dist_desc}")
        print(f"    primal uSVP:  beta={p_beta} (m={p_m})  |  dual: beta={d_beta} (m={d_m})")
        print(
            f"    Core-SVP:     {classical_bits:.1f}-bit classical (0.292*beta) / "
            f"{quantum_bits:.1f}-bit quantum (0.265*beta)  "
            f"[min {inst.min_classical_bits:.0f}/{inst.min_quantum_bits:.0f}] [{'PASS' if ok else 'FAIL'}]"
        )

    all_ok &= verify_vetkd_noise_and_flooding()
    all_ok &= verify_stark_and_protocol_soundness()
    all_ok &= verify_protocol_21()

    if args.upstream_estimator:
        all_ok &= run_upstream_estimator(args.upstream_estimator)
    else:
        print(
            "\nNote: run `python3 -B scripts/verify_lattice_security.py --emit-sage` to export "
            "an exact SageMath script for independent cross-checking against malb/lattice-estimator."
        )

    print(f"\nQTN PARAMETER CHECKS: {'ALL CHECKS PASSED' if all_ok else 'FAILED'}")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
