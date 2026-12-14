//! Unified Honest-Majority Malicious-Secure 128-Way Bit-Sliced MPC Re-Export (`X-01`, `TS-01`).
//!
//! All three threshold signing execution paths (`qtn_mpc::active::signing`,
//! `qtn_mpc::{offline, online}`, and `qtn_core::p2p_node`) share the single audited engine in
//! [`qtn_core::bitsliced_mpc::MaliciousBitslicedMpcEngine`].

pub use qtn_core::bitsliced_mpc::{
    build_bucket_shifts_and_limits, build_envelope_shifts_and_limits, gf256_mul_bitsliced,
    gf256_scale_bitsliced, gf256_xor_in_place, gf2_128_inv, gf2_128_mul, gf2_128_pow,
    phi_gf256_to_gf128, FqShamirContext, MaliciousBitslicedMpcEngine,
    MaliciousBitslicedMpcEngine as AeadActorMpcEngine, PackedShareBits,
};
