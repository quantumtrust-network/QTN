//! PRSS wire format. Each shared seed is a fresh AES-256 key for a
//! single stream. The RustCrypto backend selects hardware or portable AES
//! without changing the bytes. Its expanded keys are zeroized on drop.
use super::{Q, SHAMIR_SUBFIELD_PLANES};
use aes::{
    cipher::{BlockCipherEncrypt, KeyInit},
    Aes256Enc, Block,
};
use zeroize::Zeroizing;

/// AES-256 with a big-endian 128-bit counter starting at zero. The previous
/// CPU-dependent format had an implicit zero in this header byte.
pub(super) const SUITE: u8 = 2;

pub(super) struct PrssStream {
    cipher: Aes256Enc,
    counter: u128,
}

impl PrssStream {
    #[inline]
    pub(super) fn from_seed(seed: [u8; 32]) -> Self {
        let key = Zeroizing::new(seed);
        Self {
            cipher: Aes256Enc::new((&*key).into()),
            counter: 0,
        }
    }

    #[inline]
    pub(super) fn fill_u128(&mut self, dst: &mut [u128]) {
        let start = self.counter;
        self.counter = start
            .checked_add(dst.len() as u128)
            .expect("PRSS stream exhausted");
        // SAFETY: Block is a transparent [u8; 16] with no invalid bit
        // patterns. u128 has the same size and sufficient alignment. Only
        // the exclusively borrowed block view is used during encryption.
        const _: () = assert!(
            size_of::<Block>() == size_of::<u128>() && align_of::<Block>() <= align_of::<u128>()
        );
        let blocks =
            unsafe { std::slice::from_raw_parts_mut(dst.as_mut_ptr().cast::<Block>(), dst.len()) };
        for (i, block) in blocks.iter_mut().enumerate() {
            *block = (start + i as u128).to_be_bytes().into();
        }
        self.cipher.encrypt_blocks(blocks);
        #[cfg(target_endian = "big")]
        for lane in dst {
            *lane = u128::from_le(*lane);
        }
    }

    #[inline]
    pub(super) fn next_u128(&mut self) -> u128 {
        let mut word = [0; 1];
        self.fill_u128(&mut word);
        word[0]
    }

    #[inline]
    pub(super) fn fill_gf16_planes(&mut self, dst: &mut [[u128; SHAMIR_SUBFIELD_PLANES]]) {
        self.fill_u128(dst.as_flattened_mut());
    }

    /// Each call consumes whole 512-byte buffers. Take five low-to-high
    /// 23-bit candidates per lane, discard values >= q and the unused tail.
    pub(super) fn fill_mod_q(&mut self, dst: &mut [i32]) {
        let mut buf = Zeroizing::new([0u128; 32]);
        let mut idx = 0;
        while idx < dst.len() {
            self.fill_u128(buf.as_mut_slice());
            for &word in buf.iter() {
                let mut cur = word;
                for _ in 0..5 {
                    let cand = (cur & 0x7f_ffff) as i32;
                    cur >>= 23;
                    if cand < Q {
                        dst[idx] = cand;
                        idx += 1;
                        if idx == dst.len() {
                            return;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bitsliced_mpc::{FqShamirContext, MaliciousBitslicedMpcEngine};
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn prss_canonical_stream_and_split_lanes() {
        // OpenSSL enc -aes-256-ctr, zero IV, encrypting zero bytes.
        let mut prg = PrssStream::from_seed([0; 32]);
        let mut planes = [[0; SHAMIR_SUBFIELD_PLANES]; 1];
        prg.fill_gf16_planes(&mut planes);
        assert_eq!(
            hex::encode(planes[0].map(u128::to_le_bytes).as_flattened()),
            concat!(
                "dc95c078a2408989ad48a21492842087530f8afbc74536b9a963b4f1c4cb738b",
                "cea7403d4d606b6e074ec5d3baf39d18726003ca37a62a74d1a2f58e7506358e"
            )
        );
        let seed = std::array::from_fn(|i| i as u8);
        let mut prg = PrssStream::from_seed(seed);
        let reference = aes::Aes256::new((&seed).into());
        let mut index = 0u128;
        for len in [0, 1, 3, 4, 5, 15, 16, 17, 37, 513] {
            let mut got = vec![0; len];
            prg.fill_u128(&mut got);
            got.push(prg.next_u128());
            for lane in got {
                let mut block = Block::from(index.to_be_bytes());
                reference.encrypt_block(&mut block);
                assert_eq!(block.0, lane.to_le_bytes());
                if index == 256 {
                    assert_eq!(hex::encode(block), "512e5630d1ac5d4f43c8777d6e0f7365");
                }
                index += 1;
            }
        }
        let mut coeffs = [0; 10];
        PrssStream::from_seed(seed).fill_mod_q(&mut coeffs);
        assert_eq!(
            coeffs,
            [
                37106, 1201516, 2572925, 5560221, 7531990, 7757296, 7509340, 1807998, 843701,
                7087235
            ]
        );
    }

    fn reference_mod_q(seed: [u8; 32], count: usize) -> Vec<i32> {
        let cipher = aes::Aes256::new((&seed).into());
        let mut ctr = 0u128;
        let mut row = Vec::new();
        while row.len() < count {
            let mut block = Block::from(ctr.to_be_bytes());
            cipher.encrypt_block(&mut block);
            ctr += 1;
            let w = u128::from_le_bytes(block.0);
            for i in 0..5 {
                let v = ((w >> (23 * i)) & 0x7f_ffff) as i32;
                if v < Q {
                    row.push(v);
                }
            }
        }
        row.truncate(count);
        row
    }

    #[test]
    fn prss_portable_receiver_reconstructs_arithmetic_shares() {
        for n in [3, 9, 11] {
            let f = (n - 1) / 2;
            let ids = (1..=n as u32).collect::<Vec<_>>();
            let ctx = FqShamirContext::new(&ids, f).unwrap();
            let mut rng = ChaCha20Rng::seed_from_u64(12345);
            for count in [1, 159, 160, 161, 256, 4096] {
                let input: Vec<_> = (0..count).map(|i| (i % 2) as i32).collect();
                let mut packets = vec![Vec::new(); n];
                let own = ctx
                    .deal_prss_encode(0, &input, f, &mut rng, &mut packets)
                    .unwrap();
                let mut shares = vec![own];
                for (i, pkt) in packets.iter().enumerate().skip(1) {
                    let mut pos = 0;
                    let native = ctx
                        .deal_prss_decode(0, i, count, f, None, pkt, &mut pos)
                        .unwrap();
                    assert_eq!(pos, pkt.len());
                    if i <= f {
                        let reference = reference_mod_q(pkt.as_slice().try_into().unwrap(), count);
                        assert_eq!(native, reference);
                        shares.push(reference);
                    } else {
                        shares.push(native);
                    }
                }
                assert_eq!(ctx.open_degree_d(&shares).unwrap(), input);
            }
        }
    }

    #[test]
    fn prss_bootstrap_rejects_unversioned_and_unknown_streams() {
        for other in [0, 1, 255] {
            let result = MaliciousBitslicedMpcEngine::bootstrap(1, &[1, 2, 3], 1, 0, |_, out| {
                let mut header = out[&1].clone();
                assert_eq!(header[35], SUITE);
                header[35] = other;
                Ok([(1, Zeroizing::new(header))].into_iter().collect())
            });
            assert!(matches!(result, Err(ref e) if e == "INCOMPATIBLE_PRSS_SUITE"));
        }
    }
}
