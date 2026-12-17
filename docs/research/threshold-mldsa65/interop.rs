use qtn_core::bitsliced_mpc::{FqShamirContext, SHAMIR_SUBFIELD_PLANES};
use qtn_core::ring::Q;
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
// The linked qtn_core uses the normal backend. This second instance of
// the same stream source uses only the RustCrypto software backend.
#[path = "../../../crates/qtn-core/src/bitsliced_mpc/prss.rs"]
mod prss;
fn main() {
    use aes_native::cipher::{BlockCipherEncrypt, KeyInit};
    assert_eq!(prss::SUITE, 2);
    let seed = std::array::from_fn(|i| i as u8);
    let mut stream = prss::PrssStream::from_seed(seed);
    let native = aes_native::Aes256Enc::new((&seed).into());
    let mut planes = [[0; 4]; 128];
    stream.fill_gf16_planes(&mut planes);
    for (ctr, word) in planes
        .as_flattened()
        .iter()
        .copied()
        .chain(std::iter::once(stream.next_u128()))
        .enumerate()
    {
        let mut block = aes_native::Block::from((ctr as u128).to_be_bytes());
        native.encrypt_block(&mut block);
        assert_eq!(word.to_le_bytes(), block.0);
    }
    println!("mixed GF16/GF128 stream: 513/513 lanes match");
    for n in [3usize, 9, 11] {
        let f = (n - 1) / 2;
        let ids = (1..=n as u32).collect::<Vec<_>>();
        let ctx = FqShamirContext::new(&ids, f).unwrap();
        let mut rng = ChaCha20Rng::seed_from_u64(12345);
        let mut checked = 0;
        for len in [1, 159, 160, 161, 256, 4096, 87300] {
            let input = (0..len).map(|i| (i % 2) as i32).collect::<Vec<_>>();
            let mut packets = vec![Vec::new(); n];
            let own = ctx
                .deal_prss_encode(0, &input, f, &mut rng, &mut packets)
                .unwrap();
            let mut shares = vec![own];
            for (i, pkt) in packets.iter().enumerate().skip(1) {
                let mut off = 0;
                let native = ctx
                    .deal_prss_decode(0, i, len, f, None, pkt, &mut off)
                    .unwrap();
                assert_eq!(off, pkt.len());
                if i <= f {
                    let mut portable = vec![0; len];
                    prss::PrssStream::from_seed(pkt.as_slice().try_into().unwrap())
                        .fill_mod_q(&mut portable);
                    assert_eq!(native, portable);
                    checked += len;
                    shares.push(portable);
                } else {
                    shares.push(native);
                }
            }
            assert_eq!(ctx.open_degree_d(&shares).unwrap(), input);
        }
        println!(
            "participants={n} matching={checked}/{checked} native_to_software_reconstruction=ok"
        );
    }
}
