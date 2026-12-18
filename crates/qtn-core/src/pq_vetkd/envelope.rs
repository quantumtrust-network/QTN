//! Typed, explicit master selection for offline IBE. The legacy wire format
//! remains separate. Suite 2 is reserved: see the paired rounding experiment.
use super::*;

pub const ENVELOPE_FORMAT: u8 = 0x51;
pub const EXACT_SUITE: u8 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub struct VetKdEnvelope {
    #[cbor(key = 1)]
    pub format: u8,
    #[cbor(key = 2)]
    pub suite: u8,
    #[cbor(key = 3)]
    pub chain_id: String,
    #[cbor(key = 4)]
    pub master_key_id: ByteArray<32>,
    #[cbor(key = 5)]
    pub scope: VetKdIdentityScope,
    #[cbor(key = 6)]
    pub identity: String,
    #[cbor(key = 7)]
    pub kem_packed: ByteBuf,
    #[cbor(key = 8)]
    pub encrypted_payload: ByteBuf,
    #[cbor(key = 9)]
    pub aead_tag: ByteArray<16>,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
pub enum TransportKeyRef {
    // These three external names are part of signed 0x2a payloads. Keep
    // existing CBOR and JSON interoperable even if Rust identifiers change.
    #[serde(rename = "PublicDeterministic")]
    PublicDeterministic,
    #[serde(rename = "Inline")]
    Inline {
        #[cbor(key = 1)]
        tpk: PqTransportPublicKey,
    },
    #[serde(rename = "Registered")]
    Registered {
        #[cbor(key = 2)]
        tpk_id: ByteArray<32>,
    },
}

impl TransportKeyRef {
    /// Legacy K0 compatibility. Resolve only after authenticating the caller
    /// and matching its explicit K against the chain's frozen K0.
    pub fn resolve_legacy(
        &self,
        chain: &str,
        scope: &VetKdIdentityScope,
        suffix: &str,
    ) -> Result<PqTransportPublicKey, String> {
        let (tag, identity) = scope.extraction_input(chain, suffix)?;
        match self {
            Self::PublicDeterministic
                if matches!(
                    scope,
                    VetKdIdentityScope::TimeLockUnixSec { .. }
                        | VetKdIdentityScope::TimeLock { .. }
                ) && identity == DEFAULT_PUBLIC_TIMELOCK_IDENTITY =>
            {
                Ok(derive_public_transport_keypair(chain, &tag, identity).0)
            }
            Self::Inline { tpk } if !matches!(scope, VetKdIdentityScope::BeaconRound { .. }) => {
                tpk.validate()?;
                Ok(tpk.clone())
            }
            Self::Registered { .. } => Err("UNKNOWN_TRANSPORT_KEY".into()),
            _ => Err("KEY_SCOPE_MISMATCH".into()),
        }
    }
}

fn header_digest(
    chain: &str,
    key: ByteArray<32>,
    scope: &VetKdIdentityScope,
    identity: &str,
) -> Result<[u8; 32], String> {
    qtn_zk::threshold::hash(
        "VetKdEnvelope",
        &(ENVELOPE_FORMAT, EXACT_SUITE, chain, key, scope, identity),
    )
}

impl ValidatedVetKdMpk {
    /// The syndrome is unchanged so existing verified keys remain usable.
    /// FO coins and the AEAD key, nonce and AAD commit to the typed header.
    pub fn seal<R: Rng>(
        &self,
        chain: &str,
        scope: VetKdIdentityScope,
        suffix: &str,
        plaintext: &[u8],
        rng: &mut R,
    ) -> Result<VetKdEnvelope, String> {
        let (tag, identity) = scope.extraction_input(chain, suffix)?;
        let master_key_id = ByteArray::new(self.master_key_id());
        let binding = header_digest(chain, master_key_id, &scope, identity)?;
        let ct = encrypt_cached(
            &self.cached,
            self.mpk_digest(),
            &binding,
            &tag,
            identity,
            plaintext,
            rng,
        )?;
        Ok(VetKdEnvelope {
            format: ENVELOPE_FORMAT,
            suite: EXACT_SUITE,
            chain_id: chain.into(),
            master_key_id,
            scope,
            identity: ct.identity,
            kem_packed: ct.kem_packed,
            encrypted_payload: ct.encrypted_payload,
            aead_tag: ct.aead_tag,
        })
    }

    /// Consume the envelope without copying its KEM. Public format and
    /// routing checks precede secret-dependent work. No fallback or key scan.
    pub fn open(
        &self,
        expected_chain: &str,
        sk: &VetKdDerivedIdentityKeyV3,
        envelope: VetKdEnvelope,
    ) -> Result<Vec<u8>, String> {
        let e = envelope;
        if e.format != ENVELOPE_FORMAT || e.suite != EXACT_SUITE {
            return Err("UNSUPPORTED_VETKD_ENVELOPE".into());
        }
        if e.chain_id != expected_chain
            || *e.master_key_id != self.master_key_id()
            || sk.cached_mpk.key_id != self.master_key_id()
            || sk.mpk_digest != *self.mpk_digest()
        {
            return Err("VETKD_ENVELOPE_CONTEXT_MISMATCH".into());
        }
        let tag = e.canonical_scope()?;
        let binding = header_digest(expected_chain, e.master_key_id, &e.scope, &e.identity)?;
        decrypt_cached(
            &binding,
            sk,
            &VetKdIbeCiphertextV3 {
                version: VETKD_IBE_CT_VERSION,
                canister_scope: tag,
                identity: e.identity,
                kem_packed: e.kem_packed,
                encrypted_payload: e.encrypted_payload,
                aead_tag: e.aead_tag,
            },
        )
    }
}

impl VetKdEnvelope {
    fn canonical_scope(&self) -> Result<String, String> {
        let (tag, identity) = self
            .scope
            .extraction_input(&self.chain_id, &self.identity)?;
        if identity != self.identity {
            return Err("NON_CANONICAL_VETKD_IDENTITY".into());
        }
        Ok(tag)
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, String> {
        let e: Self = cbor2::from_slice(bytes).map_err(|e| e.to_string())?;
        if e.format != ENVELOPE_FORMAT
            || e.suite != EXACT_SUITE
            || e.kem_packed.len() != VETKD_CT_KEM_PACKED_BYTES
            || cbor2::to_canonical_vec(&e).map_err(|e| e.to_string())? != bytes
        {
            return Err("INVALID_VETKD_ENVELOPE".into());
        }
        e.canonical_scope()?;
        Ok(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    #[test]
    fn transport_ref_wire_vectors() {
        // Literal CBOR prefixes, independent of the serializer. The inline
        // fixture is the full 84,480-byte all-zero polynomial vector.
        let zeroes = vec![0; VETKD_TPK_B_PACKED_BYTES];
        let cases = [
            (
                TransportKeyRef::PublicDeterministic,
                b"\x73PublicDeterministic".to_vec(),
            ),
            (
                TransportKeyRef::Registered {
                    tpk_id: [0xab; 32].into(),
                },
                [
                    b"\xa1\x6aRegistered\xa1\x02\x58\x20".as_slice(),
                    &[0xab; 32],
                ]
                .concat(),
            ),
            (
                TransportKeyRef::Inline {
                    tpk: PqTransportPublicKey {
                        rho_tpk: [0xcd; 32].into(),
                        b_tpk_packed: Arc::new(ByteBuf::from(zeroes.clone())),
                    },
                },
                [
                    b"\xa1\x66Inline\xa1\x01\xa2\x01\x58\x20".as_slice(),
                    &[0xcd; 32],
                    b"\x02\x5a\x00\x01\x4a\x00",
                    &zeroes,
                ]
                .concat(),
            ),
        ];
        for (reference, bytes) in cases {
            let actual = cbor2::to_canonical_vec(&reference).unwrap();
            assert_eq!(actual.len(), bytes.len());
            assert!(actual == bytes);
            assert_eq!(
                cbor2::from_slice::<TransportKeyRef>(&bytes).unwrap(),
                reference
            );
        }
    }

    #[test]
    fn envelope_parse_enforces_extraction_inputs() {
        let mut env = VetKdEnvelope {
            format: ENVELOPE_FORMAT,
            suite: EXACT_SUITE,
            chain_id: "test".into(),
            master_key_id: [1; 32].into(),
            scope: VetKdIdentityScope::TimeLockUnixSec {
                unlock_unix_secs: 1,
            },
            identity: "custom".into(),
            kem_packed: ByteBuf::from(vec![0; VETKD_CT_KEM_PACKED_BYTES]),
            encrypted_payload: ByteBuf::new(),
            aead_tag: [0; 16].into(),
        };
        let parse = |e: &VetKdEnvelope| {
            VetKdEnvelope::from_canonical_bytes(&cbor2::to_canonical_vec(e).unwrap())
        };
        assert!(parse(&env).is_ok());
        for suffix in ["", "bad suffix", &"a".repeat(129)] {
            env.identity = suffix.into();
            assert!(parse(&env).is_err());
        }
        env.identity = "public".into();
        env.chain_id = "a|b".into();
        assert!(parse(&env).is_err());
        env.chain_id = "test".into();
        for uri in ["https://Example.COM", "did:web:Example.com:Profile"] {
            env.scope = VetKdIdentityScope::VerifiedDomain {
                identity_uri: uri.into(),
            };
            assert!(parse(&env).is_err());
        }
        env.scope = VetKdIdentityScope::VerifiedDomain {
            identity_uri: "https://example.com/Profile".into(),
        };
        assert!(parse(&env).is_ok());
    }

    #[test]
    fn multi_master_envelope_roundtrip_and_domain_binding() {
        let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(7761);
        let chain = "test";
        let scope = VetKdIdentityScope::TimeLockUnixSec {
            unlock_unix_secs: 600,
        };
        let tag = scope.canonical_scope_for_chain(chain);
        let (tpk, tsk) = derive_public_transport_keypair(chain, &tag, "public");
        let mut handles = Vec::new();
        let mut ids = BTreeSet::new();
        for _ in 0..5 {
            let (mpk, reps) = run_pq_vetkd_dkg_with_rho(
                1,
                3,
                &[1, 2, 3, 4, 5],
                1,
                &BTreeMap::new(),
                [81; 32],
                &mut rng,
            )
            .unwrap();
            let handle = ValidatedVetKdMpk::try_new(mpk.clone()).unwrap();
            assert!(ids.insert(handle.master_key_id()));
            assert_eq!(
                handle.master_key_id(),
                qtn_zk::threshold::hash(
                    "VetKdMaster",
                    &("MP12-6x12-V3", mpk.rho_a, &mpk.b_packed, mpk.mpk_digest)
                )
                .unwrap()
            );
            let ct = handle
                .seal(chain, scope.clone(), "", b"hello", &mut rng)
                .unwrap();
            let wire = cbor2::to_canonical_vec(&ct).unwrap();
            let parsed = VetKdEnvelope::from_canonical_bytes(&wire).unwrap();
            let (shares, _) = derive_quorum_encrypted_vetkd_shares(
                &reps,
                &[1, 3, 5],
                1,
                0,
                &tag,
                "public",
                None,
                &tpk,
                &mut rng,
            )
            .unwrap();
            let agg = aggregate_encrypted_vetkd_shares(&shares, 3).unwrap();
            let sk =
                client_recover_and_verify_identity_key(&mpk, &tsk, &tag, "public", &agg).unwrap();
            assert_eq!(handle.open(chain, &sk, parsed).unwrap(), b"hello");
            assert!(handle.open("other", &sk, ct.clone()).is_err());
            for k in 0..9 {
                let mut bad = ct.clone();
                match k {
                    0 => bad.format ^= 1,
                    1 => bad.suite = 2,
                    2 => bad.chain_id.push('X'),
                    3 => bad.master_key_id[0] ^= 1,
                    4 => bad.scope = VetKdIdentityScope::TimeLock { unlock_height: 600 },
                    5 => bad.identity.clear(),
                    6 => bad.kem_packed.as_mut()[0] ^= 1,
                    7 => bad.encrypted_payload.as_mut()[0] ^= 1,
                    _ => bad.aead_tag[0] ^= 1,
                }
                assert!(handle.open(chain, &sk, bad).is_err());
            }
            let stripped = VetKdIbeCiphertextV3 {
                version: VETKD_IBE_CT_VERSION,
                canister_scope: tag.clone(),
                identity: "public".into(),
                kem_packed: ct.kem_packed.clone(),
                encrypted_payload: ct.encrypted_payload.clone(),
                aead_tag: ct.aead_tag,
            };
            assert!(handle.decrypt(&sk, &stripped).is_err());
            let mut bad = mpk;
            bad.b_packed.as_mut()[5] ^= 1;
            assert!(bad.master_key_id().is_err());
            let legacy = handle.encrypt(&tag, "public", b"legacy", &mut rng).unwrap();
            assert!(vetkd_ibe_decrypt(&bad, &sk, &legacy).is_err());
            handles.push((handle, sk, ct));
        }
        use super::lifecycle::{MasterBudget, Purpose, BEACON_ROUNDS, IDENTITY_CAP};
        let mut dir = PinnedDirectory::new(chain, &handles[0].0).unwrap();
        let id = |i: usize| handles[i].0.master_key_id();
        for (i, purpose) in [
            Purpose::Utc { first_year: 2027 },
            Purpose::Utc { first_year: 2030 },
            Purpose::Beacon { first: 1 },
            Purpose::Identity,
        ]
        .into_iter()
        .enumerate()
        {
            dir.publish(
                i as u64 + 1,
                i as u64 + 1,
                purpose,
                id(i),
                handles[i].0.clone(),
            )
            .unwrap();
        }
        dir.verify_contiguous().unwrap();
        let mut sparse = PinnedDirectory::new(chain, &handles[0].0).unwrap();
        for (i, year) in [2027, 2033].into_iter().enumerate() {
            sparse
                .publish(
                    i as u64 + 1,
                    i as u64 + 1,
                    Purpose::Utc { first_year: year },
                    id(i),
                    handles[i].0.clone(),
                )
                .unwrap();
        }
        assert!(sparse.verify_contiguous().is_err());
        assert!(sparse
            .select(&VetKdIdentityScope::TimeLockUnixSec {
                unlock_unix_secs: 1_893_456_000
            })
            .is_err());
        assert_eq!(
            sparse
                .select(&VetKdIdentityScope::TimeLockUnixSec {
                    unlock_unix_secs: 2_000_000_000
                })
                .unwrap()
                .master_key_id(),
            id(1)
        );
        assert!(handles[0]
            .0
            .seal(
                chain,
                VetKdIdentityScope::VerifiedDomain {
                    identity_uri: "https://Example.COM".into()
                },
                "a",
                b"x",
                &mut rng
            )
            .is_err());
        let end = 1_893_456_000;
        let exact = VetKdIdentityScope::TimeLockUnixSec {
            unlock_unix_secs: end - 299,
        };
        assert_eq!(dir.select(&exact).unwrap().master_key_id(), id(0));
        assert_eq!(
            *dir.seal_public_pulse(end - 299, b"x", &mut rng)
                .unwrap()
                .master_key_id,
            id(1)
        );
        assert!(dir
            .publish(
                5,
                5,
                Purpose::Utc { first_year: 2031 },
                id(4),
                handles[4].0.clone()
            )
            .is_err());
        assert!(dir.for_extraction(id(2), &exact).is_err());
        assert!(dir
            .select(&VetKdIdentityScope::BeaconRound {
                round: BEACON_ROUNDS + 1
            })
            .is_err());
        let business = VetKdIdentityScope::AccountPrivate {
            owner: AccountId::from_bytes([7; 16]),
        };
        let mut usage = MasterBudget::prepare(id(3).into(), Purpose::Identity).unwrap();
        assert!(dir
            .switch_identity(5, 5, &usage, id(4), handles[4].0.clone())
            .is_err());
        usage.used_new = IDENTITY_CAP;
        usage.used = IDENTITY_CAP;
        assert!(dir
            .switch_identity(4, 5, &usage, id(4), handles[4].0.clone())
            .is_err());
        assert_eq!(dir.select(&business).unwrap().master_key_id(), id(3));
        dir.switch_identity(5, 5, &usage, id(4), handles[4].0.clone())
            .unwrap();
        assert_eq!(dir.select(&business).unwrap().master_key_id(), id(4));
        assert!(dir.for_extraction(id(3), &business).is_ok());
        for (a, _, ct) in &handles {
            for (b, sk, _) in &handles {
                assert!(Arc::ptr_eq(&a.cached.pub_mats, &b.cached.pub_mats));
                if a.master_key_id() != b.master_key_id() {
                    let mut swapped = ct.clone();
                    swapped.master_key_id = ByteArray::new(b.master_key_id());
                    assert!(b.open(chain, sk, swapped).is_err());
                }
            }
        }
    }
}
