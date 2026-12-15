//! Custom Attributable FIPS 204 `ML-DSA-65` Commonware `Signer`, `PublicKey`, and
//! `simplex::scheme::Scheme` implementation (`RFC-001` M3).
//!
//! - Uses **deterministic FIPS 204 `ML-DSA-65`** (`try_sign_with_seed(&[0u8; 32], ...)`) as
//!   required by `commonware-consensus::simplex` so identical vote subjects produce byte-identical
//!   signatures for equivocation detection and single-seed deterministic simulation reproducibility.
//! - Uses the exact canonical domain separation [`qtn_mldsa65_namespaced_payload`] and context
//!   [`QTN_COMMONWARE_MLDSA65_CTX`] shared with `qtn-core::committee` so any Simplex equivocation
//!   activity (`ConflictingNotarize`, `ConflictingFinalize`, `NullifyFinalize`) converts directly
//!   into an on-chain [`SigningFraudEvidence::L1ConsensusEquivocation`] for 50% slashing.
//! - Public keys (`1,952 B`) and signatures (`3,309 B`) are heap-shared via `Arc` so cloning is
//!   `O(1)` and stack usage stays tiny across all consensus actors.

use bytes::BufMut;
use commonware_codec::{
    types::lazy::Lazy, util::max_items_size, Buf, Encode, EncodeSize, Error as CodecError,
    FixedSize, Read, ReadExt, ReadRangeExt, Write,
};
use commonware_consensus::{
    simplex::{
        scheme::Namespace as SimplexNamespace,
        types::{Activity, Attributable, Finalize, Notarize, Nullify, Subject as SimplexSubject},
    },
    Epochable, Viewable,
};
use commonware_cryptography::{
    certificate::{
        AssemblyError, Attestation, Membership, Namespace as CertificateNamespace,
        Scheme as CertificateScheme, Signers, Subject as CertificateSubject, Verification,
        Verifier as CertificateVerifier,
    },
    Digest, PrivateKey as CwPrivateKey, PublicKey as CwPublicKey, Signature as CwSignature,
    Signer as CwSigner, Verifier as CwVerifier,
};
use commonware_math::algebra::Random;
use commonware_parallel::Strategy;
use commonware_utils::{
    bitmap::BitMap,
    iter::NonEmpty,
    ordered::{Quorum, Set},
    Array, N3f1, Participant, Span, Widen,
};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as FipsSigner, Verifier as FipsVerifier};
use qtn_core::{
    committee::{
        qtn_mldsa65_namespaced_payload, SigningFraudEvidence, QTN_COMMONWARE_MLDSA65_CTX,
        QTN_SIMPLEX_BASE_NAMESPACE,
    },
    ring::{PK_BYTES, SIG_BYTES},
};
use rand_core::CryptoRng;
use serde_bytes::{ByteArray, ByteBuf};
use std::collections::BTreeSet;
use std::fmt::{Debug, Display, Formatter};
use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Seed length for FIPS 204 `ML-DSA-65` key generation (`32` bytes).
pub const MLDSA65_SEED_LEN: usize = 32;

/// Deterministic FIPS 204 `ML-DSA-65` private key implementing Commonware's [`CwSigner`] and
/// [`CwPrivateKey`] traits.
///
/// Serializes as its compact 32-byte FIPS 204 `xi` seed and zeroizes all secret key material when
/// the last handle drops.
#[derive(Clone)]
pub struct MlDsa65PrivateKey {
    seed: Arc<Zeroizing<[u8; MLDSA65_SEED_LEN]>>,
    pk_bytes: Arc<[u8; PK_BYTES]>,
    sk_bytes: Arc<Zeroizing<[u8; ml_dsa_65::SK_LEN]>>,
}

impl MlDsa65PrivateKey {
    /// Deterministically expands a 32-byte FIPS 204 `xi` seed into an `ML-DSA-65` keypair.
    pub fn from_seed_bytes(seed: [u8; MLDSA65_SEED_LEN]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
        Self {
            seed: Arc::new(Zeroizing::new(seed)),
            pk_bytes: Arc::new(pk.into_bytes()),
            sk_bytes: Arc::new(Zeroizing::new(sk.into_bytes())),
        }
    }

    /// Returns a read-only reference to the 32-byte FIPS 204 seed.
    pub fn seed_bytes(&self) -> &[u8; MLDSA65_SEED_LEN] {
        &self.seed
    }

    /// Returns the raw FIPS 204 `ML-DSA-65` secret key bytes (`4,032 B`).
    pub fn raw_sk_bytes(&self) -> &[u8; ml_dsa_65::SK_LEN] {
        &self.sk_bytes
    }

    /// Returns the raw FIPS 204 `ML-DSA-65` public key bytes (`1,952 B`).
    pub fn raw_pk_bytes(&self) -> &[u8; PK_BYTES] {
        &self.pk_bytes
    }

    /// Produces a deterministic FIPS 204 `ML-DSA-65` signature over `(namespace, msg)` using
    /// `rnd = 0^32` (FIPS 204 Algorithm 2 deterministic mode).
    pub fn sign_deterministic(&self, namespace: &[u8], msg: &[u8]) -> MlDsa65Signature {
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(**self.sk_bytes)
            .expect("validated ML-DSA-65 secret key");
        let payload = qtn_mldsa65_namespaced_payload(namespace, msg);
        let sig = sk
            .try_sign_with_seed(&[0u8; 32], &payload, QTN_COMMONWARE_MLDSA65_CTX)
            .expect("deterministic ML-DSA-65 signing");
        MlDsa65Signature(Arc::new(sig))
    }
}

impl Debug for MlDsa65PrivateKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "MlDsa65PrivateKey(pk={}..)", hex::encode(&self.pk_bytes[..8]))
    }
}

impl Display for MlDsa65PrivateKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        Debug::fmt(self, f)
    }
}

impl Random for MlDsa65PrivateKey {
    fn random(mut rng: impl CryptoRng) -> Self {
        let mut seed = Zeroizing::new([0u8; MLDSA65_SEED_LEN]);
        rng.fill_bytes(&mut *seed);
        Self::from_seed_bytes(*seed)
    }
}

impl Write for MlDsa65PrivateKey {
    fn write(&self, buf: &mut impl BufMut) {
        (*self.seed).write(buf);
    }
}

impl Read for MlDsa65PrivateKey {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let raw = Zeroizing::new(<[u8; MLDSA65_SEED_LEN]>::read(buf)?);
        Ok(Self::from_seed_bytes(*raw))
    }
}

impl FixedSize for MlDsa65PrivateKey {
    const SIZE: usize = MLDSA65_SEED_LEN;
}

impl CwSigner for MlDsa65PrivateKey {
    type Signature = MlDsa65Signature;
    type PublicKey = MlDsa65PublicKey;

    fn public_key(&self) -> Self::PublicKey {
        MlDsa65PublicKey(Arc::clone(&self.pk_bytes))
    }

    fn sign(&self, namespace: &[u8], msg: &[u8]) -> Self::Signature {
        self.sign_deterministic(namespace, msg)
    }
}

impl CwPrivateKey for MlDsa65PrivateKey {}

/// Validated FIPS 204 `ML-DSA-65` public key (`1,952` bytes) implementing Commonware's
/// [`CwPublicKey`], [`CwVerifier`], [`Span`], and [`Array`] traits.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub struct MlDsa65PublicKey(Arc<[u8; PK_BYTES]>);

impl MlDsa65PublicKey {
    /// Parses and validates a `1,952`-byte FIPS 204 `ML-DSA-65` public key.
    pub fn from_bytes(raw: [u8; PK_BYTES]) -> Result<Self, CodecError> {
        ml_dsa_65::PublicKey::try_from_bytes(raw)
            .map_err(|_| CodecError::Invalid("MlDsa65PublicKey", "malformed FIPS 204 public key"))?;
        Ok(Self(Arc::new(raw)))
    }

    /// Returns the raw `1,952`-byte public key array.
    pub fn as_array(&self) -> &[u8; PK_BYTES] {
        &self.0
    }
}

impl Hash for MlDsa65PublicKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_slice().hash(state);
    }
}

impl AsRef<[u8]> for MlDsa65PublicKey {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl Deref for MlDsa65PublicKey {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.0.as_slice()
    }
}

impl Debug for MlDsa65PublicKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "mldsa65:{}", hex::encode(&self.0[..12]))
    }
}

impl Display for MlDsa65PublicKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(&self.0[..16]))
    }
}

impl Write for MlDsa65PublicKey {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(self.0.as_slice());
    }
}

impl Read for MlDsa65PublicKey {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        if buf.remaining() < PK_BYTES {
            return Err(CodecError::EndOfBuffer);
        }
        let mut raw = Box::new([0u8; PK_BYTES]);
        buf.copy_to_slice(raw.as_mut_slice());
        ml_dsa_65::PublicKey::try_from_bytes(*raw)
            .map_err(|_| CodecError::Invalid("MlDsa65PublicKey", "malformed FIPS 204 public key"))?;
        Ok(Self(Arc::from(raw)))
    }
}

impl FixedSize for MlDsa65PublicKey {
    const SIZE: usize = PK_BYTES;
}

impl Span for MlDsa65PublicKey {}
impl Array for MlDsa65PublicKey {}

impl CwVerifier for MlDsa65PublicKey {
    type Signature = MlDsa65Signature;

    fn verify(&self, namespace: &[u8], msg: &[u8], sig: &Self::Signature) -> bool {
        let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(*self.0) else {
            return false;
        };
        let payload = qtn_mldsa65_namespaced_payload(namespace, msg);
        pk.verify(&payload, &sig.0, QTN_COMMONWARE_MLDSA65_CTX)
    }
}

impl CwPublicKey for MlDsa65PublicKey {}

/// FIPS 204 `ML-DSA-65` signature (`3,309` bytes) implementing Commonware's [`CwSignature`],
/// [`Span`], and [`Array`] traits.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
pub struct MlDsa65Signature(Arc<[u8; SIG_BYTES]>);

impl MlDsa65Signature {
    /// Wraps a raw `3,309`-byte `ML-DSA-65` signature.
    pub fn from_bytes(raw: [u8; SIG_BYTES]) -> Self {
        Self(Arc::new(raw))
    }

    /// Returns the raw `3,309`-byte signature array.
    pub fn as_array(&self) -> &[u8; SIG_BYTES] {
        &self.0
    }
}

impl Hash for MlDsa65Signature {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_slice().hash(state);
    }
}

impl AsRef<[u8]> for MlDsa65Signature {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl Deref for MlDsa65Signature {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.0.as_slice()
    }
}

impl Debug for MlDsa65Signature {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "MlDsa65Sig({}..)", hex::encode(&self.0[..8]))
    }
}

impl Display for MlDsa65Signature {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(&self.0[..12]))
    }
}

impl Write for MlDsa65Signature {
    fn write(&self, buf: &mut impl BufMut) {
        buf.put_slice(self.0.as_slice());
    }
}

impl Read for MlDsa65Signature {
    type Cfg = ();

    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        if buf.remaining() < SIG_BYTES {
            return Err(CodecError::EndOfBuffer);
        }
        let mut raw = Box::new([0u8; SIG_BYTES]);
        buf.copy_to_slice(raw.as_mut_slice());
        Ok(Self(Arc::from(raw)))
    }
}

impl FixedSize for MlDsa65Signature {
    const SIZE: usize = SIG_BYTES;
}

impl Span for MlDsa65Signature {}
impl Array for MlDsa65Signature {}
impl CwSignature for MlDsa65Signature {}

/// Attributable `ML-DSA-65` quorum certificate pairing a compact signer bitmap with each signer's
/// independent FIPS 204 `ML-DSA-65` signature.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MlDsa65Certificate {
    pub signers: Signers,
    pub signatures: Vec<Lazy<MlDsa65Signature>>,
}

impl MlDsa65Certificate {
    /// Empty placeholder certificate (`signers.count() == 0`, `encoded_certificate.is_empty()`)
    /// used in memory for cold (>24h pruned) blocks synchronized via `BatchFinalityAuth::LandmarkAnchored`.
    pub fn empty_placeholder(participants: usize) -> Self {
        Self {
            signers: Signers::new(participants as u32, std::iter::empty())
                .expect("empty Signers::new is infallible"),
            signatures: Vec::new(),
        }
    }
}

impl Write for MlDsa65Certificate {
    fn write(&self, writer: &mut impl BufMut) {
        self.signers.write(writer);
        self.signatures.write(writer);
    }
}

impl EncodeSize for MlDsa65Certificate {
    fn encode_size(&self) -> usize {
        self.signers.encode_size() + self.signatures.encode_size()
    }
}

impl Read for MlDsa65Certificate {
    type Cfg = usize;

    fn read_cfg(reader: &mut impl Buf, participants: &usize) -> Result<Self, CodecError> {
        let signers = Signers::read_cfg(reader, participants)?;
        if signers.count() == 0 {
            return Err(CodecError::Invalid(
                "MlDsa65Certificate",
                "certificate contains no signers",
            ));
        }
        let signatures = Vec::<Lazy<MlDsa65Signature>>::read_range(reader, ..=*participants)?;
        if signers.count() != signatures.len() {
            return Err(CodecError::Invalid(
                "MlDsa65Certificate",
                "signers bitmap count and signatures count differ",
            ));
        }
        Ok(Self {
            signers,
            signatures,
        })
    }
}

/// Attributable FIPS 204 `ML-DSA-65` signing scheme for Commonware `simplex` under the `N3f1`
/// Byzantine fault model (`43-of-64` quorum on QTN's 64-validator L1 committee).
#[derive(Clone, Debug)]
pub struct MlDsa65SimplexScheme {
    participants: Set<MlDsa65PublicKey>,
    signer: Option<(Participant, MlDsa65PrivateKey)>,
    member: Option<Participant>,
    namespace: SimplexNamespace,
}

impl MlDsa65SimplexScheme {
    /// Creates a signing instance for a local validator inside `participants`.
    /// Returns `None` if `private_key.public_key()` is not in `participants`.
    pub fn signer(
        namespace: &[u8],
        participants: Set<MlDsa65PublicKey>,
        private_key: MlDsa65PrivateKey,
    ) -> Option<Self> {
        let pk = private_key.public_key();
        let index = Quorum::index(&participants, &pk)?;
        Some(Self {
            participants,
            signer: Some((index, private_key)),
            member: None,
            namespace: SimplexNamespace::derive(namespace),
        })
    }

    /// Creates a read-only verifier instance for external observers, L2 signers, or light clients.
    pub fn verifier(namespace: &[u8], participants: Set<MlDsa65PublicKey>) -> Self {
        Self {
            participants,
            signer: None,
            member: None,
            namespace: SimplexNamespace::derive(namespace),
        }
    }

    /// Creates a read-only member instance that knows its own index in `participants`.
    pub fn member(
        namespace: &[u8],
        participants: Set<MlDsa65PublicKey>,
        public_key: &MlDsa65PublicKey,
    ) -> Option<Self> {
        let index = Quorum::index(&participants, public_key)?;
        Some(Self {
            participants,
            signer: None,
            member: Some(index),
            namespace: SimplexNamespace::derive(namespace),
        })
    }

    /// Returns the public key at participant index `p`, if in bounds.
    pub fn participant_key(&self, p: Participant) -> Option<&MlDsa65PublicKey> {
        self.participants.get(usize::from(p))
    }

    /// Returns the local validator's signing key (`None` for verifier / member instances).
    pub fn signing_key(&self) -> Option<&MlDsa65PrivateKey> {
        self.signer.as_ref().map(|(_, sk)| sk)
    }

    /// Verifies a certificate in parallel across `strategy`.
    fn verify_cert_inner<D: Digest>(
        &self,
        subject: SimplexSubject<'_, D>,
        certificate: &MlDsa65Certificate,
        strategy: &impl Strategy,
    ) -> bool {
        if certificate.signers.len() != self.participants.len() {
            return false;
        }
        if certificate.signers.count() != certificate.signatures.len() {
            return false;
        }
        if certificate.signers.count() < Widen::widen(self.participants.quorum::<N3f1>()) {
            return false;
        }
        let namespace = subject.namespace(&self.namespace);
        let message = subject.message();
        let pairs: Vec<(Participant, &Lazy<MlDsa65Signature>)> = certificate
            .signers
            .iter()
            .zip(certificate.signatures.iter())
            .collect();
        let results = strategy.map_collect_vec(pairs, |(signer, sig)| {
            let Some(pk) = self.participants.get(usize::from(signer)) else {
                return false;
            };
            let Some(sig) = sig.get() else {
                return false;
            };
            pk.verify(namespace, &message, sig)
        });
        results.into_iter().all(|ok| ok)
    }
}

impl CertificateVerifier for MlDsa65SimplexScheme {
    type Subject<'a, D: Digest> = SimplexSubject<'a, D>;
    type Faults = N3f1;
    type PublicKey = MlDsa65PublicKey;
    type Certificate = MlDsa65Certificate;

    fn verify_certificate<R, D>(
        &self,
        _rng: &mut R,
        subject: Self::Subject<'_, D>,
        certificate: &Self::Certificate,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        self.verify_cert_inner(subject, certificate, strategy)
    }

    fn verify_certificates<'a, R, D, I>(
        &self,
        _rng: &mut R,
        certificates: NonEmpty<I>,
        strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
        I: Iterator<Item = (Self::Subject<'a, D>, &'a Self::Certificate)>,
    {
        for (subject, cert) in certificates {
            if !self.verify_cert_inner(subject, cert, strategy) {
                return false;
            }
        }
        true
    }

    fn is_batchable() -> bool {
        false
    }

    fn max_certificate_size(participants: u32) -> usize {
        BitMap::<1>::max_encode_size(u64::from(participants))
            + max_items_size(Widen::widen(participants), SIG_BYTES)
    }

    fn certificate_codec_config(&self) -> <Self::Certificate as Read>::Cfg {
        self.participants.len()
    }

    fn certificate_codec_config_unbounded() -> <Self::Certificate as Read>::Cfg {
        u32::MAX as usize
    }
}

impl CertificateScheme for MlDsa65SimplexScheme {
    type Signature = MlDsa65Signature;

    fn me(&self) -> Option<Membership> {
        self.signer
            .as_ref()
            .map(|(idx, _)| Membership::Signer(*idx))
            .or(self.member.map(Membership::Member))
    }

    fn participants(&self) -> &Set<Self::PublicKey> {
        &self.participants
    }

    fn sign<D: Digest>(&self, subject: Self::Subject<'_, D>) -> Option<Attestation<Self>> {
        let (index, sk) = self.signer.as_ref()?;
        let sig = sk.sign_deterministic(subject.namespace(&self.namespace), &subject.message());
        Some(Attestation {
            signer: *index,
            signature: sig.into(),
        })
    }

    fn verify_attestation<R, D>(
        &self,
        _rng: &mut R,
        subject: Self::Subject<'_, D>,
        attestation: &Attestation<Self>,
        _strategy: &impl Strategy,
    ) -> bool
    where
        R: CryptoRng,
        D: Digest,
    {
        let Some(pk) = self.participants.get(usize::from(attestation.signer)) else {
            return false;
        };
        let Some(sig) = attestation.signature.get() else {
            return false;
        };
        pk.verify(subject.namespace(&self.namespace), &subject.message(), sig)
    }

    fn verify_attestations<R, D, I>(
        &self,
        _rng: &mut R,
        subject: Self::Subject<'_, D>,
        attestations: I,
        strategy: &impl Strategy,
    ) -> Verification<Self>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: Send,
    {
        let namespace = subject.namespace(&self.namespace);
        let message = subject.message();
        let items: Vec<Attestation<Self>> = attestations.into_iter().collect();
        let checked = strategy.map_collect_vec(items, |att| {
            let ok = self
                .participants
                .get(usize::from(att.signer))
                .and_then(|pk| {
                    att.signature
                        .get()
                        .map(|sig| pk.verify(namespace, &message, sig))
                })
                .unwrap_or(false);
            (att, ok)
        });
        let mut verified = Vec::new();
        let mut invalid = BTreeSet::new();
        for (att, ok) in checked {
            if ok {
                verified.push(att);
            } else {
                invalid.insert(att.signer);
            }
        }
        Verification::new(verified, invalid.into_iter().collect())
    }

    fn optimistic_assemble<'a, R, D, I, J>(
        &self,
        rng: &mut R,
        subject: Self::Subject<'_, D>,
        pending: I,
        verified: J,
        strategy: &impl Strategy,
    ) -> Result<Self::Certificate, Verification<Self>>
    where
        R: CryptoRng,
        D: Digest,
        I: IntoIterator<Item = Attestation<Self>>,
        I::IntoIter: ExactSizeIterator + Send,
        J: IntoIterator<Item = &'a Attestation<Self>>,
        J::IntoIter: Send,
    {
        commonware_cryptography::certificate::verify_then_assemble(
            self, rng, subject, pending, verified, strategy,
        )
    }

    fn assemble<I>(
        &self,
        attestations: NonEmpty<I>,
        _strategy: &impl Strategy,
    ) -> Result<Self::Certificate, AssemblyError>
    where
        I: Iterator<Item = Attestation<Self>> + Send,
    {
        let mut entries = Vec::new();
        for Attestation { signer, signature } in attestations {
            self.participants
                .get(usize::from(signer))
                .ok_or(AssemblyError::UnknownSigner(signer))?;
            let sig = signature
                .get()
                .cloned()
                .ok_or(AssemblyError::MalformedSignature(signer))?;
            entries.push((signer, sig));
        }
        entries.sort_by_key(|(signer, _)| *signer);
        let (signer_indices, signatures): (Vec<Participant>, Vec<MlDsa65Signature>) =
            entries.into_iter().unzip();
        let signers = Signers::try_from((&self.participants, signer_indices))?;
        let required = self.participants.quorum::<N3f1>();
        let found = u32::try_from(signers.count()).expect("signer count exceeds u32::MAX");
        if found < required {
            return Err(AssemblyError::InsufficientAttestations(required, found));
        }
        let signatures = signatures.into_iter().map(Lazy::from).collect();
        Ok(MlDsa65Certificate {
            signers,
            signatures,
        })
    }

    fn is_attributable() -> bool {
        true
    }
}

/// Converts a Simplex equivocation [`Activity`] produced under [`QTN_SIMPLEX_BASE_NAMESPACE`] into
/// the culprit's [`MlDsa65PublicKey`] and an on-chain [`SigningFraudEvidence::L1ConsensusEquivocation`]
/// directly accepted by `QuantumTrustChain`'s `SubmitSigningFraudProof` slashing handler.
pub fn activity_to_l1_equivocation<D: Digest>(
    scheme: &MlDsa65SimplexScheme,
    activity: &Activity<MlDsa65SimplexScheme, D>,
) -> Option<(MlDsa65PublicKey, SigningFraudEvidence)> {
    match activity {
        Activity::ConflictingNotarize(ev) => {
            let culprit_pk = scheme.participant_key(ev.signer())?.clone();
            let mut raw = ev.encode();
            let n1 = Notarize::<MlDsa65SimplexScheme, D>::read(&mut raw).ok()?;
            let n2 = Notarize::<MlDsa65SimplexScheme, D>::read(&mut raw).ok()?;
            let sig1 = *n1.attestation.signature.get()?.as_array();
            let sig2 = *n2.attestation.signature.get()?.as_array();
            Some((
                culprit_pk,
                SigningFraudEvidence::L1ConsensusEquivocation {
                    epoch: ev.epoch().get(),
                    view: ev.view().get(),
                    kind: 1,
                    msg_a: ByteBuf::from(n1.proposal.encode().to_vec()),
                    sig_a: ByteArray::new(sig1),
                    msg_b: ByteBuf::from(n2.proposal.encode().to_vec()),
                    sig_b: ByteArray::new(sig2),
                },
            ))
        }
        Activity::ConflictingFinalize(ev) => {
            let culprit_pk = scheme.participant_key(ev.signer())?.clone();
            let mut raw = ev.encode();
            let f1 = Finalize::<MlDsa65SimplexScheme, D>::read(&mut raw).ok()?;
            let f2 = Finalize::<MlDsa65SimplexScheme, D>::read(&mut raw).ok()?;
            let sig1 = *f1.attestation.signature.get()?.as_array();
            let sig2 = *f2.attestation.signature.get()?.as_array();
            Some((
                culprit_pk,
                SigningFraudEvidence::L1ConsensusEquivocation {
                    epoch: ev.epoch().get(),
                    view: ev.view().get(),
                    kind: 2,
                    msg_a: ByteBuf::from(f1.proposal.encode().to_vec()),
                    sig_a: ByteArray::new(sig1),
                    msg_b: ByteBuf::from(f2.proposal.encode().to_vec()),
                    sig_b: ByteArray::new(sig2),
                },
            ))
        }
        Activity::NullifyFinalize(ev) => {
            let culprit_pk = scheme.participant_key(ev.signer())?.clone();
            let mut raw = ev.encode();
            let nu = Nullify::<MlDsa65SimplexScheme>::read(&mut raw).ok()?;
            let fi = Finalize::<MlDsa65SimplexScheme, D>::read(&mut raw).ok()?;
            let sig_nu = *nu.attestation.signature.get()?.as_array();
            let sig_fi = *fi.attestation.signature.get()?.as_array();
            Some((
                culprit_pk,
                SigningFraudEvidence::L1ConsensusEquivocation {
                    epoch: ev.epoch().get(),
                    view: ev.view().get(),
                    kind: 3,
                    msg_a: ByteBuf::from(nu.round.encode().to_vec()),
                    sig_a: ByteArray::new(sig_nu),
                    msg_b: ByteBuf::from(fi.proposal.encode().to_vec()),
                    sig_b: ByteArray::new(sig_fi),
                },
            ))
        }
        _ => None,
    }
}

/// Helper returning the default QTN Simplex base namespace (`QTN-SIMPLEX-V1`).
pub const fn default_simplex_namespace() -> &'static [u8] {
    QTN_SIMPLEX_BASE_NAMESPACE
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_consensus::{
        simplex::types::{
            ConflictingFinalize, ConflictingNotarize, NullifyFinalize, Proposal,
        },
        types::{Epoch, Round, View},
    };
    use commonware_cryptography::{sha256::Digest as Sha256Digest, Hasher as _, Sha256};
    use commonware_parallel::Sequential;
    use commonware_utils::TryCollect;
    use qtn_core::committee::verify_signing_fraud_evidence;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    #[test]
    fn mldsa65_simplex_scheme_certificates_and_equivocation_bridge() {
        let mut rng = ChaCha20Rng::seed_from_u64(0x4D4C_D5A6);
        let sks: Vec<MlDsa65PrivateKey> = (0..4)
            .map(|i| MlDsa65PrivateKey::from_seed_bytes([0x10 + i; 32]))
            .collect();
        let participants: Set<MlDsa65PublicKey> = sks
            .iter()
            .map(|sk| sk.public_key())
            .try_collect()
            .expect("unique keys");
        let schemes: Vec<MlDsa65SimplexScheme> = sks
            .iter()
            .map(|sk| {
                MlDsa65SimplexScheme::signer(
                    QTN_SIMPLEX_BASE_NAMESPACE,
                    participants.clone(),
                    sk.clone(),
                )
                .unwrap()
            })
            .collect();
        let verifier =
            MlDsa65SimplexScheme::verifier(QTN_SIMPLEX_BASE_NAMESPACE, participants.clone());

        let round = Round::new(Epoch::new(1), View::new(5));
        let p1 = Proposal::new(round, View::new(4), Sha256::hash(&[b"block-A"]));
        let p2 = Proposal::new(round, View::new(4), Sha256::hash(&[b"block-B"]));

        // Deterministic signature check: signing twice produces identical bytes.
        let n_a = Notarize::sign(&schemes[0], p1.clone()).unwrap();
        let n_a_again = Notarize::sign(&schemes[0], p1.clone()).unwrap();
        assert_eq!(n_a.attestation.signature, n_a_again.attestation.signature);

        // Assemble a 3-of-4 certificate and verify roundtrip encoding + verification.
        let atts = [0usize, 1, 2].map(|i| {
            schemes[i]
                .sign::<Sha256Digest>(SimplexSubject::Notarize { proposal: &p1 })
                .unwrap()
        });
        let cert = schemes[0]
            .assemble(NonEmpty::new(atts[0].clone(), atts[1..].iter().cloned()), &Sequential)
            .expect("quorum assembly");
        let mut encoded = cert.encode();
        let decoded = MlDsa65Certificate::read_cfg(&mut encoded, &4).unwrap();
        assert_eq!(cert, decoded);
        assert!(verifier.verify_certificate(
            &mut rng,
            SimplexSubject::Notarize { proposal: &p1 },
            &decoded,
            &Sequential,
        ));
        assert!(!verifier.verify_certificate(
            &mut rng,
            SimplexSubject::Notarize { proposal: &p2 },
            &decoded,
            &Sequential,
        ));

        // ConflictingNotarize -> on-chain L1ConsensusEquivocation verification!
        let n_b = Notarize::sign(&schemes[0], p2.clone()).unwrap();
        let cn = Activity::ConflictingNotarize(ConflictingNotarize::new(n_a, n_b));
        let (culprit_pk, ev) = activity_to_l1_equivocation(&verifier, &cn).unwrap();
        assert_eq!(culprit_pk, sks[0].public_key());
        let ev_bytes = cbor2::to_canonical_vec(&ev).unwrap();
        verify_signing_fraud_evidence(5, culprit_pk.as_array(), &ev_bytes)
            .expect("on-chain L1ConsensusEquivocation must verify ConflictingNotarize");

        // ConflictingFinalize -> on-chain L1ConsensusEquivocation verification!
        let f_a = Finalize::sign(&schemes[1], p1.clone()).unwrap();
        let f_b = Finalize::sign(&schemes[1], p2.clone()).unwrap();
        let cf = Activity::ConflictingFinalize(ConflictingFinalize::new(f_a.clone(), f_b));
        let (pk1, ev_cf) = activity_to_l1_equivocation(&verifier, &cf).unwrap();
        assert_eq!(pk1, sks[1].public_key());
        verify_signing_fraud_evidence(5, pk1.as_array(), &cbor2::to_canonical_vec(&ev_cf).unwrap())
            .expect("on-chain L1ConsensusEquivocation must verify ConflictingFinalize");

        // NullifyFinalize -> on-chain L1ConsensusEquivocation verification!
        let nu = Nullify::sign::<Sha256Digest>(&schemes[1], round).unwrap();
        let nf = Activity::NullifyFinalize(NullifyFinalize::new(nu, f_a));
        let (pk1_nf, ev_nf) = activity_to_l1_equivocation(&verifier, &nf).unwrap();
        assert_eq!(pk1_nf, sks[1].public_key());
        verify_signing_fraud_evidence(
            5,
            pk1_nf.as_array(),
            &cbor2::to_canonical_vec(&ev_nf).unwrap(),
        )
        .expect("on-chain L1ConsensusEquivocation must verify NullifyFinalize");
    }
}
