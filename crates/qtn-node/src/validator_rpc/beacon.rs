//! Finalized beacon, timestamp and timelock proofs. Each published tip owns
//! its own single-flight cells so a slow build can never replace a newer tip.
use super::*;
use qtn_core::{
    block::{CanonicalSysOpEntry, CanonicalTxEntry, CanonicalTxPayload, SimplexHeader},
    chain_kernel::{QuantumTrustChain, SystemPrimitivePayload},
    light_client::{SimplexBeaconProofCbor, SimplexTsaProofCbor},
    mtc_plants::mtc_node_hash,
    state_delta::{TimestampAnchorRecord, TimestampSource},
    system_ops::SystemOp,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

const IMMUTABLE: &str = "public, max-age=31536000, immutable";
const HISTORY_LIMIT: usize = 23 * 1024 * 1024;
type Bytes = Arc<[u8]>;
type RpcResult<T> = Result<T, Error>;

pub(crate) struct TipBeaconBundleCache {
    height: u64,
    header_hash: [u8; 32],
    legacy_key: [u8; 32],
    replies: [OnceLock<Bytes>; 2],
    building: [Mutex<()>; 2],
}

impl TipBeaconBundleCache {
    pub(crate) fn new(chain: &QuantumTrustChain) -> Self {
        Self {
            height: chain.height,
            header_hash: chain.last_block_header_hash,
            legacy_key: *chain.threshold_accounting.master.master_key_id,
            replies: Default::default(),
            building: Default::default(),
        }
    }

    fn get_or_build(
        &self,
        cbor: bool,
        build: impl FnOnce() -> RpcResult<(Bytes, u64)>,
    ) -> RpcResult<Bytes> {
        let i = usize::from(cbor);
        let cell = &self.replies[i];
        if let Some(bytes) = cell.get() {
            return Ok(bytes.clone());
        }
        let _guard = self.building[i].lock().unwrap();
        if let Some(bytes) = cell.get() {
            return Ok(bytes.clone());
        }
        let (bytes, height) = build()?;
        // Storage commits trail the published tip. Serve that proof, but pin
        // only a reply that describes this exact tip.
        if height != self.height {
            return Ok(bytes);
        }
        Ok(cell.get_or_init(|| bytes).clone())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Target {
    Latest,
    Height(u64),
    Round(u64),
    Timestamp([u8; 32]),
    Timelock(u64),
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    target: Target,
    cbor: bool,
    landmark: Option<u64>,
    omit_pks: bool,
}

impl Key {
    fn parse(req: &SimpleHttpRequest) -> RpcResult<Self> {
        let path = &req.path;
        let positive = |raw: &str| {
            raw.parse::<u64>()
                .ok()
                .filter(|n| *n != 0)
                .ok_or(Error::Bad("height or round must be a positive integer"))
        };
        let target = if path == "/rpc/randomness/latest" {
            Target::Latest
        } else if let Some(r) = path.strip_prefix("/rpc/randomness/round/") {
            Target::Round(positive(r)?)
        } else if let Some(h) = path.strip_prefix("/rpc/randomness/") {
            Target::Height(positive(h)?)
        } else if let Some(d) = path.strip_prefix("/rpc/tsa/") {
            Target::Timestamp(
                parse_hex_32(d, "digest").map_err(|_| Error::Bad("invalid 32-byte digest"))?,
            )
        } else {
            let secs = path
                .strip_prefix("/rpc/timelock/utc/")
                .or_else(|| path.strip_prefix("/rpc/timelock/"))
                .and_then(|s| s.parse().ok())
                .ok_or(Error::Bad("invalid unlock_unix_secs"))?;
            Target::Timelock(secs)
        };
        let cbor = wants_cbor(req);
        let landmark = parse_query_u64(&req.query, "known_landmark")
            .map_err(|_| Error::Bad("invalid known_landmark"))?;
        let portable = cbor && !matches!(target, Target::Timelock(_));
        Ok(Self {
            target,
            cbor,
            landmark: landmark.filter(|_| portable),
            omit_pks: portable && wants_omit_pks(req),
        })
    }
}

#[derive(Default)]
struct History {
    entries: BTreeMap<Key, (u64, Bytes)>,
    order: BTreeSet<(u64, Key)>,
    tick: u64,
    used: usize,
}

impl History {
    fn get(&mut self, key: Key) -> Option<Bytes> {
        let (last, bytes) = self.entries.get_mut(&key)?;
        self.order.remove(&(*last, key));
        self.tick = self.tick.wrapping_add(1);
        *last = self.tick;
        self.order.insert((*last, key));
        Some(bytes.clone())
    }

    fn insert(&mut self, key: Key, bytes: Bytes) {
        // Charge both ordered indexes and Arc overhead, including small proofs.
        const OVERHEAD: usize = 512;
        let size = bytes.len() + OVERHEAD;
        if size > HISTORY_LIMIT || self.entries.contains_key(&key) {
            return;
        }
        while self.used + size > HISTORY_LIMIT {
            let (_, old) = self.order.pop_first().unwrap();
            self.used -= self.entries.remove(&old).unwrap().1.len() + OVERHEAD;
        }
        self.used += size;
        self.tick = self.tick.wrapping_add(1);
        self.order.insert((self.tick, key));
        self.entries.insert(key, (self.tick, bytes));
    }
}

pub(super) struct ProofCache {
    tip: Arc<RwLock<Arc<TipBeaconBundleCache>>>,
    history: Mutex<History>,
    tsa_tree: Mutex<Option<ProofTree>>,
}

enum Error {
    Bad(&'static str),
    Unavailable,
    Missing(serde_json::Value),
    Locked(u64, serde_json::Value),
}

impl ProofCache {
    pub(super) fn new(tip: Arc<RwLock<Arc<TipBeaconBundleCache>>>) -> Self {
        Self {
            tip,
            history: Default::default(),
            tsa_tree: Default::default(),
        }
    }

    pub(super) fn serve(
        &self,
        stream: &mut TcpStream,
        req: &SimpleHttpRequest,
        state: &Arc<Mutex<QtnConsensusState>>,
        archive: Option<&ArchiveSender>,
    ) {
        let result = Key::parse(req).and_then(|key| {
            let tip = self.tip.read().unwrap().clone();
            // Enforce the explicit key even on immutable-cache hits.
            if matches!(key.target, Target::Timelock(_)) {
                if let Some(id) = parse_query_str(&req.query, "key_id") {
                    if id != hex::encode(tip.legacy_key) {
                        return Err(Error::Missing(json!({"error":"UNKNOWN_MASTER"})));
                    }
                }
            }
            let build = || {
                self.build(state, archive, key, &tip)
                    .map(|(bytes, height)| (Bytes::from(bytes), height))
            };
            let (bytes, policy) = if key.target == Target::Latest {
                let bytes = if key.landmark.is_none() && !key.omit_pks && tip.height > 0 {
                    tip.get_or_build(key.cbor, build)?
                } else {
                    build()?.0
                };
                (bytes, "no-store")
            } else {
                let hit = self.history.lock().unwrap().get(key);
                let bytes = match hit {
                    Some(bytes) => bytes,
                    None => {
                        let (bytes, _) = build()?;
                        self.history.lock().unwrap().insert(key, bytes.clone());
                        bytes
                    }
                };
                (bytes, IMMUTABLE)
            };
            let ct = if key.cbor {
                "application/cbor"
            } else {
                "application/json"
            };
            write_http_response_with_cache(stream, 200, "OK", ct, Some(policy), &bytes);
            Ok(())
        });
        if let Err(err) = result {
            let (status, reason, retry, body) = match err {
                Error::Bad(msg) => (400, "Bad Request", None, json!({"error":msg})),
                Error::Unavailable => (
                    503,
                    "Service Unavailable",
                    None,
                    json!({"error":"finalized proof unavailable"}),
                ),
                Error::Missing(body) => (404, "Not Found", None, body),
                Error::Locked(wait, body) => (425, "Too Early", Some(wait.to_string()), body),
            };
            write_http_response_with_headers(
                stream,
                status,
                reason,
                "application/json",
                Some("no-store"),
                retry.as_deref(),
                &serde_json::to_vec(&body).unwrap(),
            );
        }
    }

    fn build(
        &self,
        state: &Arc<Mutex<QtnConsensusState>>,
        archive: Option<&ArchiveSender>,
        key: Key,
        tip: &TipBeaconBundleCache,
    ) -> RpcResult<(Vec<u8>, u64)> {
        let prove = |k| {
            query_archive_blocking(archive, |tx| ArchiveRequest::ProveState(k, tx))
                .ok_or(Error::Unavailable)
        };
        let mut body = json!({});
        let mut anchor = None;
        let (height, kind) = match key.target {
            Target::Latest => {
                let mut height = tip.height;
                if !key.cbor {
                    let proof = prove(global_state_key())?;
                    let QtnVerifiableStateProof::Inclusion { encoded_value, .. } = &proof.proof
                    else {
                        return Err(Error::Unavailable);
                    };
                    let Ok(DecodedStateEntry::Global(g)) =
                        decode_state_db_entry(&global_state_key(), encoded_value)
                    else {
                        return Err(Error::Unavailable);
                    };
                    // QMDB may trail or overtake the tip loaded above. Its own
                    // anchored height is authoritative for this JSON proof.
                    if g.height != proof.anchor.height {
                        return Err(Error::Unavailable);
                    }
                    height = g.height;
                    body = serialize_anchored_state_proof_json(&proof);
                    body["beacon_window_blocks"] = json!(g.beacon_window_blocks);
                    body["beacon_window_slots"] = json!(g.beacon_window_slots);
                } else if height == 0 {
                    height = state
                        .lock()
                        .unwrap()
                        .last_storage_commit()
                        .ok_or(Error::Unavailable)?
                        .height;
                }
                (height, "latest")
            }
            Target::Height(height) => {
                if height > tip.height
                    && state
                        .lock()
                        .unwrap()
                        .last_storage_commit()
                        .is_none_or(|s| s.height < height)
                {
                    return Err(Error::Missing(json!({"error":"finalized block not found"})));
                }
                (height, "height")
            }
            target => {
                let k = match target {
                    Target::Round(r) => beacon_round_state_key(r),
                    Target::Timestamp(d) => tsa_digest_state_key(&d),
                    Target::Timelock(t) => timelock_utc_state_key(t),
                    _ => unreachable!(),
                };
                let entry = if key.cbor {
                    // The authoritative, finalized ledger already indexes the immutable records.
                    let local = state.lock().unwrap().beacon_entry(&k);
                    if local.is_none() && tip.height == 0 {
                        query_archive_blocking(archive, |tx| ArchiveRequest::ReadBeacon(k, tx))
                            .ok_or(Error::Unavailable)?
                    } else {
                        local
                    }
                } else {
                    let proof = prove(k)?;
                    body = serialize_anchored_state_proof_json(&proof);
                    match &proof.proof {
                        QtnVerifiableStateProof::Inclusion { encoded_value, .. } => {
                            let Ok(DecodedStateEntry::BeaconEntry(e)) =
                                decode_state_db_entry(&k, encoded_value)
                            else {
                                return Err(Error::Unavailable);
                            };
                            Some(e)
                        }
                        _ => None,
                    }
                };
                match (target, entry) {
                    (
                        Target::Round(r),
                        Some(BeaconNamespaceEntry::StrongBeacon { strong_beacon: b }),
                    ) if b.round == r => {
                        if !key.cbor {
                            body["strong_beacon_round"] = json!(r);
                            body["strongBeaconRound"] = json!(r);
                            body["target_height"] = json!(b.target_height);
                            body["resolved_height"] = json!(b.resolved_height);
                            body["resolvedHeight"] = json!(b.resolved_height);
                            body["resolved_timestamp_unix_ms"] =
                                json!(b.resolved_timestamp_unix_ms);
                            body["resolvedTimestampUnixMs"] = json!(b.resolved_timestamp_unix_ms);
                            body["strong_beacon_hex"] = json!(hex::encode(*b.beacon_output));
                            body["strongBeaconHex"] = json!(hex::encode(*b.beacon_output));
                            body["contributor_count"] = json!(b.contributor_count);
                            body["min_contributors"] = json!(b.min_contributors);
                            body["weak"] = json!(b.weak);
                            body["seed_set_root_hex"] = json!(hex::encode(*b.seed_set_root));
                            body["slashed_count"] = json!(b.slashed_contributors.len());
                            body["slashed_contributors"] = json!(b.slashed_contributors);
                            body["sk_digest_hex"] = json!(hex::encode(*b.sk_digest));
                        }
                        (b.resolved_height, "round")
                    }
                    (
                        Target::Timestamp(d),
                        Some(BeaconNamespaceEntry::TimestampAnchor {
                            timestamp_anchor: a,
                        }),
                    ) if d == *a.digest => {
                        let height = a.anchored_height;
                        anchor = Some(a);
                        (height, "timestamp")
                    }
                    (
                        Target::Timelock(t),
                        Some(BeaconNamespaceEntry::PublicTimelockKey { timelock_key: tl }),
                    ) if tl.unlock_unix_secs == t => {
                        let resolved = tl.resolved_height;
                        if key.cbor {
                            return Ok((tl.packed_sk_cbor.into_vec(), resolved));
                        }
                        body["status"] = json!("unlocked");
                        body["unlock_unix_secs"] = json!(t);
                        body["extracted_height"] = json!(tl.resolved_height);
                        body["extracted_timestamp_unix_ms"] = json!(tl.resolved_timestamp_unix_ms);
                        body["mpk_digest_hex"] = json!(hex::encode(*tl.mpk_digest));
                        body["packed_sk_bytes"] = json!(tl.packed_sk_cbor.len());
                        body["packed_sk_cbor_hex"] = json!(hex::encode(&tl.packed_sk_cbor));
                        return serde_json::to_vec(&body)
                            .map(|bytes| (bytes, resolved))
                            .map_err(|_| Error::Unavailable);
                    }
                    (Target::Timelock(t), None) => {
                        let s = state.lock().unwrap().status_summary();
                        let wait = t.saturating_sub(s.last_block_timestamp_ms / 1000);
                        let mut err = json!({
                            "unlock_unix_secs": t, "finalized_height": s.height,
                            "bft_timestamp_unix_ms": s.last_block_timestamp_ms,
                        });
                        if wait > 0 {
                            err["status"] = json!("locked");
                            err["error"] = json!("TIMELOCK_LOCKED");
                            err["retry_after_secs"] = json!(wait);
                            return Err(Error::Locked(wait, err));
                        }
                        err["status"] = json!("awaiting_extraction");
                        err["error"] = json!("TIMELOCK_NOT_ARCHIVED_YET");
                        return Err(Error::Missing(err));
                    }
                    (_, None) => return Err(Error::Missing(body)),
                    _ => return Err(Error::Unavailable),
                }
            }
        };
        let (hdr, auth, info) = simplex_proof_parts(
            state,
            archive,
            height,
            key.landmark,
            key.omit_pks,
            key.cbor,
            key.target == Target::Latest,
        )
        .ok_or(Error::Unavailable)?;
        if hdr.height != height
            || (key.target == Target::Latest
                && tip.height > 0
                && hdr.height == tip.height
                && *hdr.header_hash != tip.header_hash)
        {
            return Err(Error::Unavailable);
        }
        if let Target::Round(round) = key.target {
            if hdr
                .settled_strong_beacon
                .as_ref()
                .is_none_or(|b| b.round != round)
            {
                return Err(Error::Unavailable);
            }
        }
        if let Some(a) = anchor {
            let (ord, entry, path) = self
                .path(info.simplex_block, &hdr, &a)
                .ok_or(Error::Unavailable)?;
            if key.cbor {
                let (tx_entry, sysop_entry) = match entry {
                    Leaf::Tx(t) => (Some(t), None),
                    Leaf::Op(op) => (None, Some(op)),
                };
                return cbor2::to_canonical_vec(&SimplexTsaProofCbor {
                    version: 1,
                    digest: a.digest,
                    submitter: a.submitter,
                    target_header: hdr,
                    tx_ordinal: ord,
                    tx_entry,
                    sysop_entry,
                    tx_inclusion_proof: path.into(),
                    auth,
                })
                .map(|bytes| (bytes, height))
                .map_err(|_| Error::Unavailable);
            }
            body["status"] = json!("anchored");
            body["digestHex"] = json!(hex::encode(*a.digest));
            body["submitter"] = json!(a.submitter.to_string());
            body["anchoredHeight"] = json!(height);
            body["anchoredTimestampUnixMs"] = json!(hdr.timestamp_unix_ms);
            body["fastBeaconHex"] = json!(hex::encode(*hdr.block_entropy));
            body["latestStrongBeaconHex"] = json!(hex::encode(*hdr.latest_strong_beacon));
            let (prefix, raw) = match entry {
                Leaf::Tx(t) => ("tsaTx", cbor2::to_canonical_vec(&t)),
                Leaf::Op(op) => ("tsaSysOp", cbor2::to_canonical_vec(&op)),
            };
            body[format!("{prefix}Ordinal")] = json!(ord);
            body[format!("{prefix}EntryCborHex")] =
                json!(hex::encode(raw.map_err(|_| Error::Unavailable)?));
            body[format!("{prefix}InclusionProofHex")] = json!(hex::encode(path));
        } else if key.cbor {
            return cbor2::to_canonical_vec(&SimplexBeaconProofCbor {
                version: 1,
                beacon_kind: kind.into(),
                target_header: hdr,
                auth,
            })
            .map(|bytes| (bytes, height))
            .map_err(|_| Error::Unavailable);
        } else {
            body["beacon_kind"] = json!(kind);
            body["beaconKind"] = json!(kind);
            if kind != "round" {
                body["height"] = json!(height);
                body["timestamp_unix_ms"] = json!(hdr.timestamp_unix_ms);
                body["timestampUnixMs"] = json!(hdr.timestamp_unix_ms);
                body["fast_beacon_hex"] = json!(hex::encode(*hdr.block_entropy));
                body["fastBeaconHex"] = json!(hex::encode(*hdr.block_entropy));
                body["latest_strong_beacon_hex"] = json!(hex::encode(*hdr.latest_strong_beacon));
                body["latestStrongBeaconHex"] = json!(hex::encode(*hdr.latest_strong_beacon));
                body["strong_beacon_round"] = json!(hdr.latest_strong_beacon_round);
                body["strongBeaconRound"] = json!(hdr.latest_strong_beacon_round);
            }
            if kind == "height" {
                body["epoch"] = json!(hdr.epoch);
                body["view"] = json!(hdr.view);
                body["digest_hex"] = json!(hex::encode(info.digest.as_ref()));
                body["certified_digest_hex"] = json!(hex::encode(info.certified_digest.as_ref()));
                body["certificate_signers"] = json!(info.certificate_signers);
                body["block_state_root_hex"] = json!(hex::encode(*hdr.block_state_root));
                body["header_hash_hex"] = json!(hex::encode(*hdr.header_hash));
                body["block_entropy_hex"] = json!(hex::encode(*hdr.block_entropy));
                body["tx_count"] = json!(hdr.tx_count);
                body["randao_reveal_hex"] = json!(hex::encode(*hdr.randao_reveal));
                body["next_randao_commit_hex"] = json!(hex::encode(*hdr.next_randao_commit));
            }
        }
        if !attach_portable_simplex_proof_fields(&mut body, hdr, auth) {
            return Err(Error::Unavailable);
        }
        serde_json::to_vec(&body)
            .map(|bytes| (bytes, height))
            .map_err(|_| Error::Unavailable)
    }

    fn path(
        &self,
        mut block: crate::consensus_node::QtnSimplexBlock,
        hdr: &SimplexHeader,
        a: &TimestampAnchorRecord,
    ) -> Option<(u32, Leaf, Vec<u8>)> {
        if a.timestamp_unix_ms != hdr.timestamp_unix_ms || a.anchored_height != hdr.height {
            return None;
        }
        if block.canonical_txs.is_empty() {
            block.canonical_txs = block.txs.iter().map(|tx| tx.split_witness().0).collect();
        }
        if block.canonical_sys_ops.is_empty() {
            block.canonical_sys_ops = block
                .system_ops
                .iter()
                .map(|op| op.split_witness().0)
                .collect();
        }
        let txs = &block.canonical_txs;
        let ops = &block.canonical_sys_ops;
        let tx_matches = |t: &CanonicalTxEntry| {
            t.sender == a.submitter
                && t.chain_id == hdr.chain_id
                && matches!(&t.payload, CanonicalTxPayload::Standard {
                payload: SystemPrimitivePayload::AnchorTimestampDigest { digest }
            } if *digest == a.digest)
        };
        let op_matches = |o: &CanonicalSysOpEntry| {
            matches!(o, CanonicalSysOpEntry::Standard {
            op: SystemOp::AnchorTimestampDigest { digest, height, timestamp_unix_ms, owner }
        } if *digest == a.digest && *owner == a.submitter && *height == hdr.height && *timestamp_unix_ms == hdr.timestamp_unix_ms)
        };
        let source = a
            .source
            .filter(|src| match *src {
                TimestampSource::Tx { ordinal } => {
                    txs.get(ordinal as usize).is_some_and(tx_matches)
                }
                TimestampSource::SysOp { ordinal } => {
                    ops.get(ordinal as usize).is_some_and(op_matches)
                }
            })
            .or_else(|| {
                txs.iter()
                    .position(tx_matches)
                    .map(|i| TimestampSource::Tx { ordinal: i as u32 })
            })
            .or_else(|| {
                ops.iter()
                    .position(op_matches)
                    .map(|i| TimestampSource::SysOp { ordinal: i as u32 })
            })?;
        let (ordinal, leaf, root, len) = match source {
            TimestampSource::Tx { ordinal } if txs.len() == hdr.tx_count as usize => (
                ordinal,
                Leaf::Tx(txs[ordinal as usize].clone()),
                *hdr.tx_subtree_root,
                txs.len(),
            ),
            TimestampSource::SysOp { ordinal } if ops.len() == hdr.system_op_count as usize => (
                ordinal,
                Leaf::Op(ops[ordinal as usize].clone()),
                *hdr.system_ops_subtree_root,
                ops.len(),
            ),
            _ => return None,
        };
        let mut cached = self.tsa_tree.lock().unwrap();
        if cached
            .as_ref()
            .is_none_or(|t| t.root != root || t.levels[0].len() != len)
        {
            let leaves = match source {
                TimestampSource::Tx { .. } => txs.iter().map(CanonicalTxEntry::leaf_hash).collect(),
                TimestampSource::SysOp { .. } => {
                    ops.iter().map(CanonicalSysOpEntry::leaf_hash).collect()
                }
            };
            *cached = Some(ProofTree::new(root, leaves)?);
        }
        let tree = cached.as_ref()?;
        let hash = match &leaf {
            Leaf::Tx(t) => t.leaf_hash(),
            Leaf::Op(op) => op.leaf_hash(),
        };
        if tree.levels[0][ordinal as usize] != hash {
            return None;
        }
        Some((ordinal, leaf, tree.path(ordinal as usize)))
    }
}

enum Leaf {
    Tx(CanonicalTxEntry),
    Op(CanonicalSysOpEntry),
}

// One bounded subtree for different anchors and proof formats in the same block.
// An odd rightmost node is promoted unchanged, as required by RFC 9162.
struct ProofTree {
    root: [u8; 32],
    levels: Vec<Vec<[u8; 32]>>,
}

impl ProofTree {
    fn new(root: [u8; 32], leaves: Vec<[u8; 32]>) -> Option<Self> {
        if leaves.is_empty() || leaves.len() > 8192 {
            return None;
        }
        let mut levels = vec![leaves];
        while levels.last()?.len() > 1 {
            let next = levels
                .last()?
                .chunks(2)
                .map(|pair| match pair {
                    [left, right] => mtc_node_hash(left, right),
                    _ => pair[0],
                })
                .collect();
            levels.push(next);
        }
        (levels.last()?[0] == root).then_some(Self { root, levels })
    }

    fn path(&self, mut pos: usize) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(32 * (self.levels.len() - 1));
        for level in &self.levels {
            if let Some(sibling) = level.get(pos ^ 1) {
                bytes.extend_from_slice(sibling);
            }
            pos /= 2;
        }
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tip_cache_single_flight_retries_errors_and_isolates_new_heads() {
        let tip = |h| TipBeaconBundleCache {
            height: h,
            header_hash: [h as u8; 32],
            legacy_key: [0; 32],
            replies: Default::default(),
            building: Default::default(),
        };
        let heads = RwLock::new(Arc::new(tip(1)));
        let previous = heads.read().unwrap().clone();
        assert!(previous
            .get_or_build(true, || Err(Error::Unavailable))
            .is_err());
        // A storage proof for another height is served but never pinned to this tip.
        let lagging = previous
            .get_or_build(false, || Ok((Arc::from([0]), 0)))
            .ok()
            .unwrap();
        assert_eq!(&*lagging, &[0]);
        assert!(previous.replies[0].get().is_none());
        let builds = std::sync::atomic::AtomicU64::new(0);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    let bytes = previous
                        .get_or_build(true, || {
                            builds.fetch_add(1, Ordering::Relaxed);
                            Ok((Arc::from([1]), 1))
                        })
                        .ok()
                        .unwrap();
                    assert_eq!(&*bytes, &[1]);
                });
            }
        });
        assert_eq!(builds.load(Ordering::Relaxed), 1);
        let start = std::time::Instant::now();
        for _ in 0..10_000 {
            let hit = heads
                .read()
                .unwrap()
                .clone()
                .get_or_build(true, || panic!("rebuilt cached proof"))
                .ok()
                .unwrap();
            std::hint::black_box(hit);
        }
        eprintln!("tip cache average lookup {:?}", start.elapsed() / 10_000);
        *heads.write().unwrap() = Arc::new(tip(2));
        assert!(heads.read().unwrap().replies[1].get().is_none());
        assert!(previous.replies[0].get().is_none());
    }

    #[test]
    fn proof_cache_preserves_lru_and_separates_representations() {
        let mut cache = History::default();
        let base = Key {
            target: Target::Height(8),
            cbor: true,
            landmark: None,
            omit_pks: false,
        };
        let json = Key {
            cbor: false,
            ..base
        };
        let omitted = Key {
            omit_pks: true,
            ..base
        };
        let known = Key {
            landmark: Some(8),
            ..base
        };
        let bytes: Bytes = vec![7; HISTORY_LIMIT / 3 - 512].into();
        cache.insert(base, bytes.clone());
        cache.insert(json, bytes.clone());
        cache.insert(omitted, bytes.clone());
        assert!(Arc::ptr_eq(&cache.get(base).unwrap(), &bytes));
        cache.insert(known, bytes);
        assert!(cache.get(json).is_none());
        assert!(cache.used <= HISTORY_LIMIT);
        assert_eq!(cache.order.len(), 3);
    }

    #[test]
    fn tsa_paths_match_rfc9162_for_uneven_trees() {
        for n in 1..=23 {
            let leaves: Vec<[u8; 32]> = (0..n).map(|i| [i as u8; 32]).collect();
            let root = qtn_core::mtc_plants::mth_from_leaf_hashes(&leaves);
            let tree = ProofTree::new(root, leaves.clone()).unwrap();
            for i in 0..n {
                let expected =
                    qtn_core::mtc_plants::build_subtree_inclusion_proof_from_leaf_hashes(
                        &leaves, 0, n as u64, i as u64,
                    )
                    .unwrap();
                assert_eq!(tree.path(i), expected);
            }
        }
    }
}
