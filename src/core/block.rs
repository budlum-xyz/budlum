use crate::core::address::Address;
use crate::core::hash::{hash_fields_bytes, presence_tagged};
use crate::core::transaction::Transaction;

/// Decode a hex string that must represent exactly 32 bytes.
///
/// Returns `None` for anything else - wrong length, odd digit count, non-hex
/// Characters. Hash fields carried in wire structs are plain `String`s, so a
/// Peer controls their contents; callers must not fall back to interpreting a
/// Malformed value as raw bytes, because that makes the derived commitment
/// Depend on how each node happened to parse it.
fn hex_32(s: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(s).ok()?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}
use crate::crypto::primitives::{verify_signature, KeyPair};
use crate::crypto::signer::ConsensusSigner;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

pub const DEFAULT_CHAIN_ID: u64 = 45262;
use crate::consensus::pos::SlashingEvidence;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BlockHeader {
    pub index: u64,
    pub timestamp: u128,
    pub previous_hash: String,
    pub hash: String,
    pub producer: Option<Address>,
    /// The producer's seal ([`Block::seal`]). Not part of the hash
    /// preimage, like the signature.
    #[serde(default)]
    pub seal: Vec<u8>,
    pub chain_id: u64,
    pub state_root: String,
    pub tx_root: String,
    pub slashing_evidence: Option<Vec<SlashingEvidence>>,
    #[serde(default)]
    pub slashing_reports: Option<Vec<crate::registry::evidence::SlashingReport>>,
    pub nonce: u64,
    pub epoch: u64,
    pub slot: u64,
    /// The digest a domain engine binds its block to (a `PoH` segment end, a
    /// space-time response). Empty on a hub block.
    pub domain_digest: Vec<u8>,
    /// The witness a domain engine checks (a `PoH` segment, a plot opening).
    /// Empty on a hub block.
    pub domain_witness: Vec<u8>,
    /// The producer's next HCLE link, which elects it for the slot and feeds
    /// the epoch seed. All zero on genesis and on a domain block.
    #[serde(default)]
    pub hcle_reveal: [u8; 32],
    pub validator_set_hash: String,
    /// Lane A's commitment to the block (T0 block lock): the
    /// [`Block::proposal_commitment`] of the block's content. The lane B lock
    /// over this block signs it.
    #[serde(default)]
    pub proposal_commit: [u8; 32],
    /// The hash of the latest lane B lock as of this block: the lock of the
    /// parent when this block carries it, else the parent's own value.
    #[serde(default)]
    pub parent_lock_hash: [u8; 32],
    /// The ladder index as of this block.
    #[serde(default)]
    pub ladder_index: u64,
    /// The ladder value as of this block.
    #[serde(default)]
    pub ladder_value: [u8; 32],
    /// The lock state of the block ([`crate::consensus::ldf::lock::LaneFlags`]).
    #[serde(default)]
    pub lane_flags: crate::consensus::ldf::lock::LaneFlags,
    /// The hub checkpoint a domain block in the tree echoes; `None` on every
    /// hub block.
    #[serde(default)]
    pub hub_echo: Option<[u8; 32]>,
    /// The next epoch's lane A seat table root; only on the last checkpoint
    /// block of an epoch.
    #[serde(default)]
    pub next_validator_set_hash: Option<[u8; 32]>,
    /// The next epoch's lane set root (lane A and the lane B committee);
    /// only on the last checkpoint block of an epoch.
    #[serde(default)]
    pub next_lane_set_root: Option<[u8; 32]>,
    /// Shards commitment (state-machine sharding, Whitepaper v1.3). `None`
    /// when sharding is not active for this block. When present it is folded
    /// into the block hash, so the BLS finality certificate seals it.
    #[serde(default)]
    pub shards_root: Option<[u8; 32]>,
    /// Commitment to the witnesses of the block's transactions: the
    /// `witness_root` over `(txid, witness bytes)` in block order. The
    /// transaction root commits only the txids (the bodies), so this root is
    /// what makes a changed witness a different block. `None` only on
    /// devnet and testnet blocks built before; mainnet requires it.
    #[serde(default)]
    pub witness_root: Option<[u8; 32]>,
    /// The root of the block's annex, the raw proof material a stamped
    /// transaction's claim rests on (the aggregation layer). `None` on a
    /// block without an annex. Folded into the block hash when present, so
    /// the seal and the lane B lock over the hash bind it.
    #[serde(default)]
    pub annex_root: Option<[u8; 32]>,
    /// The seat participation record this checkpoint block carries (section
    /// 7.5.1): the seats whose precommits for the previous checkpoint the
    /// proposer collected. `None` on a block that is not a checkpoint. Folded
    /// into the block hash when present, because the next seat table is
    /// derived from it.
    #[serde(default)]
    pub seat_participation: Option<crate::validators::committee::SeatParticipation>,
    /// The hash of the claim frame of the block (aggregation layer, block
    /// rule 10). `None` on a block that carries no frame. Folded into the
    /// block hash when present, so the frame of a block cannot be swapped
    /// for another. On the genesis block the slot carries the commitment of
    /// the aggregation parameters instead: a chain with other rules is
    /// another chain.
    #[serde(default)]
    pub frame_hash: Option<[u8; 32]>,
    /// The digest of the LDF certificate the block carries
    /// ([`crate::consensus::ldf::certificate::LdfCertificate::digest`]). A
    /// checkpoint's certificate digest must appear in a header within two
    /// checkpoints. Folded into the block hash when present.
    #[serde(default)]
    pub ldf_certificate_digest: Option<[u8; 32]>,
    /// What the block's lanes come to: the root of its lane
    /// messages, the hours of the network and the owners' keys. `None`
    /// before the lanes open. Folded into the block hash when present.
    #[serde(default)]
    pub lanes: Option<crate::bud::lane::LaneRoots>,
}

/// Stand-in bytes hashed when slashing evidence cannot be serialized.
///
/// Derived `Serialize` on owned data cannot fail. This is not a panic because
/// the value feeds a block hash that every node recomputes: aborting here
/// would stop the whole set rather than one node, and a fixed marker keeps
/// the hash identical everywhere.
const EVIDENCE_SERIALIZE_FAILED: &[u8] = b"budlum/serialize-failed/slashing-evidence";

/// Borrowed view of the fields both `BlockHeader` and `Block` fold into the
/// block hash, so the preimage is written once.
struct BlockPreimage<'a> {
    index: u64,
    timestamp: u128,
    previous_hash: &'a str,
    tx_root: &'a str,
    nonce: u64,
    producer: Option<&'a Address>,
    slashing_evidence: Option<&'a Vec<SlashingEvidence>>,
    slashing_reports: Option<&'a Vec<crate::registry::evidence::SlashingReport>>,
    chain_id: u64,
    state_root: &'a str,
    epoch: u64,
    slot: u64,
    domain_digest: &'a [u8],
    domain_witness: &'a [u8],
    hcle_reveal: &'a [u8; 32],
    validator_set_hash: &'a str,
    lock: LockPreimage,
    shards_root: Option<&'a [u8; 32]>,
    witness_root: Option<&'a [u8; 32]>,
    annex_root: Option<&'a [u8; 32]>,
    seat_participation: Option<&'a crate::validators::committee::SeatParticipation>,
    frame_hash: Option<&'a [u8; 32]>,
    ldf_certificate_digest: Option<&'a [u8; 32]>,
    lanes: Option<&'a crate::bud::lane::LaneRoots>,
}

/// The lock fields of the header, as they enter the hash.
#[derive(Clone, Copy)]
struct LockPreimage {
    proposal_commit: [u8; 32],
    parent_lock_hash: [u8; 32],
    ladder_index: u64,
    ladder_value: [u8; 32],
    lane_flags: u8,
    hub_echo: Option<[u8; 32]>,
    next_validator_set_hash: Option<[u8; 32]>,
    next_lane_set_root: Option<[u8; 32]>,
}

impl LockPreimage {
    /// The fixed-width encoding: every field always present, the optional
    /// ones presence-tagged, so no two lock states share bytes.
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 * 3 + 8 + 1 + 33 * 3);
        out.extend_from_slice(&self.proposal_commit);
        out.extend_from_slice(&self.parent_lock_hash);
        out.extend_from_slice(&self.ladder_index.to_le_bytes());
        out.extend_from_slice(&self.ladder_value);
        out.push(self.lane_flags);
        out.extend_from_slice(&presence_tagged(self.hub_echo));
        out.extend_from_slice(&presence_tagged(self.next_validator_set_hash));
        out.extend_from_slice(&presence_tagged(self.next_lane_set_root));
        out
    }
}

fn hash_block_preimage(p: &BlockPreimage<'_>) -> [u8; 32] {
    let fields = block_preimage_fields(p);
    let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    hash_fields_bytes(&refs)
}

/// This constant is exposed for the parity test in `src/light_client/export_profile.rs`, which checks the shared crate's copy against it.
///
/// Where the lock fields sit in the block hash preimage, and where the
/// presence-tagged `next_lane_set_root` sits inside them: what an export
/// target reads the committee rotation from.
pub const PREIMAGE_LOCK_FIELD: usize = 17;
/// This constant is exposed for the parity test in `src/light_client/export_profile.rs`, which checks the shared crate's copy against it.
///
/// Offset of the presence tag of `next_lane_set_root` in the lock field.
pub const LOCK_NEXT_LANE_SET_ROOT_AT: usize = 32 + 32 + 8 + 32 + 1 + 33 + 33;

fn block_preimage_fields(p: &BlockPreimage<'_>) -> Vec<Vec<u8>> {
    let producer_bytes = p
        .producer
        .map(|addr| addr.as_bytes().to_vec())
        .unwrap_or_default();

    let evidence_bytes = p
        .slashing_evidence
        .map(|e| {
            // SECURITY: block hash input must not silently
            // Hash empty bytes on serialize failure (collision risk).
            bincode::serialize(e).unwrap_or_else(|_| EVIDENCE_SERIALIZE_FAILED.to_vec())
        })
        .unwrap_or_default();

    let index_bytes = p.index.to_le_bytes();
    let timestamp_bytes = p.timestamp.to_le_bytes();
    let nonce_bytes = p.nonce.to_le_bytes();
    let chain_id_bytes = p.chain_id.to_le_bytes();
    let epoch_bytes = p.epoch.to_le_bytes();
    let slot_bytes = p.slot.to_le_bytes();
    // Presence-tagged: an absent root and a present all-zero root used to
    // fold into the same 32 zero bytes, so two distinct headers hashed
    // (and signed) identically. The tag byte keeps them apart, the way
    // `shards_root` below already is. The domain tag is V5: the lock fields
    // replaced the storage root, so no V4 hash can be replayed as a V5 one.
    //
    // Hash-format activation policy (this header hash, the full-block
    // hash below, and the settlement global header alike):
    // `BDLM_BLOCK_V5` is the only hash domain from the hub genesis
    // onward. There is no V3-imaged chain state to carry over - mainnet
    // has not launched (its genesis timestamp is still TBD) and
    // devnet/testnet data resets with its genesis - so no dual-path
    // verification, persisted hash-format version or activation height
    // exists or is needed. The cost is deliberate: any node holding
    // pre-hub-genesis blocks must resync from the new genesis. A format change
    // AFTER launch is a different matter: it needs an explicit
    // activation height, a persisted format version, and verification
    // routed through the preimage of the block's own format, recorded
    // in the same commit as the new tag.
    let report_bytes = p
        .slashing_reports
        .map(|r| bincode::serialize(r).unwrap_or_else(|_| EVIDENCE_SERIALIZE_FAILED.to_vec()));

    let lock_bytes = p.lock.encode();
    let lane_bytes = p.lanes.map(crate::bud::lane::LaneRoots::bytes);
    // The seat participation record is consensus data: the next seat table is
    // derived from it, so the block hash seals it. Encoded here beside the
    // other buffers so the borrow outlives `fields`.
    let participation_bytes = p.seat_participation.map(|record| {
        let seats = record.seats.as_bytes();
        let mut bytes = Vec::with_capacity(16 + seats.len());
        bytes.extend_from_slice(&record.checkpoint.to_le_bytes());
        let seat_len = u64::try_from(seats.len()).unwrap_or(u64::MAX);
        bytes.extend_from_slice(&seat_len.to_le_bytes());
        bytes.extend_from_slice(seats);
        bytes
    });
    let mut fields: Vec<&[u8]> = vec![
        b"BDLM_BLOCK_V5",
        &index_bytes,
        &timestamp_bytes,
        p.previous_hash.as_bytes(),
        p.tx_root.as_bytes(),
        &nonce_bytes,
        &producer_bytes,
        &evidence_bytes,
        &chain_id_bytes,
        p.state_root.as_bytes(),
        &epoch_bytes,
        &slot_bytes,
        &p.domain_digest,
        &p.domain_witness,
        p.hcle_reveal.as_slice(),
        p.validator_set_hash.as_bytes(),
        b"BDLM_BLOCK_LOCK_FIELDS_V1",
        &lock_bytes,
    ];
    if let Some(shards_root) = &p.shards_root {
        fields.push(shards_root.as_slice());
    }
    if let Some(ref rb) = report_bytes {
        fields.push(rb.as_slice());
    }
    // Tagged so a witness root never reads as a shards root or a report
    // (each of the three is optional).
    if let Some(witness_root) = &p.witness_root {
        fields.push(b"BDLM_WITNESS_ROOT_V1");
        fields.push(witness_root.as_slice());
    }
    // Tagged and folded only when present: a block without an annex hashes
    // as it did before the field existed.
    if let Some(annex_root) = &p.annex_root {
        fields.push(b"BDLM_ANNEX_ROOT_V1");
        fields.push(annex_root.as_slice());
    }
    // Tagged and folded only when present, so a block that carries no record
    // hashes exactly as it did before the field existed.
    if let Some(bytes) = &participation_bytes {
        fields.push(b"BDLM_SEAT_PARTICIPATION_V1");
        fields.push(bytes.as_slice());
    }
    // Tagged and folded only when present, like the two above: a block
    // without a claim frame hashes exactly as it did before.
    if let Some(frame_hash) = &p.frame_hash {
        fields.push(b"BDLM_BLOCK_FRAME_HASH_V1");
        fields.push(frame_hash.as_slice());
    }
    // Tagged and folded only when present: most blocks carry no certificate.
    if let Some(digest) = &p.ldf_certificate_digest {
        fields.push(b"BDLM_BLOCK_LDF_CERT_V1");
        fields.push(digest.as_slice());
    }
    // Tagged and folded only when present: no block before the lanes.
    if let Some(bytes) = &lane_bytes {
        fields.push(b"BDLM_BLOCK_LANES_V1");
        fields.push(bytes.as_slice());
    }
    fields.iter().map(|f| f.to_vec()).collect()
}

/// The bytes a producer's seal signs: the `BDLM/LDF/SEAL/V2` context, the
/// chain, the height and the block hash, which covers every header field,
/// the witness root and the annex root.
#[must_use]
pub fn seal_message(chain_id: u64, height: u64, block_hash: &[u8; 32]) -> Vec<u8> {
    let ctx = crate::crypto::ctx::LDF_SEAL_V2;
    let mut m = Vec::with_capacity(ctx.len() + 16 + 32);
    m.extend_from_slice(ctx);
    m.extend_from_slice(&chain_id.to_le_bytes());
    m.extend_from_slice(&height.to_le_bytes());
    m.extend_from_slice(block_hash);
    m
}

impl BlockHeader {
    /// The bytes the producer's seal of this header signs.
    #[must_use]
    pub fn seal_message(&self) -> Vec<u8> {
        seal_message(self.chain_id, self.index, &self.calculate_hash_bytes())
    }

    #[must_use]
    pub fn from_block(block: &Block) -> Self {
        Self {
            index: block.index,
            timestamp: block.timestamp,
            previous_hash: block.previous_hash.clone(),
            hash: block.hash.clone(),
            producer: block.producer,
            seal: block.seal.clone(),
            chain_id: block.chain_id,
            state_root: block.state_root.clone(),
            tx_root: block.tx_root.clone(),
            slashing_evidence: block.slashing_evidence.clone(),
            slashing_reports: block.slashing_reports.clone(),
            nonce: block.nonce,
            epoch: block.epoch,
            slot: block.slot,
            domain_digest: block.domain_digest.clone(),
            domain_witness: block.domain_witness.clone(),
            hcle_reveal: block.hcle_reveal,
            validator_set_hash: block.validator_set_hash.clone(),
            proposal_commit: block.proposal_commit,
            parent_lock_hash: block.parent_lock_hash,
            ladder_index: block.ladder_index,
            ladder_value: block.ladder_value,
            lane_flags: block.lane_flags,
            hub_echo: block.hub_echo,
            next_validator_set_hash: block.next_validator_set_hash,
            next_lane_set_root: block.next_lane_set_root,
            shards_root: block.shards_root,
            witness_root: block.witness_root,
            annex_root: block.annex_root,
            seat_participation: block.seat_participation.clone(),
            frame_hash: block.frame_hash,
            ldf_certificate_digest: block.ldf_certificate_digest,
            lanes: block.lanes,
        }
    }

    #[must_use]
    pub fn calculate_hash(&self) -> String {
        hex::encode(self.calculate_hash_bytes())
    }

    #[must_use]
    pub fn calculate_hash_bytes(&self) -> [u8; 32] {
        hash_block_preimage(&BlockPreimage {
            index: self.index,
            timestamp: self.timestamp,
            previous_hash: &self.previous_hash,
            tx_root: &self.tx_root,
            nonce: self.nonce,
            producer: self.producer.as_ref(),
            slashing_evidence: self.slashing_evidence.as_ref(),
            slashing_reports: self.slashing_reports.as_ref(),
            chain_id: self.chain_id,
            state_root: &self.state_root,
            epoch: self.epoch,
            slot: self.slot,
            domain_digest: &self.domain_digest,
            domain_witness: &self.domain_witness,
            hcle_reveal: &self.hcle_reveal,
            validator_set_hash: &self.validator_set_hash,
            lock: LockPreimage {
                proposal_commit: self.proposal_commit,
                parent_lock_hash: self.parent_lock_hash,
                ladder_index: self.ladder_index,
                ladder_value: self.ladder_value,
                lane_flags: self.lane_flags.0,
                hub_echo: self.hub_echo,
                next_validator_set_hash: self.next_validator_set_hash,
                next_lane_set_root: self.next_lane_set_root,
            },
            shards_root: self.shards_root.as_ref(),
            witness_root: self.witness_root.as_ref(),
            annex_root: self.annex_root.as_ref(),
            seat_participation: self.seat_participation.as_ref(),
            frame_hash: self.frame_hash.as_ref(),
            ldf_certificate_digest: self.ldf_certificate_digest.as_ref(),
            lanes: self.lanes.as_ref(),
        })
    }

    #[must_use]
    pub fn verify_signature(&self, signature: &[u8]) -> bool {
        let producer_addr = match &self.producer {
            Some(p) => p,
            None => return false,
        };
        let binary_hash = self.calculate_hash_bytes();
        let calculated_hash = hex::encode(binary_hash);
        if calculated_hash != self.hash {
            return false;
        }
        verify_signature(&binary_hash, signature, producer_addr.as_bytes()).is_ok()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Block {
    pub index: u64,
    pub timestamp: u128,
    pub previous_hash: String,
    pub hash: String,
    pub transactions: Vec<Transaction>,
    pub nonce: u64,
    pub producer: Option<Address>,
    #[serde(default)]
    pub signature: Option<Vec<u8>>,
    /// The producer's seal: the role 0 (block) signature of its live lane A
    /// key at the block's slot over [`seal_message`], under
    /// `BDLM/LDF/SEAL/V2`. A producer whose lane A key moves one slot per
    /// block (every production key) must seal; a block without the seal is
    /// invalid ([`crate::consensus::ldf::check_block_seal`]). Empty on a block
    /// whose producer has no such key. Not part of the hash preimage, like
    /// the signature: it signs the hash.
    #[serde(default)]
    pub seal: Vec<u8>,
    pub chain_id: u64,
    pub slashing_evidence: Option<Vec<SlashingEvidence>>,
    #[serde(default)]
    pub slashing_reports: Option<Vec<crate::registry::evidence::SlashingReport>>,
    pub state_root: String,
    pub tx_root: String,
    pub epoch: u64,
    pub slot: u64,
    /// The digest a domain engine binds its block to (a `PoH` segment end, a
    /// space-time response). Empty on a hub block.
    pub domain_digest: Vec<u8>,
    /// The witness a domain engine checks (a `PoH` segment, a plot opening).
    /// Empty on a hub block.
    pub domain_witness: Vec<u8>,
    /// The producer's next HCLE link, which elects it for the slot and feeds
    /// the epoch seed. All zero on genesis and on a domain block.
    #[serde(default)]
    pub hcle_reveal: [u8; 32],
    pub validator_set_hash: String,
    /// Lane A's commitment to the block (T0 block lock): the
    /// [`Block::proposal_commitment`] of the block's content. The lane B lock
    /// over this block signs it.
    #[serde(default)]
    pub proposal_commit: [u8; 32],
    /// The hash of the latest lane B lock as of this block: the lock of the
    /// parent when this block carries it, else the parent's own value.
    #[serde(default)]
    pub parent_lock_hash: [u8; 32],
    /// The ladder index as of this block.
    #[serde(default)]
    pub ladder_index: u64,
    /// The ladder value as of this block.
    #[serde(default)]
    pub ladder_value: [u8; 32],
    /// The lock state of the block ([`crate::consensus::ldf::lock::LaneFlags`]).
    #[serde(default)]
    pub lane_flags: crate::consensus::ldf::lock::LaneFlags,
    /// The hub checkpoint a domain block in the tree echoes; `None` on every
    /// hub block.
    #[serde(default)]
    pub hub_echo: Option<[u8; 32]>,
    /// The next epoch's lane A seat table root; only on the last checkpoint
    /// block of an epoch.
    #[serde(default)]
    pub next_validator_set_hash: Option<[u8; 32]>,
    /// The next epoch's lane set root (lane A and the lane B committee);
    /// only on the last checkpoint block of an epoch.
    #[serde(default)]
    pub next_lane_set_root: Option<[u8; 32]>,
    /// Shards commitment (state-machine sharding, Whitepaper v1.3). `None`
    /// when sharding is not active for this block. When present it is folded
    /// into the block hash, so the BLS finality certificate seals it.
    #[serde(default)]
    pub shards_root: Option<[u8; 32]>,
    /// Commitment to the witnesses of the block's transactions: the
    /// `witness_root` over `(txid, witness bytes)` in block order. The
    /// transaction root commits only the txids (the bodies), so this root is
    /// what makes a changed witness a different block. `None` only on
    /// devnet and testnet blocks built before; mainnet requires it.
    #[serde(default)]
    pub witness_root: Option<[u8; 32]>,
    /// The root of the block's annex, the raw proof material a stamped
    /// transaction's claim rests on (the aggregation layer). `None` on a
    /// block without an annex. Folded into the block hash when present, so
    /// the seal and the lane B lock over the hash bind it.
    #[serde(default)]
    pub annex_root: Option<[u8; 32]>,
    /// The seat participation record this checkpoint block carries (section
    /// 7.5.1): the seats whose precommits for the previous checkpoint the
    /// proposer collected. `None` on a block that is not a checkpoint. Folded
    /// into the block hash when present, because the next seat table is
    /// derived from it.
    #[serde(default)]
    pub seat_participation: Option<crate::validators::committee::SeatParticipation>,
    /// The hash of the claim frame of the block (aggregation layer, block
    /// rule 10). `None` on a block that carries no frame. Folded into the
    /// block hash when present, so the frame of a block cannot be swapped
    /// for another. On the genesis block the slot carries the commitment of
    /// the aggregation parameters instead: a chain with other rules is
    /// another chain.
    #[serde(default)]
    pub frame_hash: Option<[u8; 32]>,
    /// The claim frame of the block: the claims its transactions use, and
    /// one proof that every object behind them was verified. Part of the
    /// body; the header commits to it through `frame_hash`.
    #[serde(default)]
    pub claim_frame: Option<crate::aggregation::frame::ClaimFrame>,
    /// The lane B lock over the parent block. Part of the body; the header
    /// commits to it through `parent_lock_hash`.
    #[serde(default)]
    pub parent_lock: Option<crate::consensus::ldf::lock::BlockLock>,
    /// The digest of the LDF certificate the block carries (see
    /// [`BlockHeader::ldf_certificate_digest`]).
    #[serde(default)]
    pub ldf_certificate_digest: Option<[u8; 32]>,
    /// The LDF certificate the block carries: the next one of the
    /// certificate chain, for a checkpoint at most two checkpoints back. Part
    /// of the body; the header commits to it through
    /// `ldf_certificate_digest`.
    #[serde(default)]
    pub ldf_certificate: Option<Box<crate::consensus::ldf::certificate::LdfCertificate>>,
    /// What the block's lanes come to: the root of its lane
    /// messages, the hours of the network and the owners' keys. `None`
    /// before the lanes open. Folded into the block hash when present.
    #[serde(default)]
    pub lanes: Option<crate::bud::lane::LaneRoots>,
    /// The lane messages of the block. The header commits to them through
    /// `lanes`; the words among them are pruned with the witnesses.
    #[serde(default)]
    pub lane_section: Option<crate::bud::lane::LaneSection>,
}

impl Block {
    #[must_use]
    pub fn new(index: u64, previous_hash: String, transactions: Vec<Transaction>) -> Self {
        Self::new_with_chain_id(index, previous_hash, transactions, DEFAULT_CHAIN_ID)
    }

    #[must_use]
    pub fn new_with_chain_id(
        index: u64,
        previous_hash: String,
        transactions: Vec<Transaction>,
        chain_id: u64,
    ) -> Self {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();

        let mut block = Self {
            index,
            timestamp,
            previous_hash,
            hash: String::new(),
            transactions,
            nonce: 0,
            producer: None,
            signature: None,
            seal: Vec::new(),
            chain_id,
            slashing_evidence: None,
            slashing_reports: None,
            state_root: String::new(),
            tx_root: String::new(),
            epoch: 0,
            slot: 0,
            domain_digest: Vec::new(),
            domain_witness: Vec::new(),
            hcle_reveal: [0u8; 32],
            validator_set_hash: String::new(),
            proposal_commit: [0u8; 32],
            parent_lock_hash: [0u8; 32],
            ladder_index: 0,
            ladder_value: [0u8; 32],
            lane_flags: crate::consensus::ldf::lock::LaneFlags::unlocked(index, chain_id),
            hub_echo: None,
            next_validator_set_hash: None,
            next_lane_set_root: None,
            shards_root: None,
            witness_root: None,
            annex_root: None,
            seat_participation: None,
            frame_hash: None,
            claim_frame: None,
            parent_lock: None,
            ldf_certificate_digest: None,
            ldf_certificate: None,
            lanes: None,
            lane_section: None,
        };
        block.tx_root = block.calculate_tx_root();
        block.hash = block.calculate_hash();
        block
    }
    #[must_use]
    pub fn genesis() -> Self {
        let mut block = Self::new(0, "0".repeat(64), vec![Transaction::genesis()]);
        block.timestamp = 0;
        block.hash = block.calculate_hash();
        block
    }

    /// Lane A's commitment to this block's content, the value the lane B
    /// lock signs: chain, height, slot, epoch, parent, producer, timestamp
    /// and the transaction, state and witness roots. The lock fields are
    /// not in it, so the commitment exists before the lock does.
    #[must_use]
    pub fn proposal_commitment(&self) -> [u8; 32] {
        let producer = self
            .producer
            .map(|addr| *addr.as_bytes())
            .unwrap_or([0u8; 32]);
        let witness = presence_tagged(self.witness_root);
        let (chain_id, index, slot, epoch, timestamp) = (
            self.chain_id.to_le_bytes(),
            self.index.to_le_bytes(),
            self.slot.to_le_bytes(),
            self.epoch.to_le_bytes(),
            self.timestamp.to_le_bytes(),
        );
        let mut fields: Vec<&[u8]> = vec![
            b"BDLM_PROPOSAL_COMMIT_V1",
            &chain_id,
            &index,
            &slot,
            &epoch,
            self.previous_hash.as_bytes(),
            &producer,
            &timestamp,
            self.tx_root.as_bytes(),
            self.state_root.as_bytes(),
            &witness,
        ];
        // The annex root joins only when the block has an annex, so the lane
        // B lock binds it and a block without one commits as before.
        if let Some(annex_root) = &self.annex_root {
            fields.push(b"BDLM_ANNEX_ROOT_V1");
            fields.push(annex_root.as_slice());
        }
        // The lane roots join only once the lanes are open.
        let lanes = self.lanes.as_ref().map(crate::bud::lane::LaneRoots::bytes);
        if let Some(lanes) = &lanes {
            fields.push(b"BDLM_LANE_ROOTS_V1");
            fields.push(lanes.as_slice());
        }
        // The lock leader's one signature over a fallback block is its lock,
        // so the commitment the lock signs binds the whole header: nobody can
        // make a second block out of one seal.
        let header = self.is_fallback().then(|| {
            let mut preimage = self.preimage();
            preimage.lock.proposal_commit = [0; 32];
            hash_block_preimage(&preimage)
        });
        if let Some(header) = &header {
            fields.push(b"BDLM_FALLBACK_BLOCK_V1");
            fields.push(header);
        }
        hash_fields_bytes(&fields)
    }

    /// The witness root of this block's transactions: each
    /// transaction's id (its body hash; a malformed id folds to all zeros,
    /// which no body hashes to) and the bincode bytes of its witness.
    #[must_use]
    pub fn calculate_witness_root(&self) -> [u8; 32] {
        let ids: Vec<[u8; 32]> = self
            .transactions
            .iter()
            .map(|tx| hex_32(&tx.hash).unwrap_or([0u8; 32]))
            .collect();
        let witnesses: Vec<Vec<u8>> = self
            .transactions
            .iter()
            .map(Transaction::witness_bytes)
            .collect();
        crate::network::witness_protocol::witness_root(&ids, &witnesses)
    }

    /// Whether the block's witnesses were pruned: every transaction's
    /// witness, or the signature of the lock it carries, is gone and the
    /// body is complete. Such a block is admitted only where this node
    /// pruned it itself: in the replay of its own chain.
    #[must_use]
    pub fn witness_is_stripped(&self) -> bool {
        // A claimed transaction never carries a witness: its authority is the
        // block's claim frame. It says nothing about pruning, so a complete
        // block of claimed transactions is not a pruned block, and the replay
        // of a node's own chain must not take it for one.
        let mut signed = self
            .transactions
            .iter()
            .filter(|tx| !tx.is_claimed())
            .peekable();
        let transactions = signed.peek().is_some()
            && signed.all(|tx| tx.witness() == crate::core::transaction::TxWitness::default());
        transactions || self.carries_pruned_lock() || self.lane_section_is_cut()
    }

    /// Whether the words of the block's lanes were pruned.
    #[must_use]
    pub fn lane_section_is_cut(&self) -> bool {
        self.lane_section
            .as_ref()
            .is_some_and(crate::bud::lane::LaneSection::is_cut)
    }

    /// The bytes the block's lane messages take of its body budget; the
    /// words have a budget of their own.
    #[must_use]
    pub fn lane_body_bytes(&self) -> usize {
        self.lane_section
            .as_ref()
            .map_or(0, crate::bud::lane::LaneSection::body_bytes)
    }

    /// Whether the lock this block carries was pruned to its kept leaf and
    /// hash.
    #[must_use]
    pub fn carries_pruned_lock(&self) -> bool {
        self.parent_lock
            .as_ref()
            .is_some_and(crate::consensus::ldf::lock::BlockLock::is_pruned)
    }

    /// The bytes of the block's witness section: every transaction witness
    /// and the lock record the block carries. The witness budget
    /// ([`crate::consensus::budget::WITNESS_BUDGET_BYTES`]) bounds it.
    #[must_use]
    pub fn witness_section_bytes(&self) -> usize {
        let witnesses = self.transactions.iter().fold(0usize, |acc, tx| {
            acc.saturating_add(tx.witness_bytes().len())
        });
        witnesses.saturating_add(
            self.parent_lock
                .as_ref()
                .map_or(0, crate::consensus::ldf::lock::BlockLock::record_bytes),
        )
    }

    /// This block with every witness removed: the transaction witnesses and
    /// the signature of the lock it carries (the lock keeps its LMS leaf and
    /// its hash). The block hash, the witness root and the header's lock and
    /// ladder fields stay: none of them covers the witnesses themselves.
    #[must_use]
    pub fn without_witnesses(&self) -> Self {
        let mut block = self.clone();
        block.transactions = block
            .transactions
            .into_iter()
            .map(|tx| tx.split_witness().0)
            .collect();
        block.parent_lock = block
            .parent_lock
            .as_ref()
            .map(crate::consensus::ldf::lock::BlockLock::without_signature);
        block.lane_section = block.lane_section.as_ref().map(|s| s.pruned(None));
        block
    }

    /// Reduce the block to its header: the transactions, the claim frame, the
    /// lock of the parent and the checkpoint certificate go, and with them the
    /// producer's signature and key. The header names each of them (`tx_root`,
    /// `frame_hash`, `parent_lock_hash`, `ldf_certificate_digest`,
    /// `producer`), so the hash is unchanged and the chain stays linked. What
    /// is left cannot be executed and must not be offered to a peer as a
    /// block: [`Self::body_is_pruned`] tells it apart.
    ///
    /// A block that never had a body loses nothing and stays whole.
    pub fn strip_body(&mut self) {
        self.transactions = Vec::new();
        self.claim_frame = None;
        self.parent_lock = None;
        self.ldf_certificate = None;
        if self.body_is_pruned() {
            self.signature = None;
            self.seal = Vec::new();
        }
    }

    /// Whether the body lacks something its header names. That is what
    /// [`Self::strip_body`] leaves of a block that had a body; a block that
    /// never had one loses nothing and is not reported.
    ///
    /// No committed block looks like this otherwise: the transaction root,
    /// the frame hash, the lock flag and the certificate digest are all
    /// checked against the body before a block joins the chain.
    #[must_use]
    pub fn body_is_pruned(&self) -> bool {
        use crate::consensus::ldf::lock::LaneFlags;
        if self.index == 0 {
            return false;
        }
        let no_transactions = self.transactions.is_empty();
        (no_transactions && self.tx_root.bytes().any(|digit| digit != b'0'))
            || (self.claim_frame.is_none() && self.frame_hash.is_some())
            || (self.parent_lock.is_none() && self.lane_flags.has(LaneFlags::LOCKED))
            || (self.ldf_certificate.is_none() && self.ldf_certificate_digest.is_some())
    }

    /// Whether the block's witness root is the one its transactions give.
    /// An absent root is admitted off mainnet only (blocks built before
    ///); mainnet requires it.
    #[must_use]
    pub fn witness_root_is_valid(&self) -> bool {
        match &self.witness_root {
            Some(root) => *root == self.calculate_witness_root(),
            None => {
                self.index == 0
                    || self.chain_id
                        != crate::core::chain_config::Network::Mainnet
                            .chain_id()
                            .value()
            }
        }
    }

    #[must_use]
    pub fn calculate_tx_root(&self) -> String {
        let mut tx_hashes: Vec<[u8; 32]> = self
            .transactions
            .iter()
            .map(|tx| {
                let mut leaf = Vec::with_capacity(1 + 32);
                leaf.push(0x00);
                // `tx.hash` is a plain `String` that arrives over the wire, so a peer
                // Can put anything in it. The previous code did
                // `hex::decode(..).unwrap_or_else(|_| tx.hash.as_bytes.to_vec)`,
                // Which silently fed the RAW BYTES of a malformed string into the
                // Merkle leaf preimage. Two nodes could then disagree on the tx root
                // For the same block - a state-root fork primitive, reachable by any
                // Peer, with no error surfaced anywhere.
                //
                // A non-hex hash is not a value we can meaningfully commit to, so it
                // Is folded into a fixed domain-separated sentinel instead. That keeps
                // This function total (it must stay infallible: callers compare the
                // Result against the block header) while making every malformed hash
                // Collapse to the SAME leaf on every node, deterministic, and
                // Guaranteed not to collide with any well-formed 32-byte hash because
                // Of the distinct 0x01 domain tag.
                if let Some(bytes) = hex_32(&tx.hash) {
                    leaf.extend_from_slice(&bytes);
                } else {
                    // Domain tag 0x01: malformed hash. The leaf commits to
                    // a digest of the string itself, not to a constant:
                    // with a constant every malformed hash produced the
                    // same leaf, so two different transaction lists
                    // shared one `tx_root`, and PoW/PoS validation does
                    // not recompute the root from `Transaction::verify`.
                    leaf[0] = 0x01;
                    leaf.extend_from_slice(&crate::core::hash::calculate_hash_bytes(
                        tx.hash.as_bytes(),
                    ));
                }
                crate::core::hash::calculate_hash_bytes(&leaf)
            })
            .collect();

        if tx_hashes.is_empty() {
            return "0".repeat(64);
        }

        // An odd node is promoted to the next level unchanged. It must NOT be
        // paired with itself.
        //
        // Pairing a lone node with itself is CVE-2012-2459, the Bitcoin
        // duplicate-leaf attack. Measured on this tree before the fix:
        //
        //     [A, B, C]     -> 2f76bf7e7413d28e...
        //     [A, B, C, C]  -> 2f76bf7e7413d28e...   identical
        //
        // Two different transaction lists producing one root is a fork
        // primitive: a peer takes a valid block, appends a copy of the last
        // transaction, and the header still matches. Nodes that reject the
        // duplicate and nodes that accept it then disagree about a block whose
        // tx_root verifies on both sides.
        //
        // Promotion is what RFC 6962 (Certificate Transparency) does, and it
        // is collision-free for a different reason than a domain tag would be:
        // a promoted node is never hashed a second time, so no preimage exists
        // that could be confused with an interior node.
        while tx_hashes.len() > 1 {
            let mut next_level = Vec::with_capacity(tx_hashes.len().div_ceil(2));
            for chunk in tx_hashes.chunks(2) {
                match chunk {
                    [left, right] => {
                        let mut combined = Vec::with_capacity(1 + 64);
                        combined.push(0x01);
                        combined.extend_from_slice(left);
                        combined.extend_from_slice(right);
                        next_level.push(crate::core::hash::calculate_hash_bytes(&combined));
                    }
                    // Lone node: promote, do not self-pair.
                    [lone] => next_level.push(*lone),
                    // `chunks(2)` yields only 1- or 2-element slices.
                    _ => unreachable!("chunks(2) cannot produce an empty or 3+ slice"),
                }
            }
            tx_hashes = next_level;
        }

        hex::encode(tx_hashes[0])
    }

    #[must_use]
    pub fn calculate_hash(&self) -> String {
        hex::encode(self.calculate_hash_bytes())
    }

    fn preimage(&self) -> BlockPreimage<'_> {
        BlockPreimage {
            index: self.index,
            timestamp: self.timestamp,
            previous_hash: &self.previous_hash,
            tx_root: &self.tx_root,
            nonce: self.nonce,
            producer: self.producer.as_ref(),
            slashing_evidence: self.slashing_evidence.as_ref(),
            slashing_reports: self.slashing_reports.as_ref(),
            chain_id: self.chain_id,
            state_root: &self.state_root,
            epoch: self.epoch,
            slot: self.slot,
            domain_digest: &self.domain_digest,
            domain_witness: &self.domain_witness,
            hcle_reveal: &self.hcle_reveal,
            validator_set_hash: &self.validator_set_hash,
            lock: LockPreimage {
                proposal_commit: self.proposal_commit,
                parent_lock_hash: self.parent_lock_hash,
                ladder_index: self.ladder_index,
                ladder_value: self.ladder_value,
                lane_flags: self.lane_flags.0,
                hub_echo: self.hub_echo,
                next_validator_set_hash: self.next_validator_set_hash,
                next_lane_set_root: self.next_lane_set_root,
            },
            shards_root: self.shards_root.as_ref(),
            witness_root: self.witness_root.as_ref(),
            annex_root: self.annex_root.as_ref(),
            seat_participation: self.seat_participation.as_ref(),
            frame_hash: self.frame_hash.as_ref(),
            ldf_certificate_digest: self.ldf_certificate_digest.as_ref(),
            lanes: self.lanes.as_ref(),
        }
    }

    #[must_use]
    pub fn calculate_hash_bytes(&self) -> [u8; 32] {
        hash_block_preimage(&self.preimage())
    }

    /// The fields the block hash frames, in order: `hash_fields_bytes` of
    /// them is [`Self::calculate_hash_bytes`]. An export target recomputes
    /// the hash from them and reads `next_lane_set_root` at
    /// [`PREIMAGE_LOCK_FIELD`] and [`LOCK_NEXT_LANE_SET_ROOT_AT`].
    #[must_use]
    pub fn hash_preimage_fields(&self) -> Vec<Vec<u8>> {
        block_preimage_fields(&self.preimage())
    }

    /// The bytes the producer's seal of this block signs.
    #[must_use]
    pub fn seal_message(&self) -> Vec<u8> {
        seal_message(self.chain_id, self.index, &self.calculate_hash_bytes())
    }

    pub fn sign(&mut self, keypair: &KeyPair) {
        // The Ed25519 identity signature; the producer's post-quantum
        // signature over the same hash is its seal, added afterwards by the
        // node from its lane A key. Signing anew drops a stale seal.
        self.producer = Some(Address::from(keypair.public_key_bytes()));
        self.seal = Vec::new();
        let binary_hash = self.calculate_hash_bytes();
        self.hash = hex::encode(binary_hash);
        let signature = keypair.sign(&binary_hash);
        self.signature = Some(signature.to_vec());
        info!(
            "Block {} signed by {}",
            self.index,
            self.producer
                .as_ref()
                .map(std::string::ToString::to_string)
                .unwrap_or_default()
        );
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn sign_with_signer(&mut self, signer: &dyn ConsensusSigner) -> Result<(), String> {
        // The block carries the classical producer signature; its
        // post-quantum seal is added afterwards by the node from its lane A
        // key, and its finality is the checkpoint's LDF certificate.
        self.seal = Vec::new();
        self.producer = Some(signer.address());
        let binary_hash = self.calculate_hash_bytes();
        self.hash = hex::encode(binary_hash);
        let signature = signer
            .sign_block(&binary_hash)
            .map_err(|e| format!("Block signing failed: {e}"))?;
        self.signature = Some(signature);
        info!(
            "Block {} signed by {} (backend: {})",
            self.index,
            self.producer
                .as_ref()
                .map(std::string::ToString::to_string)
                .unwrap_or_default(),
            signer.backend_name()
        );
        Ok(())
    }

    /// Verify under the scheme statuses of a fresh genesis. Consensus calls
    /// [`Self::verify_signature_in`] with the chain-state registry.
    #[cfg(test)]
    #[must_use]
    pub fn verify_signature(&self) -> bool {
        self.verify_signature_in(&crate::crypto::scheme::SchemeStatusRegistry::genesis())
    }

    pub fn verify_signature_in(
        &self,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
    ) -> bool {
        let producer_addr = if let Some(p) = &self.producer {
            p
        } else {
            warn!("Block has no producer");
            return false;
        };
        let binary_hash = self.calculate_hash_bytes();
        let calculated_hash = hex::encode(binary_hash);
        if calculated_hash != self.hash {
            return false;
        }
        // The Ed25519 identity signature is checked while the chain verifies
        // Ed25519: a deprecated scheme takes no new key, and a registered one
        // goes on signing. Once it is disabled the field must be empty: the
        // producer is known by its lane A record and its seal
        // ([`crate::consensus::ldf::check_block_seal`]), never by a signature
        // under a broken scheme.
        if !registry.scheme_verifies(crate::crypto::scheme::SchemeId::ED25519) {
            return self.signature.as_ref().is_none_or(Vec::is_empty);
        }
        let signature = if let Some(s) = &self.signature {
            s
        } else {
            warn!("Block has no signature");
            return false;
        };
        match crate::crypto::primitives::verify_signature(
            &binary_hash,
            signature,
            producer_addr.as_bytes(),
        ) {
            Ok(()) => {
                info!("Block {} signature verified", self.index);
                true
            }
            Err(e) => {
                warn!("Signature verification failed: {e}");
                false
            }
        }
    }
    #[cfg(test)]
    #[must_use]
    pub fn verify_signature_with_pubkey(&self, expected_pubkey: &Address) -> bool {
        self.verify_signature_with_pubkey_in(
            &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
            expected_pubkey,
        )
    }

    pub fn verify_signature_with_pubkey_in(
        &self,
        registry: &crate::crypto::scheme::SchemeStatusRegistry,
        expected_pubkey: &Address,
    ) -> bool {
        let producer = match &self.producer {
            Some(p) => p,
            None => return false,
        };
        if producer != expected_pubkey {
            warn!("Wrong producer. Expected: {expected_pubkey}, Got: {producer}");
            return false;
        }
        self.verify_signature_in(registry)
    }
    /// Searches nonces until the hash has `difficulty` leading zero hex digits.
    ///
    /// Returns `false` when the nonce space is exhausted without a hit, so the
    /// search ends instead of wrapping or panicking on overflow. A
    /// difficulty above 64 hex digits cannot be met by a 32-byte hash and
    /// returns `false` at once.
    pub fn mine(&mut self, difficulty: usize) -> bool {
        let leading_zero_bits = difficulty.saturating_mul(4);
        if leading_zero_bits > 256 {
            return false;
        }
        loop {
            if Self::hash_meets_leading_zero_bits(&self.hash, leading_zero_bits) {
                return true;
            }
            let Some(next) = self.nonce.checked_add(1) else {
                return false;
            };
            self.nonce = next;
            self.hash = self.calculate_hash();
        }
    }

    fn hash_meets_leading_zero_bits(hash_hex: &str, leading_zero_bits: usize) -> bool {
        let Ok(hash_bytes) = hex::decode(hash_hex) else {
            return false;
        };
        let full_bytes = leading_zero_bits / 8;
        let remaining_bits = leading_zero_bits % 8;
        let needed = full_bytes + usize::from(remaining_bits > 0);
        if hash_bytes.len() < needed {
            return false;
        }
        if hash_bytes[..full_bytes].iter().any(|byte| *byte != 0) {
            return false;
        }
        if remaining_bits > 0 {
            let mask = 0xFFu8 << (8 - remaining_bits);
            if hash_bytes[full_bytes] & mask != 0 {
                return false;
            }
        }
        true
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_and_block_share_one_hash_preimage() {
        let mut block = Block::new(3, "ab".repeat(32), vec![]);
        block.shards_root = Some([5u8; 32]);
        block.next_lane_set_root = Some([6u8; 32]);
        block.ladder_index = 4;
        block.nonce = 9;
        let header = BlockHeader::from_block(&block);
        assert_eq!(header.calculate_hash(), block.calculate_hash());
        block.shards_root = None;
        let header = BlockHeader::from_block(&block);
        assert_eq!(header.calculate_hash(), block.calculate_hash());
    }

    #[test]
    fn mine_stops_at_nonce_exhaustion_and_impossible_difficulty() {
        let mut block = Block::new(1, "0".repeat(64), vec![]);
        assert!(!block.mine(65), "no 32-byte hash has 65 zero hex digits");
        block.nonce = u64::MAX;
        block.hash = block.calculate_hash();
        // Difficulty 63 will not be met by this single nonce.
        assert!(!block.mine(63));
        assert_eq!(block.nonce, u64::MAX);
        let mut easy = Block::new(1, "0".repeat(64), vec![]);
        assert!(easy.mine(1));
        assert!(easy.hash.starts_with('0'));
    }

    /// Regression: a malformed `tx.hash` must not be silently reinterpreted as
    /// Raw bytes inside the Merkle leaf preimage.
    ///
    /// `Transaction::hash` is a plain `String` that arrives over the wire, so a
    /// Peer controls it. The old code decoded it with
    /// `unwrap_or_else(|_| tx.hash.as_bytes.to_vec)`, which meant a non-hex
    /// Value still produced a "valid looking" tx root. Two nodes could commit
    /// Different roots for the same block - a state-root fork primitive.
    ///
    /// The property that matters is determinism plus separation: every
    /// Malformed hash must fold to the SAME leaf, and that leaf must differ
    /// From any well-formed hash's leaf.
    #[test]
    fn tx_root_binds_a_malformed_hash_to_its_own_distinct_leaf() {
        let mk = |h: &str| {
            let mut tx = Transaction::new(Address::zero(), Address::zero(), 1, vec![]);
            tx.hash = h.to_string();
            let mut b = Block::new(1, "0".repeat(64), vec![tx]);
            b.tx_root = b.calculate_tx_root();
            b.tx_root
        };

        // Deterministic: the same malformed hash folds to the same root on
        // every node.
        let bad_a = mk("not-hex-at-all");
        assert_eq!(bad_a, mk("not-hex-at-all"));

        // Distinct: two different malformed hashes are two different
        // transaction lists and must not share a root. With a constant
        // sentinel leaf they did, and PoW/PoS validation does not recompute
        // the root from `Transaction::verify`, so the collision was live.
        assert_ne!(
            bad_a,
            mk("zzzz"),
            "different malformed hashes must not fold to one leaf"
        );
        // Odd length and wrong length are malformed too (hex::decode accepts
        // neither an odd digit count nor a 31-byte value as a 32-byte hash),
        // and each is its own leaf.
        assert_ne!(bad_a, mk(&"ab".repeat(31)));

        // A well-formed hash must NOT collide with any malformed leaf.
        let good = mk(&"ab".repeat(32));
        assert_ne!(
            good, bad_a,
            "well-formed hash must not share a leaf with malformed input"
        );

        // And the all-zero hash - the value the raw-bytes fallback was most
        // likely to alias onto - stays distinct as well.
        assert_ne!(mk(&"00".repeat(32)), bad_a);
    }
    #[test]
    fn test_genesis_block() {
        let genesis = Block::genesis();
        assert_eq!(genesis.index, 0);
        assert_eq!(genesis.previous_hash, "0".repeat(64));
        assert!(!genesis.hash.is_empty());
    }
    #[test]
    fn test_mining() {
        let mut block = Block::genesis();
        block.mine(1);
        assert!(block.hash.starts_with("0"));
    }
    #[test]
    fn test_ed25519_sign_and_verify() {
        let keypair = KeyPair::generate().unwrap();
        let mut block = Block::new(1, "0".repeat(64), vec![]);
        block.sign(&keypair);
        assert!(block.signature.is_some());
        assert_eq!(block.signature.as_ref().unwrap().len(), 64);
        assert!(block.verify_signature());
    }
    #[test]
    fn test_signature_with_specific_pubkey() {
        let keypair = KeyPair::generate().unwrap();
        let alice = Address::from(keypair.public_key_bytes());
        let mut block = Block::new(1, "0".repeat(64), vec![]);
        block.sign(&keypair);
        assert!(block.verify_signature_with_pubkey(&alice));
        let other_keypair = KeyPair::generate().unwrap();
        let other_alice = Address::from(other_keypair.public_key_bytes());
        assert!(!block.verify_signature_with_pubkey(&other_alice));
    }
    #[test]
    fn test_modified_block_fails_verification() {
        let keypair = KeyPair::generate().unwrap();
        let mut block = Block::new(1, "0".repeat(64), vec![]);
        block.sign(&keypair);
        block.nonce = 12345;
        block.hash = block.calculate_hash();
        assert!(!block.verify_signature());
    }

    #[test]
    fn test_sign_with_signer() {
        let keypair = KeyPair::generate().unwrap();
        let signer = crate::crypto::signer::KeyPairSigner::new(keypair.clone());
        let expected_addr = Address::from(keypair.public_key_bytes());

        let mut block = Block::new(1, "0".repeat(64), vec![]);
        block.sign_with_signer(&signer).unwrap();

        assert_eq!(block.producer, Some(expected_addr));
        assert!(block.signature.is_some());
        assert_eq!(block.signature.as_ref().unwrap().len(), 64);
        assert!(block.verify_signature());
    }

    /// Every lock field is sealed by the block hash, and an absent optional
    /// commitment never hashes like a present all-zero one.
    #[test]
    fn every_lock_field_enters_the_block_hash() {
        let base = Block::new(1, "0".repeat(64), vec![]);
        let h0 = base.calculate_hash();
        type Change = Box<dyn Fn(&mut Block)>;
        let changes: Vec<Change> = vec![
            Box::new(|b| b.proposal_commit = [1; 32]),
            Box::new(|b| b.parent_lock_hash = [1; 32]),
            Box::new(|b| b.ladder_index = 1),
            Box::new(|b| b.ladder_value = [1; 32]),
            Box::new(|b| b.lane_flags.0 ^= crate::consensus::ldf::lock::LaneFlags::LOCKED),
            Box::new(|b| b.hub_echo = Some([0; 32])),
            Box::new(|b| b.next_validator_set_hash = Some([0; 32])),
            Box::new(|b| b.next_lane_set_root = Some([0; 32])),
        ];
        let mut seen = std::collections::BTreeSet::from([h0]);
        for change in &changes {
            let mut block = base.clone();
            change(&mut block);
            let h = block.calculate_hash();
            assert_eq!(h, BlockHeader::from_block(&block).calculate_hash());
            assert!(seen.insert(h), "two lock states share a hash");
        }
    }

    /// The proposal commitment binds the content and leaves the lock fields
    /// out, so it exists before the lock.
    #[test]
    fn the_proposal_commitment_binds_content_not_lock_fields() {
        let mut block = Block::new(2, "ab".repeat(32), vec![]);
        block.state_root = "cd".repeat(32);
        let c = block.proposal_commitment();
        block.ladder_index = 9;
        block.parent_lock_hash = [7; 32];
        assert_eq!(block.proposal_commitment(), c);
        block.state_root = "ce".repeat(32);
        assert_ne!(block.proposal_commitment(), c);
    }
}

#[cfg(test)]
mod merkle_duplicate_leaf_locks {
    use super::*;
    use crate::core::address::Address;
    use crate::core::transaction::Transaction;

    fn block_with_tx_hashes(hashes: &[&str]) -> Block {
        let mut block = Block::new(1, "00".repeat(32), vec![]);
        block.transactions = hashes
            .iter()
            .map(|h| {
                let mut tx = Transaction::new(Address::zero(), Address::zero(), 0, vec![]);
                tx.hash = (*h).to_string();
                tx
            })
            .collect();
        block
    }

    fn root(hashes: &[&str]) -> String {
        block_with_tx_hashes(hashes).calculate_tx_root()
    }

    /// Two malformed `tx.hash` strings are two different leaves. They used to
    /// fold into one constant sentinel, so any two lists of malformed
    /// transactions shared a `tx_root`.
    #[test]
    fn malformed_tx_hashes_do_not_share_a_leaf() {
        let well_formed = "ab".repeat(32);
        assert_ne!(root(&["not-hex-1"]), root(&["not-hex-2"]));
        assert_ne!(root(&["not-hex-1"]), root(&[&well_formed]));
        // Still deterministic.
        assert_eq!(root(&["not-hex-1"]), root(&["not-hex-1"]));
    }

    /// CVE-2012-2459: appending a copy of the last transaction must change the
    /// root.
    ///
    /// Measured before the fix - both lists produced
    /// `2f76bf7e7413d28edd1e7b531c6b023d2e9460bf8df9943d59594d72f055a446`:
    ///
    ///     [A, B, C]     -> 2f76bf7e...
    ///     [A, B, C, C]  -> 2f76bf7e...
    ///
    /// A peer could take a valid block, append a duplicate of its last
    /// transaction, and the header's `tx_root` would still verify. Nodes that
    /// reject the duplicate and nodes that accept it then hold two different
    /// blocks that both check out against the same header.
    #[test]
    fn duplicating_the_last_transaction_changes_the_root() {
        let a = "aa".repeat(32);
        let b = "bb".repeat(32);
        let c = "cc".repeat(32);

        assert_ne!(
            root(&[&a, &b, &c]),
            root(&[&a, &b, &c, &c]),
            "[A,B,C] and [A,B,C,C] must not share a tx_root (CVE-2012-2459)"
        );
    }

    /// The attack is not limited to three leaves, any level with an odd count
    /// is a candidate, so check the shapes where the duplication lands on a
    /// deeper level too.
    #[test]
    fn duplication_at_deeper_odd_levels_also_changes_the_root() {
        let h: Vec<String> = (0u8..8).map(|i| format!("{i:02x}").repeat(32)).collect();
        let r: Vec<&str> = h.iter().map(String::as_str).collect();

        // 5 leaves: level 0 odd, and level 1 (3 nodes) odd as well.
        assert_ne!(
            root(&r[..5]),
            root(&[r[0], r[1], r[2], r[3], r[4], r[4]]),
            "duplicating the fifth of five leaves must change the root"
        );

        // 7 leaves: odd at level 0 and level 1.
        assert_ne!(
            root(&r[..7]),
            root(&[r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[6]]),
            "duplicating the seventh of seven leaves must change the root"
        );

        // 6 leaves: even at level 0, odd at level 1 (3 nodes).
        assert_ne!(
            root(&r[..6]),
            root(&[r[0], r[1], r[2], r[3], r[4], r[5], r[5], r[5]]),
            "an odd count at an interior level must not be self-pairable either"
        );
    }

    /// A promoted lone node must not be confusable with an interior node.
    ///
    /// Promotion (RFC 6962) is safe because a promoted node is never hashed a
    /// second time. This pins that a two-leaf tree and a one-leaf tree whose
    /// leaf happens to equal the two-leaf root stay distinct, which they do
    /// because interior nodes carry the `0x01` tag and leaves carry `0x00`.
    #[test]
    fn a_promoted_node_is_not_confusable_with_an_interior_node() {
        let a = "aa".repeat(32);
        let b = "bb".repeat(32);
        assert_ne!(root(&[&a]), root(&[&a, &b]));
        assert_ne!(root(&[&a, &b]), root(&[&a, &b, &a]));
    }

    /// Ordinary properties must remain intact.
    #[test]
    fn distinct_transaction_sets_still_produce_distinct_roots() {
        let a = "aa".repeat(32);
        let b = "bb".repeat(32);
        let c = "cc".repeat(32);

        assert_ne!(root(&[&a, &b]), root(&[&b, &a]), "order must matter");
        assert_ne!(root(&[&a, &b]), root(&[&a, &c]), "content must matter");
        assert_eq!(
            root(&[&a, &b, &c]),
            root(&[&a, &b, &c]),
            "the root must be deterministic"
        );
        assert_eq!(root(&[]), "0".repeat(64), "an empty block keeps its root");
    }

    /// Every tree size in a realistic range must reject the duplicated tail.
    ///
    /// A single hand-picked shape can pass by luck; sweeping the sizes makes
    /// the property hold rather than the example.
    #[test]
    fn no_tree_size_up_to_thirty_two_accepts_a_duplicated_tail() {
        let h: Vec<String> = (0u8..32).map(|i| format!("{i:02x}").repeat(32)).collect();
        for n in 1..=32usize {
            let base: Vec<&str> = h[..n].iter().map(String::as_str).collect();
            let mut dup = base.clone();
            dup.push(base[n - 1]);
            assert_ne!(
                root(&base),
                root(&dup),
                "a {n}-leaf tree accepts a duplicated last leaf"
            );
        }
    }

    fn block_with_signed_transfer(chain_id: u64) -> Block {
        let key = KeyPair::generate().expect("key");
        let mut tx = Transaction::new_with_chain_id(
            Address::from(key.public_key_bytes()),
            Address::from([2u8; 32]),
            5,
            1,
            0,
            Vec::new(),
            chain_id,
            crate::core::transaction::TransactionType::Transfer,
        );
        tx.sign(&key);
        let mut block = Block::new_with_chain_id(1, "0".repeat(64), vec![tx], chain_id);
        block.witness_root = Some(block.calculate_witness_root());
        block.hash = block.calculate_hash();
        block
    }

    #[test]
    fn a_block_of_claimed_transactions_is_not_a_pruned_block() {
        let mut claimed = Transaction::new(
            Address::from([1u8; 32]),
            Address::from([2u8; 32]),
            5,
            vec![],
        );
        claimed.auth_claim = Some([9u8; 32]);
        claimed.hash = claimed.calculate_hash();
        let complete = Block::new(1, "0".repeat(64), vec![claimed.clone()]);
        assert!(
            !complete.witness_is_stripped(),
            "a claimed transaction has no witness to prune"
        );

        let signed = block_with_signed_transfer(DEFAULT_CHAIN_ID).transactions[0].clone();
        let mixed = Block::new(1, "0".repeat(64), vec![claimed, signed]);
        assert!(!mixed.witness_is_stripped());
        let pruned = mixed.without_witnesses();
        assert!(
            pruned.witness_is_stripped(),
            "the signed transaction lost its witness"
        );
    }

    /// A block reduced to its header is the same link of the chain and is
    /// told apart from a block without transactions.
    #[test]
    fn a_stripped_block_keeps_its_hash_and_says_so() {
        let mut block = block_with_signed_transfer(DEFAULT_CHAIN_ID);
        block.signature = Some(vec![7; 64]);
        let hash = block.calculate_hash();
        assert!(!block.body_is_pruned());

        block.strip_body();
        assert!(block.body_is_pruned());
        assert!(block.transactions.is_empty() && block.signature.is_none());
        assert_eq!(block.calculate_hash(), hash);
        // It says so after a round trip through the store's encoding too.
        let bytes = bincode::serialize(&block).expect("encodes");
        let held: Block = bincode::deserialize(&bytes).expect("decodes");
        assert!(held.body_is_pruned());
    }

    #[test]
    fn a_block_that_never_had_a_body_stays_whole() {
        let key = KeyPair::generate().expect("key");
        let mut block = Block::new(4, "ab".repeat(32), vec![]);
        block.sign(&key);
        let before = block.clone();
        block.strip_body();
        assert_eq!(block, before);
        assert!(!block.body_is_pruned());
    }

    /// Each part of the body gives its absence away on its own.
    #[test]
    fn every_missing_part_of_a_body_is_seen() {
        let empty = Block::new(4, "ab".repeat(32), vec![]);
        let mut without_frame = empty.clone();
        without_frame.frame_hash = Some([1; 32]);
        let mut without_lock = empty.clone();
        without_lock.lane_flags.0 |= crate::consensus::ldf::lock::LaneFlags::LOCKED;
        let mut without_certificate = empty;
        without_certificate.ldf_certificate_digest = Some([1; 32]);
        for block in [without_frame, without_lock, without_certificate] {
            assert!(block.body_is_pruned());
        }
    }

    #[test]
    fn a_changed_witness_changes_the_witness_root_but_not_the_tx_root() {
        let mut block = block_with_signed_transfer(DEFAULT_CHAIN_ID);
        assert!(block.witness_root_is_valid());
        let tx_root = block.calculate_tx_root();
        let mut signature = block.transactions[0].signature.clone().expect("signed");
        signature[0] ^= 1;
        block.transactions[0].signature = Some(signature);
        assert_eq!(block.calculate_tx_root(), tx_root, "the body is unchanged");
        assert!(
            !block.witness_root_is_valid(),
            "the witness root catches it"
        );
    }

    #[test]
    fn the_witness_root_is_part_of_the_block_hash() {
        let block = block_with_signed_transfer(DEFAULT_CHAIN_ID);
        let mut other = block.clone();
        other.witness_root = Some([7u8; 32]);
        assert_ne!(block.calculate_hash(), other.calculate_hash());
        other.witness_root = None;
        assert_ne!(block.calculate_hash(), other.calculate_hash());
    }

    #[test]
    fn mainnet_requires_a_witness_root() {
        let mainnet = crate::core::chain_config::Network::Mainnet
            .chain_id()
            .value();
        let mut block = block_with_signed_transfer(mainnet);
        assert!(block.witness_root_is_valid());
        block.witness_root = None;
        assert!(!block.witness_root_is_valid());
        let mut devnet = block_with_signed_transfer(DEFAULT_CHAIN_ID);
        devnet.witness_root = None;
        assert!(devnet.witness_root_is_valid());
    }

    #[test]
    fn an_ed25519_block_signature_verifies_on_the_block_and_its_header() {
        let mainnet = crate::core::chain_config::Network::Mainnet
            .chain_id()
            .value();
        let key = KeyPair::generate().expect("key");
        let mut block = Block::new_with_chain_id(4, "ab".repeat(32), vec![], mainnet);
        block.sign(&key);
        assert!(block.verify_signature());
        assert!(block.seal.is_empty());
        let header = BlockHeader::from_block(&block);
        let signature = block.signature.clone().expect("signed");
        assert!(header.verify_signature(&signature));
        let mut other = block.clone();
        other.nonce += 1;
        assert!(!other.verify_signature(), "the hash no longer matches");
    }
}
