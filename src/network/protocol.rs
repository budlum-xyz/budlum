use crate::core::block::{Block, BlockHeader};
use crate::core::transaction::Transaction;
use serde::{Deserialize, Serialize};

/// The largest frame on the wire. It holds one whole block at every ceiling
/// at once: its body, its lane words and an LDF certificate.
pub const MAX_MESSAGE_SIZE: usize = 11 * 1024 * 1024;
/// Transport block-size ceiling, measured over the **protobuf** encoding.
///
/// Not the same bound as `consensus::MAX_BLOCK_SIZE` (`1_000_000` over JSON),
/// which is stricter in both value and encoding. See that constant for the
/// comparison and for why this one must stay the looser of the two. Neither
/// counts the LDF certificate, which has a bound of its own.
pub const MAX_BLOCK_SIZE: usize = 1024 * 1024;
/// The largest LDF certificate a block carries, in its own wire form.
///
/// Consensus bounds it apart from the block (`Consensus::validate_block_size`),
/// so the wire has to as well: a few hundred lane signatures are more than
/// [`MAX_BLOCK_SIZE`] on their own, and a checkpoint certificate the wire
/// refuses is a block no peer can follow.
const MAX_BLOCK_CERTIFICATE_SIZE: usize = crate::consensus::ldf::wire::ldf_certificate_max_bytes(
    crate::consensus::MAX_BLOCK_LDF_ATTESTATIONS,
);
/// The most bytes the words of a block's lane section take. They have a budget
/// beside the block's own.
const MAX_BLOCK_WORD_SIZE: usize = crate::bud::lane::WORD_WIRE_BYTES;
/// One block with its words and the largest certificate travels in one frame.
const _: () = assert!(
    MAX_BLOCK_SIZE + MAX_BLOCK_WORD_SIZE + MAX_BLOCK_CERTIFICATE_SIZE + 1024 <= MAX_MESSAGE_SIZE
);
pub const MAX_TX_SIZE: usize = crate::consensus::budget::MAX_TX_BYTES;
/// Maximum number of full blocks returned in one range-sync response.
///
/// This is derived from the transport frame ceiling instead of being an
/// Independent large number: a peer can request worst-case `MAX_BLOCK_SIZE`
/// Blocks, and the response still must fit under `MAX_MESSAGE_SIZE` with
/// Headroom for protobuf framing. Blocks full of lane words are larger: the
/// node that answers stops before the frame is full (`blocks_in_one_frame`).
pub const MAX_CHAIN_SYNC_BLOCKS: usize = (MAX_MESSAGE_SIZE / MAX_BLOCK_SIZE).saturating_sub(1);
/// How many of `blocks` one answer holds: at least one.
#[must_use]
pub(crate) fn blocks_in_one_frame(blocks: &[Block]) -> usize {
    use prost::Message;
    let mut left = MAX_MESSAGE_SIZE - MAX_BLOCK_SIZE;
    blocks
        .iter()
        .take_while(|block| {
            let size = crate::network::proto_conversions::pb::ProtoBlock::from(*block)
                .encoded_len()
                .saturating_add(16);
            let fits = size <= left;
            left = left.saturating_sub(size);
            fits
        })
        .count()
        .max(1)
}

/// The headers of `blocks` one answer holds: at least one, if there is one.
#[must_use]
pub fn headers_in_one_frame(blocks: &[Block]) -> Vec<BlockHeader> {
    use prost::Message;
    let mut left = MAX_MESSAGE_SIZE - MAX_BLOCK_SIZE;
    let mut headers = Vec::new();
    for block in blocks {
        let header = BlockHeader::from_block(block);
        let size = crate::network::proto_conversions::pb::ProtoBlockHeader::from(&header)
            .encoded_len()
            .saturating_add(16);
        if size > left && !headers.is_empty() {
            break;
        }
        left = left.saturating_sub(size);
        headers.push(header);
    }
    headers
}

pub const MAX_HEADERS_PER_REQUEST: u32 = 2000;
pub const MAX_HEADER_LOCATOR_HASHES: usize = 64;

/// This type is exposed for the callers of `NetworkMessage::from_bytes_validated`.
#[derive(Debug, Clone, PartialEq)]
pub enum MessageError {
    TooLarge(usize),
    ParseError(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum NetworkMessage {
    Handshake {
        version_major: u32,
        version_minor: u32,
        chain_id: u64,
        best_height: u64,
        validator_set_hash: String,
        supported_schemes: Vec<String>,
    },
    HandshakeAck {
        version_major: u32,
        version_minor: u32,
        chain_id: u64,
        best_height: u64,
        validator_set_hash: String,
        supported_schemes: Vec<String>,
    },

    /// Boxed: a block is far larger than every other message.
    Block(Box<Block>),
    Transaction(Transaction),

    GetHeaders {
        locator: Vec<String>,
        limit: u32,
    },

    Headers(Vec<BlockHeader>),

    GetBlocksRange {
        from: u64,
        to: u64,
    },

    Blocks(Vec<Block>),

    GetBlocksByHeight {
        from_height: u64,
        to_height: u64,
    },

    BlocksByHeight(Vec<Block>),

    StateSnapshotResponse {
        height: u64,
        state_root: String,
        ok: bool,
    },

    NewTip {
        height: u64,
        hash: String,
    },

    GetStateSnapshot {
        height: u64,
    },

    SnapshotChunk {
        height: u64,
        index: u32,
        total: u32,
        data: Vec<u8>,
        session_id: u64,
    },

    Prevote {
        epoch: u64,
        checkpoint_height: u64,
        checkpoint_hash: String,
        voter_id: String,
        sig_bls: Vec<u8>,
        auth_sig: Vec<u8>,
    },

    Precommit {
        epoch: u64,
        checkpoint_height: u64,
        checkpoint_hash: String,
        voter_id: String,
        sig_bls: Vec<u8>,
        auth_sig: Vec<u8>,
        /// The signer's lane A (BUDL) attestation of the same checkpoint;
        /// see [`crate::chain::finality::Precommit::lane_sig`].
        lane_sig: Vec<u8>,
    },

    FinalityCert {
        epoch: u64,
        checkpoint_height: u64,
        checkpoint_hash: String,
        agg_sig_bls: Vec<u8>,
        bitmap: Vec<u8>,
        set_hash: String,
        scheme_id: String,
        /// The seat table version the seats were counted under (section
        /// 7.4.4); zero means the epoch's base table.
        seat_table_version: u64,
    },

    GetFinalityCert {
        checkpoint_height: u64,
    },

    FinalityCertResponse {
        found: bool,
        epoch: u64,
        checkpoint_height: u64,
        checkpoint_hash: String,
        agg_sig_bls: Vec<u8>,
        bitmap: Vec<u8>,
        set_hash: String,
        scheme_id: String,
        seat_table_version: u64,
    },

    GetLdfCertificate {
        epoch: u64,
        checkpoint_height: u64,
        /// Zero denotes the first chunk.
        chunk_index: u32,
    },

    LdfCertificateResponse {
        epoch: u64,
        checkpoint_height: u64,
        checkpoint_hash: String,
        /// One chunk of the encoded LDF certificate
        /// ([`crate::consensus::ldf::wire`]). A certificate of a large lane A
        /// set is several hundred kilobytes and travels as numbered chunks.
        certificate_data: Vec<u8>,
        found: bool,
        chunk_index: u32,
        chunk_count: u32,
    },

    /// One lane attestation of a checkpoint subject (lane B committee
    /// attestations travel only here).
    LdfAttestation(crate::consensus::ldf::aggregate::LdfAttestation),

    /// A lane B lock over a block: the next producer carries it.
    BlockLock(crate::consensus::ldf::lock::BlockLock),

    DomainCommitment(crate::domain::DomainCommitment),
    VerifiedDomainCommitment(crate::domain::VerifiedDomainCommitment),
    SlashingEvidence(Box<crate::consensus::pos::SlashingEvidence>),
    GlobalHeader(crate::consensus::global_block::GlobalBlockHeader),
    CrossDomainMessage(crate::cross_domain::CrossDomainMessage),
    /// `agg/object`: an object on its way to the aggregators (the encoded
    /// envelope) with the transaction it authorizes, which carries no
    /// witness of its own.
    AggObject {
        envelope: Vec<u8>,
        transaction: Transaction,
    },
    /// `agg/frame`: a claim frame in its canonical encoding.
    AggFrame(Vec<u8>),
    /// `lanes`: lane messages a peer has checked, at most
    /// [`crate::bud::lane::pool::BATCH`] of them.
    Lanes(Vec<crate::bud::lane::Message>),
}

/// Topic of the lane messages.
pub const TOPIC_LANES: &str = "lanes";

/// Topic of the heavy objects on their way to the aggregators.
pub const TOPIC_AGG_OBJECT: &str = "agg/object";
/// Topic of the claim frames the aggregators publish.
pub const TOPIC_AGG_FRAME: &str = "agg/frame";
/// Topic of the raw stamp annexes (`BUDLUM.md`, "The stamp"): the
/// ML-DSA-87 signatures a stamped block keeps out of its lean form. Lane B
/// members and witness nodes take it; the lean block travels on `blocks`.
/// WIRING: no node subscribes while the stamp is closed (`AggMode` off on
/// every network, `aggregation::stamp`); a node that syncs an annex inside
/// the retention window fetches it over `/budlum/witness/1.0.0`.
pub const TOPIC_STAMP_ANNEX: &str = "stamp/annex";
/// Most bytes of the envelope in an `agg/object` message: the header and
/// the largest payload the wire decodes.
pub const MAX_AGG_OBJECT_BYTES: usize = 64 + crate::aggregation::chain::WIRE_OBJECT_BYTES;

impl NetworkMessage {
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        use prost::Message;
        let proto_msg = crate::network::proto_conversions::pb::ProtoNetworkMessage::from(self);
        proto_msg.encode_to_vec()
    }

    /// Encode a batch of blocks or headers with as many of them, from the
    /// first on, as one message carries.
    ///
    /// The batch limit counts blocks of [`MAX_BLOCK_SIZE`] and a checkpoint
    /// certificate travels outside that size. Nine large blocks with one
    /// certificate were more than the transport writes: the answer was
    /// dropped, and the follower asked for the same nine again for good. A
    /// shorter batch is an answer it can use.
    #[must_use]
    pub fn to_batch_bytes(mut self) -> Vec<u8> {
        loop {
            let bytes = self.to_bytes();
            if bytes.len() <= MAX_MESSAGE_SIZE {
                return bytes;
            }
            match &mut self {
                Self::Blocks(blocks) if blocks.len() > 1 => blocks.truncate(blocks.len() / 2),
                Self::Headers(headers) if headers.len() > 1 => {
                    headers.truncate(headers.len() / 2);
                }
                _ => return bytes,
            }
        }
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    #[cfg(test)]
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        use prost::Message;
        let proto_msg = crate::network::proto_conversions::pb::ProtoNetworkMessage::decode(bytes)
            .map_err(|e| format!("Protobuf decode error: {e}"))?;
        Self::try_from(proto_msg)
    }

    /// Maximum wire length accepted by [`Self::wire_is_handshake`]. A genuine
    /// handshake carries two varint versions, chain id, best height, a 64-byte
    /// hex validator-set hash, and a short list of signature scheme names.
    const MAX_HANDSHAKE_WIRE_BYTES: usize = 16 * 1024;

    /// Cheap pre-decode wire check: returns `true` iff `bytes` fits within
    /// `MAX_HANDSHAKE_WIRE_BYTES` and carries a single top-level `Handshake`
    /// (tag 1) or `HandshakeAck` (tag 2) field with no other top-level fields
    /// top-level fields (including unknown tags). Used before
    /// `from_bytes_validated` so unhandshaked peers cannot force full protobuf
    /// decode, canonical re-encode, or allocation of large payloads.
    #[must_use]
    pub fn wire_is_handshake(mut bytes: &[u8]) -> bool {
        if bytes.is_empty() || bytes.len() > Self::MAX_HANDSHAKE_WIRE_BYTES {
            return false;
        }
        let mut saw_handshake = false;
        while !bytes.is_empty() {
            let Ok((tag, wire_type)) = prost::encoding::decode_key(&mut bytes) else {
                return false;
            };
            if matches!(tag, 1 | 2) {
                if saw_handshake {
                    return false;
                }
                saw_handshake = true;
            } else {
                return false;
            }
            if skip_wire_field(&mut bytes, wire_type).is_err() {
                return false;
            }
        }
        saw_handshake
    }

    /// Whether the frame carries a transaction, by the key of its one payload
    /// field (tag 4). Read before the decode, to choose the budget the frame
    /// is counted in; a frame that only claims to be one is refused by
    /// [`Self::from_bytes_validated`] and charged there.
    #[must_use]
    pub(crate) fn wire_is_transaction(mut bytes: &[u8]) -> bool {
        matches!(prost::encoding::decode_key(&mut bytes), Ok((4, _)))
    }

    /// Whether the frame carries a finality vote or certificate, an LDF
    /// attestation or a block lock, by the key of its one payload field.
    /// Every seat sends some of them at every checkpoint, so they have a
    /// budget of their own ([`Self::wire_is_transaction`]).
    #[must_use]
    pub(crate) fn wire_is_ballot(mut bytes: &[u8]) -> bool {
        matches!(
            prost::encoding::decode_key(&mut bytes),
            Ok((15 | 16 | 17 | 20 | 30, _))
        )
    }

    /// Count the pre-dispatch native verification units inside a raw
    /// `AggFrame` header: `claim_count + segment_count`. Each claim and each
    /// segment attestation triggers signature verification on the aggregation
    /// actor. Returns `None` when the 16-byte frame header is truncated or
    /// violates wire bounds (`segment_count > claim_count` or exceeds
    /// `WIRE_FRAME_LIMITS`).
    #[must_use]
    pub fn agg_frame_verification_units(frame: &[u8]) -> Option<usize> {
        use crate::aggregation::chain::WIRE_FRAME_LIMITS;
        if frame.len() < 16 {
            return None;
        }
        let claims_raw = <[u8; 4]>::try_from(frame.get(..4)?).ok()?;
        let segments_raw = <[u8; 4]>::try_from(frame.get(4..8)?).ok()?;
        let claims = usize::try_from(u32::from_be_bytes(claims_raw)).ok()?;
        let segments = usize::try_from(u32::from_be_bytes(segments_raw)).ok()?;
        if claims > WIRE_FRAME_LIMITS.max_claims
            || segments > WIRE_FRAME_LIMITS.max_claims
            || segments > claims
        {
            return None;
        }
        Some(claims.saturating_add(segments))
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn from_bytes_validated(bytes: &[u8]) -> Result<Self, MessageError> {
        if bytes.len() > MAX_MESSAGE_SIZE {
            return Err(MessageError::TooLarge(bytes.len()));
        }
        validate_wire_frame_caps(bytes)?;
        // Only the canonical encoding is accepted. Dedup keys and
        // gossipsub ids hash the raw bytes, but prost skips unknown fields and
        // accepts any field order and overlong varints, so one signed object
        // could be re-wrapped into unlimited byte strings that each look new.
        // The honest encoder is `to_bytes`, which is what the bytes must equal
        // after a decode and a re-encode.
        use prost::Message;
        let proto_msg =
            crate::network::proto_conversions::pb::ProtoNetworkMessage::decode(bytes)
                .map_err(|e| MessageError::ParseError(format!("Protobuf decode error: {e}")))?;
        if proto_msg.encoded_len() != bytes.len() || proto_msg.encode_to_vec() != bytes {
            return Err(MessageError::ParseError(
                "non-canonical protobuf encoding".into(),
            ));
        }
        let message = Self::try_from(proto_msg).map_err(MessageError::ParseError)?;
        // The protobuf can be canonical while the message is not: a nested
        // field the encoder always writes (a block's lock fields, a hash it
        // writes as 32 zero bytes) decodes from its absence to the value the
        // encoder writes. Each such omission is one more byte string for the
        // same message, so the message's own encoding must be the bytes.
        if message.to_bytes() != bytes {
            return Err(MessageError::ParseError(
                "non-canonical message encoding: a field the encoder writes is absent".into(),
            ));
        }
        // The protobuf can be canonical while its string-valued address is
        // not. Raw gossip IDs hash the bytes; accepting hex case or a 0x
        // prefix lets a single signed vote bypass deduplication and repeatedly
        // trigger expensive BLS checks. Do not count replays as fresh offences:
        // a third party can replay another validator's authenticated vote.
        if let Self::Prevote { voter_id, .. } | Self::Precommit { voter_id, .. } = &message {
            let address = crate::core::address::Address::from_hex(voter_id)
                .map_err(MessageError::ParseError)?;
            if address.to_hex() != voter_id.as_str() {
                return Err(MessageError::ParseError(
                    "non-canonical finality voter address".into(),
                ));
            }
        }
        Ok(message)
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate_block_size(block: &Block) -> Result<(), MessageError> {
        use prost::Message;
        let proto_block = crate::network::proto_conversions::pb::ProtoBlock::from(block);
        let words = block
            .lane_section
            .as_ref()
            .map_or(0, crate::bud::lane::LaneSection::word_wire_bytes);
        check_block_wire_size(
            proto_block.encoded_len(),
            proto_block.ldf_certificate.len(),
            words,
        )
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate_tx_size(tx: &Transaction) -> Result<(), MessageError> {
        use prost::Message;
        let proto_tx = crate::network::proto_conversions::pb::ProtoTransaction::from(tx);
        let size = proto_tx.encoded_len();
        if size > MAX_TX_SIZE {
            return Err(MessageError::TooLarge(size));
        }
        Ok(())
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate_header_request(locator: &[String], limit: u32) -> Result<(), MessageError> {
        if limit == 0 || limit > MAX_HEADERS_PER_REQUEST {
            return Err(MessageError::ParseError(format!(
                "header request limit must be within 1..={MAX_HEADERS_PER_REQUEST}, got {limit}"
            )));
        }
        if locator.len() > MAX_HEADER_LOCATOR_HASHES {
            return Err(MessageError::ParseError(format!(
                "header locator count exceeds {MAX_HEADER_LOCATOR_HASHES}"
            )));
        }
        if locator.iter().any(|hash| !is_canonical_hash(hash)) {
            return Err(MessageError::ParseError(
                "header locator contains a non-canonical hash".into(),
            ));
        }
        Ok(())
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate_header_batch(
        headers: &[BlockHeader],
        expected_chain_id: u64,
    ) -> Result<(), MessageError> {
        if headers.len() > MAX_HEADERS_PER_REQUEST as usize {
            return Err(MessageError::ParseError(format!(
                "header batch exceeds {MAX_HEADERS_PER_REQUEST}"
            )));
        }
        for header in headers {
            if header.chain_id != expected_chain_id {
                return Err(MessageError::ParseError(
                    "header batch chain_id mismatch".into(),
                ));
            }
            if !is_canonical_hash(&header.hash)
                || !is_canonical_hash(&header.previous_hash)
                || header.hash != header.calculate_hash()
            {
                return Err(MessageError::ParseError(
                    "header batch contains an invalid hash".into(),
                ));
            }
        }
        for pair in headers.windows(2) {
            if pair[1].index != pair[0].index.saturating_add(1)
                || pair[1].previous_hash != pair[0].hash
            {
                return Err(MessageError::ParseError(
                    "header batch is not contiguous and parent-linked".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Whether `hash` is the canonical spelling of a 32-byte digest: exactly 64
/// lowercase hexadecimal characters.
///
/// This is the one definition of the rule in the tree. It used to exist as
/// three copies, and all three used `u8::is_ascii_hexdigit`, which accepts
/// `A`-`F` as well, so each one documented a lowercase-only rule and enforced
/// a mixed-case one. Every hash the tree writes is lowercase, so the looser
/// predicate only ever admitted strings no honest producer emits: the gossip
/// message id is a hash of the raw frame, which makes an upper-case copy of a
/// signed vote a message the dedup table has never seen and a second trip
/// through the signature check, and a header locator entry that no local hash
/// can equal costs a sync round without ever naming a block.
#[must_use]
pub fn is_canonical_hash(hash: &str) -> bool {
    let bytes = hash.as_bytes();
    bytes.len() == 64
        && bytes
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

const MAX_SLASHING_ITEMS_PER_CONTAINER: usize = 64;
const MAX_SLASHING_REPORT_BYTES: usize = 65_536;
const MAX_FRAME_SLASHING_EVIDENCE: usize = 256;
const MAX_SLASHING_EVIDENCE_NESTING: usize = 2;
const MAX_HANDSHAKE_SCHEMES: usize = 64;
const MAX_MULTISIG_ITEMS_WIRE: usize = 64;
const MAX_PRIVATE_TRANSFER_ITEMS_WIRE: usize = 256;
const MAX_EXECUTION_DIMS_WIRE: usize = 64;
const MAX_FRAME_REPEATED_ITEMS: usize = 131_072;

fn mark_unique_tag(
    seen_tags: &mut u128,
    tag: u32,
    err_msg: &'static str,
) -> Result<(), MessageError> {
    if let Some(bit) = 1u128.checked_shl(tag) {
        if (*seen_tags & bit) != 0 {
            return Err(MessageError::ParseError(err_msg.into()));
        }
        *seen_tags |= bit;
    }
    Ok(())
}

fn bump_frame_items(frame_item_budget: &mut usize) -> Result<(), MessageError> {
    *frame_item_budget = frame_item_budget.saturating_add(1);
    if *frame_item_budget > MAX_FRAME_REPEATED_ITEMS {
        return Err(MessageError::ParseError(
            "Frame repeated item count exceeds limit".into(),
        ));
    }
    Ok(())
}

fn skip_wire_field(
    buf: &mut &[u8],
    wire_type: prost::encoding::WireType,
) -> Result<(), MessageError> {
    use prost::encoding::{decode_varint, WireType};
    match wire_type {
        WireType::Varint => {
            decode_varint(buf)
                .map_err(|e| MessageError::ParseError(format!("Protobuf varint error: {e}")))?;
            Ok(())
        }
        WireType::SixtyFourBit => {
            *buf = buf.get(8..).ok_or_else(|| {
                MessageError::ParseError("Truncated 64-bit protobuf field".into())
            })?;
            Ok(())
        }
        WireType::ThirtyTwoBit => {
            *buf = buf.get(4..).ok_or_else(|| {
                MessageError::ParseError("Truncated 32-bit protobuf field".into())
            })?;
            Ok(())
        }
        WireType::LengthDelimited => {
            let _ = take_len_delimited(buf, wire_type)?;
            Ok(())
        }
        WireType::StartGroup | WireType::EndGroup => Err(MessageError::ParseError(
            "Deprecated protobuf group wire type refused".into(),
        )),
    }
}

fn take_len_delimited<'a>(
    buf: &mut &'a [u8],
    wire_type: prost::encoding::WireType,
) -> Result<&'a [u8], MessageError> {
    use prost::encoding::{decode_varint, WireType};
    if wire_type != WireType::LengthDelimited {
        return Err(MessageError::ParseError(
            "Expected length-delimited protobuf field".into(),
        ));
    }
    let raw_len = decode_varint(buf)
        .map_err(|e| MessageError::ParseError(format!("Protobuf length varint error: {e}")))?;
    let len = usize::try_from(raw_len)
        .map_err(|_| MessageError::ParseError("Protobuf field length overflow".into()))?;
    if buf.len() < len {
        return Err(MessageError::ParseError(
            "Truncated length-delimited protobuf field".into(),
        ));
    }
    let (head, tail) = buf.split_at(len);
    *buf = tail;
    Ok(head)
}

fn scan_proto_slashing_evidence(
    mut slice: &[u8],
    depth: usize,
    frame_evidence_total: &mut usize,
) -> Result<(), MessageError> {
    if depth > MAX_SLASHING_EVIDENCE_NESTING {
        return Err(MessageError::ParseError(
            "Nested slashing evidence exceeds depth limit".into(),
        ));
    }
    *frame_evidence_total = frame_evidence_total.saturating_add(1);
    if *frame_evidence_total > MAX_FRAME_SLASHING_EVIDENCE {
        return Err(MessageError::ParseError(
            "Frame slashing evidence count exceeds limit".into(),
        ));
    }
    let mut seen_tags = 0u128;
    while !slice.is_empty() {
        let (tag, wire_type) = prost::encoding::decode_key(&mut slice)
            .map_err(|e| MessageError::ParseError(format!("Protobuf key error: {e}")))?;
        if (1..=4).contains(&tag) {
            mark_unique_tag(&mut seen_tags, tag, "Duplicate slashing evidence field")?;
        }
        match tag {
            1 | 2 => {
                let header_bytes = take_len_delimited(&mut slice, wire_type)?;
                if header_bytes.len() > MAX_BLOCK_SIZE {
                    return Err(MessageError::TooLarge(header_bytes.len()));
                }
                scan_proto_block_header(header_bytes, depth, frame_evidence_total)?;
            }
            _ => skip_wire_field(&mut slice, wire_type)?,
        }
    }
    Ok(())
}

fn scan_proto_block_header(
    mut slice: &[u8],
    depth: usize,
    frame_evidence_total: &mut usize,
) -> Result<(), MessageError> {
    let mut evidence_count = 0usize;
    let mut report_count = 0usize;
    let mut seen_singular = 0u128;
    while !slice.is_empty() {
        let (tag, wire_type) = prost::encoding::decode_key(&mut slice)
            .map_err(|e| MessageError::ParseError(format!("Protobuf key error: {e}")))?;
        if (1..=32).contains(&tag) && !matches!(tag, 9 | 18) {
            mark_unique_tag(
                &mut seen_singular,
                tag,
                "Duplicate singular block header field",
            )?;
        }
        match tag {
            9 => {
                evidence_count = evidence_count.saturating_add(1);
                if evidence_count > MAX_SLASHING_ITEMS_PER_CONTAINER {
                    return Err(MessageError::ParseError(
                        "Too many slashing evidence entries in block header".into(),
                    ));
                }
                let evidence_bytes = take_len_delimited(&mut slice, wire_type)?;
                scan_proto_slashing_evidence(
                    evidence_bytes,
                    depth.saturating_add(1),
                    frame_evidence_total,
                )?;
            }
            18 => {
                report_count = report_count.saturating_add(1);
                if report_count > MAX_SLASHING_ITEMS_PER_CONTAINER {
                    return Err(MessageError::ParseError(
                        "Too many slashing reports in block header".into(),
                    ));
                }
                let report_bytes = take_len_delimited(&mut slice, wire_type)?;
                if report_bytes.len() > MAX_SLASHING_REPORT_BYTES {
                    return Err(MessageError::ParseError(
                        "Slashing report entry exceeds size limit".into(),
                    ));
                }
            }
            _ => skip_wire_field(&mut slice, wire_type)?,
        }
    }
    Ok(())
}

fn scan_bounded_repeated_fields(
    mut slice: &[u8],
    watched_tag: u32,
    cap: usize,
    frame_item_budget: &mut usize,
    err_msg: &'static str,
) -> Result<(), MessageError> {
    let mut count = 0usize;
    let mut seen_singular = 0u128;
    while !slice.is_empty() {
        let (tag, wire_type) = prost::encoding::decode_key(&mut slice)
            .map_err(|e| MessageError::ParseError(format!("Protobuf key error: {e}")))?;
        if tag == watched_tag {
            if watched_tag == 13 && wire_type == prost::encoding::WireType::LengthDelimited {
                let mut packed = take_len_delimited(&mut slice, wire_type)?;
                while !packed.is_empty() {
                    prost::encoding::decode_varint(&mut packed).map_err(|e| {
                        MessageError::ParseError(format!("Protobuf varint error: {e}"))
                    })?;
                    count = count.saturating_add(1);
                    if count > cap {
                        return Err(MessageError::ParseError(err_msg.into()));
                    }
                    bump_frame_items(frame_item_budget)?;
                }
                continue;
            }
            count = count.saturating_add(1);
            if count > cap {
                return Err(MessageError::ParseError(err_msg.into()));
            }
            bump_frame_items(frame_item_budget)?;
        } else if (1..=32).contains(&tag) {
            mark_unique_tag(&mut seen_singular, tag, "Duplicate singular payload field")?;
        }
        skip_wire_field(&mut slice, wire_type)?;
    }
    Ok(())
}

fn scan_private_transfer_payload(
    mut sub: &[u8],
    frame_item_budget: &mut usize,
) -> Result<(), MessageError> {
    let mut spent_count = 0usize;
    let mut nullifier_count = 0usize;
    let mut output_count = 0usize;
    let mut proof_count = 0usize;
    let mut seen_inner = 0u128;
    while !sub.is_empty() {
        let (inner_tag, inner_wire) = prost::encoding::decode_key(&mut sub)
            .map_err(|e| MessageError::ParseError(format!("Protobuf key error: {e}")))?;
        let bucket = match inner_tag {
            1 => Some(&mut spent_count),
            2 => Some(&mut nullifier_count),
            3 => Some(&mut output_count),
            6 => Some(&mut proof_count),
            _ => None,
        };
        if let Some(counter) = bucket {
            *counter = counter.saturating_add(1);
            if *counter > MAX_PRIVATE_TRANSFER_ITEMS_WIRE {
                return Err(MessageError::ParseError(
                    "Too many entries in private transfer payload".into(),
                ));
            }
            bump_frame_items(frame_item_budget)?;
        } else if (1..=16).contains(&inner_tag) {
            mark_unique_tag(
                &mut seen_inner,
                inner_tag,
                "Duplicate singular private transfer field",
            )?;
        }
        skip_wire_field(&mut sub, inner_wire)?;
    }
    Ok(())
}

fn scan_multisig_authorization(
    mut sub: &[u8],
    frame_item_budget: &mut usize,
) -> Result<(), MessageError> {
    let mut owner_count = 0usize;
    let mut sig_count = 0usize;
    let mut seen_inner = 0u128;
    while !sub.is_empty() {
        let (inner_tag, inner_wire) = prost::encoding::decode_key(&mut sub)
            .map_err(|e| MessageError::ParseError(format!("Protobuf key error: {e}")))?;
        match inner_tag {
            1 => {
                owner_count = owner_count.saturating_add(1);
                if owner_count > MAX_MULTISIG_ITEMS_WIRE {
                    return Err(MessageError::ParseError(
                        "Too many multisig owners in authorization".into(),
                    ));
                }
                bump_frame_items(frame_item_budget)?;
            }
            3 => {
                sig_count = sig_count.saturating_add(1);
                if sig_count > MAX_MULTISIG_ITEMS_WIRE {
                    return Err(MessageError::ParseError(
                        "Too many multisig signatures in authorization".into(),
                    ));
                }
                bump_frame_items(frame_item_budget)?;
            }
            2 | 4 => {
                mark_unique_tag(
                    &mut seen_inner,
                    inner_tag,
                    "Duplicate singular multisig field",
                )?;
            }
            _ => {}
        }
        skip_wire_field(&mut sub, inner_wire)?;
    }
    Ok(())
}

fn scan_proto_transaction(
    mut slice: &[u8],
    frame_item_budget: &mut usize,
) -> Result<(), MessageError> {
    if slice.len() > MAX_TX_SIZE {
        return Err(MessageError::TooLarge(slice.len()));
    }
    // prost merges duplicate occurrences of singular message or oneof fields
    // into one value, which would otherwise multiply per-submessage caps across
    // repeated tags. Canonical encoders emit each transaction field at most
    // once and at most one `type_payload` oneof variant.
    let mut seen_tags = 0u128;
    let mut seen_oneof = false;
    while !slice.is_empty() {
        let (tag, wire_type) = prost::encoding::decode_key(&mut slice)
            .map_err(|e| MessageError::ParseError(format!("Protobuf key error: {e}")))?;
        if (1..=95).contains(&tag) {
            mark_unique_tag(&mut seen_tags, tag, "Duplicate transaction field")?;
        }
        if matches!(tag, 20..=48 | 51..=95) {
            if seen_oneof {
                return Err(MessageError::ParseError(
                    "Multiple transaction type_payload fields".into(),
                ));
            }
            seen_oneof = true;
        }
        match tag {
            28 => {
                let sub = take_len_delimited(&mut slice, wire_type)?;
                scan_bounded_repeated_fields(
                    sub,
                    13,
                    MAX_EXECUTION_DIMS_WIRE,
                    frame_item_budget,
                    "Too many execution_dims in model registration",
                )?;
            }
            44 => {
                let sub = take_len_delimited(&mut slice, wire_type)?;
                scan_private_transfer_payload(sub, frame_item_budget)?;
            }
            50 => {
                let sub = take_len_delimited(&mut slice, wire_type)?;
                scan_multisig_authorization(sub, frame_item_budget)?;
            }
            51 => {
                let sub = take_len_delimited(&mut slice, wire_type)?;
                scan_bounded_repeated_fields(
                    sub,
                    3,
                    crate::consensus::MAX_TRANSACTIONS_PER_BLOCK,
                    frame_item_budget,
                    "Too many state_updates in settlement transaction",
                )?;
            }
            _ => skip_wire_field(&mut slice, wire_type)?,
        }
    }
    Ok(())
}

/// The bounds of an encoded block: its LDF certificate, the words of its lane
/// section, and the rest.
fn check_block_wire_size(
    encoded: usize,
    certificate: usize,
    words: usize,
) -> Result<(), MessageError> {
    if certificate > MAX_BLOCK_CERTIFICATE_SIZE
        || words > MAX_BLOCK_WORD_SIZE
        || encoded.saturating_sub(certificate).saturating_sub(words) > MAX_BLOCK_SIZE
    {
        return Err(MessageError::TooLarge(encoded));
    }
    Ok(())
}

fn scan_proto_block(
    mut slice: &[u8],
    frame_evidence_total: &mut usize,
    frame_item_budget: &mut usize,
) -> Result<(), MessageError> {
    let encoded = slice.len();
    if encoded
        > MAX_BLOCK_SIZE
            .saturating_add(MAX_BLOCK_WORD_SIZE)
            .saturating_add(MAX_BLOCK_CERTIFICATE_SIZE)
    {
        return Err(MessageError::TooLarge(encoded));
    }
    let mut certificate = 0usize;
    let mut words = 0usize;
    let mut evidence_count = 0usize;
    let mut report_count = 0usize;
    let mut tx_count = 0usize;
    let mut seen_singular = 0u128;
    while !slice.is_empty() {
        let (tag, wire_type) = prost::encoding::decode_key(&mut slice)
            .map_err(|e| MessageError::ParseError(format!("Protobuf key error: {e}")))?;
        if (1..=34).contains(&tag) && !matches!(tag, 5 | 11 | 22) {
            mark_unique_tag(&mut seen_singular, tag, "Duplicate singular block field")?;
        }
        match tag {
            5 => {
                tx_count = tx_count.saturating_add(1);
                if tx_count > crate::consensus::MAX_TRANSACTIONS_PER_BLOCK {
                    return Err(MessageError::ParseError(
                        "Too many transactions in block".into(),
                    ));
                }
                bump_frame_items(frame_item_budget)?;
                let tx_bytes = take_len_delimited(&mut slice, wire_type)?;
                scan_proto_transaction(tx_bytes, frame_item_budget)?;
            }
            11 => {
                evidence_count = evidence_count.saturating_add(1);
                if evidence_count > MAX_SLASHING_ITEMS_PER_CONTAINER {
                    return Err(MessageError::ParseError(
                        "Too many slashing evidence entries in block".into(),
                    ));
                }
                let evidence_bytes = take_len_delimited(&mut slice, wire_type)?;
                scan_proto_slashing_evidence(evidence_bytes, 1, frame_evidence_total)?;
            }
            22 => {
                report_count = report_count.saturating_add(1);
                if report_count > MAX_SLASHING_ITEMS_PER_CONTAINER {
                    return Err(MessageError::ParseError(
                        "Too many slashing reports in block".into(),
                    ));
                }
                let report_bytes = take_len_delimited(&mut slice, wire_type)?;
                if report_bytes.len() > MAX_SLASHING_REPORT_BYTES {
                    return Err(MessageError::ParseError(
                        "Slashing report entry exceeds size limit".into(),
                    ));
                }
            }
            30 => certificate = take_len_delimited(&mut slice, wire_type)?.len(),
            // How much of the section is words is known once it is decoded;
            // [`NetworkMessage::validate_block_size`] counts them then.
            34 => {
                words = take_len_delimited(&mut slice, wire_type)?
                    .len()
                    .min(MAX_BLOCK_WORD_SIZE);
            }
            _ => skip_wire_field(&mut slice, wire_type)?,
        }
    }
    check_block_wire_size(encoded, certificate, words)
}

fn scan_header_batch(
    mut batch_payload: &[u8],
    frame_evidence_total: &mut usize,
    frame_item_budget: &mut usize,
) -> Result<(), MessageError> {
    let mut header_count = 0usize;
    while !batch_payload.is_empty() {
        let (inner_tag, inner_wire) = prost::encoding::decode_key(&mut batch_payload)
            .map_err(|e| MessageError::ParseError(format!("Protobuf key error: {e}")))?;
        if inner_tag == 1 {
            header_count = header_count.saturating_add(1);
            if header_count > MAX_HEADERS_PER_REQUEST as usize {
                return Err(MessageError::ParseError(format!(
                    "header batch exceeds {MAX_HEADERS_PER_REQUEST}"
                )));
            }
            bump_frame_items(frame_item_budget)?;
            let header_bytes = take_len_delimited(&mut batch_payload, inner_wire)?;
            if header_bytes.len() > MAX_BLOCK_SIZE {
                return Err(MessageError::TooLarge(header_bytes.len()));
            }
            scan_proto_block_header(header_bytes, 0, frame_evidence_total)?;
        } else {
            skip_wire_field(&mut batch_payload, inner_wire)?;
        }
    }
    Ok(())
}

fn scan_block_batch(
    mut batch_payload: &[u8],
    frame_evidence_total: &mut usize,
    frame_item_budget: &mut usize,
) -> Result<(), MessageError> {
    let mut block_count = 0usize;
    while !batch_payload.is_empty() {
        let (inner_tag, inner_wire) = prost::encoding::decode_key(&mut batch_payload)
            .map_err(|e| MessageError::ParseError(format!("Protobuf key error: {e}")))?;
        if inner_tag == 1 {
            block_count = block_count.saturating_add(1);
            if block_count > MAX_CHAIN_SYNC_BLOCKS {
                return Err(MessageError::ParseError(format!(
                    "block batch exceeds {MAX_CHAIN_SYNC_BLOCKS}"
                )));
            }
            bump_frame_items(frame_item_budget)?;
            let block_bytes = take_len_delimited(&mut batch_payload, inner_wire)?;
            scan_proto_block(block_bytes, frame_evidence_total, frame_item_budget)?;
        } else {
            skip_wire_field(&mut batch_payload, inner_wire)?;
        }
    }
    Ok(())
}

fn validate_wire_frame_caps(mut slice: &[u8]) -> Result<(), MessageError> {
    let mut frame_evidence_total = 0usize;
    let mut frame_item_budget = 0usize;
    let mut seen_payload = false;
    while !slice.is_empty() {
        let (tag, wire_type) = prost::encoding::decode_key(&mut slice)
            .map_err(|e| MessageError::ParseError(format!("Protobuf key error: {e}")))?;
        if (1..=63).contains(&tag) {
            if seen_payload {
                return Err(MessageError::ParseError(
                    "Duplicate network message payload field".into(),
                ));
            }
            seen_payload = true;
        }
        match tag {
            1 | 2 => {
                let hs_bytes = take_len_delimited(&mut slice, wire_type)?;
                scan_bounded_repeated_fields(
                    hs_bytes,
                    6,
                    MAX_HANDSHAKE_SCHEMES,
                    &mut frame_item_budget,
                    "Handshake supported_schemes exceeds limit",
                )?;
            }
            3 => {
                let block_bytes = take_len_delimited(&mut slice, wire_type)?;
                scan_proto_block(
                    block_bytes,
                    &mut frame_evidence_total,
                    &mut frame_item_budget,
                )?;
            }
            4 => {
                let tx_bytes = take_len_delimited(&mut slice, wire_type)?;
                scan_proto_transaction(tx_bytes, &mut frame_item_budget)?;
            }
            5 => {
                let req_bytes = take_len_delimited(&mut slice, wire_type)?;
                scan_bounded_repeated_fields(
                    req_bytes,
                    1,
                    MAX_HEADER_LOCATOR_HASHES,
                    &mut frame_item_budget,
                    "GetHeaders locator exceeds the limit",
                )?;
            }
            6 => {
                let batch_payload = take_len_delimited(&mut slice, wire_type)?;
                scan_header_batch(
                    batch_payload,
                    &mut frame_evidence_total,
                    &mut frame_item_budget,
                )?;
            }
            8 | 10 => {
                let batch_payload = take_len_delimited(&mut slice, wire_type)?;
                scan_block_batch(
                    batch_payload,
                    &mut frame_evidence_total,
                    &mut frame_item_budget,
                )?;
            }
            25 => {
                let evidence_bytes = take_len_delimited(&mut slice, wire_type)?;
                if evidence_bytes.len() > MAX_BLOCK_SIZE {
                    return Err(MessageError::TooLarge(evidence_bytes.len()));
                }
                scan_proto_slashing_evidence(evidence_bytes, 1, &mut frame_evidence_total)?;
            }
            28 => {
                // `agg/object`: the envelope is bounded by the conversion;
                // the transaction it carries gets the scan of any other.
                let mut object = take_len_delimited(&mut slice, wire_type)?;
                let mut seen_fields = 0u128;
                while !object.is_empty() {
                    let (field, field_wire) =
                        prost::encoding::decode_key(&mut object).map_err(|e| {
                            MessageError::ParseError(format!("Protobuf key error: {e}"))
                        })?;
                    mark_unique_tag(&mut seen_fields, field, "Duplicate object field")?;
                    if field == 2 {
                        let tx_bytes = take_len_delimited(&mut object, field_wire)?;
                        scan_proto_transaction(tx_bytes, &mut frame_item_budget)?;
                    } else {
                        skip_wire_field(&mut object, field_wire)?;
                    }
                }
            }
            29 => {
                // `agg/frame`: bound the inner frame length and peek the 16-byte
                // claim-frame header before `ProtoNetworkMessage::decode`
                // allocates `Vec<u8>`.
                let mut agg_frame = take_len_delimited(&mut slice, wire_type)?;
                let mut seen_fields = 0u128;
                let mut frame_payload: Option<&[u8]> = None;
                while !agg_frame.is_empty() {
                    let (field, field_wire) =
                        prost::encoding::decode_key(&mut agg_frame).map_err(|e| {
                            MessageError::ParseError(format!("Protobuf key error: {e}"))
                        })?;
                    mark_unique_tag(&mut seen_fields, field, "Duplicate agg_frame field")?;
                    if field == 1 {
                        let payload = take_len_delimited(&mut agg_frame, field_wire)?;
                        if payload.is_empty() || payload.len() > MAX_MESSAGE_SIZE {
                            return Err(MessageError::ParseError(
                                "agg/frame payload is empty or over MAX_MESSAGE_SIZE".into(),
                            ));
                        }
                        frame_payload = Some(payload);
                    } else {
                        skip_wire_field(&mut agg_frame, field_wire)?;
                    }
                }
                let payload = frame_payload
                    .ok_or_else(|| MessageError::ParseError("agg/frame carries no frame".into()))?;
                if payload.len() < 16 {
                    return Err(MessageError::ParseError(
                        "agg/frame header is truncated".into(),
                    ));
                }
                let claim_count =
                    u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
                let segment_count =
                    u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
                let shape_len =
                    u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]) as usize;
                let proof_len =
                    u32::from_be_bytes([payload[12], payload[13], payload[14], payload[15]])
                        as usize;
                if claim_count == 0
                    || claim_count > crate::aggregation::chain::WIRE_FRAME_LIMITS.max_claims
                    || segment_count > claim_count
                    || shape_len > segment_count.saturating_mul(2)
                    || proof_len > crate::aggregation::chain::WIRE_FRAME_LIMITS.max_proof_bytes
                {
                    return Err(MessageError::ParseError(
                        "agg/frame header exceeds wire limits".into(),
                    ));
                }
                bump_frame_items(&mut frame_item_budget)?;
            }
            _ => skip_wire_field(&mut slice, wire_type)?,
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An appended unknown field decodes to the same message but is
    /// not the canonical encoding, so the validated entry point refuses it.
    #[test]
    fn a_non_canonical_encoding_of_a_valid_message_is_refused() {
        let msg = NetworkMessage::GetHeaders {
            locator: vec!["00".repeat(32)],
            limit: 10,
        };
        let bytes = msg.to_bytes();
        assert!(NetworkMessage::from_bytes_validated(&bytes).is_ok());
        let mut padded = bytes;
        // field 99, varint 1: unknown to the schema, skipped by prost.
        // (Field 15, the old choice, became `prevote` - a known
        // length-delimited field - so it no longer decodes leniently.)
        padded.extend_from_slice(&[0x98, 0x06, 0x01]);
        assert!(NetworkMessage::from_bytes(&padded).is_ok());
        assert!(NetworkMessage::from_bytes_validated(&padded).is_err());
    }

    /// A block whose lock fields are left off the wire is a canonical
    /// protobuf, and it decoded to the block whose encoding carries them as
    /// zeros: two byte strings for one block, each new to the dedup key that
    /// hashes the bytes. The fuzzer found the shortest such message, a block
    /// carrying only a timestamp.
    #[test]
    fn a_block_with_a_field_left_off_the_wire_is_refused() {
        use prost::Message;
        let block = NetworkMessage::Block(Box::new(Block::new(1, "0".repeat(64), vec![])));
        let bytes = block.to_bytes();
        assert!(NetworkMessage::from_bytes_validated(&bytes).is_ok());
        let mut proto =
            crate::network::proto_conversions::pb::ProtoNetworkMessage::decode(bytes.as_slice())
                .expect("decode");
        let Some(crate::network::proto_conversions::pb::proto_network_message::Payload::Block(
            ref mut b,
        )) = proto.payload
        else {
            panic!("a block payload");
        };
        assert!(b.lock_fields.take().is_some());
        let stripped = proto.encode_to_vec();
        assert_ne!(stripped, bytes);
        assert!(NetworkMessage::from_bytes(&stripped).is_ok());
        assert!(NetworkMessage::from_bytes_validated(&stripped).is_err());
        // The fuzzer's input: field 3 (block) holding field 2 (timestamp "7").
        assert!(NetworkMessage::from_bytes_validated(&[26, 3, 18, 1, 55]).is_err());
        crate::security::fuzz_entry::network_message_decode(&[0xea, 26, 3, 18, 1, 55]);
    }

    #[test]
    fn a_block_answer_stops_before_the_frame_is_full() {
        let mut block = Block::new(1, "00".repeat(32), vec![]);
        assert_eq!(blocks_in_one_frame(&vec![block.clone(); 10]), 10);
        block.domain_witness = vec![7; 3 << 20];
        let blocks = vec![block.clone(); 10];
        let fits = blocks_in_one_frame(&blocks);
        assert_eq!(fits, 3);
        let answer = NetworkMessage::Blocks(blocks[..fits].to_vec()).to_bytes();
        assert!(answer.len() < MAX_MESSAGE_SIZE);
        // One that fills the frame alone still goes.
        block.domain_witness = vec![7; MAX_MESSAGE_SIZE];
        assert_eq!(blocks_in_one_frame(&[block.clone(), block]), 1);
    }

    #[test]
    fn a_header_answer_stops_before_the_frame_is_full() {
        let mut block = Block::new(1, "00".repeat(32), vec![]);
        assert!(headers_in_one_frame(&[]).is_empty());
        assert_eq!(
            headers_in_one_frame(&vec![block.clone(); 2_000]).len(),
            2_000
        );
        block.domain_witness = vec![7; 1 << 20];
        let headers = headers_in_one_frame(&vec![block.clone(); 20]);
        assert_eq!(headers.len(), 9);
        let answer = NetworkMessage::Headers(headers).to_bytes();
        assert!(answer.len() < MAX_MESSAGE_SIZE);
        // One that fills the frame alone still goes.
        block.domain_witness = vec![7; MAX_MESSAGE_SIZE];
        assert_eq!(headers_in_one_frame(&[block.clone(), block]).len(), 1);
    }

    #[test]
    fn finality_votes_require_canonical_voter_ids_before_verification() {
        let canonical = "ab".repeat(32);
        for voter_id in [
            canonical.clone(),
            canonical.to_uppercase(),
            format!("0x{canonical}"),
        ] {
            for is_precommit in [false, true] {
                let message = if is_precommit {
                    NetworkMessage::Precommit {
                        epoch: 1,
                        checkpoint_height: 10,
                        checkpoint_hash: "cd".repeat(32),
                        voter_id: voter_id.clone(),
                        sig_bls: vec![1; 48],
                        auth_sig: vec![2; 48],
                        lane_sig: vec![3; 16],
                    }
                } else {
                    NetworkMessage::Prevote {
                        epoch: 1,
                        checkpoint_height: 10,
                        checkpoint_hash: "cd".repeat(32),
                        voter_id: voter_id.clone(),
                        sig_bls: vec![1; 48],
                        auth_sig: vec![2; 48],
                    }
                };
                let bytes = message.to_bytes();
                assert!(NetworkMessage::from_bytes(&bytes).is_ok());
                assert_eq!(
                    NetworkMessage::from_bytes_validated(&bytes).is_ok(),
                    voter_id == canonical
                );
            }
        }
    }

    #[test]
    fn range_sync_batch_fits_one_transport_frame_at_worst_case_block_size() {
        // Compile-time guards: these are consts, so a runtime assert! would be a
        // Tautology clippy rejects. const blocks keep the regression guard and
        // Fail the build (not the test run) if the constants ever drift.
        const _: () = assert!(MAX_CHAIN_SYNC_BLOCKS > 0);
        const _: () = assert!(
            MAX_CHAIN_SYNC_BLOCKS * MAX_BLOCK_SIZE < MAX_MESSAGE_SIZE,
            "range-sync worst-case payload must stay below one transport frame"
        );
    }

    /// What a block carries outside its size limit (a checkpoint certificate)
    /// can push a full batch over the transport limit. The answer is cut to
    /// fewer blocks; dropped whole, it left the follower asking for good.
    #[test]
    fn a_batch_over_the_transport_limit_is_cut_from_its_end() {
        use crate::core::address::Address;
        use crate::network::proto_conversions::pb;
        use prost::Message as _;
        let blocks: Vec<Block> = (1..=9)
            .map(|index| {
                let tx = Transaction::new(
                    Address::from([1; 32]),
                    Address::from([2; 32]),
                    1,
                    vec![0; 1_500_000],
                );
                Block::new(index, "0".repeat(64), vec![tx])
            })
            .collect();
        assert!(NetworkMessage::Blocks(blocks.clone()).to_bytes().len() > MAX_MESSAGE_SIZE);

        let bytes = NetworkMessage::Blocks(blocks.clone()).to_batch_bytes();
        assert!(bytes.len() <= MAX_MESSAGE_SIZE);
        let message = pb::ProtoNetworkMessage::decode(bytes.as_slice()).expect("decodes");
        let held: Vec<u64> = match message.payload {
            Some(pb::proto_network_message::Payload::Blocks(batch)) => {
                batch.blocks.iter().map(|block| block.index).collect()
            }
            other => panic!("expected blocks, got {other:?}"),
        };
        assert_eq!(held, vec![1, 2, 3, 4]);

        // A batch that fits goes out as it is.
        let small: Vec<Block> = blocks.into_iter().take(2).collect();
        let message = NetworkMessage::Blocks(small);
        assert_eq!(message.to_bytes(), message.to_batch_bytes());
    }

    /// Consensus bounds the certificate of a checkpoint block apart from the
    /// block. The wire counted both against one mebibyte, which some 350 lane
    /// signatures fill: from that many validators on, no peer could take the
    /// block that carries the certificate, and the chain stopped there.
    #[test]
    fn a_block_travels_with_a_certificate_larger_than_the_block_bound() {
        use crate::consensus::global_block::LaneSetRoots;
        use crate::consensus::ldf::certificate::{
            CheckpointSubject, LaneAttestation, LdfCertificate,
        };
        let certificate = |members: usize| {
            let attestation = |member: usize| LaneAttestation {
                member: crate::core::hash::hash_fields_bytes(&[&member.to_be_bytes()]),
                signature: vec![7; crate::consensus::ldf::wire::MAX_LANE_SIGNATURE_BYTES],
            };
            LdfCertificate {
                subject: CheckpointSubject {
                    chain_id: 45262,
                    height: 1,
                    block_hash: [1; 32],
                    lock_hash: [2; 32],
                    state_root: [3; 32],
                    prev_certificate: [0; 32],
                    lane_set_roots: LaneSetRoots {
                        lane_a: [4; 32],
                        lane_b: [5; 32],
                    },
                    policy_id: 1,
                },
                lane_a: (0..members).map(attestation).collect(),
                lane_b: Vec::new(),
            }
        };
        let mut block = Block::new(2, "0".repeat(64), vec![]);
        block.ldf_certificate = Some(Box::new(certificate(
            crate::consensus::MAX_BLOCK_LDF_ATTESTATIONS,
        )));
        NetworkMessage::validate_block_size(&block).expect("the certificate has its own bound");
        for message in [
            NetworkMessage::Block(Box::new(block.clone())),
            NetworkMessage::Blocks(vec![block.clone()]),
        ] {
            let bytes = message.to_batch_bytes();
            assert!(bytes.len() > 8 * MAX_BLOCK_SIZE && bytes.len() <= MAX_MESSAGE_SIZE);
            assert!(NetworkMessage::from_bytes_validated(&bytes).is_ok());
        }

        // The room is the certificate's alone: neither side borrows from it.
        block.ldf_certificate = Some(Box::new(certificate(
            crate::consensus::MAX_BLOCK_LDF_ATTESTATIONS + 8,
        )));
        assert!(NetworkMessage::validate_block_size(&block).is_err());
        block.ldf_certificate = Some(Box::new(certificate(1)));
        block.domain_witness = vec![0; MAX_BLOCK_SIZE];
        assert!(NetworkMessage::validate_block_size(&block).is_err());
        let bytes = NetworkMessage::Block(Box::new(block)).to_bytes();
        assert!(matches!(
            NetworkMessage::from_bytes_validated(&bytes),
            Err(MessageError::TooLarge(_))
        ));
    }

    /// The transport bound must stay looser than the consensus bound.
    ///
    /// Two constants share the name `MAX_BLOCK_SIZE` and measure different
    /// things: this one is protobuf `encoded_len`, `consensus::MAX_BLOCK_SIZE`
    /// is `serde_json::to_vec`. JSON is the fatter encoding and carries the
    /// smaller ceiling, so consensus is always the binding check, a block that
    /// clears gossip can still be refused by validation, and never the reverse.
    ///
    /// That ordering is what keeps the network from admitting blocks every
    /// validator then rejects, wasting bandwidth on gossip that cannot be
    /// applied. It holds because of the current numbers, not because of
    /// anything in the design, so it is asserted here.
    ///
    /// Canary: lower this constant below `1_000_000` and the assertion fails.
    #[test]
    fn transport_block_ceiling_is_not_stricter_than_consensus() {
        // Both sides are `const`, so this is decidable at compile time. In a
        // `const` block it fails the build rather than a test run, the
        // strictly better place for an invariant over two literals, and what
        // `clippy::assertions_on_constants` is pointing at.
        const {
            assert!(
                MAX_BLOCK_SIZE >= crate::consensus::MAX_BLOCK_SIZE,
                "transport ceiling is below the consensus ceiling: gossip would \
                 refuse blocks that validation accepts, and honest producers \
                 could not propagate them"
            );
        }
        // And they are genuinely different bounds, not an accidental
        // duplicate: if someone unifies them, the encodings have to be
        // reconciled first.
        const {
            assert!(
                MAX_BLOCK_SIZE != crate::consensus::MAX_BLOCK_SIZE,
                "the two ceilings became equal; they measure different \
                 encodings (protobuf here, JSON in consensus), so equal values \
                 mean one of the two checks is now the wrong shape"
            );
        }
    }

    #[test]
    fn header_request_rejects_unbounded_or_malformed_input() {
        assert!(NetworkMessage::validate_header_request(&[], 1).is_ok());
        assert!(NetworkMessage::validate_header_request(&[], 0).is_err());
        assert!(NetworkMessage::validate_header_request(&[], MAX_HEADERS_PER_REQUEST + 1).is_err());
        assert!(NetworkMessage::validate_header_request(&["short".into()], 1).is_err());
        assert!(NetworkMessage::validate_header_request(
            &vec!["00".repeat(32); MAX_HEADER_LOCATOR_HASHES + 1],
            1,
        )
        .is_err());
    }

    /// One digest has one canonical spelling. An upper-case copy is a different
    /// string to the dedup table and to a locator lookup, so it is refused at
    /// the door instead of being carried as a second name for the same hash.
    #[test]
    fn only_lowercase_hex_is_a_canonical_hash() {
        let canonical = "ab".repeat(32);
        assert!(is_canonical_hash(&canonical));
        assert!(!is_canonical_hash(&canonical.to_uppercase()));
        assert!(!is_canonical_hash(&canonical[1..]));
        assert!(
            NetworkMessage::validate_header_request(std::slice::from_ref(&canonical), 1).is_ok()
        );
        assert!(
            NetworkMessage::validate_header_request(&[canonical.to_uppercase()], 1).is_err(),
            "an upper-case locator entry names no block and must be refused, not answered with an empty batch"
        );
    }

    #[test]
    fn header_batch_must_be_hash_valid_parent_linked_and_same_chain() {
        let first = Block::new_with_chain_id(1, "00".repeat(32), Vec::new(), 45262);
        let second = Block::new_with_chain_id(2, first.hash.clone(), Vec::new(), 45262);
        let headers = vec![
            BlockHeader::from_block(&first),
            BlockHeader::from_block(&second),
        ];
        assert!(NetworkMessage::validate_header_batch(&headers, 45262).is_ok());

        let mut wrong_chain = headers.clone();
        wrong_chain[1].chain_id = 42;
        assert!(NetworkMessage::validate_header_batch(&wrong_chain, 45262).is_err());

        let mut disconnected = headers;
        disconnected[1].previous_hash = "11".repeat(32);
        disconnected[1].hash = disconnected[1].calculate_hash();
        assert!(NetworkMessage::validate_header_batch(&disconnected, 45262).is_err());
    }

    #[test]
    fn unbounded_slashing_evidence_wire_frame_is_refused() {
        // Build a raw ProtoNetworkMessage (field 3 = ProtoBlock, wire type 2)
        // carrying 65 minimal ProtoSlashingEvidence entries (field 11, 2 wire bytes each).
        let mut proto_block = Vec::with_capacity(65 * 2);
        for _ in 0..65 {
            // tag 11 (11 << 3 | 2 = 0x5a), length 0
            proto_block.extend_from_slice(&[0x5a, 0x00]);
        }
        let mut frame = Vec::new();
        // outer tag 3 (3 << 3 | 2 = 0x1a)
        frame.push(0x1a);
        prost::encoding::encode_varint(proto_block.len() as u64, &mut frame);
        frame.extend_from_slice(&proto_block);

        assert!(matches!(
            NetworkMessage::from_bytes_validated(&frame),
            Err(MessageError::ParseError(msg)) if msg.contains("Too many slashing evidence")
        ));

        // Nested recursive ProtoSlashingEvidence exceeding MAX_SLASHING_EVIDENCE_NESTING is also refused.
        // Inner ProtoSlashingEvidence: empty (0 bytes) -> wrapped in header1 (field 9 = 0x4a, len 0) -> ...
        let mut inner_payload = Vec::new();
        for _ in 0..4 {
            // Wrap current evidence inside a ProtoBlockHeader's field 9 (0x4a)
            let mut wrapped_header = Vec::new();
            wrapped_header.push(0x4a);
            prost::encoding::encode_varint(inner_payload.len() as u64, &mut wrapped_header);
            wrapped_header.extend_from_slice(&inner_payload);
            // Wrap header inside a ProtoSlashingEvidence's field 1 (0x0a)
            let mut wrapped_evidence = Vec::new();
            wrapped_evidence.push(0x0a);
            prost::encoding::encode_varint(wrapped_header.len() as u64, &mut wrapped_evidence);
            wrapped_evidence.extend_from_slice(&wrapped_header);
            inner_payload = wrapped_evidence;
        }
        let mut nested_frame = Vec::new();
        // outer tag 25 (25 << 3 | 2 = 0xca, 0x01)
        prost::encoding::encode_key(
            25,
            prost::encoding::WireType::LengthDelimited,
            &mut nested_frame,
        );
        prost::encoding::encode_varint(inner_payload.len() as u64, &mut nested_frame);
        nested_frame.extend_from_slice(&inner_payload);

        assert!(matches!(
            NetworkMessage::from_bytes_validated(&nested_frame),
            Err(MessageError::ParseError(msg)) if msg.contains("depth limit")
        ));
    }

    #[test]
    fn unbounded_block_transactions_and_batch_wire_frames_are_refused() {
        let cap = crate::consensus::MAX_TRANSACTIONS_PER_BLOCK;

        // A block at the exact MAX_TRANSACTIONS_PER_BLOCK wire budget passes pre-decode scanning.
        let mut at_budget_block = Vec::with_capacity(cap * 2);
        for _ in 0..cap {
            // ProtoBlock field 5 (transactions): 5 << 3 | 2 = 0x2a, len 0
            at_budget_block.extend_from_slice(&[0x2a, 0x00]);
        }
        let mut at_budget_frame = Vec::new();
        at_budget_frame.push(0x1a);
        prost::encoding::encode_varint(at_budget_block.len() as u64, &mut at_budget_frame);
        at_budget_frame.extend_from_slice(&at_budget_block);
        assert!(validate_wire_frame_caps(&at_budget_frame).is_ok());

        // One extra empty transaction entry (cap + 1) is refused before prost allocates.
        let mut over_budget_block = at_budget_block;
        over_budget_block.extend_from_slice(&[0x2a, 0x00]);
        let mut over_budget_frame = Vec::new();
        over_budget_frame.push(0x1a);
        prost::encoding::encode_varint(over_budget_block.len() as u64, &mut over_budget_frame);
        over_budget_frame.extend_from_slice(&over_budget_block);
        assert!(matches!(
            NetworkMessage::from_bytes_validated(&over_budget_frame),
            Err(MessageError::ParseError(msg)) if msg.contains("Too many transactions in block")
        ));

        // A ProtoBlocks batch (outer tag 8 = 0x42) exceeding MAX_CHAIN_SYNC_BLOCKS is also refused.
        let mut batch_payload = Vec::new();
        for _ in 0..=MAX_CHAIN_SYNC_BLOCKS {
            // ProtoBlocks field 1 (blocks): 1 << 3 | 2 = 0x0a, len 0
            batch_payload.extend_from_slice(&[0x0a, 0x00]);
        }
        let mut batch_frame = Vec::new();
        batch_frame.push(0x42);
        prost::encoding::encode_varint(batch_payload.len() as u64, &mut batch_frame);
        batch_frame.extend_from_slice(&batch_payload);
        assert!(matches!(
            NetworkMessage::from_bytes_validated(&batch_frame),
            Err(MessageError::ParseError(msg)) if msg.contains("block batch exceeds")
        ));
    }

    /// The budget of a frame is chosen by its tag, so the tags must be those
    /// of the ballots and of nothing else.
    #[test]
    fn ballots_are_told_from_other_frames_by_their_tag() {
        let attestation = crate::consensus::ldf::aggregate::LdfAttestation {
            lane: crate::consensus::ldf::sig::Lane::B,
            checkpoint_height: 10,
            subject_digest: [1; 32],
            member: [2; 32],
            signature: vec![3; 16],
        };
        let prevote = NetworkMessage::Prevote {
            epoch: 0,
            checkpoint_height: 10,
            checkpoint_hash: "aa".repeat(32),
            voter_id: "bb".repeat(32),
            sig_bls: vec![1; 48],
            auth_sig: vec![2; 48],
        };
        for ballot in [prevote, NetworkMessage::LdfAttestation(attestation)] {
            assert!(NetworkMessage::wire_is_ballot(&ballot.to_bytes()));
            assert!(!NetworkMessage::wire_is_transaction(&ballot.to_bytes()));
        }
        // The tags of the other three, as `protocol.proto` numbers them.
        for (tag, ballot) in [
            (16u32, true),
            (17, true),
            (30, true),
            (18, false),
            (3, false),
        ] {
            let mut frame = Vec::new();
            prost::encoding::encode_key(
                tag,
                prost::encoding::WireType::LengthDelimited,
                &mut frame,
            );
            frame.push(0);
            assert_eq!(NetworkMessage::wire_is_ballot(&frame), ballot, "tag {tag}");
        }
        assert!(!NetworkMessage::wire_is_ballot(&[]));
    }

    #[test]
    fn duplicate_merged_wire_fields_are_refused_before_decode() {
        // Two copies of tag 51 (state_update) inside one ProtoTransaction (outer tag 4)
        // would merge into a single ProtoStateUpdate in prost; pre-decode scanning refuses it.
        let mut tx_payload = Vec::new();
        for _ in 0..2 {
            // tag 51 (51 << 3 | 2): one empty ProtoStateUpdateEntry (tag 3 = 0x1a, len 0)
            prost::encoding::encode_key(
                51,
                prost::encoding::WireType::LengthDelimited,
                &mut tx_payload,
            );
            prost::encoding::encode_varint(2, &mut tx_payload);
            tx_payload.extend_from_slice(&[0x1a, 0x00]);
        }
        let mut tx_frame = Vec::new();
        prost::encoding::encode_key(4, prost::encoding::WireType::LengthDelimited, &mut tx_frame);
        prost::encoding::encode_varint(tx_payload.len() as u64, &mut tx_frame);
        tx_frame.extend_from_slice(&tx_payload);
        assert!(matches!(
            NetworkMessage::from_bytes_validated(&tx_frame),
            Err(MessageError::ParseError(msg)) if msg.contains("Duplicate transaction field")
        ));

        // Two distinct type_payload oneof tags (tag 28 + tag 51) in one ProtoTransaction are refused.
        let mut mixed_tx = Vec::new();
        for tag in [28u32, 51u32] {
            prost::encoding::encode_key(
                tag,
                prost::encoding::WireType::LengthDelimited,
                &mut mixed_tx,
            );
            prost::encoding::encode_varint(0, &mut mixed_tx);
        }
        let mut mixed_frame = Vec::new();
        prost::encoding::encode_key(
            4,
            prost::encoding::WireType::LengthDelimited,
            &mut mixed_frame,
        );
        prost::encoding::encode_varint(mixed_tx.len() as u64, &mut mixed_frame);
        mixed_frame.extend_from_slice(&mixed_tx);
        assert!(matches!(
            NetworkMessage::from_bytes_validated(&mixed_frame),
            Err(MessageError::ParseError(msg)) if msg.contains("Multiple transaction type_payload")
        ));

        // Duplicate envelope payload tags (two ProtoBlocks entries at outer tag 8) are refused.
        let mut dup_envelope = Vec::new();
        for _ in 0..2 {
            dup_envelope.extend_from_slice(&[0x42, 0x00]);
        }
        assert!(matches!(
            NetworkMessage::from_bytes_validated(&dup_envelope),
            Err(MessageError::ParseError(msg)) if msg.contains("Duplicate network message payload")
        ));
    }

    #[test]
    fn wire_is_handshake_identifies_handshake_tags_without_full_decode() {
        let hs = NetworkMessage::Handshake {
            version_major: 1,
            version_minor: 0,
            chain_id: 45261,
            best_height: 0,
            validator_set_hash: String::new(),
            supported_schemes: vec![],
        }
        .to_bytes();
        let ack = NetworkMessage::HandshakeAck {
            version_major: 1,
            version_minor: 0,
            chain_id: 45261,
            best_height: 0,
            validator_set_hash: String::new(),
            supported_schemes: vec![],
        }
        .to_bytes();
        let frame = NetworkMessage::AggFrame(vec![0u8; 32]).to_bytes();
        assert!(NetworkMessage::wire_is_handshake(&hs));
        assert!(NetworkMessage::wire_is_handshake(&ack));
        assert!(!NetworkMessage::wire_is_handshake(&frame));
        assert!(!NetworkMessage::wire_is_handshake(&[]));
        assert!(!NetworkMessage::wire_is_handshake(&[0xff, 0xff]));
    }

    #[test]
    fn wire_is_handshake_rejects_unknown_high_tag_padding_and_oversized_frames() {
        let mut smuggled = NetworkMessage::Handshake {
            version_major: 1,
            version_minor: 0,
            chain_id: 45261,
            best_height: 0,
            validator_set_hash: String::new(),
            supported_schemes: vec![],
        }
        .to_bytes();
        // Append an unknown length-delimited field with tag 64 (> 63) carrying 20 KiB.
        prost::encoding::encode_key(
            64,
            prost::encoding::WireType::LengthDelimited,
            &mut smuggled,
        );
        let padding = vec![0xAB_u8; 20 * 1024];
        prost::encoding::encode_varint(padding.len() as u64, &mut smuggled);
        smuggled.extend_from_slice(&padding);
        assert!(
            !NetworkMessage::wire_is_handshake(&smuggled),
            "unknown trailing tag must not pass pre-handshake gate"
        );

        let oversized_hs = NetworkMessage::Handshake {
            version_major: 1,
            version_minor: 0,
            chain_id: 45261,
            best_height: 0,
            validator_set_hash: "a".repeat(20 * 1024),
            supported_schemes: vec![],
        }
        .to_bytes();
        assert!(
            !NetworkMessage::wire_is_handshake(&oversized_hs),
            "oversized handshake must not pass pre-handshake gate"
        );
    }

    #[test]
    fn agg_frame_verification_units_counts_claims_and_segments_and_rejects_malformed() {
        assert_eq!(NetworkMessage::agg_frame_verification_units(&[]), None);
        assert_eq!(
            NetworkMessage::agg_frame_verification_units(&[0u8; 15]),
            None
        );

        let mut valid = Vec::with_capacity(16);
        valid.extend_from_slice(&120u32.to_be_bytes());
        valid.extend_from_slice(&80u32.to_be_bytes());
        valid.extend_from_slice(&1u32.to_be_bytes());
        valid.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(
            NetworkMessage::agg_frame_verification_units(&valid),
            Some(200)
        );

        let mut inverted = Vec::with_capacity(16);
        inverted.extend_from_slice(&4u32.to_be_bytes());
        inverted.extend_from_slice(&5u32.to_be_bytes());
        inverted.extend_from_slice(&1u32.to_be_bytes());
        inverted.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(
            NetworkMessage::agg_frame_verification_units(&inverted),
            None
        );
    }

    #[test]
    fn wire_frame_caps_rejects_oversized_agg_frame_header() {
        // Header claims 65_537 claims (> WIRE_FRAME_LIMITS.max_claims).
        let mut bogus = Vec::with_capacity(20);
        bogus.extend_from_slice(&65_537u32.to_be_bytes());
        bogus.extend_from_slice(&1u32.to_be_bytes());
        bogus.extend_from_slice(&1u32.to_be_bytes());
        bogus.extend_from_slice(&4u32.to_be_bytes());
        bogus.extend_from_slice(&[0u8; 4]);
        let bytes = NetworkMessage::AggFrame(bogus).to_bytes();
        assert!(matches!(
            NetworkMessage::from_bytes_validated(&bytes),
            Err(MessageError::ParseError(msg)) if msg.contains("agg/frame header exceeds wire limits")
        ));
    }
}
