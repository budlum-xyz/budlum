//! Producer kits for `PoW`, BFT and `PoA` domains.
//!
//! BFT kits build certificates from caller-supplied BLS keys and the selected
//! hash-based LDF lane keys. `PoA` kits use the configured composite authority
//! key. The producer never reads signing keys from disk itself.
//!
//! A `PoW` domain finalizes on Budlum only through the bounded header-chain
//! light client (`PoWHeaderChainFinalityAdapter`): a target header that binds
//! the commitment, followed by enough contiguous descendants to reach the
//! domain's confirmation depth and registered work. This module builds that
//! proof and the commitment it binds, so a producer submits exactly what the
//! block will verify. It writes no state; the block verifies the proof again.

use crate::core::address::Address;
use crate::crypto::scheme::SchemeStatusRegistry;
use crate::domain::finality_adapter::{
    decode_compact_bits, hash_finality_proof, hash_pow_header, leading_zero_bits,
    target_leading_zero_bits, BitcoinHeader, FinalityProof, PoWHeader,
};
use crate::domain::types::{
    ConsensusDomain, ConsensusKind, DomainCommitment, Hash32, VerifiedDomainCommitment,
};
use serde::{Deserialize, Serialize};

/// The content of one domain block: what its header commits to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// WIRING: domain surface - the producer/registry doors that read it land with their wiring.
pub struct PowBlockContent {
    pub state_root: Hash32,
    pub tx_root: Hash32,
    pub event_root: Hash32,
    pub timestamp_ms: u128,
    /// The hub checkpoint this block echoes (target block only), after the
    /// producer verified the checkpoint's LDF certificate.
    #[serde(default)]
    pub hub_echo: Option<crate::domain::types::HubEcho>,
    /// The hub messages the block takes in (target block only; see
    /// `crate::settlement::delivery::deliveries_for_block`). The echo
    /// commits their root, so a block that delivers carries an echo.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delivered: Vec<crate::cross_domain::message::MessageId>,
}

/// A block's delivery list must be the one its echo commits: a list needs
/// an echo, and the echo's `delivered_root` is the list's root.
fn check_delivered(
    echo: Option<&crate::domain::types::HubEcho>,
    delivered: &[crate::cross_domain::message::MessageId],
) -> Result<(), String> {
    let root = crate::settlement::delivery::delivered_root(delivered);
    match echo {
        None if delivered.is_empty() => Ok(()),
        None => Err("a block that takes in hub messages must carry a hub echo".into()),
        Some(echo) if echo.delivered_root == root => Ok(()),
        Some(_) => Err("the hub echo commits another delivery list".into()),
    }
}

/// What a producer needs to build one `PoW` commitment: the registered domain,
/// the parent of the target block, the target height, and the target block
/// followed by its descendants (the confirmation headers).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowChainSpec {
    pub domain: ConsensusDomain,
    pub parent_hash: Hash32,
    pub height: u64,
    pub difficulty_bits: u32,
    pub sequence: u64,
    pub producer: Option<Address>,
    pub blocks: Vec<PowBlockContent>,
}

/// The nonce search bound: past it the difficulty is not one a producer can
/// meet, and the search refuses instead of spinning.
/// WIRING: domain surface - the producer/registry doors that read it land with their wiring.
pub const MAX_NONCE_ATTEMPTS: u64 = 1 << 32;

/// Mine `header` until its hash meets its own `difficulty_bits` under the
/// domain's hash scheme. Returns the header with its nonce and its hash.
///
/// # Errors
///
/// The domain's hash scheme is not one the light client implements, or no
/// nonce within [`MAX_NONCE_ATTEMPTS`] meets the difficulty.
/// WIRING: domain surface - the producer/registry doors that read it land with their wiring.
pub fn mine_pow_header(
    domain: &ConsensusDomain,
    mut header: PoWHeader,
) -> Result<(PoWHeader, Hash32), String> {
    for _ in 0..MAX_NONCE_ATTEMPTS {
        let hash = hash_pow_header(domain, &header).map_err(|e| e.to_string())?;
        if leading_zero_bits(&hash) >= header.difficulty_bits {
            return Ok((header, hash));
        }
        header.nonce = header
            .nonce
            .checked_add(1)
            .ok_or_else(|| "PoW nonce space exhausted".to_string())?;
    }
    Err(format!(
        "no nonce within {MAX_NONCE_ATTEMPTS} attempts meets {} difficulty bits",
        header.difficulty_bits
    ))
}

/// Build the commitment and its header-chain proof from a [`PowChainSpec`].
///
/// # Errors
///
/// An empty block list, a difficulty outside the domain's registered range,
/// a domain without `PoW` parameters, or a header that cannot be mined.
pub fn build_pow_commitment(spec: &PowChainSpec) -> Result<VerifiedDomainCommitment, String> {
    if spec.domain.kind != crate::domain::ConsensusKind::PoW {
        return Err(format!(
            "PoW header-chain commitment requires ConsensusKind::PoW, found {:?}",
            spec.domain.kind
        ));
    }
    if spec.domain.finality_adapter != crate::domain::types::POW_HEADER_CHAIN_ADAPTER {
        return Err(format!(
            "domain {} uses adapter {}, expected {}",
            spec.domain.id,
            spec.domain.finality_adapter,
            crate::domain::types::POW_HEADER_CHAIN_ADAPTER
        ));
    }
    let params = spec
        .domain
        .pow_parameters
        .as_ref()
        .ok_or_else(|| "the domain has no pow_parameters".to_string())?;
    if spec.difficulty_bits < params.min_difficulty_bits
        || spec.difficulty_bits > params.max_difficulty_bits
    {
        return Err(format!(
            "difficulty {} is outside the registered range {}..={}",
            spec.difficulty_bits, params.min_difficulty_bits, params.max_difficulty_bits
        ));
    }
    let target = spec
        .blocks
        .first()
        .ok_or_else(|| "a PoW commitment needs at least its target block".to_string())?;

    let mut headers = Vec::with_capacity(spec.blocks.len());
    let mut target_hash = [0u8; 32];
    let mut parent = spec.parent_hash;
    let mut height = spec.height;
    for (index, block) in spec.blocks.iter().enumerate() {
        let (header, hash) = mine_pow_header(
            &spec.domain,
            PoWHeader {
                height,
                parent_hash: parent,
                state_root: block.state_root,
                tx_root: block.tx_root,
                event_root: block.event_root,
                timestamp_ms: block.timestamp_ms,
                nonce: 0,
                difficulty_bits: spec.difficulty_bits,
                hub_echo: if index == 0 {
                    block.hub_echo.map(|echo| echo.digest())
                } else {
                    None
                },
            },
        )?;
        if index == 0 {
            target_hash = hash;
        }
        headers.push(header);
        parent = hash;
        height = height
            .checked_add(1)
            .ok_or_else(|| "PoW header height overflows".to_string())?;
    }

    let mut built = work_commitment(
        &spec.domain,
        headers,
        target_hash,
        target.hub_echo,
        target.delivered.clone(),
    )?;
    built.commitment.sequence = spec.sequence;
    built.commitment.producer = spec.producer;
    Ok(built)
}

/// The commitment of the first of `headers`, a mined chain of `domain`:
/// `target_hash` is its hash, `hub_echo` the echo whose digest it carries and
/// `delivered` the hub messages it takes in.
///
/// # Errors
///
/// An empty chain, a list the echo does not commit, or a proof that does not
/// encode.
pub(crate) fn work_commitment(
    domain: &ConsensusDomain,
    headers: Vec<PoWHeader>,
    target_hash: Hash32,
    hub_echo: Option<crate::domain::types::HubEcho>,
    delivered: Vec<crate::cross_domain::message::MessageId>,
) -> Result<VerifiedDomainCommitment, String> {
    check_delivered(hub_echo.as_ref(), &delivered)?;
    let target = headers
        .first()
        .cloned()
        .ok_or("a PoW commitment needs at least its target block")?;
    let proof = FinalityProof::PoWHeaderChain { headers };
    let finality_proof_hash = hash_finality_proof(&proof).map_err(|e| e.to_string())?;
    let commitment = DomainCommitment {
        domain_id: domain.id,
        domain_height: target.height,
        domain_block_hash: target_hash,
        parent_domain_block_hash: target.parent_hash,
        state_root: target.state_root,
        tx_root: target.tx_root,
        event_root: target.event_root,
        finality_proof_hash,
        consensus_kind: domain.kind.clone(),
        validator_set_hash: domain.validator_set_hash,
        timestamp_ms: target.timestamp_ms,
        sequence: 0,
        producer: None,
        state_updates: std::collections::BTreeMap::new(),
        hub_echo,
        echo_opening: hub_echo.map(|_| crate::domain::types::EchoOpening::PowHeader(target)),
        delivered,
    };
    Ok(VerifiedDomainCommitment { commitment, proof })
}

/// Content fields a single Bitcoin header commits to (`merkle_root`, timestamp, version, bits).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinBlockContent {
    pub version: i32,
    pub merkle_root: Hash32,
    pub timestamp: u32,
    pub bits: u32,
}

/// Producer input for building a contiguous Bitcoin SPV commitment and header window.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitcoinSpvChainSpec {
    pub domain: ConsensusDomain,
    pub parent_hash: Hash32,
    pub height: u64,
    pub sequence: u64,
    pub producer: Option<Address>,
    pub blocks: Vec<BitcoinBlockContent>,
}

/// Mine a [`BitcoinHeader`] until its little-endian `SHA256d` hash meets its compact `bits` target.
fn mine_bitcoin_header(mut header: BitcoinHeader) -> Result<(BitcoinHeader, Hash32), String> {
    let (target, _) = decode_compact_bits(header.bits)
        .ok_or_else(|| format!("malformed compact bits {:#010x}", header.bits))?;
    loop {
        let hash = header.block_hash();
        let mut be = hash;
        be.reverse();
        if be.as_slice() <= target.as_slice() {
            return Ok((header, hash));
        }
        header.nonce = header
            .nonce
            .checked_add(1)
            .ok_or_else(|| "Bitcoin nonce space exhausted".to_string())?;
    }
}

/// Build a `bitcoin-spv-v1` [`VerifiedDomainCommitment`] from a [`BitcoinSpvChainSpec`].
///
/// # Errors
///
/// Returns an error if the domain is not `bitcoin-spv-v1`, lacks valid `pow_parameters`,
/// has an empty block window, has out-of-range header difficulty, or cannot mine a block.
pub fn build_bitcoin_spv_commitment(
    spec: &BitcoinSpvChainSpec,
) -> Result<VerifiedDomainCommitment, String> {
    if spec.domain.finality_adapter != crate::domain::types::BITCOIN_SPV_ADAPTER {
        return Err(format!(
            "domain {} uses adapter {}, expected {}",
            spec.domain.id,
            spec.domain.finality_adapter,
            crate::domain::types::BITCOIN_SPV_ADAPTER
        ));
    }
    let params = spec
        .domain
        .pow_parameters
        .as_ref()
        .ok_or_else(|| "the domain has no pow_parameters".to_string())?;
    let target_block = spec
        .blocks
        .first()
        .ok_or_else(|| "a Bitcoin SPV commitment needs at least its target block".to_string())?;
    let mut headers = Vec::with_capacity(spec.blocks.len());
    let mut target_hash = [0u8; 32];
    let mut parent = spec.parent_hash;
    let mut height = spec.height;
    let mut prev_timestamp = 0u32;
    for (index, block) in spec.blocks.iter().enumerate() {
        let (decoded_target, _) = decode_compact_bits(block.bits)
            .ok_or_else(|| format!("malformed compact bits {:#010x}", block.bits))?;
        let required_leading = target_leading_zero_bits(&decoded_target);
        if required_leading < params.min_difficulty_bits
            || required_leading > params.max_difficulty_bits
        {
            return Err(format!(
                "difficulty {} is outside the registered range {}..={}",
                required_leading, params.min_difficulty_bits, params.max_difficulty_bits
            ));
        }
        if index > 0 && block.timestamp < prev_timestamp {
            return Err("Bitcoin header timestamps move backwards".to_string());
        }
        let (header, hash) = mine_bitcoin_header(BitcoinHeader {
            version: block.version,
            prev_hash: parent,
            merkle_root: block.merkle_root,
            timestamp: block.timestamp,
            bits: block.bits,
            nonce: 0,
            height,
        })?;
        if index == 0 {
            target_hash = hash;
        }
        headers.push(header);
        parent = hash;
        height = height
            .checked_add(1)
            .ok_or_else(|| "Bitcoin header height overflows".to_string())?;
        prev_timestamp = block.timestamp;
    }
    let proof = FinalityProof::BitcoinSpv { headers };
    let finality_proof_hash = hash_finality_proof(&proof).map_err(|e| e.to_string())?;
    let commitment = DomainCommitment {
        domain_id: spec.domain.id,
        domain_height: spec.height,
        domain_block_hash: target_hash,
        parent_domain_block_hash: spec.parent_hash,
        state_root: [0u8; 32],
        tx_root: target_block.merkle_root,
        event_root: [0u8; 32],
        finality_proof_hash,
        consensus_kind: spec.domain.kind.clone(),
        validator_set_hash: spec.domain.validator_set_hash,
        timestamp_ms: u128::from(target_block.timestamp) * 1000,
        sequence: spec.sequence,
        producer: spec.producer,
        state_updates: std::collections::BTreeMap::new(),
        hub_echo: None,
        echo_opening: None,
        delivered: Vec::new(),
    };
    Ok(VerifiedDomainCommitment { commitment, proof })
}

/// The block a BFT or `PoA` domain finalized, as its producer states it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuorumBlockSpec {
    pub domain: ConsensusDomain,
    pub height: u64,
    pub block_hash: Hash32,
    pub parent_hash: Hash32,
    pub state_root: Hash32,
    pub tx_root: Hash32,
    pub event_root: Hash32,
    pub timestamp_ms: u128,
    pub sequence: u64,
    pub producer: Option<Address>,
    /// The hub checkpoint the block echoes, after the producer verified the
    /// checkpoint's LDF certificate.
    #[serde(default)]
    pub hub_echo: Option<crate::domain::types::HubEcho>,
    /// The block's header (the hub's block type), which hashes to
    /// `block_hash` and carries the echo digest: the hub opens the echo from
    /// it. Required with `hub_echo`.
    #[serde(default)]
    pub echo_header: Option<crate::core::block::BlockHeader>,
    /// The hub messages the block takes in; the echo commits their root.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delivered: Vec<crate::cross_domain::message::MessageId>,
    /// The messages the domain sends in this block, whose root is
    /// `event_root`: a co-signer signs them only if they are in its own
    /// outbox.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sent: Vec<crate::cross_domain::event_tree::DomainEvent>,
}

/// The echo of a quorum block and how the hub opens it: the header must
/// hash to the block hash the quorum signs and carry the echo digest.
fn quorum_echo(
    spec: &QuorumBlockSpec,
) -> Result<
    (
        Option<crate::domain::types::HubEcho>,
        Option<crate::domain::types::EchoOpening>,
    ),
    String,
> {
    check_delivered(spec.hub_echo.as_ref(), &spec.delivered)?;
    match (&spec.hub_echo, &spec.echo_header) {
        (None, _) => Ok((None, None)),
        (Some(_), None) => Err("a hub echo needs the block header that carries it".into()),
        (Some(echo), Some(header)) => {
            if header.calculate_hash_bytes() != spec.block_hash {
                return Err("the echo header does not hash to the block hash".into());
            }
            if header.index != spec.height || header.hub_echo != Some(echo.digest()) {
                return Err("the echo header carries another height or echo".into());
            }
            Ok((
                Some(*echo),
                Some(crate::domain::types::EchoOpening::BlockHeader(Box::new(
                    header.clone(),
                ))),
            ))
        }
    }
}

/// One BFT validator a producer signs for: its snapshot entry, its BLS key
/// and, for the hash-signature half, its lane key (BUDL).
pub struct BftMember {
    pub entry: crate::chain::finality::ValidatorEntry,
    pub bls: crate::crypto::primitives::BlsKeypair,
    pub lane: Option<crate::consensus::ldf::sig::LaneSigner>,
}

fn commitment_for(
    spec: &QuorumBlockSpec,
    proof: &FinalityProof,
    validator_set_hash: Hash32,
) -> Result<DomainCommitment, String> {
    let (hub_echo, echo_opening) = quorum_echo(spec)?;
    Ok(DomainCommitment {
        domain_id: spec.domain.id,
        domain_height: spec.height,
        domain_block_hash: spec.block_hash,
        parent_domain_block_hash: spec.parent_hash,
        state_root: spec.state_root,
        tx_root: spec.tx_root,
        event_root: spec.event_root,
        finality_proof_hash: hash_finality_proof(proof).map_err(|e| e.to_string())?,
        consensus_kind: spec.domain.kind.clone(),
        validator_set_hash,
        timestamp_ms: spec.timestamp_ms,
        sequence: spec.sequence,
        producer: spec.producer,
        state_updates: std::collections::BTreeMap::new(),
        hub_echo,
        echo_opening,
        delivered: spec.delivered.clone(),
    })
}

/// Build a BFT commitment: the BLS certificate of `signers` (indices into
/// `members`) over the checkpoint `(chain_id, epoch, height, hash)`, and,
/// when every signer holds a lane key, their lane signatures over the same
/// checkpoint (`FinalityProof::BftPq`, the form mainnet requires).
///
/// # Errors
///
/// No signer, an index out of range, a malformed BLS signature, or a PQ
/// signing failure.
///
/// exposed for: a producer that holds every signer's keys in one process;
/// `budlum-domain-producer` combines shares ([`combine_bft_commitment`]).
pub fn build_bft_commitment(
    spec: &QuorumBlockSpec,
    chain_id: u64,
    epoch: u64,
    round: u64,
    members: &mut [BftMember],
    signers: &[usize],
) -> Result<VerifiedDomainCommitment, String> {
    if !matches!(
        spec.domain.kind,
        crate::domain::ConsensusKind::Bft | crate::domain::ConsensusKind::PoS
    ) {
        return Err(format!(
            "BFT commitment requires ConsensusKind::Bft or ConsensusKind::PoS, found {:?}",
            spec.domain.kind
        ));
    }
    build_quorum_certificate_commitment(spec, chain_id, epoch, round, members, signers)
}

fn build_quorum_certificate_commitment(
    spec: &QuorumBlockSpec,
    chain_id: u64,
    epoch: u64,
    round: u64,
    members: &mut [BftMember],
    signers: &[usize],
) -> Result<VerifiedDomainCommitment, String> {
    let entries: Vec<_> = members.iter().map(|m| m.entry.clone()).collect();
    // Every refusal comes before the first one-time key is spent.
    certificate_set(spec, chain_id, epoch, &entries)?;
    if signers.is_empty() {
        return Err("a BFT certificate needs at least one signer".into());
    }
    let mut seen_signers = std::collections::BTreeSet::new();
    for &index in signers {
        if index >= members.len() {
            return Err(format!("signer index {index} is out of range"));
        }
        if !seen_signers.insert(index) {
            return Err(format!("duplicate signer index {index} in BFT certificate"));
        }
    }
    let mut shares = Vec::with_capacity(signers.len());
    for (index, member) in members.iter_mut().enumerate() {
        if seen_signers.contains(&index) {
            shares.push(sign_bft_share(spec, chain_id, epoch, member)?);
        }
    }
    combine_bft_commitment(spec, chain_id, epoch, round, &entries, &shares)
}

/// One validator's signatures over a domain block, made on the validator's
/// own machine: its BLS signature over the checkpoint and, when it holds a
/// lane key, the lane signature over the same checkpoint. Public data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BftShare {
    pub member: Address,
    pub bls_signature: Vec<u8>,
    #[serde(default)]
    pub lane_signature: Option<Vec<u8>>,
}

/// The snapshot of `entries` and the set hash the domain of `spec` registers
/// for it.
///
/// # Errors
///
/// A certificate for another chain, an empty set, a repeated validator, or a
/// set the domain did not register.
fn certificate_set(
    spec: &QuorumBlockSpec,
    chain_id: u64,
    epoch: u64,
    entries: &[crate::chain::finality::ValidatorEntry],
) -> Result<(crate::chain::finality::ValidatorSetSnapshot, Hash32), String> {
    if spec.domain.domain_chain_id != 0 && chain_id != spec.domain.domain_chain_id {
        return Err(format!(
            "certificate chain_id {chain_id} does not match domain_chain_id {}",
            spec.domain.domain_chain_id
        ));
    }
    if entries.is_empty() {
        return Err("a BFT validator set cannot be empty".into());
    }
    let mut seen_members = std::collections::BTreeSet::new();
    for entry in entries {
        if !seen_members.insert(entry.address) {
            return Err(format!(
                "duplicate validator address {} in BFT member set",
                entry.address
            ));
        }
    }
    let snapshot = crate::chain::finality::ValidatorSetSnapshot::new(epoch, entries.to_vec());
    let set_hash: Hash32 = hex::decode(&snapshot.set_hash)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| "the snapshot set hash is not 32 bytes".to_string())?;
    if spec.domain.validator_set_hash != [0u8; 32] && spec.domain.validator_set_hash != set_hash {
        return Err(format!(
            "validator set hash {} does not match registered domain validator_set_hash {}",
            hex::encode(set_hash),
            hex::encode(spec.domain.validator_set_hash)
        ));
    }
    Ok((snapshot, set_hash))
}

/// The share of `member` for the block of `spec`. Its lane key spends the
/// leaf of the block's height.
///
/// # Errors
///
/// A lane key that cannot sign at the height.
pub fn sign_bft_share(
    spec: &QuorumBlockSpec,
    chain_id: u64,
    epoch: u64,
    member: &mut BftMember,
) -> Result<BftShare, String> {
    let checkpoint_hash = hex::encode(spec.block_hash);
    let message = crate::chain::finality::checkpoint_signing_message(
        chain_id,
        epoch,
        spec.height,
        &checkpoint_hash,
    );
    let lane_message = crate::domain::finality_adapter::domain_checkpoint_lane_message(
        chain_id,
        epoch,
        spec.height,
        &checkpoint_hash,
    );
    let lane_signature = member
        .lane
        .as_mut()
        .map(|lane| {
            lane.sign(spec.height, &lane_message)
                .map_err(|e| format!("lane sign failed: {e}"))
        })
        .transpose()?;
    Ok(BftShare {
        member: member.entry.address,
        bls_signature: crate::chain::finality::sign_bls(&member.bls.secret_key, &message),
        lane_signature,
    })
}

/// Build the commitment of a BFT or `PoS` domain from the shares its
/// validators signed, each on its own machine. The certificate carries the
/// lane signatures when every share has one, the form a public network
/// requires.
///
/// Every share is checked here: one bad signature would spoil the aggregate
/// without naming its signer.
///
/// # Errors
///
/// A set the domain did not register, a share from outside the set, a second
/// share of one validator, or a signature that does not verify.
pub fn combine_bft_commitment(
    spec: &QuorumBlockSpec,
    chain_id: u64,
    epoch: u64,
    round: u64,
    entries: &[crate::chain::finality::ValidatorEntry],
    shares: &[BftShare],
) -> Result<VerifiedDomainCommitment, String> {
    use bls12_381::{G1Affine, G1Projective};
    let (snapshot, set_hash) = certificate_set(spec, chain_id, epoch, entries)?;
    let checkpoint_hash = hex::encode(spec.block_hash);
    let message = crate::chain::finality::checkpoint_signing_message(
        chain_id,
        epoch,
        spec.height,
        &checkpoint_hash,
    );
    let mut by_index = std::collections::BTreeMap::new();
    for share in shares {
        let index = entries
            .iter()
            .position(|entry| entry.address == share.member)
            .ok_or_else(|| format!("{} is not in the validator set", share.member))?;
        if by_index.insert(index, share).is_some() {
            return Err(format!("validator {} signed twice", share.member));
        }
    }
    if by_index.is_empty() {
        return Err("a BFT certificate needs at least one signer".into());
    }
    let mut aggregate = G1Projective::identity();
    let mut bitmap = vec![0u8; entries.len().div_ceil(8)];
    for (&index, share) in &by_index {
        let entry = entries
            .get(index)
            .ok_or_else(|| format!("signer index {index} is out of range"))?;
        crate::chain::finality::verify_bls_sig(
            &entry.bls_public_key,
            &message,
            &share.bls_signature,
        )
        .map_err(|e| format!("the BLS signature of {} on this block: {e}", share.member))?;
        let bytes: [u8; 48] = share
            .bls_signature
            .as_slice()
            .try_into()
            .map_err(|_| "a BLS signature is not 48 bytes".to_string())?;
        let point = Option::<G1Affine>::from(G1Affine::from_compressed(&bytes))
            .ok_or_else(|| "a BLS signature does not decode".to_string())?;
        aggregate += G1Projective::from(point);
        if let Some(byte) = bitmap.get_mut(index / 8) {
            *byte |= 1 << (index % 8);
        }
    }
    let cert = crate::chain::finality::FinalityCert {
        epoch,
        checkpoint_height: spec.height,
        checkpoint_hash,
        chain_id,
        agg_sig_bls: G1Affine::from(aggregate).to_compressed().to_vec(),
        bitmap,
        set_hash: snapshot.set_hash.clone(),
        seat_table_version: 0,
    };
    let lanes = lane_attestations(&cert, entries, &by_index)?;
    let pos = spec.domain.kind == crate::domain::ConsensusKind::PoS;
    let proof = match (lanes, pos) {
        (Some(lanes), true) => FinalityProof::PoSPq {
            cert,
            validator_snapshot: snapshot,
            lanes,
        },
        (Some(lanes), false) => FinalityProof::BftPq {
            round,
            commit_hash: spec.block_hash,
            cert,
            validator_snapshot: snapshot,
            lanes,
        },
        (None, true) => FinalityProof::PoS {
            cert,
            validator_snapshot: snapshot,
        },
        (None, false) => FinalityProof::Bft {
            round,
            commit_hash: spec.block_hash,
            cert,
            validator_snapshot: snapshot,
        },
    };
    let commitment = commitment_for(spec, &proof, set_hash)?;
    Ok(VerifiedDomainCommitment { commitment, proof })
}

/// The hash-signature half of `cert`: every share's lane signature, or `None`
/// when a share carries none.
fn lane_attestations(
    cert: &crate::chain::finality::FinalityCert,
    entries: &[crate::chain::finality::ValidatorEntry],
    shares: &std::collections::BTreeMap<usize, &BftShare>,
) -> Result<Option<Vec<crate::consensus::ldf::certificate::LaneAttestation>>, String> {
    let message = crate::domain::finality_adapter::domain_lane_message(cert);
    let mut lanes = Vec::with_capacity(shares.len());
    for (&index, share) in shares {
        let Some(signature) = &share.lane_signature else {
            return Ok(None);
        };
        let key = entries
            .get(index)
            .and_then(|entry| crate::consensus::ldf::sig::LaneKey::from_bytes(&entry.lane_key).ok())
            .ok_or_else(|| format!("validator {} registers no lane key", share.member))?;
        key.verify(cert.checkpoint_height, &message, signature)
            .map_err(|e| {
                format!(
                    "the lane signature of {} on this block: {e:?}",
                    share.member
                )
            })?;
        lanes.push(crate::consensus::ldf::certificate::LaneAttestation {
            member: share.member.0,
            signature: signature.clone(),
        });
    }
    Ok(Some(lanes))
}

/// The block hash a `poh-hash-chain-v1` commitment must carry on its quorum
/// arm: the `PoH` digest `parent_hash` advances to over one slot's step budget, at
/// the step index `spec.height` selects. See
/// [`crate::consensus::poh::verify_commitment_poh_sequence`], which re-derives
/// exactly this in the settlement door.
fn poh_commitment_block_hash(spec: &QuorumBlockSpec, hashes_per_slot: u64) -> Hash32 {
    crate::consensus::poh::commitment_digest(&spec.parent_hash, spec.height, hashes_per_slot)
}

/// The block hash a `pospace-plot-v1` commitment must carry on its quorum arm:
/// the plot response to the challenge `spec.parent_hash` and `spec.height`
/// derive, over the plot commitment in `spec.state_root`. See
/// [`crate::consensus::pospace::verify_commitment_plot_response`].
fn pospace_commitment_block_hash(spec: &QuorumBlockSpec) -> Hash32 {
    crate::consensus::pospace::commitment_plot_response(
        &spec.parent_hash,
        spec.height,
        &spec.state_root,
    )
}

/// Build a `PoH` commitment whose quorum certificate seals the domain's `PoH` digest
/// for this slot.
///
/// A `poh-hash-chain-v1` domain also has a structural `FinalityProof::Poh`
/// ladder (authority-quorum agreement over a full hash chain), which a producer
/// assembles itself. This builder covers the certificate arm: it derives the
/// `PoH` digest from `spec` before signing, so a producer cannot submit a `PoH`
/// commitment whose block hash is not a `PoH` step (the adapter refuses those).
///
/// # Errors
///
/// Whatever [`build_bft_commitment`] refuses with.
///
/// WIRING: domain surface - the producer door that reads it lands with its wiring.
pub fn build_poh_certificate_commitment(
    spec: &QuorumBlockSpec,
    hashes_per_slot: u64,
    chain_id: u64,
    epoch: u64,
    round: u64,
    members: &mut [BftMember],
    signers: &[usize],
) -> Result<VerifiedDomainCommitment, String> {
    if spec.domain.kind != crate::domain::ConsensusKind::Poh {
        return Err(format!(
            "PoH certificate commitment requires ConsensusKind::Poh, found {:?}",
            spec.domain.kind
        ));
    }
    let mut sealed = spec.clone();
    sealed.block_hash = poh_commitment_block_hash(spec, hashes_per_slot);
    build_quorum_certificate_commitment(&sealed, chain_id, epoch, round, members, signers)
}

/// Build a `PoSpace` commitment whose quorum certificate seals the plot response
/// for this slot.
///
/// The plot commitment travels in `spec.state_root`, so the response binds the
/// producer's plot to the block rather than merely asserting one. The
/// structural `FinalityProof::Pospace` arm is assembled by its producer
/// separately; this builder covers the certificate arm.
///
/// # Errors
///
/// Whatever [`build_bft_commitment`] refuses with.
///
/// WIRING: domain surface - the producer door that reads it lands with its wiring.
pub fn build_pospace_certificate_commitment(
    spec: &QuorumBlockSpec,
    chain_id: u64,
    epoch: u64,
    round: u64,
    members: &mut [BftMember],
    signers: &[usize],
) -> Result<VerifiedDomainCommitment, String> {
    if spec.domain.kind != crate::domain::ConsensusKind::Pospace {
        return Err(format!(
            "PoSpace certificate commitment requires ConsensusKind::Pospace, found {:?}",
            spec.domain.kind
        ));
    }
    let mut sealed = spec.clone();
    sealed.block_hash = pospace_commitment_block_hash(spec);
    build_quorum_certificate_commitment(&sealed, chain_id, epoch, round, members, signers)
}

/// Build a `PoA` commitment with authority signatures.
/// `authorities` is the whole registered
/// set; `signers` are the key pairs that sign (each must be in the set).
///
/// # Errors
///
/// A signer outside the set, or a key that cannot sign.
fn unsigned_commitment_for(
    spec: &QuorumBlockSpec,
    consensus_kind: crate::domain::ConsensusKind,
) -> DomainCommitment {
    // The producer signs the same state-updates map the verifier will fold in.
    // A commitment built here carries none: the writes it would attest are the
    // relayer's claim and belong to the settlement door, not to this builder.
    DomainCommitment {
        domain_id: spec.domain.id,
        domain_height: spec.height,
        domain_block_hash: spec.block_hash,
        parent_domain_block_hash: spec.parent_hash,
        state_root: spec.state_root,
        tx_root: spec.tx_root,
        event_root: spec.event_root,
        finality_proof_hash: [0u8; 32],
        consensus_kind,
        validator_set_hash: [0u8; 32],
        timestamp_ms: spec.timestamp_ms,
        sequence: spec.sequence,
        producer: spec.producer,
        state_updates: std::collections::BTreeMap::new(),
        hub_echo: None,
        echo_opening: None,
        delivered: Vec::new(),
    }
}

/// Maximum challenge-search attempts when `mine_pospace_block_hash` searches for
/// a block hash whose derived `PoSpace` challenge meets `DAG_FAMILY_QUALITY_BITS`.
const MAX_POSPACE_CHALLENGE_ATTEMPTS: u64 = 1_048_576;

fn validate_authority_set(
    domain: &ConsensusDomain,
    authorities: &[crate::domain::finality_adapter::PoAAuthorityKey],
) -> Result<Hash32, String> {
    use crate::domain::finality_adapter::{poa_pq_authority_set_hash, DAG_FAMILY_MAX_AUTHORITIES};

    if authorities.is_empty() {
        return Err("authority set cannot be empty".into());
    }
    if authorities.len() > DAG_FAMILY_MAX_AUTHORITIES {
        return Err(format!(
            "authority set size {} exceeds maximum {DAG_FAMILY_MAX_AUTHORITIES}",
            authorities.len()
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for entry in authorities {
        if !seen.insert(entry.authority) {
            return Err(format!(
                "duplicate authority {} in authority set",
                entry.authority
            ));
        }
    }
    let set_hash = poa_pq_authority_set_hash(domain, authorities).map_err(|e| e.to_string())?;
    if domain.validator_set_hash != [0u8; 32] && domain.validator_set_hash != set_hash {
        return Err(format!(
            "authority set hash {} does not match registered domain validator_set_hash {}",
            hex::encode(set_hash),
            hex::encode(domain.validator_set_hash)
        ));
    }
    Ok(set_hash)
}

fn sign_authority_quorum(
    schemes: &SchemeStatusRegistry,
    authorities: &[crate::domain::finality_adapter::PoAAuthorityKey],
    signers: &[crate::crypto::authority::AuthorityKeypair],
    digest: &[u8; 32],
) -> Result<Vec<crate::domain::finality_adapter::PoAAuthoritySignature>, String> {
    if signers.is_empty() {
        return Err("at least one authority signing authority is required".into());
    }
    let mut authority_keys = std::collections::BTreeMap::new();
    for entry in authorities {
        authority_keys.insert(entry.authority, entry.public_key.as_slice());
    }
    let mut seen_signers = std::collections::BTreeSet::new();
    let mut signatures = Vec::with_capacity(signers.len());
    for keypair in signers {
        let public = keypair.public_key();
        let authority = Address::from(public.ed);
        let Some(expected_pk) = authority_keys.get(&authority) else {
            return Err(format!("{authority} is not in the authority set"));
        };
        if public.encode().as_slice() != *expected_pk {
            return Err(format!(
                "authority public key for {authority} disagrees with declared authority entry"
            ));
        }
        if !seen_signers.insert(authority) {
            return Err(format!("duplicate authority signing key for {authority}"));
        }
        let mut rnd = [0u8; 32];
        {
            use rand::Rng;
            rand::rng().fill_bytes(&mut rnd);
        }
        let signature =
            crate::consensus::authority_signature::sign_poa(schemes, keypair, digest, &rnd)
                .map_err(|e| e.to_string())?;
        signatures.push(crate::domain::finality_adapter::PoAAuthoritySignature {
            authority,
            signature,
        });
    }
    Ok(signatures)
}

/// The digest the authorities of the domain of `spec` sign for its block.
pub(crate) fn poa_block_digest(spec: &QuorumBlockSpec) -> Hash32 {
    crate::domain::finality_adapter::poa_commit_digest(
        spec.domain.domain_chain_id,
        spec.domain.id,
        &unsigned_commitment_for(spec, crate::domain::ConsensusKind::PoA),
    )
}

/// The signatures of `signers`, authorities of the domain of `spec`, over its
/// block. Each authority signs on its own machine;
/// [`combine_poa_commitment`] takes the signatures of all of them. `schemes`
/// are the hub's scheme statuses: a half whose scheme it disabled stays zero,
/// as the hub asks.
///
/// # Errors
///
/// A set the domain did not register, or a signer outside it.
pub fn sign_poa_shares(
    schemes: &SchemeStatusRegistry,
    spec: &QuorumBlockSpec,
    authorities: &[crate::domain::finality_adapter::PoAAuthorityKey],
    signers: &[crate::crypto::authority::AuthorityKeypair],
) -> Result<Vec<crate::domain::finality_adapter::PoAAuthoritySignature>, String> {
    if spec.domain.kind != ConsensusKind::PoA {
        return Err(format!(
            "PoA commitment requires ConsensusKind::PoA, found {:?}",
            spec.domain.kind
        ));
    }
    validate_authority_set(&spec.domain, authorities)?;
    sign_authority_quorum(schemes, authorities, signers, &poa_block_digest(spec))
}

/// `built` once the adapter of its `PoA`, BFT or `PoS` domain finalizes it: a
/// payload with too few signatures would cost its carrier a fee and finalize
/// nothing. `admitted` names the authorities of a permissioned `PoA` domain
/// whose signature counts; `None` counts the registered set as a whole.
/// `schemes` are the hub's scheme statuses.
///
/// # Errors
///
/// What the adapter refuses with, or a quorum that is not reached.
pub fn finalized(
    schemes: &SchemeStatusRegistry,
    domain: &ConsensusDomain,
    built: VerifiedDomainCommitment,
    admitted: Option<&std::collections::BTreeSet<crate::core::address::Address>>,
) -> Result<VerifiedDomainCommitment, String> {
    use crate::domain::finality_adapter::{
        BftFinalityAdapter, DomainFinalityAdapter, FinalityStatus, PoAFinalityAdapter,
        PoSFinalityAdapter,
    };
    let (commitment, proof) = (&built.commitment, &built.proof);
    let status = match domain.kind {
        ConsensusKind::PoA => PoAFinalityAdapter::default().verify_finality_admitted_observed_in(
            schemes,
            domain,
            commitment,
            proof,
            admitted,
            &mut crate::crypto::facts::NullObserver,
        ),
        ConsensusKind::PoS => {
            PoSFinalityAdapter.verify_finality_in(schemes, domain, commitment, proof)
        }
        _ => BftFinalityAdapter::default().verify_finality_in(schemes, domain, commitment, proof),
    }
    .map_err(|e| format!("the signatures do not finalize the block: {}", e.0))?;
    if status == FinalityStatus::Finalized {
        Ok(built)
    } else {
        Err(format!(
            "the signatures do not finalize the block: {status:?}"
        ))
    }
}

/// Build a `PoA` commitment from the signatures its authorities made, each on
/// its own machine, under the hub's scheme statuses `schemes`.
///
/// # Errors
///
/// A set the domain did not register, no signature, a signature from outside
/// the set, two of one authority, or one that does not verify on this block.
pub fn combine_poa_commitment(
    schemes: &SchemeStatusRegistry,
    spec: &QuorumBlockSpec,
    authorities: &[crate::domain::finality_adapter::PoAAuthorityKey],
    signatures: &[crate::domain::finality_adapter::PoAAuthoritySignature],
) -> Result<VerifiedDomainCommitment, String> {
    if spec.domain.kind != ConsensusKind::PoA {
        return Err(format!(
            "PoA commitment requires ConsensusKind::PoA, found {:?}",
            spec.domain.kind
        ));
    }
    let set_hash = validate_authority_set(&spec.domain, authorities)?;
    let digest = poa_block_digest(spec);
    let mut by_authority = std::collections::BTreeMap::new();
    for signature in signatures {
        let authority = signature.authority;
        let key = authorities
            .iter()
            .find(|key| key.authority == authority)
            .ok_or_else(|| format!("{authority} is not in the authority set"))?;
        crate::consensus::authority_signature::verify_poa(
            schemes,
            authority.as_bytes(),
            &key.public_key,
            &digest,
            &signature.signature,
        )
        .map_err(|e| format!("the signature of {authority} on this block: {e:?}"))?;
        if by_authority.insert(authority, signature.clone()).is_some() {
            return Err(format!("authority {authority} signed twice"));
        }
    }
    if by_authority.is_empty() {
        return Err("at least one authority signature is required".into());
    }
    let proof = FinalityProof::PoAPq {
        authorities: authorities.to_vec(),
        signatures: by_authority.into_values().collect(),
    };
    let commitment = commitment_for(spec, &proof, set_hash)?;
    Ok(VerifiedDomainCommitment { commitment, proof })
}

/// Build a post-quantum DAG structural finality commitment (`FinalityProof::DagPq`):
/// derives the causal anchor from `(chain_id, domain_id, round, parent_hash, block_hash)`
/// and collects (`Ed25519 + ML-DSA-87`) authority signatures over the
/// domain-separated DAG PQ commit digest.
///
/// # Errors
///
/// Wrong domain kind, invalid authority/signer set, a self-referential anchor,
/// or a signing/hashing failure.
pub fn build_dag_commitment(
    schemes: &SchemeStatusRegistry,
    spec: &QuorumBlockSpec,
    round: u64,
    authorities: &[crate::domain::finality_adapter::PoAAuthorityKey],
    signers: &[crate::crypto::authority::AuthorityKeypair],
) -> Result<VerifiedDomainCommitment, String> {
    if spec.domain.kind != crate::domain::ConsensusKind::Dag {
        return Err(format!(
            "DAG commitment requires ConsensusKind::Dag, found {:?}",
            spec.domain.kind
        ));
    }
    let set_hash = validate_authority_set(&spec.domain, authorities)?;
    let unsigned_commitment = unsigned_commitment_for(spec, crate::domain::ConsensusKind::Dag);
    let parent_anchor = spec.parent_hash;
    let anchor = crate::domain::finality_adapter::dag_anchor_hash(
        spec.domain.domain_chain_id,
        spec.domain.id,
        round,
        parent_anchor,
        spec.block_hash,
    );
    if parent_anchor == anchor {
        return Err("DAG anchor collides with parent anchor".to_string());
    }
    let digest = crate::domain::finality_adapter::dag_pq_commit_digest(
        spec.domain.domain_chain_id,
        spec.domain.id,
        round,
        anchor,
        parent_anchor,
        &unsigned_commitment,
    );
    let signatures = sign_authority_quorum(schemes, authorities, signers, &digest)?;
    let proof = FinalityProof::DagPq {
        round,
        anchor,
        parent_anchor,
        authorities: authorities.to_vec(),
        signatures,
    };
    let commitment = commitment_for(spec, &proof, set_hash)?;
    Ok(VerifiedDomainCommitment { commitment, proof })
}

/// Deterministically search for a `block_hash` derived from `spec.block_hash`
/// whose `PoSpace` plot challenge reaches `DAG_FAMILY_QUALITY_BITS`.
///
/// If the initial `spec.block_hash` already satisfies the quality floor, it is
/// preserved unchanged.
///
/// # Errors
///
/// Wrong domain kind or exhausted `MAX_POSPACE_CHALLENGE_ATTEMPTS` search window.
pub fn mine_pospace_block_hash(
    spec: &mut QuorumBlockSpec,
    prover: &Address,
) -> Result<u32, String> {
    use crate::domain::finality_adapter::{
        pospace_challenge, pospace_plot_id, pospace_quality, DAG_FAMILY_QUALITY_BITS,
    };
    use sha2::{Digest as _, Sha256};

    if spec.domain.kind != crate::domain::ConsensusKind::Pospace {
        return Err(format!(
            "PoSpace mining requires ConsensusKind::Pospace, found {:?}",
            spec.domain.kind
        ));
    }
    let plot_id = pospace_plot_id(prover, &spec.domain.config_hash);
    let seed_hash = spec.block_hash;
    for attempt in 0..MAX_POSPACE_CHALLENGE_ATTEMPTS {
        let candidate_hash = if attempt == 0 {
            seed_hash
        } else {
            let mut hasher = Sha256::new();
            hasher.update(seed_hash);
            hasher.update(attempt.to_le_bytes());
            let digest = hasher.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&digest);
            out
        };
        spec.block_hash = candidate_hash;
        let candidate = unsigned_commitment_for(spec, crate::domain::ConsensusKind::Pospace);
        let challenge = pospace_challenge(&spec.domain, &candidate);
        let quality = pospace_quality(&plot_id, &challenge);
        let observed = leading_zero_bits(&quality);
        if observed >= DAG_FAMILY_QUALITY_BITS {
            return Ok(observed);
        }
    }
    spec.block_hash = seed_hash;
    Err(format!(
        "no PoSpace block hash within {MAX_POSPACE_CHALLENGE_ATTEMPTS} attempts met {DAG_FAMILY_QUALITY_BITS} quality bits"
    ))
}

/// Build a post-quantum `PoH` structural finality commitment (`FinalityProof::PohPq`):
/// computes the sequential hash ladder starting from `spec.parent_hash` (when
/// `spec.height > 1`) or `seed_tick` (at height 0/1) for `tick_count` entries and
/// collects (`Ed25519 + ML-DSA-87`) authority signatures over the ladder root.
///
/// # Errors
///
/// Wrong domain kind, `tick_count` outside `2..=DAG_FAMILY_MAX_POH_TICKS`,
/// invalid authority/signer set, or a signing/hashing failure.
pub fn build_poh_commitment(
    schemes: &SchemeStatusRegistry,
    spec: &QuorumBlockSpec,
    seed_tick: Hash32,
    tick_count: usize,
    authorities: &[crate::domain::finality_adapter::PoAAuthorityKey],
    signers: &[crate::crypto::authority::AuthorityKeypair],
) -> Result<VerifiedDomainCommitment, String> {
    if spec.domain.kind != crate::domain::ConsensusKind::Poh {
        return Err(format!(
            "PoH commitment requires ConsensusKind::Poh, found {:?}",
            spec.domain.kind
        ));
    }
    let max_ticks = crate::domain::finality_adapter::DAG_FAMILY_MAX_POH_TICKS;
    if tick_count < 2 || tick_count > max_ticks {
        return Err(format!(
            "PoH tick_count {tick_count} must be in 2..={max_ticks}"
        ));
    }
    let set_hash = validate_authority_set(&spec.domain, authorities)?;
    let unsigned_commitment = unsigned_commitment_for(spec, crate::domain::ConsensusKind::Poh);
    let seed = if spec.height > 1 {
        spec.parent_hash
    } else {
        seed_tick
    };
    let mut chain = Vec::with_capacity(tick_count);
    let mut current = seed;
    chain.push(current);
    for _ in 1..tick_count {
        current = crate::domain::finality_adapter::poh_next_tick(&current);
        chain.push(current);
    }
    let first = chain
        .first()
        .copied()
        .ok_or_else(|| "PoH ladder is empty".to_string())?;
    let last = chain
        .last()
        .copied()
        .ok_or_else(|| "PoH ladder is empty".to_string())?;
    let tick_len_u64 =
        u64::try_from(chain.len()).map_err(|_| "PoH ladder length overflows u64".to_string())?;
    let root = crate::domain::finality_adapter::poh_ladder_root(
        spec.domain.domain_chain_id,
        spec.domain.id,
        spec.block_hash,
        last,
        tick_len_u64,
    );
    let digest = crate::domain::finality_adapter::poh_pq_commit_digest(
        spec.domain.domain_chain_id,
        spec.domain.id,
        root,
        first,
        &unsigned_commitment,
    );
    let signatures = sign_authority_quorum(schemes, authorities, signers, &digest)?;
    let proof = FinalityProof::PohPq {
        chain,
        authorities: authorities.to_vec(),
        signatures,
    };
    let commitment = commitment_for(spec, &proof, set_hash)?;
    Ok(VerifiedDomainCommitment { commitment, proof })
}

/// Build a post-quantum `PoSpace` structural finality commitment (`FinalityProof::PospacePq`):
/// derives the prover's plot id from `(prover, domain.config_hash)`, checks that the
/// plot quality for the commitment challenge meets `DAG_FAMILY_QUALITY_BITS`, signs
/// the digest with the prover's authority key and the authority quorum.
///
/// # Errors
///
/// Wrong domain kind, `prover_index` out of range, the prover outside `authorities`,
/// plot quality below `DAG_FAMILY_QUALITY_BITS`, or a signing/hashing failure.
pub fn build_pospace_commitment(
    schemes: &SchemeStatusRegistry,
    spec: &QuorumBlockSpec,
    prover_index: usize,
    authorities: &[crate::domain::finality_adapter::PoAAuthorityKey],
    signers: &[crate::crypto::authority::AuthorityKeypair],
) -> Result<VerifiedDomainCommitment, String> {
    if spec.domain.kind != crate::domain::ConsensusKind::Pospace {
        return Err(format!(
            "PoSpace commitment requires ConsensusKind::Pospace, found {:?}",
            spec.domain.kind
        ));
    }
    let set_hash = validate_authority_set(&spec.domain, authorities)?;
    let prover_keypair = signers.get(prover_index).ok_or_else(|| {
        format!(
            "PoSpace prover_index {prover_index} is out of range for {} signers",
            signers.len()
        )
    })?;
    let prover_public = prover_keypair.public_key();
    let prover = Address::from(prover_public.ed);
    let Some(prover_entry) = authorities.iter().find(|a| a.authority == prover) else {
        return Err(format!(
            "PoSpace prover {prover} is not in the authority set"
        ));
    };
    if prover_public.encode() != prover_entry.public_key {
        return Err(format!(
            "PoSpace prover {prover} authority public key disagrees with authority entry"
        ));
    }
    let unsigned_commitment = unsigned_commitment_for(spec, crate::domain::ConsensusKind::Pospace);
    let plot_id =
        crate::domain::finality_adapter::pospace_plot_id(&prover, &spec.domain.config_hash);
    let challenge =
        crate::domain::finality_adapter::pospace_challenge(&spec.domain, &unsigned_commitment);
    let quality = crate::domain::finality_adapter::pospace_quality(&plot_id, &challenge);
    let quality_bits = leading_zero_bits(&quality);
    let required = crate::domain::finality_adapter::DAG_FAMILY_QUALITY_BITS;
    if quality_bits < required {
        return Err(format!(
            "PoSpace plot quality {quality_bits} bits is below required {required} bits"
        ));
    }
    let digest = crate::domain::finality_adapter::pospace_pq_commit_digest(
        spec.domain.domain_chain_id,
        spec.domain.id,
        &prover,
        plot_id,
        quality_bits,
        &unsigned_commitment,
    );
    let mut prover_rnd = [0u8; 32];
    {
        use rand::Rng;
        rand::rng().fill_bytes(&mut prover_rnd);
    }
    let prover_signature = crate::consensus::authority_signature::sign_poa(
        schemes,
        prover_keypair,
        &digest,
        &prover_rnd,
    )
    .map_err(|e| e.to_string())?;
    let signatures = sign_authority_quorum(schemes, authorities, signers, &digest)?;
    let proof = FinalityProof::PospacePq {
        prover,
        plot_id,
        quality_bits,
        prover_signature,
        authorities: authorities.to_vec(),
        signatures,
    };
    let commitment = commitment_for(spec, &proof, set_hash)?;
    Ok(VerifiedDomainCommitment { commitment, proof })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::finality_adapter::FinalityStatus;
    use crate::domain::finality_adapter::{DomainFinalityAdapter, PoWHeaderChainFinalityAdapter};
    use crate::domain::types::PoWDomainParameters;

    fn poa_commitment(
        spec: &QuorumBlockSpec,
        authorities: &[crate::domain::finality_adapter::PoAAuthorityKey],
        signers: &[crate::crypto::authority::AuthorityKeypair],
    ) -> Result<VerifiedDomainCommitment, String> {
        let signatures =
            sign_poa_shares(&SchemeStatusRegistry::genesis(), spec, authorities, signers)?;
        combine_poa_commitment(
            &SchemeStatusRegistry::genesis(),
            spec,
            authorities,
            &signatures,
        )
    }

    fn spec(blocks: usize) -> PowChainSpec {
        let mut domain = crate::domain::plugin::default_domain(
            7,
            crate::domain::ConsensusKind::PoW,
            45_262,
            crate::domain::POW_HEADER_CHAIN_ADAPTER,
            2,
        );
        domain.pow_parameters = Some(PoWDomainParameters {
            min_difficulty_bits: 4,
            max_difficulty_bits: 8,
            min_cumulative_work: 2 * (1u128 << 4),
            max_headers: 8,
        });
        PowChainSpec {
            domain,
            parent_hash: [1; 32],
            height: 10,
            difficulty_bits: 4,
            sequence: 1,
            producer: None,
            blocks: (0..blocks)
                .map(|i| {
                    let seed = u8::try_from(i).unwrap_or(u8::MAX).saturating_add(2);
                    PowBlockContent {
                        state_root: [seed; 32],
                        tx_root: [seed; 32],
                        event_root: [seed; 32],
                        timestamp_ms: 1_000 + u128::from(seed),
                        hub_echo: None,
                        delivered: Vec::new(),
                    }
                })
                .collect(),
        }
    }

    #[test]
    fn a_built_pow_commitment_finalizes_under_the_light_client() {
        let spec = spec(2);
        let built = build_pow_commitment(&spec).expect("the chain is mined");
        let status = PoWHeaderChainFinalityAdapter
            .verify_finality(&spec.domain, &built.commitment, &built.proof)
            .expect("the adapter runs");
        assert!(matches!(status, FinalityStatus::Finalized), "{status:?}");
        assert_eq!(
            built.commitment.finality_proof_hash,
            hash_finality_proof(&built.proof).expect("the proof hashes")
        );
    }

    #[test]
    fn a_chain_short_of_the_confirmation_depth_stays_pending() {
        let spec = spec(1);
        let built = build_pow_commitment(&spec).expect("the chain is mined");
        let status = PoWHeaderChainFinalityAdapter
            .verify_finality(&spec.domain, &built.commitment, &built.proof)
            .expect("the adapter runs");
        assert!(
            matches!(status, FinalityStatus::Pending { .. }),
            "{status:?}"
        );
    }

    #[test]
    fn a_difficulty_outside_the_registered_range_is_refused() {
        let mut spec = spec(2);
        spec.difficulty_bits = 9;
        assert!(build_pow_commitment(&spec).is_err());
        spec.difficulty_bits = 4;
        spec.blocks.clear();
        assert!(build_pow_commitment(&spec).is_err());
    }

    fn quorum_spec(kind: crate::domain::ConsensusKind, adapter: &str) -> QuorumBlockSpec {
        QuorumBlockSpec {
            domain: crate::domain::plugin::default_domain(8, kind, 45_262, adapter, 0),
            height: 5,
            block_hash: [0x21; 32],
            parent_hash: [0x20; 32],
            state_root: [0x22; 32],
            tx_root: [0x23; 32],
            event_root: [0x24; 32],
            timestamp_ms: 5_000,
            sequence: 1,
            producer: None,
            hub_echo: None,
            echo_header: None,
            delivered: Vec::new(),
            sent: Vec::new(),
        }
    }

    fn bft_members(n: u8) -> Vec<BftMember> {
        (0..n)
            .map(|i| {
                let mut seed = [0u8; 64];
                seed[0] = i + 1;
                let bls = crate::crypto::primitives::BlsKeypair::from_seed(&seed)
                    .expect("a non-zero test seed");
                let lane = crate::consensus::ldf::sig::LaneSigner::budl_test([i + 1; 32], 1)
                    .expect("a test lane key");
                let address = Address::from([i + 1; 32]);
                let pop = crate::chain::finality::sign_bls_pop(
                    &bls.secret_key,
                    &crate::chain::finality::pop_signing_message(45_262, &address, &bls.public_key),
                );
                BftMember {
                    entry: crate::chain::finality::ValidatorEntry {
                        address,
                        stake: 100,
                        bls_public_key: bls.public_key.clone(),
                        pop_signature: pop,
                        lane_key: lane.key().to_bytes(),
                    },
                    bls,
                    lane: Some(lane),
                }
            })
            .collect()
    }

    #[test]
    fn a_built_bft_commitment_carries_both_halves_and_finalizes() {
        let mut spec = quorum_spec(crate::domain::ConsensusKind::Bft, "bft-quorum-commit");
        let mut members = bft_members(4);
        let snapshot = crate::chain::finality::ValidatorSetSnapshot::new(
            1,
            members.iter().map(|m| m.entry.clone()).collect(),
        );
        spec.domain.validator_set_hash = hex::decode(&snapshot.set_hash)
            .expect("hex")
            .try_into()
            .expect("32 bytes");
        let built =
            build_bft_commitment(&spec, 45_262, 1, 0, &mut members, &[0, 1, 2]).expect("builds");
        assert!(matches!(built.proof, FinalityProof::BftPq { .. }));
        let status = crate::domain::finality_adapter::BftFinalityAdapter::default()
            .verify_finality(&spec.domain, &built.commitment, &built.proof)
            .expect("the adapter runs");
        assert_eq!(status, FinalityStatus::Finalized);
    }

    fn pin_validator_set(spec: &mut QuorumBlockSpec, members: &[BftMember]) {
        let snapshot = crate::chain::finality::ValidatorSetSnapshot::new(
            1,
            members.iter().map(|m| m.entry.clone()).collect(),
        );
        spec.domain.validator_set_hash = hex::decode(&snapshot.set_hash)
            .expect("hex")
            .try_into()
            .expect("32 bytes");
    }

    #[test]
    fn a_built_poh_commitment_finalizes() {
        let mut spec = quorum_spec(crate::domain::ConsensusKind::Poh, "poh-hash-chain-v1");
        let mut members = bft_members(4);
        pin_validator_set(&mut spec, &members);
        let hashes_per_slot = crate::consensus::poh::PohConfig::default().hashes_per_slot;
        let built = build_poh_certificate_commitment(
            &spec,
            hashes_per_slot,
            45_262,
            1,
            0,
            &mut members,
            &[0, 1, 2],
        )
        .expect("a PoH certificate builds");
        let status = crate::domain::finality_adapter::PohFinalityAdapter
            .verify_finality(&spec.domain, &built.commitment, &built.proof)
            .expect("the adapter runs");
        assert_eq!(status, FinalityStatus::Finalized);

        // The builder derives the PoH digest itself: a supplied block hash
        // that no hash chain produced is replaced, never signed.
        // The lane signers already spent this epoch's one signature, so the
        // rebuild uses a fresh signer set over the same keys.
        let mut stranger = spec.clone();
        stranger.block_hash = [0x5a; 32];
        let mut fresh = bft_members(4);
        let rebuilt = build_poh_certificate_commitment(
            &stranger,
            hashes_per_slot,
            45_262,
            1,
            0,
            &mut fresh,
            &[0, 1, 2],
        )
        .expect("the builder rewrites the hash to the PoH digest");
        assert_ne!(rebuilt.commitment.domain_block_hash, [0x5a; 32]);
        assert_eq!(
            rebuilt.commitment.domain_block_hash, built.commitment.domain_block_hash,
            "the same parent and height derive the same digest"
        );

        // A PoH builder refuses a domain of another kind.
        let bft = quorum_spec(crate::domain::ConsensusKind::Bft, "bft-quorum-commit");
        assert!(build_poh_certificate_commitment(
            &bft,
            hashes_per_slot,
            45_262,
            1,
            0,
            &mut members,
            &[0, 1, 2],
        )
        .is_err());
    }

    #[test]
    fn a_built_pospace_commitment_finalizes() {
        let mut spec = quorum_spec(crate::domain::ConsensusKind::Pospace, "pospace-plot-v1");
        let mut members = bft_members(4);
        pin_validator_set(&mut spec, &members);
        let built =
            build_pospace_certificate_commitment(&spec, 45_262, 1, 0, &mut members, &[0, 1, 2])
                .expect("a PoSpace certificate builds");
        let status = crate::domain::finality_adapter::PospaceFinalityAdapter
            .verify_finality(&spec.domain, &built.commitment, &built.proof)
            .expect("the adapter runs");
        assert_eq!(status, FinalityStatus::Finalized);

        // A block hash that is not the plot response to the commitment's own
        // parent-derived challenge is rejected by the adapter.
        let mut forged = built;
        forged.commitment.domain_block_hash = [0x5a; 32];
        let status = crate::domain::finality_adapter::PospaceFinalityAdapter
            .verify_finality(&spec.domain, &forged.commitment, &forged.proof)
            .expect("the adapter runs");
        assert!(
            matches!(status, FinalityStatus::Rejected(_)),
            "a plot response that answers no challenge must be rejected, got {status:?}"
        );
    }

    #[test]
    fn a_built_poa_commitment_with_composite_signatures_finalizes() {
        let mut spec = quorum_spec(crate::domain::ConsensusKind::PoA, "poa-authority-quorum");
        let keypairs: Vec<crate::crypto::authority::AuthorityKeypair> = (0..3u8)
            .map(|i| {
                crate::crypto::authority::AuthorityKeypair::from_seeds(
                    &[i + 1; crate::crypto::pq::ML_DSA_SEED_LEN],
                    &[i + 9; 32],
                )
                .expect("seeds")
            })
            .collect();
        let authorities: Vec<crate::domain::finality_adapter::PoAAuthorityKey> = keypairs
            .iter()
            .map(|kp| {
                let public = kp.public_key();
                crate::domain::finality_adapter::PoAAuthorityKey {
                    authority: Address::from(public.ed),
                    public_key: public.encode(),
                }
            })
            .collect();
        spec.domain.validator_set_hash =
            crate::domain::finality_adapter::poa_pq_authority_set_hash(&spec.domain, &authorities)
                .expect("hash");
        let built = poa_commitment(&spec, &authorities, &keypairs[..2]).expect("builds");
        let status = crate::domain::finality_adapter::PoAFinalityAdapter::default()
            .verify_finality(&spec.domain, &built.commitment, &built.proof)
            .expect("the adapter runs");
        assert_eq!(status, FinalityStatus::Finalized);
        let one = poa_commitment(&spec, &authorities, &keypairs[..1]).expect("builds");
        let status = crate::domain::finality_adapter::PoAFinalityAdapter::default()
            .verify_finality(&spec.domain, &one.commitment, &one.proof)
            .expect("the adapter runs");
        assert!(
            matches!(status, FinalityStatus::Pending { .. }),
            "{status:?}"
        );
    }

    fn bitcoin_spec() -> BitcoinSpvChainSpec {
        let mut domain = crate::domain::plugin::default_domain(
            3,
            crate::domain::ConsensusKind::PoW,
            0,
            crate::domain::types::BITCOIN_SPV_ADAPTER,
            2,
        );
        domain.pow_parameters = Some(crate::domain::types::PoWDomainParameters {
            min_difficulty_bits: 1,
            max_difficulty_bits: 16,
            min_cumulative_work: 4,
            max_headers: 8,
        });
        BitcoinSpvChainSpec {
            domain,
            parent_hash: [0x11; 32],
            height: 1,
            sequence: 0,
            producer: None,
            blocks: vec![
                BitcoinBlockContent {
                    version: 1,
                    merkle_root: [0x22; 32],
                    timestamp: 1_700_000_000,
                    bits: 0x207f_ffff,
                },
                BitcoinBlockContent {
                    version: 1,
                    merkle_root: [0x33; 32],
                    timestamp: 1_700_000_600,
                    bits: 0x207f_ffff,
                },
            ],
        }
    }

    #[test]
    fn a_built_bitcoin_spv_commitment_finalizes() {
        let spec = bitcoin_spec();
        let built = build_bitcoin_spv_commitment(&spec).expect("bitcoin spv commitment builds");
        assert!(matches!(
            built.proof,
            FinalityProof::BitcoinSpv { ref headers } if headers.len() == 2
        ));
        let status = crate::domain::finality_adapter::BitcoinSpvFinalityAdapter
            .verify_finality(&spec.domain, &built.commitment, &built.proof)
            .expect("adapter runs");
        assert_eq!(status, FinalityStatus::Finalized);
    }

    /// Signer `i`'s authority key pair, re-derived from the fixed seeds
    /// [`authority_quorum`] uses. Key material is deliberately not `Clone`
    /// (wiped on drop), so a repeated signer is re-derived from its seeds
    /// instead of copied.
    fn authority_keypair_at(i: u8) -> crate::crypto::authority::AuthorityKeypair {
        crate::crypto::authority::AuthorityKeypair::from_seeds(
            &[i + 11; crate::crypto::pq::ML_DSA_SEED_LEN],
            &[i + 29; 32],
        )
        .expect("seeds")
    }

    fn authority_quorum(
        count: u8,
    ) -> (
        Vec<crate::crypto::authority::AuthorityKeypair>,
        Vec<crate::domain::finality_adapter::PoAAuthorityKey>,
    ) {
        let keypairs: Vec<crate::crypto::authority::AuthorityKeypair> =
            (0..count).map(authority_keypair_at).collect();
        let authorities: Vec<crate::domain::finality_adapter::PoAAuthorityKey> = keypairs
            .iter()
            .map(|kp| {
                let public = kp.public_key();
                crate::domain::finality_adapter::PoAAuthorityKey {
                    authority: Address::from(public.ed),
                    public_key: public.encode(),
                }
            })
            .collect();
        (keypairs, authorities)
    }

    #[test]
    fn dag_poh_and_pospace_commitments_finalize_under_their_native_adapters() {
        let (keypairs, authorities) = authority_quorum(3);
        let quorum = keypairs.get(..2).expect("two signers");

        // 1. DAG PQ commitment + fail-closed rejections
        let mut dag_spec = quorum_spec(crate::domain::ConsensusKind::Dag, "dag-tip-vote-v1");
        dag_spec.domain.validator_set_hash =
            crate::domain::finality_adapter::poa_pq_authority_set_hash(
                &dag_spec.domain,
                &authorities,
            )
            .expect("dag set hash");
        let schemes = SchemeStatusRegistry::genesis();
        let dag_built =
            build_dag_commitment(&schemes, &dag_spec, 7, &authorities, quorum).expect("dag");
        assert!(matches!(dag_built.proof, FinalityProof::DagPq { .. }));
        let dag_status = crate::domain::finality_adapter::DagFinalityAdapter
            .verify_finality(&dag_spec.domain, &dag_built.commitment, &dag_built.proof)
            .expect("dag adapter");
        assert_eq!(dag_status, FinalityStatus::Finalized);
        assert!(build_dag_commitment(&schemes, &dag_spec, 7, &authorities, &[]).is_err());
        // The same signer twice: signer 0 is re-derived from its seeds, so the
        // two key pairs hold identical public keys and the builder's
        // duplicate-signer rejection is exactly what this exercises.
        let dup_signers = [authority_keypair_at(0), authority_keypair_at(0)];
        assert!(build_dag_commitment(&schemes, &dag_spec, 7, &authorities, &dup_signers).is_err());

        // 2. PoH PQ commitment + fail-closed rejections
        let mut poh_spec = quorum_spec(crate::domain::ConsensusKind::Poh, "poh-hash-chain-v1");
        poh_spec.domain.validator_set_hash =
            crate::domain::finality_adapter::poa_pq_authority_set_hash(
                &poh_spec.domain,
                &authorities,
            )
            .expect("poh set hash");
        let poh_built =
            build_poh_commitment(&schemes, &poh_spec, [0x42; 32], 8, &authorities, quorum)
                .expect("poh");
        assert!(matches!(poh_built.proof, FinalityProof::PohPq { .. }));
        let poh_status = crate::domain::finality_adapter::PohFinalityAdapter
            .verify_finality(&poh_spec.domain, &poh_built.commitment, &poh_built.proof)
            .expect("poh adapter");
        assert_eq!(poh_status, FinalityStatus::Finalized);
        assert!(
            build_poh_commitment(&schemes, &poh_spec, [0x42; 32], 1, &authorities, quorum).is_err()
        );

        // 3. PoSpace PQ commitment via `mine_pospace_block_hash`
        let mut pospace_spec =
            quorum_spec(crate::domain::ConsensusKind::Pospace, "pospace-plot-v1");
        pospace_spec.domain.validator_set_hash =
            crate::domain::finality_adapter::poa_pq_authority_set_hash(
                &pospace_spec.domain,
                &authorities,
            )
            .expect("pospace set hash");
        let prover_addr = authorities.first().expect("prover").authority;
        let mined_bits =
            mine_pospace_block_hash(&mut pospace_spec, &prover_addr).expect("mines challenge");
        assert!(mined_bits >= crate::domain::finality_adapter::DAG_FAMILY_QUALITY_BITS);
        let pospace_built =
            build_pospace_commitment(&schemes, &pospace_spec, 0, &authorities, quorum)
                .expect("pospace");
        assert!(matches!(
            pospace_built.proof,
            FinalityProof::PospacePq { .. }
        ));
        let pospace_status = crate::domain::finality_adapter::PospaceFinalityAdapter
            .verify_finality(
                &pospace_spec.domain,
                &pospace_built.commitment,
                &pospace_built.proof,
            )
            .expect("pospace adapter");
        assert_eq!(pospace_status, FinalityStatus::Finalized);
    }

    /// What the builders make, under the adapter that takes it.
    type Built = (
        &'static str,
        Box<dyn DomainFinalityAdapter>,
        crate::domain::ConsensusDomain,
        VerifiedDomainCommitment,
    );

    /// One finalized block of every kind a producer signs for.
    fn one_of_every_kind() -> Vec<Built> {
        use crate::domain::finality_adapter as adapters;
        use crate::domain::ConsensusKind;
        let schemes = SchemeStatusRegistry::genesis();
        let (keypairs, authorities) = authority_quorum(3);
        let quorum = &keypairs[..2];
        let seated = |kind: ConsensusKind, adapter: &str| {
            let mut spec = quorum_spec(kind, adapter);
            spec.domain.validator_set_hash =
                adapters::poa_pq_authority_set_hash(&spec.domain, &authorities).expect("set hash");
            spec
        };
        let work = spec(2);
        let bitcoin = bitcoin_spec();
        let poa = seated(ConsensusKind::PoA, "poa-authority-quorum");
        let dag = seated(ConsensusKind::Dag, "dag-tip-vote-v1");
        let poh = seated(ConsensusKind::Poh, "poh-hash-chain-v1");
        let mut pospace = seated(ConsensusKind::Pospace, "pospace-plot-v1");
        mine_pospace_block_hash(&mut pospace, &authorities[0].authority).expect("a plot");
        let mut members = bft_members(4);
        let mut bft = quorum_spec(ConsensusKind::Bft, "bft-quorum-commit");
        pin_validator_set(&mut bft, &members);
        let work_built = build_pow_commitment(&work).expect("work");
        let bitcoin_built = build_bitcoin_spv_commitment(&bitcoin).expect("bitcoin");
        let poa_built = poa_commitment(&poa, &authorities, quorum).expect("poa");
        let dag_built = build_dag_commitment(&schemes, &dag, 7, &authorities, quorum).expect("dag");
        let poh_built =
            build_poh_commitment(&schemes, &poh, [0x42; 32], 8, &authorities, quorum).expect("poh");
        let pospace_built =
            build_pospace_commitment(&schemes, &pospace, 0, &authorities, quorum).expect("pospace");
        let bft_built =
            build_bft_commitment(&bft, 45_262, 1, 0, &mut members, &[0, 1, 2]).expect("bft");
        vec![
            (
                "PoW",
                Box::new(PoWHeaderChainFinalityAdapter),
                work.domain,
                work_built,
            ),
            (
                "Bitcoin",
                Box::new(adapters::BitcoinSpvFinalityAdapter),
                bitcoin.domain,
                bitcoin_built,
            ),
            (
                "PoA",
                Box::new(adapters::PoAFinalityAdapter::default()),
                poa.domain,
                poa_built,
            ),
            (
                "Dag",
                Box::new(adapters::DagFinalityAdapter),
                dag.domain,
                dag_built,
            ),
            (
                "Poh",
                Box::new(adapters::PohFinalityAdapter),
                poh.domain,
                poh_built,
            ),
            (
                "Pospace",
                Box::new(adapters::PospaceFinalityAdapter),
                pospace.domain,
                pospace_built,
            ),
            (
                "Bft",
                Box::new(adapters::BftFinalityAdapter::default()),
                bft.domain,
                bft_built,
            ),
        ]
    }

    /// The bytes a builder makes are the bytes its adapter reads: a proof
    /// with one bit changed anywhere does not finalize the block. The last
    /// header of a work chain is the exception by nature: nothing is built on
    /// it, so a changed one that still meets its target is another mined
    /// header.
    #[test]
    fn no_byte_of_a_built_proof_is_loose() {
        let mut loose = Vec::new();
        for (kind, adapter, domain, built) in one_of_every_kind() {
            let verdict = |proof: &FinalityProof| {
                adapter
                    .verify_finality(&domain, &built.commitment, proof)
                    .ok()
            };
            assert_eq!(
                verdict(&built.proof),
                Some(FinalityStatus::Finalized),
                "{kind}"
            );
            let bytes = bincode::serialize(&built.proof).expect("a proof encodes");
            let step = bytes.len().div_ceil(600);
            for at in (0..bytes.len()).step_by(step).chain([bytes.len() - 1]) {
                for bit in [0x01u8, 0x80] {
                    let mut changed = bytes.clone();
                    changed[at] ^= bit;
                    let Ok(proof) = crate::network::bounded_bincode::decode_bounded_bincode::<
                        FinalityProof,
                    >(
                        &changed, crate::network::protocol::MAX_TX_SIZE
                    ) else {
                        continue;
                    };
                    let last_header = matches!(kind, "PoW" | "Bitcoin") && at >= bytes.len() / 2;
                    if verdict(&proof) == Some(FinalityStatus::Finalized) && !last_header {
                        loose.push(format!("{kind} byte {at} of {}", bytes.len()));
                    }
                }
            }
        }
        assert!(loose.is_empty(), "{} loose: {loose:#?}", loose.len());
    }

    #[test]
    fn bft_and_pow_builders_refuse_duplicate_signers_and_domain_mismatches() {
        let mut members = bft_members(4);
        let snapshot = crate::chain::finality::ValidatorSetSnapshot::new(
            1,
            members.iter().map(|m| m.entry.clone()).collect(),
        );
        let vset_hash: [u8; 32] = hex::decode(&snapshot.set_hash)
            .expect("hex")
            .try_into()
            .expect("32 bytes");
        let mut bft_spec = quorum_spec(crate::domain::ConsensusKind::Bft, "bft-quorum-commit");
        bft_spec.domain.validator_set_hash = vset_hash;

        // Duplicate signer index must fail closed rather than double-adding BLS points.
        assert!(
            build_bft_commitment(&bft_spec, 45_262, 1, 0, &mut members, &[0, 0, 1]).is_err(),
            "duplicate BFT signer index must fail closed"
        );

        // Wrong chain_id vs domain_chain_id must fail closed.
        assert!(
            build_bft_commitment(&bft_spec, 45_263, 1, 0, &mut members, &[0, 1, 2]).is_err(),
            "BFT chain_id mismatch against domain_chain_id must fail closed"
        );

        // Pinned domain validator_set_hash mismatch must fail closed.
        let mut wrong_vset = bft_spec.clone();
        wrong_vset.domain.validator_set_hash = [0xAA; 32];
        assert!(
            build_bft_commitment(&wrong_vset, 45_262, 1, 0, &mut members, &[0, 1, 2]).is_err(),
            "BFT validator_set_hash mismatch must fail closed"
        );

        // Wrong ConsensusKind on BFT builder must fail closed.
        let mut wrong_kind = bft_spec;
        wrong_kind.domain.kind = crate::domain::ConsensusKind::PoA;
        assert!(
            build_bft_commitment(&wrong_kind, 45_262, 1, 0, &mut members, &[0, 1, 2]).is_err(),
            "non-BFT ConsensusKind must fail closed in build_bft_commitment"
        );

        // Wrong ConsensusKind or adapter on PoW header-chain builder must fail closed.
        let mut pow_bad_adapter = spec(2);
        pow_bad_adapter.domain.finality_adapter = crate::domain::BITCOIN_SPV_ADAPTER.to_string();
        assert!(
            build_pow_commitment(&pow_bad_adapter).is_err(),
            "build_pow_commitment must refuse non-pow-header-chain adapter"
        );
    }
}
