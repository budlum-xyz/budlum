use crate::core::address::Address;
#[cfg(test)]
use crate::core::block::Block;
use crate::core::hash::hash_fields_bytes;
use crate::domain::finality_adapter::FinalityProof;
use serde::{Deserialize, Serialize};

pub type DomainId = u32;
pub type Hash32 = [u8; 32];

pub const POW_HEADER_CHAIN_ADAPTER: &str = "pow-header-chain-v1";

/// Canonical name of the Bitcoin SPV finality adapter.
///
/// Set as the `ConsensusDomain::finality_adapter` value when registering a
/// `PoW` domain whose headers are Bitcoin headers (80-byte serialization,
/// double-SHA256, compact `bits` targets, Bitcoin-style chainwork). It is a
/// separate name from `POW_HEADER_CHAIN_ADAPTER` because the two adapters
/// hash different header preimages and accumulate work under different
/// rules; a proof for one must never be judged by the other. Registration
/// accepts `pow_parameters` for this adapter exactly as for
/// `POW_HEADER_CHAIN_ADAPTER` (difficulty bounds, chainwork floor, header
/// ceiling), and `min_confirmations` is read the same way: the window starts
/// at the committed header and must be at least that deep.
pub const BITCOIN_SPV_ADAPTER: &str = "bitcoin-spv-v1";

/// Set as the `ConsensusDomain::finality_adapter` value when registering an
/// `AiInference` domain.
///
/// The name was previously only a string literal in the registration gate,
/// with no adapter answering to it, so an `AiInference` domain could be
/// registered and never finalize. It is a constant now so the gate and the
/// adapter cannot drift apart again silently.
pub const AI_INFERENCE_ADAPTER: &str = "ai-inference-threshold";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ConsensusKind {
    PoW,
    PoS,
    PoA,
    Bft,
    Zk,
    Custom(String),
    /// AI Inference Consensus Domain (Paradigma).
    ///
    /// AI Inference operates as a first-class consensus domain in the
    /// Settlement layer. AI verifiers stake and attest to inference results;
    /// Their collective agreement threshold produces `AiInferenceOutcome`s
    /// That are committed to the `GlobalBlockHeader.ai_root`.
    ///
    /// This is NOT a separate blockchain - it's an attestation domain
    /// Within Budlum's multi-consensus architecture.
    AiInference,
    Dag,
    Poh,
    Pospace,
}

impl ConsensusKind {
    pub fn as_bytes(&self) -> Vec<u8> {
        match self {
            Self::PoW => b"pow".to_vec(),
            Self::PoS => b"pos".to_vec(),
            Self::PoA => b"poa".to_vec(),
            Self::Bft => b"bft".to_vec(),
            Self::Zk => b"zk".to_vec(),
            Self::AiInference => b"ai_inference".to_vec(),
            Self::Dag => b"dag".to_vec(),
            Self::Poh => b"poh".to_vec(),
            Self::Pospace => b"pospace".to_vec(),
            Self::Custom(name) => format!("custom:{name}").into_bytes(),
        }
    }

    /// Convenience: is this a DAG domain?
    pub const fn is_dag(&self) -> bool {
        matches!(self, Self::Dag)
    }

    /// Convenience: is this a `PoH` domain?
    pub const fn is_poh(&self) -> bool {
        matches!(self, Self::Poh)
    }

    /// Convenience: is this a `PoSpace` domain?
    pub const fn is_pospace(&self) -> bool {
        matches!(self, Self::Pospace)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum DomainStatus {
    Active,
    Frozen,
    Retired,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum RootScheme {
    BudlumBlockV2,
    Sha256,
    Sha3_256,
    Custom(String),
}

impl RootScheme {
    pub fn as_bytes(&self) -> Vec<u8> {
        match self {
            Self::BudlumBlockV2 => b"budlum-block-v2".to_vec(),
            Self::Sha256 => b"sha256".to_vec(),
            Self::Sha3_256 => b"sha3-256".to_vec(),
            Self::Custom(name) => {
                let mut out = b"custom:".to_vec();
                out.extend_from_slice(name.as_bytes());
                out
            }
        }
    }
}

fn default_domain_operator() -> Option<Address> {
    Some(Address::zero())
}

const fn default_domain_operator_bond() -> u64 {
    crate::domain::registry::MIN_DOMAIN_OPERATOR_BOND
}

/// Consensus-critical limits for the bounded `PoW` header-chain verifier: the
/// type of [`ConsensusDomain::pow_parameters`].
///
/// These parameters are fixed when a domain is registered. Difficulty is never
/// accepted from a relayer without checking it against this range, and the
/// verifier never accepts an unbounded header vector.
///
/// exposed for: whoever registers a work domain, as
/// `tests/pow_reorg_after_settlement_tests.rs` does.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PoWDomainParameters {
    pub min_difficulty_bits: u32,
    pub max_difficulty_bits: u32,
    pub min_cumulative_work: u128,
    pub max_headers: u32,
}

impl PoWDomainParameters {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate(&self, min_confirmations: u64) -> Result<(), String> {
        if self.min_difficulty_bits == 0 || self.max_difficulty_bits > 120 {
            return Err("PoW difficulty range must be within 1..=120 bits".into());
        }
        if self.min_difficulty_bits > self.max_difficulty_bits {
            return Err("PoW min_difficulty_bits exceeds max_difficulty_bits".into());
        }
        if self.min_cumulative_work == 0 {
            return Err("PoW min_cumulative_work must be non-zero".into());
        }
        if self.max_headers == 0 || self.max_headers > 4096 {
            return Err("PoW max_headers must be within 1..=4096".into());
        }
        if min_confirmations == 0 || min_confirmations > u64::from(self.max_headers) {
            return Err("PoW min_confirmations must be within 1..=max_headers".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConsensusDomain {
    pub id: DomainId,
    pub kind: ConsensusKind,
    pub status: DomainStatus,
    pub domain_chain_id: u64,
    #[serde(default = "default_domain_operator")]
    pub operator: Option<Address>,
    #[serde(default = "default_domain_operator_bond")]
    pub operator_bond: u64,
    pub config_hash: Hash32,
    pub validator_set_hash: Hash32,
    pub finality_adapter: String,
    pub min_confirmations: u64,
    pub bridge_enabled: bool,
    pub block_hash_scheme: RootScheme,
    pub state_root_scheme: RootScheme,
    pub tx_root_scheme: RootScheme,
    pub last_committed_height: u64,
    pub last_committed_hash: Hash32,
    /// Required when `finality_adapter == "pow-header-chain-v1"` or
    /// `finality_adapter == "bitcoin-spv-v1"`; rejected otherwise.
    /// Appended for bincode field-order stability; legacy records are migrated
    /// By the storage loader and remain bridge-gated.
    #[serde(default)]
    pub pow_parameters: Option<PoWDomainParameters>,
    /// The hashes of the zk programs allowed to advance this domain.
    ///
    /// # Why an allowlist is needed
    ///
    /// The proof verifier (`Plonky3Adapter::verify`) computes the hash of the
    /// program and compares it with `public_inputs.program_hash`. That is an
    /// **internal consistency** check: since the sender supplies both the
    /// program and the expected hash, the two confirm each other and always
    /// agree. The check says "the program you sent matches the hash you sent";
    /// it does not say "this program has the right to advance this domain".
    ///
    /// The consequence: an attacker could present a program of their own
    /// writing - for example one that drives the state root to any value they
    /// like - together with a flawless proof. The proof really is valid; what
    /// lies is not the proof but the program itself. The proof system cannot
    /// catch this, because its job is to say "this program ran like this", not
    /// "should this program have been run at all".
    ///
    /// This list closes that gap: a domain declares in advance the set of
    /// programs allowed to advance it. Code from outside only gets in when we
    /// add it.
    ///
    /// # An empty list is a closed door
    ///
    /// Left empty, the domain accepts **no** zk proof at all. The default
    /// leans that way deliberately: a record that is new, or old and migrated,
    /// cannot be advanced with zk until somebody gives it a program list. A
    /// fail-open default - an empty list meaning open to everyone - would have
    /// left this domain completely undefended.
    #[serde(default)]
    pub zk_program_allowlist: Vec<Hash32>,
    /// The code hash of the rule a custom domain runs, declared at registration
    /// and committed in the domain leaf. The hub does not run that code: a
    /// custom domain is final by the external adapter its record names.
    #[serde(default)]
    pub plugin_code_hash: Option<Hash32>,
    /// The starting state root of this domain, declared at registration.
    ///
    /// A newly registered domain has a zero `last_committed_hash` until a
    /// claim commits one, and a zero tip must not act as a wildcard that lets
    /// the first proof choose any starting state. Appended last so existing
    /// bincode records keep their field order and default to `[0; 32]`.
    #[serde(default)]
    pub genesis_state_root: Hash32,
}

/// Derive the expected `initial_state_root` for the next ZK transition on
/// `domain` from consensus-registered state.
///
/// Until the first height commits (`last_committed_height == 0` with an unset
/// `[0; 32]` tip or restored `genesis_state_root`), the domain starts from its
/// registered `genesis_state_root`. Beyond that there is none to expect: the
/// proof's `initial_state_root` commits to the memory and the registers a
/// program starts with, which hold a witness and not the state the last proof
/// left. A later proof says through its events what it continues.
#[must_use]
pub fn expected_initial_root(domain: &ConsensusDomain, _program: &[u64]) -> Option<Hash32> {
    if domain.last_committed_height == 0
        && (domain.last_committed_hash == [0u8; 32]
            || domain.last_committed_hash == domain.genesis_state_root)
    {
        Some(domain.genesis_state_root)
    } else {
        None
    }
}

impl ConsensusDomain {
    pub fn is_active(&self) -> bool {
        self.status == DomainStatus::Active
    }

    pub const fn has_operator_bond(&self, minimum_bond: u64) -> bool {
        self.operator.is_some() && self.operator_bond >= minimum_bond
    }
}

pub const MAX_STATE_UPDATES: usize = 1_000;

/// A domain's echo of a hub checkpoint: the domain writes it into its next
/// block once it verified the checkpoint's LDF certificate itself. The block
/// commits its [`HubEcho::digest`] (`BlockHeader::hub_echo` for an in-tree
/// domain on the hub's block type, `PoWHeader::hub_echo` for an in-tree
/// work domain).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct HubEcho {
    /// The hub's chain id.
    pub hub_chain_id: u64,
    /// The echoed checkpoint height.
    pub checkpoint_height: u64,
    /// The echoed checkpoint block hash.
    pub checkpoint_hash: Hash32,
    /// The digest of the checkpoint's LDF certificate.
    pub certificate_digest: Hash32,
    /// The root of the hub messages the block takes in
    /// ([`crate::settlement::delivery::delivered_root`]); zero when it takes
    /// in none. The block's header commits it through [`HubEcho::digest`],
    /// so the domain's finality proof binds the delivery list. Serialized
    /// even when zero: `bincode` is not self describing, and a skipped field
    /// shortens the wire payload so the reader runs into the next field.
    #[serde(default)]
    pub delivered_root: Hash32,
}

fn is_zero_hash(hash: &Hash32) -> bool {
    *hash == [0u8; 32]
}

impl HubEcho {
    /// The 32 bytes a domain header carries for this echo.
    #[must_use]
    pub fn digest(&self) -> Hash32 {
        let height = self.checkpoint_height.to_le_bytes();
        let chain = self.hub_chain_id.to_le_bytes();
        let mut fields: Vec<&[u8]> = vec![
            b"BDLM_HUB_ECHO_V1",
            &chain,
            &height,
            &self.checkpoint_hash,
            &self.certificate_digest,
        ];
        if !is_zero_hash(&self.delivered_root) {
            fields.push(&self.delivered_root);
        }
        hash_fields_bytes(&fields)
    }
}

/// How the hub opens an echo. An in-tree domain's opening is its header:
/// the hub recomputes the certified block hash from it and reads the echo
/// digest out of it, and the domain's own rules have checked the echo. An
/// external chain's opening descends from a root its finality attests to a
/// place anyone may write the echo into; the chain does not check what is
/// written, so only an echo that matches the hub's record counts
/// (`crate::settlement::hub_echo`). An external echo is optional and costs
/// a fee on that chain, paid by whoever wants it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum EchoOpening {
    /// An in-tree domain on the hub's block type: its header.
    BlockHeader(Box<crate::core::block::BlockHeader>),
    /// An in-tree work domain: its target header.
    PowHeader(crate::domain::finality_adapter::PoWHeader),
    /// An EVM chain: the echo contract's account proof against the committed
    /// state root and the storage proof of `echoes[checkpoint_height]`, a
    /// Solidity `mapping(uint256 => bytes32)` at slot 0.
    EvmStorage {
        /// The echo contract.
        contract: [u8; 20],
        /// The contract's state trie proof nodes.
        account_proof: Vec<Vec<u8>>,
        /// The slot's storage trie proof nodes.
        storage_proof: Vec<Vec<u8>>,
    },
    /// A Bitcoin-like chain: a stripped transaction with an output
    /// `OP_RETURN "BDLMECHO" digest` and its Merkle branch to the committed
    /// transaction root.
    BitcoinOutput {
        /// The transaction without witness data.
        stripped_tx: Vec<u8>,
        /// Its position in the block.
        tx_index: u32,
        /// Its Merkle branch.
        branch: Vec<[u8; 32]>,
    },
    /// A Cosmos chain: an ICS-23 existence proof of the module state key
    /// `hub_echo/<checkpoint height, big-endian>` against the committed
    /// state root; the value is the digest.
    Ics23(crate::execution::coordinator::migration::non_evm::Ics23ExistenceProof),
}

/// A header carries no floating point: structural equality is an equivalence.
impl Eq for EchoOpening {}

impl EchoOpening {
    /// The echo digest this opening reads out of the header whose hash is
    /// `block_hash` on `domain`, or `None` when the header does not hash to
    /// it, names another height or carries no echo.
    #[must_use]
    pub fn open(
        &self,
        domain: &ConsensusDomain,
        height: u64,
        block_hash: &Hash32,
    ) -> Option<Hash32> {
        self.header_echo(domain, height, block_hash).flatten()
    }

    /// What the header says about an echo: `Some(Some(digest))` when the
    /// header hashes to `block_hash` at `height` and carries an echo,
    /// `Some(None)` when it hashes and carries none, `None` when it is not
    /// the certified header.
    #[must_use]
    pub fn header_echo(
        &self,
        domain: &ConsensusDomain,
        height: u64,
        block_hash: &Hash32,
    ) -> Option<Option<Hash32>> {
        match self {
            Self::BlockHeader(header) => (header.index == height
                && header.calculate_hash_bytes() == *block_hash)
                .then_some(header.hub_echo),
            Self::PowHeader(header) => {
                let hash = crate::domain::finality_adapter::hash_pow_header(domain, header).ok()?;
                (header.height == height && hash == *block_hash).then_some(header.hub_echo)
            }
            Self::EvmStorage { .. } | Self::BitcoinOutput { .. } | Self::Ics23(_) => None,
        }
    }

    /// Whether the domain's own rules checked the echo: true for an in-tree
    /// header, false for an external chain, which takes whatever is written.
    #[must_use]
    pub const fn checked_by_domain(&self) -> bool {
        matches!(self, Self::BlockHeader(_) | Self::PowHeader(_))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomainCommitment {
    pub domain_id: DomainId,
    pub domain_height: u64,
    pub domain_block_hash: Hash32,
    pub parent_domain_block_hash: Hash32,
    pub state_root: Hash32,
    pub tx_root: Hash32,
    pub event_root: Hash32,
    pub finality_proof_hash: Hash32,
    pub consensus_kind: ConsensusKind,
    pub validator_set_hash: Hash32,
    pub timestamp_ms: u128,
    pub sequence: u64,
    pub producer: Option<Address>,
    pub state_updates: std::collections::BTreeMap<Address, u64>,
    /// The hub checkpoint the domain block echoes, if it carries an echo.
    /// Part of the commitment digest.
    #[serde(default)]
    pub hub_echo: Option<HubEcho>,
    /// How the hub opens `hub_echo` from `domain_block_hash`. Evidence, not
    /// part of the commitment digest.
    #[serde(default)]
    pub echo_opening: Option<EchoOpening>,
    /// The hub messages this domain block takes in (in-tree domains,
    /// mandatory inclusion: see `crate::settlement::delivery`). Bound by
    /// `hub_echo.delivered_root`, which the block header commits: the hub
    /// checks the list against it through `echo_opening`. Serialized even
    /// when empty, for the same reason as `HubEcho::delivered_root`.
    #[serde(default)]
    pub delivered: Vec<crate::cross_domain::message::MessageId>,
}

impl DomainCommitment {
    /// The commitment of a hub-format `block` a test chain made.
    #[cfg(test)]
    pub(crate) fn from_block(
        domain: &ConsensusDomain,
        block: &Block,
        event_root: Hash32,
        finality_proof_hash: Hash32,
        sequence: u64,
    ) -> Result<Self, String> {
        Ok(Self {
            domain_id: domain.id,
            domain_height: block.index,
            domain_block_hash: normalize_hash32(
                b"domain_block_hash",
                domain.id,
                &domain.block_hash_scheme,
                block.hash.as_bytes(),
            )?,
            parent_domain_block_hash: normalize_hash32(
                b"parent_domain_block_hash",
                domain.id,
                &domain.block_hash_scheme,
                block.previous_hash.as_bytes(),
            )?,
            state_root: normalize_hash32(
                b"state_root",
                domain.id,
                &domain.state_root_scheme,
                block.state_root.as_bytes(),
            )?,
            tx_root: normalize_hash32(
                b"tx_root",
                domain.id,
                &domain.tx_root_scheme,
                block.tx_root.as_bytes(),
            )?,
            event_root,
            finality_proof_hash,
            consensus_kind: domain.kind.clone(),
            validator_set_hash: domain.validator_set_hash,
            timestamp_ms: block.timestamp,
            sequence,
            producer: block.producer,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        })
    }

    pub fn leaf_hash(&self) -> Hash32 {
        let kind = self.consensus_kind.as_bytes();
        let producer = self
            .producer
            .map(|address| address.as_bytes().to_vec())
            .unwrap_or_default();

        let mut state_updates_bytes = Vec::new();
        for (addr, nonce) in &self.state_updates {
            state_updates_bytes.extend_from_slice(addr.as_bytes());
            state_updates_bytes.extend_from_slice(&nonce.to_le_bytes());
        }

        let echo = self.hub_echo.map_or([0u8; 33], |echo| {
            let mut tagged = [1u8; 33];
            for (slot, byte) in tagged.iter_mut().skip(1).zip(echo.digest()) {
                *slot = byte;
            }
            tagged
        });

        hash_fields_bytes(&[
            b"BDLM_DOMAIN_COMMITMENT_V2",
            &self.domain_id.to_le_bytes(),
            &self.domain_height.to_le_bytes(),
            &self.domain_block_hash,
            &self.parent_domain_block_hash,
            &self.state_root,
            &self.tx_root,
            &self.event_root,
            &self.finality_proof_hash,
            &kind,
            &self.validator_set_hash,
            &self.timestamp_ms.to_le_bytes(),
            &self.sequence.to_le_bytes(),
            &producer,
            &state_updates_bytes,
            &echo,
        ])
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedDomainCommitment {
    pub commitment: DomainCommitment,
    pub proof: FinalityProof,
}

impl VerifiedDomainCommitment {
    pub fn leaf_hash(&self) -> Hash32 {
        self.commitment.leaf_hash()
    }
}

/// Bind a validator-set digest to the domain that registered it.
///
/// The input is hashed whatever it looks like. A digest that is already 32
/// bytes, or hex of 32 bytes, was once passed through unchanged, so two `PoA`
/// domains sharing an authority set had equal `validator_set_hash` values, and
/// a quorum gathered on one satisfied `reject_unregistered_poa_authorities` on
/// the other.
#[must_use]
pub fn validator_set_commitment(
    tag: &[u8],
    domain_id: DomainId,
    scheme: &RootScheme,
    digest: &[u8],
) -> Hash32 {
    hash_fields_bytes(&[
        b"BDLM_VALIDATOR_SET_COMMITMENT_V1",
        tag,
        &domain_id.to_le_bytes(),
        &scheme.as_bytes(),
        digest,
    ])
}

/// Normalise a foreign root into 32 bytes.
///
/// A root that is already 32 bytes, or 32 bytes of hex, is passed through
/// unchanged, because the same external block hash has to normalise to the
/// same value wherever it appears; `domain_block_hash` and
/// `parent_domain_block_hash` use different tags, and a chain could never line
/// up if the same hash produced two values.
///
/// That pass-through means `tag`, `domain_id` and `scheme` only take effect
/// for inputs that are *not* 32 bytes. Do not use this to commit to something
/// that must be unique per domain - see [`validator_set_commitment`].
#[cfg(test)]
pub(crate) fn normalize_hash32(
    tag: &[u8],
    domain_id: DomainId,
    scheme: &RootScheme,
    raw: &[u8],
) -> Result<Hash32, String> {
    if let Ok(decoded) = hex::decode(raw) {
        if decoded.len() == 32 {
            let mut out = [0u8; 32];
            out.copy_from_slice(&decoded);
            return Ok(out);
        }
    }

    if raw.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(raw);
        return Ok(out);
    }

    let scheme_bytes = scheme.as_bytes();
    Ok(hash_fields_bytes(&[
        b"BDLM_NORMALIZED_ROOT_V1",
        tag,
        &domain_id.to_le_bytes(),
        &scheme_bytes,
        raw,
    ]))
}

/// A domain record of `kind` with the defaults a registration starts from: an
/// active domain, the smallest operator bond, and the bounds its proof-of-work
/// adapter needs. A registrant and a genesis overwrite what they declare.
#[must_use]
pub fn default_domain(
    id: DomainId,
    kind: ConsensusKind,
    domain_chain_id: u64,
    finality_adapter: impl Into<String>,
    min_confirmations: u64,
) -> ConsensusDomain {
    let kind_bytes = kind.as_bytes();
    let config_hash: Hash32 = hash_fields_bytes(&[
        b"BDLM_DOMAIN_CONFIG_V1",
        &id.to_le_bytes(),
        &domain_chain_id.to_le_bytes(),
        &kind_bytes,
    ]);

    // The id is the operator's address; id 0 stands for address 1, because the
    // zero address owns nothing.
    let mut operator = [0u8; 32];
    for (slot, byte) in operator.iter_mut().zip(id.max(1).to_le_bytes()) {
        *slot = byte;
    }

    // PoW domains with the bounded header-chain adapters require
    // pow_parameters. Only emit defaults when the adapter is a recognized PoW
    // adapter - short names like "pow" are test-only and must not carry
    // Pow_parameters (registry rejects "pow_parameters for incompatible
    // adapter"). The Bitcoin SPV adapter needs its own defaults: its
    // difficulty bounds count the leading zero bits of `SHA256d` under the
    // compact target (mainnet-style windows start at 32, regtest-style at 1),
    // and its chainwork floor is Bitcoin work, not a leading-zero proxy.
    let adapter_str: String = finality_adapter.into();
    let pow_parameters = if adapter_str == POW_HEADER_CHAIN_ADAPTER {
        Some(PoWDomainParameters {
            min_difficulty_bits: 8,
            max_difficulty_bits: 120,
            min_cumulative_work: 6 * (1u128 << 8),
            max_headers: 4096,
        })
    } else if adapter_str == BITCOIN_SPV_ADAPTER {
        Some(PoWDomainParameters {
            min_difficulty_bits: 1,
            max_difficulty_bits: 120,
            min_cumulative_work: 4,
            max_headers: 4096,
        })
    } else {
        None
    };
    // A PoW domain needs at least one confirmation.
    let min_confirmations = if pow_parameters.is_some() && min_confirmations == 0 {
        1
    } else {
        min_confirmations
    };

    ConsensusDomain {
        id,
        kind,
        status: DomainStatus::Active,
        domain_chain_id,
        operator: Some(crate::core::address::Address::from(operator)),
        operator_bond: crate::domain::registry::MIN_DOMAIN_OPERATOR_BOND,
        config_hash,
        validator_set_hash: [0u8; 32],
        finality_adapter: adapter_str,
        min_confirmations,
        pow_parameters,
        // Born closed to zk proofs: programs are added later, explicitly.
        zk_program_allowlist: Vec::new(),
        plugin_code_hash: None,
        genesis_state_root: [0u8; 32],
        bridge_enabled: true,
        block_hash_scheme: RootScheme::BudlumBlockV2,
        state_root_scheme: RootScheme::BudlumBlockV2,
        tx_root_scheme: RootScheme::BudlumBlockV2,
        last_committed_height: 0,
        last_committed_hash: [0u8; 32],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_hash32_accepts_hex_and_hashes_non_32_byte_input() {
        let hex_root = "11".repeat(32);
        let normalized =
            normalize_hash32(b"state", 1, &RootScheme::BudlumBlockV2, hex_root.as_bytes()).unwrap();
        assert_eq!(normalized, [0x11u8; 32]);

        let custom = normalize_hash32(
            b"state",
            1,
            &RootScheme::Custom("foreign".into()),
            b"short-root",
        )
        .unwrap();
        assert_ne!(custom, [0u8; 32]);
        assert_ne!(custom, normalized);
    }
}

#[cfg(test)]
mod validator_set_commitment_locks {
    use super::*;

    /// The digest both production callers actually pass: a 64-character hex
    /// string from `ValidatorSetSnapshot::compute_hash`, not 32 raw bytes.
    fn snapshot_digest() -> String {
        "ab".repeat(32)
    }

    #[test]
    fn two_domains_with_the_same_authorities_get_different_commitments() {
        // The bug this pins: `normalize_hash32` hex-decoded the 64-char digest
        // to 32 bytes and returned before `domain_id` was ever mixed in, so
        // two PoA domains sharing an authority set had byte-equal
        // `validator_set_hash` values. `reject_unregistered_poa_authorities`
        // compares that field, so a quorum gathered on one domain satisfied
        // the registered-set check on the other.
        let digest = snapshot_digest();
        let a = validator_set_commitment(
            b"bootstrap_validator_set_hash",
            1,
            &RootScheme::Sha3_256,
            digest.as_bytes(),
        );
        let b = validator_set_commitment(
            b"bootstrap_validator_set_hash",
            7,
            &RootScheme::Sha3_256,
            digest.as_bytes(),
        );
        assert_ne!(
            a, b,
            "the domain id must be load-bearing in a validator-set commitment"
        );
    }

    #[test]
    fn the_tag_and_scheme_are_load_bearing_too() {
        let digest = snapshot_digest();
        let base =
            validator_set_commitment(b"tag_one", 1, &RootScheme::Sha3_256, digest.as_bytes());
        assert_ne!(
            base,
            validator_set_commitment(b"tag_two", 1, &RootScheme::Sha3_256, digest.as_bytes()),
            "tag must change the commitment"
        );
        assert_ne!(
            base,
            validator_set_commitment(b"tag_one", 1, &RootScheme::BudlumBlockV2, digest.as_bytes()),
            "root scheme must change the commitment"
        );
    }

    #[test]
    fn a_different_authority_set_still_changes_the_commitment() {
        // Domain separation must not come at the cost of the property the
        // commitment existed for.
        let a = validator_set_commitment(
            b"bootstrap_validator_set_hash",
            1,
            &RootScheme::Sha3_256,
            "ab".repeat(32).as_bytes(),
        );
        let b = validator_set_commitment(
            b"bootstrap_validator_set_hash",
            1,
            &RootScheme::Sha3_256,
            "cd".repeat(32).as_bytes(),
        );
        assert_ne!(a, b);
    }

    #[test]
    fn the_same_inputs_are_still_deterministic() {
        let digest = snapshot_digest();
        let a = validator_set_commitment(b"t", 3, &RootScheme::Sha3_256, digest.as_bytes());
        let b = validator_set_commitment(b"t", 3, &RootScheme::Sha3_256, digest.as_bytes());
        assert_eq!(a, b, "consensus requires this to be a pure function");
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn raw_32_byte_input_is_hashed_rather_than_passed_through() {
        // `normalize_hash32` returns 32-byte input unchanged on purpose.
        // `validator_set_commitment` must not, or the domain id would drop out
        // again for any caller that happens to hand it raw bytes.
        let raw = [0x11u8; 32];
        let committed = validator_set_commitment(
            b"bootstrap_validator_set_hash",
            1,
            &RootScheme::Sha3_256,
            &raw,
        );
        assert_ne!(
            committed, raw,
            "a validator-set commitment must never be its own input"
        );
        let other = validator_set_commitment(
            b"bootstrap_validator_set_hash",
            2,
            &RootScheme::Sha3_256,
            &raw,
        );
        assert_ne!(committed, other);
    }

    #[test]
    fn normalize_hash32_keeps_its_pass_through_for_foreign_roots() {
        // The two functions are split precisely because this behaviour has to
        // stay: `domain_block_hash` and `parent_domain_block_hash` use
        // different tags, and a chain could not line up if the same external
        // block hash normalised to two values.
        let block_hash = "a1".repeat(32);
        let as_child = normalize_hash32(
            b"domain_block_hash",
            1,
            &RootScheme::BudlumBlockV2,
            block_hash.as_bytes(),
        )
        .unwrap();
        let as_parent = normalize_hash32(
            b"parent_domain_block_hash",
            9,
            &RootScheme::Sha256,
            block_hash.as_bytes(),
        )
        .unwrap();
        assert_eq!(
            as_child, as_parent,
            "a 32-byte foreign root must survive normalisation unchanged"
        );
    }
}
