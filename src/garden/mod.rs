//! The Garden profile: an isolated Budlum `PoA` network that a phone founds
//! and that grows by invitation.
//!
//! A Garden is the whole node, not a copy of it. It runs the `PoA` engine
//! ([`crate::consensus::poa`]) with no admin, so no admission gate is in
//! force and every block is valid with the single signature of the slot's
//! leader. What this module adds is the profile that is in force only on a
//! Garden chain id, and nothing outside that range changes:
//!
//! * [`is_garden_chain_id`]: the `0x4741` ("GA") prefix. A Garden chain id
//!   can never equal Mainnet, Testnet or Devnet (45260, 45261, 45262).
//! * [`GardenGenesis`]: the founder, the name and the creation time. The
//!   genesis carries no admin, owner or approver field: the founder is an
//!   ordinary member from the moment a second member joins.
//! * [`invite`]: a record a member signs. A valid invite and a wallet are all
//!   it takes to join; no member approves, refuses or holds a joiner.
//! * [`membership`]: the two Garden transactions, join and leave. There is
//!   no transaction that removes, mutes or freezes another member, or that
//!   closes the Garden: the type does not exist.
//! * [`duty`]: the testnet duty a Garden phone runs beside its gardens, and
//!   the one state it shows, which claims nothing the chain has not proven.
//! * [`availability`]: an object whose holders are away is unreachable, not
//!   lost; it is lost only when no member may still keep a share.
//! * [`GardenProfile`]: the parameters of a network that moves no value: no
//!   stake, no fee and no reward, discovery on the local network, and no
//!   empty block while nothing is pending.
//!
//! Isolation is the protocol's own rule: Budlum reserves bit 31 of the
//! domain id for Gardens and refuses a `RegisterDomain` in that range at
//! ingest ([`crate::settlement::domains::check_ingest_garden_domain_reservation`]),
//! so a Garden never registers with the testnet and bridges nothing.

pub mod availability;
pub mod duty;
pub mod identity;
pub mod invite;
pub mod membership;

use crate::core::chain_config::Network;
use crate::core::hash::hash_fields_bytes;

/// High 16 bits ("GA") of every Garden chain id.
pub const GARDEN_CHAIN_PREFIX: u64 = 0x4741_0000_0000_0000;
/// The low 48 bits a Garden derives from its founder and nonce.
pub const GARDEN_CHAIN_LOW_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

const TAG_CHAIN_ID: &[u8] = b"BDLM_GARDEN_CHAIN_ID_V2";
const TAG_GENESIS: &[u8] = b"BDLM_GARDEN_GENESIS_V2";

/// Longest Garden name, in bytes.
pub const MAX_NAME_BYTES: usize = 64;

/// True when `chain_id` carries the Garden prefix and is not a primary
/// Budlum network.
#[must_use]
pub fn is_garden_chain_id(chain_id: u64) -> bool {
    (chain_id & !GARDEN_CHAIN_LOW_MASK) == GARDEN_CHAIN_PREFIX
        && Network::from_chain_id(chain_id).is_none()
}

/// Derive a Garden chain id from the founder's address and a creation nonce.
#[must_use]
pub fn derive_chain_id(founder: &[u8; 32], nonce: u64) -> u64 {
    let digest = hash_fields_bytes(&[TAG_CHAIN_ID, founder, &nonce.to_le_bytes()]);
    let mut low = [0u8; 8];
    for (dst, src) in low.iter_mut().zip(digest.iter()) {
        *dst = *src;
    }
    GARDEN_CHAIN_PREFIX | (u64::from_le_bytes(low) & GARDEN_CHAIN_LOW_MASK)
}

/// Why a Garden genesis is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenesisError {
    /// The chain id is outside the Garden range.
    NotAGardenChain(u64),
    /// The name is empty or longer than [`MAX_NAME_BYTES`].
    BadName,
}

impl std::fmt::Display for GenesisError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAGardenChain(id) => write!(f, "chain {id} is not a Garden chain id"),
            Self::BadName => write!(f, "a Garden name is 1 to {MAX_NAME_BYTES} bytes"),
        }
    }
}

impl std::error::Error for GenesisError {}

/// What a Garden genesis states. There is deliberately no admin, owner or
/// approver: the founder is the first validator and nothing more.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GardenGenesis {
    /// The Garden chain id.
    pub chain_id: u64,
    /// The founder's address: the first and, at the start, the only validator.
    pub founder: [u8; 32],
    /// The Garden's name, as its members see it.
    pub name: String,
    /// Creation time, in seconds.
    pub created_unix_secs: u64,
}

impl GardenGenesis {
    /// A genesis for `founder`, with a chain id derived from `nonce`.
    ///
    /// # Errors
    ///
    /// [`GenesisError::BadName`] for an empty or oversized name.
    pub fn new(
        founder: [u8; 32],
        name: &str,
        nonce: u64,
        created_unix_secs: u64,
    ) -> Result<Self, GenesisError> {
        let genesis = Self {
            chain_id: derive_chain_id(&founder, nonce),
            founder,
            name: name.to_string(),
            created_unix_secs,
        };
        genesis.check()?;
        Ok(genesis)
    }

    /// The shape rules every node checks before it starts from a genesis.
    ///
    /// # Errors
    ///
    /// The first rule the genesis breaks.
    pub fn check(&self) -> Result<(), GenesisError> {
        if !is_garden_chain_id(self.chain_id) {
            return Err(GenesisError::NotAGardenChain(self.chain_id));
        }
        if self.name.is_empty() || self.name.len() > MAX_NAME_BYTES {
            return Err(GenesisError::BadName);
        }
        Ok(())
    }

    /// The genesis digest an invite names, so a joiner can compare the
    /// genesis any member hands it with the one its invite was signed for.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        hash_fields_bytes(&[
            TAG_GENESIS,
            &self.chain_id.to_le_bytes(),
            &self.founder,
            self.name.as_bytes(),
            &self.created_unix_secs.to_le_bytes(),
        ])
    }

    /// The genesis file the node starts the Garden from: the founder as the
    /// only validator, no allocation, no fee and no block reward. Run with
    /// `--network devnet --consensus poa --chain-id <chain_id>`.
    #[must_use]
    pub fn to_genesis_config(&self) -> crate::chain::genesis::GenesisConfig {
        crate::chain::genesis::GenesisConfig {
            chain_id: self.chain_id,
            allocations: Vec::new(),
            validators: self.initial_validators(),
            block_reward: GARDEN_PROFILE.block_reward,
            base_fee: GARDEN_PROFILE.base_fee,
            timestamp: u128::from(self.created_unix_secs).saturating_mul(1_000),
            ..crate::chain::genesis::GenesisConfig::default()
        }
    }

    /// The validator set the node starts from: the founder alone.
    #[must_use]
    pub fn initial_validators(&self) -> Vec<crate::core::address::Address> {
        vec![crate::core::address::Address::from(self.founder)]
    }
}

/// The parameters of a Garden. They are in force only on a Garden chain id;
/// testnet and mainnet blocks, transactions and state roots are untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GardenProfile {
    /// Every transaction of a Garden is free.
    pub base_fee: u64,
    /// No block reward: nothing is minted.
    pub block_reward: u64,
    /// A member bonds nothing.
    pub member_stake: u64,
    /// Members on one local network find each other without internet.
    pub local_discovery: bool,
    /// A Garden does not produce a block while nothing is pending.
    pub produce_empty_blocks: bool,
    /// Below this many members every active validator holds a share of every
    /// object ([`crate::bud::placement::Rule::small_cluster`]).
    pub small_cluster_below: u32,
}

/// The one Garden profile.
pub const GARDEN_PROFILE: GardenProfile = GardenProfile {
    base_fee: 0,
    block_reward: 0,
    member_stake: 0,
    local_discovery: true,
    produce_empty_blocks: false,
    small_cluster_below: 4,
};

/// The profile in force on `chain_id`: the Garden profile on a Garden chain
/// id and nothing elsewhere.
#[must_use]
pub fn profile_for(chain_id: u64) -> Option<GardenProfile> {
    is_garden_chain_id(chain_id).then_some(GARDEN_PROFILE)
}

/// Whether a block should be produced now. Under the Garden profile a node
/// waits for pending work and spends no battery on an empty chain; every
/// other chain keeps its own schedule.
#[must_use]
pub fn should_produce(chain_id: u64, pending_transactions: usize) -> bool {
    match profile_for(chain_id) {
        Some(profile) => profile.produce_empty_blocks || pending_transactions > 0,
        None => true,
    }
}
