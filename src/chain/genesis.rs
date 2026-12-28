use crate::chain::finality::{ValidatorEntry, ValidatorSetSnapshot};
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::block::{Block, DEFAULT_CHAIN_ID};
use crate::core::chain_config::Network;
use crate::core::transaction::Transaction;
use serde::{Deserialize, Serialize};

pub(crate) const BLOCK_REWARD: u64 = 50;

pub(crate) const BASE_FEE: u64 = 1;

pub(crate) const GENESIS_ALLOCATION: u64 = 1_000_000_000;

pub(crate) const GENESIS_TIMESTAMP: u128 = 0;

/// Minimum per-header difficulty (leading zero bits) of a mainnet
/// bridge-enabled `PoW` domain. 2^64 hashes per header is out of reach
/// for a self-mined forgery; the cumulative minimum scales with the
/// confirmation depth.
pub(crate) const MAINNET_BRIDGE_POW_MIN_DIFFICULTY_BITS: u32 = 64;

/// Minimum per-header difficulty (leading zero bits) of the public testnet's
/// `PoW` echo domain while its bridge is off.
///
/// The domain exists to echo the hub's checkpoints, and an echo counts for
/// eight checkpoints (120 seconds): a producer has to mine the target header
/// and its six confirmations well inside that. Seven headers at this floor
/// are about 7.3 million hashes, seconds of one core. The floor protects no
/// value: a bridge-enabled testnet `PoW` domain keeps the mainnet floor, and
/// an echo raises a grade but never decides finality.
const TESTNET_ECHO_POW_MIN_DIFFICULTY_BITS: u32 = 20;

/// The difficulty floor genesis registers for a `PoW` domain on `chain_id`;
/// `None` keeps the default of a local chain.
fn pow_difficulty_floor(chain_id: u64, bridge_enabled: bool) -> Option<u32> {
    match Network::from_chain_id(chain_id) {
        Some(Network::Mainnet) => Some(MAINNET_BRIDGE_POW_MIN_DIFFICULTY_BITS),
        Some(Network::Testnet) if bridge_enabled => Some(MAINNET_BRIDGE_POW_MIN_DIFFICULTY_BITS),
        Some(Network::Testnet) => Some(TESTNET_ECHO_POW_MIN_DIFFICULTY_BITS),
        _ => None,
    }
}

/// This type is exposed for the callers of `GenesisConfig::bootstrap_domains`.
///
/// The domain configuration bootstrapped at genesis.
/// Serialisation-safe (serde); it starts with placeholder addresses and the
/// launch ceremony replaces them.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BootstrapDomainConfig {
    /// Domain ID (1=PoW, 2=PoS, 3=BFT, 4=PoA).
    pub id: u32,
    /// The consensus kind ("pow", "pos", "bft", "poa").
    pub kind: String,
    /// The finality adapter name (for example "pow-header-chain-v1" or
    /// "pos-qc-finality").
    pub finality_adapter: String,
    /// Bridge enabled (participation in the bridge lifecycle).
    pub bridge_enabled: bool,
    /// The minimum confirmation count (the header-chain depth for `PoW`).
    pub min_confirmations: u64,
    /// The `PoA` authority placeholder addresses (only for a `PoA` domain).
    /// The launch ceremony replaces them with real institutional addresses.
    #[serde(default)]
    pub poa_authorities: Vec<String>,
    /// The validator addresses of a BFT domain (only for a BFT domain). An
    /// empty list leaves the set unregistered.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bft_validators: Vec<String>,
    /// The public keys of the `PoA` authorities (hex, Ed25519 then
    /// ML-DSA-87), one for each address in `poa_authorities`. The domain
    /// registers the set hash over these keys, the one a composite authority
    /// proof (`FinalityProof::PoAPq`) is checked against. A public network
    /// takes no other `PoA` proof, so its genesis refuses a set without keys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub poa_authority_keys: Vec<String>,
    /// The key records of the BFT validators, one for each address in
    /// `bft_validators`. The domain registers the snapshot hash of these
    /// entries, the one its certificates name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bft_validator_keys: Vec<crate::domain::quorum_keys::DomainValidatorRecord>,
}

impl BootstrapDomainConfig {
    const fn empty() -> Self {
        Self {
            id: 0,
            kind: String::new(),
            finality_adapter: String::new(),
            bridge_enabled: false,
            min_confirmations: 0,
            poa_authorities: Vec::new(),
            bft_validators: Vec::new(),
            poa_authority_keys: Vec::new(),
            bft_validator_keys: Vec::new(),
        }
    }

    /// The set hash this entry registers for `domain`, whose authorities are
    /// `poa_authorities` (its own list, or the genesis-wide one). `None` for
    /// an entry that names no set.
    ///
    /// Each kind registers exactly the value its finality adapter compares a
    /// proof with. An entry that names addresses without keys registers the
    /// address-only commitment, which only a local chain's classical proof
    /// can meet.
    fn registered_set_hash(
        &self,
        domain: &crate::domain::ConsensusDomain,
        poa_authorities: &[String],
    ) -> Result<Option<[u8; 32]>, String> {
        use crate::domain::quorum_keys::{bft_validator_set_hash, poa_authority_keys};
        let named: &[String] = match domain.kind {
            crate::domain::ConsensusKind::PoA => poa_authorities,
            crate::domain::ConsensusKind::Bft => &self.bft_validators,
            _ => return Ok(None),
        };
        let kind = match domain.kind {
            crate::domain::ConsensusKind::Bft => "BFT",
            _ => "PoA",
        };
        let mut addresses = std::collections::BTreeSet::new();
        for authority in named {
            let address = Address::from_hex(authority).map_err(|e| {
                format!(
                    "Invalid {kind} authority '{authority}' in bootstrap domain {}: {e}",
                    self.id
                )
            })?;
            addresses.insert(address);
        }
        let same_members = |keyed: std::collections::BTreeSet<Address>| {
            if keyed == addresses {
                Ok(())
            } else {
                Err(format!(
                    "bootstrap domain {} names one {kind} set by address and another by key",
                    self.id
                ))
            }
        };
        if domain.kind == crate::domain::ConsensusKind::PoA && !self.poa_authority_keys.is_empty() {
            let keys = poa_authority_keys(&self.poa_authority_keys)
                .map_err(|e| format!("bootstrap domain {}: {e}", self.id))?;
            same_members(keys.iter().map(|key| key.authority).collect())?;
            return crate::domain::finality_adapter::poa_pq_authority_set_hash(domain, &keys)
                .map(Some)
                .map_err(|e| e.to_string());
        }
        if domain.kind == crate::domain::ConsensusKind::Bft && !self.bft_validator_keys.is_empty() {
            let entries = self
                .bft_validator_keys
                .iter()
                .map(crate::domain::quorum_keys::DomainValidatorRecord::entry)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("bootstrap domain {}: {e}", self.id))?;
            same_members(entries.iter().map(|entry| entry.address).collect())?;
            return bft_validator_set_hash(&entries)
                .map(Some)
                .map_err(|e| format!("bootstrap domain {}: {e}", self.id));
        }
        if addresses.is_empty() {
            return Ok(None);
        }
        let entries: Vec<ValidatorEntry> = addresses
            .into_iter()
            .map(|address| ValidatorEntry {
                address,
                stake: 1,
                bls_public_key: Vec::new(),
                pop_signature: Vec::new(),
                lane_key: Vec::new(),
            })
            .collect();
        if domain.kind == crate::domain::ConsensusKind::Bft {
            return bft_validator_set_hash(&entries).map(Some);
        }
        Ok(Some(crate::domain::validator_set_commitment(
            b"bootstrap_validator_set_hash",
            self.id,
            &crate::domain::RootScheme::Sha3_256,
            ValidatorSetSnapshot::compute_hash(&entries).as_bytes(),
        )))
    }

    /// The four-domain bootstrap list for mainnet (`PoW`, `PoS`, BFT and `PoA`
    /// placeholders).
    ///
    /// The `PoS` and BFT entries are declared bridge-enabled but carry no
    /// validator set (only a `PoA` entry can name one here), so they register
    /// with a zero `validator_set_hash`. A set-bound finality adapter refuses
    /// every proof for a bridge-enabled domain in that state (see
    /// `reject_unregistered_set_for_bridge`), so until a launch ceremony
    /// registers their sets these two domains finalize nothing. That is the
    /// intended shape of a bridge with no one behind it; the alternative,
    /// letting the proof name its own validator set, would let anyone
    /// finalize a commitment and mint against it.
    #[must_use]
    pub(crate) fn mainnet_defaults() -> Vec<Self> {
        vec![
            Self {
                id: 1,
                kind: "pow".to_string(),
                finality_adapter: "pow-header-chain-v1".to_string(),
                bridge_enabled: true,
                min_confirmations: 6,
                ..Self::empty()
            },
            Self {
                id: 2,
                kind: "pos".to_string(),
                finality_adapter: "pos-qc-finality".to_string(),
                bridge_enabled: true,
                min_confirmations: 1,
                ..Self::empty()
            },
            Self {
                id: 3,
                kind: "bft".to_string(),
                finality_adapter: "bft-quorum-commit".to_string(),
                bridge_enabled: true,
                min_confirmations: 1,
                ..Self::empty()
            },
            // PoA domain: placeholder authority addresses (policy:
            // start with a placeholder; the launch ceremony turns these into
            // real addresses).
            Self {
                id: 4,
                kind: "poa".to_string(),
                finality_adapter: "poa-authority-quorum".to_string(),
                bridge_enabled: false, // the bridge is off by default for a PoA domain
                min_confirmations: 1,
                poa_authorities: vec![
                    "0x0000000000000000000000000000000000000000000000000000000000000AA1"
                        .to_string(),
                    "0x0000000000000000000000000000000000000000000000000000000000000AA2"
                        .to_string(),
                    "0x0000000000000000000000000000000000000000000000000000000000000AA3"
                        .to_string(),
                ],
                ..Self::empty()
            },
        ]
    }

    /// The testnet topology: the hub runs both lanes, and four domains run
    /// beside it, `PoW` (1), `PoS` (2), BFT (3) and `PoA` (4). The `PoW`, BFT
    /// and `PoA` domains are the echo domains: each writes the hub's LDF
    /// checkpoint into its own blocks, under its own finality family. The
    /// `PoS` domain runs the hub's own engine and echoes nothing.
    ///
    /// The ceremony names the four `PoA` authorities and the four BFT
    /// validators; the template carries none, so a `PoA` domain without a
    /// ceremony set starts frozen and a BFT domain without one finalizes
    /// nothing.
    #[must_use]
    fn testnet_defaults() -> Vec<Self> {
        let mut domains = Self::mainnet_defaults();
        for domain in &mut domains {
            domain.poa_authorities.clear();
            domain.bft_validators.clear();
            // The testnet PoW domain echoes and carries no value, so its own
            // producer can meet its floor (`pow_difficulty_floor`).
            if domain.kind == "pow" {
                domain.bridge_enabled = false;
            }
        }
        domains
    }
}

/// One genesis member of the work lane (lane B): the account, its LMS key
/// and the head of its HCLE chain. Every genesis member is bonded with the
/// genesis validator stake, drawn from the ecosystem share like a
/// validator's, so the two lanes start with the same weight per seat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisWorkMember {
    /// The member's account address; its bytes are the member id.
    pub address: Address,
    /// The member's lane B key (LMS over SHA-256), hex.
    pub lane_key: String,
    /// The head of the member's HCLE chain, hex (32 bytes).
    pub hcle_commitment: String,
    /// The member's standby key, hex: a BUDL-2 key of the other hash family
    /// that takes over if LMS falls. Required on testnet and mainnet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standby_key: Option<String>,
}

impl GenesisWorkMember {
    /// The decoded key and HCLE head.
    ///
    /// # Errors
    ///
    /// A key or head that is not hex, a key that does not decode or is not
    /// a lane B key, or a head that does not hold 32 bytes.
    pub fn decode(&self) -> Result<(crate::consensus::ldf::sig::LaneKey, [u8; 32]), String> {
        let raw = hex::decode(self.lane_key.trim().trim_start_matches("0x"))
            .map_err(|_| format!("the lane key of work member {} is not hex", self.address))?;
        let key = crate::consensus::ldf::sig::LaneKey::from_bytes(&raw).map_err(|e| {
            format!(
                "the lane key of work member {} does not decode: {e:?}",
                self.address
            )
        })?;
        if key.lane() != crate::consensus::ldf::sig::Lane::B {
            return Err(format!(
                "work member {} names a lane A key; lane B takes LMS keys",
                self.address
            ));
        }
        let head =
            hex::decode(self.hcle_commitment.trim().trim_start_matches("0x")).map_err(|_| {
                format!(
                    "the HCLE commitment of work member {} is not hex",
                    self.address
                )
            })?;
        let head = <[u8; 32]>::try_from(head.as_slice()).map_err(|_| {
            format!(
                "the HCLE commitment of work member {} does not hold 32 bytes",
                self.address
            )
        })?;
        Ok((key, head))
    }

    /// The decoded standby key, if the member names one.
    ///
    /// # Errors
    ///
    /// A key that is not hex, does not decode or is not a BUDL-2 key.
    fn decode_standby(&self) -> Result<Option<crate::consensus::ldf::sig::LaneKey>, String> {
        decode_standby_key(
            self.standby_key.as_deref(),
            crate::consensus::ldf::sig::Lane::A,
            &format!("work member {}", self.address),
        )
    }
}

/// Decode a standby key: hex of a lane key of `lane`, the other hash family
/// of the member's own lane.
fn decode_standby_key(
    hex_key: Option<&str>,
    lane: crate::consensus::ldf::sig::Lane,
    who: &str,
) -> Result<Option<crate::consensus::ldf::sig::LaneKey>, String> {
    let Some(hex_key) = hex_key else {
        return Ok(None);
    };
    let raw = hex::decode(hex_key.trim().trim_start_matches("0x"))
        .map_err(|_| format!("the standby key of {who} is not hex"))?;
    let key = crate::consensus::ldf::sig::LaneKey::from_bytes(&raw)
        .map_err(|e| format!("the standby key of {who} does not decode: {e:?}"))?;
    if key.lane() != lane {
        return Err(format!(
            "the standby key of {who} is of its own hash family; a standby is of the other"
        ));
    }
    Ok(Some(key))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisConsensusKeys {
    pub validator: Address,
    pub registration: crate::core::transaction::ConsensusKeyRegistration,
    /// The libp2p Ed25519 public key of the validator's node: the directory
    /// record genesis seats for it carries this key as its peer id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_key: Option<[u8; 32]>,
    /// The validator's lane A standby key, hex: an LMS key of the other
    /// hash family that takes over if BUDL-2 falls. Required on testnet and
    /// mainnet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lane_standby_key: Option<String>,
}

impl GenesisConsensusKeys {
    /// The decoded lane A standby key, if the validator names one.
    ///
    /// # Errors
    ///
    /// A key that is not hex, does not decode or is not an LMS key.
    fn decode_standby(&self) -> Result<Option<crate::consensus::ldf::sig::LaneKey>, String> {
        decode_standby_key(
            self.lane_standby_key.as_deref(),
            crate::consensus::ldf::sig::Lane::B,
            &format!("validator {}", self.validator),
        )
    }
}

/// The validation reward pool as a genesis parameter, written
/// `"reward_pool": { "enabled": true }` in a ceremony file.
///
/// The flag decides two things at once, and they have to agree: whether
/// genesis moves the pool out of the ecosystem share into the keyless pool
/// account, and whether the epoch transition of the chain pays from it. A
/// chain that funds a pool it never pays from strands 10M BUD; a chain that
/// pays from a pool it never funded would have to mint, which no chain does.
///
/// `None` on `GenesisConfig` means "follow the network profile"
/// ([`crate::core::chain_config::Network::reward_pool`]): testnet on, mainnet
/// and devnet off. Writing the flag explicitly is what makes the choice a
/// recorded genesis parameter rather than a property of the binary that
/// happened to build the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenesisRewardPool {
    /// Whether this chain pays validation rewards from a pre-funded pool.
    pub enabled: bool,
}

impl GenesisRewardPool {
    /// The flag, on.
    #[must_use]
    pub const fn enabled() -> Self {
        Self { enabled: true }
    }

    /// The flag, off.
    #[must_use]
    pub const fn disabled() -> Self {
        Self { enabled: false }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisConfig {
    pub chain_id: u64,

    pub allocations: Vec<(Address, u64)>,

    pub validators: Vec<Address>,

    /// Ceremony-produced public consensus keys for address-only validators.
    /// Every mainnet validator must have exactly one matching record.
    #[serde(default)]
    pub validator_consensus_keys: Vec<GenesisConsensusKeys>,

    pub block_reward: u64,

    pub base_fee: u64,

    pub gas_schedule: crate::core::transaction::GasSchedule,

    pub timestamp: u128,

    /// Optional $BUD tokenomics. When `Some`, genesis additionally
    /// Seeds the $BUD distribution accounts (Community/Liquidity/Ecosystem/Team/
    /// `BurnReserve`) and configures the on-chain burn-reserve address + team
    /// Vesting schedule. Default `None` - plain genesis is unchanged.
    #[serde(default)]
    pub bud_tokenomics: Option<crate::tokenomics::TokenomicsParams>,

    /// Ceremony-controlled tokenomics destinations committed into genesis.
    /// Reserved marker addresses are allowed only for non-mainnet development
    /// Chains. Spending policies are enforced separately by consensus state.
    #[serde(default)]
    pub tokenomics_addresses: Option<crate::tokenomics::TokenomicsAddresses>,

    /// Address-only `PoA` authorities.
    ///
    /// A `PoA` authority signs with an ordinary Ed25519 key and has no VRF, BLS
    /// or PQ registration, so a plain entry in `validators` lands inactive and
    /// `validate_candidate_chain` replays against an empty authority set and
    /// fails with "No active `PoA` authorities". Listing the addresses here
    /// seeds them as active stake-1 authorities in `build_state`, so the
    /// genesis state the candidate replay starts from holds the same set the
    /// live node was started with. Ignored on chains that require consensus
    /// keys; ceremony files for `PoS` chains must keep this empty.
    #[serde(default)]
    pub poa_authorities: Vec<Address>,

    /// The genesis members of the work lane (lane B). With members, genesis
    /// seats both lanes of dual-lane finality: lane A from the keyed
    /// validators, the work-lane committee drawn from these members, so the
    /// first block is already locked and the first checkpoint certified.
    /// Empty on a chain without lanes at genesis (devnet, custom chains).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub work_lane: Vec<GenesisWorkMember>,

    /// The bootstrap domain list. Every domain on it is registered
    /// automatically at genesis, when storage is empty, which means a new chain. The four
    /// domains `PoW`, `PoS`, BFT and `PoA` are the mainnet default. The default is
    /// empty, for devnet and testnet backward compatibility.
    #[serde(default)]
    pub bootstrap_domains: Vec<BootstrapDomainConfig>,

    /// The validation reward pool flag of this chain (testnet item 8).
    ///
    /// `None` follows the network profile, which is what every ceremony file
    /// written before the flag existed means: testnet funds and pays the
    /// default schedule, mainnet and devnet do not. `Some` pins the answer in
    /// genesis, so a chain can refuse a pool its profile would otherwise
    /// provide - and, once mainnet's schedule is decided, take one it
    /// would not. The pool is never minted: it moves out of the ecosystem
    /// share at genesis and the epoch transition pays only its balance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reward_pool: Option<GenesisRewardPool>,

    /// The parameters of the aggregation layer on this chain.
    ///
    /// `None` is the default set with the layer off, which is what every
    /// ceremony file written before the field existed means. The block
    /// limits, the claim fee and the aggregator share are consensus data:
    /// when the layer is on, the genesis block commits to them, so a node
    /// started with other values is on another chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aggregation: Option<crate::aggregation::params::AggParams>,

    /// The parameters of Locked Dual Finality: committee seats, lock ranks,
    /// the leak and deep lock bounds, the work lane's shares and the echo
    /// rules. `None` runs the chain's profile
    /// (`crate::consensus::ldf::params::LdfParams::profile`), which is what
    /// every file written before the field existed means. Building the
    /// genesis state declares the set; every consensus path reads it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ldf: Option<crate::consensus::ldf::params::LdfParams>,

    /// The B.U.D. parameters: limits, fees, audit windows, placement and the
    /// repair space. `None` is the testnet set. Either way the epoch length
    /// is this chain's own (slot duration times slots per epoch), so the
    /// windows keep their wall-clock length.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bud: Option<crate::bud::params::BudParams>,

    /// Authorized primary sellers for `.bud` marketplace `Primary` listings.
    /// Defaults to [`crate::bns::BNS_PRIMARY_SELLERS`].
    #[serde(default = "default_bns_primary_sellers")]
    pub bns_primary_sellers: Vec<Address>,

    /// Reserved `.bud` labels and `budlum.xyz` infrastructure subdomains.
    /// Defaults to [`crate::bns::RESERVED_LABELS`].
    #[serde(default = "default_bns_reserved_labels")]
    pub bns_reserved_labels: Vec<String>,

    /// The per-byte deposit, in attoBUD, a UEL transaction pays into the
    /// storage deposit vault for the namespace bytes it adds and is refunded
    /// for the bytes it deletes. `0` (the default) leaves state growth
    /// unpriced and the execution root unchanged; a public network's genesis
    /// has to price it.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub uel_storage_deposit_attos_per_byte: u64,

    /// The heir: the external ledger whose anchors witness a silent lane
    /// and order one-lane checkpoints. Required on testnet and mainnet;
    /// `None` on a development chain, whose leak runs unwitnessed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heir: Option<crate::consensus::ldf::heir::HeirConfig>,

    /// The heights at which Ed25519 is deprecated and disabled. Required on
    /// testnet and mainnet, no later than 2031-01-01 and 2036-01-01.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_cutoffs: Option<crate::consensus::ldf::heir::ProtocolCutoffs>,

    /// The bounty of the first credited claim on each quantum canary, in
    /// atoms. The genesis moves `bounty × canaries` out of the ecosystem
    /// share into the keyless canary escrow; a claim is paid from there and
    /// nothing is minted. A mainnet genesis refuses zero
    /// (`BUDLUM.md`, "Canaries"): a break nobody is paid to reveal is a break
    /// that is sold instead.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub canary_bounty_atoms: u64,
}

/// One atom for each byte a contract keeps, on the public networks. Gas prices
/// the work of a write and not the years every node carries the row: without
/// a deposit three BUD of gas a day grew the state by thirteen gigabytes. The
/// deposit comes back with the byte.
const UEL_STORAGE_DEPOSIT_ATTOS_PER_BYTE: u64 = crate::core::account::ATTOS_PER_ATOM;
/// The mainnet bounty of one quantum canary: 1,000 BUD.
const MAINNET_CANARY_BOUNTY_ATOMS: u64 = 1_000 * crate::tokenomics::BUD_UNIT;

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

fn default_bns_primary_sellers() -> Vec<Address> {
    crate::bns::BNS_PRIMARY_SELLERS.to_vec()
}

fn default_bns_reserved_labels() -> Vec<String> {
    crate::bns::RESERVED_LABELS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

impl Default for GenesisConfig {
    fn default() -> Self {
        Self {
            chain_id: DEFAULT_CHAIN_ID,
            allocations: vec![],
            validators: vec![],
            validator_consensus_keys: vec![],
            block_reward: BLOCK_REWARD,
            base_fee: BASE_FEE,
            gas_schedule: Network::Devnet.gas_schedule(),
            timestamp: GENESIS_TIMESTAMP,
            bud_tokenomics: None,
            tokenomics_addresses: None,
            bootstrap_domains: vec![],
            poa_authorities: Vec::new(),
            reward_pool: None,
            aggregation: None,
            ldf: None,
            bud: None,
            bns_primary_sellers: default_bns_primary_sellers(),
            bns_reserved_labels: default_bns_reserved_labels(),
            uel_storage_deposit_attos_per_byte: 0,
            heir: None,
            protocol_cutoffs: None,
            work_lane: Vec::new(),
            canary_bounty_atoms: 0,
        }
    }
}

impl GenesisConfig {
    #[must_use]
    pub fn new(chain_id: u64) -> Self {
        Self {
            chain_id,
            ..Default::default()
        }
    }

    #[must_use]
    pub fn for_network(network: Network) -> Self {
        match network {
            Network::Mainnet => mainnet_genesis(),
            Network::Testnet => testnet_genesis(),
            Network::Devnet => devnet_genesis(),
        }
    }

    /// This builder is exposed for the aggregation devnet test (`tests/aggregation/agg_devnet.rs`).
    #[must_use]
    pub fn with_allocation(mut self, address: Address, amount: u64) -> Self {
        self.allocations.push((address, amount));
        self
    }

    /// Materialize the declarative `bootstrap_domains` list into concrete
    /// `ConsensusDomain` records that the runtime can register on startup.
    ///
    /// This keeps the ceremony-facing genesis JSON as the single source of truth
    /// For the hybrid-domain topology. Invalid bootstrap entries fail closed so
    /// A node cannot silently start with a partial domain set.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn bootstrap_consensus_domains(
        &self,
    ) -> Result<Vec<crate::domain::ConsensusDomain>, String> {
        self.bootstrap_domains
            .iter()
            .map(|cfg| {
                let kind = match cfg.kind.as_str() {
                    "pow" => crate::domain::ConsensusKind::PoW,
                    "pos" => crate::domain::ConsensusKind::PoS,
                    "poa" => crate::domain::ConsensusKind::PoA,
                    "bft" => crate::domain::ConsensusKind::Bft,
                    other => {
                        return Err(format!(
                            "Unsupported bootstrap domain kind '{}' for domain {}",
                            other, cfg.id
                        ))
                    }
                };

                let mut domain = crate::domain::default_domain(
                    cfg.id,
                    kind,
                    self.chain_id,
                    cfg.finality_adapter.clone(),
                    cfg.min_confirmations,
                );
                domain.bridge_enabled = cfg.bridge_enabled;

                // The default PoW floor (8 bits, about 1.5k hashes for six
                // headers) lets anyone mine a "finalized" header chain. A
                // public network raises it: to a work level that is not
                // self-mineable where the domain carries value, and to one
                // its own echo producer can meet where it does not.
                if let (Some(params), Some(bits)) = (
                    domain.pow_parameters.as_mut(),
                    pow_difficulty_floor(self.chain_id, cfg.bridge_enabled),
                ) {
                    params.min_difficulty_bits = bits;
                    params.min_cumulative_work =
                        u128::from(cfg.min_confirmations.max(1)).saturating_mul(1u128 << bits);
                }

                let poa_authorities: Vec<String> =
                    if matches!(domain.kind, crate::domain::ConsensusKind::PoA)
                        && cfg.poa_authorities.is_empty()
                        && !self.poa_authorities.is_empty()
                    {
                        self.poa_authorities
                            .iter()
                            .map(budlum_types::Address::to_hex)
                            .collect()
                    } else {
                        cfg.poa_authorities.clone()
                    };
                if let Some(set_hash) = cfg.registered_set_hash(&domain, &poa_authorities)? {
                    domain.validator_set_hash = set_hash;
                }

                Ok(domain)
            })
            .collect()
    }

    /// Everything `build_state` credits to balances at genesis - the plain
    /// allocations and the tokenomics distribution - stays within the fixed
    /// supply. Validator stake is a bond, not a balance credit.
    ///
    /// Each part was checked alone, so a ceremony could pass every check and
    /// still seed more than `BUD_TOTAL_SUPPLY`.
    ///
    /// # Errors
    ///
    /// Names the total that would be minted and the supply it exceeds.
    pub(crate) fn validate_total_issuance(&self) -> Result<(), String> {
        let allocations: u128 = self.allocations.iter().map(|(_, a)| u128::from(*a)).sum();
        let distribution = self
            .bud_tokenomics
            .as_ref()
            .map_or(0, |params| u128::from(params.total()));
        // Genesis validator stake is supply too. With a tokenomics
        // distribution it is drawn from the ecosystem share (`build_state`),
        // which therefore has to cover it; without one it adds to the total.
        let stake = u128::from(self.genesis_stake_total());
        let total = match &self.bud_tokenomics {
            Some(params) => {
                let pool = u128::from(self.genesis_reward_pool())
                    + u128::from(self.genesis_canary_escrow());
                if stake + pool > u128::from(params.ecosystem) {
                    return Err(format!(
                        "Genesis validator stake {stake} and reward pool {pool} exceed the ecosystem share {} they are drawn from",
                        params.ecosystem
                    ));
                }
                allocations + distribution
            }
            None => allocations + distribution + stake,
        };
        if total > u128::from(crate::tokenomics::BUD_TOTAL_SUPPLY) {
            return Err(format!(
                "Genesis mints {total} base units, above the fixed supply of {}",
                crate::tokenomics::BUD_TOTAL_SUPPLY
            ));
        }
        Ok(())
    }

    /// The `bud_tokenomics` distribution, if present, sums to the fixed
    /// supply, and its team vesting is at least as long as its cliff.
    ///
    /// `build_state` seeds nothing for a genesis that fails the supply check,
    /// so a chain built on one would run with an empty distribution; every
    /// path that builds a chain checks it first, next to the PQ scheme check.
    ///
    /// # Errors
    ///
    /// Names the sum and the supply it should have been, or the vesting and
    /// the cliff it falls short of.
    pub fn validate_tokenomics_supply(&self) -> Result<(), String> {
        if let Some(params) = &self.bud_tokenomics {
            if !params.is_balanced() {
                return Err(format!(
                    "Genesis bud_tokenomics allocations sum to {} base units, not the fixed supply of {}",
                    params.total(),
                    crate::tokenomics::BUD_TOTAL_SUPPLY
                ));
            }
            // The team schedule unlocks linearly from genesis over
            // `team_vesting_epochs` and pays nothing before the cliff. A
            // duration shorter than the cliff would unlock the whole
            // allocation the moment the cliff ends, which is a cliff without
            // a schedule; it is refused rather than read as one.
            if params.team_vesting_epochs != 0
                && params.team_vesting_epochs < params.team_cliff_epochs
            {
                return Err(format!(
                    "Genesis bud_tokenomics team vesting of {} epochs is shorter than its cliff of {} epochs",
                    params.team_vesting_epochs, params.team_cliff_epochs
                ));
            }
            // Zero `epochs_per_year` cannot express a calendar. The reward
            // path clamps with `.max(1)` and would pay the whole annual
            // yield every epoch; `TimedBurnState::due_years` returns 0 for
            // it and silently skips the timed reserve burn. Refuse the
            // configuration at the genesis boundary instead.
            if params.epochs_per_year == 0 {
                return Err("Genesis bud_tokenomics epochs_per_year must be non-zero".into());
            }
            // A burn ratio above 100% burns more than the fee or the reserve.
            // The executor then refuses every block that carries a fee.
            let scale = crate::core::chain_config::FIXED_POINT_SCALE;
            if params.tx_fee_burn_ratio_fixed > scale {
                return Err(format!(
                    "Genesis bud_tokenomics tx_fee_burn_ratio_fixed {} is above the scale {scale}",
                    params.tx_fee_burn_ratio_fixed
                ));
            }
            if params.annual_burn_ratio_fixed > scale {
                return Err(format!(
                    "Genesis bud_tokenomics annual_burn_ratio_fixed {} is above the scale {scale}",
                    params.annual_burn_ratio_fixed
                ));
            }
            // The third ratio too. A yield above 100%
            // per year can never be paid from the schedule and was not
            // checked here at all.
            if params.validator_annual_yield_ratio_fixed > scale {
                return Err(format!(
                    "Genesis bud_tokenomics validator_annual_yield_ratio_fixed {} is above the scale {scale}",
                    params.validator_annual_yield_ratio_fixed
                ));
            }
        }
        Ok(())
    }

    /// Whether this chain pays validation rewards from a pre-funded pool
    /// (testnet item 8).
    ///
    /// The genesis flag when the ceremony file states one, otherwise the
    /// network profile. This is the single answer genesis uses for both the
    /// pool funding and the epoch-transition gate, so the two can never
    /// disagree.
    #[must_use]
    pub fn reward_pool_enabled(&self) -> bool {
        match self.reward_pool {
            Some(flag) => flag.enabled,
            None => crate::core::chain_config::reward_pool_for_chain_id(self.chain_id).is_some(),
        }
    }

    /// The reward pool flag is consistent with the chain it is written into.
    ///
    /// A mainnet genesis may not turn the pool on: there is no mainnet
    /// schedule yet, and a flag with no schedule would fund
    /// nothing while telling operators the pool is live. Refusing names the
    /// owner instead of failing later as an empty epoch payout.
    ///
    /// Returns an error when the genesis enables the reward pool on a chain that has no
    /// reward-pool schedule in the binary.
    pub(crate) fn validate_reward_pool_flag(&self) -> Result<(), String> {
        let Some(flag) = self.reward_pool else {
            return Ok(());
        };
        if !flag.enabled {
            return Ok(());
        }
        let expected = crate::core::chain_config::reward_pool_for_chain_id(self.chain_id);
        if expected.is_none() {
            let network = crate::core::chain_config::Network::from_chain_id(self.chain_id);
            return Err(format!(
                "Genesis reward_pool.enabled is true on {:?} (chain {}), which has no reward-pool schedule in \
                 the binary; a mainnet schedule is an open governance decision",
                network, self.chain_id
            ));
        }
        Ok(())
    }

    /// The aggregation parameters of the chain: the default set, with the
    /// layer off, when the genesis names none.
    #[must_use]
    pub fn aggregation_or_default(&self) -> crate::aggregation::params::AggParams {
        self.aggregation.unwrap_or_default()
    }

    /// The LDF parameters of the chain: the genesis set, or the chain's
    /// profile when it names none.
    #[must_use]
    pub fn ldf_params(&self) -> crate::consensus::ldf::params::LdfParams {
        self.ldf
            .unwrap_or_else(|| crate::consensus::ldf::params::LdfParams::profile(self.chain_id))
    }

    /// The B.U.D. parameters of the chain, on this chain's epoch length.
    /// A public network's genesis must name the set
    /// ([`GenesisConfig::validate_consensus_ceremony`] refuses one that does
    /// not); a local chain without one runs on the testnet numbers.
    #[must_use]
    pub fn bud_params(&self) -> crate::bud::params::BudParams {
        self.bud.unwrap_or_default().with_epoch_secs(
            crate::core::chain_config::epoch_seconds_for_chain_id(self.chain_id),
        )
    }

    /// Whether the chain may start with its aggregation parameters.
    ///
    /// # Errors
    ///
    /// The parameter that cannot stand: a limit over what the wire carries,
    /// the layer turned on where no backend exists, or on the main network.
    pub fn validate_aggregation(&self) -> Result<(), String> {
        crate::aggregation::chain::validate_params(&self.aggregation_or_default(), self.chain_id)
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn validate_consensus_ceremony(&self, network: Network) -> Result<(), String> {
        if network == Network::Mainnet && self.canary_bounty_atoms == 0 {
            return Err(
                "mainnet genesis sets no quantum canary bounty; a zero bounty is refused".into(),
            );
        }
        if self.canary_bounty_atoms > 0 && self.bud_tokenomics.is_none() {
            return Err(
                "a canary bounty is drawn from the ecosystem share; this genesis has none".into(),
            );
        }
        if network != Network::Devnet && self.uel_storage_deposit_attos_per_byte == 0 {
            return Err(
                "a public network prices contract storage: uel_storage_deposit_attos_per_byte is 0"
                    .into(),
            );
        }
        self.validate_aggregation()?;
        self.bud_params()
            .validate()
            .map_err(|e| format!("genesis bud parameters: {e}"))?;
        self.ldf_params()
            .validate(self.chain_id)
            .map_err(|e| format!("genesis ldf parameters: {e}"))?;
        self.validate_reward_pool_flag()?;
        if self.chain_id != network.chain_id().value() {
            return Err(format!(
                "Genesis chain ID {} does not match {} profile chain ID {}",
                self.chain_id,
                network,
                network.chain_id()
            ));
        }
        if let Some(params) = &self.bud_tokenomics {
            if params.block_reward != self.block_reward {
                return Err(format!(
                    "Genesis block_reward {} disagrees with bud_tokenomics.block_reward {}",
                    self.block_reward, params.block_reward
                ));
            }
        }
        self.validate_tokenomics_supply()?;
        self.validate_total_issuance()?;
        {
            let mut probe = crate::bns::BnsRegistry::new();
            probe.set_primary_sellers(self.bns_primary_sellers.iter().copied())?;
            probe.set_reserved_labels(self.bns_reserved_labels.iter().cloned())?;
        }
        let validator_set = self
            .validators
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        if validator_set.len() != self.validators.len() {
            return Err("Genesis validator list contains duplicate addresses".into());
        }

        let mut registered = std::collections::BTreeSet::new();
        let mut peer_keys = std::collections::BTreeSet::new();
        for keys in &self.validator_consensus_keys {
            if let Some(peer) = keys.peer_key {
                if peer == [0u8; 32] || !peer_keys.insert(peer) {
                    return Err(format!(
                        "the peer key of {} is zero or names another validator's node",
                        keys.validator
                    ));
                }
            }
            if !validator_set.contains(&keys.validator) {
                return Err(format!(
                    "Consensus keys supplied for non-validator {}",
                    keys.validator
                ));
            }
            if !registered.insert(keys.validator) {
                return Err(format!(
                    "Duplicate consensus key registration for {}",
                    keys.validator
                ));
            }
            keys.registration
                .validate(keys.validator, self.chain_id)
                .map_err(|error| {
                    format!(
                        "Invalid genesis consensus keys for {}: {error}",
                        keys.validator
                    )
                })?;
        }

        if network == Network::Mainnet {
            let tokenomics_addresses = self.tokenomics_addresses.ok_or_else(|| {
                "Mainnet genesis requires ceremony-controlled tokenomics addresses".to_string()
            })?;
            let categories = [
                tokenomics_addresses.community,
                tokenomics_addresses.liquidity,
                tokenomics_addresses.ecosystem,
                tokenomics_addresses.team,
                tokenomics_addresses.burn_reserve,
            ];
            let unique_categories = categories
                .iter()
                .copied()
                .collect::<std::collections::BTreeSet<_>>();
            if unique_categories.len() != categories.len()
                || categories.iter().any(|address| {
                    address == &Address::zero() || address.as_bytes().starts_with(&[0xB0, 0xD0])
                })
            {
                return Err(
                    "Mainnet tokenomics addresses must be unique non-reserved ceremony accounts"
                        .into(),
                );
            }
            self.validate_mainnet_poa_authorities()?;
            self.validate_mainnet_pow_parameters()?;
        }
        // The testnet is the mainnet rehearsal: the same validator ceremony.
        if matches!(network, Network::Mainnet | Network::Testnet) {
            self.validate_heir_and_cutoffs(network)?;
            if self.bud.is_none() {
                return Err(format!(
                    "{network} genesis names no `bud` storage set; a public network reads every \
                     storage number from its genesis file"
                ));
            }
            if self.validators.len() < 4 {
                return Err(format!(
                    "{network} genesis requires at least four ceremony validators (3f+1)"
                ));
            }
            if registered.len() != self.validators.len() {
                return Err(format!(
                    "{network} genesis has {} validators but only {} complete consensus-key records",
                    self.validators.len(),
                    registered.len()
                ));
            }
            self.validate_launch_lanes(network)?;
            self.validate_launch_domains(network)?;
        }
        Ok(())
    }

    /// Both lanes of dual-lane finality hold at least
    /// [`crate::consensus::ldf::params::MIN_LANE_VALIDATORS`] members at a
    /// network launch: lane A the keyed validators with a production lane A
    /// key, lane B the work members with a production LMS key, every member
    /// unique and the two lanes disjoint by account and by key.
    fn validate_launch_lanes(&self, network: Network) -> Result<(), String> {
        use crate::consensus::ldf::lanes::{check_disjoint, LaneError, LaneMember, LaneSet};
        use crate::consensus::ldf::params::MIN_LANE_VALIDATORS;
        use crate::consensus::ldf::sig::{Lane, LaneKey};
        // The lane sets the genesis seats, built the way the chain builds
        // them, so the launch rules are the lane guards themselves
        // (`LaneSet::check_network`, `check_disjoint`) and not a copy.
        let weight = u128::from(self.validator_stake()).max(1);
        let refused = |lane: &str, e: LaneError| -> String {
            match e {
                LaneError::TestKey(id) => format!(
                    "{lane} member {} needs a production key at the {network} launch (lane A: BUDL row L5 W8; lane B: LMS W8 height 20)",
                    Address(id)
                ),
                LaneError::TooFew { have, need, .. } => format!(
                    "{network} genesis seats {have} {lane} members; dual-lane finality needs at least {need}"
                ),
                LaneError::NotDisjoint(id) => format!(
                    "work member {} also sits in lane A; the lanes are disjoint",
                    Address(id)
                ),
                other => format!("{lane} member refused: {other:?}"),
            }
        };
        // A public network seats only the rows its role takes: BUDL-2 L5 W8
        // on lane A, LMS W8 on lane B, never a test row or one the registry
        // keeps reserved.
        use crate::crypto::mainnet_policy::{check_mainnet_scheme, MainnetKeyRole};
        let registry = crate::crypto::scheme::SchemeStatusRegistry::genesis();
        let check_scheme = |role: MainnetKeyRole, key: &LaneKey| {
            check_mainnet_scheme(&registry, role, key.scheme_id())
        };
        let mut lane_a = LaneSet::new(Lane::A);
        let mut lane_a_keys = std::collections::BTreeSet::new();
        for keys in &self.validator_consensus_keys {
            let key = LaneKey::from_bytes(&keys.registration.lane_key).map_err(|e| {
                format!("validator {} carries no lane A key: {e:?}", keys.validator)
            })?;
            if key.lane() != Lane::A {
                return Err(format!(
                    "validator {} needs a production lane A key at the {network} launch",
                    keys.validator
                ));
            }
            check_scheme(MainnetKeyRole::LaneAPrimary, &key)
                .map_err(|v| format!("validator {} lane A key: {v}", keys.validator))?;
            let standby = keys.decode_standby()?.ok_or_else(|| {
                format!(
                    "validator {} names no lane A standby key; the {network} launch needs one",
                    keys.validator
                )
            })?;
            check_scheme(MainnetKeyRole::LaneASpare, &standby)
                .map_err(|v| format!("validator {} standby key: {v}", keys.validator))?;
            if !standby.is_production() {
                return Err(refused("lane A", LaneError::TestKey(keys.validator.0)));
            }
            if !lane_a_keys.insert(key.digest()) {
                return Err(format!(
                    "validator {} or its lane A key appears twice",
                    keys.validator
                ));
            }
            lane_a
                .insert(LaneMember {
                    id: keys.validator.0,
                    weight,
                    key,
                    export_key: Vec::new(),
                    next: None,
                    standby: Some(standby),
                })
                .map_err(|e| refused("lane A", e))?;
        }
        lane_a
            .check_network(MIN_LANE_VALIDATORS)
            .map_err(|e| refused("lane A", e))?;
        let validators: std::collections::BTreeSet<Address> =
            self.validators.iter().copied().collect();
        let mut lane_b = LaneSet::new(Lane::B);
        let mut lane_b_keys = std::collections::BTreeSet::new();
        for member in &self.work_lane {
            let (key, _) = member.decode()?;
            check_scheme(MainnetKeyRole::LaneBPrimary, &key)
                .map_err(|v| format!("work member {} lane B key: {v}", member.address))?;
            let standby = member.decode_standby()?.ok_or_else(|| {
                format!(
                    "work member {} names no standby key; the {network} launch needs one",
                    member.address
                )
            })?;
            check_scheme(MainnetKeyRole::LaneBSpare, &standby)
                .map_err(|v| format!("work member {} standby key: {v}", member.address))?;
            if !standby.is_production() {
                return Err(refused("lane B", LaneError::TestKey(member.address.0)));
            }
            if validators.contains(&member.address) {
                return Err(refused("lane B", LaneError::NotDisjoint(member.address.0)));
            }
            if lane_b.get(&member.address.0).is_some() || !lane_b_keys.insert(key.digest()) {
                return Err(format!(
                    "work member {} or its key appears twice",
                    member.address
                ));
            }
            lane_b
                .insert(LaneMember {
                    id: member.address.0,
                    weight,
                    key,
                    export_key: Vec::new(),
                    next: None,
                    standby: Some(standby),
                })
                .map_err(|e| refused("lane B", e))?;
        }
        lane_b
            .check_network(MIN_LANE_VALIDATORS)
            .map_err(|e| refused("lane B work", e))?;
        check_disjoint(&lane_a, &lane_b).map_err(|e| refused("lane B", e))?;
        self.refuse_shared_signers(&[&lane_a, &lane_b])
            .map_err(|e| format!("{network} genesis: {e}"))?;
        let bond = u128::from(self.validator_stake());
        let floor = crate::consensus::ldf::lanes::work_bond_floor(self.chain_id);
        if bond < floor {
            return Err(format!(
                "the genesis bond {bond} is below the work-lane floor {floor}"
            ));
        }
        Ok(())
    }

    /// One signer is one member. A spare of two members, or one tree under
    /// two eras, would be signed with by both from the day the spares take
    /// over, and a leaf that signs twice gives the key away. A BFT echo
    /// domain counts votes by the same kind of key, so its validators bring
    /// keys of their own as well. The transactions that register a key later
    /// hold the same rule.
    fn refuse_shared_signers(
        &self,
        lanes: &[&crate::consensus::ldf::lanes::LaneSet],
    ) -> Result<(), String> {
        let mut signers: Vec<(crate::consensus::ldf::sig::LaneKey, Address)> = lanes
            .iter()
            .flat_map(|lane| lane.members.values())
            .flat_map(|member| member.keys().map(|key| (key.clone(), Address(member.id))))
            .collect();
        for record in self
            .bootstrap_domains
            .iter()
            .flat_map(|domain| &domain.bft_validator_keys)
        {
            let entry = record.entry()?;
            let key = crate::consensus::ldf::sig::LaneKey::from_bytes(&entry.lane_key)
                .map_err(|e| format!("BFT validator {}: {e:?}", entry.address))?;
            signers.push((key, entry.address));
        }
        for (at, (key, holder)) in signers.iter().enumerate() {
            let earlier = signers.iter().take(at);
            if let Some((_, first)) = earlier.rev().find(|(other, _)| other.same_signer(key)) {
                return Err(format!("{first} and {holder} name one signing key"));
            }
        }
        Ok(())
    }

    /// The heir and the Ed25519 cutoffs a public network must name.
    fn validate_heir_and_cutoffs(&self, network: Network) -> Result<(), String> {
        let heir = self.heir.as_ref().ok_or_else(|| {
            format!("{network} genesis names no heir; a lane melts only by a witnessed leak")
        })?;
        heir.validate(network)
            .map_err(|e| format!("{network} genesis heir: {e}"))?;
        for &domain in &heir.heir_order {
            if !self.bootstrap_domains.iter().any(|d| d.id == domain) {
                return Err(format!(
                    "{network} genesis heir domain {domain} is not seeded by the genesis"
                ));
            }
        }
        let cutoffs = self
            .protocol_cutoffs
            .ok_or_else(|| format!("{network} genesis names no Ed25519 cutoff heights"))?;
        cutoffs
            .validate(self.timestamp, self.ldf_params().slot_secs)
            .map_err(|e| format!("{network} genesis cutoffs: {e}"))
    }

    /// The launch echo domains: a `PoW` domain, a BFT domain with at least
    /// four validators and a `PoA` domain with at least four authorities
    /// (3f+1 each), every set unique and every member named with its keys.
    ///
    /// The keys are what makes the domain work: the hub takes only the
    /// post-quantum proof forms on a public network, and those are checked
    /// against a set hash over the keys. A set of bare addresses registers a
    /// domain that can never finalize a block, so no echo would ever raise a
    /// grade and every exit that waits for one would stay closed.
    fn validate_launch_domains(&self, network: Network) -> Result<(), String> {
        const MIN_DOMAIN_SET: usize = 4;
        if !self.bootstrap_domains.iter().any(|d| d.kind == "pow") {
            return Err(format!("{network} genesis requires a PoW echo domain"));
        }
        // Only a genesis-seeded id echoes (`is_genesis_echo_domain`): an echo
        // domain at any other id would never raise a grade.
        if let Some(domain) = self.bootstrap_domains.iter().find(|d| {
            matches!(d.kind.as_str(), "pow" | "bft" | "poa")
                && !crate::settlement::hub_echo::is_genesis_echo_domain(d.id)
        }) {
            return Err(format!(
                "{network} echo domain {} ({}) is not at an id only genesis seeds (1 to 7)",
                domain.id, domain.kind
            ));
        }
        let unique = |set: &[String], what: &str, id: u32| -> Result<usize, String> {
            let mut seen = std::collections::BTreeSet::new();
            for entry in set {
                let address = Address::from_hex(entry)
                    .map_err(|e| format!("Invalid {what} '{entry}' in domain {id}: {e}"))?;
                if address == Address::zero() || !seen.insert(address) {
                    return Err(format!(
                        "{what} {address} in domain {id} is zero or repeated"
                    ));
                }
            }
            Ok(seen.len())
        };
        let bft = self
            .bootstrap_domains
            .iter()
            .find(|d| d.kind == "bft")
            .ok_or_else(|| format!("{network} genesis requires a BFT echo domain"))?;
        let bft_count = unique(&bft.bft_validators, "BFT validator", bft.id)?;
        if bft_count < MIN_DOMAIN_SET {
            return Err(format!(
                "{network} BFT domain {} names {bft_count} validators; it needs at least {MIN_DOMAIN_SET}",
                bft.id
            ));
        }
        let most = *crate::domain::quorum_keys::VALIDATOR_SET_SIZES.end();
        if bft_count > most {
            return Err(format!(
                "{network} BFT domain {} names {bft_count} validators; a proof of more than {most} does not fit a transaction",
                bft.id
            ));
        }
        if bft.bft_validator_keys.len() != bft_count {
            return Err(format!(
                "{network} BFT domain {} names {bft_count} validators and {} key records; every validator needs one",
                bft.id,
                bft.bft_validator_keys.len()
            ));
        }
        for record in &bft.bft_validator_keys {
            record
                .verified_entry(self.chain_id, true)
                .map_err(|e| format!("{network} domain {}: {e}", bft.id))?;
        }
        let poa = self
            .bootstrap_domains
            .iter()
            .find(|d| d.kind == "poa")
            .ok_or_else(|| format!("{network} genesis requires a PoA echo domain"))?;
        let poa_set: Vec<String> = if poa.poa_authorities.is_empty() {
            self.poa_authorities.iter().map(Address::to_hex).collect()
        } else {
            poa.poa_authorities.clone()
        };
        let poa_count = unique(&poa_set, "PoA authority", poa.id)?;
        if poa_count < MIN_DOMAIN_SET {
            return Err(format!(
                "{network} PoA domain {} names {poa_count} authorities; it needs at least {MIN_DOMAIN_SET}",
                poa.id
            ));
        }
        let most = *crate::domain::quorum_keys::AUTHORITY_SET_SIZES.end();
        if poa_count > most {
            return Err(format!(
                "{network} PoA domain {} names {poa_count} authorities; a proof of more than {most} does not fit a transaction",
                poa.id
            ));
        }
        if poa.poa_authority_keys.len() != poa_count {
            return Err(format!(
                "{network} PoA domain {} names {poa_count} authorities and {} authority keys; every authority needs one",
                poa.id,
                poa.poa_authority_keys.len()
            ));
        }
        // The seeded sets are the ones the keys derive.
        self.bootstrap_consensus_domains().map(|_| ())
    }

    fn validate_mainnet_pow_parameters(&self) -> Result<(), String> {
        let pow_domains: Vec<&BootstrapDomainConfig> = self
            .bootstrap_domains
            .iter()
            .filter(|domain| domain.kind == "pow")
            .collect();
        for domain in pow_domains {
            if domain.bridge_enabled && domain.min_confirmations == 0 {
                return Err(format!(
                    "Mainnet bridge-enabled PoW domain {} requires min_confirmations >= 1",
                    domain.id
                ));
            }
        }
        Ok(())
    }

    fn validate_mainnet_poa_authorities(&self) -> Result<(), String> {
        let poa_domains: Vec<&BootstrapDomainConfig> = self
            .bootstrap_domains
            .iter()
            .filter(|domain| domain.kind == "poa")
            .collect();
        if poa_domains.is_empty() {
            return Err("Mainnet genesis requires an Enterprise PoA bootstrap domain".into());
        }

        for domain in poa_domains {
            if domain.poa_authorities.is_empty() {
                return Err(format!(
                    "Mainnet PoA domain {} requires ceremony-provided authority addresses",
                    domain.id
                ));
            }
            let mut unique = std::collections::BTreeSet::new();
            for authority in &domain.poa_authorities {
                let address = Address::from_hex(authority).map_err(|error| {
                    format!(
                        "Invalid PoA authority '{}' in bootstrap domain {}: {}",
                        authority, domain.id, error
                    )
                })?;
                if address == Address::zero()
                    || address.as_bytes().starts_with(&[0u8; 30])
                    || address.as_bytes().starts_with(&[0xB0, 0xD0])
                {
                    return Err(format!(
                        "Mainnet PoA authority {} in domain {} is a placeholder or reserved marker",
                        address, domain.id
                    ));
                }
                if !unique.insert(address) {
                    return Err(format!(
                        "Mainnet PoA domain {} contains duplicate authority {}",
                        domain.id, address
                    ));
                }
            }
            if !self.poa_authorities.is_empty() {
                let declared: std::collections::BTreeSet<Address> =
                    self.poa_authorities.iter().copied().collect();
                if declared != unique {
                    return Err(format!(
                        "Mainnet PoA domain {} authorities disagree with top-level poa_authorities",
                        domain.id
                    ));
                }
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn build_genesis_block(&self) -> Block {
        let genesis_tx = Transaction::genesis();
        let mut genesis_state = self.build_state();

        let validator_set_hash = genesis_state
            .consensus_validator_set_hash(self.chain_id)
            .unwrap_or_else(|_| "INVALID_CONSENSUS_VALIDATOR_SET".to_string());

        let mut block = Block {
            index: 0,
            timestamp: self.timestamp,
            previous_hash: "0".repeat(64),
            hash: String::new(),
            transactions: vec![genesis_tx],
            nonce: 0,
            producer: None,
            signature: None,
            seal: Vec::new(),
            chain_id: self.chain_id,
            slashing_evidence: None,
            slashing_reports: None,
            state_root: genesis_state.calculate_state_root(),
            tx_root: "0".repeat(64),
            epoch: 0,
            slot: 0,
            domain_digest: Vec::new(),
            domain_witness: Vec::new(),
            hcle_reveal: [0u8; 32],
            validator_set_hash,
            shards_root: None,
            witness_root: None,
            annex_root: None,
            seat_participation: None,
            proposal_commit: [0; 32],
            parent_lock_hash: [0; 32],
            ladder_index: 0,
            ladder_value: [0; 32],
            lane_flags: crate::consensus::ldf::lock::LaneFlags::positional(0, self.chain_id),
            hub_echo: None,
            next_validator_set_hash: None,
            next_lane_set_root: None,
            parent_lock: None,
            frame_hash: crate::aggregation::chain::genesis_commitment(
                &self.aggregation_or_default(),
                self.chain_id,
            ),
            claim_frame: None,
            ldf_certificate_digest: None,
            lanes: None,
            ldf_certificate: None,
            lane_section: None,
        };

        block.tx_root = block.calculate_tx_root();
        block.hash = block.calculate_hash();
        block
    }

    #[must_use]
    pub fn build_state(&self) -> AccountState {
        let mut state = AccountState::new();
        // The bridge economic guard's mode is chain state, committed through
        // the bridge root, and genesis decides it: strict on the public
        // chains (an inbound external domain carries no mint or unlock until
        // a ceiling is installed for it), permissive on a devnet. The guard's
        // constructor cannot know the chain, so a genesis that did not say so
        // left every public chain routing external flow with no ceiling.
        crate::cross_domain::bridge_tx::enable_chain_economic_guard_mode(&mut state, self.chain_id);
        // Fee rates and the unbonding window belong to genesis state, not a
        // node-local overlay, so every replay commits the same profile.
        state
            .registry
            .set_params(crate::registry::RegistryParams::for_chain(self.chain_id));
        state.bud.set_params(self.bud_params());
        if let Some(params) = self.ldf {
            // A set that does not stand is refused by
            // `validate_consensus_ceremony`; one that reaches this point
            // unchecked is not declared and the chain runs its profile.
            if let Err(e) = crate::consensus::ldf::params::LdfParams::declare(self.chain_id, params)
            {
                tracing::warn!("genesis LDF parameters not declared: {e}");
            }
        }
        // The heir and the cutoffs: refused by `validate_consensus_ceremony`
        // when they cannot stand; declared here so every path that applies a
        // block of this chain reads them.
        if let Some(heir) = &self.heir {
            if let Err(e) = crate::consensus::ldf::heir::declare_heir(self.chain_id, heir) {
                tracing::warn!("genesis heir not declared: {e}");
            }
        }
        if let Some(cutoffs) = &self.protocol_cutoffs {
            if let Err(e) = crate::consensus::ldf::heir::declare_cutoffs(self.chain_id, cutoffs) {
                tracing::warn!("genesis protocol cutoffs not declared: {e}");
            }
        }
        state.base_fee = self.base_fee;
        // `block_reward` now lives under `state.tokenomics` (tokenomics
        // Refactor). The top-level `state.block_reward` field was removed.
        state.tokenomics.block_reward = self.block_reward;
        state
            .execution_state
            .set_storage_deposit_rate(u128::from(self.uel_storage_deposit_attos_per_byte));

        for (address, amount) in &self.allocations {
            state.add_balance(address, *amount);
        }
        let _ = state
            .bns_registry
            .set_primary_sellers(self.bns_primary_sellers.iter().copied());
        let _ = state
            .bns_registry
            .set_reserved_labels(self.bns_reserved_labels.iter().cloned());

        let validator_stake = self.validator_stake();
        for validator in &self.validators {
            state.add_validator(*validator, validator_stake);
            if let Some(entry) = state.get_validator_mut(validator) {
                // Address-only legacy genesis entries are bonded but cannot
                // Enter PoS/finality until RegisterConsensusKeys is applied.
                entry.active = false;
                if let Some(keys) = self
                    .validator_consensus_keys
                    .iter()
                    .find(|keys| keys.validator == *validator)
                {
                    if keys
                        .registration
                        .validate(*validator, self.chain_id)
                        .is_ok()
                    {
                        entry.bls_public_key = keys.registration.bls_public_key.clone();
                        entry.pop_signature = keys.registration.pop_signature.clone();
                        entry.lane_key = keys.registration.lane_key.clone();
                        // A genesis validator's HCLE chain is active from
                        // the first block: there is no earlier block for a
                        // registration to wait on.
                        entry.hcle =
                            crate::consensus::hash_chain_election::HcleRegistration::genesis(
                                validator.0,
                                keys.registration.hcle_commitment,
                                keys.registration.hcle_length,
                            )
                            .ok();
                        entry.active = entry.stake >= validator_stake
                            && entry.is_consensus_ready()
                            && entry.verify_pop_is_valid(self.chain_id);
                        if let Some(peer) = keys.peer_key {
                            state.validator_directory.seat_genesis_full(
                                *validator,
                                keys.registration.bls_public_key.clone(),
                                keys.registration.pop_signature.clone(),
                                peer,
                            );
                        }
                    }
                }
            }
        }

        // The lane A standby keys of the keyed validators (an LMS key each,
        // the other hash family of lane A).
        for keys in &self.validator_consensus_keys {
            if !self.validators.contains(&keys.validator)
                || keys
                    .registration
                    .validate(keys.validator, self.chain_id)
                    .is_err()
            {
                continue;
            }
            if let Ok(Some(standby)) = keys.decode_standby() {
                state
                    .settlement
                    .ldf
                    .lane_a_standby
                    .insert(keys.validator.0, standby);
            }
        }

        // Seed the PoA onboarding trust root from the
        // ceremony-declared bootstrap PoA domain authorities when top-level
        // `poa_authorities` is empty, keeping `poa_authorities` as an explicit
        // override for custom chains that declare no bootstrap PoA domain.
        let declared: Vec<Address> = self.declared_poa_authorities();
        // Address-only PoA authorities: active stake-1 entries with
        // no consensus keys. Bootstrap-domain authorities must enter the same
        // consensus state as top-level authorities; otherwise a restart has
        // an authority hash but no producer set to replay against. On a
        // chain whose hub runs keyed validators the bootstrap-domain
        // authorities produce the PoA domain's blocks, not the hub's, and
        // stay out of the hub's validator set.
        for authority in &self.hub_poa_authorities() {
            state.ensure_validator(*authority, 1);
            if let Some(entry) = state.get_validator_mut(authority) {
                entry.active = true;
                entry.slashed = false;
            }
        }
        if let Some((admin, rest)) = declared.split_first() {
            // A bootstrap domain owns its own admission namespace. Domain 0 is
            // retained only for custom genesis configurations without a PoA
            // bootstrap record.
            let poa_domain = self
                .bootstrap_domains
                .iter()
                .find(|domain| domain.kind == "poa")
                .map_or(0, |domain| domain.id);
            const GENESIS_KYC_COMMITMENT: [u8; 32] = [0x01; 32];
            state.poa_onboarding.add_admin(poa_domain, *admin);
            for authority in std::iter::once(admin).chain(rest.iter()) {
                // Both steps cannot refuse on a fresh registry (a distinct
                // address, a non-zero commitment, a horizon at the ceiling);
                // a refusal here would leave the authority un-admitted and
                // the chain would fail closed at its first block.
                let _ = state.poa_onboarding.submit_application(
                    poa_domain,
                    *authority,
                    GENESIS_KYC_COMMITMENT,
                    0,
                );
                let _ = state.poa_onboarding.approve(
                    poa_domain,
                    *admin,
                    *authority,
                    0,
                    crate::registry::poa_onboarding::MAX_KYC_VALIDITY_HORIZON,
                );
            }
            state.refresh_poa_admissions(0);
        }

        // The work lane and both lanes of dual-lane finality. Genesis seats
        // them itself: lane A from the keyed validators, the committee drawn
        // from the genesis work members with no certificate yet behind it
        // (zero randomness, epoch 0), so the first block is locked and the
        // first checkpoint certified by the sets every node derives here.
        if !self.work_lane.is_empty() {
            let bond = u128::from(self.validator_stake());
            let lane_a = crate::consensus::ldf::lane_tx::derived_lane_a(&state);
            for member in &self.work_lane {
                // A member that does not decode, or would break the lanes'
                // disjointness, is refused by `validate_consensus_ceremony`;
                // an unchecked configuration simply leaves it out.
                if let Ok((key, head)) = member.decode() {
                    let seated = state.settlement.work_lane.register(
                        member.address.0,
                        bond,
                        key,
                        head,
                        0,
                        &lane_a,
                    );
                    if let (Ok(()), Ok(Some(standby))) = (seated, member.decode_standby()) {
                        if let Some(m) = state
                            .settlement
                            .work_lane
                            .members
                            .get_mut(&member.address.0)
                        {
                            m.standby = Some(standby);
                        }
                    }
                }
            }
            let params = crate::consensus::ldf::params::LdfParams::for_chain(self.chain_id);
            let lane_b = state.settlement.work_lane.lane_set();
            let seats =
                crate::consensus::ldf::lanes::select_committee(&lane_b, &[0; 32], 0, &params);
            let committee = crate::consensus::ldf::lanes::committee_set(&lane_b, &seats);
            state.settlement.ldf.rotate_lanes(lane_a, committee, seats);
        }

        // $BUD tokenomics: seed the distribution accounts and configure
        // The on-chain burn-reserve address + team vesting so the timed burn and
        // Vesting enforcement operate on the real chain state.
        if let Some(params) = &self.bud_tokenomics {
            // The tokenomics struct is the committed economic parameter set,
            // so it also decides `block_reward`; the top-level field only
            // serves chains without `bud_tokenomics`. A disagreement between
            // the two is rejected by `validate_consensus_ceremony`.
            state.tokenomics = *params;
            if let Some(addrs) = self.tokenomics_destinations() {
                // An unbalanced distribution is refused by
                // `validate_consensus_ceremony` before any chain is built on
                // this genesis; a configuration that reaches this point
                // unchecked seeds nothing rather than a wrong supply.
                if let Ok(allocations) = crate::tokenomics::genesis_allocations(params, &addrs) {
                    for (address, amount) in allocations {
                        state.add_balance(&address, amount);
                    }
                    // The genesis validators' stake comes out of the
                    // ecosystem share, so the genesis holds exactly the
                    // fixed supply (`validate_total_issuance` checks the
                    // share covers it).
                    let stake = self.genesis_stake_total();
                    if stake > 0 {
                        let ecosystem = state.get_or_create(&addrs.ecosystem);
                        ecosystem.balance = ecosystem.balance.saturating_sub(stake);
                        state.mark_dirty(&addrs.ecosystem);
                    }
                    // The validation reward pool also comes out of the
                    // ecosystem share, into the keyless pool account the
                    // epoch transition pays from.
                    let pool = self.genesis_reward_pool();
                    if pool > 0 {
                        let ecosystem = state.get_or_create(&addrs.ecosystem);
                        ecosystem.balance = ecosystem.balance.saturating_sub(pool);
                        state.mark_dirty(&addrs.ecosystem);
                        state.add_balance(
                            &crate::tokenomics::reward_pool::reward_pool_account(),
                            pool,
                        );
                    }
                    // The canary escrow also comes out of the ecosystem
                    // share; a credited claim is paid from it.
                    let escrow = self.genesis_canary_escrow();
                    if escrow > 0 {
                        let ecosystem = state.get_or_create(&addrs.ecosystem);
                        ecosystem.balance = ecosystem.balance.saturating_sub(escrow);
                        state.mark_dirty(&addrs.ecosystem);
                        state.add_balance(
                            &crate::security::quantum_canary::canary_escrow_address(),
                            escrow,
                        );
                        state
                            .settlement
                            .quantum
                            .set_bounty_atoms(self.canary_bounty_atoms);
                    }
                    state.burn_reserve_address = Some(addrs.burn_reserve);
                    state.team_vesting = Some((addrs.team, params.team_vesting(0)));
                }
            }
        }

        // The bootstrap consensus domains are genesis state, written into
        // the settlement registry here and nowhere else:
        // every node that builds this genesis holds the same domains,
        // and a restart replays them instead of rewriting their status. A PoA
        // domain with a ceremony authority set is ready at genesis; a PoA
        // domain without one starts frozen and opens only through governance,
        // in block. A configuration the bootstrap builder refuses is refused
        // at chain construction, before this state is used.
        if let Ok(domains) = self.bootstrap_consensus_domains() {
            for domain in domains {
                let id = domain.id;
                let poa = matches!(domain.kind, crate::domain::ConsensusKind::PoA);
                let poa_ready = poa && !declared.is_empty();
                if crate::settlement::domains::register_domain(&mut state, domain).is_ok()
                    && poa
                    && !poa_ready
                {
                    let _ = state
                        .settlement
                        .domains
                        .transition_status_checked(id, crate::domain::DomainStatus::Frozen);
                }
            }
        }

        // testnet item 8: the same answer genesis funded the pool with is the
        // one the epoch transition reads, recorded in consensus state so a
        // replay, a snapshot restore and a peer all gate identically.
        state.reward_pool_enabled = self.reward_pool_enabled();
        // The custodian directory starts from the genesis validators, so an
        // object registered in the first epoch already has holders to be
        // drawn from; every epoch boundary rebuilds it.
        let directory = state.bud_custody_directory();
        state.bud.set_directory(directory);
        state
    }

    /// The $BUD distribution destinations this genesis seeds. Development
    /// chains fall back to the reserved marker addresses. Mainnet accepts only
    /// ceremony-controlled addresses, so a mainnet genesis without them seeds
    /// no distribution at all instead of committing marker accounts into the
    /// state root.
    fn tokenomics_destinations(&self) -> Option<crate::tokenomics::TokenomicsAddresses> {
        if self.tokenomics_addresses.is_some() {
            return self.tokenomics_addresses;
        }
        if Network::from_chain_id(self.chain_id) == Some(Network::Mainnet) {
            return None;
        }
        Some(crate::tokenomics::TokenomicsAddresses::reserved())
    }

    /// The stake every genesis validator is bonded with.
    ///
    /// At least one whole BUD, the smallest bond `bud validator join` can
    /// express (`--stake-bud 1`). A seat bonded at the bare floor and a
    /// joiner bonded at one BUD are not peers: on the devnet the four seats
    /// held 1 000 atoms each against a joiner's 1 000 000, so once the joiner
    /// was eligible it owned 99.6% of the slot lottery, and the four founders
    /// (threshold 0.1% each) stopped producing. A seat is sized in the same
    /// unit the join path uses.
    fn validator_stake(&self) -> u64 {
        Network::from_chain_id(self.chain_id).map_or(1, |network| {
            network.min_stake().max(crate::tokenomics::bud(1))
        })
    }

    /// The validation reward pool the profile funds at genesis; 0 without one
    /// or with an invalid schedule.
    /// The balance the genesis moves into the canary escrow: one bounty per
    /// canary of the set.
    fn genesis_canary_escrow(&self) -> u64 {
        let canaries = crate::security::quantum_canary::CanaryId::ALL.len() as u64;
        self.canary_bounty_atoms.saturating_mul(canaries)
    }

    fn genesis_reward_pool(&self) -> u64 {
        if !self.reward_pool_enabled() {
            return 0;
        }
        crate::core::chain_config::reward_pool_for_chain_id(self.chain_id)
            .filter(|schedule| schedule.validate().is_ok())
            .map_or(0, |schedule| schedule.validation_reward_pool)
    }

    /// The stake every genesis validator (including 1-atom bootstrap `PoA`
    /// authorities not already in `validators`) is bonded with, summed.
    fn genesis_stake_total(&self) -> u64 {
        let base = u64::try_from(self.validators.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(self.validator_stake());
        let declared: Vec<Address> = self.hub_poa_authorities();
        let mut seen: std::collections::BTreeSet<Address> =
            self.validators.iter().copied().collect();
        let mut extra_poa = 0u64;
        for authority in declared {
            if seen.insert(authority) {
                extra_poa = extra_poa.saturating_add(1);
            }
        }
        base.saturating_add(extra_poa)
            .saturating_add(self.genesis_work_bonds())
    }

    /// The `PoA` authorities genesis declares: the top-level list, else the
    /// bootstrap `PoA` domain's.
    fn declared_poa_authorities(&self) -> Vec<Address> {
        if self.poa_authorities.is_empty() {
            self.bootstrap_domains
                .iter()
                .find(|domain| domain.kind == "poa")
                .map(|domain| {
                    domain
                        .poa_authorities
                        .iter()
                        .filter_map(|authority| Address::from_hex(authority).ok())
                        .collect()
                })
                .unwrap_or_default()
        } else {
            self.poa_authorities.clone()
        }
    }

    /// The declared `PoA` authorities that genesis seats in the hub's own
    /// validator set: the top-level list always, the bootstrap domain's
    /// only on a chain without keyed validators (a `PoA` hub).
    fn hub_poa_authorities(&self) -> Vec<Address> {
        if self.poa_authorities.is_empty() && !self.validator_consensus_keys.is_empty() {
            Vec::new()
        } else {
            self.declared_poa_authorities()
        }
    }

    /// The bonds of the genesis work members, summed: each is bonded with
    /// the genesis validator stake.
    #[must_use]
    pub fn genesis_work_bonds(&self) -> u64 {
        u64::try_from(self.work_lane.len())
            .unwrap_or(u64::MAX)
            .saturating_mul(self.validator_stake())
    }
}

fn address(byte: u8) -> Address {
    Address::from([byte; 32])
}

// === MAINNET GENESIS ===

/// The storage set a network template writes into its genesis file: the
/// public testnet numbers on the network's own epoch length. The file, not
/// the binary, is what a node reads; the template only seeds it.
fn network_bud_params(network: Network) -> crate::bud::params::BudParams {
    let chain_id = network.chain_id().value();
    let mut params = crate::bud::params::BudParams::NEW_CHAIN.with_epoch_secs(
        crate::core::chain_config::epoch_seconds_for_chain_id(chain_id),
    );
    // Every lane says one word an hour, so a chain sells as many lanes as
    // its blocks of an hour carry words. The numbers above are of a 3 second
    // slot; a slower chain has fewer blocks.
    let words = crate::bud::lane::WORD_BUDGET_BYTES as u64 / crate::bud::lane::WORD_BYTES as u64;
    let slot_ms = crate::core::chain_config::slot_ms_for_chain_id(chain_id).max(1);
    params.tickets.lane_places = params
        .tickets
        .lane_places
        .min(words * (3_600_000 / slot_ms));
    params
}

/// Mainnet genesis configuration.
///
/// Key characteristics:
/// - **Timestamp: TBD** - set to 0, actual launch timestamp configured separately
/// - **Ceremony bootstrap** - at least four keyed validators at genesis;
///   Permissionless onboarding follows
/// - **Full $BUD tokenomics** - 100M fixed supply, 6 decimals, 2 burn mechanisms
///
/// Token distribution (100M total, 6 decimals = 10^14 base units):
/// - 10M Community (dev + users)
/// - 10M Liquidity (DEX provisioning)
/// - 20M Ecosystem (grants, incentives)
/// - 20M Team (1-year cliff, 4-year linear vesting)
/// - 40M Burn Reserve (10% annual burn)
///
/// Economics:
/// - Block reward: 50 BUD
/// - Validator APY: 5%
/// - Metabolic burn: 1% of tx fees
///
/// This template is exposed for `examples/print_genesis_hash.rs`.
#[must_use]
pub fn mainnet_genesis() -> GenesisConfig {
    let tokenomics = mainnet_tokenomics();
    mainnet_genesis_with(tokenomics)
}

/// The mainnet economic parameters: the 100M fixed-supply distribution, the
/// burns, the team schedule and the reward settings on the mainnet calendar.
#[must_use]
const fn mainnet_tokenomics() -> crate::tokenomics::TokenomicsParams {
    use crate::core::chain_config::FIXED_POINT_SCALE;
    use crate::tokenomics::bud;

    // Full tokenomics params - 100M fixed supply
    crate::tokenomics::TokenomicsParams {
        community: bud(10_000_000),    // 10M - community/dev
        liquidity: bud(10_000_000),    // 10M - liquidity provisioning
        ecosystem: bud(20_000_000),    // 20M - ecosystem growth
        team: bud(20_000_000),         // 20M - team (vesting)
        burn_reserve: bud(40_000_000), // 40M - burn reserve

        // 10% annual burn of reserve (~10 years to burn 40M)
        epochs_per_year: 52560, // 1 year: 6s slot × 100 slots/epoch
        annual_burn_ratio_fixed: FIXED_POINT_SCALE / 10,

        // Team vesting: 1-year cliff + 4-year linear
        team_cliff_epochs: 52560,    // 1 year cliff
        team_vesting_epochs: 210240, // 4 years linear

        // 1% metabolic burn (symbolic, tunable)
        tx_fee_burn_ratio_fixed: FIXED_POINT_SCALE / 100,

        // Block emission: 50 BUD per block
        block_reward: 50,

        // Stake yield: 5% APY
        validator_annual_yield_ratio_fixed: (FIXED_POINT_SCALE * 5) / 100,
        // The tokenomics epoch is the consensus epoch: 6 s slots, 100 slots,
        // 600 s, so `epochs_per_year` (52 560) is a calendar year.
        slot_duration_secs: 6,
        epoch_length_slots: 100,
    }
}

fn mainnet_genesis_with(tokenomics: crate::tokenomics::TokenomicsParams) -> GenesisConfig {
    GenesisConfig {
        chain_id: Network::Mainnet.chain_id().value(),

        // TBD: Actual launch timestamp configured at deployment time
        // Set to 0 until launch date is determined
        timestamp: 0,

        // Ceremony template: operators must populate at least four validators
        // And matching validator_consensus_keys before mainnet startup.
        validators: vec![],
        validator_consensus_keys: vec![],

        // Token allocations handled by tokenomics (bud_tokenomics field)
        allocations: vec![],

        block_reward: 50,
        base_fee: Network::Mainnet.gas_schedule().base_fee,
        gas_schedule: Network::Mainnet.gas_schedule(),

        // Full tokenomics active
        bud_tokenomics: Some(tokenomics),
        tokenomics_addresses: None,

        // 4 domain bootstrap (PoW/PoS/BFT/PoA).
        // PoA: placeholder authorities (the launch ceremony turns these into
        // real addresses).
        bootstrap_domains: BootstrapDomainConfig::mainnet_defaults(),
        poa_authorities: Vec::new(),
        // mainnet: no pool until Ayaz fixes the schedule. The flag is
        // written rather than left to default so the ceremony file states the
        // decision, and a mainnet genesis asking for the pool is refused by
        // `validate_reward_pool_flag` instead of quietly minting nothing.
        reward_pool: Some(GenesisRewardPool::disabled()),
        aggregation: None,
        ldf: None,
        bud: Some(network_bud_params(Network::Mainnet)),
        bns_primary_sellers: default_bns_primary_sellers(),
        bns_reserved_labels: default_bns_reserved_labels(),
        uel_storage_deposit_attos_per_byte: UEL_STORAGE_DEPOSIT_ATTOS_PER_BYTE,
        work_lane: Vec::new(),
        // The ceremony writes the anchor log's address and recomputes the
        // cutoffs from the launch timestamp.
        heir: crate::consensus::ldf::heir::HeirConfig::template(Network::Mainnet),
        protocol_cutoffs: Some(crate::consensus::ldf::heir::ProtocolCutoffs::latest(
            0,
            crate::consensus::ldf::params::LdfParams::mainnet().slot_secs,
        )),
        canary_bounty_atoms: MAINNET_CANARY_BOUNTY_ATOMS,
    }
}

/// The testnet ceremony template.
///
/// The testnet is the mainnet rehearsal: the same 100M distribution, the
/// same validator ceremony (at least four validators with complete consensus
/// keys, `validate_consensus_ceremony`), on the testnet calendar (3 s slots,
/// 50-slot epochs). The template holds no validator and no destination: the
/// ceremony (`cargo run --manifest-path xtask/tools/Cargo.toml --
/// testnet-genesis`) fills both from the operators' public records and
/// writes the launch file. A node refuses the template itself, which has no
/// validators.
///
/// This template is exposed for `examples/print_genesis_hash.rs`.
#[must_use]
pub fn testnet_genesis() -> GenesisConfig {
    let tokenomics = testnet_tokenomics();
    GenesisConfig {
        chain_id: Network::Testnet.chain_id().value(),
        allocations: vec![],
        validators: vec![],
        validator_consensus_keys: vec![],
        block_reward: tokenomics.block_reward,
        base_fee: Network::Testnet.gas_schedule().base_fee,
        gas_schedule: Network::Testnet.gas_schedule(),
        timestamp: 1_735_689_600_000,
        bud_tokenomics: Some(tokenomics),
        tokenomics_addresses: None,
        bootstrap_domains: BootstrapDomainConfig::testnet_defaults(),
        poa_authorities: Vec::new(),
        // testnet: the reward pool is on, and genesis says so.
        reward_pool: Some(GenesisRewardPool::enabled()),
        aggregation: None,
        ldf: None,
        bud: Some(network_bud_params(Network::Testnet)),
        bns_primary_sellers: default_bns_primary_sellers(),
        bns_reserved_labels: default_bns_reserved_labels(),
        uel_storage_deposit_attos_per_byte: UEL_STORAGE_DEPOSIT_ATTOS_PER_BYTE,
        work_lane: Vec::new(),
        heir: crate::consensus::ldf::heir::HeirConfig::template(Network::Testnet),
        protocol_cutoffs: Some(crate::consensus::ldf::heir::ProtocolCutoffs::latest(
            1_735_689_600_000,
            crate::consensus::ldf::params::LdfParams::testnet().slot_secs,
        )),
        canary_bounty_atoms: 0,
    }
}

/// The mainnet distribution on the testnet calendar: 3 s slots and 50-slot
/// epochs make a 150 s epoch, so 210 240 epochs are a calendar year. Testnet
/// block emission remains disabled; the compatibility field is zero.
/// TESTNET-DEFAULT: every economic value equals the mainnet template's.
#[must_use]
const fn testnet_tokenomics() -> crate::tokenomics::TokenomicsParams {
    const EPOCHS_PER_YEAR: u64 = 210_240;
    let mut params = mainnet_tokenomics();
    params.epochs_per_year = EPOCHS_PER_YEAR;
    params.team_cliff_epochs = EPOCHS_PER_YEAR;
    params.team_vesting_epochs = EPOCHS_PER_YEAR.saturating_mul(4);
    params.slot_duration_secs = 3;
    params.epoch_length_slots = 50;
    // TESTNET-DEFAULT: block execution does not mint emission; the field is
    // retained only for snapshot/wire compatibility and must not advertise a
    // live reward on the testnet template.
    params.block_reward = 0;
    params
}

/// This template is exposed for `examples/print_genesis_hash.rs`.
#[must_use]
pub fn devnet_genesis() -> GenesisConfig {
    GenesisConfig {
        chain_id: Network::Devnet.chain_id().value(),
        allocations: vec![(address(0x01), GENESIS_ALLOCATION)],
        validators: vec![address(0x02)],
        validator_consensus_keys: vec![],
        block_reward: BLOCK_REWARD,
        base_fee: Network::Devnet.gas_schedule().base_fee,
        gas_schedule: Network::Devnet.gas_schedule(),
        timestamp: GENESIS_TIMESTAMP,
        bud_tokenomics: None,
        tokenomics_addresses: None,
        bootstrap_domains: vec![],
        poa_authorities: Vec::new(),
        // devnet: no distribution to fund a pool from.
        reward_pool: Some(GenesisRewardPool::disabled()),
        aggregation: None,
        ldf: None,
        bud: Some(network_bud_params(Network::Devnet)),
        bns_primary_sellers: default_bns_primary_sellers(),
        bns_reserved_labels: default_bns_reserved_labels(),
        uel_storage_deposit_attos_per_byte: 0,
        heir: None,
        protocol_cutoffs: None,
        canary_bounty_atoms: 0,
        work_lane: Vec::new(),
    }
}

#[cfg(test)]
impl GenesisConfig {
    /// Enable $BUD tokenomics for this genesis: the $BUD distribution
    /// Accounts are seeded and the burn-reserve address + team vesting are
    /// Configured on the resulting state. Uses reserved tokenomics addresses.
    /// Default genesis is unchanged unless this is explicitly called.
    #[must_use]
    pub(crate) fn with_bud_tokenomics(mut self) -> Self {
        self.bud_tokenomics = Some(crate::tokenomics::TokenomicsParams::default());
        self
    }

    #[must_use]
    pub(crate) fn with_validator(mut self, address: Address) -> Self {
        self.validators.push(address);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainnet_economic_year_matches_canonical_slot_epoch_schedule() {
        let genesis = mainnet_genesis();
        let tokenomics = genesis.bud_tokenomics.unwrap();
        let params = Network::Mainnet.consensus_params();
        let seconds_per_year = tokenomics
            .epochs_per_year
            .checked_mul(params.epoch_len)
            .and_then(|slots| slots.checked_mul(params.slot_ms / 1_000))
            .unwrap();
        assert_eq!(seconds_per_year, 365 * 24 * 60 * 60);
        assert_eq!(tokenomics.team_cliff_epochs, tokenomics.epochs_per_year);
        assert_eq!(
            tokenomics.team_vesting_epochs,
            tokenomics.epochs_per_year * 4
        );
    }

    fn ceremony_tokenomics_addresses() -> crate::tokenomics::TokenomicsAddresses {
        crate::tokenomics::TokenomicsAddresses {
            community: address(10),
            liquidity: address(11),
            ecosystem: address(12),
            team: address(13),
            burn_reserve: address(14),
        }
    }

    fn set_valid_poa_authorities(config: &mut GenesisConfig) {
        for domain in &mut config.bootstrap_domains {
            if domain.kind == "poa" {
                domain.poa_authorities = vec![
                    address(0x91).to_hex(),
                    address(0x92).to_hex(),
                    address(0x93).to_hex(),
                ];
            }
        }
    }

    #[test]
    fn a_launch_echo_domain_must_sit_at_an_id_only_genesis_seeds() {
        let mut config = testnet_genesis();
        crate::chain::genesis_ceremony::fixtures::seat_echo_domains(
            &mut config,
            crate::chain::genesis_ceremony::fixtures::echo_domains(
                Network::Testnet.chain_id().value(),
            ),
        )
        .expect("the echo domains take their signers");
        assert_eq!(config.validate_launch_domains(Network::Testnet), Ok(()));
        for kind in ["pow", "bft", "poa"] {
            let mut moved = config.clone();
            for domain in &mut moved.bootstrap_domains {
                if domain.kind == kind {
                    domain.id = 9;
                }
            }
            let refusal = moved
                .validate_launch_domains(Network::Testnet)
                .expect_err("an echo domain off the genesis ids is refused");
            assert!(refusal.contains("only genesis seeds"), "{kind}: {refusal}");
        }
    }

    #[test]
    fn a_launch_genesis_that_names_its_echo_signers_without_keys_is_refused() {
        use crate::chain::genesis_ceremony::fixtures::{self, seat_echo_domains};
        use crate::consensus::ldf::sig::BudlRow;
        use crate::domain::quorum_keys::generate_bft;
        let chain = Network::Testnet.chain_id().value();
        let mut genesis = testnet_genesis();
        seat_echo_domains(&mut genesis, fixtures::echo_domains(chain)).expect("seats");
        assert_eq!(genesis.validate_launch_domains(Network::Testnet), Ok(()));

        for kind in ["poa", "bft"] {
            let mut bare = genesis.clone();
            for domain in &mut bare.bootstrap_domains {
                if domain.kind == kind {
                    domain.poa_authority_keys.clear();
                    domain.bft_validator_keys.clear();
                }
            }
            let refusal = bare
                .validate_launch_domains(Network::Testnet)
                .expect_err("a set of bare addresses can never finalize");
            assert!(refusal.contains("needs one"), "{kind}: {refusal}");
        }

        // A set whose proof is larger than a transaction finalizes nothing.
        for (kind, members) in [("poa", 17u8), ("bft", 49)] {
            let mut crowded = genesis.clone();
            for domain in &mut crowded.bootstrap_domains {
                let set: Vec<String> = (1..=members)
                    .map(|b| Address::from([b; 32]).to_hex())
                    .collect();
                match (kind, domain.kind.as_str()) {
                    ("poa", "poa") => domain.poa_authorities = set,
                    ("bft", "bft") => domain.bft_validators = set,
                    _ => {}
                }
            }
            let refusal = crowded
                .validate_launch_domains(Network::Testnet)
                .expect_err("the set is too large");
            assert!(refusal.contains("does not fit"), "{kind}: {refusal}");
        }

        // A key record of somebody the address list does not name.
        let mut foreign = genesis.clone();
        for domain in &mut foreign.bootstrap_domains {
            if domain.kind == "poa" {
                domain.poa_authorities[0] = Address::from([0x99; 32]).to_hex();
            }
        }
        assert!(foreign
            .validate_launch_domains(Network::Testnet)
            .expect_err("the lists disagree")
            .contains("by address and another by key"));

        // Proofs of possession made for another chain, and test lane keys.
        let mut other_chain = fixtures::echo_domains(chain + 1);
        assert!(seat_echo_domains(&mut testnet_genesis(), other_chain.clone()).is_err());
        other_chain.chain_id = chain;
        let mut replayed = testnet_genesis();
        seat_echo_domains(&mut replayed, other_chain).expect("seats");
        assert!(replayed
            .validate_launch_domains(Network::Testnet)
            .expect_err("a proof of possession for another chain")
            .contains("proof of possession"));
        let mut test_keys = genesis;
        let weak = generate_bft(4, chain, BudlRow::TestFast, 0).expect("keys");
        seat_echo_domains(&mut test_keys, weak.record).expect("seats");
        let refusal = test_keys
            .validate_launch_domains(Network::Testnet)
            .expect_err("a test lane key");
        assert!(refusal.contains("the production row"), "{refusal}");
    }

    /// A mainnet genesis refuses a zero canary bounty; the bounty it names
    /// moves out of the ecosystem share into the canary escrow, so the
    /// genesis still holds exactly the fixed supply.
    #[test]
    fn mainnet_genesis_rejects_zero_bounty() {
        let mut zero = mainnet_genesis();
        zero.canary_bounty_atoms = 0;
        let error = zero
            .validate_consensus_ceremony(Network::Mainnet)
            .expect_err("a zero bounty is refused on mainnet");
        assert!(error.contains("zero bounty"), "{error}");

        let mut funded = mainnet_genesis();
        assert_eq!(funded.canary_bounty_atoms, MAINNET_CANARY_BOUNTY_ATOMS);
        if let Err(error) = funded.validate_consensus_ceremony(Network::Mainnet) {
            assert!(!error.contains("bounty"), "{error}");
        }
        funded.tokenomics_addresses = Some(ceremony_tokenomics_addresses());
        assert!(funded.validate_total_issuance().is_ok());
        let state = funded.build_state();
        let escrow = crate::security::quantum_canary::canary_escrow_address();
        let canaries = crate::security::quantum_canary::CanaryId::ALL.len() as u64;
        assert_eq!(
            state.get_balance(&escrow),
            MAINNET_CANARY_BOUNTY_ATOMS * canaries
        );
        assert_eq!(
            state.settlement.quantum.bounty_atoms(),
            MAINNET_CANARY_BOUNTY_ATOMS
        );

        // A devnet genesis keeps no bounty and no escrow.
        let devnet = devnet_genesis();
        assert_eq!(devnet.canary_bounty_atoms, 0);
        assert_eq!(devnet.build_state().get_balance(&escrow), 0);
    }

    #[test]
    fn mainnet_ceremony_rejects_missing_reserved_or_duplicate_tokenomics_addresses() {
        let missing = mainnet_genesis();
        assert!(missing
            .validate_consensus_ceremony(Network::Mainnet)
            .unwrap_err()
            .contains("ceremony-controlled tokenomics addresses"));

        let mut reserved = mainnet_genesis();
        reserved.tokenomics_addresses = Some(crate::tokenomics::TokenomicsAddresses::reserved());
        assert!(reserved
            .validate_consensus_ceremony(Network::Mainnet)
            .unwrap_err()
            .contains("unique non-reserved"));

        let mut duplicate = mainnet_genesis();
        let mut duplicate_addresses = ceremony_tokenomics_addresses();
        duplicate_addresses.team = duplicate_addresses.community;
        duplicate.tokenomics_addresses = Some(duplicate_addresses);
        assert!(duplicate
            .validate_consensus_ceremony(Network::Mainnet)
            .unwrap_err()
            .contains("unique non-reserved"));
    }

    #[test]
    fn mainnet_state_never_seeds_reserved_marker_addresses() {
        let reserved = crate::tokenomics::TokenomicsAddresses::reserved();

        // The template has no ceremony addresses: nothing is credited and the
        // marker accounts stay out of the state root.
        let template = mainnet_genesis();
        let state = template.build_state();
        assert_eq!(state.get_balance(&reserved.community), 0);
        assert_eq!(state.get_balance(&reserved.burn_reserve), 0);
        assert_eq!(state.burn_reserve_address, None);
        assert!(state.team_vesting.is_none());
        assert_eq!(state.circulating_supply(), 0);
        assert_eq!(
            state.tokenomics,
            template
                .bud_tokenomics
                .expect("mainnet template tokenomics")
        );

        // Ceremony addresses are seeded exactly as configured.
        let mut ceremony = mainnet_genesis();
        let addresses = ceremony_tokenomics_addresses();
        ceremony.tokenomics_addresses = Some(addresses);
        let seeded = ceremony.build_state();
        assert_eq!(
            seeded.total_bud_committed(),
            u128::from(crate::tokenomics::BUD_TOTAL_SUPPLY)
        );
        assert_eq!(
            seeded.circulating_supply(),
            u128::from(crate::tokenomics::BUD_TOTAL_SUPPLY) - 3
        );
        assert_eq!(seeded.burn_reserve_address, Some(addresses.burn_reserve));
        assert_eq!(seeded.get_balance(&reserved.community), 0);

        // Development chains keep the reserved fallback.
        let devnet = GenesisConfig::new(Network::Devnet.chain_id().value()).with_bud_tokenomics();
        let dev_state = devnet.build_state();
        assert_eq!(dev_state.burn_reserve_address, Some(reserved.burn_reserve));
        assert_eq!(
            dev_state.circulating_supply(),
            u128::from(crate::tokenomics::BUD_TOTAL_SUPPLY)
        );
    }

    /// An unbalanced distribution is refused by the ceremony check and seeds
    /// nothing in `build_state`, so it can never become a chain with a
    /// supply other than the fixed one.
    #[test]
    fn an_unbalanced_tokenomics_is_refused_and_seeds_nothing() {
        let mut config = mainnet_genesis();
        config.tokenomics_addresses = Some(ceremony_tokenomics_addresses());
        let mut params = config.bud_tokenomics.expect("tokenomics");
        params.community += 1;
        config.bud_tokenomics = Some(params);
        let error = config
            .validate_tokenomics_supply()
            .expect_err("an unbalanced distribution must be refused");
        assert!(error.contains("not the fixed supply"), "{error}");
        assert!(config
            .validate_consensus_ceremony(Network::Mainnet)
            .is_err());
        assert_eq!(config.build_state().circulating_supply(), 0);
        assert_eq!(config.build_state().burn_reserve_address, None);
    }

    /// A ceremony whose plain allocations come on top of a balanced
    /// distribution mints more than the fixed supply and is refused.
    #[test]
    fn a_genesis_minting_above_the_fixed_supply_is_refused() {
        let mut config = mainnet_genesis();
        config.tokenomics_addresses = Some(ceremony_tokenomics_addresses());
        assert!(config.validate_total_issuance().is_ok());
        config.allocations.push((address(0x77), 1));
        let error = config
            .validate_total_issuance()
            .expect_err("an over-supply genesis must be refused");
        assert!(error.contains("above the fixed supply"), "{error}");
        assert!(config
            .validate_consensus_ceremony(Network::Mainnet)
            .is_err());
    }

    /// The supply audit reads every source in one total: plain allocations,
    /// the tokenomics categories, the genesis validator stake and the reward
    /// pool. Each part fitting the supply on its own is not the same as their
    /// sum fitting it.
    #[test]
    fn genesis_supply_audit_counts_every_source() {
        use crate::tokenomics::{bud, BUD_TOTAL_SUPPLY};

        // Every shipped profile keeps what genesis hands out inside the fixed
        // supply, whether it seeds a distribution or a plain allocation.
        let mut testnet = testnet_genesis();
        testnet.validators = vec![address(0x31), address(0x32)];
        let mut mainnet = mainnet_genesis();
        mainnet.tokenomics_addresses = Some(ceremony_tokenomics_addresses());
        for genesis in [testnet, mainnet, devnet_genesis()] {
            let state = genesis.build_state();
            let held = state.circulating_supply()
                + state.total_staked_supply()
                + state.total_unbonding_supply()
                + state.total_registry_role_bonded_supply();
            assert!(
                held <= u128::from(BUD_TOTAL_SUPPLY),
                "genesis seeds {held} base units, above the fixed supply"
            );
        }

        // The categories are the distribution, and the audit reads their sum
        // rather than trusting the rows one at a time.
        let params = testnet_genesis()
            .bud_tokenomics
            .expect("testnet tokenomics");
        assert_eq!(params.total(), BUD_TOTAL_SUPPLY);

        // Stake and pool both come out of the ecosystem share, so a genesis
        // whose share cannot cover them is refused even while every category
        // row is individually inside the supply.
        let mut tight = testnet_genesis();
        let mut params = tight.bud_tokenomics.expect("testnet tokenomics");
        let moved = params
            .ecosystem
            .checked_sub(bud(1))
            .expect("the ecosystem share is larger than one BUD");
        params.ecosystem = bud(1);
        params.community += moved;
        tight.bud_tokenomics = Some(params);
        assert_eq!(
            tight.bud_tokenomics.expect("tokenomics").total(),
            BUD_TOTAL_SUPPLY,
            "the distribution stays balanced"
        );
        let error = tight
            .validate_total_issuance()
            .expect_err("a pool the ecosystem share cannot cover is refused");
        assert!(error.contains("exceed the ecosystem share"), "{error}");

        // Without a distribution the stake belongs to no category, so it adds
        // to the total: the same allocation passes alone and fails once the
        // stake is counted with it.
        let mut plain = GenesisConfig::new(Network::Devnet.chain_id().value());
        plain.validators = vec![address(0x41), address(0x42)];
        let stake = plain.validator_stake();
        plain.allocations = vec![(address(0x43), BUD_TOTAL_SUPPLY)];
        let error = plain
            .validate_total_issuance()
            .expect_err("allocations plus stake exceed the fixed supply");
        assert!(error.contains("above the fixed supply"), "{error}");
        plain.allocations = vec![(address(0x43), BUD_TOTAL_SUPPLY - 2 * stake)];
        assert!(plain.validate_total_issuance().is_ok());
    }

    /// A team vesting shorter than its cliff is a cliff without a schedule:
    /// the ceremony refuses it instead of unlocking the allocation at once.
    #[test]
    fn a_team_vesting_shorter_than_its_cliff_is_refused() {
        let mut config = mainnet_genesis();
        config.tokenomics_addresses = Some(ceremony_tokenomics_addresses());
        let mut params = config.bud_tokenomics.expect("tokenomics");
        params.team_vesting_epochs = params.team_cliff_epochs - 1;
        config.bud_tokenomics = Some(params);
        let error = config
            .validate_tokenomics_supply()
            .expect_err("a vesting shorter than its cliff must be refused");
        assert!(error.contains("shorter than its cliff"), "{error}");
        assert!(config
            .validate_consensus_ceremony(Network::Mainnet)
            .is_err());

        // Zero duration is the no-schedule case and still unlocks at the
        // cliff, so it stays accepted.
        params.team_vesting_epochs = 0;
        config.bud_tokenomics = Some(params);
        assert!(config.validate_tokenomics_supply().is_ok());
    }

    /// A burn ratio above the fixed-point scale burns more than the
    /// fee. The executor then refuses every block that has a transaction.
    #[test]
    fn burn_ratio_above_the_scale_is_refused_at_genesis() {
        use crate::core::chain_config::FIXED_POINT_SCALE;
        let mut config = mainnet_genesis();
        config.tokenomics_addresses = Some(ceremony_tokenomics_addresses());
        let params = config.bud_tokenomics.expect("tokenomics");

        let mut fee_ratio = params;
        fee_ratio.tx_fee_burn_ratio_fixed = FIXED_POINT_SCALE + 1;
        config.bud_tokenomics = Some(fee_ratio);
        let error = config
            .validate_tokenomics_supply()
            .expect_err("a fee burn ratio above 100% must be refused");
        assert!(error.contains("tx_fee_burn_ratio_fixed"), "{error}");

        let mut annual_ratio = params;
        annual_ratio.annual_burn_ratio_fixed = FIXED_POINT_SCALE + 1;
        config.bud_tokenomics = Some(annual_ratio);
        let error = config
            .validate_tokenomics_supply()
            .expect_err("an annual burn ratio above 100% must be refused");
        assert!(error.contains("annual_burn_ratio_fixed"), "{error}");
    }

    /// Zero `epochs_per_year` cannot reach the burn or reward math: the
    /// ceremony refuses it at the genesis boundary.
    #[test]
    fn zero_epochs_per_year_is_refused_at_genesis() {
        let mut config = mainnet_genesis();
        config.tokenomics_addresses = Some(ceremony_tokenomics_addresses());
        let mut params = config.bud_tokenomics.expect("tokenomics");
        params.epochs_per_year = 0;
        config.bud_tokenomics = Some(params);
        let error = config
            .validate_tokenomics_supply()
            .expect_err("zero epochs_per_year must be refused");
        assert!(
            error.contains("epochs_per_year must be non-zero"),
            "{error}"
        );
        assert!(config
            .validate_consensus_ceremony(Network::Mainnet)
            .is_err());
    }

    #[test]
    fn ceremony_rejects_block_reward_disagreement() {
        let mut config = mainnet_genesis();
        config.tokenomics_addresses = Some(ceremony_tokenomics_addresses());
        config.block_reward = config.bud_tokenomics.expect("tokenomics").block_reward + 1;
        let error = config
            .validate_consensus_ceremony(Network::Mainnet)
            .unwrap_err();
        assert!(error.contains("disagrees with bud_tokenomics.block_reward"));

        // The committed value is the tokenomics one, never the stray field.
        assert_eq!(
            config.build_state().tokenomics.block_reward,
            config.bud_tokenomics.expect("tokenomics").block_reward
        );
    }

    #[test]
    fn mainnet_ceremony_rejects_placeholder_duplicate_or_malformed_poa_authorities() {
        let ceremony_addresses = ceremony_tokenomics_addresses();

        let mut placeholder = mainnet_genesis();
        placeholder.tokenomics_addresses = Some(ceremony_addresses);
        assert!(placeholder
            .validate_consensus_ceremony(Network::Mainnet)
            .unwrap_err()
            .contains("placeholder or reserved"));

        let mut duplicate = mainnet_genesis();
        duplicate.tokenomics_addresses = Some(ceremony_addresses);
        for domain in &mut duplicate.bootstrap_domains {
            if domain.kind == "poa" {
                domain.poa_authorities = vec![address(0x91).to_hex(), address(0x91).to_hex()];
            }
        }
        assert!(duplicate
            .validate_consensus_ceremony(Network::Mainnet)
            .unwrap_err()
            .contains("duplicate authority"));

        let mut malformed = mainnet_genesis();
        malformed.tokenomics_addresses = Some(ceremony_addresses);
        for domain in &mut malformed.bootstrap_domains {
            if domain.kind == "poa" {
                domain.poa_authorities = vec!["not-hex".into()];
            }
        }
        assert!(malformed
            .validate_consensus_ceremony(Network::Mainnet)
            .unwrap_err()
            .contains("Invalid PoA authority"));
    }

    #[test]
    fn mainnet_ceremony_rejects_empty_or_incomplete_validator_keys() {
        let ceremony_addresses = ceremony_tokenomics_addresses();
        let ledger = |config: &mut GenesisConfig| {
            let heir = config.heir.as_mut().expect("the template names an heir");
            heir.ledger_address = crate::chain::genesis_ceremony::fixtures::HEIR_LEDGER.into();
            let (period, root) = crate::chain::genesis_ceremony::fixtures::heir_checkpoint();
            let checkpoint = heir.checkpoint.as_mut().expect("the template names one");
            checkpoint.period = period;
            checkpoint.sync_committee_root = root;
        };
        let mut empty = mainnet_genesis();
        empty.tokenomics_addresses = Some(ceremony_addresses);
        set_valid_poa_authorities(&mut empty);
        ledger(&mut empty);
        let refusal = empty
            .validate_consensus_ceremony(Network::Mainnet)
            .unwrap_err();
        assert!(refusal.contains("at least four"), "{refusal}");

        let mut incomplete = mainnet_genesis();
        incomplete.tokenomics_addresses = Some(ceremony_addresses);
        set_valid_poa_authorities(&mut incomplete);
        ledger(&mut incomplete);
        incomplete.validators = vec![address(1), address(2), address(3), address(4)];
        assert!(incomplete
            .validate_consensus_ceremony(Network::Mainnet)
            .unwrap_err()
            .contains("complete consensus-key records"));
    }

    #[test]
    fn test_default_config() {
        let config = GenesisConfig::default();
        assert_eq!(config.chain_id, DEFAULT_CHAIN_ID);
        assert_eq!(config.block_reward, BLOCK_REWARD);
        assert_eq!(config.base_fee, BASE_FEE);
        assert_eq!(config.timestamp, GENESIS_TIMESTAMP);
    }

    #[test]
    fn test_genesis_deterministic() {
        let config = GenesisConfig::default();
        let genesis1 = config.build_genesis_block();
        let genesis2 = config.build_genesis_block();

        assert_eq!(genesis1.hash, genesis2.hash);
        assert_eq!(genesis1.timestamp, GENESIS_TIMESTAMP);
    }

    /// The bridge economic guard is strict on the public chains and
    /// permissive on a devnet, and the genesis state says which: a strict
    /// chain refuses an unconfigured external domain before any ceiling
    /// arithmetic.
    #[test]
    fn genesis_state_binds_the_bridge_economic_guard_to_the_chain() {
        for (config, strict) in [
            (mainnet_genesis(), true),
            (testnet_genesis(), true),
            (devnet_genesis(), false),
        ] {
            let state = config.build_state();
            assert_eq!(
                state
                    .bridge_state
                    .economic_guard
                    .requires_configured_domains(),
                strict,
                "chain {} must start with strict={strict}",
                config.chain_id
            );
        }
        let mut strict_state = testnet_genesis().build_state();
        let refused = strict_state
            .bridge_state
            .economic_guard
            .check_and_record_flow(7, 1, 1)
            .unwrap_err();
        assert!(
            matches!(
                refused,
                crate::cross_domain::economic_guard::EconomicGuardError::UnknownDomain(7)
            ),
            "got {refused:?}"
        );
    }

    /// The `docker-smoke-mainnet` tool (`xtask/tools`) pins the devnet genesis hash and
    /// refuses to boot when the image disagrees with it. The pin has to move
    /// with `devnet_genesis()`: when this test fails, update
    /// `DEVNET_GENESIS_HASH` in `xtask/tools/src/docker_smoke.rs` in the same change. The pin
    /// moved when the devnet registry took its own 120-epoch unbonding window,
    /// and again when the state gained the tables the genesis state root
    /// commits to (inline-spec pins among them), and again when the storage
    /// registry's parameters became part of the genesis state. It moved again
    /// when the hub, marketplace and protected-content roots began to cover the
    /// whole content id (`BDLM_HUB_REGISTRY_V4`,
    /// `BDLM_MARKETPLACE_REGISTRY_V3` and the tag of the protected-content
    /// root): with the three old tags the previous pin comes out unchanged.
    /// It moved once more when the account policies got one leaf each
    /// (`BDLM_AUTH_POLICY_ROOT_V6`), and when the settlement root took in what
    /// a waiting relay carries whole (`BDLM_RELAYER_STATE_V2`). Last, it
    /// moved when the storage registry gained tickets, circles and rooted maps.
    #[test]
    fn devnet_genesis_hash_matches_the_docker_smoke_pin() {
        let block = devnet_genesis().build_genesis_block();
        assert_eq!(
            block.hash, "9fa9a0860f2a2dfb13444fb4265987987ddb51d4b14930aca94baca139d475f0",
            "the pin in xtask/tools/src/docker_smoke.rs must move with devnet_genesis()"
        );
    }

    /// The files and the templates of the public networks price the bytes a
    /// contract keeps, and a genesis that does not is refused.
    #[test]
    fn a_public_network_prices_contract_storage() {
        for network in [Network::Mainnet, Network::Testnet] {
            let mut config = GenesisConfig::for_network(network);
            let state = config.build_state();
            assert_eq!(
                state.execution_state.storage_deposit_attos_per_byte,
                u128::from(crate::core::account::ATTOS_PER_ATOM)
            );
            let file = format!("config/{network}-genesis.json");
            let file: GenesisConfig =
                serde_json::from_str(&std::fs::read_to_string(&file).expect("the file is there"))
                    .expect("the file parses");
            assert_eq!(
                file.uel_storage_deposit_attos_per_byte,
                config.uel_storage_deposit_attos_per_byte
            );
            config.uel_storage_deposit_attos_per_byte = 0;
            let refused = config.validate_consensus_ceremony(network).unwrap_err();
            assert!(refused.contains("contract storage"), "{refused}");
        }
    }

    /// A genesis that lists `PoA` authorities declares the
    /// admission gate; an outsider with stake is not in the admitted set.
    #[test]
    fn genesis_poa_authorities_open_the_admission_gate() {
        let a = Address::from_hex(&"a1".repeat(32)).unwrap();
        let b = Address::from_hex(&"b2".repeat(32)).unwrap();
        let outsider = Address::from_hex(&"c3".repeat(32)).unwrap();
        let mut config = GenesisConfig::new(4242);
        config.poa_authorities = vec![a, b];
        let state = config.build_state();
        assert!(state.poa_is_permissioned(0), "the gate must be declared");
        let admitted = state.poa_admitted_addresses(0);
        assert!(admitted.contains(&a) && admitted.contains(&b));
        assert!(!admitted.contains(&outsider));
        // No authorities listed: the chain stays ungated, as before.
        assert!(!GenesisConfig::new(4242)
            .build_state()
            .poa_is_permissioned(0));
    }

    #[test]
    fn test_network_genesis_configs_are_distinct() {
        let mainnet = GenesisConfig::for_network(Network::Mainnet);
        let testnet = GenesisConfig::for_network(Network::Testnet);
        let devnet = GenesisConfig::for_network(Network::Devnet);

        assert_ne!(mainnet.chain_id, testnet.chain_id);
        assert_ne!(mainnet.chain_id, devnet.chain_id);
        // Mainnet and its testnet rehearsal use the full tokenomics; devnet
        // does not.
        assert!(mainnet.bud_tokenomics.is_some());
        assert!(testnet.bud_tokenomics.is_some());
        assert!(devnet.bud_tokenomics.is_none());
        // Mainnet and testnet are ceremony templates (no validators); devnet
        // seeds one.
        assert!(mainnet.validators.is_empty());
        assert!(testnet.validators.is_empty());
        assert!(!devnet.validators.is_empty());
        assert_ne!(mainnet.gas_schedule, testnet.gas_schedule);
        assert_ne!(mainnet.gas_schedule, devnet.gas_schedule);
    }

    #[test]
    fn testnet_genesis_commits_the_published_fee_profile() {
        let testnet = GenesisConfig::for_network(Network::Testnet).build_state();
        let params = testnet.registry.params();
        assert_eq!(params.transfer_fee_ppm, 200);
        assert_eq!(params.swap_fee_ppm, 400);
        assert_eq!(params.bridge_fee_ppm, 800);
        assert_eq!(params.app_fee_share_ppm, 400_000);

        // Devnet keeps the default fee profile and takes only its own network's
        // unbonding window, which is also the evidence window.
        let devnet = GenesisConfig::for_network(Network::Devnet).build_state();
        let window = Network::Devnet.consensus_params().unbonding_epochs;
        assert_eq!(window, 120);
        assert_eq!(
            devnet.registry.params(),
            &crate::registry::RegistryParams {
                unbonding_epochs: window,
                delegation_unbonding_epochs: window,
                ..crate::registry::RegistryParams::default()
            }
        );
    }

    #[test]
    fn test_config_builder() {
        let config = GenesisConfig::new(42)
            .with_allocation(Address::from_hex(&"0".repeat(64)).unwrap(), 1000)
            .with_validator(Address::from_hex(&"1".repeat(64)).unwrap());

        assert_eq!(config.chain_id, 42);
        assert_eq!(config.allocations.len(), 1);
        assert_eq!(config.validators.len(), 1);
    }

    #[test]
    fn test_genesis_state_applies_allocations_and_validators() {
        let config = GenesisConfig::for_network(Network::Devnet);
        let allocation = config.allocations[0];
        let validator = config.validators[0];

        let state = config.build_state();

        assert_eq!(state.get_balance(&allocation.0), allocation.1);
        assert_eq!(state.base_fee, config.base_fee);
        assert_eq!(state.tokenomics.block_reward, config.block_reward);
        // A seat is one whole BUD even where the floor is lower: see
        // `validator_stake`. The devnet floor is 1 000 atoms.
        assert_eq!(
            state.get_validator(&validator).map(|v| v.stake),
            Some(crate::tokenomics::bud(1))
        );
    }

    #[test]
    fn test_genesis_block_commits_initial_state() {
        let config = GenesisConfig::for_network(Network::Devnet);
        let mut state = config.build_state();
        let block = config.build_genesis_block();

        assert_eq!(block.state_root, state.calculate_state_root());
        assert_ne!(block.state_root, "0".repeat(64));
        assert_ne!(block.validator_set_hash, "0".repeat(64));
        assert_eq!(block.hash, block.calculate_hash());
    }

    #[test]
    fn test_mainnet_genesis_deterministic() {
        // Mainnet genesis must be deterministic - same config → same hash
        let cfg = GenesisConfig::for_network(Network::Mainnet);
        let g1 = cfg.build_genesis_block();
        let g2 = cfg.build_genesis_block();
        assert_eq!(g1.hash, g2.hash);
        assert_eq!(g1.chain_id, Network::Mainnet.chain_id().value());
        assert_eq!(g1.hash, g1.calculate_hash());
    }

    #[test]
    fn test_mainnet_genesis_hash_distinct_from_testnet_devnet() {
        // Distinct networks must produce distinct genesis hashes
        let mainnet = GenesisConfig::for_network(Network::Mainnet).build_genesis_block();
        let testnet = GenesisConfig::for_network(Network::Testnet).build_genesis_block();
        let devnet = GenesisConfig::for_network(Network::Devnet).build_genesis_block();
        assert_ne!(mainnet.hash, testnet.hash);
        assert_ne!(mainnet.hash, devnet.hash);
        assert_ne!(testnet.hash, devnet.hash);
    }

    /// Load a checked-in network genesis JSON.
    fn load_genesis_json(relative: &str) -> GenesisConfig {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(relative);
        let data = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        serde_json::from_str(&data)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()))
    }

    /// The mainnet bridge-enabled `PoW` domain must not keep the
    /// 8-bit default floor.
    #[test]
    fn mainnet_bridge_pow_domain_has_a_non_trivial_difficulty_floor() {
        let config = mainnet_genesis();
        let domains = config.bootstrap_consensus_domains().unwrap();
        let pow = domains
            .iter()
            .find(|d| d.bridge_enabled && d.pow_parameters.is_some())
            .expect("mainnet has a bridge-enabled PoW domain");
        let params = pow.pow_parameters.as_ref().unwrap();
        assert_eq!(
            params.min_difficulty_bits,
            MAINNET_BRIDGE_POW_MIN_DIFFICULTY_BITS
        );
        assert!(params.min_cumulative_work >= 6u128 << 64);
        assert!(params.validate(pow.min_confirmations).is_ok());
    }

    /// The anchor-recognition list and the genesis domain set are one decision
    /// written twice, so they are pinned to each other: a bridge-enabled
    /// bootstrap domain whose id names an external chain has to be a chain the
    /// settlement layer recognizes, or its own genesis domain could not anchor
    /// the root the bridge reads for it. It is also the ratchet in the other
    /// direction: adding Polygon to the list without shipping its genesis
    /// domain, or shipping the domain without the list, fails here.
    #[test]
    fn a_bridge_enabled_genesis_domain_is_an_anchor_recognized_chain() {
        for (label, config) in [
            ("mainnet", mainnet_genesis()),
            ("testnet", testnet_genesis()),
            ("devnet", devnet_genesis()),
        ] {
            for domain in config
                .bootstrap_consensus_domains()
                .expect("bootstrap domains materialize")
            {
                let canonical =
                    crate::core::transaction::ExternalChain::from_domain_id(domain.id).is_some();
                if !canonical || !domain.bridge_enabled {
                    continue;
                }
                assert!(
                    crate::settlement::domains::anchor_recognized_chain(domain.id).is_some(),
                    "{label} seeds bridge-enabled domain {} at a canonical external id that the \
                     settlement layer refuses to anchor for",
                    domain.id
                );
            }
        }
    }

    /// One-lane mode reads the heir's ledger against roots the chain's own
    /// light client verified. Every public genesis names where that client
    /// starts, on the beacon chain of the ledger it names, and a template
    /// without the ceremony's committee is refused.
    #[test]
    fn every_public_genesis_starts_a_light_client_of_its_heir() {
        use crate::consensus::ldf::heir_client::HeirCheckpoint;
        for (network, config) in [
            (Network::Mainnet, mainnet_genesis()),
            (Network::Testnet, testnet_genesis()),
        ] {
            let heir = config.heir.expect("a public network names an heir");
            assert!(!heir.heir_order.is_empty());
            let checkpoint = heir.checkpoint.expect("the template names a client");
            assert_eq!(
                Some(checkpoint.clone()),
                HeirCheckpoint::template(heir.heir_chain_id)
            );
            assert!(
                checkpoint.pin().is_err(),
                "{network} waits for its ceremony"
            );
        }
    }

    #[test]
    fn test_mainnet_genesis_params() {
        // Permissionless validators + full $BUD tokenomics.
        let config = mainnet_genesis();
        assert_eq!(config.chain_id, Network::Mainnet.chain_id().value());
        assert_eq!(config.block_reward, 50);
        assert_eq!(config.base_fee, Network::Mainnet.gas_schedule().base_fee);
        assert_eq!(config.gas_schedule, Network::Mainnet.gas_schedule());
        assert!(config.allocations.is_empty());
        assert!(config.validators.is_empty());
        assert!(config.bud_tokenomics.is_some());
        assert!(config.bud_tokenomics.unwrap().is_balanced());
        assert_eq!(config.timestamp, 0);
    }

    #[test]
    fn test_mainnet_bootstrap_domains_materialize_and_validate() {
        let config = mainnet_genesis();
        let domains = config.bootstrap_consensus_domains().unwrap();
        assert_eq!(domains.len(), 4);

        let mut registry = crate::domain::ConsensusDomainRegistry::new();
        for domain in domains {
            registry.register(domain).unwrap();
        }

        assert!(registry.get(1).is_some());
        assert!(registry.get(2).is_some());
        assert!(registry.get(3).is_some());
        let poa = registry.get(4).expect("poa bootstrap domain");
        assert!(!poa.bridge_enabled);
        assert_ne!(poa.validator_set_hash, [0u8; 32]);

        // The PoS and BFT placeholders ship bridge-enabled with no validator
        // set. Until a ceremony registers one, a proof that names its own
        // set must not finalize on them: the adapter refuses before it
        // looks at the certificate.
        use crate::domain::{DomainFinalityAdapter, FinalityProof, FinalityStatus};
        let snapshot = crate::chain::finality::ValidatorSetSnapshot::new(0, vec![]);
        for (id, kind) in [(2u32, "PoS"), (3u32, "BFT")] {
            let domain = registry.get(id).expect("bootstrap domain");
            assert!(domain.bridge_enabled);
            assert_eq!(domain.validator_set_hash, [0u8; 32]);
            let commitment = crate::domain::DomainCommitment {
                domain_id: domain.id,
                domain_height: 1,
                domain_block_hash: [9u8; 32],
                parent_domain_block_hash: [0u8; 32],
                state_root: [1u8; 32],
                tx_root: [2u8; 32],
                event_root: [3u8; 32],
                finality_proof_hash: [0u8; 32],
                consensus_kind: domain.kind.clone(),
                validator_set_hash: [0u8; 32],
                timestamp_ms: 0,
                sequence: 0,
                producer: None,
                state_updates: std::collections::BTreeMap::new(),
                hub_echo: None,
                echo_opening: None,
                delivered: Vec::new(),
            };
            let cert = crate::chain::finality::FinalityCert {
                epoch: 0,
                checkpoint_height: 1,
                checkpoint_hash: hex::encode(commitment.domain_block_hash),
                chain_id: crate::core::transaction::DEFAULT_CHAIN_ID,
                agg_sig_bls: vec![],
                bitmap: vec![],
                set_hash: snapshot.set_hash.clone(),
                seat_table_version: 0,
            };
            let status = if kind == "PoS" {
                crate::domain::PoSFinalityAdapter.verify_finality(
                    domain,
                    &commitment,
                    &FinalityProof::PoS {
                        cert,
                        validator_snapshot: snapshot.clone(),
                    },
                )
            } else {
                crate::domain::BftFinalityAdapter::default().verify_finality(
                    domain,
                    &commitment,
                    &FinalityProof::Bft {
                        round: 0,
                        commit_hash: commitment.domain_block_hash,
                        cert,
                        validator_snapshot: snapshot.clone(),
                    },
                )
            }
            .expect("verification runs");
            match status {
                FinalityStatus::Rejected(reason) => {
                    assert!(
                        reason.contains("no registered validator set"),
                        "{kind}: {reason}"
                    );
                }
                other => panic!("{kind} placeholder must refuse, got {other:?}"),
            }
        }
    }

    #[test]
    fn test_mainnet_genesis_json_matches_code() {
        // Critical: config/mainnet-genesis.json must equal mainnet_genesis hash.
        let from_code = mainnet_genesis();
        let from_json = load_genesis_json("config/mainnet-genesis.json");

        assert_eq!(from_json.chain_id, from_code.chain_id);
        assert_eq!(from_json.allocations, from_code.allocations);
        assert_eq!(from_json.validators, from_code.validators);
        assert_eq!(from_json.block_reward, from_code.block_reward);
        assert_eq!(from_json.base_fee, from_code.base_fee);
        assert_eq!(from_json.gas_schedule, from_code.gas_schedule);
        assert_eq!(from_json.timestamp, from_code.timestamp);
        assert_eq!(from_json.bud_tokenomics, from_code.bud_tokenomics);

        let code_block = from_code.build_genesis_block();
        let json_block = from_json.build_genesis_block();
        assert_eq!(
            code_block.hash, json_block.hash,
            "config/mainnet-genesis.json must produce the same genesis hash as mainnet_genesis()"
        );
        assert_eq!(code_block.state_root, json_block.state_root);
        assert_eq!(code_block.validator_set_hash, json_block.validator_set_hash);
    }

    #[test]
    fn test_testnet_and_devnet_genesis_json_match_code() {
        for (network, path) in [
            (Network::Testnet, "config/testnet-genesis.json"),
            (Network::Devnet, "config/devnet-genesis.json"),
        ] {
            let from_code = GenesisConfig::for_network(network);
            let from_json = load_genesis_json(path);
            assert_eq!(from_json.chain_id, from_code.chain_id, "{path}");
            assert_eq!(from_json.allocations, from_code.allocations, "{path}");
            assert_eq!(from_json.validators, from_code.validators, "{path}");
            assert_eq!(from_json.block_reward, from_code.block_reward, "{path}");
            assert_eq!(from_json.gas_schedule, from_code.gas_schedule, "{path}");
            assert_eq!(from_json.timestamp, from_code.timestamp, "{path}");
            assert_eq!(
                from_code.build_genesis_block().hash,
                from_json.build_genesis_block().hash,
                "{path} genesis hash mismatch"
            );
        }
    }

    #[test]
    fn test_mainnet_genesis_json_roundtrip() {
        let original = mainnet_genesis();
        let encoded = serde_json::to_string_pretty(&original).expect("serialize");
        let decoded: GenesisConfig = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(original.chain_id, decoded.chain_id);
        assert_eq!(original.allocations, decoded.allocations);
        assert_eq!(original.validators, decoded.validators);
        assert_eq!(
            original.build_genesis_block().hash,
            decoded.build_genesis_block().hash
        );
    }

    #[test]
    fn mainnet_genesis_seeds_permissioned_poa_onboarding_gate() {
        let from_json = load_genesis_json("config/mainnet-genesis.json");
        let state = from_json.build_state();
        let poa_domain_id = from_json
            .bootstrap_domains
            .iter()
            .find(|domain| domain.kind == "poa")
            .map(|domain| domain.id)
            .expect("mainnet genesis must declare a PoA bootstrap domain");
        assert!(
            state.poa_is_permissioned(poa_domain_id),
            "mainnet genesis must seed the PoA onboarding gate from bootstrap_domains"
        );
        let expected: std::collections::BTreeSet<Address> = from_json
            .bootstrap_domains
            .iter()
            .find(|d| d.kind == "poa")
            .unwrap()
            .poa_authorities
            .iter()
            .map(|a| Address::from_hex(a).unwrap())
            .collect();
        let admitted: std::collections::BTreeSet<Address> = state
            .poa_admitted_addresses(poa_domain_id)
            .into_iter()
            .collect();
        assert_eq!(admitted, expected);
        assert_eq!(
            state.settlement.domains.get(poa_domain_id).unwrap().status,
            crate::domain::DomainStatus::Active
        );

        let mut mismatch = from_json;
        mismatch.poa_authorities = vec![Address::from([0x22; 32])];
        assert!(mismatch.validate_mainnet_poa_authorities().is_err());
    }
}

// === MAINNET GENESIS TESTS ===

#[cfg(test)]
mod mainnet_genesis_tests {
    use super::*;

    #[test]
    fn test_mainnet_genesis_tokenomics_balanced() {
        // Mainnet must have tokenomics and it must sum to 100M
        let config = mainnet_genesis();
        assert!(
            config.bud_tokenomics.is_some(),
            "Mainnet must have tokenomics"
        );
        let params = config.bud_tokenomics.unwrap();
        assert!(params.is_balanced(), "Tokenomics must sum to 100M BUD");
    }

    #[test]
    fn test_mainnet_genesis_permissionless_validators() {
        // Mainnet starts with empty validator set (permissionless)
        let config = mainnet_genesis();
        assert!(
            config.validators.is_empty(),
            "Mainnet starts with permissionless validators"
        );
    }

    #[test]
    fn test_mainnet_genesis_deterministic() {
        // Genesis block hash must be deterministic
        let config = mainnet_genesis();
        let genesis1 = config.build_genesis_block();
        let genesis2 = config.build_genesis_block();

        assert_eq!(
            genesis1.hash, genesis2.hash,
            "Genesis hash must be deterministic"
        );
        assert_eq!(
            genesis1.state_root, genesis2.state_root,
            "State root must be deterministic"
        );
    }

    #[test]
    fn test_mainnet_genesis_token_distribution() {
        use crate::tokenomics::BUD_TOTAL_SUPPLY;

        let config = mainnet_genesis();
        let params = config.bud_tokenomics.unwrap();

        // Verify distribution sums to 100M
        assert_eq!(
            params.total(),
            BUD_TOTAL_SUPPLY,
            "Tokenomics must total 100M (100_000_000 * 10^6)"
        );

        // Verify individual allocations
        assert_eq!(params.community, crate::tokenomics::bud(10_000_000));
        assert_eq!(params.liquidity, crate::tokenomics::bud(10_000_000));
        assert_eq!(params.ecosystem, crate::tokenomics::bud(20_000_000));
        assert_eq!(params.team, crate::tokenomics::bud(20_000_000));
        assert_eq!(params.burn_reserve, crate::tokenomics::bud(40_000_000));
    }

    #[test]
    fn test_mainnet_genesis_economics_params() {
        use crate::core::chain_config::FIXED_POINT_SCALE;

        let config = mainnet_genesis();
        let params = config.bud_tokenomics.unwrap();

        // Block reward: 50 BUD
        assert_eq!(params.block_reward, 50);

        // Annual burn: 10%
        assert_eq!(params.annual_burn_ratio_fixed, FIXED_POINT_SCALE / 10);

        // Validator APY: 5%
        assert_eq!(
            params.validator_annual_yield_ratio_fixed,
            (FIXED_POINT_SCALE * 5) / 100
        );

        // Metabolic burn: 1%
        assert_eq!(params.tx_fee_burn_ratio_fixed, FIXED_POINT_SCALE / 100);
    }

    /// testnet item 8: `reward_pool.enabled` is the genesis parameter, and it
    /// decides both halves at once - the funding at genesis and the flag the
    /// epoch transition reads. Testnet states it on, devnet off, mainnet off.
    #[test]
    fn the_reward_pool_flag_is_a_genesis_parameter() {
        let testnet = testnet_genesis();
        assert_eq!(testnet.reward_pool, Some(GenesisRewardPool::enabled()));
        assert!(testnet.reward_pool_enabled());
        assert!(testnet.validate_reward_pool_flag().is_ok());

        let devnet = devnet_genesis();
        assert!(!devnet.reward_pool_enabled());
        assert_eq!(devnet.genesis_reward_pool(), 0);

        let mainnet = mainnet_genesis();
        assert!(!mainnet.reward_pool_enabled());
        assert_eq!(mainnet.genesis_reward_pool(), 0);
    }

    /// The flag is written, not merely read: a ceremony file that leaves it
    /// out follows the profile, and one that turns the pool off keeps both
    /// sides off (no funding, no payments).
    #[test]
    fn turning_the_flag_off_leaves_the_pool_unfunded_and_the_gate_closed() {
        let mut genesis = testnet_genesis();
        genesis.reward_pool = None;
        assert!(
            genesis.reward_pool_enabled(),
            "an absent flag follows the testnet profile"
        );

        genesis.reward_pool = Some(GenesisRewardPool::disabled());
        assert!(!genesis.reward_pool_enabled());
        assert_eq!(genesis.genesis_reward_pool(), 0);
        let state = genesis.build_state();
        assert!(!state.reward_pool_enabled);
        assert_eq!(
            state.get_balance(&crate::tokenomics::reward_pool::reward_pool_account()),
            0
        );

        genesis.reward_pool = Some(GenesisRewardPool::enabled());
        let state = genesis.build_state();
        assert!(state.reward_pool_enabled);
        assert_eq!(
            state.get_balance(&crate::tokenomics::reward_pool::reward_pool_account()),
            crate::tokenomics::reward_pool::DEFAULT_VALIDATION_REWARD_POOL
        );
    }

    /// A mainnet genesis may not turn the pool on: there is no mainnet
    /// schedule yet, and the flag would promise an epoch payment nothing can
    /// make. The refusal names the owner of the decision.
    #[test]
    fn mainnet_refuses_to_turn_the_reward_pool_on() {
        let mut genesis = mainnet_genesis();
        genesis.reward_pool = Some(GenesisRewardPool::enabled());
        let error = genesis
            .validate_reward_pool_flag()
            .expect_err("a mainnet pool has no schedule to pay from");
        assert!(
            error.contains("governance decision"),
            "error names the decision: {error}"
        );
    }

    #[test]
    fn mainnet_genesis_template_is_deterministic_but_not_launchable() {
        let config = mainnet_genesis();
        let first = config.build_genesis_block();
        let second = config.build_genesis_block();
        assert_eq!(first.hash, second.hash);
        assert!(config
            .validate_consensus_ceremony(Network::Mainnet)
            .is_err());
    }
}
