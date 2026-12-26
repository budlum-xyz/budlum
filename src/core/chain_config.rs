//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

use serde::{Deserialize, Serialize};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, clap::ValueEnum, Default,
)]
pub enum Network {
    Mainnet,
    Testnet,
    #[default]
    Devnet,
}

/// Privacy transfers and note insertion remain closed on public networks
/// until complete proof verification is wired. Devnet remains available for testing.
pub(crate) const fn privacy_transfers_enabled(chain_id: u64) -> bool {
    chain_id == Network::Devnet.chain_id().value()
}

/// Whether a transaction may ask for an action on another chain
/// (`UniversalRelay`). No relayer of this build carries such a request out, so
/// on a public network it would cost its fee for nothing. Devnet and test
/// chains keep the door for the relayer's own tests.
pub(crate) const fn relay_requests_enabled(chain_id: u64) -> bool {
    match Network::from_chain_id(chain_id) {
        Some(network) => !network.is_public_network(),
        None => true,
    }
}

impl Network {
    /// EIP-155 chain id.
    ///
    /// These used to be 1, 42 and 1337. All three are taken in the public
    /// registry at `chainid.network` - checked against the live list of 2668
    /// chains: 1 is Ethereum Mainnet, 42 is LUKSO Mainnet, and 1337 is Geth
    /// Testnet.
    ///
    /// Budlum's own signing preimage is domain-separated (`BDLM_TX_V4` plus
    /// the chain id), so a signature could not have been replayed onto
    /// Ethereum. The cost was to users rather than to consensus: every EVM
    /// wallet resolves a chain id through that registry, so a Budlum RPC
    /// announcing `1` presents itself to `MetaMask` as Ethereum Mainnet, and the
    /// user is asked to approve what looks like an Ethereum transaction.
    ///
    /// 45260..=45262 are unassigned in the same registry. Changing this before
    /// mainnet costs a genesis hash; changing it after would mean asking every
    /// wallet and explorer to migrate.
    #[must_use]
    pub const fn chain_id(&self) -> ChainId {
        match self {
            Self::Mainnet => ChainId(45260),
            Self::Testnet => ChainId(45261),
            Self::Devnet => ChainId(45262),
        }
    }

    #[must_use]
    pub const fn default_port(&self) -> u16 {
        match self {
            Self::Mainnet => 4001,
            Self::Testnet => 5001,
            Self::Devnet => 6001,
        }
    }

    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Devnet => "devnet",
        }
    }

    pub fn bootnodes(&self) -> Vec<String> {
        match self {
            Self::Mainnet => guarded_mainnet_peer_entries(MAINNET_BOOTNODES),
            Self::Testnet => TESTNET_BOOTNODES
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            Self::Devnet => DEVNET_BOOTNODES
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
        }
    }

    pub fn fallback_bootnodes(&self) -> Vec<String> {
        match self {
            Self::Mainnet => guarded_mainnet_peer_entries(MAINNET_FALLBACK_BOOTNODES),
            Self::Testnet => TESTNET_FALLBACK_BOOTNODES
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            Self::Devnet => Vec::new(),
        }
    }

    pub fn dns_seeds(&self) -> Vec<String> {
        match self {
            Self::Mainnet => guarded_mainnet_peer_entries(MAINNET_DNS_SEEDS),
            Self::Testnet => TESTNET_DNS_SEEDS
                .iter()
                .map(std::string::ToString::to_string)
                .collect(),
            Self::Devnet => Vec::new(),
        }
    }

    /// Inverse of [`Self::chain_id`].
    ///
    /// Kept next to `chain_id` on purpose: the two are a pair, and an id
    /// changed in one and not the other silently stops resolving.
    #[must_use]
    pub const fn from_chain_id(chain_id: u64) -> Option<Self> {
        match chain_id {
            45260 => Some(Self::Mainnet),
            45261 => Some(Self::Testnet),
            45262 => Some(Self::Devnet),
            _ => None,
        }
    }

    /// Whether this is a public network (testnet or mainnet): the networks
    /// whose storage door holds records to the canonical profile, the
    /// lifetime floor and the network's capacity. Devnet and unit tests keep
    /// small profiles and short lifetimes.
    #[must_use]
    pub const fn is_public_network(&self) -> bool {
        matches!(self, Self::Mainnet | Self::Testnet)
    }

    #[must_use]
    pub const fn epoch_len(&self) -> u64 {
        self.consensus_params().epoch_len
    }

    #[must_use]
    pub const fn min_stake(&self) -> u64 {
        self.consensus_params().min_stake
    }

    /// The bond floor of a Full validator. Same value as [`Self::min_stake`],
    /// named for the class split.
    #[must_use]
    pub const fn min_stake_full(&self) -> u64 {
        self.consensus_params().min_stake
    }

    /// The bond floor of a mobile validator (Android or iOS opportunistic).
    #[must_use]
    pub(crate) const fn min_stake_mobile(&self) -> u64 {
        self.consensus_params().min_stake_mobile
    }

    /// The bond floor of a validator class on this profile.
    #[must_use]
    pub const fn class_floor(&self, class: crate::validators::ValidatorClass) -> u64 {
        if class.holds_seat() {
            self.min_stake_full()
        } else {
            self.min_stake_mobile()
        }
    }

    #[must_use]
    pub const fn slot_ms(&self) -> u64 {
        self.consensus_params().slot_ms
    }

    #[must_use]
    pub const fn consensus_params(&self) -> ConsensusParams {
        match self {
            Self::Mainnet => ConsensusParams {
                epoch_len: 100,
                // 1 BUD (10^6 atoms). Written in BUD so the unit is explicit;
                // the mainnet value is Ayaz's decision (DECISIONS.md).
                min_stake: crate::tokenomics::bud(1),
                // Never above the Full floor.
                min_stake_mobile: crate::tokenomics::bud(1),
                slot_ms: 6_000,
                finality_checkpoint_interval: 10,
                // 14 days of 600 s epochs.
                unbonding_epochs: 2_016,
                max_votes_per_msg: 128,
                transport_v2_activation_height: 0,
            },
            Self::Testnet => ConsensusParams {
                epoch_len: 50,
                // TESTNET-DEFAULT: 1,000 BUD.
                min_stake: crate::tokenomics::bud(1_000),
                // TESTNET-DEFAULT: 10 BUD for a phone.
                min_stake_mobile: crate::tokenomics::bud(10),
                slot_ms: 3_000,
                finality_checkpoint_interval: 5,
                // TESTNET-DEFAULT: 48 hours of 150 s epochs.
                unbonding_epochs: 1_152,
                max_votes_per_msg: 128,
                transport_v2_activation_height: 0,
            },
            Self::Devnet => ConsensusParams {
                epoch_len: 10,
                min_stake: 1_000,
                min_stake_mobile: 100,
                slot_ms: 1_000,
                finality_checkpoint_interval: 2,
                // 20 minutes of 10 s epochs.
                unbonding_epochs: 120,
                max_votes_per_msg: 64,
                transport_v2_activation_height: 0,
            },
        }
    }

    /// The validation reward pool this profile pays from, if any.
    ///
    /// Testnet: the default schedule, 10M BUD over 100 000 epochs.
    /// Mainnet waits for Ayaz. Devnet has
    /// no distribution to fund a pool from.
    #[must_use]
    pub fn reward_pool(&self) -> Option<crate::tokenomics::reward_pool::RewardPoolSchedule> {
        match self {
            Self::Testnet => Some(crate::tokenomics::reward_pool::RewardPoolSchedule::default()),
            Self::Mainnet | Self::Devnet => None,
        }
    }

    /// The shared-security parameters of this profile.
    ///
    /// Enabled only on Devnet (`45262`). Public Testnet (`45261`) and Mainnet
    /// (`45260`) fail closed until their activation gates and external evidence
    /// rehearsals pass. `max_restaked_share_ppm = 300_000` and one weight atom
    /// per allocated unit are development defaults.
    #[must_use]
    pub const fn shared_security(
        &self,
    ) -> crate::settlement::shared_security::SharedSecurityParams {
        crate::settlement::shared_security::SharedSecurityParams {
            enabled: matches!(self, Self::Devnet),
            // TESTNET-DEFAULT: restaked weight stays below a third of
            // the total, so ETH-backed validators cannot finalize alone.
            max_restaked_share_ppm: 300_000,
            // TESTNET-DEFAULT: one BUD weight atom per allocated unit
            // (a unit is one gwei of allocated ETH magnitude).
            units_to_weight_ppm: 1_000_000,
        }
    }

    /// Whether remote app binding (`app_binding`) is enabled on this profile.
    ///
    /// Enabled only on Devnet (`45262`). Public Testnet (`45261`) and Mainnet
    /// (`45260`) remain closed until explicit activation.
    #[must_use]
    pub(crate) const fn app_binding_enabled(&self) -> bool {
        matches!(self, Self::Devnet)
    }

    #[must_use]
    pub fn mempool_config(&self) -> crate::mempool::pool::MempoolConfig {
        match self {
            // Mainnet holds five times the default entry count, so the byte
            // budget is raised with it; leaving it at the default would make
            // bytes rather than entries the binding limit on the network that
            // needs the entries most. The ratio to `max_size` is kept, not the
            // absolute number.
            Self::Mainnet => crate::mempool::pool::MempoolConfig {
                max_size: 100_000,
                max_per_sender: 100,
                min_fee: 10,
                tx_ttl_secs: 1_800,
                rbf_bump_percent: 15,
                max_pool_bytes: 512 * 1024 * 1024,
                // The duty lane's share follows the block budget, and the
                // block budget is one constant for every network, so it is
                // the same here as on the testnet.
                duty_block_bytes: crate::mempool::pool::DEFAULT_DUTY_BLOCK_BYTES,
            },
            Self::Testnet => crate::mempool::pool::MempoolConfig {
                max_size: 50_000,
                max_per_sender: 200,
                min_fee: 1,
                tx_ttl_secs: 3_600,
                rbf_bump_percent: 10,
                max_pool_bytes: crate::mempool::pool::DEFAULT_MAX_POOL_BYTES,
                duty_block_bytes: crate::mempool::pool::DEFAULT_DUTY_BLOCK_BYTES,
            },
            Self::Devnet => crate::mempool::pool::MempoolConfig::default(),
        }
    }

    #[must_use]
    pub const fn security_config(&self) -> SecurityConfig {
        match self {
            Self::Mainnet => SecurityConfig {
                max_peers: 100,
                peer_rate_limit_per_minute: 120,
                max_peers_per_subnet: 4,
                rpc_rate_limit_per_minute: 300,
                rpc_auth_required: true,
                persist_banned_peers: true,
                mdns_enabled: false,
                max_outbound_per_subnet: 4,
                enable_circuit_relay: false,
            },
            Self::Testnet => SecurityConfig {
                max_peers: 75,
                peer_rate_limit_per_minute: 240,
                max_peers_per_subnet: 4,
                rpc_rate_limit_per_minute: 600,
                rpc_auth_required: false,
                persist_banned_peers: true,
                mdns_enabled: false,
                max_outbound_per_subnet: 4,
                enable_circuit_relay: true,
            },
            Self::Devnet => SecurityConfig {
                max_peers: 25,
                peer_rate_limit_per_minute: 1_000,
                max_peers_per_subnet: 8,
                rpc_rate_limit_per_minute: 10_000,
                rpc_auth_required: false,
                persist_banned_peers: false,
                mdns_enabled: true,
                max_outbound_per_subnet: 0,
                enable_circuit_relay: true,
            },
        }
    }

    #[must_use]
    pub const fn magic_bytes(&self) -> [u8; 4] {
        match self {
            Self::Mainnet => *b"BDLM",
            Self::Testnet => *b"BDLT",
            Self::Devnet => *b"BDLD",
        }
    }
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.name())
    }
}

pub(crate) const EPOCH_LEN: u64 = 100;

/// The shared-security parameters of the profile `chain_id` names; an unknown
/// chain has the feature off.
#[must_use]
pub fn shared_security_for_chain_id(
    chain_id: u64,
) -> crate::settlement::shared_security::SharedSecurityParams {
    Network::from_chain_id(chain_id).map_or(
        crate::settlement::shared_security::SharedSecurityParams::DISABLED,
        |network| network.shared_security(),
    )
}

/// Whether remote app binding (`app_binding`) is enabled for `chain_id`; an
/// unknown chain keeps the feature closed.
#[must_use]
pub fn app_binding_enabled_for_chain_id(chain_id: u64) -> bool {
    Network::from_chain_id(chain_id).is_some_and(|network| network.app_binding_enabled())
}

/// The reward pool of the profile `chain_id` names; none for an unknown chain.
#[must_use]
pub fn reward_pool_for_chain_id(
    chain_id: u64,
) -> Option<crate::tokenomics::reward_pool::RewardPoolSchedule> {
    Network::from_chain_id(chain_id).and_then(|network| network.reward_pool())
}

/// The smallest unbonding window any chain may run: twice the longest deep
/// lock interval of any profile (60 devnet epochs), so a leaving validator
/// stays slashable across two deep locks.
pub const MIN_UNBONDING_EPOCHS: u64 = 120;
/// The largest unbonding window any chain may run.
pub const MAX_UNBONDING_EPOCHS: u64 = 100_000;

/// The unbonding window of `chain_id`: its network's profile, or the devnet
/// profile for a chain id no network names (local and test chains).
#[must_use]
pub fn unbonding_epochs_for_chain_id(chain_id: u64) -> u64 {
    Network::from_chain_id(chain_id)
        .unwrap_or(Network::Devnet)
        .consensus_params()
        .unbonding_epochs
}

#[must_use]
pub fn epoch_len_for_chain_id(chain_id: u64) -> u64 {
    Network::from_chain_id(chain_id).map_or(EPOCH_LEN, |network| network.epoch_len())
}

/// The wall-clock length of one epoch on `chain_id`, in whole seconds.
///
/// `epoch_len` counts slots and `slot_ms` counts milliseconds, so this is the
/// one conversion a metric that reports epochs as seconds has to use. It is
/// written as whole seconds because every caller is a scrape: sub-second
/// precision on a value in the tens of minutes carries no information.
///
/// An unknown chain id falls back to the same defaults `epoch_len_for_chain_id`
/// uses rather than returning zero, which would make a latency of N epochs
/// report as N x 0 seconds and hide the problem the series exists to show.
#[must_use]
pub fn epoch_seconds_for_chain_id(chain_id: u64) -> u64 {
    let slots = epoch_len_for_chain_id(chain_id);
    let slot_ms = Network::from_chain_id(chain_id).map_or(SLOT_MS, |network| network.slot_ms());
    slots.saturating_mul(slot_ms) / 1_000
}

/// The state machine reads the epoch length from the chain id while the
/// consensus engine reads it from the selected network. One chain must use
/// one value, so a chain id that maps to another epoch length is refused.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn check_epoch_len_matches_chain_id(
    chain_id: u64,
    engine_epoch_len: u64,
) -> Result<(), String> {
    let state_epoch_len = epoch_len_for_chain_id(chain_id);
    if state_epoch_len == engine_epoch_len {
        Ok(())
    } else {
        Err(format!(
            "chain id {chain_id} uses epoch length {state_epoch_len} but the selected network uses {engine_epoch_len}"
        ))
    }
}

pub const SLOT_MS: u64 = 1000;

#[must_use]
pub fn slot_ms_for_chain_id(chain_id: u64) -> u64 {
    Network::from_chain_id(chain_id).map_or(SLOT_MS, |network| network.slot_ms())
}

pub const FINALITY_CHECKPOINT_INTERVAL: u64 = 10;

#[must_use]
pub fn finality_checkpoint_interval_for_chain_id(chain_id: u64) -> u64 {
    Network::from_chain_id(chain_id).map_or(FINALITY_CHECKPOINT_INTERVAL, |network| {
        network.consensus_params().finality_checkpoint_interval
    })
}

/// The share of the lane weight finality needs. One value for every
/// network: no profile, devnet included, finalizes on less than two thirds.
pub const FINALITY_QUORUM_NUMERATOR: u64 = 2;
/// See [`FINALITY_QUORUM_NUMERATOR`].
pub const FINALITY_QUORUM_DENOMINATOR: u64 = 3;
const _: () = assert!(crate::core::constitution::guard::quorum_holds(
    FINALITY_QUORUM_NUMERATOR,
    FINALITY_QUORUM_DENOMINATOR
));
pub const FIXED_POINT_SCALE: u64 = 1_000_000;
pub const LEADER_BASE_PROB: u64 = FIXED_POINT_SCALE;

/// The penalty a slash of `slash_ratio_fixed` takes from `stake`, capped at
/// the bond.
///
/// This expression used to be written out at three call sites, each spelling
/// the narrowing differently, and they did not agree:
///
/// ```text
/// registry (permissionless.rs)  ((stake as u128 * ratio as u128) / SCALE as u128) as u64
/// account state (account.rs)    the same, character for character
/// Kani mirror (kani/src/lib.rs) u64::try_from(...).expect("penalty is bounded by stake")
/// ```
///
/// `as u64` truncates and `try_from().expect()` panics, so the two production
/// copies wrapped where the mirror aborted. At `stake = u64::MAX` and
/// `slash_ratio_fixed = FIXED_POINT_SCALE + 1` the quotient is just above
/// `u64::MAX`, and truncation turned a 100.0001% slash into one that took
/// about 1.8e13 from a bond of about 1.8e19: the offender kept 99.9999% of
/// the stake. See B35.
///
/// `RegistryParams::validate` rejects a ratio above `FIXED_POINT_SCALE`, and
/// every `set_params` path calls it, so the wrap was not reachable through
/// governance. That is containment, not correctness: the guard was a single
/// layer, the mirror test only compared the copies over ratios at or below
/// the ceiling where they happen to agree, and nothing stopped a fourth copy
/// from appearing without the guard in front of it.
///
/// The cap makes the bound hold whatever arrives here. It also makes the
/// bound provable: the unclamped expression could not be discharged by a
/// bitvector solver at 64-bit widths (a 128-bit symbolic product is a wall on
/// its own, so removing only the division does not help), while the clamped
/// form is proved in under a second and holds with no precondition on the
/// ratio at all.
#[must_use]
pub fn slash_penalty(stake: u64, slash_ratio_fixed: u64) -> u64 {
    let quotient =
        (u128::from(stake) * u128::from(slash_ratio_fixed)) / u128::from(FIXED_POINT_SCALE);
    if quotient > u128::from(u64::MAX) {
        return stake;
    }
    let narrow = quotient as u64;
    if narrow > stake {
        stake
    } else {
        narrow
    }
}

// Empty until the mainnet genesis ceremony fills in real multiaddrs.
// Q7 dummy bootnodes - NOT production; ceremony must replace.
// Ceremony (2026-07-16): ceremony-ready bootstrap peers.
// These use well-known placeholder peer IDs. During MAINNET_GENESIS_CEREMONY,
// Operators MUST replace these with their actual libp2p peer IDs.
// The IP addresses are RFC 5737 TEST-NET-3 documentation ranges.
const MAINNET_BOOTNODES: &[&str] = &[
    "/ip4/203.0.113.10/tcp/4001/p2p/12D3KooWCeremonyBootstrap1BudlumMainnetNod0001",
    "/ip4/203.0.113.11/tcp/4001/p2p/12D3KooWCeremonyBootstrap2BudlumMainnetNod0002",
    "/ip4/203.0.113.12/tcp/4001/p2p/12D3KooWCeremonyBootstrap3BudlumMainnetNod0003",
];
const TESTNET_BOOTNODES: &[&str] = &[];
const DEVNET_BOOTNODES: &[&str] = &[];
const MAINNET_FALLBACK_BOOTNODES: &[&str] = &[];
const TESTNET_FALLBACK_BOOTNODES: &[&str] = &[];
// // Ceremony (2026-07-16): ceremony DNS seeds.
// Replace with actual operator-published DNS TXT records during ceremony.
// Fail-closed repair: the target ceremony domains are
// `_dnsaddr.bootstrap-{1,2}.mainnet.budlum.network`. Until the operators
// publish the REAL TXT records at the ceremony the "placeholder" marker is
// deliberate; the guard keeps blocking the mainnet boot (regression 4129861 closed).
const MAINNET_DNS_SEEDS: &[&str] = &[
    "_dnsaddr.placeholder-seed-1.mainnet.budlum.network",
    "_dnsaddr.placeholder-seed-2.mainnet.budlum.network",
];
const TESTNET_DNS_SEEDS: &[&str] = &[];

// (approved by the user on 2026-07-16) the fail-closed guard for mainnet
// placeholder peers. It is symmetric with the genesis placeholder refusal
// (cli/commands.rs, Rule 4): a bootnode or dns seed carrying a
// dummy/placeholder marker IS NOT DIALLED on mainnet - the process stops at
// startup with a CRITICAL exit 1. The launch ceremony turns these constants
// into real multiaddrs.
const PLACEHOLDER_PEER_MARKERS: &[&str] = &["dummy", "placeholder", "203.0.113.", ".example"];

fn guarded_mainnet_peer_entries(entries: &[&str]) -> Vec<String> {
    let rendered: Vec<String> = entries.iter().map(|entry| (*entry).to_string()).collect();
    if first_placeholder_peer(&rendered).is_some() {
        Vec::new()
    } else {
        rendered
    }
}

/// Whether a node on this profile has any way to find a peer.
///
/// mDNS is refused outside devnet, so a mainnet or testnet node whose
/// bootnode list and DNS-seed list are both empty would come up, listen, and
/// never meet another node while looking healthy. Startup refuses that
/// instead of idling.
#[must_use]
pub fn has_peer_source(network: Network, bootnodes: &[String], dns_seeds: &[String]) -> bool {
    network == Network::Devnet || !bootnodes.is_empty() || !dns_seeds.is_empty()
}

/// Returns the first entry in the input list carrying a placeholder/dummy
/// marker (case-insensitive). `None` on a clean list.
#[must_use]
pub fn first_placeholder_peer(entries: &[String]) -> Option<String> {
    entries
        .iter()
        .find(|entry| {
            let lower = entry.to_lowercase();
            PLACEHOLDER_PEER_MARKERS
                .iter()
                .any(|marker| lower.contains(marker))
        })
        .cloned()
}

/// This type is exposed for the callers of `Network::consensus_params`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsensusParams {
    pub epoch_len: u64,
    /// The bond floor of a Full validator.
    pub min_stake: u64,
    /// The bond floor of a mobile validator; never above `min_stake`.
    pub min_stake_mobile: u64,
    pub slot_ms: u64,
    pub finality_checkpoint_interval: u64,
    /// Epochs a validator's stake or a work bond stays slashable after it
    /// leaves. It is also the evidence window and the weak subjectivity
    /// window: a node syncing from further back starts from a trusted deep
    /// lock record.
    pub unbonding_epochs: u64,
    pub max_votes_per_msg: usize,
    /// (P0 Transport v2) activation block height for fail-closed v2 wire transport.
    pub transport_v2_activation_height: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityConfig {
    pub max_peers: usize,
    pub peer_rate_limit_per_minute: u64,
    pub max_peers_per_subnet: usize,
    pub rpc_rate_limit_per_minute: u64,
    pub rpc_auth_required: bool,
    pub persist_banned_peers: bool,
    pub mdns_enabled: bool,
    /// Max outbound connections per /24 subnet (0 = no limit). Outbound
    /// Peer diversity - prevents eclipse via single-subnet outbound concentration.
    #[serde(default)]
    pub max_outbound_per_subnet: usize,
    /// Enable libp2p circuit relay for NAT traversal. Default false
    /// (mainnet v1 follow-up; enable when relay nodes are deployed).
    #[serde(default)]
    pub enable_circuit_relay: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ChainId(pub u64);

impl ChainId {
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }
    #[must_use]
    pub const fn value(&self) -> u64 {
        self.0
    }
}

impl Default for ChainId {
    fn default() -> Self {
        Network::Devnet.chain_id()
    }
}

impl From<u64> for ChainId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl std::fmt::Display for ChainId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_network_configs() {
        assert_eq!(Network::Mainnet.chain_id().value(), 45260);
        assert_eq!(Network::Testnet.chain_id().value(), 45261);
        assert_eq!(Network::Devnet.chain_id().value(), 45262);
        assert_eq!(Network::Mainnet.default_port(), 4001);
    }

    #[test]
    fn the_unbonding_window_is_the_evidence_window_of_each_network() {
        let wall_clock_secs = |network: Network| {
            let params = network.consensus_params();
            params.unbonding_epochs * params.epoch_len * params.slot_ms / 1_000
        };
        assert_eq!(Network::Testnet.consensus_params().unbonding_epochs, 1_152);
        assert_eq!(wall_clock_secs(Network::Testnet), 48 * 3_600);
        assert_eq!(Network::Mainnet.consensus_params().unbonding_epochs, 2_016);
        assert_eq!(wall_clock_secs(Network::Mainnet), 14 * 24 * 3_600);
        assert_eq!(Network::Devnet.consensus_params().unbonding_epochs, 120);
        assert_eq!(wall_clock_secs(Network::Devnet), 20 * 60);
        for network in [Network::Mainnet, Network::Testnet, Network::Devnet] {
            let epochs = network.consensus_params().unbonding_epochs;
            assert!((MIN_UNBONDING_EPOCHS..=MAX_UNBONDING_EPOCHS).contains(&epochs));
            assert_eq!(
                unbonding_epochs_for_chain_id(network.chain_id().value()),
                epochs
            );
        }
        assert_eq!(unbonding_epochs_for_chain_id(1_337), 120);
        // The guides an operator plans an exit with name the same window.
        for guide in [
            include_str!("../../docs/VALIDATOR_GUIDE.md"),
            include_str!("../../docs/DELEGATION.md"),
        ] {
            assert!(guide.contains("| 1,152 epochs (48 hours)"));
        }
    }

    #[test]
    fn a_chain_id_with_another_epoch_length_is_refused() {
        let devnet = Network::Devnet;
        assert!(
            check_epoch_len_matches_chain_id(devnet.chain_id().value(), devnet.epoch_len()).is_ok()
        );
        assert!(check_epoch_len_matches_chain_id(1337, devnet.epoch_len() + 1).is_err());
    }

    #[test]
    fn chain_id_schedule_helpers_use_one_canonical_source() {
        for network in [Network::Mainnet, Network::Testnet, Network::Devnet] {
            let chain_id = network.chain_id().value();
            let params = network.consensus_params();
            assert_eq!(epoch_len_for_chain_id(chain_id), params.epoch_len);
            assert_eq!(slot_ms_for_chain_id(chain_id), params.slot_ms);
            assert_eq!(
                finality_checkpoint_interval_for_chain_id(chain_id),
                params.finality_checkpoint_interval
            );
        }
    }

    /// Dummy bootnode and dns-seed constants have to be caught by the guard
    /// (fail-closed), while real multiaddrs stay free. The strength of this
    /// test was raised: it verifies that the compiled mainnet constants are
    /// caught by the placeholder marker (this closes the c953049
    /// regression).
    #[test]
    fn test_placeholder_peer_detection_blocks_dummy_mainnet_entries() {
        // Negative checks: entries carrying a placeholder/dummy marker HAVE TO
        // BE CAUGHT.
        let dummy = vec!["/ip4/203.0.113.10/tcp/4001/p2p/dummy".to_string()];
        assert!(first_placeholder_peer(&dummy).is_some());
        let dummy_dns = vec!["_dnsaddr.placeholder-seed.mainnet.budlum.network".to_string()];
        assert!(first_placeholder_peer(&dummy_dns).is_some());

        // F7: the compiled mainnet constants have to contain a placeholder and
        // have to be caught by the guard. This prevents a repeat of the guard
        // bypass regression in c953049.
        let compiled_bootnodes: Vec<String> = MAINNET_BOOTNODES
            .iter()
            .map(std::string::ToString::to_string)
            .collect();
        assert!(
            first_placeholder_peer(&compiled_bootnodes).is_some(),
            "Compiled MAINNET_BOOTNODES must be detected as placeholder (fail-closed guard active)"
        );
        let compiled_dns: Vec<String> = MAINNET_DNS_SEEDS
            .iter()
            .map(std::string::ToString::to_string)
            .collect();
        assert!(
            first_placeholder_peer(&compiled_dns).is_some(),
            "Compiled MAINNET_DNS_SEEDS must be detected as placeholder"
        );

        // Defense in depth: callers of Network::Mainnet must never receive
        // Placeholder entries directly. Startup still rejects explicit
        // Operator-provided placeholders through the same guard.
        assert!(Network::Mainnet.bootnodes().is_empty());
        assert!(Network::Mainnet.fallback_bootnodes().is_empty());
        assert!(Network::Mainnet.dns_seeds().is_empty());

        // Positive checks: entries that look real stay free.
        let clean = vec![
            "/ip4/139.59.10.20/tcp/4001/p2p/12D3KooWAbCdEfGhIjKlMnOpQrStUvWxYz1234567890"
                .to_string(),
            "/ip6/2606:4700::1/tcp/4001/p2p/12D3KooWAbCdEfGhIjKlMnOpQrStUvWxYz1234567890"
                .to_string(),
        ];
        assert!(first_placeholder_peer(&clean).is_none());
        let clean_dns = vec!["_dnsaddr.seed-1.mainnet.budlum.xyz".to_string()];
        assert!(first_placeholder_peer(&clean_dns).is_none());
        // An empty list: not the guard, but the existing "empty bootnode" rule
        // applies.
        assert!(first_placeholder_peer(&[]).is_none());
    }

    /// The public profiles cannot use mDNS, so without a bootnode or a DNS
    /// seed there is nothing to dial; only devnet may start alone.
    #[test]
    fn public_profiles_need_a_bootnode_or_a_dns_seed() {
        let none: Vec<String> = Vec::new();
        let peer = vec![
            "/ip4/139.59.10.20/tcp/5001/p2p/12D3KooWAbCdEfGhIjKlMnOpQrStUvWxYz1234567890"
                .to_string(),
        ];
        let seed = vec!["_dnsaddr.seed-1.testnet.budlum.xyz".to_string()];
        assert!(!has_peer_source(Network::Testnet, &none, &none));
        assert!(!has_peer_source(Network::Mainnet, &none, &none));
        assert!(has_peer_source(Network::Devnet, &none, &none));
        assert!(has_peer_source(Network::Testnet, &peer, &none));
        assert!(has_peer_source(Network::Testnet, &none, &seed));
        assert!(has_peer_source(Network::Mainnet, &peer, &seed));
    }

    /// Mainnet is the strictest security profile.
    #[test]
    fn security_profiles() {
        let m = Network::Mainnet.security_config();
        let t = Network::Testnet.security_config();
        let d = Network::Devnet.security_config();

        assert_eq!(m.max_peers, 100);
        assert_eq!(m.peer_rate_limit_per_minute, 120);
        assert_eq!(m.rpc_rate_limit_per_minute, 300);
        assert!(m.rpc_auth_required);
        assert!(m.persist_banned_peers);
        assert!(!m.mdns_enabled);

        assert!(t.peer_rate_limit_per_minute > m.peer_rate_limit_per_minute);
        assert!(t.enable_circuit_relay);
        assert!(d.rpc_rate_limit_per_minute > t.rpc_rate_limit_per_minute);
        assert!(!d.rpc_auth_required);
        assert!(d.mdns_enabled);
        assert!(!d.persist_banned_peers);
    }
}
