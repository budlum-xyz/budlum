use crate::core::address::Address;
use crate::core::chain_config::Network;
use clap::{CommandFactory as _, FromArgMatches as _, Parser};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, clap::ValueEnum, Default)]
pub enum ConsensusType {
    #[default]
    #[value(name = "pow")]
    PoW,
    #[value(name = "pos")]
    PoS,
    #[value(name = "poa")]
    PoA,
}

impl std::fmt::Display for ConsensusType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PoW => write!(f, "PoW (Proof of Work)"),
            Self::PoS => write!(f, "PoS (Proof of Stake)"),
            Self::PoA => write!(f, "PoA (Proof of Authority)"),
        }
    }
}

/// Refuses a consensus engine the network's own blocks are not produced with.
///
/// The engine is chosen from local configuration, and the chain state reads
/// it as `execution_domain`: identity writes and the governance path that
/// seats a `PoA` domain's first admin are accepted only when it is `PoA`. Two
/// nodes on one chain id with different engines therefore apply the same
/// block differently. Testnet and mainnet hubs finalise with the two LDF
/// lanes, which only the `PoS` engine runs, so any other engine on those
/// chain ids is refused before the node opens its database. Devnet keeps the
/// three engines for local work.
///
/// # Errors
///
/// Returns the reason when `engine` is not the engine `network` runs.
pub fn check_engine_matches_network(network: Network, engine: ConsensusType) -> Result<(), String> {
    match network {
        Network::Mainnet | Network::Testnet if engine != ConsensusType::PoS => Err(format!(
            "consensus engine {engine} is not the engine of {} (chain id {}): its blocks are \
             produced and finalised by the PoS engine with the two LDF lanes, and a node with \
             another engine would apply the same blocks to a different state",
            network.name(),
            network.chain_id().value()
        )),
        _ => Ok(()),
    }
}

/// This type is exposed for the callers of `NodeConfig::privacy`.
#[derive(Debug, Clone, Copy, PartialEq, clap::ValueEnum, Default)]
pub enum PrivacyLevel {
    #[default]
    #[value(name = "none")]
    None,
    #[value(name = "stealth")]
    Stealth,
    #[value(name = "confidential")]
    Confidential,
    #[value(name = "full")]
    Full,
}

impl std::fmt::Display for PrivacyLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => write!(f, "None (Public)"),
            Self::Stealth => write!(f, "Stealth Addresses"),
            Self::Confidential => write!(f, "Confidential Transactions"),
            Self::Full => write!(f, "Full Privacy"),
        }
    }
}

/// Archive bootnodes a mainnet node must list.
const MAINNET_MIN_ARCHIVE_BOOTNODES: usize = 5;

#[derive(Parser, Debug, Clone)]
#[command(name = "budlum-core")]
#[command(about = "Budlum privacy-focused blockchain node")]
pub struct NodeConfig {
    /// The flags the operator typed, by field name. They win over the config
    /// file and the environment (`keep_given_flags`).
    #[arg(skip)]
    pub given_flags: std::collections::BTreeSet<String>,

    #[arg(long, default_value = "devnet")]
    pub network: Network,

    #[arg(long)]
    pub consensus: Option<ConsensusType>,

    #[arg(long, default_value = "2")]
    pub difficulty: usize,

    #[arg(long, default_value = "1000")]
    pub min_stake: u64,

    #[arg(long, default_value = "none")]
    pub privacy: PrivacyLevel,

    #[arg(long, default_value = "11")]
    pub ring_size: usize,

    #[arg(long)]
    pub port: Option<u16>,

    #[arg(long)]
    pub bootstrap: Option<String>,

    #[arg(skip)]
    pub bootnodes: Vec<String>,

    /// Archive bootnodes: the peers a regenerating node asks
    /// for the witnesses it pruned. Mainnet needs at least five.
    #[arg(skip)]
    pub archive_bootnodes: Vec<String>,

    #[arg(long, default_value = "./data/budlum.db")]
    pub db_path: String,

    #[arg(long, default_value = "./validators.json")]
    pub validators_file: String,

    #[arg(long)]
    pub validator_address: Option<String>,

    #[arg(long)]
    pub dial: Option<String>,

    #[arg(long)]
    pub chain_id: Option<u64>,

    #[arg(long)]
    pub validator_key_file: Option<String>,

    /// Path to an owner-only (0600) file holding the 64-hex-character (32-byte)
    /// FIPS 204 ML-DSA-87 seed used to attest claim-aggregation segments.
    /// Disallowed on mainnet.
    #[arg(long)]
    pub aggregator_key_file: Option<String>,

    /// The validator account's wallet key file the custody duty worker
    /// signs acknowledgements, audit answers and repairs with. Without it the
    /// node does no custody duty and says so at startup.
    #[arg(long)]
    pub custody_duty_key_file: Option<String>,

    /// The owner-only file holding the duty key's password; else
    /// `BUD_WALLET_PASSWORD`.
    #[arg(long)]
    pub custody_duty_password_file: Option<String>,

    /// The wallet key file this gateway registers volumes and redeems
    /// upload tickets with. Without it the node takes no volume members.
    #[arg(long)]
    pub gateway_key_file: Option<String>,

    /// The owner-only file holding the gateway key's password; else
    /// `BUD_WALLET_PASSWORD`.
    #[arg(long)]
    pub gateway_password_file: Option<String>,

    /// Content bytes this gateway keeps on disk at once for upload sessions
    /// (default 64 GiB). A full spool makes new sessions wait.
    #[arg(long)]
    pub gateway_spool_max_bytes: Option<u64>,

    /// Open upload sessions this gateway takes at once (default 64).
    #[arg(long)]
    pub gateway_sessions: Option<u32>,

    /// Open upload sessions of one account (default 4).
    #[arg(long)]
    pub gateway_sessions_per_account: Option<u32>,

    /// Bytes one account may upload through this gateway in a day (default:
    /// no bound).
    #[arg(long)]
    pub gateway_daily_bytes_per_account: Option<u64>,

    /// While idle, look for public objects that a content that came later
    /// makes shorter, and propose them (needs the gateway key and the
    /// `bud-qrv` helper).
    #[arg(long)]
    pub gateway_deepen: Option<bool>,

    /// Turn the custody duty worker off even with a duty key.
    #[arg(long)]
    pub custody_enabled: Option<bool>,

    /// `[party]`: the party store bound, the push rate and the validators
    /// whose sessions this node takes or refuses. Read from the file only.
    #[arg(skip)]
    pub party: crate::network::party::PartyConfig,

    #[arg(long)]
    pub gen_key: Option<String>,

    #[arg(long, default_value = "127.0.0.1")]
    pub rpc_host: String,

    #[arg(long, default_value = "8545")]
    pub rpc_port: u16,

    #[arg(long)]
    pub config: Option<String>,

    #[arg(long, default_value = "9090")]
    pub metrics_port: u16,

    #[arg(skip)]
    pub rpc_enabled: bool,

    #[arg(skip)]
    pub rpc_auth_required: bool,

    #[arg(skip)]
    pub rpc_operator_auth_required: bool,

    #[arg(skip)]
    pub rpc_api_key_env: Option<String>,

    #[arg(skip)]
    pub rpc_allowed_ips: Vec<String>,

    #[arg(skip)]
    pub rpc_cors_origins: Vec<String>,

    #[arg(skip)]
    pub rpc_rate_limit_per_minute: Option<u64>,

    #[arg(long, default_value = "validators.json")]
    pub validators_file_cli: Option<String>,

    #[arg(long)]
    pub check_db: bool,

    #[arg(long)]
    pub repair_db: bool,

    /// Enable state-machine sharding (Whitepaper v1.3). A consensus
    /// parameter: every node of the chain must run the same value.
    #[arg(long)]
    pub sharding_enabled: bool,

    /// Number of shards partitioning the address space.
    #[arg(long, default_value_t = 1)]
    pub sharding_num_shards: u16,

    /// First block height at which the shards commitment is mandatory.
    #[arg(long, default_value_t = 0)]
    pub sharding_activation_height: u64,

    // Strict Config V2 Fields
    #[arg(long, default_value = "rpc")]
    pub role: String, // validator | sentry | seed | rpc | archive | relayer

    #[arg(long)]
    pub genesis_file: Option<String>,

    #[arg(long, default_value = "false")]
    pub mobile_mode: bool,

    /// Battery level this node starts at, 0 to 100. Only read when
    /// `--mobile-mode` is set.
    ///
    /// The peer cap, the storage sweep and the challenge budget are all
    /// derived from it through `network::mobile::MobileNodeProfile`, so a
    /// node started at 5% on battery holds four peers and declines storage
    /// work, where `--mobile-mode` alone used to hold ten and sweep hourly
    /// regardless.
    #[arg(long, default_value = "100")]
    pub mobile_battery_pct: u8,

    /// Whether the device is on mains. Only read when `--mobile-mode` is set.
    /// Takes a value (`--mobile-charging=false`): a bare flag with a `true`
    /// default could never select the battery branch.
    #[arg(long, default_value = "true", action = clap::ArgAction::Set)]
    pub mobile_charging: bool,

    /// The directory of the node database; `--db-path` under another name.
    #[arg(long, conflicts_with = "db_path")]
    pub data_dir: Option<String>,

    #[arg(long)]
    pub snapshot_dir: Option<String>,

    #[arg(long)]
    pub backup_dir: Option<String>,

    #[arg(long)]
    pub backups_enabled: Option<bool>,

    #[arg(long, default_value = "3600")]
    pub backup_interval_secs: u64,

    #[arg(long, default_value = "24")]
    pub backup_retention_count: usize,

    /// Write one verified backup and exit.
    #[arg(long)]
    pub backup_now: bool,

    /// Print the `OpenRPC` document of this node's JSON-RPC surface and exit
    /// (the same document `rpc.discover` answers; `docs/openrpc.json` is a
    /// copy of it).
    #[arg(long)]
    pub print_openrpc: bool,

    /// Restore a backup into `db_path` (which must be empty) and exit.
    #[arg(long)]
    pub restore_backup: Option<String>,

    /// Migrate an existing database at path to `ConsensusStateV2` schema (requires atomic backup first) and exit.
    #[arg(long)]
    pub migrate_v2: Option<String>,

    #[arg(long)]
    pub p2p_identity_file: Option<String>,

    #[arg(long)]
    pub dns_seeds: Vec<String>,

    /// Sentry shield endpoints (`<Multiaddr>/p2p/<PeerId>`) for a shielded
    /// `validator` node. When set, the validator connects exclusively to these
    /// sentry peers and blocks all direct public inbound and outbound P2P links.
    #[arg(long, value_delimiter = ',')]
    pub sentry_peers: Vec<String>,

    /// Protected upstream validator identities (`<PeerId>` or
    /// `<Multiaddr>/p2p/<PeerId>`) shielded by a `sentry` node.
    #[arg(long, value_delimiter = ',')]
    pub validator_peers: Vec<String>,

    #[arg(long)]
    pub max_peers: Option<usize>,

    #[arg(long)]
    pub banned_peer_db: Option<String>,

    /// Where a validator's vote high-water marks are persisted.
    ///
    /// Defaults to `./data/<network>/validators/<validator address>/vote-history.json`:
    /// the marks belong to the signing key and outlive a new P2P identity. Without them a
    /// Restart re-signs heights this key has already voted at, which across a
    /// Reorg is equivocation and costs half the bond.
    #[arg(long)]
    pub vote_history_db: Option<String>,

    #[arg(long)]
    pub mdns_enabled: Option<bool>,

    /// Optional IP address to bind the P2P listener to instead of `0.0.0.0`
    /// (for example a private VPC IP like `10.10.0.5` on a shielded validator).
    #[arg(long)]
    pub p2p_listen_addr: Option<String>,

    /// Optional additional private VPC multiaddr for a sentry node's shielded
    /// validator link (for example `/ip4/10.10.0.11/tcp/30334`).
    #[arg(long)]
    pub p2p_private_listen_addr: Option<String>,

    /// `PeerId`s of private validators shielded behind this sentry node (never
    /// entered into Kademlia/PEX and protected from eviction).
    #[arg(long)]
    pub private_peers: Vec<String>,

    /// `PeerId`s exempt from `max_peers` eviction and `/24` subnet caps.
    #[arg(long)]
    pub unconditional_peers: Vec<String>,

    /// Allowed private VPC/VPN CIDRs (e.g. `10.10.0.0/16`, `100.64.0.0/10`)
    /// enforced on validator <-> sentry links.
    #[arg(long)]
    pub allowed_private_cidrs: Vec<String>,

    /// Disable Kademlia/mDNS/DNS/bootnode peer discovery. Always forced `true`
    /// for shielded validators.
    #[arg(long)]
    pub disable_peer_discovery: Option<bool>,

    /// Require validator <-> sentry links to use private/VPN IPs or
    /// `allowed_private_cidrs` (defaults to `true` for shielded validators).
    #[arg(long)]
    pub strict_private_network: Option<bool>,
    /// `[p2p] relay`.
    #[arg(skip)]
    pub relay: crate::network::node::RelayUse,
    /// `[p2p] relay_offer_kbps`.
    #[arg(skip)]
    pub relay_offer_kbps: Option<u64>,
    /// `[p2p] relay_offer_addrs`.
    #[arg(skip)]
    pub relay_offer_addrs: Vec<String>,

    #[arg(long)]
    pub rpc_public_listener: Option<String>,

    #[arg(long)]
    pub rpc_operator_listener: Option<String>,

    #[arg(long)]
    pub rpc_trusted_proxies: Vec<String>,

    /// PEM certificate chain for the in-process RPC TLS listener.
    /// Needs `--rpc-tls-key-file` too. The listener offers X25519MLKEM768 only.
    #[arg(long)]
    pub rpc_tls_cert_file: Option<String>,

    /// PEM private key (PKCS#8, PKCS#1 or SEC1) for the RPC TLS listener.
    #[arg(long)]
    pub rpc_tls_key_file: Option<String>,

    #[arg(long)]
    pub metrics_listener: Option<String>,

    #[arg(long)]
    pub signer_backend: Option<String>, // local | softhsm | pkcs11

    /// The backend exactly as configured, before canonicalisation.
    ///
    /// `canonical_signer_backend` maps `softhsm` onto `pkcs11` so the signer
    /// wiring has one name to match on. That is correct for construction and
    /// wrong for policy: mainnet admission has to distinguish a hardware token
    /// from a software one, and by the time it runs the difference is gone.
    /// Not a CLI flag - it is filled in wherever the canonical value is set.
    #[arg(skip)]
    pub raw_signer_backend: Option<String>,

    #[arg(long)]
    pub pkcs11_module_path: Option<String>,

    #[arg(long)]
    pub pkcs11_slot_id: Option<u64>,

    /// Label of the token to sign with. The slot is looked up by this label
    /// at start, because a token's slot id is not stable: `SoftHSM2` moves an
    /// initialised token to a new slot id. With a slot id set as well, the
    /// two must name the same slot.
    #[arg(long)]
    pub pkcs11_token_label: Option<String>,

    #[arg(long)]
    pub pkcs11_token_pin_env: Option<String>,

    /// Label that picks the consensus key when the slot holds more than one Ed25519 pair.
    /// Without it the slot must hold exactly one Ed25519 pair.
    #[arg(long)]
    pub pkcs11_key_label: Option<String>,

    #[arg(long, default_value = "./data/hsm/socket.sock")]
    pub hsm_socket_path: String,

    /// Label of the token object the vendor-native BLS mechanism signs
    /// through (). Defaults to the compiled-in `BUD_BLS_KEY`.
    #[arg(long)]
    pub pkcs11_bls_key_label: Option<String>,
    /// Vendor-native BLS mechanism ID for PKCS#11.
    #[arg(long)]
    pub pkcs11_bls_mechanism: Option<String>,
    /// Operator-configured BLS public key (hex), cross-checked against the
    /// HSM-held `PUBLIC_KEY` object at startup.
    #[arg(long)]
    pub pkcs11_bls_public_key: Option<String>,

    /// Enable the node-local pruning manager. Consensus governance is always
    /// represented by its signed `Vote` transactions; it is not a startup
    /// feature switch.
    #[arg(long)]
    pub features_pruning: bool,

    #[arg(long)]
    pub features_verify_merkle: bool,

    /// Archive node: snapshots still run, but every block keeps its body
    /// (only meaningful together with the pruning feature; without it there
    /// is nothing to suppress).
    #[arg(long)]
    pub features_archive_mode: bool,
    // --- Outbound bridge (relayer) ---
    //
    // `RelayerWorker::with_adapters` existed and nothing called it, because
    // the node carried no way to say what an adapter should point at.
    // The `--evm-bridge-address` registration
    // is REMOVED. The EVM bridge leg has no live end-to-end route (the
    // off-chain half is a stub that refuses at broadcast), and a registration
    // surface that reads as "production" while the leg cannot operate is prevented.
    // Outbound EVM relay stays off until the real receipt flow
    // lands; there is nothing safe to point the adapter at.
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            given_flags: std::collections::BTreeSet::new(),
            network: Network::Devnet,
            consensus: None,
            difficulty: 2,
            min_stake: 1000,
            privacy: PrivacyLevel::None,
            ring_size: 11,
            port: None,
            bootstrap: None,
            bootnodes: Vec::new(),
            archive_bootnodes: Vec::new(),
            db_path: "./data/budlum.db".to_string(),
            validators_file: "./validators.json".to_string(),
            validator_address: None,
            dial: None,
            chain_id: None,
            validator_key_file: None,
            aggregator_key_file: None,
            custody_duty_key_file: None,
            custody_duty_password_file: None,
            custody_enabled: None,
            gateway_key_file: None,
            gateway_password_file: None,
            gateway_spool_max_bytes: None,
            gateway_sessions: None,
            gateway_sessions_per_account: None,
            gateway_daily_bytes_per_account: None,
            gateway_deepen: None,
            party: crate::network::party::PartyConfig::default(),
            gen_key: None,
            rpc_host: "127.0.0.1".to_string(),
            rpc_port: 8545,
            config: None,
            metrics_port: 9090,
            rpc_enabled: true,
            // (security audit wiring) secure-by-default for
            // NodeConfig::default. The previous `false` here meant
            // `main.rs:557`'s `RpcSecurityConfig::from_env(config.rpc_auth_required, ...)`
            // Silently opened a public, unauthenticated RPC at startup
            // Unless an operator flipped this in a config file. The
            // Operator can still set `auth_required = false` explicitly
            // Via `[rpc] auth_required = false` in their TOML (or by
            // Setting `BUDLUM_RPC_AUTH_REQUIRED=0` in env), but a
            // Forgetful operator no longer ships an open node.
            rpc_auth_required: true,
            rpc_operator_auth_required: false,
            rpc_api_key_env: None,
            // Same reasoning: empty `allowed_ips` means "allow all" in
            // The runtime check, so we now default to localhost-only and
            // Require an explicit opt-out to broaden.
            rpc_allowed_ips: vec!["127.0.0.1".to_string(), "::1".to_string()],
            rpc_cors_origins: Vec::new(),
            rpc_rate_limit_per_minute: None,
            validators_file_cli: None,
            check_db: false,
            repair_db: false,
            sharding_enabled: false,
            sharding_num_shards: 1,
            sharding_activation_height: 0,
            role: "rpc".to_string(),
            mobile_mode: false,
            mobile_battery_pct: 100,
            mobile_charging: true,
            genesis_file: None,
            data_dir: None,
            snapshot_dir: None,
            backup_dir: None,
            backups_enabled: None,
            backup_interval_secs: 3600,
            backup_retention_count: 24,
            backup_now: false,
            print_openrpc: false,
            restore_backup: None,
            migrate_v2: None,
            p2p_identity_file: None,
            dns_seeds: Vec::new(),
            sentry_peers: Vec::new(),
            validator_peers: Vec::new(),
            max_peers: None,
            banned_peer_db: None,
            vote_history_db: None,
            mdns_enabled: None,
            p2p_listen_addr: None,
            p2p_private_listen_addr: None,
            private_peers: Vec::new(),
            unconditional_peers: Vec::new(),
            allowed_private_cidrs: Vec::new(),
            disable_peer_discovery: None,
            strict_private_network: None,
            relay: crate::network::node::RelayUse::default(),
            relay_offer_kbps: None,
            relay_offer_addrs: Vec::new(),
            rpc_public_listener: None,
            rpc_operator_listener: None,
            rpc_trusted_proxies: Vec::new(),
            rpc_tls_cert_file: None,
            rpc_tls_key_file: None,
            metrics_listener: None,
            signer_backend: None,
            raw_signer_backend: None,
            pkcs11_module_path: None,
            pkcs11_slot_id: None,
            pkcs11_token_label: None,
            pkcs11_token_pin_env: None,
            pkcs11_key_label: None,
            pkcs11_bls_key_label: None,
            hsm_socket_path: "./data/hsm/socket.sock".to_string(),
            pkcs11_bls_mechanism: None,
            pkcs11_bls_public_key: None,
            features_pruning: false,
            features_verify_merkle: false,
            features_archive_mode: false,
        }
    }
}

// Strict Config V2 typed configuration structure.
// Any unknown field will throw a deserialization error.
#[derive(Debug, serde::Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileConfig {
    pub network: Option<NetworkSection>,
    pub node: Option<NodeSection>,
    pub storage: Option<StorageSection>,
    pub p2p: Option<P2pSection>,
    pub rpc: Option<RpcSection>,
    pub metrics: Option<MetricsSection>,
    pub validator: Option<ValidatorSection>,
    pub features: Option<FeaturesSection>,
    pub consensus: Option<ConsensusSection>, // for integration of other sections
    pub custody: Option<CustodySection>,
    pub gateway: Option<GatewaySection>,
    pub party: Option<crate::network::party::PartyConfig>,
}

/// `[custody]`: the custody duty worker.
///
/// Convenience: the `[custody]` table of the node config file, read into `FileConfig::custody`.
#[derive(Debug, serde::Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub struct CustodySection {
    /// The validator account's wallet key file.
    pub duty_key_file: Option<String>,
    /// The file holding its password; else `BUD_WALLET_PASSWORD`.
    pub duty_password_file: Option<String>,
    /// Whether the worker runs; on when a key file is set.
    pub enabled: Option<bool>,
}

/// `[gateway]`: the key this node shares volumes with.
///
/// Convenience: the `[gateway]` table of the node config file, read into `FileConfig::gateway`.
#[derive(Debug, serde::Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub struct GatewaySection {
    /// The gateway account's wallet key file.
    pub key_file: Option<String>,
    /// The file holding its password; else `BUD_WALLET_PASSWORD`.
    pub password_file: Option<String>,
    /// Content bytes kept on disk at once for upload sessions.
    pub spool_max_bytes: Option<u64>,
    /// Open upload sessions.
    #[serde(alias = "sessions_per_gateway")]
    pub sessions: Option<u32>,
    /// Open upload sessions of one account.
    pub sessions_per_account: Option<u32>,
    /// Bytes one account may upload in a day; no bound unless set.
    #[serde(alias = "daily_upload_bytes_per_account")]
    pub daily_bytes_per_account: Option<u64>,
    /// Whether the gateway looks for shorter videos of public objects while
    /// it is idle and proposes them; off unless set.
    pub deepen: Option<bool>,
}

#[derive(Debug, serde::Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct NetworkSection {
    pub profile: Option<String>,
    pub chain_id: Option<u64>,
    pub genesis_file: Option<String>,
    pub name: Option<String>, // backwards-compatibility alias for profile in tests
    pub port: Option<u16>,    // backwards-compatibility alias in tests
}

#[derive(Debug, serde::Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct NodeSection {
    pub role: Option<String>, // validator | sentry | seed | rpc | archive | relayer
    /// Alias: full | archive. `archive` normalizes to role=archive;
    /// `full` is compatible with validator/sentry/seed/rpc but not archive.
    pub mode: Option<String>,
    pub dial: Option<String>,
}

#[derive(Debug, serde::Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct StorageSection {
    pub data_dir: Option<String>,
    pub snapshot_dir: Option<String>,
    pub backup_dir: Option<String>,
    pub backups_enabled: Option<bool>,
    pub backup_interval_secs: Option<u64>,
    pub backup_retention_count: Option<usize>,
    pub db_path: Option<String>, // backwards-compatibility alias
}

#[derive(Debug, serde::Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct P2pSection {
    pub identity_file: Option<String>,
    pub bootnodes: Option<Vec<String>>,
    /// Archive bootnodes that serve witnesses (`/budlum/witness/1.0.0`).
    pub archive_bootnodes: Option<Vec<String>>,
    pub dns_seeds: Option<Vec<String>>,
    /// Sentry node multiaddrs (`/ip4/.../tcp/.../p2p/<PeerId>`) shielding a validator.
    pub sentry_peers: Option<Vec<String>>,
    /// Upstream validator `PeerId`s or private multiaddrs protected by a sentry node.
    pub validator_peers: Option<Vec<String>>,
    pub max_peers: Option<usize>,
    pub banned_peer_db: Option<String>,
    pub vote_history_db: Option<String>,
    pub mdns_enabled: Option<bool>,
    pub listen_addr: Option<String>,
    pub private_listen_addr: Option<String>,
    pub private_peers: Option<Vec<String>>,
    pub unconditional_peers: Option<Vec<String>>,
    pub allowed_private_cidrs: Option<Vec<String>>,
    pub disable_peer_discovery: Option<bool>,
    pub strict_private_network: Option<bool>,
    /// When party sessions are reached through relays: `auto`, `always` or
    /// `never`.
    pub relay: Option<crate::network::node::RelayUse>,
    /// The relay this node offers, in kilobits a second; its registration
    /// names the same.
    pub relay_offer_kbps: Option<u64>,
    /// The public addresses of that relay.
    pub relay_offer_addrs: Option<Vec<String>>,
}

#[derive(Debug, serde::Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct RpcSection {
    pub public_listener: Option<String>,
    pub operator_listener: Option<String>,
    pub trusted_proxies: Option<Vec<String>>,
    pub tls_cert_file: Option<String>,
    pub tls_key_file: Option<String>,
    pub enabled: Option<bool>,
    pub api_key_env: Option<String>,
    pub host: Option<String>, // backwards-compatibility
    pub port: Option<u16>,    // backwards-compatibility
    pub auth_required: Option<bool>,
    pub operator_auth_required: Option<bool>,
    pub allowed_ips: Option<Vec<String>>,
    pub cors_origins: Option<Vec<String>>,
    pub rate_limit_per_minute: Option<u64>,
}

#[derive(Debug, serde::Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct MetricsSection {
    pub listener: Option<String>,
    pub port: Option<u16>, // backwards-compatibility
}

#[derive(Debug, serde::Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct ValidatorSection {
    pub signer: Option<SignerSection>,
    pub key_file: Option<String>, // backwards-compatibility
    pub backend: Option<String>,  // backwards-compatibility
    pub address: Option<String>,  // backwards-compatibility
    pub aggregator_key_file: Option<String>,
}

#[derive(Debug, serde::Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignerSection {
    pub backend: Option<String>, // local | softhsm | pkcs11
    pub pkcs11: Option<Pkcs11Section>,
    pub hsm_socket_path: Option<String>,
}

#[derive(Debug, serde::Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pkcs11Section {
    pub module_path: Option<String>,
    pub slot_id: Option<u64>,
    /// Label of the token; see `Config::pkcs11_token_label`.
    pub token_label: Option<String>,
    pub token_pin_env: Option<String>,
    /// Vendor-native BLS mechanism ID.
    /// Hex or decimal string (e.g. "0x80000001" or "2147483649").
    /// If absent, BLS signing falls back to software (data object).
    pub bls_mechanism: Option<String>,
    /// Operator-configured BLS public key (hex) for the startup
    /// cross-check.
    pub bls_public_key: Option<String>,
    /// Label of the token object the vendor-native BLS mechanism signs
    /// through (). Absent means the compiled-in `BUD_BLS_KEY`, which is
    /// what every existing deployment uses.
    pub bls_key_label: Option<String>,
}

#[derive(Debug, serde::Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct FeaturesSection {
    pub pruning: Option<bool>,
    /// Legacy configuration field. Testnet keeps `VerifyMerkle` closed until
    /// its opening gate passes; this value does not activate the opcode.
    pub verify_merkle: Option<bool>,
    /// Mobile mode (lightweight P2P/sharding)
    pub mobile_mode: Option<bool>,
    /// Archive node: full block history retained even when pruning runs.
    pub archive_mode: Option<bool>,
}

#[derive(Debug, serde::Deserialize, Default, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConsensusSection {
    #[serde(rename = "type")]
    pub consensus_type: Option<String>,
    pub min_stake: Option<u64>,
    pub epoch_len: Option<u64>,
}

// Backwards-compatibility legacy config format.
// If V2 config parsing fails due to unknown fields, we try legacy config only if it does not contain strict section markers.
#[derive(Debug, serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct LegacyFileConfig {
    pub network: Option<String>,
    pub consensus: Option<String>,
    pub difficulty: Option<usize>,
    pub min_stake: Option<u64>,
    pub port: Option<u16>,
    pub db_path: Option<String>,
    pub rpc_host: Option<String>,
    pub rpc_port: Option<u16>,
    pub metrics_port: Option<u16>,
    pub bootstrap: Option<String>,
    pub validator_key_file: Option<String>,
    pub validator_address: Option<String>,
}

impl NodeConfig {
    /// Clap leaves the `#[arg(skip)]` RPC fields at type defaults (auth off,
    /// allow list empty). Restore the secure `Default` values before the file
    /// and environment overlays, so a flags-only start keeps them.
    fn apply_secure_rpc_defaults(&mut self) {
        let secure = Self::default();
        self.rpc_auth_required = secure.rpc_auth_required;
        self.rpc_allowed_ips = secure.rpc_allowed_ips;
    }

    /// The configuration of this process's command line. Clap's own `parse`
    /// does not tell a typed flag from its default, so a config file replaced
    /// both.
    #[must_use]
    pub fn from_command_line() -> Self {
        Self::from_matches(&Self::command().get_matches()).unwrap_or_else(|e| e.exit())
    }

    fn from_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        let mut config = Self::from_arg_matches(matches)?;
        config.given_flags = Self::command()
            .get_arguments()
            .map(|arg| arg.get_id().as_str())
            .filter(|id| matches.value_source(id) == Some(clap::parser::ValueSource::CommandLine))
            .map(ToOwned::to_owned)
            .collect();
        if let Some(data_dir) = &config.data_dir {
            config.db_path.clone_from(data_dir);
            config.given_flags.insert("db_path".into());
        }
        Ok(config)
    }

    /// Puts back every flag of `typed` that the file or the environment
    /// replaced. An operator who restores a backup into `--db-path`, or shuts
    /// the RPC with `--role validator`, gets that and not the file's answer.
    fn keep_given_flags(&mut self, typed: &Self) {
        let given = |name: &str| typed.given_flags.contains(name);
        macro_rules! keep {
            ($($field:ident),+ $(,)?) => {
                $(if given(stringify!($field)) {
                    self.$field.clone_from(&typed.$field);
                })+
            };
        }
        keep!(
            network,
            role,
            chain_id,
            db_path,
            difficulty,
            min_stake,
            validator_key_file,
            sentry_peers,
            validator_peers,
            mobile_mode,
            backup_interval_secs,
            backup_retention_count,
            hsm_socket_path,
            features_pruning,
            features_verify_merkle,
            features_archive_mode,
            rpc_host,
            rpc_port,
            rpc_public_listener,
            metrics_port,
            metrics_listener,
        );
        if given("rpc_public_listener") {
            if let Some((host, port)) = self.rpc_public_listener.as_deref().and_then(parse_listener)
            {
                self.rpc_host = host;
                self.rpc_port = port;
            }
        } else if self.rpc_public_listener.is_some() && (given("rpc_host") || given("rpc_port")) {
            self.rpc_public_listener = Some(listener_string(&self.rpc_host, self.rpc_port));
        }
        if given("metrics_port") && !given("metrics_listener") {
            let listener = self.metrics_listener.as_deref().and_then(parse_listener);
            self.metrics_listener =
                listener.map(|(host, _)| listener_string(&host, self.metrics_port));
        }
    }

    pub fn load_with_file(&mut self) {
        self.apply_secure_rpc_defaults();
        let typed = self.clone();
        if let Some(path) = self.config.clone() {
            let content = read_to_string_bounded(Path::new(&path), MAX_CONFIG_FILE_BYTES)
                .unwrap_or_else(|e| {
                    eprintln!("CRITICAL ERROR: Failed to read config file at {path}: {e}");
                    std::process::exit(1);
                });

            // 1. Parse the file first, then overlay environment values.
            match toml::from_str::<FileConfig>(&content) {
                Ok(fc) => {
                    self.apply_file_config(fc);
                    println!("Loaded Strict Config V2 from: {path}");
                }
                Err(e) => {
                    // Try to parse as legacy config to see if it is valid legacy format
                    if let Ok(legacy) = toml::from_str::<LegacyFileConfig>(&content) {
                        eprintln!("WARNING: Config parsed as legacy format, please migrate to Strict Config V2!");
                        self.apply_legacy_config(legacy);
                    } else {
                        eprintln!(
                            "CRITICAL CONFIGURATION ERROR: Failed to parse TOML configuration."
                        );
                        eprintln!("Details: {e}");
                        eprintln!(
                            "Ensure there are no unknown/invalid fields or wrong section blocks."
                        );
                        std::process::exit(1);
                    }
                }
            }
        }

        // Environment values override file configuration and also work without a config file.
        self.load_from_env();

        // What the operator typed for this start wins over both.
        self.keep_given_flags(&typed);

        // Strict runtime rules apply equally to file-based and CLI-only starts.
        self.validate_strict_rules();

        // Node roles control whether public listeners may start.
        self.apply_role_rules();
    }

    fn apply_file_config(&mut self, fc: FileConfig) {
        if let Some(network) = fc.network {
            let profile_name = network.profile.or(network.name);
            if let Some(profile) = profile_name {
                self.network = network_named("[network] profile", &profile);
            }
            if self.chain_id.is_none() {
                self.chain_id = network.chain_id;
            }
            if self.port.is_none() {
                self.port = network.port;
            }
            if self.genesis_file.is_none() {
                self.genesis_file = network.genesis_file;
            }
        }

        if let Some(node) = fc.node {
            if let Some(role) = node.role {
                match role.as_str() {
                    // `relayer` is the in-node cross-chain relay worker
                    // (`main.rs` starts it for this role and for validators).
                    // It was accepted on the command line and refused here,
                    // so a TOML `role = "relayer"` exited before the worker
                    // could start.
                    "validator" | "sentry" | "seed" | "rpc" | "archive" | "relayer" => {
                        self.role = role;
                    }
                    other => {
                        eprintln!("CRITICAL: Invalid node role '{other}'");
                        std::process::exit(1);
                    }
                }
            }
            if let Some(mode) = node.mode {
                match mode.as_str() {
                    "archive" => self.role = "archive".to_string(),
                    "full" if self.role != "archive" => {}
                    "full" => {
                        eprintln!("CRITICAL: node.mode='full' conflicts with role='archive'");
                        std::process::exit(1);
                    }
                    other => {
                        eprintln!("CRITICAL: Invalid node mode '{other}'");
                        std::process::exit(1);
                    }
                }
            }
            if self.dial.is_none() {
                self.dial = node.dial;
            }
        }

        if let Some(storage) = fc.storage {
            if let Some(data_dir) = storage.data_dir.or(storage.db_path) {
                self.db_path = data_dir.clone();
                self.data_dir = Some(data_dir);
            }
            if self.snapshot_dir.is_none() {
                self.snapshot_dir = storage.snapshot_dir;
            }
            if self.backup_dir.is_none() {
                self.backup_dir = storage.backup_dir;
            }
            if self.backups_enabled.is_none() {
                self.backups_enabled = storage.backups_enabled;
            }
            if let Some(interval) = storage.backup_interval_secs {
                self.backup_interval_secs = interval;
            }
            if let Some(retention) = storage.backup_retention_count {
                self.backup_retention_count = retention;
            }
        }

        if let Some(p2p) = fc.p2p {
            if self.p2p_identity_file.is_none() {
                self.p2p_identity_file = p2p.identity_file;
            }
            if self.bootnodes.is_empty() {
                if let Some(addresses) = p2p.bootnodes {
                    self.bootnodes.extend(addresses);
                }
            }
            if self.archive_bootnodes.is_empty() {
                if let Some(addresses) = p2p.archive_bootnodes {
                    self.archive_bootnodes = addresses;
                }
            }
            if self.dns_seeds.is_empty() {
                if let Some(seeds) = p2p.dns_seeds {
                    self.dns_seeds = seeds;
                }
            }
            if self.sentry_peers.is_empty() {
                if let Some(peers) = p2p.sentry_peers {
                    self.sentry_peers = peers;
                }
            }
            if self.validator_peers.is_empty() {
                if let Some(peers) = p2p.validator_peers {
                    self.validator_peers = peers;
                }
            }
            if self.max_peers.is_none() {
                self.max_peers = p2p.max_peers;
            }
            if self.banned_peer_db.is_none() {
                self.banned_peer_db = p2p.banned_peer_db;
            }
            if self.vote_history_db.is_none() {
                self.vote_history_db = p2p.vote_history_db;
            }
            if self.mdns_enabled.is_none() {
                self.mdns_enabled = p2p.mdns_enabled;
            }
            if self.p2p_listen_addr.is_none() {
                self.p2p_listen_addr = p2p.listen_addr;
            }
            if self.p2p_private_listen_addr.is_none() {
                self.p2p_private_listen_addr = p2p.private_listen_addr;
            }
            if self.private_peers.is_empty() {
                if let Some(peers) = p2p.private_peers {
                    self.private_peers = peers;
                }
            }
            if self.unconditional_peers.is_empty() {
                if let Some(peers) = p2p.unconditional_peers {
                    self.unconditional_peers = peers;
                }
            }
            if self.allowed_private_cidrs.is_empty() {
                if let Some(cidrs) = p2p.allowed_private_cidrs {
                    self.allowed_private_cidrs = cidrs;
                }
            }
            if self.disable_peer_discovery.is_none() {
                self.disable_peer_discovery = p2p.disable_peer_discovery;
            }
            if self.strict_private_network.is_none() {
                self.strict_private_network = p2p.strict_private_network;
            }
            self.relay = p2p.relay.unwrap_or_default();
            self.relay_offer_kbps = p2p.relay_offer_kbps;
            self.relay_offer_addrs = p2p.relay_offer_addrs.unwrap_or_default();
            if self.bootstrap.is_none() {
                self.bootstrap = self.bootnodes.first().cloned();
            }
        }

        if let Some(rpc) = fc.rpc {
            if let Some(enabled) = rpc.enabled {
                self.rpc_enabled = enabled;
            }
            if let Some(api_key_env) = rpc.api_key_env {
                self.rpc_api_key_env = Some(api_key_env);
            }
            if let Some(public_listener) = rpc.public_listener.or_else(|| {
                if let (Some(h), Some(p)) = (&rpc.host, rpc.port) {
                    Some(listener_string(h, p))
                } else {
                    None
                }
            }) {
                self.rpc_public_listener = Some(public_listener.clone());
                if let Some((host, port)) = parse_listener(&public_listener) {
                    self.rpc_host = host;
                    self.rpc_port = port;
                }
            }
            if self.rpc_operator_listener.is_none() {
                self.rpc_operator_listener = rpc.operator_listener;
            }
            if self.rpc_trusted_proxies.is_empty() {
                if let Some(proxies) = rpc.trusted_proxies {
                    self.rpc_trusted_proxies = proxies;
                }
            }
            if self.rpc_tls_cert_file.is_none() {
                self.rpc_tls_cert_file = rpc.tls_cert_file;
            }
            if self.rpc_tls_key_file.is_none() {
                self.rpc_tls_key_file = rpc.tls_key_file;
            }
            if let Some(allowed) = rpc.allowed_ips {
                self.rpc_allowed_ips = allowed;
            }
            if self.rpc_cors_origins.is_empty() {
                if let Some(cors) = rpc.cors_origins {
                    self.rpc_cors_origins = cors;
                }
            }
            if self.rpc_rate_limit_per_minute.is_none() {
                self.rpc_rate_limit_per_minute = rpc.rate_limit_per_minute;
            }
            if let Some(auth) = rpc.auth_required {
                self.rpc_auth_required = auth;
            }
            if let Some(op_auth) = rpc.operator_auth_required {
                self.rpc_operator_auth_required = op_auth;
            }
        }

        if let Some(metrics) = fc.metrics {
            if self.metrics_listener.is_none() {
                if let Some(listener) = metrics
                    .listener
                    .or_else(|| metrics.port.map(|p| format!("127.0.0.1:{p}")))
                {
                    self.metrics_listener = Some(listener.clone());
                    if let Some((_, port)) = parse_listener(&listener) {
                        self.metrics_port = port;
                    }
                }
            }
        }

        if let Some(validator) = fc.validator {
            let legacy_backend = validator.backend.clone();
            if let Some(ref backend) = legacy_backend {
                let canonical = canonical_signer_backend(backend).unwrap_or_else(|err| {
                    eprintln!("CRITICAL: Invalid validator backend '{backend}': {err}");
                    std::process::exit(1);
                });
                if let Some(existing) = self.signer_backend.as_deref() {
                    let existing =
                        canonical_signer_backend(existing).unwrap_or(existing.to_string());
                    if existing != canonical {
                        eprintln!(
                            "CRITICAL: validator.backend conflicts with validator.signer.backend"
                        );
                        std::process::exit(1);
                    }
                } else {
                    self.raw_signer_backend = Some(backend.clone());
                    self.signer_backend = Some(canonical);
                }
            }
            if let Some(signer) = validator.signer {
                if let Some(backend) = signer.backend {
                    let canonical = canonical_signer_backend(&backend).unwrap_or_else(|err| {
                        eprintln!("CRITICAL: Invalid validator signer backend '{backend}': {err}");
                        std::process::exit(1);
                    });
                    if let Some(existing) = self.signer_backend.as_deref() {
                        let existing =
                            canonical_signer_backend(existing).unwrap_or(existing.to_string());
                        if existing != canonical {
                            eprintln!(
                                "CRITICAL: validator.backend conflicts with validator.signer.backend"
                            );
                            std::process::exit(1);
                        }
                    } else {
                        self.raw_signer_backend = Some(backend);
                        self.signer_backend = Some(canonical);
                    }
                }
                if let Some(pkcs11) = signer.pkcs11 {
                    if self.pkcs11_module_path.is_none() {
                        self.pkcs11_module_path = pkcs11.module_path;
                    }
                    if self.pkcs11_slot_id.is_none() {
                        self.pkcs11_slot_id = pkcs11.slot_id;
                    }
                    if self.pkcs11_token_label.is_none() {
                        self.pkcs11_token_label = pkcs11.token_label;
                    }
                    if self.pkcs11_token_pin_env.is_none() {
                        self.pkcs11_token_pin_env = pkcs11.token_pin_env;
                    }
                    // Vendor-native BLS mechanism ID
                    if self.pkcs11_bls_mechanism.is_none() {
                        self.pkcs11_bls_mechanism = pkcs11.bls_mechanism;
                    }
                    if self.pkcs11_bls_public_key.is_none() {
                        self.pkcs11_bls_public_key = pkcs11.bls_public_key;
                    }
                    if self.pkcs11_bls_key_label.is_none() {
                        self.pkcs11_bls_key_label = pkcs11.bls_key_label;
                    }
                }
                if let Some(socket) = signer.hsm_socket_path {
                    self.hsm_socket_path = socket;
                }
            }
            if self.validator_key_file.is_none() {
                self.validator_key_file = validator.key_file;
            }
            if self.validator_address.is_none() {
                self.validator_address = validator.address;
            }
            if self.aggregator_key_file.is_none() {
                self.aggregator_key_file = validator.aggregator_key_file;
            }
        }

        if let Some(party) = fc.party {
            self.party = party;
        }
        if let Some(custody) = fc.custody {
            if self.custody_duty_key_file.is_none() {
                self.custody_duty_key_file = custody.duty_key_file;
            }
            if self.custody_duty_password_file.is_none() {
                self.custody_duty_password_file = custody.duty_password_file;
            }
            if self.custody_enabled.is_none() {
                self.custody_enabled = custody.enabled;
            }
        }

        if let Some(gateway) = fc.gateway {
            if self.gateway_key_file.is_none() {
                self.gateway_key_file = gateway.key_file;
            }
            if self.gateway_password_file.is_none() {
                self.gateway_password_file = gateway.password_file;
            }
            self.gateway_spool_max_bytes = self.gateway_spool_max_bytes.or(gateway.spool_max_bytes);
            self.gateway_sessions = self.gateway_sessions.or(gateway.sessions);
            self.gateway_sessions_per_account = self
                .gateway_sessions_per_account
                .or(gateway.sessions_per_account);
            self.gateway_daily_bytes_per_account = self
                .gateway_daily_bytes_per_account
                .or(gateway.daily_bytes_per_account);
            self.gateway_deepen = self.gateway_deepen.or(gateway.deepen);
        }

        if let Some(features) = fc.features {
            if let Some(pruning) = features.pruning {
                self.features_pruning = pruning;
            }
            if let Some(vm) = features.verify_merkle {
                self.features_verify_merkle = vm;
            }
            if let Some(archive) = features.archive_mode {
                self.features_archive_mode = archive;
            }
            if let Some(mobile) = features.mobile_mode {
                self.mobile_mode = mobile;
            }
        }

        if let Some(consensus) = fc.consensus {
            if let Some(raw_type) = consensus.consensus_type.as_deref() {
                let parsed = match raw_type {
                    "pow" => ConsensusType::PoW,
                    "pos" => ConsensusType::PoS,
                    "poa" => ConsensusType::PoA,
                    other => {
                        eprintln!("CRITICAL: Invalid consensus.type '{other}'");
                        std::process::exit(1);
                    }
                };
                if self.consensus.is_none() {
                    self.consensus = Some(parsed);
                }
            }
            if let Some(epoch_len) = consensus.epoch_len {
                let expected = self.network.consensus_params().epoch_len;
                if epoch_len != expected {
                    eprintln!(
                        "CRITICAL: consensus.epoch_len={} is not a runtime override; network '{}' requires {}",
                        epoch_len, self.network, expected
                    );
                    std::process::exit(1);
                }
            }
            if self.min_stake == 1000 {
                if let Some(min_stake) = consensus.min_stake {
                    self.min_stake = min_stake;
                }
            }
        }
    }

    fn apply_legacy_config(&mut self, legacy: LegacyFileConfig) {
        if let Some(ref name) = legacy.network {
            self.network = network_named("the legacy config file", name);
        }
        if let Some(raw_type) = legacy.consensus.as_deref() {
            let parsed = match parse_legacy_consensus_type(raw_type) {
                Ok(kind) => kind,
                Err(msg) => {
                    eprintln!("{msg}");
                    std::process::exit(1);
                }
            };
            if self.consensus.is_none() {
                self.consensus = Some(parsed);
            }
        }
        if let Some(diff) = legacy.difficulty {
            self.difficulty = diff;
        }
        if let Some(min_s) = legacy.min_stake {
            self.min_stake = min_s;
        }
        if self.port.is_none() {
            self.port = legacy.port;
        }
        if let Some(ref db) = legacy.db_path {
            self.db_path = db.clone();
        }
        if let Some(ref rpc_h) = legacy.rpc_host {
            self.rpc_host = rpc_h.clone();
        }
        if let Some(rpc_p) = legacy.rpc_port {
            self.rpc_port = rpc_p;
        }
        if let Some(metrics_p) = legacy.metrics_port {
            self.metrics_port = metrics_p;
        }
        if self.bootstrap.is_none() {
            self.bootstrap = legacy.bootstrap;
        }
        if self.validator_key_file.is_none() {
            self.validator_key_file = legacy.validator_key_file;
        }
        if self.validator_address.is_none() {
            self.validator_address = legacy.validator_address;
        }
    }

    // Load configuration values from Environment variables.
    // Env has higher precedence than file configuration, so we only apply if not already set by Env.
    fn load_from_env(&mut self) {
        if let Ok(net) = std::env::var("BUDLUM_NETWORK") {
            self.network = network_named("BUDLUM_NETWORK", &net);
        }
        if let Ok(role) = std::env::var("BUDLUM_ROLE") {
            self.role = role;
        }
        if let Ok(chain_id) = std::env::var("BUDLUM_CHAIN_ID") {
            // A bad value must stop the node: ignoring it would skip the chain id check.
            let id = parse_env_chain_id(&chain_id).unwrap_or_else(|error| {
                eprintln!("CRITICAL: invalid BUDLUM_CHAIN_ID: {error}");
                std::process::exit(1);
            });
            self.chain_id = Some(id);
        }
        if let Ok(db) = std::env::var("BUDLUM_DB_PATH") {
            self.db_path = db;
        }
        if let Ok(key) = std::env::var("BUDLUM_VALIDATOR_KEY") {
            self.validator_key_file = Some(key);
        }
        if let Ok(auth_required) = std::env::var("BUDLUM_RPC_AUTH_REQUIRED") {
            self.rpc_auth_required = parse_env_bool(&auth_required).unwrap_or_else(|error| {
                eprintln!("CRITICAL: invalid BUDLUM_RPC_AUTH_REQUIRED: {error}");
                std::process::exit(1);
            });
        }
        if let Ok(op_auth_required) = std::env::var("BUDLUM_RPC_OPERATOR_AUTH_REQUIRED") {
            self.rpc_operator_auth_required =
                parse_env_bool(&op_auth_required).unwrap_or_else(|error| {
                    eprintln!("CRITICAL: invalid BUDLUM_RPC_OPERATOR_AUTH_REQUIRED: {error}");
                    std::process::exit(1);
                });
        }
        if let Ok(api_key_env) = std::env::var("BUDLUM_RPC_API_KEY_ENV") {
            if !api_key_env.trim().is_empty() {
                self.rpc_api_key_env = Some(api_key_env);
            }
        }
        if let Ok(allowed_ips) = std::env::var("BUDLUM_RPC_ALLOWED_IPS") {
            self.rpc_allowed_ips = allowed_ips
                .split(',')
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .map(ToOwned::to_owned)
                .collect();
        }
        if let Ok(limit) = std::env::var("BUDLUM_RPC_RATE_LIMIT_PER_MINUTE") {
            let parsed = limit.parse::<u64>().unwrap_or_else(|error| {
                eprintln!("CRITICAL: invalid BUDLUM_RPC_RATE_LIMIT_PER_MINUTE '{limit}': {error}");
                std::process::exit(1);
            });
            if parsed == 0 {
                eprintln!("CRITICAL: BUDLUM_RPC_RATE_LIMIT_PER_MINUTE must be non-zero");
                std::process::exit(1);
            }
            self.rpc_rate_limit_per_minute = Some(parsed);
        }
        if let Ok(mobile) = std::env::var("BUDLUM_MOBILE_MODE") {
            self.mobile_mode = mobile.to_lowercase() == "true" || mobile == "1";
        }
        if let Ok(sentries) = std::env::var("BUDLUM_SENTRY_PEERS") {
            self.sentry_peers = sentries
                .split(',')
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .map(ToOwned::to_owned)
                .collect();
        }
        if let Ok(validators) = std::env::var("BUDLUM_VALIDATOR_PEERS") {
            self.validator_peers = validators
                .split(',')
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .map(ToOwned::to_owned)
                .collect();
        }
    }

    /// Effective P2P connection ceiling. Explicit configuration may reduce the
    /// Profile limit for incident response, but can never raise the public
    /// Network's audited resource ceiling.
    pub fn effective_max_peers(&self) -> usize {
        let profile_cap = self.network.security_config().max_peers.max(1);
        self.max_peers.unwrap_or(profile_cap).clamp(1, profile_cap)
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    fn pruning_policy(&self) -> Result<crate::persistence::PruningPolicy, String> {
        let mode = crate::persistence::NodeMode::from_role(&self.role)
            .ok_or_else(|| format!("unknown node role '{}'", self.role))?;
        Ok(crate::persistence::PruningPolicy {
            mode,
            pruning_enabled: self.features_pruning,
            finalized_snapshot_retention: self.snapshot_dir.is_some(),
            retention_blocks: if self.features_pruning {
                crate::persistence::pruning::PRUNED_NODE_RETENTION_BLOCKS
            } else {
                u64::MAX
            },
            backups_enabled: self.backups_enabled == Some(true),
            backup_dir_configured: self.backup_dir.is_some(),
        })
    }

    /// Whether this node gives up old block bodies: the policy's own fail
    /// closed answer, so an archive role, or a policy `validate` refuses,
    /// never prunes whatever the feature flag says.
    #[must_use]
    pub fn prunes_history(&self) -> bool {
        self.pruning_policy()
            .is_ok_and(|policy| policy.should_prune_historical_state())
    }

    /// Builds and validates the active [`crate::network::sentry::SentryPolicy`]
    /// from CLI flags and TOML `[p2p]` settings.
    ///
    /// # Errors
    ///
    /// Returns [`crate::network::sentry::SentryConfigError`] if any multiaddr,
    /// peer ID, CIDR, or shielded-validator safety invariant is invalid.
    pub fn sentry_policy(
        &self,
    ) -> Result<crate::network::sentry::SentryPolicy, crate::network::sentry::SentryConfigError>
    {
        let mut combined_private_peers = self.private_peers.clone();
        for entry in &self.validator_peers {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            let peer_str = if trimmed.contains('/') {
                trimmed
                    .parse::<libp2p::Multiaddr>()
                    .ok()
                    .and_then(|ma| crate::network::sentry::peer_id_from_multiaddr(&ma))
                    .map_or_else(|| trimmed.to_string(), |id| id.to_string())
            } else {
                trimmed.to_string()
            };
            if !combined_private_peers.contains(&peer_str) {
                combined_private_peers.push(peer_str);
            }
        }
        let cfg = crate::network::sentry::SentryConfig {
            role: self.role.clone(),
            sentry_peers: self.sentry_peers.clone(),
            private_peers: combined_private_peers,
            unconditional_peers: self.unconditional_peers.clone(),
            allowed_private_cidrs: self.allowed_private_cidrs.clone(),
            disable_peer_discovery: self.disable_peer_discovery,
            strict_private_network: self.strict_private_network,
        };
        crate::network::sentry::SentryPolicy::from_config(&cfg)
    }

    // Strict validation rules for production environments (especially Mainnet profile)
    fn validate_strict_rules(&self) {
        if self.backup_interval_secs == 0 {
            eprintln!("CRITICAL CONFIGURATION ERROR: backup_interval_secs must be non-zero.");
            std::process::exit(1);
        }
        if self.backup_retention_count == 0 {
            eprintln!("CRITICAL CONFIGURATION ERROR: backup_retention_count must be non-zero.");
            std::process::exit(1);
        }
        let pruning_policy = match self.pruning_policy() {
            Ok(policy) => policy,
            Err(e) => {
                eprintln!("CRITICAL CONFIGURATION ERROR: {e}.");
                std::process::exit(1);
            }
        };
        if let Err(e) = pruning_policy.validate() {
            eprintln!("CRITICAL CONFIGURATION ERROR: {e}.");
            std::process::exit(1);
        }

        if let Err(e) = crate::network::sentry::SentryShieldConfig::from_role_and_peers(
            &self.role,
            &self.sentry_peers,
            &self.validator_peers,
            None,
        ) {
            eprintln!("CRITICAL CONFIGURATION ERROR: {e}.");
            std::process::exit(1);
        }

        if let Some(chain_id) = self.chain_id {
            let expected_chain_id = self.network.chain_id().value();
            if chain_id != expected_chain_id {
                eprintln!(
                    "CRITICAL CONFIGURATION ERROR: Network profile '{}' requires chain ID {}, got {}.",
                    self.network, expected_chain_id, chain_id
                );
                std::process::exit(1);
            }
        }

        // Sentry node architecture policy check (fails closed on malformed
        // multiaddrs, invalid CIDRs, conflicting roles, or shielded validators
        // attempting to re-enable discovery).
        let sentry_policy = self.sentry_policy().unwrap_or_else(|e| {
            eprintln!("CRITICAL SECURITY FAILURE: {e}");
            std::process::exit(1);
        });
        if sentry_policy.is_discovery_disabled() && self.mdns_enabled == Some(true) {
            eprintln!(
                "CRITICAL SECURITY FAILURE: mDNS discovery cannot be enabled when peer discovery is disabled (shielded validator)!"
            );
            std::process::exit(1);
        }
        if let Some(ref listen_ip) = self.p2p_listen_addr {
            if listen_ip.trim().parse::<std::net::IpAddr>().is_err() {
                eprintln!(
                    "CRITICAL SECURITY FAILURE: invalid p2p.listen_addr '{listen_ip}' (expected IPv4 or IPv6 address)"
                );
                std::process::exit(1);
            }
        }
        if let Some(ref priv_addr) = self.p2p_private_listen_addr {
            if priv_addr.trim().parse::<libp2p::Multiaddr>().is_err() {
                eprintln!(
                    "CRITICAL SECURITY FAILURE: invalid p2p.private_listen_addr '{priv_addr}' (expected libp2p multiaddr)"
                );
                std::process::exit(1);
            }
        }

        // MDNS is a compile-time opt-in intended only for isolated devnets.
        // Rejecting it for both public profiles prevents a `p2p-mdns` build
        // From opening the multicast parser/socket before runtime policy is
        // Applied.
        if self.network != Network::Devnet && self.mdns_enabled == Some(true) {
            eprintln!(
                "CRITICAL SECURITY FAILURE: mDNS discovery is permitted only on the Devnet profile!"
            );
            std::process::exit(1);
        }

        if self.network == Network::Mainnet {
            if let Some(reason) = self.mainnet_rpc_violation() {
                eprintln!("CRITICAL SECURITY FAILURE: {reason}");
                std::process::exit(1);
            }
            // A signing key on disk is refused on mainnet for every role and
            // consensus type. `main` loads `validator_key_file` twice before
            // the PoS engine's own refusal (for the producer address and for
            // the PoA signer), so the policy has to hold here, before any load.
            if self
                .validator_key_file
                .as_deref()
                .is_some_and(|s| !s.is_empty())
            {
                eprintln!(
                    "CRITICAL SECURITY FAILURE: mainnet refuses a signing key on disk (validator_key_file); use the PKCS#11 signer backend"
                );
                std::process::exit(1);
            }
            if self
                .aggregator_key_file
                .as_deref()
                .is_some_and(|s| !s.is_empty())
            {
                eprintln!(
                    "CRITICAL SECURITY FAILURE: mainnet refuses an aggregation seed file on disk (aggregator_key_file); use an HSM-backed signer"
                );
                std::process::exit(1);
            }
            // Rule 1 / H4.1: mainnet consensus signers - pure policy
            // (crypto::mainnet_policy).
            if self.signs_mainnet_consensus() {
                use crate::crypto::mainnet_policy::{
                    check_mainnet_validator_key_policy, MainnetValidatorKeyConfig,
                };
                let cfg = MainnetValidatorKeyConfig {
                    signer_backend: self.signer_backend.as_deref(),
                    // `signer_backend` has already been through
                    // `canonical_signer_backend`, which folds `softhsm` into
                    // `pkcs11`. The policy needs the operator's own spelling to
                    // tell a hardware token from a software one.
                    raw_signer_backend: self.raw_signer_backend.as_deref(),
                    validator_key_file: self.validator_key_file.as_deref(),
                    pkcs11_module_path: self.pkcs11_module_path.as_deref(),
                    pkcs11_token_pin_env: self.pkcs11_token_pin_env.as_deref(),
                    resolve_pin_env: true,
                };
                if let Err(v) = check_mainnet_validator_key_policy(&cfg) {
                    eprintln!("CRITICAL SECURITY FAILURE: {v}");
                    std::process::exit(1);
                }
                println!(
                    "INFO: Mainnet validator will use PKCS#11 HSM backend (module: {}, slot: {})",
                    self.pkcs11_module_path.as_deref().unwrap_or(""),
                    self.pkcs11_slot_id.unwrap_or(0)
                );
            }

            // Rule 2: No empty bootnodes on mainnet unless this validator is
            // explicitly shielded behind sentry_peers!
            let shielded_validator = self.role == "validator" && !self.sentry_peers.is_empty();
            if !shielded_validator && self.bootnodes.is_empty() && self.bootstrap.is_none() {
                eprintln!("CRITICAL SECURITY FAILURE: Mainnet profile cannot start without explicit seed/bootnodes!");
                std::process::exit(1);
            }
            if let Some(bad) = crate::core::chain_config::first_placeholder_peer(&self.sentry_peers)
            {
                eprintln!(
                    "CRITICAL SECURITY FAILURE: mainnet sentry_peers entry is still a ceremony placeholder: {bad}"
                );
                std::process::exit(1);
            }
            if let Some(bad) =
                crate::core::chain_config::first_placeholder_peer(&self.validator_peers)
            {
                eprintln!(
                    "CRITICAL SECURITY FAILURE: mainnet validator_peers entry is still a ceremony placeholder: {bad}"
                );
                std::process::exit(1);
            }

            // a node that regenerates asks archive peers for the
            // witnesses it pruned. Fewer than five distinct archive bootnodes
            // leave one failure away from no witness source.
            if let Some(reason) = self.mainnet_archive_bootnode_violation() {
                eprintln!("CRITICAL SECURITY FAILURE: {reason}");
                std::process::exit(1);
            }

            // Rule 4: No placeholder genesis files on mainnet!
            if let Some(ref genesis) = self.genesis_file {
                if genesis.contains("placeholder")
                    || genesis.contains("devnet")
                    || genesis.contains("testnet")
                {
                    eprintln!("CRITICAL SECURITY FAILURE: Placeholder genesis config is STRICTLY PROHIBITED on Mainnet!");
                    std::process::exit(1);
                }
            } else {
                eprintln!("CRITICAL SECURITY FAILURE: Genesis configuration file must be specified for Mainnet profile!");
                std::process::exit(1);
            }

            if self.features_pruning {
                eprintln!(
                    "CRITICAL SECURITY FAILURE: pruning must remain disabled for Mainnet v1."
                );
                std::process::exit(1);
            }

            // A non-empty bootnode list that still names the ceremony
            // template (RFC 5737 / "placeholder") is not a launch config.
            if let Some(bad) = crate::core::chain_config::first_placeholder_peer(&self.bootnodes) {
                eprintln!(
                    "CRITICAL SECURITY FAILURE: mainnet bootnode is still a ceremony placeholder: {bad}"
                );
                std::process::exit(1);
            }
            if let Some(bad) = crate::core::chain_config::first_placeholder_peer(&self.dns_seeds) {
                eprintln!(
                    "CRITICAL SECURITY FAILURE: mainnet DNS seed is still a ceremony placeholder: {bad}"
                );
                std::process::exit(1);
            }

            // The checked-in mainnet profile must not advertise an open
            // VerifyMerkle gate. The VM ignores this flag today; refusing it
            // here keeps a future wiring from silently enabling an unfinished
            // verifier.
            if self.features_verify_merkle {
                eprintln!(
                    "CRITICAL SECURITY FAILURE: VerifyMerkle cannot be enabled on mainnet until storage challenge proofs are checkable"
                );
                std::process::exit(1);
            }
        }
    }

    /// Whether this node signs consensus on mainnet. The engine signs with
    /// the token of the signer backend whatever role the node was given, so a
    /// configured token counts as the validator role does: the role is a label
    /// a config file makes up.
    #[must_use]
    pub fn signs_mainnet_consensus(&self) -> bool {
        let holds = |field: Option<&str>| field.is_some_and(|s| !s.is_empty());
        self.network == Network::Mainnet
            && (self.role == "validator"
                || holds(self.validator_key_file.as_deref())
                || self
                    .signer_backend
                    .as_deref()
                    .is_some_and(|backend| backend != "local"))
    }

    /// Mainnet refuses an RPC listener that has auth off or allows every
    /// address. Roles that open no listener are not checked.
    fn mainnet_rpc_violation(&self) -> Option<&'static str> {
        let exposed = match self.role.as_str() {
            "validator" | "sentry" | "seed" | "relayer" => false,
            "rpc" | "archive" => true,
            _ => self.rpc_enabled,
        };
        if !exposed {
            return None;
        }
        if !self.rpc_auth_required {
            return Some("mainnet refuses an RPC listener with auth_required = false");
        }
        if self.rpc_allowed_ips.is_empty() {
            return Some("mainnet refuses an RPC listener with an empty allowed_ips list");
        }
        match (&self.rpc_tls_cert_file, &self.rpc_tls_key_file) {
            (Some(_), None) | (None, Some(_)) => {
                return Some("rpc tls_cert_file and tls_key_file must be set together");
            }
            (None, None) if !self.public_rpc_listener_is_loopback() => {
                return Some(
                    "mainnet refuses a public RPC listener off loopback without TLS (set rpc tls_cert_file and tls_key_file)",
                );
            }
            _ => {}
        }
        None
    }

    /// The mainnet archive bootnode rule: every role except an
    /// archive node lists at least [`MAINNET_MIN_ARCHIVE_BOOTNODES`] distinct
    /// archive bootnodes, none of them a ceremony placeholder.
    #[must_use]
    pub(crate) fn mainnet_archive_bootnode_violation(&self) -> Option<String> {
        if self.role == "archive" {
            return None;
        }
        // A sentry-shielded validator communicates exclusively through its
        // sentry nodes and never dials external archive bootnodes directly.
        if self.role == "validator"
            && !self.sentry_peers.is_empty()
            && self.archive_bootnodes.is_empty()
        {
            return None;
        }
        let distinct: std::collections::BTreeSet<&str> = self
            .archive_bootnodes
            .iter()
            .map(|entry| entry.trim())
            .filter(|entry| !entry.is_empty())
            .collect();
        if distinct.len() < MAINNET_MIN_ARCHIVE_BOOTNODES {
            return Some(format!(
                "mainnet needs at least {MAINNET_MIN_ARCHIVE_BOOTNODES} distinct p2p.archive_bootnodes, got {}",
                distinct.len()
            ));
        }
        if let Some(bad) =
            crate::core::chain_config::first_placeholder_peer(&self.archive_bootnodes)
        {
            return Some(format!(
                "mainnet archive bootnode is still a ceremony placeholder: {bad}"
            ));
        }
        None
    }

    /// Whether the public RPC listener binds a loopback address only. A host
    /// name other than `localhost` is not trusted to resolve to loopback.
    fn public_rpc_listener_is_loopback(&self) -> bool {
        let listener = self
            .rpc_public_listener
            .clone()
            .unwrap_or_else(|| format!("{}:{}", self.rpc_host, self.rpc_port));
        let Some((host, _port)) = parse_listener(&listener) else {
            return false;
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    }

    // Node role based rules to avoid opening unnecessary listeners.
    fn apply_role_rules(&mut self) {
        match self.role.as_str() {
            "validator" | "sentry" | "seed" | "relayer" => {
                // Disabled public listeners for non-public-facing nodes. A
                // relayer submits proofs and signs settlements; it serves no
                // one, so it opens nothing.
                self.rpc_enabled = false;
                println!(
                    "Node started as '{}' role. Disabling public JSON-RPC listeners for safety.",
                    self.role
                );
            }
            "rpc" | "archive" => {
                // Public RPC enabled
                self.rpc_enabled = true;
            }
            _ => {}
        }
    }

    /// Reads the validators file. A missing file is an empty list (the
    /// default path is optional); an unreadable, oversized or malformed file
    /// is an error, so a `PoA` node never starts on a silently empty set.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub(crate) fn load_validators(&self) -> Result<Vec<String>, String> {
        let path = Path::new(&self.validators_file);
        if !path.exists() {
            println!(" Validators file not found: {}", self.validators_file);
            return Ok(vec![]);
        }
        let content = read_to_string_bounded(path, MAX_CONFIG_FILE_BYTES)
            .map_err(|e| format!("failed to read validators file: {e}"))?;
        let config = serde_json::from_str::<ValidatorsConfig>(&content)
            .map_err(|e| format!("failed to parse validators file: {e}"))?;
        println!(
            "Loaded {} validators from {}",
            config.validators.len(),
            self.validators_file
        );
        Ok(config.validators)
    }

    /// A set with one entry left out is another set: this node would refuse
    /// the blocks the rest accept.
    pub fn load_validator_addresses(&self) -> Result<Vec<Address>, String> {
        self.load_validators()?
            .iter()
            .map(|validator| {
                Address::from_hex(validator).map_err(|e| {
                    format!(
                        "invalid address {validator} in {}: {e}",
                        self.validators_file
                    )
                })
            })
            .collect()
    }
}

fn parse_env_bool(value: &str) -> Result<bool, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!(
            "expected one of true/false, 1/0, yes/no, or on/off; got '{value}'"
        )),
    }
}

fn parse_env_chain_id(value: &str) -> Result<u64, String> {
    value
        .trim()
        .parse::<u64>()
        .map_err(|error| format!("expected an unsigned integer, got '{value}': {error}"))
}

fn canonical_signer_backend(value: &str) -> Result<String, String> {
    match value {
        "local" => Ok("local".to_string()),
        "pkcs11" | "softhsm" => Ok("pkcs11".to_string()),
        other => Err(format!(
            "unsupported backend '{other}'; expected local, pkcs11, or softhsm"
        )),
    }
}

/// Split a listener string into host and port.
///
/// The port is whatever follows the last `:`; the host is the rest with its
/// optional IPv6 brackets removed. `[::1]:9090` gives `::1` and `9090`;
/// splitting on every `:` used to reject every IPv6 listener. A bare IPv6
/// host with a port glued on (`::1:8545`) is refused: it parsed here, was
/// kept verbatim as the bind address, and `SocketAddr` refuses it at bind
/// time, so the node came up without the listener the operator wrote.
fn parse_listener(listener: &str) -> Option<(String, u16)> {
    let (host, port) = listener.rsplit_once(':')?;
    let port = port.parse::<u16>().ok()?;
    let host = match host.strip_prefix('[') {
        Some(bracketed) => bracketed.strip_suffix(']')?,
        None if host.contains(':') => return None,
        None => host,
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

/// A listener string in the form the socket layer binds: the host from
/// `parse_listener`, an IPv6 host bracketed, the port after it. `None` for
/// anything `parse_listener` refuses. Every listener the node opens goes
/// through here so the string that is logged is the string that is bound.
pub fn normalize_listener(listener: &str) -> Option<String> {
    let (host, port) = parse_listener(listener)?;
    Some(listener_string(&host, port))
}

/// Resolve a network name from a file or the environment.
///
/// An unknown name is refused. Mapping it to the current profile (devnet by
/// default) would start a node whose operator wrote `mainnnet` with devnet
/// parameters and none of the mainnet rules.
fn network_named(source: &str, name: &str) -> Network {
    match name {
        "mainnet" => Network::Mainnet,
        "testnet" => Network::Testnet,
        "devnet" => Network::Devnet,
        other => {
            eprintln!(
                "CRITICAL: Invalid network '{other}' in {source}; expected mainnet, testnet or devnet"
            );
            std::process::exit(1);
        }
    }
}

/// Compose a bindable listener string from a host and a port, bracketing an
/// IPv6 host so the result parses back through `parse_listener`.
fn listener_string(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Upper bound for the config and validators files (operator input).
const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

fn read_to_string_bounded(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    use std::io::Read;
    let mut content = String::new();
    std::fs::File::open(path)?
        .take(max_bytes.saturating_add(1))
        .read_to_string(&mut content)?;
    if content.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file is larger than {max_bytes} bytes"),
        ));
    }
    Ok(content)
}

#[derive(Debug, serde::Deserialize)]
struct ValidatorsConfig {
    validators: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hub_node_runs_only_the_engine_its_network_finalises_with() {
        for network in [Network::Testnet, Network::Mainnet] {
            assert_eq!(
                check_engine_matches_network(network, ConsensusType::PoS),
                Ok(())
            );
            for engine in [ConsensusType::PoA, ConsensusType::PoW] {
                let refusal = check_engine_matches_network(network, engine)
                    .expect_err("another engine on a hub chain id is refused");
                assert!(refusal.contains(network.name()), "{refusal}");
            }
        }
        for engine in [ConsensusType::PoA, ConsensusType::PoS, ConsensusType::PoW] {
            assert_eq!(
                check_engine_matches_network(Network::Devnet, engine),
                Ok(())
            );
        }
    }

    /// Every shipped profile that names an engine names one its network runs,
    /// so none of them starts a node the start-up check then refuses.
    /// The testnet profile names its `SoftHSM2` token by label: `SoftHSM2`
    /// moves an initialised token to a new slot id, so the `slot_id = 0` the
    /// profile used to carry named the uninitialised slot and the signer
    /// could never open.
    #[test]
    fn the_testnet_profile_names_its_token_by_label() {
        let raw = include_str!("../../config/testnet.toml");
        let parsed: FileConfig = toml::from_str(raw).expect("the testnet profile parses");
        let pkcs11 = parsed
            .validator
            .and_then(|v| v.signer)
            .and_then(|s| s.pkcs11)
            .expect("a PKCS#11 section");
        assert_eq!(pkcs11.token_label.as_deref(), Some("budlum-testnet"));
        assert_eq!(pkcs11.slot_id, None);
        let guide = include_str!("../../ops/TESTNET_FIRST_RUN.md");
        assert!(guide.contains("--label budlum-testnet"));
        assert!(guide.contains("--keypairgen --key-type EC:edwards25519"));
    }

    #[test]
    fn the_shipped_profiles_name_an_engine_their_network_runs() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let mut checked = 0_usize;
        for dir in ["config", "config/personas"] {
            for entry in std::fs::read_dir(root.join(dir)).expect("profile directory") {
                let path = entry.expect("profile entry").path();
                if path.extension().and_then(|e| e.to_str()) != Some("toml") {
                    continue;
                }
                let raw = std::fs::read_to_string(&path).expect("profile is readable");
                let parsed: toml::Value = toml::from_str(&raw).expect("profile is valid TOML");
                let field = |table: &str, key: &str| {
                    parsed
                        .get(table)
                        .and_then(|t| t.get(key))
                        .and_then(toml::Value::as_str)
                        .map(str::to_owned)
                };
                let Some(profile) = field("network", "profile") else {
                    continue;
                };
                let Some(raw_engine) = field("consensus", "type") else {
                    continue;
                };
                let engine = parse_legacy_consensus_type(&raw_engine).expect("known engine");
                let network = network_named("a shipped profile", &profile);
                assert_eq!(
                    check_engine_matches_network(network, engine),
                    Ok(()),
                    "{} names engine {raw_engine} on {profile}",
                    path.display()
                );
                checked += 1;
            }
        }
        assert!(checked > 0, "no shipped profile names an engine");
    }

    #[test]
    fn malformed_or_oversized_validators_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("validators.json");
        let cfg = NodeConfig {
            validators_file: file.to_string_lossy().into_owned(),
            ..Default::default()
        };
        assert_eq!(cfg.load_validators(), Ok(vec![]));
        std::fs::write(&file, "{ not json").unwrap();
        assert!(cfg.load_validators().is_err());
        std::fs::write(&file, r#"{"validators":["aa"]}"#).unwrap();
        assert_eq!(cfg.load_validators(), Ok(vec!["aa".to_string()]));
        let error = cfg
            .load_validator_addresses()
            .expect_err("an address that does not read is not left out");
        assert!(error.contains("invalid address aa"), "{error}");
        assert!(read_to_string_bounded(&file, 4).is_err());
    }

    /// The token signs for whatever role the node names, so the custody rules
    /// follow the token.
    #[test]
    fn a_token_makes_a_mainnet_node_a_signer_whatever_its_role_says() {
        let node = |network, role: &str, backend: Option<&str>| NodeConfig {
            network,
            role: role.to_string(),
            signer_backend: backend.map(str::to_string),
            ..Default::default()
        };
        for role in ["archive", "rpc", "sentry", "relayer", "seed", "validator"] {
            for backend in ["pkcs11", "softhsm"] {
                assert!(node(Network::Mainnet, role, Some(backend)).signs_mainnet_consensus());
                assert!(!node(Network::Testnet, role, Some(backend)).signs_mainnet_consensus());
            }
        }
        assert!(node(Network::Mainnet, "validator", None).signs_mainnet_consensus());
        assert!(!node(Network::Mainnet, "archive", None).signs_mainnet_consensus());
        assert!(!node(Network::Mainnet, "archive", Some("local")).signs_mainnet_consensus());
    }

    #[test]
    fn a_metrics_port_alone_stays_on_loopback() {
        let mut cfg = NodeConfig::default();
        cfg.apply_file_config(toml::from_str("[metrics]\nport = 9191\n").unwrap());
        assert_eq!(cfg.metrics_listener.as_deref(), Some("127.0.0.1:9191"));
        assert_eq!(cfg.metrics_port, 9191);
    }

    #[test]
    fn mainnet_needs_five_distinct_archive_bootnodes() {
        let with = |nodes: &[&str], role: &str| NodeConfig {
            role: role.to_string(),
            archive_bootnodes: nodes.iter().map(|n| (*n).to_string()).collect(),
            ..Default::default()
        };
        let five = [
            "/dns4/a.archive-nodes.net/tcp/1",
            "/dns4/b.archive-nodes.net/tcp/1",
            "/dns4/c.archive-nodes.net/tcp/1",
            "/dns4/d.archive-nodes.net/tcp/1",
            "/dns4/e.archive-nodes.net/tcp/1",
        ];
        assert_eq!(
            with(&five, "validator").mainnet_archive_bootnode_violation(),
            None
        );
        // Four, or five with a repeat, are not five.
        assert!(with(&five[..4], "validator")
            .mainnet_archive_bootnode_violation()
            .is_some());
        let repeated = [five[0], five[0], five[1], five[2], five[3]];
        assert!(with(&repeated, "validator")
            .mainnet_archive_bootnode_violation()
            .is_some());
        assert!(with(&[], "rpc")
            .mainnet_archive_bootnode_violation()
            .is_some());
        // An archive node is its own witness source.
        assert_eq!(
            with(&[], "archive").mainnet_archive_bootnode_violation(),
            None
        );
        // A ceremony placeholder does not count as a launch configuration.
        let placeholder = [
            five[0],
            five[1],
            five[2],
            five[3],
            "/dns4/placeholder.archive-nodes.net/tcp/1",
        ];
        assert!(with(&placeholder, "validator")
            .mainnet_archive_bootnode_violation()
            .is_some());
    }

    #[test]
    fn test_consensus_type_parsing() {
        assert_eq!(ConsensusType::PoW as u8, 0);
    }

    /// An IPv6 listener carries more than one `:`; the parser used to return
    /// `None` for every one of them, leaving `rpc_host` at the loopback
    /// default and the legacy alias composing an unbindable string.
    #[test]
    fn ipv6_listeners_parse_and_compose() {
        assert_eq!(
            parse_listener("[::1]:9090"),
            Some(("::1".to_string(), 9090))
        );
        assert_eq!(
            parse_listener("127.0.0.1:8545"),
            Some(("127.0.0.1".to_string(), 8545))
        );
        assert_eq!(parse_listener(":8545"), None);
        assert_eq!(parse_listener("host:notaport"), None);
        assert_eq!(parse_listener("nohostport"), None);
        // Bare IPv6 with a glued port is ambiguous and unbindable; refused
        // rather than carried to the bind call.
        assert_eq!(parse_listener("::1:8545"), None);
        assert_eq!(parse_listener("[::1:8545"), None);
        assert_eq!(normalize_listener("::1:8545"), None);
        assert_eq!(
            normalize_listener("[::1]:8545").as_deref(),
            Some("[::1]:8545")
        );
        assert_eq!(
            normalize_listener("127.0.0.1:8545").as_deref(),
            Some("127.0.0.1:8545")
        );
        assert_eq!(listener_string("::1", 8545), "[::1]:8545");
        assert_eq!(listener_string("10.0.0.1", 8545), "10.0.0.1:8545");
        assert_eq!(
            parse_listener(&listener_string("fe80::1", 30303)),
            Some(("fe80::1".to_string(), 30303))
        );
    }
    /// `--mobile-charging=false` must reach the config; as a `SetTrue` flag
    /// the false value was rejected outright.
    #[test]
    fn boolean_options_can_be_switched_off() {
        let cfg = NodeConfig::parse_from(["budlum", "--mobile-charging=false"]);
        assert!(!cfg.mobile_charging);
        let default = NodeConfig::parse_from(["budlum"]);
        assert!(default.mobile_charging);
    }

    #[test]
    fn removed_noop_feature_switches_are_not_accepted() {
        assert!(NodeConfig::try_parse_from(["budlum", "--features-governance"]).is_err());
        assert!(NodeConfig::try_parse_from(["budlum", "--features-zkvm-contracts"]).is_err());
    }

    #[test]
    fn test_cli_migrate_v2_parsing() {
        let args = vec!["budlum", "--migrate-v2", "./test.db"];
        let cfg = NodeConfig::parse_from(args);
        assert_eq!(cfg.migrate_v2, Some("./test.db".to_string()));
    }

    #[test]
    fn cli_pruning_policy_archive_rejects_pruning() {
        let mut cfg = NodeConfig {
            role: "archive".into(),
            features_pruning: true,
            backups_enabled: Some(true),
            backup_dir: Some("./backups".into()),
            ..Default::default()
        };
        let policy = cfg.pruning_policy().unwrap();
        assert!(policy.validate().unwrap_err().contains("archive nodes"));

        cfg.features_pruning = false;
        assert!(cfg.pruning_policy().unwrap().validate().is_ok());
    }

    #[test]
    fn cli_pruning_policy_unknown_role_rejected() {
        let cfg = NodeConfig {
            role: "unknown".into(),
            ..Default::default()
        };
        assert!(cfg
            .pruning_policy()
            .unwrap_err()
            .contains("unknown node role"));
    }

    #[test]
    fn cli_node_mode_archive_normalizes_role() {
        let mut cfg = NodeConfig::default();
        cfg.apply_file_config(FileConfig {
            node: Some(NodeSection {
                mode: Some("archive".into()),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert_eq!(cfg.role, "archive");
        assert_eq!(
            cfg.pruning_policy().unwrap().mode,
            crate::persistence::NodeMode::Archive
        );
    }

    #[test]
    fn cli_node_mode_full_keeps_validator_role() {
        let mut cfg = NodeConfig::default();
        cfg.apply_file_config(FileConfig {
            node: Some(NodeSection {
                role: Some("validator".into()),
                mode: Some("full".into()),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert_eq!(cfg.role, "validator");
        assert_eq!(
            cfg.pruning_policy().unwrap().mode,
            crate::persistence::NodeMode::Full
        );
    }

    #[test]
    fn rpc_environment_boolean_parser_fails_closed() {
        assert_eq!(parse_env_bool("true"), Ok(true));
        assert_eq!(parse_env_bool("OFF"), Ok(false));
        assert!(parse_env_bool("typo").is_err());
    }

    #[test]
    fn chain_id_environment_parser_refuses_a_bad_value() {
        assert_eq!(parse_env_chain_id(" 7 "), Ok(7));
        assert!(parse_env_chain_id("main").is_err());
        assert!(parse_env_chain_id("").is_err());
    }

    /// The file and the environment used to replace a typed flag, so
    /// `--restore-backup` wrote into the file's database and
    /// `--role validator` still opened the RPC.
    #[test]
    fn a_typed_flag_wins_over_the_config_file() {
        let load = |flags: &[&str]| {
            let dir = tempfile::tempdir().expect("temp dir");
            let file = dir.path().join("node.toml");
            std::fs::write(
                &file,
                "[network]\nprofile = \"testnet\"\n[node]\nrole = \"rpc\"\n\
                 [storage]\ndata_dir = \"/file/db\"\n\
                 [rpc]\npublic_listener = \"0.0.0.0:9999\"\n\
                 [metrics]\nlistener = \"127.0.0.1:7070\"\n",
            )
            .expect("writes");
            let args = ["budlum-core", "--config", file.to_str().expect("utf-8")];
            let matches = NodeConfig::command()
                .try_get_matches_from(args.iter().chain(flags))
                .expect("parses");
            let mut cfg = NodeConfig::from_matches(&matches).expect("reads");
            cfg.load_with_file();
            cfg
        };

        let file = load(&[]);
        assert_eq!(
            (file.network, file.role.as_str()),
            (Network::Testnet, "rpc")
        );
        assert_eq!(file.db_path, "/file/db");
        assert_eq!(file.rpc_public_listener.as_deref(), Some("0.0.0.0:9999"));

        let typed = load(&[
            "--network=devnet",
            "--role=validator",
            "--db-path=/typed/db",
            "--rpc-host=127.0.0.1",
            "--metrics-port=7171",
        ]);
        assert_eq!(typed.network, Network::Devnet);
        assert_eq!(typed.role, "validator");
        assert!(!typed.rpc_enabled, "a validator opens no RPC");
        assert_eq!(typed.db_path, "/typed/db");
        assert_eq!(typed.rpc_public_listener.as_deref(), Some("127.0.0.1:9999"));
        assert_eq!(typed.metrics_listener.as_deref(), Some("127.0.0.1:7171"));

        // A flag typed with its default value counts as typed, too.
        assert_eq!(load(&["--network=devnet"]).network, Network::Devnet);
        let listener = load(&["--rpc-public-listener=127.0.0.1:1"]);
        assert_eq!(
            (listener.rpc_host.as_str(), listener.rpc_port),
            ("127.0.0.1", 1)
        );
        assert_eq!(load(&["--data-dir=/typed/db"]).db_path, "/typed/db");
    }

    #[test]
    fn flags_only_start_restores_secure_rpc_defaults() {
        let mut cfg = NodeConfig::parse_from(["budlum", "--rpc-host", "0.0.0.0"]);
        assert!(!cfg.rpc_auth_required);
        assert!(cfg.rpc_allowed_ips.is_empty());
        cfg.apply_secure_rpc_defaults();
        assert!(cfg.rpc_auth_required);
        assert_eq!(cfg.rpc_allowed_ips, NodeConfig::default().rpc_allowed_ips);
        assert!(!cfg.rpc_allowed_ips.is_empty());
    }

    #[test]
    fn mainnet_rejects_open_rpc_listener() {
        let mut cfg = NodeConfig {
            network: Network::Mainnet,
            role: "rpc".into(),
            ..Default::default()
        };
        assert!(cfg.mainnet_rpc_violation().is_none());
        cfg.rpc_auth_required = false;
        assert!(cfg.mainnet_rpc_violation().is_some());
        cfg.rpc_auth_required = true;
        cfg.rpc_allowed_ips.clear();
        assert!(cfg.mainnet_rpc_violation().is_some());
        cfg.role = "validator".into();
        assert!(cfg.mainnet_rpc_violation().is_none());
    }

    /// on mainnet an RPC listener off loopback needs TLS.
    #[test]
    fn mainnet_rpc_off_loopback_needs_tls() {
        let mut cfg = NodeConfig {
            network: Network::Mainnet,
            role: "rpc".into(),
            rpc_host: "0.0.0.0".into(),
            ..Default::default()
        };
        assert!(cfg.mainnet_rpc_violation().is_some());
        cfg.rpc_tls_cert_file = Some("cert.pem".into());
        assert!(
            cfg.mainnet_rpc_violation().is_some(),
            "a certificate without a key is not a TLS listener"
        );
        cfg.rpc_tls_key_file = Some("key.pem".into());
        assert!(cfg.mainnet_rpc_violation().is_none());

        cfg.rpc_tls_cert_file = None;
        cfg.rpc_tls_key_file = None;
        cfg.rpc_host = "127.0.0.1".into();
        assert!(cfg.mainnet_rpc_violation().is_none());
        cfg.rpc_public_listener = Some("[::1]:8545".into());
        assert!(cfg.mainnet_rpc_violation().is_none());
        cfg.rpc_public_listener = Some("rpc.example.org:8545".into());
        assert!(cfg.mainnet_rpc_violation().is_some());
    }

    #[test]
    fn rpc_allowed_ips_file_config_overrides_secure_default() {
        let mut cfg = NodeConfig::default();
        cfg.apply_file_config(FileConfig {
            rpc: Some(RpcSection {
                allowed_ips: Some(vec!["10.0.0.5".into()]),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert_eq!(cfg.rpc_allowed_ips, vec!["10.0.0.5".to_string()]);
    }

    #[test]
    fn max_peers_override_can_only_lower_network_profile_cap() {
        let mut cfg = NodeConfig {
            network: Network::Mainnet,
            ..Default::default()
        };
        let cap = Network::Mainnet.security_config().max_peers;
        cfg.max_peers = Some(cap + 500);
        assert_eq!(cfg.effective_max_peers(), cap);
        cfg.max_peers = Some(7);
        assert_eq!(cfg.effective_max_peers(), 7);
        cfg.max_peers = Some(0);
        assert_eq!(cfg.effective_max_peers(), 1);
    }

    #[test]
    fn validator_legacy_backend_alias_wires_to_pkcs11_signer_backend() {
        let mut cfg = NodeConfig::default();
        cfg.apply_file_config(FileConfig {
            validator: Some(ValidatorSection {
                backend: Some("softhsm".into()),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert_eq!(cfg.signer_backend.as_deref(), Some("pkcs11"));
    }

    #[test]
    fn clap_parse_restores_secure_rpc_auth_and_allowlist_defaults() {
        use clap::Parser;
        let mut parsed = NodeConfig::try_parse_from(["budlum-node", "--role", "validator"])
            .expect("CLI flags must parse");
        // Clap's `#[arg(skip)]` initializes skipped fields with type defaults
        // (`false` / empty Vec); `apply_secure_rpc_defaults` must restore the
        // hardened `NodeConfig::default()` posture before file/env overlays.
        parsed.apply_secure_rpc_defaults();
        let expected = NodeConfig::default();
        assert_eq!(parsed.rpc_auth_required, expected.rpc_auth_required);
        assert!(parsed.rpc_auth_required);
        assert_eq!(parsed.rpc_allowed_ips, expected.rpc_allowed_ips);
        assert!(!parsed.rpc_allowed_ips.is_empty());
    }

    #[test]
    fn sentry_and_validator_peers_parse_from_cli_and_strict_v2_toml() {
        use clap::Parser;
        let s1 = format!(
            "/ip4/203.0.113.10/tcp/26656/p2p/{}",
            libp2p::PeerId::random()
        );
        let s2 = format!(
            "/ip4/203.0.113.11/tcp/26656/p2p/{}",
            libp2p::PeerId::random()
        );
        let cli = NodeConfig::try_parse_from([
            "budlum-node",
            "--role",
            "validator",
            "--sentry-peers",
            &format!("{s1},{s2}"),
        ])
        .expect("CLI sentry-peers must parse");
        assert_eq!(cli.sentry_peers, vec![s1, s2]);
        assert_eq!(cli.mainnet_archive_bootnode_violation(), None);

        let v1 = libp2p::PeerId::random().to_string();
        let toml_doc =
            format!("[node]\nrole = \"sentry\"\n\n[p2p]\nvalidator_peers = [\"{v1}\"]\n");
        let fc: FileConfig = toml::from_str(&toml_doc).expect("TOML validator_peers must parse");
        let mut cfg = NodeConfig::default();
        cfg.apply_file_config(fc);
        assert_eq!(cfg.role, "sentry");
        assert_eq!(cfg.validator_peers, vec![v1]);
    }
}

#[cfg(test)]
mod persona_config_tests {
    use super::{FileConfig, NodeConfig};
    use clap::Parser as _;

    /// Every node profile the repository ships loads with the node's own
    /// strict reader. `config/mainnet.toml` named a key the reader refuses, so
    /// no node could start from it.
    #[test]
    fn every_shipped_profile_parses_as_strict_v2() {
        let mut profiles = Vec::new();
        for dir in ["config", "config/personas"] {
            for entry in std::fs::read_dir(dir).expect("the config directory") {
                let path = entry.expect("a directory entry").path();
                // The Sepolia deployment record is not a node profile.
                if path.extension().is_some_and(|ext| ext == "toml")
                    && !path.ends_with("testnet-ethereum.toml")
                {
                    profiles.push(path);
                }
            }
        }
        for profile in ["mainnet", "testnet", "devnet", "archive", "sentry"] {
            let path = std::path::PathBuf::from(format!("config/{profile}.toml"));
            assert!(profiles.contains(&path), "{} is gone", path.display());
        }
        for path in profiles {
            let content = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            let fc: FileConfig = toml::from_str(&content)
                .unwrap_or_else(|e| panic!("parse {}: {e}", path.display()));
            assert!(fc.network.is_some(), "{} needs [network]", path.display());
            assert!(fc.node.is_some(), "{} needs [node]", path.display());
        }
    }

    #[test]
    fn sentry_and_shielded_validator_templates_parse_and_build_policy() {
        for rel in ["config/sentry.toml", "config/validator-shielded.toml"] {
            let content =
                std::fs::read_to_string(rel).unwrap_or_else(|e| panic!("read {rel}: {e}"));
            let fc: FileConfig =
                toml::from_str(&content).unwrap_or_else(|e| panic!("parse {rel}: {e}"));
            let mut cfg = NodeConfig::default();
            cfg.apply_file_config(fc);
            let policy = cfg
                .sentry_policy()
                .unwrap_or_else(|e| panic!("sentry_policy failed for {rel}: {e}"));
            if rel.contains("sentry.toml") {
                assert_eq!(policy.role(), crate::network::sentry::SentryRole::Sentry);
            } else {
                assert!(policy.is_discovery_disabled());
            }
        }
    }

    #[test]
    fn removed_feature_keys_are_rejected_by_strict_schema() {
        for key in ["governance", "zkvm_contracts"] {
            let config = format!("[features]\n{key} = false\n");
            let error = toml::from_str::<FileConfig>(&config)
                .expect_err("removed feature keys must not parse");
            assert!(error.to_string().contains(key), "unexpected error: {error}");
        }
    }

    /// `[compat.*]` parsed and was read by nobody: a file could say
    /// `enabled = true` for a listener the node never opens, or `false` for one
    /// it does.
    #[test]
    fn a_compat_section_that_sets_nothing_is_refused() {
        for gateway in ["ethereum", "solana", "aptos", "cosmos"] {
            let config = format!("[compat.{gateway}]\nenabled = true\n");
            let error = toml::from_str::<FileConfig>(&config)
                .expect_err("a section no code reads must not parse");
            assert!(error.to_string().contains("compat"), "{error}");
        }
    }

    #[test]
    fn cli_metrics_listener_overrides_config_file() {
        let mut cfg = NodeConfig::parse_from([
            "budlum-core",
            "--network=testnet",
            "--metrics-listener=127.0.0.1:29093",
        ]);
        let fc: FileConfig = toml::from_str("[metrics]\nlistener = \"0.0.0.0:9090\"\n")
            .expect("parse metrics config");
        cfg.apply_file_config(fc);
        assert_eq!(cfg.metrics_listener.as_deref(), Some("127.0.0.1:29093"));
    }

    #[test]
    fn legacy_config_rejects_unknown_consensus_type() {
        assert_eq!(
            super::parse_legacy_consensus_type("pow"),
            Ok(super::ConsensusType::PoW)
        );
        assert_eq!(
            super::parse_legacy_consensus_type("pos"),
            Ok(super::ConsensusType::PoS)
        );
        assert_eq!(
            super::parse_legacy_consensus_type("poa"),
            Ok(super::ConsensusType::PoA)
        );
        let err = super::parse_legacy_consensus_type("poss")
            .expect_err("legacy config with invalid consensus must fail closed");
        assert!(
            err.contains("CRITICAL: Invalid consensus 'poss'"),
            "unexpected error: {err}"
        );
    }
}

fn parse_legacy_consensus_type(raw: &str) -> Result<ConsensusType, String> {
    match raw {
        "pow" => Ok(ConsensusType::PoW),
        "pos" => Ok(ConsensusType::PoS),
        "poa" => Ok(ConsensusType::PoA),
        other => Err(format!(
            "CRITICAL: Invalid consensus '{other}' in legacy config file"
        )),
    }
}
