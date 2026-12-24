use budlum_core::chain::blockchain::Blockchain;
use budlum_core::chain::chain_actor::ChainActor;
use budlum_core::chain::snapshot::PruningManager;
use budlum_core::cli::{ConsensusType, NodeConfig};
use budlum_core::consensus::dag::{DAGConfig, DagEngine};
use budlum_core::consensus::poa::{PoAConfig, PoAEngine};
use budlum_core::consensus::poh::{PohConfig, PohEngine};
use budlum_core::consensus::pos::{PoSConfig, PoSEngine};
use budlum_core::consensus::pospace::{PoSpaceConfig, PoSpaceEngine};
use budlum_core::consensus::pow::PoWEngine;
use budlum_core::consensus::ConsensusEngine;
use budlum_core::core::address::Address;
use budlum_core::crypto::primitives::{KeyPair, ValidatorKeys};
use budlum_core::crypto::signer::ConsensusSigner;
use budlum_core::domain::{
    BftDomainPlugin, ConsensusKind, DagDomainPlugin, PoADomainPlugin, PoSDomainPlugin,
    PoWDomainPlugin, PohDomainPlugin, PospaceDomainPlugin,
};
use budlum_core::network::node::Node;
use budlum_core::network::protocol::NetworkMessage;
use budlum_core::persistence::db::Storage;
use budlum_core::rpc::{RpcMode, RpcSecurityConfig, RpcServer};

use clap::Parser;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::Level;
use tracing_subscriber::FmtSubscriber;

fn try_load_signing_key(path: &str) -> Result<KeyPair, String> {
    match ValidatorKeys::load(path) {
        Ok(keys) => Ok(keys.sig_key),
        Err(keys_error) => KeyPair::load(path).map_err(|pair_error| {
            format!("cannot load key file {path}: as validator keys: {keys_error}; as key pair: {pair_error}")
        }),
    }
}

/// Loads the signing key and tells the operator why a load failed.
fn load_signing_key(path: &str) -> Option<KeyPair> {
    match try_load_signing_key(path) {
        Ok(key) => Some(key),
        Err(reason) => {
            eprintln!("Warning: {reason}");
            None
        }
    }
}

/// Read a 32-byte FIPS 204 ML-DSA-87 seed from an owner-only (0600), non-symlink
/// regular file (max 128 bytes) holding 64 hex characters (optional `0x` prefix).
fn read_aggregator_seed(path: &str) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
    use std::io::Read;
    let lmeta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat aggregator key file {path}: {e}"))?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err(format!(
            "aggregator key file {path} must be a non-symlink regular file"
        ));
    }
    let mut file = std::fs::File::open(path)
        .map_err(|e| format!("cannot open aggregator key file {path}: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat open aggregator key file {path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("aggregator key file {path} must be a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if (meta.dev(), meta.ino()) != (lmeta.dev(), lmeta.ino()) {
            return Err(format!(
                "aggregator key file {path} changed concurrently during open"
            ));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "aggregator key file {path} has overly permissive permissions (must be 0600)"
            ));
        }
    }
    if meta.len() > 128 {
        return Err(format!(
            "aggregator key file {path} is too large ({} bytes, max 128)",
            meta.len()
        ));
    }
    let mut raw = zeroize::Zeroizing::new(String::new());
    file.read_to_string(&mut raw)
        .map_err(|e| format!("cannot read aggregator key file {path}: {e}"))?;
    let trimmed = raw.trim();
    let hex_str = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    let decoded = zeroize::Zeroizing::new(
        hex::decode(hex_str)
            .map_err(|e| format!("aggregator key file {path} is not valid hex: {e}"))?,
    );
    if decoded.len() != 32 {
        return Err(format!(
            "aggregator key file {path} must decode to 32 bytes, got {}",
            decoded.len()
        ));
    }
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&decoded);
    Ok(seed)
}

/// The aggregator's LMS key: the seed of `path`, at the height of the network
/// (`H20` on the test network, `H10` on a development network), resumed at
/// the leaf counter kept in `<path>.next_leaf`. Every signature first writes
/// the new counter there, so a restart never signs a leaf twice. The tree's
/// leaves are kept beside the seed file, like those of a lane key.
fn load_aggregator_key(
    path: &str,
    network: budlum_core::core::chain_config::Network,
) -> Result<budlum_core::aggregation::agg_key::AggregatorKey, String> {
    use budlum_budl::lms::LmsHeight;
    use budlum_core::aggregation::agg_key::{AggregatorKey, NETWORK_HEIGHT};
    use budlum_core::consensus::ldf::leaf_mark::LeafMark;
    use budlum_core::consensus::ldf::leaf_rows::LeafRowCache;
    let seed = read_aggregator_seed(path)?;
    let height = if network == budlum_core::core::chain_config::Network::Devnet {
        LmsHeight::H10
    } else {
        NETWORK_HEIGHT
    };
    let mut mark = LeafMark::beside(std::path::Path::new(path))?;
    let next_leaf = u32::try_from(mark.next())
        .map_err(|_| format!("the leaf counter of {path} is past any tree"))?;
    let journal = move |next: u32| mark.raise(u64::from(next));
    let rows = LeafRowCache::beside(std::path::Path::new(path));
    let key = AggregatorKey::open(&seed, height, next_leaf, &rows)
        .map_err(|e| format!("cannot open aggregator key {path}: {e}"))?;
    Ok(key.with_journal(Box::new(journal)))
}

/// Claims `path` for a new secret key file. It fails when the path already exists, so key
/// generation never overwrites an operator key. The file is created with mode 0600.
fn claim_new_key_file(path: &str) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path).map(|_| ())
}

/// Claims `path`, or prints the refusal and exits. On a later write failure the caller
/// removes the empty claim again with `release_key_file`.
fn claim_new_key_file_or_exit(path: &str) {
    if let Err(e) = claim_new_key_file(path) {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            eprintln!("Error: key file {path} already exists; refusing to overwrite it.");
            eprintln!("Move or delete the existing key file first if you mean to replace it.");
        } else {
            eprintln!("Error: cannot create key file {path}: {e}");
        }
        std::process::exit(1);
    }
}

/// Longest a sync round may hold the daemon producer off.
///
/// The round is opened from an unverified claim - a handshake `best_height`, a
/// `NewTip`, a gossiped block above the tip - so it must never be able to stop
/// a validator from producing. Thirty seconds is ten slot intervals of the
/// default ladder: long enough for an honest catch-up of the whole devnet, and
/// short enough that a peer which claims a taller chain and then withholds it
/// costs this node a handful of slots rather than the block times it would
/// have led.
const PRODUCER_SYNC_HOLD: std::time::Duration = std::time::Duration::from_secs(30);

/// The most metrics connections open at once.
const METRICS_MAX_CONNECTIONS: usize = 32;

/// How long one metrics connection may stay open.
const METRICS_CONNECTION_TIME: std::time::Duration = std::time::Duration::from_secs(60);

/// How often a producer asks whether it leads the next height. The parent and
/// its lane B lock arrive at any moment of a slot: a producer that asked once
/// a slot answered a slot late, and the chain ran a quarter behind its
/// schedule.
const PRODUCER_TICK: std::time::Duration = std::time::Duration::from_millis(1_000);

/// Whether a producer had a peer for a whole `slot`. A node nobody talks to
/// cannot know that its tip is old: right after a restore it would seal
/// heights the network filled long ago, some of them with its own blocks. The
/// slot after the first connection is for the handshake, which opens a sync
/// round when the peer's chain is the taller one.
fn in_company(
    peers: usize,
    since: &mut Option<tokio::time::Instant>,
    now: tokio::time::Instant,
    slot: std::time::Duration,
) -> bool {
    if peers == 0 {
        *since = None;
        return false;
    }
    now.duration_since(*since.get_or_insert(now)) >= slot
}

/// The daemon block-production loop runs for every engine that produces from this process.
/// `PoA` is included: the engine signs only when this node is the elected leader, and
/// `produce_block` returns `None` for the other slots.
const fn daemon_producer_loop_runs(consensus_type: ConsensusType) -> bool {
    matches!(
        consensus_type,
        ConsensusType::PoS | ConsensusType::PoW | ConsensusType::PoA
    )
}

/// The producer address for the interactive `mine` command. A node without a configured
/// producer address refuses the command, so a block never pays its reward to the zero address.
fn console_producer(configured: Option<Address>) -> Result<Address, &'static str> {
    configured.ok_or("mine needs a configured producer address (--validator-address)")
}

fn release_key_file(path: &str) {
    let _ = std::fs::remove_file(path);
}

fn write_database_backup(
    storage: &Storage,
    backup_dir: &Path,
    retention_count: usize,
) -> std::io::Result<PathBuf> {
    if retention_count == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "backup retention count must be at least one",
        ));
    }
    std::fs::create_dir_all(backup_dir)?;
    // Serialize creation and pruning across cooperating processes. An in-flight
    // reservation must not be mistaken for an expired backup by another writer.
    let lock = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(backup_dir.join(".budlum-backup.lock"))?;
    lock.try_lock().map_err(|error| match error {
        std::fs::TryLockError::WouldBlock => std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "another backup writer holds the backup lock",
        ),
        std::fs::TryLockError::Error(error) => error,
    })?;
    let timestamp_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(std::io::Error::other)?
        .as_millis();
    let path = backup_dir.join(format!("budlum-{timestamp_ms}.budbak"));
    // `Storage::create_snapshot` writes `<path>.partial` and atomically links
    // it to `path` via `std::fs::hard_link`, failing with `AlreadyExists` if
    // `path` is already present (e.g. two requests in the same millisecond or
    // clock rollback) without replacing an existing verified backup.
    if path.exists() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("backup already exists at {}", path.display()),
        ));
    }
    if let Err(error) = storage.create_snapshot(&path) {
        let _ = std::fs::remove_file(&path);
        return Err(error);
    }
    // A backup that fails verification must not survive under a backup name:
    // a later restore could trust the name and not the bytes. Remove it with
    // the same cleanup as a failed write.
    if let Err(error) = Storage::verify_snapshot(&path) {
        let _ = std::fs::remove_file(&path);
        return Err(error);
    }

    prune_database_backups(backup_dir, &path, retention_count)?;
    Ok(path)
}

// Only files bearing our exact numeric timestamp naming scheme are managed.
// Always retain the just-verified backup, even if the system clock moved back.
fn prune_database_backups(
    backup_dir: &Path,
    current: &Path,
    retention_count: usize,
) -> std::io::Result<()> {
    let mut backups = Vec::new();
    for entry in std::fs::read_dir(backup_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path == current || !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(timestamp) = name
            .to_str()
            .and_then(|name| name.strip_prefix("budlum-"))
            .and_then(|name| name.strip_suffix(".budbak"))
            .filter(|timestamp| {
                !timestamp.is_empty() && timestamp.bytes().all(|b| b.is_ascii_digit())
            })
            .and_then(|timestamp| timestamp.parse::<u128>().ok())
        else {
            continue;
        };
        backups.push((timestamp, path));
    }
    backups.sort();
    let remove_count = backups
        .len()
        .saturating_sub(retention_count.saturating_sub(1));
    for (_, expired) in backups.into_iter().take(remove_count) {
        std::fs::remove_file(expired)?;
    }
    Ok(())
}

/// Minimum worker thread stack size (8 MiB) enforced on both the Tokio async
/// runtime and the global Rayon pool so recursive Plonky3 STARK/FRI/Merkle
/// verification never overflows small platform defaults such as Alpine `musl`
/// (128 KiB default `pthread` stack).
const WORKER_THREAD_STACK_BYTES: usize = 8 * 1024 * 1024;

fn build_tokio_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(WORKER_THREAD_STACK_BYTES)
        .build()
}

fn main() {
    // Configure the global Rayon pool with an explicit 8 MiB stack before any
    // parallel proof or erasure-coding task spawns worker threads.
    let _ = rayon::ThreadPoolBuilder::new()
        .stack_size(WORKER_THREAD_STACK_BYTES)
        .build_global();

    let runtime = match build_tokio_runtime() {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("Fatal: failed to initialize Tokio runtime: {err}");
            std::process::exit(1);
        }
    };
    runtime.block_on(async_main());
}

async fn async_main() {
    // The Semgrep rule `rust.lang.security.args.args` targets using argv[0] -
    // the executable path, which an attacker can set freely - as the basis of a
    // security decision. argv[0] is never read here: subcommand parsing starts
    // at index 1, the flag loop at index 3, and no authority or identity
    // decision depends on this vector.
    // Nosemgrep: rust.lang.security.args.args
    let args: Vec<String> = std::env::args().collect(); // nosemgrep: rust.lang.security.args.args
    if args.len() >= 3 && args[1] == "genesis" && args[2] == "build" {
        let mut output_path = "./genesis.json".to_string();
        let mut chain_id = 1337u64;
        let mut validators = Vec::new();
        let mut allocations = Vec::new();
        let mut block_reward = 50u64;
        let mut base_fee = 1u64;
        let mut dev_key_output = None;

        let mut i = 3;
        while i < args.len() {
            match args[i].as_str() {
                "--output" | "-o" => {
                    if i + 1 < args.len() {
                        output_path = args[i + 1].clone();
                        i += 2;
                    } else {
                        eprintln!("Error: Missing value for --output");
                        std::process::exit(1);
                    }
                }
                "--chain-id" | "-c" => {
                    if i + 1 < args.len() {
                        chain_id = if let Ok(v) = args[i + 1].parse() {
                            v
                        } else {
                            eprintln!("Invalid --chain-id: {}", args[i + 1]);
                            std::process::exit(1);
                        };
                        i += 2;
                    } else {
                        eprintln!("Error: Missing value for --chain-id");
                        std::process::exit(1);
                    }
                }
                "--validators" | "-v" => {
                    if i + 1 < args.len() {
                        let addrs = &args[i + 1];
                        for addr_str in addrs.split(',') {
                            if let Ok(addr) = Address::from_hex(addr_str.trim()) {
                                validators.push(addr);
                            } else {
                                eprintln!("Error: Invalid validator address '{addr_str}'");
                                std::process::exit(1);
                            }
                        }
                        i += 2;
                    } else {
                        eprintln!("Error: Missing value for --validators");
                        std::process::exit(1);
                    }
                }
                "--allocations" | "-a" => {
                    if i + 1 < args.len() {
                        let allocs_str = &args[i + 1];
                        for item in allocs_str.split(',') {
                            let parts: Vec<&str> = item.split(':').collect();
                            if parts.len() == 2 {
                                let addr = if let Ok(a) = Address::from_hex(parts[0].trim()) {
                                    a
                                } else {
                                    eprintln!("Invalid allocation address: {}", parts[0].trim());
                                    std::process::exit(1);
                                };
                                let amount: u64 = if let Ok(v) = parts[1].trim().parse() {
                                    v
                                } else {
                                    eprintln!("Invalid allocation amount: {}", parts[1].trim());
                                    std::process::exit(1);
                                };
                                allocations.push((addr, amount));
                            } else {
                                eprintln!("Error: Invalid allocation format '{item}' (expected address:amount)");
                                std::process::exit(1);
                            }
                        }
                        i += 2;
                    } else {
                        eprintln!("Error: Missing value for --allocations");
                        std::process::exit(1);
                    }
                }
                "--block-reward" => {
                    if i + 1 < args.len() {
                        block_reward = if let Ok(v) = args[i + 1].parse() {
                            v
                        } else {
                            eprintln!("Invalid --block-reward: {}", args[i + 1]);
                            std::process::exit(1);
                        };
                        i += 2;
                    } else {
                        eprintln!("Error: Missing value for --block-reward");
                        std::process::exit(1);
                    }
                }
                "--base-fee" => {
                    if i + 1 < args.len() {
                        base_fee = if let Ok(v) = args[i + 1].parse() {
                            v
                        } else {
                            eprintln!("Invalid --base-fee: {}", args[i + 1]);
                            std::process::exit(1);
                        };
                        i += 2;
                    } else {
                        eprintln!("Error: Missing value for --base-fee");
                        std::process::exit(1);
                    }
                }
                "--dev-key-output" => {
                    if i + 1 < args.len() {
                        dev_key_output = Some(args[i + 1].clone());
                        i += 2;
                    } else {
                        eprintln!("Error: Missing value for --dev-key-output");
                        std::process::exit(1);
                    }
                }
                other => {
                    eprintln!("Unknown argument: {other}");
                    std::process::exit(1);
                }
            }
        }

        // Dev convenience path: never print generated private key material.
        if allocations.is_empty() {
            if chain_id
                != budlum_core::core::chain_config::Network::Devnet
                    .chain_id()
                    .value()
            {
                eprintln!(
                    "Error: automatic allocation key generation is only allowed for the devnet chain ID"
                );
                std::process::exit(1);
            }
            let key_output = dev_key_output.unwrap_or_else(|| {
                eprintln!(
                    "Error: --allocations is required unless --dev-key-output is provided for a generated dev key"
                );
                std::process::exit(1);
            });
            let dev_key = match KeyPair::generate() {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("Error: dev key generation failed: {e}");
                    std::process::exit(1);
                }
            };
            let dev_addr = Address::from(dev_key.public_key_bytes());
            claim_new_key_file_or_exit(&key_output);
            if let Err(e) = dev_key.save(&key_output) {
                release_key_file(&key_output);
                eprintln!("Error: could not save generated dev key: {e}");
                std::process::exit(1);
            }
            allocations.push((dev_addr, 1_000_000_000));
            validators.push(dev_addr);
            println!("No allocations/validators provided. Generated default devnet keypair:");
            println!("Address: {dev_addr}");
            println!("Private key saved to: {key_output}");
        }
        let network_defaults = budlum_core::core::chain_config::Network::from_chain_id(chain_id)
            .map_or_else(
                || budlum_core::chain::genesis::GenesisConfig::new(chain_id),
                budlum_core::chain::genesis::GenesisConfig::for_network,
            );

        if allocations.is_empty() {
            allocations = network_defaults.allocations.clone();
        }
        if validators.is_empty() {
            validators = network_defaults.validators.clone();
        }
        // After the fill above, an empty set means neither the operator nor
        // the network defaults named a validator. Only devnet may start
        // without one; any other chain id would get a genesis that no
        // validator can extend, reported as success.
        if chain_id
            != budlum_core::core::chain_config::Network::Devnet
                .chain_id()
                .value()
            && validators.is_empty()
        {
            eprintln!("Error: this network genesis requires an explicit or default validator set");
            std::process::exit(1);
        }

        let genesis_config = budlum_core::chain::genesis::GenesisConfig {
            chain_id,
            allocations,
            validators,
            validator_consensus_keys: network_defaults.validator_consensus_keys.clone(),
            block_reward,
            base_fee,
            gas_schedule: network_defaults.gas_schedule,
            timestamp: network_defaults.timestamp,
            bud_tokenomics: network_defaults.bud_tokenomics,
            tokenomics_addresses: network_defaults.tokenomics_addresses,
            bootstrap_domains: network_defaults.bootstrap_domains.clone(),
            poa_authorities: Vec::new(),
            // The generated file states the flag instead of inheriting it from
            // the template, so what the chain pays is readable in the file it
            // was launched from (testnet item 8).
            reward_pool: network_defaults.reward_pool,
            aggregation: network_defaults.aggregation,
            ldf: Some(network_defaults.ldf_params()),
            // The B.U.D. parameters are written out so the file states the
            // windows, fees and placement bounds the chain starts with.
            bud: Some(network_defaults.bud_params()),
            bns_primary_sellers: network_defaults.bns_primary_sellers,
            bns_reserved_labels: network_defaults.bns_reserved_labels,
            uel_storage_deposit_attos_per_byte: network_defaults.uel_storage_deposit_attos_per_byte,
            work_lane: network_defaults.work_lane,
            heir: network_defaults.heir,
            protocol_cutoffs: network_defaults.protocol_cutoffs,
            canary_bounty_atoms: network_defaults.canary_bounty_atoms,
        };

        let data = match serde_json::to_string_pretty(&genesis_config) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("Error: could not serialize genesis config: {e}");
                std::process::exit(1);
            }
        };
        if let Err(e) = std::fs::write(&output_path, data) {
            eprintln!("Error: could not write genesis file {output_path}: {e}");
            std::process::exit(1);
        }
        println!("Genesis configuration file built and saved to: {output_path}");
        return;
    }

    //.1 tooling: `budlum-core keygen --type ed25519 --output <path>`
    // The counterpart of the ceremony document's step. This used to be a
    // command that existed in the document and NOT in the binary, which is one
    // of the claim-versus-evidence matrix entries now closed.
    if args.len() >= 2 && args[1] == "keygen" {
        let mut key_type = "ed25519".to_string();
        let mut output: Option<String> = None;
        let mut i = 2;
        while i < args.len() {
            match args[i].as_str() {
                "--type" | "-t" => {
                    if i + 1 < args.len() {
                        key_type = args[i + 1].clone();
                        i += 2;
                    } else {
                        eprintln!("Error: Missing value for --type");
                        std::process::exit(1);
                    }
                }
                "--output" | "-o" => {
                    if i + 1 < args.len() {
                        output = Some(args[i + 1].clone());
                        i += 2;
                    } else {
                        eprintln!("Error: Missing value for --output");
                        std::process::exit(1);
                    }
                }
                other => {
                    eprintln!("Error: unknown keygen argument '{other}'");
                    eprintln!(
                        "Usage: budlum-core keygen --type ed25519 --output <secret-key-path>"
                    );
                    std::process::exit(1);
                }
            }
        }
        let Some(output) = output else {
            eprintln!("Error: keygen requires --output <secret-key-path>");
            eprintln!("Usage: budlum-core keygen --type ed25519 --output <secret-key-path>");
            std::process::exit(1);
        };
        // Mainnet key policy (`crypto/primitives.rs`,
        // `PlaintextDiskKeysForbiddenOnMainnet`): BLS/PQ keys are NOT generated
        // on disk, only inside a PKCS#11 HSM.
        if key_type != "ed25519" {
            eprintln!(
                "CRITICAL: '{key_type}' keys cannot be generated on disk; BLS/PQ are generated only inside a PKCS#11 HSM (mainnet policy)."
            );
            std::process::exit(1);
        }
        let keypair = match KeyPair::generate() {
            Ok(k) => k,
            Err(e) => {
                eprintln!("Error: keypair generation failed: {e}");
                std::process::exit(1);
            }
        };
        claim_new_key_file_or_exit(&output);
        keypair.save(&output).unwrap_or_else(|e| {
            release_key_file(&output);
            eprintln!("Error: cannot write secret key to {output}: {e:?}");
            std::process::exit(1);
        });
        let pub_path = format!("{output}.pub");
        let pub_hex = keypair.public_key_hex();
        std::fs::write(&pub_path, format!("{pub_hex}\n")).unwrap_or_else(|e| {
            eprintln!("Error: cannot write public key file {pub_path}: {e}");
            std::process::exit(1);
        });
        // NOTE, as the counterweight: while the node runs, the public key is
        // never written to stdout. The separate keygen CLI the operator invokes
        // explicitly is the sanctioned channel, and the public key and address
        // are printed deliberately, for the ceremony tables. The secret key and
        // the file path are NEVER logged.
        let address = Address::from(keypair.public_key_bytes());
        println!("Ed25519 keypair generated (secret key written with 0600 permissions).");
        println!("Public key:  {pub_hex}");
        println!("Address:     {address}");
        println!("Pubkey file: {pub_path}");
        return;
    }

    let mut config = NodeConfig::parse();
    if config.print_openrpc {
        match budlum_core::rpc::openrpc::document_text() {
            Ok(text) => print!("{text}"),
            Err(e) => {
                eprintln!("the OpenRPC document does not encode: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    config.load_with_file();
    let subscriber = FmtSubscriber::builder()
        .with_max_level(Level::INFO)
        .finish();
    if let Err(e) = tracing::subscriber::set_global_default(subscriber) {
        eprintln!("Error: could not install the tracing subscriber: {e}");
        std::process::exit(1);
    }

    if let Some(ref backup_path) = config.restore_backup {
        Storage::restore_snapshot(backup_path, &config.db_path).unwrap_or_else(|error| {
            eprintln!("CRITICAL: backup restore failed: {error}");
            std::process::exit(1);
        });
        println!(
            "Backup {} restored and integrity-checked at {}",
            backup_path, config.db_path
        );
        return;
    }

    if let Some(ref db_path) = config.migrate_v2 {
        let storage = Storage::new(db_path).unwrap_or_else(|error| {
            eprintln!("CRITICAL: failed to open database for V2 migration at {db_path}: {error}");
            std::process::exit(1);
        });
        println!("Starting offline ConsensusStateV2 schema migration check on: {db_path}");
        let backup_dir = config.backup_dir.as_deref().unwrap_or("./data/backups");
        let backup_path = write_database_backup(
            &storage,
            Path::new(backup_dir),
            config.backup_retention_count,
        )
        .unwrap_or_else(|error| {
            eprintln!(
                "CRITICAL: mandatory pre-migration backup failed: {error}. Aborting migration."
            );
            std::process::exit(1);
        });
        println!(
            "OK Mandatory pre-migration backup verified at: {}",
            backup_path.display()
        );
        println!(
            "OK ConsensusStateV2 schema migration ready and compatible. Supported schema window: {}..={}.",
            budlum_core::chain::snapshot::MIN_SUPPORTED_STATE_SNAPSHOT_SCHEMA_VERSION,
            budlum_core::chain::snapshot::CURRENT_STATE_SNAPSHOT_SCHEMA_VERSION
        );
        return;
    }

    if config.backup_now {
        let storage = Storage::new(&config.db_path).unwrap_or_else(|error| {
            eprintln!("CRITICAL: failed to open database for backup: {error}");
            std::process::exit(1);
        });
        let backup_dir = config.backup_dir.as_deref().unwrap_or("./data/backups");
        let backup = write_database_backup(
            &storage,
            Path::new(backup_dir),
            config.backup_retention_count,
        )
        .unwrap_or_else(|error| {
            eprintln!("CRITICAL: database backup failed: {error}");
            std::process::exit(1);
        });
        println!("Verified database backup written to {}", backup.display());
        return;
    }

    if let Some(ref path) = config.gen_key {
        match budlum_core::crypto::primitives::ValidatorKeys::generate() {
            Ok(keys) => {
                claim_new_key_file_or_exit(path);
                if let Err(e) = keys.save(path) {
                    release_key_file(path);
                    eprintln!("Error: could not save validator key to {path}: {e}");
                    std::process::exit(1);
                }
                println!("Validator key generated and saved to: {path}");
                println!(
                    "Address: {}",
                    Address::from(keys.sig_key.public_key_bytes())
                );
            }
            Err(e) => {
                eprintln!("Error generating key: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    if config.check_db {
        let storage = match Storage::new(&config.db_path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!(
                    "Error: could not open the database at {}: {e}",
                    config.db_path
                );
                std::process::exit(1);
            }
        };
        println!("Starting Database Integrity Audit on: {}", config.db_path);
        // The exit status carries the verdict: automation reading only the
        // status must not take a failed audit, a failed repair or an audit
        // that could not run for a clean database.
        let status = match storage.check_integrity() {
            Ok(errors) if errors.is_empty() => {
                println!("Integrity Audit PASSED. No corruptions found.");
                0
            }
            Ok(errors) => {
                println!("Integrity Audit FAILED! Found {} errors.", errors.len());
                for err in errors {
                    println!("- {err}");
                }
                if config.repair_db {
                    println!("Attempting automatic repair...");
                    match storage.repair_index() {
                        Ok(()) => {
                            println!(
                                "OK Repair successful. Please run --check-db again to verify."
                            );
                            1
                        }
                        Err(e) => {
                            eprintln!("FAIL Repair failed: {e}");
                            1
                        }
                    }
                } else {
                    println!("Tip: Run with --repair-db to attempt index reconstruction.");
                    1
                }
            }
            Err(e) => {
                eprintln!("System error during audit: {e}");
                1
            }
        };
        std::process::exit(status);
    }

    if config.repair_db {
        let storage = match Storage::new(&config.db_path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!(
                    "Error: could not open the database at {}: {e}",
                    config.db_path
                );
                std::process::exit(1);
            }
        };
        println!("Starting manual Database Repair on: {}", config.db_path);
        if let Err(e) = storage.repair_index() {
            eprintln!("Repair failed: {e}");
            std::process::exit(1);
        }
        println!("Repair complete. Re-indexing finished.");
        return;
    }

    let network = config.network;
    let port = config.port.unwrap_or(network.default_port());
    let chain_id = config.chain_id.unwrap_or(network.chain_id().value());
    let network_params = network.consensus_params();
    if let Err(e) = budlum_core::core::chain_config::check_epoch_len_matches_chain_id(
        chain_id,
        network_params.epoch_len,
    ) {
        eprintln!("ERROR: {e}");
        std::process::exit(1);
    }
    // Min-stake is a consensus rule. A node started with a
    // divergent `--min-stake` would validate leaders and validators against a
    // parameter the rest of the network does not share and split off - while
    // the staking executor kept enforcing the network parameter, so the two
    // paths disagreed on the same node. The CLI value is now only accepted
    // when it matches the network parameter; anything else is a hard error.
    if config.min_stake != 1000 && config.min_stake != network_params.min_stake {
        eprintln!(
            "ERROR: --min-stake {} conflicts with the network consensus parameter {} \
             (chain id {chain_id}); a node with a divergent min-stake would split off",
            config.min_stake, network_params.min_stake
        );
        std::process::exit(1);
    }
    config.min_stake = network_params.min_stake;
    let consensus_type = config.consensus.unwrap_or(match network {
        budlum_core::core::chain_config::Network::Mainnet => ConsensusType::PoS,
        budlum_core::core::chain_config::Network::Testnet => ConsensusType::PoS,
        budlum_core::core::chain_config::Network::Devnet => ConsensusType::PoW,
    });
    if let Err(reason) =
        budlum_core::cli::commands::check_engine_matches_network(network, consensus_type)
    {
        eprintln!("CRITICAL: {reason}");
        std::process::exit(1);
    }
    let poa_validators = if consensus_type == ConsensusType::PoA {
        config.load_validator_addresses()
    } else {
        Vec::new()
    };
    let local_signer_address = config
        .validator_key_file
        .as_ref()
        .and_then(|s| load_signing_key(s))
        .map(|key| Address::from(key.public_key_bytes()));

    // A mainnet node signs consensus when it holds a validator key, whatever
    // its role string says. `--role` is self-declared and the custody rules
    // below used to be keyed on it, so a mainnet node started with another
    // role and a validator key file signed through the software fallback with
    // no HSM custody and no post-quantum key at all. The key is the fact; the
    // role is a label a config file can make up.
    let mainnet_signs_consensus = config.signs_mainnet_consensus();

    // `[features] verify_merkle` does not reach the VM: `bud-vm` decodes
    // with `MainnetActivation::default()` and reads no environment variable
    // (the old `BUDLUM_VERIFY_MERKLE` hook was removed as a configuration
    // attack vector). The flag is only refused on mainnet by
    // `validate_strict_rules`; reporting it as an applied setting would
    // claim a wiring that does not exist.
    if config.features_verify_merkle {
        println!(
            "   VerifyMerkle: requested by [features] verify_merkle, not applied \
             (the VM uses MainnetActivation defaults; see bud-vm)"
        );
    }

    println!("Budlum Node - v0.2.0 (Framework Edition)");
    println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    println!("Configuration:");
    println!("Network: {network}");
    println!("Chain ID: {chain_id}");
    println!("Port: {port}");
    println!("Consensus: {consensus_type:?}");
    println!("Privacy: {:?}", config.privacy);
    println!("DB Path: {}", config.db_path);
    println!(
        "   Metrics: http://127.0.0.1:{}/metrics",
        config.metrics_port
    );
    println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");

    let hsm_signer: Option<Arc<dyn ConsensusSigner>> = if matches!(
        config.signer_backend.as_deref(),
        Some("pkcs11") | Some("softhsm")
    ) {
        let module_path = config.pkcs11_module_path.as_deref().unwrap_or("");
        let pin_env = config.pkcs11_token_pin_env.as_deref().unwrap_or("");
        if module_path.is_empty() || pin_env.is_empty() {
            eprintln!(
                "ERROR: PKCS#11 backend requires --pkcs11-module-path and --pkcs11-token-pin-env"
            );
            std::process::exit(1);
        }
        // A token label names the slot at start: a token's slot id is not
        // stable (SoftHSM2 moves an initialised token to a new one). A slot
        // id set beside it must name the same slot.
        let slot_id = match config.pkcs11_token_label.as_deref() {
            Some(label) => {
                match budlum_core::crypto::pkcs11::Pkcs11Signer::slot_with_token_label(
                    module_path,
                    label,
                ) {
                    Ok(found) => {
                        if let Some(configured) = config.pkcs11_slot_id {
                            if configured != found {
                                eprintln!(
                                    "CRITICAL: PKCS#11 token '{label}' is in slot {found}, \
                                     but slot {configured} is configured; set one of the two"
                                );
                                std::process::exit(1);
                            }
                        }
                        found
                    }
                    Err(e) => {
                        eprintln!("CRITICAL: {e}");
                        std::process::exit(1);
                    }
                }
            }
            None => config.pkcs11_slot_id.unwrap_or(0),
        };
        let strict_vendor_native = mainnet_signs_consensus;
        if strict_vendor_native {
            let Some(bls_raw) = config.pkcs11_bls_mechanism.as_deref() else {
                eprintln!(
                    "CRITICAL: mainnet validators require an explicit PKCS#11 vendor-native BLS mechanism id"
                );
                std::process::exit(1);
            };
            // No PQ mechanism is asked for: the validator's post-quantum
            // signature is its lane A (BUDL) attestation, which no token
            // mechanism serves.
            // Parse and floor-check, then ask the vendor policy.
            //
            // `validate_vendor_mechanism_id` only proves the string is a
            // number at or above `CKM_VENDOR_DEFINED`. That leaves two ways
            // to configure a mainnet validator wrongly and be told nothing:
            // a mechanism the capability table marks `mainnet_allowed:
            // false`, and one outside the vendor's own documented range,
            // which `validate_mechanism_id` refuses for YubiHSM2 above
            // `0x8000_FFFF`. Both checks existed; neither had a caller.
            let mechanisms = [("BLS", bls_raw)];
            let known = budlum_core::crypto::pkcs11::yubihsm2_default_capabilities();
            for (which, raw) in mechanisms {
                let id =
                    match budlum_core::crypto::pkcs11::Pkcs11Signer::validate_vendor_mechanism_id(
                        raw,
                    ) {
                        Ok(id) => id,
                        Err(e) => {
                            eprintln!("CRITICAL: invalid PKCS#11 {which} mechanism id: {e}");
                            std::process::exit(1);
                        }
                    };
                if let Err(e) =
                    budlum_core::crypto::pkcs11::check_mechanism_admissible_for_mainnet(id, &known)
                {
                    eprintln!(
                        "CRITICAL: PKCS#11 {which} mechanism is not admissible for mainnet: {e}"
                    );
                    std::process::exit(1);
                }
            }
        }
        let signer_result = if strict_vendor_native {
            budlum_core::crypto::pkcs11::Pkcs11Signer::new_without_software_fallback(
                module_path.to_string(),
                slot_id,
                pin_env.to_string(),
                config.pkcs11_key_label.clone(),
            )
        } else {
            budlum_core::crypto::pkcs11::Pkcs11Signer::new(
                module_path.to_string(),
                slot_id,
                pin_env.to_string(),
                config.pkcs11_key_label.clone(),
            )
        };
        // decision B: operator-configured consensus public keys are
        // cross-checked against the HSM-held objects at startup and then
        // pinned as the announced identity.
        let decode_expected = |raw: Option<&str>, what: &str| -> Option<Vec<u8>> {
            let raw = raw?.trim().trim_start_matches("0x").to_string();
            if let Ok(bytes) = hex::decode(&raw) {
                Some(bytes)
            } else {
                eprintln!("CRITICAL: --{what} is not valid hex; refusing to start");
                std::process::exit(1);
            }
        };
        let expected_bls_key = decode_expected(
            config.pkcs11_bls_public_key.as_deref(),
            "pkcs11-bls-public-key",
        );
        match signer_result.map(|s| {
            let s = match s.with_expected_bls_public_key(expected_bls_key) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("CRITICAL: consensus public key cross-check failed: {e}");
                    std::process::exit(1);
                }
            };
            // the label the vendor BLS mechanism signs through is
            // the operator's, not the compiled-in default, so the object the
            // startup binding test proves a pairing for is the object that
            // signs.
            let s = match config.pkcs11_bls_key_label.clone() {
                Some(label) => match s.with_bls_key_label(label) {
                    Ok(signer) => signer,
                    Err(e) => {
                        eprintln!("CRITICAL: invalid PKCS#11 BLS key label: {e}");
                        std::process::exit(1);
                    }
                },
                None => s,
            };
            let signer = s.with_vendor_mechanism(config.pkcs11_bls_mechanism.clone());
            // The binding challenge must run under the strict policy, not
            // before it: otherwise a software fallback can pass the probe.
            let signer = if strict_vendor_native {
                signer.require_vendor_native_signing()
            } else {
                signer
            };
            if let Err(e) = signer.verify_consensus_key_bindings() {
                eprintln!("CRITICAL: HSM consensus key binding test failed: {e}");
                std::process::exit(1);
            }
            signer
        }) {
            Ok(signer) => {
                tracing::info!("{}", signer.connection_info());
                if strict_vendor_native {
                    let caps = signer.vendor_capabilities();
                    if !caps.vendor_native_signing_configured() {
                        eprintln!(
                            "CRITICAL: mainnet validators require vendor-native PKCS#11 BLS signing; software fallback is forbidden"
                        );
                        std::process::exit(1);
                    }
                }
                // In strict mainnet mode the BLS secret must be a
                // non-extractable vendor-native object. `has_bls_key`
                // intentionally reports only software fallback
                // material, so using them as an admission check would reject
                // The secure configuration we just required above. The
                // Vendor-capability gate is the sole mainnet admission check.
                println!("PKCS#11 HSM initialized (slot: {slot_id})");
                Some(Arc::new(signer))
            }
            Err(e) => {
                eprintln!("CRITICAL: Failed to initialize PKCS#11 signer: {e}");
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    let consensus: Arc<dyn ConsensusEngine> = match consensus_type {
        ConsensusType::PoW => {
            println!("PoW mode - difficulty: {}", config.difficulty);
            // The retarget target is calibrated to the producer's real tick
            // interval. Otherwise the default 10s target reads a devnet's 1s
            // slot as "10x too fast" and quadruples the difficulty every 100
            // blocks.
            Arc::new(PoWEngine::calibrated(
                config.difficulty,
                config.network.slot_ms(),
            ))
        }
        ConsensusType::PoS => {
            println!("PoS mode - min stake: {}", config.min_stake);
            // mainnet elects leaders with the HCLE Chain, which needs
            // no VRF key in the HSM. A mainnet validator must hold its chain.
            if mainnet_signs_consensus
                && !std::env::var(budlum_core::consensus::hash_chain_election::HCLE_SEED_FILE_ENV)
                    .is_ok_and(|path| !path.is_empty())
            {
                eprintln!(
                    "CRITICAL: a mainnet PoS validator elects itself with a HCLE Chain; set {} to its seed file",
                    budlum_core::consensus::hash_chain_election::HCLE_SEED_FILE_ENV
                );
                std::process::exit(1);
            }
            let pos_config = PoSConfig {
                min_stake: config.min_stake,
                epoch_length: network_params.epoch_len,
            };
            // Mainnet forbids disk-backed ValidatorKeys
            // (the BLS secret and the lane seed stay plaintext on disk today).
            let keys = if config.network == budlum_core::core::chain_config::Network::Mainnet {
                if config.validator_key_file.is_some() {
                    eprintln!(
                        "CRITICAL: refusing to load ValidatorKeys from disk on mainnet (BLS and lane seed plaintext)"
                    );
                    std::process::exit(1);
                }
                None
            } else if let Some(ref path) = config.validator_key_file {
                // The testnet keeps a validator key in one sealed key file
                // (`bud validator init` without `--plaintext`); an unsealed
                // file is a devnet file.
                if config.network == budlum_core::core::chain_config::Network::Testnet
                    && !budlum_core::crypto::key_file::file_is_sealed(std::path::Path::new(path))
                {
                    eprintln!(
                        "CRITICAL: --validator-key-file {path} is not sealed; the testnet takes only a sealed key file (bud validator init with {})",
                        budlum_core::crypto::key_file::KEY_PASSWORD_FILE_ENV
                    );
                    std::process::exit(1);
                }
                match budlum_core::crypto::primitives::ValidatorKeys::load(path) {
                    Ok(k) => Some(k),
                    Err(e) => {
                        // A node told to use a validator key and unable to
                        // read it used to carry on as a spectator: it joined
                        // the mesh, voted nothing, produced nothing, and said
                        // so in one line that scrolled away. Worse than the
                        // silence, its stake still counted towards the voting
                        // weight the other validators divide their leader
                        // threshold by, so a run with this node in the set
                        // could stall with no node able to win a slot. An
                        // operator's declared intent is not a hint to fall
                        // back from: refuse to start.
                        eprintln!(
                            "CRITICAL: --validator-key-file {path} was set but the keys could not be loaded: {e}; refusing to start as a non-validating node"
                        );
                        std::process::exit(1);
                    }
                }
            } else {
                None
            };
            // HCLE Chain: the seed comes from the file the environment
            // names, else from the key file; never from the config or a log.
            let hcle_chain =
                std::env::var(budlum_core::consensus::hash_chain_election::HCLE_SEED_FILE_ENV)
                    .ok()
                    .filter(|path| !path.is_empty())
                    .and_then(|path| {
                        let address = hsm_signer
                            .as_ref()
                            .map(|signer| signer.address())
                            .or_else(|| keys.as_ref().map(ValidatorKeys::address))?
                            .0;
                        let built = budlum_core::consensus::hash_chain_election::read_seed_file(
                            std::path::Path::new(&path),
                        )
                        .and_then(|seed| {
                            budlum_core::consensus::hash_chain_election::chain_for_network(
                                address,
                                seed,
                                config.network.chain_id().0,
                            )
                            .map_err(|e| format!("{e:?}"))
                        });
                        match built {
                            Ok(chain) => Some(chain),
                            // The chain of another seed is not the one the
                            // validator registered: a node on it would win no
                            // slot while its stake counts.
                            Err(e) => {
                                eprintln!(
                                    "CRITICAL: HCLE Chain not loaded: {e}; refusing to start"
                                );
                                std::process::exit(1);
                            }
                        }
                    })
                    // Without a seed file the chain comes from the key file's
                    // lane seed: the one the consensus-key registration names.
                    .or_else(|| {
                        keys.as_ref()
                            .and_then(|k| k.hcle_chain(config.network.chain_id().0).ok())
                    });
            // The lane A signer is ready before the node starts, built on
            // its own thread beside the work-lane key load. Its tree comes
            // from the leaves `bud validator init` stored beside the key
            // file; without them it is derived here, which takes minutes, and
            // stored. A node that met that cost at its first checkpoint did
            // so holding the chain, with every other task of the node waiting
            // on it.
            let lane_a_chain_id = config.network.chain_id().0;
            let lane_a_derivation = keys.clone().map(|k| {
                tracing::info!("Building the lane A signer before the node starts");
                std::thread::spawn(move || k.lane_signer(lane_a_chain_id))
            });
            let engine = if let Some(signer) = hsm_signer {
                PoSEngine::with_signer(pos_config, keys, signer)
            } else {
                PoSEngine::new(pos_config, keys)
            };
            let engine = match hcle_chain {
                Some(chain) => engine.with_hcle_chain(chain),
                None => engine,
            };
            // What this validator key signed is written down before it signs.
            // A devnet key seals no block and is nobody's stake.
            let engine = match &config.validator_key_file {
                Some(path)
                    if config.network != budlum_core::core::chain_config::Network::Devnet =>
                {
                    match budlum_core::consensus::ldf::leaf_mark::LeafMark::beside(
                        std::path::Path::new(path),
                    ) {
                        Ok(mark) => engine.with_lane_a_mark(mark),
                        Err(e) => {
                            eprintln!("CRITICAL: {e}; refusing to sign with {path}");
                            std::process::exit(1);
                        }
                    }
                }
                _ => engine,
            };
            // Work-lane key: a node that is also a lane B member locks and
            // attests with it. The file is named by the environment only.
            let work_key_file =
                std::env::var(budlum_core::consensus::ldf::work_key::WORK_LANE_KEY_FILE_ENV)
                    .ok()
                    .filter(|path| !path.is_empty());
            let engine = match work_key_file {
                Some(path) => {
                    if config.network != budlum_core::core::chain_config::Network::Devnet
                        && !budlum_core::crypto::key_file::file_is_sealed(std::path::Path::new(
                            &path,
                        ))
                    {
                        eprintln!(
                            "CRITICAL: the work-lane key file {path} is not sealed; only a devnet takes an unsealed key file (bud work init with {})",
                            budlum_core::crypto::key_file::KEY_PASSWORD_FILE_ENV
                        );
                        std::process::exit(1);
                    }
                    match budlum_core::consensus::ldf::work_key::load_for_signing(
                        std::path::Path::new(&path),
                        config.network.chain_id().value(),
                    ) {
                        Ok(key) => engine.with_work_lane_key(key),
                        Err(e) => {
                            eprintln!("CRITICAL: work-lane key not loaded: {e}; refusing to start");
                            std::process::exit(1);
                        }
                    }
                }
                None => engine,
            };
            // A key set without a lane seed has no lane A signer: the node
            // then signs no lane A share, as before.
            Arc::new(match lane_a_derivation.map(std::thread::JoinHandle::join) {
                Some(Ok(Ok(signer))) => engine.with_lane_a_signer(signer),
                Some(Ok(Err(e))) => {
                    tracing::warn!("No lane A signer derived at start-up: {e}");
                    engine
                }
                Some(Err(_)) => {
                    tracing::warn!("The lane A derivation thread panicked");
                    engine
                }
                None => engine,
            })
        }
        ConsensusType::PoA => {
            println!("PoA mode");
            let poa_keypair = config
                .validator_key_file
                .as_ref()
                .and_then(|s| load_signing_key(s));
            if let Some(signer) = hsm_signer {
                Arc::new(PoAEngine::with_signer(
                    PoAConfig {
                        validators_file: Some(config.validators_file.clone()),
                        ..Default::default()
                    },
                    poa_keypair,
                    signer,
                ))
            } else {
                Arc::new(PoAEngine::new(
                    PoAConfig {
                        validators_file: Some(config.validators_file.clone()),
                        ..Default::default()
                    },
                    poa_keypair,
                ))
            }
        }
    };

    let storage_instance = Storage::new(&config.db_path).unwrap_or_else(|e| {
        eprintln!(
            "CRITICAL: Failed to initialize storage at {}: {}",
            config.db_path, e
        );
        std::process::exit(1);
    });

    let backup_schedule = (config.backups_enabled == Some(true)).then(|| {
        (
            storage_instance.clone(),
            PathBuf::from(
                config
                    .backup_dir
                    .clone()
                    .unwrap_or_else(|| "./data/backups".to_string()),
            ),
            config.backup_interval_secs,
            config.backup_retention_count,
        )
    });
    let party_kv = storage_instance.clone();
    let storage = Some(storage_instance);

    if config.network == budlum_core::core::chain_config::Network::Mainnet
        && config.genesis_file.is_none()
    {
        eprintln!(
            "CRITICAL: mainnet startup requires an explicit, ceremony-validated genesis file"
        );
        std::process::exit(1);
    }

    let genesis_config = if let Some(ref path) = config.genesis_file {
        let data = std::fs::read_to_string(path).unwrap_or_else(|e| {
            eprintln!("CRITICAL: Failed to read genesis file {path}: {e}");
            std::process::exit(1);
        });
        let custom_genesis: budlum_core::chain::genesis::GenesisConfig =
            serde_json::from_str(&data).unwrap_or_else(|e| {
                eprintln!("CRITICAL: Failed to parse genesis JSON {path}: {e}");
                std::process::exit(1);
            });
        if custom_genesis.chain_id != chain_id {
            eprintln!(
                "CRITICAL: Genesis chain ID {} does not match configured chain ID {}",
                custom_genesis.chain_id, chain_id
            );
            std::process::exit(1);
        }
        if let Err(error) = custom_genesis.validate_consensus_ceremony(config.network) {
            eprintln!("CRITICAL: Invalid genesis consensus ceremony: {error}");
            std::process::exit(1);
        }
        println!("Loaded custom genesis configuration from: {path}");
        Some(custom_genesis)
    } else {
        None
    };

    let pruning_manager = config.prunes_history().then(|| {
        PruningManager::new(
            budlum_core::persistence::pruning::PRUNED_NODE_RETENTION_BLOCKS,
            100,
            config
                .snapshot_dir
                .clone()
                .unwrap_or_else(|| "./data/snapshots".to_string()),
        )
        .with_archive_mode(config.features_archive_mode)
    });

    // `Metrics::new` can only fail on a metric name we wrote wrong, which is a
    // build-time mistake rather than anything a peer can trigger. It used to
    // panic inside the constructor; the release profile aborts on panic, so
    // that turned a naming typo into a dead validator. Startup exits with a
    // readable message instead, matching how the other fatal startup errors
    // in this function are reported.
    let metrics = match budlum_core::core::metrics::Metrics::new() {
        Ok(m) => Arc::new(m),
        Err(e) => {
            eprintln!("CRITICAL: metrics registry could not be built: {e}");
            std::process::exit(1);
        }
    };

    // Sharding is a consensus parameter (Whitepaper v1.3): the shards
    // commitment is part of block validity. Sourcing it from per-node CLI
    // flags would let two validators apply different validity rules to the
    // same block (CWE-1287), so any non-default value fails closed
    // until the parameters are chain-committed in genesis.
    if config.sharding_enabled
        || config.sharding_num_shards != 1
        || config.sharding_activation_height != 0
    {
        eprintln!(
            "CRITICAL: sharding parameters are consensus data and must be loaded from genesis, not local CLI flags"
        );
        std::process::exit(1);
    }

    let sharding_config = budlum_core::sharding::ShardingConfig {
        enabled: config.sharding_enabled,
        num_shards: config.sharding_num_shards,
        activation_height: config.sharding_activation_height,
    };

    let mut blockchain = Blockchain::new_with_genesis(
        consensus.clone(),
        storage,
        chain_id,
        pruning_manager,
        genesis_config,
    )
    .with_metrics(metrics.clone())
    .with_sharding(sharding_config);

    if let Some((backup_storage, backup_dir, backup_interval, retention_count)) = backup_schedule {
        tokio::spawn(async move {
            // Blockchain initialization (including genesis) completed before
            // This task is created, so the first backup is restorable.
            loop {
                match write_database_backup(&backup_storage, &backup_dir, retention_count) {
                    Ok(path) => tracing::info!("Verified database backup: {}", path.display()),
                    Err(error) => tracing::error!("Database backup failed: {error}"),
                }
                tokio::time::sleep(std::time::Duration::from_secs(backup_interval)).await;
            }
        });
    }

    // The bootstrap domains and their statuses are genesis state
    // (`GenesisConfig::initial_state`): BFT domains start active, PoA domains
    // start frozen until domain-local validator state exists, and only a
    // block changes either. Startup reads them; it no longer rewrites them.
    let bootstrap_domains = blockchain.state.settlement.domains.domains();
    for domain in bootstrap_domains {
        if domain.kind == ConsensusKind::Bft {
            tracing::info!(
                "BFT bootstrap domain {} ({:?}) - BFT finality adapter engaged",
                domain.id,
                domain.status
            );
            continue;
        }
        if domain.kind == ConsensusKind::PoA {
            tracing::info!(
                "PoA bootstrap domain {} registered with status {:?}; admission and finality are state-rooted",
                domain.id,
                domain.status
            );
        }

        let plugin_engine: Arc<dyn ConsensusEngine> = match &domain.kind {
            ConsensusKind::PoW => {
                if consensus_type == ConsensusType::PoW {
                    consensus.clone()
                } else {
                    Arc::new(PoWEngine::calibrated(
                        config.difficulty,
                        config.network.slot_ms(),
                    ))
                }
            }
            ConsensusKind::PoS => {
                if consensus_type == ConsensusType::PoS {
                    consensus.clone()
                } else {
                    Arc::new(PoSEngine::new(
                        PoSConfig {
                            min_stake: config.min_stake,
                            epoch_length: network_params.epoch_len,
                        },
                        None,
                    ))
                }
            }
            ConsensusKind::PoA => {
                if consensus_type == ConsensusType::PoA {
                    consensus.clone()
                } else {
                    Arc::new(PoAEngine::new(
                        PoAConfig {
                            validators_file: Some(config.validators_file.clone()),
                            domain: domain.id,
                            ..Default::default()
                        },
                        None,
                    ))
                }
            }
            ConsensusKind::Dag => Arc::new(DagEngine::new(DAGConfig::default())),
            ConsensusKind::Poh => Arc::new(PohEngine::new(PohConfig::default())),
            ConsensusKind::Pospace => Arc::new(PoSpaceEngine::new(PoSpaceConfig::default())),
            _ => continue,
        };

        let plugin: std::sync::Arc<dyn budlum_core::domain::ConsensusDomainPlugin> = match &domain
            .kind
        {
            ConsensusKind::PoW => {
                // A PoW domain registered under the Bitcoin SPV adapter must
                // get a plugin that verifies Bitcoin's chainwork, not the
                // bounded header-chain client; the fork of the two is per
                // `domain.finality_adapter`, the same field the settlement
                // dispatch checks.
                if domain.finality_adapter == budlum_core::domain::BITCOIN_SPV_ADAPTER {
                    std::sync::Arc::new(PoWDomainPlugin::new_bitcoin_spv(plugin_engine))
                } else {
                    std::sync::Arc::new(PoWDomainPlugin::new(plugin_engine))
                }
            }
            ConsensusKind::PoS => std::sync::Arc::new(PoSDomainPlugin::new(plugin_engine)),
            ConsensusKind::PoA => std::sync::Arc::new(PoADomainPlugin::new(plugin_engine)),
            ConsensusKind::Bft => std::sync::Arc::new(BftDomainPlugin::new(plugin_engine)),
            ConsensusKind::Dag => std::sync::Arc::new(DagDomainPlugin::new(plugin_engine)),
            ConsensusKind::Poh => std::sync::Arc::new(PohDomainPlugin::new(plugin_engine)),
            ConsensusKind::Pospace => std::sync::Arc::new(PospaceDomainPlugin::new(plugin_engine)),
            _ => continue,
        };
        if let Err(e) = blockchain.plugin_registry.register(domain.id, plugin) {
            // A domain with no plugin is a domain whose block rules nothing
            // enforces; continuing to serve it plugin-less is never the
            // safer option. Registration failure is fatal at bootstrap, not
            // a log line someone has to notice.
            eprintln!(
                "Fatal: plugin registration failed for domain {}: {e}; refusing to start a \
                 node that cannot validate a registered domain",
                domain.id
            );
            std::process::exit(1);
        }
    }
    tracing::info!(
        registered_plugins = blockchain.plugin_registry.domain_ids().len(),
        "Domain consensus plugin registry initialized"
    );

    for validator in &poa_validators {
        // A restart must not reset a stored authority to stake 1, active and
        // not slashed.
        blockchain.state.ensure_validator(*validator, 1);
    }

    let (chain_actor, chain) = ChainActor::new(blockchain);
    tokio::spawn(async move {
        chain_actor.run().await;
    });

    // 2026-07-18: the dead `_keys` bootstrap was wired to something real. The
    // ADDRESS of the loaded validator key now enters the producer-candidate
    // chain. The only behavioural change is that on a successful key load the
    // address is kept in a variable; the signature and devnet validation rules
    // are unchanged. The combinator form is for the clippy pedantic/nursery
    // ratchet.
    //
    // The mainnet guard is repeated here rather than assumed. The load above
    // refuses a disk-backed key file on mainnet, but only inside the PoS
    // engine arm, and `ValidatorKeys::validate_mainnet_disk_policy` was never
    // called from any production path at all: it exists, it is tested, and
    // nothing reaches it. So on mainnet this second load would open the same
    // file the first one refused, and hand back an address derived from
    // plaintext BLS and post-quantum secrets sitting on disk.
    //
    // The other mainnet key rules in this binary are also spelled
    // `network == Mainnet && role == "validator"`, which leaves a node started
    // with any other role reading the key file unchecked. Bootstrapping a
    // producer candidate is a validator action whatever the role string says,
    // so the check here is on the network alone.
    let mainnet = config.network == budlum_core::core::chain_config::Network::Mainnet;
    // The account key of the loaded validator also signs its custody duty.
    let validator_sig_key: Option<budlum_core::crypto::primitives::KeyPair> = (!mainnet
        && consensus_type == ConsensusType::PoS)
        .then_some(config.validator_key_file.clone())
        .flatten()
        .and_then(|v_path| {
            budlum_core::crypto::primitives::ValidatorKeys::load(&v_path)
                .map_err(|e| {
                    tracing::warn!(
                        "Validator key load failed ({v_path}): {e} - continuing without a producer."
                    );
                })
                .ok()
        })
        .map(|keys| keys.sig_key);
    let validator_keys_address: Option<Address> = validator_sig_key.as_ref().map(|key| {
        let addr = Address::from(key.public_key_bytes());
        println!("Auto-bootstrapping validator: {addr}");
        addr
    });

    if consensus_type == ConsensusType::PoA {
        if poa_validators.is_empty() {
            println!("No validators configured!");
        } else {
            println!("Initializing PoA validators: {poa_validators:?}");
        }
    }

    let mut bootstraps = Vec::new();
    if let Some(ref addr) = config.bootstrap {
        bootstraps.push(addr.clone());
    }
    for addr in &config.bootnodes {
        if !bootstraps.contains(addr) {
            bootstraps.push(addr.clone());
        }
    }
    if bootstraps.is_empty() {
        bootstraps.extend(network.bootnodes());
        bootstraps.extend(network.fallback_bootnodes());
    }

    // Testnet has no public bootnodes yet and mDNS is refused outside devnet,
    // so a node with neither a bootnode nor a DNS seed would come up and never
    // meet a peer. Refuse instead of idling; mainnet is held to the stricter
    // bootnode rule below.
    if !budlum_core::core::chain_config::has_peer_source(network, &bootstraps, &config.dns_seeds) {
        eprintln!("Refusing to start {network} without a peer source.");
        eprintln!(
            "Set p2p.bootnodes or p2p.dns_seeds in config/{network}.toml, or pass --bootstrap for a private mesh."
        );
        std::process::exit(1);
    }

    if network == budlum_core::core::chain_config::Network::Mainnet {
        if bootstraps.is_empty() {
            eprintln!("Refusing to start mainnet without at least one configured bootnode.");
            eprintln!("Set p2p.bootnodes in config/mainnet.toml or pass --bootstrap.");
            std::process::exit(1);
        }
        // Like the genesis placeholder refusal (cli/commands.rs Rule 4),
        // symmetrically fail-closed: a peer carrying a dummy or placeholder
        // marker is NOT dialled on mainnet. It passes once the ceremony writes
        // the real multiaddrs.
        if let Some(bad) = budlum_core::core::chain_config::first_placeholder_peer(&bootstraps) {
            eprintln!("CRITICAL SECURITY FAILURE: Mainnet placeholder bootnode detected: {bad}");
            eprintln!(
                "Dummy peers cannot be dialled in production; the ceremony must write real multiaddrs."
            );
            std::process::exit(1);
        }
        let effective_dns_seeds: Vec<String> = if config.dns_seeds.is_empty() {
            network.dns_seeds()
        } else {
            config.dns_seeds.clone()
        };
        if let Some(bad) =
            budlum_core::core::chain_config::first_placeholder_peer(&effective_dns_seeds)
        {
            eprintln!("CRITICAL SECURITY FAILURE: Mainnet placeholder DNS seed detected: {bad}");
            eprintln!("The ceremony must publish real _dnsaddr records.");
            std::process::exit(1);
        }
    }

    // Load or generate persistent P2P identity
    let identity_key = budlum_core::network::node::load_or_generate_identity_key(
        config.p2p_identity_file.as_deref(),
    );

    let sentry_policy = config.sentry_policy().unwrap_or_else(|e| {
        eprintln!("CRITICAL SECURITY FAILURE: {e}");
        std::process::exit(1);
    });
    let mdns_enabled = !sentry_policy.is_discovery_disabled()
        && config
            .mdns_enabled
            .unwrap_or(network.security_config().mdns_enabled);

    // The party store keeps session secrets under a key only this node's
    // identity derives.
    let party_root = budlum_core::core::hash::calculate_hash_bytes(
        &identity_key.to_protobuf_encoding().unwrap_or_default(),
    );
    let mut node = Node::with_key(
        chain.clone(),
        identity_key,
        mdns_enabled,
        config.mobile_mode,
    )
    .unwrap_or_else(|e| {
        eprintln!("Error: could not build the P2P node: {e}");
        std::process::exit(1);
    })
    .with_sentry_policy(sentry_policy.clone())
    .with_identity(config.p2p_identity_file.clone())
    .with_dns_seeds(
        if sentry_policy.is_discovery_disabled() {
            Vec::new()
        } else {
            config.dns_seeds.clone()
        },
        network.default_port(),
    )
    .with_banned_peer_db(config.banned_peer_db.clone())
    .with_vote_history_db(config.vote_history_db.clone())
    .with_bootstrap_peers(if sentry_policy.is_discovery_disabled() {
        Vec::new()
    } else {
        bootstraps.clone()
    })
    .with_metrics(metrics.clone());
    node.apply_network_security(network);
    match sentry_policy.role() {
        budlum_core::network::sentry::SentryRole::ShieldedValidator => {
            println!(
                "Sentry architecture: SHIELDED VALIDATOR mode active (discovery disabled, {} sentry peer(s))",
                sentry_policy.sentry_addrs().len()
            );
        }
        budlum_core::network::sentry::SentryRole::Sentry => {
            println!(
                "Sentry architecture: SENTRY SHIELD mode active (protecting {} private validator peer(s))",
                config.private_peers.len()
            );
        }
        budlum_core::network::sentry::SentryRole::Standard => {}
    }
    let profile_peer_cap = node.max_peers;
    let effective_max_peers = config.effective_max_peers();
    node.max_peers = effective_max_peers;
    node.sync_connection_caps();
    if let Some(requested) = config.max_peers {
        if requested > profile_peer_cap {
            tracing::warn!(
                requested,
                profile_peer_cap,
                effective_max_peers,
                "P2P max_peers request capped by network security profile"
            );
        } else {
            tracing::info!(
                effective_max_peers,
                "P2P max_peers lower override applied from config/CLI"
            );
        }
    }

    let mut combined_validator_peers = config.validator_peers.clone();
    for pp in &config.private_peers {
        if !combined_validator_peers.contains(pp) {
            combined_validator_peers.push(pp.clone());
        }
    }
    let sentry_shield = budlum_core::network::sentry::SentryShieldConfig::from_role_and_peers(
        &config.role,
        &config.sentry_peers,
        &combined_validator_peers,
        Some(&node.peer_id),
    )
    .unwrap_or_else(|e| {
        eprintln!("CRITICAL SECURITY ERROR: invalid sentry shield topology: {e}");
        std::process::exit(1);
    });
    node.configure_sentry_shield(sentry_shield)
        .unwrap_or_else(|e| {
            eprintln!("CRITICAL SECURITY ERROR: failed to configure sentry shield: {e}");
            std::process::exit(1);
        });

    if node.sentry_shield().is_validator_shielded() || sentry_policy.is_discovery_disabled() {
        tracing::info!(
            sentry_count = config.sentry_peers.len(),
            "Validator sentry shield enabled: public bootnodes, DNS seeds, mDNS, and Kademlia DHT server mode disabled; speaking only with configured sentry peers"
        );
    } else {
        if config.role == "validator" && network != budlum_core::core::chain_config::Network::Devnet
        {
            tracing::warn!(
                "Validator is starting on a public network without --sentry-peers / [p2p] sentry_peers; configure sentry shield nodes to hide validator P2P endpoints from direct public exposure"
            );
        }
        if node.sentry_shield().is_sentry_protecting_validators() {
            tracing::info!(
                protected_validators = combined_validator_peers.len(),
                "Sentry shield node active: protecting upstream validator identities and withholding their listen addresses from Kademlia"
            );
        }
        for addr in &bootstraps {
            if let Err(e) = node.bootstrap(addr) {
                eprintln!("Failed to bootstrap from {addr}: {e}");
            }
        }
    }

    if let Some(ref listen_ip_str) = config.p2p_listen_addr {
        let listen_ip: std::net::IpAddr = listen_ip_str.trim().parse().unwrap_or_else(|e| {
            eprintln!("Error: invalid p2p.listen_addr '{listen_ip_str}': {e}");
            std::process::exit(1);
        });
        if let Err(e) = node.listen_on(listen_ip, port) {
            eprintln!("Error: could not listen on {listen_ip}:{port}: {e}");
            std::process::exit(1);
        }
    } else if let Err(e) = node.listen(port) {
        eprintln!("Error: could not listen on port {port}: {e}");
        std::process::exit(1);
    }
    if let Some(ref priv_addr) = config.p2p_private_listen_addr {
        if let Err(e) = node.listen_multiaddr(priv_addr.trim()) {
            eprintln!("Error: could not listen on private interface {priv_addr}: {e}");
            std::process::exit(1);
        }
    }
    node.maintain_sentry_shield_links();
    if let Some(ref addr) = config.dial {
        if let Err(e) = node.dial(addr) {
            eprintln!("Error: could not dial {addr}: {e}");
            std::process::exit(1);
        }
    }
    // Party custody: a validator keeps the sessions it is a party to, in
    // its own database, and no byte of anyone else's.
    if let Err(e) = config.party.validate() {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
    if let Some(me) = chain.get_validator_address().await {
        if let Err(e) = node.enable_party(
            Box::new(party_kv),
            *me.as_bytes(),
            &party_root,
            &config.party,
        ) {
            eprintln!("Error: could not keep party sessions: {e}");
            std::process::exit(1);
        }
    } else {
        drop(party_kv);
        tracing::info!("party custody is off: this node runs as no validator");
    }
    let client = node.get_client();
    let peer_id = node.peer_id.to_string();
    println!("Node PeerID: {peer_id}");
    let cli_producer_address = config
        .validator_address
        .as_ref()
        .and_then(|addr_str| Address::from_hex(addr_str).ok())
        .or(local_signer_address)
        .or(validator_keys_address);

    // A battery-powered node describes itself once, and every budget is
    // derived from that description. `--mobile-mode` on its own used to mean
    // exactly two things in `node.rs`, ten peers and slower timers, no matter
    // what the battery said.
    if config.mobile_mode {
        // The profile names the device, and `validate` refuses a zero
        // address, so a node with no validator key still needs one. The peer
        // identity is the name this device already answers to on the network.
        let device_address = cli_producer_address.unwrap_or_else(|| {
            Address::from(budlum_core::core::hash::hash_fields_bytes(&[
                b"BDLM_MOBILE_DEVICE_ID_V1",
                node.peer_id.to_bytes().as_slice(),
            ]))
        });
        let mut profile = budlum_core::network::mobile::MobileNodeProfile::new(
            device_address,
            budlum_core::network::mobile::DeviceType::Phone,
        );
        if let Err(e) = profile.try_update_battery(
            config.mobile_battery_pct,
            config.mobile_charging,
            if config.mobile_charging {
                u32::MAX
            } else {
                120
            },
        ) {
            eprintln!("CRITICAL: --mobile-battery-pct is not a battery reading: {e}");
            std::process::exit(1);
        }
        match node.with_mobile_profile(profile) {
            Ok(configured) => {
                node = configured;
                println!(
                    "Mobile profile applied: battery={}%, charging={}, peer budget={}",
                    config.mobile_battery_pct, config.mobile_charging, node.max_peers
                );
            }
            Err(e) => {
                eprintln!("CRITICAL: mobile profile refused: {e}");
                std::process::exit(1);
            }
        }
    }

    if config.rpc_enabled {
        let rpc_security = match RpcSecurityConfig::from_env(
            config.rpc_auth_required,
            config.rpc_api_key_env.as_deref(),
            config.rpc_allowed_ips.clone(),
            config.rpc_cors_origins.clone(),
            config.rpc_rate_limit_per_minute,
        ) {
            Ok(mut security) => {
                security.trusted_proxies = config.rpc_trusted_proxies.clone();
                security.max_request_body_size = Some(10 * 1024 * 1024);
                security.max_connections = Some(500);
                security
            }
            Err(e) => {
                eprintln!("RPC configuration error: {e}");
                std::process::exit(1);
            }
        };

        // (security audit wiring) emit a prominent startup
        // Warning if the *resolved* `auth_required` is false. This block
        // Runs regardless of which constructor
        // (`RpcSecurityConfig::default`, `operator_default`,
        // `from_env`) produced the config - the check is on the
        // Resolved value, not the code path. Without this, an operator
        // Who set `[rpc] auth_required = false` in their TOML (or
        // Relied on the prior NodeConfig default) would silently ship
        // An unauthenticated node.
        if !rpc_security.auth_required {
            tracing::warn!(
                "[SECURITY] Public RPC is running with auth_required=false: every state-changing method is exposed to the network with no authentication. Close it with --rpc-auth-required=true, or the equivalent config."
            );
        }
        // Same reasoning for an unrestricted IP allow-list. The runtime
        // Treats an empty list as "allow all", so a non-empty list
        // Outside localhost is a strong signal that this is an
        // Intentional public deployment.
        let has_localhost_only = !rpc_security.allowed_ips.is_empty()
            && rpc_security
                .allowed_ips
                .iter()
                .all(|ip| ip == "127.0.0.1" || ip == "::1");
        if rpc_security.allowed_ips.is_empty() {
            tracing::warn!(
                "[SECURITY] Public RPC allowed_ips is empty: every source address is accepted and only authentication and rate limiting stand between the network and the RPC."
            );
        } else if !has_localhost_only {
            tracing::warn!(
                "[SECURITY] Public RPC allowed_ips was widened: {:?}. Run this only on a trusted or private network.",
                rpc_security.allowed_ips
            );
        }

        // Public RPC listener. Composed and normalized through one path so
        // an IPv6 host is bracketed and a malformed listener stops the node
        // here, with the string in the message, instead of at bind time.
        let public_addr = match config.rpc_public_listener.clone() {
            Some(listener) => budlum_core::cli::commands::normalize_listener(&listener),
            None => budlum_core::cli::commands::normalize_listener(&format!(
                "{}:{}",
                config.rpc_host, config.rpc_port
            )),
        };
        let Some(public_addr) = public_addr else {
            eprintln!(
                "Public RPC listener is not a host:port or [ipv6]:port address: {:?} (rpc_host {:?}, rpc_port {})",
                config.rpc_public_listener, config.rpc_host, config.rpc_port
            );
            std::process::exit(1);
        };
        let compat_listener = |env_name: &str, default: &str| -> Option<String> {
            match std::env::var(env_name) {
                Ok(value) if value.eq_ignore_ascii_case("none") || value.is_empty() => None,
                Ok(value) => Some(value),
                Err(std::env::VarError::NotPresent) => Some(default.to_string()),
                Err(std::env::VarError::NotUnicode(_)) => {
                    eprintln!("{env_name} must be valid UTF-8");
                    std::process::exit(1);
                }
            }
        };
        // Event hook: signed notifications of one feed pushed to a backend.
        match budlum_core::rpc::event_hooks::EventHook::from_env() {
            Ok(Some(hook)) => {
                println!("   Event hook: {hook:?}");
                tokio::spawn(hook.run(chain.clone(), RpcServer::block_json));
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("ERROR: event hook: {e}");
                std::process::exit(1);
            }
        }
        let mut pub_server = RpcServer::with_security_and_mode(
            chain.clone(),
            node.get_client(),
            rpc_security,
            RpcMode::Public,
        )
        .with_metrics(metrics.clone());
        if let Some(addr) = compat_listener("BUDLUM_APTOS_LISTENER", "127.0.0.1:18549") {
            pub_server = pub_server.with_aptos_listener(addr);
        }
        if let Some(addr) = compat_listener("BUDLUM_SOLANA_LISTENER", "127.0.0.1:18548") {
            pub_server = pub_server.with_solana_listener(addr);
        }
        let pub_server = match std::env::var("BUDLUM_APTOS_UPSTREAM_URL") {
            Ok(upstream) => pub_server.with_aptos_upstream(upstream),
            Err(std::env::VarError::NotPresent) => pub_server,
            Err(std::env::VarError::NotUnicode(_)) => {
                eprintln!("BUDLUM_APTOS_UPSTREAM_URL must be valid UTF-8");
                std::process::exit(1);
            }
        };
        // In-process TLS: TLS 1.3 with X25519MLKEM768 only. A
        // certificate without its key, or an unusable pair, stops the node
        // here instead of falling back to plain HTTP.
        let pub_server = match (
            config.rpc_tls_cert_file.as_ref(),
            config.rpc_tls_key_file.as_ref(),
        ) {
            (Some(cert), Some(key)) => {
                match budlum_core::rpc::tls::acceptor_from_files(
                    std::path::Path::new(cert),
                    std::path::Path::new(key),
                ) {
                    Ok(acceptor) => pub_server.with_tls(acceptor),
                    Err(e) => {
                        eprintln!("{e}");
                        std::process::exit(1);
                    }
                }
            }
            (None, None) => pub_server,
            _ => {
                eprintln!("rpc tls_cert_file and tls_key_file must be set together");
                std::process::exit(1);
            }
        };
        let pub_addr = public_addr;
        tokio::spawn(async move {
            if let Err(e) = pub_server.run(pub_addr.clone()).await {
                eprintln!("Public RPC Server Error on {pub_addr}: {e}");
                std::process::exit(1);
            } else {
                println!("Public JSON-RPC Server running on {pub_addr}");
            }
        });

        // Operator RPC listener (localhost-only, no auth by default).
        // Security review (HIGH): the operator surface has no authentication, so
        // binding it off loopback opens operator actions to a remote attacker.
        // Fail-closed: if a non-loopback address is configured, the node does
        // not start.
        if let Some(operator_addr) = config.rpc_operator_listener.as_ref() {
            // Parsed as the socket address it will be bound as: the old
            // split at the first `:` read `[` out of `[::1]:8546` and
            // refused the loopback IPv6 form, and would have passed a
            // `localhost` that resolves wherever /etc/hosts says.
            let Some(operator_addr) = budlum_core::cli::commands::normalize_listener(operator_addr)
            else {
                eprintln!(
                    "Operator RPC listener is not a host:port or [ipv6]:port address: {operator_addr}"
                );
                std::process::exit(1);
            };
            let is_loopback = operator_addr
                .parse::<std::net::SocketAddr>()
                .is_ok_and(|addr| addr.ip().is_loopback());
            if !is_loopback {
                eprintln!(
                    "Operator RPC listener must bind a loopback IP address only (no auth): {operator_addr}"
                );
                std::process::exit(1);
            }
            let op_security = if config.rpc_operator_auth_required {
                match RpcSecurityConfig::from_env(
                    true,
                    config.rpc_api_key_env.as_deref(),
                    vec!["127.0.0.1".to_string(), "::1".to_string()],
                    Vec::new(),
                    config.rpc_rate_limit_per_minute,
                ) {
                    Ok(mut security) => {
                        security.trusted_proxies = config.rpc_trusted_proxies.clone();
                        security.max_request_body_size = Some(10 * 1024 * 1024);
                        security.max_connections = Some(128);
                        security
                    }
                    Err(e) => {
                        eprintln!("Operator RPC configuration error: {e}");
                        std::process::exit(1);
                    }
                }
            } else {
                RpcSecurityConfig::operator_default()
            };
            let op_server = RpcServer::with_security_and_mode(
                chain.clone(),
                node.get_client(),
                op_security,
                RpcMode::Operator,
            )
            .with_metrics(metrics.clone());
            let op_addr = operator_addr;
            tokio::spawn(async move {
                if let Err(e) = op_server.run(op_addr.clone()).await {
                    eprintln!("Operator RPC Server Error on {op_addr}: {e}");
                    std::process::exit(1);
                } else {
                    println!("Operator JSON-RPC Server running on {op_addr}");
                }
            });
        }
    } else {
        println!("JSON-RPC Server disabled by config");
    }

    let metrics_clone = metrics.clone();
    let metrics_bind = config
        .metrics_listener
        .clone()
        // Security review (LOW): metrics have no auth, so the default bind was
        // pulled back to loopback. Reaching 0.0.0.0 now takes a deliberate
        // configuration.
        .unwrap_or_else(|| format!("127.0.0.1:{}", config.metrics_port));
    tokio::spawn(async move {
        use http_body_util::Full;
        use hyper::service::service_fn;
        use hyper::{body::Bytes, Request, Response};
        use hyper_util::rt::TokioIo;

        let listener = match tokio::net::TcpListener::bind(metrics_bind.clone()).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("Metrics server bind error: {e}");
                std::process::exit(1);
            }
        };
        println!("Prometheus metrics on {metrics_bind}/metrics");
        // A scraper asks and leaves. Connections that stay, or come in
        // numbers, would take the descriptors the node needs for its peers.
        let scrapers = Arc::new(tokio::sync::Semaphore::new(METRICS_MAX_CONNECTIONS));
        loop {
            // A persistent `accept` error (file descriptor limit reached,
            // for one) used to spin this loop at full speed. Log it and
            // yield before the retry.
            let stream = match listener.accept().await {
                Ok((stream, _)) => stream,
                Err(e) => {
                    tracing::warn!("Metrics server accept failed: {e}; retrying shortly");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Ok(permit) = scrapers.clone().try_acquire_owned() else {
                continue;
            };
            let m = metrics_clone.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let io = TokioIo::new(stream);
                let scrape = hyper::server::conn::http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |req: Request<hyper::body::Incoming>| {
                                let metrics = m.clone();
                                async move {
                                    if req.uri().path() != "/metrics" {
                                        return Ok::<_, std::convert::Infallible>(
                                            Response::builder()
                                                .status(404)
                                                .header(
                                                    hyper::header::CONTENT_TYPE,
                                                    "text/plain; charset=utf-8",
                                                )
                                                .body(Full::new(Bytes::from("404 Not Found\n")))
                                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::from("404")))),
                                        );
                                    }
                                    if let Ok(key) = std::env::var("BUDLUM_METRICS_API_KEY") {
                                        if !key.is_empty() {
                                            let auth_hdr = req
                                                .headers()
                                                .get("authorization")
                                                .and_then(|v| v.to_str().ok())
                                                .unwrap_or("");
                                            let api_key_hdr = req
                                                .headers()
                                                .get("x-api-key")
                                                .and_then(|v| v.to_str().ok())
                                                .unwrap_or("");
                                            let bearer = format!("Bearer {key}");
 // Constant-time comparison. A short-circuiting `!=` leaks
 // both the length and the content of the secret into timing, so
 // `subtle::ConstantTimeEq` is used instead.
                                            if !budlum_core::rpc::server::constant_time_eq_str(auth_hdr, &bearer)
                                                && !budlum_core::rpc::server::constant_time_eq_str(api_key_hdr, &key)
                                            {
                                                return Ok(
                                                    Response::builder()
                                                        .status(401)
                                                        .header(
                                                            hyper::header::CONTENT_TYPE,
                                                            "text/plain; charset=utf-8",
                                                        )
                                                        .body(Full::new(Bytes::from("401 Unauthorized: metrics require valid BUDLUM_METRICS_API_KEY\n")))
                                                        .unwrap_or_else(|_| Response::new(Full::new(Bytes::from("401")))),
                                                );
                                            }
                                        }
                                    }
                                    let body = metrics.encode();
                                    let mut resp = Response::new(Full::new(Bytes::from(body)));
                                    resp.headers_mut().insert(
                                        hyper::header::CONTENT_TYPE,
                                        hyper::header::HeaderValue::from_static(
                                            "text/plain; version=0.0.4; charset=utf-8",
                                        ),
                                    );
                                    Ok::<_, std::convert::Infallible>(resp)
                                }
                            }),
                        );
                let _ = tokio::time::timeout(METRICS_CONNECTION_TIME, scrape).await;
            });
        }
    });

    // Start Relayer Worker if configured. Without a producer address there is
    // no identity to attribute relay actions to; the worker is not started
    // with the zero address in that slot, the same way the block producer
    // below declines without one. Only the relayer role asks for the worker:
    // a validator used to start one as well, which had no signing key, stopped
    // at once and left an error in the log of every validator.
    let relayer_identity = if config.role == "relayer" {
        let identity = cli_producer_address;
        if identity.is_none() {
            tracing::warn!(
                "Relayer: no relayer address configured (--validator-address); the relayer worker is not started."
            );
        }
        identity
    } else {
        None
    };
    if let Some(relayer_addr) = relayer_identity {
        // Persist the relay cursor next to the chain database. Without a path
        // The worker resumes from `get_finalized_height()` at boot, so every
        // Request that finalized while it was down is skipped: the user has
        // Paid the fee and nothing ever acts on the request. `with_cursor_path`
        // Existed and was never called, which left the fix inert in
        // Production.
        let cursor_path = std::path::Path::new(&config.db_path).join("relayer-cursor");
        let relayer = budlum_core::relayer::RelayerWorker::new(chain.clone(), relayer_addr)
            .with_cursor_path(Some(cursor_path))
            // The reservation gauges are the only live view of the pending
            // store: without them an operator learns that results are piling
            // up one file read at a time, on the node they happen to be on.
            .with_metrics(metrics.clone());

        // The `--evm-bridge-address`
        // registration is removed. The EVM bridge leg has no live end-to-end
        // route - the off-chain half refuses at broadcast - so there is no
        // configuration to register and nothing safe to default. Outbound
        // EVM relay stays off until the real receipt flow lands.
        tracing::info!(
            "Relayer: outbound EVM relay is disabled: the EVM bridge leg has no \
             live end-to-end route. The worker will observe relay requests and refuse to \
             submit results."
        );

        tokio::spawn(async move {
            relayer.run().await;
        });
    }

    // 2026-07-18: the daemon block-production loop, for PoS, PoW and PoA.
    //
    // Root cause, proven in CI by multinode smoke job 87990206239: the binary
    // produced blocks only through the interactive stdin "mine" command, so
    // daemon and compose networks froze at genesis (height=0x0). The loop runs
    // under both PoS and PoW when a producer address is configured.
    //
    // Producer eligibility stays in the engine layer as the single authority:
    // `preview_common` under PoS (active validator plus VRF leadership, which
    // needs the daemon's `validator_keys` injected into `PoSEngine`; an
    // address-only 0x02 CANNOT produce under PoS, see the STATUS_ONLINE
    // backlog), and `mine` under PoW (difficulty from the CLI flag; smoke runs
    // difficulty=0). Broadcast goes over the gossipsub "blocks" channel, and
    // peers run the same deterministic commit path.
    // The aggregation side of the node. It runs when the genesis turned the
    // layer on and the operator supplied an owner-only `--aggregator-key-file`
    // seed so every tick segment carries a cryptographic ownership attestation
    // for the derived aggregator address. No zeroed or fallback seed is ever
    // synthesized here.
    if let Some(ref agg_key_path) = config.aggregator_key_file {
        let key = load_aggregator_key(agg_key_path, config.network).unwrap_or_else(|e| {
            eprintln!("CRITICAL: {e}");
            std::process::exit(1);
        });
        let aggregator = key.address();
        if let Some(tick_ms) = chain.enable_aggregator(key).await {
            client.enable_aggregation().await;
            let chain_a = chain.clone();
            let client_a = client.clone();
            let tick_ms = tick_ms.max(100);
            tracing::info!("Aggregator active for {aggregator}, tick {tick_ms} ms");
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_millis(tick_ms));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tick.tick().await;
                    for frame in chain_a.aggregation_tick().await {
                        client_a
                            .broadcast(
                                budlum_core::network::protocol::TOPIC_AGG_FRAME.to_string(),
                                NetworkMessage::AggFrame(frame),
                            )
                            .await;
                    }
                }
            });
        }
    }

    // The gateway delivery loop: the shares of objects coded by this node's
    // upload sessions go to their holders once the owner's registration is
    // on chain.
    tokio::spawn(budlum_core::network::gateway_delivery::run(
        chain.clone(),
        client.clone(),
        network_params.slot_ms,
    ));

    // The custody duty worker: acknowledgements, audit answers and repairs,
    // one duty transaction per block, signed with the validator's account
    // key, or with the wallet key `[custody] duty_key_file` names. Without
    // either the node does no custody duty and says so.
    match budlum_core::network::custody_duty::duty_setup(
        config.network,
        &budlum_core::network::custody_duty::CustodySettings {
            duty_key_file: config.custody_duty_key_file.clone(),
            duty_password_file: config.custody_duty_password_file.clone(),
            enabled: config.custody_enabled,
        },
        validator_sig_key,
    ) {
        budlum_core::network::custody_duty::DutySetup::Off(reason) => {
            tracing::warn!("{reason}");
        }
        budlum_core::network::custody_duty::DutySetup::On(key) => {
            tokio::spawn(budlum_core::network::custody_duty::run(
                chain.clone(),
                client.clone(),
                key,
                metrics.clone(),
                network_params.slot_ms,
            ));
        }
    }

    if daemon_producer_loop_runs(consensus_type) {
        // A work-lane operator without a validator key runs the loop as well:
        // its lane B key proposes when lane A goes silent.
        let holds_lane_b = consensus_type == ConsensusType::PoS
            && std::env::var(budlum_core::consensus::ldf::work_key::WORK_LANE_KEY_FILE_ENV)
                .is_ok_and(|path| !path.is_empty());
        if cli_producer_address.is_some() || holds_lane_b {
            let chain_p = chain.clone();
            let client_p = client.clone();
            // One node alone is a whole devnet.
            let may_be_alone = config.network == budlum_core::core::chain_config::Network::Devnet;
            let slot = std::time::Duration::from_millis(network_params.slot_ms);
            tracing::info!(
                "Daemon block producer active: validator {}, lane B fallback {holds_lane_b}",
                cli_producer_address.map_or_else(|| "none".to_string(), |p| p.to_string())
            );
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(PRODUCER_TICK);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                // First instant at which a sync round has been holding this
                // producer, or `None` when no round was holding it. Cleared on
                // every tick that produces, so a fresh round starts a fresh
                // window and a stale one cannot accumulate.
                let mut hold_deadline: Option<tokio::time::Instant> = None;
                let mut company = None;
                loop {
                    let now = tick.tick().await;
                    let peers = client_p
                        .peer_count
                        .load(std::sync::atomic::Ordering::SeqCst);
                    if !in_company(peers, &mut company, now, slot) && !may_be_alone {
                        continue;
                    }
                    // A node that is catching up produces nothing. Two nodes on
                    // a mesh that is still forming otherwise build the same
                    // height at once - each has only genesis, each is the
                    // leader of the round it happens to reach first - and the
                    // pair of blocks is a fork below every suffix either node
                    // can join. In the devnet smoke this is one node booting a
                    // few seconds late: it produced its own #1 while its first
                    // sync round was still open, and neither side could reorg
                    // onto the other. The round is opened on the first
                    // handshake that reports a taller chain, which is exactly
                    // the window the guard has to cover.
                    //
                    // The hold is bounded. That claim is unverified - any
                    // handshaked peer can make it, and a peer that never
                    // answers leaves the round open until the timeout sweep -
                    // so it may delay this validator but never stop it: a
                    // window of `PRODUCER_SYNC_HOLD` covers every honest
                    // catch-up, and producing on a stale tip afterwards costs
                    // this slot a losing race, not the mesh its liveness.
                    if client_p.is_syncing() {
                        let deadline =
                            *hold_deadline.get_or_insert_with(|| now + PRODUCER_SYNC_HOLD);
                        if now < deadline {
                            continue;
                        }
                        tracing::warn!(
                            "Sync round open past the production hold window; producing anyway"
                        );
                    }
                    hold_deadline = None;
                    let own = match cli_producer_address {
                        Some(producer) => chain_p.produce_block(producer).await,
                        None => None,
                    };
                    let block = match own {
                        None if holds_lane_b => chain_p.produce_fallback_block().await,
                        own => own,
                    };
                    if let Some(block) = block {
                        tracing::info!("Produced block #{}", block.index);
                        client_p
                            .broadcast("blocks".to_string(), NetworkMessage::Block(Box::new(block)))
                            .await;
                    }
                }
            });
        } else {
            tracing::warn!(
                "Daemon: no producer address configured (--validator-address / validator key); the node will only verify and sync."
            );
        }
    }

    tokio::select! {
           _ = node.run() => {},
           _ = tokio::signal::ctrl_c() => {
               tracing::info!("Shutdown signal received");
               match chain.flush_storage().await {
                   Ok(bytes) => tracing::info!("Storage flushed: {bytes} bytes"),
                   Err(e) => tracing::error!("Storage flush failed during shutdown: {e}"),
               }
           },
           _ = async {
               let mut stdin = tokio::io::BufReader::new(tokio::io::stdin());
               let mut line = String::new();
               client.subscribe("blocks".to_string()).await;
               client.subscribe("transactions".to_string()).await;
               loop {
                   line.clear();
                   use tokio::io::AsyncBufReadExt;
    // `Ok(0)` is end of file: a daemon with stdin closed or
    // redirected from `/dev/null` gets it on every call, and a
    // loop that treats it as an empty command spins on one
    // core for the life of the process. The console is over;
    // this branch parks so the other `select!` arms keep the
    // node running.
                   match stdin.read_line(&mut line).await {
                       Ok(0) => {
                           tracing::info!("stdin closed; the interactive console is off");
                           std::future::pending::<()>().await;
                       }
                       Err(e) => {
                           tracing::warn!("stdin read failed: {e}; the interactive console is off");
                           std::future::pending::<()>().await;
                       }
                       Ok(_) => {}
                   }
                   {
                       let cmd = line.trim();
                       match cmd {
                           "block" | "mine" => {
                               let producer = match console_producer(cli_producer_address) {
                                   Ok(producer) => producer,
                                   Err(reason) => {
                                       println!("{reason}");
                                       continue;
                                   }
                               };
                               if let Some(block) = chain.produce_block(producer).await {
                                   println!("Produced block #{} with {} txs", block.index, block.transactions.len());
                               }
                           }
                           "chain" => {
                               let info = chain.get_chain_info().await;
                               println!("{info}");
                           }
                           "peers" => {
                               client.list_peers().await;
                           }
                           "sync" => {
                               client.request_sync().await;
                           }
                           "help" => {
                               println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
                               println!("Commands:");
                               println!("mine  - Produce new block");
                               println!("chain - Show blockchain info");
                               println!("peers - List connected peers");
                               println!("sync  - Request chain sync");
                               println!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
                           }
                           _ => {}
                       }
                   }
               }
           } => {}
       }
}

#[cfg(test)]
mod tests {
    use super::{
        claim_new_key_file, console_producer, daemon_producer_loop_runs, in_company,
        prune_database_backups, try_load_signing_key, write_database_backup,
    };
    use budlum_core::cli::ConsensusType;

    #[test]
    fn a_producer_waits_for_a_peer_and_one_slot_more() {
        let start = tokio::time::Instant::now();
        let slot = std::time::Duration::from_secs(2);
        let mut since = None;
        let mut second = 0;
        let may = [0, 2, 2, 2, 1, 0, 1, 1, 1].map(|peers| {
            second += 1;
            let now = start + std::time::Duration::from_secs(second);
            in_company(peers, &mut since, now, slot)
        });
        assert_eq!(
            may,
            [false, false, false, true, true, false, false, false, true],
            "the slot after a node found company belongs to the handshake"
        );
    }

    #[test]
    fn zero_retention_refuses_backup_without_deleting_existing_files() {
        let dir = tempfile::tempdir().expect("temporary directory");
        let db_path = dir.path().join("db");
        let storage = budlum_core::persistence::db::Storage::new(db_path.to_str().unwrap())
            .expect("open database");
        let backups = dir.path().join("backups");
        std::fs::create_dir(&backups).unwrap();
        let existing = backups.join("budlum-9.budbak");
        std::fs::write(&existing, b"existing").unwrap();
        let error = write_database_backup(&storage, &backups, 0).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read(existing).unwrap(), b"existing");
        assert_eq!(std::fs::read_dir(backups).unwrap().count(), 1);
    }

    #[test]
    fn retention_uses_numeric_timestamps_and_preserves_current_and_unknown_files() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "budlum-2.budbak",
            "budlum-10.budbak",
            "budlum-1.budbak",
            "budlum-manual.budbak",
        ] {
            std::fs::write(dir.path().join(name), name).unwrap();
        }
        let current = dir.path().join("budlum-1.budbak");
        prune_database_backups(dir.path(), &current, 2).unwrap();
        assert!(current.exists());
        assert!(!dir.path().join("budlum-2.budbak").exists());
        assert!(dir.path().join("budlum-10.budbak").exists());
        assert!(dir.path().join("budlum-manual.budbak").exists());
    }

    #[test]
    fn backup_refuses_concurrent_writer_without_pruning() {
        let dir = tempfile::tempdir().unwrap();
        let storage =
            budlum_core::persistence::db::Storage::new(dir.path().join("db").to_str().unwrap())
                .expect("open database");
        let backups = dir.path().join("backups");
        std::fs::create_dir(&backups).unwrap();
        let existing = backups.join("budlum-1.budbak");
        std::fs::write(&existing, b"existing").unwrap();
        let lock = std::fs::File::create(backups.join(".budlum-backup.lock")).unwrap();
        lock.lock().unwrap();
        let error = write_database_backup(&storage, &backups, 1).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!(std::fs::read(existing).unwrap(), b"existing");
    }

    #[test]
    fn backup_returns_a_verified_existing_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let storage =
            budlum_core::persistence::db::Storage::new(dir.path().join("db").to_str().unwrap())
                .expect("open database");
        let path =
            write_database_backup(&storage, &dir.path().join("backups"), 1).expect("write backup");
        assert!(path.is_file());
        budlum_core::persistence::db::Storage::verify_snapshot(path).expect("verify backup");
    }

    #[test]
    fn key_claim_refuses_to_overwrite_an_existing_file() {
        let dir = std::env::temp_dir().join(format!("budlum-keygen-claim-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create test dir");
        let path = dir.join("validator.key");
        let path_str = path.to_str().expect("utf8 path").to_string();
        std::fs::write(&path, b"existing secret").expect("seed key file");

        let err = claim_new_key_file(&path_str).expect_err("existing key must be refused");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).expect("read back"), b"existing secret");

        std::fs::remove_file(&path).expect("remove key file");
        claim_new_key_file(&path_str).expect("a free path is claimed");
        let err = claim_new_key_file(&path_str).expect_err("second claim must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn daemon_producer_loop_covers_poa() {
        assert!(daemon_producer_loop_runs(ConsensusType::PoA));
        assert!(daemon_producer_loop_runs(ConsensusType::PoS));
        assert!(daemon_producer_loop_runs(ConsensusType::PoW));
    }

    #[test]
    fn console_mine_refuses_the_zero_address_producer() {
        assert!(console_producer(None).is_err());
        let configured = budlum_core::core::address::Address::from([0x07u8; 32]);
        assert_eq!(console_producer(Some(configured)), Ok(configured));
    }

    #[test]
    fn a_failed_key_load_names_the_file_and_both_errors() {
        let path = std::env::temp_dir().join(format!("budlum-no-key-{}", std::process::id()));
        let path_str = path.to_str().expect("utf8 path");
        let Err(reason) = try_load_signing_key(path_str) else {
            unreachable!("a missing file is an error");
        };
        assert!(reason.contains(path_str));
        assert!(reason.contains("as validator keys"));
        assert!(reason.contains("as key pair"));
    }

    #[test]
    fn worker_runtime_enforces_eight_mib_thread_stack() {
        assert_eq!(super::WORKER_THREAD_STACK_BYTES, 8 * 1024 * 1024);
        let rt = super::build_tokio_runtime().expect("tokio runtime builds with 8 MiB stack");
        let out = rt.block_on(async {
            tokio::spawn(async {
                let buf = std::hint::black_box([0xA5u8; 512 * 1024]);
                buf[0]
            })
            .await
            .expect("worker task completes without stack overflow")
        });
        assert_eq!(out, 0xA5);
    }
}
