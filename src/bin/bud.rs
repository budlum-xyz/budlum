//! Budlum CLI - send transactions, query state, validator guidance.
//!
//! This binary talks to the consensus-of-consensuses hub core (`budlum_core`):
//! build and send a signed transaction (`tx send`), read-only queries
//! (`query balance`/`query block`/`query status`), and guidance for running
//! a validator (`validator run`).
//!
//! The `BudZKVM` toolchain (`budzero/bud-cli`) is a separate workspace; this binary
//! is for chain interaction and uses the core types directly.
//!
//! # Design
//! - JSON-RPC transport: a hand-written minimal HTTP/1.1 POST over a std
//!   `TcpStream`. NO new external dependency (enough for a CLI; localhost/single node).
//! - Signing: `KeyPair::from_seed` (32-byte hex seed) -> `Transaction::sign`.
//! - Node address via `--rpc-url` (default `http://127.0.0.1:8545`).

#[path = "support/bridge_cli.rs"]
mod bridge_cli;
#[path = "support/door_signer.rs"]
mod door_signer;
#[path = "support/external_cli.rs"]
mod external_cli;
#[path = "support/faucet_client.rs"]
mod faucet_client;
#[path = "support/governance_draft.rs"]
mod governance_draft;
#[path = "support/identity_cli.rs"]
mod identity_cli;
#[path = "support/party_cli.rs"]
mod party_cli;
#[path = "support/poa_cli.rs"]
mod poa_cli;
#[path = "support/settlement_cli.rs"]
mod settlement_cli;
#[path = "support/storage_cli.rs"]
mod storage_cli;
#[path = "support/validator_cli.rs"]
mod validator_cli;
#[path = "support/work_cli.rs"]
mod work_cli;

use budlum_core::consensus::ldf::lane_tx::LaneTx;
use budlum_core::consensus::ldf::params::LdfParams;
use budlum_core::core::address::Address;
use budlum_core::core::transaction::{Transaction, TransactionType};
use budlum_core::crypto::primitives::KeyPair;
use budlum_core::domain::quorum_keys::DomainQuorumRecord;
use budlum_core::project_manifest::{ProjectManifest, ProofFixtureStatus};
use budlum_core::wallet::bind_signing_chain_id as chain_id_binding;
use clap::{Parser, Subcommand};
use door_signer::DoorSigner;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;
use storage_cli::{shown_line, steers_terminal};

const DEFAULT_RPC_URL: &str = "http://127.0.0.1:8545";
const RPC_TIMEOUT_SECS: u64 = 60;

/// How a failed or timed-out read of an RPC answer begins: the node took
/// the request and may still be working on it.
const RESPONSE_READ_ERROR: &str = "response read error";

/// Ceiling for one RPC response body. CLI answers are kilobytes; a hostile
/// or broken endpoint that streams forever must hit a wall, not the heap.
const MAX_RPC_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Parser)]
#[command(
    name = "bud",
    author,
    version,
    about = "Budlum CLI - send txs, query state, validator guidance"
)]
struct Cli {
    /// The node's JSON-RPC endpoint.
    #[arg(long, global = true, default_value = DEFAULT_RPC_URL)]
    rpc_url: String,
    /// The chain this invocation signs for: `45260` mainnet, `45261` testnet,
    /// `45262` devnet.
    ///
    /// Required by every command that signs. The node's `bud_chainId` answer is
    /// compared against it and a mismatch is refused before a signature is
    /// spent: a seed controls the same address on every network, so a node that
    /// chose the id chose where the signature we make is valid, and could
    /// present itself as another chain. Naming the network is the only way to
    /// sign for the one you mean.
    #[arg(long, global = true)]
    signing_chain_id: Option<u64>,
    /// Trusted BNS Merkle root (32-byte hex) from a verified block header.
    ///
    /// Required by every command that verifies a BNS state proof (`bud bns
    /// info`, `bud bns resolve --verify-proof`, and sending to a `.bud` name):
    /// trusting the `bns_root` returned in the RPC proof reply itself would
    /// let a hostile RPC node forge an entire alternate BNS tree and redirect
    /// payments to its own address.
    #[arg(long, global = true)]
    trusted_bns_root: Option<String>,
    /// Trusted epoch corresponding to `--trusted-bns-root`.
    #[arg(long, global = true)]
    trusted_bns_epoch: Option<u64>,

    /// Trusted Universal Finality Certificate digest (32-byte hex) from an
    /// out-of-band source. Required, together with
    /// `--trusted-finality-checkpoint`, by `bud finality show` and
    /// `bud finality route`: the certificate fetched via RPC must match it
    /// exactly. A certificate checked only against itself proves nothing - a
    /// hostile node can compose a self-consistent forgery from rows of its
    /// choosing.
    #[arg(long, global = true)]
    trusted_finality_digest: Option<String>,

    /// Trusted finality checkpoint height paired with
    /// `--trusted-finality-digest`. The certificate is requested at this
    /// height and its `checkpoint_height` must match it exactly, refusing
    /// stale or forked certificates the RPC node might serve.
    #[arg(long, global = true)]
    trusted_finality_checkpoint: Option<u64>,
    /// Maximum fee in atoms that auto-fee resolution (`bud_estimateGas` /
    /// `bud_gasPrice`) is allowed to adopt when `--fee` is omitted.
    #[arg(long, global = true)]
    max_fee: Option<u64>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Build a signed transaction and send it to the node.
    Tx {
        #[command(subcommand)]
        action: TxAction,
    },
    /// Read-only state query (relayer independent).
    Query {
        #[command(subcommand)]
        action: QueryAction,
    },
    /// Validator keys, ceremony record and joining (without a subcommand:
    /// guidance for running a node).
    Validator {
        /// A configuration file such as `config/mainnet.toml` (validate + summarize).
        #[arg(short, long)]
        config: Option<String>,
        #[command(subcommand)]
        action: Option<ValidatorAction>,
    },
    /// The genesis ceremony.
    Genesis {
        #[command(subcommand)]
        action: GenesisAction,
    },
    /// The work lane (lane B of dual-lane finality): the LMS key, the
    /// ceremony record and the lane transactions.
    Work {
        #[command(subcommand)]
        action: WorkAction,
    },
    /// Node identity and seed records.
    Node {
        #[command(subcommand)]
        action: NodeAction,
    },
    /// The V5 (ML-DSA-87) wallet: 24-word mnemonic, password-sealed key file.
    Wallet {
        #[command(subcommand)]
        action: WalletAction,
    },
    /// B.U.D. storage: upload, list, download, share and manage objects.
    /// Coding and sealing run on this machine.
    Storage {
        #[command(subcommand)]
        action: storage_cli::StorageAction,
    },
    /// Party custody: messages, voice messages and calls between validators,
    /// kept by their parties alone.
    Party {
        #[command(subcommand)]
        action: party_cli::PartyAction,
    },
    #[command(flatten)]
    Home(storage_cli::home::HomeAction),
    /// Request testnet BUD after solving the faucet's work challenge.
    Faucet {
        #[command(subcommand)]
        action: FaucetAction,
    },
    /// Bond stake from a V5 wallet (`Stake`).
    Stake {
        #[command(flatten)]
        signer: V5Signer,
        /// Stake to bond, in whole BUD.
        #[arg(long, required = true)]
        amount_bud: u64,
    },
    /// Start unbonding stake of a V5 wallet (`Unstake`).
    Unstake {
        #[command(flatten)]
        signer: V5Signer,
        /// Stake to unbond, in whole BUD.
        #[arg(long, required = true)]
        amount_bud: u64,
    },
    /// Delegate stake from a V5 wallet to a validator (`Delegate`). The
    /// delegated stake carries the validator's slashing risk and earns only
    /// the rewards the chain actually pays; there is no fixed yield.
    Delegate {
        #[command(flatten)]
        signer: V5Signer,
        /// The validator's address (hex, `0x` prefix optional).
        #[arg(long, required = true)]
        validator: String,
        /// Stake to delegate, in whole BUD.
        #[arg(long, required = true)]
        amount_bud: u64,
    },
    /// Answer an open AI request as an AI verifier (`AiInferenceResult`).
    /// The testnet harness (`budlum-tools ai-test-verifier`) drives this;
    /// its answers are attestation only.
    AiAnswer {
        #[command(flatten)]
        signer: V5Signer,
        /// The request id (32 bytes hex).
        #[arg(long, required = true)]
        request_id: String,
        /// The answer itself (hex). Its commitment is derived from it.
        #[arg(long, required = true)]
        output: String,
    },
    /// Start unbonding a delegation (`Undelegate`); it stays slashable until
    /// the exit matures.
    Undelegate {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        validator: String,
        /// Stake to undelegate, in whole BUD.
        #[arg(long, required = true)]
        amount_bud: u64,
    },
    /// Withdraw matured delegation exits back to the wallet
    /// (`WithdrawDelegation`).
    WithdrawDelegation {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        validator: String,
    },
    /// Move a delegation from one validator to another (`Redelegate`); no
    /// unbonding round trip, the voting weight follows the position.
    Redelegate {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        from_validator: String,
        #[arg(long, required = true)]
        to_validator: String,
        /// Stake to move, in whole BUD.
        #[arg(long, required = true)]
        amount_bud: u64,
    },
    /// Claim the delegator rewards an epoch close credited
    /// (`ClaimRewards`).
    ClaimRewards {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        validator: String,
    },
    /// Consensus domains: register one in a block.
    Domain {
        #[command(subcommand)]
        action: DomainAction,
    },
    /// Universal finality certificates and cross-domain route guarantees.
    Finality {
        #[command(subcommand)]
        action: FinalityAction,
    },
    /// Show deterministic cross-VM aliases (EVM, WASM, Solana, Move) for a Budlum address.
    Alias {
        /// Budlum 32-byte hex address (`0x` optional).
        #[arg(long, required = true)]
        address: String,
    },
    /// Run the deterministic conformance vectors of every VM and the BGU calibration.
    Conformance {
        /// Optional BGU calibration sample count (default 20).
        #[arg(long, default_value_t = 20)]
        samples: usize,
    },
    /// A Budlum project (`budlum.toml`): scaffold it, read it, check it
    /// against a node.
    Dev {
        #[command(subcommand)]
        action: DevAction,
    },
    /// `AppBinding`: use an application of another network from Budlum, in BUD.
    AppBinding {
        #[command(subcommand)]
        action: AppBindingAction,
    },
    /// `.bud` names.
    Bns {
        #[command(subcommand)]
        action: BnsAction,
    },
    /// Local development project manifest (validate + project id).
    Project {
        #[command(subcommand)]
        action: ProjectAction,
    },
    /// Print the namespaced id a domain operator registers a bridge asset
    /// under.
    BridgeAssetId {
        /// The declaring domain.
        #[arg(long, required = true)]
        domain: u32,
        /// The asset's identifier inside that domain (hex).
        #[arg(long, required = true)]
        local_asset: String,
    },
    /// Print and check one epoch's 40 / 50 / 10 security-pool split.
    RewardPool {
        /// Epoch whose calendar budget is split.
        #[arg(long)]
        epoch: u64,
    },
    /// Quantum-safe hash-only notary timestamps chained to SLH-DSA Root Seals.
    Notary {
        #[command(subcommand)]
        action: NotaryAction,
    },
    /// Compare a solver quote against proven AMM reserve TWAP (non-binding advisory).
    QuoteCheck {
        /// Path to JSON file containing an array of `AmmReserveSnapshot` records.
        #[arg(long, required = true)]
        observations: String,
        /// Solver-quoted price scaled by 1e18.
        #[arg(long, required = true)]
        quoted_price_scaled: u128,
        /// Advisory warning threshold in basis points (default 500 = 5%).
        #[arg(long, default_value_t = budlum_core::settlement::liquidation_proof::DEFAULT_QUOTE_DEVIATION_WARN_BPS)]
        warn_bps: u64,
    },
    /// Move an asset between two domains and back: register it, lock, mint,
    /// burn, unlock; and the prover bond behind a domain's ceiling.
    Bridge {
        #[command(subcommand)]
        action: bridge_cli::BridgeAction,
    },
    /// DID documents, credentials, recovery, and accounts on other chains
    /// bound to a hub account.
    Identity {
        #[command(subcommand)]
        action: identity_cli::IdentityAction,
    },
    /// Governance: propose, vote, and read proposals with their votes.
    Governance {
        #[command(subcommand)]
        action: GovernanceAction,
    },
    /// Validate a canonical `budlum:pay/v1?...` payment request URI and check expiry.
    PaymentUri {
        /// Canonical payment request URI string.
        #[arg(long, required = true)]
        uri: String,
        /// Current Unix timestamp in seconds for deadline verification.
        #[arg(long, required = true)]
        now_unix_secs: u64,
    },
}

#[derive(Subcommand)]
enum GovernanceAction {
    /// Create a proposal (`TransactionType::Vote` carrying the proposal).
    /// The file holds one `ProposalType` as JSON, for example
    /// `{"WhitelistVerifier":{"address":"<hex>"}}`.
    Propose {
        #[command(flatten)]
        signer: DoorSigner,
        /// The proposal file (JSON `ProposalType`).
        #[arg(long, required = true)]
        proposal_file: std::path::PathBuf,
        /// Voting period, in epochs.
        #[arg(long, required = true)]
        duration: u64,
    },
    /// Write the proposal file of a decision about a domain, a bridge ceiling
    /// or a trust anchor. Nothing is sent.
    Draft {
        #[command(subcommand)]
        action: governance_draft::DraftAction,
    },
    /// Vote on a proposal: for, or against with `--against`.
    Vote {
        #[command(flatten)]
        signer: DoorSigner,
        /// The proposal id.
        #[arg(long, required = true)]
        proposal: u64,
        /// Vote against instead of for.
        #[arg(long)]
        against: bool,
    },
    /// List proposals with their votes, newest first (`bud_getProposals`).
    Proposals {
        /// Only proposals with an id below this one (paging).
        #[arg(long)]
        before_id: Option<u64>,
    },
    /// Read one proposal with its votes (`bud_getProposal`).
    Proposal {
        /// The proposal id.
        #[arg(long, required = true)]
        id: u64,
    },
}

#[derive(Subcommand)]
enum NotaryAction {
    /// Build a notary batch of 32-byte digests: print the batch root to
    /// anchor with a `NotaryAnchor` settlement transaction, and write one
    /// inclusion proof per digest.
    Batch {
        /// 32-byte digests to notarize (hex, optional `0x` prefix).
        #[arg(required = true)]
        digests: Vec<String>,
        /// Optional human-readable label for every entry (<= 256 bytes).
        #[arg(long, default_value = "")]
        label: String,
        /// The block height the entries are dated at (must be positive).
        #[arg(long, default_value_t = 1)]
        height: u64,
        /// Output JSON file for the batch (prints to stdout if omitted).
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    /// Verify a notary timestamp proof offline: the hash path from the entry
    /// to the state root a deep lock certifies, and the deep lock's LDF
    /// certificate (BUDL over SHAKE-256 and LMS over SHA-256).
    Verify {
        /// Path to the JSON `NotaryTimestampProof` bundle.
        proof: std::path::PathBuf,
        /// The lane A set root the verifier trusts (hex).
        #[arg(long, required = true)]
        lane_a_root: String,
        /// The work-lane committee root the verifier trusts (hex).
        #[arg(long, required = true)]
        lane_b_root: String,
        /// Optional expected 32-byte document digest hex.
        #[arg(long)]
        digest: Option<String>,
        /// The deep lock interval of the network in blocks.
        #[arg(long, default_value_t = 1_200)]
        deep_lock_interval: u64,
    },
}

/// The hub lane a validator serves. One address serves one lane.
#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum HubLane {
    /// Lane A: proof of stake. Proposes blocks and votes on checkpoints.
    A,
    /// Lane B: the work lane. Locks blocks and attests checkpoints.
    B,
}

#[derive(Subcommand)]
enum ValidatorAction {
    /// Generate a validator key set and write the public ceremony record.
    ///
    /// The key file holds plaintext key material (mode 0600); mainnet
    /// refuses it. The record holds only public keys and the proof of
    /// possession bound to `--chain-id` and the validator address.
    Init {
        /// The lane the keys serve: `a` (proof of stake: BLS with proof of
        /// possession, the lane A hash key, VRF) or `b` (the work lane: LMS
        /// key and HCLE chain, as `bud work init`).
        #[arg(long, value_enum, default_value_t = HubLane::A)]
        lane: HubLane,
        /// Where to write the new key set. An existing file is never overwritten.
        #[arg(long, required = true)]
        key_file: std::path::PathBuf,
        /// Where to write the public operator record (JSON).
        #[arg(long, required = true)]
        record_out: std::path::PathBuf,
        /// The chain the proof of possession is bound to (testnet: 45261).
        #[arg(long, default_value_t = 45_261)]
        chain_id: u64,
        /// Lane B only: the member's wallet address (hex), the account that
        /// bonds and signs the lane transactions.
        #[arg(long)]
        member: Option<String>,
        /// Lane B only: the LMS tree height. A network key is 20
        /// (1 048 576 signatures); 5 is for test chains.
        #[arg(long, default_value_t = 20)]
        lms_height: u8,
        /// A display name for the record.
        #[arg(long, default_value = "")]
        moniker: String,
        /// Write the key file unsealed. Devnet only: a testnet node refuses
        /// an unsealed key file. Without it the key file is sealed with the
        /// password `BUDLUM_KEY_PASSWORD_FILE` (an owner-only file) or
        /// `BUDLUM_KEY_PASSWORD` gives.
        #[arg(long)]
        plaintext: bool,
        /// Lane A only: the node's P2P identity file (`p2p.identity_file`),
        /// created when missing. Its public key goes into the record, and
        /// genesis seats the validator under it, so custody deliveries and
        /// repairs reach the node that holds its shares.
        #[arg(long)]
        identity_file: Option<std::path::PathBuf>,
    },
    /// Bond stake and register the consensus keys: the validator becomes
    /// active at the next epoch.
    Join {
        /// The lane to join: `a` bonds stake and registers the key set's
        /// consensus keys; `b` sends `RegisterWork` from the member's wallet
        /// with the work key file, as `bud work join`.
        #[arg(long, value_enum, default_value_t = HubLane::A)]
        lane: HubLane,
        /// The key set `bud validator init` wrote (lane B: the work key file).
        #[arg(long, required = true)]
        key_file: std::path::PathBuf,
        /// Stake to bond, in whole BUD (the network's minimum at least).
        #[arg(long, required = true)]
        stake_bud: u64,
        /// Lane B only: the member's wallet key file, which signs and bonds.
        #[arg(long)]
        wallet_key_file: Option<std::path::PathBuf>,
        /// Lane B only: a file holding the wallet password; else
        /// `BUD_WALLET_PASSWORD`.
        #[arg(long)]
        password_file: Option<std::path::PathBuf>,
        /// Fee for each of the two transactions (base units; defaults to the network base fee).
        #[arg(long, value_parser = parse_positive_fee)]
        fee: Option<u64>,
    },
    /// Register this validator's next HCLE chain (`RegisterHcle`): the one
    /// its blocks open three epochs later. A node with the key file does this
    /// by itself before a chain runs out; the command is for a node that
    /// cannot, and for moving to a seed file.
    Hcle {
        /// The key set `bud validator init` wrote.
        #[arg(long, required = true)]
        key_file: std::path::PathBuf,
        /// Take the chain of this seed (64 hex characters, mode 0600) instead
        /// of the key set's own. The node has to run with the same file in
        /// `BUDLUM_HCLE_SEED_FILE` before the chain counts.
        #[arg(long)]
        seed_file: Option<std::path::PathBuf>,
        /// Fee (base units; defaults to the network base fee).
        #[arg(long, value_parser = parse_positive_fee)]
        fee: Option<u64>,
    },
    /// Register the next era's lane A key (`HandoverLaneA`). A lane A key
    /// covers one tree of chain epochs; before it runs out the validator
    /// registers the key of an era starting at `--era-start`, after the
    /// current chain epoch and no later than the current era's end. The node
    /// names the epoch in its handover notice.
    Handover {
        /// The key set `bud validator init` wrote.
        #[arg(long, required = true)]
        key_file: std::path::PathBuf,
        /// The chain epoch (`height / checkpoint interval`) the next key's
        /// leaf 0 signs.
        #[arg(long, required = true)]
        era_start: u64,
        /// Register the next era's standby (LMS) key with it as well.
        #[arg(long)]
        standby: bool,
        /// Fee (base units; defaults to the network base fee).
        #[arg(long, value_parser = parse_positive_fee)]
        fee: Option<u64>,
    },
    /// Register the validator's standby lane key (`SetStandby`): an LMS key,
    /// derived from the key set's lane seed, that lane A signs with once
    /// BUDL-2 is disabled. Its era starts at the current slot. A production
    /// tree (H20) takes a long time to derive.
    Standby {
        /// The key set `bud validator init` wrote.
        #[arg(long, required = true)]
        key_file: std::path::PathBuf,
        /// Fee (base units; defaults to the network base fee).
        #[arg(long, value_parser = parse_positive_fee)]
        fee: Option<u64>,
    },
    /// Leave the set, or take out a part of the stake (`Unstake`). The stake
    /// is released after the unbonding delay and stays slashable until then;
    /// a rest below the network's minimum ends the seat with the epoch.
    Exit {
        /// The key set `bud validator init` wrote.
        #[arg(long, required = true)]
        key_file: std::path::PathBuf,
        /// Whole BUD to unbond; the validator's whole own stake when omitted.
        #[arg(long)]
        amount_bud: Option<u64>,
        /// Fee (base units; defaults to the network base fee).
        #[arg(long, value_parser = parse_positive_fee)]
        fee: Option<u64>,
    },
    /// Return from a liveness suspension (`Resume`). A validator that missed
    /// 20 epochs in a row, about 50 minutes on the testnet, is taken out of
    /// the set without a slash and stays out until it asks: this puts it back
    /// one epoch later. Start its node first.
    Resume {
        /// The key set `bud validator init` wrote.
        #[arg(long, required = true)]
        key_file: std::path::PathBuf,
        /// Fee (base units; defaults to the network base fee).
        #[arg(long, value_parser = parse_positive_fee)]
        fee: Option<u64>,
    },
    /// Take a Mobile validator out of the directory (`Leave`): its bond
    /// unbonds into the owner's account. A Full validator uses `exit`.
    Leave {
        /// The key set of the owner account.
        #[arg(long, required = true)]
        key_file: std::path::PathBuf,
        /// Fee (base units; defaults to the network base fee).
        #[arg(long, value_parser = parse_positive_fee)]
        fee: Option<u64>,
    },
    /// Send base units from the validator's own account, where its rewards
    /// and a released stake arrive, to a wallet.
    Send {
        /// The key set `bud validator init` wrote.
        #[arg(long, required = true)]
        key_file: std::path::PathBuf,
        /// The receiving address (hex).
        #[arg(long, required = true)]
        to: String,
        /// Base units to send.
        #[arg(long, required = true)]
        amount: u64,
        /// Fee (base units; defaults to the network base fee).
        #[arg(long, value_parser = parse_positive_fee)]
        fee: Option<u64>,
    },
    /// What the chain holds about a validator: stake, jail and slash record,
    /// missed checkpoints, exits under way.
    Status {
        /// The validator's address (hex).
        #[arg(long, required = true)]
        address: String,
    },
    /// Relay the heir's ledger (one-lane mode): read the `BudlumHeirLog`
    /// entries and the storage proof of its `count` and `acc` at a heir block
    /// whose state root the chain's light client holds, and send them as a
    /// `LaneTx::HeirSync` signed with this key set. Anyone may relay; the
    /// chain checks everything it is sent.
    HeirSync(validator_cli::HeirSyncArgs),
    /// Move the chain's light client of the heir's beacon chain: send a
    /// finality update a beacon node served as a `LaneTx::HeirHeader` signed
    /// with this key set. Anyone may relay; the chain verifies the sync
    /// committee's signature itself.
    HeirHeader(validator_cli::HeirHeaderArgs),
    /// Print the calls that write to the heir's ledger, for any Ethereum
    /// wallet to send: the live lane's next anchor, or with `--door` a
    /// transaction the live lane keeps out of blocks.
    HeirWrite {
        /// The signed transaction the ledger carries to the chain, as JSON.
        #[arg(long)]
        door: Option<std::path::PathBuf>,
    },
    /// The files people reported to this validator (`bud file report`): each
    /// was proved to lie in its sealed volume, and nothing else of the volume
    /// is seen. Without `--open` or `--drop`, lists them.
    Reports {
        /// Where the node keeps them: beside its mail, ending in `.reports`.
        #[arg(long, required = true)]
        dir: std::path::PathBuf,
        /// Write the reported file of this report to `--out`.
        #[arg(long, requires = "out")]
        open: Option<String>,
        /// The file to write; one that exists is not overwritten.
        #[arg(long, requires = "open")]
        out: Option<std::path::PathBuf>,
        /// Take this report away.
        #[arg(long, conflicts_with = "open")]
        drop: Option<String>,
    },
    /// Refuse to hold shares of an object (`DeclineContent`): the shares this
    /// validator has of it are renewed elsewhere, without a penalty.
    Decline {
        /// The key set `bud validator init` wrote.
        #[arg(long, required = true)]
        key_file: std::path::PathBuf,
        /// The object: a commitment in hex, as `bud validator reports` shows it.
        #[arg(long, required = true)]
        object: String,
        /// Fee (base units; defaults to the network base fee).
        #[arg(long, value_parser = parse_positive_fee)]
        fee: Option<u64>,
    },
    /// Set the commission this validator takes from its delegators'
    /// rewards (`SetValidatorCommission`), in parts per million. The chain
    /// caps it and limits how fast it may change per epoch.
    Commission {
        /// The key set `bud validator init` wrote.
        #[arg(long, required = true)]
        key_file: std::path::PathBuf,
        /// Commission in parts per million (100000 = 10 percent).
        #[arg(long, required = true)]
        rate_ppm: u32,
        /// Fee (base units; defaults to the network base fee).
        #[arg(long, value_parser = parse_positive_fee)]
        fee: Option<u64>,
    },
}

#[derive(Subcommand)]
enum GenesisAction {
    /// Assemble a ceremony genesis from the operators' public records.
    Assemble {
        /// `testnet`, `mainnet` or `devnet`.
        #[arg(long, default_value = "testnet")]
        network: String,
        /// A directory of operator records (`*.json`, from `bud validator init`).
        #[arg(long, required = true)]
        operators: std::path::PathBuf,
        /// Community destination; on the testnet this is the faucet account.
        #[arg(long, required = true)]
        community: String,
        #[arg(long, required = true)]
        liquidity: String,
        /// Ecosystem destination; the genesis validator stake is drawn from it.
        #[arg(long, required = true)]
        ecosystem: String,
        #[arg(long, required = true)]
        team: String,
        #[arg(long, required = true)]
        burn_reserve: String,
        /// Genesis timestamp in milliseconds (the template's when absent).
        #[arg(long)]
        timestamp_ms: Option<u128>,
        /// An extra genesis balance, `<address>:<base units>`; repeatable.
        /// A tokenomics genesis has no room for one (fixed supply).
        #[arg(long)]
        fund: Vec<String>,
        /// An authorized `.bud` marketplace primary seller (hex address);
        /// repeatable. Omitted keeps the template's placeholder seller, which
        /// no rehearsal holds a key for.
        #[arg(long)]
        bns_primary_seller: Vec<String>,
        /// A directory of work-lane member records (`*.json`, from
        /// `bud work init`). A testnet or mainnet genesis seats at least
        /// eight.
        #[arg(long)]
        work_members: Option<std::path::PathBuf>,
        /// A public record of the echo domains' signers (`bud domain
        /// quorum-init`); repeatable, the members of all records add up. A
        /// testnet or mainnet genesis takes at least four `PoA` authorities
        /// and four BFT validators.
        #[arg(long)]
        echo_domain_record: Vec<std::path::PathBuf>,
        /// The address of the anchor log contract on the heir's ledger
        /// (20 bytes, hex). A testnet or mainnet genesis needs one.
        #[arg(long)]
        heir_ledger: Option<String>,
        /// The sync-committee period the light client of the heir's beacon
        /// chain starts in. A testnet or mainnet genesis needs one.
        #[arg(long, requires = "heir_committee")]
        heir_period: Option<u64>,
        /// The committee of that period: its SSZ root (0x-prefixed hex), or a
        /// file a beacon node served (the committee's own SSZ bytes, or the
        /// `LightClientUpdate` of the period before).
        #[arg(long, requires = "heir_period")]
        heir_committee: Option<String>,
        /// A B.U.D. parameter of the chain, `<governance key>=<value>`
        /// (for example `bud.audit.full_ppm=1000000`); repeatable, applied
        /// in order over the network's set and checked as governance checks
        /// a change.
        #[arg(long)]
        bud_param: Vec<String>,
        /// Where to write the genesis file.
        #[arg(long, required = true)]
        out: std::path::PathBuf,
    },
}

#[derive(Subcommand)]
enum WorkAction {
    /// Generate a work-lane key file and write the public ceremony record.
    ///
    /// The key file holds the LMS seed sealed with the node key password
    /// (mode 0600) and the sign-once leaf counter as a clear line of the same
    /// file; the node reads it from `BUDLUM_WORK_LANE_KEY_FILE`. The record
    /// holds only the member account, the LMS public key and the head of the
    /// HCLE chain.
    Init {
        /// The member's account address (the wallet that bonds and signs
        /// the lane transactions), hex.
        #[arg(long, required = true)]
        member: String,
        /// Where to write the key file. An existing file is never overwritten.
        #[arg(long, required = true)]
        key_file: std::path::PathBuf,
        /// Where to write the public member record (JSON).
        #[arg(long, required = true)]
        record_out: std::path::PathBuf,
        /// The LMS tree height. A network key is 20 (1 048 576 signatures);
        /// 5 is for test chains.
        #[arg(long, default_value_t = 20)]
        height: u8,
        /// A display name for the record.
        #[arg(long, default_value = "")]
        moniker: String,
        /// Write the key file unsealed. Devnet only: a testnet node refuses
        /// an unsealed key file.
        #[arg(long)]
        plaintext: bool,
    },
    /// Join the work lane (`RegisterWork`): bond and register the key file's
    /// LMS key and HCLE head. The wallet must be the key file's member. The
    /// committee is drawn from it from the fourth epoch after this one.
    Join {
        #[command(flatten)]
        signer: V5Signer,
        /// The key file `bud work init` wrote.
        #[arg(long, required = true)]
        work_key_file: std::path::PathBuf,
        /// The bond, in whole BUD: at least the network's validator minimum
        /// stake (1,000 BUD on testnet).
        #[arg(long, required = true)]
        bond_bud: u64,
    },
    /// Register the keys of the member's next eras (`HandoverLaneB`). A lane
    /// key signs one era of slots, about 18 days on the testnet; each new era
    /// starts where the last registered one ends, and the node takes its key
    /// there without a restart. The keys of an era take minutes to derive with
    /// every core: on the node's own machine run this under `nice`.
    Handover {
        #[command(flatten)]
        signer: V5Signer,
        /// The key file `bud work init` wrote.
        #[arg(long, required = true)]
        work_key_file: std::path::PathBuf,
        /// How many eras to register; the chain keeps eight ahead.
        #[arg(long, default_value_t = 1)]
        eras: usize,
        /// Leave the standby keys of the eras out.
        #[arg(long)]
        no_standby: bool,
    },
    /// Register the member's standby key (`SetStandby`): the BUDL-2 key the
    /// lane signs with once LMS is disabled, for the era of the current key.
    Standby {
        #[command(flatten)]
        signer: V5Signer,
        /// The key file `bud work init` wrote.
        #[arg(long, required = true)]
        work_key_file: std::path::PathBuf,
    },
    /// Register the key file's next HCLE chain (`RefreshWorkHcle`). Each lock
    /// the member leads opens one link of the chain; it holds a million. The
    /// new chain counts from the next epoch on.
    RefreshHcle {
        #[command(flatten)]
        signer: V5Signer,
        /// The key file `bud work init` wrote.
        #[arg(long, required = true)]
        work_key_file: std::path::PathBuf,
    },
    /// What the chain holds about a member (`bud_workMemberProfile`): bond,
    /// eras, committee seat, HCLE head, or its pending exit.
    Status {
        /// The member's account address (hex).
        #[arg(long, required = true)]
        address: String,
    },
    /// Leave the work lane (`ExitWork`): the member draws no further seat and
    /// the bond returns after the unbonding delay. Keep its node running until
    /// the epoch ends: until then it holds the seats it was drawn for.
    Exit {
        #[command(flatten)]
        signer: V5Signer,
    },
    /// Withdraw a matured work-lane exit (`WithdrawWork`). The key file is
    /// spent then: joining again needs a new one (`bud work init`).
    Withdraw {
        #[command(flatten)]
        signer: V5Signer,
    },
}

/// Where a V5 command finds its key and its password.
#[derive(clap::Args, Clone, Debug)]
struct V5Signer {
    /// The wallet key file (`bud wallet create` or `import`).
    #[arg(long, required = true)]
    key_file: std::path::PathBuf,
    /// A file holding the wallet password; else `BUD_WALLET_PASSWORD`.
    #[arg(long)]
    password_file: Option<std::path::PathBuf>,
    /// Fee (base units; defaults to the network base fee via `bud_estimateGas` / `bud_gasPrice`).
    #[arg(long, value_parser = parse_positive_fee)]
    fee: Option<u64>,
}

/// Another wallet that sends and pays for a change of this account.
#[derive(clap::Args, Clone, Debug)]
struct Carrier {
    /// The key file of another wallet that carries and pays for the change.
    #[arg(long)]
    carrier_key_file: Option<std::path::PathBuf>,
    /// A file holding that wallet's password; else `BUD_WALLET_PASSWORD`.
    #[arg(long, requires = "carrier_key_file")]
    carrier_password_file: Option<std::path::PathBuf>,
}

#[derive(Subcommand)]
enum WalletAction {
    /// Create a wallet: print its 24 words once and seal it in a key file.
    Create {
        #[arg(long, required = true)]
        key_file: std::path::PathBuf,
        #[arg(long)]
        password_file: Option<std::path::PathBuf>,
    },
    /// Import a 24-word mnemonic read from standard input (never from argv)
    /// as a new account: this device opens it. To get back into an account
    /// that already exists, use `bud wallet restore`.
    Import {
        #[arg(long, required = true)]
        key_file: std::path::PathBuf,
        #[arg(long)]
        password_file: Option<std::path::PathBuf>,
    },
    /// Restore an existing account from its 24 words (read from standard
    /// input). The words never rebuild a device key: this seals a new
    /// device with a fresh nonce and lists it with a root-signed change the
    /// root key carries alone. Drop the lost device afterwards with
    /// `bud wallet device remove`.
    Restore {
        #[arg(long, required = true)]
        key_file: std::path::PathBuf,
        #[arg(long)]
        password_file: Option<std::path::PathBuf>,
        /// The account to restore (its Address V5).
        #[arg(long, required = true)]
        address: String,
        /// The device number to list for this device; it must be free.
        #[arg(long, required = true)]
        device: u32,
        /// Fee (base units; defaults to the network base fee).
        #[arg(long, value_parser = parse_positive_fee)]
        fee: Option<u64>,
    },
    /// Print the address a key file holds (no password needed).
    Address {
        #[arg(long, required = true)]
        key_file: std::path::PathBuf,
    },
    /// Manage the devices of the wallet's account policy.
    Device {
        #[command(subcommand)]
        action: DeviceAction,
    },
    /// Open, close or list the account's sessions: a bounded authority one
    /// device signs with two legs (Ed25519 and its hash key) until its
    /// budget is spent or it expires.
    Session {
        #[command(subcommand)]
        action: SessionAction,
    },
    /// Sign in with Budlum: re-seal the wallet in place so a device passkey
    /// unlocks it instead of a password. The passkey only unlocks the
    /// wallet; every transaction is still signed by the account policy. The
    /// file is replaced, not copied, so one leaf counter stays in use.
    Passkey {
        /// The password-sealed key file to re-seal.
        #[arg(long, required = true)]
        key_file: std::path::PathBuf,
        #[arg(long)]
        password_file: Option<std::path::PathBuf>,
        /// An owner-only file holding the passkey's `WebAuthn` PRF output (64
        /// hex characters), as the platform authenticator returns it.
        #[arg(long, required = true)]
        prf_file: std::path::PathBuf,
    },
}

/// The budget a session opens with unless `--budget-bud` names another, in
/// whole BUD. A wallet's choice, not the protocol's: the budget is what a
/// thief of the device files could spend.
const DEFAULT_SESSION_BUDGET_BUD: u64 = 25;

#[derive(Subcommand)]
enum SessionAction {
    /// Show the terms of a session and, with `--yes`, open it with a full
    /// signature of this device.
    Open {
        #[command(flatten)]
        signer: V5Signer,
        /// The value plus fees the session may spend, in whole BUD
        /// (default 25).
        #[arg(long)]
        budget_bud: Option<u64>,
        /// How many blocks the session lasts (default and limit: the
        /// network's longest session, 24 hours).
        #[arg(long)]
        blocks: Option<u64>,
        /// The classes it may carry: transfer, contract-call, bns, nft, data,
        /// ai (default: transfer).
        #[arg(long, value_delimiter = ',', default_value = "transfer")]
        classes: Vec<String>,
        /// Open it; without this the terms are only shown.
        #[arg(long)]
        yes: bool,
    },
    /// Close a session with a full signature of this device.
    Close {
        #[command(flatten)]
        signer: V5Signer,
        /// The session's id (`bud wallet session show`).
        #[arg(long, required = true)]
        session_id: u32,
    },
    /// Print the account's open sessions.
    Show {
        #[arg(long, required = true)]
        key_file: std::path::PathBuf,
    },
}

#[derive(Subcommand)]
enum DeviceAction {
    /// List another device of the account and seal its key file. The root
    /// key signs the change and the wallet's own device carries it; the new
    /// device spends its own leaves from leaf 0. A device signs 1024
    /// transactions: list the next one before that. Any other funded wallet
    /// can carry the change for an account whose devices are spent or lost.
    Add {
        #[command(flatten)]
        signer: V5Signer,
        #[command(flatten)]
        carrier: Carrier,
        /// The device number to list (each number is its own hash key).
        #[arg(long, required = true)]
        device: u32,
        /// The key file to seal for the new device. Never overwritten; an
        /// existing file of the same account and device is reused, so a
        /// failed send can be retried.
        #[arg(long, required = true)]
        out: std::path::PathBuf,
    },
    /// Drop a device from the account policy. The last device stays.
    Remove {
        #[command(flatten)]
        signer: V5Signer,
        #[command(flatten)]
        carrier: Carrier,
        /// The device number to drop.
        #[arg(long, required = true)]
        device: u32,
    },
    /// Print the account policy the node holds: version and devices.
    Show {
        #[arg(long, required = true)]
        key_file: std::path::PathBuf,
    },
}

#[derive(Subcommand)]
enum DomainAction {
    /// Read a domain's `PoA` onboarding record: admins, membership records
    /// with their KYC commitment and horizon, and its audit trail
    /// (`bud_getPoaOnboarding`).
    PoaOnboarding {
        /// The settlement domain id.
        #[arg(long, required = true)]
        id: u32,
    },
    /// Membership of a `PoA` domain: its admins, and the applications they
    /// approve, reject, revoke and renew.
    Poa {
        #[command(subcommand)]
        action: poa_cli::PoaAction,
    },
    /// The sovereign template of a domain: what it states about its operator
    /// and its compliance, and audit exports checked against it.
    Template {
        #[command(subcommand)]
        action: settlement_cli::TemplateAction,
    },
    /// Register a domain whose state advances by validity proofs of the
    /// programs you allow (`zk-program`), with the wallet as its operator.
    RegisterZk(settlement_cli::RegisterZkArgs),
    /// Allow a zk program to advance your zk domain, or take it off the list.
    ZkProgram(settlement_cli::ZkProgramArgs),
    /// Advance a zk domain with a proof of an allowed program.
    ZkProof(settlement_cli::ZkProofArgs),
    /// Retire a domain you operate and get its operator bond back. The domain
    /// must have committed nothing for 100,000 hub blocks, and its id is
    /// never given out again.
    Retire(settlement_cli::RetireArgs),
    /// Deliver a message another domain emitted, with the proof its producer
    /// wrote (`budlum-domain-producer --follow --outbox`).
    Deliver(settlement_cli::DeliverArgs),
    /// Domains of other networks, read through an adapter: registration,
    /// evidence, bonds, challenges and rollups.
    External {
        #[command(subcommand)]
        action: external_cli::ExternalAction,
    },
    /// Register a proof-of-work domain (header-chain finality) with the
    /// wallet as its operator; the operator bond is escrowed from it.
    RegisterPow {
        #[command(flatten)]
        signer: V5Signer,
        /// The domain id to claim.
        #[arg(long, required = true)]
        id: u32,
        /// The domain's own chain id.
        #[arg(long, required = true)]
        chain_id: u64,
        /// Confirmations the header chain must carry.
        #[arg(long, default_value_t = 6)]
        min_confirmations: u64,
    },
    /// Generate the signing keys of a quorum domain (`poa` or `bft`) and
    /// write their public record.
    ///
    /// The key file stays with the domain's producer
    /// (`budlum-domain-producer --quorum-keys`), sealed with the node key
    /// password (`BUDLUM_KEY_PASSWORD_FILE` or `BUDLUM_KEY_PASSWORD`). The
    /// record holds public keys only: `bud genesis assemble`, `register-poa`
    /// and `register-bft` read it. A BFT set derives one hash-signature key
    /// per validator, 12 to 20 minutes of one core each.
    QuorumInit {
        /// The domain's consensus: `poa` or `bft`.
        #[arg(long, required = true)]
        kind: String,
        /// How many authorities or validators.
        #[arg(long, required = true)]
        count: usize,
        /// The domain's own chain id, which the proofs of possession name.
        /// The echo domains of a genesis take the hub's chain id.
        #[arg(long, required = true)]
        chain_id: u64,
        /// The domain height a BFT validator's keys sign from: 0 for a new
        /// domain, the next height for a set that takes over a running one.
        #[arg(long, default_value_t = 0)]
        from_height: u64,
        /// Where to write the secret key file (created mode 0600, never
        /// overwritten).
        #[arg(long, required = true)]
        keys_out: std::path::PathBuf,
        /// Where to write the public record.
        #[arg(long, required = true)]
        record_out: std::path::PathBuf,
        /// Write the key file unsealed (devnet only).
        #[arg(long)]
        plaintext: bool,
    },
    /// Write a domain's record as the hub holds it: the `domain` field of a
    /// producer's job (`budlum-domain-producer --bft-spec`, `--poa-spec`).
    Record {
        /// The domain id.
        #[arg(long, required = true)]
        id: u32,
        /// Where to write the record.
        #[arg(long, required = true)]
        out: std::path::PathBuf,
    },
    /// Propose the next signer set of a `PoA` or BFT domain. The plan is public:
    /// every current signer checks and signs it with `set-change-sign`.
    SetChangePlan {
        /// The domain id.
        #[arg(long, required = true)]
        id: u32,
        /// A public record of the current signers; repeatable.
        #[arg(long = "current", required = true)]
        current: Vec<std::path::PathBuf>,
        /// A public record of the next signers, those who stay included;
        /// repeatable.
        #[arg(long = "next", required = true)]
        next: Vec<std::path::PathBuf>,
        /// Where to write the plan.
        #[arg(long, required = true)]
        out: std::path::PathBuf,
    },
    /// Sign a set change with the current signers' keys in a key file, on the
    /// machine that holds it.
    SetChangeSign {
        /// The plan (`set-change-plan`).
        #[arg(long, required = true)]
        plan: std::path::PathBuf,
        /// The key file (`quorum-init --keys-out`).
        #[arg(long, required = true)]
        quorum_keys: std::path::PathBuf,
        /// Where to write the signatures.
        #[arg(long, required = true)]
        out: std::path::PathBuf,
    },
    /// Send a set change that more than two thirds of the current set signed.
    /// Any account may send it.
    SetChangeSubmit {
        #[command(flatten)]
        signer: V5Signer,
        /// The plan (`set-change-plan`).
        #[arg(long, required = true)]
        plan: std::path::PathBuf,
        /// The signatures of `set-change-sign`; repeatable.
        #[arg(long = "share", required = true)]
        shares: Vec<std::path::PathBuf>,
    },
    /// Register a proof-of-authority domain with the authority keys of
    /// `--record`: at least three distinct authorities, any order.
    RegisterPoa {
        #[command(flatten)]
        signer: V5Signer,
        /// The domain id to claim.
        #[arg(long, required = true)]
        id: u32,
        /// The domain's own chain id.
        #[arg(long, required = true)]
        chain_id: u64,
        /// A public record of the authorities (`bud domain quorum-init`);
        /// repeatable, the authorities of all records add up.
        #[arg(long = "record", required = true)]
        records: Vec<std::path::PathBuf>,
    },
    /// Register a BFT domain with the validator keys of `--record`: at least
    /// four distinct validators, any order.
    RegisterBft {
        #[command(flatten)]
        signer: V5Signer,
        /// The domain id to claim.
        #[arg(long, required = true)]
        id: u32,
        /// The domain's own chain id.
        #[arg(long, required = true)]
        chain_id: u64,
        /// A public record of the validators (`bud domain quorum-init`);
        /// repeatable, the validators of all records add up.
        #[arg(long = "record", required = true)]
        records: Vec<std::path::PathBuf>,
    },
    /// Run an adapter's admission self-test offline: the golden sample must
    /// verify and every fault probe must be refused. Exits non-zero when
    /// the adapter would not be admitted.
    Selftest {
        /// Adapter family for the flag form: `zkvm` (the `BudZKVM` proof
        /// adapter) or `tendermint`. Every family runs with `--spec-file`.
        #[arg(long, default_value = "zkvm")]
        adapter: String,
        /// The external network label the adapter serves (flag form).
        #[arg(long, required_unless_present = "spec_file")]
        network: Option<String>,
        /// Any family: the `AdapterSpec` the registration will carry, as
        /// JSON. The adapter is built exactly as the node builds it at
        /// registration; `--adapter`, `--network` and the family flags are
        /// not used.
        #[arg(
            long,
            conflicts_with_all = ["program_hash", "chain_id", "tm_chain_id", "tm_pin_set_hash"]
        )]
        spec_file: Option<std::path::PathBuf>,
        /// The `VerificationPolicy` the registration will carry, as JSON
        /// (with `--spec-file`). Without it: the strict policy at `--now`.
        #[arg(long, requires = "spec_file")]
        policy_file: Option<std::path::PathBuf>,
        /// The golden evidence sample (JSON `RawConsensusEvidence`).
        #[arg(long, required = true)]
        golden: std::path::PathBuf,
        /// Program hash the proof must commit to (hex, 32 bytes).
        #[arg(long)]
        program_hash: Option<String>,
        /// Chain id the proof must commit to.
        #[arg(long)]
        chain_id: Option<u64>,
        /// The Tendermint chain id the commit must be from (`--adapter
        /// tendermint`). Required for that family: the chain id is inside
        /// every sign byte, so an unpinned adapter would verify any chain.
        #[arg(long = "tm-chain-id")]
        tm_chain_id: Option<String>,
        /// The pinned `ValidatorSet.Hash()` of the commit's validator set, as
        /// hex (32 bytes). Required for `--adapter tendermint`: the set the
        /// evidence carries is not a pin, so a self-test run without this
        /// flag would report "admitted" for a commit signed by any freshly
        /// minted key set - which is the exact claim the registration gate
        /// refuses. Take the value from the chain itself (it is the header's
        /// `validators_hash`, printed by every explorer).
        #[arg(long = "tm-pin-set-hash")]
        tm_pin_set_hash: Option<String>,
        /// The target's current time for the verification policy.
        #[arg(long, default_value_t = 0)]
        now: u64,
    },
    /// Refute an accepted proof-of-work attestation of an external domain
    /// with a multi-header witness: the header chain the carrier submitted
    /// and a competing chain from the same pinned checkpoint that leaves the
    /// attested block out. A witness the fault-proof door accepts withdraws
    /// the attestation and freezes the domain; it charges no bond and pays
    /// no reward. The door decides against chain state, so a witness this
    /// command sends can still be refused.
    WorkWitness {
        #[command(flatten)]
        signer: V5Signer,
        /// The external domain key (hex, 32 bytes).
        #[arg(long, required = true)]
        domain: String,
        /// External height of the accepted attestation the witness refutes.
        #[arg(long, required = true)]
        height: u64,
        /// Evidence version of that attestation.
        #[arg(long, required = true)]
        evidence_version: u32,
        /// A file of hex: the 80-byte headers both branches share, from the
        /// first header above the pinned checkpoint through the fork point.
        /// Leave it out when the branches part at the checkpoint itself.
        #[arg(long)]
        shared_headers: Option<std::path::PathBuf>,
        /// A file of hex: the attested branch above the fork point, ending
        /// at the attested block.
        #[arg(long, required = true)]
        attested_tail: std::path::PathBuf,
        /// A file of hex: the competing branch above the fork point.
        #[arg(long, required = true)]
        witness_tail: std::path::PathBuf,
    },
}

#[derive(Subcommand)]
enum FaucetAction {
    /// Solve the challenge and request 100 testnet BUD for an owned address.
    Request {
        /// HTTPS faucet origin; local loopback HTTP is for rehearsal only.
        #[arg(long, required = true)]
        url: String,
        #[arg(long, required = true)]
        address: String,
    },
}

#[derive(Subcommand)]
enum AppBindingAction {
    /// Print the `AppBinding` id and the mirror account of an application.
    Id {
        #[arg(long, required = true)]
        domain: u32,
        /// The application's identifier on its own network (hex).
        #[arg(long, required = true)]
        origin_app: String,
    },
    /// Register an origin application (permissionless; names no owner).
    Register {
        #[command(flatten)]
        signer: V5Signer,
        /// The origin domain id.
        #[arg(long, required = true)]
        domain: u32,
        /// The application's identifier on its own network (hex).
        #[arg(long, required = true)]
        origin_app: String,
        /// The B.U.D. content id of the application's metadata (hex).
        #[arg(long, required = true)]
        manifest: String,
    },
    /// Pay an application in BUD.
    Pay {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        app_binding_id: String,
        /// Amount in base units.
        #[arg(long, required = true)]
        amount: u64,
        /// The recipient on the origin network (hex).
        #[arg(long, required = true)]
        origin_recipient: String,
        /// A 32-byte memo hash (hex); zero when absent.
        #[arg(long)]
        memo_hash: Option<String>,
        /// Redeeming origin chain id committed in the payment leaf.
        #[arg(long, default_value_t = 0)]
        target_chain_id: u64,
        /// Redeeming receiver contract/account identifier (hex) committed in the leaf.
        #[arg(long)]
        target_receiver: Option<String>,
    },
    /// Ask a solver to make a call on the origin network; escrows
    /// `--max-payment`.
    Intent {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        app_binding_id: String,
        /// Hash of the call data (hex).
        #[arg(long, required = true)]
        call_hash: String,
        /// Origin-chain value the call carries.
        #[arg(long, default_value_t = 0)]
        value: u64,
        /// The most BUD (base units) the call may cost in total.
        #[arg(long, required = true)]
        max_payment: u64,
        #[arg(long, required = true)]
        solver_fee_cap: u64,
        /// The application's price for the service.
        #[arg(long, default_value_t = 0)]
        service_price: u64,
        /// The beneficiary on the origin network (hex).
        #[arg(long, required = true)]
        beneficiary: String,
        /// Deadline block; the genesis default when absent.
        #[arg(long, default_value_t = 0)]
        deadline_block: u64,
    },
    /// Refund an expired intent.
    Refund {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        intent_id: String,
    },
    /// Bid on an intent (needs an active RELAYER bond).
    Bid {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        intent_id: String,
        #[arg(long, required = true)]
        cost: u64,
        #[arg(long, required = true)]
        fee: u64,
    },
    /// Award a recorded bid from `--solver`; only the intent owner can do this.
    Award {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        intent_id: String,
        #[arg(long, required = true)]
        solver: String,
    },
    /// Claim an application for a payout with an anchored claim event
    /// (a `RelayerExternalResult` JSON file).
    Claim {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        app_binding_id: String,
        #[arg(long, required = true)]
        payout: String,
        #[arg(long, required = true)]
        evidence: std::path::PathBuf,
    },
    /// Claim an externally owned application with its EIP-191 signature
    /// over `eoa_claim_hash` (`docs/APP_BINDING.md`, section 4).
    ClaimSigned {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        app_binding_id: String,
        #[arg(long, required = true)]
        payout: String,
        /// Last block the signature is valid at.
        #[arg(long, required = true)]
        valid_until_block: u64,
        /// The 65-byte r || s || v signature (hex).
        #[arg(long, required = true)]
        signature: String,
    },
    /// Collect a bid with an anchored fulfilment event (JSON file).
    Fulfill {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        intent_id: String,
        #[arg(long, required = true)]
        evidence: std::path::PathBuf,
    },
}

/// A B.U.D. content reference on the command line.
#[derive(clap::Args, Debug, Clone)]
struct ContentArgs {
    /// Object commitment, 32 bytes of hex.
    #[arg(long)]
    object: Option<String>,
    /// Content digest, 32 bytes of hex.
    #[arg(long)]
    digest: Option<String>,
    /// Content length in bytes.
    #[arg(long)]
    len: Option<u64>,
    /// The content is sealed. Sealed content needs `--nft`.
    #[arg(long, default_value_t = false)]
    sealed: bool,
    /// NFT id, 32 bytes of hex.
    #[arg(long)]
    nft: Option<String>,
    /// Clear the content instead of binding one.
    #[arg(long, default_value_t = false)]
    clear: bool,
}

impl ContentArgs {
    /// The reference the flags name, or `None` for `--clear`.
    fn to_content_ref(&self) -> Result<Option<budlum_core::bud::content_ref::ContentRef>, String> {
        use budlum_core::bud::content_id::{ContentId, ContentIdKind};
        if self.clear {
            if self.object.is_some() || self.digest.is_some() || self.len.is_some() {
                return Err("pass either --object/--digest/--len or --clear, not both".into());
            }
            return Ok(None);
        }
        let (Some(object), Some(digest), Some(len)) = (&self.object, &self.digest, self.len) else {
            return Err(
                "--object <hex>, --digest <hex>, and --len <u64> are required unless --clear is set"
                    .into(),
            );
        };
        let parse_32 = |raw: &str, label: &str| -> Result<[u8; 32], String> {
            let bytes = hex::decode(raw.strip_prefix("0x").unwrap_or(raw))
                .map_err(|e| format!("invalid {label} hex: {e}"))?;
            <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| format!("{label} must be 32 bytes"))
        };
        let nft_id = match &self.nft {
            Some(raw) => Some(parse_32(raw, "nft")?),
            None => None,
        };
        let content_id = ContentId {
            kind: if self.sealed {
                ContentIdKind::Sealed
            } else {
                ContentIdKind::Public
            },
            digest: parse_32(digest, "digest")?,
            len,
        };
        budlum_core::bud::content_ref::ContentRef::new(
            content_id,
            parse_32(object, "object")?,
            nft_id,
        )
        .map(Some)
        .map_err(|e| format!("invalid content reference: {e:?}"))
    }
}

#[derive(Subcommand)]
enum FinalityAction {
    /// Inspect and locally verify the Universal Finality Certificate or one
    /// domain's `O(log N)` Merkle inclusion proof.
    Show {
        /// Optional settlement checkpoint height (defaults to the node tip).
        #[arg(long)]
        checkpoint: Option<u64>,
        /// Optional consensus domain id; when set, fetches and verifies its
        /// Merkle inclusion proof (`bud_getDomainFinality`).
        #[arg(long)]
        domain: Option<u32>,
    },
    /// Inspect and locally verify the composed cross-domain finality guarantee
    /// and safe value outflow ceiling for `source -> hub -> target`.
    Route {
        /// Source consensus domain id.
        #[arg(long, required = true)]
        source: u32,
        /// Target consensus domain id.
        #[arg(long, required = true)]
        target: u32,
    },
}

#[derive(Subcommand)]
enum BnsAction {
    /// Batch-publish `Primary` `.bud` marketplace offers from a text file.
    ///
    /// Each non-empty, non-`#` line carries `<name> <price_atoms> [duration]`
    /// (space- or comma-separated).
    Sell {
        #[command(flatten)]
        signer: V5Signer,
        /// Path to the listing file (`<name> <price_atoms> [duration]`).
        #[arg(long, required = true)]
        file: std::path::PathBuf,
        /// Default registration length in epochs when a line omits `duration`.
        #[arg(long, default_value_t = 100_000)]
        duration: u64,
        /// Epoch at which the opened offers expire.
        #[arg(long, required = true)]
        expires_at_epoch: u64,
    },
    /// Open a single `Primary` or `Resale` `.bud` marketplace offer.
    CreateOffer {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        name: String,
        #[arg(long, required = true)]
        price_atoms: u64,
        #[arg(long, default_value_t = 0)]
        duration: u64,
        /// Offer kind: `Primary` or `Resale`.
        #[arg(long, default_value = "Resale")]
        kind: String,
        #[arg(long, required = true)]
        expires_at_epoch: u64,
    },
    /// Buy an active `.bud` marketplace offer by id.
    Buy {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        offer_id: u64,
        /// The price you agreed to, in atoms. The purchase is signed for this
        /// amount and no other, whatever the node says the offer costs.
        #[arg(long, required = true)]
        price_atoms: u64,
    },
    /// Cancel an active `.bud` marketplace offer owned by the wallet.
    CancelOffer {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        offer_id: u64,
    },
    /// Extend a live `.bud` name from its existing expiry.
    Renew {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        name: String,
        /// Additional registration length in epochs.
        #[arg(long, required = true)]
        duration: u64,
    },
    /// Transfer a live `.bud` name to another address.
    Transfer {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        name: String,
        /// New owner's 32-byte address, with or without a 0x prefix.
        #[arg(long, required = true)]
        new_owner: String,
    },
    /// Set or clear (`--clear`) the target address of a live `.bud` name.
    SetAddress {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        name: String,
        /// Target address (omit when passing `--clear`).
        #[arg(long)]
        address: Option<String>,
        /// Clear the forwarding target instead of setting one.
        #[arg(long, default_value_t = false)]
        clear: bool,
        /// Optional consensus domain ID associated with `--address`.
        #[arg(long)]
        domain_id: Option<u32>,
    },
    /// Set or clear (`--clear`) the wallet's reverse primary `.bud` name.
    SetPrimary {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value_t = false)]
        clear: bool,
    },
    /// Reverse-resolve an address to its verified primary `.bud` name.
    Reverse {
        #[arg(long, required = true)]
        address: String,
    },
    /// Set or delete (`--delete`) a text/profile/multi-chain record on a live `.bud` name.
    SetRecord {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        name: String,
        #[arg(long, required = true)]
        key: String,
        #[arg(long)]
        value: Option<String>,
        #[arg(long, default_value_t = false)]
        delete: bool,
    },
    /// Print all text/profile/multi-chain records of a live `.bud` name.
    GetRecords {
        #[arg(long, required = true)]
        name: String,
    },
    /// Bind a DNS domain to a `.bud` name: list the domain in the name's
    /// `dns` record and print the TXT record the domain's zone publishes.
    /// The binding holds once both halves are in place.
    DnsBind {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        name: String,
        /// The DNS domain, e.g. `example.com`.
        #[arg(long, required = true)]
        domain: String,
    },
    /// Check a domain's binding: its `_budlum` TXT record (asked over
    /// DNS-over-HTTPS) and the `dns` record of the BNS name it names.
    DnsCheck {
        #[arg(long, required = true)]
        domain: String,
        /// Require this BNS name; without it, the name the TXT record names.
        #[arg(long)]
        name: Option<String>,
        /// The DNS-over-HTTPS resolver (JSON API) asked for the TXT record.
        #[arg(long, default_value = "https://cloudflare-dns.com/dns-query")]
        doh_url: String,
    },
    /// Register a subdomain `<sub_label>.<parent>` under a live `.bud` name.
    /// A label that exists is refused; remove it first.
    SetSubdomain {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        parent: String,
        #[arg(long, required = true)]
        sub: String,
        #[arg(long, required = true)]
        target: String,
    },
    /// Remove an existing subdomain `<sub_label>` under a live `.bud` parent name.
    RemoveSubdomain {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        parent: String,
        #[arg(long, required = true)]
        sub: String,
    },
    /// Set or clear the content a subdomain serves. Signed by the owner of
    /// the subdomain, not by the owner of the parent name.
    SetSubdomainContent {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        parent: String,
        #[arg(long, required = true)]
        sub: String,
        #[command(flatten)]
        content: ContentArgs,
    },
    /// List all subdomains under a live `.bud` parent name.
    ListSubdomains {
        #[arg(long, required = true)]
        parent: String,
    },
    /// Bind or clear (`--clear`) the content a live `.bud` name serves.
    SetContent {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        name: String,
        #[command(flatten)]
        content: ContentArgs,
    },
    /// Read what a live `.bud` name serves, through the B.U.D. view.
    GetContent {
        #[arg(long, required = true)]
        name: String,
    },
    /// List all `active` and `grace` `.bud` names held by an address.
    List {
        #[arg(long, required = true)]
        owner: String,
    },
    /// Fetch a compact per-name Merkle state proof against `BnsRegistry::root()`.
    Proof {
        #[arg(long, required = true)]
        name: String,
    },
    /// Forward-resolve `<label>.bud` or `<sub_label>.<label>.bud` to its target address.
    Resolve {
        #[arg(long, required = true)]
        name: String,
        /// Require and locally verify a per-name Merkle state proof (`<label>.bud`).
        #[arg(long, default_value_t = false)]
        verify_proof: bool,
    },
    /// Inspect full `.bud` record metadata and locally verify its Merkle state proof.
    Info {
        #[arg(long, required = true)]
        name: String,
    },
    /// List active `.bud` marketplace offers (`Primary`, `Resale`, or all).
    Offers {
        #[arg(long)]
        kind: Option<String>,
    },
    /// Inspect a single `.bud` marketplace offer by numeric id.
    GetOffer {
        #[arg(long, required = true)]
        offer_id: u64,
    },
    /// Publish a static site: every file a public object, a manifest
    /// mapping routes to them, and `<label>.bud` pointed at the manifest
    /// once every holder has its share.
    PublishSite {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        name: String,
        /// A site directory with an `index.html`, or one file.
        #[arg(long, required = true)]
        path: std::path::PathBuf,
        #[command(flatten)]
        lifetime: storage_cli::LifetimeArgs,
        /// The site's own Content-Security-Policy; the gateway applies the
        /// stricter of it and its own.
        #[arg(long)]
        csp: Option<String>,
        /// Delete the objects the previous manifest named and this one does
        /// not. What the drive or another name of the wallet uses is kept.
        #[arg(long)]
        prune: bool,
        /// Seconds to wait for placements and blocks.
        #[arg(long, default_value_t = 600)]
        wait_secs: u64,
    },
    /// Extend every object of a published site to the same new end.
    RenewSite {
        #[command(flatten)]
        signer: V5Signer,
        #[arg(long, required = true)]
        name: String,
        #[command(flatten)]
        lifetime: storage_cli::LifetimeArgs,
    },
    /// Each object of a published site, and the epoch the first one lapses.
    SiteStatus {
        #[arg(long, required = true)]
        name: String,
    },
}

#[derive(Subcommand)]
enum NodeAction {
    /// Create (or read) a P2P identity file and print the node's peer id,
    /// its bootnode multiaddr and the DNS seed record that names it.
    Identity {
        /// The identity file the node is started with (`p2p.identity_file`).
        #[arg(long, required = true)]
        identity_file: std::path::PathBuf,
        /// The public IP address or DNS name peers dial.
        #[arg(long, required = true)]
        host: String,
        /// The P2P port (testnet: 5001).
        #[arg(long, default_value_t = 5001)]
        port: u16,
        /// The DNS seed name (`p2p.dns_seeds`) this node answers under.
        #[arg(long)]
        seed_domain: Option<String>,
    },
}

#[derive(Subcommand)]
enum ProjectAction {
    /// Validate the local standard manifest and print the project id.
    Id {
        /// Project name.
        #[arg(long, required = true)]
        name: String,
        /// The 32-byte hash of the `BudL` source tree (hex, `0x` prefix optional).
        #[arg(long, required = true)]
        source_hash: String,
    },
    /// Bind a proof record to the hash of a verified proof envelope.
    BindProof {
        /// Project name.
        #[arg(long, required = true)]
        name: String,
        /// The 32-byte hash of the `BudL` source tree (hex).
        #[arg(long, required = true)]
        source_hash: String,
        /// Name of the proof record in the manifest.
        #[arg(long, required = true)]
        fixture: String,
        /// The 32-byte hash of the proof envelope that passed verification (hex).
        #[arg(long, required = true)]
        proof_hash: String,
    },
}

#[derive(Subcommand)]
enum DevAction {
    /// Write a `budlum.toml` for a new project (refuses to overwrite).
    Init {
        /// The project name.
        #[arg(long, required = true)]
        name: String,
        /// Where to write the file.
        #[arg(long, default_value = "budlum.toml")]
        path: std::path::PathBuf,
    },
    /// Read a `budlum.toml` and show what it says; with a reachable node,
    /// show the node's chain id and version beside it.
    Info {
        #[arg(long, default_value = "budlum.toml")]
        path: std::path::PathBuf,
    },
}

#[derive(Subcommand)]
enum TxAction {
    /// Send a BDLM transfer.
    Send {
        /// Recipient address (hex, `0x` prefix optional).
        #[arg(long, required = true)]
        to: String,
        /// Transfer amount (base units).
        #[arg(long, required = true)]
        amount: u64,
        /// Path to a file holding the sender's 32-byte hex signing seed.
        ///
        /// The seed is never taken on the command line: `argv` is visible in
        /// the process list, shell history and any log that captures the
        /// invocation. Either this flag or the `BUD_PRIV_KEY` environment
        /// variable must supply it.
        #[arg(long)]
        priv_key_file: Option<std::path::PathBuf>,
        /// Transaction fee (base units; defaults to the network base fee via RPC when omitted).
        #[arg(long, value_parser = parse_positive_fee)]
        fee: Option<u64>,
        /// Transaction nonce (fetched from the node with `bud_getNonce` if omitted).
        #[arg(long)]
        nonce: Option<u64>,
        /// A wallet key file. With it the transfer is signed under the
        /// wallet's account policy (version 10: Ed25519, ML-DSA-87 and this
        /// device's hash signature key); without it the retired Ed25519 seed
        /// (`--priv-key-file`) signs.
        #[arg(long, conflicts_with = "priv_key_file")]
        key_file: Option<std::path::PathBuf>,
        /// A file holding the wallet password; else `BUD_WALLET_PASSWORD`.
        #[arg(long, requires = "key_file")]
        password_file: Option<std::path::PathBuf>,
        /// Sign under the account's open session with this id
        /// (`bud wallet session open`): Ed25519 and the device's hash key
        /// only, inside the session's budget, expiry and classes.
        #[arg(long, requires = "key_file")]
        session: Option<u32>,
    },
    /// Submit a signed transaction bundle (`bud_sendTxBundle`).
    ///
    /// The file holds the bundle as JSON: the signed members in execution
    /// order and the one witness over them. Nothing is signed here - both are
    /// the sender's - and the node verifies the witness and every member
    /// before it admits a single one.
    Bundle {
        /// Path to the bundle file.
        #[arg(long)]
        file: std::path::PathBuf,
    },
    /// Sign and send one transaction of an existing type read from a file.
    ///
    /// The file holds a `TransactionType` as JSON - the form
    /// `bud_getTransactionByHash` answers with. The doors people use have a
    /// subcommand of their own (`bridge`, `domain`, `identity`,
    /// `governance`); this one takes whatever another tool wrote. Nothing
    /// here judges the payload: the node does, before it is sent.
    Submit {
        #[command(flatten)]
        signer: DoorSigner,
        /// The transaction type file (JSON `TransactionType`).
        #[arg(long, required = true)]
        tx_type_file: std::path::PathBuf,
        /// Recipient address (hex); zero when omitted.
        #[arg(long)]
        to: Option<String>,
        /// Amount (base units) the transaction carries.
        #[arg(long, default_value_t = 0)]
        amount: u64,
    },
}

#[derive(Subcommand)]
enum QueryAction {
    /// Query an address balance (`bud_getBalance`).
    Balance {
        /// Address (hex, `0x` prefix optional).
        address: String,
    },
    /// Query a block by number (`bud_getBlockByNumber`).
    Block {
        /// Block number or `latest`.
        number: String,
    },
    /// Queries the chain status (`bud_getStatus`).
    Status,
}

/// Parses a `http://host:port` URL into a (host, port) pair. The path is
/// ignored. An IPv6 host stands in brackets, which are not part of it.
fn parse_rpc_url(url: &str) -> Result<(String, u16), String> {
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        format!("--rpc-url expects the 'http://' scheme (https unsupported): '{url}'")
    })?;
    let host_port = rest.split('/').next().unwrap_or(rest);
    let (host, port) = match host_port.strip_prefix('[') {
        Some(bracketed) => {
            let (host, tail) = bracketed
                .split_once(']')
                .ok_or_else(|| format!("no ']' after the IPv6 host: '{host_port}'"))?;
            host.parse::<std::net::Ipv6Addr>()
                .map_err(|_| format!("not an IPv6 address: '{host}'"))?;
            let port = match tail {
                "" => None,
                _ => Some(
                    tail.strip_prefix(':')
                        .ok_or_else(|| format!("invalid port: '{tail}'"))?,
                ),
            };
            (host, port)
        }
        None => host_port
            .rsplit_once(':')
            .map_or((host_port, None), |(host, port)| (host, Some(port))),
    };
    let port = port.map_or(Ok(8545), |p| {
        p.parse::<u16>().map_err(|_| format!("invalid port: '{p}'"))
    })?;
    if host.is_empty() {
        return Err("empty host".to_string());
    }
    Ok((host.to_string(), port))
}

/// Text that may quote a node, as a terminal may show it: every line as
/// [`shown_line`] shows it.
fn shown_text(text: &str) -> String {
    text.split('\n')
        .map(shown_line)
        .collect::<Vec<_>>()
        .join("\n")
}

/// A node's answer as readable JSON. It carries text other accounts wrote,
/// and JSON leaves DEL, the C1 controls and the direction overrides as they
/// are: here each is its `\u` escape, so the value stays the same and the
/// terminal shows it.
fn shown_json(value: &serde_json::Value) -> String {
    let text = serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c != '\n' && steers_terminal(c) {
            out.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// A minimal HTTP/1.1 POST over a std `TcpStream`, reading the whole response body.
///
/// The operator RPC gate (`auth_required`, its default) reads an `x-api-key`
/// header. This client sent none, so a correctly configured node answered every
/// call with `401` and a bare `Unauthorized` body, which the caller then failed
/// to parse as JSON (RT-002). The key is read from the file named by
/// [`BUDLUM_RPC_API_KEY_FILE`](budlum_core::rpc::client_auth::API_KEY_FILE_ENV) - a
/// path in the environment, never the secret, and never an argument.
///
/// The answer is awaited up to `timeout`: [`RPC_TIMEOUT_SECS`] for an
/// ordinary call, longer for a call the node answers only after a bounded
/// wait of its own.
fn http_post_json_within(
    host: &str,
    port: u16,
    body: &str,
    timeout: Duration,
) -> Result<String, String> {
    let api_key = budlum_core::rpc::client_auth::api_key_from_env()?;
    http_post_json_with_key_within(host, port, body, api_key.as_deref(), timeout)
}

/// [`http_post_json_within`] with the caller's already-loaded key and the
/// ordinary timeout, so a test can drive the header without the environment.
#[cfg(test)]
fn http_post_json_with_key(
    host: &str,
    port: u16,
    body: &str,
    api_key: Option<&str>,
) -> Result<String, String> {
    http_post_json_with_key_within(
        host,
        port,
        body,
        api_key,
        Duration::from_secs(RPC_TIMEOUT_SECS),
    )
}

fn http_post_json_with_key_within(
    host: &str,
    port: u16,
    body: &str,
    api_key: Option<&str>,
    timeout: Duration,
) -> Result<String, String> {
    let mut stream = TcpStream::connect((host, port))
        .map_err(|e| format!("connection error ({host}:{port}): {e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("read_timeout setting: {e}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("write_timeout setting: {e}"))?;

    // Header values are positional in the request line, so the key cannot be
    // smuggled into the request line or the body: it is one header, or absent.
    let auth_header = match api_key {
        Some(key) => format!("x-api-key: {key}\r\n"),
        None => String::new(),
    };
    let named = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let request = format!(
        "POST / HTTP/1.1\r\nHost: {named}:{port}\r\nContent-Type: application/json\r\n{auth_header}Content-Length: {len}\r\nConnection: close\r\n\r\n{body}",
        len = body.len()
    );
    // A node may answer before it read the whole call and close: what it said
    // is worth more than that the pipe broke.
    let sent = stream.write_all(request.as_bytes());

    let mut raw = Vec::new();
    let mut limited = stream.take(MAX_RPC_RESPONSE_BYTES + 1);
    let read = limited.read_to_end(&mut raw);
    if raw.is_empty() {
        sent.map_err(|e| format!("{REQUEST_WRITE_ERROR}: {e}"))?;
    }
    read.map_err(|e| format!("{RESPONSE_READ_ERROR}: {e}"))?;
    if raw.len() as u64 > MAX_RPC_RESPONSE_BYTES {
        return Err(format!(
            "response over {MAX_RPC_RESPONSE_BYTES} bytes refused"
        ));
    }
    let text = String::from_utf8(raw).map_err(|e| format!("UTF-8 parse: {e}"))?;

    // Status line first: an unauthorised answer is the word `Unauthorized`, and
    // reporting that as a JSON parse failure hid the real cause.
    let status = text
        .split_once("\r\n")
        .and_then(|(line, _)| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok());
    // HTTP header/body split: everything after the first "\r\n\r\n" is the body.
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or(&text);
    if let Some(code @ (401 | 403)) = status {
        return Err(format!(
            "the node refused the RPC call with HTTP {code} ({}): this endpoint requires the \
             operator key. Point {} at a 0600 file holding it, or run the node with auth disabled \
             on a trusted network.",
            body.trim(),
            budlum_core::rpc::client_auth::API_KEY_FILE_ENV
        ));
    }
    let code = status.ok_or("RPC response has no valid HTTP status code")?;
    if !(200..300).contains(&code) {
        // The node can answer a burst with plain-text HTTP 429, which the
        // caller previously reported as a JSON parse error. Never retry a
        // transaction automatically: its submission outcome may be unknown.
        let preview: String = body.trim().chars().take(160).collect();
        return Err(format!("RPC HTTP {code}: {preview:?}"));
    }
    if body.trim().is_empty() {
        return Err(format!("RPC HTTP {code} returned an empty body"));
    }
    Ok(body.to_string())
}

/// Parse a JSON-RPC response: return `result` or propagate the `error` message.
fn rpc_result(resp: &serde_json::Value) -> Result<serde_json::Value, String> {
    if let Some(err) = resp.get("error") {
        let msg = err
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("unknown JSON-RPC error");
        return Err(format!("JSON-RPC error: {}", shown_line(msg)));
    }
    resp.get("result")
        .cloned()
        .ok_or_else(|| "the JSON-RPC response has no 'result' field".to_string())
}

/// How often a call that changes nothing is asked when no answer comes.
const RPC_TRIES: u32 = 3;

/// The start of the error of a call the node closed on before it was sent
/// whole, as one does that takes no more calls for now.
const REQUEST_WRITE_ERROR: &str = "request write error";

/// Whether asking twice is the same as asking once: the method reads, or
/// hands over symbols, which a holder knows by their content.
fn repeats_safely(method: &str) -> bool {
    [
        "bud_get",
        "bud_chainId",
        "bud_blockNumber",
        "bud_gasPrice",
        "bud_estimateGas",
        "bud_bnsGet",
        "bud_bnsResolve",
        "bud_storageGet",
        "bud_storageFind",
        "bud_storagePlan",
        "bud_storageSince",
        "bud_storagePutSymbols",
    ]
    .iter()
    .any(|start| method.starts_with(start))
}

/// Make one JSON-RPC call. A read that got no answer or came too early is
/// asked again; a transaction never is, because the first one may have
/// arrived.
fn rpc_call(
    rpc_url: &str,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value, String> {
    rpc_call_within(
        rpc_url,
        method,
        params,
        Duration::from_secs(RPC_TIMEOUT_SECS),
    )
}

/// [`rpc_call`] that waits up to `timeout` for the answer.
fn rpc_call_within(
    rpc_url: &str,
    method: &str,
    params: serde_json::Value,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
        "id": 1,
    });
    let body_str =
        serde_json::to_string(&body).map_err(|e| format!("request serialization: {e}"))?;
    let safe = repeats_safely(method);
    let waits: &[u32] = if safe {
        &budlum_core::bud::client::RATE_WAITS
    } else {
        &[]
    };
    past_the_rate(waits, std::thread::sleep, || {
        let mut tries = if safe { RPC_TRIES } else { 1 };
        loop {
            tries -= 1;
            match rpc_call_body_within(rpc_url, &body_str, timeout) {
                Err(e) if tries > 0 && e.starts_with(RESPONSE_READ_ERROR) => {}
                answer => return answer,
            }
        }
    })
}

/// Call `method` with a signed transaction as its one parameter.
///
/// The request is written as text straight from the transaction. A
/// `serde_json::Value` holds no integer past 64 bits, and a work floor or a
/// ceiling may be one: building the request as a value aborted the client.
fn rpc_call_tx(rpc_url: &str, method: &str, tx: &Transaction) -> Result<serde_json::Value, String> {
    rpc_call_body_within(
        rpc_url,
        &tx_request(method, tx)?,
        Duration::from_secs(RPC_TIMEOUT_SECS),
    )
}

/// The JSON-RPC request of [`rpc_call_tx`].
fn tx_request(method: &str, tx: &Transaction) -> Result<String, String> {
    #[derive(serde::Serialize)]
    struct Request<'a> {
        jsonrpc: &'a str,
        method: &'a str,
        params: [&'a Transaction; 1],
        id: u32,
    }
    serde_json::to_string(&Request {
        jsonrpc: "2.0",
        method,
        params: [tx],
        id: 1,
    })
    .map_err(|e| format!("request serialization: {e}"))
}

/// [`rpc_call_within`] for a JSON-RPC request body the caller serialized
/// itself: a large request goes out without being built as a
/// `serde_json::Value` tree first.
fn rpc_call_body_within(
    rpc_url: &str,
    body: &str,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    let (host, port) = parse_rpc_url(rpc_url)?;
    let resp_text = http_post_json_within(&host, port, body, timeout)?;
    let v: serde_json::Value =
        serde_json::from_str(&resp_text).map_err(|e| format!("RPC response parse: {e}"))?;
    rpc_result(&v)
}

/// The result of `ask`, asked again after each of `waits` while the node
/// refuses it for its rate. The error after the last one is another: nobody
/// above waits the same minute again.
fn past_the_rate(
    waits: &[u32],
    sleep: impl Fn(Duration),
    mut ask: impl FnMut() -> Result<serde_json::Value, String>,
) -> Result<serde_json::Value, String> {
    use budlum_core::bud::client::is_rate_limited;
    for seconds in waits {
        match ask() {
            Err(e) if is_rate_limited(&e) || e.starts_with(REQUEST_WRITE_ERROR) => {
                sleep(Duration::from_secs(u64::from(*seconds)));
            }
            answer => return answer,
        }
    }
    ask().map_err(|e| {
        if waits.is_empty() || !is_rate_limited(&e) {
            e
        } else {
            "the node took no more calls from this address for over a minute".to_owned()
        }
    })
}

/// Parse an address leniently (`0x` prefix optional).
fn parse_address(s: &str) -> Result<Address, String> {
    Address::from_hex(s).map_err(|e| format!("invalid address '{s}': {e}"))
}

/// Maximum bytes accepted when reading a signing-seed or wallet-password file.
const MAX_KEY_FILE_BYTES: u64 = 4096;

/// Parse a 32-byte hex signing seed.
/// The signing seed comes from a file (`--priv-key-file`) or from the
/// `BUD_PRIV_KEY` environment variable, in that order, never from `argv`.
fn load_priv_key(path: Option<&std::path::Path>) -> Result<String, String> {
    if let Some(path) = path {
        return read_key_file_checked(path).map(|s| s.trim().to_string());
    }
    std::env::var("BUD_PRIV_KEY").map_err(|_| {
        String::from(
            "no signing seed: pass --priv-key-file <path> or set BUD_PRIV_KEY \
             (the seed is not accepted as a command-line argument)",
        )
    })
}

/// Open a secret key/password file, reject symlinks and group/world-accessible
/// permissions on the opened descriptor, and read bounded UTF-8 text from that
/// same descriptor so no path-swap TOCTOU window sits between check and read.
fn read_key_file_checked(path: &std::path::Path) -> Result<String, String> {
    use std::io::Read;
    let link_meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot read priv key file {}: {e}", path.display()))?;
    if !link_meta.file_type().is_file() {
        return Err(format!(
            "priv key file {} must be a regular file, not a symlink or directory",
            path.display()
        ));
    }
    let file = std::fs::File::open(path)
        .map_err(|e| format!("cannot read priv key file {}: {e}", path.display()))?;
    check_opened_key_file_mode(path, &file)?;
    let mut buf = String::new();
    let read = file
        .take(MAX_KEY_FILE_BYTES + 1)
        .read_to_string(&mut buf)
        .map_err(|e| format!("cannot read priv key file {}: {e}", path.display()))?;
    if read as u64 > MAX_KEY_FILE_BYTES {
        return Err(format!(
            "priv key file {} exceeds {MAX_KEY_FILE_BYTES} bytes",
            path.display()
        ));
    }
    Ok(buf)
}

#[cfg(unix)]
fn check_opened_key_file_mode(path: &std::path::Path, file: &std::fs::File) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot read priv key file {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "priv key file {} must be a regular file",
            path.display()
        ));
    }
    let mode = meta.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "priv key file {} has mode {:03o}; group and others must have no access \
             (chmod 600)",
            path.display(),
            mode & 0o777
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_opened_key_file_mode(
    _path: &std::path::Path,
    _file: &std::fs::File,
) -> Result<(), String> {
    Ok(())
}

/// Refuse a seed or validator key file that is a symlink or readable by group
/// or others (Unix only).
///
/// A world-readable seed file is a leaked key; the user must `chmod 600` it.
#[cfg(unix)]
fn check_key_file_mode(path: &std::path::Path) -> Result<(), String> {
    let link_meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("cannot read priv key file {}: {e}", path.display()))?;
    if !link_meta.file_type().is_file() {
        return Err(format!(
            "priv key file {} must be a regular file, not a symlink or directory",
            path.display()
        ));
    }
    let file = std::fs::File::open(path)
        .map_err(|e| format!("cannot read priv key file {}: {e}", path.display()))?;
    check_opened_key_file_mode(path, &file)
}

#[cfg(not(unix))]
fn check_key_file_mode(_path: &std::path::Path) -> Result<(), String> {
    Ok(())
}

fn parse_seed(hex_str: &str) -> Result<[u8; 32], String> {
    let clean = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    let bytes = hex::decode(clean).map_err(|e| format!("invalid hex priv key: {e}"))?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| "the priv key must be 32 bytes".to_string())?;
    Ok(arr)
}

fn parse_rpc_u64(value: &serde_json::Value, field: &str) -> Result<u64, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{field} must return a string"))?;
    if let Some(hex) = s.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).map_err(|e| format!("{field} hex parse: {e}"))
    } else {
        s.parse::<u64>().map_err(|e| format!("{field} parse: {e}"))
    }
}

/// The chain this invocation signs for, as named on the command line.
///
/// Written once from `argv` before any signing path runs and only read after
/// that. A process-wide cell rather than a parameter because the alternative is
/// threading the value through every `send_v5` call site, and the one thing
/// that must not be possible is a signing path that quietly skips the check.
static SIGNING_CHAIN_ID: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

/// Record `--signing-chain-id`, if it was given.
fn set_signing_chain_id(value: Option<u64>) {
    if let Some(value) = value {
        let _ = SIGNING_CHAIN_ID.set(value);
    }
}

/// The chain `--signing-chain-id` names.
fn requested_chain_id() -> Result<u64, String> {
    SIGNING_CHAIN_ID.get().copied().ok_or_else(|| {
        "--signing-chain-id <id> is required to sign (45260 mainnet, 45261 testnet, \
         45262 devnet): the node's answer is untrusted input, and a signature carrying a \
         chain id the node chose is a signature for the node's network, not yours"
            .to_string()
    })
}

/// The node's `bud_chainId`, taken only if it is the chain `--signing-chain-id`
/// names.
///
/// Every signing path in this binary goes through here rather than through a
/// bare `bud_chainId` call, so no command can quietly sign for whatever network
/// it happens to be talking to.
fn node_chain_id(rpc_url: &str) -> Result<u64, String> {
    let requested = requested_chain_id()?;
    let value = rpc_call(rpc_url, "bud_chainId", serde_json::json!([]))?;
    let node = parse_rpc_u64(&value, "bud_chainId")?;
    chain_id_binding(node, requested)
}

/// Reject zero as an explicit fee. Zero remains the unsigned transaction
/// template's sentinel for a fee that must still be resolved from the network.
fn parse_positive_fee(value: &str) -> Result<u64, std::io::Error> {
    let fee = value.parse::<u64>().map_err(|error| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, error.to_string())
    })?;
    if fee == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "an explicit fee must be greater than zero",
        ));
    }
    Ok(fee)
}

/// Default upper bound (in atoms) on fees auto-resolved from an untrusted RPC
/// node when `--fee` is omitted. Prevents a malicious RPC endpoint from quoting
/// an exorbitant fee that drains the signer's account.
const DEFAULT_MAX_AUTO_FEE: u64 = 1_000_000;

/// Trusted BNS header anchor supplied out-of-band by the operator / light
/// client (`--trusted-bns-root` + `--trusted-bns-epoch`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BnsHeaderAnchor {
    bns_root: [u8; 32],
    epoch: u64,
}

static TRUSTED_BNS_ANCHOR: std::sync::OnceLock<Result<BnsHeaderAnchor, String>> =
    std::sync::OnceLock::new();
static MAX_AUTO_FEE_OVERRIDE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

fn set_trusted_bns_anchor(root_hex: Option<&str>, epoch: Option<u64>) {
    match (root_hex, epoch) {
        (Some(raw_root), Some(epoch)) => {
            let parsed = parse_hex32_str(raw_root, "--trusted-bns-root")
                .map(|bns_root| BnsHeaderAnchor { bns_root, epoch });
            let _ = TRUSTED_BNS_ANCHOR.set(parsed);
        }
        (Some(_), None) | (None, Some(_)) => {
            let _ = TRUSTED_BNS_ANCHOR.set(Err(
                "--trusted-bns-root and --trusted-bns-epoch must be provided together".to_string(),
            ));
        }
        (None, None) => {}
    }
}

fn parse_hex32_str(raw: &str, label: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.strip_prefix("0x").unwrap_or(raw);
    let bytes = hex::decode(trimmed).map_err(|e| format!("invalid hex in {label}: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!("{label} must be 32 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn trusted_bns_anchor() -> Result<BnsHeaderAnchor, String> {
    match TRUSTED_BNS_ANCHOR.get() {
        Some(Ok(anchor)) => Ok(*anchor),
        Some(Err(err)) => Err(err.clone()),
        None => Err(
            "--trusted-bns-root <hex32> and --trusted-bns-epoch <epoch> are required to verify \
             BNS proofs: verifying against the RPC node's own bns_root/epoch would let a hostile \
             node forge a self-consistent tree and redirect .bud payments"
                .to_string(),
        ),
    }
}

fn set_max_auto_fee(value: Option<u64>) {
    if let Some(value) = value {
        let _ = MAX_AUTO_FEE_OVERRIDE.set(value);
    }
}

fn effective_max_auto_fee() -> u64 {
    MAX_AUTO_FEE_OVERRIDE
        .get()
        .copied()
        .unwrap_or(DEFAULT_MAX_AUTO_FEE)
}

/// Query the node's live fee floor when `--fee` is omitted.
///
/// Tries `bud_estimateGas` first when a draft transaction is available so
/// proportional transfer cuts and governance escalations are included, then
/// falls back to `bud_gasPrice` (`Chain::get_base_fee`). Auto-resolved fees
/// are bounded by `max_auto_fee` (`--max-fee` or [`DEFAULT_MAX_AUTO_FEE`]) and
/// displayed before signing so an untrusted RPC node cannot drain an account.
fn resolve_network_fee_with_cap(
    rpc_url: &str,
    explicit_fee: Option<u64>,
    draft: Option<&Transaction>,
    max_auto_fee: u64,
) -> Result<u64, String> {
    if let Some(fee) = explicit_fee {
        if fee == 0 {
            return Err(String::from("an explicit fee must be greater than zero"));
        }
        return Ok(fee);
    }
    // The chain asks no fee for relaying the heir: there is nothing to quote.
    if draft.is_some_and(Transaction::relays_the_heir) {
        return Ok(0);
    }
    if max_auto_fee == 0 {
        return Err(String::from("--max-fee must be greater than zero"));
    }
    let quoted = if let Some(tx) = draft {
        match rpc_call_tx(rpc_url, "bud_estimateGas", tx)
            .and_then(|est| parse_rpc_u64(&est, "bud_estimateGas"))
        {
            Ok(parsed) => parsed,
            Err(_) => {
                let raw = rpc_call(rpc_url, "bud_gasPrice", serde_json::json!([]))?;
                parse_rpc_u64(&raw, "bud_gasPrice")?
            }
        }
    } else {
        let raw = rpc_call(rpc_url, "bud_gasPrice", serde_json::json!([]))?;
        parse_rpc_u64(&raw, "bud_gasPrice")?
    };
    if quoted == 0 {
        return Err(String::from(
            "RPC node quoted a zero fee; pass an explicit --fee instead",
        ));
    }
    if quoted > max_auto_fee {
        return Err(format!(
            "refusing to sign: RPC node quoted fee {quoted} atoms which exceeds auto-fee ceiling \
             {max_auto_fee} atoms (pass --fee {quoted} or raise --max-fee to confirm)"
        ));
    }
    println!("fee (from node, ceiling {max_auto_fee}): {quoted} atoms");
    Ok(quoted)
}

fn resolve_network_fee(
    rpc_url: &str,
    explicit_fee: Option<u64>,
    draft: Option<&Transaction>,
) -> Result<u64, String> {
    resolve_network_fee_with_cap(rpc_url, explicit_fee, draft, effective_max_auto_fee())
}

/// Build an unsigned transfer bound to `chain_id`.
fn build_transfer(
    from: Address,
    to: Address,
    amount: u64,
    fee: u64,
    nonce: u64,
    chain_id: u64,
) -> Transaction {
    Transaction::new_with_chain_id(
        from,
        to,
        amount,
        fee,
        nonce,
        Vec::new(),
        chain_id,
        TransactionType::Transfer,
    )
}

fn run_tx_send(
    rpc_url: &str,
    to: &str,
    amount: u64,
    priv_key_file: Option<&std::path::Path>,
    fee: Option<u64>,
    nonce: Option<u64>,
) -> Result<(), String> {
    let seed = parse_seed(&load_priv_key(priv_key_file)?)?;
    let keypair = KeyPair::from_seed(&seed).map_err(|e| format!("key derivation: {e}"))?;
    let from = Address::from(keypair.public_key_bytes());
    let to_addr = if to.ends_with(".bud") || to.contains('.') {
        resolve_bud_recipient_verified(rpc_url, to)?
    } else {
        parse_address(to)?
    };

    // Nonce: fetch it from the node when not given.
    let nonce = match nonce {
        Some(n) => n,
        None => {
            let r = rpc_call(rpc_url, "bud_getNonce", serde_json::json!([from.to_hex()]))?;
            let s = parse_rpc_u64(&r, "bud_getNonce")?;
            println!("nonce (from node): {s}");
            s
        }
    };

    // The signature's replay domain is the chain the operator named; the node's
    // answer can only agree with it or be refused.
    let chain_id = node_chain_id(rpc_url)?;
    println!("chain id: {chain_id} (named with --signing-chain-id)");

    // V4 is refused on mainnet: say so before a signature is spent.
    if chain_id
        == budlum_core::core::chain_config::Network::Mainnet
            .chain_id()
            .value()
    {
        return Err(
            "the node serves mainnet, which refuses V4 Ed25519 transactions; sign with a \
             wallet key file (--key-file) instead"
                .into(),
        );
    }

    // Build and sign the transaction; default fee comes from the network base fee.
    let mut tx = build_transfer(from, to_addr, amount, fee.unwrap_or(0), nonce, chain_id);
    let resolved_fee = resolve_network_fee(rpc_url, fee, Some(&tx))?;
    tx.fee = resolved_fee;
    tx.max_fee = resolved_fee;
    tx.sign(&keypair);

    let tx_hash = tx.calculate_hash();
    println!("tx hash (signed): {tx_hash}");

    // Send it (bud_sendRawTransaction takes the Transaction object directly).
    let r = rpc_call_tx(rpc_url, "bud_sendRawTransaction", &tx)?;
    match r.as_str() {
        Some(returned) => println!("sent \u{2713} - node tx hash: {}", shown_line(returned)),
        None => println!("sent \u{2713} - node response: {r}"),
    }
    Ok(())
}

fn run_query_balance(rpc_url: &str, address: &str) -> Result<(), String> {
    let addr = parse_address(address)?;
    let r = rpc_call(
        rpc_url,
        "bud_getBalance",
        serde_json::json!([addr.to_hex()]),
    )?;
    match r.as_str() {
        Some(balance) => println!("balance ({address}): {}", shown_line(balance)),
        None => println!("balance ({address}): {r}"),
    }
    Ok(())
}

fn run_query_block(rpc_url: &str, number: &str) -> Result<(), String> {
    let block_number = if number.eq_ignore_ascii_case("latest") {
        tip_height(rpc_url)?
    } else {
        if let Some(hex) = number.strip_prefix("0x") {
            u64::from_str_radix(hex, 16).map_err(|e| format!("invalid block number: {e}"))?
        } else {
            number
                .parse::<u64>()
                .map_err(|e| format!("invalid block number: {e}"))?
        }
    };
    let r = rpc_call(
        rpc_url,
        "bud_getBlockByNumber",
        serde_json::json!([block_number]),
    )?;
    println!("{}", shown_json(&r));
    Ok(())
}

fn run_query_status(rpc_url: &str) -> Result<(), String> {
    let r = rpc_call(rpc_url, "bud_getStatus", serde_json::json!([]))?;
    println!("{}", shown_json(&r));
    Ok(())
}

/// Submit a signed transaction bundle (`bud_sendTxBundle`).
///
/// The file is read as JSON and forwarded as it stands: a bundle's signature
/// covers every member field, so a client that rewrote a body here would only
/// produce a witness that no longer verifies. The node answers with the hash
/// of each member in execution order, and with nothing at all if it refused
/// the bundle - admission is all or none on both sides of the door.
fn run_tx_bundle(rpc_url: &str, file: &std::path::Path) -> Result<(), String> {
    let text = std::fs::read_to_string(file)
        .map_err(|e| format!("cannot read bundle file {}: {e}", file.display()))?;
    let bundle: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| format!("bundle file {} is not JSON: {e}", file.display()))?;
    let r = rpc_call(rpc_url, "bud_sendTxBundle", serde_json::json!([bundle]))?;
    println!("{}", shown_json(&r));
    Ok(())
}

fn run_validator(config: Option<&str>) -> Result<(), String> {
    // This is not a packaged full-node runner (chain + consensus loop + RPC
    // server) - `validator run` here validates configuration and gives guidance.
    // Real node startup with `RpcServer::run` + `NodeConfig` is future work.
    match config {
        Some(path) => {
            let content = std::fs::read_to_string(path)
                .map_err(|e| format!("configuration read error ({path}): {e}"))?;
            // Basic TOML parse validation.
            let _doc: toml::Value =
                toml::from_str(&content).map_err(|e| format!("invalid TOML configuration: {e}"))?;
            println!("configuration valid (TOML): {path}");
        }
        None => {
            println!("(no configuration given - validate one with --config <path>)");
        }
    }
    println!();
    println!("running a validator:");
    println!("  The full node runner (consensus loop + RPC server) is a separate binary.");
    println!("  This command validates configuration. Use the node binary to start a node.");
    println!("  RPC: --rpc-url <url> (default {DEFAULT_RPC_URL})");
    Ok(())
}

/// Parse a 32-byte hex digest.
fn parse_digest(field: &str, hex_str: &str) -> Result<[u8; 32], String> {
    let clean = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    let bytes = hex::decode(clean).map_err(|e| format!("{field} invalid hex: {e}"))?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("{field} must be 32 bytes, {} bytes given", bytes.len()))
}

/// Build and validate the local standard manifest.
///
/// The manifest is a record layer and its validation is a gate: no project id is
/// computed for a manifest that does not pass `validate`. Otherwise a manifest
/// carrying an invented compiler profile or a zero source hash would also produce
/// a smooth id, indistinguishable from a real one.
fn build_manifest(name: &str, source_hash: &str) -> Result<ProjectManifest, String> {
    let digest = parse_digest("--source-hash", source_hash)?;
    let manifest = ProjectManifest::local_standard(name, digest);
    manifest
        .validate()
        .map_err(|e| format!("manifest refused: {e:?}"))?;
    Ok(manifest)
}

fn run_project_id(name: &str, source_hash: &str) -> Result<(), String> {
    let manifest = build_manifest(name, source_hash)?;
    println!("project: {name}");
    println!("chain_id: {}", manifest.chain_id);
    println!("project id: 0x{}", hex::encode(manifest.project_id()));
    Ok(())
}

/// Audit a proof record's right to say `Verified` by binding it to the hash of
/// the verified envelope.
///
/// A record declaring itself verified is not enough: the hash it carries must equal
/// the one of the envelope that passed verification. If they differ the record is
/// speaking of another proof, and that is a wrong record that looks right.
fn run_project_bind_proof(
    name: &str,
    source_hash: &str,
    fixture: &str,
    proof_hash: &str,
) -> Result<(), String> {
    let mut manifest = build_manifest(name, source_hash)?;
    let verified = parse_digest("--proof-hash", proof_hash)?;

    let record = manifest
        .proof_fixtures
        .iter_mut()
        .find(|f| f.name == fixture)
        .ok_or_else(|| format!("the manifest has no proof record named '{fixture}'"))?;

    // A record arrives `Pending` from the local template; binding is meaningful on a
    // record that claims the verifier has run. The hash the record already
    // carries is what gets compared with the verified envelope; it is not
    // overwritten first, since a record rewritten to the supplied hash would
    // pass the comparison whatever it said before, and the mismatch check
    // would never fire.
    let mut candidate = record.clone();
    candidate.status = ProofFixtureStatus::Verified;
    candidate
        .bind_verified(verified)
        .map_err(|e| format!("proof binding refused: {e:?}"))?;
    *record = candidate;
    println!("proof record '{fixture}' bound to the verified envelope");
    println!("proof hash: 0x{}", hex::encode(verified));
    println!("project id: 0x{}", hex::encode(manifest.project_id()));
    Ok(())
}

/// `bud validator init`: generate keys, write them, write the record.
fn run_validator_init(
    key_file: &std::path::Path,
    record_out: &std::path::Path,
    chain_id: u64,
    moniker: &str,
    plaintext: bool,
    identity_file: Option<&std::path::Path>,
) -> Result<(), String> {
    use budlum_core::core::chain_config::Network;
    if Network::from_chain_id(chain_id) == Some(Network::Mainnet) {
        return Err("mainnet validator keys live in an HSM; this command writes a key file".into());
    }
    let peer_key = identity_file
        .map(|path| {
            let path = path.to_str().ok_or("the identity file path is not UTF-8")?;
            let keypair = budlum_core::network::node::load_or_generate_identity_key(Some(path));
            budlum_core::network::bud_protocol::identity_peer_key(&keypair)
                .ok_or_else(|| format!("{path} holds no Ed25519 node identity"))
        })
        .transpose()?;
    if plaintext && Network::from_chain_id(chain_id) == Some(Network::Testnet) {
        return Err(
            "a testnet node refuses an unsealed key file: drop --plaintext and give the key password"
                .into(),
        );
    }
    let password = key_password(plaintext)?;
    if key_file.exists() {
        return Err(format!(
            "{} exists; a key file is never overwritten",
            key_file.display()
        ));
    }
    // The record below names the lane A key, so its tree is derived here; the
    // node starts from the leaves this stores beside the key file.
    let keys = budlum_core::crypto::primitives::ValidatorKeys::generate()
        .map_err(|e| format!("key generation: {e}"))?
        .with_lane_rows_beside(key_file);
    // The standby (an LMS key of the SHA-256 family) is derived from the
    // same lane seed; a testnet or mainnet genesis seats none without it.
    let standby = keys
        .lane_standby_signer(chain_id, 0)
        .map_err(|e| format!("standby key: {e}"))?
        .key();
    let record = budlum_core::chain::genesis_ceremony::OperatorRecord {
        validator: keys.address(),
        registration: keys
            .consensus_key_registration(chain_id, 0)
            .map_err(|e| format!("consensus keys: {e}"))?,
        moniker: moniker.to_string(),
        peer_key,
        lane_standby_key: Some(hex::encode(standby.to_bytes())),
    };
    match &password {
        Some(password) => keys.save_sealed(
            key_file,
            password,
            budlum_core::crypto::key_file::SEALED_KEY_ITERATIONS,
        ),
        None => keys.save(key_file),
    }
    .map_err(|e| format!("cannot write {}: {e}", key_file.display()))?;
    let json = serde_json::to_string_pretty(&record).map_err(|e| e.to_string())?;
    std::fs::write(record_out, json + "\n")
        .map_err(|e| format!("cannot write {}: {e}", record_out.display()))?;
    println!("validator address: {}", record.validator.to_hex());
    println!(
        "key file (secret, mode 0600, {}): {}",
        if password.is_some() {
            "sealed"
        } else {
            "unsealed, devnet only"
        },
        key_file.display()
    );
    println!("ceremony record (public): {}", record_out.display());
    println!("An Ethereum validator key is never reused here: these are new, Budlum-only keys.");
    Ok(())
}

/// The height of the node's tip.
fn tip_height(rpc_url: &str) -> Result<u64, String> {
    let latest = rpc_call(rpc_url, "bud_blockNumber", serde_json::json!([]))?;
    parse_rpc_u64(&latest, "bud_blockNumber")
}

/// Sign `tx_type` from `keys` against the node at `rpc_url` and send it.
fn send_signed(
    rpc_url: &str,
    keys: &budlum_core::crypto::primitives::ValidatorKeys,
    amount: u64,
    fee: Option<u64>,
    tx_type: TransactionType,
) -> Result<String, String> {
    send_signed_with(
        rpc_url,
        &keys.sig_key,
        Address::zero(),
        amount,
        fee,
        Vec::new(),
        tx_type,
    )
}

/// As [`send_signed`], with a recipient and a payload.
fn send_signed_with(
    rpc_url: &str,
    key: &KeyPair,
    to: Address,
    amount: u64,
    fee: Option<u64>,
    data: Vec<u8>,
    tx_type: TransactionType,
) -> Result<String, String> {
    let from = Address::from(key.public_key_bytes());
    let nonce_value = rpc_call(rpc_url, "bud_getNonce", serde_json::json!([from.to_hex()]))?;
    let nonce = parse_rpc_u64(&nonce_value, "bud_getNonce")?;
    // The validator transactions are signed for the chain the operator named:
    // a signature is valid wherever its chain id says, and the node does not get
    // to choose that.
    let chain_id = node_chain_id(rpc_url)?;
    let mut tx = Transaction::new_with_chain_id(
        from,
        to,
        amount,
        fee.unwrap_or(0),
        nonce,
        data,
        chain_id,
        tx_type,
    );
    let resolved_fee = resolve_network_fee(rpc_url, fee, Some(&tx))?;
    tx.fee = resolved_fee;
    tx.max_fee = resolved_fee;
    tx.sign(key);
    check_executes(rpc_url, &tx)?;
    let r = rpc_call_tx(rpc_url, "bud_sendRawTransaction", &tx)?;
    Ok(r.as_str().map_or_else(|| r.to_string(), str::to_string))
}

/// Refuse to send a transaction the next block would refuse to execute, with
/// the chain's reason: the pool takes such a transaction, no block ever does,
/// and nothing else says why. A node that gives no verdict does not stop the
/// send.
fn check_executes(rpc_url: &str, tx: &Transaction) -> Result<(), String> {
    match rpc_call_tx(rpc_url, "bud_txPrecheck", tx) {
        Ok(verdict) => budlum_core::wallet::execution_refusal(&verdict).map_or(Ok(()), |reason| {
            Err(format!("the chain refuses this transaction: {reason}"))
        }),
        Err(_) => Ok(()),
    }
}

/// Read a `TransactionType` from a JSON file for `bud tx submit`.
fn read_tx_type_file(path: &std::path::Path) -> Result<TransactionType, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    serde_json::from_str(&text)
        .map_err(|e| format!("{} is not a transaction type: {e}", path.display()))
}

/// The payload of a governance proposal: the duration and the proposal, laid
/// out by the library's own constructor so the CLI cannot drift from it.
fn proposal_payload(path: &std::path::Path, duration: u64) -> Result<Vec<u8>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let proposal: budlum_core::core::governance::ProposalType = serde_json::from_str(&text)
        .map_err(|e| format!("{} is not a governance proposal: {e}", path.display()))?;
    Ok(Transaction::new_proposal(Address::zero(), proposal, duration, 0).data)
}

/// The payload of a governance vote, laid out by the library's constructor.
fn vote_payload(proposal: u64, vote_for: bool) -> Vec<u8> {
    Transaction::new_vote(Address::zero(), proposal, vote_for, 0).data
}

/// Print a read-only RPC answer as pretty JSON.
fn print_rpc_read(rpc_url: &str, method: &str, params: serde_json::Value) -> Result<(), String> {
    let answer = rpc_call(rpc_url, method, params)?;
    println!("{}", shown_json(&answer));
    Ok(())
}

/// Send a governance payload: a proposal or a vote.
fn send_vote(rpc_url: &str, signer: &DoorSigner, payload: Vec<u8>) -> Result<(), String> {
    let vote = TransactionType::Vote;
    signer
        .open()?
        .send_to(rpc_url, vote, Address::zero(), 0, payload)
        .map(|_| ())
}

/// `bud governance`.
fn run_governance(rpc_url: &str, action: &GovernanceAction) -> Result<(), String> {
    match action {
        GovernanceAction::Propose {
            signer,
            proposal_file,
            duration,
        } => send_vote(rpc_url, signer, proposal_payload(proposal_file, *duration)?),
        GovernanceAction::Draft { action } => governance_draft::run(rpc_url, action),
        GovernanceAction::Vote {
            signer,
            proposal,
            against,
        } => send_vote(rpc_url, signer, vote_payload(*proposal, !*against)),
        GovernanceAction::Proposals { before_id } => {
            print_rpc_read(rpc_url, "bud_getProposals", serde_json::json!([before_id]))
        }
        GovernanceAction::Proposal { id } => {
            print_rpc_read(rpc_url, "bud_getProposal", serde_json::json!([id]))
        }
    }
}

/// `bud validator join`: `Stake`, then `RegisterConsensusKeys`.
fn run_validator_join(
    rpc_url: &str,
    key_file: &std::path::Path,
    stake_bud: u64,
    fee: Option<u64>,
) -> Result<(), String> {
    check_key_file_mode(key_file)?;
    let keys = budlum_core::crypto::primitives::ValidatorKeys::load(key_file)
        .map_err(|e| format!("cannot load {}: {e}", key_file.display()))?;
    let stake = stake_bud
        .checked_mul(budlum_core::tokenomics::BUD_UNIT)
        .ok_or("stake overflows the base unit")?;
    let chain_id = node_chain_id(rpc_url)?;
    // A network older than half an era gives a newcomer a key of its own era:
    // the first-era key of its file is over or about to be.
    let row = LdfParams::lane_a_row(chain_id);
    let slot = tip_height(rpc_url)? / LdfParams::lane_a_window(chain_id).max(1);
    let era_start = budlum_core::consensus::ldf::lane_era::joining_era(row.era_slots(), slot);
    if era_start > 0 {
        eprintln!("deriving the lane A key of the era from slot {era_start}...");
    }
    let mut registration = keys
        .consensus_key_registration(chain_id, era_start)
        .map_err(|e| format!("consensus keys: {e}"))?;
    let from = keys.address().to_hex();
    // The nonce the stake will take. Read before it is sent, so the wait below
    // can tell "included" from "still pending" without trusting a receipt
    // shape.
    let staking_nonce = parse_rpc_u64(
        &rpc_call(rpc_url, "bud_getNonce", serde_json::json!([from]))?,
        "bud_getNonce",
    )?;
    let staked = send_signed(rpc_url, &keys, stake, fee, TransactionType::Stake)?;
    println!("stake sent: {staked}");
    // The registration is a second transaction from the same account and the
    // node refuses it outright - "Validator must bond stake before
    // registering" - until the stake is *in a block*. Sending both back to back
    // therefore failed on state that had not moved yet, and the retry could not
    // help: the second send reuses the stake's nonce and the mempool answers
    // RbfFeeTooLow. The stake is awaited here, so what follows is built on the
    // state it leaves.
    wait_for_inclusion(rpc_url, &from, &staked, staking_nonce)?;
    // A key set that sat before spent links of its chain in public.
    let mut chains = keys.hcle_chains(chain_id).map_err(|e| e.to_string())?;
    (registration.hcle_commitment, registration.hcle_length) =
        validator_cli::next_hcle(rpc_url, &keys, &mut chains)?;
    let registered = send_signed(
        rpc_url,
        &keys,
        0,
        fee,
        TransactionType::RegisterConsensusKeys(registration),
    )?;
    println!("consensus keys sent: {registered}");
    println!(
        "validator {} is active from the next epoch once both are in a block",
        keys.address().to_hex()
    );
    Ok(())
}

/// Wait until the transaction has moved the account's nonce past `nonce`, or
/// a receipt for it exists.
///
/// Bounded: a chain that never includes it is a failure to report, not a wait
/// to extend. Sixty seconds is many slots even on a chain that produces one
/// block every ten.
fn wait_for_inclusion(
    rpc_url: &str,
    address: &str,
    tx_hash: &str,
    nonce: u64,
) -> Result<(), String> {
    for _ in 0..120 {
        if let Ok(receipt) = rpc_call(
            rpc_url,
            "bud_getTransactionReceipt",
            serde_json::json!([tx_hash]),
        ) {
            if !receipt.is_null() {
                return Ok(());
            }
        }
        if let Ok(value) = rpc_call(rpc_url, "bud_getNonce", serde_json::json!([address])) {
            if parse_rpc_u64(&value, "bud_getNonce").is_ok_and(|current| current > nonce) {
                return Ok(());
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    Err(format!(
        "transaction {tx_hash} was not included within 60 s"
    ))
}

/// `bud validator handover`: register the lane A key of the era starting at
/// `era_start`, derived from the key set's lane seed, with the validator's
/// own key set.
fn run_validator_handover(
    rpc_url: &str,
    key_file: &std::path::Path,
    era_start: u64,
    standby: bool,
    fee: Option<u64>,
) -> Result<(), String> {
    check_key_file_mode(key_file)?;
    let keys = budlum_core::crypto::primitives::ValidatorKeys::load(key_file)
        .map_err(|e| format!("cannot load {}: {e}", key_file.display()))?;
    let chain_id = node_chain_id(rpc_url)?;
    let next_key = keys
        .lane_signer_in_era(chain_id, era_start, None)
        .map_err(|e| format!("cannot derive the next era's lane A key: {e}"))?
        .key();
    let next_standby = if standby {
        Some(
            keys.lane_standby_signer(chain_id, era_start)
                .map_err(|e| format!("cannot derive the next era's standby key: {e}"))?
                .key(),
        )
    } else {
        None
    };
    let sent = send_signed(
        rpc_url,
        &keys,
        0,
        fee,
        TransactionType::Lane(LaneTx::HandoverLaneA {
            next_key,
            next_standby,
        }),
    )?;
    println!("lane A handover sent: {sent} (next era starts at chain epoch {era_start})");
    Ok(())
}

/// `bud validator standby`: register the LMS standby key of the era
/// starting at the current slot, derived from the key set's lane seed.
fn run_validator_standby(
    rpc_url: &str,
    key_file: &std::path::Path,
    fee: Option<u64>,
) -> Result<(), String> {
    check_key_file_mode(key_file)?;
    let keys = budlum_core::crypto::primitives::ValidatorKeys::load(key_file)
        .map_err(|e| format!("cannot load {}: {e}", key_file.display()))?;
    let chain_id = node_chain_id(rpc_url)?;
    let slot = tip_height(rpc_url)?;
    eprintln!("deriving the standby key of the era starting at slot {slot}...");
    let key = keys
        .lane_standby_signer(chain_id, slot)
        .map_err(|e| format!("cannot derive the standby key: {e}"))?
        .key();
    let sent = send_signed(
        rpc_url,
        &keys,
        0,
        fee,
        TransactionType::Lane(LaneTx::SetStandby { key }),
    )?;
    println!("standby key sent: {sent} (era starts at slot {slot})");
    Ok(())
}

/// `bud validator commission`: sign `SetValidatorCommission` with the
/// validator's own key set.
fn run_validator_commission(
    rpc_url: &str,
    key_file: &std::path::Path,
    rate_ppm: u32,
    fee: Option<u64>,
) -> Result<(), String> {
    check_key_file_mode(key_file)?;
    let keys = budlum_core::crypto::primitives::ValidatorKeys::load(key_file)
        .map_err(|e| format!("cannot load {}: {e}", key_file.display()))?;
    let sent = send_signed(
        rpc_url,
        &keys,
        0,
        fee,
        TransactionType::SetValidatorCommission {
            commission_ppm: rate_ppm,
        },
    )?;
    println!("commission sent: {sent}");
    Ok(())
}

/// `bud validator reports`: what the node keeps, for its operator's eyes.
fn run_validator_reports(
    dir: &std::path::Path,
    open: Option<(&str, &std::path::Path)>,
    drop: Option<&str>,
) -> Result<(), String> {
    if !dir.is_dir() {
        return Err(format!("{} is no directory", dir.display()));
    }
    let kept = budlum_core::network::reports::ReportBox::open(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    if let Some(name) = drop {
        kept.drop_one(name)?;
        println!("{name} is taken away");
        return Ok(());
    }
    let all = kept.all().map_err(|e| format!("{}: {e}", dir.display()))?;
    if let Some((name, out)) = open {
        let (_, report) = all
            .iter()
            .find(|(one, _)| one == name)
            .ok_or_else(|| format!("no report is called {name:?}"))?;
        let item = report.item().map_err(|e| e.to_string())?;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(out)
            .and_then(|mut file| std::io::Write::write_all(&mut file, &item.body))
            .map_err(|e| format!("{}: {e}", out.display()))?;
        println!("wrote {} bytes to {}", item.body.len(), out.display());
        return Ok(());
    }
    for (name, report) in &all {
        let item = report.item().map_err(|e| e.to_string())?;
        println!("{name}");
        println!("  object   {}", hex::encode(report.object));
        println!(
            "  content  {} ({} bytes, part {} of {})",
            hex::encode(item.digest),
            item.content_len,
            item.part.saturating_add(1),
            item.parts
        );
        // A stranger wrote it: escaped, so it cannot steer the terminal.
        println!("  reason   {:?}", report.reason);
    }
    println!("{} reports", all.len());
    Ok(())
}

/// `bud validator decline`.
fn run_validator_decline(
    rpc_url: &str,
    key_file: &std::path::Path,
    object: &str,
    fee: Option<u64>,
) -> Result<(), String> {
    check_key_file_mode(key_file)?;
    let keys = budlum_core::crypto::primitives::ValidatorKeys::load(key_file)
        .map_err(|e| format!("cannot load {}: {e}", key_file.display()))?;
    let asked = object.strip_prefix("0x").unwrap_or(object);
    let answer = rpc_call(
        rpc_url,
        "bud_storageGetObject",
        serde_json::json!([{ "object": asked }]),
    )?;
    let record = answer
        .get("record")
        .ok_or_else(|| format!("the chain keeps no object {asked}"))?;
    let record: budlum_core::bud::pipeline::ObjectRecord =
        serde_json::from_value(record.clone()).map_err(|e| format!("the object's record: {e}"))?;
    let sent = send_signed(
        rpc_url,
        &keys,
        0,
        fee,
        TransactionType::Bud(Box::new(budlum_core::bud::tx::BudTx::DeclineContent {
            content: record.content_id,
        })),
    )?;
    println!("declined {asked}: {sent}");
    Ok(())
}

/// `bud delegate`, `bud undelegate` (with an amount) and
/// `bud withdraw-delegation` (without one).
fn run_delegation(
    rpc_url: &str,
    signer: &V5Signer,
    validator: &str,
    amount_bud: Option<u64>,
    bond: bool,
) -> Result<(), String> {
    let validator = parse_address(validator.strip_prefix("0x").unwrap_or(validator))?;
    let key = open_wallet(signer)?;
    let (tx_type, amount) = match amount_bud {
        Some(bud) => {
            let amount = bud
                .checked_mul(budlum_core::tokenomics::BUD_UNIT)
                .ok_or("the amount overflows the base unit")?;
            let tx_type = if bond {
                TransactionType::Delegate { validator }
            } else {
                TransactionType::Undelegate { validator }
            };
            (tx_type, amount)
        }
        None => (TransactionType::WithdrawDelegation { validator }, 0),
    };
    send_v5(
        rpc_url,
        &key,
        v5_template(tx_type, amount, signer.fee),
        None,
    )
}

/// `bud redelegate`: move a position to another validator.
fn run_redelegate(
    rpc_url: &str,
    signer: &V5Signer,
    from_validator: &str,
    to_validator: &str,
    amount_bud: u64,
) -> Result<(), String> {
    let from = parse_address(from_validator.strip_prefix("0x").unwrap_or(from_validator))?;
    let to = parse_address(to_validator.strip_prefix("0x").unwrap_or(to_validator))?;
    let amount = amount_bud
        .checked_mul(budlum_core::tokenomics::BUD_UNIT)
        .ok_or("the amount overflows the base unit")?;
    let key = open_wallet(signer)?;
    send_v5(
        rpc_url,
        &key,
        v5_template(
            TransactionType::Redelegate {
                from_validator: from,
                to_validator: to,
            },
            amount,
            signer.fee,
        ),
        None,
    )
}

/// `bud claim-rewards`: take the claimable delegator reward of one validator.
fn run_claim_rewards(rpc_url: &str, signer: &V5Signer, validator: &str) -> Result<(), String> {
    let validator = parse_address(validator.strip_prefix("0x").unwrap_or(validator))?;
    let key = open_wallet(signer)?;
    send_v5(
        rpc_url,
        &key,
        v5_template(TransactionType::ClaimRewards { validator }, 0, signer.fee),
        None,
    )
}

/// `bud ai-answer`: sign one AI verifier result. The chain takes an answer
/// only when its commitment is the one of the bytes it carries.
fn run_ai_answer(
    rpc_url: &str,
    signer: &V5Signer,
    request_id: &str,
    output: &str,
) -> Result<(), String> {
    let output = hex_bytes(output, "output")?;
    let key = open_wallet(signer)?;
    let height = tip_height(rpc_url)?;
    let result = budlum_core::ai::types::AiInferenceResult {
        request_id: budlum_core::ai::types::AiRequestId(hex32(request_id, "request id")?),
        verifier: key.address(),
        output_commitment: budlum_core::ai::types::canonical_output_commitment(&output),
        output_ref: budlum_core::ai::types::BoundedBytes::try_new(output)?,
        result_nonce: height,
        signature: Vec::new(),
        submitted_at_block: height,
    };
    send_v5(
        rpc_url,
        &key,
        v5_template(TransactionType::AiInferenceResult(result), 0, signer.fee),
        None,
    )
}

fn hex32(text: &str, what: &str) -> Result<[u8; 32], String> {
    hex::decode(text.trim().strip_prefix("0x").unwrap_or(text.trim()))
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| format!("{what} must be 32 bytes of hex"))
}

fn hex_bytes(text: &str, what: &str) -> Result<Vec<u8>, String> {
    hex::decode(text.trim().strip_prefix("0x").unwrap_or(text.trim()))
        .map_err(|e| format!("{what} is not hex: {e}"))
}

/// A run of raw headers from a file of hex. Whitespace between bytes is
/// ignored, so a file may hold one header per line.
fn header_run_file(path: &std::path::Path) -> Result<Vec<u8>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let packed: String = text.split_whitespace().collect();
    hex_bytes(&packed, &path.display().to_string())
}

/// The transaction body `bud domain work-witness` signs: the witness built
/// from the header files, addressed to the fault-proof door of `domain`.
///
/// The library builder refuses a run the door would refuse on shape alone,
/// so a malformed file costs no signature and no fee.
fn work_witness_tx(
    domain: &str,
    height: u64,
    evidence_version: u32,
    shared_headers: Option<&std::path::Path>,
    attested_tail: &std::path::Path,
    witness_tail: &std::path::Path,
) -> Result<TransactionType, String> {
    use budlum_core::cross_domain::external::spec::DomainKey;
    use budlum_core::cross_domain::external::work_reorg::WorkReorgProof;

    let key = DomainKey(hex32(domain, "--domain")?);
    let shared = shared_headers.map(header_run_file).transpose()?;
    let witness = WorkReorgProof::from_header_runs(
        height,
        evidence_version,
        shared.unwrap_or_default(),
        header_run_file(attested_tail)?,
        header_run_file(witness_tail)?,
    )
    .map_err(|e| format!("the witness is not well formed: {e}"))?;
    Ok(TransactionType::ExternalDomain(
        witness.into_fault_proof(key),
    ))
}

/// `bud domain work-witness`: sign the witness transaction with the wallet
/// and send it. The transaction is built before the wallet is opened, so a
/// header file the door would refuse on shape is refused here without asking
/// for the password.
fn run_domain_work_witness(
    rpc_url: &str,
    signer: &V5Signer,
    tx_type: Result<TransactionType, String>,
) -> Result<(), String> {
    let tx_type = tx_type?;
    let key = open_wallet(signer)?;
    send_v5(rpc_url, &key, v5_template(tx_type, 0, signer.fee), None)
}

fn evidence_file(
    path: &std::path::Path,
) -> Result<Box<budlum_core::core::transaction::RelayerExternalResult>, String> {
    let raw = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    serde_json::from_slice(&raw)
        .map(Box::new)
        .map_err(|e| format!("{} is not an external result: {e}", path.display()))
}

/// `bud domain register-pow`: a `PoW` domain with the header-chain adapter,
/// the wallet as operator.
fn run_domain_register_pow(
    rpc_url: &str,
    signer: &V5Signer,
    id: u32,
    chain_id: u64,
    min_confirmations: u64,
) -> Result<(), String> {
    let key = open_wallet(signer)?;
    let mut domain = budlum_core::domain::default_domain(
        id,
        budlum_core::domain::ConsensusKind::PoW,
        chain_id,
        budlum_core::domain::POW_HEADER_CHAIN_ADAPTER,
        min_confirmations,
    );
    domain.operator = Some(key.address());
    let tx_type = TransactionType::Settlement(
        budlum_core::settlement::domains::SettlementTx::RegisterDomain(Box::new(domain)),
    );
    send_v5(rpc_url, &key, v5_template(tx_type, 0, signer.fee), None)
}

/// Build the exact `PoA` domain row committed by `bud domain register-poa`.
///
/// The authority set is part of consensus security, not display metadata: a
/// finality proof is accepted only when its authority keys reproduce
/// `validator_set_hash`, and a public network takes only the composite proof,
/// whose set hash covers the keys. Requiring three distinct authorities keeps
/// this convenience command from creating a bridge-enabled domain whose proof
/// gate is either unset or accidentally single-key.
fn poa_domain(
    id: u32,
    chain_id: u64,
    operator: Address,
    record: &DomainQuorumRecord,
) -> Result<budlum_core::domain::ConsensusDomain, String> {
    use budlum_core::domain::quorum_keys::AUTHORITY_SET_SIZES;
    let keys = budlum_core::domain::quorum_keys::poa_authority_keys(&record.poa_authority_keys)?;
    if !AUTHORITY_SET_SIZES.contains(&keys.len()) {
        return Err(format!(
            "register-poa takes the keys of {} to {} PoA authorities, not {}: a larger set does not fit a transaction",
            AUTHORITY_SET_SIZES.start(),
            AUTHORITY_SET_SIZES.end(),
            keys.len()
        ));
    }
    let mut domain = budlum_core::domain::default_domain(
        id,
        budlum_core::domain::ConsensusKind::PoA,
        chain_id,
        "poa-authority-quorum",
        1,
    );
    domain.operator = Some(operator);
    domain.validator_set_hash =
        budlum_core::domain::finality_adapter::poa_pq_authority_set_hash(&domain, &keys)
            .map_err(|error| format!("cannot commit the PoA authority set: {error}"))?;
    Ok(domain)
}

/// Build the exact BFT domain row committed by `bud domain register-bft`:
/// every validator proves its keys for the domain's own chain id first.
fn bft_domain(
    id: u32,
    chain_id: u64,
    operator: Address,
    record: &DomainQuorumRecord,
) -> Result<budlum_core::domain::ConsensusDomain, String> {
    use budlum_core::domain::quorum_keys::VALIDATOR_SET_SIZES;
    if !VALIDATOR_SET_SIZES.contains(&record.bft_validators.len()) {
        return Err(format!(
            "register-bft takes the keys of {} to {} BFT validators, not {}: a larger set does not fit a transaction",
            VALIDATOR_SET_SIZES.start(),
            VALIDATOR_SET_SIZES.end(),
            record.bft_validators.len()
        ));
    }
    let entries = record
        .bft_validators
        .iter()
        .map(|validator| validator.verified_entry(chain_id, false))
        .collect::<Result<Vec<_>, _>>()?;
    let mut domain = budlum_core::domain::default_domain(
        id,
        budlum_core::domain::ConsensusKind::Bft,
        chain_id,
        "bft-quorum-commit",
        1,
    );
    domain.operator = Some(operator);
    domain.validator_set_hash = budlum_core::domain::quorum_keys::bft_validator_set_hash(&entries)?;
    Ok(domain)
}

/// The row a quorum domain registers: its id, chain id, operator and the
/// public record of its signers.
type QuorumDomainRow = fn(
    u32,
    u64,
    Address,
    &DomainQuorumRecord,
) -> Result<budlum_core::domain::ConsensusDomain, String>;

/// `bud domain register-poa` and `register-bft`: the domain `row` builds from
/// the signers of `records`, with the wallet as operator.
fn run_domain_register_quorum(
    rpc_url: &str,
    signer: &V5Signer,
    id: u32,
    chain_id: u64,
    records: &[std::path::PathBuf],
    row: QuorumDomainRow,
) -> Result<(), String> {
    let record = DomainQuorumRecord::load_all(records)?;
    if record.chain_id != chain_id {
        return Err(format!(
            "the quorum record is for chain {}, the domain is chain {chain_id}",
            record.chain_id
        ));
    }
    let key = open_wallet(signer)?;
    let domain = row(id, chain_id, key.address(), &record)?;
    let tx_type = TransactionType::Settlement(
        budlum_core::settlement::domains::SettlementTx::RegisterDomain(Box::new(domain)),
    );
    send_v5(rpc_url, &key, v5_template(tx_type, 0, signer.fee), None)
}

/// `bud domain quorum-init`: fresh keys, the key file and the public record.
fn run_domain_quorum_init(
    kind: &str,
    count: usize,
    chain_id: u64,
    from_height: u64,
    keys_out: &std::path::Path,
    record_out: &std::path::Path,
    plaintext: bool,
) -> Result<(), String> {
    use budlum_core::consensus::ldf::leaf_rows::LeafRowCache;
    use budlum_core::domain::quorum_keys::{
        generate_bft, generate_poa, AUTHORITY_SET_SIZES, VALIDATOR_SET_SIZES,
    };
    let most = match kind {
        "poa" => *AUTHORITY_SET_SIZES.end(),
        "bft" => *VALIDATOR_SET_SIZES.end(),
        other => return Err(format!("unknown kind '{other}' (poa or bft)")),
    };
    if count == 0 || count > most {
        return Err(format!(
            "--count takes 1 to {most} members of a {kind} domain"
        ));
    }
    if kind == "poa" && from_height != 0 {
        return Err("--from-height is for bft keys; an authority key signs at any height".into());
    }
    let password = key_password(plaintext)?;
    if keys_out.exists() {
        return Err(format!(
            "{} exists; a key file is never overwritten",
            keys_out.display()
        ));
    }
    let seal = password.as_ref().map(|p| p.as_str());
    let record = if kind == "poa" {
        let (keys, record) = generate_poa(count, chain_id)?;
        keys.write_new(keys_out, seal)?;
        record
    } else {
        let set = generate_bft(
            count,
            chain_id,
            budlum_core::domain::quorum_keys::production_row(),
            from_height,
        )?;
        set.keys.write_new(keys_out, seal)?;
        // The producer signs from these rows instead of deriving the whole
        // tree of a key for every block.
        let rows = LeafRowCache::beside(keys_out);
        for signer in &set.signers {
            rows.store(signer)?;
        }
        set.record
    };
    write_public_json(record_out, &record)?;
    println!(
        "key file (secret, mode 0600, {}): {}",
        if password.is_some() {
            "sealed"
        } else {
            "plaintext, devnet only"
        },
        keys_out.display()
    );
    println!("public record: {}", record_out.display());
    println!("members: {count}");
    Ok(())
}

fn write_public_json<T: serde::Serialize>(path: &std::path::Path, value: &T) -> Result<(), String> {
    let json = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    std::fs::write(path, json + "\n").map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn read_public_json<T: serde::de::DeserializeOwned>(
    path: &std::path::Path,
    what: &str,
) -> Result<T, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{} is not {what}: {e}", path.display()))
}

/// Domain `id` as the node's chain holds it.
fn fetch_domain(rpc_url: &str, id: u32) -> Result<budlum_core::domain::follow::HubDomain, String> {
    let info = rpc_call(rpc_url, "bud_getDomainInfo", serde_json::json!([id]))?;
    let domain = budlum_core::domain::follow::HubDomain::from_info(&info)
        .map_err(|e| format!("domain {id}: {e}"))?;
    if domain.record.id != id {
        return Err(format!(
            "the node answered with domain {}",
            domain.record.id
        ));
    }
    Ok(domain)
}

/// `bud domain record`.
fn run_domain_record(rpc_url: &str, id: u32, out: &std::path::Path) -> Result<(), String> {
    write_public_json(out, &fetch_domain(rpc_url, id)?.record)?;
    println!("record of domain {id}: {}", out.display());
    Ok(())
}

/// `bud domain set-change-plan`.
fn run_set_change_plan(
    rpc_url: &str,
    id: u32,
    current: &[std::path::PathBuf],
    next: &[std::path::PathBuf],
    out: &std::path::Path,
) -> Result<(), String> {
    let hub_chain_id = node_chain_id(rpc_url)?;
    let plan = budlum_core::settlement::set_rotation::SetChangePlan::new(
        hub_chain_id,
        fetch_domain(rpc_url, id)?,
        &DomainQuorumRecord::load_all(current)?,
        &DomainQuorumRecord::load_all(next)?,
    )?;
    write_public_json(out, &plan)?;
    print_set_change(&plan);
    println!("plan: {}", out.display());
    Ok(())
}

/// What a signer has to agree with before it signs.
fn print_set_change(plan: &budlum_core::settlement::set_rotation::SetChangePlan) {
    println!(
        "domain {} on chain {}, set change {}",
        plan.domain.id, plan.hub_chain_id, plan.index
    );
    let (current, next) = (plan.current.members(), plan.next.members());
    for member in &current {
        let state = if next.contains(member) {
            "stays"
        } else {
            "leaves"
        };
        println!("  {state} {member}");
    }
    for member in next.iter().filter(|member| !current.contains(member)) {
        println!("  joins {member}");
    }
}

/// `bud domain set-change-sign`.
fn run_set_change_sign(
    plan: &std::path::Path,
    quorum_keys: &std::path::Path,
    out: &std::path::Path,
) -> Result<(), String> {
    let plan: budlum_core::settlement::set_rotation::SetChangePlan =
        read_public_json(plan, "a set change plan")?;
    chain_id_binding(plan.hub_chain_id, requested_chain_id()?)?;
    print_set_change(&plan);
    let share = plan.sign(quorum_keys)?;
    write_public_json(out, &share)?;
    println!("{} signatures: {}", share.len(), out.display());
    Ok(())
}

/// `bud domain set-change-submit`.
fn run_set_change_submit(
    rpc_url: &str,
    signer: &V5Signer,
    plan: &std::path::Path,
    shares: &[std::path::PathBuf],
) -> Result<(), String> {
    let plan: budlum_core::settlement::set_rotation::SetChangePlan =
        read_public_json(plan, "a set change plan")?;
    let shares = shares
        .iter()
        .map(|path| read_public_json(path, "a set change share"))
        .collect::<Result<Vec<_>, _>>()?;
    let hub = fetch_domain(rpc_url, plan.domain.id)?;
    let change = plan.refreshed(hub)?.complete(shares)?;
    let key = open_wallet(signer)?;
    let tx_type = TransactionType::Settlement(
        budlum_core::settlement::domains::SettlementTx::ChangeSignerSet(Box::new(change)),
    );
    send_v5(rpc_url, &key, v5_template(tx_type, 0, signer.fee), None)
}

/// `bud domain selftest`: the admission harness
/// (`cross_domain::external::admit`) run locally, so an adapter author sees
/// the report before bonding anything.
///
/// Options forwarded from `bud domain selftest` into [`run_domain_selftest`].
struct DomainSelftestArgs<'a> {
    adapter: &'a str,
    network: Option<&'a str>,
    spec_file: Option<&'a std::path::Path>,
    policy_file: Option<&'a std::path::Path>,
    golden: &'a std::path::Path,
    program_hash: Option<&'a str>,
    chain_id: Option<u64>,
    tm_chain_id: Option<&'a str>,
    tm_pin_set_hash: Option<&'a str>,
    now: u64,
}

/// The admission report of the spec in `spec_file` over `golden`, under the
/// policy in `policy_file` or the strict policy at `now`: the registration's
/// own admission test (`intake::admit_spec`).
fn selftest_spec_report(
    spec_file: &std::path::Path,
    policy_file: Option<&std::path::Path>,
    golden: budlum_core::cross_domain::external::RawConsensusEvidence,
    now: u64,
) -> Result<budlum_core::cross_domain::external::AdmissionReport, String> {
    use budlum_core::cross_domain::external::{AdapterSpec, VerificationPolicy};
    let read = |path: &std::path::Path| {
        std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
    };
    let spec: AdapterSpec = serde_json::from_str(&read(spec_file)?)
        .map_err(|e| format!("{} is not an adapter spec: {e}", spec_file.display()))?;
    let policy = match policy_file {
        Some(path) => serde_json::from_str::<VerificationPolicy>(&read(path)?)
            .map_err(|e| format!("{} is not a verification policy: {e}", path.display()))?,
        None => VerificationPolicy::strict(now),
    };
    use budlum_core::cross_domain::external::intake::{admit_spec, golden_refusal};
    if let Some(why) = golden_refusal(&spec, &golden, &policy) {
        eprintln!("the golden sample is refused: {why}");
    }
    Ok(admit_spec(&spec, golden, &policy))
}

fn run_domain_selftest(args: DomainSelftestArgs<'_>) -> Result<(), String> {
    let DomainSelftestArgs {
        adapter,
        network,
        spec_file,
        policy_file,
        golden,
        program_hash,
        chain_id,
        tm_chain_id,
        tm_pin_set_hash,
        now,
    } = args;
    use budlum_core::cross_domain::external::{
        admit, RawConsensusEvidence, TendermintFinalityAdapter, VerificationPolicy,
        ZkVmFinalityAdapter,
    };
    let text = std::fs::read_to_string(golden)
        .map_err(|e| format!("cannot read {}: {e}", golden.display()))?;
    let sample: RawConsensusEvidence =
        serde_json::from_str(&text).map_err(|e| format!("golden sample: {e}"))?;
    let report = if let Some(spec_file) = spec_file {
        selftest_spec_report(spec_file, policy_file, sample, now)?
    } else {
        let network = network.ok_or("--network is required without --spec-file")?;
        match adapter {
            "zkvm" => {
                let program_hash = match program_hash {
                    Some(hex) => {
                        let bytes = hex_bytes(hex, "--program-hash")?;
                        Some(
                            <[u8; 32]>::try_from(bytes.as_slice())
                                .map_err(|_| "--program-hash must be 32 bytes".to_string())?,
                        )
                    }
                    None => None,
                };
                let adapter =
                    ZkVmFinalityAdapter::new(network, program_hash, chain_id).with_golden(sample);
                admit(&adapter, &VerificationPolicy::proven(now))
            }
            "tendermint" => {
                // The chain id is a pin, so it is a required argument rather than
                // something read out of the sample being tested: a pin the sample
                // supplies is not a pin.
                let chain_id = tm_chain_id.ok_or_else(|| {
                    "the tendermint family needs --tm-chain-id (e.g. noble-1)".to_string()
                })?;
                // The unpinned constructor verifies whatever set the evidence
                // carries, which is the F-T1 hole: the admission report would say
                // "admitted" for five keys an attacker just minted. The self-test
                // is the gate an operator reads before registering, so it runs the
                // pinned adapter and asks for the pin explicitly.
                let pin = tm_pin_set_hash.ok_or_else(|| {
                "the tendermint family needs --tm-pin-set-hash (the chain's own ValidatorSet.Hash())"
                    .to_string()
            })?;
                let pin_bytes = hex_bytes(pin, "--tm-pin-set-hash")?;
                let pin = <[u8; 32]>::try_from(pin_bytes.as_slice())
                    .map_err(|_| "--tm-pin-set-hash must be 32 bytes".to_string())?;
                let adapter = TendermintFinalityAdapter::new_pinned(network, chain_id, Some(pin))
                    .with_golden(sample);
                admit(&adapter, &VerificationPolicy::strict(now))
            }
            other => {
                return Err(format!(
                    "unknown adapter family: {other} (flag form: zkvm, tendermint; \
                 every family runs with --spec-file)"
                ))
            }
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|e| format!("report: {e}"))?
    );
    if report.admitted {
        Ok(())
    } else {
        Err(format!(
            "not admitted: golden sample verified = {}, {} of {} probes refused as required",
            report.golden_verified,
            report.passed(),
            report.probes.len()
        ))
    }
}

/// Use the sibling faucet client rather than maintaining two subtly different
/// proof-of-work implementations. It validates the HTTPS origin, challenge,
/// chain id, nonce and receipt; no shell or PATH lookup is involved.
fn run_faucet(action: &FaucetAction) -> Result<(), String> {
    match action {
        FaucetAction::Request { url, address } => {
            // This build uses reqwest's provider-less rustls mode. Install the
            // same pinned crypto provider as the node before making HTTPS calls.
            budlum_core::crypto::tls::install_default_provider();
            tokio::runtime::Runtime::new()
                .map_err(|e| format!("tokio runtime: {e}"))?
                .block_on(faucet_client::request_funds(url, address))
        }
    }
}

/// `bud app-binding ...`: build the `AppBinding` settlement transaction here and sign it
/// with the V5 wallet.
fn run_app_binding(rpc_url: &str, action: &AppBindingAction) -> Result<(), String> {
    use budlum_core::settlement::app_binding::AppBindingTx;
    let (signer, app_binding_tx) = match action {
        AppBindingAction::Id { domain, origin_app } => {
            let origin = hex_bytes(origin_app, "--origin-app")?;
            let id = budlum_core::settlement::app_binding::app_binding_id(*domain, &origin);
            println!("app_binding id: 0x{}", hex::encode(id));
            println!(
                "mirror account: 0x{}",
                budlum_core::settlement::app_binding::mirror_account(id).to_hex()
            );
            return Ok(());
        }
        AppBindingAction::Register {
            signer,
            domain,
            origin_app,
            manifest,
        } => (
            signer,
            AppBindingTx::Register {
                domain_key: *domain,
                origin_app: hex_bytes(origin_app, "--origin-app")?,
                manifest_hash: hex32(manifest, "--manifest")?,
            },
        ),
        AppBindingAction::Pay {
            signer,
            app_binding_id,
            amount,
            origin_recipient,
            memo_hash,
            target_chain_id,
            target_receiver,
        } => (
            signer,
            AppBindingTx::Pay {
                app_binding_id: hex32(app_binding_id, "--app-binding-id")?,
                amount: *amount,
                memo_hash: memo_hash
                    .as_deref()
                    .map_or(Ok([0u8; 32]), |memo| hex32(memo, "--memo-hash"))?,
                origin_recipient: hex_bytes(origin_recipient, "--origin-recipient")?,
                target_chain_id: *target_chain_id,
                target_receiver: target_receiver
                    .as_deref()
                    .map_or(Ok(Vec::new()), |recv| hex_bytes(recv, "--target-receiver"))?,
            },
        ),
        AppBindingAction::Intent {
            signer,
            app_binding_id,
            call_hash,
            value,
            max_payment,
            solver_fee_cap,
            service_price,
            beneficiary,
            deadline_block,
        } => (
            signer,
            AppBindingTx::OpenIntent {
                app_binding_id: hex32(app_binding_id, "--app-binding-id")?,
                call_hash: hex32(call_hash, "--call-hash")?,
                value: *value,
                max_payment: *max_payment,
                solver_fee_cap: *solver_fee_cap,
                service_price: *service_price,
                origin_beneficiary: hex_bytes(beneficiary, "--beneficiary")?,
                deadline_block: *deadline_block,
            },
        ),
        AppBindingAction::Refund { signer, intent_id } => (
            signer,
            AppBindingTx::Refund {
                intent_id: hex32(intent_id, "--intent-id")?,
            },
        ),
        AppBindingAction::Bid {
            signer,
            intent_id,
            cost,
            fee,
        } => (
            signer,
            AppBindingTx::Bid {
                intent_id: hex32(intent_id, "--intent-id")?,
                cost: *cost,
                fee: *fee,
            },
        ),
        AppBindingAction::Award {
            signer,
            intent_id,
            solver,
        } => (
            signer,
            AppBindingTx::Award {
                intent_id: hex32(intent_id, "--intent-id")?,
                solver: parse_address(solver.strip_prefix("0x").unwrap_or(solver))?,
            },
        ),
        AppBindingAction::Claim {
            signer,
            app_binding_id,
            payout,
            evidence,
        } => (
            signer,
            AppBindingTx::Claim {
                app_binding_id: hex32(app_binding_id, "--app-binding-id")?,
                payout: parse_address(payout.strip_prefix("0x").unwrap_or(payout))?,
                evidence: evidence_file(evidence)?,
            },
        ),
        AppBindingAction::ClaimSigned {
            signer,
            app_binding_id,
            payout,
            valid_until_block,
            signature,
        } => (
            signer,
            AppBindingTx::ClaimBySignature {
                app_binding_id: hex32(app_binding_id, "--app-binding-id")?,
                payout: parse_address(payout.strip_prefix("0x").unwrap_or(payout))?,
                valid_until_block: *valid_until_block,
                signature: hex_bytes(signature, "--signature")?,
            },
        ),
        AppBindingAction::Fulfill {
            signer,
            intent_id,
            evidence,
        } => (
            signer,
            AppBindingTx::Fulfill {
                intent_id: hex32(intent_id, "--intent-id")?,
                evidence: evidence_file(evidence)?,
            },
        ),
    };
    let key = open_wallet(signer)?;
    let tx_type = TransactionType::Settlement(
        budlum_core::settlement::domains::SettlementTx::AppBinding(Box::new(app_binding_tx)),
    );
    send_v5(rpc_url, &key, v5_template(tx_type, 0, signer.fee), None)
}

/// `bud dev`: the project file is the schema `budlum_core::sdk` defines.
fn run_dev(rpc_url: &str, action: &DevAction) -> Result<(), String> {
    use budlum_core::sdk::BudlumToml;
    match action {
        DevAction::Init { name, path } => {
            if path.exists() {
                return Err(format!("{} exists; not overwriting it", path.display()));
            }
            let mut project = BudlumToml::default_template(name);
            project.project.budlum_version = Some(env!("CARGO_PKG_VERSION").to_string());
            project.save(path).map_err(|e| e.to_string())?;
            println!("wrote {}", path.display());
            Ok(())
        }
        DevAction::Info { path } => {
            let project = BudlumToml::load(path).map_err(|e| e.to_string())?;
            println!(
                "project: {} {}",
                project.project.name, project.project.version
            );
            match &project.project.budlum_version {
                Some(v) if v != env!("CARGO_PKG_VERSION") => println!(
                    "targets budlum {v}; this CLI is {}",
                    env!("CARGO_PKG_VERSION")
                ),
                Some(v) => println!("targets budlum {v}"),
                None => println!("names no budlum version"),
            }
            match rpc_call(rpc_url, "bud_chainId", serde_json::json!([])) {
                Ok(chain_id) => println!("node at {rpc_url}: chain id {chain_id}"),
                Err(e) => println!("node at {rpc_url} not reachable: {e}"),
            }
            Ok(())
        }
    }
}

/// `<address>:<amount>` of `--fund`.
fn parse_fund(entry: &str) -> Result<(Address, u64), String> {
    let (address, amount) = entry
        .split_once(':')
        .ok_or_else(|| format!("--fund '{entry}' is not <address>:<amount>"))?;
    let amount = amount
        .parse::<u64>()
        .map_err(|e| format!("--fund '{entry}': amount: {e}"))?;
    Ok((parse_address(address)?, amount))
}

/// `bud genesis assemble`: read the records, assemble, check, write.
fn run_genesis_assemble(
    network: &str,
    operators: &std::path::Path,
    destinations: [&str; 5],
    timestamp_ms: Option<u128>,
    grants: &GenesisGrantInputs<'_>,
    lanes: &GenesisLaneInputs<'_>,
    out: &std::path::Path,
) -> Result<(), String> {
    use budlum_core::chain::genesis_ceremony::{
        assemble, genesis_hash, supply_audit, CeremonyInputs, SupplyAudit,
    };
    use budlum_core::core::chain_config::Network;
    let network = match network {
        "testnet" => Network::Testnet,
        "mainnet" => Network::Mainnet,
        // The local rehearsal (ops/docker-compose.yml) runs the same
        // ceremony on the devnet profile.
        "devnet" => Network::Devnet,
        other => {
            return Err(format!(
                "unknown network '{other}' (testnet, mainnet or devnet)"
            ))
        }
    };
    let records = read_json_records(operators, "an operator record")?;
    let work_members = match lanes.work_members {
        Some(dir) => read_json_records(dir, "a work-member record")?,
        None => Vec::new(),
    };
    let [community, liquidity, ecosystem, team, burn_reserve] = destinations;
    let inputs = CeremonyInputs {
        operators: records,
        tokenomics_addresses: budlum_core::tokenomics::TokenomicsAddresses {
            community: parse_address(community)?,
            liquidity: parse_address(liquidity)?,
            ecosystem: parse_address(ecosystem)?,
            team: parse_address(team)?,
            burn_reserve: parse_address(burn_reserve)?,
        },
        timestamp_ms,
        allocations: grants
            .fund
            .iter()
            .map(|entry| parse_fund(entry))
            .collect::<Result<_, _>>()?,
        bns_primary_sellers: grants
            .bns_primary_seller
            .iter()
            .map(|entry| parse_address(entry))
            .collect::<Result<_, _>>()?,
        work_members,
        echo_domains: DomainQuorumRecord::load_all(lanes.echo_domain_records)?,
        heir_ledger_address: lanes.heir_ledger.map(str::to_string),
        heir_checkpoint: lanes
            .heir_checkpoint
            .map(|(period, committee)| Ok::<_, String>((period, heir_committee_root(committee)?)))
            .transpose()?,
    };
    let mut genesis = assemble(network, inputs)?;
    if !grants.bud_params.is_empty() {
        let mut params = genesis.bud.unwrap_or_default();
        for entry in grants.bud_params {
            let (key, value) = entry
                .split_once('=')
                .ok_or_else(|| format!("--bud-param {entry}: write <key>=<value>"))?;
            params = params
                .with_update(key.trim(), value.trim())
                .map_err(|e| format!("--bud-param {entry}: {e}"))?;
        }
        genesis.bud = Some(params);
        genesis
            .validate_consensus_ceremony(network)
            .map_err(|e| format!("--bud-param: {e}"))?;
    }
    // The ceremony publishes the audit report beside the file
    // and its hash, so every operator can repeat the same `u128` sum.
    let audit: SupplyAudit = supply_audit(&genesis)?;
    let json = serde_json::to_string_pretty(&genesis).map_err(|e| e.to_string())?;
    std::fs::write(out, json + "\n").map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    println!("validators: {}", genesis.validators.len());
    println!("work members: {}", genesis.work_lane.len());
    println!("genesis file: {}", out.display());
    println!("genesis hash: {}", genesis_hash(&genesis));
    println!(
        "supply audit: {}",
        serde_json::to_string(&audit).map_err(|e| e.to_string())?
    );
    Ok(())
}

/// The `--fund` allocations and `--bns-primary-seller` entries of
/// `bud genesis assemble`, as given on the command line.
struct GenesisGrantInputs<'a> {
    fund: &'a [String],
    bns_primary_seller: &'a [String],
    /// `<governance key>=<value>` changes to the network's B.U.D. set.
    bud_params: &'a [String],
}

/// The lane and echo-domain inputs of `bud genesis assemble`.
struct GenesisLaneInputs<'a> {
    work_members: Option<&'a std::path::Path>,
    echo_domain_records: &'a [std::path::PathBuf],
    heir_ledger: Option<&'a str>,
    /// The start period of the heir's light client and its committee.
    heir_checkpoint: Option<(u64, &'a str)>,
}

/// The SSZ root `--heir-committee` names: the root itself, or that of the
/// committee in a file a beacon node served.
fn heir_committee_root(committee: &str) -> Result<String, String> {
    if committee.starts_with("0x") {
        return Ok(committee.to_string());
    }
    let bytes = std::fs::read(committee).map_err(|e| format!("cannot read {committee}: {e}"))?;
    budlum_core::consensus::ldf::heir_client::committee_root_from_beacon(&bytes)
        .map(|root| format!("0x{}", hex::encode(root)))
        .map_err(|e| format!("{committee}: {e}"))
}

/// The members of every domain quorum record in `paths`, as one record.
/// Every `*.json` record in `dir`, in file-name order.
fn read_json_records<T: serde::de::DeserializeOwned>(
    dir: &std::path::Path,
    what: &str,
) -> Result<Vec<T>, String> {
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| format!("cannot read {}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    paths.sort();
    let mut records = Vec::with_capacity(paths.len());
    for path in &paths {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        records.push(
            serde_json::from_str(&raw)
                .map_err(|e| format!("{} is not {what}: {e}", path.display()))?,
        );
    }
    Ok(records)
}

/// The node key password for a new key file: `None` only with `--plaintext`.
fn key_password(plaintext: bool) -> Result<Option<zeroize::Zeroizing<String>>, String> {
    if plaintext {
        return Ok(None);
    }
    budlum_core::crypto::key_file::node_key_password()
        .map(Some)
        .map_err(|e| format!("{e}; or pass --plaintext for a devnet key file"))
}

/// The wallet password: the first line of `--password-file`, else the
/// `BUD_WALLET_PASSWORD` environment variable. Never an argument.
fn wallet_password(file: Option<&std::path::Path>) -> Result<String, String> {
    let password = match file {
        Some(path) => read_key_file_checked(path)?
            .lines()
            .next()
            .unwrap_or_default()
            .to_string(),
        None => std::env::var("BUD_WALLET_PASSWORD").map_err(|_| {
            String::from(
                "no wallet password: pass --password-file <path> or set BUD_WALLET_PASSWORD",
            )
        })?,
    };
    if password.chars().count() < 8 {
        return Err("the wallet password must have at least 8 characters".into());
    }
    Ok(password)
}

/// Write a key file that did not exist, owner-only.
fn write_new_private_file<T: serde::Serialize>(
    path: &std::path::Path,
    file: &T,
) -> Result<(), String> {
    let json = serde_json::to_string_pretty(file).map_err(|e| e.to_string())?;
    write_new_private_text(path, &(json + "\n"))
}

/// Write a text file that did not exist, owner-only.
fn write_new_private_text(path: &std::path::Path, text: &str) -> Result<(), String> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut handle = options.open(path).map_err(|e| {
        format!(
            "cannot create {} (an existing file is never overwritten): {e}",
            path.display()
        )
    })?;
    // Synced before the address and the words are shown: a crash after the
    // words scroll past must not leave an empty key file behind them.
    handle
        .write_all(text.as_bytes())
        .and_then(|()| handle.sync_all())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn read_key_file(path: &std::path::Path) -> Result<budlum_core::wallet::KeyFile, String> {
    budlum_core::wallet::KeyFile::read(path)
}

/// `bud wallet passkey`: re-seal a wallet under a device passkey.
fn run_wallet_passkey(
    key_file: &std::path::Path,
    password_file: Option<&std::path::Path>,
    prf_file: &std::path::Path,
) -> Result<(), String> {
    use budlum_core::wallet::KeyFile;
    let file = KeyFile::read(key_file)?;
    if file.is_passkey() {
        return Err(format!(
            "{} already opens with a passkey",
            key_file.display()
        ));
    }
    let password = zeroize::Zeroizing::new(wallet_password(password_file)?);
    let entropy = zeroize::Zeroizing::new(file.open(&password).map_err(|e| e.to_string())?);
    let prf = zeroize::Zeroizing::new(budlum_core::wallet::read_passkey_prf(prf_file)?);
    let sealed = KeyFile::seal_with_passkey(&entropy, &prf, &file).map_err(|e| e.to_string())?;
    // The PRF output may be needed again if the replace fails midway; the
    // replace is crash-safe, so the file is either the old or the new one.
    // `replace` takes the sign-once lock and keeps the larger counter: a
    // process that signed after this one read the file keeps its leaves.
    sealed.replace(key_file)?;
    println!("address: 0x{}", sealed.address);
    println!(
        "{} now opens with the passkey ({}); the password no longer opens it",
        key_file.display(),
        budlum_core::wallet::PASSKEY_PRF_FILE_ENV
    );
    Ok(())
}

fn run_wallet_create(
    key_file: &std::path::Path,
    password_file: Option<&std::path::Path>,
) -> Result<(), String> {
    use budlum_core::wallet::{
        generate_entropy, mnemonic_from_entropy, KeyFile, DEFAULT_KDF_ITERATIONS,
    };
    let password = zeroize::Zeroizing::new(wallet_password(password_file)?);
    let entropy = zeroize::Zeroizing::new(generate_entropy());
    let file =
        KeyFile::seal(&entropy, &password, DEFAULT_KDF_ITERATIONS).map_err(|e| e.to_string())?;
    write_new_private_file(key_file, &file)?;
    println!("address: 0x{}", file.address);
    println!(
        "key file (sealed with your password): {}",
        key_file.display()
    );
    println!();
    println!("Write these 24 words down, offline, in order. They are shown once and they");
    println!("are the only way to recover the wallet:");
    println!();
    let words = zeroize::Zeroizing::new(mnemonic_from_entropy(&entropy));
    println!("{}", words.as_str());
    Ok(())
}

fn run_wallet_import(
    key_file: &std::path::Path,
    password_file: Option<&std::path::Path>,
) -> Result<(), String> {
    use budlum_core::wallet::{entropy_from_mnemonic, KeyFile, DEFAULT_KDF_ITERATIONS};
    use std::io::BufRead as _;
    let password = zeroize::Zeroizing::new(wallet_password(password_file)?);
    eprintln!("Type the 24 words on one line and press enter:");
    // The phrase is the whole wallet: every copy of it is wiped on drop.
    let mut line = zeroize::Zeroizing::new(String::new());
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the mnemonic: {e}"))?;
    let entropy =
        zeroize::Zeroizing::new(entropy_from_mnemonic(line.trim()).map_err(|e| e.to_string())?);
    let file =
        KeyFile::seal(&entropy, &password, DEFAULT_KDF_ITERATIONS).map_err(|e| e.to_string())?;
    write_new_private_file(key_file, &file)?;
    println!("address: 0x{}", file.address);
    println!("key file: {}", key_file.display());
    Ok(())
}

use budlum_core::wallet::SigningKey as WalletKey;

/// The account policy the node holds for `account`, `None` before the
/// account's first transaction.
fn auth_policy_of(rpc_url: &str, account: &str) -> Result<Option<serde_json::Value>, String> {
    let account = account.strip_prefix("0x").unwrap_or(account);
    let policy = rpc_call(
        rpc_url,
        "bud_getAuthPolicy",
        serde_json::json!([format!("0x{account}")]),
    )?;
    Ok((!policy.is_null()).then_some(policy))
}

/// The policy version a root-signed change must name, and whether the node
/// lists device `tag`. `None` for an account without a policy: its own
/// policy-signed carrier opens the policy before the change applies.
fn auth_policy_state(
    rpc_url: &str,
    account: &str,
    tag: u32,
) -> Result<Option<(u64, bool)>, String> {
    let Some(policy) = auth_policy_of(rpc_url, account)? else {
        return Ok(None);
    };
    let version = policy
        .get("version")
        .and_then(serde_json::Value::as_u64)
        .ok_or("bud_getAuthPolicy returned no version")?;
    let listed = policy
        .get("devices")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|devices| {
            devices
                .iter()
                .any(|d| d.get("tag").and_then(serde_json::Value::as_u64) == Some(u64::from(tag)))
        });
    Ok(Some((version, listed)))
}

/// The class bits of the names `bud wallet session open` takes.
fn session_classes(names: &[String]) -> Result<u32, String> {
    use budlum_core::account_abstraction::auth_policy::SessionClass;
    let mut bits = 0u32;
    for name in names {
        let class = match name.trim() {
            "transfer" => SessionClass::Transfer,
            "contract-call" => SessionClass::ContractCall,
            "bns" => SessionClass::Bns,
            "nft" => SessionClass::Nft,
            "data" => SessionClass::Data,
            "ai" => SessionClass::Ai,
            other => {
                return Err(format!(
                    "unknown session class {other:?}: transfer, contract-call, bns, nft, data, ai"
                ))
            }
        };
        bits |= class as u32;
    }
    if bits == 0 {
        return Err("a session carries at least one class".into());
    }
    Ok(bits)
}

fn run_wallet_session(rpc_url: &str, action: &SessionAction) -> Result<(), String> {
    use budlum_core::account_abstraction::auth_policy::{
        session_max_blocks, AuthPolicyTx, PolicyChange,
    };
    let (signer, change) = match action {
        SessionAction::Show { key_file } => {
            let file = read_key_file(key_file)?;
            let policy = auth_policy_of(rpc_url, &file.address)?;
            let sessions = policy
                .as_ref()
                .and_then(|p| p.get("sessions").cloned())
                .unwrap_or_else(|| serde_json::json!([]));
            println!("{}", shown_json(&sessions));
            return Ok(());
        }
        SessionAction::Close { signer, session_id } => (
            signer,
            PolicyChange::CloseSession {
                session_id: *session_id,
            },
        ),
        SessionAction::Open {
            signer,
            budget_bud,
            blocks,
            classes,
            yes,
        } => {
            let chain_id = node_chain_id(rpc_url)?;
            let longest = session_max_blocks(chain_id);
            let blocks = blocks.unwrap_or(longest);
            if blocks == 0 || blocks > longest {
                return Err(format!(
                    "a session lasts from 1 to {longest} blocks on this network"
                ));
            }
            let height = tip_height(rpc_url)?;
            let budget_bud = budget_bud.unwrap_or(DEFAULT_SESSION_BUDGET_BUD);
            let budget = budget_bud
                .checked_mul(10u64.pow(budlum_core::tokenomics::BUD_DECIMALS))
                .ok_or("the budget is out of range")?;
            let class_bits = session_classes(classes)?;
            let file = read_key_file(&signer.key_file)?;
            let expires_height = height
                .checked_add(blocks)
                .ok_or("the expiry height is out of range")?;
            println!(
                "Session terms for 0x{} (device {})",
                file.address, file.device
            );
            println!(
                "  budget:  {budget_bud} BUD (value plus fees){}",
                if budget_bud == DEFAULT_SESSION_BUDGET_BUD {
                    "  [default]"
                } else {
                    ""
                }
            );
            println!("  expires: at height {expires_height} ({blocks} blocks from {height})");
            println!("  classes: {}", classes.join(", "));
            println!("  a thief of this device's key file could spend up to the budget until then");
            if !yes {
                println!("nothing sent: run again with --yes to open the session");
                return Ok(());
            }
            (
                signer,
                PolicyChange::OpenSession {
                    device_tag: file.device,
                    expires_height,
                    budget,
                    classes: class_bits,
                },
            )
        }
    };
    let key = open_wallet_file(&signer.key_file, signer.password_file.as_deref())?;
    let policy_tx = AuthPolicyTx {
        account: key.address(),
        opening: None,
        change,
        root_key: Vec::new(),
        root_signature: Vec::new(),
    };
    let tx = v5_template(
        TransactionType::AuthPolicy(Box::new(policy_tx)),
        0,
        signer.fee,
    );
    send_v5(rpc_url, &key, tx, None)
}

fn run_wallet_device(rpc_url: &str, action: &DeviceAction) -> Result<(), String> {
    use budlum_core::account_abstraction::auth_policy::{
        AuthPolicyTx, DeviceRecord, PolicyChange, PolicyOpening,
    };
    use budlum_core::crypto::auth_policy::sign_root;
    use budlum_core::wallet::{KeyFile, DEFAULT_KDF_ITERATIONS};
    let (signer, carrier, device) = match action {
        DeviceAction::Show { key_file } => {
            let file = read_key_file(key_file)?;
            let policy = rpc_call(
                rpc_url,
                "bud_getAuthPolicy",
                serde_json::json!([format!("0x{}", file.address)]),
            )?;
            println!("{}", shown_json(&policy));
            return Ok(());
        }
        DeviceAction::Add {
            signer,
            carrier,
            device,
            ..
        }
        | DeviceAction::Remove {
            signer,
            carrier,
            device,
        } => (signer, carrier, *device),
    };
    let password = zeroize::Zeroizing::new(wallet_password(signer.password_file.as_deref())?);
    let file = read_key_file(&signer.key_file)?;
    if file.is_legacy() {
        return Err("a legacy V5 key file has no account policy".into());
    }
    if file.device == device && carrier.carrier_key_file.is_none() {
        return Err(format!(
            "device {device} is the device this key file signs as; carry the change with another"
        ));
    }
    let entropy = zeroize::Zeroizing::new(file.open(&password).map_err(|e| e.to_string())?);
    let account =
        Address::from_hex(&file.address).map_err(|e| format!("the key file's address: {e}"))?;
    // Opened before anything is written, so a wrong password costs nothing.
    let key = match &carrier.carrier_key_file {
        Some(other) => open_wallet_file(other, carrier.carrier_password_file.as_deref())?,
        None => WalletKey::from_key_file(&file, &entropy, &signer.key_file)?,
    };
    let own = file
        .policy_account(&entropy, 0)
        .map_err(|e| e.to_string())?;
    let state = auth_policy_state(rpc_url, &file.address, device)?;
    let (version, listed) = state.unwrap_or_default();
    // Another account's signature does not open this account's policy: the
    // change carries the opening, which only the device that opened the
    // account holds.
    let opening = if state.is_none() && key.address() != account {
        if !own.is_opener() {
            return Err(
                "the account has no policy yet and this key file did not open it: carry the \
                 change with the key file of the device that opened the account"
                    .into(),
            );
        }
        let keys = own.signer.keys();
        Some(PolicyOpening {
            ed25519: keys.ed25519,
            ml_dsa_87_digest: keys.ml_dsa_87_digest(),
            device_tag: keys.device_tag,
            first_device: DeviceRecord::of(&keys.device),
            recovery_lock: keys.recovery_lock,
        })
    } else {
        None
    };
    let change = match action {
        DeviceAction::Add { out, .. } => {
            if listed {
                return Err(format!("device {device} is listed already"));
            }
            let target = if out.exists() {
                let existing = read_key_file(out)?;
                if existing.address != file.address || existing.device != device {
                    return Err(format!(
                        "{} holds another account or device (a key file is never overwritten)",
                        out.display()
                    ));
                }
                existing
            } else {
                // The new device joins the account this one names: its own
                // nonce, the opening device of the account.
                let sealed = KeyFile::seal_device(
                    &entropy,
                    &password,
                    DEFAULT_KDF_ITERATIONS,
                    device,
                    Some(own.first_device),
                )
                .map_err(|e| e.to_string())?;
                write_new_private_file(out, &sealed)?;
                println!("device {device} key file: {}", out.display());
                sealed
            };
            let target_key = target
                .policy_account(&entropy, 0)
                .map_err(|e| e.to_string())?
                .signer
                .device();
            PolicyChange::AddDevice {
                tag: device,
                device: DeviceRecord::of(&target_key),
            }
        }
        DeviceAction::Remove { .. } => {
            if !listed {
                return Err(format!("device {device} is not listed"));
            }
            PolicyChange::RemoveDevice { tag: device }
        }
        DeviceAction::Show { .. } => return Ok(()),
    };
    let chain_id = node_chain_id(rpc_url)?;
    let mut policy_tx = AuthPolicyTx {
        account,
        opening,
        change,
        root_key: own.root_public_key.clone(),
        root_signature: Vec::new(),
    };
    policy_tx.root_signature = sign_root(
        own.root_seed.as_slice(),
        &policy_tx
            .change_digest(chain_id, version)
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("root signature: {e}"))?;
    let tx = v5_template(
        TransactionType::AuthPolicy(Box::new(policy_tx)),
        0,
        signer.fee,
    );
    send_v5(rpc_url, &key, tx, None)
}

/// `bud wallet restore`: a new device for an existing account, listed by a
/// `ROOT` transaction the account's root key signs alone.
fn run_wallet_restore(
    rpc_url: &str,
    key_file: &std::path::Path,
    password_file: Option<&std::path::Path>,
    address: &str,
    device: u32,
    fee: Option<u64>,
) -> Result<(), String> {
    use budlum_core::account_abstraction::auth_policy::{AuthPolicyTx, DeviceRecord, PolicyChange};
    use budlum_core::wallet::{entropy_from_mnemonic, KeyFile, DEFAULT_KDF_ITERATIONS};
    use std::io::BufRead as _;
    let account = Address::from_hex(address.strip_prefix("0x").unwrap_or(address))
        .map_err(|e| format!("--address: {e}"))?;
    let policy = auth_policy_of(rpc_url, &account.to_hex())?.ok_or(
        "the account has no policy yet: nothing to restore (import the words as a new account)",
    )?;
    let opening_device = policy
        .get("opening_device")
        .and_then(serde_json::Value::as_str)
        .and_then(|text| hex::decode(text).ok())
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or("bud_getAuthPolicy returned no opening device")?;
    let (_, listed) = auth_policy_state(rpc_url, &account.to_hex(), device)?.unwrap_or_default();
    if listed {
        return Err(format!(
            "device {device} is listed already; pick a free device number"
        ));
    }
    let password = zeroize::Zeroizing::new(wallet_password(password_file)?);
    eprintln!("Type the 24 words on one line and press enter:");
    let mut line = zeroize::Zeroizing::new(String::new());
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the mnemonic: {e}"))?;
    let entropy =
        zeroize::Zeroizing::new(entropy_from_mnemonic(line.trim()).map_err(|e| e.to_string())?);
    let file = KeyFile::seal_device(
        &entropy,
        &password,
        DEFAULT_KDF_ITERATIONS,
        device,
        Some(opening_device),
    )
    .map_err(|e| e.to_string())?;
    if Address::from_hex(&file.address).ok() != Some(account) {
        return Err(
            "these words do not hold the account's keys (the address they name differs)".into(),
        );
    }
    let restored = file
        .policy_account(&entropy, 0)
        .map_err(|e| e.to_string())?;
    let chain_id = node_chain_id(rpc_url)?;
    let nonce_value = rpc_call(
        rpc_url,
        "bud_getNonce",
        serde_json::json!([account.to_hex()]),
    )?;
    let nonce = parse_rpc_u64(&nonce_value, "bud_getNonce")?;
    let policy_tx = AuthPolicyTx {
        account,
        opening: None,
        change: PolicyChange::AddDevice {
            tag: device,
            device: DeviceRecord::of(&restored.signer.device()),
        },
        root_key: restored.root_public_key.clone(),
        root_signature: Vec::new(),
    };
    let mut tx = Transaction::new_with_chain_id(
        account,
        Address::zero(),
        0,
        fee.unwrap_or(0),
        nonce,
        Vec::new(),
        chain_id,
        TransactionType::AuthPolicy(Box::new(policy_tx)),
    );
    let resolved_fee = resolve_network_fee(rpc_url, fee, Some(&tx))?;
    tx.fee = resolved_fee;
    tx.max_fee = resolved_fee;
    tx.sign_v10_root(restored.root_seed.as_slice())?;
    write_new_private_file(key_file, &file)?;
    println!("address: 0x{}", file.address);
    println!("device {device} key file: {}", key_file.display());
    let r = rpc_call_tx(rpc_url, "bud_sendRawTransaction", &tx)?;
    match r.as_str() {
        Some(returned) => println!(
            "device listed by the root key \u{2713} - tx hash: {}",
            shown_line(returned)
        ),
        None => println!("device listed by the root key \u{2713} - node response: {r}"),
    }
    println!("drop the lost device with `bud wallet device remove`");
    Ok(())
}

/// Open a wallet: its keys.
fn open_wallet(signer: &V5Signer) -> Result<WalletKey, String> {
    open_wallet_file(&signer.key_file, signer.password_file.as_deref())
}

fn open_wallet_file(
    key_file: &std::path::Path,
    password_file: Option<&std::path::Path>,
) -> Result<WalletKey, String> {
    open_key_entropy(key_file, password_file).map(|(key, _)| key)
}

/// Open a wallet: its keys and the 32-byte entropy its words encode, from
/// which the Data Root of its stored objects derives.
///
/// The one opener every signing tool shares: an owner-only key file, an
/// owner-only password file, and a passkey file opened with its PRF output
/// (`BUD_WALLET_PASSKEY_PRF_FILE`). This opener once took a password only,
/// so a wallet `bud wallet passkey` had re-sealed could sign nothing.
fn open_key_entropy(
    key_file: &std::path::Path,
    password_file: Option<&std::path::Path>,
) -> Result<(WalletKey, zeroize::Zeroizing<[u8; 32]>), String> {
    budlum_core::wallet::open_key_file_with_entropy(key_file, password_file)
}

/// Sign `tx` with the wallet (its sender, nonce and chain id from the node)
/// and send it. A policy wallet signs version 9; a legacy key signs V5.
fn send_v5(
    rpc_url: &str,
    key: &WalletKey,
    tx: Transaction,
    nonce: Option<u64>,
) -> Result<(), String> {
    send_v5_hash(rpc_url, key, tx, nonce).map(|_| ())
}

/// As [`send_v5`], returning the transaction hash a receipt is asked by.
fn send_v5_hash(
    rpc_url: &str,
    key: &WalletKey,
    tx: Transaction,
    nonce: Option<u64>,
) -> Result<String, String> {
    send_v5_with(rpc_url, key, tx, nonce, None)
}

/// As [`send_v5_hash`], signed in `SESSION` mode under `session` when
/// given.
fn send_v5_with(
    rpc_url: &str,
    key: &WalletKey,
    mut tx: Transaction,
    nonce: Option<u64>,
    session: Option<u32>,
) -> Result<String, String> {
    let from = key.address();
    // Checked before anything is signed, so a wallet transfer is valid on the
    // network the operator named and nowhere else.
    let chain_id = node_chain_id(rpc_url)?;
    tx.from = from;
    tx.nonce = match nonce {
        Some(n) => n,
        None => {
            let nonce_value =
                rpc_call(rpc_url, "bud_getNonce", serde_json::json!([from.to_hex()]))?;
            parse_rpc_u64(&nonce_value, "bud_getNonce")?
        }
    };
    tx.chain_id = chain_id;
    if tx.fee == 0 {
        let resolved_fee = resolve_network_fee(rpc_url, None, Some(&tx))?;
        tx.fee = resolved_fee;
        tx.max_fee = resolved_fee;
    }
    // A wallet restored from its 24 words counts its leaves from zero.
    let policy = rpc_call(
        rpc_url,
        "bud_getAuthPolicy",
        serde_json::json!([format!("0x{}", from.to_hex())]),
    )?;
    key.catch_up(&budlum_core::wallet::handover::ListedDevices::from_json(
        &policy,
    )?)?;
    // Past leaf 900 of its tree the device hands itself over to the next
    // tree of its seed chain, signed with its own handover leaf: no root key.
    // It goes first, with the account's next nonce; an explicit nonce is the
    // caller's to place and is left alone.
    if nonce.is_none() {
        if let Some(change) = key.handover_change()? {
            let mut handover = Transaction::new_with_chain_id(
                from,
                Address::zero(),
                0,
                0,
                tx.nonce,
                Vec::new(),
                chain_id,
                change,
            );
            let fee = resolve_network_fee(rpc_url, None, Some(&handover))?;
            handover.fee = fee;
            handover.max_fee = fee;
            key.sign(&mut handover)?;
            println!(
                "device handover (the device key is nearly spent): {}",
                handover.hash
            );
            rpc_call_tx(rpc_url, "bud_sendRawTransaction", &handover)?;
            tx.nonce = tx
                .nonce
                .checked_add(1)
                .ok_or("the account nonce is exhausted")?;
        }
    }
    match session {
        Some(id) => key.sign_in_session(&mut tx, id)?,
        None => key.sign(&mut tx)?,
    }
    check_executes(rpc_url, &tx)?;
    println!(
        "tx hash (signed, version {}): {}",
        tx.signature_version, tx.hash
    );
    let r = rpc_call_tx(rpc_url, "bud_sendRawTransaction", &tx)?;
    match r.as_str() {
        Some(returned) => println!("sent \u{2713} - node tx hash: {}", shown_line(returned)),
        None => println!("sent \u{2713} - node response: {r}"),
    }
    Ok(tx.hash)
}

/// A header-only transaction of `tx_type` for `send_v5` to complete.
fn v5_template(tx_type: TransactionType, amount: u64, fee: Option<u64>) -> Transaction {
    Transaction::new_with_chain_id(
        Address::zero(),
        Address::zero(),
        amount,
        fee.unwrap_or(0),
        0,
        Vec::new(),
        0,
        tx_type,
    )
}

/// The cost a `bud_bnsPrepare*` answer quotes. Only the number is taken from
/// the node: the transaction itself is built here, so a node that answers
/// with a different transaction type, recipient or payload cannot get it
/// signed. Consensus refuses a wrong cost, so a lying node can make the
/// transaction fail but not redirect it.
fn quoted_cost(prepared: &serde_json::Value, method: &str) -> Result<u64, String> {
    prepared
        .get("cost")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| format!("{method} returned no cost"))
}

fn send_bns(
    rpc_url: &str,
    signer: &V5Signer,
    key: &WalletKey,
    tx_type: TransactionType,
    amount: u64,
    data: Vec<u8>,
) -> Result<(), String> {
    let mut tx = v5_template(tx_type, amount, signer.fee);
    tx.data = data;
    send_v5(rpc_url, key, tx, None)
}

/// Parse a batch `bud bns sell` file into `(name, price_atoms, duration)` rows.
fn parse_bns_sell_list(
    contents: &str,
    default_duration: u64,
) -> Result<Vec<(String, u64, u64)>, String> {
    let mut rows = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (idx, raw_line) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        let fields: Vec<&str> = trimmed
            .split(|c: char| c.is_ascii_whitespace() || c == ',')
            .filter(|part| !part.is_empty())
            .collect();
        if !(2..=3).contains(&fields.len()) {
            return Err(format!(
                "line {line_no}: expected `<name> <price_atoms> [duration]`, got `{trimmed}`"
            ));
        }
        let name = fields[0].to_string();
        if !budlum_core::bns::BnsRegistry::is_valid_name(&name) {
            return Err(format!(
                "line {line_no}: invalid BNS name `{name}` (expected <label>.bud with 3..=32 chars)"
            ));
        }
        if !seen.insert(name.clone()) {
            return Err(format!(
                "line {line_no}: duplicate name `{name}` in sell file"
            ));
        }
        let price_atoms = fields[1]
            .parse::<u64>()
            .map_err(|e| format!("line {line_no}: invalid price_atoms `{}`: {e}", fields[1]))?;
        if price_atoms == 0 {
            return Err(format!(
                "line {line_no}: price_atoms must be greater than zero"
            ));
        }
        let duration = match fields.get(2) {
            Some(raw_dur) => raw_dur
                .parse::<u64>()
                .map_err(|e| format!("line {line_no}: invalid duration `{raw_dur}`: {e}"))?,
            None => default_duration,
        };
        if duration == 0 {
            return Err(format!(
                "line {line_no}: duration must be greater than zero"
            ));
        }
        rows.push((name, price_atoms, duration));
    }
    if rows.is_empty() {
        return Err("sell file contains no offers".into());
    }
    Ok(rows)
}

fn run_bns_sell(
    rpc_url: &str,
    signer: &V5Signer,
    file: &std::path::Path,
    default_duration: u64,
    expires_at_epoch: u64,
) -> Result<(), String> {
    let contents = std::fs::read_to_string(file)
        .map_err(|e| format!("could not read {}: {e}", file.display()))?;
    let rows = parse_bns_sell_list(&contents, default_duration)?;
    let key = open_wallet(signer)?;
    let nonce_value = rpc_call(
        rpc_url,
        "bud_getNonce",
        serde_json::json!([key.address().to_hex()]),
    )?;
    let base_nonce = parse_rpc_u64(&nonce_value, "bud_getNonce")?;

    for (idx, (name, price_atoms, duration)) in rows.into_iter().enumerate() {
        let nonce = base_nonce
            .checked_add(u64::try_from(idx).map_err(|_| "batch size overflow".to_string())?)
            .ok_or_else(|| "nonce overflow in batch sell".to_string())?;
        let req = budlum_core::bns::CreateNameOffer {
            name: name.clone(),
            price_atoms,
            duration,
            kind: budlum_core::bns::OfferKind::Primary,
            expires_at_epoch,
        };
        let data = bincode::serialize(&req).map_err(|e| e.to_string())?;
        let mut tx = v5_template(TransactionType::BnsCreateOffer, 0, signer.fee);
        tx.data = data;
        send_v5(rpc_url, &key, tx, Some(nonce))?;
        println!("submitted Primary offer for {name} at {price_atoms} atoms (duration {duration})");
    }
    Ok(())
}

fn run_bns_create_offer(
    rpc_url: &str,
    signer: &V5Signer,
    name: &str,
    price_atoms: u64,
    duration: u64,
    kind: &str,
    expires_at_epoch: u64,
) -> Result<(), String> {
    let key = open_wallet(signer)?;
    let offer_kind = match kind {
        "Primary" | "primary" => budlum_core::bns::OfferKind::Primary,
        "Resale" | "resale" => budlum_core::bns::OfferKind::Resale,
        other => {
            return Err(format!(
                "invalid offer kind `{other}`: expected Primary or Resale"
            ))
        }
    };
    let _prepared = rpc_call(
        rpc_url,
        "bud_bnsPrepareCreateOffer",
        serde_json::json!([
            key.address().to_hex(),
            name,
            price_atoms,
            duration,
            kind,
            expires_at_epoch
        ]),
    )?;
    let req = budlum_core::bns::CreateNameOffer {
        name: name.to_string(),
        price_atoms,
        duration,
        kind: offer_kind,
        expires_at_epoch,
    };
    let data = bincode::serialize(&req).map_err(|e| e.to_string())?;
    send_bns(
        rpc_url,
        signer,
        &key,
        TransactionType::BnsCreateOffer,
        0,
        data,
    )
}

/// The price to sign for: the one the buyer named. An offer id says nothing
/// about its price, so a node could show a cheap offer and quote a dear one.
fn agreed_price(prepared: &serde_json::Value, offer_id: u64, agreed: u64) -> Result<u64, String> {
    let asked = prepared
        .get("price_atoms")
        .and_then(serde_json::Value::as_u64)
        .ok_or("bud_bnsPrepareBuyName returned no price_atoms")?;
    if asked != agreed {
        return Err(format!(
            "offer {offer_id} costs {asked} atoms, not the {agreed} of --price-atoms: nothing signed"
        ));
    }
    Ok(agreed)
}

fn run_bns_buy(
    rpc_url: &str,
    signer: &V5Signer,
    offer_id: u64,
    price_atoms: u64,
) -> Result<(), String> {
    let key = open_wallet(signer)?;
    let prepared = rpc_call(
        rpc_url,
        "bud_bnsPrepareBuyName",
        serde_json::json!([key.address().to_hex(), offer_id]),
    )?;
    let price_atoms = agreed_price(&prepared, offer_id, price_atoms)?;
    let data = bincode::serialize(&offer_id).map_err(|e| e.to_string())?;
    send_bns(
        rpc_url,
        signer,
        &key,
        TransactionType::BnsBuyName,
        price_atoms,
        data,
    )
}

fn run_bns_cancel_offer(rpc_url: &str, signer: &V5Signer, offer_id: u64) -> Result<(), String> {
    let key = open_wallet(signer)?;
    let _prepared = rpc_call(
        rpc_url,
        "bud_bnsPrepareCancelOffer",
        serde_json::json!([key.address().to_hex(), offer_id]),
    )?;
    let data = bincode::serialize(&offer_id).map_err(|e| e.to_string())?;
    send_bns(
        rpc_url,
        signer,
        &key,
        TransactionType::BnsCancelOffer,
        0,
        data,
    )
}

fn run_bns_renew(
    rpc_url: &str,
    signer: &V5Signer,
    name: &str,
    duration: u64,
) -> Result<(), String> {
    let key = open_wallet(signer)?;
    let prepared = rpc_call(
        rpc_url,
        "bud_bnsPrepareRenew",
        serde_json::json!([name, key.address().to_hex(), duration]),
    )?;
    let cost = quoted_cost(&prepared, "bud_bnsPrepareRenew")?;
    println!("renewal of {name} for {duration} epochs: {cost} atoms");
    let data = bincode::serialize(&(name.to_string(), duration)).map_err(|e| e.to_string())?;
    send_bns(rpc_url, signer, &key, TransactionType::BnsRenew, cost, data)
}

fn run_bns_transfer(
    rpc_url: &str,
    signer: &V5Signer,
    name: &str,
    new_owner: &str,
) -> Result<(), String> {
    let key = open_wallet(signer)?;
    let new_owner = parse_address(new_owner.strip_prefix("0x").unwrap_or(new_owner))?;
    if new_owner == Address::zero() {
        return Err("the new owner cannot be the zero address".into());
    }
    let data = bincode::serialize(&(name.to_string(), new_owner)).map_err(|e| e.to_string())?;
    send_bns(rpc_url, signer, &key, TransactionType::BnsTransfer, 0, data)
}

fn run_bns_set_address(
    rpc_url: &str,
    signer: &V5Signer,
    name: &str,
    address: Option<&str>,
    clear: bool,
    domain_id: Option<u32>,
) -> Result<(), String> {
    if clear && address.is_some() {
        return Err("pass either --address or --clear, not both".into());
    }
    if !clear && address.is_none() {
        return Err("either --address <hex> or --clear is required".into());
    }
    let key = open_wallet(signer)?;
    let target = match address {
        Some(raw) => {
            let parsed = parse_address(raw.strip_prefix("0x").unwrap_or(raw))?;
            if parsed == Address::zero() {
                return Err("target address cannot be the zero address".into());
            }
            Some(parsed)
        }
        None => None,
    };
    let effective_domain = if target.is_some() { domain_id } else { None };
    let _prepared = rpc_call(
        rpc_url,
        "bud_bnsPrepareSetAddress",
        serde_json::json!([
            name,
            key.address().to_hex(),
            target.map(|a| a.to_hex()),
            effective_domain,
        ]),
    )?;
    let data = bincode::serialize(&(name.to_string(), target, effective_domain))
        .map_err(|e| e.to_string())?;
    send_bns(
        rpc_url,
        signer,
        &key,
        TransactionType::BnsSetAddress,
        0,
        data,
    )
}

fn run_bns_set_primary(
    rpc_url: &str,
    signer: &V5Signer,
    name: Option<&str>,
    clear: bool,
) -> Result<(), String> {
    if clear && name.is_some() {
        return Err("pass either --name or --clear, not both".into());
    }
    if !clear && name.is_none() {
        return Err("either --name <label.bud> or --clear is required".into());
    }
    let key = open_wallet(signer)?;
    let primary = name.map(str::to_string);
    let _prepared = rpc_call(
        rpc_url,
        "bud_bnsPrepareSetPrimaryName",
        serde_json::json!([key.address().to_hex(), primary]),
    )?;
    let data = bincode::serialize(&primary).map_err(|e| e.to_string())?;
    send_bns(
        rpc_url,
        signer,
        &key,
        TransactionType::BnsSetPrimary,
        0,
        data,
    )
}

fn run_bns_reverse(rpc_url: &str, address: &str) -> Result<(), String> {
    let ans = rpc_call(
        rpc_url,
        "bud_bnsReverseResolve",
        serde_json::json!([address]),
    )?;
    match ans.as_str() {
        Some(name) => println!("{}", shown_line(name)),
        None => println!("null"),
    }
    Ok(())
}

fn run_bns_set_record(
    rpc_url: &str,
    signer: &V5Signer,
    name: &str,
    record_key: &str,
    value: Option<&str>,
    delete: bool,
) -> Result<(), String> {
    if delete && value.is_some() {
        return Err("pass either --value or --delete, not both".into());
    }
    if !delete && value.is_none() {
        return Err("either --value <text> or --delete is required".into());
    }
    let key = open_wallet(signer)?;
    let mut updates = std::collections::BTreeMap::new();
    updates.insert(record_key.to_string(), value.map(str::to_string));
    let _prepared = rpc_call(
        rpc_url,
        "bud_bnsPrepareSetRecords",
        serde_json::json!([name, key.address().to_hex(), updates]),
    )?;
    let data = bincode::serialize(&(name.to_string(), updates)).map_err(|e| e.to_string())?;
    send_bns(
        rpc_url,
        signer,
        &key,
        TransactionType::BnsSetRecords,
        0,
        data,
    )
}

fn run_bns_get_records(rpc_url: &str, name: &str) -> Result<(), String> {
    let ans = rpc_call(rpc_url, "bud_bnsGetRecords", serde_json::json!([name]))?;
    println!("{}", shown_json(&ans));
    Ok(())
}

/// The text records of a live `.bud` name, as the node answers them.
fn bns_records(
    rpc_url: &str,
    name: &str,
) -> Result<std::collections::BTreeMap<String, String>, String> {
    let ans = rpc_call(rpc_url, "bud_bnsGetRecords", serde_json::json!([name]))?;
    records_of_answer(name, &ans)
}

/// The records in a `bud_bnsGetRecords` answer. `dns-bind` writes back what it
/// read here with one domain added, so an answer that says nothing about the
/// name is an error: read as "no records", it would erase the other domains.
fn records_of_answer(
    name: &str,
    ans: &serde_json::Value,
) -> Result<std::collections::BTreeMap<String, String>, String> {
    if ans.is_null() {
        return Err(format!("{name} is not a live name on this chain"));
    }
    let rows = ans
        .get("records")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| format!("the node answers no records of {name}: {ans}"))?;
    rows.iter()
        .map(|(key, value)| {
            let value = value
                .as_str()
                .ok_or_else(|| format!("the node answers record {key:?} of {name} as no text"))?;
            Ok((key.clone(), value.to_string()))
        })
        .collect()
}

/// `bud bns dns-bind`: the BNS half of a DNS binding, and the TXT record
/// for the other half.
fn run_bns_dns_bind(
    rpc_url: &str,
    signer: &V5Signer,
    name: &str,
    domain: &str,
) -> Result<(), String> {
    use budlum_core::bns::dns_bind;
    let txt_name = dns_bind::txt_name(domain).map_err(|e| e.to_string())?;
    let txt_value = dns_bind::txt_value(name).map_err(|e| e.to_string())?;
    let records = bns_records(rpc_url, name)?;
    let value = dns_bind::record_with(
        records.get(dns_bind::RECORD_KEY).map(String::as_str),
        domain,
    )
    .map_err(|e| e.to_string())?;
    run_bns_set_record(
        rpc_url,
        signer,
        name,
        dns_bind::RECORD_KEY,
        Some(&value),
        false,
    )?;
    println!("Publish this record in the domain's zone to complete the binding:");
    println!("  {txt_name}. TXT \"{txt_value}\"");
    println!("Then check it with: bud bns dns-check --domain {domain}");
    Ok(())
}

/// `bud bns dns-check`: both halves of a DNS binding.
fn run_bns_dns_check(
    rpc_url: &str,
    domain: &str,
    name: Option<&str>,
    doh_url: &str,
) -> Result<(), String> {
    use budlum_core::bns::dns_bind;
    let txt_name = dns_bind::txt_name(domain).map_err(|e| e.to_string())?;
    budlum_core::crypto::tls::install_default_provider();
    let answer: serde_json::Value = tokio::runtime::Runtime::new()
        .map_err(|e| format!("tokio runtime: {e}"))?
        .block_on(async {
            let client = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(15))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| format!("HTTP client: {e}"))?;
            let response = client
                .get(doh_url)
                .query(&[("name", txt_name.as_str()), ("type", "TXT")])
                .header("accept", "application/dns-json")
                .send()
                .await
                .map_err(|e| format!("{doh_url}: {e}"))?;
            if !response.status().is_success() {
                return Err(format!("{doh_url} answered HTTP {}", response.status()));
            }
            response
                .json::<serde_json::Value>()
                .await
                .map_err(|e| format!("{doh_url}: {e}"))
        })?;
    let (txt, validated) = dns_bind::txt_from_doh_json(&answer);
    let named = dns_bind::names_in_txt(&txt);
    let name = match name {
        Some(name) => name.to_string(),
        None => named
            .first()
            .cloned()
            .ok_or_else(|| dns_bind::DnsBindError::NoTxtRecord.to_string())?,
    };
    let records = bns_records(rpc_url, &name)?;
    dns_bind::check(domain, &txt, &name, &records).map_err(|e| e.to_string())?;
    println!(
        "{domain} is bound to {name} (DNS answer {}; BNS record read from {rpc_url})",
        if validated {
            "DNSSEC-validated by the resolver"
        } else {
            "not DNSSEC-validated"
        }
    );
    Ok(())
}

fn run_bns_set_subdomain(
    rpc_url: &str,
    signer: &V5Signer,
    parent: &str,
    sub: &str,
    target: &str,
) -> Result<(), String> {
    let key = open_wallet(signer)?;
    let target_addr = Address::from_hex(target.strip_prefix("0x").unwrap_or(target))?;
    if target_addr == Address::zero() {
        return Err("subdomain target cannot be the zero address".into());
    }
    let _prepared = rpc_call(
        rpc_url,
        "bud_bnsPrepareRegisterSubdomain",
        serde_json::json!([parent, sub, target_addr.to_hex()]),
    )?;
    let data = bincode::serialize(&(parent.to_string(), sub.to_string(), target_addr))
        .map_err(|e| e.to_string())?;
    send_bns(
        rpc_url,
        signer,
        &key,
        TransactionType::BnsRegisterSubdomain,
        0,
        data,
    )
}

fn run_bns_set_subdomain_content(
    rpc_url: &str,
    signer: &V5Signer,
    parent: &str,
    sub: &str,
    content: &ContentArgs,
) -> Result<(), String> {
    let content = content.to_content_ref()?;
    let key = open_wallet(signer)?;
    // The node refuses a malformed request here, before anything is signed.
    let _prepared = rpc_call(
        rpc_url,
        "bud_bnsPrepareSetSubdomainContent",
        serde_json::json!([
            parent,
            sub,
            key.address().to_hex(),
            content
                .as_ref()
                .map(budlum_core::bns::types::content_ref_to_json)
        ]),
    )?;
    let data = bincode::serialize(&(parent.to_string(), sub.to_string(), content))
        .map_err(|e| e.to_string())?;
    send_bns(
        rpc_url,
        signer,
        &key,
        TransactionType::BnsSetSubdomainContent,
        0,
        data,
    )
}

fn run_bns_remove_subdomain(
    rpc_url: &str,
    signer: &V5Signer,
    parent: &str,
    sub: &str,
) -> Result<(), String> {
    let key = open_wallet(signer)?;
    let _prepared = rpc_call(
        rpc_url,
        "bud_bnsPrepareRemoveSubdomain",
        serde_json::json!([parent, sub, key.address().to_hex()]),
    )?;
    let data =
        bincode::serialize(&(parent.to_string(), sub.to_string())).map_err(|e| e.to_string())?;
    send_bns(
        rpc_url,
        signer,
        &key,
        TransactionType::BnsRemoveSubdomain,
        0,
        data,
    )
}

fn run_bns_list_subdomains(rpc_url: &str, parent: &str) -> Result<(), String> {
    let ans = rpc_call(
        rpc_url,
        "bud_bnsListSubdomains",
        serde_json::json!([parent]),
    )?;
    println!("{}", shown_json(&ans));
    Ok(())
}

fn run_bns_set_content(
    rpc_url: &str,
    signer: &V5Signer,
    name: &str,
    content: &ContentArgs,
) -> Result<(), String> {
    let content = content.to_content_ref()?;
    let key = open_wallet(signer)?;
    // The node refuses a malformed request here, before anything is signed.
    let _prepared = rpc_call(
        rpc_url,
        "bud_bnsPrepareSetContent",
        serde_json::json!([
            name,
            key.address().to_hex(),
            content
                .as_ref()
                .map(budlum_core::bns::types::content_ref_to_json)
        ]),
    )?;
    let data = bincode::serialize(&(name.to_string(), content)).map_err(|e| e.to_string())?;
    send_bns(
        rpc_url,
        signer,
        &key,
        TransactionType::BnsSetContent,
        0,
        data,
    )
}

fn run_bns_get_content(rpc_url: &str, name: &str) -> Result<(), String> {
    let ans = rpc_call(rpc_url, "bud_bnsResolveContent", serde_json::json!([name]))?;
    println!("{}", shown_json(&ans));
    Ok(())
}

fn run_bns_list_by_owner(rpc_url: &str, owner: &str) -> Result<(), String> {
    let ans = rpc_call(
        rpc_url,
        "bud_bnsListNamesByOwner",
        serde_json::json!([owner]),
    )?;
    println!("{}", shown_json(&ans));
    Ok(())
}

fn run_bns_proof(rpc_url: &str, name: &str) -> Result<(), String> {
    let ans = rpc_call(rpc_url, "bud_bnsGetProof", serde_json::json!([name]))?;
    println!("{}", shown_json(&ans));
    Ok(())
}

fn decode_hex32_field(val: &serde_json::Value, field: &str) -> Result<[u8; 32], String> {
    let raw = val
        .as_str()
        .ok_or_else(|| format!("missing or non-string `{field}` in BNS proof JSON"))?;
    let clean = raw.strip_prefix("0x").unwrap_or(raw);
    let bytes = hex::decode(clean).map_err(|e| format!("invalid `{field}` hex: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!("`{field}` must be 32 bytes, got {}", bytes.len()));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn parse_merkle_branch_json(
    val: &serde_json::Value,
) -> Result<budlum_core::bns::types::BnsMerkleBranch, String> {
    let name = val
        .get("name")
        .and_then(serde_json::Value::as_str)
        .ok_or("missing branch.name")?
        .to_string();
    let owner = Address::from(decode_hex32_field(
        val.get("owner").ok_or("missing branch.owner")?,
        "branch.owner",
    )?);
    let address = match val.get("address") {
        Some(v) if !v.is_null() => Some(Address::from(decode_hex32_field(v, "branch.address")?)),
        _ => None,
    };
    let expires_at = val
        .get("expires_at")
        .and_then(serde_json::Value::as_u64)
        .ok_or("missing branch.expires_at")?;
    let content = match val.get("content") {
        Some(v) if !v.is_null() => Some(
            budlum_core::bns::types::content_ref_from_json(v)
                .map_err(|e| format!("branch.content: {e}"))?,
        ),
        _ => None,
    };
    let storage_root = match val.get("storage_root") {
        Some(v) if !v.is_null() => Some(decode_hex32_field(v, "branch.storage_root")?),
        _ => None,
    };
    let extras_digest = decode_hex32_field(
        val.get("extras_digest")
            .ok_or("missing branch.extras_digest")?,
        "branch.extras_digest",
    )?;
    let leaf = decode_hex32_field(val.get("leaf").ok_or("missing branch.leaf")?, "branch.leaf")?;
    let siblings_arr = val
        .get("siblings")
        .and_then(serde_json::Value::as_array)
        .ok_or("missing branch.siblings")?;
    let mut siblings = Vec::with_capacity(siblings_arr.len());
    for s in siblings_arr {
        siblings.push(decode_hex32_field(s, "branch.siblings[]")?);
    }
    // The extras pre-image is what binds `address`, the records, the
    // subdomains and the B.U.D. reference to `extras_digest`. Dropping it
    // here would make the client's own verification refuse a branch the
    // registry correctly produced, so it is read when present and left `None`
    // when the node does not disclose it.
    let extras = match val.get("extras") {
        Some(v) if !v.is_null() => Some(parse_branch_extras_json(v)?),
        _ => None,
    };
    Ok(budlum_core::bns::types::BnsMerkleBranch {
        name,
        owner,
        address,
        expires_at,
        content,
        storage_root,
        extras_digest,
        leaf,
        siblings,
        extras,
    })
}

fn parse_branch_extras_json(
    val: &serde_json::Value,
) -> Result<budlum_core::bns::types::BnsBranchExtras, String> {
    let address = match val.get("address") {
        Some(v) if !v.is_null() => Some(Address::from(decode_hex32_field(v, "extras.address")?)),
        _ => None,
    };
    let mut subdomains = std::collections::BTreeMap::new();
    if let Some(map) = val.get("subdomains").and_then(serde_json::Value::as_object) {
        for (label, sub) in map {
            subdomains.insert(
                label.clone(),
                budlum_core::bns::types::SubdomainRecord::from_json(sub)
                    .map_err(|e| format!("extras.subdomains.{label}: {e}"))?,
            );
        }
    }
    let mut records = std::collections::BTreeMap::new();
    if let Some(map) = val.get("records").and_then(serde_json::Value::as_object) {
        for (key, value) in map {
            let text = value
                .as_str()
                .ok_or_else(|| format!("non-string value for extras.records.{key}"))?;
            records.insert(key.clone(), text.to_string());
        }
    }
    Ok(budlum_core::bns::types::BnsBranchExtras {
        address,
        consensus_domain_id: val
            .get("consensus_domain_id")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok()),
        storage_domain_id: val
            .get("storage_domain_id")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok()),
        storage_root_height: val
            .get("storage_root_height")
            .and_then(serde_json::Value::as_u64),
        subdomains,
        records,
    })
}

fn is_valid_resolvable_bud_fqdn(name: &str) -> bool {
    if budlum_core::bns::BnsRegistry::is_valid_name(name) {
        return true;
    }
    let Some(stem) = name.strip_suffix(".bud") else {
        return false;
    };
    let Some((sub, parent_label)) = stem.split_once('.') else {
        return false;
    };
    !parent_label.contains('.')
        && budlum_core::bns::BnsRegistry::is_valid_sub_label(sub)
        && budlum_core::bns::BnsRegistry::is_valid_name(&format!("{parent_label}.bud"))
}

fn parse_and_verify_bns_proof_json(
    proof_json: &serde_json::Value,
    expected_name: &str,
    anchor: &BnsHeaderAnchor,
) -> Result<(budlum_core::bns::types::BnsStateProof, Option<Address>), String> {
    let name = proof_json
        .get("name")
        .and_then(serde_json::Value::as_str)
        .ok_or("missing proof.name")?
        .to_string();
    if name != expected_name {
        return Err(format!(
            "BNS proof name mismatch: expected `{expected_name}`, got `{name}`"
        ));
    }
    let included = proof_json
        .get("included")
        .and_then(serde_json::Value::as_bool)
        .ok_or("missing proof.included")?;
    let epoch = proof_json
        .get("epoch")
        .and_then(serde_json::Value::as_u64)
        .ok_or("missing proof.epoch")?;
    let names_count = proof_json
        .get("names_count")
        .and_then(serde_json::Value::as_u64)
        .ok_or("missing proof.names_count")?;
    let bns_root = decode_hex32_field(
        proof_json.get("bns_root").ok_or("missing proof.bns_root")?,
        "proof.bns_root",
    )?;
    if bns_root != anchor.bns_root {
        return Err(format!(
            "BNS proof root mismatch: expected trusted 0x{}, got 0x{}",
            hex::encode(anchor.bns_root),
            hex::encode(bns_root)
        ));
    }
    if epoch != anchor.epoch {
        return Err(format!(
            "BNS proof epoch mismatch: expected trusted epoch {}, got {epoch}",
            anchor.epoch
        ));
    }
    let meta_digest = decode_hex32_field(
        proof_json
            .get("meta_digest")
            .ok_or("missing proof.meta_digest")?,
        "proof.meta_digest",
    )?;
    let parse_opt_branch =
        |key: &str| -> Result<Option<budlum_core::bns::types::BnsMerkleBranch>, String> {
            match proof_json.get(key) {
                Some(v) if !v.is_null() => Ok(Some(parse_merkle_branch_json(v)?)),
                _ => Ok(None),
            }
        };
    let proof = budlum_core::bns::types::BnsStateProof {
        name,
        included,
        bns_root,
        meta_digest,
        names_count,
        epoch,
        entry: parse_opt_branch("entry")?,
        absence: match proof_json.get("absence") {
            Some(v) if !v.is_null() => Some(budlum_core::bns::types::absence_from_json(v)?),
            _ => None,
        },
    };
    // Verify strictly against the caller-supplied trusted header anchor, never
    // against root/epoch fields copied out of the untrusted RPC payload.
    let verified_leaf =
        budlum_core::bns::BnsRegistry::verify_state_proof(&proof, &anchor.bns_root, anchor.epoch)?;
    let owner = verified_leaf.map(|b| b.owner);
    Ok((proof, owner))
}

fn resolve_bud_recipient_verified(rpc_url: &str, name: &str) -> Result<Address, String> {
    if !is_valid_resolvable_bud_fqdn(name) {
        return Err(format!(
            "invalid .bud recipient `{name}`: expected <label>.bud or <sub>.<label>.bud"
        ));
    }
    let anchor = trusted_bns_anchor()?;
    let parent = if budlum_core::bns::BnsRegistry::is_valid_name(name) {
        name.to_string()
    } else {
        let (_, p) = name
            .rsplit_once('.')
            .and_then(|(stem, _)| {
                stem.split_once('.')
                    .map(|(_, label)| ("", format!("{label}.bud")))
            })
            .ok_or_else(|| format!("invalid subdomain recipient `{name}`"))?;
        p
    };
    let proof_json = rpc_call(rpc_url, "bud_bnsGetProof", serde_json::json!([parent]))?;
    let (proof, verified_owner) = parse_and_verify_bns_proof_json(&proof_json, &parent, &anchor)?;
    let owner = verified_owner
        .ok_or_else(|| format!("`{parent}` is not registered in verified BNS state"))?;
    let addr = recipient_from_verified_proof(&proof, owner, name, &parent)?;
    if addr == Address::zero() {
        return Err("resolved BNS recipient cannot be the zero address".into());
    }
    Ok(addr)
}

/// The address `name` pays, read from the proof that was just verified.
///
/// The target comes from the extras the leaf commits to, never from a
/// second, unproven answer: a node that proved the record honestly could
/// still name any address in a plain `bud_bnsResolve` reply. A name with an
/// empty address record resolves to its owner; a subdomain resolves to its
/// own address or to nothing.
fn recipient_from_verified_proof(
    proof: &budlum_core::bns::types::BnsStateProof,
    owner: Address,
    name: &str,
    parent: &str,
) -> Result<Address, String> {
    let extras = proof
        .entry
        .as_ref()
        .and_then(|branch| branch.extras.as_ref())
        .ok_or_else(|| {
            format!("the proof of `{parent}` discloses no extras, so no address is bound")
        })?;
    if name == parent {
        return Ok(extras.address.unwrap_or(owner));
    }
    let label = name
        .strip_suffix(parent)
        .and_then(|head| head.strip_suffix('.'))
        .ok_or_else(|| format!("invalid subdomain recipient `{name}`"))?;
    extras
        .subdomains
        .get(label)
        .and_then(|sub| sub.address)
        .ok_or_else(|| format!("`{name}` has no active forwarding target address"))
}

fn run_bns_resolve(rpc_url: &str, name: &str, verify_proof: bool) -> Result<(), String> {
    if !is_valid_resolvable_bud_fqdn(name) {
        return Err(format!(
            "invalid BNS name `{name}`: expected <label>.bud or <sub>.<label>.bud"
        ));
    }
    if verify_proof {
        let addr = resolve_bud_recipient_verified(rpc_url, name)?;
        println!("0x{}", addr.to_hex());
        return Ok(());
    }
    let ans = rpc_call(rpc_url, "bud_bnsResolve", serde_json::json!([name]))?;
    match ans.as_str() {
        Some(addr) => println!("{}", shown_line(addr)),
        None => println!("null"),
    }
    Ok(())
}

fn parse_hex_bytes32(value: &str, field: &str) -> Result<[u8; 32], String> {
    let trimmed = value.strip_prefix("0x").unwrap_or(value);
    let raw = hex::decode(trimmed).map_err(|e| format!("invalid hex in {field}: {e}"))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| format!("{field} must be 32 bytes (64 hex chars)"))?;
    Ok(arr)
}

fn verify_certificate_rpc_response(
    resp: &serde_json::Value,
) -> Result<budlum_core::consensus::universal_finality::GlobalFinalityCertificate, String> {
    let cert: budlum_core::consensus::universal_finality::GlobalFinalityCertificate =
        serde_json::from_value(
            resp.get("certificate")
                .cloned()
                .ok_or_else(|| "RPC response missing `certificate`".to_string())?,
        )
        .map_err(|e| format!("failed to decode GlobalFinalityCertificate: {e}"))?;
    cert.verify_integrity()
        .map_err(|e| format!("certificate integrity verification failed: {e:?}"))?;
    if let Some(hex_digest) = resp.get("certificateDigest").and_then(|v| v.as_str()) {
        let claimed = parse_hex_bytes32(hex_digest, "certificateDigest")?;
        if claimed != cert.certificate_digest {
            return Err(
                "RPC `certificateDigest` conflicts with recomputed certificate digest".to_string(),
            );
        }
    }
    Ok(cert)
}

/// Read the node's CRQC alarm state before the route gate runs.
///
/// The quantum posture of a route is a fact about the chain the certificate
/// came from, and the CLI has no sentry of its own. The one thing it can do
/// honestly is ask the node whether its alarm is active, and refuse unless
/// the answer is an explicit `false`: a node that does not answer the
/// question has not said "no".
fn read_crqc_alarm_active(rpc_url: &str) -> Result<bool, String> {
    let health = rpc_call(rpc_url, "bud_getDomainHealth", serde_json::json!([null]))?;
    health
        .get("crqcAlarmActive")
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| {
            "the node's `bud_getDomainHealth` response has no boolean `crqcAlarmActive`; \
             the route's quantum posture cannot be read, refusing"
                .to_string()
        })
}

/// Operator-supplied finality anchor (`--trusted-finality-digest` +
/// `--trusted-finality-checkpoint`), obtained out-of-band from a source the
/// operator already trusts: an own node, a light client, a pinned header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FinalityAnchor {
    digest: [u8; 32],
    checkpoint: u64,
}

/// Resolve the finality anchor before any RPC traffic. Both values are
/// required: `GlobalFinalityCertificate::verify_integrity` only recomposes the
/// certificate from its own rows, so without an independent anchor every
/// "verified" field would be a statement the RPC node makes about itself.
fn require_finality_anchor(
    digest_hex: Option<&str>,
    checkpoint: Option<u64>,
) -> Result<FinalityAnchor, String> {
    match (digest_hex, checkpoint) {
        (Some(raw), Some(checkpoint)) => Ok(FinalityAnchor {
            digest: parse_hex32_str(raw, "--trusted-finality-digest")?,
            checkpoint,
        }),
        (Some(_), None) | (None, Some(_)) => Err(
            "--trusted-finality-digest and --trusted-finality-checkpoint must be provided together"
                .to_string(),
        ),
        (None, None) => Err(
            "--trusted-finality-digest <hex32> and --trusted-finality-checkpoint <height> are \
             required to verify finality: a certificate checked only against itself lets a \
             hostile RPC node compose a self-consistent forgery and report any route as \
             admitting cross-domain value"
                .to_string(),
        ),
    }
}

/// Bind a fetched certificate to the operator's anchor: the checkpoint first
/// (a stale or forked height gets the more specific error), then the digest.
fn check_certificate_against_anchor(
    cert: &budlum_core::consensus::universal_finality::GlobalFinalityCertificate,
    anchor: &FinalityAnchor,
) -> Result<(), String> {
    if cert.checkpoint_height != anchor.checkpoint {
        return Err(format!(
            "--trusted-finality-checkpoint {} conflicts with certificate checkpoint_height {}",
            anchor.checkpoint, cert.checkpoint_height
        ));
    }
    if cert.certificate_digest != anchor.digest {
        return Err("--trusted-finality-digest does not match certificate digest".to_string());
    }
    Ok(())
}

fn run_finality_show(
    rpc_url: &str,
    checkpoint: Option<u64>,
    domain: Option<u32>,
    trusted_digest: Option<&str>,
    trusted_checkpoint: Option<u64>,
) -> Result<(), String> {
    // Anchor first: refuse before any RPC traffic when the operator has not
    // supplied an independent commitment to compare the certificate with.
    let anchor = require_finality_anchor(trusted_digest, trusted_checkpoint)?;
    // hxIP: the certificate is the single local source of truth; every field
    // below is derived from it, never copied from the RPC reply.
    let resp = rpc_call(
        rpc_url,
        "bud_getFinalityCertificate",
        serde_json::json!([checkpoint.unwrap_or(anchor.checkpoint)]),
    )?;
    let cert = verify_certificate_rpc_response(&resp)?;

    if let Some(cp) = checkpoint {
        if cp != cert.checkpoint_height {
            return Err(format!(
                "--checkpoint {} conflicts with certificate checkpoint_height {}",
                cp, cert.checkpoint_height
            ));
        }
    }
    check_certificate_against_anchor(&cert, &anchor)?;

    let summary = if let Some(domain_id) = domain {
        // hxIP: inclusion proof verified against cert.bucket_root(proof.bucket),
        // not against an RPC-supplied bucket root.
        let proof = cert.prove_domain(domain_id).ok_or_else(|| {
            format!("domain {domain_id} is not present in the finality certificate")
        })?;
        if !proof.verify(&cert.bucket_root(proof.bucket)) {
            return Err(
                "domain finality Merkle inclusion proof failed local verification against certificate bucket root"
                    .to_string(),
            );
        }

        // hxIS: derive admitsCrossDomainValue and safeValueOutflowCeilingAtoms locally.
        let established = matches!(
            proof.entry.verdict,
            budlum_core::consensus::universal_finality::FinalityVerdict::Established
        );
        let econ = budlum_core::consensus::universal_finality::EconomicSecurityBound::derive(
            &proof.entry.guarantee,
            proof.entry.bond_atoms,
            proof.entry.bond_atoms,
        );
        let admits_value = established && proof.entry.guarantee.admits_cross_domain_value();
        let safe_ceiling = if admits_value {
            econ.safe_value_outflow_ceiling_atoms
        } else {
            0
        };

        serde_json::json!({
            "domainId": domain_id,
            "checkpointHeight": cert.checkpoint_height,
            "certificateDigest": format!("0x{}", hex::encode(cert.certificate_digest)),
            "bucket": proof.bucket,
            "bucketRoot": format!("0x{}", hex::encode(cert.bucket_root(proof.bucket))),
            "rowDigest": format!("0x{}", hex::encode(proof.entry.row_digest())),
            "height": proof.entry.height,
            "verdict": proof.entry.verdict,
            "guaranteeLabel": proof.entry.guarantee.label(),
            "admitsCrossDomainValue": admits_value,
            "safeValueOutflowCeilingAtoms": safe_ceiling.to_string(),
            "proofVerified": true,
        })
    } else {
        // hxIU: derive domainLabels from cert.{established,pending,refuted}, not RPC.
        let domain_labels: Vec<serde_json::Value> = cert
            .established
            .iter()
            .map(|row| ("established", row))
            .chain(cert.pending.iter().map(|row| ("pending", row)))
            .chain(cert.refuted.iter().map(|row| ("refuted", row)))
            .map(|(bucket, row)| {
                serde_json::json!({
                    "domainId": row.domain_id,
                    "bucket": bucket,
                    "height": row.height,
                    "guaranteeLabel": row.guarantee.label(),
                    "rowDigest": format!("0x{}", hex::encode(row.row_digest())),
                })
            })
            .collect();

        serde_json::json!({
            "checkpointHeight": cert.checkpoint_height,
            "certificateDigest": format!("0x{}", hex::encode(cert.certificate_digest)),
            "establishedCount": cert.established_count,
            "pendingCount": cert.pending_count,
            "refutedCount": cert.refuted_count,
            "establishedRoot": format!("0x{}", hex::encode(cert.established_root)),
            "pendingRoot": format!("0x{}", hex::encode(cert.pending_root)),
            "refutedRoot": format!("0x{}", hex::encode(cert.refuted_root)),
            "guaranteeLabel": cert.guarantee.map(|g| g.label()),
            "domainLabels": domain_labels,
            "integrityVerified": true,
        })
    };

    println!("{}", shown_json(&summary));
    Ok(())
}

fn run_finality_route(
    rpc_url: &str,
    source: u32,
    target: u32,
    trusted_digest: Option<&str>,
    trusted_checkpoint: Option<u64>,
) -> Result<(), String> {
    // Anchor first: refuse before any RPC traffic (see `require_finality_anchor`).
    let anchor = require_finality_anchor(trusted_digest, trusted_checkpoint)?;
    // hxIW / hxIP: the certificate is the single local source of truth.
    let resp = rpc_call(
        rpc_url,
        "bud_getFinalityCertificate",
        serde_json::json!([anchor.checkpoint]),
    )?;
    let cert = verify_certificate_rpc_response(&resp)?;
    check_certificate_against_anchor(&cert, &anchor)?;

    // The gate's quantum posture check reads a sentry, and the CLI has none.
    // Ask the node for the one fact that decides whether that check can say
    // anything: an active alarm means the posture question is live, and only
    // the node's sentry can answer it for a route. Refuse there; never
    // invent an answer.
    if read_crqc_alarm_active(rpc_url)? {
        return Err(
            "the node reports an active CRQC alarm: the route's quantum posture is decided \
             by the node (bud_getRouteFinality), not by this client"
                .to_string(),
        );
    }

    let src = cert.prove_domain(source).ok_or_else(|| {
        format!("source domain {source} is not present in the finality certificate")
    })?;
    let dst = cert.prove_domain(target).ok_or_else(|| {
        format!("target domain {target} is not present in the finality certificate")
    })?;

    // hxIP: same-cert inclusion proof via cert.bucket_root(proof.bucket).
    if !src.verify(&cert.bucket_root(src.bucket)) {
        return Err("source domain finality Merkle proof failed local verification".to_string());
    }
    if !dst.verify(&cert.bucket_root(dst.bucket)) {
        return Err("target domain finality Merkle proof failed local verification".to_string());
    }

    // hxIW: compute all route values locally from the certificate.
    let hub = budlum_core::consensus::universal_finality::FinalityGuarantee::settlement_hub();
    let composed_guarantee = src.entry.guarantee.meet(&hub).meet(&dst.entry.guarantee);

    let gate_result: Result<
        budlum_core::settlement::finality_gate::ValueGateVerdict,
        budlum_core::settlement::finality_gate::ValueGateRefusal,
    > = budlum_core::settlement::finality_gate::check_certificate_value_gate(
        &cert,
        // The CLI has no sentry of its own. A fresh sentry is the no-alarm
        // state, which is exactly what the node just reported: without an
        // alarm the posture check inside the gate asks nothing, so this
        // answer equals the node's for every route the node admits, and the
        // alarm case was refused above instead of being guessed.
        &budlum_core::cross_domain::external::sentry::ConsensusSentry::new(),
        budlum_core::settlement::finality_gate::ValueGate::UniversalPayment,
        source,
        Some(target),
        budlum_core::consensus::universal_finality::FinalityBinds::EVENT_ROOT,
    );

    let (admits_value, refusal_reason, safe_ceiling) = match gate_result {
        Ok(verdict) => (true, None, verdict.safe_value_outflow_ceiling_atoms),
        Err(refusal) => (false, Some(refusal.to_string()), 0),
    };

    let summary = serde_json::json!({
        "checkpointHeight": cert.checkpoint_height,
        "certificateDigest": format!("0x{}", hex::encode(cert.certificate_digest)),
        "sourceDomain": source,
        "targetDomain": target,
        "sourceBucket": src.bucket,
        "targetBucket": dst.bucket,
        "sourceBucketRoot": format!("0x{}", hex::encode(cert.bucket_root(src.bucket))),
        "targetBucketRoot": format!("0x{}", hex::encode(cert.bucket_root(dst.bucket))),
        "admitsCrossDomainValue": admits_value,
        "refusalReason": refusal_reason,
        "routeGuaranteeLabel": composed_guarantee.label(),
        "sourceGuaranteeLabel": src.entry.guarantee.label(),
        "targetGuaranteeLabel": dst.entry.guarantee.label(),
        "safeValueOutflowCeilingAtoms": safe_ceiling.to_string(),
        "proofsVerified": true,
    });

    println!("{}", shown_json(&summary));
    Ok(())
}

fn run_bns_info(rpc_url: &str, name: &str) -> Result<(), String> {
    if !budlum_core::bns::BnsRegistry::is_valid_name(name) {
        return Err(format!(
            "invalid BNS name `{name}`: expected <label>.bud with 3..=32 chars"
        ));
    }
    let anchor = trusted_bns_anchor()?;
    let full = rpc_call(rpc_url, "bud_bnsResolveFull", serde_json::json!([name]))?;
    let proof_json = rpc_call(rpc_url, "bud_bnsGetProof", serde_json::json!([name]))?;
    let (proof, verified_owner) = parse_and_verify_bns_proof_json(&proof_json, name, &anchor)?;
    let summary = serde_json::json!({
        "name": name,
        "resolved": full,
        "bns_root": format!("0x{}", hex::encode(proof.bns_root)),
        "epoch": proof.epoch,
        "proof_verified": true,
        "verified_live_owner": verified_owner.map(|o| format!("0x{}", o.to_hex())),
    });
    println!("{}", shown_json(&summary));
    Ok(())
}

fn run_bns_offers(rpc_url: &str, kind: Option<&str>) -> Result<(), String> {
    let ans = rpc_call(rpc_url, "bud_bnsListOffers", serde_json::json!([kind]))?;
    println!("{}", shown_json(&ans));
    Ok(())
}

fn run_bns_get_offer(rpc_url: &str, offer_id: u64) -> Result<(), String> {
    let ans = rpc_call(rpc_url, "bud_bnsGetOffer", serde_json::json!([offer_id]))?;
    println!("{}", shown_json(&ans));
    Ok(())
}

/// The multiaddr peers dial: `/ip4/...` or `/ip6/...` for an address,
/// `/dns4/...` for a name.
fn bootnode_multiaddr(host: &str, port: u16, peer_id: &str) -> String {
    let proto = match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => "ip4",
        Ok(std::net::IpAddr::V6(_)) => "ip6",
        Err(_) => "dns4",
    };
    format!("/{proto}/{host}/tcp/{port}/p2p/{peer_id}")
}

/// The type of the DNS record that points a seed name at `host`.
fn seed_record_type(host: &str) -> &'static str {
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => "A",
        Ok(std::net::IpAddr::V6(_)) => "AAAA",
        Err(_) => "CNAME",
    }
}

/// `bud node identity`: the node's identity and its seed records.
fn run_node_identity(
    identity_file: &std::path::Path,
    host: &str,
    port: u16,
    seed_domain: Option<&str>,
) -> Result<(), String> {
    let path = identity_file
        .to_str()
        .ok_or("the identity file path is not UTF-8")?;
    let keypair = budlum_core::network::node::load_or_generate_identity_key(Some(path));
    let peer_id = keypair.public().to_peer_id().to_string();
    let multiaddr = bootnode_multiaddr(host, port, &peer_id);
    println!("peer id: {peer_id}");
    if let Some(key) = budlum_core::network::bud_protocol::identity_peer_key(&keypair) {
        println!(
            "peer key (operator record `peer_key`): {}",
            hex::encode(key)
        );
    }
    println!("bootnode (config [p2p] bootnodes): \"{multiaddr}\"");
    if let Some(domain) = seed_domain {
        // `p2p.dns_seeds` names are resolved through their address records
        // (A/AAAA) and each address is dialled at the P2P port; the node does
        // not read libp2p `_dnsaddr` TXT records.
        println!(
            "DNS seed record: {domain} {} {host}   (config [p2p] dns_seeds = [\"{domain}\"])",
            seed_record_type(host)
        );
    }
    Ok(())
}

/// `bud reward-pool --epoch N`: the operator-facing audit of one epoch's
/// Network Security Pool split. The command names and checks the three
/// interfaces the storage-fee path reads, so a split that stops conserving
/// the budget is refused here rather than discovered in a payout.
/// Resolve the `--local-asset` argument to the bytes a domain operator
/// registers under: a CAIP-19 reference is validated against the grammar and
/// used verbatim, while anything else must be hex.
///
/// A reference that merely looks structured is refused here rather than hashed
/// into an id: `for_domain` will happily digest any byte string, so the only
/// place a malformed asset reference can be caught is before it is bound.
fn local_asset_bytes(local_asset: &str) -> Result<Vec<u8>, String> {
    let trimmed = local_asset.trim();
    // An empty reference names no asset: it goes to the CAIP-19 check, which
    // refuses it, instead of hashing to the id of the empty byte string.
    if trimmed.is_empty() || trimmed.contains(':') {
        if !budlum_core::object_layer::validate_caip19(trimmed) {
            return Err(format!(
                "--local-asset `{trimmed}` is not a valid CAIP-19 asset reference \
                 (<chain_namespace>:<chain_reference>/<asset_namespace>:<asset_reference>[/<token_id>])"
            ));
        }
        return Ok(trimmed.as_bytes().to_vec());
    }
    hex_bytes(trimmed, "--local-asset")
}

fn run_bridge_asset_id(domain: u32, local_asset: &str) -> Result<(), String> {
    let local = local_asset_bytes(local_asset)?;
    let id = budlum_core::cross_domain::AssetId::for_domain(domain, &local);
    println!("bridge asset id: 0x{}", hex::encode(id.0));
    Ok(())
}

fn run_reward_pool(epoch: u64) -> Result<(), String> {
    use budlum_core::tokenomics::reward_pool::{
        split_epoch_budget, storage_share, storage_share_for, RewardPoolSchedule, RewardPoolSplit,
        DEFAULT_VALIDATION_REWARD_POOL,
    };
    let schedule = RewardPoolSchedule::default();
    let remaining = DEFAULT_VALIDATION_REWARD_POOL;
    let budget = schedule.per_epoch_budget(epoch, remaining);
    let split: RewardPoolSplit = split_epoch_budget(budget);
    if split.total() != budget {
        return Err("the pool split does not conserve the epoch budget".into());
    }
    if storage_share(epoch) != split.storage {
        return Err("the default storage share disagrees with the split".into());
    }
    if storage_share_for(epoch, &schedule, remaining) != split.storage {
        return Err("the schedule-aware storage share disagrees with the split".into());
    }
    println!("epoch: {epoch}");
    println!("budget_atoms: {budget}");
    println!("consensus_atoms: {}", split.consensus);
    println!("storage_atoms: {}", split.storage);
    println!("repair_and_relay_atoms: {}", split.repair_and_relay);
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    set_signing_chain_id(cli.signing_chain_id);
    set_trusted_bns_anchor(cli.trusted_bns_root.as_deref(), cli.trusted_bns_epoch);
    set_max_auto_fee(cli.max_fee);
    let result = match &cli.command {
        Command::Tx { action } => match action {
            TxAction::Send {
                to,
                amount,
                priv_key_file: _,
                fee,
                nonce,
                key_file: Some(key_file),
                password_file,
                session,
            } => open_wallet_file(key_file, password_file.as_deref()).and_then(|key| {
                let draft = build_transfer(
                    Address::zero(),
                    parse_address(to)?,
                    *amount,
                    fee.unwrap_or(0),
                    0,
                    0,
                );
                let resolved_fee = resolve_network_fee(&cli.rpc_url, *fee, Some(&draft))?;
                let tx = build_transfer(
                    Address::zero(),
                    parse_address(to)?,
                    *amount,
                    resolved_fee,
                    0,
                    0,
                );
                send_v5_with(&cli.rpc_url, &key, tx, *nonce, *session).map(|_| ())
            }),
            TxAction::Send {
                to,
                amount,
                priv_key_file,
                fee,
                nonce,
                key_file: None,
                password_file: _,
                session: _,
            } => run_tx_send(
                &cli.rpc_url,
                to,
                *amount,
                priv_key_file.as_deref(),
                *fee,
                *nonce,
            ),
            TxAction::Bundle { file } => run_tx_bundle(&cli.rpc_url, file),
            TxAction::Submit {
                signer,
                tx_type_file,
                to,
                amount,
            } => read_tx_type_file(tx_type_file).and_then(|tx_type| {
                let to = to.as_deref().map_or(Ok(Address::zero()), parse_address)?;
                signer
                    .open()?
                    .send_to(&cli.rpc_url, tx_type, to, *amount, Vec::new())
                    .map(|_| ())
            }),
        },
        Command::Query { action } => match action {
            QueryAction::Balance { address } => run_query_balance(&cli.rpc_url, address),
            QueryAction::Block { number } => run_query_block(&cli.rpc_url, number),
            QueryAction::Status => run_query_status(&cli.rpc_url),
        },
        Command::Validator { config, action } => match action {
            None => run_validator(config.as_deref()),
            Some(ValidatorAction::Init {
                lane: HubLane::A,
                key_file,
                record_out,
                chain_id,
                moniker,
                plaintext,
                identity_file,
                ..
            }) => run_validator_init(
                key_file,
                record_out,
                *chain_id,
                moniker,
                *plaintext,
                identity_file.as_deref(),
            ),
            Some(ValidatorAction::Init {
                lane: HubLane::B,
                key_file,
                record_out,
                member,
                lms_height,
                moniker,
                plaintext,
                ..
            }) => member
                .as_deref()
                .ok_or_else(|| {
                    String::from("lane B names its member: pass --member <wallet address>")
                })
                .and_then(|member| {
                    work_cli::init(
                        member,
                        key_file,
                        record_out,
                        *lms_height,
                        moniker,
                        *plaintext,
                    )
                }),
            Some(ValidatorAction::Join {
                lane: HubLane::A,
                key_file,
                stake_bud,
                fee,
                ..
            }) => run_validator_join(&cli.rpc_url, key_file, *stake_bud, *fee),
            Some(ValidatorAction::Join {
                lane: HubLane::B,
                key_file,
                stake_bud,
                wallet_key_file,
                password_file,
                fee,
            }) => wallet_key_file
                .clone()
                .ok_or_else(|| {
                    String::from(
                        "lane B bonds from the member's wallet: pass --wallet-key-file <path>",
                    )
                })
                .and_then(|wallet| {
                    let signer = V5Signer {
                        key_file: wallet,
                        password_file: password_file.clone(),
                        fee: *fee,
                    };
                    work_cli::join(&cli.rpc_url, &signer, key_file, *stake_bud)
                }),
            Some(ValidatorAction::Commission {
                key_file,
                rate_ppm,
                fee,
            }) => run_validator_commission(&cli.rpc_url, key_file, *rate_ppm, *fee),
            Some(ValidatorAction::Reports {
                dir,
                open,
                out,
                drop,
            }) => run_validator_reports(dir, open.as_deref().zip(out.as_deref()), drop.as_deref()),
            Some(ValidatorAction::Decline {
                key_file,
                object,
                fee,
            }) => run_validator_decline(&cli.rpc_url, key_file, object, *fee),
            Some(ValidatorAction::Hcle {
                key_file,
                seed_file,
                fee,
            }) => validator_cli::register_hcle(&cli.rpc_url, key_file, seed_file.as_deref(), *fee),
            Some(ValidatorAction::Handover {
                key_file,
                era_start,
                standby,
                fee,
            }) => run_validator_handover(&cli.rpc_url, key_file, *era_start, *standby, *fee),
            Some(ValidatorAction::Standby { key_file, fee }) => {
                run_validator_standby(&cli.rpc_url, key_file, *fee)
            }
            Some(ValidatorAction::Exit {
                key_file,
                amount_bud,
                fee,
            }) => validator_cli::exit(&cli.rpc_url, key_file, *amount_bud, *fee),
            Some(ValidatorAction::Resume { key_file, fee }) => {
                validator_cli::resume(&cli.rpc_url, key_file, *fee)
            }
            Some(ValidatorAction::Leave { key_file, fee }) => {
                validator_cli::leave(&cli.rpc_url, key_file, *fee)
            }
            Some(ValidatorAction::Send {
                key_file,
                to,
                amount,
                fee,
            }) => validator_cli::send(&cli.rpc_url, key_file, to, *amount, *fee),
            Some(ValidatorAction::Status { address }) => {
                validator_cli::status(&cli.rpc_url, address)
            }
            Some(ValidatorAction::HeirSync(args)) => validator_cli::heir_sync(&cli.rpc_url, args),
            Some(ValidatorAction::HeirWrite { door }) => {
                validator_cli::heir_write(&cli.rpc_url, door.as_deref())
            }
            Some(ValidatorAction::HeirHeader(args)) => {
                validator_cli::heir_header(&cli.rpc_url, args)
            }
        },
        Command::Wallet { action } => match action {
            WalletAction::Create {
                key_file,
                password_file,
            } => run_wallet_create(key_file, password_file.as_deref()),
            WalletAction::Import {
                key_file,
                password_file,
            } => run_wallet_import(key_file, password_file.as_deref()),
            WalletAction::Restore {
                key_file,
                password_file,
                address,
                device,
                fee,
            } => run_wallet_restore(
                &cli.rpc_url,
                key_file,
                password_file.as_deref(),
                address,
                *device,
                *fee,
            ),
            WalletAction::Address { key_file } => read_key_file(key_file).map(|file| {
                println!("0x{}", file.address);
            }),
            WalletAction::Device { action } => run_wallet_device(&cli.rpc_url, action),
            WalletAction::Session { action } => run_wallet_session(&cli.rpc_url, action),
            WalletAction::Passkey {
                key_file,
                password_file,
                prf_file,
            } => run_wallet_passkey(key_file, password_file.as_deref(), prf_file),
        },
        Command::Faucet { action } => run_faucet(action),
        Command::Storage { action } => storage_cli::run(&cli.rpc_url, action),
        Command::Home(action) => storage_cli::home::run(&cli.rpc_url, action),
        Command::Party { action } => party_cli::run(&cli.rpc_url, action),
        Command::Alias { address } => run_cli_alias(address),
        Command::Conformance { samples } => run_cli_conformance(*samples),
        Command::Stake { signer, amount_bud } => open_wallet(signer).and_then(|key| {
            let amount = amount_bud
                .checked_mul(budlum_core::tokenomics::BUD_UNIT)
                .ok_or("the stake overflows the base unit")?;
            send_v5(
                &cli.rpc_url,
                &key,
                v5_template(TransactionType::Stake, amount, signer.fee),
                None,
            )
        }),
        Command::Unstake { signer, amount_bud } => open_wallet(signer).and_then(|key| {
            let amount = amount_bud
                .checked_mul(budlum_core::tokenomics::BUD_UNIT)
                .ok_or("the amount overflows the base unit")?;
            send_v5(
                &cli.rpc_url,
                &key,
                v5_template(TransactionType::Unstake, amount, signer.fee),
                None,
            )
        }),
        Command::Delegate {
            signer,
            validator,
            amount_bud,
        } => run_delegation(&cli.rpc_url, signer, validator, Some(*amount_bud), true),
        Command::Undelegate {
            signer,
            validator,
            amount_bud,
        } => run_delegation(&cli.rpc_url, signer, validator, Some(*amount_bud), false),
        Command::AiAnswer {
            signer,
            request_id,
            output,
        } => run_ai_answer(&cli.rpc_url, signer, request_id, output),
        Command::WithdrawDelegation { signer, validator } => {
            run_delegation(&cli.rpc_url, signer, validator, None, false)
        }
        Command::Redelegate {
            signer,
            from_validator,
            to_validator,
            amount_bud,
        } => run_redelegate(
            &cli.rpc_url,
            signer,
            from_validator,
            to_validator,
            *amount_bud,
        ),
        Command::ClaimRewards { signer, validator } => {
            run_claim_rewards(&cli.rpc_url, signer, validator)
        }
        Command::Domain { action } => match action {
            DomainAction::PoaOnboarding { id } => print_rpc_read(
                &cli.rpc_url,
                "bud_getPoaOnboarding",
                serde_json::json!([id]),
            ),
            DomainAction::Poa { action } => poa_cli::run(&cli.rpc_url, action),
            DomainAction::Template { action } => settlement_cli::run_template(&cli.rpc_url, action),
            DomainAction::ZkProgram(args) => settlement_cli::run_zk_program(&cli.rpc_url, args),
            DomainAction::Retire(args) => settlement_cli::run_retire(&cli.rpc_url, args),
            DomainAction::RegisterZk(args) => settlement_cli::run_register_zk(&cli.rpc_url, args),
            DomainAction::ZkProof(args) => settlement_cli::run_zk_proof(&cli.rpc_url, args),
            DomainAction::Deliver(args) => settlement_cli::run_deliver(&cli.rpc_url, args),
            DomainAction::External { action } => external_cli::run(&cli.rpc_url, action),
            DomainAction::RegisterPow {
                signer,
                id,
                chain_id,
                min_confirmations,
            } => run_domain_register_pow(&cli.rpc_url, signer, *id, *chain_id, *min_confirmations),
            DomainAction::QuorumInit {
                kind,
                count,
                chain_id,
                from_height,
                keys_out,
                record_out,
                plaintext,
            } => run_domain_quorum_init(
                kind,
                *count,
                *chain_id,
                *from_height,
                keys_out,
                record_out,
                *plaintext,
            ),
            DomainAction::Record { id, out } => run_domain_record(&cli.rpc_url, *id, out),
            DomainAction::SetChangePlan {
                id,
                current,
                next,
                out,
            } => run_set_change_plan(&cli.rpc_url, *id, current, next, out),
            DomainAction::SetChangeSign {
                plan,
                quorum_keys,
                out,
            } => run_set_change_sign(plan, quorum_keys, out),
            DomainAction::SetChangeSubmit {
                signer,
                plan,
                shares,
            } => run_set_change_submit(&cli.rpc_url, signer, plan, shares),
            DomainAction::RegisterPoa {
                signer,
                id,
                chain_id,
                records,
            } => run_domain_register_quorum(
                &cli.rpc_url,
                signer,
                *id,
                *chain_id,
                records,
                poa_domain,
            ),
            DomainAction::RegisterBft {
                signer,
                id,
                chain_id,
                records,
            } => run_domain_register_quorum(
                &cli.rpc_url,
                signer,
                *id,
                *chain_id,
                records,
                bft_domain,
            ),
            DomainAction::Selftest {
                adapter,
                network,
                spec_file,
                policy_file,
                golden,
                program_hash,
                chain_id,
                tm_chain_id,
                tm_pin_set_hash,
                now,
            } => run_domain_selftest(DomainSelftestArgs {
                adapter,
                network: network.as_deref(),
                spec_file: spec_file.as_deref(),
                policy_file: policy_file.as_deref(),
                golden,
                program_hash: program_hash.as_deref(),
                chain_id: *chain_id,
                tm_chain_id: tm_chain_id.as_deref(),
                tm_pin_set_hash: tm_pin_set_hash.as_deref(),
                now: *now,
            }),
            DomainAction::WorkWitness {
                signer,
                domain,
                height,
                evidence_version,
                shared_headers,
                attested_tail,
                witness_tail,
            } => run_domain_work_witness(
                &cli.rpc_url,
                signer,
                work_witness_tx(
                    domain,
                    *height,
                    *evidence_version,
                    shared_headers.as_deref(),
                    attested_tail,
                    witness_tail,
                ),
            ),
        },
        Command::Dev { action } => run_dev(&cli.rpc_url, action),
        Command::AppBinding { action } => run_app_binding(&cli.rpc_url, action),
        Command::Finality { action } => match action {
            FinalityAction::Show { checkpoint, domain } => run_finality_show(
                &cli.rpc_url,
                *checkpoint,
                *domain,
                cli.trusted_finality_digest.as_deref(),
                cli.trusted_finality_checkpoint,
            ),
            FinalityAction::Route { source, target } => run_finality_route(
                &cli.rpc_url,
                *source,
                *target,
                cli.trusted_finality_digest.as_deref(),
                cli.trusted_finality_checkpoint,
            ),
        },
        Command::Bns { action } => match action {
            BnsAction::Sell {
                signer,
                file,
                duration,
                expires_at_epoch,
            } => run_bns_sell(&cli.rpc_url, signer, file, *duration, *expires_at_epoch),
            BnsAction::CreateOffer {
                signer,
                name,
                price_atoms,
                duration,
                kind,
                expires_at_epoch,
            } => run_bns_create_offer(
                &cli.rpc_url,
                signer,
                name,
                *price_atoms,
                *duration,
                kind,
                *expires_at_epoch,
            ),
            BnsAction::Buy {
                signer,
                offer_id,
                price_atoms,
            } => run_bns_buy(&cli.rpc_url, signer, *offer_id, *price_atoms),
            BnsAction::CancelOffer { signer, offer_id } => {
                run_bns_cancel_offer(&cli.rpc_url, signer, *offer_id)
            }
            BnsAction::Renew {
                signer,
                name,
                duration,
            } => run_bns_renew(&cli.rpc_url, signer, name, *duration),
            BnsAction::Transfer {
                signer,
                name,
                new_owner,
            } => run_bns_transfer(&cli.rpc_url, signer, name, new_owner),
            BnsAction::SetAddress {
                signer,
                name,
                address,
                clear,
                domain_id,
            } => run_bns_set_address(
                &cli.rpc_url,
                signer,
                name,
                address.as_deref(),
                *clear,
                *domain_id,
            ),
            BnsAction::SetPrimary {
                signer,
                name,
                clear,
            } => run_bns_set_primary(&cli.rpc_url, signer, name.as_deref(), *clear),
            BnsAction::Reverse { address } => run_bns_reverse(&cli.rpc_url, address),
            BnsAction::SetRecord {
                signer,
                name,
                key,
                value,
                delete,
            } => run_bns_set_record(&cli.rpc_url, signer, name, key, value.as_deref(), *delete),
            BnsAction::GetRecords { name } => run_bns_get_records(&cli.rpc_url, name),
            BnsAction::DnsBind {
                signer,
                name,
                domain,
            } => run_bns_dns_bind(&cli.rpc_url, signer, name, domain),
            BnsAction::DnsCheck {
                domain,
                name,
                doh_url,
            } => run_bns_dns_check(&cli.rpc_url, domain, name.as_deref(), doh_url),
            BnsAction::SetSubdomain {
                signer,
                parent,
                sub,
                target,
            } => run_bns_set_subdomain(&cli.rpc_url, signer, parent, sub, target),
            BnsAction::RemoveSubdomain {
                signer,
                parent,
                sub,
            } => run_bns_remove_subdomain(&cli.rpc_url, signer, parent, sub),
            BnsAction::SetSubdomainContent {
                signer,
                parent,
                sub,
                content,
            } => run_bns_set_subdomain_content(&cli.rpc_url, signer, parent, sub, content),
            BnsAction::ListSubdomains { parent } => run_bns_list_subdomains(&cli.rpc_url, parent),
            BnsAction::SetContent {
                signer,
                name,
                content,
            } => run_bns_set_content(&cli.rpc_url, signer, name, content),
            BnsAction::GetContent { name } => run_bns_get_content(&cli.rpc_url, name),
            BnsAction::List { owner } => run_bns_list_by_owner(&cli.rpc_url, owner),
            BnsAction::Proof { name } => run_bns_proof(&cli.rpc_url, name),
            BnsAction::Resolve { name, verify_proof } => {
                run_bns_resolve(&cli.rpc_url, name, *verify_proof)
            }
            BnsAction::Info { name } => run_bns_info(&cli.rpc_url, name),
            BnsAction::Offers { kind } => run_bns_offers(&cli.rpc_url, kind.as_deref()),
            BnsAction::GetOffer { offer_id } => run_bns_get_offer(&cli.rpc_url, *offer_id),
            BnsAction::PublishSite {
                signer,
                name,
                path,
                lifetime,
                csp,
                prune,
                wait_secs,
            } => storage_cli::publish_site(
                &cli.rpc_url,
                signer,
                &storage_cli::SiteRequest {
                    name,
                    root: path,
                    lifetime,
                    csp: csp.clone(),
                    prune: *prune,
                    wait_secs: *wait_secs,
                },
            ),
            BnsAction::RenewSite {
                signer,
                name,
                lifetime,
            } => storage_cli::renew_site(&cli.rpc_url, signer, name, lifetime),
            BnsAction::SiteStatus { name } => storage_cli::site_status(&cli.rpc_url, name),
        },
        Command::Node { action } => match action {
            NodeAction::Identity {
                identity_file,
                host,
                port,
                seed_domain,
            } => run_node_identity(identity_file, host, *port, seed_domain.as_deref()),
        },
        Command::Genesis { action } => match action {
            GenesisAction::Assemble {
                network,
                operators,
                community,
                liquidity,
                ecosystem,
                team,
                burn_reserve,
                timestamp_ms,
                fund,
                bns_primary_seller,
                work_members,
                echo_domain_record,
                heir_ledger,
                heir_period,
                heir_committee,
                bud_param,
                out,
            } => run_genesis_assemble(
                network,
                operators,
                [community, liquidity, ecosystem, team, burn_reserve],
                *timestamp_ms,
                &GenesisGrantInputs {
                    fund,
                    bns_primary_seller,
                    bud_params: bud_param,
                },
                &GenesisLaneInputs {
                    work_members: work_members.as_deref(),
                    echo_domain_records: echo_domain_record,
                    heir_ledger: heir_ledger.as_deref(),
                    heir_checkpoint: heir_period.zip(heir_committee.as_deref()),
                },
                out,
            ),
        },
        Command::Work { action } => match action {
            WorkAction::Init {
                member,
                key_file,
                record_out,
                height,
                moniker,
                plaintext,
            } => work_cli::init(member, key_file, record_out, *height, moniker, *plaintext),
            WorkAction::Join {
                signer,
                work_key_file,
                bond_bud,
            } => work_cli::join(&cli.rpc_url, signer, work_key_file, *bond_bud),
            WorkAction::Handover {
                signer,
                work_key_file,
                eras,
                no_standby,
            } => work_cli::handover(&cli.rpc_url, signer, work_key_file, *eras, *no_standby),
            WorkAction::Standby {
                signer,
                work_key_file,
            } => work_cli::standby(&cli.rpc_url, signer, work_key_file),
            WorkAction::RefreshHcle {
                signer,
                work_key_file,
            } => work_cli::refresh_hcle(&cli.rpc_url, signer, work_key_file),
            WorkAction::Status { address } => work_cli::status(&cli.rpc_url, address),
            WorkAction::Exit { signer } => work_cli::leave(&cli.rpc_url, signer, LaneTx::ExitWork),
            WorkAction::Withdraw { signer } => {
                work_cli::leave(&cli.rpc_url, signer, LaneTx::WithdrawWork)
            }
        },
        Command::Project { action } => match action {
            ProjectAction::Id { name, source_hash } => run_project_id(name, source_hash),
            ProjectAction::BindProof {
                name,
                source_hash,
                fixture,
                proof_hash,
            } => run_project_bind_proof(name, source_hash, fixture, proof_hash),
        },
        Command::BridgeAssetId {
            domain,
            local_asset,
        } => run_bridge_asset_id(*domain, local_asset),
        Command::RewardPool { epoch } => run_reward_pool(*epoch),
        Command::Notary { action } => run_notary(action),
        Command::Bridge { action } => bridge_cli::run(&cli.rpc_url, action),
        Command::Identity { action } => identity_cli::run(&cli.rpc_url, action),
        Command::Governance { action } => run_governance(&cli.rpc_url, action),
        Command::QuoteCheck {
            observations,
            quoted_price_scaled,
            warn_bps,
        } => run_quote_check(observations, *quoted_price_scaled, *warn_bps),
        Command::PaymentUri { uri, now_unix_secs } => run_payment_uri(uri, *now_unix_secs),
    };
    if let Err(e) = result {
        eprintln!("error: {}", shown_text(&e));
        std::process::exit(1);
    }
}

fn run_payment_uri(uri: &str, now_unix_secs: u64) -> Result<(), String> {
    use budlum_core::unification::UniversalPaymentRequestUri;
    let parsed = UniversalPaymentRequestUri::decode_canonical(uri)
        .map_err(|e| format!("invalid payment URI: {e:?}"))?;
    parsed
        .validate_not_expired(now_unix_secs)
        .map_err(|e| format!("payment URI expired or unbound: {e:?}"))?;
    let out = serde_json::json!({
        "canonical": parsed.encode_canonical().map_err(|e| format!("{e:?}"))?,
        "requestDigest": format!("0x{}", hex::encode(parsed.request_digest())),
        "targetDomain": parsed.target_domain,
        "targetAmount": parsed.target_amount.to_string(),
        "deadlineUnixSecs": parsed.deadline_unix_secs,
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| format!("{e}"))?
    );
    Ok(())
}

fn run_quote_check(
    observations_path: &str,
    quoted_price_scaled: u128,
    warn_bps: u64,
) -> Result<(), String> {
    use budlum_core::settlement::liquidation_proof::{
        evaluate_quote_against_proven_twap, AmmReserveSnapshot,
    };
    let raw = std::fs::read(observations_path)
        .map_err(|e| format!("failed to read observations `{observations_path}`: {e}"))?;
    let snapshots: Vec<AmmReserveSnapshot> = serde_json::from_slice(&raw)
        .map_err(|e| format!("invalid AmmReserveSnapshot JSON: {e}"))?;
    let advisory = evaluate_quote_against_proven_twap(&snapshots, quoted_price_scaled, warn_bps)
        .map_err(|e| format!("TWAP reference evaluation failed: {e}"))?;
    let out = serde_json::to_string_pretty(&advisory)
        .map_err(|e| format!("failed to serialize advisory: {e}"))?;
    println!("{out}");
    Ok(())
}

fn run_notary(action: &NotaryAction) -> Result<(), String> {
    use budlum_core::consensus::global_block::{LaneSetRoots, FINALITY_POLICY_ID};
    use budlum_core::consensus::notary::{
        build_notary_batch, verify_notary_proof_offline, NotaryEntry, NotaryTimestampProof,
    };

    match action {
        NotaryAction::Batch {
            digests,
            label,
            height,
            out,
        } => {
            if *height == 0 {
                return Err("height must be positive".to_string());
            }
            let mut entries = Vec::with_capacity(digests.len());
            for d in digests {
                entries.push(NotaryEntry {
                    document_digest: parse_hex32_str(d, "digest")?,
                    height: *height,
                    label: label.clone(),
                });
            }
            let batch = build_notary_batch(&entries).map_err(|e| format!("notary error: {e}"))?;
            let json = serde_json::to_string_pretty(&batch)
                .map_err(|e| format!("serialize notary batch: {e}"))?;
            if let Some(path) = out {
                std::fs::write(path, &json)
                    .map_err(|e| format!("write {}: {e}", path.display()))?;
                println!(
                    "{{\"status\":\"batched\",\"root\":\"0x{}\",\"entries\":{},\"batch_path\":\"{}\"}}",
                    hex::encode(batch.root),
                    entries.len(),
                    path.display()
                );
            } else {
                println!("{json}");
            }
            Ok(())
        }
        NotaryAction::Verify {
            proof: proof_path,
            lane_a_root,
            lane_b_root,
            digest,
            deep_lock_interval,
        } => {
            let raw = std::fs::read_to_string(proof_path)
                .map_err(|e| format!("read {}: {e}", proof_path.display()))?;
            let proof: NotaryTimestampProof =
                serde_json::from_str(&raw).map_err(|e| format!("parse notary proof: {e}"))?;
            let trusted = LaneSetRoots {
                lane_a: parse_hex32_str(lane_a_root, "lane-a-root")?,
                lane_b: parse_hex32_str(lane_b_root, "lane-b-root")?,
            };
            let expected_digest = match digest {
                Some(raw_digest) => Some(parse_hex32_str(raw_digest, "digest")?),
                None => None,
            };
            let verified = verify_notary_proof_offline(
                &proof,
                expected_digest,
                &trusted,
                FINALITY_POLICY_ID,
                *deep_lock_interval,
            )
            .map_err(|e| format!("notary error: {e}"))?;
            println!(
                "{{\"status\":\"valid\",\"assumption\":\"hash-only-shake256-and-sha256\",\"digest\":\"0x{}\",\"entry_height\":{},\"anchored_height\":{},\"deep_lock_height\":{},\"deep_lock_digest\":\"0x{}\"}}",
                hex::encode(verified.document_digest),
                verified.entry_height,
                verified.anchored_height,
                verified.deep_lock_height,
                hex::encode(verified.deep_lock_digest)
            );
            Ok(())
        }
    }
}

fn run_cli_alias(raw_address: &str) -> Result<(), String> {
    let hex_str = raw_address
        .trim()
        .strip_prefix("0x")
        .unwrap_or(raw_address.trim());
    let addr = Address::from_hex(hex_str).map_err(|e| format!("invalid address: {e}"))?;
    let aliases = budlum_core::cli::bud_storage_commands::cli_alias_show(addr)?;
    println!(
        "{}",
        serde_json::json!({
            "budlum": format!("0x{}", addr.to_hex()),
            "evm": format!("0x{}", hex::encode(aliases.evm_address)),
            "wasm": aliases.wasm_address,
            "solana": budlum_core::object_layer::family::encoding::base58_encode(&aliases.svm_address),
            "move": format!("0x{}", hex::encode(aliases.move_address)),
        })
    );
    Ok(())
}

fn run_cli_conformance(samples: usize) -> Result<(), String> {
    use budlum_core::execution::coordinator::conformance::{
        calibrate_bgu_schedule, run_budzero_conformance, run_evm_conformance, run_move_conformance,
        run_svm_conformance, run_wasm_conformance,
    };
    let evm = run_evm_conformance()?;
    let wasm = run_wasm_conformance()?;
    let svm = run_svm_conformance()?;
    let mv = run_move_conformance()?;
    let bz = run_budzero_conformance()?;
    let (ns_per_bgu, _sched) = calibrate_bgu_schedule(samples)?;

    println!(
        "{{\"evm_passed\":{},\"wasm_passed\":{},\"svm_passed\":{},\"move_passed\":{},\"budzero_passed\":{},\"ns_per_bgu\":{}}}",
        evm.passed_vectors, wasm.passed_vectors, svm.passed_vectors, mv.passed_vectors, bz.passed_vectors, ns_per_bgu
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The argument lists of the `backend.bud(&[..])` calls in `source`; an
    /// argument that is no string literal reads as `1`.
    fn rehearsed_commands(source: &str) -> Vec<Vec<String>> {
        let mut found = Vec::new();
        for (at, _) in source.match_indices("backend") {
            let call = source[at + "backend".len()..].trim_start();
            let Some(list) = call.strip_prefix(".bud(&[") else {
                continue;
            };
            let (mut args, mut word) = (Vec::new(), String::new());
            let (mut depth, mut quoted) = (0, false);
            for ch in list.chars() {
                match ch {
                    '"' => quoted = !quoted,
                    '(' | '[' if !quoted => depth += 1,
                    ')' if !quoted => depth -= 1,
                    ']' if !quoted && depth > 0 => depth -= 1,
                    _ => {}
                }
                let ends = !quoted && depth == 0 && (ch == ',' || ch == ']');
                if !ends {
                    word.push(ch);
                    continue;
                }
                let arg = word.trim();
                if let Some(text) = arg.strip_prefix('"').and_then(|a| a.strip_suffix('"')) {
                    args.push(text.to_string());
                } else if !arg.is_empty() {
                    args.push("1".to_string());
                }
                word.clear();
                if ch == ']' {
                    break;
                }
            }
            found.push(args);
        }
        found
    }

    /// The testnet rehearsal types the commands a user types. One that no
    /// longer parses used to show only hours into the nightly run: `bns buy`
    /// had begun to ask for the agreed price.
    #[test]
    fn every_command_of_the_testnet_rehearsal_still_parses() {
        use clap::error::ErrorKind as E;
        let mut seen = 0;
        for source in [
            include_str!("../../xtask/tools/src/testnet_rehearsal.rs"),
            include_str!("../../xtask/tools/src/testnet_rehearsal_bank.rs"),
            include_str!("../../xtask/tools/src/testnet_rehearsal_doors.rs"),
            include_str!("../../xtask/tools/src/testnet_rehearsal_identity.rs"),
            include_str!("../../xtask/tools/src/testnet_rehearsal_life.rs"),
            include_str!("../../xtask/tools/src/testnet_rehearsal_network.rs"),
            include_str!("../../xtask/tools/src/testnet_rehearsal_storage.rs"),
        ] {
            for args in rehearsed_commands(source) {
                seen += 1;
                let line = ["bud", "--signing-chain-id", "1"]
                    .into_iter()
                    .chain(args.iter().map(String::as_str));
                let Err(error) = Cli::try_parse_from(line) else {
                    continue;
                };
                assert!(
                    !matches!(
                        error.kind(),
                        E::MissingRequiredArgument
                            | E::UnknownArgument
                            | E::InvalidSubcommand
                            | E::MissingSubcommand
                    ),
                    "`bud {}` of the rehearsal no longer parses: {error}",
                    args.join(" ")
                );
            }
        }
        assert!(seen >= 25, "only {seen} rehearsed commands were found");
    }

    #[test]
    fn an_answer_without_records_is_no_empty_record_set() {
        let read = |ans: serde_json::Value| records_of_answer("alice.bud", &ans);
        let full = serde_json::json!({"name": "alice.bud", "records": {"dns": "a.example"}});
        assert_eq!(read(full).unwrap()["dns"], "a.example");
        assert!(read(serde_json::json!({"records": {}})).unwrap().is_empty());
        for said in [
            serde_json::Value::Null,
            serde_json::json!({}),
            serde_json::json!({"dns": "a.example"}),
            serde_json::json!({"records": null}),
            serde_json::json!({"records": ["dns"]}),
            serde_json::json!({"records": {"dns": 7}}),
        ] {
            assert!(read(said.clone()).is_err(), "{said}");
        }
    }

    #[test]
    fn a_purchase_is_signed_only_for_the_price_the_buyer_named() {
        let prepared = |price: serde_json::Value| serde_json::json!({ "price_atoms": price });
        assert_eq!(agreed_price(&prepared(500.into()), 7, 500), Ok(500));
        assert!(agreed_price(&prepared(501.into()), 7, 500).is_err());
        assert!(agreed_price(&prepared(499.into()), 7, 500).is_err());
        assert!(agreed_price(&prepared("500".into()), 7, 500).is_err());
        assert!(agreed_price(&serde_json::json!({}), 7, 500).is_err());
    }

    /// A work floor past 64 bits reaches the node digit for digit: a
    /// `serde_json::Value` cannot hold it.
    #[test]
    fn a_transaction_with_a_wide_number_is_sent_digit_for_digit() {
        use budlum_core::cross_domain::external::external_tx::ExternalDomainTx;
        let wide = u128::from(u64::MAX) + 1;
        let tx = v5_template(
            TransactionType::ExternalDomain(ExternalDomainTx::BondProver {
                domain: budlum_core::cross_domain::DomainKey([1; 32]),
                bond_atoms: wide,
            }),
            0,
            Some(1),
        );
        assert!(serde_json::to_value(&tx).is_err());
        let request = tx_request("bud_txPrecheck", &tx).expect("serializes");
        assert!(request.contains(&wide.to_string()), "{request}");
        assert!(request.starts_with(r#"{"jsonrpc":"2.0","method":"bud_txPrecheck","params":[{"#));
    }

    /// Only a refusal by execution stops a send: what the pool says about the
    /// transaction it says at the send itself.
    #[test]
    fn a_refusal_by_execution_is_told_from_the_pools_reasons() {
        use budlum_core::wallet::execution_refusal;
        let refused = serde_json::json!({
            "accepted": false,
            "reasons": ["refused: only the transfer's recipient may burn it"],
        });
        assert_eq!(
            execution_refusal(&refused),
            Some("only the transfer's recipient may burn it")
        );
        let pool = serde_json::json!({ "accepted": false, "reasons": ["fee too low"] });
        assert_eq!(execution_refusal(&pool), None);
        assert_eq!(execution_refusal(&serde_json::json!(null)), None);
    }

    /// The recipient of a `.bud` payment is read from the extras the proved
    /// leaf commits to: the address record, the owner when it is empty, and
    /// for a subdomain its own address or nothing.
    #[test]
    fn a_bud_recipient_is_read_from_the_proved_record_and_falls_back_to_the_owner() {
        use budlum_core::bns::types::{
            BnsBranchExtras, BnsMerkleBranch, BnsStateProof, SubdomainRecord,
        };
        let owner = Address::from([0x11; 32]);
        let vault = Address::from([0x22; 32]);
        let pay = Address::from([0x33; 32]);
        let proof_with = |address: Option<Address>, extras: bool| BnsStateProof {
            name: "ayaz.bud".to_string(),
            included: true,
            bns_root: [0; 32],
            meta_digest: [0; 32],
            names_count: 1,
            epoch: 1,
            entry: Some(BnsMerkleBranch {
                name: "ayaz.bud".to_string(),
                owner,
                address,
                expires_at: 50,
                content: None,
                storage_root: None,
                extras_digest: [0; 32],
                leaf: [0; 32],
                siblings: Vec::new(),
                extras: extras.then(|| BnsBranchExtras {
                    address,
                    consensus_domain_id: None,
                    storage_domain_id: None,
                    storage_root_height: None,
                    subdomains: std::collections::BTreeMap::from([
                        (
                            "pay".to_string(),
                            SubdomainRecord {
                                owner,
                                address: Some(pay),
                                content: None,
                            },
                        ),
                        (
                            "idle".to_string(),
                            SubdomainRecord {
                                owner,
                                address: None,
                                content: None,
                            },
                        ),
                    ]),
                    records: std::collections::BTreeMap::new(),
                }),
            }),
            absence: None,
        };
        let read = |proof: &BnsStateProof, name: &str| {
            recipient_from_verified_proof(proof, owner, name, "ayaz.bud")
        };
        let set = proof_with(Some(vault), true);
        assert_eq!(read(&set, "ayaz.bud"), Ok(vault));
        assert_eq!(read(&set, "pay.ayaz.bud"), Ok(pay));
        assert!(read(&set, "idle.ayaz.bud").is_err());
        assert!(read(&set, "shop.ayaz.bud").is_err());
        assert!(read(&set, "pay.kaya.bud").is_err());
        // An empty address record pays the owner.
        assert_eq!(read(&proof_with(None, true), "ayaz.bud"), Ok(owner));
        // No disclosed extras: nothing binds an address, so nothing is paid.
        assert!(read(&proof_with(Some(vault), false), "ayaz.bud").is_err());
    }

    #[test]
    fn faucet_request_command_requires_origin_and_owned_address() {
        let address = format!("0x{}", "ab".repeat(32));
        let cli = Cli::try_parse_from([
            "bud",
            "faucet",
            "request",
            "--url",
            "https://faucet.test",
            "--address",
            address.as_str(),
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Faucet {
                action: FaucetAction::Request { .. }
            }
        ));
        assert!(
            Cli::try_parse_from(["bud", "faucet", "request", "--address", address.as_str()])
                .is_err()
        );
    }

    #[test]
    fn delegation_commands_parse() {
        let validator = "ab".repeat(32);
        let cli = Cli::try_parse_from([
            "bud",
            "delegate",
            "--key-file",
            "w.key",
            "--validator",
            &validator,
            "--amount-bud",
            "5",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Delegate { amount_bud: 5, .. }
        ));
        let cli = Cli::try_parse_from([
            "bud",
            "withdraw-delegation",
            "--key-file",
            "w.key",
            "--validator",
            &validator,
        ])
        .unwrap();
        assert!(matches!(cli.command, Command::WithdrawDelegation { .. }));
        let cli = Cli::try_parse_from([
            "bud",
            "validator",
            "commission",
            "--key-file",
            "v.key",
            "--rate-ppm",
            "100000",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Validator {
                action: Some(ValidatorAction::Commission {
                    rate_ppm: 100_000,
                    ..
                }),
                ..
            }
        ));
    }

    #[test]
    fn a_bootnode_multiaddr_names_its_transport() {
        assert_eq!(
            bootnode_multiaddr("203.0.113.7", 5001, "12D3Koo"),
            "/ip4/203.0.113.7/tcp/5001/p2p/12D3Koo"
        );
        assert_eq!(
            bootnode_multiaddr("seed1.example.org", 5001, "12D3Koo"),
            "/dns4/seed1.example.org/tcp/5001/p2p/12D3Koo"
        );
        assert_eq!(
            bootnode_multiaddr("2001:db8::7", 5001, "12D3Koo"),
            "/ip6/2001:db8::7/tcp/5001/p2p/12D3Koo"
        );
        assert_eq!(seed_record_type("203.0.113.7"), "A");
        assert_eq!(seed_record_type("2001:db8::7"), "AAAA");
        assert_eq!(seed_record_type("seed1.example.org"), "CNAME");
    }

    /// A record another account wrote is shown as itself in JSON and cannot
    /// move the cursor or turn the text around.
    #[test]
    fn a_nodes_answer_cannot_steer_the_terminal() {
        let answer = serde_json::json!({
            "records": { "note": "a\u{9b}2Kb\u{202e}c\u{7f}\u{1b}[1A" }
        });
        let shown = shown_json(&answer);
        assert!(!shown.chars().any(|c| c != '\n' && steers_terminal(c)));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&shown).unwrap(),
            answer
        );
        let refused = rpc_result(&serde_json::json!({
            "error": { "message": "no\n\u{1b}[2Jsent" }
        }))
        .unwrap_err();
        assert!(!refused.contains('\u{1b}') && !refused.contains('\n'));
        assert_eq!(shown_text("one\ntwo\u{1b}[2J"), "one\ntwo\\u{1b}[2J");
    }

    /// The CLI help names the product by its approved name, not
    /// by the banned layer-one term.
    /// The node may not choose the replay domain of a signature this CLI makes.
    ///
    /// A seed controls the same address on every network, so a transfer signed
    /// with a chain id the node supplied is a transfer the node's network - or
    /// any network that node speaks for - can replay. The id is the operator's
    /// to name, and the node's answer can only agree or be refused.
    #[test]
    fn a_node_on_another_network_cannot_choose_the_replay_domain() {
        assert_eq!(chain_id_binding(45_262, 45_262).expect("agreement"), 45_262);
        let err = chain_id_binding(45_260, 45_262)
            .expect_err("a node on another network must not receive a signature");
        assert!(
            err.contains("refusing to sign for a network you did not name"),
            "{err}"
        );
        assert!(err.contains("45260") && err.contains("45262"), "{err}");
    }

    /// The flag exists on the top-level command and reaches every subcommand,
    /// so no signing path can be run without the operator having named a chain
    /// (the run-time refusal is in `node_chain_id`).
    #[test]
    fn the_chain_to_sign_for_is_a_global_flag() {
        use clap::CommandFactory;
        let cli = Cli::command();
        let flag = cli
            .get_arguments()
            .find(|arg| arg.get_id() == "signing_chain_id")
            .expect("--signing-chain-id is a top-level argument");
        // clap propagates a global argument into every subcommand, so no
        // signing subcommand can be reached without it being on the command
        // line. There is deliberately no default: a default is a compiled-in
        // network, which is the same mistake in a quieter form.
        assert!(flag.is_global_set(), "every subcommand inherits it");
        assert!(
            flag.get_default_values().is_empty(),
            "the chain is named, never defaulted"
        );
    }

    #[test]
    fn cli_help_does_not_use_the_layer_one_term() {
        use clap::CommandFactory;
        let help = Cli::command().render_long_help().to_string();
        let banned = ["L", "1"].concat();
        assert!(
            !help
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|w| w == banned),
            "help text uses the banned term: {help}"
        );
        // The ban covers every surface the CLI PRINTS -
        // long help, short help and the subcommand helps - instead of
        // scanning the source file as text.
        let short = Cli::command().render_help().to_string();
        assert!(!short.contains(&banned), "short help uses the banned term");
        for sub in Cli::command().get_subcommands() {
            let sub_help = sub.clone().render_help().to_string();
            assert!(
                !sub_help.contains(&banned),
                "subcommand help uses the banned term: {sub_help}"
            );
        }
    }

    #[test]
    fn parse_rpc_u64_accepts_hex_and_decimal() {
        assert_eq!(
            parse_rpc_u64(&serde_json::json!("0x2a"), "field").unwrap(),
            42
        );
        assert_eq!(
            parse_rpc_u64(&serde_json::json!("42"), "field").unwrap(),
            42
        );
    }

    #[test]
    fn parse_rpc_url_reads_an_ipv6_host() {
        let host = "2001:db8::7".to_string();
        assert_eq!(
            parse_rpc_url("http://[2001:db8::7]:9000/x"),
            Ok((host.clone(), 9000))
        );
        assert_eq!(parse_rpc_url("http://[2001:db8::7]"), Ok((host, 8545)));
        assert!(parse_rpc_url("http://[2001:db8::7").is_err());
        assert!(parse_rpc_url("http://[2001:db8::7]9000").is_err());
        assert!(parse_rpc_url("http://[node]:9000").is_err());
    }

    #[test]
    fn parse_rpc_url_defaults_port() {
        let (host, port) = parse_rpc_url("http://127.0.0.1").unwrap();
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, 8545);
    }

    /// A seed file readable by group or others is refused.
    #[cfg(unix)]
    #[test]
    fn a_world_readable_key_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("bud-key-mode-{}", std::process::id()));
        std::fs::write(&path, "00").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = check_key_file_mode(&path).expect_err("mode 644 must be refused");
        assert!(err.contains("chmod 600"), "{err}");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(check_key_file_mode(&path).is_ok());
        std::fs::remove_file(&path).ok();
    }

    /// A symlink pointing to a 600 key file is refused fail-closed.
    #[cfg(unix)]
    #[test]
    fn a_symlink_key_file_is_refused() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let target = std::env::temp_dir().join(format!("bud-key-target-{}", std::process::id()));
        let link = std::env::temp_dir().join(format!("bud-key-link-{}", std::process::id()));
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&target);
        assert!(std::fs::write(&target, "00").is_ok());
        assert!(std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).is_ok());
        assert!(symlink(&target, &link).is_ok());
        let err = read_key_file_checked(&link);
        assert!(
            err.as_ref().is_err_and(|msg| msg.contains("symlink")),
            "symlink key file must be rejected: {err:?}"
        );
        let err_mode = check_key_file_mode(&link);
        assert!(
            err_mode.as_ref().is_err_and(|msg| msg.contains("symlink")),
            "check_key_file_mode must reject symlinks: {err_mode:?}"
        );
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&target);
    }

    /// The transfer carries the chain id it was given, not the devnet default.
    #[test]
    fn a_transfer_is_bound_to_the_given_chain_id() {
        let from = Address::zero();
        let tx = build_transfer(from, from, 1, 2, 3, 45260);
        assert_eq!(tx.chain_id, 45260);
        assert_eq!(tx.fee, 2);
        assert_eq!(tx.nonce, 3);
        assert_eq!(tx.tx_type, TransactionType::Transfer);
    }

    const SOURCE_HASH: &str = "0909090909090909090909090909090909090909090909090909090909090909";

    /// Manifest validation is a gate: a manifest that passes produces an id.
    #[test]
    fn a_valid_project_yields_an_id() {
        let manifest = build_manifest("demo-app", SOURCE_HASH).unwrap();
        assert_eq!(manifest.project_id(), manifest.project_id());
    }

    /// A zero source hash does not name a project; no id must be computed.
    #[test]
    fn a_zero_source_hash_is_refused() {
        let zero = "0".repeat(64);
        let err =
            build_manifest("demo-app", &zero).expect_err("a zero source hash must be refused");
        assert!(err.contains("manifest refused"), "{err}");
    }

    /// A short digest must not be silently padded.
    #[test]
    fn a_short_digest_is_refused() {
        let err =
            parse_digest("--source-hash", "0x0909").expect_err("a short digest must be refused");
        assert!(err.contains("must be 32 bytes"), "{err}");
    }

    /// Binding passes for a record carrying the hash of the verified envelope.
    #[test]
    fn binding_a_proof_to_its_own_hash_passes() {
        let proof = "01".repeat(32);
        run_project_bind_proof("demo-app", SOURCE_HASH, "zkvm-smoke", &proof).unwrap();
    }

    /// A record whose own hash differs from the verified envelope is refused.
    /// The record used to be rewritten to the supplied hash before the
    /// comparison, so this case passed.
    #[test]
    fn binding_a_proof_to_another_hash_is_refused() {
        let other = "02".repeat(32);
        let err = run_project_bind_proof("demo-app", SOURCE_HASH, "zkvm-smoke", &other)
            .expect_err("a record speaking of another proof must be refused");
        assert!(err.contains("ProofFixtureHashMismatch"), "{err}");
    }

    /// A record absent from the manifest cannot be bound.
    #[test]
    fn binding_an_unknown_fixture_is_refused() {
        let proof = "01".repeat(32);
        let err = run_project_bind_proof("demo-app", SOURCE_HASH, "no-such-record", &proof)
            .expect_err("an unknown record must be refused");
        assert!(err.contains("no proof record named"), "{err}");
    }

    #[test]
    fn cli_fee_default_reads_network_base_fee() {
        use std::io::{Read as _, Write as _};
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("ephemeral loopback listener");
        let addr = listener.local_addr().expect("listener addr");
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).expect("read");
                let req = String::from_utf8_lossy(&buf[..n]);
                let payload = if req.contains("bud_estimateGas") {
                    r#"{"jsonrpc":"2.0","error":{"code":-32601,"message":"not wired"},"id":1}"#
                } else {
                    assert!(req.contains("bud_gasPrice"), "expected bud_gasPrice: {req}");
                    r#"{"jsonrpc":"2.0","result":"0x3b","id":1}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                stream.write_all(resp.as_bytes()).expect("write");
            }
        });
        let rpc_url = format!("http://{addr}");
        let draft = build_transfer(Address::zero(), Address::zero(), 100, 0, 0, 45261);
        // When `--fee` is omitted (`None`), `resolve_network_fee` queries the
        // node and adopts its live base fee (`0x3b` == 59).
        assert_eq!(
            resolve_network_fee(&rpc_url, None, Some(&draft)).unwrap(),
            59
        );
        // Explicit `--fee` overrides without contacting the node.
        assert_eq!(
            resolve_network_fee("http://127.0.0.1:1", Some(777), Some(&draft)).unwrap(),
            777
        );
        server.join().expect("mock RPC thread");
    }

    #[test]
    fn cli_explicit_zero_fee_is_refused_without_contacting_the_network() {
        let err = parse_positive_fee("0").expect_err("zero must not be accepted as a template");
        assert!(err.to_string().contains("greater than zero"));
        let draft = build_transfer(Address::zero(), Address::zero(), 100, 0, 0, 45261);
        assert!(resolve_network_fee("http://127.0.0.1:1", Some(0), Some(&draft)).is_err());
    }

    #[test]
    fn cli_auto_fee_refuses_exorbitant_rpc_quote_above_cap() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock RPC");
        let addr = listener.local_addr().expect("local addr");
        let server = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                // Malicious RPC quotes 10_000_000 atoms (10x DEFAULT_MAX_AUTO_FEE).
                let payload = r#"{"jsonrpc":"2.0","id":1,"result":"0x989680"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                stream.write_all(resp.as_bytes()).expect("write");
            }
        });
        let rpc_url = format!("http://{addr}");
        let draft = build_transfer(Address::zero(), Address::zero(), 100, 0, 0, 45261);
        let err = resolve_network_fee_with_cap(&rpc_url, None, Some(&draft), DEFAULT_MAX_AUTO_FEE)
            .expect_err("exorbitant auto-fee must be refused");
        assert!(
            err.contains("exceeds auto-fee ceiling"),
            "unexpected error: {err}"
        );
        server.join().expect("mock RPC thread");
    }

    /// A malformed CAIP-19 reference must be refused at the door; a valid one
    /// is bound verbatim; a bare hex local asset keeps its old path.
    #[test]
    fn bridge_asset_id_refuses_a_malformed_caip19_reference_before_hashing_it() {
        assert!(
            local_asset_bytes("eip155:1/erc20:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48").is_ok()
        );
        for malformed in [
            "",
            "eip155:1",
            "EIP155:1/erc20:0xabc",
            "eip155:1/erc20:0xabc/1/extra",
            "eip155:1/ERC20:0xabc",
        ] {
            let err = local_asset_bytes(malformed)
                .expect_err("a malformed CAIP-19 reference must be refused");
            assert!(
                err.contains("not a valid CAIP-19"),
                "refusal must name the grammar, got: {err}"
            );
        }
        // A hex local asset (no `:`) keeps the pre-existing path.
        assert_eq!(
            local_asset_bytes("0xdeadbeef").expect("hex"),
            vec![0xde, 0xad, 0xbe, 0xef]
        );
        assert!(local_asset_bytes("zz").is_err());
    }
}

/// The RPC gate on the client side (RT-002).
///
/// A node with `auth_required` - the default - answers every request without an
/// `x-api-key` header with `401 Unauthorized`. These tests drive the real
/// request path against a socket that records exactly what the CLI writes, so
/// "the key is sent" and "a 401 is reported as what it is" are both pinned.
#[cfg(test)]
mod rpc_auth_tests {
    use super::*;

    /// `bud domain work-witness` reads the three header files (one header a
    /// line or one run, the reader does not care) into the fault-proof
    /// transaction of the named domain, and a file the door would refuse on
    /// shape is refused here, before anything is signed.
    #[test]
    fn work_witness_reads_header_files_into_the_fault_proof_transaction() {
        use budlum_core::cross_domain::external::spec::DomainKey;
        use budlum_core::cross_domain::external::work_reorg::WorkReorgProof;

        let dir = tempfile::tempdir().unwrap();
        let header = |byte: u8| hex::encode([byte; 80]);
        let write = |name: &str, text: String| {
            let path = dir.path().join(name);
            std::fs::write(&path, text).unwrap();
            path
        };
        let shared = write("shared.hex", format!("{}\n{}\n", header(1), header(2)));
        let attested = write("attested.hex", format!("0x{}", header(3)));
        let witness = write("witness.hex", format!("{} {}\n", header(4), header(5)));
        let domain = hex::encode([0x7A; 32]);
        let expected = |shared_headers: Vec<u8>| {
            TransactionType::ExternalDomain(
                WorkReorgProof {
                    height: 906,
                    evidence_version: 1,
                    shared_headers,
                    attested_tail: vec![3u8; 80],
                    witness_tail: [[4u8; 80], [5u8; 80]].concat(),
                }
                .into_fault_proof(DomainKey([0x7A; 32])),
            )
        };

        assert_eq!(
            work_witness_tx(&domain, 906, 1, Some(&shared), &attested, &witness),
            Ok(expected([[1u8; 80], [2u8; 80]].concat()))
        );
        // The branches may part at the checkpoint: no shared file at all.
        assert_eq!(
            work_witness_tx(&domain, 906, 1, None, &attested, &witness),
            Ok(expected(Vec::new()))
        );

        let ragged = write("ragged.hex", hex::encode([6u8; 79]));
        assert!(work_witness_tx(&domain, 906, 1, None, &attested, &ragged)
            .unwrap_err()
            .contains("whole number of 80-byte headers"));
        let empty = write("empty.hex", String::new());
        assert!(work_witness_tx(&domain, 906, 1, None, &empty, &witness)
            .unwrap_err()
            .contains("at least one header above the fork point"));
        assert!(work_witness_tx("7a7a", 906, 1, None, &attested, &witness)
            .unwrap_err()
            .contains("--domain must be 32 bytes of hex"));
        let absent = dir.path().join("absent.hex");
        assert!(work_witness_tx(&domain, 906, 1, None, &attested, &absent)
            .unwrap_err()
            .contains("cannot read"));
    }

    /// The command line of `bud domain work-witness`: the two tails and the
    /// attestation they refute are required, the shared run is optional.
    #[test]
    fn work_witness_command_requires_both_tails_and_the_attestation() {
        let line = |extra: &[&str]| {
            let mut args = vec![
                "bud",
                "domain",
                "work-witness",
                "--key-file",
                "wallet.json",
                "--domain",
                "7a",
                "--height",
                "906",
                "--evidence-version",
                "1",
            ];
            args.extend_from_slice(extra);
            Cli::try_parse_from(args)
        };

        let cli = line(&[
            "--attested-tail",
            "attested.hex",
            "--witness-tail",
            "witness.hex",
        ])
        .expect("the two tails are a whole command line");
        let Command::Domain {
            action:
                DomainAction::WorkWitness {
                    height,
                    evidence_version,
                    shared_headers,
                    attested_tail,
                    witness_tail,
                    ..
                },
        } = cli.command
        else {
            panic!("the line names the work-witness command");
        };
        assert_eq!((height, evidence_version), (906, 1));
        assert_eq!(shared_headers, None);
        assert_eq!(attested_tail, std::path::PathBuf::from("attested.hex"));
        assert_eq!(witness_tail, std::path::PathBuf::from("witness.hex"));

        let with_shared = line(&[
            "--shared-headers",
            "shared.hex",
            "--attested-tail",
            "attested.hex",
            "--witness-tail",
            "witness.hex",
        ])
        .expect("the shared run is taken when it is given");
        assert!(matches!(
            with_shared.command,
            Command::Domain {
                action: DomainAction::WorkWitness {
                    shared_headers: Some(_),
                    ..
                }
            }
        ));

        assert!(
            line(&["--attested-tail", "attested.hex"]).is_err(),
            "a witness needs the competing branch"
        );
        assert!(
            line(&["--witness-tail", "witness.hex"]).is_err(),
            "a witness needs the attested branch"
        );
    }
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    /// Serve exactly one request, capture its bytes, and answer with `response`.
    fn serve_once(response: &'static str, captured: Arc<Mutex<Vec<u8>>>) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind an ephemeral port");
        let port = listener.local_addr().expect("local addr").port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("one connection");
            let mut buf: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 512];
            loop {
                let read = stream.read(&mut chunk).expect("read the request");
                if read == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..read]);
                if request_is_complete(&buf) {
                    break;
                }
            }
            captured
                .lock()
                .expect("capture lock")
                .extend_from_slice(&buf);
            stream
                .write_all(response.as_bytes())
                .expect("write response");
            stream.flush().expect("flush response");
        });
        port
    }

    /// Headers are all in, and the declared body length has been received.
    fn request_is_complete(buf: &[u8]) -> bool {
        let Ok(text) = std::str::from_utf8(buf) else {
            return false;
        };
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            return false;
        };
        let declared = head.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        });
        declared.is_some_and(|len| body.len() >= len)
    }

    fn request_text(captured: &Arc<Mutex<Vec<u8>>>) -> String {
        let bytes = captured.lock().expect("capture lock").clone();
        String::from_utf8(bytes).expect("the client writes UTF-8")
    }

    #[test]
    fn register_poa_commits_the_authority_keys() {
        use budlum_core::domain::finality_adapter::poa_pq_authority_set_hash;
        use budlum_core::domain::quorum_keys::{generate_poa, poa_authority_keys};
        let operator = Address::from([0x41; 32]);
        let (_, record) = generate_poa(3, 4242).expect("keys");
        let domain = poa_domain(4242, 4242, operator, &record).expect("valid PoA domain");
        assert_eq!(domain.kind, budlum_core::domain::ConsensusKind::PoA);
        assert_eq!(domain.operator, Some(operator));
        assert!(domain.bridge_enabled);
        let keys = poa_authority_keys(&record.poa_authority_keys).expect("keys");
        assert_eq!(
            domain.validator_set_hash,
            poa_pq_authority_set_hash(&domain, &keys).unwrap()
        );

        let mut too_short = record.clone();
        too_short.poa_authority_keys.truncate(2);
        assert!(poa_domain(4242, 4242, operator, &too_short)
            .unwrap_err()
            .contains("3 to 16 PoA authorities, not 2"));
        let mut duplicate = record;
        duplicate.poa_authority_keys[2] = duplicate.poa_authority_keys[1].clone();
        assert!(poa_domain(4242, 4242, operator, &duplicate)
            .unwrap_err()
            .contains("twice"));
    }

    #[test]
    fn register_bft_commits_keys_that_prove_themselves() {
        use budlum_core::consensus::ldf::sig::BudlRow;
        use budlum_core::domain::quorum_keys::{bft_validator_set_hash, generate_bft};
        let operator = Address::from([0x42; 32]);
        let record = generate_bft(4, 4243, BudlRow::TestFast, 0)
            .expect("keys")
            .record;
        let domain = bft_domain(4243, 4243, operator, &record).expect("valid BFT domain");
        let entries: Vec<_> = record
            .bft_validators
            .iter()
            .map(|validator| validator.entry().unwrap())
            .collect();
        assert_eq!(
            domain.validator_set_hash,
            bft_validator_set_hash(&entries).unwrap()
        );
        // The proofs of possession name the chain id.
        assert!(bft_domain(4243, 4244, operator, &record).is_err());
        let mut short = record;
        short.bft_validators.truncate(3);
        assert!(bft_domain(4243, 4243, operator, &short)
            .unwrap_err()
            .contains("4 to 48 BFT validators, not 3"));
    }

    #[test]
    fn the_cli_sends_the_operator_key_as_a_header() {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let port = serve_once(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"result\":4242}",
            Arc::clone(&captured),
        );
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"bud_getStatus","params":[]}"#;
        let answer = http_post_json_with_key("127.0.0.1", port, body, Some("sekret-key"))
            .expect("an authorised call succeeds");
        assert_eq!(answer, "{\"result\":4242}");

        let request = request_text(&captured);
        assert!(
            request.contains("\r\nx-api-key: sekret-key\r\n"),
            "the key must travel as the header the server reads: {request}"
        );
        assert!(
            request.ends_with(body),
            "the key must not disturb the JSON body: {request}"
        );
        assert!(
            !request.starts_with("x-api-key"),
            "the key must not become the request line: {request}"
        );
    }

    #[test]
    fn no_configured_key_sends_no_header() {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let port = serve_once(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
            Arc::clone(&captured),
        );
        http_post_json_with_key("127.0.0.1", port, "{}", None).expect("no key, open node");
        let request = request_text(&captured);
        assert!(
            !request.to_ascii_lowercase().contains("x-api-key"),
            "an unset key must not be sent as an empty header: {request}"
        );
    }

    #[test]
    fn a_read_past_the_rate_waits_for_the_nodes_minute_and_a_write_does_not() {
        use budlum_core::bud::client::{is_rate_limited, RATE_WAITS};
        assert!(RATE_WAITS.iter().sum::<u32>() > 60);
        // As `rpc/server.rs` refuses: before the call is read, and inside it.
        let outside = || Err("RPC HTTP 429: \"Too many requests\"".to_owned());
        let inside =
            serde_json::json!({ "error": { "code": -32005, "message": "Too many requests" } });
        let slept = std::cell::RefCell::new(Vec::new());
        let sleep = |d: Duration| slept.borrow_mut().push(d.as_secs());
        let mut answers = vec![Ok(serde_json::json!(7)), rpc_result(&inside), outside()];
        let got = past_the_rate(&RATE_WAITS, sleep, || answers.pop().unwrap());
        assert_eq!(got, Ok(serde_json::json!(7)));
        assert_eq!(slept.take(), [1, 2]);

        // It gives up in the end, and nobody waits again for that.
        let given_up = past_the_rate(&RATE_WAITS, sleep, outside).unwrap_err();
        assert!(!is_rate_limited(&given_up));
        assert_eq!(slept.take(), RATE_WAITS.map(u64::from));
        // Any other error is final, and so is a refusal with no waits: a
        // transaction.
        let other = || Err("JSON-RPC error: no".to_owned());
        assert!(past_the_rate(&RATE_WAITS, sleep, other).is_err());
        assert_eq!(past_the_rate(&[], sleep, outside), outside());
        assert!(slept.take().is_empty());
        assert!(!repeats_safely("bud_sendTransaction"));
    }

    #[test]
    fn a_429_names_the_rate_limit_instead_of_a_json_parse_error() {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let port = serve_once(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Type: text/plain\r\nContent-Length: 17\r\n\r\nToo many requests",
            Arc::clone(&captured),
        );
        let error = http_post_json_with_key("127.0.0.1", port, "{}", Some("private-api-key"))
            .expect_err("a throttled write must fail closed, never parse plain text as JSON");
        assert!(error.contains("RPC HTTP 429"), "{error}");
        assert!(error.contains("Too many requests"), "{error}");
        assert!(!error.contains("private-api-key"), "no key in diagnostics");
        assert_eq!(
            request_text(&captured).matches("POST / HTTP/1.1").count(),
            1
        );
    }

    /// A node over its rate that closed while a long call was still being
    /// sent: the call is sent again after a wait, not given up.
    #[test]
    fn a_call_cut_while_it_was_sent_is_sent_again() {
        let mut asked = 0;
        let waited = std::cell::Cell::new(0u64);
        let answer = past_the_rate(
            &budlum_core::bud::client::RATE_WAITS,
            |d| waited.set(waited.get() + d.as_secs()),
            || {
                asked += 1;
                if asked < 4 {
                    Err(format!("{REQUEST_WRITE_ERROR}: Broken pipe"))
                } else {
                    Ok(serde_json::json!(true))
                }
            },
        );
        assert_eq!(answer, Ok(serde_json::json!(true)));
        assert_eq!((asked, waited.get()), (4, 7));
        // Nothing that may have changed the chain is sent twice.
        let mut asked = 0;
        assert!(past_the_rate(
            &[],
            |_| (),
            || {
                asked += 1;
                Err(format!("{REQUEST_WRITE_ERROR}: Broken pipe"))
            }
        )
        .is_err());
        assert_eq!(asked, 1);
    }

    #[test]
    fn an_empty_success_reply_is_not_a_json_result() {
        let port = serve_once(
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            Arc::new(Mutex::new(Vec::new())),
        );
        let error = http_post_json_with_key("127.0.0.1", port, "{}", None)
            .expect_err("empty body must be attributed to HTTP, not JSON parsing");
        assert!(error.contains("HTTP 200 returned an empty body"), "{error}");
    }

    /// Asking twice for a balance is harmless; sending a transaction, a
    /// message or a purchase twice is not.
    #[test]
    fn only_a_call_that_changes_nothing_is_asked_again() {
        for method in ["bud_getNonce", "bud_storageGetPlacement", "bud_gasPrice"] {
            assert!(repeats_safely(method), "{method}");
        }
        for method in [
            "bud_sendRawTransaction",
            "bud_sendTxBundle",
            "bud_partySend",
            "bud_livePush",
            "bud_ticketPurchase",
            "bud_storagePutMember",
        ] {
            assert!(!repeats_safely(method), "{method}");
        }
    }

    #[test]
    fn a_401_names_the_missing_key_instead_of_a_parse_error() {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let port = serve_once(
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 12\r\n\r\nUnauthorized",
            Arc::clone(&captured),
        );
        let error = http_post_json_with_key("127.0.0.1", port, "{}", None)
            .expect_err("an unauthenticated call is refused");
        assert!(
            error.contains("HTTP 401"),
            "the refusal must name the status, got: {error}"
        );
        assert!(
            error.contains(budlum_core::rpc::client_auth::API_KEY_FILE_ENV),
            "the refusal must name the setting that fixes it, got: {error}"
        );
        assert!(
            error.contains("requires the operator key"),
            "the refusal must name the cause, got: {error}"
        );
    }

    #[test]
    fn bns_sell_list_parser_enforces_bud_names_and_prices() {
        let ok = parse_bns_sell_list(
            "# comment\n\
             ayaz.bud 50000\n\
             bids.bud, 125000, 36500\n",
            10_000,
        )
        .expect("valid batch file parses");
        assert_eq!(
            ok,
            vec![
                ("ayaz.bud".to_string(), 50_000, 10_000),
                ("bids.bud".to_string(), 125_000, 36_500),
            ]
        );
        assert!(parse_bns_sell_list("bids 50000\n", 10_000).is_err());
        assert!(parse_bns_sell_list("ab.bud 50000\n", 10_000).is_err());
        assert!(parse_bns_sell_list("ayaz.bud 0\n", 10_000).is_err());
        assert!(parse_bns_sell_list("ayaz.bud 100\nayaz.bud 200\n", 10_000).is_err());
    }

    /// A public upload of `content` through the gateway's session path
    /// (`bud_storageUploadOpen`, `Chunk`, `Finish`), as holders receive it.
    fn session_upload(
        content: &[u8],
        profile: &budlum_core::bud::limits::Profile,
        registry: &budlum_core::bud::registry::BudRegistry,
    ) -> budlum_core::bud::pipeline::PreparedUpload {
        let params = *registry.params();
        let mut sessions = budlum_core::bud::upload::UploadSessionManager::new(params.limits);
        let sid = sessions
            .open_session_for_days(
                ([0x5A; 32], [0; 16]),
                content.len() as u64,
                0,
                30,
                false,
                (1, &params),
            )
            .unwrap();
        sessions.append_chunk(sid, content, 1).unwrap();
        let done = sessions.finish_session(sid, profile, registry, 1).unwrap();
        budlum_core::bud::pipeline::PreparedUpload {
            record: done.record,
            segments: done.segments,
            segment_roots: done.segment_roots,
        }
    }

    /// The registry of a testnet chain.
    fn testnet_registry() -> budlum_core::bud::registry::BudRegistry {
        let mut registry = budlum_core::bud::registry::BudRegistry::default();
        registry.set_params(budlum_core::bud::params::BudParams::TESTNET);
        registry
    }

    /// `bud domain selftest --spec-file` runs the registration's admission
    /// test for a family the flag form does not know: a spec and policy read
    /// from files reach `admit_spec`, a golden sample the spec cannot verify
    /// is not admitted, and a file that is not a spec is refused by name.
    #[test]
    fn selftest_spec_file_runs_the_registration_admission_test() {
        use budlum_core::cross_domain::external::{
            AdapterSpec, RawConsensusEvidence, VerificationPolicy,
        };
        let dir = tempfile::tempdir().unwrap();
        let spec = AdapterSpec::BabylonEots {
            network: "babylon-test".to_string(),
            pinned: None,
        };
        let spec_file = dir.path().join("spec.json");
        std::fs::write(&spec_file, serde_json::to_string(&spec).unwrap()).unwrap();
        let policy = VerificationPolicy::strict(7);
        let policy_file = dir.path().join("policy.json");
        std::fs::write(&policy_file, serde_json::to_string(&policy).unwrap()).unwrap();
        let golden = RawConsensusEvidence {
            adapter: budlum_core::cross_domain::external::AdapterId([0x01; 32]),
            evidence_version: 1,
            network: "babylon-test".to_string(),
            payload: vec![0xFF; 16],
            declared_height: 1,
            declared_root: [0u8; 32],
            submitter: Address::zero(),
        };
        let report =
            selftest_spec_report(&spec_file, Some(&policy_file), golden.clone(), 0).unwrap();
        assert_eq!(
            report,
            budlum_core::cross_domain::external::intake::admit_spec(&spec, golden.clone(), &policy)
        );
        assert!(!report.admitted);
        assert!(!report.golden_verified);

        let junk = dir.path().join("junk.json");
        std::fs::write(&junk, "{\"NoSuchFamily\":{}}").unwrap();
        assert!(selftest_spec_report(&junk, None, golden, 0)
            .unwrap_err()
            .contains("is not an adapter spec"));
    }

    /// `bud governance propose` and `vote` lay out the payload the executor
    /// reads: a proposal built from a file is created, and a vote on it is
    /// counted.
    #[test]
    fn governance_doors_build_transactions_the_executor_accepts() {
        use budlum_core::core::account::AccountState;
        use budlum_core::core::governance::ProposalType;
        use budlum_core::execution::executor::Executor;

        let dir = tempfile::tempdir().unwrap();
        let verifier = Address::from([0x5A; 32]);
        let file = dir.path().join("proposal.json");
        std::fs::write(
            &file,
            serde_json::to_string(&ProposalType::WhitelistVerifier { address: verifier }).unwrap(),
        )
        .unwrap();
        let kp = KeyPair::generate().unwrap();
        let validator = Address::from(kp.public_key_bytes());
        let mut state = AccountState::new();
        state.add_balance(&validator, 1_000_000);
        state.add_validator(validator, 1_000);

        let fee = state.required_governance_proposal_fee(&validator);
        let mut propose = Transaction::new_with_chain_id(
            validator,
            Address::zero(),
            0,
            fee,
            0,
            proposal_payload(&file, 10).unwrap(),
            45261,
            TransactionType::Vote,
        );
        propose.max_fee = fee;
        propose.sign(&kp);
        Executor::apply_transaction_checked(&mut state, &propose).unwrap();
        assert_eq!(state.governance.proposals.len(), 1);
        let proposal = state.governance.proposals[0].clone();
        assert_eq!(
            proposal.p_type,
            ProposalType::WhitelistVerifier { address: verifier }
        );

        let mut vote = Transaction::new_with_chain_id(
            validator,
            Address::zero(),
            0,
            state.base_fee,
            1,
            vote_payload(proposal.id, true),
            45261,
            TransactionType::Vote,
        );
        vote.max_fee = state.base_fee;
        vote.sign(&kp);
        Executor::apply_transaction_checked(&mut state, &vote).unwrap();
        let counted = &state.governance.proposals[0];
        assert_eq!(counted.voters.get(&validator), Some(&true));
        assert!(counted.votes_for > 0);

        // A file that is not a proposal is refused before anything is signed.
        let junk = dir.path().join("junk.json");
        std::fs::write(&junk, "{\"NoSuchProposal\":1}").unwrap();
        assert!(proposal_payload(&junk, 10)
            .unwrap_err()
            .contains("is not a governance proposal"));
    }

    /// `bud tx submit` reads the JSON form of an existing transaction type
    /// back into the same value, and the transaction it carries executes: a
    /// `PoA` application lands in the onboarding record.
    #[test]
    fn tx_submit_reads_a_transaction_type_the_executor_accepts() {
        use budlum_core::core::account::AccountState;
        use budlum_core::execution::executor::Executor;
        use budlum_core::registry::poa_onboarding::PoAOnboardingTx;

        let dir = tempfile::tempdir().unwrap();
        let tx_type = TransactionType::PoaOnboarding(PoAOnboardingTx::SubmitApplication {
            domain: 4,
            kyc_commitment: [7u8; 32],
        });
        let file = dir.path().join("tx-type.json");
        std::fs::write(&file, serde_json::to_string(&tx_type).unwrap()).unwrap();
        let read = read_tx_type_file(&file).unwrap();
        assert_eq!(read, tx_type);

        let kp = KeyPair::generate().unwrap();
        let applicant = Address::from(kp.public_key_bytes());
        let mut state = AccountState::new();
        state.add_balance(&applicant, 2_000_000);
        state.poa_onboarding.add_admin(4, Address::from([0x61; 32]));
        let fee = state.base_fee.max(1);
        let mut tx = Transaction::new_with_chain_id(
            applicant,
            Address::zero(),
            0,
            fee,
            0,
            Vec::new(),
            45261,
            read,
        );
        tx.max_fee = fee;
        tx.sign(&kp);
        Executor::apply_transaction_checked(&mut state, &tx).unwrap();
        let record = state
            .poa_onboarding
            .get_domain_record(4, 0, &state.poa_compliance);
        assert_eq!(record.members.len(), 1);
        assert_eq!(record.members[0].account, applicant);

        let junk = dir.path().join("junk.json");
        std::fs::write(&junk, "[1,2,3]").unwrap();
        assert!(read_tx_type_file(&junk)
            .unwrap_err()
            .contains("is not a transaction type"));
    }

    #[test]
    fn a_published_site_manifest_executes_in_consensus_and_its_proof_verifies() {
        use budlum_core::bud::content_ref::ContentRef;
        use budlum_core::core::account::AccountState;
        use budlum_core::execution::executor::Executor;
        use budlum_core::web_gateway::manifest::{Route, SiteManifest};

        // A site is one public object per file and a manifest naming them.
        let profile = budlum_core::bud::limits::Profile::P0;
        let page = b"<!doctype html><html><body><h1>Hello ayaz.bud</h1></body></html>";
        let page_upload = session_upload(page, &profile, &testnet_registry());
        let page_ref = ContentRef::new(
            page_upload.record.content_id,
            page_upload.record.commitment,
            None,
        )
        .unwrap();
        let mut routes = std::collections::BTreeMap::new();
        routes.insert(
            "/index.html".to_owned(),
            Route {
                content: page_ref,
                mime: "text/html".to_owned(),
            },
        );
        let manifest_bytes = serde_json::to_vec(&SiteManifest {
            index: "/index.html".to_owned(),
            routes,
            csp: None,
        })
        .unwrap();
        let served = SiteManifest::from_json_bytes(&manifest_bytes).unwrap();
        assert_eq!(served.resolve("/").unwrap().content, page_ref);
        let manifest_upload = session_upload(&manifest_bytes, &profile, &testnet_registry());
        let cref = ContentRef::new(
            manifest_upload.record.content_id,
            manifest_upload.record.commitment,
            None,
        )
        .unwrap();

        // Acquire `ayaz.bud` via real Primary marketplace (`BnsCreateOffer` + `BnsBuyName`),
        // then execute the 3 prepared site-publish transactions (`BudTx::RegisterObject`,
        // `BnsSetContent`, `BnsSetRecords`) through `Executor::apply_transaction_checked`!
        let seller_kp = KeyPair::generate().unwrap();
        let seller = Address::from(seller_kp.public_key_bytes());
        let kp = KeyPair::generate().unwrap();
        let alice = Address::from(kp.public_key_bytes());
        let mut state = AccountState::new();
        state.epoch_index = 5;
        state.add_balance(&seller, 50_000_000_000);
        state.add_balance(&alice, 50_000_000_000);
        // The record names no custodian: the chain draws them by rule from
        // the active validators, and refuses a record while fewer than four
        // Full custodians stand.
        for _ in 0..4 {
            let custodian = Address::from(KeyPair::generate().unwrap().public_key_bytes());
            state.add_validator(custodian, 1_000);
        }
        let directory = state.bud_custody_directory();
        state.bud.set_directory(directory);
        state.bns_registry.set_primary_sellers([seller]).unwrap();

        let offer_req = budlum_core::bns::CreateNameOffer {
            name: "ayaz.bud".to_string(),
            price_atoms: 10_000,
            duration: 100,
            kind: budlum_core::bns::OfferKind::Primary,
            expires_at_epoch: 50,
        };
        let mut offer_tx = Transaction::new_with_chain_id(
            seller,
            Address::zero(),
            0,
            1_000,
            0,
            bincode::serialize(&offer_req).unwrap(),
            45261,
            TransactionType::BnsCreateOffer,
        );
        offer_tx.max_fee = 1_000;
        offer_tx.sign(&seller_kp);
        Executor::apply_transaction_checked(&mut state, &offer_tx).unwrap();

        let mut buy_tx = Transaction::new_with_chain_id(
            alice,
            Address::zero(),
            10_000,
            1_000,
            0,
            bincode::serialize(&0u64).unwrap(),
            45261,
            TransactionType::BnsBuyName,
        );
        buy_tx.max_fee = 1_000;
        buy_tx.sign(&kp);
        Executor::apply_transaction_checked(&mut state, &buy_tx).unwrap();

        // Both objects are registered, then the name points at the manifest.
        let mut nonce = 1;
        for upload in [&page_upload, &manifest_upload] {
            let register = budlum_core::bud::tx::BudTx::RegisterObject {
                record: upload.record.clone(),
                lifetime_epochs: 100,
                gateway: None,
                max_fee: None,
                ticket: None,
            };
            let mut tx = Transaction::new_with_chain_id(
                alice,
                Address::zero(),
                0,
                1_000,
                nonce,
                Vec::new(),
                45261,
                TransactionType::Bud(Box::new(register)),
            );
            tx.max_fee = 1_000;
            tx.sign(&kp);
            Executor::apply_transaction_checked(&mut state, &tx).unwrap();
            nonce += 1;
        }
        let mut bind = Transaction::new_with_chain_id(
            alice,
            Address::zero(),
            0,
            1_000,
            nonce,
            bincode::serialize(&("ayaz.bud".to_owned(), Some(cref))).unwrap(),
            45261,
            TransactionType::BnsSetContent,
        );
        bind.max_fee = 1_000;
        bind.sign(&kp);
        Executor::apply_transaction_checked(&mut state, &bind).unwrap();

        assert_eq!(
            state.bns_registry.resolve_content("ayaz.bud", 6),
            Some(cref)
        );

        // Verify JSON proof roundtrip through `parse_and_verify_bns_proof_json`!
        let proof = state.bns_registry.prove_name("ayaz.bud", 6);
        let t = proof.entry.as_ref().unwrap();
        // The node sends the extras pre-image beside the digest, as
        // `bns_getProof` does: without it the address is not bound.
        let extras_json = |e: &budlum_core::bns::types::BnsBranchExtras| {
            serde_json::json!({
                "address": e.address.map(|a| format!("0x{}", a.to_hex())),
                "consensus_domain_id": e.consensus_domain_id,
                "storage_domain_id": e.storage_domain_id,
                "storage_root_height": e.storage_root_height,
                "subdomains": e.subdomains.iter()
                    .map(|(label, sub)| (label.clone(), sub.to_json()))
                    .collect::<std::collections::BTreeMap<_, _>>(),
                "records": e.records,
            })
        };
        let proof_json = serde_json::json!({
            "name": proof.name,
            "included": proof.included,
            "epoch": proof.epoch,
            "names_count": proof.names_count,
            "bns_root": format!("0x{}", hex::encode(proof.bns_root)),
            "meta_digest": format!("0x{}", hex::encode(proof.meta_digest)),
            "entry": {
                "name": t.name,
                "owner": format!("0x{}", t.owner.to_hex()),
                "address": t.address.map(|a| format!("0x{}", a.to_hex())),
                "expires_at": t.expires_at,
                "content": t.content.as_ref().map(budlum_core::bns::types::content_ref_to_json),
                "storage_root": t.storage_root.map(|s| format!("0x{}", hex::encode(s))),
                "extras_digest": format!("0x{}", hex::encode(t.extras_digest)),
                "leaf": format!("0x{}", hex::encode(t.leaf)),
                "siblings": t.siblings.iter().map(|s| format!("0x{}", hex::encode(s))).collect::<Vec<_>>(),
                "extras": t.extras.as_ref().map(extras_json),
            },
            "absence": serde_json::Value::Null,
        });
        let trusted = BnsHeaderAnchor {
            bns_root: state.bns_registry.root(),
            epoch: 6,
        };
        let (_, verified_owner) =
            parse_and_verify_bns_proof_json(&proof_json, "ayaz.bud", &trusted).unwrap();
        assert_eq!(verified_owner, Some(alice));

        // A forged self-consistent BNS tree built by a malicious RPC node for
        // the same name (pointing to an attacker address) MUST fail against the
        // caller's trusted header anchor.
        let mut fake_registry = state.bns_registry.clone();
        let attacker = Address::from([0x99u8; 32]);
        fake_registry
            .transfer("ayaz.bud", &alice, attacker, 6)
            .unwrap();
        let fake_proof = fake_registry.prove_name("ayaz.bud", 6);
        let ft = fake_proof.entry.as_ref().unwrap();
        let fake_proof_json = serde_json::json!({
            "name": fake_proof.name,
            "included": fake_proof.included,
            "epoch": fake_proof.epoch,
            "names_count": fake_proof.names_count,
            "bns_root": format!("0x{}", hex::encode(fake_proof.bns_root)),
            "meta_digest": format!("0x{}", hex::encode(fake_proof.meta_digest)),
            "entry": {
                "name": ft.name,
                "owner": format!("0x{}", ft.owner.to_hex()),
                "address": ft.address.map(|a| format!("0x{}", a.to_hex())),
                "expires_at": ft.expires_at,
                "content": ft.content.as_ref().map(budlum_core::bns::types::content_ref_to_json),
                "storage_root": ft.storage_root.map(|s| format!("0x{}", hex::encode(s))),
                "extras_digest": format!("0x{}", hex::encode(ft.extras_digest)),
                "leaf": format!("0x{}", hex::encode(ft.leaf)),
                "siblings": ft.siblings.iter().map(|s| format!("0x{}", hex::encode(s))).collect::<Vec<_>>(),
                "extras": ft.extras.as_ref().map(extras_json),
            },
            "absence": serde_json::Value::Null,
        });
        assert!(parse_and_verify_bns_proof_json(&fake_proof_json, "ayaz.bud", &trusted).is_err());

        let mut forged_json = proof_json;
        forged_json["bns_root"] = serde_json::json!(format!("0x{}", "ee".repeat(32)));
        assert!(parse_and_verify_bns_proof_json(&forged_json, "ayaz.bud", &trusted).is_err());
    }

    #[test]
    fn finality_cli_verifiers_accept_valid_proofs_and_reject_forged_payloads() {
        use budlum_core::consensus::universal_finality::{
            compose as compose_global_finality_certificate, DomainFinalityEntry, FinalityGuarantee,
            FinalityReversibility, FinalityVerdict, FINALITY_BINDS_ALL,
        };
        use budlum_core::crypto::facts::QuantumClass;

        let make_entry = |id: u32| DomainFinalityEntry {
            domain_id: id,
            height: 100 + u64::from(id),
            checkpoint_height: 200,
            state_root: [u8::try_from(id).unwrap_or(1); 32],
            adapter_id: "pow-header-v1".to_owned(),
            adapter_version: 1,
            finality_proof_hash: [0x11; 32],
            guarantee_backing_hash: [0x22; 32],
            bond_atoms: 1_000_000,
            binds: budlum_core::consensus::universal_finality::FinalityBinds::ALL,
            guarantee: FinalityGuarantee {
                reversibility: FinalityReversibility::ProbabilisticWork { confirmations: 6 },
                quantum_posture: QuantumClass::Hash,
                attestation: FINALITY_BINDS_ALL,
                slashable_backing: false,
                data_availability: false,
                fault_tolerance_bps: 4_999,
            },
            independence_group_id: None,
            verdict: FinalityVerdict::Established,
        };

        let cert = compose_global_finality_certificate(&[make_entry(1), make_entry(2)])
            .expect("compose certificate");
        let p1 = cert.prove_domain(1).expect("proof 1");
        let p2 = cert.prove_domain(2).expect("proof 2");

        let cert_resp = serde_json::json!({
            "certificateDigest": format!("0x{}", hex::encode(cert.certificate_digest)),
            "certificate": cert,
        });
        assert!(verify_certificate_rpc_response(&cert_resp).is_ok());

        let mut forged_cert = cert_resp;
        forged_cert["certificateDigest"] = serde_json::json!(format!("0x{}", "ff".repeat(32)));
        assert!(verify_certificate_rpc_response(&forged_cert).is_err());

        // Inclusion proofs are judged against the locally verified
        // certificate's own bucket roots - an RPC-chosen root is never an
        // input, so a root the server forges can prove nothing.
        assert!(p1.verify(&cert.bucket_root(p1.bucket)));
        assert!(p2.verify(&cert.bucket_root(p2.bucket)));
        assert!(!p1.verify(&[0u8; 32]));
    }
}

/// The finality commands' trust input. `bud finality show|route` print
/// `integrityVerified` / `proofsVerified`, the route's value admission and its
/// safe outflow ceiling; these tests pin that none of that is reported unless
/// the certificate matched an anchor the operator supplied, and that the
/// refusal happens before the RPC node is contacted at all.
#[cfg(test)]
mod finality_anchor_tests {
    use super::*;
    use budlum_core::consensus::universal_finality::{
        compose as compose_global_finality_certificate, DomainFinalityEntry, FinalityGuarantee,
        FinalityReversibility, FinalityVerdict, GlobalFinalityCertificate, FINALITY_BINDS_ALL,
    };
    use budlum_core::crypto::facts::QuantumClass;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    const CHECKPOINT: u64 = 200;

    /// A row an RPC node is free to invent: any domain, any state root, the
    /// strongest-looking guarantee `compose` accepts.
    fn row(domain_id: u32, state_byte: u8) -> DomainFinalityEntry {
        DomainFinalityEntry {
            domain_id,
            height: 100 + u64::from(domain_id),
            checkpoint_height: CHECKPOINT,
            state_root: [state_byte; 32],
            adapter_id: "pow-header-v1".to_owned(),
            adapter_version: 1,
            finality_proof_hash: [0x11; 32],
            guarantee_backing_hash: [0x22; 32],
            bond_atoms: 1_000_000,
            binds: budlum_core::consensus::universal_finality::FinalityBinds::ALL,
            guarantee: FinalityGuarantee {
                reversibility: FinalityReversibility::ProbabilisticWork { confirmations: 6 },
                quantum_posture: QuantumClass::Hash,
                attestation: FINALITY_BINDS_ALL,
                slashable_backing: false,
                data_availability: false,
                fault_tolerance_bps: 4_999,
            },
            independence_group_id: None,
            verdict: FinalityVerdict::Established,
        }
    }

    fn honest() -> GlobalFinalityCertificate {
        compose_global_finality_certificate(&[row(1, 0x01), row(2, 0x02)])
            .expect("compose the honest certificate")
    }

    /// Self-consistent forgery: recomposed from invented rows, so it passes
    /// `verify_integrity` - exactly what a hostile node can serve.
    fn forged() -> GlobalFinalityCertificate {
        compose_global_finality_certificate(&[row(1, 0xEE), row(2, 0xEF)])
            .expect("compose the forged certificate")
    }

    fn digest_hex(cert: &GlobalFinalityCertificate) -> String {
        format!("0x{}", hex::encode(cert.certificate_digest))
    }

    /// Read one HTTP request: headers, then exactly `Content-Length` body bytes.
    fn read_request(stream: &mut TcpStream) -> String {
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = stream.read(&mut chunk).unwrap_or(0);
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..n]);
            let text = String::from_utf8_lossy(&raw).into_owned();
            if let Some(split) = text.find("\r\n\r\n") {
                let wanted = text[..split]
                    .lines()
                    .find_map(|line| {
                        let lower = line.to_ascii_lowercase();
                        lower
                            .strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                if raw.len() >= split + 4 + wanted {
                    break;
                }
            }
        }
        String::from_utf8_lossy(&raw).into_owned()
    }

    /// Serve `cert` as the `bud_getFinalityCertificate` result to at most one
    /// request. The receiver yields the request if one arrived; the listener
    /// gives up after a bounded wait, so a refused call never hangs the test.
    fn serve(cert: &GlobalFinalityCertificate) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock RPC");
        listener
            .set_nonblocking(true)
            .expect("non-blocking mock RPC");
        let addr = listener.local_addr().expect("mock RPC address");
        let payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "certificateDigest": digest_hex(cert),
                "certificate": cert,
            },
        })
        .to_string();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).expect("blocking stream");
                        let request = read_request(&mut stream);
                        let reply = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            payload.len(),
                            payload
                        );
                        let _ = stream.write_all(reply.as_bytes());
                        let _ = tx.send(request);
                        return;
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        });
        (format!("http://{addr}"), rx)
    }

    fn contacted(rx: &mpsc::Receiver<String>) -> bool {
        rx.recv_timeout(Duration::from_millis(300)).is_ok()
    }

    #[test]
    fn show_refuses_a_self_consistent_forgery_when_no_anchor_is_given() {
        let (url, rx) = serve(&forged());
        let err = run_finality_show(&url, None, None, None, None)
            .expect_err("an unanchored certificate must not be reported as verified");
        assert!(
            err.contains("--trusted-finality-digest"),
            "unexpected error: {err}"
        );
        assert!(!contacted(&rx), "the refusal must precede any RPC traffic");
    }

    #[test]
    fn route_refuses_a_self_consistent_forgery_when_no_anchor_is_given() {
        let (url, rx) = serve(&forged());
        let err = run_finality_route(&url, 1, 2, None, None)
            .expect_err("an unanchored route must not be reported as admitting value");
        assert!(
            err.contains("--trusted-finality-digest"),
            "unexpected error: {err}"
        );
        assert!(!contacted(&rx), "the refusal must precede any RPC traffic");
    }

    #[test]
    fn a_digest_without_its_checkpoint_is_not_an_anchor() {
        let forged = forged();
        let (url, rx) = serve(&forged);
        let err = run_finality_show(&url, None, None, Some(&digest_hex(&forged)), None)
            .expect_err("half an anchor must be refused");
        assert!(
            err.contains("must be provided together"),
            "unexpected error: {err}"
        );
        assert!(!contacted(&rx), "the refusal must precede any RPC traffic");
    }

    #[test]
    fn an_honest_anchor_rejects_the_forgery_on_both_commands() {
        let anchor = digest_hex(&honest());
        let (url, _rx) = serve(&forged());
        let err = run_finality_show(&url, None, None, Some(&anchor), Some(CHECKPOINT))
            .expect_err("forged certificate against an honest anchor");
        assert!(
            err.contains("does not match certificate digest"),
            "unexpected error: {err}"
        );
        let (url, _rx) = serve(&forged());
        let err = run_finality_route(&url, 1, 2, Some(&anchor), Some(CHECKPOINT))
            .expect_err("forged route against an honest anchor");
        assert!(
            err.contains("does not match certificate digest"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn an_anchored_show_asks_the_node_for_the_anchored_checkpoint() {
        let honest = honest();
        let (url, rx) = serve(&honest);
        run_finality_show(
            &url,
            None,
            None,
            Some(&digest_hex(&honest)),
            Some(CHECKPOINT),
        )
        .expect("the honest certificate verifies against its own anchor");
        let request = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("one RPC request");
        assert!(
            request.contains(&format!("\"params\":[{CHECKPOINT}]")),
            "the certificate must be requested at the anchored height, got: {request}"
        );
    }

    /// Serve `replies` in order, one per request: the certificate first, then
    /// whatever the node answers next. Every request body is yielded in order.
    fn serve_sequence(replies: &[serde_json::Value]) -> (String, mpsc::Receiver<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock RPC");
        listener
            .set_nonblocking(true)
            .expect("non-blocking mock RPC");
        let addr = listener.local_addr().expect("mock RPC address");
        let payloads: Vec<String> = replies
            .iter()
            .enumerate()
            .map(|(i, result)| {
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": i + 1,
                    "result": result,
                })
                .to_string()
            })
            .collect();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            for payload in payloads {
                let mut stream = loop {
                    if Instant::now() >= deadline {
                        return;
                    }
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(_) => std::thread::sleep(Duration::from_millis(10)),
                    }
                };
                stream.set_nonblocking(false).expect("blocking stream");
                let request = read_request(&mut stream);
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = stream.write_all(reply.as_bytes());
                let _ = tx.send(request);
            }
        });
        (format!("http://{addr}"), rx)
    }

    fn certificate_reply(cert: &GlobalFinalityCertificate) -> serde_json::Value {
        serde_json::json!({
            "certificateDigest": digest_hex(cert),
            "certificate": cert,
        })
    }

    #[test]
    fn route_refuses_when_the_node_reports_an_active_crqc_alarm() {
        let honest = honest();
        let (url, rx) = serve_sequence(&[
            certificate_reply(&honest),
            serde_json::json!({ "crqcAlarmActive": true }),
        ]);
        let err = run_finality_route(&url, 1, 2, Some(&digest_hex(&honest)), Some(CHECKPOINT))
            .expect_err("an active alarm must not be reported as an admitted route");
        assert!(err.contains("CRQC alarm"), "unexpected error: {err}");
        let first = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("certificate request");
        assert!(first.contains("bud_getFinalityCertificate"));
        let second = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("health request");
        assert!(
            second.contains("bud_getDomainHealth"),
            "the alarm must be read from the node, got: {second}"
        );
    }

    #[test]
    fn route_refuses_when_the_node_does_not_report_its_alarm_state() {
        let honest = honest();
        let (url, _rx) = serve_sequence(&[
            certificate_reply(&honest),
            serde_json::json!({ "watchedDomainCount": 0 }),
        ]);
        let err = run_finality_route(&url, 1, 2, Some(&digest_hex(&honest)), Some(CHECKPOINT))
            .expect_err("a node that does not answer the alarm question has not said no");
        assert!(err.contains("crqcAlarmActive"), "unexpected error: {err}");
    }

    #[test]
    fn route_admits_only_when_the_node_reports_no_alarm() {
        let honest = honest();
        let (url, _rx) = serve_sequence(&[
            certificate_reply(&honest),
            serde_json::json!({ "crqcAlarmActive": false }),
        ]);
        run_finality_route(&url, 1, 2, Some(&digest_hex(&honest)), Some(CHECKPOINT))
            .expect("an anchored honest route with no alarm on the node is admitted");
    }
}
