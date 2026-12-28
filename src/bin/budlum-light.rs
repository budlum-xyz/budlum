//! budlum-light: a succinct light-client verifier.
//!
//! Whitepaper v1.1: a light client bootstrapped from a single trusted
//! validator-set commitment, using finality certificates as proofs. This
//! binary verifies a chain export - headers plus, for every checkpoint, the
//! BLS finality certificate and the LDF certificate of both lanes, plus the
//! validator-set snapshot and the two lane sets - against one trust anchor
//! and the two pinned lane set roots, and prints each verified checkpoint. It never downloads or replays
//! transaction bodies.
//!
//! Chain export format (JSON):
//!
//! ```json
//! {
//!   "snapshot": <ValidatorSetSnapshot>,
//!   "headers": [<BlockHeader>, ...],
//!   "certificates": [<FinalityCert>, ...],   // BLS half, one per checkpoint
//!   "ldf_certificates": [<LdfCertificate>, ...], // both lanes, one per checkpoint
//!   "lane_a": <LaneSet>,                     // the stake lane (BUDL keys)
//!   "committee": <LaneSet>,                  // the work lane committee (LMS keys)
//!   "global_headers": [                      // optional,
//!     { "header": <GlobalBlockHeader>, "state_root_body": "<64 hex>" }, ...
//!   ],
//!   "finality_reads": [                      // optional, needs the opening
//!     { "certificate": <GlobalFinalityCertificate>,
//!       "proofs": [<DomainFinalityInclusionProof>, ...] }, ...
//!   ]
//! }
//! ```
//!
//! A finality read is a domain row read through a Budlum checkpoint: the
//! certificate must be the one the checkpoint's global header commits to
//! (`finality_certificate_root`), and each proof opens one row of it. One
//! trust anchor therefore verifies the finalized roots of every domain the
//! certificate carries. Each read prints a `FINALITY ANCHOR` line naming the
//! `--trusted-finality-checkpoint` / `--trusted-finality-digest` pair that
//! `bud finality show|route` require, then one `DOMAIN FINALITY VERIFIED`
//! line per row - but only for rows whose verdict is `Established` and which
//! carry every binding named by `--require-binds`. A `Pending` or `Refuted` row
//! is an authenticated fact about the domain, not finality: the read is refused
//! instead of being reported verified. The certificate and proofs are what `bud_getFinalityCertificate`
//! returns as `certificate` and `cert.prove_domain` produces per domain.
//!
//! A global header opening extends the verified chain one step: trust
//! anchor, finality certificate, block, global header. The header must have
//! been built at the checkpoint's height, and the checkpoint's state root
//! must reopen with `state_root_body` and the header hash. The opening is
//! what `bud_getGlobalHeaderProof` returns as `header` and `stateRootBody`.
//!
//! A full node can export this from its own state; the transport that fills
//! the same structures from `GetHeaders` / `GetLdfCertificate` wire messages is
//! spelled out by `LightClient::sync_plan`.
//!
//! The subcommands work on a running chain (`support/light_follow.rs`):
//! `budlum-light trust --genesis <file>` prints the trust a client starts from;
//! `budlum-light follow` walks from a stored trust to the newest certified
//! checkpoints of a node and writes the registry roots it verified to the
//! checkpoint file the gateway reads; `budlum-light export` writes the proofs
//! of one walk to a file, and `budlum-light verify` checks that file from the
//! genesis file alone, without a node.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use budlum_core::bud::shown::{Says, Shown};
use budlum_core::chain::finality::{FinalityCert, ValidatorSetSnapshot};
use budlum_core::consensus::global_block::GlobalBlockHeader;
use budlum_core::consensus::global_block::LaneSetRoots;
use budlum_core::consensus::ldf::certificate::LdfCertificate;
use budlum_core::consensus::ldf::lanes::LaneSet;
use budlum_core::consensus::universal_finality::FinalityBinds;
use budlum_core::consensus::universal_finality::{
    DomainFinalityInclusionProof, FinalityVerdict, GlobalFinalityCertificate,
};
use budlum_core::core::block::BlockHeader;
use budlum_core::light_client::{
    LightClient, LightClientError, TrustedCheckpoint, VerifiedCheckpoint,
};
use clap::Parser;

/// The network the verifier is configured for.
///
/// A closed set on purpose: the chain the client verifies against is a
/// command-line decision, never a value read from the file under verification.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum Network {
    Mainnet,
    Testnet,
    Devnet,
}

impl Network {
    fn chain_id(self) -> u64 {
        let network = match self {
            Self::Mainnet => budlum_core::core::chain_config::Network::Mainnet,
            Self::Testnet => budlum_core::core::chain_config::Network::Testnet,
            Self::Devnet => budlum_core::core::chain_config::Network::Devnet,
        };
        network.chain_id().value()
    }
}

#[path = "support/light_follow.rs"]
mod light_follow;

#[derive(Parser)]
#[command(
    name = "budlum-light",
    about = "Succinct light-client verifier bootstrapped from one trusted validator-set commitment",
    args_conflicts_with_subcommands = true,
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<light_follow::Command>,
    #[command(flatten)]
    export: Option<ExportArgs>,
}

/// The flags of the chain export verifier, the program without a subcommand.
#[derive(clap::Args)]
struct ExportArgs {
    /// `JSON` chain export (snapshot, headers, `certificates`,
    /// `ldf_certificates` and the two lane sets).
    #[arg(long)]
    chain_file: PathBuf,

    /// Trusted checkpoint height.
    #[arg(long)]
    trusted_height: u64,

    /// Trusted block hash at `trusted_height` (64 hex).
    #[arg(long)]
    trusted_hash: String,

    /// Trusted validator-set hash (64 hex). Must come from an out-of-band
    /// trust anchor, never from the export being verified.
    #[arg(long)]
    trusted_set_hash: String,

    /// The network this export is claimed to be from: `mainnet`, `testnet`
    /// or `devnet`.
    ///
    /// The network decides the security rule the client applies (mainnet
    /// refuses a BLS-only checkpoint), so it comes from the operator and not
    /// from the file being verified. An export whose headers name another chain
    /// than this one is refused before anything is verified: otherwise the
    /// exporter chooses the security level of the verifier.
    #[arg(long, value_enum)]
    network: Network,

    /// Finality checkpoint interval of the chain.
    #[arg(long, default_value_t = 10)]
    checkpoint_interval: u64,

    /// The last header height to verify up to (default: the last header).
    #[arg(long)]
    target_height: Option<u64>,

    /// Refuse a verified checkpoint that has no global header opening in the
    /// export, instead of skipping the global header step for it.
    #[arg(long)]
    require_global_headers: bool,

    /// The trusted lane A (stake lane) set root (64 hex). Like the
    /// validator-set hash it comes from an out-of-band trust anchor, never
    /// from the export: the lane sets in the export must hash to it.
    #[arg(long)]
    lane_a_root: String,

    /// The trusted lane B committee set root (64 hex), pinned like
    /// `--lane-a-root`.
    #[arg(long)]
    lane_b_root: String,

    /// The id of a lane scheme the hub has disabled (`0x0411`), once per
    /// scheme. A member whose primary key is one of them signs with its
    /// standby. Pinned like the lane roots: it never comes from the export.
    #[arg(long, value_parser = parse_scheme_id)]
    disabled_scheme: Vec<u16>,

    /// Bindings every read row must carry, as a comma-separated list drawn from
    /// the row's own vocabulary (`state_root,tx_root,event_root,parent`). A row
    /// that lacks a demanded binding is refused, as `bud finality route` refuses
    /// it. Empty demands nothing beyond the row being `Established`.
    #[arg(long, default_value = "")]
    require_binds: String,

    /// A finalized state root of the heir chain, hex, from the client's own
    /// light client of that chain. A succession in the export is accepted
    /// only with a ledger proof against it (the fake proof only on devnet).
    #[arg(long)]
    heir_root: Option<String>,

    /// The heir ledger contract address, hex (20 bytes), as the hub's
    /// genesis names it.
    #[arg(long, default_value = "")]
    heir_ledger: String,

    /// The heir ledger position the client has replayed: `count:acc_hex`.
    /// Defaults to the empty ledger, so the export carries every entry.
    #[arg(long)]
    heir_cursor: Option<String>,

    /// Check a receipt (`bud receipt`) against the hours root of a header
    /// this run finalized: which hour of the network a file existed by.
    #[arg(long)]
    receipt: Option<PathBuf>,

    /// The file the receipt is of; without it the receipt alone is checked.
    #[arg(long, requires = "receipt")]
    receipt_file: Option<PathBuf>,
}

#[derive(Debug, serde::Deserialize)]
struct ChainExport {
    snapshot: ValidatorSetSnapshot,
    headers: Vec<BlockHeader>,
    #[serde(default)]
    certificates: Vec<FinalityCert>,
    #[serde(default)]
    ldf_certificates: Vec<LdfCertificate>,
    lane_a: LaneSet,
    committee: LaneSet,
    #[serde(default)]
    global_headers: Vec<GlobalHeaderOpening>,
    #[serde(default)]
    finality_reads: Vec<FinalityRead>,
    /// One-lane checkpoints after the last dual checkpoint, in order: each
    /// a half certificate with the heir ledger proof that anchors it.
    #[serde(default)]
    successions: Vec<budlum_core::light_client::succession::SuccessionProof>,
    /// Returns to two lanes: each the heights of its joint run (dual
    /// checkpoints this export carries and the client verifies) and the
    /// surviving lane's anchor on the last of them. An export carries either
    /// the successions after its last dual checkpoint or a return whose
    /// joint run is among its dual checkpoints; a client that crossed both
    /// reads them from two exports, in order.
    #[serde(default)]
    returns: Vec<ReturnExport>,
}

/// One return to two lanes as a node exports it.
#[derive(Debug, serde::Deserialize)]
struct ReturnExport {
    joint_heights: Vec<u64>,
    anchor: budlum_core::light_client::succession::SuccessionProof,
}

/// One Universal Finality Certificate and the domain rows read out of it.
///
/// The certificate is judged against the global header opening of its own
/// checkpoint, so every row printed from it rests on the trust anchor, not on
/// the exporter: a certificate the header does not commit to proves nothing.
#[derive(Debug, serde::Deserialize)]
struct FinalityRead {
    certificate: GlobalFinalityCertificate,
    proofs: Vec<DomainFinalityInclusionProof>,
}

/// Parse the comma-separated binding names a consumer demands of every row.
/// The names are the row vocabulary's own `Display` names, so a binding can be
/// demanded only under the name a row prints it; an empty list demands nothing.
fn parse_bind_names(names: &str) -> Result<FinalityBinds, String> {
    let mut required = FinalityBinds::NONE;
    for name in names
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty())
    {
        let flag = [
            FinalityBinds::STATE_ROOT,
            FinalityBinds::TX_ROOT,
            FinalityBinds::EVENT_ROOT,
            FinalityBinds::PARENT,
        ]
        .into_iter()
        .find(|flag| flag.to_string() == name)
        .ok_or_else(|| {
            format!(
                "unknown --require-binds name {name}: expected state_root, tx_root, event_root or parent"
            )
        })?;
        required = required.union(flag);
    }
    Ok(required)
}

/// Why a certified row may not be reported as final for a read, or `None`.
///
/// A `Pending` or `Refuted` row carries no finality. An `Established` row is
/// reported only when it carries every binding the read demands. Composition
/// already refuses an `Established` row whose attestation outstrips its binds,
/// so the second refusal guards the consumer if that rule is ever relaxed; it
/// is decided here, at the read, not inherited from the producer.
fn finality_read_refusal(
    verdict: &FinalityVerdict,
    binds: FinalityBinds,
    required: FinalityBinds,
) -> Option<String> {
    if !matches!(verdict, FinalityVerdict::Established) {
        return Some(format!(
            "the row is not Established ({verdict:?}); no value moves on it"
        ));
    }
    if !binds.covers(required) {
        return Some(format!(
            "domain binds {binds} but this read requires {required}"
        ));
    }
    None
}

/// Verify the finality reads bound to `verified` against its verified global
/// header opening, and return the lines to print.
///
/// Each row goes through `LightClient::verify_finality_certificate_domain`:
/// checkpoint trust, the header reopening the finalized state root,
/// `finality_certificate_root == certificate_digest`, certificate integrity
/// and the inclusion path. The anchor line names the flags `bud finality
/// show|route` takes, so the CLI's trust input comes from this verified
/// chain rather than from the node it then queries. Nothing is returned
/// unless every row of every read verified; each read's certificate then
/// becomes the head the next one must continue. A verified inclusion is not yet
/// finality: the row is reported only when its verdict is `Established` and it
/// carries every binding in `required_binds`; any other row refuses the read,
/// with the same two sets the value gate names.
fn verify_finality_reads(
    client: &mut LightClient,
    verified: &VerifiedCheckpoint,
    opening: Option<(&GlobalHeaderOpening, [u8; 32])>,
    reads: &[FinalityRead],
    required_binds: FinalityBinds,
) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    for read in reads
        .iter()
        .filter(|r| r.certificate.checkpoint_height == verified.height)
    {
        let Some((opening, body)) = opening else {
            return Err(format!(
                "finality read for checkpoint {} has no verified global header opening",
                verified.height
            ));
        };
        if read.proofs.is_empty() {
            return Err(format!(
                "finality read for checkpoint {} proves no domain",
                verified.height
            ));
        }
        let digest = hex::encode(read.certificate.certificate_digest);
        lines.push(format!(
            "FINALITY ANCHOR checkpoint={height} digest=0x{digest} \
             bud=--trusted-finality-checkpoint {height} --trusted-finality-digest 0x{digest}",
            height = verified.height
        ));
        for proof in &read.proofs {
            let row = client
                .verify_finality_certificate_domain(
                    verified,
                    &body,
                    &opening.header,
                    &read.certificate,
                    proof,
                )
                .map_err(|e| {
                    format!(
                        "finality read for domain {} at checkpoint {} rejected: {e}",
                        proof.entry.domain_id, verified.height
                    )
                })?;
            // The proof entry is the certified row: its digest was just checked
            // against the certificate's own entry, and the digest absorbs `binds`.
            if let Some(reason) =
                finality_read_refusal(&row.verdict, proof.entry.binds, required_binds)
            {
                return Err(format!(
                    "finality read for domain {} at checkpoint {} refused: {reason}",
                    row.domain_id, verified.height
                ));
            }
            lines.push(format!(
                "DOMAIN FINALITY VERIFIED checkpoint={} domain={} bucket={:?} verdict={:?} \
                 height={} state_root=0x{} guarantee={} binds={}",
                verified.height,
                row.domain_id,
                row.bucket,
                row.verdict,
                row.height,
                hex::encode(row.state_root),
                row.guarantee_label,
                proof.entry.binds
            ));
        }
        client.accept_certificate(&read.certificate).map_err(|e| {
            format!(
                "finality read for checkpoint {} rejected: {e}",
                verified.height
            )
        })?;
    }
    Ok(lines)
}

/// Refuse two reads for one checkpoint: which certificate is the
/// checkpoint's is decided by its header, never by the exporter's order.
fn check_finality_reads_unique(reads: &[FinalityRead]) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    for read in reads {
        if !seen.insert(read.certificate.checkpoint_height) {
            return Err(format!(
                "duplicate finality read for checkpoint height {}",
                read.certificate.checkpoint_height
            ));
        }
    }
    Ok(())
}

/// Refuse a read whose checkpoint this run never verified: a run must not end
/// as trusted while part of what it was asked to verify went unchecked.
fn ensure_finality_reads_consumed(
    reads: &[FinalityRead],
    verified: &VerifiedCertificates,
) -> Result<(), String> {
    match reads
        .iter()
        .find(|r| !verified.contains_key(&r.certificate.checkpoint_height))
    {
        Some(read) => Err(format!(
            "finality read for checkpoint height {} names a checkpoint this run never verified",
            read.certificate.checkpoint_height
        )),
        None => Ok(()),
    }
}

/// A global header and the state-root body that, with the header hash,
/// reopens the checkpoint's state root.
#[derive(Debug, serde::Deserialize)]
struct GlobalHeaderOpening {
    header: GlobalBlockHeader,
    state_root_body: String,
}

/// Parse a 32-byte digest written as 64 hex characters, `0x` optional.
fn decode_hash32(text: &str) -> Result<[u8; 32], String> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    let bytes = hex::decode(digits).map_err(|e| format!("{text} is not hex: {e}"))?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| format!("{text} is not a 32-byte digest"))
}

/// Run the global header step for one verified checkpoint. `Ok(None)` when
/// the export carries no opening for it and none is required; otherwise the
/// verified opening and its decoded state-root body.
fn verify_global_opening<'a>(
    verified: &VerifiedCheckpoint,
    openings: &'a [GlobalHeaderOpening],
    required: bool,
) -> Result<Option<(&'a GlobalHeaderOpening, [u8; 32])>, String> {
    let mut matches = openings
        .iter()
        .filter(|o| o.header.checkpoint_height == verified.height);
    let Some(opening) = matches.next() else {
        if required {
            return Err(format!(
                "no global header opening for checkpoint height {}",
                verified.height
            ));
        }
        return Ok(None);
    };
    if matches.next().is_some() {
        return Err(format!(
            "duplicate global header opening for checkpoint height {}",
            verified.height
        ));
    }
    let body = decode_hash32(&opening.state_root_body)?;
    LightClient::verify_global_header(verified, &body, &opening.header)
        .map_err(|e| e.to_string())?;
    Ok(Some((opening, body)))
}

/// Refuse an export whose headers do not all name `expected_chain_id`.
fn validate_headers_chain_id(
    headers: &[BlockHeader],
    expected_chain_id: u64,
    network: Network,
) -> Result<(), String> {
    for header in headers {
        if header.chain_id != expected_chain_id {
            return Err(format!(
                "chain export header at height {} is for chain {}, not for the \
                 {network:?} chain {expected_chain_id} this client is verifying \
                 against; pass --network to match the export",
                header.index, header.chain_id
            ));
        }
    }
    Ok(())
}

/// The interval must be positive: with 0 no checkpoint is ever due, and the
/// run would end as "trusted" without checking a single certificate.
fn check_interval(interval: u64) -> Result<(), String> {
    if interval == 0 {
        return Err("--checkpoint-interval must be greater than 0".to_string());
    }
    Ok(())
}

/// A run that verified no checkpoint proved nothing. The target at or below
/// the anchor, or a range with no multiple of the interval, ends here
/// instead of printing a trusted height with exit code 0.
fn ensure_checkpoints_verified(
    count: usize,
    trusted_height: u64,
    target: u64,
) -> Result<(), String> {
    if count == 0 {
        return Err(format!(
            "no checkpoint above height {trusted_height} up to height {target} was verified"
        ));
    }
    Ok(())
}

/// The largest receipt and the largest file it speaks of that are read.
const MAX_RECEIPT_BYTES: u64 = 1 << 20;
const MAX_RECEIPT_FILE_BYTES: u64 = 1 << 30;

/// Check `receipt` against the finalized headers: those up to `final_height`
/// are linked by their hashes to a header a certificate signs, and each
/// carries the one root of all hours before it.
fn check_receipt(
    (receipt, content): (&[u8], Option<&[u8]>),
    headers: &[BlockHeader],
    (chain_id, final_height): (u64, u64),
) -> Result<Says, String> {
    let shown: Shown =
        serde_json::from_slice(receipt).map_err(|e| format!("not a receipt: {e}"))?;
    if shown.chain_id != chain_id {
        return Err(format!(
            "the receipt is of chain {}, and this run verifies chain {chain_id}",
            shown.chain_id
        ));
    }
    let mut last = None;
    let mut why = "no finalized header of the export has a root of the hours".to_string();
    for header in headers.iter().filter(|h| h.index <= final_height).rev() {
        let Some(root) = header.lanes.map(|l| l.hours_root) else {
            continue;
        };
        // The root changes once an hour.
        if last.replace(root) == Some(root) {
            continue;
        }
        match shown.verify(&root, content) {
            Ok(says) => return Ok(says),
            Err(e) => why = e.to_string(),
        }
    }
    Err(why)
}

/// Largest chain export the tool reads.
const MAX_CHAIN_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Read a file but refuse one longer than `max` bytes.
fn read_bounded(path: &std::path::Path, max: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > max {
        return Err(format!("file is larger than {max} bytes"));
    }
    Ok(buf)
}

/// The pinned lane set roots from the command line.
///
/// # Errors
///
/// A root that is not 32 bytes of hex.
fn pinned_lane_roots(lane_a: &str, lane_b: &str) -> Result<LaneSetRoots, String> {
    Ok(LaneSetRoots {
        lane_a: decode_hash32(lane_a).map_err(|e| format!("--lane-a-root: {e}"))?,
        lane_b: decode_hash32(lane_b).map_err(|e| format!("--lane-b-root: {e}"))?,
    })
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match (cli.command, cli.export) {
        (Some(command), _) => match light_follow::run(command) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::FAILURE
            }
        },
        (None, Some(export)) => verify_export(export),
        (None, None) => {
            eprintln!("name a chain export or a subcommand (--help)");
            ExitCode::FAILURE
        }
    }
}

fn verify_export(cli: ExportArgs) -> ExitCode {
    if let Err(e) = check_interval(cli.checkpoint_interval) {
        eprintln!("{e}");
        return ExitCode::FAILURE;
    }
    let required_binds = match parse_bind_names(&cli.require_binds) {
        Ok(binds) => binds,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };

    let raw = match read_bounded(&cli.chain_file, MAX_CHAIN_FILE_BYTES) {
        Ok(raw) => raw,
        Err(e) => {
            eprintln!("cannot read {}: {e}", cli.chain_file.display());
            return ExitCode::FAILURE;
        }
    };
    let export: ChainExport = match serde_json::from_slice(&raw) {
        Ok(export) => export,
        Err(e) => {
            eprintln!(
                "cannot parse {} as a chain export: {e}",
                cli.chain_file.display()
            );
            return ExitCode::FAILURE;
        }
    };

    if export.headers.is_empty() {
        eprintln!("chain export carries no headers");
        return ExitCode::FAILURE;
    }

    let trusted = TrustedCheckpoint {
        height: cli.trusted_height,
        block_hash: cli.trusted_hash,
        set_hash: cli.trusted_set_hash,
    };
    // The network comes from the command line, and the export has to agree with
    // it. Reading it out of `headers[0]` would let an exporter that wants the
    // testnet rule claim the testnet chain id while shipping mainnet history -
    // and the trust anchors on the command line cannot catch that, because they
    // say nothing about which chain produced them.
    let chain_id = cli.network.chain_id();
    if let Err(e) = validate_headers_chain_id(&export.headers, chain_id, cli.network) {
        eprintln!("{e}");
        return ExitCode::FAILURE;
    }
    let lane_roots = match pinned_lane_roots(&cli.lane_a_root, &cli.lane_b_root) {
        Ok(roots) => roots,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    // The lane roots are pinned before a single checkpoint is judged: the
    // client verifies no checkpoint without them, and the lane sets the
    // export carries count only when they hash to these roots.
    let mut client = match LightClient::for_chain(trusted, chain_id) {
        Ok(client) => client
            .with_lane_roots(lane_roots)
            .with_disabled_schemes(cli.disabled_scheme.iter().copied().collect()),
        Err(e) => {
            eprintln!("invalid trust anchor: {e}");
            return ExitCode::FAILURE;
        }
    };

    if let Err(e) = client.verify_header_chain(&export.headers) {
        eprintln!("header chain rejected: {e}");
        return ExitCode::FAILURE;
    }

    let target = cli
        .target_height
        .unwrap_or_else(|| export.headers.last().map_or(0, |h| h.index));

    // The anchor itself is not re-verified; everything strictly above it must
    // carry a verified finality certificate.
    let mut verified_count = 0usize;
    let mut verified_certificates = VerifiedCertificates::new();
    if let Err(e) = check_finality_reads_unique(&export.finality_reads) {
        eprintln!("{e}");
        return ExitCode::FAILURE;
    }
    let mut next = client.next_checkpoint_height(cli.checkpoint_interval, target);
    while let Some(checkpoint_height) = next {
        let Some(header) = export.headers.iter().find(|h| h.index == checkpoint_height) else {
            eprintln!("no header at checkpoint height {checkpoint_height}");
            return ExitCode::FAILURE;
        };

        // Both halves, always: the BLS certificate and the LDF certificate
        // of the same checkpoint. There is no single-half mode.
        let cert = export
            .certificates
            .iter()
            .find(|c| c.checkpoint_height == header.index && c.checkpoint_hash == header.hash);
        let ldf = export
            .ldf_certificates
            .iter()
            .find(|l| l.subject.height == header.index && l.block_hash_hex() == header.hash);
        let certificate = ldf.map(LdfCertificate::digest);
        let verified = match (cert, ldf) {
            (Some(cert), Some(ldf)) => client.verify_checkpoint(
                header,
                cert,
                &export.snapshot,
                ldf,
                &export.lane_a,
                &export.committee,
            ),
            (None, _) => Err(LightClientError::CertificateBinding(format!(
                "no finality certificate for checkpoint height {checkpoint_height}"
            ))),
            (Some(_), None) => Err(LightClientError::CertificateBinding(format!(
                "no LDF certificate for checkpoint height {checkpoint_height}"
            ))),
        };

        match verified {
            Ok(verified) => {
                // The anchorable external root: the
                // full-node consensus path anchors exactly this root via
                // `AccountState::anchor_external_root` once the matching
                // domain commitment finalizes, and the executor's relayer
                // gate then matches relayer results against it. Printing it
                // here lets an operator check the light-client side of that
                // lifecycle against the full node.
                let external_root = match verified.external_root() {
                    Some(root) => format!("0x{}", hex::encode(root)),
                    None => "-".to_string(),
                };
                println!(
                    "CHECKPOINT VERIFIED height={} hash={} epoch={} external_root={}",
                    verified.height, verified.block_hash, verified.epoch, external_root
                );
                let opening = match verify_global_opening(
                    &verified,
                    &export.global_headers,
                    cli.require_global_headers,
                ) {
                    Ok(opening) => opening,
                    Err(e) => {
                        eprintln!("global header at checkpoint {checkpoint_height} rejected: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                if let Some((opening, _)) = opening {
                    println!(
                        "GLOBAL HEADER VERIFIED height={} hash={}",
                        verified.height,
                        hex::encode(opening.header.calculate_hash_bytes())
                    );
                }
                match verify_finality_reads(
                    &mut client,
                    &verified,
                    opening,
                    &export.finality_reads,
                    required_binds,
                ) {
                    Ok(lines) => {
                        for line in lines {
                            println!("{line}");
                        }
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::FAILURE;
                    }
                }
                verified_certificates.extend(certificate.map(|digest| (verified.height, digest)));
                if let Err(e) = client.advance(&verified) {
                    eprintln!("cannot advance trust anchor: {e}");
                    return ExitCode::FAILURE;
                }
                verified_count += 1;
            }
            Err(e) => {
                eprintln!("checkpoint {checkpoint_height} rejected: {e}");
                return ExitCode::FAILURE;
            }
        }

        next = client.next_checkpoint_height(cli.checkpoint_interval, target);
    }

    if let Err(e) = ensure_checkpoints_verified(verified_count, cli.trusted_height, target) {
        eprintln!("{e}");
        return ExitCode::FAILURE;
    }
    if let Err(e) = ensure_finality_reads_consumed(&export.finality_reads, &verified_certificates) {
        eprintln!("{e}");
        return ExitCode::FAILURE;
    }

    if let Err(e) = verify_successions(
        cli.network.chain_id(),
        &HeirTrustArgs {
            root: cli.heir_root.as_deref(),
            ledger: &cli.heir_ledger,
            cursor: cli.heir_cursor.as_deref(),
            dead: client.disabled_schemes(),
        },
        &export,
        client.trusted().height,
        &verified_certificates,
    ) {
        eprintln!("succession rejected: {e}");
        return ExitCode::FAILURE;
    }

    let trusted = client.trusted();
    println!(
        "LIGHT CLIENT TRUSTED height={} hash={} set={}",
        trusted.height, trusted.block_hash, trusted.set_hash
    );
    println!("TRUST MODE {}", client.trust_mode().describe());
    if let Some(path) = &cli.receipt {
        let checked = read_bounded(path, MAX_RECEIPT_BYTES).and_then(|receipt| {
            let content = cli
                .receipt_file
                .as_ref()
                .map(|p| read_bounded(p, MAX_RECEIPT_FILE_BYTES))
                .transpose()?;
            check_receipt(
                (&receipt, content.as_deref()),
                &export.headers,
                (chain_id, trusted.height),
            )
        });
        match checked {
            Ok(says) => println!(
                "RECEIPT VERIFIED hour={} content=0x{} len={} volume=0x{} file={}",
                says.hour,
                hex::encode(says.digest),
                says.len,
                hex::encode(says.volume),
                if cli.receipt_file.is_some() {
                    "checked"
                } else {
                    "not given"
                }
            ),
            Err(e) => {
                eprintln!("receipt rejected: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    if let Some(digest) = client.accepted_certificate_digest() {
        println!("FINALITY CERTIFICATE HEAD 0x{}", hex::encode(digest));
    }
    ExitCode::SUCCESS
}

/// A scheme id as the registry prints it: `0x` and four hex digits.
fn parse_scheme_id(text: &str) -> Result<u16, String> {
    text.strip_prefix("0x")
        .filter(|digits| digits.len() == 4)
        .and_then(|digits| u16::from_str_radix(digits, 16).ok())
        .ok_or_else(|| format!("`{text}` is not a scheme id like 0x0411"))
}

/// Parse `count:acc_hex`.
fn parse_heir_cursor(
    text: Option<&str>,
) -> Result<budlum_core::consensus::ldf::succession::HeirCursor, String> {
    let Some(text) = text else {
        return Ok(budlum_core::consensus::ldf::succession::HeirCursor::default());
    };
    let (count, acc) = text
        .split_once(':')
        .ok_or("--heir-cursor is count:acc_hex")?;
    Ok(budlum_core::consensus::ldf::succession::HeirCursor {
        count: count
            .parse()
            .map_err(|e| format!("--heir-cursor count: {e}"))?,
        acc: decode_hash32(acc)?,
    })
}

/// The LDF certificate this run verified at each checkpoint, by its digest.
/// An export may carry another certificate for the same height beside the one
/// that verified, so what follows a checkpoint rests on this digest and never
/// on a second look into the file.
type VerifiedCertificates = std::collections::BTreeMap<u64, [u8; 32]>;

/// The joint run at `heights`: dual checkpoints this run verified, never
/// digests the export asserts.
fn joint_run(
    heights: &[u64],
    verified: &VerifiedCertificates,
) -> Result<Vec<(u64, [u8; 32])>, String> {
    heights
        .iter()
        .map(|height| {
            verified
                .get(height)
                .map(|digest| (*height, *digest))
                .ok_or_else(|| {
                    format!("the joint run names height {height}, which this run did not verify")
                })
        })
        .collect()
}

/// The heir trust the command line names.
struct HeirTrustArgs<'a> {
    root: Option<&'a str>,
    ledger: &'a str,
    cursor: Option<&'a str>,
    /// The lane schemes the client trusts to be disabled.
    dead: &'a std::collections::BTreeSet<u16>,
}

/// Verify the export's successions in order, from the last dual checkpoint
/// the client verified. Each extends the one before it; none rests on
/// anything the export itself asserts about the heir.
fn verify_successions(
    chain_id: u64,
    args: &HeirTrustArgs<'_>,
    export: &ChainExport,
    tip: u64,
    verified: &VerifiedCertificates,
) -> Result<(), String> {
    use budlum_core::light_client::succession::{
        verify_return, verify_succession, SuccessionTrust,
    };
    if export.successions.is_empty() && export.returns.is_empty() {
        return Ok(());
    }
    let network = budlum_core::core::chain_config::Network::from_chain_id(chain_id)
        .ok_or("unknown network")?;
    let mut heir = budlum_core::consensus::ldf::heir::HeirConfig::template(network).unwrap_or(
        budlum_core::consensus::ldf::heir::HeirConfig {
            heir_order: vec![1],
            ledger_address: String::new(),
            heir_chain_id: 0,
            checkpoint: None,
        },
    );
    args.ledger.clone_into(&mut heir.ledger_address);
    let heir_root = args.root.map(decode_hash32).transpose()?;
    let mut cursor = parse_heir_cursor(args.cursor)?;
    let mut prev = *verified
        .get(&tip)
        .ok_or("no verified dual certificate to extend")?;
    let mut tip_height = tip;
    for proof in &export.successions {
        let verified = verify_succession(
            &SuccessionTrust {
                chain_id,
                heir: &heir,
                heir_root,
                cursor: cursor.clone(),
                lane_a: &export.lane_a,
                lane_b: &export.committee,
                dead_schemes: args.dead,
                prev_certificate: prev,
                tip_height,
            },
            proof,
        )?;
        println!(
            "SUCCESSION VERIFIED height={} grade={} lane={:?} sequence={} digest=0x{}",
            verified.height,
            verified.grade.label(),
            verified.lane,
            verified.sequence,
            hex::encode(verified.digest)
        );
        cursor = verified.cursor;
        prev = verified.digest;
        tip_height = verified.height;
    }
    for ret in &export.returns {
        let joint = joint_run(&ret.joint_heights, verified)?;
        let verified_return = verify_return(
            &SuccessionTrust {
                chain_id,
                heir: &heir,
                heir_root,
                cursor: cursor.clone(),
                lane_a: &export.lane_a,
                lane_b: &export.committee,
                dead_schemes: args.dead,
                prev_certificate: prev,
                tip_height,
            },
            &joint,
            &ret.anchor,
        )?;
        println!(
            "RETURN VERIFIED joint={}..{} anchor_height={} sequence={}",
            verified_return.from,
            verified_return.to,
            verified_return.anchor.height,
            verified_return.anchor.sequence
        );
        cursor = verified_return.anchor.cursor;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        check_interval, decode_hash32, ensure_checkpoints_verified, parse_scheme_id,
        pinned_lane_roots, read_bounded,
    };

    /// A scheme id has one spelling: a number read in another base would name
    /// a scheme nobody disabled.
    #[test]
    fn a_scheme_id_is_read_in_one_form_only() {
        assert_eq!(parse_scheme_id("0x0411"), Ok(0x0411));
        for text in ["0411", "411", "0x411", "0x00411", "1041", "0xzzzz", ""] {
            assert!(parse_scheme_id(text).is_err(), "{text}");
        }
    }

    #[test]
    fn a_state_root_body_must_be_a_32_byte_digest() {
        let digest = "ab".repeat(32);
        assert_eq!(decode_hash32(&digest), Ok([0xab; 32]));
        assert_eq!(decode_hash32(&format!("0x{digest}")), Ok([0xab; 32]));
        assert!(decode_hash32("abcd").is_err());
        assert!(decode_hash32(&"zz".repeat(32)).is_err());
    }

    /// The joint run is read from what verified: a height that did not is
    /// refused, whatever the export carries for it.
    #[test]
    fn a_joint_run_names_verified_certificates_only() {
        let verified = super::VerifiedCertificates::from([(10, [1; 32]), (20, [2; 32])]);
        assert_eq!(
            super::joint_run(&[10, 20], &verified),
            Ok(vec![(10, [1; 32]), (20, [2; 32])])
        );
        assert!(super::joint_run(&[10, 30], &verified).is_err());
    }

    /// A run that verifies nothing must not end as trusted.
    #[test]
    fn an_unverified_run_is_refused() {
        assert!(check_interval(0).is_err());
        assert!(check_interval(10).is_ok());
        assert!(ensure_checkpoints_verified(0, 5, 5).is_err());
        assert!(ensure_checkpoints_verified(0, 5, 9).is_err());
        assert!(ensure_checkpoints_verified(1, 5, 20).is_ok());
    }

    /// Both lane roots are pinned as 32-byte digests; anything else is
    /// refused before the export is read.
    #[test]
    fn pinned_lane_roots_must_be_32_byte_digests() {
        let roots = pinned_lane_roots(&"aa".repeat(32), &"bb".repeat(32)).expect("roots");
        assert_eq!(roots.lane_a, [0xaa; 32]);
        assert_eq!(roots.lane_b, [0xbb; 32]);
        assert!(pinned_lane_roots("abcd", &"bb".repeat(32)).is_err());
        assert!(pinned_lane_roots(&"aa".repeat(32), "").is_err());
    }

    #[test]
    fn an_oversized_file_is_refused() {
        let path = std::env::temp_dir().join(format!("budlum_light_bound_{}", std::process::id()));
        std::fs::write(&path, [0u8; 16]).unwrap();
        assert!(read_bounded(&path, 16).is_ok());
        assert!(read_bounded(&path, 15).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn mixed_chain_header_after_index_zero_is_refused() {
        use super::{validate_headers_chain_id, BlockHeader, Network};
        use budlum_core::core::block::Block;

        let testnet_id = Network::Testnet.chain_id();
        let mut h0 = BlockHeader::from_block(&Block::new(0, "00".repeat(32), vec![]));
        h0.chain_id = testnet_id;
        let mut h1 = BlockHeader::from_block(&Block::new(1, h0.hash.clone(), vec![]));
        h1.chain_id = Network::Mainnet.chain_id();

        let err = validate_headers_chain_id(&[h0, h1], testnet_id, Network::Testnet)
            .expect_err("mixed chain_id in trailing header must be refused");
        assert!(err.contains("height 1"));
    }

    #[test]
    fn duplicate_global_header_opening_for_same_height_is_refused() {
        use super::{
            verify_global_opening, GlobalBlockHeader, GlobalHeaderOpening, VerifiedCheckpoint,
        };

        let verified = VerifiedCheckpoint {
            height: 10,
            block_hash: "11".repeat(32),
            set_hash: "22".repeat(32),
            epoch: 1,
            state_root: "33".repeat(32),
        };
        // A struct literal, not hand-written JSON: a field added to the
        // header must break this build rather than the parse at run time.
        let header = GlobalBlockHeader {
            version: budlum_core::consensus::global_block::GLOBAL_HEADER_VERSION,
            global_height: 1,
            previous_global_hash: [0u8; 32],
            chain_id: 45261,
            timestamp_ms: 1000,
            domain_registry_root: [0u8; 32],
            domain_commitment_root: [0u8; 32],
            message_root: [0u8; 32],
            bridge_state_root: [0u8; 32],
            replay_nonce_root: [0u8; 32],
            proposer: None,
            settlement_finality_root: [0u8; 32],
            ai_root: None,
            identity_root: None,
            checkpoint_height: 10,
            external_intake_root: None,
            app_binding_root: None,
            delegation_root: None,
            object_layer_root: None,
            proof_root: None,
            proven_height: 0,
            ulp_domains_root: None,
            finality_certificate_root: None,
            bud_root: [0u8; 32],
            module_tree_root: [0u8; 32],
            ldf_root: [0u8; 32],
            prev_ldf_root: [0u8; 32],
            final_height: 0,
            finality_policy_id: budlum_core::consensus::global_block::FINALITY_POLICY_ID,
            lane_set_roots: budlum_core::consensus::global_block::LaneSetRoots::default(),
            deep_lock_digest: [0u8; 32],
            echo_root: [0u8; 32],
            sidecar_hash: [0u8; 32],
        };
        let o1 = GlobalHeaderOpening {
            header: header.clone(),
            state_root_body: "44".repeat(32),
        };
        let o2 = GlobalHeaderOpening {
            header,
            state_root_body: "55".repeat(32),
        };
        let err = verify_global_opening(&verified, &[o1, o2], false)
            .expect_err("conflicting duplicate openings for one height must be refused");
        assert!(err.contains("duplicate global header opening"));
    }
}

/// Reading another network's finalized row through a Budlum checkpoint: the
/// certificate must be the one the checkpoint's global header commits to,
/// and nothing the exporter adds on its own may pass.
#[cfg(test)]
mod finality_read_tests {
    use super::{
        check_finality_reads_unique, ensure_finality_reads_consumed, verify_finality_reads,
        FinalityRead, GlobalHeaderOpening, LightClient, TrustedCheckpoint, VerifiedCheckpoint,
    };
    use budlum_core::consensus::global_block::GlobalBlockHeader;
    use budlum_core::consensus::universal_finality::FinalityBinds;
    use budlum_core::consensus::universal_finality::{
        compose as compose_global_finality_certificate, DomainFinalityEntry, FinalityGuarantee,
        FinalityReversibility, FinalityVerdict, GlobalFinalityCertificate, FINALITY_BINDS_ALL,
    };
    use budlum_core::core::account::AccountState;
    use budlum_core::crypto::facts::QuantumClass;
    use std::collections::BTreeMap;

    const HEIGHT: u64 = 10;

    fn row(domain_id: u32, state_byte: u8) -> DomainFinalityEntry {
        DomainFinalityEntry {
            domain_id,
            height: 100 + u64::from(domain_id),
            checkpoint_height: HEIGHT,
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

    fn certificate(state_byte: u8) -> GlobalFinalityCertificate {
        compose_global_finality_certificate(&[row(1, state_byte), row(2, state_byte + 1)])
            .expect("compose the certificate")
    }

    fn header(committed: &GlobalFinalityCertificate) -> GlobalBlockHeader {
        GlobalBlockHeader {
            version: 2,
            global_height: 0,
            previous_global_hash: [0u8; 32],
            chain_id: 1,
            timestamp_ms: 1,
            domain_registry_root: [1u8; 32],
            domain_commitment_root: [2u8; 32],
            message_root: [3u8; 32],
            bridge_state_root: [4u8; 32],
            replay_nonce_root: [5u8; 32],
            proposer: None,
            settlement_finality_root: [6u8; 32],
            bud_root: [0u8; 32],
            module_tree_root: [0u8; 32],
            ldf_root: [0u8; 32],
            prev_ldf_root: [0u8; 32],
            final_height: 0,
            finality_policy_id: budlum_core::consensus::global_block::FINALITY_POLICY_ID,
            lane_set_roots: budlum_core::consensus::global_block::LaneSetRoots::default(),
            deep_lock_digest: [0u8; 32],
            echo_root: [0u8; 32],
            sidecar_hash: [0u8; 32],
            ai_root: None,
            identity_root: None,
            checkpoint_height: HEIGHT,
            external_intake_root: None,
            app_binding_root: None,
            delegation_root: None,
            object_layer_root: None,
            proof_root: None,
            proven_height: 0,
            ulp_domains_root: None,
            finality_certificate_root: Some(committed.certificate_digest),
        }
    }

    /// A checkpoint whose finalized state root reopens with `body` and the
    /// header hash, and a client anchored at that checkpoint - built from the
    /// public API only, the way an exporter's output would carry them.
    fn anchored(
        committed: &GlobalFinalityCertificate,
    ) -> (
        LightClient,
        VerifiedCheckpoint,
        GlobalHeaderOpening,
        [u8; 32],
    ) {
        let body = [0x42u8; 32];
        let header = header(committed);
        let state_root = AccountState::root_from_opening(&body, &header.calculate_hash_bytes());
        let checkpoint = VerifiedCheckpoint {
            height: HEIGHT,
            block_hash: "aa".repeat(32),
            set_hash: "bb".repeat(32),
            epoch: 1,
            state_root: hex::encode(state_root),
        };
        let client = LightClient::new(TrustedCheckpoint {
            height: HEIGHT,
            block_hash: "aa".repeat(32),
            set_hash: "bb".repeat(32),
        })
        .expect("light client anchored at the checkpoint");
        let opening = GlobalHeaderOpening {
            header,
            state_root_body: hex::encode(body),
        };
        (client, checkpoint, opening, body)
    }

    fn read(cert: GlobalFinalityCertificate, domains: &[u32]) -> FinalityRead {
        let proofs = domains
            .iter()
            .map(|d| cert.prove_domain(*d).expect("domain is in the certificate"))
            .collect();
        FinalityRead {
            certificate: cert,
            proofs,
        }
    }

    #[test]
    fn a_committed_certificate_yields_verified_rows_and_the_cli_anchor() {
        let honest = certificate(0x01);
        let digest = hex::encode(honest.certificate_digest);
        let (mut client, checkpoint, opening, body) = anchored(&honest);
        let lines = verify_finality_reads(
            &mut client,
            &checkpoint,
            Some((&opening, body)),
            &[read(honest, &[1, 2])],
            FinalityBinds::NONE,
        )
        .expect("rows the header commits to verify");
        assert_eq!(
            lines.len(),
            3,
            "one anchor line and one line per domain: {lines:?}"
        );
        assert!(lines[0].starts_with(&format!(
            "FINALITY ANCHOR checkpoint={HEIGHT} digest=0x{digest}"
        )));
        assert!(lines[0].contains(&format!(
            "--trusted-finality-checkpoint {HEIGHT} --trusted-finality-digest 0x{digest}"
        )));
        assert!(lines[1].starts_with(&format!(
            "DOMAIN FINALITY VERIFIED checkpoint={HEIGHT} domain=1 "
        )));
        assert!(lines[1].contains(&format!("state_root=0x{}", "01".repeat(32))));
        assert!(lines[2].starts_with(&format!(
            "DOMAIN FINALITY VERIFIED checkpoint={HEIGHT} domain=2 "
        )));
    }

    #[test]
    fn a_pending_row_is_refused_instead_of_being_reported_verified() {
        let mut stalled = row(2, 0x03);
        stalled.verdict = FinalityVerdict::Pending {
            reason:
                budlum_core::consensus::universal_finality::FinalityPendingReason::EvidenceMissing,
        };
        let cert = compose_global_finality_certificate(&[row(1, 0x01), stalled])
            .expect("compose the certificate");
        let (mut client, checkpoint, opening, body) = anchored(&cert);
        let err = verify_finality_reads(
            &mut client,
            &checkpoint,
            Some((&opening, body)),
            &[read(cert, &[2])],
            FinalityBinds::NONE,
        )
        .expect_err("a Pending row carries no finality to verify");
        assert!(err.contains("not Established"), "{err}");
        assert!(err.contains("EvidenceMissing"), "{err}");
    }

    #[test]
    fn a_refuted_row_is_refused_instead_of_being_reported_verified() {
        let mut rejected = row(2, 0x03);
        rejected.verdict = FinalityVerdict::Refuted { code: 7 };
        let cert = compose_global_finality_certificate(&[row(1, 0x01), rejected])
            .expect("compose the certificate");
        let (mut client, checkpoint, opening, body) = anchored(&cert);
        let err = verify_finality_reads(
            &mut client,
            &checkpoint,
            Some((&opening, body)),
            &[read(cert, &[2])],
            FinalityBinds::NONE,
        )
        .expect_err("a Refuted row carries no finality to verify");
        assert!(err.contains("not Established"), "{err}");
        assert!(err.contains("Refuted"), "{err}");
    }

    #[test]
    fn the_verified_line_names_the_binds_the_row_carries() {
        let honest = certificate(0x01);
        let (mut client, checkpoint, opening, body) = anchored(&honest);
        let lines = verify_finality_reads(
            &mut client,
            &checkpoint,
            Some((&opening, body)),
            &[read(honest, &[1])],
            FinalityBinds::NONE,
        )
        .expect("rows the header commits to verify");
        assert!(lines[1].contains(" binds=all"), "{}", lines[1]);
    }

    #[test]
    fn a_row_lacking_a_demanded_bind_is_refused_with_both_sets() {
        use super::finality_read_refusal;
        let both = FinalityBinds::EVENT_ROOT.union(FinalityBinds::TX_ROOT);
        let reason = finality_read_refusal(
            &FinalityVerdict::Established,
            FinalityBinds::EVENT_ROOT,
            both,
        )
        .expect("the row lacks the demanded transaction-root binding");
        assert!(
            reason.contains("binds event_root but this read requires tx_root|event_root"),
            "{reason}"
        );
        assert!(
            finality_read_refusal(&FinalityVerdict::Established, FinalityBinds::ALL, both)
                .is_none(),
            "a row that carries the demand is reported"
        );
        assert!(
            finality_read_refusal(
                &FinalityVerdict::Established,
                FinalityBinds::NONE,
                FinalityBinds::NONE
            )
            .is_none(),
            "an empty demand asks only that the row be Established"
        );
        // The verdict is decided first: a Refuted row that carries every binding
        // is still refused.
        assert!(
            finality_read_refusal(
                &FinalityVerdict::Refuted { code: 7 },
                FinalityBinds::ALL,
                FinalityBinds::NONE
            )
            .is_some(),
            "a Refuted row is refused whatever it binds"
        );
    }

    #[test]
    fn a_thin_established_row_cannot_reach_the_read_path() {
        // Composition refuses the thin row outright: an Established row may not
        // claim an attestation its binds do not cover.
        let mut thin = row(1, 0x01);
        thin.binds = FinalityBinds::EVENT_ROOT;
        assert!(compose_global_finality_certificate(&[thin, row(2, 0x02)]).is_err());
        // A certificate assembled around such a row anyway (counts and bucket
        // roots kept, the row swapped) fails integrity inside the read path, so
        // it is refused there and nothing is printed as verified.
        let mut forged = certificate(0x01);
        forged.established[0].binds = FinalityBinds::EVENT_ROOT;
        let (mut client, checkpoint, opening, body) = anchored(&forged);
        let err = verify_finality_reads(
            &mut client,
            &checkpoint,
            Some((&opening, body)),
            &[read(forged, &[1])],
            FinalityBinds::NONE,
        )
        .expect_err("a thin Established row is not a certificate");
        assert!(err.contains("AttestationUnbound"), "{err}");
    }

    #[test]
    fn bind_names_come_from_the_row_vocabulary() {
        use super::parse_bind_names;
        let both = parse_bind_names(" tx_root, event_root").expect("known names");
        assert!(both.covers(FinalityBinds::TX_ROOT) && both.covers(FinalityBinds::EVENT_ROOT));
        assert!(!both.covers(FinalityBinds::STATE_ROOT));
        assert!(parse_bind_names("")
            .expect("empty demands nothing")
            .is_empty());
        assert!(parse_bind_names("state_root,tx_root,event_root,parent")
            .expect("all four")
            .is_all());
        assert!(parse_bind_names("ALL").is_err());
        assert!(parse_bind_names("tx_root,signer").is_err());
    }

    #[test]
    fn a_self_consistent_forgery_the_header_does_not_commit_to_is_refused() {
        let honest = certificate(0x01);
        let (mut client, checkpoint, opening, body) = anchored(&honest);
        let err = verify_finality_reads(
            &mut client,
            &checkpoint,
            Some((&opening, body)),
            &[read(certificate(0xEE), &[1])],
            FinalityBinds::NONE,
        )
        .expect_err("a certificate composed from invented rows must not verify");
        assert!(err.contains("rejected"), "unexpected error: {err}");
    }

    #[test]
    fn a_later_certificate_cannot_take_a_certified_domain_backwards() {
        let at = |checkpoint: u64, height: u64| {
            let mut entry = row(1, 0x01);
            entry.checkpoint_height = checkpoint;
            entry.height = height;
            compose_global_finality_certificate(&[entry]).expect("compose")
        };
        let honest = certificate(0x01);
        let (mut client, checkpoint, opening, body) = anchored(&honest);
        verify_finality_reads(
            &mut client,
            &checkpoint,
            Some((&opening, body)),
            &[read(honest.clone(), &[1, 2])],
            FinalityBinds::NONE,
        )
        .expect("the first certificate becomes the head");
        assert_eq!(
            client.accepted_certificate_digest(),
            Some(honest.certificate_digest)
        );
        // The same certificate read again is current.
        client
            .ensure_certificate_is_current(&honest)
            .expect("the head is current");
        // An older or equal checkpoint is not.
        let stale = at(HEIGHT, 500);
        assert!(client.ensure_certificate_is_current(&stale).is_err());
        let earlier = at(HEIGHT - 1, 500);
        assert!(client.accept_certificate(&earlier).is_err());
        // A later checkpoint that reports domain 1 at an older block is refused.
        let rollback = at(HEIGHT + 10, 100);
        let err = client
            .accept_certificate(&rollback)
            .expect_err("domain 1 was certified at height 101");
        assert!(err.to_string().contains("goes back"), "{err}");
        assert_eq!(
            client.accepted_certificate_digest(),
            Some(honest.certificate_digest),
            "a refused certificate leaves the head where it was"
        );
        // A later checkpoint that moves the domain forward becomes the head.
        let forward = at(HEIGHT + 10, 101);
        client
            .accept_certificate(&forward)
            .expect("same height is fine");
        assert_eq!(
            client.accepted_certificate_digest(),
            Some(forward.certificate_digest)
        );
    }

    #[test]
    fn a_read_without_a_verified_global_header_opening_is_refused() {
        let honest = certificate(0x01);
        let (mut client, checkpoint, _opening, _body) = anchored(&honest);
        let err = verify_finality_reads(
            &mut client,
            &checkpoint,
            None,
            &[read(honest, &[1])],
            FinalityBinds::NONE,
        )
        .expect_err("no opening, nothing to bind the certificate to");
        assert!(
            err.contains("no verified global header opening"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn a_read_that_proves_no_domain_is_refused() {
        let honest = certificate(0x01);
        let (mut client, checkpoint, opening, body) = anchored(&honest);
        let err = verify_finality_reads(
            &mut client,
            &checkpoint,
            Some((&opening, body)),
            &[read(honest, &[])],
            FinalityBinds::NONE,
        )
        .expect_err("an anchor nothing was verified against must not be printed");
        assert!(err.contains("proves no domain"), "unexpected error: {err}");
    }

    #[test]
    fn a_read_for_another_checkpoint_is_left_for_that_checkpoint() {
        let honest = certificate(0x01);
        let (mut client, checkpoint, opening, body) = anchored(&honest);
        let mut later = read(certificate(0x01), &[1]);
        later.certificate.checkpoint_height = HEIGHT + 10;
        let lines = verify_finality_reads(
            &mut client,
            &checkpoint,
            Some((&opening, body)),
            &[later],
            FinalityBinds::NONE,
        )
        .expect("a read for another checkpoint is not judged here");
        assert!(lines.is_empty());
    }

    #[test]
    fn two_reads_for_one_checkpoint_are_refused() {
        let err = check_finality_reads_unique(&[
            read(certificate(0x01), &[1]),
            read(certificate(0x01), &[2]),
        ])
        .expect_err("which of two certificates is the checkpoint's is not the exporter's call");
        assert!(
            err.contains("duplicate finality read"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn a_read_for_a_checkpoint_this_run_never_verified_is_refused() {
        let reads = [read(certificate(0x01), &[1])];
        let err = ensure_finality_reads_consumed(&reads, &BTreeMap::from([(HEIGHT + 10, [0; 32])]))
            .expect_err("an unread finality read must not end the run as trusted");
        assert!(err.contains("never verified"), "unexpected error: {err}");
        assert!(
            ensure_finality_reads_consumed(&reads, &BTreeMap::from([(HEIGHT, [0; 32])])).is_ok()
        );
    }

    #[test]
    fn the_export_shape_carries_certificate_and_proofs() {
        let honest = certificate(0x01);
        let proof = honest.prove_domain(1).expect("proof");
        let value = serde_json::json!({ "certificate": honest, "proofs": [proof] });
        let parsed: FinalityRead = serde_json::from_value(value).expect("export shape parses");
        assert_eq!(parsed.proofs.len(), 1);
        assert_eq!(parsed.certificate.checkpoint_height, HEIGHT);
    }
}
