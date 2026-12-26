//! `bud governance draft`: the proposal file of a decision that carries a
//! digest or a policy nobody writes by hand.
//!
//! A draft is a file and nothing else. `bud governance propose` sends it, and
//! whoever votes can draft the same decision from the same inputs and compare.
//!
//! WIRING: the argument types are fields of the commands `bud.rs` parses.

use std::path::{Path, PathBuf};

use budlum_core::core::governance::ProposalType;
use budlum_core::cross_domain::economic_guard::{validate_policy, DomainCeilingPolicy};
use budlum_core::cross_domain::external::intake::{AdapterSpec, PinnedExternalAnchor};
use budlum_core::cross_domain::external::spec::SecurityBacking;
use sha2::{Digest, Sha256};

use super::{fetch_domain, hex32, parse_address, read_public_json, write_public_json};

/// Where the draft goes.
#[derive(clap::Args, Clone, Debug)]
pub(super) struct Out {
    /// The proposal file to write.
    #[arg(long, required = true)]
    out: PathBuf,
}

/// The document a decision rests on.
#[derive(clap::Args, Clone, Debug)]
pub(super) struct Reasons {
    /// The document that gives the reasons. The decision carries its SHA-256,
    /// so publish the document itself.
    #[arg(long, required = true)]
    reasons_file: PathBuf,
}

/// How a domain is backed, for its bridge ceiling.
#[derive(clap::Args, Clone, Debug)]
#[group(required = true, multiple = false)]
pub(super) struct CeilingBacking {
    /// A permissioned domain with this many authorities. Its ceiling is the
    /// posted prover bond, less the haircut: nothing moves without one.
    #[arg(long)]
    authorities: Option<u64>,
    /// A proof-of-work domain whose blocks carry at least this many bits of
    /// work. Needs `--window-cap-bud`.
    #[arg(long, requires = "window_cap_bud")]
    work_bits: Option<u32>,
    /// Your own `DomainCeilingPolicy` as JSON, for every other backing.
    #[arg(long, conflicts_with = "window_cap_bud")]
    policy_file: Option<PathBuf>,
}

#[derive(clap::Subcommand, Debug, Clone)]
pub(super) enum DraftAction {
    /// Pin the trust anchor of an external network (`PinExternalAnchor`), read
    /// from the adapter spec the domain will register with. A Cardano spec
    /// with several epochs writes one file per epoch.
    PinAnchor {
        /// The adapter spec as JSON (`AdapterSpec`).
        #[arg(long, required = true)]
        spec_file: PathBuf,
        /// The spec whose anchor this one replaces. Without it the decision
        /// expects that no anchor is pinned yet.
        #[arg(long)]
        replaces_spec: Option<PathBuf>,
        #[command(flatten)]
        reasons: Reasons,
        #[command(flatten)]
        out: Out,
    },
    /// Open lock-and-mint for a domain (`InstallBridgeCeiling`). Both domains
    /// of a transfer need one.
    BridgeCeiling {
        /// The settlement domain id.
        #[arg(long, required = true)]
        domain: u32,
        #[command(flatten)]
        backing: CeilingBacking,
        /// The most value one window may move from a proof-of-work domain, in
        /// whole BUD.
        #[arg(long)]
        window_cap_bud: Option<u64>,
        #[command(flatten)]
        reasons: Reasons,
        #[command(flatten)]
        out: Out,
    },
    /// Return a frozen domain to service (`UnfreezeConsensusDomain`). The set
    /// hash the decision names is read from the node.
    UnfreezeDomain {
        /// The settlement domain id.
        #[arg(long, required = true)]
        domain: u32,
        #[command(flatten)]
        reasons: Reasons,
        #[command(flatten)]
        out: Out,
    },
    /// Move the tip of a stuck domain back to a block it really has
    /// (`ResetConsensusDomainTip`).
    ResetDomainTip {
        /// The settlement domain id.
        #[arg(long, required = true)]
        domain: u32,
        /// The height the domain goes on from.
        #[arg(long, required = true)]
        height: u64,
        /// The hash of the domain block at that height (32 bytes, hex).
        #[arg(long, required = true)]
        block_hash: String,
        #[command(flatten)]
        reasons: Reasons,
        #[command(flatten)]
        out: Out,
    },
    /// Name the first admin of a permissioned domain, or another one
    /// (`PoaAddAdmin`).
    DomainAdmin {
        /// The settlement domain id.
        #[arg(long, required = true)]
        domain: u32,
        /// The admin's address (0x hex).
        #[arg(long, required = true)]
        admin: String,
        #[command(flatten)]
        out: Out,
    },
}

/// `bud governance draft`.
///
/// # Errors
///
/// An input that does not read, or a decision the chain would refuse as
/// malformed.
pub(super) fn run(rpc_url: &str, action: &DraftAction) -> Result<(), String> {
    match action {
        DraftAction::PinAnchor {
            spec_file,
            replaces_spec,
            reasons,
            out,
        } => {
            let spec: AdapterSpec = read_public_json(spec_file, "an adapter spec")?;
            let old: Option<AdapterSpec> = replaces_spec
                .as_ref()
                .map(|path| read_public_json(path, "an adapter spec"))
                .transpose()?;
            let drafts = pin_anchor(&spec, old.as_ref(), digest_of(reasons)?)?;
            match drafts.as_slice() {
                [one] => write_draft(&out.out, one),
                many => many
                    .iter()
                    .enumerate()
                    .try_for_each(|(index, draft)| write_draft(&numbered(&out.out, index), draft)),
            }
        }
        DraftAction::BridgeCeiling {
            domain,
            backing,
            window_cap_bud,
            reasons,
            out,
        } => write_draft(
            &out.out,
            &bridge_ceiling(*domain, backing, *window_cap_bud, digest_of(reasons)?)?,
        ),
        DraftAction::UnfreezeDomain {
            domain,
            reasons,
            out,
        } => {
            let record = fetch_domain(rpc_url, *domain)?.record;
            write_draft(
                &out.out,
                &ProposalType::UnfreezeConsensusDomain {
                    domain_id: *domain,
                    expected_validator_set_hash: record.validator_set_hash,
                    justification_hash: digest_of(reasons)?,
                },
            )
        }
        DraftAction::ResetDomainTip {
            domain,
            height,
            block_hash,
            reasons,
            out,
        } => write_draft(
            &out.out,
            &ProposalType::ResetConsensusDomainTip {
                domain_id: *domain,
                target_height: *height,
                target_hash: hex32(block_hash, "--block-hash")?,
                justification_hash: digest_of(reasons)?,
            },
        ),
        DraftAction::DomainAdmin { domain, admin, out } => write_draft(
            &out.out,
            &ProposalType::PoaAddAdmin {
                domain_id: *domain,
                admin: parse_address(admin.strip_prefix("0x").unwrap_or(admin))?,
            },
        ),
    }
}

fn write_draft(path: &Path, proposal: &ProposalType) -> Result<(), String> {
    write_public_json(path, proposal)?;
    println!("proposal: {}", path.display());
    Ok(())
}

/// `path` with `-<index>` before its extension.
fn numbered(path: &Path, index: usize) -> PathBuf {
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let name = match path.extension() {
        Some(ext) => format!("{stem}-{index}.{}", ext.to_string_lossy()),
        None => format!("{stem}-{index}"),
    };
    path.with_file_name(name)
}

/// The SHA-256 of the document that gives the reasons.
fn digest_of(reasons: &Reasons) -> Result<[u8; 32], String> {
    let path = &reasons.reasons_file;
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if bytes.is_empty() {
        return Err(format!("{} gives no reason", path.display()));
    }
    Ok(Sha256::digest(&bytes).into())
}

/// One decision for each anchor `spec` names.
fn pin_anchor(
    spec: &AdapterSpec,
    replaces: Option<&AdapterSpec>,
    justification_hash: [u8; 32],
) -> Result<Vec<ProposalType>, String> {
    let anchors = spec.governance_anchors()?;
    if anchors.is_empty() {
        return Err("this family is bound by its spec: register it, nothing is pinned".into());
    }
    let old = match replaces {
        None => Vec::new(),
        Some(old) if old.network() == spec.network() => old.governance_anchors()?,
        Some(old) => {
            return Err(format!(
                "an anchor of {} does not replace one of {}",
                spec.network(),
                old.network()
            ))
        }
    };
    anchors
        .into_iter()
        .map(|anchor| {
            anchor.validate()?;
            let expected_previous = old
                .iter()
                .find(|before| same_slot(before, &anchor))
                .map(PinnedExternalAnchor::digest)
                .transpose()?;
            Ok(ProposalType::PinExternalAnchor {
                network: spec.network().to_string(),
                anchor,
                expected_previous,
                justification_hash,
            })
        })
        .collect()
}

/// Whether the two anchors are kept in one place: a family has one per
/// network, Cardano one per epoch.
fn same_slot(a: &PinnedExternalAnchor, b: &PinnedExternalAnchor) -> bool {
    if let (PinnedExternalAnchor::OuroborosEpoch(a), PinnedExternalAnchor::OuroborosEpoch(b)) =
        (a, b)
    {
        return a.epoch == b.epoch;
    }
    a.family() == b.family()
}

/// The ceiling decision of one domain.
fn bridge_ceiling(
    domain_id: u32,
    backing: &CeilingBacking,
    window_cap_bud: Option<u64>,
    justification_hash: [u8; 32],
) -> Result<ProposalType, String> {
    let policy = match backing {
        CeilingBacking {
            policy_file: Some(path),
            ..
        } => read_public_json(path, "a bridge ceiling policy")?,
        CeilingBacking {
            authorities: Some(count),
            ..
        } => {
            if window_cap_bud.is_some() {
                return Err("the ceiling of an authority domain is its prover bond".into());
            }
            DomainCeilingPolicy {
                backing: SecurityBacking::Authority { count: *count },
                ..DomainCeilingPolicy::default()
            }
        }
        CeilingBacking {
            work_bits: Some(bits),
            ..
        } => DomainCeilingPolicy {
            backing: SecurityBacking::Work {
                difficulty_bits: *bits,
            },
            min_work_difficulty_bits: *bits,
            work_window_cap_atoms: u128::from(
                window_cap_bud.ok_or("name the most one window may move: --window-cap-bud")?,
            ) * u128::from(budlum_core::tokenomics::BUD_UNIT),
            ..DomainCeilingPolicy::default()
        },
        _ => return Err("name the backing of the domain".into()),
    };
    if domain_id == 0 {
        return Err("domain 0 is the hub itself and has no ceiling".into());
    }
    validate_policy(&policy).map_err(|e| e.to_string())?;
    Ok(ProposalType::InstallBridgeCeiling {
        domain_id,
        policy,
        justification_hash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use budlum_core::cross_domain::external::bitcoin_spv::PinnedBitcoinAnchor;
    use clap::Parser;

    #[derive(clap::Parser)]
    struct Line {
        #[command(subcommand)]
        action: DraftAction,
    }

    /// Draft in `dir` and read the proposal file back the way `propose` does.
    fn draft(dir: &Path, words: &[&str]) -> Result<ProposalType, String> {
        let reasons = dir.join("reasons.txt");
        std::fs::write(&reasons, "because").map_err(|e| e.to_string())?;
        let out = dir.join("draft.json");
        let parsed = Line::try_parse_from(
            ["draft"]
                .iter()
                .map(ToString::to_string)
                .chain(words.iter().map(ToString::to_string))
                .chain(["--out".to_string(), out.display().to_string()]),
        )
        .map_err(|e| e.to_string())?;
        run("http://127.0.0.1:1", &parsed.action)?;
        let text = std::fs::read_to_string(&out).map_err(|e| e.to_string())?;
        serde_json::from_str(&text).map_err(|e| e.to_string())
    }

    fn bitcoin(height: u64) -> AdapterSpec {
        AdapterSpec::BitcoinSpv {
            network: "mainnet".into(),
            anchor: Some(PinnedBitcoinAnchor {
                height,
                block_hash: [7; 32],
                bits: 0x1d00_ffff,
            }),
        }
    }

    /// The file a draft writes is the decision the chain reads: the anchor of
    /// the spec, the digest of the one it replaces, the hash of the reasons.
    #[test]
    fn an_anchor_is_drafted_from_the_spec_the_domain_registers_with() {
        let dir = tempfile::tempdir().expect("temp dir");
        let write = |name: &str, spec: &AdapterSpec| {
            let path = dir.path().join(name);
            write_public_json(&path, spec).expect("writes");
            path.display().to_string()
        };
        let (old, new) = (
            write("old.json", &bitcoin(1)),
            write("new.json", &bitcoin(2)),
        );
        let reasons = dir.path().join("reasons.txt").display().to_string();
        let first = draft(
            dir.path(),
            &[
                "pin-anchor",
                "--spec-file",
                &old,
                "--reasons-file",
                &reasons,
            ],
        );
        let anchors = bitcoin(1).governance_anchors().expect("an anchor");
        let [anchor] = anchors.as_slice() else {
            panic!("one anchor per network: {anchors:?}");
        };
        assert_eq!(
            first,
            Ok(ProposalType::PinExternalAnchor {
                network: "mainnet".into(),
                anchor: anchor.clone(),
                expected_previous: None,
                justification_hash: Sha256::digest(b"because").into(),
            })
        );
        let next = draft(
            dir.path(),
            &[
                "pin-anchor",
                "--spec-file",
                &new,
                "--replaces-spec",
                &old,
                "--reasons-file",
                &reasons,
            ],
        );
        assert!(
            matches!(next, Ok(ProposalType::PinExternalAnchor { expected_previous, .. })
                if expected_previous == anchor.digest().ok())
        );
    }

    #[test]
    fn a_ceiling_names_one_backing_the_guard_accepts() {
        let dir = tempfile::tempdir().expect("temp dir");
        let reasons = dir.path().join("reasons.txt").display().to_string();
        let ceiling = |words: &[&str]| {
            let mut all = vec!["bridge-ceiling", "--reasons-file", &reasons];
            all.extend(words);
            draft(dir.path(), &all)
        };
        assert!(matches!(
            ceiling(&["--domain", "4242", "--authorities", "3"]),
            Ok(ProposalType::InstallBridgeCeiling { domain_id: 4242, policy, .. })
                if policy.backing == SecurityBacking::Authority { count: 3 }
        ));
        assert!(matches!(
            ceiling(&["--domain", "7", "--work-bits", "12", "--window-cap-bud", "5"]),
            Ok(ProposalType::InstallBridgeCeiling { policy, .. })
                if policy.work_window_cap_atoms == 5_000_000
                    && policy.min_work_difficulty_bits == 12
        ));
        for refused in [
            &["--domain", "7"][..],
            &["--domain", "7", "--work-bits", "12"],
            &["--domain", "0", "--authorities", "3"],
            &[
                "--domain",
                "7",
                "--authorities",
                "3",
                "--window-cap-bud",
                "5",
            ],
            &["--domain", "7", "--authorities", "3", "--work-bits", "9"],
        ] {
            assert!(ceiling(refused).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn several_anchors_go_into_numbered_files() {
        assert_eq!(
            numbered(Path::new("/x/pin.json"), 1),
            PathBuf::from("/x/pin-1.json")
        );
        assert_eq!(numbered(Path::new("pin"), 0), PathBuf::from("pin-0"));
    }
}
