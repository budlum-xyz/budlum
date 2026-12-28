//! `bud domain external`: domains of other networks, read through an adapter.
//!
//! One command per signed write of `ExternalDomainTx`. Evidence, proofs and
//! adapter specs come from JSON files in the form the chain stores them; the
//! account they name as poster, submitter or challenger is always the one that
//! signs, whatever the file says.
//!
//! WIRING: the argument types are fields of the commands `bud.rs` parses.

use std::path::{Path, PathBuf};

use budlum_core::core::address::Address;
use budlum_core::core::transaction::TransactionType;
use budlum_core::cross_domain::external::external_tx::ExternalDomainTx;
use budlum_core::cross_domain::external::intake::{
    admit_spec, golden_refusal, AdapterSpec, RegistrationRequest, ScheduledForkChallenge,
};
use budlum_core::cross_domain::external::quorum::QuorumPolicy;
use budlum_core::cross_domain::external::rollup_l1::{RollupDomainSpec, RollupRegistrationRequest};
use budlum_core::cross_domain::external::IntakeState;
use budlum_core::cross_domain::{
    DomainEconomics, DomainKey, RawConsensusEvidence, VerificationPolicy, VersionPolicy,
};
use serde_json::{json, Value};

use super::door_signer::DoorSigner;
use super::{hex32, print_rpc_read, read_public_json, rpc_call, write_public_json};

/// How many external heights an evidence format may overlap its successor
/// unless the registration says otherwise.
const DEFAULT_GRACE_HEIGHTS: u64 = 100;

/// A registered external domain, by its key.
#[derive(clap::Args, Clone, Debug)]
pub(super) struct Key {
    /// The domain key (32 bytes, hex): `register` prints it, `list` shows it.
    #[arg(long, required = true)]
    domain: String,
}

impl Key {
    fn read(&self) -> Result<DomainKey, String> {
        hex32(&self.domain, "--domain").map(DomainKey)
    }
}

/// What backs a registration.
#[derive(clap::Args, Clone, Debug)]
pub(super) struct Backing {
    /// The most value the domain may route in one attestation, in whole BUD.
    /// The bond follows from it.
    #[arg(long, required_unless_present = "economics_file")]
    ceiling_bud: Option<u64>,
    /// Your own `DomainEconomics` as JSON instead of the default terms.
    #[arg(long, conflicts_with = "ceiling_bud")]
    economics_file: Option<PathBuf>,
}

/// A JSON file.
#[derive(clap::Args, Clone, Debug)]
pub(super) struct Payload {
    /// The JSON file.
    #[arg(long, required = true)]
    file: PathBuf,
}

#[derive(clap::Subcommand, Debug, Clone)]
pub(super) enum ExternalAction {
    /// Register a domain (`Register`): the adapter's self-test runs here
    /// first, on the same golden sample the chain will test.
    Register {
        #[command(flatten)]
        signer: DoorSigner,
        /// The adapter spec as JSON (`AdapterSpec`).
        #[arg(long, required = true)]
        spec_file: PathBuf,
        /// A known-good evidence sample as JSON (`RawConsensusEvidence`).
        #[arg(long, required = true)]
        golden: PathBuf,
        /// The verification policy as JSON; else the strict one, or the one of
        /// proven domains when the adapter has no depth to ask for.
        #[arg(long)]
        policy_file: Option<PathBuf>,
        #[command(flatten)]
        backing: Backing,
        /// External heights an evidence format may overlap its successor.
        #[arg(long, default_value_t = DEFAULT_GRACE_HEIGHTS)]
        max_grace_heights: u64,
    },
    /// Carry finality evidence (`SubmitEvidence`). The chain records evidence
    /// the adapter refuses too: `status` shows the verdict.
    Evidence {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        evidence: Payload,
    },
    /// Bond as another prover of a domain (`BondProver`).
    Bond {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        key: Key,
        /// The bond in base units; `status` shows what the domain requires.
        #[arg(long, required = true)]
        bond_atoms: u64,
    },
    /// Bring a frozen domain of yours back (`Readmit`), once its resolution
    /// period ran.
    Readmit {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        key: Key,
        /// What was wrong and what changed; it is public.
        #[arg(long, required = true)]
        reason: String,
    },
    /// Schedule a new evidence format (`ScheduleFork`).
    ScheduleFork {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        key: Key,
        /// The format in use.
        #[arg(long, required = true)]
        old_version: u32,
        /// The format that replaces it.
        #[arg(long, required = true)]
        new_version: u32,
        /// The external height the new format starts at.
        #[arg(long, required = true)]
        fork_height: u64,
        /// External heights both formats count after it.
        #[arg(long, default_value_t = 0)]
        grace_heights: u64,
    },
    /// Refute a scheduled fork with evidence in the old format past its claimed
    /// end (`ChallengeScheduledFork`).
    ChallengeFork {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        key: Key,
        #[command(flatten)]
        evidence: Payload,
    },
    /// Require several provers to agree (`SetQuorumPolicy`). Claims accepted
    /// before, on one prover's word, count for nothing until a round confirms
    /// them, and their carriers go on answering for them.
    QuorumPolicy {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        key: Key,
        /// How many provers must give the same answer.
        #[arg(long, required = true)]
        agree: usize,
        /// How many answers a round collects at most.
        #[arg(long, required = true)]
        max_provers: usize,
    },
    /// Prove an accepted attestation false with a second finality proof for
    /// its height (`ChallengeContradiction`).
    Challenge {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        evidence: Payload,
    },
    /// Refute an accepted attestation with a successor that descends from
    /// another parent (`ChallengeAncestry`).
    ChallengeAncestry {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        evidence: Payload,
    },
    /// Prove that the external network's own signers contradicted themselves
    /// (`SubmitFaultProof`).
    FaultProof {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        key: Key,
        #[command(flatten)]
        proof: Payload,
    },
    /// Hand the domain over to the external network's next committee with the
    /// proof its current one gives (`RotateCommittee`).
    RotateCommittee {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        key: Key,
        #[command(flatten)]
        proof: Payload,
    },
    /// Start leaving a domain's provers (`Unbond`).
    Unbond {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        key: Key,
    },
    /// Take a bond back after its waiting period (`Withdraw`).
    Withdraw {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        key: Key,
    },
    /// End a domain you registered, for good (`Retire`).
    Retire {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        key: Key,
        /// Why; it is public.
        #[arg(long, required = true)]
        reason: String,
    },
    /// Register a rollup that settles on a registered Ethereum domain
    /// (`RegisterRollup`).
    RollupRegister {
        #[command(flatten)]
        signer: DoorSigner,
        /// The rollup as JSON (`RollupDomainSpec`).
        #[arg(long, required = true)]
        spec_file: PathBuf,
        #[command(flatten)]
        backing: Backing,
    },
    /// Prove a rollup batch against a finalized height of its parent
    /// (`SubmitRollupStateProof`).
    RollupProve {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        proof: Payload,
    },
    /// Remove a rollup of yours and take its deposit back (`RetireRollup`).
    RollupRetire {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        key: Key,
    },
    /// Every registered domain with its profile (`bud_getExternalDomains`).
    List,
    /// One domain: its bonds, versions, refusals and accepted heights
    /// (`bud_getExternalDomainStatus`).
    Status(Key),
    /// The rounds of a domain with several provers
    /// (`bud_getExternalQuorumRounds`).
    Rounds(Key),
    /// Run a registered domain's self-test again, without writing
    /// (`bud_replayExternalProbes`).
    Probes(Key),
    /// Turn the parts of a proof into an evidence file
    /// (`bud_encodeExternalEvidence`).
    Encode {
        /// The request as JSON, as `docs/DOMAIN_ADAPTER_GUIDE.md` shows it.
        #[arg(long, required = true)]
        request: PathBuf,
        /// Where the answer is written.
        #[arg(long, required = true)]
        out: PathBuf,
    },
}

/// `bud domain external ...`.
pub(super) fn run(rpc_url: &str, action: &ExternalAction) -> Result<(), String> {
    match action {
        ExternalAction::List => print_rpc_read(rpc_url, "bud_getExternalDomains", json!([])),
        ExternalAction::Status(key) => read(rpc_url, "bud_getExternalDomainStatus", key),
        ExternalAction::Rounds(key) => read(rpc_url, "bud_getExternalQuorumRounds", key),
        ExternalAction::Probes(key) => read(rpc_url, "bud_replayExternalProbes", key),
        ExternalAction::Encode { request, out } => {
            let request: Value = read_public_json(request, "an encoding request")?;
            let answer = rpc_call(rpc_url, "bud_encodeExternalEvidence", json!([request]))?;
            write_public_json(out, &answer)?;
            println!("written: {}", out.display());
            Ok(())
        }
        write => {
            let signer = signer_of(write).ok_or("this command writes nothing")?;
            let door = signer.open()?;
            let write = write_of(write, door.address())?;
            if let ExternalDomainTx::Register(request) = &write {
                let golden = &request.golden;
                print_key(&DomainKey::from_parts(&golden.adapter, &golden.network));
                println!("bond: {} base units", request.bond_atoms);
            }
            if let ExternalDomainTx::RegisterRollup(request) = &write {
                print_key(&request.spec.domain_key());
                println!("bond: {} base units", request.bond_atoms);
            }
            door.send(rpc_url, TransactionType::ExternalDomain(write))
                .map(|_| ())
        }
    }
}

fn read(rpc_url: &str, method: &str, key: &Key) -> Result<(), String> {
    let key = key.read()?;
    print_rpc_read(rpc_url, method, json!([hex::encode(key.0)]))
}

fn print_key(key: &DomainKey) {
    println!("domain key: 0x{}", hex::encode(key.0));
}

fn signer_of(action: &ExternalAction) -> Option<&DoorSigner> {
    match action {
        ExternalAction::Register { signer, .. }
        | ExternalAction::Evidence { signer, .. }
        | ExternalAction::Bond { signer, .. }
        | ExternalAction::Readmit { signer, .. }
        | ExternalAction::ScheduleFork { signer, .. }
        | ExternalAction::ChallengeFork { signer, .. }
        | ExternalAction::QuorumPolicy { signer, .. }
        | ExternalAction::Challenge { signer, .. }
        | ExternalAction::ChallengeAncestry { signer, .. }
        | ExternalAction::FaultProof { signer, .. }
        | ExternalAction::RotateCommittee { signer, .. }
        | ExternalAction::Unbond { signer, .. }
        | ExternalAction::Withdraw { signer, .. }
        | ExternalAction::Retire { signer, .. }
        | ExternalAction::RollupRegister { signer, .. }
        | ExternalAction::RollupProve { signer, .. }
        | ExternalAction::RollupRetire { signer, .. } => Some(signer),
        ExternalAction::List
        | ExternalAction::Status(_)
        | ExternalAction::Rounds(_)
        | ExternalAction::Probes(_)
        | ExternalAction::Encode { .. } => None,
    }
}

/// The write an action sends when `sender` signs it.
fn write_of(action: &ExternalAction, sender: Address) -> Result<ExternalDomainTx, String> {
    Ok(match action {
        ExternalAction::Register {
            spec_file,
            golden,
            policy_file,
            backing,
            max_grace_heights,
            ..
        } => {
            let spec: AdapterSpec = read_public_json(spec_file, "an adapter spec")?;
            let golden: RawConsensusEvidence = read_public_json(golden, "an evidence sample")?;
            let policy = match policy_file {
                Some(path) => Some(read_public_json(path, "a verification policy")?),
                None => None,
            };
            let policy = admitted_policy(&spec, &golden, policy)?;
            let (economics, bond_atoms) = backing_of(backing)?;
            ExternalDomainTx::Register(Box::new(RegistrationRequest {
                spec,
                policy,
                economics,
                versions: VersionPolicy::single(
                    golden.adapter,
                    golden.evidence_version,
                    *max_grace_heights,
                ),
                bond_atoms,
                poster: sender,
                golden,
            }))
        }
        ExternalAction::Evidence { evidence, .. } => {
            ExternalDomainTx::SubmitEvidence(Box::new(evidence_of(&evidence.file, sender)?))
        }
        ExternalAction::Bond {
            key, bond_atoms, ..
        } => ExternalDomainTx::BondProver {
            domain: key.read()?,
            bond_atoms: u128::from(*bond_atoms),
        },
        ExternalAction::Readmit { key, reason, .. } => ExternalDomainTx::Readmit {
            domain: key.read()?,
            reason: reason.clone(),
        },
        ExternalAction::ScheduleFork {
            key,
            old_version,
            new_version,
            fork_height,
            grace_heights,
            ..
        } => ExternalDomainTx::ScheduleFork {
            domain: key.read()?,
            old_version: *old_version,
            new_version: *new_version,
            fork_height: *fork_height,
            grace_heights: *grace_heights,
        },
        ExternalAction::ChallengeFork { key, evidence, .. } => {
            ExternalDomainTx::ChallengeScheduledFork(Box::new(ScheduledForkChallenge {
                domain: key.read()?,
                refuting_evidence: evidence_of(&evidence.file, sender)?,
                challenger: sender,
            }))
        }
        ExternalAction::QuorumPolicy {
            key,
            agree,
            max_provers,
            ..
        } => {
            if *agree == 0 || agree > max_provers {
                return Err("--agree must be 1 to --max-provers".into());
            }
            ExternalDomainTx::SetQuorumPolicy {
                domain: key.read()?,
                policy: QuorumPolicy::strict(*agree, *max_provers),
            }
        }
        ExternalAction::Challenge { evidence, .. } => {
            ExternalDomainTx::ChallengeContradiction(Box::new(evidence_of(&evidence.file, sender)?))
        }
        ExternalAction::ChallengeAncestry { evidence, .. } => {
            ExternalDomainTx::ChallengeAncestry(Box::new(evidence_of(&evidence.file, sender)?))
        }
        ExternalAction::FaultProof { key, proof, .. } => ExternalDomainTx::SubmitFaultProof {
            domain: key.read()?,
            proof: read_public_json(&proof.file, "a fault proof")?,
        },
        ExternalAction::RotateCommittee { key, proof, .. } => ExternalDomainTx::RotateCommittee {
            domain: key.read()?,
            proof: read_public_json(&proof.file, "a committee rotation proof")?,
        },
        ExternalAction::Unbond { key, .. } => ExternalDomainTx::Unbond {
            domain: key.read()?,
        },
        ExternalAction::Withdraw { key, .. } => ExternalDomainTx::Withdraw {
            domain: key.read()?,
        },
        ExternalAction::Retire { key, reason, .. } => ExternalDomainTx::Retire {
            domain: key.read()?,
            reason: reason.clone(),
        },
        ExternalAction::RollupRegister {
            spec_file, backing, ..
        } => {
            let spec: RollupDomainSpec = read_public_json(spec_file, "a rollup spec")?;
            let (economics, bond_atoms) = backing_of(backing)?;
            ExternalDomainTx::RegisterRollup(Box::new(RollupRegistrationRequest {
                spec,
                economics,
                bond_atoms,
                poster: sender,
            }))
        }
        ExternalAction::RollupProve { proof, .. } => {
            let mut fields: Value = read_public_json(&proof.file, "a rollup state proof")?;
            let named = fields
                .as_object_mut()
                .ok_or("the rollup state proof is not a JSON object")?;
            named.insert("submitter".into(), json!(sender));
            let proof = serde_json::from_value(fields).map_err(|e| {
                format!("{} is not a rollup state proof: {e}", proof.file.display())
            })?;
            ExternalDomainTx::SubmitRollupStateProof(Box::new(proof))
        }
        ExternalAction::RollupRetire { key, .. } => ExternalDomainTx::RetireRollup {
            domain: key.read()?,
        },
        ExternalAction::List
        | ExternalAction::Status(_)
        | ExternalAction::Rounds(_)
        | ExternalAction::Probes(_)
        | ExternalAction::Encode { .. } => return Err("this command writes nothing".into()),
    })
}

/// Evidence from a file, carried by `sender`.
fn evidence_of(path: &Path, sender: Address) -> Result<RawConsensusEvidence, String> {
    let mut evidence: RawConsensusEvidence = read_public_json(path, "finality evidence")?;
    evidence.submitter = sender;
    Ok(evidence)
}

/// The terms of a registration and the bond they require, which has to fit an
/// account balance.
fn backing_of(backing: &Backing) -> Result<(DomainEconomics, u128), String> {
    let economics = match (&backing.economics_file, backing.ceiling_bud) {
        (Some(path), _) => read_public_json(path, "domain economics")?,
        (None, Some(bud)) => IntakeState::conservative_economics(
            u128::from(bud) * u128::from(budlum_core::tokenomics::BUD_UNIT),
        ),
        (None, None) => return Err("name the backing: --ceiling-bud or --economics-file".into()),
    };
    let bond = economics.required_bond_atoms();
    if bond == 0 || u64::try_from(bond).is_err() {
        return Err(format!(
            "a bond of {bond} base units is no balance an account can hold"
        ));
    }
    Ok((economics, bond))
}

/// The policy the domain registers with: `asked`, or the first of the two
/// starting policies under which the adapter passes its self-test. A proven
/// adapter refuses to be asked for depth.
fn admitted_policy(
    spec: &AdapterSpec,
    golden: &RawConsensusEvidence,
    asked: Option<VerificationPolicy>,
) -> Result<VerificationPolicy, String> {
    let candidates = match asked {
        Some(policy) => vec![policy],
        None => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| "the clock stands before 1970")?
                .as_secs();
            vec![
                VerificationPolicy::strict(now),
                VerificationPolicy::proven(now),
            ]
        }
    };
    let mut why = String::new();
    for policy in candidates {
        let report = admit_spec(spec, golden.clone(), &policy);
        if report.admitted {
            return Ok(policy);
        }
        why = match golden_refusal(spec, golden, &policy) {
            Some(why) => format!("the golden sample is refused: {why}"),
            None => format!(
                "probes that were not refused: {:?}",
                report.failing_probe_names()
            ),
        };
    }
    Err(format!(
        "the adapter does not pass its self-test ({why}); `bud domain selftest` prints the report"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use budlum_core::cross_domain::AdapterId;
    use clap::Parser;

    #[derive(clap::Parser)]
    struct Line {
        #[command(subcommand)]
        action: ExternalAction,
    }

    const ME: [u8; 32] = [5; 32];

    fn write(words: &[&str]) -> Result<ExternalDomainTx, String> {
        let parsed =
            Line::try_parse_from(["external"].iter().chain(words)).map_err(|e| e.to_string())?;
        write_of(&parsed.action, Address::from(ME))
    }

    fn evidence() -> RawConsensusEvidence {
        RawConsensusEvidence {
            adapter: AdapterId([1; 32]),
            evidence_version: 1,
            network: "elsewhere".into(),
            payload: vec![1, 2, 3],
            declared_height: 9,
            declared_root: [2; 32],
            submitter: Address::from([9; 32]),
        }
    }

    /// Whatever account an evidence file names, the one that signs carries it.
    #[test]
    fn evidence_is_carried_by_the_account_that_signs() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("evidence.json");
        write_public_json(&path, &evidence()).expect("writes");
        let file = path.to_str().expect("a path");
        let key = "11".repeat(32);
        let mine = RawConsensusEvidence {
            submitter: Address::from(ME),
            ..evidence()
        };
        let boxed = || Box::new(mine.clone());
        assert_eq!(
            write(&["evidence", "--key-file", "k", "--file", file]),
            Ok(ExternalDomainTx::SubmitEvidence(boxed()))
        );
        assert_eq!(
            write(&["challenge", "--key-file", "k", "--file", file]),
            Ok(ExternalDomainTx::ChallengeContradiction(boxed()))
        );
        assert_eq!(
            write(&["challenge-ancestry", "--key-file", "k", "--file", file]),
            Ok(ExternalDomainTx::ChallengeAncestry(boxed()))
        );
        assert_eq!(
            write(&[
                "challenge-fork",
                "--key-file",
                "k",
                "--domain",
                &key,
                "--file",
                file
            ]),
            Ok(ExternalDomainTx::ChallengeScheduledFork(Box::new(
                ScheduledForkChallenge {
                    domain: DomainKey([0x11; 32]),
                    refuting_evidence: mine.clone(),
                    challenger: Address::from(ME),
                }
            )))
        );
    }

    /// The writes that name a domain alone, and the arguments that are
    /// refused before anything is sent.
    #[test]
    fn a_domain_is_named_by_its_key_and_a_bond_fits_a_balance() {
        let key = "11".repeat(32);
        let domain = DomainKey([0x11; 32]);
        let named = |words: &[&str]| {
            let mut all = words.to_vec();
            all.extend(["--key-file", "k", "--domain", &key]);
            write(&all)
        };
        assert_eq!(named(&["unbond"]), Ok(ExternalDomainTx::Unbond { domain }));
        assert_eq!(
            named(&["withdraw"]),
            Ok(ExternalDomainTx::Withdraw { domain })
        );
        assert_eq!(
            named(&["rollup-retire"]),
            Ok(ExternalDomainTx::RetireRollup { domain })
        );
        assert_eq!(
            named(&["retire", "--reason", "moved"]),
            Ok(ExternalDomainTx::Retire {
                domain,
                reason: "moved".into()
            })
        );
        assert_eq!(
            named(&["readmit", "--reason", "fixed"]),
            Ok(ExternalDomainTx::Readmit {
                domain,
                reason: "fixed".into()
            })
        );
        assert_eq!(
            named(&["bond", "--bond-atoms", "7"]),
            Ok(ExternalDomainTx::BondProver {
                domain,
                bond_atoms: 7
            })
        );
        assert_eq!(
            named(&["quorum-policy", "--agree", "2", "--max-provers", "3"]),
            Ok(ExternalDomainTx::SetQuorumPolicy {
                domain,
                policy: QuorumPolicy::strict(2, 3)
            })
        );
        assert!(named(&["quorum-policy", "--agree", "4", "--max-provers", "3"]).is_err());
        assert_eq!(
            named(&[
                "schedule-fork",
                "--old-version",
                "1",
                "--new-version",
                "2",
                "--fork-height",
                "90"
            ]),
            Ok(ExternalDomainTx::ScheduleFork {
                domain,
                old_version: 1,
                new_version: 2,
                fork_height: 90,
                grace_heights: 0
            })
        );
        assert!(write(&["unbond", "--key-file", "k", "--domain", "11"]).is_err());
        assert!(write(&["list"]).is_err());

        let backing = |bud| Backing {
            ceiling_bud: Some(bud),
            economics_file: None,
        };
        let (economics, bond) = backing_of(&backing(10)).expect("a bond");
        assert_eq!(bond, economics.required_bond_atoms());
        assert!(backing_of(&backing(0)).is_err());
        assert!(backing_of(&backing(u64::MAX)).is_err());
    }
}
