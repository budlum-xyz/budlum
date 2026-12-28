//! `bud domain template`, `zk-program`, `zk-proof` and `deliver`: the
//! settlement writes of a domain beyond its registration and its blocks.
//!
//! WIRING: the argument types are fields of the commands `bud.rs` parses.

use std::path::PathBuf;

use budlum_core::core::address::Address;
use budlum_core::core::transaction::TransactionType;
use budlum_core::cross_domain::message::{CrossDomainMessage, CrossDomainMessageParams};
use budlum_core::cross_domain::MessageKind;
use budlum_core::domain::follow::HubDomain;
use budlum_core::domain::sovereign::{
    AuditExportBundle, ComplianceEvidence, DomainLifecycleState, SovereignDomainClass,
    SovereignDomainTemplate,
};
use budlum_core::domain::{default_domain, ConsensusDomain, ConsensusKind};
use budlum_core::execution::zkvm::{
    prove_transition, ProvenTransition, TxContext, DEFAULT_CONTRACT_GAS_LIMIT,
};
use budlum_core::prover::{
    opened_event_digest, statement_context, zk_program_hash, zk_state_root, ZkProofSubmission,
    ZkState, MAX_ZK_CLAIM_ADVANCE,
};
use budlum_core::settlement::domains::{DeliverMessage, SettlementTx};
use budlum_core::settlement::proof_parts::ProofPart;
use serde_json::json;

use super::door_signer::DoorSigner;
use super::{
    fetch_domain, hex32, node_chain_id, print_rpc_read, read_public_json, rpc_call, tip_height,
    write_public_json,
};

#[derive(clap::ValueEnum, Clone, Copy, Debug)]
pub(super) enum Class {
    Cbdc,
    PublicSector,
    EnterprisePoa,
    Consortium,
}

#[derive(clap::ValueEnum, Clone, Copy, Debug)]
pub(super) enum Lifecycle {
    Draft,
    Active,
}

/// What a template states. The operator, the consensus kind and the authority
/// set are the domain's own on the chain.
#[derive(clap::Args, Clone, Debug)]
pub(super) struct TemplateArgs {
    /// The settlement domain id.
    #[arg(long, required = true)]
    domain: u32,
    /// What kind of operator runs the domain.
    #[arg(long, value_enum, required_unless_present = "custom_class")]
    class: Option<Class>,
    /// A class of your own, by its label.
    #[arg(long, conflicts_with = "class")]
    custom_class: Option<String>,
    /// Members pass a KYC check. A `PoA` domain always requires it.
    #[arg(long)]
    requires_kyc: bool,
    /// The hash of the published policy (32 bytes, hex).
    #[arg(long, required = true)]
    policy_hash: String,
    /// The hash of the jurisdiction statement (32 bytes, hex).
    #[arg(long, required = true)]
    jurisdiction_hash: String,
    /// The commitment to the audit file (32 bytes, hex).
    #[arg(long, required = true)]
    audit_commitment: String,
    /// The hash of the authority set (32 bytes, hex); else the validator set
    /// hash the chain holds for the domain.
    #[arg(long)]
    authority_set_hash: Option<String>,
    /// `active` for a domain in service, `draft` for one being set up.
    #[arg(long, value_enum, default_value_t = Lifecycle::Active)]
    lifecycle: Lifecycle,
}

#[derive(clap::Subcommand, Debug, Clone)]
pub(super) enum TemplateAction {
    /// Save the template of a domain you operate, or put a new one in the
    /// place of the old (`SettlementTx::RegisterSovereignTemplate`). A `PoA`
    /// domain needs its first admin before it.
    Register {
        #[command(flatten)]
        signer: Box<DoorSigner>,
        #[command(flatten)]
        template: Box<TemplateArgs>,
    },
    /// The template the chain holds, and what the chain knows of the domain
    /// (`bud_getSovereignTemplate`).
    Show {
        /// The settlement domain id.
        #[arg(long, required = true)]
        domain: u32,
    },
    /// Write an audit export of a stretch of the domain's blocks: the template
    /// the chain holds, the root over the blocks' commitments and the hash of
    /// the global header that commits them, as the node states them.
    ExportAudit {
        /// The settlement domain id.
        #[arg(long, required = true)]
        domain: u32,
        /// First block of the domain the export covers.
        #[arg(long, required = true)]
        from_height: u64,
        /// Last block of the domain the export covers; a checkpoint of the hub
        /// has to be past it.
        #[arg(long, required = true)]
        to_height: u64,
        /// Where the export is written.
        #[arg(long, required = true)]
        out: PathBuf,
    },
    /// Check an audit export against the template and the blocks on the chain
    /// (`bud_validateSovereignAuditExport`).
    CheckAudit {
        /// The export `export-audit` wrote.
        #[arg(long, required = true)]
        file: PathBuf,
    },
}

#[derive(clap::Args, Clone, Debug)]
pub(super) struct ZkProgramArgs {
    #[command(flatten)]
    signer: DoorSigner,
    /// The zk domain you operate.
    #[arg(long, required = true)]
    domain: u32,
    /// The compiled program (`.budc`).
    #[arg(long, required_unless_present = "program_hash")]
    bytecode: Option<PathBuf>,
    /// The program by its hash (32 bytes, hex).
    #[arg(long, conflicts_with = "bytecode")]
    program_hash: Option<String>,
    /// Take the program off the list instead.
    #[arg(long)]
    revoke: bool,
}

#[derive(clap::Args, Clone, Debug)]
pub(super) struct RetireArgs {
    #[command(flatten)]
    signer: DoorSigner,
    /// The domain you operate.
    #[arg(long, required = true)]
    domain: u32,
}

#[derive(clap::Args, Clone, Debug)]
pub(super) struct ZkProofArgs {
    #[command(flatten)]
    signer: DoorSigner,
    /// The zk domain to advance.
    #[arg(long, required = true)]
    domain: u32,
    /// The compiled program (`.budc`); it is run and proven here.
    #[arg(long, required = true)]
    bytecode: PathBuf,
    /// The domain height the proof reaches; else the one after the tip.
    #[arg(long)]
    height: Option<u64>,
    /// The program opens the state it continues: its first `witness` fields
    /// are the values its last run stored, in that order, and its first events
    /// name them. Without this its first eight fields are the root the domain
    /// stands on, as 32-bit numbers, lowest bytes first.
    #[arg(long)]
    opens_state: bool,
    /// The writes behind the root the domain stands on, as a JSON list of
    /// `[slot, value]`. The first proof needs the file `register-zk
    /// --genesis-state-file` read; later the hub holds what the last proof
    /// published.
    #[arg(long, requires = "opens_state")]
    state_file: Option<PathBuf>,
    /// Values for the `witness` fields after those, as a JSON list of numbers.
    /// The proof does not hide them.
    #[arg(long)]
    witness_file: Option<PathBuf>,
    /// The gas the run may use.
    #[arg(long, default_value_t = DEFAULT_CONTRACT_GAS_LIMIT)]
    gas_limit: u64,
}

/// `bud domain register-zk`.
#[derive(clap::Args, Clone, Debug)]
pub(super) struct RegisterZkArgs {
    #[command(flatten)]
    signer: DoorSigner,
    /// The domain id to claim.
    #[arg(long, required = true)]
    id: u32,
    /// The domain's own chain id.
    #[arg(long, required = true)]
    chain_id: u64,
    #[command(flatten)]
    start: ZkStart,
}

/// The state a zk domain starts from.
#[derive(clap::Args, Clone, Debug)]
#[group(required = true, multiple = false)]
struct ZkStart {
    /// The root the domain starts from (32 bytes, hex), for a program that
    /// logs the root it continues.
    #[arg(long)]
    genesis_root: Option<String>,
    /// The writes behind the first root, as a JSON list of `[slot, value]`,
    /// for a program that opens the state it continues.
    #[arg(long)]
    genesis_state_file: Option<PathBuf>,
    /// The compiled program (`.budc`) whose own start the domain takes, for a
    /// program that reads no root. It is run and proven here once.
    #[arg(long)]
    bytecode: Option<PathBuf>,
}

#[derive(clap::Args, Clone, Debug)]
pub(super) struct DeliverArgs {
    #[command(flatten)]
    signer: DoorSigner,
    /// The delivery the source domain's producer wrote.
    #[arg(long, required = true)]
    file: PathBuf,
}

/// `bud domain template ...`.
pub(super) fn run_template(rpc_url: &str, action: &TemplateAction) -> Result<(), String> {
    match action {
        TemplateAction::Register { signer, template } => {
            let evidence = compliance(template)?;
            let door = signer.open()?;
            let record = fetch_domain(rpc_url, template.domain)?.record;
            let template = template_of(template, evidence, &record, door.address())?;
            println!("template id: 0x{}", hex::encode(template.template_id));
            let write = SettlementTx::RegisterSovereignTemplate(Box::new(template));
            door.send(rpc_url, TransactionType::Settlement(write))
                .map(|_| ())
        }
        TemplateAction::Show { domain } => {
            print_rpc_read(rpc_url, "bud_getSovereignTemplate", json!([domain]))
        }
        TemplateAction::ExportAudit {
            domain,
            from_height,
            to_height,
            out,
        } => {
            let answer = rpc_call(rpc_url, "bud_getSovereignTemplate", json!([domain]))?;
            if answer.is_null() {
                return Err(format!("domain {domain} has no sovereign template"));
            }
            let template: SovereignDomainTemplate =
                serde_json::from_value(answer).map_err(|e| format!("the node's template: {e}"))?;
            let roots = rpc_call(
                rpc_url,
                "bud_getSovereignAuditRoots",
                json!([domain, from_height, to_height]),
            )?;
            let root = |name: &str| {
                let text = roots.get(name).and_then(serde_json::Value::as_str);
                hex32(
                    text.ok_or_else(|| format!("the node's answer has no {name}"))?,
                    name,
                )
            };
            let bundle = AuditExportBundle {
                template_id: template.template_id,
                from_height: *from_height,
                to_height: *to_height,
                global_header_root: root("globalHeaderRoot")?,
                commitment_root: root("commitmentRoot")?,
                compliance_root: template.compliance.root(),
            };
            bundle.validate_against_template(&template)?;
            check_audit(rpc_url, &bundle)?;
            write_public_json(out, &bundle)?;
            println!("written: {}", out.display());
            Ok(())
        }
        TemplateAction::CheckAudit { file } => {
            check_audit(rpc_url, &read_public_json(file, "an audit export")?)?;
            println!("the export matches the template and the blocks on the chain");
            Ok(())
        }
    }
}

fn check_audit(rpc_url: &str, bundle: &AuditExportBundle) -> Result<(), String> {
    rpc_call(rpc_url, "bud_validateSovereignAuditExport", json!([bundle])).map(|_| ())
}

/// The hashes a template commits to; the authority set may come from the
/// chain, so it is zero here when it is not named.
fn compliance(args: &TemplateArgs) -> Result<ComplianceEvidence, String> {
    Ok(ComplianceEvidence {
        policy_hash: hex32(&args.policy_hash, "--policy-hash")?,
        authority_set_hash: args
            .authority_set_hash
            .as_deref()
            .map_or(Ok([0; 32]), |text| hex32(text, "--authority-set-hash"))?,
        jurisdiction_hash: hex32(&args.jurisdiction_hash, "--jurisdiction-hash")?,
        audit_commitment: hex32(&args.audit_commitment, "--audit-commitment")?,
    })
}

fn template_of(
    args: &TemplateArgs,
    mut evidence: ComplianceEvidence,
    record: &ConsensusDomain,
    operator: Address,
) -> Result<SovereignDomainTemplate, String> {
    if args.authority_set_hash.is_none() {
        evidence.authority_set_hash = record.validator_set_hash;
    }
    let class = match (&args.custom_class, args.class) {
        (Some(label), _) => SovereignDomainClass::Custom(label.clone()),
        (None, Some(Class::Cbdc)) => SovereignDomainClass::Cbdc,
        (None, Some(Class::PublicSector)) => SovereignDomainClass::PublicSector,
        (None, Some(Class::EnterprisePoa)) => SovereignDomainClass::EnterprisePoa,
        (None, Some(Class::Consortium)) => SovereignDomainClass::Consortium,
        (None, None) => return Err("name a class: --class or --custom-class".into()),
    };
    let lifecycle = match args.lifecycle {
        Lifecycle::Draft => DomainLifecycleState::Draft,
        Lifecycle::Active => DomainLifecycleState::Active,
    };
    let template = SovereignDomainTemplate::new(
        record.id,
        class,
        record.kind.clone(),
        operator,
        args.requires_kyc || record.kind == ConsensusKind::PoA,
        evidence,
        lifecycle,
    );
    template.validate()?;
    Ok(template)
}

/// A compiled program: little-endian 64-bit words.
fn read_bytecode(path: &std::path::Path) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if bytes.is_empty() || !bytes.len().is_multiple_of(8) {
        return Err(format!(
            "{} is not a compiled program: its size is not a multiple of 8 bytes",
            path.display()
        ));
    }
    Ok(bytes)
}

fn program_words(bytecode: &[u8]) -> Vec<u64> {
    bytecode
        .as_chunks::<8>()
        .0
        .iter()
        .map(|word| u64::from_le_bytes(*word))
        .collect()
}

/// The memory a program starts with: nothing, or its witness fields.
type Witness = Option<Vec<u64>>;

/// `root` as eight 32-bit numbers, lowest bytes first.
fn root_limbs(root: &[u8; 32]) -> Vec<u64> {
    let limbs = root.as_chunks::<4>().0.iter();
    limbs
        .map(|limb| u64::from(u32::from_le_bytes(*limb)))
        .collect()
}

/// The witness of a program: `first`, what it continues, then `rest`, its own.
fn witness_of(first: &[u64], rest: &[u64]) -> Result<Vec<u64>, String> {
    let words = [first, rest].concat();
    if words.len() > bud_vm::MAX_WITNESS_WORDS {
        return Err(format!(
            "a program reads at most {} witness values, {} of them its own",
            bud_vm::MAX_WITNESS_WORDS,
            bud_vm::MAX_WITNESS_WORDS - first.len()
        ));
    }
    match words.iter().find(|word| **word >= bud_vm::GOLDILOCKS_P) {
        Some(word) => Err(format!(
            "the witness value {word} is no field element: it has to be below {}",
            bud_vm::GOLDILOCKS_P
        )),
        None => Ok(words),
    }
}

/// The root the next proof of `record` continues.
fn standing_root(record: &ConsensusDomain) -> [u8; 32] {
    if record.last_committed_height == 0 && record.last_committed_hash == [0; 32] {
        record.genesis_state_root
    } else {
        record.last_committed_hash
    }
}

/// `bud domain register-zk`: a domain that advances by validity proofs of the
/// programs its operator allows.
pub(super) fn run_register_zk(rpc_url: &str, args: &RegisterZkArgs) -> Result<(), String> {
    let door = args.signer.open()?;
    let start = &args.start;
    let genesis_state_root = if let Some(root) = &start.genesis_root {
        hex32(root, "--genesis-root")?
    } else if let Some(path) = &start.genesis_state_file {
        zk_state_root(&read_state(path)?)?
    } else if let Some(path) = &start.bytecode {
        let bytecode = read_bytecode(path)?;
        let limit = DEFAULT_CONTRACT_GAS_LIMIT;
        let hub = node_chain_id(rpc_url)?;
        let context = statement_context(
            &program_words(&bytecode),
            &door.address(),
            tip_height(rpc_url)?,
        );
        let claim = Claim {
            chain_id: hub,
            domain: args.id,
            height: 1,
            submitter: door.address(),
        };
        prove(&bytecode, limit, claim, context, None)?
            .public_inputs
            .initial_state_root
    } else {
        return Err("name the start: --genesis-root, --genesis-state-file or --bytecode".into());
    };
    println!(
        "domain {} starts from 0x{}",
        args.id,
        hex::encode(genesis_state_root)
    );
    let domain = zk_domain(args.id, args.chain_id, door.address(), genesis_state_root);
    let write = SettlementTx::RegisterDomain(Box::new(domain));
    door.send(rpc_url, TransactionType::Settlement(write))
        .map(|_| ())
}

fn read_state(path: &std::path::Path) -> Result<ZkState, String> {
    read_public_json(path, "a list of [slot, value] writes")
}

/// The writes behind the root `domain` stands on: those in `file`, or those
/// the hub holds. Neither is believed; their root has to be the standing one.
fn standing_state(domain: &HubDomain, file: Option<&std::path::Path>) -> Result<ZkState, String> {
    let state = match file {
        Some(path) => read_state(path)?,
        None => domain
            .zk_state
            .clone()
            .ok_or("the hub holds no published state for this domain: name it with --state-file")?,
    };
    let (root, standing) = (zk_state_root(&state)?, standing_root(&domain.record));
    if root == standing {
        return Ok(state);
    }
    Err(format!(
        "the state has the root 0x{}, but the domain stands on 0x{}",
        hex::encode(root),
        hex::encode(standing)
    ))
}

fn zk_domain(
    id: u32,
    chain_id: u64,
    operator: Address,
    genesis_state_root: [u8; 32],
) -> ConsensusDomain {
    let mut domain = default_domain(id, ConsensusKind::Zk, chain_id, "zk-proof-verification", 1);
    domain.operator = Some(operator);
    domain.genesis_state_root = genesis_state_root;
    domain
}

/// `bud domain zk-program`.
pub(super) fn run_zk_program(rpc_url: &str, args: &ZkProgramArgs) -> Result<(), String> {
    let program = match (&args.program_hash, &args.bytecode) {
        (Some(hash), _) => hex32(hash, "--program-hash")?,
        (None, Some(path)) => zk_program_hash(&program_words(&read_bytecode(path)?)),
        (None, None) => return Err("name the program: --bytecode or --program-hash".into()),
    };
    println!("program hash: 0x{}", hex::encode(program));
    let write = SettlementTx::SetZkProgram {
        domain_id: args.domain,
        program,
        allow: !args.revoke,
    };
    args.signer
        .open()?
        .send(rpc_url, TransactionType::Settlement(write))
        .map(|_| ())
}

/// `bud domain retire`: take a domain out of the registry and get its
/// operator bond back.
pub(super) fn run_retire(rpc_url: &str, args: &RetireArgs) -> Result<(), String> {
    let write = SettlementTx::RetireDomain {
        domain_id: args.domain,
    };
    args.signer
        .open()?
        .send(rpc_url, TransactionType::Settlement(write))
        .map(|_| ())
}

/// `bud domain zk-proof`: run and prove the program, then advance the domain
/// with the proof. An invalid proof costs the fee, so the proof is checked
/// here before it is sent.
pub(super) fn run_zk_proof(rpc_url: &str, args: &ZkProofArgs) -> Result<(), String> {
    let bytecode = read_bytecode(&args.bytecode)?;
    let door = args.signer.open()?;
    let domain = fetch_domain(rpc_url, args.domain)?;
    let record = &domain.record;
    let program = zk_program_hash(&program_words(&bytecode));
    if !record.zk_program_allowlist.contains(&program) {
        return Err(format!(
            "domain {} does not allow program 0x{}; its operator does so with `bud domain zk-program`",
            args.domain,
            hex::encode(program)
        ));
    }
    let height = proof_height(record, args.height)?;
    let own: Option<Vec<u64>> = args
        .witness_file
        .as_ref()
        .map(|path| read_public_json(path, "a list of witness values"))
        .transpose()?;
    let parent = args
        .opens_state
        .then(|| standing_state(&domain, args.state_file.as_deref()))
        .transpose()?;
    let witness = match (&parent, own) {
        (Some(parent), own) => {
            let values: Vec<u64> = parent.iter().map(|(_, value)| *value).collect();
            Some(witness_of(&values, &own.unwrap_or_default())?)
        }
        (None, Some(own)) => Some(witness_of(&root_limbs(&standing_root(record)), &own)?),
        (None, None) => None,
    };
    // A rule that reads its caller or the chain's height sees this account and
    // the block the node stands on.
    let context = statement_context(
        &program_words(&bytecode),
        &door.address(),
        tip_height(rpc_url)?,
    );
    let claim = Claim {
        chain_id: node_chain_id(rpc_url)?,
        domain: args.domain,
        height,
        submitter: door.address(),
    };
    let mut submission = prove(&bytecode, args.gas_limit, claim, context, witness)?;
    if let Some(parent) = parent {
        if submission.public_inputs.event_digest != opened_event_digest(&parent) {
            return Err(
                "the program's events do not open the state it continues: leave out --opens-state"
                    .into(),
            );
        }
        submission.parent_state = parent;
    } else {
        // A program that opens nothing does not have to publish either, and
        // may write more than a claim holds.
        submission.state.clear();
    }
    println!(
        "domain {} height {height}: root 0x{}",
        args.domain,
        hex::encode(submission.public_inputs.final_state_root)
    );
    // The proof is larger than one transaction: its parts go first.
    let parts: Vec<ProofPart> = ProofPart::cut(&submission.proof.proof_bytes).collect();
    println!("proof: {} parts", parts.len());
    submission.proof.proof_bytes.clear();
    for part in parts {
        submission.proof_parts.push(part.id());
        let write = SettlementTx::PostProofPart(part);
        door.send_landed(rpc_url, TransactionType::Settlement(write))?;
    }
    let write = SettlementTx::SubmitZkProof(Box::new(submission));
    door.send(rpc_url, TransactionType::Settlement(write))
        .map(|_| ())
}

fn proof_height(record: &ConsensusDomain, asked: Option<u64>) -> Result<u64, String> {
    let tip = record.last_committed_height;
    let height = asked.unwrap_or(tip.saturating_add(1));
    let last = tip.saturating_add(MAX_ZK_CLAIM_ADVANCE);
    if height <= tip || height > last {
        return Err(format!(
            "domain {} stands at {tip}: a proof reaches a height up to {last}",
            record.id
        ));
    }
    Ok(height)
}

/// What a proof is submitted for, and by whom.
struct Claim {
    chain_id: u64,
    domain: u32,
    height: u64,
    submitter: Address,
}

fn prove(
    bytecode: &[u8],
    gas_limit: u64,
    claim: Claim,
    context: TxContext,
    witness: Witness,
) -> Result<ZkProofSubmission, String> {
    let Claim {
        chain_id,
        domain,
        height,
        submitter,
    } = claim;
    let stage = |memory: &mut [u8]| {
        let base = usize::try_from(bud_vm::WITNESS_BASE).map_err(|e| e.to_string())?;
        for (index, word) in witness.iter().flatten().enumerate() {
            let at = base + index * 8;
            memory
                .get_mut(at..at + 8)
                .ok_or("the witness does not fit the machine's memory")?
                .copy_from_slice(&word.to_le_bytes());
        }
        Ok(())
    };
    let ProvenTransition {
        proof,
        public_inputs,
        program,
        state,
    } = prove_transition(bytecode, gas_limit, chain_id, context, stage)?;
    let payload_hash =
        ZkProofSubmission::payload_binding_hash(&proof, &public_inputs, &program, domain, height);
    Ok(ZkProofSubmission {
        message: CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: domain,
            target_domain: domain,
            source_height: height,
            event_index: 0,
            nonce: height,
            sender: submitter,
            recipient: Address::zero(),
            payload_hash,
            kind: MessageKind::Custom(b"zk-proof".to_vec()),
            expiry_height: 0,
        }),
        proof,
        public_inputs,
        program,
        parent_state: ZkState::new(),
        state,
        proof_parts: Vec::new(),
    })
}

/// `bud domain deliver`.
pub(super) fn run_deliver(rpc_url: &str, args: &DeliverArgs) -> Result<(), String> {
    let delivery: DeliverMessage = read_public_json(&args.file, "a delivery")?;
    let message = delivery
        .event
        .message
        .as_ref()
        .ok_or("the event carries no message")?;
    println!(
        "message 0x{} from domain {} to domain {}",
        hex::encode(message.message_id),
        message.source_domain,
        message.target_domain
    );
    let write = SettlementTx::DeliverMessage(Box::new(delivery));
    args.signer
        .open()?
        .send(rpc_url, TransactionType::Settlement(write))
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HUB: u64 = 45_261;

    fn args() -> TemplateArgs {
        TemplateArgs {
            domain: 4242,
            class: Some(Class::Cbdc),
            custom_class: None,
            requires_kyc: false,
            policy_hash: "01".repeat(32),
            jurisdiction_hash: "02".repeat(32),
            audit_commitment: "03".repeat(32),
            authority_set_hash: None,
            lifecycle: Lifecycle::Active,
        }
    }

    /// A template states the domain's own kind and set, and a `PoA` domain
    /// requires KYC whatever the operator wrote.
    #[test]
    fn a_template_states_what_the_chain_holds_for_its_domain() {
        let operator = Address::from([5; 32]);
        let mut bank = default_domain(4242, ConsensusKind::PoA, HUB, "poa-authority-quorum", 1);
        bank.validator_set_hash = [9; 32];
        let built = template_of(
            &args(),
            compliance(&args()).expect("hashes"),
            &bank,
            operator,
        )
        .expect("a template");
        assert_eq!(built.compliance.authority_set_hash, [9; 32]);
        assert!(built.requires_kyc);
        assert_eq!(built.template_id, built.calculate_id());
        assert_eq!(built.operator, operator);

        let bundle = AuditExportBundle {
            template_id: built.template_id,
            from_height: 1,
            to_height: 9,
            global_header_root: [1; 32],
            commitment_root: [2; 32],
            compliance_root: built.compliance.root(),
        };
        bundle.validate_against_template(&built).expect("matches");

        let mut unnamed = args();
        unnamed.class = None;
        let evidence = compliance(&unnamed).expect("hashes");
        assert!(template_of(&unnamed, evidence, &bank, operator).is_err());
        let mut zero = args();
        zero.policy_hash = "00".repeat(32);
        let evidence = compliance(&zero).expect("hashes");
        assert!(template_of(&zero, evidence, &bank, operator).is_err());
    }

    /// The proof is bound to the chain, the domain, the height and the
    /// account that sends it.
    #[test]
    fn a_proof_names_its_chain_domain_height_and_sender() {
        use bud_isa::{Instruction, Opcode};
        let line = |opcode, rd, imm| {
            Instruction {
                opcode,
                rd,
                rs1: 0,
                rs2: 0,
                imm,
            }
            .encode()
            .to_le_bytes()
        };
        let bytecode = [line(Opcode::Load, 1, 7), line(Opcode::Halt, 0, 0)].concat();
        let me = Address::from([5; 32]);
        let claim = Claim {
            chain_id: HUB,
            domain: 7,
            height: 3,
            submitter: me,
        };
        let limit = DEFAULT_CONTRACT_GAS_LIMIT;
        let built = prove(&bytecode, limit, claim, TxContext::default(), None).expect("proves");
        assert_eq!(built.public_inputs.chain_id, HUB);
        assert_eq!(built.message.payload_hash, built.expected_payload_hash());
        assert_eq!((built.domain(), built.target_height()), (7, 3));
        assert_eq!(built.submitter(), me);
        assert_eq!(built.program, program_words(&bytecode));

        let mut zk = zk_domain(7, HUB, me, built.public_inputs.initial_state_root);
        budlum_core::settlement::domains::validate_domain_registration(&zk).expect("a zk domain");
        assert_eq!(standing_root(&zk), built.public_inputs.initial_state_root);
        zk.last_committed_hash = [4; 32];
        zk.last_committed_height = 5;
        assert_eq!(standing_root(&zk), [4; 32]);
        assert_eq!(proof_height(&zk, None), Ok(6));
        assert!(proof_height(&zk, Some(5)).is_err());
        assert!(proof_height(&zk, Some(5 + MAX_ZK_CLAIM_ADVANCE + 1)).is_err());
    }

    /// A program reads the root it continues from its first eight witness
    /// fields, and another start is another statement.
    #[test]
    fn a_program_reads_the_root_it_continues() {
        use bud_isa::{Instruction, Opcode};
        let mut root = [0u8; 32];
        root[28] = 7;
        let limbs = root_limbs(&root);
        let words = witness_of(&limbs, &[41]).expect("a witness");
        assert_eq!(words, [0, 0, 0, 0, 0, 0, 0, 7, 41]);
        assert!(witness_of(&limbs, &[bud_vm::GOLDILOCKS_P]).is_err());
        assert!(witness_of(&limbs, &[0; bud_vm::MAX_WITNESS_WORDS]).is_err());

        let line = |opcode, rd, rs1, imm| {
            Instruction {
                opcode,
                rd,
                rs1,
                rs2: 0,
                imm,
            }
            .encode()
            .to_le_bytes()
        };
        // Load the last limb of the root and store it as the state.
        let at = i32::try_from(bud_vm::WITNESS_BASE).expect("an address") + 56;
        let bytecode = [
            line(Opcode::Load, 2, 0, at),
            line(Opcode::Load, 1, 2, 0),
            line(Opcode::SWrite, 0, 1, 0),
            line(Opcode::Halt, 0, 0, 0),
        ]
        .concat();
        let me = Address::from([5; 32]);
        let run = |witness| {
            let claim = Claim {
                chain_id: HUB,
                domain: 7,
                height: 1,
                submitter: me,
            };
            let limit = DEFAULT_CONTRACT_GAS_LIMIT;
            prove(&bytecode, limit, claim, TxContext::default(), witness)
                .expect("proves")
                .public_inputs
        };
        let (seven, zero) = (run(Some(words)), run(None));
        assert_ne!(seven.final_state_root, zero.final_state_root);
        assert_ne!(seven.initial_state_root, zero.initial_state_root);
    }
}
