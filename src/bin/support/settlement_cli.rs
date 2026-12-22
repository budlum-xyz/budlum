//! `bud domain template`, `zk-program`, `zk-proof` and `deliver`: the
//! settlement writes of a domain beyond its registration and its blocks.
//!
//! WIRING: the argument types are fields of the commands `bud.rs` parses.

use std::path::PathBuf;

use budlum_core::core::address::Address;
use budlum_core::core::transaction::TransactionType;
use budlum_core::cross_domain::message::{CrossDomainMessage, CrossDomainMessageParams};
use budlum_core::cross_domain::MessageKind;
use budlum_core::domain::sovereign::{
    AuditExportBundle, ComplianceEvidence, DomainLifecycleState, SovereignDomainClass,
    SovereignDomainTemplate,
};
use budlum_core::domain::{ConsensusDomain, ConsensusKind};
use budlum_core::execution::zkvm::{
    prove_bytecode_with_memory_context, TxContext, DEFAULT_CONTRACT_GAS_LIMIT,
};
use budlum_core::prover::{zk_program_hash, ZkProofSubmission, MAX_ZK_CLAIM_ADVANCE};
use budlum_core::settlement::domains::{DeliverMessage, SettlementTx};
use serde_json::json;

use super::door_signer::DoorSigner;
use super::{
    fetch_domain, hex32, node_chain_id, print_rpc_read, read_public_json, rpc_call,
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
    Frozen,
    Retired,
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
    /// Where the domain stands in its life.
    #[arg(long, value_enum, default_value_t = Lifecycle::Active)]
    lifecycle: Lifecycle,
}

#[derive(clap::Subcommand, Debug, Clone)]
pub(super) enum TemplateAction {
    /// Save the template of a domain you operate
    /// (`SettlementTx::RegisterSovereignTemplate`).
    Register {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        template: TemplateArgs,
    },
    /// The template the chain holds (`bud_getSovereignTemplate`).
    Show {
        /// The settlement domain id.
        #[arg(long, required = true)]
        domain: u32,
    },
    /// Write an audit export bound to the template the chain holds, after the
    /// node checked it.
    ExportAudit {
        /// The settlement domain id.
        #[arg(long, required = true)]
        domain: u32,
        /// First height the export covers.
        #[arg(long, required = true)]
        from_height: u64,
        /// Last height the export covers.
        #[arg(long, required = true)]
        to_height: u64,
        /// The root over the global headers it covers (32 bytes, hex).
        #[arg(long, required = true)]
        global_header_root: String,
        /// The root over the domain commitments it covers (32 bytes, hex).
        #[arg(long, required = true)]
        commitment_root: String,
        /// Where the export is written.
        #[arg(long, required = true)]
        out: PathBuf,
    },
    /// Check an audit export against the template on the chain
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
    /// The gas the run may use.
    #[arg(long, default_value_t = DEFAULT_CONTRACT_GAS_LIMIT)]
    gas_limit: u64,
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
            let (record, _) = fetch_domain(rpc_url, template.domain)?;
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
            global_header_root,
            commitment_root,
            out,
        } => {
            let answer = rpc_call(rpc_url, "bud_getSovereignTemplate", json!([domain]))?;
            if answer.is_null() {
                return Err(format!("domain {domain} has no sovereign template"));
            }
            let template: SovereignDomainTemplate =
                serde_json::from_value(answer).map_err(|e| format!("the node's template: {e}"))?;
            let bundle = AuditExportBundle {
                template_id: template.template_id,
                from_height: *from_height,
                to_height: *to_height,
                global_header_root: hex32(global_header_root, "--global-header-root")?,
                commitment_root: hex32(commitment_root, "--commitment-root")?,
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
            println!("the export matches the template on the chain");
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
        Lifecycle::Frozen => DomainLifecycleState::Frozen,
        Lifecycle::Retired => DomainLifecycleState::Retired,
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

/// `bud domain zk-proof`: run and prove the program, then advance the domain
/// with the proof. An invalid proof costs the fee, so the proof is checked
/// here before it is sent.
pub(super) fn run_zk_proof(rpc_url: &str, args: &ZkProofArgs) -> Result<(), String> {
    let bytecode = read_bytecode(&args.bytecode)?;
    let door = args.signer.open()?;
    let (record, _) = fetch_domain(rpc_url, args.domain)?;
    let program = zk_program_hash(&program_words(&bytecode));
    if !record.zk_program_allowlist.contains(&program) {
        return Err(format!(
            "domain {} does not allow program 0x{}; its operator does so with `bud domain zk-program`",
            args.domain,
            hex::encode(program)
        ));
    }
    let height = proof_height(&record, args.height)?;
    let submission = prove(
        &bytecode,
        args.gas_limit,
        node_chain_id(rpc_url)?,
        args.domain,
        height,
        door.address(),
    )?;
    println!(
        "domain {} height {height}: root 0x{}",
        args.domain,
        hex::encode(submission.public_inputs.final_state_root)
    );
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

fn prove(
    bytecode: &[u8],
    gas_limit: u64,
    chain_id: u64,
    domain: u32,
    height: u64,
    submitter: Address,
) -> Result<ZkProofSubmission, String> {
    let (proof, public_inputs, program) = prove_bytecode_with_memory_context(
        bytecode,
        gas_limit,
        chain_id,
        TxContext::default(),
        |_| Ok(()),
    )?;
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
    use budlum_core::domain::default_domain;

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
        let built = prove(&bytecode, DEFAULT_CONTRACT_GAS_LIMIT, HUB, 7, 3, me).expect("proves");
        assert_eq!(built.public_inputs.chain_id, HUB);
        assert_eq!(built.message.payload_hash, built.expected_payload_hash());
        assert_eq!((built.domain(), built.target_height()), (7, 3));
        assert_eq!(built.submitter(), me);
        assert_eq!(built.program, program_words(&bytecode));

        let mut zk = default_domain(7, ConsensusKind::Zk, HUB, "budzero-stark-v1", 1);
        zk.last_committed_height = 5;
        assert_eq!(proof_height(&zk, None), Ok(6));
        assert!(proof_height(&zk, Some(5)).is_err());
        assert!(proof_height(&zk, Some(5 + MAX_ZK_CLAIM_ADVANCE + 1)).is_err());
    }
}
