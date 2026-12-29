//! `bud identity`: DID documents, credentials, recovery and account bindings.
//!
//! The chain holds commitments. The values of a credential stay in a file of
//! the people it concerns, and what one party signs for another party's
//! transaction (a consent, a guardian's approval) travels as a small file.
//!
//! A DID is written and read on the chain it lives on, a chain with `PoA`
//! consensus: the hub refuses `register`, `issue`, `revoke` and `recover`.
//! Account bindings are the hub's own and work there.
//!
//! WIRING: the argument types are fields of the commands `bud.rs` parses.

use std::collections::BTreeMap;
use std::path::PathBuf;

use budlum_core::core::address::Address;
use budlum_core::core::transaction::TransactionType;
use budlum_core::crypto::ctx::IDENTITY_V2;
use budlum_core::registry::account_binding::{
    binding_statement, canonical_account, verify_control, ControlProof,
};
use budlum_core::registry::identity::issue_consent_digest;
use budlum_core::registry::{
    address_of_did, build_presentation, credential_id, did_of, field_commitment, recovery_digest,
    template_slots, value_digest_of, CredentialCommitment, FieldCommitment, GuardianApproval,
    IdentityRecord, IdentityTx, MethodKind, PresentationReceipt, SlotDisclosure, SubjectConsent,
    VerificationMethod,
};
use budlum_core::unification::interop::AccountId;
use budlum_core::wallet::SignedStatement;
use serde_json::{json, Value};

use super::door_signer::{DoorSigner, OpenDoor};
use super::{
    hex_bytes, node_chain_id, parse_address, print_rpc_read, read_public_json, rpc_call,
    write_new_private_file, write_new_private_text, write_public_json,
};

#[derive(clap::Subcommand, Debug, Clone)]
pub(super) enum IdentityAction {
    /// Register your own DID document (`Register`).
    Register {
        #[command(flatten)]
        signer: DoorSigner,
        /// Another account that may speak for the DID (0x hex); repeatable.
        /// The signing account always may.
        #[arg(long)]
        method: Vec<String>,
        /// A guardian who may help to recover the DID (0x hex); repeatable.
        #[arg(long)]
        guardian: Vec<String>,
        /// How many guardians have to agree to a recovery.
        #[arg(long, default_value_t = 0)]
        threshold: usize,
    },
    /// Commit to the fields of a credential, without sending anything: a
    /// public file for `consent` and `issue`, and a private one that opens
    /// the fields later.
    Prepare {
        /// Who issues it (0x hex or `did:bud:`).
        #[arg(long, required = true)]
        issuer: String,
        /// Whom it is about (0x hex or `did:bud:`).
        #[arg(long, required = true)]
        subject: String,
        /// The label that says what the fields mean.
        #[arg(long, required = true)]
        schema: String,
        /// The fields as a JSON object of texts. They stay on this machine.
        #[arg(long, required = true)]
        fields: PathBuf,
        /// Epochs it is valid for; else until it is revoked.
        #[arg(long)]
        valid_epochs: Option<u64>,
        /// Where the public commitment is written.
        #[arg(long, required = true)]
        out: PathBuf,
        /// Where the values and their salts are written, for the subject only.
        #[arg(long, required = true)]
        openings_out: PathBuf,
    },
    /// Agree to a credential about you: signs the prepared commitment with
    /// your wallet and writes the consent its issuer sends along. It counts
    /// until your account sends its next transaction.
    Consent {
        #[command(flatten)]
        signer: DoorSigner,
        /// The commitment `prepare` wrote.
        #[arg(long, required = true)]
        credential: PathBuf,
        /// Where the consent is written.
        #[arg(long, required = true)]
        out: PathBuf,
    },
    /// Issue a prepared credential (`Issue`).
    Issue {
        #[command(flatten)]
        signer: DoorSigner,
        /// The commitment `prepare` wrote.
        #[arg(long, required = true)]
        credential: PathBuf,
        /// The subject's consent; needed unless the credential is about you.
        #[arg(long)]
        consent: Option<PathBuf>,
    },
    /// Revoke a credential you issued (`Revoke`).
    Revoke {
        #[command(flatten)]
        signer: DoorSigner,
        /// The commitment `prepare` wrote.
        #[arg(long, required = true)]
        credential: PathBuf,
    },
    /// Fill a document with fields of your credentials for one reader: writes
    /// the document and the receipt that proves it. Only the fields the
    /// template names are opened, and nothing is sent.
    Present {
        #[command(flatten)]
        signer: DoorSigner,
        /// The document's text, with `{{field}}` where a value belongs.
        #[arg(long, required = true)]
        template: PathBuf,
        /// The values `prepare` wrote (`--openings-out`); repeatable.
        #[arg(long, required = true)]
        openings: Vec<PathBuf>,
        /// Who receives it (0x hex or `did:bud:`): it proves nothing to
        /// anybody else.
        #[arg(long, required = true)]
        requester: String,
        /// The DID the credentials are about (0x hex or `did:bud:`), when
        /// another account of yours speaks for it; else the signing account.
        #[arg(long)]
        subject: Option<String>,
        /// Where the filled document is written.
        #[arg(long, required = true)]
        document_out: PathBuf,
        /// Where the receipt is written.
        #[arg(long, required = true)]
        receipt_out: PathBuf,
    },
    /// Check a document that was presented to you, against the chain as it
    /// stands now (`bud_identityVerifyPresentation`).
    CheckPresentation {
        /// The document `present` wrote.
        #[arg(long, required = true)]
        document: PathBuf,
        /// The receipt `present` wrote.
        #[arg(long, required = true)]
        receipt: PathBuf,
        /// Whom it was made for: you (0x hex or `did:bud:`).
        #[arg(long, required = true)]
        requester: String,
    },
    /// Approve a recovery as a guardian: signs it with your wallet and writes
    /// the approval. It counts in one epoch only, and until your account
    /// sends its next transaction.
    ApproveRecovery {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        recovery: RecoveryArgs,
        /// The epoch the recovery is sent in; else the current one.
        #[arg(long)]
        for_epoch: Option<u64>,
        /// Where the approval is written.
        #[arg(long, required = true)]
        out: PathBuf,
    },
    /// Hand a DID over to a new key with its guardians' approvals (`Recover`).
    /// Sent by a guardian, who approves it by sending it, or by the DID's own
    /// account.
    Recover {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        recovery: RecoveryArgs,
        /// An approval `approve-recovery` wrote, of every guardian but the
        /// sender; repeatable.
        #[arg(long)]
        approval: Vec<PathBuf>,
    },
    /// Print the statement an account on another chain signs to be bound to
    /// your hub account.
    BindingStatement {
        /// Your hub account (0x hex).
        #[arg(long, required = true)]
        address: String,
        /// The other account in CAIP-10 form (`eip155:1:0x...`,
        /// `solana:<genesis>:<key>`).
        #[arg(long, required = true)]
        account: String,
    },
    /// Bind an account on another chain to your hub account (`BindAccount`).
    BindAccount {
        #[command(flatten)]
        signer: DoorSigner,
        /// The other account in CAIP-10 form.
        #[arg(long, required = true)]
        account: String,
        /// Its signature over the binding statement (hex): an EIP-191
        /// personal signature, or an Ed25519 one for Solana.
        #[arg(long, required = true)]
        signature: String,
        /// The account your hub identity drives on that chain, in CAIP-10
        /// form.
        #[arg(long)]
        remote_account: Option<String>,
    },
    /// Take a binding of yours back (`UnbindAccount`).
    UnbindAccount {
        #[command(flatten)]
        signer: DoorSigner,
        /// The bound account in CAIP-10 form.
        #[arg(long, required = true)]
        account: String,
    },
    /// A DID document as the chain holds it (`bud_identityResolve`).
    Resolve {
        /// The DID or its account (0x hex).
        #[arg(long, required = true)]
        did: String,
    },
    /// A credential commitment and whether it is valid now
    /// (`bud_identityCredential`).
    Credential {
        /// The credential id (32 bytes, hex); `prepare` prints it.
        #[arg(long, required = true)]
        id: String,
    },
    /// The accounts bound to a hub account (`bud_identityAccounts`).
    Accounts {
        /// The hub account (0x hex).
        #[arg(long, required = true)]
        address: String,
    },
}

#[derive(clap::Args, Clone, Debug)]
pub(super) struct RecoveryArgs {
    /// The DID that is recovered, or its account (0x hex).
    #[arg(long, required = true)]
    subject: String,
    /// The account that speaks for the DID from now on (0x hex).
    #[arg(long, required = true)]
    new_account: String,
}

/// `bud identity ...`.
pub(super) fn run(rpc_url: &str, action: &IdentityAction) -> Result<(), String> {
    match action {
        IdentityAction::Register {
            signer,
            method,
            guardian,
            threshold,
        } => {
            let methods = accounts(method)?;
            let guardians = accounts(guardian)?;
            let door = signer.open()?;
            let record = document(door.address(), &methods, guardians, *threshold)?;
            println!("did: {}", did_of(&door.address()));
            send(rpc_url, &door, IdentityTx::Register { record })
        }
        IdentityAction::Prepare {
            issuer,
            subject,
            schema,
            fields,
            valid_epochs,
            out,
            openings_out,
        } => {
            let values: BTreeMap<String, String> = read_public_json(fields, "an object of texts")?;
            let subject = account_or_did(subject)?;
            let now = Subject::read(rpc_url, &subject)?.epoch;
            let (credential, openings) = commit(
                account_or_did(issuer)?,
                subject,
                schema,
                &values,
                now,
                *valid_epochs,
            )?;
            // The openings first: a commitment nobody can open is worthless.
            write_new_private_file(openings_out, &openings)?;
            write_public_json(out, &credential)?;
            println!(
                "credential id: 0x{}",
                hex::encode(credential_id(&credential))
            );
            println!(
                "{} holds the values: hand it to the subject alone",
                openings_out.display()
            );
            Ok(())
        }
        IdentityAction::Consent {
            signer,
            credential,
            out,
        } => {
            let credential = read_credential(credential)?;
            let door = signer.open()?;
            println!("{}", credential_line(&credential));
            let digest = issue_consent_digest(&credential, node_chain_id(rpc_url)?);
            let said = statement(rpc_url, &door, &digest)?;
            let consent = SubjectConsent {
                account: said.account,
                public_key: said.public_key,
                signature: said.signature,
            };
            write_public_json(out, &consent)?;
            println!("written: {}", out.display());
            Ok(())
        }
        IdentityAction::Issue {
            signer,
            credential,
            consent,
        } => {
            let credential = read_credential(credential)?;
            let consent = match consent {
                Some(path) => Some(read_public_json(path, "a consent")?),
                None if credential.subject == credential.issuer => None,
                None => return Err("a credential about somebody else needs their --consent".into()),
            };
            let door = signer.open()?;
            println!("{}", credential_line(&credential));
            let issue = IdentityTx::Issue {
                credential,
                consent,
            };
            send(rpc_url, &door, issue)
        }
        IdentityAction::Revoke { signer, credential } => {
            let credential = read_credential(credential)?;
            let door = signer.open()?;
            println!("{}", credential_line(&credential));
            send(rpc_url, &door, IdentityTx::Revoke { credential })
        }
        IdentityAction::Present {
            signer,
            template,
            openings,
            requester,
            subject,
            document_out,
            receipt_out,
        } => {
            let requester = account_or_did(requester)?;
            let template = read_document(template)?;
            let files = openings
                .iter()
                .map(|path| read_public_json(path, "the openings `prepare` wrote"))
                .collect::<Result<Vec<Vec<SlotDisclosure>>, _>>()?;
            let chosen = openings_for(&template, files.into_iter().flatten())?;
            let door = signer.open()?;
            let subject = subject
                .as_deref()
                .map_or_else(|| Ok(door.address()), account_or_did)?;
            let epoch = Subject::read(rpc_url, &subject)?.epoch;
            let (document, mut receipt) = build_presentation(
                |id| credential_on_chain(rpc_url, id),
                &requester,
                &subject,
                &template,
                &chosen,
                epoch,
            )
            .map_err(|e| e.to_string())?;
            println!("for {}: {document}", did_of(&requester));
            let said = statement(rpc_url, &door, &receipt.digest())?;
            receipt.said = Some(SubjectConsent {
                account: said.account,
                public_key: said.public_key,
                signature: said.signature,
            });
            write_new_private_text(document_out, &document)?;
            write_new_private_file(receipt_out, &receipt)?;
            println!(
                "written: {} and {}; they are worth something to {} alone",
                document_out.display(),
                receipt_out.display(),
                did_of(&requester)
            );
            Ok(())
        }
        IdentityAction::CheckPresentation {
            document,
            receipt,
            requester,
        } => {
            let document = read_document(document)?;
            let receipt: PresentationReceipt = read_public_json(receipt, "a receipt")?;
            let requester = account_or_did(requester)?;
            let answer = rpc_call(
                rpc_url,
                "bud_identityVerifyPresentation",
                json!([receipt, requester.to_hex(), document]),
            )?;
            if answer.get("valid").and_then(Value::as_bool) == Some(true) {
                println!(
                    "valid: {} presents {}",
                    did_of(&receipt.subject),
                    super::storage_cli::shown_line(
                        &receipt
                            .entries
                            .iter()
                            .map(|entry| entry.field.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                );
                return Ok(());
            }
            Err(format!(
                "not valid: {}",
                answer
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("the node gave no reason")
            ))
        }
        IdentityAction::ApproveRecovery {
            signer,
            recovery,
            for_epoch,
            out,
        } => {
            let (subject, new_key) = recovery.read()?;
            let state = Subject::read(rpc_url, &subject)?;
            let epoch = for_epoch.unwrap_or(state.epoch);
            if epoch < state.epoch {
                return Err(format!("epoch {epoch} is over; it is {} now", state.epoch));
            }
            let door = signer.open()?;
            let digest = recovery_digest(
                &subject,
                &new_key,
                epoch,
                node_chain_id(rpc_url)?,
                state.recovery_nonce,
            );
            let said = statement(rpc_url, &door, &digest)?;
            let approval = GuardianApproval {
                account: said.account,
                public_key: said.public_key,
                signature: said.signature,
            };
            write_public_json(out, &approval)?;
            println!(
                "written: {}; it counts in epoch {epoch} (now {})",
                out.display(),
                state.epoch
            );
            Ok(())
        }
        IdentityAction::Recover {
            signer,
            recovery,
            approval,
        } => {
            let (subject, new_key) = recovery.read()?;
            let approvals = approval
                .iter()
                .map(|path| read_public_json(path, "a guardian's approval"))
                .collect::<Result<_, _>>()?;
            let recover = IdentityTx::Recover {
                subject,
                new_key,
                approvals,
            };
            send(rpc_url, &signer.open()?, recover)
        }
        IdentityAction::BindingStatement { address, account } => {
            let account = canonical_account(account).map_err(|e| e.to_string())?;
            println!(
                "{}",
                next_statement(rpc_url, &parse_address(address)?, &account)?
            );
            Ok(())
        }
        IdentityAction::BindAccount {
            signer,
            account,
            signature,
            remote_account,
        } => {
            let account = canonical_account(account).map_err(|e| e.to_string())?;
            let proof = control_proof(&account, signature)?;
            let remote_account = remote_account
                .as_deref()
                .map(canonical_account)
                .transpose()
                .map_err(|e| e.to_string())?
                .map(|remote| remote.to_string());
            let door = signer.open()?;
            let said = next_statement(rpc_url, &door.address(), &account)?;
            verify_control(&account, &said, &proof)
                .map_err(|e| format!("{e}; the account has to sign exactly this text:\n{said}"))?;
            let bind = IdentityTx::BindAccount {
                account: account.to_string(),
                remote_account,
                proof,
            };
            send(rpc_url, &door, bind)
        }
        IdentityAction::UnbindAccount { signer, account } => {
            let account = canonical_account(account)
                .map_err(|e| e.to_string())?
                .to_string();
            send(
                rpc_url,
                &signer.open()?,
                IdentityTx::UnbindAccount { account },
            )
        }
        IdentityAction::Resolve { did } => print_rpc_read(
            rpc_url,
            "bud_identityResolve",
            json!([did_of(&account_or_did(did)?)]),
        ),
        IdentityAction::Credential { id } => {
            print_rpc_read(rpc_url, "bud_identityCredential", json!([id]))
        }
        IdentityAction::Accounts { address } => {
            print_rpc_read(rpc_url, "bud_identityAccounts", json!([address]))
        }
    }
}

fn send(rpc_url: &str, door: &OpenDoor, write: IdentityTx) -> Result<(), String> {
    door.send(rpc_url, TransactionType::Identity(write))
        .map(|_| ())
}

impl RecoveryArgs {
    fn read(&self) -> Result<(Address, [u8; 32]), String> {
        let new_account = parse_address(&self.new_account)?;
        Ok((account_or_did(&self.subject)?, *new_account.as_bytes()))
    }
}

/// An account, written as its address or as its DID.
fn account_or_did(text: &str) -> Result<Address, String> {
    if text.starts_with("did:") {
        return address_of_did(text)
            .ok_or_else(|| format!("{text} is not a `did:bud:` with 64 lowercase hex digits"));
    }
    parse_address(text)
}

fn accounts(texts: &[String]) -> Result<Vec<Address>, String> {
    texts.iter().map(|text| account_or_did(text)).collect()
}

/// The DID document of `subject`: its own account speaks for it, and so does
/// each of `methods`.
fn document(
    subject: Address,
    methods: &[Address],
    guardians: Vec<Address>,
    threshold: usize,
) -> Result<IdentityRecord, String> {
    let speaks =
        |account: &Address| VerificationMethod::new(*account.as_bytes(), MethodKind::AccountPolicy);
    let methods = std::iter::once(&subject)
        .chain(methods.iter().filter(|account| **account != subject))
        .map(speaks)
        .collect();
    IdentityRecord::new(subject, methods, guardians, threshold).map_err(|e| e.to_string())
}

/// Commit to `values`, each under a salt of its own.
fn commit(
    issuer: Address,
    subject: Address,
    schema: &str,
    values: &BTreeMap<String, String>,
    now: u64,
    valid_epochs: Option<u64>,
) -> Result<(CredentialCommitment, Vec<SlotDisclosure>), String> {
    use rand::Rng as _;
    let mut fields = Vec::with_capacity(values.len());
    let mut openings = Vec::with_capacity(values.len());
    for (name, value) in values {
        let mut salt = [0u8; 32];
        rand::rng().fill_bytes(&mut salt);
        fields.push(FieldCommitment {
            name: name.clone(),
            commitment: field_commitment(schema, name, &salt, &value_digest_of(value)),
        });
        openings.push(SlotDisclosure {
            slot: name.clone(),
            credential_id: [0; 32],
            field: name.clone(),
            value: value.clone(),
            salt,
        });
    }
    let credential = CredentialCommitment {
        issuer,
        subject,
        schema: schema.to_string(),
        fields,
        issued_at: now,
        expires_at: valid_epochs
            .map(|epochs| {
                now.checked_add(epochs)
                    .filter(|end| *end > now)
                    .ok_or("--valid-epochs must be at least 1")
            })
            .transpose()?,
    };
    credential.validate().map_err(|e| e.to_string())?;
    let id = credential_id(&credential);
    for opening in &mut openings {
        opening.credential_id = id;
    }
    Ok((credential, openings))
}

/// The text of a document, byte for byte: its receipt covers all of it.
fn read_document(path: &std::path::Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

/// The one opening of each field `template` names, in its order.
fn openings_for(
    template: &str,
    openings: impl Iterator<Item = SlotDisclosure>,
) -> Result<Vec<SlotDisclosure>, String> {
    let openings: Vec<SlotDisclosure> = openings.collect();
    template_slots(template)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|slot| {
            let mut found = openings.iter().filter(|opening| opening.slot == slot);
            match (found.next(), found.next()) {
                (Some(one), None) => Ok(one.clone()),
                (None, _) => Err(format!("no --openings file holds `{slot}`")),
                (Some(_), Some(_)) => Err(format!("two credentials hold `{slot}`: name one")),
            }
        })
        .collect()
}

/// The credential `id` as the chain holds it, when it is valid now.
fn credential_on_chain(rpc_url: &str, id: &[u8; 32]) -> Result<CredentialCommitment, String> {
    let answer = rpc_call(rpc_url, "bud_identityCredential", json!([hex::encode(id)]))?;
    credential_from_json(&answer, id)
}

fn credential_from_json(answer: &Value, id: &[u8; 32]) -> Result<CredentialCommitment, String> {
    if answer.is_null() {
        return Err("the chain holds no such credential".into());
    }
    if answer.get("valid").and_then(Value::as_bool) != Some(true) {
        return Err(answer
            .get("refusal")
            .and_then(Value::as_str)
            .unwrap_or("the node calls it not valid")
            .to_string());
    }
    let text = |value: &Value, field: &str| {
        value
            .get(field)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| format!("bud_identityCredential answered no {field}"))
    };
    let fields = answer
        .get("fields")
        .and_then(Value::as_array)
        .ok_or("bud_identityCredential answered no fields")?
        .iter()
        .map(|field| {
            let commitment = hex_bytes(&text(field, "commitment")?, "commitment")?;
            Ok(FieldCommitment {
                name: text(field, "name")?,
                commitment: commitment
                    .try_into()
                    .map_err(|_| "a field commitment is not 32 bytes")?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let credential = CredentialCommitment {
        issuer: parse_address(&text(answer, "issuer")?)?,
        subject: parse_address(&text(answer, "subject")?)?,
        schema: text(answer, "schema")?,
        fields,
        issued_at: answer
            .get("issuedAt")
            .and_then(Value::as_u64)
            .ok_or("bud_identityCredential answered no issuedAt")?,
        expires_at: answer.get("expiresAt").and_then(Value::as_u64),
    };
    if credential_id(&credential) != *id {
        return Err("the node answered with another credential".into());
    }
    Ok(credential)
}

fn read_credential(path: &std::path::Path) -> Result<CredentialCommitment, String> {
    let credential: CredentialCommitment = read_public_json(path, "a credential commitment")?;
    credential.validate().map_err(|e| e.to_string())?;
    Ok(credential)
}

/// What a signer is about to sign or send. The names come from the issuer's
/// file: one that rewrites the terminal would show another credential than the
/// one signed.
fn credential_line(credential: &CredentialCommitment) -> String {
    super::storage_cli::shown_line(&format!(
        "credential 0x{}: {} about {}, issued by {}, fields {}, expires {}",
        hex::encode(credential_id(credential)),
        credential.schema,
        did_of(&credential.subject),
        did_of(&credential.issuer),
        credential
            .fields
            .iter()
            .map(|field| field.name.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        credential
            .expires_at
            .map_or_else(|| "never".into(), |epoch| format!("in epoch {epoch}"))
    ))
}

/// What a signer reads about a DID before it signs over it.
struct Subject {
    epoch: u64,
    recovery_nonce: u64,
}

impl Subject {
    fn read(rpc_url: &str, subject: &Address) -> Result<Self, String> {
        let did = did_of(subject);
        let answer = rpc_call(rpc_url, "bud_identityResolve", json!([did]))?;
        if answer.is_null() {
            return Err(format!("{did} is not registered on this chain"));
        }
        Self::from_json(&answer)
    }

    fn from_json(answer: &Value) -> Result<Self, String> {
        let number = |field: &str| {
            answer
                .get(field)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("bud_identityResolve answered no {field}"))
        };
        Ok(Self {
            epoch: number("epoch")?,
            recovery_nonce: number("recoveryNonce")?,
        })
    }
}

/// Sign `payload` with the wallet behind `door`, for somebody else's
/// transaction.
fn statement(rpc_url: &str, door: &OpenDoor, payload: &[u8]) -> Result<SignedStatement, String> {
    let opens = door.is_unopened(rpc_url)?;
    door.wallet()?
        .sign_statement(IDENTITY_V2, node_chain_id(rpc_url)?, payload, opens)
}

/// The statement that binds `account` to `hub` next. The hub account is built
/// here, for the chain this command signs for; only the number comes from the
/// node.
fn next_statement(rpc_url: &str, hub: &Address, account: &AccountId) -> Result<String, String> {
    let answer = rpc_call(rpc_url, "bud_identityAccounts", json!([hub.to_hex()]))?;
    let nonce = answer
        .get("nextNonce")
        .and_then(Value::as_u64)
        .ok_or("bud_identityAccounts answered no nextNonce")?;
    let hub = AccountId::hub(node_chain_id(rpc_url)?, hub);
    Ok(binding_statement(&hub, account, nonce))
}

fn control_proof(account: &AccountId, signature: &str) -> Result<ControlProof, String> {
    let signature = hex_bytes(signature, "--signature")?;
    match (account.chain.namespace.as_str(), signature.len()) {
        ("eip155", 65) => Ok(ControlProof::Eip191 { signature }),
        ("solana", 64) => Ok(ControlProof::Ed25519 { signature }),
        (namespace, len) => Err(format!(
            "a {namespace} signature has another length than {len} bytes"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every opening opens its field, and nothing of a value is in the public
    /// file.
    #[test]
    fn a_prepared_credential_opens_field_by_field_and_shows_no_value() {
        let values = BTreeMap::from([
            ("birth_date".to_string(), "1990-01-02".to_string()),
            ("legal_name".to_string(), "Ada Example".to_string()),
        ]);
        let (issuer, subject) = (Address::from([1; 32]), Address::from([2; 32]));
        let (credential, openings) =
            commit(issuer, subject, "kyc/v1", &values, 40, Some(10)).expect("commits");
        assert_eq!(
            (credential.issued_at, credential.expires_at),
            (40, Some(50))
        );
        assert_eq!(openings.len(), 2);
        for (field, opening) in credential.fields.iter().zip(&openings) {
            assert_eq!(opening.credential_id, credential_id(&credential));
            assert_eq!(opening.recompute_commitment("kyc/v1"), field.commitment);
        }
        assert_ne!(openings[0].salt, openings[1].salt);
        let public = serde_json::to_string(&credential).expect("json");
        assert!(!public.contains("Ada") && !public.contains("1990"));

        // A document opens the fields it names, from one credential each.
        let born = "Born {{birth_date}}";
        let chosen = openings_for(born, openings.iter().cloned()).expect("one field");
        assert_eq!(chosen, openings[..1]);
        assert!(openings_for("{{age}}", openings.iter().cloned()).is_err());
        let twice = openings.iter().chain(&openings).cloned();
        assert!(openings_for(born, twice).is_err());

        // What the chain answers is the credential, or it is refused.
        let id = credential_id(&credential);
        let mut answer = json!({
            "issuer": issuer.to_hex(),
            "subject": subject.to_hex(),
            "schema": "kyc/v1",
            "fields": credential.fields.iter().map(|field| json!({
                "name": field.name,
                "commitment": format!("0x{}", hex::encode(field.commitment)),
            })).collect::<Vec<_>>(),
            "issuedAt": 40,
            "expiresAt": 50,
            "valid": true,
        });
        let read = credential_from_json(&answer, &id).expect("reads");
        assert_eq!(read, credential);
        let find = |id: &[u8; 32]| credential_from_json(&answer, id);
        let (document, receipt) =
            build_presentation(find, &issuer, &subject, born, &chosen, 41).expect("fills");
        assert_eq!(document, "Born 1990-01-02");
        let sent = serde_json::to_string(&receipt).expect("json");
        assert!(!sent.contains("1990") && !sent.contains("legal_name"));
        answer["issuedAt"] = json!(41);
        assert!(credential_from_json(&answer, &id).is_err());
        answer["valid"] = json!(false);
        answer["refusal"] = json!("revoked");
        assert_eq!(credential_from_json(&answer, &id), Err("revoked".into()));

        assert!(commit(issuer, subject, "kyc/v1", &values, 40, Some(0)).is_err());
        assert!(commit(issuer, subject, "", &values, 40, None).is_err());
        assert!(commit(issuer, subject, "kyc/v1", &BTreeMap::new(), 40, None).is_err());
    }

    /// The subject reads what it signs: a schema that clears the line would
    /// show another credential.
    #[test]
    fn a_credential_file_cannot_rewrite_what_the_signer_reads() {
        let values = BTreeMap::from([("age\u{202e}".to_string(), "7".to_string())]);
        let (issuer, subject) = (Address::from([1; 32]), Address::from([2; 32]));
        let schema = "loan\r\u{1b}[2Kkyc/v1";
        let (credential, _) = commit(issuer, subject, schema, &values, 40, None).expect("commits");
        let line = credential_line(&credential);
        assert!(line.contains(r"loan\r\u{1b}[2Kkyc/v1") && line.contains(r"age\u{202e}"));
        assert!(!line.chars().any(char::is_control));
    }

    /// The account that registers a DID speaks for it, once.
    #[test]
    fn a_document_names_its_own_account_first() {
        let me = Address::from([1; 32]);
        let other = Address::from([2; 32]);
        let guardians = vec![Address::from([3; 32]), Address::from([4; 32])];
        let record = document(me, &[me, other], guardians.clone(), 2).expect("a document");
        let speaks: Vec<_> = record.methods.iter().map(|m| m.key_id).collect();
        assert_eq!(speaks, [[1; 32], [2; 32]]);
        assert!(
            document(me, &[], guardians, 3).is_err(),
            "two cannot be three"
        );
    }

    #[test]
    fn a_did_an_address_and_a_signature_are_read_in_one_form_only() {
        let me = Address::from([0xab; 32]);
        assert_eq!(account_or_did(&did_of(&me)), Ok(me));
        assert_eq!(account_or_did(&format!("0x{}", me.to_hex())), Ok(me));
        assert!(account_or_did(&did_of(&me).to_uppercase()).is_err());
        assert!(account_or_did("did:bud:ab").is_err());

        let evm =
            canonical_account(&format!("eip155:1:0x{}", "ab".repeat(20))).expect("an account");
        assert!(matches!(
            control_proof(&evm, &"11".repeat(65)),
            Ok(ControlProof::Eip191 { .. })
        ));
        assert!(control_proof(&evm, &"11".repeat(64)).is_err());

        let read = Subject::from_json(&json!({"epoch": 7, "recoveryNonce": 1})).expect("reads");
        assert_eq!((read.epoch, read.recovery_nonce), (7, 1));
        assert!(Subject::from_json(&json!({"epoch": 7})).is_err());
    }
}
