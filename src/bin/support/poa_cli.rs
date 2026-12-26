//! `bud domain poa`: who belongs to a `PoA` domain.
//!
//! A candidate applies for itself, an admin of the domain decides. The first
//! admin comes from governance (`PoaAddAdmin`). The chain holds commitments
//! only: a dossier never leaves the people who checked it.
//!
//! WIRING: the argument types are fields of the commands `bud.rs` parses.

use budlum_core::core::address::Address;
use budlum_core::core::transaction::TransactionType;
use budlum_core::registry::poa_onboarding::{
    PoAOnboardingTx, MAX_KYC_VALIDITY_HORIZON, MAX_POA_DECISION_REASON_BYTES,
};
use serde_json::json;

use super::door_signer::DoorSigner;
use super::{hex32, parse_address, print_rpc_read};

/// Who a decision is about.
#[derive(clap::Args, Clone, Debug)]
pub(super) struct Member {
    /// The settlement domain id.
    #[arg(long, required = true)]
    domain: u32,
    /// The member's address: for an authority, the one its signatures carry
    /// (`bud domain quorum-init` prints it).
    #[arg(long, required = true)]
    member: String,
}

/// An admin, by its address.
#[derive(clap::Args, Clone, Debug)]
pub(super) struct Admin {
    /// The settlement domain id.
    #[arg(long, required = true)]
    domain: u32,
    /// The admin's address (0x hex).
    #[arg(long, required = true)]
    admin: String,
}

#[derive(clap::Subcommand, Debug, Clone)]
pub(super) enum PoaAction {
    /// Name another admin of the domain. Sent by an admin; the first one
    /// comes from a governance proposal (`PoaAddAdmin`).
    AddAdmin {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        admin: Admin,
    },
    /// Remove an admin. The last admin of a domain stays.
    RemoveAdmin {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        admin: Admin,
    },
    /// Apply for membership with the commitment to your dossier. The account
    /// that signs is the one that becomes a member: an authority applies with
    /// `--quorum-keys`. The application locks a deposit until it is decided or
    /// withdrawn: 1 BUD, more once the domain's table is past half full.
    Apply {
        #[command(flatten)]
        signer: DoorSigner,
        /// The settlement domain id.
        #[arg(long, required = true)]
        domain: u32,
        /// The commitment to the dossier (32 bytes, hex). It is public and
        /// final: commit to the dossier with a random salt.
        #[arg(long, required = true)]
        kyc_commitment: String,
    },
    /// Take your own application back before it is decided. The deposit it
    /// locked returns with it.
    Withdraw {
        #[command(flatten)]
        signer: DoorSigner,
        /// The settlement domain id.
        #[arg(long, required = true)]
        domain: u32,
    },
    /// Approve an application.
    Approve {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        member: Member,
        /// Hub blocks the membership holds; it lapses unless it is renewed.
        #[arg(long, required = true)]
        valid_for: u64,
    },
    /// Reject an application.
    Reject {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        member: Member,
        /// Why; it is public.
        #[arg(long, required = true)]
        reason: String,
    },
    /// Take a member's authority away.
    Revoke {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        member: Member,
        /// Why; it is public.
        #[arg(long, required = true)]
        reason: String,
    },
    /// Renew a member's dossier before the membership lapses.
    RenewKyc {
        #[command(flatten)]
        signer: DoorSigner,
        #[command(flatten)]
        member: Member,
        /// The commitment to the new dossier (32 bytes, hex).
        #[arg(long, required = true)]
        kyc_commitment: String,
        /// Hub blocks the membership holds from now.
        #[arg(long, required = true)]
        valid_for: u64,
    },
    /// The domain's admins, members and the trail of decisions
    /// (`bud_getPoaOnboarding`).
    Show {
        /// The settlement domain id.
        #[arg(long, required = true)]
        domain: u32,
    },
}

/// `bud domain poa ...`.
pub(super) fn run(rpc_url: &str, action: &PoaAction) -> Result<(), String> {
    let Some((signer, write)) = write_of(action)? else {
        let PoaAction::Show { domain } = action else {
            return Err("this command writes nothing".into());
        };
        return print_rpc_read(rpc_url, "bud_getPoaOnboarding", json!([domain]));
    };
    let door = signer.open()?;
    println!("account: 0x{}", door.address().to_hex());
    door.send(rpc_url, TransactionType::PoaOnboarding(write))
        .map(|_| ())
}

/// The write an action sends, built from its arguments alone: a malformed one
/// is refused before a key file is opened. `None` for a read.
fn write_of(action: &PoaAction) -> Result<Option<(&DoorSigner, PoAOnboardingTx)>, String> {
    let write = match action {
        PoaAction::AddAdmin { signer, admin } => {
            let (domain, admin) = named(admin.domain, &admin.admin)?;
            (signer, PoAOnboardingTx::AddAdmin { domain, admin })
        }
        PoaAction::RemoveAdmin { signer, admin } => {
            let (domain, admin) = named(admin.domain, &admin.admin)?;
            (signer, PoAOnboardingTx::RemoveAdmin { domain, admin })
        }
        PoaAction::Apply {
            signer,
            domain,
            kyc_commitment,
        } => {
            let apply = PoAOnboardingTx::SubmitApplication {
                domain: *domain,
                kyc_commitment: commitment(kyc_commitment)?,
            };
            (signer, apply)
        }
        PoaAction::Withdraw { signer, domain } => {
            (signer, PoAOnboardingTx::Withdraw { domain: *domain })
        }
        PoaAction::Approve {
            signer,
            member,
            valid_for,
        } => {
            let (domain, member) = named(member.domain, &member.member)?;
            let approve = PoAOnboardingTx::Approve {
                domain,
                member,
                validity_horizon: horizon(*valid_for)?,
            };
            (signer, approve)
        }
        PoaAction::Reject {
            signer,
            member,
            reason,
        } => {
            let (domain, member) = named(member.domain, &member.member)?;
            let reject = PoAOnboardingTx::Reject {
                domain,
                member,
                reason: public_reason(reason)?,
            };
            (signer, reject)
        }
        PoaAction::Revoke {
            signer,
            member,
            reason,
        } => {
            let (domain, member) = named(member.domain, &member.member)?;
            let revoke = PoAOnboardingTx::Revoke {
                domain,
                member,
                reason: public_reason(reason)?,
            };
            (signer, revoke)
        }
        PoaAction::RenewKyc {
            signer,
            member,
            kyc_commitment,
            valid_for,
        } => {
            let (domain, member) = named(member.domain, &member.member)?;
            let renew = PoAOnboardingTx::RenewKyc {
                domain,
                member,
                kyc_commitment: commitment(kyc_commitment)?,
                validity_horizon: horizon(*valid_for)?,
            };
            (signer, renew)
        }
        PoaAction::Show { .. } => return Ok(None),
    };
    Ok(Some(write))
}

fn named(domain: u32, account: &str) -> Result<(u32, Address), String> {
    Ok((domain, parse_address(account)?))
}

fn commitment(text: &str) -> Result<[u8; 32], String> {
    let bytes = hex32(text, "--kyc-commitment")?;
    if bytes == [0; 32] {
        return Err("a zero commitment commits to no dossier".into());
    }
    Ok(bytes)
}

fn horizon(blocks: u64) -> Result<u64, String> {
    if blocks == 0 || blocks > MAX_KYC_VALIDITY_HORIZON {
        return Err(format!(
            "--valid-for must be 1 to {MAX_KYC_VALIDITY_HORIZON} blocks"
        ));
    }
    Ok(blocks)
}

fn public_reason(text: &str) -> Result<String, String> {
    if text.trim().is_empty() || text.len() > MAX_POA_DECISION_REASON_BYTES {
        return Err(format!(
            "--reason must be 1 to {MAX_POA_DECISION_REASON_BYTES} bytes"
        ));
    }
    Ok(text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(clap::Parser)]
    struct Line {
        #[command(subcommand)]
        action: PoaAction,
    }

    fn write(line: &str) -> Result<PoAOnboardingTx, String> {
        let words = ["poa"].into_iter().chain(line.split_whitespace());
        let parsed = Line::try_parse_from(words).map_err(|e| e.to_string())?;
        write_of(&parsed.action)?
            .map(|(_, write)| write)
            .ok_or_else(|| "a read".into())
    }

    /// Each command builds the one write it names, and what the chain would
    /// refuse for its form is refused before a key is opened.
    #[test]
    fn each_command_builds_its_write_and_malformed_ones_stop_here() {
        let member = format!("0x{}", "11".repeat(32));
        let who = Address::from([0x11; 32]);
        let kyc = "22".repeat(32);
        let key = "--key-file k --domain 7";
        assert_eq!(
            write(&format!("add-admin {key} --admin {member}")),
            Ok(PoAOnboardingTx::AddAdmin {
                domain: 7,
                admin: who
            })
        );
        assert_eq!(
            write(&format!("remove-admin {key} --admin {member}")),
            Ok(PoAOnboardingTx::RemoveAdmin {
                domain: 7,
                admin: who
            })
        );
        assert_eq!(
            write(&format!(
                "apply --quorum-keys k --authority 1 --domain 7 --kyc-commitment {kyc}"
            )),
            Ok(PoAOnboardingTx::SubmitApplication {
                domain: 7,
                kyc_commitment: [0x22; 32]
            })
        );
        assert_eq!(
            write(&format!("withdraw {key}")),
            Ok(PoAOnboardingTx::Withdraw { domain: 7 })
        );
        assert_eq!(
            write(&format!("approve {key} --member {member} --valid-for 9")),
            Ok(PoAOnboardingTx::Approve {
                domain: 7,
                member: who,
                validity_horizon: 9
            })
        );
        assert_eq!(
            write(&format!("reject {key} --member {member} --reason late")),
            Ok(PoAOnboardingTx::Reject {
                domain: 7,
                member: who,
                reason: "late".into()
            })
        );
        assert_eq!(
            write(&format!("revoke {key} --member {member} --reason left")),
            Ok(PoAOnboardingTx::Revoke {
                domain: 7,
                member: who,
                reason: "left".into()
            })
        );
        assert_eq!(
            write(&format!(
                "renew-kyc {key} --member {member} --kyc-commitment {kyc} --valid-for 9"
            )),
            Ok(PoAOnboardingTx::RenewKyc {
                domain: 7,
                member: who,
                kyc_commitment: [0x22; 32],
                validity_horizon: 9
            })
        );
        let zero = "00".repeat(32);
        for refused in [
            format!("apply {key} --kyc-commitment {zero}"),
            format!("apply {key} --kyc-commitment 22"),
            format!("approve {key} --member {member} --valid-for 0"),
            format!("approve {key} --member {member} --valid-for {}", u64::MAX),
            format!("approve {key} --member 11 --valid-for 9"),
            format!("add-admin --domain 7 --admin {member}"),
            "show --domain 7".to_string(),
        ] {
            assert!(write(&refused).is_err(), "{refused}");
        }
        assert!(public_reason(" ").is_err());
        assert!(public_reason(&"x".repeat(MAX_POA_DECISION_REASON_BYTES + 1)).is_err());
    }
}
