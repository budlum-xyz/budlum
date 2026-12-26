//! Governance, as steps of `testnet_rehearsal_doors.rs`.
//!
//! A decision is the two lanes agreeing: two thirds of the stake and two
//! thirds of the work lane's bonds, each lane on its own. The first ballot
//! holds one proposal that both lanes carry, three that miss that rule in the
//! three ways there are, and the decisions the later steps build on.

use std::collections::BTreeSet;
use std::fs;

use super::doors::{Signer, World, BALLOT_EPOCHS};
use super::network::{gauge, tries};
use super::{call, external, quantity, wait_for, BANK_DOMAIN, PARTNER_DOMAIN, RPC_NODE};
use crate::json::Value;

/// The seats, each with a validator and a member of the work lane.
const SEATS: std::ops::RangeInclusive<usize> = 1..=8;
/// Blocks an epoch of the testnet has, and what one takes at most.
const EPOCH_SECS: u64 = 150;

/// The share of app fees at genesis, and the one the first ballot sets.
const SHARE_BEFORE: u64 = 400_000;
const SHARE_AFTER: u64 = 350_000;
const SHARE_GAUGE: &str = "budlum_app_fee_share_ppm";

/// What a ballot asks. Each is on the ballot once.
pub(super) const SHARE: &str = "a new share of app fees";
const STAKE_ALONE: &str = "carried by the stake lane alone";
const WORK_ALONE: &str = "carried by the work lane alone";
const TOO_FEW: &str = "carried by five of eight in both lanes";
pub(super) const ADMIN: &str = "an admin for the bank domain";
pub(super) const BANK_CEILING: &str = "a bridge ceiling for the bank domain";
pub(super) const PARTNER_CEILING: &str = "a bridge ceiling for its partner";
pub(super) const BITCOIN_ANCHOR: &str = "a trust anchor for Bitcoin";
pub(super) const TENDERMINT_ANCHOR: &str = "a trust anchor for a Tendermint chain";
pub(super) const UNFREEZE: &str = "the bank domain goes on";

/// What a proposal asks, its paper, and who votes for it.
type Ask = (&'static str, String, Vec<Signer>);

/// A proposal as the chain holds it.
pub(super) struct Standing {
    pub(super) status: String,
    activation_epoch: Option<u64>,
    votes: usize,
}

pub(super) fn standing(id: u64) -> Option<Standing> {
    let proposal = call("bud_getProposal", &format!("[{id}]"))?;
    Some(Standing {
        status: proposal.get("status")?.as_str()?.to_string(),
        activation_epoch: proposal.get("activation_epoch").and_then(quantity),
        votes: match proposal.get("voters")? {
            Value::Object(voters) => voters.len(),
            _ => return None,
        },
    })
}

/// The newest proposal of `proposer`.
fn newest(proposer: &str) -> Option<u64> {
    call("bud_getProposals", "[null]")?
        .as_array()?
        .iter()
        .filter(|proposal| {
            proposal
                .get("proposer")
                .and_then(Value::as_str)
                .is_some_and(|by| by.trim_start_matches("0x") == proposer)
        })
        .filter_map(|proposal| proposal.get("id").and_then(quantity))
        .max()
}

/// Put the proposal file `paper` on the ballot in the name of `proposer`.
pub(super) fn propose(world: &World<'_, '_>, proposer: Signer, paper: &str) -> Result<u64, String> {
    let address = world.address(proposer)?;
    let before = newest(&address);
    world.door(
        proposer,
        &[
            "governance",
            "propose",
            "--proposal-file",
            paper,
            "--duration",
            BALLOT_EPOCHS,
        ],
    )?;
    wait_for(tries(30), || {
        newest(&address).filter(|id| Some(*id) > before)
    })
    .ok_or_else(|| format!("{paper} is in a block and on no ballot"))
}

/// `voters` vote for proposal `id`, all at once. Every vote has to land.
pub(super) fn vote(world: &World<'_, '_>, id: u64, voters: &[Signer]) -> Result<(), String> {
    let number = id.to_string();
    let args = ["governance", "vote", "--proposal", &number];
    let failed: Vec<String> = std::thread::scope(|scope| {
        let ballots: Vec<_> = voters
            .iter()
            .map(|voter| (*voter, scope.spawn(move || world.door(*voter, &args))))
            .collect();
        ballots
            .into_iter()
            .filter_map(|(voter, ballot)| match ballot.join() {
                Ok(Ok(_)) => None,
                Ok(Err(error)) => Some(format!("{voter:?}: {error}")),
                Err(_) => Some(format!("{voter:?}: the thread ended")),
            })
            .collect()
    });
    if !failed.is_empty() {
        return Err(format!(
            "{} votes on proposal {id} failed: {}",
            failed.len(),
            failed.join("; ")
        ));
    }
    let counted = standing(id).map(|proposal| proposal.votes);
    if counted == Some(voters.len()) {
        Ok(())
    } else {
        Err(format!(
            "{} votes on proposal {id} are in blocks, and the ballot holds {counted:?}",
            voters.len()
        ))
    }
}

/// The voters of both lanes. A slashed validator is none.
pub(super) fn electorate(world: &World<'_, '_>) -> Vec<Signer> {
    let mut voters: Vec<Signer> = SEATS
        .filter(|seat| Some(*seat) != world.slashed)
        .map(Signer::Seat)
        .collect();
    voters.extend(SEATS.map(Signer::Work));
    voters
}

/// Write a proposal that `bud governance draft` has no form for.
fn plain(world: &mut World<'_, '_>, name: &str, body: &str) -> Result<String, String> {
    let path = world.paper(name)?;
    fs::write(&path, body).map_err(|e| format!("cannot write {path}: {e}"))?;
    Ok(path)
}

/// Draft a proposal with `bud governance draft` and return its file.
pub(super) fn draft(
    world: &mut World<'_, '_>,
    name: &str,
    args: &[&str],
) -> Result<String, String> {
    let path = world.paper(name)?;
    let mut full = vec!["governance", "draft"];
    full.extend_from_slice(args);
    full.extend(["--out", &path]);
    world.backend.bud(&full)?;
    Ok(path)
}

/// The document whose hash a decision carries.
pub(super) fn reasons(world: &mut World<'_, '_>) -> Result<String, String> {
    plain(
        world,
        "reasons.md",
        "# Reasons\n\nA decision of the testnet rehearsal.\n",
    )
}

/// Each proposal of the first ballot with its paper and its voters.
fn first_asks(world: &mut World<'_, '_>) -> Result<Vec<Ask>, String> {
    let everyone = electorate(world);
    let lane = |stake: bool, many: usize| -> Vec<Signer> {
        everyone
            .iter()
            .copied()
            .filter(|voter| matches!(voter, Signer::Seat(_)) == stake)
            .take(many)
            .collect()
    };
    let parameter =
        |value: u64| format!("{{\"ParameterUpdate\":[\"app_fee_share_ppm\",\"{value}\"]}}\n");
    let few = |stake: usize| [lane(true, stake), lane(false, 5)].concat();
    // Five of eight, or as many of a lane that lost one: below two thirds.
    let stake_few = if world.slashed.is_some() { 4 } else { 5 };
    let reasons = reasons(world)?;
    let admin = world.address(Signer::Wallet("bank-admin"))?;
    let ceiling = |domain| {
        [
            "bridge-ceiling",
            "--domain",
            domain,
            "--authorities",
            "3",
            "--reasons-file",
            &reasons,
        ]
    };
    let mut asks: Vec<Ask> = vec![
        (
            SHARE,
            plain(world, "share.json", &parameter(SHARE_AFTER))?,
            everyone.clone(),
        ),
        (
            STAKE_ALONE,
            plain(world, "stake-alone.json", &parameter(1))?,
            lane(true, 8),
        ),
        (
            WORK_ALONE,
            plain(world, "work-alone.json", &parameter(2))?,
            lane(false, 8),
        ),
        (
            TOO_FEW,
            plain(world, "too-few.json", &parameter(3))?,
            few(stake_few),
        ),
        (
            ADMIN,
            draft(
                world,
                "admin.json",
                &["domain-admin", "--domain", BANK_DOMAIN, "--admin", &admin],
            )?,
            everyone.clone(),
        ),
        (
            BANK_CEILING,
            draft(world, "ceiling-bank.json", &ceiling(BANK_DOMAIN))?,
            everyone.clone(),
        ),
        (
            PARTNER_CEILING,
            draft(world, "ceiling-partner.json", &ceiling(PARTNER_DOMAIN))?,
            everyone.clone(),
        ),
    ];
    for (asked, name) in [
        (BITCOIN_ANCHOR, "bitcoin"),
        (TENDERMINT_ANCHOR, "tendermint"),
    ] {
        let spec = external::vector(world.stack()?.0, &format!("{name}-spec.json"));
        let pin = [
            "pin-anchor",
            "--spec-file",
            &spec,
            "--reasons-file",
            &reasons,
        ];
        let paper = draft(world, &format!("anchor-{name}.json"), &pin)?;
        asks.push((asked, paper, everyone.clone()));
    }
    Ok(asks)
}

/// Everything the first ballot asks, and who votes for it.
pub(super) fn open(world: &mut World<'_, '_>) -> Result<String, String> {
    let share = gauge(RPC_NODE.metrics, SHARE_GAUGE);
    if share != Some(SHARE_BEFORE) {
        return Err(format!("{SHARE_GAUGE} starts at {share:?}"));
    }
    let asks = first_asks(world)?;
    // The work lane votes and does not propose. One proposer keeps at most
    // eight proposals open, and each more of one epoch costs twice the one
    // before: they come from several seats.
    let to_propose = ["governance", "propose", "--proposal-file", &asks[0].1];
    let refused = [&to_propose[..], &["--duration", BALLOT_EPOCHS]].concat();
    world.refused(
        Signer::Work(1),
        &refused,
        "Only eligible validators can create proposals",
    )?;
    let proposals = asks.len();
    let votes = put(world, asks)?;
    Ok(format!(
        "{proposals} proposals hold {votes} votes; refused: a second vote, one without stake{}",
        if world.slashed.is_some() {
            ", one of a slashed validator"
        } else {
            ""
        }
    ))
}

/// Put `asks` on the ballot, each with its paper and the votes of its voters,
/// and return how many votes that took.
fn put(world: &mut World<'_, '_>, asks: Vec<Ask>) -> Result<usize, String> {
    let mut votes = 0;
    let proposers: Vec<Signer> = electorate(world)
        .into_iter()
        .filter(|voter| matches!(voter, Signer::Seat(_)))
        .collect();
    for ((asked, paper, voters), proposer) in asks.into_iter().zip(proposers.iter().cycle()) {
        let id = propose(world, *proposer, &paper)?;
        vote(world, id, &voters)?;
        votes += voters.len();
        world.ballots.insert(asked, id);
        if asked == SHARE {
            no_further_vote(world, id)?;
        }
    }
    Ok(votes)
}

/// What the second ballot decides: the bank's domain may go on.
pub(super) fn second(world: &mut World<'_, '_>) -> Result<String, String> {
    let reasons = reasons(world)?;
    let unfreeze = [
        "unfreeze-domain",
        "--domain",
        BANK_DOMAIN,
        "--reasons-file",
        &reasons,
    ];
    let paper = draft(world, "unfreeze.json", &unfreeze)?;
    let everyone = electorate(world);
    let votes = put(world, vec![(UNFREEZE, paper, everyone)])?;
    Ok(format!("1 proposal holds {votes} votes: {UNFREEZE}"))
}

/// Proposal `id` takes no second vote of a member, none of an account that
/// holds neither stake nor bond, and none of a slashed validator.
fn no_further_vote(world: &World<'_, '_>, id: u64) -> Result<(), String> {
    let id = id.to_string();
    let vote = ["governance", "vote", "--proposal", &id];
    world.refused(Signer::Work(1), &vote, "Already voted")?;
    let without = "Only eligible validators and work-lane members can vote";
    world.refused(Signer::Wallet("customer"), &vote, without)?;
    match world.slashed {
        Some(seat) => world.refused(Signer::Seat(seat), &vote, without),
        None => Ok(()),
    }
}

/// Wait until proposal `id` is no longer `from`, for `secs` seconds at most.
fn moved_on(id: u64, from: &str, secs: u64) -> Result<Standing, String> {
    wait_for(tries(secs), || {
        standing(id).filter(|proposal| proposal.status != from)
    })
    .ok_or_else(|| format!("proposal {id} is still {from} after {secs} s"))
}

/// The seconds a ballot of [`BALLOT_EPOCHS`] takes at most, with the epoch
/// it opened in and room for slots without a block.
const COUNT_SECS: u64 = 15 * EPOCH_SECS;

/// The first ballot is counted: what both lanes carry passes, the rest fails.
pub(super) fn counted(world: &mut World<'_, '_>) -> Result<String, String> {
    let mut passed = 0;
    let mut failed = BTreeSet::new();
    for (asked, id) in &world.ballots {
        let expected = if [STAKE_ALONE, WORK_ALONE, TOO_FEW].contains(asked) {
            "Failed"
        } else {
            "Passed"
        };
        let now = moved_on(*id, "Active", COUNT_SECS)?;
        if now.status != expected && !(expected == "Passed" && now.status == "Executed") {
            return Err(format!(
                "the proposal \"{asked}\" is {} and not {expected}",
                now.status
            ));
        }
        if expected == "Failed" {
            failed.insert(*asked);
        } else {
            passed += 1;
        }
    }
    Ok(format!(
        "{passed} proposals passed; {} failed: {}",
        failed.len(),
        failed.into_iter().collect::<Vec<_>>().join(", ")
    ))
}

/// Wait until the decision `asked` took effect.
pub(super) fn in_force(world: &World<'_, '_>, asked: &'static str) -> Result<(), String> {
    let id = *world
        .ballots
        .get(asked)
        .ok_or_else(|| format!("\"{asked}\" was never on the ballot"))?;
    if standing(id).is_some_and(|proposal| proposal.status == "Active") {
        moved_on(id, "Active", COUNT_SECS)?;
    }
    // Twenty epochs of a decision about a domain, and finality after them.
    let now = moved_on(id, "Passed", 25 * EPOCH_SECS)?;
    if now.status == "Executed" {
        Ok(())
    } else {
        Err(format!("the decision \"{asked}\" ended {}", now.status))
    }
}

/// The parameter changes once its delay is over and not before.
pub(super) fn share_changes(world: &mut World<'_, '_>) -> Result<String, String> {
    let id = world.ballots[SHARE];
    let read = || gauge(RPC_NODE.metrics, SHARE_GAUGE);
    let mut waited = 0u64;
    let done = wait_for(tries(15 * EPOCH_SECS), || {
        // The value is read before the status: a decision that comes due
        // between the two reads is no early one.
        let value = read()?;
        let now = standing(id)?;
        match now.status.as_str() {
            "Passed" if value == SHARE_BEFORE => {
                waited += 1;
                None
            }
            "Passed" => Some(Err(format!(
                "the share is {value} while its decision still waits for epoch {:?}",
                now.activation_epoch
            ))),
            "Executed" => Some(Ok(now)),
            other => Some(Err(format!("the decision ended {other}"))),
        }
    })
    .ok_or("the decision on the share of app fees did not come due")??;
    if waited == 0 {
        return Err("the decision was in force at the first look: its delay went unseen".into());
    }
    wait_for(tries(30), || read().filter(|value| *value == SHARE_AFTER))
        .ok_or_else(|| format!("the decision is Executed and the share is {:?}", read()))?;
    Ok(format!(
        "the share of app fees went from {SHARE_BEFORE} to {SHARE_AFTER} ppm in epoch {:?} and \
         not before; the three refused values never showed",
        done.activation_epoch
    ))
}
