//! The door steps of the local rehearsal (`--local --doors`).
//!
//! Everything an institution, an operator or a user does on the chain goes
//! through a transaction door. These steps go through them with the real
//! programs, on the form of the testnet, and read each outcome back from the
//! chain: ballots of both lanes, a bank domain, identities, external domains,
//! zk domains, and the life of a validator.
//!
//! A vote takes 25 minutes and a decision another 50 before it counts, so the
//! steps are ordered around two ballots: what needs no decision runs while
//! the first one waits. A step that fails takes the steps down that build on
//! it (`needs`); the others still run, so one night shows every fault.
//! `--steps 6,10` runs some of them alone.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::time::Instant;

use super::network::{self, field, local, tries, ECHO_DOMAINS};
use super::{
    alarms, balance, ballots, bank, external, identity, life, line_value, load, nonce,
    signed_tx_hash, wait_for, wallet, zk, Backend, LocalStack, Verdict, Wallets, BANK_RECORD,
    PARTNER_RECORD, TREASURY,
};
use crate::json::{self, Value};

/// Base units of one BUD.
pub(super) const BUD: u64 = 1_000_000;
/// Votes a proposal takes, in epochs: the least the chain accepts.
pub(super) const BALLOT_EPOCHS: &str = "10";

/// The alarm of a domain whose signers contradicted themselves.
const FROZEN: &str = "BudlumDomainFrozen";
/// The alarms an operator can hear besides [`FROZEN`], since a step does on
/// purpose what they watch for: a slashed validator and one that left hold
/// their seats, a silent one is suspended, and a flood is turned away.
const CAUSED: [&str; 5] = [
    "BudlumLaneBelowFloor",
    "BudlumLaneSeatsHeld",
    "BudlumRpcRateLimitedSpike",
    "BudlumRpcRefusalRateHigh",
    "BudlumValidatorSuspended",
];

type Step = for<'w, 'b, 'r> fn(&'w mut World<'b, 'r>) -> Result<String, String>;

/// One step and the steps it builds on, by number.
pub(super) struct DoorStep {
    pub(super) name: &'static str,
    pub(super) needs: &'static [usize],
    pub(super) run: Step,
}

/// The number the first door step carries.
const FIRST: usize = super::CHAIN_STEPS + 1;

/// The door steps, in order.
pub(super) const STEPS: [DoorStep; 24] = [
    DoorStep {
        name: "6. the seats are funded, the echoes run",
        needs: &[],
        run: funds,
    },
    DoorStep {
        name: "7. a bank and its partner register their domains",
        needs: &[6],
        run: bank::registered,
    },
    DoorStep {
        name: "8. two machines sign with one validator's keys",
        needs: &[6],
        run: life::signs_twice,
    },
    DoorStep {
        name: "9. the first ballot opens",
        needs: &[6],
        run: ballots::open,
    },
    DoorStep {
        name: "10. a validator comes back from an old backup",
        needs: &[6],
        run: life::restored,
    },
    DoorStep {
        name: "11. the first ballot is counted",
        needs: &[9],
        run: ballots::counted,
    },
    DoorStep {
        name: "12. a parameter changes when its decision comes due",
        needs: &[11],
        run: ballots::share_changes,
    },
    DoorStep {
        name: "13. a ninth validator joins both lanes",
        needs: &[6],
        run: life::joins,
    },
    DoorStep {
        name: "14. the bank admits its authorities and produces",
        needs: &[7, 11],
        run: bank::admits,
    },
    DoorStep {
        name: "15. value goes to the partner and back",
        needs: &[14],
        run: bank::round,
    },
    DoorStep {
        name: "16. a revoked authority does not count, a double signature freezes",
        needs: &[15],
        run: bank::freezes,
    },
    DoorStep {
        name: "17. the second ballot opens",
        needs: &[16],
        run: ballots::second,
    },
    DoorStep {
        name: "18. a validator falls silent",
        needs: &[6],
        run: life::falls_silent,
    },
    DoorStep {
        name: "19. an auditor checks the bank's template and its blocks",
        needs: &[14],
        run: bank::audited,
    },
    DoorStep {
        name: "20. governance lets the bank go on, a dossier lapses",
        needs: &[17],
        run: bank::goes_on,
    },
    DoorStep {
        name: "21. the silent validator is suspended and returns",
        needs: &[18],
        run: life::returns,
    },
    DoorStep {
        name: "22. an institution's own chain holds identities",
        needs: &[],
        run: identity::citizens,
    },
    DoorStep {
        name: "23. an account of another chain and a name are bound",
        needs: &[6],
        run: identity::bindings,
    },
    DoorStep {
        name: "24. a chain without an adapter proves its own rule",
        needs: &[6],
        run: zk::proves_its_rule,
    },
    DoorStep {
        name: "25. two outside networks are read by their own finality",
        needs: &[11],
        run: external::registered,
    },
    DoorStep {
        name: "26. a false claim costs its prover's bond and stops the domain",
        needs: &[25],
        run: external::refuted,
    },
    DoorStep {
        name: "27. the refuted domain comes back, and retires",
        needs: &[26],
        run: external::retired,
    },
    DoorStep {
        name: "28. rubbish, unfinished requests and a flood of payments",
        needs: &[6],
        run: load::withstood,
    },
    DoorStep {
        name: "29. the ninth validator leaves both lanes",
        needs: &[13],
        run: life::leaves,
    },
];

/// What the steps hand to each other.
pub(super) struct World<'b, 'r> {
    pub(super) backend: &'b mut Backend<'r>,
    pub(super) wallets: &'b Wallets,
    /// The proposals on the ballot, by what they ask.
    pub(super) ballots: BTreeMap<&'static str, u64>,
    /// The seat whose validator was slashed.
    pub(super) slashed: Option<usize>,
    /// The bridge id of the bank's asset.
    pub(super) asset: Option<String>,
    /// The key of the outside chain a claim is refuted on.
    pub(super) outside: Option<String>,
    /// The block after which that domain stood refuted.
    pub(super) refuted_at: Option<u64>,
}

/// Who signs a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Signer {
    /// The validator of a seat.
    Seat(usize),
    /// The wallet of a seat's work-lane member.
    Work(usize),
    /// The ceremony wallet `<name>.key`.
    Wallet(&'static str),
    /// An authority of the quorum key file `<name>.keys`, counted from 0.
    Authority(&'static str, usize),
}

impl World<'_, '_> {
    pub(super) fn stack(&mut self) -> Result<(&Path, &mut LocalStack), String> {
        local(self.backend)
    }

    /// The path of the ceremony file `name`.
    pub(super) fn file(&self, name: &str) -> String {
        self.backend.ceremony_file(name)
    }

    /// The path of a file the steps write, by name.
    pub(super) fn paper(&mut self, name: &str) -> Result<String, String> {
        let (_, stack) = self.stack()?;
        let dir = stack.work_dir.join("papers");
        fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        Ok(dir.join(name).display().to_string())
    }

    fn signs(&self, signer: Signer) -> Vec<String> {
        match signer {
            Signer::Seat(seat) => vec![
                "--validator-key-file".into(),
                self.file(&format!("validator{seat}.key")),
            ],
            Signer::Work(seat) => {
                vec![
                    "--key-file".into(),
                    self.file(&format!("work{seat}.wallet")),
                ]
            }
            Signer::Wallet(name) => vec!["--key-file".into(), self.backend.wallet_path(name)],
            Signer::Authority(set, place) => vec![
                "--quorum-keys".into(),
                self.file(&format!("{set}.keys")),
                "--authority".into(),
                place.to_string(),
            ],
        }
    }

    /// Send the transaction `args` name, signed by `signer`, and return once
    /// it is in a block.
    pub(super) fn door(&self, signer: Signer, args: &[&str]) -> Result<String, String> {
        let signs = self.signs(signer);
        let mut full = args.to_vec();
        full.extend(signs.iter().map(String::as_str));
        full.push("--wait");
        self.backend.bud(&full)
    }

    /// Register `PoA` domain `domain` with the authorities of `record`.
    pub(super) fn register_poa(
        &self,
        operator: Signer,
        domain: &str,
        record: &str,
    ) -> Result<(), String> {
        let record = self.file(&format!("{record}.json"));
        self.settled(
            operator,
            &[
                "domain",
                "register-poa",
                "--id",
                domain,
                "--chain-id",
                domain,
                "--record",
                &record,
            ],
        )
        .map(|_| ())
    }

    /// [`Self::door`] for a command that returns before its transaction is in
    /// a block.
    pub(super) fn settled(&self, signer: Signer, args: &[&str]) -> Result<String, String> {
        let signs = self.signs(signer);
        let mut full = args.to_vec();
        full.extend(signs.iter().map(String::as_str));
        let said = self.backend.bud(&full)?;
        let hash = signed_tx_hash(&said)
            .ok_or_else(|| format!("`bud {}` printed no transaction hash", args.join(" ")))?;
        wait_for(tries(120), || network::standing(&hash)).ok_or_else(|| {
            format!(
                "the transaction of `bud {}` is in no block after 120 s",
                args.join(" ")
            )
        })?;
        Ok(said)
    }

    /// [`Self::door`] for a transaction the chain has to refuse with a reason
    /// that contains `why`.
    pub(super) fn refused(&self, signer: Signer, args: &[&str], why: &str) -> Result<(), String> {
        match self.door(signer, args) {
            Ok(said) => Err(format!("`bud {}` went through: {said}", args.join(" "))),
            Err(said) if said.contains(why) => Ok(()),
            Err(said) => Err(format!(
                "`bud {}` was refused, but not because of `{why}`: {said}",
                args.join(" ")
            )),
        }
    }

    /// The account `signer` signs for, without `0x`.
    pub(super) fn address(&self, signer: Signer) -> Result<String, String> {
        match signer {
            Signer::Seat(seat) => self
                .backend
                .validator_address(seat)
                .map(|address| address.trim_start_matches("0x").to_string()),
            Signer::Work(seat) => work_member(&self.file(&format!("work/work{seat}.json"))),
            Signer::Wallet(name) => {
                let said = self.backend.bud(&[
                    "wallet",
                    "address",
                    "--key-file",
                    &self.backend.wallet_path(name),
                ])?;
                line_value(&said, "0x")
                    .ok_or_else(|| format!("bud wallet address named none for {name}"))
            }
            Signer::Authority(set, place) => authority(&self.file(&format!("{set}.json")), place),
        }
    }

    /// Hand in the treasury's payment number `nonce` of `bud` BUD, and do not
    /// wait for it.
    pub(super) fn hand_in(&self, address: &str, bud: u64, nonce: u64) -> Result<(), String> {
        let amount = bud.saturating_mul(BUD);
        self.backend
            .bud(&[
                "tx",
                "send",
                "--key-file",
                &self.backend.wallet_path(TREASURY),
                "--to",
                address,
                "--amount",
                &amount.to_string(),
                "--fee",
                &network::fee_for(amount).to_string(),
                "--nonce",
                &nonce.to_string(),
            ])
            .map(|_| ())
    }

    /// Pay out of the treasury, in whole BUD, and return once all of it
    /// landed.
    pub(super) fn pay(&self, to: &[(String, u64)]) -> Result<(), String> {
        let treasury = self.address(Signer::Wallet(TREASURY))?;
        // A sender keeps a short queue in the pool.
        for part in to.chunks(16) {
            let first = nonce(&treasury);
            for ((address, bud), place) in part.iter().zip(0u64..) {
                self.hand_in(address, *bud, first + place)?;
            }
            let last = first + u64::try_from(part.len()).unwrap_or(0);
            wait_for(tries(180), || (nonce(&treasury) >= last).then_some(())).ok_or_else(|| {
                format!(
                    "the treasury's payments stood at nonce {} of {last} after 180 s",
                    nonce(&treasury)
                )
            })?;
        }
        Ok(())
    }
}

/// Tell what a long step has reached.
pub(super) fn note(what: &str) {
    println!(
        "rehearsal:    {what}, {} s after the start",
        super::elapsed_secs()
    );
}

fn read_json(path: &str) -> Result<Value, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    json::parse(&text).map_err(|e| format!("{path} is no JSON: {e}"))
}

/// The account in the ceremony record of a work-lane member.
pub(super) fn work_member(path: &str) -> Result<String, String> {
    field(&read_json(path)?, "address")
        .map(|address| address.trim_start_matches("0x").to_string())
        .ok_or_else(|| format!("{path} names no address"))
}

/// The account of authority `place` of a public quorum record: the first 32
/// bytes of its key.
fn authority(path: &str, place: usize) -> Result<String, String> {
    read_json(path)?
        .get("poa_authority_keys")
        .and_then(Value::as_array)
        .and_then(|keys| keys.get(place)?.as_str()?.get(..64).map(str::to_string))
        .ok_or_else(|| format!("{path} holds no authority {place}"))
}

/// The steps a run leaves out, with the reason, and the ones it lands.
pub(super) fn run(
    backend: &mut Backend<'_>,
    wallets: &Wallets,
    only: &[usize],
    verdicts: &mut Vec<Verdict>,
) {
    let mut world = World {
        backend,
        wallets,
        ballots: BTreeMap::new(),
        slashed: None,
        asset: None,
        outside: None,
        refuted_at: None,
    };
    let mut fallen: Vec<usize> = Vec::new();
    for (step, number) in STEPS.iter().zip(FIRST..) {
        if !only.is_empty() && !only.contains(&number) {
            continue;
        }
        if let Some(cause) = step.needs.iter().find(|need| fallen.contains(need)) {
            fallen.push(number);
            verdicts.push(Verdict::landed(
                step.name,
                Err(format!("not run: it builds on step {cause}, which failed")),
            ));
            continue;
        }
        println!(
            "rehearsal: {}: started after {}s",
            step.name,
            super::elapsed_secs()
        );
        let started = Instant::now();
        let result = (step.run)(&mut world)
            .and_then(|detail| {
                network::one_history(world.backend).map(|seen| format!("{detail}; {seen}"))
            })
            .map(|detail| format!("{detail} ({} s)", started.elapsed().as_secs()));
        if result.is_err() {
            fallen.push(number);
        }
        verdicts.push(Verdict::landed(step.name, result));
    }
    if only.is_empty() && fallen.is_empty() {
        let heard = alarms::heard().and_then(|heard| rang_for_cause(&heard));
        verdicts.push(Verdict::landed("30. what an operator heard", heard));
    }
}

/// The frozen domain was heard, and nothing no step gave a cause for.
fn rang_for_cause(heard: &BTreeSet<String>) -> Result<String, String> {
    if !heard.contains(FROZEN) {
        return Err(format!(
            "a domain froze and {FROZEN} did not ring: {heard:?}"
        ));
    }
    let strange: Vec<&str> = heard
        .iter()
        .map(String::as_str)
        .filter(|name| *name != FROZEN && !CAUSED.contains(name))
        .collect();
    if strange.is_empty() {
        let names: Vec<&str> = heard.iter().map(String::as_str).collect();
        Ok(format!("each with its cause: {}", names.join(", ")))
    } else {
        Err(format!("no step gave a cause for {}", strange.join(", ")))
    }
}

/// Whole BUD an account gets that only pays fees.
const FOR_FEES: u64 = 20;

/// Pay every account the steps sign with, and start the echo domains.
fn funds(world: &mut World<'_, '_>) -> Result<String, String> {
    let mut to = Vec::new();
    for seat in 1..=8 {
        for signer in [Signer::Seat(seat), Signer::Work(seat)] {
            to.push((world.address(signer)?, FOR_FEES));
        }
    }
    for set in [BANK_RECORD, PARTNER_RECORD] {
        for place in 0..bank::AUTHORITIES {
            to.push((world.address(Signer::Authority(set, place))?, FOR_FEES));
        }
    }
    let carriers = ECHO_DOMAINS
        .iter()
        .chain([&bank::BANK_PRODUCED, &bank::PARTNER_PRODUCED])
        .map(|domain| (network::carrier(domain.id), FOR_FEES));
    let accounts = bank::ACCOUNTS.map(|(name, bud)| (name.to_string(), bud));
    for (name, bud) in carriers.chain(accounts) {
        let file = world.backend.wallet_path(&name);
        to.push((wallet(world.backend, &file)?, bud));
    }
    world.pay(&to)?;
    let short: Vec<&str> = to
        .iter()
        .filter(|(address, bud)| balance(address) < bud * BUD)
        .map(|(address, _)| address.as_str())
        .collect();
    if !short.is_empty() {
        return Err(format!("{short:?} hold less than they were paid"));
    }
    let (root, stack) = world.stack()?;
    for domain in ECHO_DOMAINS {
        stack.start_producer(root, domain)?;
    }
    Ok(format!("{} accounts hold their BUD", to.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_alarm_without_a_cause_fails_the_doors() {
        let heard = |names: &[&str]| names.iter().map(ToString::to_string).collect();
        assert!(rang_for_cause(&heard(&[FROZEN, "BudlumLaneSeatsHeld"])).is_ok());
        let silent = rang_for_cause(&heard(&[])).unwrap_err();
        assert!(silent.contains("did not ring"), "{silent}");
        let strange = rang_for_cause(&heard(&[FROZEN, "BudlumChainHalted"])).unwrap_err();
        assert!(strange.ends_with("BudlumChainHalted"), "{strange}");
        // Every name is one the rules have.
        let rules = include_str!("../../../ops/monitoring/alerts.yml");
        for name in CAUSED.iter().chain([&FROZEN]) {
            assert!(rules.contains(&format!("alert: {name}\n")), "{name}");
        }
    }
}
