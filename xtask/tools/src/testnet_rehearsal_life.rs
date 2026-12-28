//! The life of a validator, as steps of `testnet_rehearsal_doors.rs`.

use std::fs;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use super::doors::{note, Signer, World, BUD};
use super::keys::{JOINER, JOINER_WORK};
use super::network::{back_up, field, gauge, restore, seat_port, tries};
use super::{
    call, finalized, nonce, seat_bootnodes, wait_for, Lanes, ValidatorNode, LOCAL_VAL_METRICS_BASE,
    RPC_NODE, TREASURY,
};
use crate::json::{self, Value};

/// The nodes these steps start beside the seats, with their place in the
/// port ranges: the validator that joins and the second holder of a seat's
/// keys.
pub(super) const GUESTS: [(&str, u16); 2] = [(JOINER, JOINER_PLACE), (COPY, COPY_PLACE)];
const JOINER_PLACE: u16 = 11;

/// The alarms these steps cause.
#[cfg(test)]
pub(super) const ALARMS: &[&str] = &[
    "BudlumEchoDomainStale",
    "BudlumValidatorSuspended",
    "BudlumLaneSeatsHeld",
];

/// The seat whose keys a second machine gets.
const COPIED: usize = 6;
const COPY: &str = "copy";
const COPY_PLACE: u16 = 12;
/// The seat whose database comes back from a backup.
const RESTORED: usize = 8;
/// The seat that goes silent.
const SILENT: usize = 7;
/// Whole BUD a validator and a work-lane member bond.
const BOND: &str = "1000";

/// `bud_validatorProfile` of the validator of `seat`.
fn profile(world: &World<'_, '_>, seat: usize) -> Result<Value, String> {
    profile_of(&world.backend.validator_address(seat)?)
}

fn profile_of(address: &str) -> Result<Value, String> {
    call("bud_validatorProfile", &format!("[\"{address}\"]"))
        .ok_or_else(|| format!("the chain knows no validator {address}"))
}

/// The last block `profile`'s validator proposed.
fn last_block(profile: &Value) -> u64 {
    profile
        .get("lastProposedBlock")
        .and_then(Value::as_u64)
        .unwrap_or(0)
}

/// `profile` has lost nothing and was never punished.
fn unpunished(profile: &Value, before: u64) -> Result<(), String> {
    let count = profile.get("slashCount").and_then(Value::as_u64);
    if stake(profile)? < before || count != Some(0) || holds(profile, "slashed") {
        return Err(format!("an honest validator was punished: {profile}"));
    }
    Ok(())
}

/// Wait until the node with metrics at `port` stands at the head of the chain.
fn at_the_head(port: u16, secs: u64) -> Result<u64, String> {
    wait_for(tries(secs), || {
        gauge(port, "budlum_chain_height").filter(|height| *height + 2 >= super::tip())
    })
    .ok_or_else(|| format!("the node at {port} did not reach the head in {secs} s"))
}

/// Whether `profile` says yes to `name`.
fn holds(profile: &Value, name: &str) -> bool {
    matches!(profile.get(name), Some(Value::Bool(true)))
}

/// Base units a validator has at stake itself.
fn stake(profile: &Value) -> Result<u64, String> {
    field(profile, "selfStake")
        .and_then(|stake| crate::rpc::parse_hex_quantity(&stake).or_else(|| stake.parse().ok()))
        .or_else(|| profile.get("selfStake").and_then(Value::as_u64))
        .ok_or_else(|| format!("no stake in {profile}"))
}

/// An operator runs a second machine with the keys of the first, for more
/// uptime. That goes well while one sees the other's block in time. Then both
/// stand still for a moment, sign different blocks for one height, and the
/// validator pays for it.
pub(super) fn signs_twice(world: &mut World<'_, '_>) -> Result<String, String> {
    const PATIENCE_SECS: u64 = 600;
    let before = stake(&profile(world, COPIED)?)?;
    let (root, stack) = world.stack()?;
    let keys = stack.work_dir.join(COPY).join("keys");
    fs::create_dir_all(&keys).map_err(|e| format!("cannot create {}: {e}", keys.display()))?;
    let name = format!("validator{COPIED}.key");
    let files = fs::read_dir(&stack.ceremony_dir)
        .map_err(|e| format!("cannot read {}: {e}", stack.ceremony_dir.display()))?;
    for file in files.flatten() {
        if file.file_name().to_string_lossy().starts_with(&name) {
            fs::copy(file.path(), keys.join(file.file_name()))
                .map_err(|e| format!("cannot copy {}: {e}", file.path().display()))?;
        }
    }
    let child = stack.spawn_validator_node(
        root,
        &ValidatorNode {
            name: COPY.into(),
            place: COPY_PLACE,
            stake_key: keys.join(&name),
            // One lane only: the work-lane member of the seat stays honest.
            work_key: keys.join("none"),
            identity: stack.work_dir.join(COPY).join("node-id.key"),
            lanes: Lanes::Stake,
            peers: seat_bootnodes(COPIED - 1, &stack.bootnodes),
        },
    )?;
    stack.guests.insert(COPY.into(), child);
    let result = until_slashed(world, PATIENCE_SECS);
    world.stack()?.1.dismiss(COPY);
    let seconds = result?;
    let after = profile(world, COPIED)?;
    world.slashed = Some(COPIED);
    let left = stake(&after)?;
    if left >= before || !holds(&after, "jailed") {
        return Err(format!(
            "the double signer lost nothing or sits free: {after}"
        ));
    }
    let count = after.get("slashCount").and_then(Value::as_u64);
    if count != Some(1) {
        return Err(format!("one fault was punished {count:?} times"));
    }
    // Eight seats are the least a lane finalizes with: its seat is kept until
    // somebody takes it.
    let held = wait_for(tries(120), || {
        gauge(RPC_NODE.metrics, "budlum_lane_held_seats").filter(|held| *held > 0)
    })
    .ok_or("no seat is held for a lane at its floor")?;
    Ok(format!(
        "two machines signed for validator {COPIED}: slashed {seconds} s after the second one \
         started, {} of {} BUD left, jailed, once; {held} seat held at the lane's floor",
        left / BUD,
        before / BUD
    ))
}

/// Pause both machines until the chain has gone on without them, and let them
/// go on together, until validator [`COPIED`] is slashed. Each of them wakes
/// up at the height it stopped at and signs the block it missed: with the
/// transactions it knows, and one of them slept through the last payment.
fn until_slashed(world: &mut World<'_, '_>, patience: u64) -> Result<u64, String> {
    /// Long enough for the validator's turn to have come in some round.
    const PAUSE: Duration = Duration::from_secs(12);
    let begun = Instant::now();
    let payee = world.address(Signer::Seat(1))?;
    let treasury = world.address(Signer::Wallet(TREASURY))?;
    at_the_head(LOCAL_VAL_METRICS_BASE + COPY_PLACE, 120)?;
    note("a second machine runs with a validator's keys");
    while begun.elapsed().as_secs() < patience {
        let stack = world.stack()?.1;
        let machines = [
            stack.guests.get(COPY).map(Child::id),
            stack
                .validators
                .get(COPIED - 1)
                .and_then(|seat| seat.as_ref().map(Child::id)),
        ];
        let [Some(copy), Some(first)] = machines else {
            return Err("one of the two machines is not running".into());
        };
        signal("STOP", &[copy])?;
        let paid = world.hand_in(&payee, 1, nonce(&treasury));
        let paused = signal("STOP", &[first]);
        std::thread::sleep(PAUSE);
        signal("CONT", &[first, copy])?;
        paid.and(paused)?;
        let slashed = wait_for(tries(20), || {
            profile(world, COPIED)
                .is_ok_and(|profile| holds(&profile, "slashed"))
                .then_some(())
        });
        if slashed.is_some() {
            return Ok(begun.elapsed().as_secs());
        }
    }
    Err(format!(
        "two machines signed with one key for {patience} s and nobody was slashed"
    ))
}

/// Send `signal` to processes this rehearsal started.
fn signal(signal: &str, processes: &[u32]) -> Result<(), String> {
    let status = Command::new("kill")
        .arg(format!("-{signal}"))
        .args(processes.iter().map(u32::to_string))
        .status()
        .map_err(|e| format!("cannot run kill: {e}"))?;
    status
        .success()
        .then_some(())
        .ok_or_else(|| format!("kill -{signal} {processes:?} failed"))
}

/// A validator's disk is lost and its database comes back from a backup that
/// is older than its last blocks. It goes on without signing a height again.
pub(super) fn restored(world: &mut World<'_, '_>) -> Result<String, String> {
    let before = stake(&profile(world, RESTORED)?)?;
    let (root, stack) = world.stack()?;
    let home = stack.work_dir.join(format!("validator{RESTORED}"));
    stack.stop_seat(RESTORED)?;
    let backup = back_up(root, stack, &home)?;
    let saved = super::tip();
    stack.spawn_seat(root, RESTORED, Lanes::Both)?;
    let blocks_past = |world: &World<'_, '_>, height: u64| {
        wait_for(tries(900), || {
            profile(world, RESTORED)
                .map(|profile| last_block(&profile))
                .ok()
                .filter(|last| *last > height)
        })
        .ok_or_else(|| format!("validator {RESTORED} proposed no block past {height} in 900 s"))
    };
    let lost = blocks_past(world, saved)?;
    let (root, stack) = world.stack()?;
    stack.stop_seat(RESTORED)?;
    restore(root, stack, &home, &backup)?;
    stack.spawn_seat(root, RESTORED, Lanes::Both)?;
    at_the_head(seat_port(RESTORED)?, 300)?;
    let next = blocks_past(world, lost)?;
    unpunished(&profile(world, RESTORED)?, before)?;
    Ok(format!(
        "validator {RESTORED} proposed block {lost}, came back from a backup of block {saved}, \
         proposed block {next} and lost nothing"
    ))
}

/// The accounts of the ninth validator and work-lane member, without `0x`.
fn ninth(world: &World<'_, '_>) -> Result<(String, String), String> {
    let paper = |name: &str, what: &str| {
        let path = world.file(&format!("{name}.json"));
        fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {path}: {e}"))
            .and_then(|text| json::parse(&text).map_err(|e| format!("{path} is no JSON: {e}")))
            .and_then(|record| field(&record, what).ok_or_else(|| format!("{path} has no {what}")))
            .map(|address| address.trim_start_matches("0x").to_string())
    };
    Ok((paper(JOINER, "validator")?, paper(JOINER_WORK, "address")?))
}

/// An operator who was not at the genesis starts a node, bonds in both lanes
/// and gets a seat in each. A seat held for a slashed validator is free then.
pub(super) fn joins(world: &mut World<'_, '_>) -> Result<String, String> {
    let begun = Instant::now();
    let (validator, member) = ninth(world)?;
    let [key, work_key, work_wallet] = [
        format!("{JOINER}.key"),
        format!("{JOINER_WORK}.key"),
        format!("{JOINER_WORK}.wallet"),
    ]
    .map(|name| world.file(&name));
    let (root, stack) = world.stack()?;
    let child = stack.spawn_validator_node(
        root,
        &ValidatorNode {
            name: JOINER.into(),
            place: JOINER_PLACE,
            stake_key: key.clone().into(),
            work_key: work_key.clone().into(),
            identity: stack.work_dir.join(JOINER).join("node-id.key"),
            lanes: Lanes::Both,
            peers: seat_bootnodes(0, &stack.bootnodes),
        },
    )?;
    stack.guests.insert(JOINER.into(), child);
    at_the_head(LOCAL_VAL_METRICS_BASE + JOINER_PLACE, 300)?;
    world.pay(&[(validator.clone(), 1_010), (member.clone(), 1_010)])?;
    world
        .backend
        .bud(&["validator", "join", "--key-file", &key, "--stake-bud", BOND])?;
    world.backend.bud(&[
        "work",
        "join",
        "--key-file",
        &work_wallet,
        "--work-key-file",
        &work_key,
        "--bond-bud",
        BOND,
    ])?;
    note("the ninth validator bonded in both lanes");
    world
        .backend
        .bud(&["validator", "standby", "--key-file", &key])?;
    world.backend.bud(&[
        "work",
        "standby",
        "--key-file",
        &work_wallet,
        "--work-key-file",
        &work_key,
    ])?;
    let proposed = wait_for(tries(1_800), || {
        profile_of(&validator)
            .map(|profile| last_block(&profile))
            .ok()
            .filter(|last| *last > 0)
    })
    .ok_or("the ninth validator proposed no block in 1800 s")?;
    let signed = wait_for(tries(900), || {
        call("bud_workMemberProfile", &format!("[\"0x{member}\"]"))
            .filter(|profile| holds(profile, "onCommittee"))
            .filter(|profile| {
                profile
                    .get("standby")
                    .is_some_and(|key| *key != Value::Null)
            })
            .and_then(|profile| profile.get("lastLeaf").and_then(Value::as_u64))
    })
    .ok_or("the ninth work-lane member signed nothing in 900 s")?;
    wait_for(tries(300), || {
        gauge(RPC_NODE.metrics, "budlum_lane_held_seats").filter(|held| *held == 0)
    })
    .ok_or("a seat is still held with nine validators")?;
    Ok(format!(
        "proposed block {proposed} and signed leaf {signed} of lane B, {} s after its node \
         started; no seat is held any more",
        begun.elapsed().as_secs()
    ))
}

/// Epochs a stake or a bond waits on the testnet after its owner leaves.
const WAITING_EPOCHS: u64 = 1_152;

/// Whether the committees of the newest certified checkpoint hold `validator`
/// (lane A) and `member` (lane B).
fn seated(validator: &str, member: &str) -> Option<(bool, bool)> {
    let proof = call("bud_getLdfCheckpointProof", "[null]")?;
    let holds = |set: &str, id: &str| {
        Some(proof.get(set)?.as_array()?.iter().any(|seat| {
            field(seat, "id").is_some_and(|seated| seated.trim_start_matches("0x") == id)
        }))
    };
    Some((holds("laneASet", validator)?, holds("laneBSet", member)?))
}

/// Whether each lane has fewer than eight whole members among the genesis
/// seats, and so cannot spare one more.
fn short_lanes(world: &World<'_, '_>) -> Result<(bool, bool), String> {
    let (mut stake, mut work) = (0, 0);
    for seat in 1..=8 {
        stake += usize::from(holds(&profile(world, seat)?, "eligible"));
        let member = world.address(Signer::Work(seat))?;
        let profile = call("bud_workMemberProfile", &format!("[\"0x{member}\"]"));
        let status = profile.as_ref().and_then(|own| field(own, "status"));
        work += usize::from(status.as_deref() == Some("member"));
    }
    Ok((stake < 8, work < 8))
}

/// The ninth validator leaves both lanes. Its stake and its bond wait and the
/// committees go on without it; its node runs until then. A lane that would
/// fall below eight members keeps the seat, and the node with it.
pub(super) fn leaves(world: &mut World<'_, '_>) -> Result<String, String> {
    let begun = Instant::now();
    let (validator, member) = ninth(world)?;
    wait_for(tries(1_800), || {
        seated(&validator, &member).filter(|seats| *seats == (true, true))
    })
    .ok_or("the ninth validator got no seat in both lanes in 1800 s")?;
    let key = world.file(&format!("{JOINER}.key"));
    let wallet = world.file(&format!("{JOINER_WORK}.wallet"));
    world
        .backend
        .bud(&["validator", "exit", "--key-file", &key])?;
    world
        .backend
        .bud(&["work", "exit", "--key-file", &wallet])?;
    let stake_free = wait_for(tries(120), || {
        let profile = profile_of(&validator).ok()?;
        let exit = profile.get("pendingSelfExit")?.as_array()?.first()?;
        exit.get("releaseEpoch")?.as_u64()
    })
    .ok_or("the validator's exit is not on the chain after 120 s")?;
    let bond_free = wait_for(tries(120), || {
        call("bud_workMemberProfile", &format!("[\"0x{member}\"]"))
            .filter(|profile| field(profile, "status").as_deref() == Some("exiting"))?
            .get("releaseEpoch")?
            .as_u64()
    })
    .ok_or("the member's exit is not on the chain after 120 s")?;
    if stake_free.abs_diff(bond_free) > 1 || stake_free < WAITING_EPOCHS {
        return Err(format!(
            "the stake waits until epoch {stake_free} and the bond until epoch {bond_free}"
        ));
    }
    match world
        .backend
        .bud(&["work", "withdraw", "--key-file", &wallet])
    {
        Err(said) if said.contains("waiting time") => {}
        other => return Err(format!("a bond that waits could be withdrawn: {other:?}")),
    }
    note("the ninth validator left both lanes");
    let kept = short_lanes(world)?;
    let settled = || {
        let held = gauge(RPC_NODE.metrics, "budlum_lane_held_seats")?;
        (seated(&validator, &member)? == kept && held == u64::from(kept.0) + u64::from(kept.1))
            .then_some(())
    };
    wait_for(tries(1_800), settled)
        .ok_or_else(|| format!("the lanes do not come to hold the seats {kept:?} in 1800 s"))?;
    let after = begun.elapsed().as_secs();
    let (blocks, node) = if kept == (false, false) {
        world.stack()?.1.dismiss(JOINER);
        (20, "the lanes let both seats go, and its node stopped")
    } else {
        // Two epochs: a seat that is only late to go is gone by then.
        (
            100,
            "a lane with seven other members keeps its seat, and its node runs on",
        )
    };
    let before = finalized();
    wait_for(tries(900), || {
        (finalized() >= before + blocks).then_some(())
    })
    .ok_or("finality did not go on after the ninth validator left")?;
    settled().ok_or_else(|| format!("the lanes no longer hold the seats {kept:?}"))?;
    Ok(format!(
        "stake and bond wait until epochs {stake_free} and {bond_free}; {node}, {after} s after \
         it asked to leave"
    ))
}

/// A validator's machine stops. What comes of it is seen in [`returns`].
pub(super) fn falls_silent(world: &mut World<'_, '_>) -> Result<String, String> {
    unpunished(&profile(world, SILENT)?, 0)?;
    world.stack()?.1.stop_seat(SILENT)?;
    Ok(format!(
        "validator {SILENT} stopped at block {}",
        super::tip()
    ))
}

/// A silent validator is taken out of the set after twenty epochs, keeps its
/// stake, and is back when its operator asks for the seat.
pub(super) fn returns(world: &mut World<'_, '_>) -> Result<String, String> {
    let before = stake(&profile(world, SILENT)?)?;
    let suspended = wait_for(tries(4_000), || {
        profile(world, SILENT)
            .ok()
            .filter(|profile| holds(profile, "suspended"))
    })
    .ok_or("a silent validator was not suspended in 4000 s")?;
    unpunished(&suspended, before)?;
    let last = last_block(&suspended);
    note("the silent validator is suspended");
    let (root, stack) = world.stack()?;
    stack.spawn_seat(root, SILENT, Lanes::Both)?;
    at_the_head(seat_port(SILENT)?, 600)?;
    let key = world.file(&format!("validator{SILENT}.key"));
    world
        .backend
        .bud(&["validator", "resume", "--key-file", &key])?;
    let block = wait_for(tries(1_800), || {
        profile(world, SILENT)
            .map(|profile| last_block(&profile))
            .ok()
            .filter(|now| *now > last)
    })
    .ok_or("the validator proposed no block in 1800 s after it resumed")?;
    unpunished(&profile(world, SILENT)?, before)?;
    Ok(format!(
        "validator {SILENT} was suspended after its block {last}, kept its stake, resumed and \
         proposed block {block}"
    ))
}
