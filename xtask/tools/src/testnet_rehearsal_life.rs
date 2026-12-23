//! The life of a validator, as steps of `testnet_rehearsal_doors.rs`.

use std::fs;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use super::doors::{note, Signer, World, BUD};
use super::network::{field, gauge, tries};
use super::{
    call, nonce, seat_bootnodes, wait_for, Lanes, ValidatorNode, LOCAL_VAL_METRICS_BASE, RPC_NODE,
    TREASURY,
};
use crate::json::Value;

/// The nodes these steps start beside the seats, with their place in the
/// port ranges: the validator that joins and the second holder of a seat's
/// keys.
pub(super) const GUESTS: [(&str, u16); 2] = [("joiner", 11), (COPY, COPY_PLACE)];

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

/// `bud_validatorProfile` of the validator of `seat`.
fn profile(world: &World<'_, '_>, seat: usize) -> Result<Value, String> {
    let address = world.backend.validator_address(seat)?;
    call("bud_validatorProfile", &format!("[\"{address}\"]"))
        .ok_or_else(|| format!("the chain knows no validator {address}"))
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
    wait_for(tries(120), || {
        gauge(LOCAL_VAL_METRICS_BASE + COPY_PLACE, "budlum_chain_height")
            .filter(|height| *height + 2 >= super::tip())
    })
    .ok_or("the second machine did not catch up in 120 s")?;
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
