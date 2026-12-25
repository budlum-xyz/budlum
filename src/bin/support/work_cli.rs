//! `bud work ...`: the keys and the membership of a work-lane member.
//!
//! The member is a wallet account: it bonds and signs the lane transactions.
//! Its node signs locks and attestations with the work-lane key file and holds
//! no wallet. So every change of the member's keys comes from here: joining,
//! the eras that follow the first one, the standby and the HCLE chain. A lane
//! key signs one era of slots, about 18 days on the testnet; a member that
//! registers no later era goes silent when it ends.

use std::path::Path;

use budlum_core::consensus::ldf::lane_era::{joining_era, LATE_HANDOVER_SLOTS, LATE_ROOM_SLOTS};
use budlum_core::consensus::ldf::lane_tx::LaneTx;
use budlum_core::consensus::ldf::leaf_rows::LeafRowCache;
use budlum_core::consensus::ldf::work_key::{self, WorkKeySecret, WorkLaneKey, MAX_HCLE_CHAINS};
use budlum_core::core::address::Address;
use budlum_core::core::transaction::TransactionType;
use budlum_core::tokenomics::BUD_UNIT;
use serde_json::{json, Value};

use super::door_signer::wait_for_receipt;
use super::{
    check_key_file_mode, key_password, open_wallet, parse_address, print_rpc_read,
    requested_chain_id, rpc_call, send_v5_hash, tip_height, v5_template, V5Signer, WalletKey,
};

/// `bud work init`: a fresh LMS seed, the key file and the public record.
pub(super) fn init(
    member: &str,
    key_file: &Path,
    record_out: &Path,
    height: u8,
    moniker: &str,
    plaintext: bool,
) -> Result<(), String> {
    use rand::Rng as _;
    let lms_height = match height {
        20 => budlum_budl::lms::LmsHeight::H20,
        5 => budlum_budl::lms::LmsHeight::H5,
        other => {
            return Err(format!(
                "LMS height {other} is neither the network height 20 nor the test height 5"
            ))
        }
    };
    let address = parse_address(member.strip_prefix("0x").unwrap_or(member))?;
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    rand::rng().fill_bytes(seed.as_mut_slice());
    // The node and the commands below read the leaves this stores beside the
    // key file instead of deriving the trees again.
    let secret = WorkKeySecret::new(address.0, *seed, lms_height, LeafRowCache::beside(key_file));
    let key = secret.signer(0, 0)?.key();
    // The BUDL-2 standby of the SHAKE-256 family, from the same seed.
    let standby = secret.standby_signer(0, 0)?.key();
    let head = work_key::WorkHcleChains::new(address.0, secret)
        .commitment(0)
        .ok_or("the key file holds no HCLE chain")?;
    let password = key_password(plaintext)?;
    let body = zeroize::Zeroizing::new(format!(
        "member={}\nseed={}\nheight={height}\n",
        hex::encode(address.0),
        hex::encode(*seed)
    ));
    work_key::write_new(key_file, &body, password.as_ref().map(|p| p.as_str()))?;
    let record = budlum_core::chain::genesis_ceremony::WorkMemberRecord {
        address,
        lane_key: hex::encode(key.to_bytes()),
        hcle_commitment: hex::encode(head),
        moniker: moniker.to_string(),
        standby_key: Some(hex::encode(standby.to_bytes())),
    };
    let json = serde_json::to_string_pretty(&record).map_err(|e| e.to_string())?;
    std::fs::write(record_out, json + "\n")
        .map_err(|e| format!("cannot write {}: {e}", record_out.display()))?;
    println!("work member: {}", address.to_hex());
    println!("key file (secret, mode 0600): {}", key_file.display());
    println!("ceremony record (public): {}", record_out.display());
    Ok(())
}

/// The work-lane key file and the wallet of the member it names.
fn load(signer: &V5Signer, work_key_file: &Path) -> Result<(WorkLaneKey, WalletKey), String> {
    check_key_file_mode(work_key_file)?;
    let work = work_key::load(work_key_file)?;
    let wallet = open_wallet(signer)?;
    if wallet.address().0 != work.member {
        return Err(format!(
            "the work key file names member {} but the wallet is {}",
            hex::encode(work.member),
            wallet.address().to_hex()
        ));
    }
    // Before the chain learns the key: one registered on two networks signs
    // every leaf twice.
    work_key::tie_to_chain(work_key_file, requested_chain_id()?)?;
    Ok((work, wallet))
}

fn profile(rpc_url: &str, member: &Address) -> Result<Value, String> {
    rpc_call(rpc_url, "bud_workMemberProfile", json!([member.to_hex()]))
}

/// Send `lane` from the member's wallet and wait until it is in a block.
fn send(
    rpc_url: &str,
    wallet: &WalletKey,
    signer: &V5Signer,
    lane: LaneTx,
    amount: u64,
) -> Result<(), String> {
    let template = v5_template(TransactionType::Lane(lane), amount, signer.fee);
    let hash = send_v5_hash(rpc_url, wallet, template, None)?;
    wait_for_receipt(rpc_url, &hash)
}

/// `bud work join`: `RegisterWork` from the member's wallet, bonding
/// `bond_bud` whole BUD.
pub(super) fn join(
    rpc_url: &str,
    signer: &V5Signer,
    work_key_file: &Path,
    bond_bud: u64,
) -> Result<(), String> {
    let (mut work, wallet) = load(signer, work_key_file)?;
    let bond = bond_bud
        .checked_mul(BUD_UNIT)
        .ok_or("the bond overflows the base unit")?;
    let era_start = joining_era(work.secret.era_slots(), tip_height(rpc_url)?);
    if era_start > 0 {
        eprintln!("deriving the lane key of the era from slot {era_start}...");
    }
    let key = work.secret.signer(era_start, 0)?.key();
    let era_end = key.era_end();
    let hcle_commitment = work
        .hcle
        .commitment(0)
        .ok_or("the key file holds no HCLE chain")?;
    let lane = LaneTx::RegisterWork {
        key,
        hcle_commitment,
    };
    send(rpc_url, &wallet, signer, lane, bond)?;
    println!("the lane key signs up to slot {era_end}: run `bud work handover` before that");
    println!("`bud work standby` registers the key the lane signs with if LMS is ever disabled");
    Ok(())
}

/// A number of a profile.
fn number(value: &Value, pointer: &str) -> Result<u64, String> {
    value
        .pointer(pointer)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("the member profile holds no {pointer}"))
}

/// Refuse a profile that is not one of a member of the lane.
fn check_member(profile: &Value) -> Result<(), String> {
    match profile.get("status").and_then(Value::as_str) {
        Some("member") => Ok(()),
        Some(status) => Err(format!("the member is {status}: it registers no key")),
        None => Err("the wallet's account is no work-lane member".into()),
    }
}

/// The slot the next `eras` eras of the member in `profile` begin at, at slot
/// `now`: where its last registered era ends. A member whose last era is over
/// begins `room` slots ahead, the time its trees take.
fn next_start(profile: &Value, eras: usize, now: u64, room: u64) -> Result<u64, String> {
    check_member(profile)?;
    let ahead = profile
        .get("nextEras")
        .and_then(Value::as_array)
        .ok_or("the member profile holds no nextEras")?;
    let most = usize::try_from(number(profile, "/maxErasAhead")?).unwrap_or(usize::MAX);
    let free = most.saturating_sub(ahead.len());
    if eras == 0 || eras > free {
        return Err(format!(
            "{} eras are registered ahead and the chain keeps {most}: {free} more fit",
            ahead.len()
        ));
    }
    let end = match ahead.last() {
        Some(era) => number(era, "/key/eraEnd")?,
        None => number(profile, "/key/eraEnd")?,
    };
    Ok(if end > now {
        end
    } else {
        now.saturating_add(room)
    })
}

/// The number of the HCLE chain of `work` the member's head is on. A head the
/// file does not hold means the member registered another key file.
fn hcle_in_use(work: &mut WorkLaneKey, profile: &Value) -> Result<(u32, usize), String> {
    let head = profile
        .get("hcleCommitment")
        .and_then(Value::as_str)
        .and_then(|text| hex::decode(text.trim_start_matches("0x")).ok())
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or("the member profile holds no hcleCommitment")?;
    work.hcle.find(&head).ok_or_else(|| {
        String::from("the key file does not hold the member's HCLE head: it is another file than the one the member registered")
    })
}

/// `bud work handover`: register the keys of the next `eras` eras.
pub(super) fn handover(
    rpc_url: &str,
    signer: &V5Signer,
    work_key_file: &Path,
    eras: usize,
    no_standby: bool,
) -> Result<(), String> {
    let (mut work, wallet) = load(signer, work_key_file)?;
    let profile = profile(rpc_url, &wallet.address())?;
    check_member(&profile)?;
    hcle_in_use(&mut work, &profile)?;
    // Two production trees at an hour each on one slow core, or a moment for
    // the test height; the chain takes a start at most LATE_HANDOVER_SLOTS
    // ahead.
    let room = (2 * LATE_ROOM_SLOTS)
        .min(LATE_HANDOVER_SLOTS / 2)
        .min(work.secret.era_slots());
    let mut start = next_start(&profile, eras, tip_height(rpc_url)?, room)?;
    for _ in 0..eras {
        eprintln!("deriving the keys of the era from slot {start}...");
        let next_key = work.secret.signer(start, 0)?.key();
        let next_standby = if no_standby {
            None
        } else {
            Some(work.secret.standby_signer(start, 0)?.key())
        };
        let end = next_key.era_end();
        let lane = LaneTx::HandoverLaneB {
            next_key,
            next_standby,
        };
        send(rpc_url, &wallet, signer, lane, 0)?;
        println!(
            "registered the era of slots {start} to {}",
            end.saturating_sub(1)
        );
        start = end;
    }
    println!("the node takes each key at the first slot of its era");
    Ok(())
}

/// `bud work standby`: register the BUDL-2 standby of the current era.
pub(super) fn standby(
    rpc_url: &str,
    signer: &V5Signer,
    work_key_file: &Path,
) -> Result<(), String> {
    let (mut work, wallet) = load(signer, work_key_file)?;
    let profile = profile(rpc_url, &wallet.address())?;
    check_member(&profile)?;
    hcle_in_use(&mut work, &profile)?;
    let era_start = number(&profile, "/key/eraStart")?;
    eprintln!("deriving the standby key of the era from slot {era_start}...");
    let key = work.secret.standby_signer(era_start, 0)?.key();
    send(rpc_url, &wallet, signer, LaneTx::SetStandby { key }, 0)
}

/// `bud work refresh-hcle`: register the next HCLE chain of the key file.
pub(super) fn refresh_hcle(
    rpc_url: &str,
    signer: &V5Signer,
    work_key_file: &Path,
) -> Result<(), String> {
    let (mut work, wallet) = load(signer, work_key_file)?;
    let profile = profile(rpc_url, &wallet.address())?;
    check_member(&profile)?;
    if profile.get("nextHcle").is_some_and(|next| !next.is_null()) {
        return Err("a new HCLE head is registered already and counts from the next epoch".into());
    }
    let (number, left) = hcle_in_use(&mut work, &profile)?;
    let next = number.saturating_add(1);
    let hcle_commitment = work.hcle.commitment(next).ok_or_else(|| {
        format!(
            "the key file holds {MAX_HCLE_CHAINS} HCLE chains and this is the last: leave the lane \
             and join with a new key file"
        )
    })?;
    println!("chain {number} opens {left} more locks; registering chain {next}");
    let lane = LaneTx::RefreshWorkHcle { hcle_commitment };
    send(rpc_url, &wallet, signer, lane, 0)
}

/// `bud work exit` and `bud work withdraw`.
pub(super) fn leave(rpc_url: &str, signer: &V5Signer, lane: LaneTx) -> Result<(), String> {
    let wallet = open_wallet(signer)?;
    send(rpc_url, &wallet, signer, lane, 0)
}

/// `bud work status`: what the chain holds about a member.
pub(super) fn status(rpc_url: &str, address: &str) -> Result<(), String> {
    let address = parse_address(address.strip_prefix("0x").unwrap_or(address))?;
    print_rpc_read(rpc_url, "bud_workMemberProfile", json!([address.to_hex()]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(end: u64, ahead: &[u64]) -> Value {
        let eras: Vec<Value> = ahead
            .iter()
            .map(|end| json!({ "key": { "eraEnd": end }, "standby": null }))
            .collect();
        json!({
            "status": "member",
            "key": { "eraStart": 0, "eraEnd": end },
            "nextEras": eras,
            "maxErasAhead": 8,
        })
    }

    /// The next era begins where the last registered one ends: the chain
    /// takes no gap and no overlap, because one LMS signer has one leaf a slot.
    #[test]
    fn the_next_era_begins_where_the_last_registered_one_ends() {
        assert_eq!(next_start(&member(1_000, &[]), 1, 10, 50), Ok(1_000));
        assert_eq!(
            next_start(&member(1_000, &[2_000, 3_000]), 6, 10, 50),
            Ok(3_000)
        );
        // Every era is over: the member comes back a little ahead of the tip.
        assert_eq!(next_start(&member(1_000, &[]), 1, 1_000, 50), Ok(1_050));
        assert_eq!(
            next_start(&member(1_000, &[2_000]), 1, 5_000, 50),
            Ok(5_050)
        );

        assert!(next_start(&member(1_000, &[2_000, 3_000]), 7, 10, 50).is_err());
        assert!(next_start(&member(1_000, &[]), 0, 10, 50).is_err());
        for profile in [
            json!({ "found": false }),
            json!({ "status": "exiting", "bond": 1 }),
        ] {
            assert!(next_start(&profile, 1, 10, 50).is_err(), "{profile}");
        }
    }

    /// A key file the member did not register would give eras its node cannot
    /// sign: the file is told by the HCLE head it holds.
    #[test]
    fn a_handover_takes_the_file_the_member_registered() {
        let dir = tempfile::tempdir().expect("temp dir");
        let load = |name: &str, seed: &str| {
            let path = dir.path().join(name);
            let body = format!(
                "member={}\nseed={}\nheight=5\n",
                "11".repeat(32),
                seed.repeat(32)
            );
            work_key::write_new(&path, &body, None).expect("writes");
            work_key::load(&path).expect("loads")
        };
        let mut own = load("own.key", "22");
        let mut other = load("other.key", "23");
        let head = own.hcle.commitment(1).expect("the second chain");
        let profile = json!({ "hcleCommitment": format!("0x{}", hex::encode(head)) });
        assert_eq!(hcle_in_use(&mut own, &profile), Ok((1, 4_096)));
        assert!(hcle_in_use(&mut other, &profile).is_err());
        assert!(hcle_in_use(&mut own, &json!({})).is_err());
    }
}
