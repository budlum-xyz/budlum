//! `bud validator exit`, `resume`, `leave`, `send`, `status`, `hcle`, `heir-header` and `heir-sync`:
//! what an operator does with a seat it already holds.
//!
//! A validator's stake and rewards sit in the account of its own key set, not
//! in a wallet. `bud validator join` put the stake there; without these an
//! operator had no command that took it out again, moved a reward, read
//! whether the seat is jailed, or brought a suspended one back.

use std::path::Path;

use budlum_core::consensus::hash_chain_election::{self, HcleChains, HcleCommitment};
use budlum_core::consensus::ldf::lane_tx::LaneTx;
use budlum_core::consensus::ldf::succession::HeirCursor;
use budlum_core::core::address::Address;
use budlum_core::core::transaction::TransactionType;
use budlum_core::crypto::primitives::ValidatorKeys;
use budlum_core::tokenomics::BUD_UNIT;
use budlum_core::validators::ValidatorTx;
use serde_json::{json, Value};

use super::door_signer::wait_for_receipt;
use super::{
    check_key_file_mode, parse_address, parse_positive_fee, print_rpc_read, rpc_call, send_signed,
    send_signed_with,
};

/// The key set at `path`.
fn load(path: &Path) -> Result<ValidatorKeys, String> {
    check_key_file_mode(path)?;
    ValidatorKeys::load(path).map_err(|e| format!("cannot load {}: {e}", path.display()))
}

/// The base units an exit unbonds: `amount_bud`, or the whole self stake the
/// profile names. What others delegated is theirs and stays.
fn exit_amount(profile: &Value, amount_bud: Option<u64>) -> Result<u64, String> {
    let own = profile
        .get("selfStake")
        .and_then(Value::as_u64)
        .ok_or("the chain knows no validator with this key set")?;
    let amount = match amount_bud {
        Some(bud) => bud
            .checked_mul(BUD_UNIT)
            .ok_or("the amount overflows the base unit")?,
        None => own,
    };
    if amount == 0 {
        return Err("nothing is bonded: an earlier exit took the whole stake".into());
    }
    if amount > own {
        return Err(format!(
            "the validator's own stake is {own} base units, less than the {amount} asked for"
        ));
    }
    Ok(amount)
}

/// `bud validator exit`: `Unstake` from the validator's own account.
pub(super) fn exit(
    rpc_url: &str,
    key_file: &Path,
    amount_bud: Option<u64>,
    fee: Option<u64>,
) -> Result<(), String> {
    let keys = load(key_file)?;
    let address = keys.address().to_hex();
    let profile = rpc_call(rpc_url, "bud_validatorProfile", json!([address]))?;
    let amount = exit_amount(&profile, amount_bud)?;
    let hash = send_signed(rpc_url, &keys, amount, fee, TransactionType::Unstake)?;
    println!("sent: {hash}");
    wait_for_receipt(rpc_url, &hash)?;
    let after = rpc_call(rpc_url, "bud_validatorProfile", json!([address]))?;
    println!(
        "unbonding {amount} base units; they stay slashable until their release: {}",
        after.get("pendingSelfExit").unwrap_or(&Value::Null)
    );
    println!("keep the node running until the epoch ends: until then it holds its seat");
    Ok(())
}

/// Whether the validator in `profile` may ask for its seat back. A jail ends
/// by itself, and an exit is no suspension.
fn check_resumable(profile: &Value) -> Result<(), String> {
    match profile.get("suspended").and_then(Value::as_bool) {
        None => Err("the chain knows no validator with this key set".into()),
        Some(false) => Err(format!(
            "the validator is not suspended (active: {}, jailed until epoch {}): nothing to resume",
            profile.get("active").unwrap_or(&Value::Null),
            profile.get("jailUntilEpoch").unwrap_or(&Value::Null)
        )),
        Some(true) => match profile.get("resumeEpoch").and_then(Value::as_u64) {
            Some(epoch) => Err(format!("the validator returns at epoch {epoch} already")),
            None => Ok(()),
        },
    }
}

/// `bud validator resume`: `ValidatorTx::Resume` from the validator's own
/// account.
pub(super) fn resume(rpc_url: &str, key_file: &Path, fee: Option<u64>) -> Result<(), String> {
    let keys = load(key_file)?;
    let address = keys.address().to_hex();
    let profile = rpc_call(rpc_url, "bud_validatorProfile", json!([address]))?;
    check_resumable(&profile)?;
    let resume = TransactionType::Validator(ValidatorTx::Resume);
    let hash = send_signed(rpc_url, &keys, 0, fee, resume)?;
    println!("sent: {hash}");
    wait_for_receipt(rpc_url, &hash)?;
    let after = rpc_call(rpc_url, "bud_validatorProfile", json!([address]))?;
    println!(
        "the validator returns at epoch {}: its node has to run by then",
        after.get("resumeEpoch").unwrap_or(&Value::Null)
    );
    Ok(())
}

/// `bud validator leave`: `ValidatorTx::Leave` from the owner account of a
/// Mobile validator.
pub(super) fn leave(rpc_url: &str, key_file: &Path, fee: Option<u64>) -> Result<(), String> {
    let keys = load(key_file)?;
    let leave = TransactionType::Validator(ValidatorTx::Leave);
    let hash = send_signed(rpc_url, &keys, 0, fee, leave)?;
    println!("sent: {hash}");
    wait_for_receipt(rpc_url, &hash)?;
    println!("the bond is unbonding; it stays slashable until its release");
    Ok(())
}

/// `bud validator send`: a transfer out of the validator's own account.
pub(super) fn send(
    rpc_url: &str,
    key_file: &Path,
    to: &str,
    amount: u64,
    fee: Option<u64>,
) -> Result<(), String> {
    let to = parse_address(to)?;
    if to == Address::zero() {
        return Err("the zero address is nobody's account".into());
    }
    let keys = load(key_file)?;
    let hash = send_signed_with(
        rpc_url,
        &keys.sig_key,
        to,
        amount,
        fee,
        Vec::new(),
        TransactionType::Transfer,
    )?;
    println!("sent: {hash}");
    wait_for_receipt(rpc_url, &hash)
}

/// The HCLE chain a profile names under `field`: `None` when there is none.
fn registered_hcle(
    profile: &Value,
    field: &str,
    address: &Address,
) -> Result<Option<HcleCommitment>, String> {
    let Some(chain) = profile.get(field).filter(|chain| !chain.is_null()) else {
        return Ok(None);
    };
    let head = chain
        .get("commitment")
        .and_then(Value::as_str)
        .and_then(|head| hex::decode(head.trim_start_matches("0x")).ok())
        .and_then(|head| <[u8; 32]>::try_from(head).ok());
    let left = chain.get("linksLeft").and_then(Value::as_u64);
    match (head, left) {
        (Some(head), Some(left)) => Ok(Some(HcleCommitment::at(address.0, head, left))),
        _ => Err(format!("the profile's {field} names no chain")),
    }
}

/// The chain that `profile` leaves the validator to register next out of
/// `chains`: the one after the newest it names, so no link opened in public is
/// registered again.
fn hcle_after(
    profile: &Value,
    address: &Address,
    chains: &mut HcleChains,
) -> Result<([u8; 32], u64), String> {
    let newest = match registered_hcle(profile, "nextHcle", address)? {
        Some(waiting) => Some(waiting),
        None => registered_hcle(profile, "hcle", address)?,
    };
    chains.registration_after(newest.as_ref()).ok_or_else(|| {
        "the last HCLE chain of this seed is registered: take a new seed file (`--seed-file`)"
            .to_string()
    })
}

/// What the validator with `keys` registers next out of `chains`.
pub(super) fn next_hcle(
    rpc_url: &str,
    keys: &ValidatorKeys,
    chains: &mut HcleChains,
) -> Result<([u8; 32], u64), String> {
    let address = keys.address();
    let profile = rpc_call(rpc_url, "bud_validatorProfile", json!([address.to_hex()]))?;
    hcle_after(&profile, &address, chains)
}

/// `bud validator hcle`: `RegisterHcle` with the next chain of the key set, or
/// of the seed file.
pub(super) fn register_hcle(
    rpc_url: &str,
    key_file: &Path,
    seed_file: Option<&Path>,
    fee: Option<u64>,
) -> Result<(), String> {
    let keys = load(key_file)?;
    let chain_id = super::node_chain_id(rpc_url)?;
    let mut chains = match seed_file {
        Some(path) => {
            let seed = hash_chain_election::read_seed_file(path)?;
            HcleChains::new(keys.address().0, seed.into(), chain_id)
        }
        None => keys.hcle_chains(chain_id).map_err(|e| e.to_string())?,
    };
    let (commitment, length) = next_hcle(rpc_url, &keys, &mut chains)?;
    let register = TransactionType::RegisterHcle { commitment, length };
    let hash = send_signed(rpc_url, &keys, 0, fee, register)?;
    println!("sent: {hash}");
    wait_for_receipt(rpc_url, &hash)?;
    let profile = rpc_call(
        rpc_url,
        "bud_validatorProfile",
        json!([keys.address().to_hex()]),
    )?;
    println!(
        "the chain opens {length} blocks and counts from epoch {}",
        profile
            .pointer("/nextHcle/fromEpoch")
            .unwrap_or(&Value::Null)
    );
    if seed_file.is_some() {
        println!(
            "restart the node with the seed file in {} before that epoch",
            hash_chain_election::HCLE_SEED_FILE_ENV
        );
    }
    Ok(())
}

/// `bud validator status`: what the chain holds about a validator.
pub(super) fn status(rpc_url: &str, address: &str) -> Result<(), String> {
    let address = parse_address(address)?;
    print_rpc_read(rpc_url, "bud_validatorProfile", json!([address.to_hex()]))
}

/// What `bud validator heir-sync` is told.
#[derive(clap::Args)]
pub(super) struct HeirSyncArgs {
    /// The key set that signs and pays the fee.
    #[arg(long, required = true)]
    key_file: std::path::PathBuf,
    /// The heir's (Ethereum) JSON-RPC endpoint.
    #[arg(long, required = true)]
    eth_rpc: String,
    /// The `BudlumHeirLog` contract address.
    #[arg(long, required = true)]
    ledger: String,
    /// A heir block whose state root the chain's light client holds
    /// (`bud_getLaneStatus` lists them).
    #[arg(long, required = true)]
    heir_block: u64,
    /// The heir block to read the ledger's entries from: the one the
    /// contract was deployed in, or that of the last replayed entry. Public
    /// endpoints refuse a log query over the whole chain.
    #[arg(long, default_value_t = 0)]
    from_block: u64,
    /// Fee (base units). The chain asks none; a fee takes the relay out of the
    /// few seats the pool keeps for free ones.
    #[arg(long, value_parser = parse_positive_fee)]
    fee: Option<u64>,
}

/// `bud validator heir-sync`: relay the heir's ledger to the chain.
pub(super) fn heir_sync(rpc_url: &str, args: &HeirSyncArgs) -> Result<(), String> {
    use budlum_core::consensus::ldf::succession::{HeirProof, ACC_SLOT, COUNT_SLOT};
    let keys = load(&args.key_file)?;
    let (eth_rpc, ledger) = (args.eth_rpc.as_str(), args.ledger.as_str());
    let block_tag = format!("0x{:x}", args.heir_block);
    let block = rpc_call(eth_rpc, "eth_getBlockByNumber", json!([block_tag, false]))?;
    let root_hex = block
        .get("stateRoot")
        .and_then(Value::as_str)
        .ok_or("the heir block carries no stateRoot")?;
    let root: [u8; 32] = hex::decode(root_hex.trim_start_matches("0x"))
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or("the heir stateRoot is not 32 bytes")?;
    let proof = rpc_call(
        eth_rpc,
        "eth_getProof",
        json!([
            ledger,
            [
                format!("0x{}", hex::encode(COUNT_SLOT)),
                format!("0x{}", hex::encode(ACC_SLOT))
            ],
            block_tag
        ]),
    )?;
    let topic = format!(
        "0x{}",
        hex::encode(budlum_core::relayer::heir::entry_topic())
    );
    let logs = rpc_call(
        eth_rpc,
        "eth_getLogs",
        json!([{
            "address": ledger,
            "fromBlock": format!("0x{:x}", args.from_block),
            "toBlock": block_tag,
            "topics": [topic],
        }]),
    )?;
    let logs = logs.as_array().cloned().unwrap_or_default();
    // One transaction holds few entries: send until the ledger is read.
    loop {
        let (cursor, marks) = heir_position(rpc_url)?;
        let sync = budlum_core::relayer::heir::assemble(root, &proof, &logs, &cursor, &marks)?;
        let (count, entries) = (sync.count, sync.entries.len());
        let left = sync.rest.len();
        // From the root itself and with nothing left out: the end.
        let last = left == 0 && !matches!(sync.proof, HeirProof::Held);
        let sent = send_signed(
            rpc_url,
            &keys,
            0,
            args.fee,
            TransactionType::Lane(LaneTx::HeirSync(Box::new(sync))),
        )?;
        println!("heir sync sent: {sent} ({entries} entries, {left} later ones, up to ledger count {count})");
        if last {
            return Ok(());
        }
        wait_for_receipt(rpc_url, &sent)?;
    }
}

/// Where the chain stands in the heir's ledger: its cursor and the marks it
/// holds past it. A node that lies about them only makes the sync one the
/// chain refuses.
fn heir_position(rpc_url: &str) -> Result<(HeirCursor, Vec<HeirCursor>), String> {
    let status = rpc_call(rpc_url, "bud_getLaneStatus", json!([]))?;
    let point = |count: Option<&Value>, acc: Option<&Value>| -> Option<HeirCursor> {
        Some(HeirCursor {
            count: count?.as_u64()?,
            acc: hex::decode(acc?.as_str()?.trim_start_matches("0x"))
                .ok()?
                .try_into()
                .ok()?,
        })
    };
    let cursor = point(
        status.get("heir_cursor_count"),
        status.get("heir_cursor_acc"),
    )
    .ok_or("the lane status names no heir cursor")?;
    let marks = status
        .get("heir_marks")
        .and_then(Value::as_array)
        .ok_or("the lane status names no heir marks")?
        .iter()
        .map(|mark| point(mark.get(0), mark.get(1)).ok_or("a heir mark does not decode"))
        .collect::<Result<_, _>>()?;
    Ok((cursor, marks))
}

/// What `bud validator heir-header` is told. The files are the SSZ answers of
/// a beacon node (`Accept: application/octet-stream`).
#[derive(clap::Args)]
pub(super) struct HeirHeaderArgs {
    /// The key set that signs.
    #[arg(long, required = true)]
    key_file: std::path::PathBuf,
    /// `/eth/v1/beacon/light_client/finality_update`, or `/updates` of the
    /// current period, which also hands the next committee over.
    #[arg(long, required = true)]
    update: std::path::PathBuf,
    /// The committee that signed: its own SSZ bytes, or `/updates` of the
    /// period before.
    #[arg(long, required = true)]
    committee: std::path::PathBuf,
    /// Fee (base units). The chain asks none; a fee takes the relay out of the
    /// few seats the pool keeps for free ones.
    #[arg(long, value_parser = parse_positive_fee)]
    fee: Option<u64>,
}

/// `bud validator heir-header`: relay a finalized header of the heir.
pub(super) fn heir_header(rpc_url: &str, args: &HeirHeaderArgs) -> Result<(), String> {
    let keys = load(&args.key_file)?;
    let read = |path: &Path| {
        std::fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
    };
    let header = budlum_core::consensus::ldf::heir_client::header_from_beacon(
        &read(&args.update)?,
        &read(&args.committee)?,
    )?;
    let hands_over = header.next.is_some();
    let sent = send_signed(
        rpc_url,
        &keys,
        0,
        args.fee,
        TransactionType::Lane(LaneTx::HeirHeader(Box::new(header))),
    )?;
    println!("heir header sent: {sent} (next committee: {hands_over})");
    Ok(())
}

/// `bud validator heir-write`: the calldata for the heir's ledger.
pub(super) fn heir_write(rpc_url: &str, door: Option<&Path>) -> Result<(), String> {
    use budlum_core::consensus::ldf::succession::{door_admits, door_entry, ledger_calldata};
    if let Some(path) = door {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let tx: budlum_core::core::transaction::Transaction =
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if !door_admits(&tx) {
            return Err(
                "the ledger's door carries lane, validator, key registration and \
                        stake transactions only"
                    .into(),
            );
        }
        println!("0x{}", hex::encode(ledger_calldata(&door_entry(&tx)?)));
        return Ok(());
    }
    let anchor = rpc_call(rpc_url, "bud_getHeirAnchor", json!([]))?;
    let calls = anchor
        .get("calldata")
        .and_then(Value::as_array)
        .ok_or("no anchor to write: both lanes certify, or no lane has two thirds")?;
    let text = |key: &str| anchor.get(key).and_then(Value::as_str).unwrap_or("?");
    eprintln!(
        "anchor of lane {} at height {}: send each call, in order, to {} with at least \
         2,000,000 x the block's base fee",
        text("lane"),
        anchor
            .get("height")
            .and_then(Value::as_u64)
            .unwrap_or_default(),
        text("ledger"),
    );
    for call in calls.iter().filter_map(Value::as_str) {
        println!("{call}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An exit takes the validator's own stake and nothing of its delegators.
    #[test]
    fn an_exit_takes_the_own_stake_and_no_more() {
        let profile = json!({ "stake": 5_000 * BUD_UNIT, "selfStake": 2_000 * BUD_UNIT });
        assert_eq!(exit_amount(&profile, None), Ok(2_000 * BUD_UNIT));
        assert_eq!(exit_amount(&profile, Some(500)), Ok(500 * BUD_UNIT));
        assert!(exit_amount(&profile, Some(2_001)).is_err());
        assert!(exit_amount(&profile, Some(0)).is_err());
        assert!(exit_amount(&profile, Some(u64::MAX)).is_err());
        assert!(exit_amount(&json!({ "selfStake": 0 }), None).is_err());
        assert!(exit_amount(&json!({ "found": false }), None).is_err());
    }

    /// The command registers the chain after the newest one the profile names,
    /// and the first one only for a validator that never used the seed.
    #[test]
    fn the_next_hcle_chain_follows_the_newest_one_of_the_profile() {
        let address = Address::from([0x41; 32]);
        let mut chains = HcleChains::new(address.0, [7; 32].into(), 45_262);
        let heads: Vec<_> = (0..64)
            .map(|number| chains.registration(number).expect("a chain"))
            .collect();
        let shown = |number: usize| {
            let (head, left) = heads[number];
            json!({ "commitment": format!("0x{}", hex::encode(head)), "linksLeft": left })
        };
        let mut after = |profile: &Value| hcle_after(profile, &address, &mut chains);
        assert_eq!(after(&json!({ "found": false })), Ok(heads[0]));
        assert_eq!(
            after(&json!({ "hcle": null, "nextHcle": null })),
            Ok(heads[0])
        );
        assert_eq!(
            after(&json!({ "hcle": shown(0), "nextHcle": null })),
            Ok(heads[1])
        );
        assert_eq!(
            after(&json!({ "hcle": shown(0), "nextHcle": shown(1) })),
            Ok(heads[2])
        );
        // A spent chain stands at its seed.
        let spent = json!({ "commitment": "07".repeat(32), "linksLeft": 0 });
        assert_eq!(after(&json!({ "hcle": spent })), Ok(heads[1]));
        // The chain of another seed: this seed starts at its first chain.
        let foreign = json!({ "commitment": "09".repeat(32), "linksLeft": 40 });
        assert_eq!(after(&json!({ "hcle": foreign })), Ok(heads[0]));
        assert!(after(&json!({ "hcle": shown(63) }))
            .unwrap_err()
            .contains("--seed-file"));
        assert!(after(&json!({ "hcle": { "commitment": "07" } })).is_err());
    }

    /// Only a suspended validator that has not asked yet sends a resume; every
    /// other one is told why, instead of paying for a refused transaction.
    #[test]
    fn only_a_suspended_validator_asks_for_its_seat() {
        assert!(check_resumable(&json!({ "suspended": true, "resumeEpoch": null })).is_ok());
        for (profile, reason) in [
            (json!({ "suspended": true, "resumeEpoch": 9 }), "epoch 9"),
            (
                json!({ "suspended": false, "active": true, "jailUntilEpoch": 0 }),
                "not suspended",
            ),
            (json!({ "found": false }), "no validator"),
        ] {
            let refused = check_resumable(&profile).unwrap_err();
            assert!(refused.contains(reason), "{refused}");
        }
    }
}
