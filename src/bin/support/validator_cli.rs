//! `bud validator exit`, `resume`, `leave`, `send`, `status`, `heir-header` and `heir-sync`: what an
//! operator does with a seat it already holds.
//!
//! A validator's stake and rewards sit in the account of its own key set, not
//! in a wallet. `bud validator join` put the stake there; without these an
//! operator had no command that took it out again, moved a reward, read
//! whether the seat is jailed, or brought a suspended one back.

use std::path::Path;

use budlum_core::consensus::ldf::lane_tx::LaneTx;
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
    use budlum_core::consensus::ldf::succession::{ACC_SLOT, COUNT_SLOT};
    let keys = load(&args.key_file)?;
    let (eth_rpc, ledger) = (args.eth_rpc.as_str(), args.ledger.as_str());
    // Where the chain stands in the ledger. A node that lies about it only
    // makes the sync one the chain refuses.
    let status = rpc_call(rpc_url, "bud_getLaneStatus", json!([]))?;
    let cursor_count = status
        .get("heir_cursor_count")
        .and_then(Value::as_u64)
        .ok_or("the lane status names no heir cursor")?;
    let cursor_acc: [u8; 32] = status
        .get("heir_cursor_acc")
        .and_then(Value::as_str)
        .and_then(|h| hex::decode(h.trim_start_matches("0x")).ok())
        .and_then(|b| b.try_into().ok())
        .ok_or("the lane status names no heir cursor digest")?;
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
    let sync = budlum_core::relayer::heir::assemble(root, &proof, &logs, cursor_count, cursor_acc)?;
    let (count, entries) = (sync.count, sync.entries.len());
    let sent = send_signed(
        rpc_url,
        &keys,
        0,
        args.fee,
        TransactionType::Lane(LaneTx::HeirSync(Box::new(sync))),
    )?;
    println!("heir sync sent: {sent} ({entries} entries, ledger count {count})");
    Ok(())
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
