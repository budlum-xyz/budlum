//! The genesis file has the shape the node expects, field by field.
//!
//! Ported from `ops/scripts/check_genesis_schema.py`.
//!
//! # The failure this closes
//!
//! `config/mainnet-genesis.json` is read by `mainnet_genesis()`'s lock test,
//! but a lock compares two copies of the same numbers; it does not say
//! whether the numbers are usable. A schedule value of zero (an epoch of zero
//! slots, a slot of zero seconds, zero epochs in a year) divides the
//! tokenomics by nothing and passed the python gate, whose `POSITIVE_KEYS`
//! set was declared and never applied.
//!
//! # What is checked
//!
//! * The required top-level fields are present.
//! * Integer fields are JSON integers, not booleans or strings.
//! * Every gas and tokenomics entry is a non-negative integer.
//! * The scheduling keys (`chain_id`, `epochs_per_year`,
//!   `slot_duration_secs`, `epoch_length_slots`) are strictly positive.
//! * The `bud` storage set is present with every group the node reads, each
//!   numeric field an integer and the size, holder and epoch fields
//!   strictly positive: a public network never starts on built-in storage
//!   numbers.
use std::fmt::Write as _;
use std::path::Path;

use serde_json::Value;

const REQUIRED_TOP: &[&str] = &[
    "chain_id",
    "allocations",
    "validators",
    "block_reward",
    "base_fee",
    "gas_schedule",
    "timestamp",
    "bud_tokenomics",
    "bud",
];

/// Every numeric field of the `bud` set, by group.
const BUD_GROUPS: &[(&str, &[&str])] = &[
    ("tickets", &["carry_tb", "keep_tb_month", "lane_places"]),
    (
        "limits",
        &[
            "max_object_bytes",
            "volume_bytes",
            "volume_member_max_bytes",
            "upload_session_secs",
            "mobile_quota_min_bytes",
            "mobile_quota_max_bytes",
        ],
    ),
    (
        "fees",
        &[
            "price_per_gib_year",
            "min_fee",
            "epochs_per_day",
            "reference_share_ppm",
            "volume_member_min_fee",
            "surge_start_ppm",
            "surge_max_x100",
        ],
    ),
    (
        "audit",
        &[
            "full_window_secs",
            "mobile_window_secs",
            "full_loss_secs",
            "mobile_loss_secs",
            "full_ppm",
            "mobile_ppm",
            "segments_per_epoch",
            "mobile_sample_ppm",
            "request_fee",
            "score_window_secs",
            "escalation_audits",
            "score_min_asked",
            "score_floor_ppm",
            "reclaim_challenges",
            "miss_weight",
            "loss_penalty_ppm",
        ],
    ),
    (
        "placement",
        &[
            "min_full_holders",
            "max_full_holders",
            "max_mobile_holders",
            "seed_lag_epochs",
            "ack_deadline_secs",
            "capacity_fill_ppm",
            "mobile_extra_ppm",
        ],
    ),
    (
        "repair",
        &[
            "space_multiplier",
            "repair_audit_ppm",
            "sweep_objects_per_epoch",
        ],
    ),
    (
        "retention",
        &[
            "paid_view_secs",
            "tombstone_secs",
            "decline_secs",
            "max_declines_per_validator",
        ],
    ),
    ("reference", &["max_dependents"]),
    (
        "refs",
        &[
            "max_refs",
            "read_budget_x",
            "read_budget_min",
            "chain_max_differences",
        ],
    ),
    (
        "reencode",
        &[
            "committee_size",
            "committee_quorum",
            "committee_domains",
            "bond_x",
            "challenge_epochs",
            "probation_epochs",
        ],
    ),
    (
        "party",
        &["max_parties", "max_records_per_account", "pending_secs"],
    ),
];

/// `bud` fields that must be strictly positive.
const BUD_POSITIVE: &[&str] = &[
    "max_object_bytes",
    "volume_bytes",
    "volume_member_max_bytes",
    "upload_session_secs",
    "min_full_holders",
    "max_full_holders",
    "seed_lag_epochs",
    "ack_deadline_secs",
    "space_multiplier",
    "max_dependents",
    "max_refs",
    "read_budget_x",
    "read_budget_min",
    "chain_max_differences",
    "committee_size",
    "committee_quorum",
    "committee_domains",
    "bond_x",
    "challenge_epochs",
    "probation_epochs",
    "max_parties",
    "lane_places",
];

/// The `bud` set: every group, every field an integer, the positive ones
/// above zero, the retirement mode one the node knows.
fn check_bud(bud: &Value, errs: &mut Vec<String>) {
    let Some(map) = bud.as_object() else {
        errs.push(String::from("bud: must be an object"));
        return;
    };
    for (group, keys) in BUD_GROUPS {
        let name = format!("bud.{group}");
        let Some(table) = map.get(*group) else {
            errs.push(format!("{name} is missing"));
            continue;
        };
        let Some(fields) = table.as_object() else {
            errs.push(format!("{name}: must be an object"));
            continue;
        };
        for key in *keys {
            match fields.get(*key) {
                None => errs.push(format!("{name}.{key} is missing")),
                Some(v) => match as_u64(v) {
                    None => errs.push(format!("{name}.{key}: must be an integer >= 0")),
                    Some(0) if BUD_POSITIVE.contains(key) => {
                        errs.push(format!("{name}.{key}: must be > 0"));
                    }
                    Some(_) => {}
                },
            }
        }
    }
    match map
        .get("reference")
        .and_then(|r| r.get("retire_mode"))
        .and_then(Value::as_str)
    {
        Some("Handover" | "Rebase") => {}
        _ => errs.push(String::from(
            "bud.reference.retire_mode: must be \"Handover\" or \"Rebase\"",
        )),
    }
    // The durability classes, strongest first: each lets fewer holders go
    // than the one before it.
    let faults: Option<Vec<u64>> = map
        .get("placement")
        .and_then(|p| p.get("class_fault_ppm"))
        .and_then(Value::as_array)
        .and_then(|a| a.iter().map(as_u64).collect());
    match faults.as_deref() {
        Some([kale, denge, yalin])
            if 1_000_000 > *kale && kale > denge && denge > yalin && *yalin > 0 => {}
        _ => errs.push(String::from(
            "bud.placement.class_fault_ppm: must be three falling integers in ppm",
        )),
    }
    // An activation is the epoch a rule opens at; a null keeps it closed.
    match map.get("activation").and_then(Value::as_object) {
        None => errs.push(String::from("bud.activation is missing")),
        Some(keys) => {
            for name in BUD_ACTIVATIONS {
                match keys.get(*name) {
                    None => errs.push(format!("bud.activation.{name} is missing")),
                    Some(Value::Null) => {}
                    Some(v) if as_u64(v).is_some() => {}
                    Some(_) => {
                        errs.push(format!("bud.activation.{name}: must be an epoch or null"));
                    }
                }
            }
            for name in keys.keys() {
                if !BUD_ACTIVATIONS.contains(&name.as_str()) {
                    errs.push(format!("bud.activation.{name}: no such rule"));
                }
            }
        }
    }
    match map.get("epoch_secs").and_then(as_u64) {
        Some(0) | None => errs.push(String::from("bud.epoch_secs: must be an integer > 0")),
        Some(_) => {}
    }
}

/// The rules a chain opens by epoch.
const BUD_ACTIVATIONS: &[&str] = &[
    "custody_rule_2",
    "qrv_rule_1",
    "pointer_1",
    "sealed_tickets",
    "sealed_moves",
    "data_lanes",
    "lane_owners",
];

const INT_TOP: &[&str] = &["chain_id", "block_reward", "base_fee", "timestamp"];

const GAS_KEYS: &[&str] = &[
    "base_fee",
    "gas_per_byte",
    "gas_per_signature",
    "transfer_gas",
    "stake_gas",
    "vote_gas",
    "contract_call_gas",
];

const TOKENOMICS_KEYS: &[&str] = &[
    "community",
    "liquidity",
    "ecosystem",
    "team",
    "burn_reserve",
    "epochs_per_year",
    "annual_burn_ratio_fixed",
    "team_cliff_epochs",
    "team_vesting_epochs",
    "tx_fee_burn_ratio_fixed",
    "block_reward",
    "validator_annual_yield_ratio_fixed",
    "slot_duration_secs",
    "epoch_length_slots",
];

/// Keys that must be strictly positive: a zero here is a division by zero
/// or a chain with no identity, not a configuration.
const POSITIVE_KEYS: &[&str] = &[
    "chain_id",
    "epochs_per_year",
    "slot_duration_secs",
    "epoch_length_slots",
];

/// A JSON integer that fits `u64`; booleans and strings are not integers.
fn as_u64(v: &Value) -> Option<u64> {
    v.as_u64()
}

fn check_int_table(table: &Value, table_name: &str, keys: &[&str], errs: &mut Vec<String>) {
    let Some(map) = table.as_object() else {
        errs.push(format!("{table_name}: must be an object"));
        return;
    };
    for key in keys {
        match map.get(*key) {
            None => errs.push(format!("{table_name}.{key} is missing")),
            Some(v) => match as_u64(v) {
                None => errs.push(format!("{table_name}.{key}: must be an integer >= 0")),
                Some(0) if POSITIVE_KEYS.contains(key) => {
                    errs.push(format!("{table_name}.{key}: must be > 0"));
                }
                Some(_) => {}
            },
        }
    }
}

/// The id of one list entry: a validator is a hex string, an allocation is
/// `[address_hex, amount]`.
fn entry_id(entry: &Value) -> Option<&str> {
    match entry {
        Value::String(s) => Some(s.as_str()),
        Value::Array(a) => a.first().and_then(Value::as_str),
        Value::Object(o) => o.get("address").and_then(Value::as_str),
        _ => None,
    }
}

/// Entries are well formed hex ids and not repeated. Once the ceremony is no
/// longer a template, both lists have to hold entries.
fn check_entries(map: &serde_json::Map<String, Value>, errs: &mut Vec<String>) {
    for key in ["allocations", "validators"] {
        let Some(list) = map.get(key).and_then(Value::as_array) else {
            continue;
        };
        let mut seen = std::collections::BTreeSet::new();
        for (i, entry) in list.iter().enumerate() {
            let Some(id) = entry_id(entry) else {
                errs.push(format!("{key}[{i}]: has no address or key"));
                continue;
            };
            if id.is_empty() || id.len() % 2 != 0 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
                errs.push(format!(
                    "{key}[{i}]: `{id}` is not an even-length hex string"
                ));
            }
            if !seen.insert(id.to_ascii_lowercase()) {
                errs.push(format!("{key}[{i}]: `{id}` appears twice"));
            }
        }
        let template = map
            .get("ceremony_status")
            .and_then(Value::as_str)
            .is_none_or(|s| s == "template_ready");
        if list.is_empty() && !template {
            errs.push(format!(
                "{key}: is empty but ceremony_status says the ceremony is no longer a template"
            ));
        }
    }
}

/// Every problem with the genesis document; empty when it is well formed.
fn validate(g: &Value) -> Vec<String> {
    let mut errs = Vec::new();
    let Some(map) = g.as_object() else {
        return vec![String::from("the root must be a JSON object")];
    };
    for key in REQUIRED_TOP {
        if !map.contains_key(*key) {
            errs.push(format!("missing required field: {key}"));
        }
    }
    if !errs.is_empty() {
        // A deep check is meaningless when the fields are absent.
        return errs;
    }
    for key in INT_TOP {
        match map.get(*key).and_then(as_u64) {
            None => errs.push(format!("{key}: must be an integer, not a bool or a string")),
            Some(0) if POSITIVE_KEYS.contains(key) => errs.push(format!("{key}: must be > 0")),
            Some(_) => {}
        }
    }
    for key in ["allocations", "validators"] {
        if !map.get(key).is_some_and(Value::is_array) {
            errs.push(format!("{key}: must be a list"));
        }
    }
    check_entries(map, &mut errs);
    check_int_table(&map["gas_schedule"], "gas_schedule", GAS_KEYS, &mut errs);
    check_int_table(
        &map["bud_tokenomics"],
        "bud_tokenomics",
        TOKENOMICS_KEYS,
        &mut errs,
    );
    check_bud(&map["bud"], &mut errs);
    errs
}

fn load(path: &Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{} is not JSON: {e}", path.display()))
}

/// Which genesis files the gate reads from the repository root.
const GENESIS_FILES: &[&str] = &["config/mainnet-genesis.json", "config/testnet-genesis.json"];

/// # Errors
///
/// Returns every schema problem in every genesis file.
pub fn run(root: &Path) -> Result<String, String> {
    let mut msg = String::new();
    for rel in GENESIS_FILES {
        let errs = validate(&load(&root.join(rel))?);
        for e in errs {
            let _ = writeln!(msg, "FAIL: {rel}: {e}");
        }
    }
    if !msg.is_empty() {
        return Err(msg);
    }
    Ok(format!(
        "genesis schema OK: {} file(s), {} top-level, {} gas, {} tokenomics and {} bud groups typed, {} scheduling fields positive",
        GENESIS_FILES.len(),
        REQUIRED_TOP.len(),
        GAS_KEYS.len(),
        TOKENOMICS_KEYS.len(),
        BUD_GROUPS.len(),
        POSITIVE_KEYS.len()
    ))
}

/// One way of breaking a well-formed genesis document.
type Mutation = fn(&mut Value);

/// # Errors
///
/// Returns a finding when the current genesis is refused or a broken variant
/// passes.
pub fn self_test() -> Result<String, String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let good = load(&root.join(GENESIS_FILES[0]))?;
    if !validate(&good).is_empty() {
        return Err(String::from("canary: the current genesis was refused"));
    }
    let variants: &[(&str, Mutation)] = &[
        ("chain_id = 0", |g| g["chain_id"] = Value::from(0)),
        ("a missing table", |g| {
            g.as_object_mut().map(|m| m.remove("gas_schedule"));
        }),
        ("a string block_reward", |g| {
            g["block_reward"] = Value::from("50");
        }),
        ("a boolean chain_id", |g| g["chain_id"] = Value::from(true)),
        ("a negative gas entry", |g| {
            g["gas_schedule"]["transfer_gas"] = Value::from(-5);
        }),
        ("epochs_per_year = 0", |g| {
            g["bud_tokenomics"]["epochs_per_year"] = Value::from(0);
        }),
        ("slot_duration_secs = 0", |g| {
            g["bud_tokenomics"]["slot_duration_secs"] = Value::from(0);
        }),
        ("epoch_length_slots = 0", |g| {
            g["bud_tokenomics"]["epoch_length_slots"] = Value::from(0);
        }),
        ("no bud set", |g| {
            g.as_object_mut().map(|m| m.remove("bud"));
        }),
        ("a bud set without its fees", |g| {
            g["bud"].as_object_mut().map(|m| m.remove("fees"));
        }),
        ("min_full_holders = 0", |g| {
            g["bud"]["placement"]["min_full_holders"] = Value::from(0);
        }),
        ("an unknown retire_mode", |g| {
            g["bud"]["reference"]["retire_mode"] = Value::from("Burn");
        }),
        ("durability classes that do not fall", |g| {
            g["bud"]["placement"]["class_fault_ppm"] = serde_json::json!([200, 200, 100]);
        }),
        ("an activation nobody defined", |g| {
            g["bud"]["activation"]["custody_rule_9"] = Value::from(0);
        }),
        ("an activation that is no epoch", |g| {
            g["bud"]["activation"]["custody_rule_2"] = Value::from("now");
        }),
    ];
    for (name, mutate) in variants {
        let mut bad = good.clone();
        mutate(&mut bad);
        if validate(&bad).is_empty() {
            return Err(format!("canary: the '{name}' variant was not refused"));
        }
    }
    Ok(format!(
        "genesis schema canary OK: {} broken variants refused, the current genesis passes",
        variants.len()
    ))
}

#[cfg(test)]
mod entry_tests {
    use super::*;

    fn doc(extra: &Value) -> serde_json::Map<String, Value> {
        let mut m = serde_json::Map::new();
        for (k, v) in extra.as_object().cloned().unwrap_or_default() {
            m.insert(k, v);
        }
        m
    }

    #[test]
    fn duplicate_bad_hex_and_empty_after_ceremony_are_refused() {
        let mut errs = Vec::new();
        check_entries(
            &doc(&serde_json::json!({"allocations": [["aa", 1], ["AA", 2]], "validators": ["zz"]})),
            &mut errs,
        );
        assert_eq!(errs.len(), 2, "{errs:?}");
        let mut errs = Vec::new();
        check_entries(
            &doc(
                &serde_json::json!({"allocations": [], "validators": [], "ceremony_status": "done"}),
            ),
            &mut errs,
        );
        assert_eq!(errs.len(), 2, "{errs:?}");
        let mut errs = Vec::new();
        check_entries(
            &doc(
                &serde_json::json!({"allocations": [], "validators": [], "ceremony_status": "template_ready"}),
            ),
            &mut errs,
        );
        assert!(errs.is_empty());
    }
}
