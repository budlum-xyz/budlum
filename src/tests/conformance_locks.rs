//! Cross-workspace locks for the execution limits table and block gas budget.
//!
//! The external conformance runner is a separate Cargo workspace. These tests
//! keep its block limit, the native coordinator and `BudZero`'s soft limit in
//! agreement without introducing a dependency cycle between those workspaces.

use crate::execution::coordinator::gas::{
    soft_limit_for_ee, BLOCK_BGU_LIMIT, EVM_SOFT_BGU_LIMIT, MOVE_SOFT_BGU_LIMIT,
    SVM_SOFT_BGU_LIMIT, WASM_SOFT_BGU_LIMIT,
};
use crate::execution::executor::Executor;
use crate::execution::zkvm::{DEFAULT_CONTRACT_GAS_LIMIT, MAX_BLOCK_CONTRACT_GAS};
use budlum_uel_abi::EeId;

const LIMITS_DOC: &str = include_str!("../../docs/EXECUTION_LIMITS.md");
const README_EN: &str = include_str!("../../README.md");
const README_TR: &str = include_str!("../../README.tr.md");

/// Whether each environment executes the code a user deploys (an engine) or
/// only stores it and runs built-in handlers (a model). An environment moves
/// to "engine" only when its interpreter runs deployed code; the documents
/// below must say the same.
const ENGINE_OR_MODEL: &[(&str, bool)] = &[
    ("EVM (`0x01`)", true),
    ("WASM (`0x02`)", false),
    ("SVM (`0x03`)", false),
    ("Move (`0x04`)", false),
];
const CONFORMANCE_RUNNER: &str = include_str!("../../execution/conformance/src/lib.rs");

fn source_u64(source: &str, name: &str) -> u64 {
    let marker = format!("const {name}: u64 = ");
    let Some((_, tail)) = source.split_once(&marker) else {
        panic!("missing source constant {name}");
    };
    let literal = tail.split(';').next().unwrap_or_default().trim();
    assert!(
        literal
            .chars()
            .all(|character| character.is_ascii_digit() || character == '_'),
        "invalid {name} literal {literal:?}"
    );
    let digits: String = literal
        .chars()
        .filter(|character| character.is_ascii_digit())
        .collect();
    digits
        .parse::<u64>()
        .unwrap_or_else(|error| panic!("invalid {name} literal {literal:?}: {error}"))
}

#[test]
fn budzero_soft_budget_equals_the_hard_block_limit() {
    assert_eq!(BLOCK_BGU_LIMIT, 60_000_000);
    assert_eq!(MAX_BLOCK_CONTRACT_GAS, BLOCK_BGU_LIMIT);
    assert_eq!(soft_limit_for_ee(EeId::BUDZERO), Some(BLOCK_BGU_LIMIT));
    const { assert!(DEFAULT_CONTRACT_GAS_LIMIT <= MAX_BLOCK_CONTRACT_GAS) };
    assert_eq!(MAX_BLOCK_CONTRACT_GAS / DEFAULT_CONTRACT_GAS_LIMIT, 60);
}

#[test]
fn every_native_soft_budget_fits_inside_the_block() {
    for (environment, limit) in [
        (EeId::EVM, EVM_SOFT_BGU_LIMIT),
        (EeId::WASM, WASM_SOFT_BGU_LIMIT),
        (EeId::SVM, SVM_SOFT_BGU_LIMIT),
        (EeId::MOVE, MOVE_SOFT_BGU_LIMIT),
        (EeId::BUDZERO, MAX_BLOCK_CONTRACT_GAS),
    ] {
        assert!(limit <= BLOCK_BGU_LIMIT);
        assert_eq!(soft_limit_for_ee(environment), Some(limit));
    }
}

#[test]
fn the_sixty_first_full_budzero_call_is_refused_before_execution() {
    assert!(Executor::check_contract_call_count(60).is_ok());
    let error = Executor::check_contract_call_count(61)
        .expect_err("61 full calls price 61,000,000 BGU and must not fit a 60,000,000 BGU block");
    assert!(
        error.message().contains("block budget"),
        "{}",
        error.message()
    );
}

#[test]
fn external_conformance_runner_uses_the_native_block_limit() {
    assert_eq!(
        source_u64(CONFORMANCE_RUNNER, "BLOCK_GAS_LIMIT_BGU"),
        BLOCK_BGU_LIMIT
    );
}

#[test]
fn execution_limits_table_does_not_restore_the_oversized_budget() {
    assert!(LIMITS_DOC.contains("| Maximum block gas | `60,000,000` |"));
    assert!(LIMITS_DOC.contains("| BudZero per-block soft contract gas | `60,000,000` |"));
    assert!(!LIMITS_DOC.contains("| Maximum block gas | `30,000,000` |"));
    assert!(!LIMITS_DOC.contains("| BudZero per-block soft contract gas | `64,000,000` |"));
}

#[test]
fn every_document_labels_each_environment_engine_or_model_alike() {
    let documents: [(&str, &str, &str, &str); 3] = [
        ("README.md", README_EN, "Engine", "Model"),
        ("README.tr.md", README_TR, "Motor", "Model"),
        ("docs/EXECUTION_LIMITS.md", LIMITS_DOC, "Engine", "Model"),
    ];
    for (name, text, engine, model) in documents {
        for (environment, is_engine) in ENGINE_OR_MODEL {
            let prefix = format!("| {environment} | ");
            let row = text
                .lines()
                .find(|line| line.starts_with(&prefix))
                .unwrap_or_else(|| panic!("{name} has no engine-or-model row for {environment}"));
            let label = row[prefix.len()..].split(" |").next().unwrap_or_default();
            let expected = if *is_engine { engine } else { model };
            assert_eq!(
                label, expected,
                "{name} labels {environment} `{label}`, the tree says `{expected}`"
            );
        }
    }
}
