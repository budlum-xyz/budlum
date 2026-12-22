use budlum_core::aggregation::air_registry::AirRegistry;
use budlum_core::aggregation::chain::{check_block_with_backend_and_airs, validate_params};
use budlum_core::aggregation::frame::FrameLimits;
use budlum_core::aggregation::params::{AggMode, AggParams};
use budlum_core::aggregation::stark::{StarkBackend, STARK_PARAMETER_SET};
use budlum_core::core::account::AccountState;
use budlum_core::core::block::Block;
use budlum_core::core::chain_config::Network;
use budlum_core::crypto::scheme::SchemeStatusRegistry;

fn must<T, E: std::fmt::Debug>(res: Result<T, E>, msg: &str) -> T {
    match res {
        Ok(v) => v,
        Err(e) => panic!("{msg}: {e:?}"),
    }
}

#[test]
fn testnet_and_mainnet_refuse_agg_mode_on_when_ladder_conditions_not_met() {
    let mainnet_id = Network::Mainnet.chain_id().value();
    let testnet_id = Network::Testnet.chain_id().value();
    let registry = SchemeStatusRegistry::genesis();
    let air_registry = AirRegistry::with_builtins();

    // 1. Default AggMode::On (activation_height=None, require_proven_ticks=false) fails closed.
    let unconfigured = AggParams {
        mode: AggMode::On,
        ..AggParams::default()
    };
    assert!(validate_params(&unconfigured, testnet_id).is_err());
    assert!(validate_params(&unconfigured, mainnet_id).is_err());

    // 2. activation_height=Some(0) or require_proven_ticks=false still fails closed on Testnet.
    let zero_height = AggParams {
        mode: AggMode::On,
        activation_height: Some(0),
        require_proven_ticks: true,
        ..AggParams::default()
    };
    assert!(validate_params(&zero_height, testnet_id).is_err());

    let no_proven_ticks = AggParams {
        mode: AggMode::On,
        activation_height: Some(100),
        require_proven_ticks: false,
        ..AggParams::default()
    };
    assert!(validate_params(&no_proven_ticks, testnet_id).is_err());

    let backend = StarkBackend::new(
        registry.clone(),
        FrameLimits::from(&no_proven_ticks),
        STARK_PARAMETER_SET,
    );
    let block = Block::new_with_chain_id(150, "0".repeat(64), Vec::new(), testnet_id);
    assert!(check_block_with_backend_and_airs(
        &no_proven_ticks,
        &registry,
        Some(&AccountState::new()),
        &air_registry,
        &block,
        &backend,
    )
    .is_err());

    // 3. Mainnet remains closed even when Rung-4 Testnet flags are set.
    let rung4 = AggParams {
        mode: AggMode::On,
        activation_height: Some(100),
        require_proven_ticks: true,
        ..AggParams::default()
    };
    assert!(validate_params(&rung4, mainnet_id).is_err());
    let mainnet_block = Block::new_with_chain_id(150, "0".repeat(64), Vec::new(), mainnet_id);
    assert!(check_block_with_backend_and_airs(
        &rung4,
        &registry,
        Some(&AccountState::new()),
        &air_registry,
        &mainnet_block,
        &backend,
    )
    .is_err());
}

/// The stamp activation gate (signature directive, section 8): `AggMode::On`
/// opens on a network only once the four conditions are measured and
/// recorded. No record exists, so the public testnet refuses `On` even with
/// every rung-4 flag pinned, in startup validation and at the block door.
#[test]
fn agg_on_requires_recorded_gate() {
    let testnet_id = Network::Testnet.chain_id().value();
    let registry = SchemeStatusRegistry::genesis();
    let air_registry = AirRegistry::with_builtins();
    assert!(!budlum_core::aggregation::stamp::gate_recorded(
        Network::Testnet
    ));

    let rung4_h100 = AggParams {
        mode: AggMode::On,
        activation_height: Some(100),
        require_proven_ticks: true,
        ..AggParams::default()
    };
    let refused = validate_params(&rung4_h100, testnet_id)
        .expect_err("the testnet refuses On without a recorded gate");
    assert!(refused.contains("activation gate"), "{refused}");

    let backend = StarkBackend::new(
        registry.clone(),
        FrameLimits::from(&rung4_h100),
        STARK_PARAMETER_SET,
    );
    let block = Block::new_with_chain_id(100, "0".repeat(64), Vec::new(), testnet_id);
    let refused = check_block_with_backend_and_airs(
        &rung4_h100,
        &registry,
        Some(&AccountState::new()),
        &air_registry,
        &block,
        &backend,
    )
    .expect_err("the block door refuses On without a recorded gate");
    assert!(refused.contains("activation gate"), "{refused}");

    // `Off` stays open.
    must(
        validate_params(
            &AggParams {
                mode: AggMode::Off,
                ..rung4_h100
            },
            testnet_id,
        ),
        "off is always accepted",
    );
}
