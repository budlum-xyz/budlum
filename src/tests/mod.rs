#[cfg(test)]
pub mod audit_lane_a;
#[cfg(test)]
pub mod bench_performance;
#[cfg(test)]
pub mod block_door_harness;
#[cfg(test)]
pub mod block_reward;
#[cfg(test)]
pub mod body_pruning;
#[cfg(test)]
pub mod bridge_lifecycle;
#[cfg(test)]
pub mod canary_commit_door;
pub mod conformance_locks;
#[cfg(test)]
pub mod finality_write_path;
#[cfg(test)]
pub mod global_header_sequence;
#[cfg(test)]
pub mod kani_mirror;
pub mod regression_canaries;
// State-machine sharding (Whitepaper v1.3): block-level shards commitment
// production/validation and atomic cross-shard transfers.
#[cfg(test)]
pub mod adversarial_p2p;
#[cfg(test)]
pub mod advisory_reachability;
#[cfg(test)]
pub mod aggregation_network;
#[cfg(test)]
pub mod ai_inference_runtime;
#[cfg(test)]
pub mod ai_verification_status_locks;
#[cfg(test)]
pub mod auth_policy_door;
#[cfg(test)]
pub mod avalanche_warp_finality;
#[cfg(test)]
pub mod block_clock;
pub mod blockchair_fixture_locks;
#[cfg(test)]
pub mod bns;
#[cfg(test)]
pub mod bns_expanded;
#[cfg(test)]
pub mod bridge_negatives;
#[cfg(test)]
pub mod bud_client_testnet;
pub mod bud_custody_acceptance;
#[cfg(test)]
pub mod bud_fuzz_seeds;
#[cfg(test)]
pub mod bud_party_records;
pub mod bud_proof_witness;
#[cfg(test)]
pub mod byzantine_settlement;
#[cfg(test)]
pub mod chain_id_registry_locks;
#[cfg(test)]
pub mod chaos;
#[cfg(test)]
pub mod chaos_values;
pub mod consensus_bypass_locks;
pub mod consensus_digest;
#[cfg(test)]
pub mod consensus_expanded;
#[cfg(test)]
pub mod consensus_lock_order_loom;
#[cfg(test)]
pub mod consensus_round_boundaries;
#[cfg(test)]
pub mod consensus_rounds;
#[cfg(test)]
pub mod consensus_safety;
#[cfg(test)]
pub mod constitution_engine;
#[cfg(test)]
pub mod disaster_recovery;
#[cfg(test)]
pub mod distributed_settlement;
pub mod domain_edge_cases;
#[cfg(test)]
pub mod education_roles;
#[cfg(test)]
pub mod encryption_dao;
#[cfg(test)]
pub mod ethereum_real_finality;
#[cfg(test)]
pub mod evm_ldf_fixture;
#[cfg(test)]
pub mod execution_chaos;
pub mod external_vectors;
#[cfg(test)]
pub mod finality_adversarial;
#[cfg(test)]
pub mod finality_live_path;
#[cfg(test)]
pub mod fork_choice_locks;
pub mod fuzz_entry_seeds;
#[cfg(test)]
pub mod genesis_repro;
#[cfg(test)]
pub mod governance_decisions;
#[cfg(test)]
pub mod governance_door;
#[cfg(test)]
pub mod hardening;
#[cfg(test)]
pub mod hardening_h2_locks;
#[cfg(test)]
pub mod hardening_h4_locks;
#[cfg(test)]
pub mod hardening_h5_h7_locks;
#[cfg(test)]
pub mod hardening_locks;
#[cfg(test)]
pub mod hash_input_serialize_locks;
#[cfg(test)]
pub mod identity_tx_door;
#[cfg(test)]
pub mod intake_root_honesty;
#[cfg(test)]
pub mod integration;
#[cfg(test)]
pub mod liveness_consensus;
#[cfg(test)]
pub mod load_test;
#[cfg(test)]
pub mod mempool_dos_locks;
pub mod migration_v2;
#[cfg(test)]
pub mod multi_consensus_locks;
pub mod network_hardening_locks;
#[cfg(test)]
pub mod node_chaos;
#[cfg(test)]
pub mod payload_chaos;
#[cfg(test)]
pub mod permissionless;
#[cfg(test)]
pub mod permissionless_e2e;
#[cfg(test)]
pub mod persistence;
pub mod poa_isolation;
pub mod poa_onboarding_matrix;
#[cfg(test)]
pub mod poisoned_lock_locks;
#[cfg(test)]
pub mod pollen_ai_data_rights;
#[cfg(test)]
pub mod ported_slice_redteam;
#[cfg(test)]
pub mod pow_light_client;
pub mod privacy_ai_execution;
pub mod private_transfer_fee_market;
#[cfg(test)]
pub mod proptest_core;
#[cfg(test)]
pub mod protocol_guardrails;
#[cfg(test)]
pub mod prover;
#[cfg(test)]
#[cfg(test)]
pub mod real_chain_fixtures;
pub mod real_chain_vectors;
#[cfg(test)]
pub mod regression_lock;
#[cfg(test)]
pub mod relayer_e2e;
#[cfg(test)]
pub mod relayer_gates;
#[cfg(test)]
pub mod relayer_liveness;
#[cfg(test)]
pub mod relayer_worker_locks;
#[cfg(test)]
pub mod replay_audit;
#[cfg(test)]
pub mod seat_history;
#[cfg(test)]
pub mod security_auditor;
pub mod security_invariant_tests;
#[cfg(test)]
pub mod settlement_prod;
#[cfg(test)]
pub mod sharding_e2e;
pub mod slashing_matrix;
#[cfg(test)]
pub mod snapshot_chaos;
#[cfg(test)]
pub mod state_recovery;
#[cfg(test)]
pub mod target_700;
#[cfg(test)]
pub mod tendermint_bisection_door;
#[cfg(test)]
pub mod testnet_closed_doors;
#[cfg(test)]
pub mod testnet_closed_features;
#[cfg(test)]
pub mod testnet_open_features;
#[cfg(test)]
pub mod tokenomics;
pub mod tokenomics_proptest;
#[cfg(test)]
pub mod vault_tx_door;
#[cfg(test)]
pub mod wall_clock_locks;
#[cfg(test)]
pub mod zk_work_chain;
#[cfg(test)]
pub mod zkvm;
// Effect-asserting locks for the slashing matrix and the overflow rule.
#[cfg(test)]
pub mod refusal_locks;

// Regression locks for fixes already in the tree, one module per area.
#[cfg(test)]
pub mod regression_ai_storage;
#[cfg(test)]
pub mod regression_bridge;
#[cfg(test)]
pub mod regression_chain;
#[cfg(test)]
pub mod regression_ops_crypto;

// Validator classes and the single registration door.
#[cfg(test)]
pub mod validator_classes;

// The B.U.D. storage door end to end.
pub mod bud_composite;
#[cfg(test)]
pub mod bud_door;
pub mod bud_film;
#[cfg(test)]
pub mod bud_gateway_sessions;
#[cfg(test)]
pub mod bud_lanes;
mod bud_live;
pub mod bud_outer;
pub mod bud_reencode;
mod bud_reencode_sealed;
mod bud_scenes;
mod bud_sealed_volume;
#[cfg(test)]
pub mod bud_tickets;
pub mod bud_volumes;

// B.U.D. content facts, mirrors and deletion notices.
#[cfg(test)]
pub mod content_facts;

// Atomic bundles across domains, decided under LDF finality.
#[cfg(test)]
pub mod atomic_bundle;
pub mod bridge_history;
pub mod bundle_history;
#[cfg(test)]
pub mod contract_history;
pub mod domain_history;
#[cfg(test)]
pub mod intent_history;
pub mod small_doors_history;
pub mod swap_history;

// Accounts on other chains bound through the identity door.
#[cfg(test)]
pub mod account_binding_door;

// Placement and the lock order draw from the HCLE epoch seed, not block content.
#[cfg(test)]
pub mod grind_resistant_selection;

// A frozen domain leaves every grade and its facts are quarantined.
#[cfg(test)]
pub mod quarantine;

// Sealed content and its sharing: what the chain sees, a new device, publish
// and reseal.
#[cfg(test)]
pub mod sealed_sharing_acceptance;

// Prometheus alert rules may only name metrics the node exports.
#[cfg(test)]
pub mod alert_rules_reference_existing_metrics;
#[cfg(test)]
pub mod alerts_have_runbook_entries;

// Derived object-layer measurement rings and counters.
#[cfg(test)]
// Readiness series and the operational surfaces that scrape and alert on them.
#[cfg(test)]
pub mod backup_covers_persisted_paths;
#[cfg(test)]
pub mod caddy_edges_match_the_services;
#[cfg(test)]
pub mod compose_topology_matches_services;
#[cfg(test)]
pub mod random_history;
pub mod readiness_metrics;
#[cfg(test)]
pub mod scrape_topology_covers_the_rules;

// The persistence move is behaviour-neutral.
#[cfg(test)]
pub mod persistence_move;

// State transition, vesting, staking, governance, sharding, and snapshot hardening.
#[cfg(test)]
pub mod state_hardening;

// Domains, cross-domain bridge, settlement, and testnet feature-matrix locks.
#[cfg(test)]
pub mod domains_bridge_settlement;

// Instant Duty Handover and finality recovery.
#[cfg(test)]
pub mod handover_recovery;

// Ceremony rehearsal and protocol drills.
#[cfg(test)]
pub mod ceremony_and_drills;

// Security, conservation, and privilege-boundary regressions.
#[cfg(test)]
pub mod security_review;
// Object replacement: the second representation of one content id.
#[cfg(test)]
pub mod bud_replace;

// Lane-D configuration, backup-drill and vote-domain regression locks.
#[cfg(test)]
pub mod audit_lane_d_locks;

#[cfg(test)]
pub mod bridge_safety;

#[cfg(test)]
pub mod handover_mechanics;

#[cfg(test)]
pub mod cross_domain_nonce_extended;

#[cfg(test)]
pub mod bns_acceptance;
#[cfg(test)]
pub mod bns_safety;

#[cfg(test)]
pub mod wallet_safety;

// Bitcoin SPV: the Nakamoto branch end to end (registration -> admission -> bridge).
#[cfg(test)]
pub mod bitcoin_spv;

// End-to-end success and refusal coverage for the bud_ai* JSON-RPC family.
#[cfg(test)]
pub mod rpc_ai_coverage;

// The doors of lanes, tickets, relays and volumes, answered and refused.
#[cfg(test)]
pub mod rpc_door_people;
// The Solana compatibility door: every row answered and refused on the real wire.
#[cfg(test)]
pub mod rpc_door_solana;
#[cfg(test)]
pub mod rpc_party_and_upload_doors;

// Every RPC method called with the extreme values of its argument types.
#[cfg(test)]
pub mod rpc_extreme_arguments;

// Success and refusal RPC coverage for BNS, bridge, encoding/relayer, and role registry.
#[cfg(test)]
pub mod rpc_bridge_bns_registry_coverage;

// Success and refusal RPC coverage for admin, sentry, settlement, wallet, gateway, and identity.
#[cfg(test)]
pub mod rpc_admin_wallet_identity_coverage;

// Property, invariant, and refutation coverage for Universal Finality certificates and bounds.
#[cfg(test)]
pub mod header_v12_module_tree;
#[cfg(test)]
pub mod universal_finality_properties;

// Locked blocks end to end: the lock leader, the carried lock, the follower.
#[cfg(test)]
pub mod block_lock_chain;
#[cfg(test)]
pub mod ldf_scenarios;
// One-lane mode: the heir ledger, the witnessed leak, succession, return.
#[cfg(test)]
pub mod heir_succession;
#[cfg(test)]
pub mod lane_floor;

// The launch echo domains: genesis set, producer, settlement door, grade.
#[cfg(test)]
pub mod echo_domains;

// A quorum domain hands over to its next signer set.
#[cfg(test)]
pub mod domain_set_change;

// Every external family sits the same exam.
#[cfg(test)]
pub mod external_adapter_cards;
#[cfg(test)]
pub mod polkadot_grandpa_finality;
