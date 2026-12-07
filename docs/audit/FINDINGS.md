# Findings

This is the record behind launch gate 01 ([LAUNCH_GATES.md](LAUNCH_GATES.md)): every finding
the tree has acted on, its severity, its state and the evidence for that state. A finding is in
one of three states.

- **closed**: the fix is in the tree and a named test fails if it is undone.
- **feature closed**: the fix is not in the tree yet; the feature it affects is refused on
  testnet and a named refusal test proves it.
- **open**: neither of the above. An open critical or high finding holds the launch.

A test named here is a `#[test]` in this repository; `cargo test --lib <name>` runs it. A row
changes in the same change as the code it describes. A finding is never removed: a finding that
is no longer true moves to **closed** with its evidence.

## Consensus, finality and keys

| Finding | Severity | State | Evidence |
|---|---|---|---|
| A finality certificate of one validator set can be read as two independent confirmations | high | closed | `an_address_is_never_in_both_lanes_and_moves_only_at_an_epoch_boundary` (`src/ldf/tests.rs`); lane membership is mutually exclusive by role assignment, enforced at registration |
| A finality record attached to a global certificate after it was sealed changes nothing a verifier checks | high | open | The LDF-to-global-certificate sealing integration explored on a parallel branch was not carried into the merged dual-lane architecture; `src/settlement/merge_rule.rs` (`WIRING: unwired`) is the pending integration point |
| A header can move its final height back, or skip the previous finality root | high | closed | `a_successor_binds_its_predecessor_and_the_final_height_never_moves_back` (`src/settlement/global_block.rs`) |
| An echo of another chain's finality raises the finality grade without being independent of the local lanes | medium | closed | `an_echo_sharing_a_lane_member_or_with_underivable_members_adds_nothing`, `an_echo_from_the_lanes_own_family_raises_no_family_grade`, `echoes_with_intersecting_members_share_a_group_and_one_collateral` |
| Locked dual finality is decided by the rules above but not enforced on blocks: there is one validator set and no work lane yet, so no header is final under it | high | open | Launch gate 28. The decision rules are in `src/ldf/`; the merge rule in `src/settlement/merge_rule.rs` is marked `WIRING: unwired` until the settlement path applies commitments through it |
| The work-lane role could be bonded without the lane's own admission | medium | closed | `the_work_lane_role_refuses_a_bare_bond`, `work_validator_role_id_value_is_10_and_renders_its_name` |
| A validator's BLS finality key and ML-DSA-65 key sat on disk in plaintext, so a copy of the file could sign finality for it | high | closed | `a_sealed_validator_key_file_opens_with_its_password_only`, `a_sealed_file_whose_address_was_changed_is_refused`, `a_testnet_node_refuses_plaintext_finality_keys` (`src/crypto/primitives.rs`); the sealing is the wallet's, in `src/crypto/password_seal.rs`. A testnet node refuses a plaintext key file; mainnet refuses any key file |
| The validator account's address is its Ed25519 public key and it has no recovery key | high | open | [Threat model, recovery-key table](../pq/THREAT_MODEL.md); the policy address for validator accounts lands with the key registration, before the testnet genesis |
| The genesis scheme string was written by hand next to the scheme registry and could disagree with it | low | closed | `the_launched_scheme_is_the_pq_half_of_the_validator_suite` (`src/chain/genesis.rs`); a disagreement does not compile |
| SLH-DSA, the recovery-key and release signature, has one implementation, and it is a release candidate | medium | closed by known answers | `pq_vectors_acvp_slhdsa_keygen`, `pq_vectors_acvp_slhdsa_siggen`, `pq_vectors_acvp_slhdsa_sigver` (`src/crypto/pq_vector_tests.rs`) run the NIST ACVP vectors on every build, so a fault in the one library is caught against answers it did not produce |
| Verification paths build the genesis scheme table instead of reading the chain's scheme state, so a scheme the chain disabled still verifies there | high | open, ratcheted | `scheme-state-is-live` gate and `.github/genesis-scheme-registry-baseline.txt`: the count only goes down, and a new such call fails CI |

## Canary alarm

| Finding | Severity | State | Evidence |
|---|---|---|---|
| A proven break of the hash family changed no state: cross-domain value kept moving | high | closed | `only_a_hash_break_closes_cross_domain_value` (`src/security/alarm_effects.rs`); the intake checks in `src/core/account.rs`, `src/cross_domain/bridge_tx.rs` and `src/settlement/domains.rs` refuse while it holds |
| An operator could not see the alarm level, the solved canaries or the status of each scheme | medium | closed | `the_quantum_posture_follows_the_alarm_and_the_registry` (`src/core/metrics.rs`); alerts in `ops/monitoring/alerts.yml`, group `budlum-quantum`, each with a runbook row in [OPERATIONS.md](../OPERATIONS.md) |
| The witness response limit could fall below the block's witness budget, so an honest peer could not serve a full block | medium | closed | Compile-time assertion in `src/network/witness_protocol.rs`; the request limit is the transaction size limit of `src/consensus/budget.rs` |
| The timing harness for the in-VM hash drew correlated inputs, so a timing leak could hide | low | closed | the dudect timing harness for the retired BPQS-2 reference line was removed with that crate; BUDL's own timing posture is in `crates/budl/` |

## External domains

| Finding | Severity | State | Evidence |
|---|---|---|---|
| The Tendermint validator set was hashed in insertion order, not by voting power, so a real chain's set did not match its header | high | closed | `a_real_cosmos_hub_set_hashes_to_its_header_commitment`, `a_single_voting_power_change_moves_the_root`, `real_cosmos_hub_commits_verify_and_attest_their_blocks` |
| A Bitcoin checkpoint registration could carry unpinned timestamps | medium | closed | `bitcoin_timestamps_are_pinned_only_through_a_valid_governance_value`, `timestamped_bitcoin_registration_needs_both_governance_pins` |
| Eleven consensus families could be verified but not recorded, and the economic guard refreshed backing for eight of them on a path beside intake | medium | closed | The families with no `AdapterSpec` variant and the guard's second path (`refresh_backing_from_adapter`, their fault variants) are out of the tree; the `every-adapter-has-an-intake-class` gate holds every remaining adapter to a class. The signed prover double root is the guard's one contradiction; `a_full_replay_ledger_refuses_new_evidence_and_evicts_nothing` keeps its replay cap tested |
| Adapters claimed parent binding they did not check, and family models were listed as if they verified a real network | medium | closed | `a_parent_claim_is_made_only_by_an_adapter_that_checks_one`, `a_family_model_is_labelled_so`, `every_network_class_family_carries_three_real_vectors_and_their_provenance` (`src/cross_domain/external/wire_compatibility.rs`) |
| The header's external intake root was a digest of the whole intake, so a light client could not prove one accepted external proof without downloading the intake, and `budlum-light` never read the field | medium | closed | `an_accepted_attestation_opens_against_the_intake_root`, `every_part_of_the_intake_moves_the_root`, `a_proof_moved_to_another_height_or_version_is_refused` (`src/cross_domain/external/intake_root_tests.rs`); `an_external_acceptance_is_verified_against_the_global_header` (`src/light_client/mod.rs`); `bud_getExternalAcceptanceProof` |
| No path installed a bridge ceiling: the guard's configuration, strict mode and contradiction report had no production caller, so external value could never open on the testnet, while a default-built guard admitted every domain with no ceiling at all | high | closed | `a_bridge_ceiling_vote_is_checked_then_installed_after_the_policy_delay` (`src/core/governance.rs`); `the_ceiling_bond_is_locked_unbonded_in_two_steps_and_returned`, `a_reported_double_root_freezes_the_domain_slashes_the_bond_and_holds_it`, `a_ceiling_bond_without_an_installed_ceiling_is_refused` (`src/cross_domain/bridge_tx.rs`); `a_slashable_signature_set_counts_only_up_to_a_local_bond`, `an_unbonding_bond_raises_no_ceiling_and_is_withdrawn_only_after_the_wait`, `a_ceiling_that_cannot_carry_one_minimum_route_is_refused` (`src/cross_domain/economic_guard.rs`); `the_public_testnet_guard_is_strict_from_genesis_and_the_devnet_is_not` (`src/chain/genesis.rs`); [Bridge ceiling](../SETTLEMENT.md#bridge-ceiling) |
| The prover reward is modeled but nothing pays it | low | open, stated | `bud_getBridgeCeiling` answers `proverFee.paid: false` with the modeled amount until a payment path opens |

## Execution, RPC and snapshots

| Finding | Severity | State | Evidence |
|---|---|---|---|
| The Ethereum RPC answered execution questions it cannot answer with fabricated values | high | closed | `eth_execution_questions_are_refused_not_answered`, `eth_state_reads_of_absent_entries_are_zero_and_empty` |
| A snapshot field that failed to serialize was replaced by stand-in bytes | high | closed | `a_field_that_does_not_serialize_is_an_error_not_stand_in_bytes`, `a_sealed_snapshot_round_trips_through_the_fallible_encoders` |
| The wallet's private-transfer digest has one output element where the circuit needs four | high | feature closed | `tx_private_transfer_submit_is_closed_on_testnet`, `tx_privacy_note_insert_is_closed_on_testnet` |
| The NFT boost protocol share was deposited to an account no one controls instead of being destroyed | medium | closed | `nft_boost_protocol_share_is_destroyed_not_deposited` |

## Storage

| Finding | Severity | State | Evidence |
|---|---|---|---|
| A long-term sealed object could be sealed under the field-native profile, whose cipher rests on an algebraic hash | medium | closed | `a_long_term_object_is_never_sealed_or_opened_under_the_field_native_profile` (`src/storage/bud3/seal.rs`): the profile is accepted only for a consented compute grant, when sealing and when opening |

## Launch matrix and the tree

| Finding | Severity | State | Evidence |
|---|---|---|---|
| A transaction type could exist without a launch-matrix row, so its testnet state was never decided | high | closed | `every_transaction_kind_has_its_row_and_its_verdict`, `every_network_but_devnet_closes_the_same_doors_as_testnet` (`src/tests/testnet_transaction_matrix.rs`) |
| CI ran on a stale branch and skipped test targets | high | closed | `workflow_integrity_self_test_passes`, `checkout_paths_are_read`, `a_test_name_is_matched_whole` |
| Gate scan roots named directories that did not exist, so the gates read nothing there | medium | closed | `the_printed_baseline_parses_back_to_the_measurement`, `growth_new_files_and_stale_numbers_are_all_refused` |
| The open standards were not in the tree, and the assurance bundle vectors were not checked against the code | medium | closed | `every_positive_vector_is_reproduced_by_the_production_code`, `every_negative_vector_is_refused_by_the_production_decoder`, `the_row_digest_absorbs_exactly_the_published_encoding` |

## Open items that hold the launch

Three rows above are open at high severity: locked dual finality is not enforced on blocks,
the validator account has no recovery key, and some verification paths still read the genesis
scheme table. Gate 01 stays at **no evidence** until each of them is closed or its feature is
closed with a refusal test.
