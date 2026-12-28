# Post-quantum claims register

Every statement about quantum computers anywhere in the repository (the READMEs, `docs/`, the
crate READMEs) carries a claim id from this file, and the claim has to be backed. The
`pq_claims_are_backed` gate (INV-11) enforces both. A claim is backed when its status reaches
its rung and every piece of evidence it names exists in the tree.

This file is the only place a rung sentence can be raised. A claim's status is raised in its own
row, in the same change that lands the evidence the row names; until then its status stays `none`
and no document may cite it.

## How to read a row

| Column | Meaning |
|---|---|
| ID | The claim id. Documents cite it as `<!-- claim:ID -->` at the end of the line that makes the statement. |
| Layer | The layer the claim is about. |
| Rung | The rung of the claim ladder its sentence needs, `I-0` to `I-4`. |
| Status | The rung its evidence reaches today: `none` or `I-0` to `I-4`. The gate refuses a citation when Status is below Rung. |
| Evidence | The tests that carry the claim. `test:NAME` is a Rust function in the tree, `gate:NAME` a registered gate, `tool:NAME` a registered tool. `planned:TASK` is allowed only while the Status is `none`. |
| Statement | The sentence, in English. |

Words that are never used: "unbreakable", "quantum-proof", "100% quantum safe", and a "quantum-resistant"
that names no layer. The gate refuses them.

## The claim ladder

The team uses only the sentence of the rung that has been reached.

| ID | Layer | Rung | Status | Evidence | Statement |
|---|---|---|---|---|---|
| S-I0 | plan | I-0 | I-0 | `test:a_policy_transfer_signs_and_verifies_with_the_node_policy_code`, `gate:pq-claims-are-backed` | Budlum approaches the quantum threat with a complete plan. Every layer has a defined solution, a metric and a completion gate. The Budlum wallet core signs today with NIST FIPS 204 ML-DSA-87. |
| S-I1 | signatures | I-1 | none | `planned: `, `planned: `, `planned: `, `planned: ` | Every signature Budlum produces rests on NIST post-quantum standards. A classical signature is used only as extra assurance, together with a post-quantum signature. Needs phases 1, 2, 3 and 5 DONE. |
| S-I2 | transport and data | I-2 | none | `planned: `, `planned: ` | Budlum network traffic and data sharing use NIST ML-KEM based hybrid key exchange. Needs I-1 and phase 6 DONE. |
| S-I3 | all layers | I-3 | none | `planned: `, `planned: `, `planned: `, `planned: ` | The signature, key exchange, randomness and proof layers of Budlum rest on NIST post-quantum standards or on hash assumptions only. External networks that use classical cryptography are marked in the profile. When a break is proven on chain, those networks are isolated automatically. Needs I-2 and phases 4, 7, 8, 10 and 11 DONE. |
| S-I4 | audit | I-4 | none | `planned: ` | The I-3 sentence, and: these layers have passed an independent audit. Needs I-3 and the phase 12 audits closed. |

## Layer facts that are true today

These are narrower than the ladder sentences. They describe what the code does now, one layer at a
time, and they do not stand in for a rung.

| ID | Layer | Rung | Status | Evidence | Statement |
|---|---|---|---|---|---|
| L-WALLET-01 | wallet | I-0 | I-0 | `test:all_live_legs_must_verify`, `test:the_address_commits_to_every_opening_key`, `test:a_policy_account_spends_with_every_device_and_never_reuses_a_leaf`, `test:a_root_change_needs_the_policy_root_and_applies_once`, `test:a_policy_transfer_signs_and_verifies_with_the_node_policy_code` | Accounts sign under an account policy: Ed25519, NIST FIPS 204 ML-DSA-87 (security Category 5) and a per-device BUDL-2 hash signature over SHAKE-256, all three required over one message representative. The address commits to every opening key, and only the SLH-DSA-SHAKE-256s root key changes the policy. A break of one assumption family alone does not let anyone spend. |
| L-FINALITY-01 | finality | I-0 | I-0 | `test:a_valid_hybrid_quorum_still_finalizes`, `test:no_checkpoint_finalizes_without_its_ldf_certificate`, `test:c3_validator_with_bls_still_needs_the_lane_key` | Finality is attested with BLS12-381 aggregate signatures together with an LDF certificate: two thirds of lane A weight signing with BUDL over SHAKE-256 and two thirds of the lane B committee signing with LMS over SHA-256, each lane verified against its own lane set. A validator registration needs a lane A key. |
| L-PROOF-01 | proofs | I-0 | I-0 | `tool:stark-soundness` | BudZero STARK proofs reach at least 128 bits of provable security, with no assumption, under the parameters in `MEASUREMENTS.md`. The assumed and the quantum readings are stated there too; the quantum reading of the provable value is lower. |
| L-PROOF-02 | proofs | I-0 | I-0 | `gate:no-pairing-snark-in-verification-path` | No pairing-based SNARK (Groth16, KZG-based PLONK, anything over BN254) sits on a Budlum verification path. |
| L-HASH-01 | signatures | I-0 | I-0 | `test:the_canonical_backend_is_shake256`, `test:kat_file_matches_computation`, `test:a_burned_identifier_never_comes_back`, `test:a_spent_leaf_takes_its_link_with_it` | The canonical hash of BUDL-2 is SHAKE-256. No algebraic hash backs a signature. The BUDL-1 identifier 0x0401 is burned: nothing verifies or signs under it and no transition revives it. BUDL-2 derives every leaf seed from a forward-secure hash chain, and a spent leaf takes its link with it. |
| L-MERKLE-01 | proofs | I-3 | none | `test:proves_verify_merkle_over_256_bit_nodes`, `test:verify_merkle_compares_every_word_of_the_root`, `test:rejects_verify_merkle_with_a_forged_result`, `test:the_shared_permutation_matches_plonky3_on_pseudorandom_states` | The VerifyMerkle opcode compresses 256-bit nodes with the Poseidon parameter set, and the VM and the AIR agree on the result. |
| L-PRIVACY-01 | proofs | I-3 | none | `planned: ` | Privacy note commitments are 256 bits wide, and the wallet computes them with the same function as the VM. |
| L-PROOF-03 | proofs | I-0 | I-0 | `tool:stark-soundness`, `test:a_proof_under_the_profile_verifies_and_binds_its_statement`, `test:a_bundle_rests_on_its_whole_proof` | The post-quantum proof profile (the `PQ_PROFILE_*` constants: degree 5 challenge field, 122 queries, 512-bit Merkle hash) reads at least 128 bits in the quantum reading in `MEASUREMENTS.md`. The universal light proof is built with it. The open and hiding classes and the recursion trees are not, and read about 64 bits in the quantum reading. |
| L-PROOF-04 | proofs | I-0 | I-0 | `test:map_entries_carry_their_256_bit_digest`, `test:map_entry_held_by_another_key_is_refused`, `test:sender_word_syscalls_are_proven_against_the_statement`, `gate:no-64-bit-binding` | `Map<K, V>` entries, shielded notes, the 32-byte caller and the adapter bindings are bound by 256-bit digests; no 64-bit hash output binds them. |
| L-PROOF-05 | proofs | I-0 | I-0 | `test:hiding_proof_does_not_leak_private_witness`, `test:hiding_proofs_of_one_statement_differ` | Proofs of the hiding class use the hiding PCS (random codewords, salted Merkle leaves, OS-seeded masks). Proofs of the open class do not hide. |
| L-PROOF-06 | aggregation | I-0 | I-0 | `test:verification_mode_is_committed_and_zk_verified_is_refused`, `test:frame_with_an_invalid_leaf_is_refused`, `test:a_batch_binds_every_execution` | A leaf proof shows inside a circuit that every program claim of a frame holds, without trust in the aggregator. Signature and polynomial claims have no circuit and rest on the aggregator's bond. A universal light proof commits each domain's verification mode, and every domain is `HubVerified`: its snapshot rests on the hub header, not on a proof of its consensus. |
| L-PROOF-07 | proofs | I-0 | I-0 | `test:a_proven_header_finalizes_its_domain`, `test:a_broken_header_chain_has_no_run` | A domain can follow a Bitcoin header chain by proof: the links, the work against one retarget period's target and the Merkle root of the last header are proven. That the chain is the heaviest one is not. |
| L-PROOF-08 | execution | I-0 | I-0 | `test:the_block_proof_and_re_execution_agree`, `test:a_stateful_call_is_refused_by_position` | A block calls proof shows the outcome of every plain contract call of a block. It does not prove the state root, and validators still re-execute blocks. |
| L-ALARM-01 | alarm | I-0 | I-0 | `test:a_classical_domain_registration_is_refused_under_isolate`, `test:the_sweep_catches_a_domain_shown_classical_after_the_alarm`, `test:unobserved_classical_domain_is_gated_under_quantum_alarm`, `test:the_foreign_lane_follows_the_alarm_up_and_down`, `test:the_quantum_alarm_takes_no_new_binding`, `test:a_quorum_signed_with_a_disabled_curve_finalizes_nothing` | While the quantum alarm stands at Isolate, a domain that has not shown a hash-based scheme is refused at registration and frozen by the sweep, for as long as the alarm stands. |
| L-CODE-01 | code | I-0 | I-0 | `gate:no-constant-security-verdicts` | No function named like a security verdict returns a constant. |

## Invariants

Every invariant is protected by a test. The test is named here. An invariant whose test is not written
yet carries `planned:` and status `none`.

| ID | Layer | Rung | Status | Evidence | Statement |
|---|---|---|---|---|---|
| INV-01 | signatures | I-1 | none | `planned: ` | No transaction, block, vote, evidence, anchor, certificate or snapshot is accepted on a classical signature alone on mainnet. |
| INV-02 | signatures | I-1 | none | `planned: ` | Every signed payload signs its scheme id, its suite and its domain tag. |
| INV-03 | signatures | I-0 | I-0 | `gate:scheme-is-never-inferred` | A scheme is never inferred from a length. |
| INV-04 | hashes | I-1 | none | `planned: ` | Every hash output that binds security is at least 256 bits wide. |
| INV-05 | signatures | I-1 | none | `planned: ` | Consensus ML-DSA verification gives the same decision on every platform. |
| INV-06 | storage | I-0 | I-0 | `test:a_witness_above_finality_is_kept`, `test:a_finalized_witness_waits_for_the_retention_period` | A witness is deleted only after finality and the retention period. |
| INV-07 | signatures | I-1 | none | `planned: ` | The recovery path is open only while the ML-DSA family is `Disabled`. |
| INV-08 | transport | I-2 | none | `planned: ` | No TLS or Noise session on mainnet is established with X25519 alone. |
| INV-09 | consensus | I-3 | none | `planned: ` | A verified canary proof changes the state in the same block on every node. |
| INV-10 | consensus | I-1 | none | `planned: ` | An anchor and a handover certificate are never accepted with fewer signatures than the threshold. |
| INV-11 | claims | I-0 | I-0 | `gate:pq-claims-are-backed` | No quantum claim stands in the repository without a claim id. |
| INV-12 | code | I-0 | I-0 | `gate:no-constant-security-verdicts` | No security verdict function returns a constant result. |
| INV-13 | regeneration | I-3 | none | `planned: ` | A regeneration target is only a stage that matches a post-quantum seal valid under the current alarm state. |
| INV-14 | regeneration | I-3 | none | `planned: ` | Regeneration never deletes a canonical block, a sealable block or a valid mempool transaction. |

## Signature and finality invariants

The seventeen invariants of the signature and finality design (`BUDLUM.md`). Each holds in every change; the
constitution's guards enforce them in code and the tests named here prove them.

| ID | Layer | Rung | Status | Evidence | Statement |
|---|---|---|---|---|---|
| INV-H1 | accounts | I-0 | I-0 | `test:all_live_legs_must_verify`, `test:single_live_leg_closes_sessions` | An account transaction is valid only when every leg that is live at that moment signs it. |
| INV-H2 | accounts | I-0 | I-0 | `test:dead_leg_is_skipped_and_must_be_empty`, `test:guard_dead_leg_rejects` | No byte of a dead leg is accepted. |
| INV-H3 | accounts | I-0 | I-0 | `test:only_lattice_leg_is_provable`, `test:agg_off_accepts_only_full_and_session` | Ed25519 and the device's hash signature are verified in the open on every node and are never represented by a proof. |
| INV-H4 | accounts | I-0 | I-0 | `test:device_leaf_must_increase`, `test:a_policy_account_spends_with_every_device_and_never_reuses_a_leaf` | The chain never accepts the same device leaf twice. |
| INV-H5 | accounts | I-0 | I-0 | `test:session_respects_budget_expiry_and_classes`, `test:denylisted_types_never_in_session`, `test:session_rejected_at_restrict`, `test:a_session_pays_for_everything_its_transaction_takes` | A session opens only under a full signature, cannot outlive its expiry or exceed its budget, and cannot carry a forbidden class. |
| INV-K1 | finality | I-0 | I-0 | `test:guard_two_healthy_legs_rejects`, `test:leaked_certificate_with_single_signer_is_rejected`, `test:light_client_accepts_succession_only_with_canonical_proof` | Finality needs two healthy legs and at least one of them is a lane. |
| INV-K2 | finality | I-0 | I-0 | `test:certificate_needs_eight_live_members_per_lane`, `test:guard_no_empty_lane_counted_rejects`, `test:a_lane_at_its_floor_keeps_a_leaving_member_until_another_takes_the_seat`, `test:the_next_sets_take_over_from_a_lane_no_certificate_can_count` | A lane with fewer than eight live members is counted in no certificate, and a lane that has nobody to spare keeps the seat of a member that leaves. |
| INV-K3 | finality | I-0 | I-0 | `test:unwitnessed_leak_only_on_devnet`, `test:guard_leak_needs_witness_rejects` | Outside devnet there is no leak without a witness. |
| INV-K4 | finality | I-0 | I-0 | `test:captured_lane_cannot_leak_living_lane`, `test:lane_alive_resets_and_undoes_leak` | A lane does not melt or die while a valid alive mark stands. |
| INV-K5 | finality | I-0 | I-0 | `test:heir_sync_rejects_gaps_and_missing_data`, `test:captured_lane_cannot_skip_door_entry`, `test:light_client_rejects_skipped_heir_entry` | No ledger entry can be skipped, and no later anchor counts before a door entry is executed. |
| INV-K6 | finality | I-0 | I-0 | `test:only_lattice_leg_is_provable` | A lane signature never enters a proof. |
| INV-K7 | finality | I-0 | I-0 | `test:two_messages_one_leaf_is_slashable`, `test:ed25519_only_equivocation_evidence_is_rejected` | Whoever signs two messages with one key at one leaf is slashed. |
| INV-P1 | stamp | I-0 | I-0 | `test:stamped_block_without_b_lock_is_invalid`, `test:provisional_block_cannot_carry_stamped_tx` | A stamped block without its lane B lock is invalid. |
| INV-P2 | stamp | I-0 | I-0 | `test:frame_over_half_of_raw_is_rejected` | A frame never exceeds half of the raw bytes it replaces. |
| INV-P3 | stamp | I-0 | I-0 | `test:agg_off_accepts_only_full_and_session`, `test:agg_on_requires_recorded_gate` | While `AggMode` is off every transaction is in the full-signature or the session form. |
| INV-S1 | registry | I-0 | I-0 | `test:protocol_decision_cannot_disable_two_account_families`, `test:hash_rows_only_disabled_by_canary` | A protocol decision cannot close more than one account family at once, and the hash rows close only by a canary. |
| INV-S2 | registry | I-0 | I-0 | `test:no_source_can_disable_the_finality_domain` | The finality domains (`LDF_PAIR_SEAL`, `LDF_SUCCESSION_SEAL`) cannot be closed. |
