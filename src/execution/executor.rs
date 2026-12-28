//! Convenience: exposed for CLI, RPC, SDK, and multi-VM runtime callers.

use crate::aggregation::fees::ClaimSettlement;
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::chain_config::{privacy_transfers_enabled, relay_requests_enabled};
use crate::core::transaction::{Transaction, TransactionType};
use crate::error::{BudlumError, BudlumResult};
use crate::execution::zkvm::{ZkVmExecutor, DEFAULT_CONTRACT_GAS_LIMIT};
use bincode::Options;
use serde_json;

/// Consensus accepts a Merkle receipt proof, not an unbounded byte stream.
/// A valid path needs only a leaf, an index, a length and at most 64 sibling
/// hashes; the bound leaves room for framing while preventing a length prefix
/// from allocating attacker-sized memory during block execution.
const MAX_RELAYER_RESULT_PROOF_BYTES: u64 = 4 * 1024;
/// How far before the including block a grant may be dated. A wider window would let a grant
/// slip under an encryption policy that was deprecated since.
const MAX_GRANT_BACKDATE_BLOCKS: u64 = 64;

pub struct Executor;

/// The only execution-proof backend this path accepts.
///
/// It is matched exactly, and the comparison lives here so the name has one
/// home. The string arrives inside the transaction envelope
/// (`ProofEnvelope.backend`), so a substring test is not an allow-list: any
/// name that merely mentions Plonky3 - `"Plonky3-nightly"`,
/// `"Plonky3 with a local patch"` - used to be accepted, and what the gate
/// guards is only checked structurally downstream.
///
/// The value is not a label this node invented: it is the id the proof library
/// compares against before it decodes anything
/// (`bud_proof::plonky3_prover`, `"Plonky3-Keccak-Goldilocks"`). The exact match
/// was briefly `"Plonky3"`, which is a name no prover emits, and the result was a
/// path that could not be satisfied from either side - an envelope the verifier
/// would have opened was refused in the mempool, and an envelope shaped for the
/// mempool's word was refused by the verifier. Both gates now read this
/// constant: `ProofVerifier::validate_envelope_structure` refuses any other
/// backend, so the two cannot drift into two different acceptances again.
///
/// The gate is deliberately the same on every network (`_chain_id` is
/// unread): an unproven execution is as worthless on devnet as on mainnet.
pub const AI_EXECUTION_BACKEND_PLONKY3: &str = "Plonky3-Keccak-Goldilocks";

fn ai_execution_backend_allowed(_chain_id: u64, backend: &str) -> bool {
    backend == AI_EXECUTION_BACKEND_PLONKY3
}

/// Checks registered `dims` against the MLP shape limits.
/// It reads only the `dims` slice and allocates nothing.
fn check_ai_exec_dims(dims: &[u16]) -> Result<(), String> {
    use crate::ai::execution::{MAX_MLP_LAYERS, MAX_MLP_WIDTH};
    if dims.len() < 2 || dims.len() > MAX_MLP_LAYERS + 1 {
        return Err(format!(
            "dims length must be 2..={} (got {})",
            MAX_MLP_LAYERS + 1,
            dims.len()
        ));
    }
    for &d in dims {
        if d == 0 || d as usize > MAX_MLP_WIDTH {
            return Err(format!("layer dim {d} out of 1..={MAX_MLP_WIDTH}"));
        }
    }
    Ok(())
}

/// The refusal a closed privacy door returns.
///
/// Testnet gets its own code so an operator reading a rejected block can tell
/// "this network is not launched yet" from "this network launched with the
/// feature off". Every other closed id keeps the historical mainnet code and
/// message, so nothing that already matched on them has to change.
fn privacy_closed_refusal(chain_id: u64, mainnet_message: &'static str) -> BudlumError {
    if chain_id
        == crate::core::chain_config::Network::Testnet
            .chain_id()
            .value()
    {
        BudlumError::validation(
            "privacy_testnet_closed",
            "privacy transfers are gated off for this network profile",
        )
    } else {
        BudlumError::validation("privacy_mainnet_disabled", mainnet_message)
    }
}

/// The door a private transfer meets when it carries no zero-knowledge bundle.
///
/// The bundle is optional on the wire for transfers built before it was part
/// of the transaction, but a chain where privacy transfers are enabled must
/// never settle one: without it there is no ownership proof, no value
/// conservation proof and no nullifier freshness proof, and the nullifier and
/// output lists alone let a spender mint any amount. The refusal has its own
/// code so an operator can tell "the wallet sent an old transfer" from "the
/// proof itself was wrong", and so the tests can pin the door rather than the
/// proof backend behind it.
fn no_proof_bundle_refusal() -> BudlumError {
    BudlumError::validation(
        "private_transfer_no_proof_bundle",
        "private transfer carries no zero-knowledge proof bundle; without it \
         neither ownership, value conservation nor nullifier freshness can be \
         verified",
    )
}

/// Whether the on-chain AI inference layer may execute on this chain.
/// Public networks remain closed until the lottery and commit-reveal
/// mechanisms are wired to execution. Devnet remains available.
const fn ai_layer_enabled(chain_id: u64) -> bool {
    chain_id
        == crate::core::chain_config::Network::Devnet
            .chain_id()
            .value()
}

/// Every transaction door that belongs to the on-chain AI inference layer.
///
/// The Data Market (`AiOfferData` and `AiPurchaseData`) is an open application
/// surface with its own grant, replay and payment rules; it is not gated here.
const fn is_ai_layer_transaction(tx_type: &TransactionType) -> bool {
    match tx_type {
        TransactionType::AiModelRegister(_)
        | TransactionType::AiInferenceRequest(_)
        | TransactionType::AiInferenceResult(_)
        | TransactionType::AiFeeReclaim(_)
        | TransactionType::AiModelDeactivate(_)
        | TransactionType::AiModelReactivate(_)
        | TransactionType::AiRequestCancel(_)
        | TransactionType::AiDisputeSlash { .. }
        | TransactionType::AiAgentPayment(_)
        | TransactionType::AiAgentPaymentRelease(_)
        | TransactionType::AiAgentPaymentReclaim(_)
        | TransactionType::AiAttachExecutionProof { .. }
        | TransactionType::AiOperatorBond
        | TransactionType::AiOperatorUnbond
        | TransactionType::AiOperatorWithdraw => true,
        TransactionType::RoleBond { role }
        | TransactionType::RoleUnbond { role }
        | TransactionType::RoleWithdraw { role } => matches!(
            crate::registry::role::RoleId(*role),
            crate::registry::role::roles::AI_VERIFIER | crate::registry::role::roles::AI_OPERATOR
        ),
        _ => false,
    }
}

/// The doors that only settle state the layer already holds.
///
/// Closing a layer's entry must not close its exit. Bonds and escrows taken
/// before this boundary was installed are legitimate existing state, and these
/// seven doors are the only way that
/// state is settled. Refusing them does not close a feature, it
/// confiscates a balance - the bug `begin_unbonding` ("left the remaining bond
/// locked for good") and the `Unstake` handler ("a 100% confiscation") already
/// name. `AiAgentPaymentRelease` is here for the same reason: it pays the
/// recipient for work already delivered, so blocking it strands the escrow.
/// `AiDisputeSlash` settles an existing bond too, and it is only valid inside
/// `DISPUTE_WINDOW_BLOCKS`: refusing it for that window lets the window expire,
/// after which the equivocator withdraws unslashed through the open exit.
///
/// Each door keeps its own authorisation, shape and deadline checks; this
/// exemption only removes the chain-id refusal. New value cannot enter,
/// because `AiOperatorBond`, `AiInferenceRequest` and `AiAgentPayment` stay
/// closed. `a_bond_taken_before_the_closure_can_still_leave_testnet` is proof.
const fn is_ai_layer_exit(tx_type: &TransactionType) -> bool {
    match tx_type {
        TransactionType::AiOperatorUnbond
        | TransactionType::AiOperatorWithdraw
        | TransactionType::AiFeeReclaim(_)
        | TransactionType::AiRequestCancel(_)
        | TransactionType::AiAgentPaymentReclaim(_)
        | TransactionType::AiAgentPaymentRelease(_)
        | TransactionType::AiDisputeSlash { .. } => true,
        TransactionType::RoleUnbond { role } | TransactionType::RoleWithdraw { role } => matches!(
            crate::registry::role::RoleId(*role),
            crate::registry::role::roles::AI_VERIFIER | crate::registry::role::roles::AI_OPERATOR
        ),
        _ => false,
    }
}

fn check_ai_layer(chain_id: u64) -> BudlumResult<()> {
    if ai_layer_enabled(chain_id) {
        Ok(())
    } else {
        Err(BudlumError::validation(
            "ai_layer_testnet_closed",
            "the on-chain AI inference layer is closed on this chain until proof binding, escrow accounting, verifier authority and registry-root checks are complete and the VL-1 lottery, commit-reveal and integer ranking are wired",
        ))
    }
}

/// One network boundary for execution, mempool admission and RPC precheck.
/// Entry is closed before an account, fee, note, grant or escrow can change;
/// settlement of pre-existing AI bonds and escrows remains available.
pub(crate) fn check_transaction_features(
    chain_id: u64,
    tx_type: &TransactionType,
) -> BudlumResult<()> {
    if matches!(
        tx_type,
        TransactionType::PrivateTransferSubmit(_) | TransactionType::PrivacyNoteInsert(_)
    ) && !privacy_transfers_enabled(chain_id)
    {
        return Err(privacy_closed_refusal(
            chain_id,
            "private transfers are disabled on mainnet until full proof verification is wired",
        ));
    }
    if is_ai_layer_transaction(tx_type) && !is_ai_layer_exit(tx_type) {
        check_ai_layer(chain_id)?;
    }
    // A relay request pays its fee when it is taken, names no deadline and is
    // answered by a relayer or by nobody. No relayer of this build carries
    // one: no adapter is bound and the EVM leg refuses at broadcast.
    if matches!(tx_type, TransactionType::UniversalRelay(_)) && !relay_requests_enabled(chain_id) {
        return Err(BudlumError::validation(
            "relay_request_closed",
            "relay requests to another chain are closed on this chain until a relayer carries them",
        ));
    }
    Ok(())
}

impl Executor {
    /// The refusal code of a content write. A reference the object registry
    /// does not back is `bns_content_unknown`; a name the signer may not
    /// write is `refused`.
    fn bns_content_refusal(error: crate::bns::BnsBudError, refused: &'static str) -> BudlumError {
        use crate::bns::BnsBudError;
        let code = match error {
            BnsBudError::UnknownObject
            | BnsBudError::ContentIdMismatch
            | BnsBudError::InvalidContentRef(_) => "bns_content_unknown",
            _ => refused,
        };
        BudlumError::validation(code, error.to_string())
    }

    /// The B.U.D. grant row a data-market AI read stands on must still be
    /// live: revoking the row, or letting it end, closes the AI read on every
    /// path a request can take, the contract call and the direct transaction
    /// alike. A request that reads no data asset passes.
    fn require_live_bud_row(
        state: &AccountState,
        access_grant: Option<&crate::data_market::GrantId>,
    ) -> BudlumResult<()> {
        let Some(grant_id) = access_grant else {
            return Ok(());
        };
        let row_live = state
            .marketplace
            .access_grants
            .get(grant_id)
            .is_some_and(|g| {
                state
                    .bud
                    .active_grant(&g.bud_grant_tag, state.epoch_index)
                    .is_some()
            });
        if row_live {
            Ok(())
        } else {
            Err(BudlumError::validation(
                "ai_data_access_denied",
                "the B.U.D. grant row behind this access is not live",
            ))
        }
    }

    /// Lock what a crowded table asks for a new row, beside the fee.
    fn lock_crowded_row(
        state: &mut AccountState,
        tx: &Transaction,
        row: &str,
        deposit: u64,
    ) -> Result<(), BudlumError> {
        state
            .lock_crowded_row(row, &tx.from, tx.fee, deposit)
            .map_err(|e| BudlumError::validation("crowded_table_deposit", e))
    }

    fn checked_next_nonce(nonce: u64) -> BudlumResult<u64> {
        nonce.checked_add(1).ok_or_else(|| {
            BudlumError::validation(
                "nonce_exhausted",
                "transaction sender has exhausted the nonce space",
            )
        })
    }

    /// Active bond floor for `validator` on `chain_id`, honoring both HCLE
    /// seat registration and `ValidatorClass::Full` directory records alongside
    /// any governance-raised registry `min_stake`.
    fn validator_active_floor(state: &AccountState, validator: &Address, chain_id: u64) -> u64 {
        let is_full_seat = state
            .get_validator(validator)
            .is_some_and(|v| v.hcle.is_some())
            || state
                .validator_directory
                .get(validator)
                .is_some_and(|record| record.class.holds_seat());
        if is_full_seat {
            state.full_validator_stake_floor(chain_id)
        } else {
            state.validator_stake_floor(chain_id)
        }
    }

    /// Validator's own slashable bond (aggregate stake minus delegated stake).
    fn validator_self_bond(state: &AccountState, validator: &Address) -> u64 {
        let aggregate = state.get_validator(validator).map_or(0, |v| v.stake);
        aggregate.saturating_sub(state.registry.delegated_stake(validator))
    }

    /// Enforce both aggregate and self-bond floors after any stake or delegation
    /// exit on `validator`, clamping snapshotted vote weight on active proposals
    /// and mirroring the post-exit stake into the permissionless registry.
    fn enforce_validator_exit_floor(
        state: &mut AccountState,
        validator: &Address,
        chain_id: u64,
    ) -> u64 {
        let floor = Self::validator_active_floor(state, validator, chain_id);
        let self_bond = Self::validator_self_bond(state, validator);
        if let Some(entry) = state.get_validator_mut(validator) {
            if entry.stake == 0 || entry.stake < floor || self_bond < floor {
                entry.active = false;
            }
        }

        state.trim_ballots_to_seat(validator);
        state.sync_validator_registration_with_floor(validator, floor);
        floor
    }

    /// Apply one transaction's state effect. Admission control is NOT here:
    /// `validate_transaction` has already run over this transaction at the
    /// ingest gate, including the `tx.nonce == account.nonce` check - the
    /// per-arm nonce bump is `saturating_add(1)`, not a re-validation. Any
    /// new caller that bypasses the gate owns the nonce invariant (
    /// stated in full at `Blockchain::apply_block_effects`).
    pub fn apply_transaction(state: &mut AccountState, tx: &Transaction) -> Result<(), String> {
        Self::apply_transaction_checked(state, tx).map_err(|e| e.message().to_string())
    }

    /// Execute the door entries the heir sync just passed, in ledger order
    /// (`BUDLUM.md`, "Finality"). Each is a whole transaction with its own full
    /// signature, checked as at the ingest gate; one that does not decode,
    /// verify or apply is void and leaves no trace, and the next runs. The
    /// chain cannot skip a door entry: the sync that passes it executes it.
    pub(crate) fn execute_door_entries(state: &mut AccountState) {
        let queue = std::mem::take(&mut state.settlement.ldf.succession.door_queue);
        for bytes in queue {
            let Ok(tx) = bincode::deserialize::<Transaction>(&bytes) else {
                continue;
            };
            if !crate::consensus::ldf::succession::door_admits(&tx)
                || !tx.verify_in(&state.scheme_registry)
                || state.validate_transaction(&tx).is_err()
            {
                continue;
            }
            let mut next = state.clone();
            if Self::apply_transaction_checked(&mut next, &tx).is_ok() {
                *state = next;
            }
        }
    }

    /// Splits an escrowed AI request fee among the agreeing verifiers.
    /// The first `remainder` verifiers receive one extra unit.
    fn pay_agreeing_verifiers(
        state: &mut AccountState,
        max_fee: u64,
        verifiers: &[Address],
    ) -> BudlumResult<()> {
        let Some(count) = u64::try_from(verifiers.len()).ok().filter(|c| *c > 0) else {
            return Ok(());
        };
        let reward_per_verifier = max_fee / count;
        let remainder = max_fee % count;
        // A later recipient can overflow after an earlier one has been paid.
        // Aggregate duplicates and check every resulting balance before any
        // write, so a refused transaction changes no account.
        let mut payouts = std::collections::BTreeMap::<Address, u64>::new();
        for (i, verifier_addr) in verifiers.iter().enumerate() {
            let extra = u64::from((i as u64) < remainder);
            let reward = reward_per_verifier.checked_add(extra).ok_or_else(|| {
                BudlumError::validation("balance_overflow", "AI verifier reward overflow")
            })?;
            let total = payouts.entry(*verifier_addr).or_default();
            *total = total.checked_add(reward).ok_or_else(|| {
                BudlumError::validation("balance_overflow", "AI verifier reward overflow")
            })?;
        }
        for (verifier_addr, reward) in &payouts {
            state
                .get_balance(verifier_addr)
                .checked_add(*reward)
                .ok_or_else(|| {
                    BudlumError::validation("balance_overflow", "AI verifier reward overflow")
                })?;
        }
        for (verifier_addr, reward) in payouts {
            state
                .try_add_balance(&verifier_addr, reward)
                .map_err(|error| BudlumError::validation("balance_overflow", error))?;
        }
        Ok(())
    }

    /// Refuse a block whose `ContractCall`s exceed the contract gas budget.
    ///
    /// Counted before anything executes, at what each call may spend, so the
    /// refusal costs no execution. See
    /// [`crate::execution::zkvm::MAX_BLOCK_CONTRACT_GAS`] for the number.
    pub(crate) fn check_block_contract_gas(transactions: &[Transaction]) -> BudlumResult<()> {
        Self::check_contract_gas(transactions.iter().fold(0u64, |asked, tx| {
            asked.saturating_add(Self::contract_gas_asked(tx))
        }))
    }

    /// The contract gas `tx` may spend: the per-call limit of the VM, or the
    /// limit a UEL envelope names when that is higher. The engine meters every
    /// envelope as a block of its own, so its limit counts only here: at the
    /// VM's limit a block of sixty EVM envelopes asked for thirty times the
    /// block's budget and was accepted.
    pub(crate) fn contract_gas_asked(tx: &Transaction) -> u64 {
        if tx.tx_type != TransactionType::ContractCall {
            return 0;
        }
        // A payload that does not decode is refused by the executor before it
        // spends anything.
        crate::execution::coordinator::UelTx::decode(&tx.data)
            .map_or(DEFAULT_CONTRACT_GAS_LIMIT, |uel| {
                uel.gas_limit_bgu.max(DEFAULT_CONTRACT_GAS_LIMIT)
            })
    }

    /// The same budget, for a producer adding up calls as it packs a block.
    pub fn check_contract_gas(asked: u64) -> BudlumResult<()> {
        if asked > crate::execution::zkvm::MAX_BLOCK_CONTRACT_GAS {
            return Err(BudlumError::validation(
                "block_contract_gas_exceeded",
                format!(
                    "block asks {asked} contract gas; the block budget is {}",
                    crate::execution::zkvm::MAX_BLOCK_CONTRACT_GAS
                ),
            ));
        }
        Ok(())
    }

    /// Apply one transaction to `state`.
    ///
    /// This does not compare `tx.nonce` with the account nonce; it
    /// only advances the nonce. The caller must have run
    /// `AccountState::validate_transaction` first (block validation, the
    /// mempool and the producer do). Replaying stored blocks is safe only
    /// because they were validated when they were accepted.
    ///
    /// On `Err` the state may be partly changed. A caller that keeps going
    /// must work on a copy it can drop.
    pub fn apply_transaction_checked(
        state: &mut AccountState,
        tx: &Transaction,
    ) -> BudlumResult<()> {
        Self::apply_transaction_in(state, tx, false)
    }

    /// [`Self::apply_transaction_checked`], for a block whose witness may be
    /// `pruned`: one this node pruned itself, or one a finality certificate
    /// covers. Custody answers without their proofs then replay as the
    /// validators that finalized them checked them.
    pub(crate) fn apply_transaction_in(
        state: &mut AccountState,
        tx: &Transaction,
        pruned: bool,
    ) -> BudlumResult<()> {
        let stripped = pruned && tx.custody_proofs.is_empty();
        if !stripped && !tx.custody_proofs_are_bound() {
            return Err(BudlumError::validation(
                "custody_proofs_missing",
                "the witness does not carry the custody proofs the body commits to",
            ));
        }
        let accounts = state.accounts.len();
        let price = state.opening_fee(1);
        // A priority fee can open the producer's own account. That is the
        // producer's, not a thing the sender asked for.
        let unopened_producer = state
            .current_block_producer
            .filter(|producer| !state.accounts.contains_key(producer) && *producer != tx.to);
        Self::run_transaction(state, tx, stripped)?;
        // Whatever door opened them: on a large chain each new account is
        // paid for by the fee that covers no more than the base fee without.
        let for_producer =
            unopened_producer.is_some_and(|producer| state.accounts.contains_key(&producer));
        let opened = (state.accounts.len().saturating_sub(accounts) as u64)
            .saturating_sub(u64::from(for_producer));
        if price > 0 && opened > 0 && !tx.relays_the_heir() {
            let due = price.saturating_mul(opened).saturating_add(state.base_fee);
            if tx.fee < due {
                return Err(BudlumError::validation(
                    "account_opening_fee",
                    format!("the transaction opens {opened} accounts, which takes a fee of {due}"),
                ));
            }
        }
        Ok(())
    }

    fn run_transaction(
        state: &mut AccountState,
        tx: &Transaction,
        stripped: bool,
    ) -> BudlumResult<()> {
        check_transaction_features(tx.chain_id, &tx.tx_type)?;

        // The zero address is not a sender: only the canonical genesis
        // transaction may originate from it, and it is rejected everywhere
        // but the genesis block by `validate_and_add_block`. Accepting any
        // zero-address sender here would let an attacker fill blocks with
        // free, unsigned, fee-free transactions.
        if tx.from == Address::zero() {
            if tx.verify_in(&state.scheme_registry) {
                return Ok(());
            }
            return Err(BudlumError::validation(
                "zero_address_sender_forbidden",
                "the zero address cannot originate transactions outside the canonical genesis transaction",
            ));
        }
        if state.burn_reserve_address == Some(tx.from) {
            return Err(BudlumError::validation(
                "burn_reserve_locked",
                "Burn reserve is schedule-controlled and cannot originate transactions",
            ));
        }
        if state.auth_program_hash(&tx.from).is_some()
            && (tx.auth_claim.is_none() || !tx.claimed_shape_is_canonical())
        {
            return Err(BudlumError::validation(
                "program_account_requires_auth_claim",
                "Program account requires a canonical aggregated authorization claim",
            ));
        }
        // Every arm increments the sender nonce. Refuse exhaustion before any
        // arm can debit funds, touch a registry or escrow value.
        Self::checked_next_nonce(state.get_nonce(&tx.from))?;

        // A policy-signed transaction is checked against the sender's policy
        // and spends its device leaves here, in the same copy of the state as
        // the nonce: the policy opens on the account's first transaction, the
        // device counters move past their leaves and a session pays from its
        // budget. Every leg is checked again here, so no admission path can
        // leave a witness unchecked.
        let mut policy_authority = None;
        let mut session_charge = None;
        if tx.auth_claim.is_none()
            && tx.signature_version == crate::core::transaction::SIGNATURE_VERSION_V10
        {
            let schemes = state.scheme_registry.clone();
            let height = state.current_block_height;
            let restrict = state.quantum_alarm_restricts();
            let authorized = tx
                .authorize_policy(&mut state.auth_policies, &schemes, height, restrict)
                .map_err(|e| BudlumError::validation("auth_policy", e))?;
            if let crate::account_abstraction::auth_policy::Authority::Policy {
                session: Some(id),
                ..
            } = authorized.authority
            {
                session_charge = Some((id, authorized.spend, state.get_balance(&tx.from)));
            }
            policy_authority = Some(authorized.authority);
        }

        match tx.tx_type {
            TransactionType::Unstake => {
                if tx.amount == 0 {
                    return Err(BudlumError::validation(
                        "unstake_amount_zero",
                        "Unstake amount cannot be 0",
                    ));
                }
                if tx.fee == 0 {
                    return Err(BudlumError::validation(
                        "unstake_fee_zero",
                        "Unstake fee cannot be 0 (consensus cost-floor)",
                    ));
                }
            }
            TransactionType::Vote if tx.fee == 0 => {
                return Err(BudlumError::validation(
                    "vote_fee_zero",
                    "Vote fee cannot be 0 (consensus cost-floor)",
                ));
            }
            _ => {}
        }

        // The shared feature boundary ran before any account or cost probe.
        // These cheap shape checks and the spendable-balance gate still run
        // before a transaction-specific arm can mutate state.
        // A proof-carrying transaction: its proofs are checked, and the facts
        // they establish recorded, before the action reads them.
        crate::settlement::binding_proof::apply_attachments(state, tx)
            .map_err(|e| BudlumError::validation("proof_attachment", e))?;
        let total_cost = tx.checked_liquid_cost().ok_or_else(|| {
            BudlumError::validation(
                "amount_fee_overflow",
                "Transaction amount + fee overflows u64",
            )
        })?;

        // Transfer, stake and delegation retain their more specific arm-level
        // error codes below. Every other sender pays from spendable balance;
        // no raw-balance gate may admit vesting-locked funds.
        if !matches!(
            &tx.tx_type,
            TransactionType::Transfer
                | TransactionType::Stake
                | TransactionType::Delegate { .. }
                | TransactionType::AiOperatorWithdraw
        ) && state.spendable_balance(&tx.from) < total_cost
        {
            return Err(BudlumError::validation(
                "vesting_locked",
                format!(
                    "Transaction cost exceeds spendable balance (vesting-locked funds cannot be spent): need {total_cost}"
                ),
            ));
        }

        match &tx.tx_type {
            TransactionType::Transfer => {
                let spendable = state.spendable_balance(&tx.from);
                if total_cost > spendable {
                    return Err(BudlumError::validation(
                        "vesting_locked",
                        format!(
                            "Transfer exceeds spendable balance: have {spendable}, need {total_cost}"
                        ),
                    ));
                }
                // Preflight the credit before the sender debit and nonce
                // increment so direct execution cannot leave a partial transfer.
                state.get_balance(&tx.to).checked_add(tx.amount).ok_or_else(|| {
                    BudlumError::validation(
                        "balance_overflow",
                        "Receiver balance overflow: transfer would exceed u64::MAX",
                    )
                })?;
                let sender = state.get_or_create(&tx.from);
                // Checked arithmetic for critical
                // Balance paths. Sender sub is safe (balance check above),
                // But receiver add must not silently cap at u64::MAX.
                sender.balance = sender.balance.checked_sub(total_cost).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;

                let receiver = state.get_or_create(&tx.to);
                receiver.balance = receiver.balance.checked_add(tx.amount).ok_or_else(|| {
                    BudlumError::validation(
                        "balance_overflow",
                        "Receiver balance overflow: transfer would exceed u64::MAX",
                    )
                })?;
            }
            TransactionType::Stake => {
                // A slashed validator's bond was cut by the report that
                // slashed it, and the permissionless registry refuses to
                // grow a `Slashed` entry back (`upsert_stake` only lets it
                // shrink). Letting the ledger half top the stake up would
                // split the two views again and hand the offender its
                // penalty back, so the top-up is refused outright - before
                // any balance movement.
                if state
                    .get_validator(&tx.from)
                    .is_some_and(|validator| validator.slashed)
                {
                    return Err(BudlumError::validation(
                        "validator_slashed",
                        "Slashed validators cannot add stake",
                    ));
                }
                // Vesting gate: staking moves value
                // out of the account exactly like a transfer; the locked
                // team-vesting portion is not spendable. Read before the
                // mutable borrow of get_or_create (E0502, same ordering as
                // AiInferenceRequest below).
                if state.spendable_balance(&tx.from) < total_cost {
                    return Err(BudlumError::validation(
                        "stake_vesting_locked",
                        format!(
                            "Stake exceeds spendable balance (vesting-locked funds cannot be staked): need {total_cost}"
                        ),
                    ));
                }
                let stake_amount = tx.amount;
                if let Some(existing) = state.get_validator(&tx.from) {
                    existing.stake.checked_add(stake_amount).ok_or_else(|| {
                        BudlumError::validation("stake_overflow", "stake overflow")
                    })?;
                }
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(total_cost).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;

                let delegated_stake = state.registry.delegated_stake(&tx.from);
                // The floor every exit path enforces. A bond without
                // delegations used to be held to the network constant alone,
                // so a voted `min_stake` stopped applying to it: one more
                // unit staked put a validator below the voted floor back in
                // the active set.
                let min_stake = Self::validator_active_floor(state, &tx.from, tx.chain_id);
                let liveness_suspended = state.liveness.is_suspended(&tx.from);
                let validator = state.get_validator_mut(&tx.from);

                if let Some(v) = validator {
                    v.stake = v.stake.checked_add(stake_amount).ok_or_else(|| {
                        BudlumError::validation("stake_overflow", "stake overflow")
                    })?;
                    let new_self_bond = v.stake.saturating_sub(delegated_stake);
                    // `!v.jailed && !liveness_suspended` is not decoration:
                    // neither a timed jail nor a liveness suspension can
                    // be lifted silently by a 1-unit stake top-up. Likewise,
                    // delegated stake cannot shield a sub-floor self-bond.
                    v.active = v.stake >= min_stake
                        && new_self_bond >= min_stake
                        && v.is_consensus_ready()
                        && !v.jailed
                        && !liveness_suspended;
                    if !v.active {
                        tracing::warn!(
                            validator = %tx.from,
                            missing_keys = ?v.missing_consensus_keys(),
                            "validator stake updated but validator remains bonded/inactive until consensus keys are complete"
                        );
                    }
                } else {
                    // User-approved decision: staking may succeed before the
                    // Validator finishes its key ceremony, but such validators
                    // Must remain bonded/inactive and must not enter quorum.
                    // The floor-aware add keeps a below-floor bond out of the
                    // registry; plain `add_validator` auto-registers.
                    state.add_validator_with_floor(tx.from, stake_amount, min_stake);
                    if let Some(v) = state.get_validator_mut(&tx.from) {
                        v.active = v.stake >= min_stake
                            && v.is_consensus_ready()
                            && !v.jailed
                            && !liveness_suspended;
                        if !v.active {
                            tracing::warn!(
                                validator = %tx.from,
                                missing_keys = ?v.missing_consensus_keys(),
                                "new validator bonded but inactive until consensus keys are complete"
                            );
                        }
                    }
                }
                state.sync_validator_registration_with_floor(&tx.from, min_stake);
                // A top-up that stays below a floor raised since the seat was
                // taken ends the seat: its stake leaves the governance total,
                // and so do the ballots it cast.
                state.trim_ballots_to_seat(&tx.from);
            }
            TransactionType::Delegate { validator } => {
                if tx.amount == 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "delegation_shape",
                        "Delegation requires a positive amount, zero recipient, and empty data",
                    ));
                }
                let spendable = state.spendable_balance(&tx.from);
                if spendable < total_cost {
                    return Err(BudlumError::validation(
                        "delegation_vesting_locked",
                        format!("Delegation exceeds spendable balance: have {spendable}, need {total_cost}"),
                    ));
                }
                let delegation_floor =
                    Self::validator_active_floor(state, validator, tx.chain_id);
                if state.get_validator(validator).is_some()
                    && Self::validator_self_bond(state, validator) < delegation_floor
                {
                    return Err(BudlumError::validation(
                        "delegation_failed",
                        "validator self bond is below the network delegation floor",
                    ));
                }
                state
                    .delegate_to_validator(&tx.from, validator, tx.amount)
                    .map_err(|error| BudlumError::validation("delegation_failed", error))?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "delegation fee underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::Undelegate { validator } => {
                if tx.amount == 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "delegation_unbond_shape",
                        "Delegation unbond requires a positive amount, zero recipient, and empty data",
                    ));
                }
                state
                    .begin_delegation_unbonding(&tx.from, validator, tx.amount)
                    .map_err(|error| BudlumError::validation("delegation_unbond_failed", error))?;
                Self::enforce_validator_exit_floor(state, validator, tx.chain_id);
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "delegation unbond fee underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::WithdrawDelegation { validator } => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "delegation_withdraw_shape",
                        "Delegation withdrawal requires zero amount, recipient, and data",
                    ));
                }
                let withdrawn =
                    state
                        .withdraw_delegation(&tx.from, validator)
                        .map_err(|error| {
                            BudlumError::validation("delegation_withdraw_failed", error)
                        })?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation(
                        "balance_underflow",
                        "delegation withdrawal fee underflow",
                    )
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
                tracing::info!(delegator = %tx.from, validator = %validator, amount = withdrawn, "delegation withdrawn");
            }
            TransactionType::SetValidatorCommission { commission_ppm } => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "validator_commission_shape",
                        "Validator commission requires zero amount, recipient, and data",
                    ));
                }
                state
                    .set_validator_commission(&tx.from, *commission_ppm)
                    .map_err(|error| {
                        BudlumError::validation("validator_commission_failed", error)
                    })?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation(
                        "balance_underflow",
                        "validator commission fee underflow",
                    )
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::Redelegate {
                from_validator,
                to_validator,
            } => {
                if tx.amount == 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "redelegation_shape",
                        "Redelegation requires a positive amount, zero recipient, and empty data",
                    ));
                }
                let target_floor =
                    Self::validator_active_floor(state, to_validator, tx.chain_id);
                if state.get_validator(to_validator).is_some()
                    && Self::validator_self_bond(state, to_validator) < target_floor
                {
                    return Err(BudlumError::validation(
                        "redelegation_failed",
                        "target validator self bond is below the network delegation floor",
                    ));
                }
                state
                    .redelegate_to_validator(&tx.from, from_validator, to_validator, tx.amount)
                    .map_err(|error| BudlumError::validation("redelegation_failed", error))?;
                Self::enforce_validator_exit_floor(state, from_validator, tx.chain_id);
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "redelegation fee underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
                tracing::info!(delegator = %tx.from, from = %from_validator, to = %to_validator, amount = tx.amount, "delegation moved");
            }
            TransactionType::ClaimRewards { validator } => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "claim_rewards_shape",
                        "Claiming rewards requires zero amount, recipient, and data",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "insufficient_balance_for_fee",
                        "insufficient balance for the reward claim fee",
                    ));
                }
                let claimed = state
                    .claim_delegator_rewards(&tx.from, validator)
                    .map_err(|error| BudlumError::validation("claim_rewards_failed", error))?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "reward claim fee underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
                tracing::info!(delegator = %tx.from, validator = %validator, amount = claimed, "delegation reward claimed");
            }
            TransactionType::RegisterConsensusKeys(registration) => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "consensus_key_registration_shape",
                        "Consensus key registration requires zero amount/recipient and empty data",
                    ));
                }
                registration
                    .validate(tx.from, tx.chain_id)
                    .map_err(|error| BudlumError::validation("invalid_consensus_keys", error))?;
                if !crate::security::alarm_effects::registration_open(
                    state.settlement.quantum.alarm(),
                    crate::crypto::scheme::SchemeId::BLS12381_MINSIG,
                ) {
                    return Err(BudlumError::validation(
                        "consensus_key_registration_alarm",
                        "the quantum alarm takes no new classical consensus key",
                    ));
                }
                state
                    .check_lane_a_key(&tx.from, tx.chain_id, &registration.lane_key)
                    .map_err(|error| BudlumError::validation("lane_key_refused", error))?;

                let delegated_stake = state.registry.delegated_stake(&tx.from);
                // The same floor as the stake door above.
                let min_stake = Self::validator_active_floor(state, &tx.from, tx.chain_id);
                let liveness_suspended = state.liveness.is_suspended(&tx.from);
                let epoch = state.epoch_index;
                let not_bonded = || {
                    BudlumError::validation(
                        "validator_not_bonded",
                        "Stake must be bonded before consensus keys are registered",
                    )
                };
                let validator = state.get_validator(&tx.from).ok_or_else(not_bonded)?;
                if validator.active {
                    return Err(BudlumError::validation(
                        "active_validator_key_rotation_forbidden",
                        "Active validator keys cannot change mid-epoch; unbond before replacement",
                    ));
                }
                // The lane A HCLE anchor is scheduled like a `RegisterHcle`:
                // it activates three epoch boundaries later. It is checked
                // before any key moves, so a refusal leaves the validator as
                // it was.
                let mut hcle = validator.hcle.clone().unwrap_or_default();
                hcle.register(
                    tx.from.0,
                    registration.hcle_commitment,
                    registration.hcle_length,
                    epoch,
                )
                .map_err(|e| {
                    BudlumError::validation("hcle_registration_refused", format!("{e:?}"))
                })?;
                crate::consensus::ldf::lane_tx::may_replace_bls_key(
                    state,
                    &tx.from,
                    &registration.bls_public_key,
                )
                .map_err(|error| BudlumError::validation("bls_key_refused", error))?;
                crate::consensus::ldf::lane_tx::replace_lane_a_key(
                    state,
                    &tx.from,
                    &registration.lane_key,
                )
                .map_err(|error| BudlumError::validation("lane_key_refused", error))?;
                crate::consensus::ldf::lane_tx::keep_replaced_bls_key(
                    state,
                    &tx.from,
                    &registration.bls_public_key,
                )
                .map_err(|error| BudlumError::validation("bls_key_refused", error))?;
                let validator = state
                    .get_validator_mut(&tx.from)
                    .ok_or_else(not_bonded)?;
                validator.hcle = Some(hcle);
                validator.bls_public_key = registration.bls_public_key.clone();
                validator.pop_signature = registration.pop_signature.clone();
                validator.lane_key = registration.lane_key.clone();
                let self_bond = validator.stake.saturating_sub(delegated_stake);
                // Same slash, jail, suspension, and self-bond rule as the
                // stake paths: registering consensus keys cannot lift a penalty
                // or shield a sub-floor self-bond behind delegated stake. The
                // jail of a slashed validator ends; the slash does not.
                validator.active = validator.stake >= min_stake
                    && self_bond >= min_stake
                    && validator.is_consensus_ready()
                    && validator.verify_pop_is_valid(tx.chain_id)
                    && !validator.slashed
                    && !validator.jailed
                    && !liveness_suspended;
                crate::consensus::ldf::lane_tx::release_unbonded_lane_a_key(
                    state,
                    &tx.from,
                    &registration.lane_key,
                );

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation(
                        "balance_underflow",
                        "Consensus key registration fee underflow",
                    )
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::AiOperatorBond => {
                let required = state.required_ai_bond(tx.chain_id);
                if tx.amount < required {
                    return Err(BudlumError::validation(
                        "ai_operator_bond_below_floor",
                        format!(
                            "AI inference layer operator bond {} is below network validator floor {}",
                            tx.amount, required
                        ),
                    ));
                }
                if tx.to != Address::zero() {
                    return Err(BudlumError::validation(
                        "ai_operator_bond_shape",
                        "AI inference layer operator bond requires a zero recipient",
                    ));
                }
                let ceiling = crate::ai_inference::effort::EffortTier::from_bond_data(&tx.data)
                    .map_err(|e| BudlumError::validation("ai_operator_bond_shape", e))?;
                if state.spendable_balance(&tx.from) < total_cost {
                    return Err(BudlumError::validation(
                        "ai_operator_bond_vesting_locked",
                        "AI inference layer operator bond exceeds spendable balance",
                    ));
                }
                state
                    .bond_ai_operator(&tx.from, tx.amount, tx.chain_id)
                    .map_err(|e| {
                        BudlumError::validation("ai_operator_bond_failed", e.to_string())
                    })?;
                // The bond carries the deepest tier the machine can serve.
                // Without a declaration the operator serves the baseline, and
                // a request above every declared ceiling is refused.
                if let Some(ceiling) = ceiling {
                    state
                        .ai_registry
                        .declare_effort_ceiling(&tx.from, ceiling)
                        .map_err(|e| BudlumError::validation("ai_operator_bond_failed", e))?;
                }
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation(
                        "balance_underflow",
                        "AI inference layer bond fee underflow",
                    )
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::AiOperatorUnbond => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "ai_operator_unbond_shape",
                        "AI inference layer unbond requires zero amount/recipient and empty data",
                    ));
                }
                let release_epoch = state
                    .begin_ai_operator_unbonding(&tx.from)
                    .map_err(|error| BudlumError::validation("ai_operator_unbond_failed", error))?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation(
                        "balance_underflow",
                        "AI inference layer unbond fee underflow",
                    )
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
                tracing::info!(
                    operator = %tx.from,
                    release_epoch,
                    "AI inference layer operator entered unbonding"
                );
            }
            TransactionType::AiOperatorWithdraw => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "ai_operator_withdraw_shape",
                        "AI inference layer withdrawal requires zero amount/recipient and empty data",
                    ));
                }
                let withdrawn = state
                    .withdraw_ai_operator(&tx.from, tx.fee)
                    .map_err(|error| {
                        BudlumError::validation("ai_operator_withdraw_failed", error)
                    })?;
                tracing::info!(
                    operator = %tx.from,
                    amount = withdrawn,
                    "AI inference layer operator bond withdrawn"
                );
            }
            TransactionType::Unstake => {
                // Only a live jail blocks the exit. `Validator::slashed` is
                // never cleared anywhere in the state machine, so refusing on
                // it turned the configured proportional slash into a 100%
                // confiscation: the un-slashed remainder of the bond could
                // never leave the registry. The remaining stake is still at
                // risk while it unbonds - `AccountState::slash_from_report`
                // cuts the unbonding queue by the same ratio - so the exit
                // cannot unwind the penalty, and `upsert_stake` still refuses
                // to grow a `Slashed` registry entry back.
                let (current_stake, jailed) = state
                    .get_validator(&tx.from)
                    .map(|v| (v.stake, v.jailed && v.jail_until > state.epoch_index))
                    .ok_or_else(|| BudlumError::validation("not_validator", "Not a validator"))?;
                let delegated_stake = state.registry.delegated_stake(&tx.from);
                let self_stake = current_stake.saturating_sub(delegated_stake);
                if jailed {
                    return Err(BudlumError::validation(
                        "validator_jailed",
                        "Jailed validators cannot unstake",
                    ));
                }
                if self_stake < tx.amount {
                    return Err(BudlumError::validation(
                        "insufficient_self_stake",
                        "Insufficient self stake; delegated stake must be undelegated separately",
                    ));
                }

                let new_stake = current_stake
                    .checked_sub(tx.amount)
                    .ok_or_else(|| BudlumError::validation("stake_underflow", "stake underflow"))?;

                if let Some(validator) = state.get_validator_mut(&tx.from) {
                    validator.stake = new_stake;
                }

                // Enforce both aggregate and self-bond floors across HCLE and
                // ValidatorClass::Full directory seats, clamp snapshotted vote
                // weight on open proposals, and sync the reduced bond into the
                // permissionless registry.
                Self::enforce_validator_exit_floor(state, &tx.from, tx.chain_id);

                // The unbonding window is a governance parameter
                // (`RegistryParams::unbonding_epochs`, whitelisted in
                // `GOVERNANCE_PARAMETER_WHITELIST`). Reading the compile-time
                // Constant here made every accepted governance vote a no-op on
                // The only path that actually queues validator stake: the
                // Registry stored the new window, the ledger kept releasing
                // After the hard-coded 7. `PermissionlessRegistry::begin_unbonding`
                // Already reads the parameter, so the two views disagreed.
                let unbonding_epochs = state.registry.params().unbonding_epochs;
                state
                    .unbonding_queue
                    .push(crate::core::account::UnbondingEntry {
                        address: tx.from,
                        amount: tx.amount,
                        release_epoch: state.epoch_index.saturating_add(unbonding_epochs),
                    });

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::Vote => {
                if tx.data.len() > 9 {
                    let required_fee = state.required_governance_proposal_fee(&tx.from);
                    if tx.fee < required_fee {
                        return Err(BudlumError::validation(
                            "governance_proposal_fee_too_low",
                            format!(
                                "Governance proposal fee {} is below escalating requirement {}",
                                tx.fee, required_fee
                            ),
                        ));
                    }
                }
                // A governance vote from a non-validator is refused
                // before the fee and nonce are touched. The callers keep the
                // state of a failed transaction, so a refusal after the
                // debit would leave a half-applied transaction behind.
                //
                // The voter must also be ELIGIBLE, not merely present. A vote
                // carries weight equal to the voter's stake while
                // `get_total_stake()` counts only eligible stake, so a jailed
                // or slashed validator whose stake has left that denominator
                // must not vote: its weight would be measured against a total
                // its own stake is missing from, and a deliberately jailed
                // minority could reach the quorum with less stake than the
                // threshold names.
                //
                // Lane B votes too: a work-lane member votes with its bond,
                // and an address that holds both seats casts both weights.
                let (voter_stake, lane_b_bond) = state.governance_weights_of(&tx.from);
                if tx.to == Address::zero()
                    && tx.data.len() == 9
                    && voter_stake == 0
                    && lane_b_bond == 0
                {
                    return Err(BudlumError::validation(
                        "governance_voter_not_validator",
                        "Only eligible validators and work-lane members can vote in governance",
                    ));
                }

                if tx.to != Address::zero() {
                    if let Some(target) = state.get_validator_mut(&tx.to) {
                        if tx.amount > 0 {
                            target.votes_for = target.votes_for.saturating_add(1);
                        } else {
                            target.votes_against = target.votes_against.saturating_add(1);
                        }
                    }
                } else if !tx.data.is_empty() && tx.data.len() >= 9 {
                    if tx.data.len() == 9 {
                        let vote_for = tx.data.first().copied().unwrap_or(0) != 0;
                        let mut id_bytes = [0u8; 8];
                        if let Some(slice) = tx.data.get(1..9) {
                            id_bytes.copy_from_slice(slice);
                        }
                        let proposal_id = u64::from_le_bytes(id_bytes);

                        let epoch = state.epoch_index;
                        let proposal = state
                            .governance
                            .find_proposal_mut(proposal_id)
                            .ok_or_else(|| {
                                BudlumError::validation(
                                    "governance_proposal_not_found",
                                    "Governance proposal does not exist",
                                )
                            })?;
                        proposal
                            .cast_vote(tx.from, voter_stake, lane_b_bond, vote_for, epoch)
                            .map_err(|e| BudlumError::validation("governance_vote_failed", e))?;
                    } else {
                        let mut duration_bytes = [0u8; 8];
                        if let Some(slice) = tx.data.get(0..8) {
                            duration_bytes.copy_from_slice(slice);
                        }
                        let duration = u64::from_le_bytes(duration_bytes);
                        let payload = tx.data.get(8..).unwrap_or(&[]);
                        let p_type: crate::core::governance::ProposalType =
                            serde_json::from_slice(payload).map_err(|e| {
                                BudlumError::validation(
                                    "governance_proposal_invalid",
                                    e.to_string(),
                                )
                            })?;

                        if let crate::core::governance::ProposalType::SetEncryptionPolicy(policy) =
                            &p_type
                        {
                            // The policy is judged against the chain the
                            // proposal was signed for: mainnet takes only
                            // the post-quantum HPKE suite.
                            policy.validate_for_chain(tx.chain_id).map_err(|e| {
                                BudlumError::validation("governance_proposal_invalid", e)
                            })?;
                        }

                        if voter_stake == 0 {
                            return Err(BudlumError::validation(
                                "governance_proposer_not_validator",
                                "Only active validators can create proposals",
                            ));
                        }

                        // The submitted flat transaction fee already carries
                        // The full escalating proposal price checked above. Do
                        // Not levy a second hidden debit: the fee-only protocol
                        // Must route the charged amount through block settlement.
                        let stakes = state.proposer_stakes(&tx.from);
                        state
                            .governance
                            .open_proposal(tx.from, p_type, state.epoch_index, duration, &stakes)
                            .map_err(|e| {
                                BudlumError::validation("governance_proposal_creation_failed", e)
                            })?;
                    }
                }

                let sender_acc = state.get_or_create(&tx.from);
                sender_acc.balance = sender_acc.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender_acc.nonce = Self::checked_next_nonce(sender_acc.nonce)?;
            }
            TransactionType::ContractCall
                if crate::execution::coordinator::is_uel_tx_payload(&tx.data) =>
            {
                let uel_tx = crate::execution::coordinator::UelTx::decode(&tx.data)
                    .map_err(|e| BudlumError::validation("uel_tx_decode_failed", e))?;
                if uel_tx.sender != tx.from {
                    return Err(BudlumError::validation(
                        "uel_sender_mismatch",
                        "UEL envelope sender does not match transaction sender",
                    ));
                }
                // The envelope pays its flat fee here, as every other door
                // does. The block's fee split credits each transaction's
                // `fee` to its producer, less the metabolic burn it records
                // as destroyed; this door never took the fee from the
                // sender, so every UEL call minted its envelope fee to the
                // producer and recorded a burn of value that never left an
                // account. The engine's BGU fee is separate and is settled
                // inside `execute_uel_block`; paying first means the
                // engine's spendable check sees what is left after the fee.
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "UEL envelope fee underflow")
                })?;
                let mut coordinator = crate::execution::coordinator::ExecutionCoordinator::new();
                let ctx = budlum_uel_abi::BlockContext {
                    chain_id: tx.chain_id,
                    height: state.current_block_height,
                    timestamp_ms: state.current_block_unix_secs.saturating_mul(1_000),
                };
                // The priority fee is the producer's. Naming the sender here
                // handed it straight back, so a call could promise any
                // priority for nothing. A block without a producer leaves it
                // to the reward pool, where the base fee goes.
                let proposer = state
                    .current_block_producer
                    .unwrap_or_else(crate::tokenomics::reward_pool::reward_pool_account);
                state
                    .execute_uel_block(&mut coordinator, ctx, proposer, &[uel_tx])
                    .map_err(|e| {
                        BudlumError::validation("uel_block_execution_failed", format!("{e:?}"))
                    })?;
            }
            TransactionType::ContractCall
                if crate::execution::coordinator::stateful_contract::is_stateful_contract_payload(
                    &tx.data,
                ) =>
            {
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "balance_underflow",
                        "insufficient spendable balance for stateful contract fee",
                    ));
                }
                let policy =
                    crate::execution::coordinator::deploy_policy::DeployPolicy::for_chain_id(
                        tx.chain_id,
                    );
                crate::execution::coordinator::stateful_contract::execute_stateful_contract_tx(
                    tx, state, &policy,
                )
                .map_err(|e| BudlumError::validation("stateful_contract_failed", e))?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::ContractCall => {
                // The VM runs for this transaction: its sender, nonce and the
                // block height go into the context the syscalls read and the
                // public inputs repeat, instead of the zeros a fresh VM holds.
                let ctx = crate::execution::zkvm::TxContext::of(tx, state.current_block_height);
                // The block path runs the gated VM and proves nothing: proofs
                // belong to the `SubmitZkProof` settlement path.
                let receipt = ZkVmExecutor::execute_for_block(
                    &tx.data,
                    DEFAULT_CONTRACT_GAS_LIMIT,
                    ctx,
                )
                .map_err(|e| BudlumError::validation("contract_execution_failed", e))?;

                if !receipt.events.is_empty()
                    && receipt.events[0] == 0x00A1_00A1
                    && receipt.events.len() >= 4
                {
                    // A native contract receipt is an indirect AI entry door.
                    // Close it before grant, registry or escrow effects.
                    check_ai_layer(tx.chain_id)?;
                    let mut model_id = [0u8; 32];
                    model_id[0..8].copy_from_slice(&receipt.events[1].to_le_bytes());
                    let max_fee = receipt.events[2];
                    // Use current_block_height instead of
                    // Epoch_index * 100 approximation for consistency.
                    let deadline_block =
                        state.current_block_height.saturating_add(receipt.events[3]);
                    let mut req = crate::ai::types::AiInferenceRequest {
                        request_id: crate::ai::types::AiRequestId::default(),
                        requester: tx.from,
                        model_id: crate::ai::types::AiModelId(model_id),
                        input_commitment: crate::core::transaction::Transaction::signing_hash(tx),
                        // An oversized payload is refused, not
                        // replaced by an empty reference.
                        input_ref: crate::ai::types::BoundedBytes::try_new(tx.data.clone())
                            .map_err(|e| BudlumError::validation("ai_input_ref_too_large", e))?,
                        max_fee,
                        callback: Some(tx.from),
                        submitted_at_block: state.current_block_height,
                        deadline_block,
                        effort: crate::ai_inference::effort::EffortTier::default(),
                        perception: None,
                    };
                    req.request_id = req.calculate_id();
                    // The closed-loop read declaration (V3): the contract path passes through the
                    // same gate. Old contract calls carrying no declaration are
                    // refused fail-closed - a request that does not say what it reads
                    // is the way to feed an image to a text model.
                    crate::ai_inference::admit_inference_request(&state.ai_registry, &req)
                        .map_err(|e| BudlumError::validation("ai_perception_rejected", e))?;
                    let current_block = state.current_block_height;
                    let pollen_grant = state
                        .marketplace
                        .validate_ai_read_ref(req.input_ref.as_slice(), &tx.from, current_block)
                        .map_err(|e| BudlumError::validation("ai_data_access_denied", e))?;
                    Self::require_live_bud_row(state, pollen_grant.as_ref())?;
                    if let Some(perception) = req.perception.as_ref() {
                        state
                            .marketplace
                            .validate_ai_declared_asset(
                                req.input_ref.as_slice(),
                                &perception.asset_id,
                                &perception.content_id,
                                &tx.from,
                            )
                            .map_err(|e| BudlumError::validation("ai_data_access_denied", e))?;
                    }
                    // Sender must have sufficient balance
                    // For max_fee escrow BEFORE submitting. Without this, an
                    // Account with 0 balance can submit requests (the
                    // Saturating_sub silently keeps it at 0 - fee leak).
                    // `spendable_balance`, not `get_balance`: the vesting lock
                    // is a spend gate, and an escrow is a spend. Transfer and
                    // AiOperatorBond already ask the gated question; the
                    // three paths that asked the raw one let the team account
                    // move locked $BUD by choosing a different transaction
                    // type. The instance was reported on one path, so the
                    // class is closed on all of them.
                    let sender_balance = state.spendable_balance(&tx.from);
                    // The escrow and the call fee are both paid from
                    // this balance. Checking the escrow alone let the escrow
                    // be deducted and the fee debit then fail, leaving a
                    // half-applied transaction in the callers' state.
                    if sender_balance < max_fee.saturating_add(tx.fee) {
                        return Err(BudlumError::validation(
                            "ai_insufficient_balance_for_escrow",
                            format!("Insufficient balance for max_fee escrow: have {sender_balance}, need {max_fee}"),
                        ));
                    }
                    // Previously the error was silently swallowed
                    // With `let _ = ...`, and max_fee was never deducted from the
                    // Sender's balance. Now we properly handle the result:
                    // - On success: deduct max_fee from sender balance (escrow)
                    // - On failure: don't deduct max_fee, but the contract call
                    //   Fee was already consumed by the ZKVM execution
                    if state.ai_registry.submit_request(req, current_block).is_ok() {
                        if let Some(grant_id) = pollen_grant {
                            state
                                .marketplace
                                .consume_ai_read_grant(&grant_id, &tx.from, current_block)
                                .map_err(|e| {
                                    BudlumError::validation("ai_data_access_denied", e)
                                })?;
                        }
                        // Deduct max_fee from sender (escrow for verifiers)
                        let sender = state.get_or_create(&tx.from);
                        sender.balance =
                            sender.balance.checked_sub(max_fee).ok_or_else(|| {
                                BudlumError::validation(
                                    "balance_underflow",
                                    "balance underflow",
                                )
                            })?;
                    } else {
                        // Request rejected (deadline, max_fee=0, etc.)
                        // Max_fee NOT deducted - no fee leak
                    }
                }

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::BnsCreateOffer => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err(BudlumError::validation(
                        "bns_invalid_create_offer",
                        "BNS create offer carries no header amount or recipient",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "bns_vesting_locked",
                        format!(
                            "BNS create offer fee exceeds spendable balance: need {}, spendable {}",
                            tx.fee,
                            state.spendable_balance(&tx.from)
                        ),
                    ));
                }
                let req: crate::bns::CreateNameOffer = crate::network::bounded_bincode::decode_bounded_bincode(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                    .map_err(|e| BudlumError::validation("bns_invalid_data", e))?;

                match req.kind {
                    crate::bns::OfferKind::Primary => {
                        if !state.bns_registry.is_primary_seller(&tx.from) {
                            if state.bns_registry.is_reserved_name(&req.name) {
                                return Err(BudlumError::validation(
                                    "bns_reserved_name",
                                    "Reserved .bud label can only be listed by an authorized BNS primary seller",
                                ));
                            }
                            return Err(BudlumError::validation(
                                "bns_unauthorized_primary_seller",
                                "Only authorized BNS primary sellers can open Primary offers",
                            ));
                        }
                        if !state
                            .bns_registry
                            .is_available_for_primary(&req.name, state.epoch_index)
                        {
                            return Err(BudlumError::validation(
                                "bns_offer_name_unavailable",
                                "Name is already live or in grace and cannot be listed as Primary",
                            ));
                        }
                    }
                    crate::bns::OfferKind::Resale => {
                        if !state.bns_registry.is_live_owned_by(
                            &req.name,
                            &tx.from,
                            state.epoch_index,
                        ) {
                            return Err(BudlumError::validation(
                                "bns_resale_not_live_owner",
                                "Resale offer requires a live name owned by the seller",
                            ));
                        }
                    }
                }

                state
                    .marketplace
                    .create_name_offer(tx.from, req, state.epoch_index)
                    .map_err(|e| BudlumError::validation("bns_create_offer_failed", e))?;

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::BnsCancelOffer => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err(BudlumError::validation(
                        "bns_invalid_cancel_offer",
                        "BNS cancel offer carries no header amount or recipient",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "bns_vesting_locked",
                        format!(
                            "BNS cancel offer fee exceeds spendable balance: need {}, spendable {}",
                            tx.fee,
                            state.spendable_balance(&tx.from)
                        ),
                    ));
                }
                let offer_id: u64 = crate::network::bounded_bincode::decode_bounded_bincode(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                    .map_err(|e| BudlumError::validation("bns_invalid_data", e))?;

                state
                    .marketplace
                    .cancel_name_offer(offer_id, &tx.from)
                    .map_err(|e| BudlumError::validation("bns_cancel_offer_failed", e))?;

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::BnsBuyName => {
                if tx.amount == 0 || tx.to != Address::zero() {
                    return Err(BudlumError::validation(
                        "bns_invalid_buy_name",
                        "BNS buy name requires a positive payment and zero header recipient",
                    ));
                }
                let offer_id: u64 = crate::network::bounded_bincode::decode_bounded_bincode(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                    .map_err(|e| BudlumError::validation("bns_invalid_data", e))?;

                let offer = state
                    .marketplace
                    .get_name_offer(offer_id)
                    .cloned()
                    .ok_or_else(|| {
                        BudlumError::validation("bns_offer_not_found", "BNS offer not found")
                    })?;

                if !offer.active || state.epoch_index >= offer.expires_at_epoch {
                    return Err(BudlumError::validation(
                        "bns_offer_inactive_or_expired",
                        "BNS offer is closed or expired",
                    ));
                }

                if tx.amount != offer.price_atoms {
                    return Err(BudlumError::validation(
                        "bns_insufficient_payment",
                        format!(
                            "Required: {cost}, provided: {amount}",
                            cost = offer.price_atoms,
                            amount = tx.amount
                        ),
                    ));
                }

                let total_need = tx
                    .fee
                    .checked_add(offer.price_atoms)
                    .ok_or_else(|| BudlumError::validation("bns_cost_overflow", "cost overflow"))?;
                let spendable = state.spendable_balance(&tx.from);
                if spendable < total_need {
                    return Err(BudlumError::validation(
                        "bns_vesting_locked",
                        format!(
                            "BNS purchase exceeds spendable balance: need {total_need}, spendable {spendable}"
                        ),
                    ));
                }

                if tx.from != offer.seller {
                    state
                        .get_balance(&offer.seller)
                        .checked_add(offer.price_atoms)
                        .ok_or_else(|| {
                            BudlumError::validation(
                                "balance_overflow",
                                "Seller balance overflow on BNS purchase",
                            )
                        })?;
                }

                // Settle name ownership atomically before touching offer state or balances:
                // if the name was sold or expired in the meantime, fail closed here.
                match offer.kind {
                    crate::bns::OfferKind::Primary => {
                        if !state
                            .bns_registry
                            .is_available_for_primary(&offer.name, state.epoch_index)
                        {
                            return Err(BudlumError::validation(
                                "bns_name_unavailable",
                                "Primary offer target name was already registered or is in grace",
                            ));
                        }
                        state
                            .bns_registry
                            .register_primary_sale(
                                &offer.seller,
                                offer.name.clone(),
                                tx.from,
                                state.epoch_index,
                                offer.duration,
                            )
                            .map_err(|e| {
                                BudlumError::validation("bns_registration_failed", e.to_string())
                            })?;
                    }
                    crate::bns::OfferKind::Resale => {
                        if !state.bns_registry.is_live_owned_by(
                            &offer.name,
                            &offer.seller,
                            state.epoch_index,
                        ) {
                            return Err(BudlumError::validation(
                                "bns_resale_stale",
                                "Resale offer target name was already transferred or has expired",
                            ));
                        }
                        state
                            .bns_registry
                            .transfer(&offer.name, &offer.seller, tx.from, state.epoch_index)
                            .map_err(|e| {
                                BudlumError::validation("bns_transfer_failed", e.to_string())
                            })?;
                    }
                }

                state
                    .marketplace
                    .close_name_offer(offer_id)
                    .map_err(|e| BudlumError::validation("bns_close_offer_failed", e))?;
                state
                    .marketplace
                    .invalidate_resale_offers_for_name(&offer.name);

                // Pay the seller from buyer's spendable balance (not burned).
                let buyer = state.get_or_create(&tx.from);
                buyer.balance = buyer
                    .balance
                    .checked_sub(tx.fee)
                    .and_then(|b| b.checked_sub(offer.price_atoms))
                    .ok_or_else(|| {
                        BudlumError::validation(
                            "balance_underflow",
                            "balance underflow on BNS purchase",
                        )
                    })?;
                buyer.nonce = Self::checked_next_nonce(buyer.nonce)?;

                let seller = state.get_or_create(&offer.seller);
                seller.balance = seller.balance.checked_add(offer.price_atoms).ok_or_else(|| {
                    BudlumError::validation(
                        "balance_overflow",
                        "Seller balance overflow on BNS purchase",
                    )
                })?;
            }
            TransactionType::BnsRenew => {
                let (name, duration): (String, u64) = crate::network::bounded_bincode::decode_bounded_bincode(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                    .map_err(|e| BudlumError::validation("bns_invalid_data", e))?;

                let cost = state.bns_registry.calculate_cost(&name, duration);
                if tx.amount == 0 || tx.to != Address::zero() {
                    return Err(BudlumError::validation(
                        "bns_invalid_renewal",
                        "BNS renewal requires a positive payment and zero recipient",
                    ));
                }
                if tx.amount != cost {
                    return Err(BudlumError::validation(
                        "bns_invalid_payment",
                        format!(
                            "BNS renewal requires exact payment: required {cost}, provided {}",
                            tx.amount
                        ),
                    ));
                }
                let total = tx
                    .fee
                    .checked_add(cost)
                    .ok_or_else(|| BudlumError::validation("bns_cost_overflow", "cost overflow"))?;
                if state.spendable_balance(&tx.from) < total {
                    return Err(BudlumError::validation(
                        "bns_vesting_locked",
                        format!(
                            "BNS renewal exceeds spendable balance: need {total}, spendable {}",
                            state.spendable_balance(&tx.from)
                        ),
                    ));
                }

                state
                    .bns_registry
                    .renew(&name, &tx.from, state.epoch_index, duration)
                    .map_err(|e| BudlumError::validation("bns_renewal_failed", e.to_string()))?;

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender
                    .balance
                    .checked_sub(tx.fee)
                    .and_then(|balance| balance.checked_sub(cost))
                    .ok_or_else(|| {
                        BudlumError::validation(
                            "balance_underflow",
                            "balance underflow on renewal payment",
                        )
                    })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
                // The renewal cost is paid to no one.
                state.record_destroyed(u128::from(cost));
            }
            TransactionType::BnsTransfer => {
                let (name, new_owner): (String, Address) = crate::network::bounded_bincode::decode_bounded_bincode(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                    .map_err(|e| BudlumError::validation("bns_invalid_data", e))?;
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err(BudlumError::validation(
                        "bns_invalid_transfer",
                        "BNS transfer carries no header amount or recipient",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "bns_vesting_locked",
                        format!(
                            "BNS transfer fee exceeds spendable balance: need {}, spendable {}",
                            tx.fee,
                            state.spendable_balance(&tx.from)
                        ),
                    ));
                }

                state
                    .bns_registry
                    .transfer(&name, &tx.from, new_owner, state.epoch_index)
                    .map_err(|e| BudlumError::validation("bns_transfer_failed", e.to_string()))?;
                state.marketplace.invalidate_resale_offers_for_name(&name);

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::BnsSetAddress => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err(BudlumError::validation(
                        "bns_invalid_set_address",
                        "BNS set address carries no header amount or recipient",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "bns_vesting_locked",
                        format!(
                            "BNS set address fee exceeds spendable balance: need {}, spendable {}",
                            tx.fee,
                            state.spendable_balance(&tx.from)
                        ),
                    ));
                }
                let (name, target, domain_id): (String, Option<Address>, Option<u32>) =
                    crate::network::bounded_bincode::decode_bounded_bincode(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                        .map_err(|e| BudlumError::validation("bns_invalid_data", e))?;

                state
                    .bns_registry
                    .set_address(&name, &tx.from, target, domain_id, state.epoch_index)
                    .map_err(|e| {
                        BudlumError::validation("bns_set_address_failed", e.to_string())
                    })?;

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::BnsSetPrimary => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err(BudlumError::validation(
                        "bns_invalid_set_primary",
                        "BNS set primary name carries no header amount or recipient",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "bns_vesting_locked",
                        format!(
                            "BNS set primary name fee exceeds spendable balance: need {}, spendable {}",
                            tx.fee,
                            state.spendable_balance(&tx.from)
                        ),
                    ));
                }
                let primary: Option<String> = crate::network::bounded_bincode::decode_bounded_bincode(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                    .map_err(|e| BudlumError::validation("bns_invalid_data", e))?;

                state
                    .bns_registry
                    .set_primary_name(&tx.from, primary, state.epoch_index)
                    .map_err(|e| {
                        BudlumError::validation("bns_set_primary_failed", e.to_string())
                    })?;

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::BnsSetRecords => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err(BudlumError::validation(
                        "bns_invalid_set_records",
                        "BNS set records carries no header amount or recipient",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "bns_vesting_locked",
                        format!(
                            "BNS set records fee exceeds spendable balance: need {}, spendable {}",
                            tx.fee,
                            state.spendable_balance(&tx.from)
                        ),
                    ));
                }
                let (name, updates): (
                    String,
                    std::collections::BTreeMap<String, Option<String>>,
                ) = crate::network::bounded_bincode::decode_bounded_bincode(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                    .map_err(|e| BudlumError::validation("bns_invalid_data", e))?;

                state
                    .bns_registry
                    .set_records(&name, &tx.from, &updates, state.epoch_index)
                    .map_err(|e| {
                        BudlumError::validation("bns_set_records_failed", e.to_string())
                    })?;

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::BnsSetContent => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err(BudlumError::validation(
                        "bns_invalid_set_content",
                        "BNS set content carries no header amount or recipient",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "bns_vesting_locked",
                        format!(
                            "BNS set content fee exceeds spendable balance: need {}, spendable {}",
                            tx.fee,
                            state.spendable_balance(&tx.from)
                        ),
                    ));
                }
                let (name, cref): (
                    String,
                    Option<crate::bud::content_ref::ContentRef>,
                ) = crate::network::bounded_bincode::decode_bounded_bincode(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                    .map_err(|e| BudlumError::validation("bns_invalid_data", e))?;

                // The record may only point at a B.U.D. object the chain
                // holds, under the content id the object carries. Clearing
                // names nothing, so there is nothing to look up.
                crate::bns::BudBnsResolver::set_bud_content(
                    &mut state.bns_registry,
                    &state.bud,
                    (&name, &tx.from),
                    cref,
                    state.epoch_index,
                )
                .map_err(|e| Self::bns_content_refusal(e, "bns_set_content_failed"))?;

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::BnsRegisterSubdomain => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err(BudlumError::validation(
                        "bns_invalid_subdomain",
                        "BNS register subdomain carries no header amount or recipient",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "bns_vesting_locked",
                        format!(
                            "BNS register subdomain fee exceeds spendable balance: need {}, spendable {}",
                            tx.fee,
                            state.spendable_balance(&tx.from)
                        ),
                    ));
                }
                let (parent, label, sub_owner): (String, String, Address) =
                    crate::network::bounded_bincode::decode_bounded_bincode(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                        .map_err(|e| BudlumError::validation("bns_invalid_data", e))?;

                state
                    .bns_registry
                    .register_subdomain(&parent, label, sub_owner, &tx.from, state.epoch_index)
                    .map_err(|e| BudlumError::validation("bns_subdomain_failed", e.to_string()))?;

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::BnsRemoveSubdomain => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err(BudlumError::validation(
                        "bns_invalid_remove_subdomain",
                        "BNS remove subdomain carries no header amount or recipient",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "bns_vesting_locked",
                        format!(
                            "BNS remove subdomain fee exceeds spendable balance: need {}, spendable {}",
                            tx.fee,
                            state.spendable_balance(&tx.from)
                        ),
                    ));
                }
                let (parent, label): (String, String) = crate::network::bounded_bincode::decode_bounded_bincode(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                    .map_err(|e| BudlumError::validation("bns_invalid_data", e))?;

                state
                    .bns_registry
                    .remove_subdomain(&parent, &label, &tx.from, state.epoch_index)
                    .map_err(|e| {
                        BudlumError::validation("bns_remove_subdomain_failed", e.to_string())
                    })?;

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::BnsSetSubdomainContent => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err(BudlumError::validation(
                        "bns_invalid_set_subdomain_content",
                        "BNS set subdomain content carries no header amount or recipient",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "bns_vesting_locked",
                        format!(
                            "BNS set subdomain content fee exceeds spendable balance: need {}, spendable {}",
                            tx.fee,
                            state.spendable_balance(&tx.from)
                        ),
                    ));
                }
                let (parent, label, content): (
                    String,
                    String,
                    Option<crate::bud::content_ref::ContentRef>,
                ) = crate::network::bounded_bincode::decode_bounded_bincode(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                    .map_err(|e| BudlumError::validation("bns_invalid_data", e))?;

                // Same rule as `BnsSetContent`: a record points only at a
                // B.U.D. object the chain holds.
                state
                    .bns_registry
                    .set_subdomain_content(
                        &parent,
                        &label,
                        &tx.from,
                        &state.bud,
                        content,
                        state.epoch_index,
                    )
                    .map_err(|e| {
                        Self::bns_content_refusal(e, "bns_set_subdomain_content_failed")
                    })?;

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::BnsSetStorage => {
                if tx.amount != 0 || tx.to != Address::zero() {
                    return Err(BudlumError::validation(
                        "bns_invalid_set_storage",
                        "BNS set storage carries no header amount or recipient",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "bns_vesting_locked",
                        format!(
                            "BNS set storage fee exceeds spendable balance: need {}, spendable {}",
                            tx.fee,
                            state.spendable_balance(&tx.from)
                        ),
                    ));
                }
                let (name, root, dom_id): (String, [u8; 32], u32) = crate::network::bounded_bincode::decode_bounded_bincode(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                    .map_err(|e| BudlumError::validation("bns_invalid_data", e))?;

                // A name may point only at a root this chain holds for the
                // named domain: the one its last finalized commitment
                // anchored. A root nobody finalized proves nothing to a
                // reader, so it is refused here and not stored.
                if state.finalized_external_root(dom_id) != Some(&root) {
                    return Err(BudlumError::validation(
                        "bns_storage_unknown",
                        format!("domain {dom_id} has no finalized root equal to the one named"),
                    ));
                }

                state
                    .bns_registry
                    .set_storage(&name, tx.from, root, dom_id, state.epoch_index)
                    .map_err(|e| {
                        BudlumError::validation("bns_set_storage_failed", e.to_string())
                    })?;

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::NftMint => {
                let data: crate::socialfi::NftMintData =
                    crate::network::bounded_bincode::decode_bounded_bincode(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                        .map_err(|e| BudlumError::validation("nft_invalid_data", e))?;

                // An NFT names a live B.U.D. object and carries the content
                // id that object's record holds: the sender supplies only
                // the object and the metadata, never a content id of their
                // own. A replaced object is followed to its successor.
                // A party NFT names a party record every party confirmed:
                // only a party mints it, and it is sealed with no length,
                // since the record names heads, not one content.
                let party_record = state
                    .bud
                    .party_record(&data.object)
                    .filter(|r| r.is_confirmed() && r.is_party(&tx.from.0))
                    .map(|_| {
                        (
                            data.object,
                            crate::bud::content_id::ContentId {
                                kind: crate::bud::ContentIdKind::Sealed,
                                digest: data.object,
                                len: 0,
                            },
                            tx.from.0,
                        )
                    });
                let (object, content_id, object_owner) = state
                    .bud
                    .resolve_live_object(&data.object)
                    .map(|(key, entry)| (key, entry.record.content_id, entry.owner))
                    .or(party_record)
                    .ok_or_else(|| {
                        BudlumError::validation(
                            "nft_unknown_object",
                            "the named B.U.D. object is not live",
                        )
                    })?;
                // A sealed object is minted only by its owner: anybody else
                // would be publishing a claim over content they cannot read.
                if content_id.kind == crate::bud::ContentIdKind::Sealed
                    && object_owner != tx.from.0
                {
                    return Err(BudlumError::validation(
                        "nft_sealed_not_owner",
                        "only the owner of a sealed object can mint an NFT over it",
                    ));
                }

                // An author name is a B.N.S. name, and every client that shows
                // the post shows it beside the content. Only who holds the
                // name now may put it there: with no check anybody signed
                // their post with somebody else's name.
                if let crate::socialfi::NftMeta::Public {
                    author_name: Some(name),
                    ..
                } = &data.meta
                {
                    if !state
                        .bns_registry
                        .is_live_owned_by(name, &tx.from, state.epoch_index)
                    {
                        return Err(BudlumError::validation(
                            "nft_author_name_not_held",
                            "the author name is not a live B.N.S. name of the sender",
                        ));
                    }
                }

                // `mint` refuses metadata that does not fit the content and
                // a duplicate id (the registry's counter disagreeing with
                // its own contents) rather than overwriting somebody's NFT.
                // Surfaced as a validation error so the block is rejected.
                let request = crate::socialfi::NftMint {
                    object,
                    content_id,
                    meta: data.meta,
                };
                let deposit = state.nft_registry.mint_deposit();
                let id = state
                    .nft_registry
                    .mint(tx.from, request, state.epoch_index)
                    .map_err(|e| BudlumError::validation("nft_mint_refused", e.to_string()))?;
                Self::lock_crowded_row(state, tx, &AccountState::nft_row(id), deposit)?;

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::NftTransfer => {
                let (id, to): (u64, Address) = crate::network::bounded_bincode::decode_bounded_bincode(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                    .map_err(|e| BudlumError::validation("nft_invalid_data", e))?;

                // Folder-lock rule: a membership is the token owner's claim
                // about their own asset, and a transfer would turn it into
                // a claim about somebody else's. Extract first, transfer
                // after - one sentence a screen can render. A folder that
                // still holds members cannot move either: the list does not
                // belong to whoever holds the container's key.
                if let Some(parent) = state.vault.referenced_by(id) {
                    return Err(BudlumError::validation(
                        "vault_member_locked",
                        format!(
                            "token {id} is listed in folder {parent}; extract it before transferring"
                        ),
                    ));
                }
                if state.vault.is_folder(id) && state.vault.open(id).is_some_and(|m| !m.is_empty())
                {
                    return Err(BudlumError::validation(
                        "vault_folder_not_empty",
                        format!("folder {id} still holds members; close it before transferring"),
                    ));
                }

                let bud_nft_id = crate::socialfi::derive_bud_nft_id(id);
                let has_bud_ref = state
                    .bud
                    .can_transfer_nft_reference(&bud_nft_id, &tx.from.0, &to.0)
                    .map_err(|e| {
                        BudlumError::validation("bud_nft_transfer_refused", format!("{e:?}"))
                    })?;

                let row = AccountState::nft_row(id);
                let held = state.pool_deposit_rows.get(&row).map_or(0, |(_, held)| *held);
                let asked = state.nft_registry.transfer_deposit(&to);
                state
                    .nft_registry
                    .transfer(id, &tx.from, to)
                    .map_err(|e| BudlumError::validation("nft_transfer_failed", e.to_string()))?;
                if to != tx.from && asked > held {
                    Self::lock_crowded_row(state, tx, &row, asked)?;
                }
                state
                    .move_pool_deposit_row(&row, &to)
                    .map_err(|e| BudlumError::validation("nft_pool_deposit", e))?;
                // An empty folder stays a folder in new hands, and only the
                // new holder can close it: its deposit goes along.
                state
                    .move_pool_deposit_row(&AccountState::nft_folder_row(id), &to)
                    .map_err(|e| BudlumError::validation("folder_pool_deposit", e))?;
                state.bud.move_member_nft(&bud_nft_id, to.0);

                if has_bud_ref {
                    state
                        .bud
                        .transfer_nft_reference(&bud_nft_id, &tx.from.0, &to.0)
                        .map_err(|e| {
                            BudlumError::validation("bud_nft_transfer_failed", format!("{e:?}"))
                        })?;
                }

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::NftBurn => {
                let id: u64 = crate::network::bounded_bincode::decode_bounded_bincode(&tx.data, crate::network::protocol::MAX_TX_SIZE)
                    .map_err(|e| BudlumError::validation("nft_invalid_data", e))?;

                // The same lock burns enforce as transfers, for the same
                // reason seen from the other side: a burned token listed in
                // a folder is a broken link on that folder's screen, and a
                // folder cannot be reduced to nothing while it names other
                // people's ids - `close_folder`'s emptiness rule, applied to
                // the burn door.
                if let Some(parent) = state.vault.referenced_by(id) {
                    return Err(BudlumError::validation(
                        "vault_member_locked",
                        format!(
                            "token {id} is listed in folder {parent}; extract it before burning"
                        ),
                    ));
                }
                if state.vault.is_folder(id) && state.vault.open(id).is_some_and(|m| !m.is_empty())
                {
                    return Err(BudlumError::validation(
                        "vault_folder_not_empty",
                        format!("folder {id} still holds members; close it before burning"),
                    ));
                }

                let bud_nft_id = crate::socialfi::derive_bud_nft_id(id);
                let has_bud_ref = state
                    .bud
                    .can_release_verified_nft_reference(&bud_nft_id, &tx.from.0)
                    .map_err(|e| {
                        BudlumError::validation("bud_nft_burn_refused", format!("{e:?}"))
                    })?;

                let cid = state
                    .nft_registry
                    .get_nft(id)
                    .filter(|n| n.owner == tx.from)
                    .map(|n| n.content_id)
                    .ok_or_else(|| {
                        BudlumError::validation("nft_burn_failed", "not the NFT's owner")
                    })?;

                if has_bud_ref {
                    state
                        .bud
                        .release_verified_nft_reference(&bud_nft_id, &tx.from.0, state.epoch_index)
                        .map_err(|e| {
                            BudlumError::validation("bud_nft_burn_failed", format!("{e:?}"))
                        })?;
                }

                // The last reference of a base others stand on leaves the NFT
                // `Burning`: it stays until `CompleteRetire` deletes it.
                if !state.bud.is_burning(&bud_nft_id) {
                    state
                        .nft_registry
                        .burn(id, &tx.from)
                        .map_err(|e| BudlumError::validation("nft_burn_failed", e.to_string()))?;
                    state
                        .release_pool_deposit_row(&AccountState::nft_row(id))
                        .map_err(|e| BudlumError::validation("nft_pool_deposit", e))?;
                    state.bud.burn_member_nft(&bud_nft_id);
                    // An empty folder token that is burned must not stay registered.
                    if state.vault.is_folder(id) {
                        state.vault.close_folder(id).map_err(|e| {
                            BudlumError::validation("vault_close_failed", e.to_string())
                        })?;
                        state
                            .release_pool_deposit_row(&AccountState::nft_folder_row(id))
                            .map_err(|e| BudlumError::validation("folder_pool_deposit", e))?;
                    }
                }

                // When an NFT is burned, its data is physically deleted from B.U.D. storage.
                // Physical pruning is handled at Blockchain level (storage_registry.prune_content);
                // Here we record the CID for the post-block prune hook.
                tracing::info!(%cid, "NftBurn recorded - storage content pruning delegated to blockchain");

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::NftBoost { nft_id, amount } => {
                let amount = *amount;
                // Prevent saturating_mul overflow
                if amount > u64::MAX / 100 {
                    return Err(BudlumError::validation(
                        "boost_amount_too_large",
                        format!(
                            "Boost amount {} exceeds safe maximum {}",
                            amount,
                            u64::MAX / 100
                        ),
                    ));
                }
                let creator_share = amount.checked_mul(16).ok_or_else(|| {
                    BudlumError::validation("share_overflow", "creator_share overflow")
                })? / 100;
                let protocol_share = amount
                    .checked_sub(creator_share)
                    .ok_or_else(|| {
                        BudlumError::validation(
                            "share_underflow",
                            "creator_share exceeds remainder",
                        )
                    })?;

                let nft = state
                    .nft_registry
                    .get_nft(*nft_id)
                    .cloned()
                    .ok_or(BudlumError::validation("nft_not_found", "NFT not found"))?;

                // Vesting gate: the boost is a spend;
                // read spendable before the mutable borrow of get_or_create.
                let boost_total = amount.checked_add(tx.fee).ok_or_else(|| {
                    BudlumError::validation("cost_overflow", "boost cost overflow")
                })?;
                let boost_spendable = state.spendable_balance(&tx.from);
                if boost_spendable < boost_total {
                    return Err(BudlumError::validation(
                        "insufficient_funds",
                        format!(
                            "Cannot afford boost: need {boost_total}, spendable {boost_spendable}"
                        ),
                    ));
                }
                let booster = state.get_or_create(&tx.from);
                booster.balance = booster
                    .balance
                    .checked_sub(amount)
                    .ok_or_else(|| {
                        BudlumError::validation("balance_underflow", "boost amount underflow")
                    })?
                    .checked_sub(tx.fee)
                    .ok_or_else(|| {
                        BudlumError::validation("balance_underflow", "boost fee underflow")
                    })?;
                booster.nonce = Self::checked_next_nonce(booster.nonce)?;

                let creator = state.get_or_create(&nft.owner);
                // Checked add for creator share credit
                creator.balance = creator.balance.checked_add(creator_share).ok_or_else(|| {
                    BudlumError::validation("balance_overflow", "NFT boost creator share overflow")
                })?;

                // The protocol share is destroyed: it leaves the booster and
                // enters no account, and the destroyed-supply counter records
                // it so the cap never reopens that much issuance. Crediting it
                // to a reserve account would pile slashed and protocol value
                // into a holding that someone can later spend.
                state.record_destroyed(u128::from(protocol_share));

                tracing::info!(nft_id = %nft_id, creator_reward = %creator_share, protocol_fee = %protocol_share, "SocialFi: Content Boosted");
            }
            TransactionType::NftUpdateLight { nft_id, delta_mcd } => {
                // Real luminance update with ownership check.
                let nft = state
                    .nft_registry
                    .get_nft(*nft_id)
                    .ok_or(BudlumError::validation("nft_not_found", "NFT not found"))?;
                // Only the NFT owner can update its luminance.
                if nft.owner != tx.from {
                    return Err(BudlumError::validation(
                        "not_owner",
                        "Only the NFT owner can update luminance",
                    ));
                }
                state
                    .nft_registry
                    .update_luminance(*nft_id, *delta_mcd)
                    .map_err(|e| BudlumError::validation("luminance_update", e.to_string()))?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::NftTag { nft_id, tag } => {
                let nft = state
                    .nft_registry
                    .get_nft(*nft_id)
                    .ok_or(BudlumError::validation("nft_not_found", "NFT not found"))?;
                if nft.owner != tx.from {
                    return Err(BudlumError::validation(
                        "not_owner",
                        "Only the NFT owner can tag it",
                    ));
                }
                // A sealed NFT has no open tags: its tags live in the sealed
                // metadata block inside the object.
                let Some(meta) = nft.public_meta.as_ref() else {
                    return Err(BudlumError::validation(
                        "nft_sealed_metadata",
                        "A sealed NFT has no open tags",
                    ));
                };
                // Validate before any state change so a refused tag leaves nothing behind.
                if tag.is_empty()
                    || tag.len() > crate::socialfi::MAX_TAG_BYTES
                    || (!meta.tags.contains(tag)
                        && meta.tags.len() >= crate::socialfi::MAX_TAGS_PER_NFT)
                {
                    return Err(BudlumError::validation("nft_tag", "Invalid NFT tag"));
                }
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
                state
                    .nft_registry
                    .add_tag(*nft_id, tag.clone())
                    .map_err(|e| BudlumError::validation("nft_tag", e.to_string()))?;
            }
            TransactionType::UniversalRelay(ext_tx) => {
                tracing::info!(chain = ?ext_tx.chain, target = %ext_tx.target_address, from = %tx.from, "Universal Relayer: permissionless relay request (fee-paid)");
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::RelayerResult(res) => {
                // Relayer EVM Proofs - cryptographic verification.
                // An empty identifier cannot correlate the claimed receipt
                // with an external action, even though it can still be
                // included in the result-fact hash.
                if res.tx_hash.trim().is_empty() {
                    return Err(BudlumError::validation(
                        "relayer_empty_tx_hash",
                        "Transaction hash cannot be empty",
                    ));
                }
                // Ethereum receipts are not generic BDLM Merkle facts. Until
                // the full DepositProofPackage (header chain + receipts MPT +
                // typed receipt/event binding) is carried into this consensus
                // path, accepting an Ethereum `RelayerResult` here would turn
                // a custom result-fact proof into a false deposit claim. The
                // EVM adapter already verifies the package off this path, but
                // consensus must refuse the weaker wire shape rather than
                // pretend that it consumed that verification.
                if res.chain == crate::core::transaction::ExternalChain::Ethereum {
                    return Err(BudlumError::validation(
                        "relayer_evm_package_required",
                        "Ethereum relay results require the full DepositProofPackage consensus path",
                    ));
                }
                if res.receipt_proof.is_empty() {
                    return Err(BudlumError::validation(
                        "relayer_invalid_proof",
                        "Receipt proof cannot be empty",
                    ));
                }
                // The size ceiling is a plain length comparison, so it runs
                // before every other check on the proof: an oversized blob is
                // refused without an anchor lookup or a decode attempt ever
                // seeing it.
                if u64::try_from(res.receipt_proof.len()).unwrap_or(u64::MAX)
                    > MAX_RELAYER_RESULT_PROOF_BYTES
                {
                    return Err(BudlumError::validation(
                        "relayer_proof_malformed",
                        "Receipt proof exceeds the size ceiling",
                    ));
                }
                // Verify external_state_root non-zero
                // (zero root = no state commitment, can't verify anything).
                if res.external_state_root == [0u8; 32] {
                    return Err(BudlumError::validation(
                        "relayer_zero_root",
                        "External state root cannot be zero",
                    ));
                }
                // A Merkle proof only proves consistency with a declared
                // Root. Economic bridge effects additionally require that
                // Root to be present in the consensus-owned, finalized
                // External-root registry. A relayer cannot create that
                // Anchor by submitting this transaction.
                if let crate::core::transaction::ExternalChain::Custom(custom_id) = res.chain {
                    if custom_id == 0
                        || crate::core::transaction::ExternalChain::from_domain_id(custom_id)
                            .is_some()
                    {
                        return Err(BudlumError::validation(
                            "relayer_reserved_custom_chain",
                            "custom external chain id collides with a reserved canonical chain slot",
                        ));
                    }
                }
                let domain_id = res.chain.domain_id();
                match state.finalized_external_root(domain_id) {
                    Some(finalized_root) if finalized_root == &res.external_state_root => {}
                    _ => {
                        return Err(BudlumError::validation(
                            "relayer_unanchored_root",
                            "external state root has no finalized light-client anchor",
                        ));
                    }
                }
                // / real cryptographic verification.
                // Receipt_proof = bincode(MerkleProof); leaf'in
                // it is proved that the leaf is a BDLM_RELAYER_RESULT_V1 result fact and that the path
                // reaches external_state_root. (Anchoring the root to the external
                // finalize commitment is the EVM light-client job;
                // this gate soundly verifies the proof chain itself.)
                // Every producer of `receipt_proof` (the relayer worker, the
                // chain adapter, the EVM adapter) writes `bincode::serialize`,
                // which is fixint encoding. `bincode::options()` alone decodes
                // varint, so a well-formed proof failed here with "slice had
                // bytes remaining" - the decoder must speak the writers'
                // encoding. Trailing bytes stay refused: a proof with padding
                // is not the proof that was serialized.
                let proof: crate::cross_domain::event_tree::MerkleProof = bincode::options()
                    .with_fixint_encoding()
                    .with_limit(MAX_RELAYER_RESULT_PROOF_BYTES)
                    .deserialize(&res.receipt_proof)
                    .map_err(|e| {
                        BudlumError::validation("relayer_proof_malformed", e.to_string())
                    })?;
                if proof.siblings.is_empty() {
                    return Err(BudlumError::validation(
                        "relayer_proof_path",
                        "Receipt proof must contain a sibling path",
                    ));
                }
                if proof.leaf != res.result_leaf() {
                    return Err(BudlumError::validation(
                        "relayer_leaf_mismatch",
                        "Proof leaf does not match the declared result facts",
                    ));
                }
                if !proof.verify(res.external_state_root) {
                    return Err(BudlumError::validation(
                        "relayer_proof_invalid",
                        "Merkle proof does not anchor to the declared external state root",
                    ));
                }

                tracing::info!(
                    chain = ?res.chain,
                    tx_hash = %res.tx_hash,
                    success = %res.success,
                    root = %hex::encode(res.external_state_root),
                    proof_len = res.receipt_proof.len(),
                    "Universal Relayer: External result verified and recorded"
                );

                // Bridge state transition from external result.
                // A relayer result carries no domain-event proof: the root it
                // names is a bare 32-byte value the caller supplies, and the
                // message is the caller's own field, so nothing here ties a
                // supply-creating credit to a lock the source chain actually
                // emitted. A transfer row can be opened by the caller's own
                // outbound lock, and settling that row here credits the same
                // units back on this chain while the lock's claim on the
                // target domain stays live. Value effects therefore go only
                // through the door that proves the event against a committed
                // domain block hash: `BridgeTx::Mint` / `BridgeTx::Unlock`.
                if let Some(ref msg) = res.message {
                    if matches!(
                        msg.kind,
                        crate::cross_domain::message::MessageKind::BridgeLock
                            | crate::cross_domain::message::MessageKind::BridgeBurn
                    ) {
                        return Err(BudlumError::validation(
                            "relayer_bridge_effect_requires_domain_event",
                            "Bridge value effects require a domain-event proof through the Bridge transaction",
                        ));
                    }
                }

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::AiOfferData { cid, price } => {
                let current_block = state.current_block_height;
                let policy = crate::tokenomics::pool_deposit::policy_of(
                    crate::tokenomics::pool_deposit::SharedPool::ContentOffer,
                );
                let crate::tokenomics::pool_deposit::PoolDepositClass::OwnerRefundable {
                    ttl_blocks,
                } = policy.class
                else {
                    return Err(BudlumError::validation(
                        "offer_pool_deposit",
                        "a content listing is not shielded-class; refusing the wrong ledger",
                    ));
                };
                // The TTL sweep: before a new listing may occupy a slot, up
                // to 16 rows whose occupancy ended give their deposits back:
                // closed offers, and live ones that outlived the table's TTL.
                // That eviction asks `ttl_sweep_permitted` first, so the day
                // this registry's root stops being a flat row walk, the sweep
                // stops with it. An offer of unknown age
                // (`created_at_block == 0`) is never taken for an old one: a
                // wrong eviction is not fail-closed. The market names the
                // rows; going through all of them for every listing made a
                // block of listings take minutes in a large table.
                let may_evict = crate::tokenomics::pool_deposit::ttl_sweep_permitted(
                    policy.class,
                    crate::tokenomics::pool_deposit::RegistryRootShape::FlatRowSet,
                    crate::tokenomics::pool_deposit::RowLiveness::Live,
                );
                let made_before = if may_evict {
                    current_block.saturating_sub(ttl_blocks)
                } else {
                    0
                };
                for id in state.marketplace.ended_offers(made_before, 16) {
                    state.marketplace.remove_offer(id);
                    state
                        .release_pool_deposit_row(&AccountState::content_offer_row(id))
                        .map_err(|e| BudlumError::validation("offer_pool_deposit", e))?;
                }
                let full_cost = policy.deposit.checked_add(tx.fee).ok_or_else(|| {
                    BudlumError::validation(
                        "offer_pool_deposit",
                        "deposit + fee arithmetic overflow",
                    )
                })?;
                if state.spendable_balance(&tx.from) < full_cost {
                    return Err(BudlumError::validation(
                        "offer_pool_deposit",
                        "spendable balance cannot cover the listing deposit and the fee",
                    ));
                }
                let id = state
                    .marketplace
                    .create_offer(tx.from, *cid, *price, current_block)
                    .map_err(|e| BudlumError::validation("offer_invalid", e))?;
                if let Err(e) = state.lock_pool_deposit_row(
                    &AccountState::content_offer_row(id),
                    &tx.from,
                    policy.deposit,
                ) {
                    // Same-breath unwind: a listing that could not lock its
                    // deposit must not stay live rent-free.
                    state.marketplace.remove_offer(id);
                    return Err(BudlumError::validation("offer_pool_deposit", e));
                }
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::AiPurchaseData { offer_id } => {
                let offer = state.marketplace.get_offer(*offer_id).cloned().ok_or(
                    BudlumError::validation("offer_not_found", "Offer not found"),
                )?;
                if !offer.active {
                    return Err(BudlumError::validation(
                        "marketplace_offer_inactive",
                        "Offer inactive",
                    ));
                }

                // SECURITY H2 FIX
                state
                    .marketplace
                    .close_offer(*offer_id, &offer.seller)
                    .map_err(|e| BudlumError::validation("race", e))?;

                let total_cost = offer.price.checked_add(tx.fee).ok_or_else(|| {
                    BudlumError::validation("cost_overflow", "offer cost overflow")
                })?;
                // Vesting-gated, same reason as the escrow path above.
                if state.spendable_balance(&tx.from) < total_cost {
                    return Err(BudlumError::validation("funds", "Insufficient funds"));
                }

                let buyer = state.get_or_create(&tx.from);
                buyer.balance = buyer.balance.checked_sub(total_cost).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                buyer.nonce = Self::checked_next_nonce(buyer.nonce)?;

                let seller = state.get_or_create(&offer.seller);
                // Checked add for seller credit
                seller.balance = seller.balance.checked_add(offer.price).ok_or_else(|| {
                    BudlumError::validation("balance_overflow", "Marketplace sale credit overflow")
                })?;
            }
            TransactionType::BudlumxyzRegisterApp {
                name,
                category,
                website_url,
                manifest_id,
            } => {
                // / M5: an anti-sybil registration fee. Symmetric with the H1 pattern
                // in the BNS branch: the exact minimum fee is required and fully deducted.
                // Exact, not a floor: the debit below takes the fee, so a
                // larger header amount would sign for value that never moves
                // and that a reader of the transaction would count as paid.
                if tx.amount != crate::app_registry::REGISTRATION_FEE {
                    return Err(BudlumError::validation(
                        "hub_insufficient_fee",
                        format!(
                            "App registration requires {} fee, provided: {}",
                            crate::app_registry::REGISTRATION_FEE,
                            tx.amount
                        ),
                    ));
                }
                // A duplicate id means the registry's counter disagrees with
                // its own contents. Refused rather than overwriting another
                // developer's listing, and refused here, before the fee is
                // taken below: charging for a registration that did not
                // happen would be the worse of the two failures.
                let hub = &mut state.budlumxyz;
                let deposit = hub.app_deposit();
                let app = hub
                    .register_app(
                        name.clone(),
                        tx.from,
                        category.clone(),
                        website_url.clone(),
                        *manifest_id,
                        state.epoch_index,
                    )
                    .map_err(|e| BudlumError::validation("hub_register_refused", e.to_string()))?;
                // Balance check before deduction - spendable, not raw
                // the register fee is a spend, so
                // the vesting lock applies. Read before the mutable borrow
                // of get_or_create (E0502).
                let hub_total = tx
                    .fee
                    .checked_add(crate::app_registry::REGISTRATION_FEE)
                    .ok_or_else(|| {
                        BudlumError::validation("cost_overflow", "hub total cost overflow")
                    })?;
                let hub_spendable = state.spendable_balance(&tx.from);
                if hub_spendable < hub_total {
                    return Err(BudlumError::validation(
                        "insufficient_funds",
                        format!(
                            "Hub registration requires {hub_total}, spendable balance: {hub_spendable}"
                        ),
                    ));
                }
                state
                    .lock_crowded_row(&format!("hub-app:{app}"), &tx.from, hub_total, deposit)
                    .map_err(|e| BudlumError::validation("crowded_table_deposit", e))?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender
                    .balance
                    .checked_sub(tx.fee)
                    .ok_or_else(|| {
                        BudlumError::validation("balance_underflow", "hub fee underflow")
                    })?
                    .checked_sub(crate::app_registry::REGISTRATION_FEE)
                    .ok_or_else(|| {
                        BudlumError::validation("balance_underflow", "hub register fee underflow")
                    })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
                // The registration fee is paid to no one. Like the BNS
                // renewal cost and the boost's protocol share, it is recorded
                // as destroyed: debited from the developer and credited to no
                // account, it would otherwise leave the committed supply
                // without a trace and reopen that much issuance under the cap.
                state.record_destroyed(u128::from(crate::app_registry::REGISTRATION_FEE));
            }
            TransactionType::BudlumxyzAttestApp { app_id } => {
                // Ownership proof, not audit. `attest_app_as_developer`
                // refuses unless `tx.from` is the app's registered developer,
                // and that refusal is the whole point of the transaction:
                // before this existed, `developer_attested` and `verified`
                // were hashed into the state root and no path could ever set
                // either, so both were permanently false and the two bits
                // were state that could not change.
                state
                    .budlumxyz
                    .attest_app_as_developer(*app_id, &tx.from)
                    .map_err(|e| BudlumError::validation("hub_attest_refused", e.to_string()))?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "hub attest fee underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::AiModelRegister(spec) => {
                let mut spec = spec.clone();
                if spec.owner != tx.from {
                    spec.owner = tx.from;
                }
                // The id is derived, never chosen: a sender-picked id would
                // let a front-runner take another owner's id.
                if spec.model_id
                    != crate::ai::types::AiModelId::of(&tx.from, &spec.model_hash, spec.version)
                {
                    return Err(BudlumError::validation(
                        "model_id_not_canonical",
                        "model_id must equal the id derived from owner, model_hash and version",
                    ));
                }
                // The anti-sybil registration fee (governance adjustable,
                // RegistryParams::ai_model_register_fee). Exact cost: less is
                // refused; the whole amount is added on top of the fee. A tier 2 decision
                // (2026-08-14): an economic parameter, set by governance -
                // not hard-coded.
                let reg_fee = state.registry.params().ai_model_register_fee;
                if reg_fee > 0 && tx.amount < reg_fee {
                    return Err(BudlumError::validation(
                        "ai_model_register_fee_insufficient",
                        format!(
                            "AI model registration requires amount >= {reg_fee} (governance-tunable)"
                        ),
                    ));
                }
                // Vesting gate, same shape as the
                // hub arm above: the register fee is a spend; read
                // spendable before the mutable borrow of get_or_create.
                let total = tx.fee.checked_add(reg_fee).ok_or_else(|| {
                    BudlumError::validation("cost_overflow", "AI register cost overflow")
                })?;
                let ai_spendable = state.spendable_balance(&tx.from);
                if ai_spendable < total {
                    return Err(BudlumError::validation(
                        "insufficient_funds",
                        format!(
                            "AI registration requires {total}, spendable balance: {ai_spendable}"
                        ),
                    ));
                }
                state
                    .ai_registry
                    .register_model(spec)
                    .map_err(|e| BudlumError::validation("ai_model_registration_failed", e))?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(total).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "AI fee underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
                // The registration fee is paid to no one, like the hub
                // registration fee and the AppBinding registration fee. Left
                // unrecorded, it would leave the committed supply without
                // reaching `burned_total` and reopen that much mint headroom
                // under the cap.
                state.record_destroyed(u128::from(reg_fee));
            }
            TransactionType::AiInferenceRequest(req) => {
                let mut req = req.clone();
                if req.requester != tx.from {
                    req.requester = tx.from;
                }
                {
                    // Security audit (MEDIUM): the direct AI inference path was bypassing
                    // the vesting spendable gate. Escrow is a spend;
                    // a vesting-locked balance cannot enter escrow (the same gate as
                    // AiOperatorBond).
                    let sender_balance = state.spendable_balance(&tx.from);
                    if sender_balance
                        < req.max_fee.checked_add(tx.fee).ok_or_else(|| {
                            BudlumError::validation("cost_overflow", "AI cost overflow")
                        })?
                    {
                        return Err(BudlumError::validation(
                            "ai_insufficient_fee_balance",
                            "Sender balance insufficient for AI inference request max_fee",
                        ));
                    }
                }
                // Executor-layer deadline enforcement (defense-in-depth):
                let current_block = state.current_block_height;
                // The closed-loop read declaration (V3): requests without a declaration are
                // refused fail-closed (see ai_inference::admit_inference_request).
                crate::ai_inference::admit_inference_request(&state.ai_registry, &req)
                    .map_err(|e| BudlumError::validation("ai_perception_rejected", e))?;
                let access_grant = state
                    .marketplace
                    .validate_ai_read_ref(req.input_ref.as_slice(), &tx.from, current_block)
                    .map_err(|e| BudlumError::validation("ai_data_access_denied", e))?;
                Self::require_live_bud_row(state, access_grant.as_ref())?;
                if let Some(perception) = req.perception.as_ref() {
                    state
                        .marketplace
                        .validate_ai_declared_asset(
                            req.input_ref.as_slice(),
                            &perception.asset_id,
                            &perception.content_id,
                            &tx.from,
                        )
                        .map_err(|e| BudlumError::validation("ai_data_access_denied", e))?;
                }
                state
                    .ai_registry
                    .submit_request(req.clone(), current_block)
                    .map_err(|e| BudlumError::validation("ai_request_failed", e))?;
                if let Some(grant_id) = access_grant {
                    state
                        .marketplace
                        .consume_ai_read_grant(&grant_id, &tx.from, current_block)
                        .map_err(|e| BudlumError::validation("ai_data_access_denied", e))?;
                }
                // Balance check before deduction (spendable: the vesting gate;
                // the deduction comes from the spendable part and the lock
                // is not broken because the first gate already verified spendable).
                // spendable is read BEFORE the mutable borrow of `get_or_create`
                // (E0502): if the account does not exist spendable is 0, and it is 0 after
                // creation too - reordering does not change behaviour.
                let ai_total = tx.fee.checked_add(req.max_fee).ok_or_else(|| {
                    BudlumError::validation("cost_overflow", "AI total cost overflow")
                })?;
                let spendable = state.spendable_balance(&tx.from);
                if spendable < ai_total {
                    return Err(BudlumError::validation(
                        "insufficient_funds",
                        format!("AI inference requires {ai_total}, spendable: {spendable}"),
                    ));
                }
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender
                    .balance
                    .checked_sub(tx.fee)
                    .ok_or_else(|| {
                        BudlumError::validation("balance_underflow", "AI fee underflow")
                    })?
                    .checked_sub(req.max_fee)
                    .ok_or_else(|| {
                        BudlumError::validation("balance_underflow", "AI max_fee underflow")
                    })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::AiInferenceResult(res) => {
                // AI inference layer production authorization is permissionless but bonded:
                // Only an active RoleId(8) operator may submit inference results.
                // A PoS validator, legacy AI_VERIFIER role, or governance
                // Whitelist entry is not an implicit AI inference layer operator bond.
                if !state
                    .registry
                    .is_active(&tx.from, crate::registry::role::roles::AI_OPERATOR)
                {
                    return Err(BudlumError::validation(
                        "ai_operator_unauthorized",
                        "Inference result signer must be an active bonded AI_OPERATOR (RoleId=8)",
                    ));
                }
                let mut res = res.clone();
                if res.verifier != tx.from {
                    res.verifier = tx.from;
                }
                // Executor-layer deadline enforcement (defense-in-depth):
                let current_block = state.current_block_height;
                // The dispute clock is consensus block time, never a
                // Submitter-controlled payload field.
                res.submitted_at_block = current_block;
                let outcome = match state.ai_registry.submit_result(res.clone(), current_block) {
                    Ok(outcome) => outcome,
                    Err(error) if crate::ai::registry::is_equivocation_error(&error) => {
                        // The conflicting outer transaction is itself signed by
                        // The bonded operator. Commit the registry's evidence
                        // Marker and charge the tx instead of rolling the marker
                        // Back with a failed state transition.
                        tracing::warn!(
                            operator = %tx.from,
                            request_id = %res.request_id.to_hex(),
                            "AI inference layer equivocation evidence committed"
                        );
                        None
                    }
                    Err(error) => {
                        return Err(BudlumError::validation("ai_result_failed", error));
                    }
                };

                if let Some(finalized) = outcome {
                    let req = state.ai_registry.requests.get(&finalized.request_id);
                    if let Some(req) = req {
                        // The `req` borrow ends here; the bridge works through the copied
                        // `requester` and the local `res` - it does not clash with the mutable
                        // `state` access of the reward loop.
                        let requester = req.requester;
                        let max_fee = req.max_fee;
                        Self::pay_agreeing_verifiers(
                            state,
                            max_fee,
                            &finalized.agreeing_verifiers,
                        )?;
                        // The SocialFi bridge (best effort): a finalized AI inference layer
                        // output is minted to the requester as a "ai-inference" NFT.
                        // A failure is NOT a block refusal - the inference result
                        // is already final; the bridge is a product surface, not a consensus
                        // condition. A duplicate ContentId (the same output in two
                        // requests) is only logged.
                        // Tier 1 because letting the NFT path refuse a block would
                        // roll back a finalized inference result.
                        let output_bytes = res.output_ref.as_slice().to_vec();
                        let content_id = crate::bud::ContentId::public(&output_bytes);
                        if let Err(e) = crate::ai_inference::social::ai_output_to_nft(
                            &mut state.nft_registry,
                            requester,
                            &output_bytes,
                            state.epoch_index,
                        ) {
                            tracing::warn!(%e, "ai_inference output NFT mint skipped (best-effort)");
                        }
                        // The Pollen bridge (the reverse direction, the same best-effort block):
                        // the output is also recorded as a DataAsset -
                        // manifest_id = NFT'nin ContentId'si, metadata
                        // the commitment is the finalized output commitment. That way
                        // the NFT owner (the requester) can read their own output again through the
                        // Pollen grant mechanism;
                        // no new closed-loop path is opened, the existing
                        // AiDataInputRef + validate_ai_read_ref path is used.
                        let asset = crate::data_market::data_rights::DataAsset::new(
                            requester,
                            content_id,
                            res.output_commitment,
                            false,
                        );
                        if let Err(e) = state.marketplace.register_data_asset(asset) {
                            tracing::warn!(
                                %e,
                                "ai_inference output DataAsset registration skipped (best-effort)"
                            );
                        }
                    }
                }

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::AiFeeReclaim(request_id) => {
                // Reclaim escrowed max_fee for expired unfinalized request.
                // Only the original requester can reclaim their fee.
                let current_block = state.current_block_height;
                // The requester is checked before `reclaim_fee`
                // marks the fee reclaimed. Refusing afterwards left the
                // request marked in the state a failed transaction leaves
                // behind, so a stranger could lock the real requester out.
                if let Some(request) = state.ai_registry.requests.get(request_id) {
                    if request.requester != tx.from {
                        return Err(BudlumError::validation(
                            "ai_fee_reclaim_unauthorized",
                            "Only the original requester can reclaim the escrowed fee",
                        ));
                    }
                }
                let (requester, max_fee) = state
                    .ai_registry
                    .reclaim_fee(request_id, current_block)
                    .map_err(|e| BudlumError::validation("ai_fee_reclaim_failed", e))?;

                // Only the original requester can reclaim
                if requester != tx.from {
                    return Err(BudlumError::validation(
                        "ai_fee_reclaim_unauthorized",
                        "Only the original requester can reclaim the escrowed fee",
                    ));
                }

                // Use `&requester` (verified by reclaim_fee) instead
                // Of `&tx.from`. These are equal (checked above), but using the verified
                // Value is the canonical pattern and prevents future regressions if the
                // Auth check changes. Same for sender below.
                let requester_acc = state.get_or_create(&requester);
                requester_acc.balance =
                    requester_acc.balance.checked_add(max_fee).ok_or_else(|| {
                        BudlumError::validation("balance_overflow", "AI fee reclaim overflow")
                    })?;

                let sender = state.get_or_create(&requester);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::AiModelDeactivate(model_id) => {
                // Deactivate an AI model (owner-only).
                state
                    .ai_registry
                    .deactivate_model(model_id, &tx.from)
                    .map_err(|e| BudlumError::validation("ai_model_deactivate_failed", e))?;

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::AiModelReactivate(model_id) => {
                // Reactivate a previously
                // Deactivated AI model (owner-only).
                state
                    .ai_registry
                    .reactivate_model(model_id, &tx.from)
                    .map_err(|e| BudlumError::validation("ai_model_reactivate_failed", e))?;

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::AiRequestCancel(request_id) => {
                // Cancel a pending AI inference request.
                // Only the original requester can cancel. Escrowed max_fee
                // Is refunded to the requester.
                let current_block = state.current_block_height;
                let (requester, max_fee) = state
                    .ai_registry
                    .cancel_request(request_id, &tx.from, current_block)
                    .map_err(|e| BudlumError::validation("ai_request_cancel_failed", e))?;

                // Refund escrowed max_fee to the requester
                let requester_acc = state.get_or_create(&requester);
                requester_acc.balance =
                    requester_acc.balance.checked_add(max_fee).ok_or_else(|| {
                        BudlumError::validation("balance_overflow", "AI fee reclaim overflow")
                    })?;

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::PollenRegisterDataAsset(asset) => {
                let mut asset = asset.clone();
                if asset.owner != tx.from {
                    return Err(BudlumError::validation(
                        "pollen_asset_owner_mismatch",
                        "DataAsset owner must equal tx.from",
                    ));
                }
                // Recompute canonical id from immutable fields to prevent forged ids.
                asset.asset_id = crate::data_market::DataAsset::derive_id(
                    &asset.owner,
                    &asset.manifest_id,
                    &asset.metadata_commitment,
                );
                // Positive ownership: the content id must already be registered
                // to the sender. A conditional gate ("if it is registered, it
                // must be mine") left the unregistered case open, and content
                // ids are public: any funded account could name an id it does
                // not own, bind it to its own asset - bindings are append-only
                // - and the retraction below deleted the plaintext manifest
                // behind it. The real owner could then never register that id
                // again (`register_manifest` refuses content bound to another
                // owner) and the gateway refused to serve it, so the seizure
                // was permanent and permissionless.
                match state
                    .bud
                    .confirmed_owner_of_content(&asset.manifest_id)
                {
                    Some(Ok(recorded_owner)) if recorded_owner == tx.from.0 => {}
                    Some(_) => {
                        return Err(BudlumError::validation(
                            "pollen_asset_manifest_not_owned",
                            "DataAsset content is owned by another account",
                        ));
                    }
                    None => {
                        return Err(BudlumError::validation(
                            "pollen_asset_manifest_unregistered",
                            "DataAsset content id has no custody-confirmed B.U.D. object; register the object first",
                        ));
                    }
                }
                let deposit = state.marketplace.data_asset_deposit();
                let row = AccountState::data_asset_row(&asset.asset_id);
                let asset_manifest_id = asset.manifest_id;
                let asset_owner = asset.owner;
                let asset_id = state
                    .marketplace
                    .register_data_asset(asset)
                    .map_err(|e| BudlumError::validation("pollen_asset_register_failed", e))?;
                state
                    .marketplace
                    .bind_content_to_asset(asset_manifest_id, asset_id, asset_owner)
                    .map_err(|e| BudlumError::validation("pollen_asset_bind_failed", e))?;
                Self::lock_crowded_row(state, tx, &row, deposit)?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::PollenAuthorizeSale(authorization) => {
                let authorization = authorization.clone();
                if authorization.seller != tx.from {
                    return Err(BudlumError::validation(
                        "pollen_sale_seller_mismatch",
                        "SaleAuthorization seller must equal tx.from",
                    ));
                }
                let height = state.current_block_height;
                state.marketplace.forget_ended_at(height);
                let deposit = state.marketplace.sale_authorization_deposit(height);
                let id = state
                    .marketplace
                    .create_sale_authorization_by_seller(authorization, height)
                    .map_err(|e| BudlumError::validation("pollen_sale_authorization_failed", e))?;
                let row = AccountState::sale_authorization_row(&id);
                Self::lock_crowded_row(state, tx, &row, deposit)?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::PollenGrantAccess(grant) => {
                let grant = grant.clone();
                // Grants are owner-submitted: the transaction signature is the
                // owner's word, so no embedded owner signature is
                // needed and a buyer cannot forge one into data access.
                if grant.owner != tx.from {
                    return Err(BudlumError::validation(
                        "pollen_grant_owner_mismatch",
                        "AccessGrant owner must equal tx.from",
                    ));
                }
                let height = state.current_block_height;
                if grant.issued_at_block > height
                    || height.saturating_sub(grant.issued_at_block) > MAX_GRANT_BACKDATE_BLOCKS
                    || grant.expires_at_block < height
                {
                    return Err(BudlumError::validation(
                        "pollen_grant_window",
                        "AccessGrant must be issued within the backdate window and not be expired",
                    ));
                }
                // One grant system: the access stands on a live B.U.D.
                // grant row, which decides who opens the content.
                if state
                    .bud
                    .active_grant(&grant.bud_grant_tag, state.epoch_index)
                    .is_none()
                {
                    return Err(BudlumError::validation(
                        "pollen_grant_without_bud_grant",
                        "AccessGrant must stand on a live B.U.D. grant row",
                    ));
                }
                state.marketplace.forget_ended_at(height);
                let deposit = state.marketplace.access_grant_deposit(height);
                let id = state
                    .marketplace
                    .create_access_grant_by_owner(grant)
                    .map_err(|e| BudlumError::validation("pollen_grant_failed", e))?;
                let row = AccountState::access_grant_row(&id);
                Self::lock_crowded_row(state, tx, &row, deposit)?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::PollenRevokeGrant(grant_id) => {
                state
                    .marketplace
                    .revoke_access_grant(grant_id, &tx.from)
                    .map_err(|e| BudlumError::validation("pollen_grant_revoke_failed", e))?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::PollenRevokeDataAsset(asset_id) => {
                state
                    .marketplace
                    .revoke_data_asset(asset_id, &tx.from)
                    .map_err(|e| BudlumError::validation("pollen_asset_revoke_failed", e))?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::AiDisputeSlash {
                request_id,
                verifier,
            } => {
                // Proven same-request conflicting commitments burn the complete
                // RoleId(8) bond. This is application-role evidence: it must not
                // Silently erase an independent PoS validator stake.
                if !state
                    .registry
                    .is_active(verifier, crate::registry::role::roles::AI_OPERATOR)
                {
                    return Err(BudlumError::validation(
                        "ai_slash_operator_inactive",
                        "Equivocation target is not an active bonded AI_OPERATOR",
                    ));
                }
                let penalty = state
                    .slash_ai_equivocator(request_id, verifier, state.current_block_height)
                    .map_err(|e| BudlumError::validation("ai_dispute_slash_failed", e))?;
                tracing::warn!(
                    operator = %verifier,
                    penalty,
                    "Burned full AI inference layer RoleId(8) bond for proven equivocation"
                );
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::AiAgentPayment(payment) => {
                // Agent-to-Agent payment in Agentic Economy.
                let current_block = state.current_block_height;
                // From_agent must match tx signer (no spoofed payer).
                if payment.from_agent != tx.from {
                    return Err(BudlumError::validation(
                        "ai_payment_from_spoof",
                        "Agent payment: from_agent must equal tx.from",
                    ));
                }
                let total_cost = payment.amount.checked_add(tx.fee).ok_or_else(|| {
                    BudlumError::validation("cost_overflow", "payment cost overflow")
                })?;
                // Check sender has sufficient *spendable* balance: an agent
                // payment moves value out of the account exactly like a
                // transfer, so the vesting lock applies here too.
                if state.spendable_balance(&tx.from) < total_cost {
                    return Err(BudlumError::validation(
                        "ai_payment_insufficient_funds",
                        "Insufficient funds for agent payment + fee",
                    ));
                }
                // Validate and register the payment
                state
                    .ai_registry
                    .submit_agent_payment(payment.clone(), current_block)
                    .map_err(|e| BudlumError::validation("ai_payment_invalid", e))?;
                // Deduct from sender immediately
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(total_cost).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
                // If not escrowed, credit recipient immediately and ARCHIVE
                // Settlement receipt - never drop payment_id without trail.
                if !payment.is_escrowed() {
                    let recipient = state.get_or_create(&payment.to_agent);
                    recipient.balance =
                        recipient
                            .balance
                            .checked_add(payment.amount)
                            .ok_or_else(|| {
                                BudlumError::validation(
                                    "balance_overflow",
                                    "Agent payment credit overflow",
                                )
                            })?;
                    state
                        .ai_registry
                        .settle_agent_payment_immediate(&payment.payment_id, current_block)
                        .map_err(|e| BudlumError::validation("ai_payment_settle_failed", e))?;
                }
                // If escrowed, balance stays deducted but recipient is not
                // Credited until release_agent_payment is called (by executor
                // On outcome finalization or by explicit release tx).
            }
            TransactionType::AiAgentPaymentRelease(payment_id) => {
                // Release escrowed payment to recipient after outcome finalization.
                // Get amount BEFORE release (release removes the payment from registry).
                let payment_amount = state
                    .ai_registry
                    .get_agent_payment(payment_id)
                    .ok_or_else(|| {
                        BudlumError::validation(
                            "ai_payment_release_failed",
                            "Agent payment: payment_id not found",
                        )
                    })?
                    .amount;
                // Use actual block height instead of
                // Epoch_index * 100 approximation - these are NOT equivalent
                // In general and cause expiry timing inconsistencies.
                let current_block = state.current_block_height;
                let recipient = state
                    .ai_registry
                    .release_agent_payment(payment_id, current_block)
                    .map_err(|e| BudlumError::validation("ai_payment_release_failed", e))?;
                // Credit recipient
                let recipient_acc = state.get_or_create(&recipient);
                recipient_acc.balance = recipient_acc
                    .balance
                    .checked_add(payment_amount)
                    .ok_or_else(|| {
                        BudlumError::validation(
                            "balance_overflow",
                            "Agent payment release overflow",
                        )
                    })?;
                // Deduct fee from sender
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::AiAgentPaymentReclaim(payment_id) => {
                // Reclaim expired escrowed payment back to sender.
                // Use actual block height for consistency.
                let current_block = state.current_block_height;
                let amount = state
                    .ai_registry
                    .reclaim_agent_payment(payment_id, &tx.from, current_block)
                    .map_err(|e| BudlumError::validation("ai_payment_reclaim_failed", e))?;
                // Validate that the sender can cover the fee
                // After reclaim. Previously, if amount < fee, the fee was silently
                // Dropped via saturating_sub (network loses fee revenue). Now we
                // Validate upfront, matching the pattern of all other tx types.
                {
                    let sender = state.get_or_create(&tx.from);
                    let total_available = sender.balance.checked_add(amount).ok_or_else(|| {
                        BudlumError::validation("balance_overflow", "reclaim balance overflow")
                    })?;
                    if total_available < tx.fee {
                        return Err(BudlumError::validation(
                            "ai_payment_reclaim_insufficient_fee",
                            "Reclaimed amount + existing balance insufficient for tx fee",
                        ));
                    }
                }
                // Refund to sender and deduct fee atomically
                // Checked add + sub for reclaim + fee
                let sender = state.get_or_create(&tx.from);
                let new_balance = sender
                    .balance
                    .checked_add(amount)
                    .and_then(|b| b.checked_sub(tx.fee))
                    .ok_or_else(|| {
                        BudlumError::validation(
                            "balance_arithmetic_overflow",
                            "AI payment reclaim + fee arithmetic overflow",
                        )
                    })?;
                sender.balance = new_balance;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::PrivacyNoteInsert(commitment) => {
                if !privacy_transfers_enabled(tx.chain_id) {
                    return Err(privacy_closed_refusal(
                        tx.chain_id,
                        "privacy note insertion is disabled on mainnet until full proof verification is wired",
                    ));
                }
                // The same boundary `PrivateTransferSubmit::validate_shape`
                // holds: only a packed field element is a note.
                if !crate::privacy::is_note_hash(commitment) {
                    return Err(BudlumError::validation(
                        "privacy_note_shape",
                        "commitment is not a packed field element",
                    ));
                }
                // Occupying a slot in the shared note pool locks the
                // single-table deposit (decision: shared-pool occupancy is
                // priced as locked capital, never burned). The whole cost is
                // refused up front so no partial mutation can strand money.
                let policy: crate::tokenomics::pool_deposit::PoolDepositPolicy =
                    crate::tokenomics::pool_deposit::policy_of(
                        crate::tokenomics::pool_deposit::SharedPool::PrivacyNote,
                    );
                // The aggregate ledger is only for claims that ride
                // rollovers; any other class must take the row ledger, so
                // the class gates the path fail-closed.
                let crate::tokenomics::pool_deposit::PoolDepositClass::ShieldedBalance =
                    policy.class
                else {
                    return Err(BudlumError::validation(
                        "privacy_note_deposit",
                        "the note pool's table row is not shielded-class; refusing the wrong ledger",
                    ));
                };
                let deposit = policy.deposit;
                let full_cost = deposit.checked_add(tx.fee).ok_or_else(|| {
                    BudlumError::validation(
                        "privacy_note_deposit",
                        "deposit + fee arithmetic overflow",
                    )
                })?;
                if state.spendable_balance(&tx.from) < full_cost {
                    return Err(BudlumError::validation(
                        "privacy_note_deposit",
                        "spendable balance cannot cover the pool deposit and the fee",
                    ));
                }
                state
                    .lock_pool_deposit(&tx.from, deposit)
                    .map_err(|e| BudlumError::validation("privacy_note_deposit", e))?;
                // A registry refusal releases the deposit in the same
                // breath: a refused row must not strand the depositor's
                // money in escrow.
                if let Err(e) = state
                    .note_registry
                    .insert_note_for_owner(*commitment, tx.from)
                {
                    state.release_pool_deposit(&tx.from, deposit).map_err(|r| {
                        BudlumError::validation("privacy_note_deposit_release", r)
                    })?;
                    return Err(BudlumError::validation("privacy_note_insert", e));
                }
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::PrivateTransferSubmit(sub) => {
                if !privacy_transfers_enabled(tx.chain_id) {
                    return Err(privacy_closed_refusal(
                        tx.chain_id,
                        "private transfers require explicit mainnet activation sign-off",
                    ));
                }
                sub.validate_shape()
                    .map_err(|e| BudlumError::validation("private_transfer_shape", e))?;
                // The digest is the only thing the authorization signature is
                // asked to cover, so it has to be checked first: a signature
                // that verifies over an inconsistent digest would authorize a
                // transfer whose nullifiers and outputs are not the ones the
                // sender saw.
                if !sub.verify_digest_matches() {
                    return Err(BudlumError::validation(
                        "private_transfer_digest",
                        "public_digest does not match nullifiers/outputs",
                    ));
                }
                // Authorization: the signature is over `public_digest` and must verify
                // against the key of the account sending the transaction.
                //
                // The verifier is chosen by the transaction signature version. It used to
                // use Ed25519 unconditionally and pass `tx.from` as the public
                // key; that is only correct in V4, because there the 32-byte
                // address **is** the key itself. In V5 the address is the hash of
                // the key, so the same call could accept no valid signature at
                // all: an account with an ML-DSA-87 wallet could not make a
                // confidential transfer.
                //
                // On the V5 path the key comes from the transaction's `signer_public_key`
                // field; `Transaction::verify` has already verified that this key derives
                // the `from` address, so the signature here is also bound to
                // the sending account.
                let auth_msg = crate::privacy::PrivateTransferSubmit::authorization_message(
                    tx.chain_id,
                    tx.from.as_bytes(),
                    tx.nonce,
                    &sub.public_digest,
                );
                let authorized = match tx.signature_version {
                    crate::core::transaction::SIGNATURE_VERSION_V5 => {
                        crate::crypto::primitives::verify_ml_dsa_87_signature_in(
                            &state.scheme_registry,
                            crate::crypto::ctx::PRIVATE_TRANSFER_V1,
                            &auth_msg,
                            &sub.authorization_sig,
                            &tx.signer_public_key,
                        )
                        .is_ok()
                    }
                    // A policy-signed sender authorizes with the transaction
                    // itself: its signing hash covers the whole submission, the
                    // chain id, the sender and the nonce, and a second policy
                    // signature would spend a second leaf for nothing. The
                    // separate field stays empty.
                    crate::core::transaction::SIGNATURE_VERSION_V10 => {
                        sub.authorization_sig.is_empty()
                    }
                    // The Ed25519 key of `from` authorizes only on V4, a devnet format that
                    // mainnet refuses. No other version falls back to a classical
                    // signature alone.
                    crate::core::transaction::SIGNATURE_VERSION_V4 => {
                        crate::crypto::primitives::verify_signature(
                            &auth_msg,
                            &sub.authorization_sig,
                            tx.from.as_bytes(),
                        )
                        .is_ok()
                    }
                    _ => false,
                };
                if !authorized {
                    return Err(BudlumError::validation(
                        "private_transfer_auth",
                        "authorization_sig invalid for tx.from",
                    ));
                }
                // The bundle is checked last of the three doors, and before any
                // note moves. Shape, digest and authorization are cheap and
                // account-bound: a malformed or unsigned transfer is refused
                // without ever reaching a STARK verifier. The bundle is the
                // expensive, decisive gate, and it is what makes this a
                // *transfer* rather than a spend tag the spender invented.
                //
                // It carries the ownership proof (this spender owns each note),
                // the value conservation proof (outputs sum to inputs) and the
                // nullifier freshness proof (each nullifier really derives from
                // its note). Without it `apply_transfer_for_owner` can only
                // check one thing: that `output_commitments.len()` equals
                // `spent_commitments.len()`. That is a count, not an amount -
                // three 1-atom notes can become three 1,000,000-atom notes and
                // the registry has no way to see it.
                let proof_bundle = sub.proof_bundle.as_ref().ok_or_else(no_proof_bundle_refusal)?;
                sub.verify_confidential_bundle(proof_bundle, tx.chain_id)
                    .map_err(|e| BudlumError::validation("private_transfer_zk_proof", e))?;
                let displaced = state
                    .note_registry
                    .apply_transfer_for_owner(
                        &tx.from,
                        &sub.spent_commitments,
                        &sub.nullifiers,
                        &sub.output_commitments,
                        &sub.nullifier_proofs,
                    )
                    .map_err(|e| BudlumError::validation("private_transfer_apply", e))?;
                // The 1-for-1 rollover re-records every output under the
                // spender, so each displaced depositor's occupancy claim
                // rides along instead of being refunded - a refund here
                // would leave the fresh output rows holding slots with
                // nothing locked behind them. A row recorded before the
                // deposit era carries no claim and moves nothing.
                let note_deposit = crate::tokenomics::pool_deposit::policy_of(
                    crate::tokenomics::pool_deposit::SharedPool::PrivacyNote,
                )
                .deposit;
                for displaced_owner in &displaced {
                    state.move_pool_deposit_claim(displaced_owner, &tx.from, note_deposit);
                }
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::AiAttachExecutionProof { request_id, proof } => {
                if !state
                    .registry
                    .is_active(&tx.from, crate::registry::role::roles::AI_OPERATOR)
                {
                    return Err(BudlumError::validation(
                        "ai_operator_unauthorized",
                        "Execution proof signer must be an active bonded AI_OPERATOR (RoleId=8)",
                    ));
                }
                // Model-aware structural verify + program_hash bind.
                // STARK verify is performed when proof_bytes deserialize as
                // bud_proof::ProofEnvelope AND guest program words are supplied
                // Via model execution_program_hash registration path (host
                // Re-derives guest is not available on-chain for arbitrary
                // Weights - STARK of the weight-binding guest is verified
                // When postcard envelope is present via prove_mlp_inference).
                let req = state
                    .ai_registry
                    .requests
                    .get(request_id)
                    .ok_or_else(|| {
                        BudlumError::validation("ai_exec_no_request", "request not found")
                    })?
                    .clone();
                let results = state.ai_registry.results.get(request_id).ok_or_else(|| {
                    BudlumError::validation("ai_exec_no_result", "no results for request")
                })?;
                let res = results
                    .iter()
                    .find(|r| r.verifier == tx.from)
                    .ok_or_else(|| {
                        BudlumError::validation(
                            "ai_exec_not_verifier_result",
                            "tx.from has no result for request",
                        )
                    })?
                    .clone();
                let model = state.ai_registry.models.get(&proof.model_id).cloned();
                // A proof may affect finalization or payment only after full
                // STARK verification against the registered guest program and
                // the public inputs the proof was produced against.
                //
                // This used to be unreachable, and the comment here said the
                // transaction path had "no program/public-input bundle to pass
                // to the verifier". Both halves of that bundle now exist: the
                // model registers `execution_program_hash`, which the AIR also
                // binds, and `AiExecutionProof::public_inputs` carries the
                // inputs the envelope was produced against. A proof that omits
                // them cannot be verified, so a proof-required model still
                // fails closed - but for a reason that names what is missing
                // from the proof rather than what is missing from the node.
                let mut stark_input: Option<(Vec<u64>, bud_proof::ExecutionPublicInputs)> = None;
                if model
                    .as_ref()
                    .is_some_and(|spec| spec.require_execution_proof)
                {
                    let Some(ref claimed_inputs) = proof.public_inputs else {
                        return Err(BudlumError::validation(
                            "ai_exec_no_public_inputs",
                            "proof-required model needs an execution proof carrying its public inputs",
                        ));
                    };
                    let spec = model.as_ref().ok_or_else(|| {
                        BudlumError::validation("ai_exec_no_model", "model not registered")
                    })?;
                    let Some(registered_program_hash) = spec.execution_program_hash else {
                        return Err(BudlumError::validation(
                            "ai_exec_no_program_hash",
                            "proof-required model must register execution_program_hash",
                        ));
                    };
                    // The public inputs are the prover's claim; bind them to
                    // the registration before spending work on the STARK. The
                    // AIR ties `program_hash` to the trace, so agreeing here
                    // means the proof is about the registered program.
                    if claimed_inputs.program_hash != registered_program_hash {
                        return Err(BudlumError::validation(
                            "ai_exec_program_hash",
                            "public inputs name a different program than the model registered",
                        ));
                    }
                    if claimed_inputs.exit_code != 0 {
                        return Err(BudlumError::validation(
                            "ai_exec_exit_code",
                            "execution proof attests to a failed run",
                        ));
                    }
                    // The public inputs are the prover's claim; `chain_id` has
                    // to be bound just as `program_hash` is. Without that binding,
                    // a proof produced for one chain and entirely valid there
                    // would verify here too: the AIR binds `chain_id` to the trace
                    // but cannot know which chain is the right one; that decision
                    // belongs to the verifier. Because `tx.chain_id` is part of the transaction
                    // signature the sender cannot choose it freely.
                    if claimed_inputs.chain_id != tx.chain_id {
                        return Err(BudlumError::validation(
                            "ai_exec_chain_id",
                            "public inputs bind the proof to a different chain",
                        ));
                    }
                    // The envelope's public inputs and the proof struct are two
                    // prover-supplied claims about the same run. The AIR binds
                    // `gas_used` to the trace, so a disagreement means the
                    // envelope describes a different execution than the one the
                    // struct's commitments were checked against.
                    if claimed_inputs.gas_used != proof.gas_used {
                        return Err(BudlumError::validation(
                            "ai_exec_gas_mismatch",
                            "public inputs and proof disagree on gas_used",
                        ));
                    }
                    // Bind non-zero initial-memory & Poseidon output-log commitments
                    // plus attaching transaction identity (`sender`, `nonce`,
                    // `block_height`) so a STARK proof cannot be replayed across
                    // transactions or requests.
                    if claimed_inputs.initial_state_root == [0u8; 32] {
                        return Err(BudlumError::validation(
                            "ai_exec_empty_initial_state",
                            "public inputs initial_state_root must commit to seeded model memory",
                        ));
                    }
                    // The initial image is the verifier's value, not the
                    // prover's. The proof discloses the weights; they must
                    // hash to the registered digest, and the image rebuilt
                    // from them and the request input must fold to the public
                    // input the proof was produced against. Without this the
                    // registered program proves a run over any weights.
                    let expected_initial_root =
                        crate::ai::execution::expected_initial_state_root_for_proof(
                            spec, proof, &req,
                        )
                        .map_err(|e| BudlumError::validation("ai_exec_initial_image", e))?;
                    if claimed_inputs.initial_state_root != expected_initial_root {
                        return Err(BudlumError::validation(
                            "ai_exec_initial_image_mismatch",
                            "public inputs initial_state_root is not the image of the registered weights and the request input",
                        ));
                    }
                    if claimed_inputs.event_digest == [0u8; 32] {
                        return Err(BudlumError::validation(
                            "ai_exec_empty_event_digest",
                            "public inputs event_digest must commit to logged guest outputs",
                        ));
                    }
                    let sender_words = crate::execution::zkvm::address_to_four_words(&tx.from);
                    if claimed_inputs.sender != sender_words[0] {
                        return Err(BudlumError::validation(
                            "ai_exec_sender_mismatch",
                            "public inputs sender is not bound to attaching tx.from",
                        ));
                    }
                    if claimed_inputs.memory_words != crate::execution::zkvm::CONTRACT_MEMORY_WORDS
                    {
                        return Err(BudlumError::validation(
                            "ai_exec_memory_mismatch",
                            "public inputs memory_words is not the memory the guest runs with",
                        ));
                    }
                    if claimed_inputs.nonce != tx.nonce {
                        return Err(BudlumError::validation(
                            "ai_exec_nonce_mismatch",
                            "public inputs nonce is not bound to attaching tx.nonce",
                        ));
                    }
                    if claimed_inputs.block_height < req.submitted_at_block {
                        return Err(BudlumError::validation(
                            "ai_exec_block_height_mismatch",
                            "public inputs block_height precedes the inference request",
                        ));
                    }
                    let expected_inputs = claimed_inputs.to_execution_inputs(sender_words);
                    let program = crate::ai::execution::guest_program_for_model(spec)
                        .map_err(|e| BudlumError::validation("ai_exec_program_rebuild", e))?;
                    stark_input = Some((program, expected_inputs));
                }
                // One call for both halves. The bundle is the only shape this
                // path can reach for, so a proof cannot clear the structural
                // checks and skip the STARK, or clear the STARK while its
                // commitments name a different request.
                let stark_args = stark_input
                    .as_ref()
                    .map(|(program, inputs)| (program.as_slice(), inputs));
                let report = match stark_args {
                    Some((program, inputs)) => crate::ai::execution::verify_execution_proof_full(
                        proof,
                        &req,
                        &res,
                        model.as_ref(),
                        Some((program, inputs)),
                    ),
                    None => match model.as_ref() {
                        Some(spec) => crate::ai::execution::verify_execution_proof_structural_with_model(
                            proof,
                            &req,
                            &res,
                            Some(spec),
                        ),
                        None => crate::ai::execution::verify_execution_proof_structural(
                            proof, &req, &res,
                        ),
                    },
                };
                if !report.is_structurally_valid() {
                    return Err(BudlumError::validation(
                        "ai_exec_structural",
                        format!("execution proof structural check failed: {report:?}"),
                    ));
                }
                if report.stark_ok == Some(false) {
                    return Err(BudlumError::validation(
                        "ai_exec_stark",
                        report
                            .stark_error
                            .unwrap_or_else(|| "execution STARK verify failed".to_string()),
                    ));
                }
                // Attempt STARK verify of postcard envelope (fail closed if
                // Bytes present but invalid). Without guest program words we
                // Only check envelope deserializes + public_inputs_hash shape.
                // Size bound before deserialization, which is the one bound
                // that cannot be delegated: `validate_envelope_structure`
                // takes a decoded envelope, and decoding is the work this
                // refusal exists to avoid paying for. The other four
                // structural checks run below, through the shared function,
                // once there is something decoded to check.
                if proof.proof_bytes.len() > crate::execution::proof_verifier::MAX_PROOF_BYTES {
                    return Err(BudlumError::validation(
                        "ai_exec_proof_too_large",
                        "execution proof_bytes exceed MAX_PROOF_BYTES",
                    ));
                }
                // Production gas metering - validate
                // Proof size against the execution class limits before
                // Deserializing the full envelope.
                if let Some(ref model_spec) = model {
                    if model_spec.execution_class != 0 {
                        let class = crate::ai::execution::AiExecutionModelClass::from_u8(
                            model_spec.execution_class,
                        );
                        if let Some(cls) = class {
                            let limits = cls.limits();
                            // Proof size heuristic: bound by max_params * 64 bytes
                            // (each param contributes ~64 bytes to the STARK trace).
                            let max_proof = limits.max_params.checked_mul(64).ok_or_else(|| {
                                BudlumError::validation("proof_overflow", "max proof size overflow")
                            })?;
                            if proof.proof_bytes.len() > max_proof {
                                return Err(BudlumError::validation(
                                    "ai_exec_gas_exceeded",
                                    format!(
                                        "proof size {} exceeds class limit {} (class={})",
                                        proof.proof_bytes.len(),
                                        max_proof,
                                        cls.as_str()
                                    ),
                                ));
                            }
                        }
                    }

                    // The model-shaped half of `validate_gas_budget`.
                    //
                    // Only the size bound is asked for, and the gas ceiling is
                    // passed as `u64::MAX` on purpose. `max_fee` on the
                    // request is a balance escrowed from the requester's
                    // account; `estimate_full_gas` returns gas units; nothing
                    // in this tree converts between them. Passing the real
                    // `max_fee` here would compare a balance against a gas
                    // figure, which typechecks because both are `u64` and is
                    // still a unit error. Measured: `GAS_BASE_STARK` alone is
                    // 10_000 and every `max_fee` in the tree is at most 500,
                    // so it would reject every valid request.
                    //
                    // The `u64::MAX` is deliberately visible rather than
                    // hidden behind a default, so nobody reads this as a
                    // budget that was checked.
                    if let Some(ref dims) = model_spec.execution_dims {
                        check_ai_exec_dims(dims)
                            .map_err(|e| BudlumError::validation("ai_exec_dims", e))?;
                        let sizing = crate::ai::execution::FixedPointMlpSpec {
                            dims: dims.clone(),
                            weights: vec![
                                0i32;
                                dims.windows(2)
                                    .map(|w| w[0] as usize * w[1] as usize)
                                    .sum()
                            ],
                            biases: vec![0i32; dims.iter().skip(1).map(|d| *d as usize).sum()],
                        };
                        crate::ai::execution::validate_gas_budget(&sizing, proof.proof_bytes.len())
                            .map_err(|e| BudlumError::validation("ai_exec_proof_size", e))?;
                    }
                }
                if let Ok(envelope) =
                    postcard::from_bytes::<bud_proof::ProofEnvelope>(&proof.proof_bytes)
                {
                    // Ask the verifier what a well-formed envelope is, rather
                    // than restating it here.
                    //
                    // `ProofVerifier::validate_envelope_structure` makes five
                    // checks and this path had copied three of them by hand:
                    // size, degree bits and format version. The two it did
                    // not copy were the empty-backend refusal and the
                    // requirement that `p3_version` and `fri_params_id` be
                    // present, so an envelope naming no prover version and no
                    // FRI parameter set reached `attach_execution_proof`.
                    // Those two fields are how a verifier knows which
                    // parameters a proof was produced under; an envelope that
                    // omits them is not verifiable against anything, and it
                    // was being recorded as attached evidence.
                    //
                    // Copied checks drift by omission, silently, and the
                    // omission is invisible at the copy site because what is
                    // missing is not written anywhere. One definition.
                    let structural = crate::execution::proof_verifier::ProofEnvelope {
                        proof_format_version: envelope.proof_format_version,
                        backend: envelope.backend.clone(),
                        p3_version: envelope.p3_version.clone(),
                        fri_params_id: envelope.fri_params_id.clone(),
                        public_inputs_hash: envelope.public_inputs_hash,
                        proof_bytes: envelope.proof_bytes.clone(),
                        degree_bits: envelope.degree_bits,
                    };
                    crate::execution::proof_verifier::ProofVerifier::validate_envelope_structure(
                        &structural,
                    )
                    .map_err(|e| BudlumError::validation("ai_exec_envelope", e.to_string()))?;
                    // Backend allow-list. Structural envelopes are not proof
                    // Evidence by themselves; this transaction path only accepts
                    // Production Plonky3-backed envelopes and still fails closed
                    // For proof-required models until full verification is wired.
                    if !ai_execution_backend_allowed(tx.chain_id, &envelope.backend) {
                        return Err(BudlumError::validation(
                            "ai_exec_backend",
                            format!("unsupported proof backend: {}", envelope.backend),
                        ));
                    }
                } else {
                    return Err(BudlumError::validation(
                        "ai_exec_deserialize",
                        "proof_bytes is not a valid bud_proof::ProofEnvelope (postcard)",
                    ));
                }
                // Only the full STARK path (registered guest program plus the
                // claimed public inputs re-derived from the request) marks the
                // proof verified. `fully_verified_proofs` gates both registry
                // finalization (`require_execution_proof`) and `require_proof`
                // agent-payment escrow release; a structural-only attach stores
                // evidence and nothing else.
                let fully_verified = stark_input.is_some() && report.stark_ok == Some(true);
                state
                    .ai_registry
                    .attach_execution_proof(request_id, &tx.from, proof.clone(), fully_verified)
                    .map_err(|e| BudlumError::validation("ai_exec_attach", e))?;
                // If this attach unlocks finalization for require_execution_proof models,
                // Try re-check by re-submitting is not automatic, next result or
                // Explicit finalize path. For single-verifier threshold, caller may
                // Re-submit same result after attach; multi-verifier attaches race.
                // Convenience: attempt threshold re-eval without new result.
                let current_block = state.current_block_height;
                if let Some(finalized) = state
                    .ai_registry
                    .try_finalize_with_proofs(request_id, current_block)
                {
                    if let Some(max_fee) = state
                        .ai_registry
                        .requests
                        .get(&finalized.request_id)
                        .map(|r| r.max_fee)
                    {
                        Self::pay_agreeing_verifiers(
                            state,
                            max_fee,
                            &finalized.agreeing_verifiers,
                        )?;
                    }
                }
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::StateUpdate { domain_id, .. } => {
                // /: the nonce writes a domain commitment carries
                // are applied by the settlement door
                // (`SettlementTx::SubmitCommitment`), in the same transaction
                // that verifies the commitment's finality. A separate nonce
                // door would move other accounts' nonces on the word of a
                // validator signature alone, with no commitment beside it to
                // check the writes against. The tag stays decodable so old
                // blocks keep their meaning; no new block may carry one.
                return Err(BudlumError::validation(
                    "state_update_retired",
                    format!(
                        "state update for domain {domain_id} refused: commitment nonce writes \
                         are applied by the settlement door (SettlementTx::SubmitCommitment)"
                    ),
                ));
            }
            TransactionType::Identity(identity_tx) => {
                // The single arm, delegating to the one body
                // (`registry::execute_identity_tx`) that holds and has been
                // tested at full depth for the sender-binding rules, the
                // recovery quorum arithmetic, and every registry gate.
                // Two things the door itself owes, and nothing more:
                // identity writes commit state, they never carry an amount -
                if tx.amount != 0 {
                    return Err(BudlumError::validation(
                        "identity_amount_must_be_zero",
                        "an identity transaction commits state; an unspent amount would be silently burned",
                    ));
                }
                // Occupying a registry row locks the single-table deposit
                // behind that exact row; a successful revoke closes its row
                // and refunds whoever locked it, exactly once. A row with
                // no record (pre-deposit era) refunds nothing. The row
                // ledger is only for owner-refundable classes: the class
                // gates the path, so a table edit that flipped a row to
                // shielded would refuse here instead of stranding money.
                let owner_refundable_deposit = |pool: crate::tokenomics::pool_deposit::SharedPool|
                 -> Result<u64, BudlumError> {
                    let policy: crate::tokenomics::pool_deposit::PoolDepositPolicy =
                        crate::tokenomics::pool_deposit::policy_of(pool);
                    match policy.class {
                        crate::tokenomics::pool_deposit::PoolDepositClass::OwnerRefundable {
                            ..
                        } => Ok(policy.deposit),
                        crate::tokenomics::pool_deposit::PoolDepositClass::ShieldedBalance => {
                            Err(BudlumError::validation(
                                "identity_pool_deposit",
                                "an identity row is not shielded-class; refusing the wrong ledger",
                            ))
                        }
                    }
                };
                let deposit_plan: Option<(String, u64)> = match identity_tx {
                    crate::registry::identity::IdentityTx::Register { record } => Some((
                        format!("identity-record:{}", hex::encode(record.subject.as_bytes())),
                        owner_refundable_deposit(
                            crate::tokenomics::pool_deposit::SharedPool::IdentityRecord,
                        )?,
                    )),
                    crate::registry::identity::IdentityTx::Issue { credential, .. } => Some((
                        format!(
                            "identity-credential:{}",
                            hex::encode(crate::registry::identity::credential_id(credential))
                        ),
                        owner_refundable_deposit(
                            crate::tokenomics::pool_deposit::SharedPool::IssuedCredential,
                        )?,
                    )),
                    _ => None,
                };
                let refund_key: Option<String> = match identity_tx {
                    crate::registry::identity::IdentityTx::Revoke { credential } => Some(format!(
                        "identity-credential:{}",
                        hex::encode(crate::registry::identity::credential_id(credential))
                    )),
                    _ => None,
                };
                // A binding rests on the remote key's classical signature
                // alone. Under the alarm nobody can tell its owner from who
                // broke the curve, and a binding taken stays taken.
                if matches!(
                    identity_tx,
                    crate::registry::identity::IdentityTx::BindAccount { .. }
                ) && !crate::security::alarm_effects::registration_open(
                    state.settlement.quantum.alarm(),
                    crate::crypto::scheme::SchemeId::ED25519,
                ) {
                    return Err(BudlumError::validation(
                        "account_binding_alarm",
                        "the quantum alarm takes no new binding of a classical account",
                    ));
                }
                // A registration into a full registry retires the dead
                // records to make room. Their rows close inside the
                // registry, which holds no money, so their deposits come
                // back here: left behind, each would stay locked for good,
                // since a retired subject can never register (or revoke) its
                // way to that row again.
                let subjects_before: Vec<Address> = match identity_tx {
                    crate::registry::identity::IdentityTx::Register { .. }
                        if state.identity.record_count()
                            >= crate::registry::identity::MAX_IDENTITY_RECORDS =>
                    {
                        state.identity.subjects().copied().collect()
                    }
                    _ => Vec::new(),
                };
                // An issuance prunes every expired (and revoked) credential
                // from the pool, and a pruned credential can no longer be
                // revoked: the revoke door is the only other path back to
                // its row. Their deposits come back to their issuers here.
                let pruned_credentials: Vec<String> = match identity_tx {
                    crate::registry::identity::IdentityTx::Issue { .. } => state
                        .identity
                        .prunable_credential_ids(state.epoch_index),
                    _ => Vec::new(),
                };
                if let Some((key, amount)) = &deposit_plan {
                    let full_cost = amount.checked_add(tx.fee).ok_or_else(|| {
                        BudlumError::validation(
                            "identity_pool_deposit",
                            "deposit + fee arithmetic overflow",
                        )
                    })?;
                    if state.spendable_balance(&tx.from) < full_cost {
                        return Err(BudlumError::validation(
                            "identity_pool_deposit",
                            "spendable balance cannot cover the row deposit and the fee",
                        ));
                    }
                    state
                        .lock_pool_deposit_row(key, &tx.from, *amount)
                        .map_err(|e| BudlumError::validation("identity_pool_deposit", e))?;
                }
                // - and the domain is read from state, where the node's own
                // engine put it, never from the transaction: a caller
                // declaring "this is PoA" would be manufacturing write
                // authority for the master registry.
                if let Err(e) = crate::registry::identity::execute_identity_tx_in(
                    crate::registry::identity::StatementCheck {
                        schemes: &state.scheme_registry,
                        policies: &state.auth_policies,
                        chain_id: tx.chain_id,
                    },
                    &mut state.identity,
                    &tx.from,
                    identity_tx.clone(),
                    &state.execution_domain,
                    state.epoch_index,
                ) {
                    // A registry refusal releases the freshly locked
                    // deposit in the same breath: a refused row must not
                    // strand the depositor's money.
                    if let Some((key, _)) = &deposit_plan {
                        state.release_pool_deposit_row(key).map_err(|r| {
                            BudlumError::validation("identity_pool_deposit_release", r)
                        })?;
                    }
                    return Err(BudlumError::validation(
                        "identity_tx_failed",
                        e.to_string(),
                    ));
                }
                if let Some(key) = &refund_key {
                    state
                        .release_pool_deposit_row(key)
                        .map_err(|r| BudlumError::validation("identity_pool_deposit_release", r))?;
                }
                for pruned in pruned_credentials {
                    state
                        .release_pool_deposit_row(&format!("identity-credential:{pruned}"))
                        .map_err(|r| BudlumError::validation("identity_pool_deposit_release", r))?;
                }
                for retired in subjects_before {
                    if state.identity.record(&retired).is_none() {
                        state
                            .release_pool_deposit_row(&format!(
                                "identity-record:{}",
                                hex::encode(retired.as_bytes())
                            ))
                            .map_err(|r| {
                                BudlumError::validation("identity_pool_deposit_release", r)
                            })?;
                    }
                }
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::Vault(vault_tx) => {
                // One arm delegating to the tested body
                // (`socialfi::execute_vault_tx`): every ownership reading
                // and every structural refusal lives there. The frame owes
                // the same thing the identity door owes - folders move
                // ids, not value:
                if tx.amount != 0 {
                    return Err(BudlumError::validation(
                        "vault_amount_must_be_zero",
                        "a vault transaction moves ids between folders; it cannot carry value",
                    ));
                }
                // The folder table is one for everybody, so a row locks a
                // deposit while it stands (`tokenomics::pool_deposit`).
                // Asked before the folder is written.
                let folder_deposit = crate::tokenomics::pool_deposit::policy_of(
                    crate::tokenomics::pool_deposit::SharedPool::NftFolder,
                )
                .deposit;
                let (opened, closed) = vault_tx.opened_and_closed();
                if opened.is_some()
                    && state.spendable_balance(&tx.from) < folder_deposit.saturating_add(tx.fee)
                {
                    return Err(BudlumError::validation(
                        "folder_pool_deposit",
                        format!(
                            "a folder locks a deposit of {folder_deposit}, and the spendable balance does not cover it and the fee"
                        ),
                    ));
                }
                crate::socialfi::execute_vault_tx(
                    &mut state.vault,
                    &state.nft_registry,
                    &tx.from,
                    vault_tx.clone(),
                )
                .map_err(|e| BudlumError::validation("vault_tx_failed", e.to_string()))?;
                if let Some(folder) = opened {
                    let row = AccountState::nft_folder_row(folder);
                    state
                        .lock_pool_deposit_row(&row, &tx.from, folder_deposit)
                        .map_err(|e| BudlumError::validation("folder_pool_deposit", e))?;
                }
                if let Some(folder) = closed {
                    state
                        .release_pool_deposit_row(&AccountState::nft_folder_row(folder))
                        .map_err(|e| BudlumError::validation("folder_pool_deposit", e))?;
                }
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::PoaOnboarding(poa_tx) => {
                // One arm delegating to the one body
                // (`poa_onboarding::execute_poa_onboarding_tx`) that holds
                // every authority rule. The transaction carries no value; the
                // deposit behind a waiting application is the applicant's own:
                if tx.amount != 0 {
                    return Err(BudlumError::validation(
                        "poa_onboarding_amount_must_be_zero",
                        "a PoA admission transaction commits state; an unspent amount would be silently burned",
                    ));
                }
                crate::registry::poa_onboarding::execute_poa_onboarding_tx(
                    &mut state.poa_onboarding,
                    &tx.from,
                    poa_tx.clone(),
                    state.current_block_height,
                )
                .map_err(|e| BudlumError::validation("poa_onboarding_tx_failed", e.to_string()))?;
                if let Some((domain, applicant)) = poa_tx.application_of(&tx.from) {
                    state
                        .settle_application_deposit(domain, &applicant, tx.fee)
                        .map_err(|e| BudlumError::validation("poa_application_deposit", e))?;
                }
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::Validator(validator_tx) => {
                use crate::validators::ValidatorTx;
                // One set of checks for admission and execution.
                state
                    .check_validator_tx(tx, validator_tx)
                    .map_err(|e| BudlumError::validation(e.code, e.message))?;
                let refuse = |e: crate::validators::ValidatorError| {
                    BudlumError::validation(e.code, e.message)
                };
                let epoch = state.epoch_index;
                if state.spendable_balance(&tx.from) < total_cost {
                    return Err(BudlumError::validation(
                        "validator_vesting_locked",
                        format!(
                            "the bond exceeds the spendable balance (vesting-locked funds cannot be bonded): need {total_cost}"
                        ),
                    ));
                }
                match validator_tx {
                    ValidatorTx::Register(registration) => {
                        let floor = state.class_stake_floor(registration.class, tx.chain_id);
                        state
                            .validator_directory
                            .register_verified(registration, tx.amount, floor, epoch, tx.chain_id)
                            .map_err(refuse)?;
                        if let Some(seat) = &registration.seat {
                            if let Err(message) = state.install_full_validator(
                                registration.owner,
                                tx.amount,
                                &registration.bls_key,
                                &registration.bls_pop,
                                seat,
                                tx.chain_id,
                            ) {
                                state.validator_directory.remove(&registration.owner);
                                return Err(BudlumError::validation(
                                    "validator_seat_install",
                                    message,
                                ));
                            }
                        }
                    }
                    ValidatorTx::ChangeClass { new_class, seat } => {
                        let full_floor = state.full_validator_stake_floor(tx.chain_id);
                        state
                            .validator_directory
                            .request_class_change(
                                &tx.from,
                                *new_class,
                                seat.clone(),
                                full_floor,
                                epoch,
                            )
                            .map_err(refuse)?;
                    }
                    ValidatorTx::RotateOperatorKey { new_operator_key } => {
                        state
                            .validator_directory
                            .request_operator_rotation(&tx.from, new_operator_key.clone(), epoch)
                            .map_err(refuse)?;
                    }
                    ValidatorTx::UpdateCustodyQuota {
                        owner,
                        new_quota_bytes,
                        seq,
                        ..
                    } => {
                        state
                            .validator_directory
                            .request_quota_increase(owner, *new_quota_bytes, *seq, epoch)
                            .map_err(refuse)?;
                    }
                    // ResumeValidator: the suspension lifts
                    // one epoch later via `LivenessTracker::activate_due_resumes`;
                    // absence itself never slashed.
                    ValidatorTx::Resume => {
                        state.liveness.request_resume(&tx.from, epoch);
                    }
                    // The bond of a class without a seat lives in the
                    // directory record, where `Unstake` does not look. It
                    // unbonds, and stays slashable, like any other stake.
                    ValidatorTx::Leave => {
                        let amount = state.validator_directory.leave(&tx.from).map_err(refuse)?;
                        let window = state.registry.params().unbonding_epochs;
                        state
                            .unbonding_queue
                            .push(crate::core::account::UnbondingEntry {
                                address: tx.from,
                                amount,
                                release_epoch: epoch.saturating_add(window),
                            });
                    }
                }
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(total_cost).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::VerifyStark(stmt) => {
                // Phase 5 split-STARK verification carries zero transfer amount;
                // `Claim::Poly` provenance and Stage 2 (`verify_algebra`) are
                // enforced against `AirRegistry` during block aggregation checks,
                // while network eligibility and canonical field/aux bounds are
                // enforced directly here as defense in depth.
                if matches!(
                    crate::core::chain_config::Network::from_chain_id(tx.chain_id),
                    Some(
                        crate::core::chain_config::Network::Mainnet
                            | crate::core::chain_config::Network::Testnet
                    )
                ) {
                    return Err(BudlumError::validation(
                        "verify_stark_network_disabled",
                        "VerifyStark is disabled on Mainnet and Testnet while aggregation mode On is closed",
                    ));
                }
                if tx.amount != 0 {
                    return Err(BudlumError::validation(
                        "verify_stark_amount_nonzero",
                        "a VerifyStark transaction carries no amount",
                    ));
                }
                if tx.claim_refs.is_empty() {
                    return Err(BudlumError::validation(
                        "verify_stark_missing_claim_refs",
                        "a VerifyStark transaction must reference its Claim::Poly digest",
                    ));
                }
                crate::aggregation::air_registry::validate_verify_stark_envelope(stmt).map_err(
                    |err| BudlumError::validation("verify_stark_invalid_envelope", err.to_string()),
                )?;
                if state.spendable_balance(&tx.from) < total_cost {
                    return Err(BudlumError::validation(
                        "insufficient_balance",
                        format!("the fee exceeds the spendable balance: need {total_cost}"),
                    ));
                }
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(total_cost).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::Bud(storage_tx) => {
                // BudTx carries zero explicit transfer amount; RegisterObject
                // (when not deduplicated) and RenewObject additionally collect the
                // deterministic B.U.D. storage fee (95% Custody Endowment,
                // 5% upload gateway / reward pool).
                if tx.amount != 0 {
                    return Err(BudlumError::validation(
                        "bud_amount_nonzero",
                        "a BudTx transaction carries no amount",
                    ));
                }
                if state.spendable_balance(&tx.from) < total_cost {
                    return Err(BudlumError::validation(
                        "insufficient_balance",
                        format!("the fee exceeds the spendable balance: need {total_cost}"),
                    ));
                }

                use crate::bud::content_id::ContentIdKind;
                use crate::bud::fees::custody_endowment_account;
                let public_network = crate::core::chain_config::Network::from_chain_id(tx.chain_id)
                    .is_some_and(|n| n.is_public_network());
                use crate::bud::registry::Registered;
                use crate::bud::tx::{Applied, BudTx};

                let pre_storage_fee = match storage_tx.as_ref() {
                    BudTx::RegisterObject {
                        record,
                        lifetime_epochs,
                        ..
                    } => {
                        let codec_ok = crate::bud::bof1::codec_is_registered(record.codec)
                            && bud_codec::is_open(record.codec)
                            && crate::bud::bof1::codec_is_open_on_testnet(record.codec);
                        let sender_bytes = *tx.from.as_bytes();
                        // Dedup binds to the whole record, as the registry does.
                        let share_confirmed = |e: &crate::bud::registry::ObjectEntry| {
                            e.record.content_id.kind == ContentIdKind::Public
                                && e.custody_stands()
                                && e.record == *record
                        };
                        let will_dedup = state
                            .bud
                            .object(&record.commitment)
                            .is_some_and(|e| {
                                share_confirmed(e)
                                    || (e.owner == sender_bytes
                                        && e.record.content_id.kind != ContentIdKind::Public)
                                    || (e.owner != sender_bytes && {
                                        let scoped = crate::bud::registry::BudRegistry::claimant_scoped_key(
                                            &record.commitment,
                                            &sender_bytes,
                                        );
                                        !state.bud.is_tombstoned(&scoped)
                                            && state.bud.replacement(&scoped).is_none()
                                            && state.bud.object(&scoped).is_some_and(|own| {
                                                share_confirmed(own)
                                                    || own.record.content_id.kind
                                                        != ContentIdKind::Public
                                            })
                                    })
                            })
                            || (record.content_id.kind == ContentIdKind::Public
                                && state
                                    .bud
                                    .public_object(&record.content_id.digest)
                                    .and_then(|k| state.bud.object(&k))
                                    .is_some_and(share_confirmed));
                        if !codec_ok || will_dedup || *lifetime_epochs == 0 {
                            0
                        } else {
                            // A public network holds every new record to the
                            // canonical profile, the lifetime floor and the
                            // network's capacity, before any fee is taken.
                            if public_network {
                                state
                                    .bud
                                    .check_public_registration(record, *lifetime_epochs)
                                    .map_err(|e| {
                                        BudlumError::validation("bud_refused", format!("{e:?}"))
                                    })?;
                            }
                            // An overflowing fee is refused by name, never
                            // charged as zero.
                            state
                                .bud
                                .registration_fee(record, *lifetime_epochs)
                                .map_err(|e| {
                                    BudlumError::validation("bud_refused", format!("{e:?}"))
                                })?
                        }
                    }
                    // A volume pays its placed bytes until its bucket ends,
                    // and never less than the floor of its members. What the
                    // registry would refuse is refused before any fee.
                    BudTx::RegisterVolume {
                        record,
                        members,
                        lifetime_epochs,
                        ..
                    } => {
                        let refuse =
                            |e| BudlumError::validation("bud_refused", format!("{e:?}"));
                        let bud = &state.bud;
                        if public_network {
                            bud.check_public_registration(record, *lifetime_epochs)
                                .map_err(refuse)?;
                        }
                        let epoch = state.epoch_index;
                        bud.check_volume(record, members, epoch).map_err(refuse)?;
                        bud.volume_fee(record, members.count, epoch, *lifetime_epochs)
                            .map_err(refuse)?
                    }
                    BudTx::CompactVolume {
                        old,
                        record,
                        members,
                        ..
                    } => {
                        let refuse =
                            |e| BudlumError::validation("bud_refused", format!("{e:?}"));
                        let epoch = state.epoch_index;
                        state
                            .bud
                            .check_volume(record, members, epoch)
                            .map_err(refuse)?;
                        state
                            .bud
                            .compaction_fee(tx.from.as_bytes(), old, record, members, epoch)
                            .map_err(refuse)?
                    }
                    // Parity pays its placed bytes until its data object
                    // ends. The data object met the shortest lifetime, so
                    // only the network's room is asked again.
                    BudTx::RegisterOuter {
                        record,
                        outer_of,
                        parity,
                        ..
                    } => {
                        let refuse =
                            |e| BudlumError::validation("bud_refused", format!("{e:?}"));
                        let fee = state
                            .bud
                            .outer_fee(
                                tx.from.as_bytes(),
                                outer_of,
                                *parity,
                                record,
                                state.epoch_index,
                            )
                            .map_err(refuse)?;
                        if public_network {
                            state.bud.check_capacity(record).map_err(refuse)?;
                        }
                        fee
                    }
                    // The ticket's atoms are locked in its own account.
                    BudTx::OpenUploadTicket { terms, .. } => terms.max_fee,
                    // A bond or a deposit is locked in the bonds' account. An
                    // object a domain publishes its data as is read by its
                    // own bytes, so it stays as it was written.
                    BudTx::ReencodeObject { old, new, .. } => {
                        if state.settlement.domain_data.holds(old) {
                            return Err(BudlumError::validation(
                                "bud_refused",
                                "a domain's data object is not re-encoded",
                            ));
                        }
                        state
                            .bud
                            .reencode_quote(tx.from.as_bytes(), old, new)
                            .map_err(|e| BudlumError::validation("bud_refused", format!("{e:?}")))?
                            .bond
                    }
                    // Points for the board, or a sealed volume: both are
                    // priced by their bytes alone.
                    BudTx::BuyTickets {
                        season,
                        class,
                        blinded,
                        ..
                    } => {
                        state
                            .bud
                            .check_purchase(*season, *class, blinded, state.epoch_index)
                            .map_err(|e| BudlumError::validation("bud_refused", format!("{e:?}")))?
                            .1
                    }
                    BudTx::RegisterSealedVolume { class, .. } => {
                        state.bud.sealed_volume_fee(*class)
                    }
                    BudTx::ChallengeReencode { old, .. } => state
                        .bud
                        .challenge_deposit(old)
                        .map_err(|e| BudlumError::validation("bud_refused", format!("{e:?}")))?,
                    // A QR video pays its storage, the life of what it
                    // leans on up to its own end, and its sources' share.
                    BudTx::RegisterFilm {
                        record,
                        sources,
                        head,
                        lifetime_epochs,
                        ..
                    } => {
                        let refuse =
                            |e| BudlumError::validation("bud_refused", format!("{e:?}"));
                        let fees = state
                            .bud
                            .film_fees(
                                tx.from.as_bytes(),
                                (record, sources, head),
                                *lifetime_epochs,
                            )
                            .map_err(refuse)?;
                        if public_network && fees != crate::bud::registry::MapFees::default() {
                            state
                                .bud
                                .check_public_registration(record, *lifetime_epochs)
                                .map_err(refuse)?;
                        }
                        fees.total().map_err(refuse)?
                    }
                    // A map pays its storage, the extension of its bases
                    // to its end and, when public, the reference share into
                    // the foreign bases' endowments; a map already standing
                    // pays nothing. A map the registry would refuse is
                    // refused here, before any fee.
                    BudTx::RegisterMap {
                        record,
                        bases,
                        parts,
                        lifetime_epochs,
                        ..
                    } => {
                        let fees = state
                            .bud
                            .map_fees(
                                tx.from.as_bytes(),
                                record,
                                bases,
                                parts,
                                *lifetime_epochs,
                            )
                            .map_err(|e| BudlumError::validation("bud_refused", format!("{e:?}")))?;
                        if public_network && fees != crate::bud::registry::MapFees::default() {
                            state
                                .bud
                                .check_public_registration(record, *lifetime_epochs)
                                .map_err(|e| {
                                    BudlumError::validation("bud_refused", format!("{e:?}"))
                                })?;
                        }
                        fees.total()
                            .map_err(|e| BudlumError::validation("bud_refused", format!("{e:?}")))?
                    }
                    BudTx::ReplaceObject {
                        old_object,
                        new_record,
                        ..
                    } => {
                        if !crate::bud::replace::replace_object_is_open(
                            tx.chain_id,
                            state.current_block_height,
                        ) {
                            return Err(BudlumError::validation(
                                "bud_refused",
                                "object replacement is closed on this network",
                            ));
                        }
                        // Match `BudRegistry::replace_object`: replacement mints a fresh
                        // `ObjectEndowment` covering `remaining_epochs`, so collect the
                        // exact storage fee from the sender up front.
                        let codec_ok =
                            crate::bud::bof1::codec_is_registered(new_record.codec)
                                && bud_codec::is_open(new_record.codec)
                                && crate::bud::bof1::codec_is_open_on_testnet(
                                    new_record.codec,
                                );
                        if codec_ok {
                            state
                                .bud
                                .replacement_fee(old_object, new_record, state.epoch_index)
                                .map_err(|e| {
                                    BudlumError::validation("bud_refused", format!("{e:?}"))
                                })?
                        } else {
                            0
                        }
                    }
                    BudTx::RenewObject {
                        object,
                        extra_epochs,
                        ..
                    } => {
                        // The registry's one renewal price: the object and
                        // every base extended to its new end.
                        state
                            .bud
                            .renewal_fee(object, *extra_epochs)
                            .map_err(|e| BudlumError::validation("bud_refused", format!("{e:?}")))?
                    }
                    BudTx::PayFallbackView {
                        object,
                        amount_atoms,
                        ..
                    } if *amount_atoms >= crate::bud::view::MIN_PAID_VIEW_FEE_ATOMS
                        && !state.bud.is_tombstoned(object)
                        && state
                            .bud
                            .resolve_live_object(object)
                            .is_some_and(|(_, o)| {
                                o.record.content_id.kind == ContentIdKind::Public
                            }) =>
                    {
                        *amount_atoms
                    }
                    // A reference to another account's public object pays
                    // its share; a delete or a burn that hands the object
                    // over pays the handover fee. Both go to the object's
                    // endowment, and a refused transaction pays neither.
                    BudTx::BindNft { object, .. } => state
                        .bud
                        .reference_fee(tx.from.as_bytes(), object, state.epoch_index)
                        .map_err(|e| BudlumError::validation("bud_refused", format!("{e:?}")))?,
                    BudTx::DeleteObject { object } => {
                        state.bud.handover_fee(object, tx.from.as_bytes(), None)
                    }
                    BudTx::BurnReference { nft } => state.bud.nft_object(nft).map_or(0, |key| {
                        state.bud.handover_fee(&key, tx.from.as_bytes(), Some(nft))
                    }),
                    // A party record pays the minimum fee for every started
                    // year, all of it to the custody endowment account; a
                    // record the registry would refuse is refused here,
                    // before any fee.
                    BudTx::RegisterPartyRecord {
                        session_id,
                        parties,
                        heads,
                        lifetime_epochs,
                    } => {
                        let validators: std::collections::BTreeSet<[u8; 32]> = parties
                            .iter()
                            .filter(|p| state.validator_directory.get(&Address::from(**p)).is_some())
                            .copied()
                            .collect();
                        state
                            .bud
                            .check_party_record(
                                tx.from.as_bytes(),
                                &crate::bud::registry::PartyClaim {
                                    session_id,
                                    parties,
                                    heads,
                                    lifetime_epochs: *lifetime_epochs,
                                },
                                &validators,
                                state.epoch_index,
                            )
                            .map_err(|e| BudlumError::validation("bud_refused", format!("{e:?}")))?
                    }
                    BudTx::RenewPartyRecord {
                        record,
                        extra_epochs,
                    } => state
                        .bud
                        .check_party_renewal(tx.from.as_bytes(), record, *extra_epochs)
                        .map_err(|e| BudlumError::validation("bud_refused", format!("{e:?}")))?,
                    // The release fee is escrowed for the board members.
                    BudTx::ConsumeGrant { fee_atoms, .. } => *fee_atoms,
                    // A requested audit pays its holders' fee into the
                    // reward stream of the next epoch.
                    BudTx::RequestAudit {
                        object, segment, ..
                    } => state
                        .bud
                        .request_fee(object, *segment)
                        .map_err(|e| BudlumError::validation("bud_refused", format!("{e:?}")))?,
                    // A listing's bond and a purchase's price go to the
                    // sale escrow.
                    BudTx::ListForSale { bond_atoms, .. } => *bond_atoms,
                    BudTx::BuySale { listing, .. } => state
                        .bud
                        .sales()
                        .listing(listing)
                        .map_or(0, |l| l.price_atoms),
                    _ => 0,
                };

                // The signer's own bound: the price follows the holders of the
                // block that runs the transaction, not those of its quote.
                if let BudTx::RegisterObject {
                    max_fee: Some(max), ..
                }
                | BudTx::RegisterMap {
                    max_fee: Some(max), ..
                }
                | BudTx::RegisterVolume {
                    max_fee: Some(max), ..
                }
                | BudTx::CompactVolume {
                    max_fee: Some(max), ..
                }
                | BudTx::RegisterOuter {
                    max_fee: Some(max), ..
                }
                | BudTx::RegisterFilm {
                    max_fee: Some(max), ..
                }
                | BudTx::BuyTickets {
                    max_fee: Some(max), ..
                }
                | BudTx::RegisterSealedVolume {
                    max_fee: Some(max), ..
                }
                | BudTx::RenewObject {
                    max_fee: Some(max), ..
                } = storage_tx.as_ref()
                {
                    if pre_storage_fee > *max {
                        return Err(BudlumError::validation(
                            "bud_fee_above_max",
                            format!("the storage fee {pre_storage_fee} is above the signed bound {max}"),
                        ));
                    }
                }

                // A registration a ticket pays for costs its signer the
                // transaction fee alone.
                let from_ticket = match storage_tx.as_ref() {
                    BudTx::RegisterObject {
                        ticket: Some(ticket),
                        record,
                        gateway,
                        lifetime_epochs,
                        ..
                    } => Some((*ticket, record, *gateway, *lifetime_epochs, record.content_id.len)),
                    // Its parts brought their own content: a map is counted
                    // by its own bytes.
                    BudTx::RegisterMap {
                        ticket: Some(ticket),
                        record,
                        gateway,
                        lifetime_epochs,
                        ..
                    } => Some((*ticket, record, *gateway, *lifetime_epochs, record.object_len)),
                    _ => None,
                };
                if let Some((ticket, record, gateway, lifetime, bytes)) = &from_ticket {
                    state
                        .bud
                        .check_ticket(
                            ticket,
                            tx.from.as_bytes(),
                            *gateway,
                            (record.class, *bytes),
                            *lifetime,
                            pre_storage_fee,
                        )
                        .map_err(|e| BudlumError::validation("bud_refused", format!("{e:?}")))?;
                }
                let signer_pays = if from_ticket.is_some() { 0 } else { pre_storage_fee };
                let required_total = total_cost.checked_add(signer_pays).ok_or_else(|| {
                    BudlumError::validation("bud_fee_overflow", "storage fee overflow")
                })?;
                if state.spendable_balance(&tx.from) < required_total {
                    return Err(BudlumError::validation(
                        "insufficient_balance",
                        format!(
                            "the storage fee + tx fee exceeds the spendable balance: need {required_total}"
                        ),
                    ));
                }
                let endowment_acct = custody_endowment_account();
                // The gateway share is paid to the gateway the upload's
                // receipt names; without one it stays in the endowment. It
                // never goes to a general reward pool.
                let gateway_acct = storage_tx
                    .paid_gateway(tx.from.as_bytes())
                    .map_or(endowment_acct, Address::from);
                if pre_storage_fee > 0 {
                    state
                        .get_balance(&endowment_acct)
                        .checked_add(pre_storage_fee)
                        .ok_or_else(|| {
                            BudlumError::validation(
                                "balance_overflow",
                                "custody endowment balance overflow",
                            )
                        })?;
                    state
                        .get_balance(&gateway_acct)
                        .checked_add(pre_storage_fee)
                        .ok_or_else(|| {
                            BudlumError::validation(
                                "balance_overflow",
                                "gateway balance overflow",
                            )
                        })?;
                }

                let mut validator_keys = std::collections::BTreeMap::new();
                match storage_tx.as_ref() {
                    BudTx::RegisterObject { record, .. }
                    | BudTx::RegisterMap { record, .. }
                    | BudTx::RegisterVolume { record, .. }
                    | BudTx::CompactVolume { record, .. }
                    | BudTx::RegisterFilm { record, .. }
                    | BudTx::RegisterOuter { record, .. } => {
                        // Content bound to a Pollen asset is sold, so it must
                        // never enter the public class where anyone holding
                        // its digest could confirm it or fetch it unpaid.
                        // The transaction names no holders: the placement is
                        // drawn by rule from the custodian directory.
                        if record.content_id.kind == ContentIdKind::Public {
                            state
                                .marketplace
                                .check_content_may_be_public(&record.content_id)
                                .map_err(|e| BudlumError::validation("bud_refused", e))?;
                        }
                    }
                    // The parties the validator directory holds; the
                    // registry refuses a record naming anyone else.
                    BudTx::RegisterPartyRecord { parties, .. } => {
                        for party in parties {
                            if let Some(r) = state.validator_directory.get(&Address::from(*party)) {
                                validator_keys.insert(*party, r.operator_key.clone());
                            }
                        }
                    }
                    BudTx::ReplaceObject { attestations, .. } => {
                        for att in attestations {
                            let v_addr = Address::from(att.validator);
                            // Never fall back to `validator_directory` when a validator is
                            // present in consensus state but slashed, jailed, or inactive.
                            // A storage attestation is signed by the operator
                            // service key of the directory record; a lane key
                            // signs consensus seals only.
                            let directory_key = || {
                                state
                                    .validator_directory
                                    .get(&v_addr)
                                    .filter(|r| !r.operator_key.is_empty())
                                    .map(|r| r.operator_key.clone())
                            };
                            let key_opt = match state.get_validator(&v_addr) {
                                Some(v) => {
                                    if v.active && !v.slashed && !v.jailed && v.stake > 0 {
                                        directory_key()
                                    } else {
                                        None
                                    }
                                }
                                None => directory_key(),
                            };
                            if let Some(pk) = key_opt {
                                validator_keys.insert(att.validator, pk);
                            }
                        }
                        // Once both lanes run, a replacement needs attesters
                        // from each: a staked validator and a bonded
                        // work-lane member.
                        if crate::settlement::hub_gate::ldf_running(state) {
                            let in_a = attestations.iter().any(|att| {
                                state
                                    .get_validator(&Address::from(att.validator))
                                    .is_some_and(|v| v.stake > 0 && v.is_eligible(state.epoch_index))
                            });
                            let in_b = attestations.iter().any(|att| {
                                state
                                    .settlement
                                    .work_lane
                                    .members
                                    .get(&att.validator)
                                    .is_some_and(|m| m.bond > 0)
                            });
                            crate::settlement::hub_gate::admit_with(
                                state,
                                crate::consensus::universal_finality::GatedAction::BudSuccessorOrReplace,
                                0,
                                |c| c.both_lane_attesters = in_a && in_b,
                            )
                            .map_err(|e| {
                                BudlumError::validation(
                                    "bud_refused",
                                    format!("a replacement needs attesters from both lanes: {e}"),
                                )
                            })?;
                        }
                    }
                    _ => {}
                }

                let epoch = state.epoch_index;
                let mut verified_storage_tx = storage_tx.as_ref().clone();
                match &mut verified_storage_tx {
                    BudTx::ReplaceObject { proposer_stake, .. } => {
                        // Derive proposer stake from consensus validator state, never trusting caller input.
                        *proposer_stake = state.get_validator(&tx.from).map_or(0, |v| v.stake);
                    }
                    BudTx::RegisterBoardKey { lane, .. } => {
                        // A board member's lane is read from the validator
                        // sets, never from the transaction.
                        *lane = state.board_lane_of(&tx.from);
                    }
                    BudTx::ConsumeGrant { height, .. } => {
                        // Members release once a final checkpoint covers
                        // this block, so the height is the chain's own.
                        *height = state.current_block_height;
                    }
                    BudTx::OpenUploadTicket { nonce, .. } | BudTx::BuyTickets { nonce, .. } => {
                        *nonce = tx.nonce;
                    }
                    BudTx::VoteTicketPrice {
                        stake, electorate, ..
                    } => {
                        *stake = state
                            .get_validator(&tx.from)
                            .filter(|v| v.is_eligible(state.epoch_index))
                            .map_or(0, |v| v.stake);
                        *electorate = state.get_total_stake();
                    }
                    BudTx::CloseUploadTicket {
                        ticket,
                        claim,
                        keys,
                        signature,
                    } => check_ticket_claim(
                        state,
                        tx.chain_id,
                        tx.from.as_bytes(),
                        ticket,
                        *claim,
                        keys,
                        signature,
                    )?,
                    _ => {}
                }
                // Minting over a member binds in the same step: everything
                // the binding asks is checked before the NFT exists.
                if let BudTx::MintMemberNft {
                    volume,
                    member,
                    meta,
                } = storage_tx.as_ref()
                {
                    let nft = mint_member_nft(state, &tx.from, volume, member, meta)?;
                    verified_storage_tx = BudTx::BindMemberNft {
                        nft,
                        volume: *volume,
                        member: member.clone(),
                    };
                }
                let verified_nft_owner = match &verified_storage_tx {
                    BudTx::BindNft { nft, .. }
                    | BudTx::BindMemberNft { nft, .. }
                    | BudTx::MoveNft { nft, .. } => state
                        .nft_registry
                        .signer_owns_bud_nft_id(&tx.from, nft)
                        .then_some(*tx.from.as_bytes()),
                    // A party NFT is owned by the signer and names the
                    // record it binds to.
                    BudTx::BindPartyNft { nft, record } => state
                        .nft_registry
                        .signer_owns_bud_nft_id_over(&tx.from, nft, record)
                        .then_some(*tx.from.as_bytes()),
                    _ => None,
                };
                // A retirement moves NFTs too: each move is planned on the NFT
                // registry, and the head each record will hold is handed to
                // the storage registry, so a tampered chain cannot match it.
                let retire_plans = match &mut verified_storage_tx {
                    BudTx::CompleteRetire { object, evidence } => {
                        // Every move must be LDF-final before the base's shares
                        // go: the last settlement happened by the end of its
                        // epoch, and that block's checkpoint must be final.
                        let last_settled = state
                            .bud
                            .retirement(object)
                            .and_then(|r| r.rebases.iter().filter_map(|rb| rb.settled_at).max());
                        if let Some(epoch_settled) = last_settled {
                            let epoch_len = crate::core::chain_config::epoch_len_for_chain_id(
                                tx.chain_id,
                            );
                            let by_height = epoch_settled.saturating_add(1).saturating_mul(epoch_len);
                            crate::settlement::hub_gate::admit(
                                state,
                                crate::consensus::universal_finality::GatedAction::BudShareRelease,
                                by_height,
                            )
                            .map_err(|e| {
                                BudlumError::validation(
                                    "bud_refused",
                                    format!("the retirement's moves wait for hub finality: {e}"),
                                )
                            })?;
                        }
                        let plans = plan_retire_moves(state, object);
                        for ev in evidence.iter_mut() {
                            ev.head = plans
                                .iter()
                                .find(|(nft, _)| *nft == ev.nft)
                                .map_or([0u8; 32], |(_, plan)| *plan.head());
                        }
                        plans
                    }
                    _ => Vec::new(),
                };
                // A move changes the NFT's lineage in the same step: the link
                // is checked before the storage registry changes and written
                // only after it did, so either both move or neither does.
                let nft_move = match &verified_storage_tx {
                    BudTx::MoveNft {
                        nft,
                        object,
                        sealed_meta,
                    } => Some(plan_nft_move(state, &tx.from, nft, object, *sealed_meta, epoch)?),
                    // An NFT minted over a party record moves with the
                    // record's promotion: bound to the sealed object that
                    // holds the session's archive, its lineage names it.
                    BudTx::BindMemberNft {
                        nft,
                        volume,
                        member,
                    } => plan_member_move(state, &tx.from, nft, volume, member, epoch)?,
                    BudTx::BindNft { nft, object } => plan_party_promotion(state, &tx.from, nft, object, epoch)?,
                    _ => None,
                };
                // A view grant may stand for ever and a catalog pointer does:
                // past what the tables carry freely each locks a deposit.
                let lasting_row = match storage_tx.as_ref() {
                    BudTx::IssueViewGrant { row, .. } => Some((
                        AccountState::view_grant_row(&row.grant_tag),
                        state.bud.view_grant_deposit(),
                    )),
                    BudTx::SetCatalog { tag, .. } => Some((
                        AccountState::catalog_row(tag),
                        state.bud.catalog_deposit(tag),
                    )),
                    _ => None,
                };
                // A sealed volume and its NFT are one step, and a sealed NFT
                // is issued against the NFT registry.
                state
                    .bud
                    .begin_fees(storage_tx.paid_gateway(tx.from.as_bytes()).is_some());
                let sealed = match &verified_storage_tx {
                    BudTx::RegisterSealedVolume { class, record, .. } => Some(
                        super::sealed::store_volume(state, *tx.from.as_bytes(), *class, record)?,
                    ),
                    BudTx::IssueSealedNft {
                        volume_nft,
                        item,
                        proof,
                        moves,
                        object,
                    } => {
                        super::sealed::issue(
                            state,
                            &tx.from,
                            *volume_nft,
                            (item, proof, moves),
                            object,
                        )?;
                        Some(Applied::SealedMoved)
                    }
                    _ => None,
                };
                let witnessed = crate::bud::tx::apply_with_witness(
                    &mut state.bud,
                    tx.from.as_bytes(),
                    &verified_storage_tx,
                    (!stripped).then_some(tx.custody_proofs.as_slice()),
                    epoch,
                );
                let applied = match (sealed, witnessed) {
                    (Some(applied), _) => Ok(applied),
                    (None, Some(applied)) => applied,
                    (None, None) => crate::bud::tx::apply_with_validators_and_nft_owner(
                        &mut state.bud,
                        *tx.from.as_bytes(),
                        verified_storage_tx,
                        (tx.chain_id, epoch),
                        &validator_keys,
                        verified_nft_owner,
                        &state.scheme_registry,
                    ),
                }
                .map_err(|e| BudlumError::validation("bud_refused", format!("{e:?}")))?;
                if let Some(plan) = nft_move {
                    state.nft_registry.commit_rebind(plan);
                }
                for (_, plan) in retire_plans {
                    state.nft_registry.commit_rebind(plan);
                }
                // The base is gone: only now does its burning NFT go.
                if let Applied::RetireCompleted(Some((nft, holder))) = applied {
                    let holder = Address::from(holder);
                    if let Some(id) = state.nft_registry.owned_id_for_bud_nft(&holder, &nft) {
                        state
                            .nft_registry
                            .burn(id, &holder)
                            .map_err(|e| BudlumError::validation("nft_burn_failed", e.to_string()))?;
                        // The burn door's folder checks never ran on this
                        // path: a listing of the deleted token would lock
                        // its folder, or a folder it was, for good.
                        state.forget_folder_token(id);
                    }
                }

                let charged_storage_fee = match applied {
                    Applied::Registered(Registered::Deduplicated(_)) => 0,
                    Applied::Registered(Registered::New(_))
                    | Applied::Replaced(_)
                    | Applied::Renewed(_)
                    | Applied::PaidFallbackView => pre_storage_fee,
                    Applied::BoundPaying(fee)
                    | Applied::HandedOver(fee)
                    | Applied::PartyPaid(fee)
                    | Applied::AuditRequested(fee)
                    | Applied::TicketsBought(_, fee)
                    | Applied::SealedVolumeStored(_, fee) => fee,
                    _ => 0,
                };
                // A board grant's release fee sits in that grant's own
                // escrow account until the members report.
                let board_escrow = match storage_tx.as_ref() {
                    BudTx::ConsumeGrant { grant_tag, .. } | BudTx::ReportRelease { grant_tag } => {
                        Some(Address::from(crate::bud::key_release::escrow_account(
                            grant_tag,
                        )))
                    }
                    _ => None,
                };
                let (escrow_deposit, escrow_payout) = match applied {
                    Applied::GrantConsumed(fee) => (fee, 0),
                    Applied::ReleaseReported(paid) => (0, paid),
                    _ => (0, 0),
                };
                // A sale step pays into the sale escrow and out of it to the
                // parties the book names, never from thin air: the book
                // tracks whose every escrowed atom is.
                let sale_flow = match applied {
                    Applied::SaleMoved(flow) => flow,
                    _ => crate::data_market::sale::SaleFlow::default(),
                };
                let signer_fee = match &from_ticket {
                    Some((ticket, _, _, _, bytes)) if !matches!(
                        applied,
                        Applied::Registered(Registered::Deduplicated(_))
                    ) => {
                        state.bud.spend_ticket(ticket, *bytes, charged_storage_fee);
                        move_atoms(
                            state,
                            &Address::from(crate::bud::registry::ticket_account(ticket)),
                            None,
                            charged_storage_fee,
                        )?;
                        0
                    }
                    Some(_) => 0,
                    None => charged_storage_fee,
                };
                let ticket_lock = match applied {
                    Applied::TicketOpened(_, atoms) | Applied::ReencodeLocked(atoms) => atoms,
                    _ => 0,
                };
                let final_debit = total_cost
                    .checked_add(signer_fee)
                    .and_then(|d| d.checked_add(ticket_lock))
                    .and_then(|d| d.checked_add(escrow_deposit))
                    .and_then(|d| d.checked_add(sale_flow.deposit))
                    .ok_or_else(|| {
                        BudlumError::validation("bud_fee_overflow", "storage fee overflow")
                    })?;
                if let Some((row, deposit)) = lasting_row.filter(|(_, deposit)| *deposit > 0) {
                    state
                        .lock_crowded_row(&row, &tx.from, final_debit, deposit)
                        .map_err(|e| BudlumError::validation("crowded_table_deposit", e))?;
                }

                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(final_debit).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;

                match applied {
                    Applied::TicketOpened(id, atoms) => {
                        let account = state.get_or_create(&Address::from(
                            crate::bud::registry::ticket_account(&id),
                        ));
                        account.balance = account.balance.checked_add(atoms).ok_or_else(|| {
                            BudlumError::validation("balance_overflow", "ticket balance overflow")
                        })?;
                    }
                    Applied::ReencodeLocked(atoms) => {
                        let account = state
                            .get_or_create(&Address::from(crate::bud::registry::reencode_account()));
                        account.balance = account.balance.checked_add(atoms).ok_or_else(|| {
                            BudlumError::validation("balance_overflow", "bond balance overflow")
                        })?;
                    }
                    Applied::TicketClosed(pay) => {
                        let from =
                            Address::from(crate::bud::registry::ticket_account(&pay.ticket));
                        move_atoms(state, &from, Some(&tx.from), pay.to_gateway)?;
                        let owner = Address::from(pay.owner);
                        move_atoms(state, &from, Some(&owner), pay.to_owner)?;
                    }
                    _ => {}
                }

                let sale_escrow = Address::from(crate::data_market::sale::escrow_account());
                if sale_flow.deposit > 0 {
                    let acc = state.get_or_create(&sale_escrow);
                    acc.balance = acc.balance.checked_add(sale_flow.deposit).ok_or_else(|| {
                        BudlumError::validation("balance_overflow", "sale escrow balance overflow")
                    })?;
                }
                for (to, atoms) in sale_flow.payouts {
                    if atoms == 0 {
                        continue;
                    }
                    let acc = state.get_or_create(&sale_escrow);
                    acc.balance = acc.balance.checked_sub(atoms).ok_or_else(|| {
                        BudlumError::validation("balance_underflow", "sale escrow holds less than owed")
                    })?;
                    let payee = state.get_or_create(&Address::from(to));
                    payee.balance = payee.balance.checked_add(atoms).ok_or_else(|| {
                        BudlumError::validation("balance_overflow", "balance overflow")
                    })?;
                }

                if let Some(escrow) = board_escrow {
                    if escrow_deposit > 0 {
                        let acc = state.get_or_create(&escrow);
                        acc.balance = acc.balance.checked_add(escrow_deposit).ok_or_else(|| {
                            BudlumError::validation("balance_overflow", "escrow balance overflow")
                        })?;
                    }
                    if escrow_payout > 0 {
                        let acc = state.get_or_create(&escrow);
                        acc.balance = acc.balance.checked_sub(escrow_payout).ok_or_else(|| {
                            BudlumError::validation("balance_underflow", "escrow holds less than owed")
                        })?;
                        let to = state.get_or_create(&tx.from);
                        to.balance = to.balance.checked_add(escrow_payout).ok_or_else(|| {
                            BudlumError::validation("balance_overflow", "balance overflow")
                        })?;
                    }
                }

                if charged_storage_fee > 0 {
                    // The registry split each deposit; the account keeps
                    // exactly what the endowments count.
                    let gateway_share = state.bud.gateway_share().min(charged_storage_fee);
                    // What a lane or an epoch step registers pays no gateway.
                    state.bud.begin_fees(false);
                    let endowment_share = charged_storage_fee - gateway_share;
                    if endowment_share > 0 {
                        let end_acc = state.get_or_create(&endowment_acct);
                        end_acc.balance = end_acc
                            .balance
                            .checked_add(endowment_share)
                            .ok_or_else(|| {
                                BudlumError::validation(
                                    "balance_overflow",
                                    "custody endowment balance overflow",
                                )
                            })?;
                    }
                    if gateway_share > 0 {
                        let gw_acc = state.get_or_create(&gateway_acct);
                        gw_acc.balance = gw_acc
                            .balance
                            .checked_add(gateway_share)
                            .ok_or_else(|| {
                                BudlumError::validation(
                                    "balance_overflow",
                                    "gateway balance overflow",
                                )
                            })?;
                    }
                }
            }
            TransactionType::AuthPolicy(policy_tx) => {
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "auth_policy_shape",
                        "a policy change requires zero amount, zero recipient and empty data",
                    ));
                }
                let registry = state.scheme_registry.clone();
                // A change carried by a transaction of another form (or a
                // claimed one) has no policy authority of its sender: only a
                // root signature inside the change can then make it.
                let authority = policy_authority.unwrap_or(
                    crate::account_abstraction::auth_policy::Authority::Policy {
                        mode: crate::crypto::auth_policy::Mode::Session,
                        leaves: Vec::new(),
                        session: None,
                    },
                );
                let ctx = crate::account_abstraction::auth_policy::ChangeContext {
                    chain_id: tx.chain_id,
                    from: &tx.from,
                    authority: &authority,
                    height: state.current_block_height,
                    alarm_restrict: state.quantum_alarm_restricts(),
                    fee: tx.fee,
                };
                state
                    .auth_policies
                    .apply(&registry, &ctx, policy_tx)
                    .map_err(|e| BudlumError::validation("auth_policy_refused", e.to_string()))?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::Lane(lane_tx) => {
                if tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "lane_tx_shape",
                        "a lane transaction requires zero recipient and empty data",
                    ));
                }
                let ctx = crate::consensus::ldf::lane_tx::LaneTxContext {
                    sender: tx.from,
                    amount: tx.amount,
                    epoch: state.epoch_index,
                    height: state.current_block_height,
                    chain_id: tx.chain_id,
                };
                crate::consensus::ldf::lane_tx::apply(state, &ctx, lane_tx)
                    .map_err(|e| BudlumError::validation("lane_tx_refused", e.to_string()))?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
                if matches!(lane_tx, crate::consensus::ldf::lane_tx::LaneTx::HeirSync(_)) {
                    Self::execute_door_entries(state);
                }
            }
            TransactionType::RoleBond { role } => {
                // The verifier family's production
                // registration door. The bond is the signed amount; the role
                // seat is the signed id; nothing else crosses.
                if tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "role_bond_shape",
                        "a role bond requires zero recipient and empty data",
                    ));
                }
                let role = crate::registry::role::RoleId(*role);
                state
                    .bond_role(&tx.from, role, tx.amount)
                    .map_err(|e| BudlumError::validation("role_bond_failed", e.to_string()))?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::RelayCrossDomainMessage(message) => {
                // The door the registration used to reach through the public
                // RPC and the gossip side channel, both of which wrote the
                // message registry outside a block. The transaction signature
                // is the authentication: the carried message names `tx.from`
                // as its sender (`validate_transaction_with_context` refuses
                // anything else) and travels with an empty envelope, so the
                // relayer that signs the transaction is the relayer that
                // registers the message.
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "relay_message_shape",
                        "a relayed cross-domain message requires zero amount, zero recipient and empty data",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "insufficient_balance_for_fee",
                        "insufficient balance for the cross-domain relay fee",
                    ));
                }
                state
                    .registry
                    .ensure_active_relayer(&tx.from)
                    .map_err(|e| BudlumError::validation("relay_not_relayer", e.to_string()))?;
                if message.sender != tx.from {
                    return Err(BudlumError::validation(
                        "relay_sender_mismatch",
                        "the relayed message must name the transaction signer as its sender",
                    ));
                }
                if !message.sender_signature.is_empty() || !message.sender_public_key.is_empty() {
                    return Err(BudlumError::validation(
                        "relay_envelope_must_be_empty",
                        "a relayed message is authenticated by its transaction, so its own \
                         signature envelope must be empty",
                    ));
                }
                crate::cross_domain::message::register_relayed_cross_domain_on_state(
                    state, message,
                )
                .map_err(|e| {
                    BudlumError::validation("cross_domain_message_failed", e)
                })?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::RoleUnbond { role } => {
                // The unbonding half of the `RoleBond` door. The role id is
                // the whole payload; the bond stays locked and slashable
                // until the governance window passes.
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "role_unbond_shape",
                        "a role unbond requires zero amount, zero recipient and empty data",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "insufficient_balance_for_fee",
                        "insufficient balance for the role unbond fee",
                    ));
                }
                let role = crate::registry::role::RoleId(*role);
                state
                    .begin_role_bond_unbonding(&tx.from, role)
                    .map_err(|e| BudlumError::validation("role_unbond_failed", e))?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::RoleWithdraw { role } => {
                // The refund half: the registry removes the registration and
                // the stake returns to the balance in this block.
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "role_withdraw_shape",
                        "a role withdraw requires zero amount, zero recipient and empty data",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "insufficient_balance_for_fee",
                        "insufficient balance for the role withdraw fee",
                    ));
                }
                let role = crate::registry::role::RoleId(*role);
                state
                    .withdraw_role_bond(&tx.from, role)
                    .map_err(|e| BudlumError::validation("role_withdraw_failed", e))?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::BridgeBurn(burn) => {
                // A burn moves the transfer's units back out of the burner and
                // writes `bridge_state`; both are in the state root, so this is
                // a transaction rather than an RPC mutation. The carried amount
                // is refused: the amount is the transfer row's, and a caller
                // that could name one would name a different one.
                if tx.amount != 0 {
                    return Err(BudlumError::validation(
                        "bridge_burn_amount_must_be_zero",
                        "a bridge burn takes its amount from the transfer row; it cannot carry one",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "insufficient_balance_for_fee",
                        "insufficient balance for the bridge burn fee",
                    ));
                }
                // The authority is the HOLDER's signature, checked here before
                // the shared body runs. The body separately refuses a burner
                // that is not the row's holder, so the two together mean a burn
                // can only happen for the account it debits, and only with that
                // account's consent - the transaction signer is just the fee
                // payer. Without this, the ordinary transaction path would let
                // any funded account burn somebody else's minted balance.
                let holder = state
                    .bridge_state
                    .get_transfer(&burn.message_id)
                    .map(|transfer| transfer.recipient)
                    .ok_or_else(|| {
                        BudlumError::validation(
                            "bridge_burn_failed",
                            "Unknown bridge transfer".to_string(),
                        )
                    })?;
                // A holder that sends the burn itself has already given that
                // consent: the transaction's own signature covers every field
                // of the burn payload (`encode_transaction_type_payload`), and
                // it was verified before execution - under the account policy
                // (`TxV10`), the only form mainnet admits. The separate holder
                // authorization only knows Ed25519-keyed addresses, which a
                // policy account never is, so demanding it from a sender that
                // IS the holder left every policy account unable to burn its
                // bridged units at all. A carried authorization is still
                // checked, whoever sends it.
                let sent_by_holder = tx.from == holder
                    && burn.holder_public_key.is_empty()
                    && burn.holder_signature.is_empty();
                if !sent_by_holder {
                    burn.verify_holder_authorization_in(
                        &state.scheme_registry,
                        holder,
                        tx.chain_id,
                    )
                    .map_err(|e| BudlumError::validation("bridge_burn_failed", e))?;
                }
                crate::cross_domain::bridge::apply_burn_to_state(
                    state,
                    &crate::cross_domain::bridge::BridgeBurnParams {
                        message_id: burn.message_id,
                        domain: burn.domain,
                        domain_height: burn.domain_height,
                        event_index: burn.event_index,
                        expiry_height: burn.expiry_height,
                        recipient_eth: burn.recipient_eth,
                    },
                    holder,
                )
                .map_err(|e| BudlumError::validation("bridge_burn_failed", e))?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::CrossDomainMessage(message) => {
                // The door that used to insert into `message_registry` from the
                // request path. The registry is in the state root, so a node
                // that served the call and one that did not disagreed until the
                // next state sync.
                if tx.amount != 0 {
                    return Err(BudlumError::validation(
                        "cross_domain_message_amount_must_be_zero",
                        "registering a cross-domain message moves no value",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "insufficient_balance_for_fee",
                        "insufficient balance for the cross-domain message fee",
                    ));
                }
                // The gate follows the message, not the payer: the account that
                // must be an active relayer is the one that declared and signed
                // the message (`message.sender`), which is the rule the out-of-
                // block door applied. `tx.from` only pays the fee, so this door
                // does not turn into "only validators may relay".
                crate::cross_domain::message::register_relayed_on_state(
                    state,
                    message,
                    message.sender,
                )
                .map_err(|e| BudlumError::validation("cross_domain_message_failed", e))?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::ExternalDomain(external_tx) => {
                // /: one arm delegating to the tested body
                // (`execute_external_domain_tx`), which decides every
                // refusal before it writes. Bonds are named in the payload
                // and escrowed by the body; the header carries no value.
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "external_domain_shape",
                        "an external-domain transaction requires zero amount, zero recipient and empty data",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "insufficient_balance_for_fee",
                        "insufficient balance for the external-domain transaction fee",
                    ));
                }
                let ctx = crate::cross_domain::external::ExternalDomainTxContext {
                    sender: tx.from,
                    chain_id: tx.chain_id,
                    fee: tx.fee,
                    bls: crate::cross_domain::external::IntakeState::production_bls,
                };
                crate::cross_domain::external::execute_external_domain_tx(state, &ctx, external_tx)
                    .map_err(|e| {
                        BudlumError::validation("external_domain_tx_failed", e.to_string())
                    })?;
                crate::security::alarm_effects::sweep_while_isolated(state);
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::Settlement(settlement_tx) => {
                // /: one arm delegating to the door
                // (`execute_settlement_tx`). The operator bond is named in
                // the domain record and escrowed by the door; the header
                // carries no value.
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "settlement_shape",
                        "a settlement transaction requires zero amount, zero recipient and empty data",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "insufficient_balance_for_fee",
                        "insufficient balance for the settlement transaction fee",
                    ));
                }
                let ctx = crate::settlement::domains::SettlementTxContext {
                    sender: tx.from,
                    chain_id: tx.chain_id,
                    fee: tx.fee,
                    bls: crate::cross_domain::external::IntakeState::production_bls,
                };
                state.useful_carriage = false;
                crate::settlement::domains::execute_settlement_tx(state, &ctx, settlement_tx)
                    .map_err(|e| BudlumError::validation("settlement_tx_failed", e.to_string()))?;
                crate::security::alarm_effects::sweep_while_isolated(state);
                if std::mem::take(&mut state.useful_carriage) {
                    state.carriage_credits.insert(tx.hash.clone());
                }
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::Bridge(bridge_tx) => {
                // /: one arm delegating to the door
                // (`execute_bridge_tx`). A lock names its amount in the
                // payload and the door debits it; the header carries no
                // value.
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "bridge_shape",
                        "a bridge transaction requires zero amount, zero recipient and empty data",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "insufficient_balance_for_fee",
                        "insufficient balance for the bridge transaction fee",
                    ));
                }
                let ctx = crate::cross_domain::bridge_tx::BridgeTxContext {
                    chain_id: tx.chain_id,
                    sender: tx.from,
                    fee: tx.fee,
                    height: state.current_block_height,
                };
                state.useful_carriage = false;
                crate::cross_domain::bridge_tx::execute_bridge_tx(state, &ctx, bridge_tx)
                    .map_err(|e| BudlumError::validation("bridge_tx_failed", e.to_string()))?;
                if std::mem::take(&mut state.useful_carriage) {
                    state.carriage_credits.insert(tx.hash.clone());
                }
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::CanaryCommit { commitment } => {
                // /: step one of a quantum canary claim. The book
                // checks the duplicate and the per-claimer quota before it
                // inserts, so a refusal leaves it as it was.
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "canary_commit_shape",
                        "a canary commit requires zero amount, zero recipient and empty data",
                    ));
                }
                let height = state.current_block_height;
                let deposit = state.settlement.quantum.commit_deposit(height);
                if state.spendable_balance(&tx.from) < tx.fee.saturating_add(deposit) {
                    return Err(BudlumError::validation(
                        "insufficient_balance_for_fee",
                        format!(
                            "a canary commit needs its fee and, in a crowded book, a deposit of {deposit} atoms"
                        ),
                    ));
                }
                state
                    .settlement
                    .quantum
                    .commit(height, tx.from, *commitment)
                    .map_err(|e| {
                        BudlumError::validation("canary_commit_refused", format!("{e:?}"))
                    })?;
                // The commit swept the book, so the places it freed pay back.
                // A commit made again after its window takes a new row.
                state.release_ended_canary_deposits();
                let row = AccountState::canary_commit_row(commitment, &tx.from);
                state
                    .release_pool_deposit_row(&row)
                    .map_err(|e| BudlumError::validation("canary_commit_deposit", e))?;
                if deposit > 0 {
                    state
                        .lock_pool_deposit_row(&row, &tx.from, deposit)
                        .map_err(|e| BudlumError::validation("canary_commit_deposit", e))?;
                }
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::RegisterHcle { commitment, length } => {
                // /: schedule the chain; it activates three epoch
                // boundaries later and never replaces a pending rotation.
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "hcle_registration_shape",
                        "a HCLE registration requires zero amount, zero recipient and empty data",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "insufficient_balance_for_fee",
                        "insufficient balance for the HCLE registration fee",
                    ));
                }
                let epoch = state.epoch_index;
                let validator = state.get_validator_mut(&tx.from).ok_or_else(|| {
                    BudlumError::validation(
                        "hcle_not_validator",
                        "only a validator can register a HCLE Chain",
                    )
                })?;
                validator
                    .hcle
                    .get_or_insert_with(Default::default)
                    .register(tx.from.0, *commitment, *length, epoch)
                    .map_err(|e| {
                        BudlumError::validation("hcle_registration_refused", format!("{e:?}"))
                    })?;
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
            TransactionType::CanaryReveal { canary, proof } => {
                // /: step two. A valid proof applies the alarm
                // effect to the book in this block. A credited claim is
                // paid the genesis bounty from the canary escrow, never
                // more than the escrow holds; nothing is minted.
                if tx.amount != 0 || tx.to != Address::zero() || !tx.data.is_empty() {
                    return Err(BudlumError::validation(
                        "canary_reveal_shape",
                        "a canary reveal requires zero amount, zero recipient and empty data",
                    ));
                }
                if state.spendable_balance(&tx.from) < tx.fee {
                    return Err(BudlumError::validation(
                        "insufficient_balance_for_fee",
                        "insufficient balance for the canary reveal fee",
                    ));
                }
                let id = crate::security::quantum_canary::CanaryId::from_code(*canary).ok_or_else(
                    || BudlumError::validation("canary_reveal_unknown", "no such canary puzzle"),
                )?;
                let height = state.current_block_height;
                let claim = state
                    .settlement
                    .quantum
                    .reveal(height, tx.from, id, proof)
                    .map_err(|e| {
                        BudlumError::validation("canary_reveal_refused", format!("{e:?}"))
                    })?;
                state.release_ended_canary_deposits();
                if let Some(claim) = claim {
                    tracing::error!(
                        canary = id.name(),
                        claimer = %claim.claimer,
                        height,
                        "QUANTUM CANARY SOLVED: a cryptographic assumption is broken, alarm raised"
                    );
                    let escrow = crate::security::quantum_canary::canary_escrow_address();
                    let paid = state
                        .settlement
                        .quantum
                        .bounty_atoms()
                        .min(state.get_balance(&escrow));
                    if paid > 0 {
                        let holder = state.get_or_create(&escrow);
                        holder.balance -= paid;
                        state.mark_dirty(&escrow);
                        state.add_balance(&claim.claimer, paid);
                    }
                }
                // A proof without a credited claim still raises an alarm. Its
                // consensus effects must land in this block as well.
                let report = crate::security::alarm_effects::apply_to_state(state);
                tracing::error!(?report, "quantum alarm effects applied");
                let sender = state.get_or_create(&tx.from);
                sender.balance = sender.balance.checked_sub(tx.fee).ok_or_else(|| {
                    BudlumError::validation("balance_underflow", "balance underflow")
                })?;
                sender.nonce = Self::checked_next_nonce(sender.nonce)?;
            }
        }

        // A session pays for all its transaction took from the account, also
        // for a price or an escrow the header does not state.
        if let Some((id, paid, before)) = session_charge {
            let taken = before.saturating_sub(state.get_balance(&tx.from));
            state
                .auth_policies
                .charge_session(&tx.from, id, taken, paid)
                .map_err(|e| BudlumError::validation("auth_policy", e.to_string()))?;
        }

        Ok(())
    }

    /// Enforce the candidate nonce even when pruned witnesses skip admission.
    pub(crate) fn check_block_transaction_nonce(
        state: &AccountState,
        tx: &Transaction,
    ) -> BudlumResult<()> {
        let expected = state.get_nonce(&tx.from);
        if tx.nonce != expected {
            return Err(BudlumError::validation(
                "invalid_nonce",
                format!("invalid nonce: expected {expected}, got {}", tx.nonce),
            ));
        }
        Self::checked_next_nonce(tx.nonce)?;
        Ok(())
    }

    /// Apply a whole block atomically. A rejected block leaves `state` exactly
    /// as it was before the call, including effects from transactions earlier
    /// in the same block.
    /// # Errors
    ///
    /// Returns the first [`BudlumError`] raised by admission, execution, or a
    /// block-level check. On error the input `state` is unchanged: all effects go to a
    /// candidate clone that is committed only after the block validates.
    pub fn apply_block_checked(
        state: &mut AccountState,
        transactions: &[Transaction],
        block_producer: Option<&Address>,
    ) -> BudlumResult<()> {
        let mut candidate = state.clone();
        Self::apply_block_candidate_checked(&mut candidate, transactions, block_producer)?;
        *state = candidate;
        Ok(())
    }

    /// Apply a block to a disposable candidate owned by the caller.
    ///
    /// This method can partially mutate `state` before returning an error;
    /// callers must discard it on `Err`. Use `apply_block_checked` when the
    /// caller needs an all-or-nothing update to a live state.
    pub(crate) fn apply_block_candidate_checked(
        state: &mut AccountState,
        transactions: &[Transaction],
        block_producer: Option<&Address>,
    ) -> BudlumResult<()> {
        Self::apply_block_candidate_with_claims(
            state,
            transactions,
            block_producer,
            &ClaimSettlement::default(),
            |_, _| Ok(()),
            false,
        )
    }

    /// Apply the transactions of a block whose claim fees are `claims`
    /// (aggregation layer). `check` is asked about each one that runs, on the
    /// state it is about to run on.
    ///
    /// A transaction whose fee does not cover the claims it pays for fails:
    /// it is not executed and pays nothing. The claim fee of every other
    /// paying transaction is taken out of its fee before the fee is burned
    /// and split, and goes to the aggregators and the block producer.
    /// `pruned` is that of [`Self::apply_transaction_in`].
    pub(crate) fn apply_block_candidate_with_claims(
        state: &mut AccountState,
        transactions: &[Transaction],
        block_producer: Option<&Address>,
        claims: &ClaimSettlement,
        check: impl Fn(&AccountState, &Transaction) -> Result<(), String>,
        pruned: bool,
    ) -> BudlumResult<()> {
        Self::check_block_contract_gas(transactions)?;
        state.current_block_producer = block_producer.copied();
        for (at, tx) in transactions.iter().enumerate() {
            if claims.failed.get(at).copied().unwrap_or(false) {
                continue;
            }
            check(state, tx).map_err(|e| {
                BudlumError::validation(
                    "block_transaction_invalid",
                    format!("Invalid transaction at index {at}: {e}"),
                )
            })?;
            Self::check_block_transaction_nonce(state, tx)?;
            Self::apply_transaction_in(state, tx, pruned)
                .inspect_err(|e| tracing::debug!("transaction {at} of a block refused: {e}"))?;
        }
        Self::finalize_block_with_claims(state, transactions, block_producer, claims)
    }

    pub(crate) fn finalize_block_checked(
        state: &mut AccountState,
        transactions: &[Transaction],
        block_producer: Option<&Address>,
    ) -> BudlumResult<()> {
        Self::finalize_block_with_claims(
            state,
            transactions,
            block_producer,
            &ClaimSettlement::default(),
        )
    }

    /// Pay the claim fees of a block: every aggregator its share, the block
    /// producer the rest. Without a producer the rest is destroyed, as the
    /// transaction fees of such a block are.
    fn pay_claim_fees(
        state: &mut AccountState,
        block_producer: Option<&Address>,
        claims: &ClaimSettlement,
    ) -> BudlumResult<()> {
        for (aggregator, amount) in &claims.payout.aggregators {
            if *amount > 0 {
                state
                    .try_add_balance(aggregator, *amount)
                    .map_err(|e| BudlumError::validation("aggregator_fee_overflow", &e))?;
            }
        }
        if claims.payout.producer > 0 {
            match block_producer {
                Some(producer) => state
                    .try_add_balance(producer, claims.payout.producer)
                    .map_err(|e| BudlumError::validation("producer_fee_overflow", &e))?,
                None => state.record_destroyed(u128::from(claims.payout.producer)),
            }
        }
        Ok(())
    }

    fn finalize_block_with_claims(
        state: &mut AccountState,
        transactions: &[Transaction],
        block_producer: Option<&Address>,
        claims: &ClaimSettlement,
    ) -> BudlumResult<()> {
        // What is left of the fee of the transaction at `at` once its claim
        // fees are taken out; `None` for a transaction that failed and paid
        // nothing.
        let protocol_fee = |at: usize, tx: &Transaction| -> BudlumResult<Option<u64>> {
            if claims.failed.get(at).copied().unwrap_or(false) {
                return Ok(None);
            }
            let claim_fee = claims.charged.get(at).copied().unwrap_or(0);
            tx.fee.checked_sub(claim_fee).map(Some).ok_or_else(|| {
                BudlumError::validation("claim_fee_underflow", "claim fee above the fee")
            })
        };
        Self::pay_claim_fees(state, block_producer, claims)?;
        if let Some(producer) = block_producer {
            // Economic policy (2026-07-25): validators earn the protocol
            // portion of the flat transaction fee, less the configured
            // metabolic burn. A transaction that uses a registered, active
            // AppBinding application (a payment, an intent, or a contract call
            // addressed to its mirror account) carries the configured
            // application share of the same post-burn amount to that
            // application. The recipient is read from state, never from the
            // sender's word: naming an arbitrary `to` earns nothing. The two
            // credits plus the burn conserve the sender's fee exactly.
            // `tokenomics.block_reward` is retained for snapshot/wire
            // compatibility but MUST NOT mint supply.
            for (at, tx) in transactions.iter().enumerate() {
                let Some(fee) = protocol_fee(at, tx)? else {
                    continue;
                };
                let burn = state.tokenomics.metabolic_burn(fee);
                let distributable_fee = fee.checked_sub(burn).ok_or_else(|| {
                    BudlumError::validation("fee_underflow", "fee below metabolic burn")
                })?;
                // The burn leaves supply: record it, or it reopens mint
                // headroom under the cap.
                state.record_destroyed(u128::from(burn));
                let application_recipient =
                    crate::settlement::app_binding::application_fee_recipient(state, tx);
                let split = application_recipient.map_or(
                    crate::registry::ApplicationFeeSplit {
                        application: 0,
                        protocol: distributable_fee,
                    },
                    |_| {
                        state
                            .registry
                            .params()
                            .split_application_fee(distributable_fee)
                    },
                );

                if let Some(recipient) = application_recipient {
                    if split.application > 0 {
                        state
                            .try_add_balance(&recipient, split.application)
                            .map_err(|e| BudlumError::validation("application_fee_overflow", &e))?;
                    }
                }
                // Carriage without relayers: a transaction that
                // carried a commitment advancing its domain, or delivered a
                // message, earns its carrier the inclusion share, the
                // protocol portion of its own fee. The carrier is whoever
                // signed it: the proposer carrying what it gathered, a
                // domain producer, or any account. A stale or duplicate
                // carriage pays its whole fee, which is what keeps unwanted
                // load out; the metabolic burn is paid either way.
                if state.carriage_credits.contains(&tx.hash) {
                    if split.protocol > 0 {
                        state
                            .try_add_balance(&tx.from, split.protocol)
                            .map_err(|e| BudlumError::validation("carriage_share_overflow", &e))?;
                    }
                    continue;
                }
                // The work lane's share of the protocol fee goes to the
                // lane B leader whose lock this block carries; one eighth of
                // that share stays with the proposer that carried the lock.
                // No new issuance and no new pool: it is a split of the same
                // fee. A block without a lock pays the proposer in full.
                let leader_share = match state.current_block_lock_leader {
                    Some(leader) if leader != *producer => {
                        let bps = crate::consensus::ldf::params::LdfParams::for_chain(tx.chain_id)
                            .work_fee_share_bps;
                        let work = u64::try_from(crate::consensus::ldf::lock::penalty(
                            u128::from(split.protocol),
                            bps,
                        ))
                        .unwrap_or(0);
                        work.saturating_sub(work / 8)
                    }
                    _ => 0,
                };
                if leader_share > 0 {
                    if let Some(leader) = state.current_block_lock_leader {
                        state
                            .try_add_balance(&leader, leader_share)
                            .map_err(|e| BudlumError::validation("work_fee_overflow", &e))?;
                    }
                }
                let producer_share = split.protocol.saturating_sub(leader_share);
                if producer_share > 0 {
                    // Use try_add_balance for both fee recipients to prevent
                    // silent u64 overflow capping on accumulated rewards.
                    state
                        .try_add_balance(producer, producer_share)
                        .map_err(|e| BudlumError::validation("producer_fee_overflow", &e))?;
                }
            }
        } else {
            // With no producer to credit, every fee the transactions paid is
            // destroyed.
            let mut fees = Vec::with_capacity(transactions.len());
            for (at, tx) in transactions.iter().enumerate() {
                fees.push(protocol_fee(at, tx)?.unwrap_or(0));
            }
            let destroyed = fees
                .iter()
                .try_fold(0u128, |acc, fee| acc.checked_add(u128::from(*fee)))
                .ok_or_else(|| {
                    BudlumError::validation(
                        "burned_supply_overflow",
                        "destroyed fee total overflowed",
                    )
                })?;
            state.record_destroyed(destroyed);
        }
        state.carriage_credits.clear();

        // Execute passed governance proposals
        // (e.g. whitelist/dewhitelist verifiers) and apply their actions.
        //
        // A decision the state refuses when it comes due - an anchor vote
        // whose expected predecessor was replaced by a competing vote, a
        // ceiling for a domain that has since gone - is recorded as
        // `Refused` against its proposal and the block goes on. Refusing the
        // block instead would refuse every later block too, because the same
        // proposal is due again in each of them: one stale vote would halt
        // the chain.
        //
        // A decision is applied only once the block that tallied it is
        // LDF-final, the same gate `advance_epoch` applies to the decisions
        // it carries out.
        let held: std::collections::BTreeSet<u64> = state
            .governance
            .proposals
            .iter()
            .filter(|p| {
                p.status == crate::core::governance::ProposalStatus::Passed
                    && !state.governance_tally_is_final(p)
            })
            .map(|p| p.id)
            .collect();
        let governance_actions = state
            .governance
            .take_passed_actions(state.epoch_index, |p| !held.contains(&p.id));
        for (proposal_id, action) in governance_actions {
            if let Err(reason) = Self::apply_governance_action(state, action)? {
                tracing::warn!(
                    "Governance proposal {proposal_id} refused when it came due: {reason}"
                );
                state.governance.refuse_executed(proposal_id);
            }
        }
        Ok(())
    }

    /// Apply one passed governance decision. The outer error stops the
    /// block: it is reserved for a decision on a path that must never carry
    /// it, which is a defect in this node. The inner error is a refusal by
    /// the state the decision targets; every refusal here is checked before
    /// anything is written.
    fn apply_governance_action(
        state: &mut AccountState,
        action: crate::core::governance::GovernanceAction,
    ) -> BudlumResult<Result<(), String>> {
        match action {
            crate::core::governance::GovernanceAction::WhitelistVerifier(addr) => {
                state.ai_registry.whitelist_verifier(addr);
            }
            crate::core::governance::GovernanceAction::DewhitelistVerifier(addr) => {
                state.ai_registry.dewhitelist_verifier(&addr);
            }
            crate::core::governance::GovernanceAction::VerifyHubApp { app_id } => {
                // Reachable only if `take_passed_actions` starts
                // emitting this action. Today it does not: the arm for
                // `ProposalType::VerifyHubApp` falls through to `_ =>
                // None`, and the badge is written by
                // `AccountState::execute_proposal`, which reads the
                // `ProposalType` directly and never goes through a
                // `GovernanceAction`.
                //
                // Two writers for one badge is the shape that produces a
                // double application, so this arm deliberately does not
                // write. It refuses instead, because the alternative is
                // an arm that looks like it applies the vote and
                // silently does nothing, which is worse than one that
                // stops the block.
                return Err(BudlumError::validation(
                    "hub_verify_wrong_path",
                    format!(
                        "VerifyHubApp for app {app_id} arrived as a GovernanceAction; \
                         the badge is written by AccountState::execute_proposal, so \
                         emitting it here would apply the same vote twice"
                    ),
                ));
            }
            crate::core::governance::GovernanceAction::SetEncryptionPolicy(policy) => {
                // DAO parameter-only update. This cannot grant decrypt
                // Authority or bypass user-owned AccessGrant checks.
                if let Err(e) = state.marketplace.set_encryption_policy(policy) {
                    return Ok(Err(format!("encryption policy: {e}")));
                }
            }
            crate::core::governance::GovernanceAction::SetConstitutionParameter(parameter) => {
                // Constitution Engine updates are bounded. Hard
                // Guardrails (AI default-deny, no governance read override,
                // Permissionless core, PoA isolation) fail closed in
                // ConstitutionRegistry::set_parameter.
                if let Err(e) = state.governance.constitution.set_parameter(parameter) {
                    return Ok(Err(format!("constitution parameter: {e}")));
                }
            }
            crate::core::governance::GovernanceAction::UnfreezeConsensusDomain {
                domain_id,
                expected_validator_set_hash,
                justification_hash,
            } => {
                // Governance-controlled domain unfreeze: queued for the end of
                // the block, where the node also releases its quarantine
                // rows. The checks the queue is drained under run here too:
                // a request dropped at the drain leaves the vote recorded as
                // executed while the domain stays frozen.
                let request = crate::core::account::PendingDomainUnfreeze {
                    domain_id,
                    expected_validator_set_hash,
                    justification_hash,
                };
                if state
                    .pending_domain_unfreezes
                    .iter()
                    .any(|queued| queued.domain_id == domain_id)
                {
                    return Ok(Err(format!(
                        "domain unfreeze: domain {domain_id} is already unfrozen by an earlier decision of this block"
                    )));
                }
                if let Err(reason) =
                    crate::settlement::domains::check_domain_unfreeze(state, &request)
                {
                    return Ok(Err(format!("domain unfreeze: {reason}")));
                }
                state.pending_domain_unfreezes.push(request);
                tracing::info!(
                    "Queued governance domain unfreeze: domain={} expected_hash={} justification={}",
                    domain_id,
                    hex::encode(expected_validator_set_hash),
                    hex::encode(justification_hash)
                );
            }
            crate::core::governance::GovernanceAction::ResetConsensusDomainTip {
                domain_id,
                target_height,
                target_hash,
                justification_hash,
            } => {
                let request = crate::core::account::PendingDomainTipReset {
                    domain_id,
                    target_height,
                    target_hash,
                    justification_hash,
                };
                if let Err(reason) =
                    crate::settlement::domains::check_domain_tip_reset(state, &request)
                {
                    return Ok(Err(format!("domain tip reset: {reason}")));
                }
                state.pending_domain_tip_resets.push(request);
                tracing::info!(
                    "Queued governance domain tip reset: domain={} target_height={} target_hash={} justification={}",
                    domain_id,
                    target_height,
                    hex::encode(target_hash),
                    hex::encode(justification_hash)
                );
            }
            crate::core::governance::GovernanceAction::PinExternalAnchor {
                network,
                anchor,
                expected_previous,
                justification_hash,
            } => {
                // The anchor is inside `external_intake_root`, so this arm is
                // the only production writer and every node reaches it with
                // the same inputs. The network name is a key in a consensus
                // map, so the bound proposal validation applies is enforced
                // again here: a write that reached state without it would be
                // a key nobody bounded.
                if network.len() > crate::core::governance::MAX_PINNED_NETWORK_BYTES {
                    return Ok(Err(format!(
                        "network name is {} bytes; the limit is {}",
                        network.len(),
                        crate::core::governance::MAX_PINNED_NETWORK_BYTES
                    )));
                }
                // A vote that names the anchor it expected to find is
                // applied only if that is what is installed: a vote taken
                // against one sync committee or checkpoint must not land on
                // its successor, which is what an unbound "replace whatever
                // is there" would allow.
                let observed = match state
                    .settlement
                    .external_intake
                    .pinned_anchor_digest(anchor.family(), &network)
                {
                    Ok(observed) => observed,
                    Err(e) => return Ok(Err(format!("external anchor digest: {e}"))),
                };
                if observed != expected_previous {
                    return Ok(Err(format!(
                        "the {} anchor for network {network} is {} but the vote expected {}",
                        anchor.family().as_str(),
                        observed.map_or_else(|| "absent".to_string(), hex::encode),
                        expected_previous.map_or_else(|| "absent".to_string(), hex::encode)
                    )));
                }
                let family: crate::cross_domain::external::intake::AnchorFamily = anchor.family();
                state
                    .settlement
                    .external_intake
                    .install_pinned_anchor(&network, anchor.clone());
                // Read back through the family-keyed view the adapters use,
                // not the bare map the install wrote. The two keyings agree
                // here because `family` came off the value that was
                // installed; a disagreement would mean the name is holding
                // one family's anchor where another family reads.
                // The installer keeps the old anchor when it refuses the new one:
                // an Ouroboros epoch older than the newest pinned is an ordinary
                // mistake of a vote. The decision is refused, never the block,
                // or it would stop every later block too.
                if state
                    .settlement
                    .external_intake
                    .pinned_anchor(family, &network)
                    != Some(anchor)
                {
                    return Ok(Err(format!(
                        "the {} anchor for network {network} did not install",
                        family.as_str()
                    )));
                }
                tracing::info!(
                    "Installed external anchor: family={} network={} justification={}",
                    family.as_str(),
                    network,
                    hex::encode(justification_hash)
                );
            }
            crate::core::governance::GovernanceAction::BnsSetPrimarySellers { sellers } => {
                if let Err(e) = state.bns_registry.set_primary_sellers(sellers) {
                    return Ok(Err(format!("BNS primary sellers: {e}")));
                }
            }
            crate::core::governance::GovernanceAction::BnsSetBaseCost { base_cost } => {
                if let Err(e) = state.bns_registry.set_base_cost(base_cost) {
                    return Ok(Err(format!("BNS base cost: {e}")));
                }
            }
            crate::core::governance::GovernanceAction::InstallBridgeCeiling {
                domain_id,
                policy,
                justification_hash,
            } => {
                if state.settlement.domains.get(domain_id).is_none() {
                    return Ok(Err(format!(
                        "bridge ceiling: domain {domain_id} is not registered"
                    )));
                }
                // A re-installed ceiling keeps the bond already escrowed
                // behind the domain, and the key its prover pinned:
                // dropping either would strand escrowed balance or let a
                // pinned prover's double root go unanswered.
                let mut policy = policy;
                let existing = state.bridge_state.economic_guard.record(domain_id);
                let bond = existing.and_then(|r| r.prover_bond.clone());
                if policy.prover_ed25519_pubkey.is_none() {
                    policy.prover_ed25519_pubkey =
                        existing.and_then(|r| r.policy.prover_ed25519_pubkey);
                }
                let height = state.current_block_height;
                if let Err(e) = state
                    .bridge_state
                    .economic_guard
                    .reconfigure_domain(domain_id, policy, bond, height)
                {
                    return Ok(Err(format!("bridge ceiling: {e}")));
                }
                tracing::info!(
                    "Installed bridge ceiling: domain={domain_id} justification={}",
                    hex::encode(justification_hash)
                );
            }
            crate::core::governance::GovernanceAction::PoaAddAdmin { .. }
            | crate::core::governance::GovernanceAction::PoaRemoveAdmin { .. }
            | crate::core::governance::GovernanceAction::FreezePoaAccount { .. }
            | crate::core::governance::GovernanceAction::UnfreezePoaAccount { .. } => {
                // The PoA admin and compliance decisions are applied by
                // `AccountState::execute_proposal`, which reads the
                // `ProposalType` directly, and `take_passed_actions`
                // does not emit them. A second
                // writer would apply the same vote twice, so an arrival
                // here stops the block, like `VerifyHubApp` above.
                return Err(BudlumError::validation(
                    "poa_governance_wrong_path",
                    "a PoA governance decision arrived as a GovernanceAction; it is applied \
                     by AccountState::execute_proposal, so applying it here would run it twice",
                ));
            }
        }
        Ok(Ok(()))
    }
}

/// Plan every NFT move a retirement of `object` makes: the `SocialFi` NFT
/// behind each moved reference, rebound to the dependent's new object as a
/// succession or a rebind at the epoch the rebase became final. A move whose
/// NFT or object is not found plans nothing, and the registry then refuses
/// the completion for want of a matching head.
fn plan_retire_moves(
    state: &AccountState,
    object: &crate::bud::registry::ObjectKey,
) -> Vec<(crate::bud::registry::NftId, crate::socialfi::RebindPlan)> {
    let Ok(moves) = state.bud.retire_moves(object) else {
        return Vec::new();
    };
    moves
        .into_iter()
        .filter_map(|mv| {
            let holder = Address::from(mv.holder);
            let id = state.nft_registry.owned_id_for_bud_nft(&holder, &mv.nft)?;
            let cid = state.bud.object(&mv.new)?.record.content_id;
            let plan = state
                .nft_registry
                .plan_rebind(id, mv.kind, mv.new, cid, mv.epoch, None)
                .ok()?;
            Some((mv.nft, plan))
        })
        .collect()
}

/// Check the lineage link of a `MoveNft`: the `SocialFi` NFT the signer owns
/// under the B.U.D. id, and the transition the two objects make. Sealed to
/// public is a publish, public to sealed a reseal, and two copies of the
/// same content a rebind; anything else is refused.
/// The lineage step of a `BindNft` that binds an NFT minted over a party
/// record to a live sealed object; `None` for any other NFT, whose lineage a
/// bind does not change.
fn plan_party_promotion(
    state: &AccountState,
    signer: &Address,
    nft: &crate::bud::registry::NftId,
    object: &crate::bud::registry::ObjectKey,
    epoch: u64,
) -> BudlumResult<Option<crate::socialfi::RebindPlan>> {
    use crate::bud::content_id::ContentIdKind;
    use crate::bud::lineage::TransitionKind;
    let refuse = |why: &str| BudlumError::validation("nft_promote_refused", why.to_string());
    let Some(id) = state.nft_registry.owned_id_for_bud_nft(signer, nft) else {
        return Ok(None);
    };
    let Some(held) = state.nft_registry.get_nft(id) else {
        return Ok(None);
    };
    let party_minted = held.content_id.kind == ContentIdKind::Sealed
        && held.content_id.len == 0
        && held.content_id.digest == held.object;
    if !party_minted {
        return Ok(None);
    }
    let (key, entry) = state
        .bud
        .resolve_live_object(object)
        .ok_or_else(|| refuse("the object is not live"))?;
    if entry.record.content_id.kind != ContentIdKind::Sealed || entry.owner != signer.0 {
        return Err(refuse(
            "a party NFT moves only to a sealed object of its holder",
        ));
    }
    state
        .nft_registry
        .plan_rebind(
            id,
            TransitionKind::Promote,
            key,
            entry.record.content_id,
            epoch,
            None,
        )
        .map(Some)
        .map_err(|e| refuse(&e.to_string()))
}

/// Move `atoms` out of `from`: to `to`, or to whoever the caller credits
/// next.
fn move_atoms(
    state: &mut AccountState,
    from: &Address,
    to: Option<&Address>,
    atoms: u64,
) -> BudlumResult<()> {
    if atoms == 0 {
        return Ok(());
    }
    let account = state.get_or_create(from);
    account.balance = account.balance.checked_sub(atoms).ok_or_else(|| {
        BudlumError::validation("balance_underflow", "the account holds less than it owes")
    })?;
    if let Some(to) = to {
        let account = state.get_or_create(to);
        account.balance = account
            .balance
            .checked_add(atoms)
            .ok_or_else(|| BudlumError::validation("balance_overflow", "balance overflow"))?;
    }
    Ok(())
}

/// Hold a ticket's claim to its uploader's account policy: the gateway
/// redeems only what the uploader signed for this ticket, this gateway and
/// this chain.
pub(crate) fn check_ticket_claim(
    state: &AccountState,
    chain_id: u64,
    gateway: &[u8; 32],
    ticket: &[u8; 32],
    claim: crate::bud::registry::TicketClaim,
    keys: &[u8],
    signature: &[u8],
) -> BudlumResult<()> {
    use crate::crypto::auth_policy::VerifyRequest;
    let refuse = |why: String| BudlumError::validation("bud_ticket_refused", why);
    let owner = state
        .bud
        .ticket(ticket)
        .map(|t| t.owner)
        .ok_or_else(|| refuse("no such ticket".into()))?;
    let digest = claim.digest(chain_id, ticket, gateway);
    let said = VerifyRequest::full(
        crate::crypto::ctx::UPLOAD_TICKET_V1,
        chain_id,
        &owner,
        &digest,
    );
    // A total stands after its uploader signed on: the gateway redeems the
    // last one when the ticket closes, however many leaves were spent since.
    state
        .auth_policies
        .verify_standing_statement(&state.scheme_registry, &said, keys, signature)
        .map_err(|e| refuse(e.to_string()))
}

/// The content id an NFT over `member` holds: a public one names the
/// content, a sealed one says nothing but its digest.
const fn member_content_id(
    member: &crate::bud::volume::MemberProof,
) -> crate::bud::content_id::ContentId {
    use crate::bud::content_id::{ContentId, ContentIdKind};
    if member.row.is_sealed() {
        ContentId {
            kind: ContentIdKind::Sealed,
            digest: member.content,
            len: 0,
        }
    } else {
        ContentId::from_public_digest(member.content, member.row.len as u64)
    }
}

/// Mint an NFT over a volume's member for its owner. The binding is checked
/// first, so a refused mint leaves nothing behind.
fn mint_member_nft(
    state: &mut AccountState,
    owner: &Address,
    volume: &crate::bud::registry::ObjectKey,
    member: &crate::bud::volume::MemberProof,
    meta: &[u8],
) -> BudlumResult<crate::bud::registry::NftId> {
    let meta: crate::socialfi::NftMeta = crate::network::bounded_bincode::decode_bounded_bincode(
        meta,
        crate::network::protocol::MAX_TX_SIZE,
    )
    .map_err(|e| BudlumError::validation("nft_invalid_data", e))?;
    let nft = crate::socialfi::derive_bud_nft_id(state.nft_registry.next_id);
    state
        .bud
        .check_member_bind(nft, *owner.as_bytes(), volume, member)
        .map_err(|e| BudlumError::validation("bud_refused", format!("{e:?}")))?;
    let content_id = member_content_id(member);
    if content_id.kind == crate::bud::content_id::ContentIdKind::Public {
        state
            .marketplace
            .check_content_may_be_public(&content_id)
            .map_err(|e| BudlumError::validation("bud_refused", e))?;
    }
    let request = crate::socialfi::NftMint {
        object: *volume,
        content_id,
        meta,
    };
    let id = state
        .nft_registry
        .mint(*owner, request, state.epoch_index)
        .map_err(|e| BudlumError::validation("nft_mint_refused", e.to_string()))?;
    Ok(crate::socialfi::derive_bud_nft_id(id))
}

/// An NFT bound to a member of another volume names that volume from now
/// on; the content stays what it was. None for one that names it already.
fn plan_member_move(
    state: &AccountState,
    signer: &Address,
    nft: &crate::bud::registry::NftId,
    volume: &crate::bud::registry::ObjectKey,
    member: &crate::bud::volume::MemberProof,
    epoch: u64,
) -> BudlumResult<Option<crate::socialfi::RebindPlan>> {
    let refuse = |why: &str| BudlumError::validation("nft_move_refused", why.to_string());
    let id = state
        .nft_registry
        .owned_id_for_bud_nft(signer, nft)
        .ok_or_else(|| refuse("the signer owns no NFT under this id"))?;
    let held = state
        .nft_registry
        .get_nft(id)
        .ok_or_else(|| refuse("unknown NFT"))?;
    let content_id = member_content_id(member);
    if held.content_id != content_id {
        return Err(refuse("the member holds different content"));
    }
    if held.object == *volume {
        return Ok(None);
    }
    state
        .nft_registry
        .plan_rebind(
            id,
            crate::bud::lineage::TransitionKind::Rebind,
            *volume,
            content_id,
            epoch,
            None,
        )
        .map(Some)
        .map_err(|e| refuse(&e.to_string()))
}

fn plan_nft_move(
    state: &AccountState,
    signer: &Address,
    nft: &crate::bud::registry::NftId,
    object: &crate::bud::registry::ObjectKey,
    sealed_meta: Option<[u8; 32]>,
    epoch: u64,
) -> BudlumResult<crate::socialfi::RebindPlan> {
    use crate::bud::content_id::ContentIdKind;
    use crate::bud::lineage::TransitionKind;
    let refuse = |why: &str| BudlumError::validation("nft_move_refused", why.to_string());
    let id = state
        .nft_registry
        .owned_id_for_bud_nft(signer, nft)
        .ok_or_else(|| refuse("the signer owns no NFT under this id"))?;
    let old_cid = state
        .nft_registry
        .get_nft(id)
        .map(|n| n.content_id)
        .ok_or_else(|| refuse("unknown NFT"))?;
    let (_, entry) = state
        .bud
        .resolve_live_object(object)
        .ok_or_else(|| refuse("the object is not live"))?;
    let new_cid = entry.record.content_id;
    let kind = match (old_cid.kind, new_cid.kind) {
        (ContentIdKind::Sealed, ContentIdKind::Public) => TransitionKind::Publish,
        (ContentIdKind::Public, ContentIdKind::Sealed) => TransitionKind::Reseal,
        _ if old_cid == new_cid => TransitionKind::Rebind,
        _ => return Err(refuse("the objects hold different content")),
    };
    state
        .nft_registry
        .plan_rebind(id, kind, *object, new_cid, epoch, sealed_meta)
        .map_err(|e| refuse(&e.to_string()))
}

#[cfg(test)]
impl Executor {
    /// Apply `transactions` to `state` for `block_producer`.
    ///
    /// A rejected block leaves `state` as it was; the effects never land.
    ///
    /// # Errors
    ///
    /// Returns a human-readable message describing the first refusal raised by
    /// [`Self::apply_block_checked`].
    pub(crate) fn apply_block(
        state: &mut AccountState,
        transactions: &[Transaction],
        block_producer: Option<&Address>,
    ) -> Result<(), String> {
        Self::apply_block_checked(state, transactions, block_producer)
            .map_err(|e| e.message().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ai_execution_backend_allowed, ai_layer_enabled, check_ai_exec_dims,
        check_transaction_features, is_ai_layer_exit, is_ai_layer_transaction,
    };
    use crate::core::account::AccountState;
    use crate::core::address::Address;
    use crate::core::chain_config::privacy_transfers_enabled;
    use crate::core::transaction::{Transaction, TransactionType};
    use crate::execution::executor::Executor;

    /// A passed decision the state refuses when it comes due is recorded as
    /// refused and the block goes on. Two anchor votes for one network that
    /// both expected an empty slot is an ordinary race: the first installs,
    /// the second's expectation is stale. Before, the stale one stopped the
    /// block, and because it is due again in every later block, it stopped
    /// every later block too.
    #[test]
    fn a_passed_decision_the_state_refuses_never_stops_the_chain() {
        use crate::core::governance::{Proposal, ProposalStatus, ProposalType};
        use crate::cross_domain::external::intake::{AnchorFamily, PinnedExternalAnchor};

        let (first, _, golden) =
            crate::cross_domain::external::nipopow::tests::make_golden_fixture();
        let mut second = first.clone();
        second.min_suffix_k = second.min_suffix_k.saturating_add(1);
        let network = golden.network;
        let proposer = Address::from([0x51; 32]);
        let ceiling = crate::cross_domain::economic_guard::DomainCeilingPolicy {
            backing: crate::cross_domain::external::spec::SecurityBacking::Work {
                difficulty_bits: 20,
            },
            work_window_cap_atoms: 1_000_000,
            ..crate::cross_domain::economic_guard::DomainCeilingPolicy::default()
        };
        let kinds = [
            ProposalType::PinExternalAnchor {
                network: network.clone(),
                anchor: PinnedExternalAnchor::Nipopow(first.clone()),
                expected_previous: None,
                justification_hash: [1; 32],
            },
            ProposalType::PinExternalAnchor {
                network: network.clone(),
                anchor: PinnedExternalAnchor::Nipopow(second),
                expected_previous: None,
                justification_hash: [2; 32],
            },
            ProposalType::InstallBridgeCeiling {
                domain_id: 9_999,
                policy: ceiling,
                justification_hash: [3; 32],
            },
        ];
        let mut state = AccountState::new();
        for (id, kind) in (1u64..).zip(kinds) {
            let mut proposal = Proposal::new(id, proposer, kind, 0, 10);
            proposal.status = ProposalStatus::Passed;
            state.governance.proposals.push(proposal);
        }
        state.epoch_index = 50;

        for block in 0..2 {
            assert!(
                Executor::finalize_block_checked(&mut state, &[], None).is_ok(),
                "block {block}: a refused decision must not refuse the block"
            );
        }
        let status = |id: u64| {
            state
                .governance
                .proposals
                .iter()
                .find(|p| p.id == id)
                .map(|p| p.status.clone())
        };
        assert_eq!(status(1), Some(ProposalStatus::Executed));
        assert_eq!(status(2), Some(ProposalStatus::Refused));
        assert_eq!(status(3), Some(ProposalStatus::Refused));
        assert_eq!(
            state
                .settlement
                .external_intake
                .pinned_anchor(AnchorFamily::PoWSuccinct, &network),
            Some(PinnedExternalAnchor::Nipopow(first)),
            "the vote that applied keeps its anchor"
        );
    }

    /// The installer refuses a stake distribution older than the newest pinned
    /// one. Such a vote names the anchor it saw correctly, so it reached the
    /// install and its refusal there stopped this block and all later ones.
    #[test]
    fn a_vote_for_an_older_ouroboros_epoch_is_refused_and_the_chain_goes_on() {
        use crate::core::governance::{Proposal, ProposalStatus, ProposalType};
        use crate::cross_domain::external::intake::{AnchorFamily, PinnedExternalAnchor};
        use crate::cross_domain::external::ouroboros_mithril::tests::stake_distribution;

        let network = "cardano-test".to_string();
        let newest = PinnedExternalAnchor::OuroborosEpoch(stake_distribution(7));
        let mut state = AccountState::new();
        state
            .settlement
            .external_intake
            .install_pinned_anchor(&network, newest.clone());
        let mut proposal = Proposal::new(
            1,
            Address::from([0x51; 32]),
            ProposalType::PinExternalAnchor {
                network: network.clone(),
                anchor: PinnedExternalAnchor::OuroborosEpoch(stake_distribution(5)),
                expected_previous: Some(newest.digest().expect("digest")),
                justification_hash: [1; 32],
            },
            0,
            10,
        );
        proposal.status = ProposalStatus::Passed;
        state.governance.proposals.push(proposal);
        state.epoch_index = 50;

        assert_eq!(
            Executor::finalize_block_checked(&mut state, &[], None).map_err(|e| e.to_string()),
            Ok(())
        );
        assert_eq!(
            state.governance.proposals[0].status,
            ProposalStatus::Refused
        );
        assert_eq!(
            state
                .settlement
                .external_intake
                .pinned_anchor(AnchorFamily::OuroborosEpoch, &network),
            Some(newest)
        );
    }

    /// A decision the executor applies waits for the block that tallied it to
    /// be LDF-final, like the decisions `advance_epoch` applies. Before, the
    /// executor applied anchor pins, bridge ceilings, domain unfreezes and
    /// the rest as soon as their activation epoch came, final tally or not.
    #[test]
    fn a_decision_waits_for_its_tally_to_be_final_on_the_executor_path() {
        use crate::consensus::ldf::lanes::{CommitteeSeat, LaneMember, LaneSet};
        use crate::consensus::ldf::sig::{Lane, LaneSigner};
        use crate::core::governance::{Proposal, ProposalStatus, ProposalType};

        let mut state = AccountState::new();
        let signer = LaneSigner::lms(budlum_budl::lms::LmsHeight::H5, [7; 32], [7; 16]);
        let mut committee = LaneSet::new(Lane::B);
        committee
            .insert(LaneMember {
                id: [7; 32],
                weight: 1,
                key: signer.key(),
                export_key: Vec::new(),
                next: None,
                standby: None,
            })
            .expect("one member");
        state.settlement.ldf.committee = committee;
        state.settlement.ldf.committee_seats = vec![CommitteeSeat {
            seat: 0,
            member: [7; 32],
        }];

        let verifier = Address::from([0x61; 32]);
        let mut proposal = Proposal::new(
            1,
            Address::from([0x62; 32]),
            ProposalType::WhitelistVerifier { address: verifier },
            0,
            10,
        );
        proposal.status = ProposalStatus::Passed;
        proposal.tallied_height = Some(40);
        state.governance.proposals.push(proposal);
        state.epoch_index = 50;

        assert!(Executor::finalize_block_checked(&mut state, &[], None).is_ok());
        assert!(
            !state
                .ai_registry
                .get_whitelisted_verifiers()
                .contains(&verifier),
            "the tally at height 40 is not final yet"
        );
        assert_eq!(state.governance.proposals[0].status, ProposalStatus::Passed);

        state.settlement.ldf.final_height = 40;
        assert!(Executor::finalize_block_checked(&mut state, &[], None).is_ok());
        assert!(state
            .ai_registry
            .get_whitelisted_verifiers()
            .contains(&verifier));
        assert_eq!(
            state.governance.proposals[0].status,
            ProposalStatus::Executed
        );
    }

    #[test]
    fn ai_exec_dims_rejects_wide_layer() {
        assert!(check_ai_exec_dims(&[65, 1]).is_err());
    }

    #[test]
    fn ai_exec_dims_rejects_too_many_layers() {
        assert!(check_ai_exec_dims(&[u16::MAX; 32]).is_err());
    }

    #[test]
    fn ai_exec_dims_accepts_small_model() {
        assert!(check_ai_exec_dims(&[2, 1]).is_ok());
    }

    #[test]
    fn a_refused_later_transaction_rolls_back_the_whole_block() {
        use crate::core::account::AccountState;
        use crate::core::address::Address;
        use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
        use crate::execution::executor::Executor;

        let alice = Address::from([0x11; 32]);
        let bob = Address::from([0x22; 32]);
        let carol = Address::from([0x33; 32]);
        let mut state = AccountState::new();
        state.add_balance(&alice, 100);
        let root_before = state.calculate_state_root();

        let transfer = |to, amount, nonce| {
            let mut tx = Transaction::new_with_chain_id(
                alice,
                to,
                amount,
                1,
                nonce,
                vec![],
                DEFAULT_CHAIN_ID,
                TransactionType::Transfer,
            );
            tx.hash = tx.calculate_hash();
            tx
        };
        let transactions = [transfer(bob, 10, 0), transfer(carol, 100, 1)];

        assert!(Executor::apply_block_checked(&mut state, &transactions, None).is_err());
        assert_eq!(state.calculate_state_root(), root_before);
        assert_eq!(state.get_balance(&alice), 100);
        assert_eq!(state.get_nonce(&alice), 0);
        assert_eq!(state.get_balance(&bob), 0);
        assert_eq!(state.get_balance(&carol), 0);
    }

    /// A UEL envelope pays its own flat fee. The block's fee split credits
    /// every transaction's `fee` to the producer, less the metabolic burn, so
    /// a door that leaves the fee on the sender's account mints it. The UEL
    /// door did: the same envelope cost its sender the same whatever fee it
    /// named, and the producer was paid that fee out of nothing.
    #[test]
    fn a_uel_envelope_pays_its_own_fee() {
        use crate::core::account::ATTOS_PER_ATOM;
        use crate::execution::coordinator::gas::MIN_UEL_BASE_FEE_ATTOS;
        use crate::execution::coordinator::{UelAction, UelTx, UelTxAuth, UEL_TX_WIRE_MAGIC};
        use budlum_uel_abi::EeId;

        const SEED: [u8; 32] = [0xC7; 32];
        let chain_id = crate::core::chain_config::Network::Testnet
            .chain_id()
            .value();
        let sender = UelTx::signer_address_from_seed(&SEED).expect("sender");
        // PUSH1 0 PUSH1 0 RETURN: deploys empty runtime code.
        let code = vec![0x60, 0x00, 0x60, 0x00, 0xf3];
        let salt = [0xCA; 32];
        let uel = UelTx {
            tx_hash: [0xC9; 32],
            sender,
            nonce: 0,
            ee: EeId::EVM,
            action: UelAction::Deploy {
                code: code.clone(),
                salt,
            },
            value_attos: 0,
            gas_limit_bgu: 250_000,
            max_fee_per_bgu_attos: MIN_UEL_BASE_FEE_ATTOS * 2,
            max_priority_fee_per_bgu_attos: 100,
            auth: UelTxAuth::default(),
        }
        .signed_with_seed(chain_id, &SEED)
        .expect("signed envelope");

        // The wire form `UelTx::decode` reads, written field by field.
        let mut data = UEL_TX_WIRE_MAGIC.to_vec();
        data.extend_from_slice(&uel.tx_hash);
        data.extend_from_slice(uel.sender.as_bytes());
        data.extend_from_slice(&uel.nonce.to_le_bytes());
        data.push(uel.ee.0);
        data.push(0);
        data.extend_from_slice(&u32::try_from(code.len()).expect("len").to_le_bytes());
        data.extend_from_slice(&code);
        data.extend_from_slice(&salt);
        data.extend_from_slice(&uel.value_attos.to_le_bytes());
        data.extend_from_slice(&uel.gas_limit_bgu.to_le_bytes());
        data.extend_from_slice(&uel.max_fee_per_bgu_attos.to_le_bytes());
        data.extend_from_slice(&uel.max_priority_fee_per_bgu_attos.to_le_bytes());
        for field in [&uel.auth.policy_keys, &uel.auth.signature] {
            data.extend_from_slice(&u32::try_from(field.len()).expect("len").to_le_bytes());
            data.extend_from_slice(field);
        }
        assert_eq!(UelTx::decode(&data), Ok(uel.clone()), "the wire form");

        // What the same envelope costs its sender under a given flat fee.
        let cost_under_fee = |fee: u64| -> u128 {
            let mut state = AccountState::new();
            state.add_balance(&sender, 50_000);
            let before = state.spendable_attos(&sender);
            let mut tx = Transaction::new_with_chain_id(
                sender,
                Address::zero(),
                0,
                fee,
                0,
                data.clone(),
                chain_id,
                TransactionType::ContractCall,
            );
            tx.hash = tx.calculate_hash();
            Executor::apply_transaction_checked(&mut state, &tx).expect("the envelope executes");
            assert_eq!(state.get_nonce(&sender), 1, "one envelope, one nonce");
            before - state.spendable_attos(&sender)
        };
        let fee = 1_000u64;
        assert_eq!(
            cost_under_fee(fee),
            cost_under_fee(0) + u128::from(fee) * u128::from(ATTOS_PER_ATOM),
            "the envelope's fee leaves the sender's account"
        );

        // A block pays for the gas an envelope asks, not for one VM call.
        let gas_at = UEL_TX_WIRE_MAGIC.len() + 74 + 4 + code.len() + 32 + 16;
        let asking = |gas_limit_bgu: u64| {
            let mut data = data.clone();
            data[gas_at..gas_at + 8].copy_from_slice(&gas_limit_bgu.to_le_bytes());
            assert_eq!(
                UelTx::decode(&data).map(|uel| uel.gas_limit_bgu),
                Ok(gas_limit_bgu)
            );
            Transaction::new_with_chain_id(
                sender,
                Address::zero(),
                0,
                fee,
                0,
                data,
                chain_id,
                TransactionType::ContractCall,
            )
        };
        let full = asking(30_000_000);
        assert!(Executor::check_block_contract_gas(&[full.clone(), full.clone()]).is_ok());
        let over = [full.clone(), full, asking(1)];
        let mut state = AccountState::new();
        for refused in [
            Executor::check_block_contract_gas(&over),
            Executor::apply_block_checked(&mut state, &over, None),
        ] {
            assert_eq!(refused.unwrap_err().code(), "block_contract_gas_exceeded");
        }
    }

    #[test]
    fn an_overflowing_amount_and_fee_is_rejected_before_state_mutation() {
        use crate::core::account::AccountState;
        use crate::core::address::Address;
        use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
        use crate::execution::executor::Executor;

        let sender = Address::from([0x51; 32]);
        let recipient = Address::from([0x52; 32]);
        let mut state = AccountState::new();
        state.add_balance(&sender, u64::MAX);
        let root_before = state.calculate_state_root();

        let mut tx = Transaction::new_with_chain_id(
            sender,
            recipient,
            u64::MAX,
            1,
            0,
            vec![],
            DEFAULT_CHAIN_ID,
            TransactionType::Transfer,
        );
        tx.hash = tx.calculate_hash();

        let error = Executor::apply_transaction_checked(&mut state, &tx).unwrap_err();
        assert_eq!(error.code(), "amount_fee_overflow");
        assert_eq!(state.calculate_state_root(), root_before);
        assert_eq!(state.get_balance(&sender), u64::MAX);
        assert_eq!(state.get_balance(&recipient), 0);
        assert_eq!(state.get_nonce(&sender), 0);
    }

    /// A refused governance vote leaves the sender untouched. The
    /// fee and nonce used to be taken before the voter check, and the block
    /// producer keeps the state of a transaction that returned an error.
    #[test]
    fn a_refused_governance_vote_does_not_touch_fee_or_nonce() {
        use crate::core::account::AccountState;
        use crate::core::address::Address;
        use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
        use crate::execution::executor::Executor;

        let who = Address::from([6u8; 32]);
        let mut state = AccountState::new();
        state.add_balance(&who, 100);
        let mut data = vec![1u8];
        data.extend_from_slice(&7u64.to_le_bytes());
        let mut tx = Transaction::new_with_chain_id(
            who,
            Address::zero(),
            0,
            1,
            0,
            data,
            DEFAULT_CHAIN_ID,
            TransactionType::Vote,
        );
        tx.hash = tx.calculate_hash();
        assert!(Executor::apply_transaction(&mut state, &tx).is_err());
        assert_eq!(state.get_balance(&who), 100, "no fee on a refused vote");
        assert_eq!(state.get_nonce(&who), 0, "no nonce spent on a refused vote");
    }

    /// A jailed validator must not exit, or a later report finds
    /// no registry entry to cut.
    #[test]
    fn proof_market_settlement_transaction_debits_escrow_fee_and_nonce() {
        use crate::core::account::AccountState;
        use crate::core::address::Address;
        use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
        use crate::execution::executor::Executor;
        use crate::settlement::domains::SettlementTx;
        use crate::settlement::proof_market::ProofMarketTx;

        let creator = Address::from([0x41; 32]);
        let mut state = AccountState::new();
        let fee = 7;
        let escrow = 5_000;
        state.add_balance(&creator, escrow + fee);
        let mut tx = Transaction::new_with_chain_id(
            creator,
            Address::zero(),
            0,
            fee,
            0,
            vec![],
            DEFAULT_CHAIN_ID,
            TransactionType::Settlement(SettlementTx::ProofMarket(Box::new(
                ProofMarketTx::FundEscrow { amount: escrow },
            ))),
        );
        tx.hash = tx.calculate_hash();

        Executor::apply_block(&mut state, &[tx], None).unwrap();
        assert_eq!(state.get_balance(&creator), 0);
        assert_eq!(state.get_nonce(&creator), 1);
        assert_eq!(state.proof_market.escrow_balance(&creator), escrow);
    }

    #[test]
    fn unstake_refuses_a_jailed_validator() {
        use crate::core::account::AccountState;
        use crate::core::address::Address;
        use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
        use crate::execution::executor::Executor;

        let who = Address::from([5u8; 32]);
        let mut state = AccountState::new();
        state.add_balance(&who, 10);
        state.add_validator(who, 1_000);
        // The gate reads the jail's *remaining* term, not the bare flag: a
        // jail whose term has run out is not a permanent freeze for the bond.
        // Arm a live term here.
        let live_until = state.epoch_index.saturating_add(1);
        if let Some(validator) = state.get_validator_mut(&who) {
            validator.jailed = true;
            validator.jail_until = live_until;
        }
        let mut tx = Transaction::new_with_chain_id(
            who,
            Address::zero(),
            1_000,
            1,
            0,
            vec![],
            DEFAULT_CHAIN_ID,
            TransactionType::Unstake,
        );
        tx.hash = tx.calculate_hash();
        assert!(Executor::apply_transaction(&mut state, &tx).is_err());
        assert_eq!(state.get_validator(&who).map(|v| v.stake), Some(1_000));
        assert!(state.unbonding_queue.is_empty());

        // Once the term has elapsed the exit opens again, and the remaining
        // bond is still slashable while it unbonds.
        let expired = state.epoch_index;
        if let Some(validator) = state.get_validator_mut(&who) {
            validator.jail_until = expired;
        }
        assert!(
            Executor::apply_transaction(&mut state, &tx).is_ok(),
            "an expired jail must not freeze the bond forever"
        );
        assert_eq!(state.get_validator(&who).map(|v| v.stake), Some(0));
        assert!(!state.unbonding_queue.is_empty());
    }

    #[test]
    fn stake_below_the_network_floor_is_not_registered() {
        use crate::core::account::AccountState;
        use crate::core::address::Address;
        use crate::core::chain_config::Network;
        use crate::core::transaction::{Transaction, TransactionType};
        use crate::execution::executor::Executor;

        let who = Address::from([8u8; 32]);
        let mut state = AccountState::new();
        let fee = state.base_fee.max(1);
        let stake = Network::Mainnet.min_stake() / 1_000;
        state.add_balance(&who, stake + fee);
        let mut tx = Transaction::new_with_chain_id(
            who,
            Address::zero(),
            stake,
            fee,
            0,
            vec![],
            Network::Mainnet.chain_id().0,
            TransactionType::Stake,
        );
        tx.hash = tx.calculate_hash();
        Executor::apply_transaction(&mut state, &tx).expect("a bond is accepted");
        assert!(state
            .registry
            .get(&who, crate::registry::role::roles::VALIDATOR)
            .is_none());
    }

    #[test]
    fn model_registration_refuses_a_chosen_model_id() {
        use crate::core::account::AccountState;
        use crate::core::address::Address;
        use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
        use crate::execution::executor::Executor;

        let who = Address::from([6u8; 32]);
        let mut state = AccountState::new();
        let fee = state.base_fee.max(1);
        let reg_fee = state.registry.params().ai_model_register_fee;
        state.add_balance(&who, reg_fee + fee);
        let model_hash = [0xA1; 32];
        let spec = crate::ai::types::AiModelSpec {
            model_id: crate::ai::types::AiModelId([9u8; 32]),
            model_hash,
            owner: who,
            min_verifier_count: 3,
            agreement_threshold: 2,
            max_input_ref_bytes: 1_024,
            max_output_ref_bytes: 1_024,
            request_deadline_blocks: 100,
            result_deadline_blocks: 100,
            version: 1,
            active: true,
            require_execution_proof: false,
            execution_program_hash: None,
            execution_class: 0,
            execution_dims: None,
            execution_weights_digest: None,
            modalities: crate::ai_inference::perception::ModalitySet::text_only(),
        };
        let mut tx = Transaction::new_with_chain_id(
            who,
            Address::zero(),
            reg_fee,
            fee,
            0,
            vec![],
            DEFAULT_CHAIN_ID,
            TransactionType::AiModelRegister(spec),
        );
        tx.hash = tx.calculate_hash();
        assert!(Executor::apply_transaction(&mut state, &tx).is_err());
        assert!(state.ai_registry.models.is_empty());
    }

    /// Audit 2026-09-09: the vesting spend gate must hold on every arm
    /// that moves value out of the account, not just Transfer/escrow. The
    /// team-vesting account's locked portion (pre-cliff) is unspendable:
    /// staking it would move locked funds into validator stake.
    #[test]
    fn stake_arm_refuses_vesting_locked_funds() {
        use crate::core::account::AccountState;
        use crate::core::address::Address;
        use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
        use crate::execution::executor::Executor;

        let team = Address::from([7u8; 32]);
        let mut state = AccountState::new();
        state.add_balance(&team, 5_000);
        state.team_vesting = Some((
            team,
            crate::tokenomics::VestingSchedule {
                total: 5_000,
                start_epoch: 0,
                cliff_epochs: 10,
                duration_epochs: 100,
            },
        ));
        assert_eq!(
            state.spendable_balance(&team),
            0,
            "pre-cliff: nothing is spendable"
        );

        let mut tx = Transaction::new_with_chain_id(
            team,
            Address::zero(),
            1_000, // stake amount
            1,     // fee
            0,
            vec![],
            DEFAULT_CHAIN_ID,
            TransactionType::Stake,
        );
        tx.hash = tx.calculate_hash();

        let err = Executor::apply_transaction_checked(&mut state, &tx)
            .expect_err("vesting-locked stake must be refused");
        // The identifier lives in the error *code*; the message is the
        // human sentence and does not repeat it. Asserting the code pins
        // the refusal class without coupling the test to prose.
        assert_eq!(
            err.code(),
            "stake_vesting_locked",
            "unexpected error: {err}"
        );
        // Nothing moved: balance intact, no validator registered.
        assert_eq!(state.get_balance(&team), 5_000);
        assert!(state.get_validator(&team).is_none());
    }

    /// An arm that charges only a fee still reads the spendable
    /// balance. The vesting-locked funds of the team account do not pay a
    /// fee, so the arm refuses at the fee gate and not later, for another
    /// reason.
    #[test]
    fn a_fee_only_arm_refuses_vesting_locked_funds_at_the_fee_gate() {
        use crate::core::account::AccountState;
        use crate::core::address::Address;
        use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
        use crate::execution::executor::Executor;

        let team = Address::from([7u8; 32]);
        let mut state = AccountState::new();
        state.add_balance(&team, 5_000);
        state.team_vesting = Some((
            team,
            crate::tokenomics::VestingSchedule {
                total: 5_000,
                start_epoch: 0,
                cliff_epochs: 10,
                duration_epochs: 100,
            },
        ));
        assert_eq!(state.spendable_balance(&team), 0);

        let mut tx = Transaction::new_with_chain_id(
            team,
            Address::zero(),
            0,
            1,
            0,
            vec![],
            DEFAULT_CHAIN_ID,
            TransactionType::ClaimRewards {
                validator: Address::from([8u8; 32]),
            },
        );
        tx.hash = tx.calculate_hash();
        let err = Executor::apply_transaction_checked(&mut state, &tx)
            .expect_err("a locked fee must be refused");
        assert_eq!(
            err.code(),
            "vesting_locked",
            "the shared spendable-balance gate refuses before the arm: {err}"
        );
        assert_eq!(state.get_balance(&team), 5_000);
    }

    /// The class: no money gate in the executor reads the raw
    /// balance of the sender. A raw read skips the vesting lock.
    #[test]
    fn no_executor_gate_reads_the_raw_sender_balance() {
        let src = include_str!("executor.rs");
        let production = src.split("#[cfg(test)]\nmod tests {").next().unwrap_or(src);
        assert!(
            !production.contains("get_balance(&tx.from) <"),
            "a fee or cost gate compares the raw balance; read `spendable_balance`"
        );
    }

    #[test]
    fn verifier_fee_split_pays_remainder_to_first_verifiers() {
        let mut state = crate::core::account::AccountState::new();
        let vs = [
            crate::core::address::Address::from([1u8; 32]),
            crate::core::address::Address::from([2u8; 32]),
            crate::core::address::Address::from([3u8; 32]),
        ];
        super::Executor::pay_agreeing_verifiers(&mut state, 10, &vs).unwrap();
        assert_eq!(state.get_balance(&vs[0]), 4);
        assert_eq!(state.get_balance(&vs[1]), 3);
        assert_eq!(state.get_balance(&vs[2]), 3);
    }

    #[test]
    fn verifier_reward_overflow_refuses_without_partial_account_writes() {
        let mut state = crate::core::account::AccountState::new();
        let first = crate::core::address::Address::from([1u8; 32]);
        let overflowing = crate::core::address::Address::from([2u8; 32]);
        state.add_balance(&overflowing, u64::MAX);
        let before = bincode::serialize(&state.accounts).unwrap();
        assert!(
            super::Executor::pay_agreeing_verifiers(&mut state, 2, &[first, overflowing],).is_err()
        );
        assert_eq!(bincode::serialize(&state.accounts).unwrap(), before);
        assert_eq!(state.get_balance(&first), 0);
        assert_eq!(state.get_balance(&overflowing), u64::MAX);

        let duplicate = crate::core::address::Address::from([3u8; 32]);
        state.add_balance(&duplicate, u64::MAX - 4);
        let before = bincode::serialize(&state.accounts).unwrap();
        assert!(
            super::Executor::pay_agreeing_verifiers(&mut state, 6, &[duplicate, duplicate],)
                .is_err()
        );
        assert_eq!(bincode::serialize(&state.accounts).unwrap(), before);
    }

    #[test]
    fn attach_path_rejects_test_ai_execution_backend() {
        let mainnet = crate::core::chain_config::Network::Mainnet
            .chain_id()
            .value();
        let devnet = crate::core::chain_config::Network::Devnet
            .chain_id()
            .value();

        assert!(!ai_execution_backend_allowed(mainnet, "test"));
        assert!(!ai_execution_backend_allowed(mainnet, "test-backend"));
        assert!(ai_execution_backend_allowed(
            mainnet,
            "Plonky3-Keccak-Goldilocks"
        ));
        assert!(!ai_execution_backend_allowed(devnet, "test"));
    }

    /// The backend name arrives inside the transaction envelope, so a
    /// substring test is not an allow-list: anything that merely mentions
    /// Plonky3 passes it. What sits behind the gate is
    /// `verify_execution_proof_structural_with_model` - the proof bytes are
    /// never verified cryptographically - so the name is the only thing
    /// separating an attached proof from an invented one.
    #[test]
    fn a_backend_that_only_names_plonky3_is_not_plonky3() {
        let devnet = crate::core::chain_config::Network::Devnet
            .chain_id()
            .value();
        assert!(ai_execution_backend_allowed(
            devnet,
            "Plonky3-Keccak-Goldilocks"
        ));
        for spoofed in [
            "Plonky3",
            "Plonky3-nightly",
            "not-really-Plonky3-at-all",
            "Plonky3 with a local patch",
            "xPlonky3x",
        ] {
            assert!(
                !ai_execution_backend_allowed(devnet, spoofed),
                "backend {spoofed} is not Plonky3 but passed the allow-list"
            );
        }
    }

    /// The legacy privacy path is available only on devnet.
    #[test]
    fn privacy_transfers_are_enabled_only_on_devnet() {
        let mainnet = crate::core::chain_config::Network::Mainnet
            .chain_id()
            .value();
        let testnet = crate::core::chain_config::Network::Testnet
            .chain_id()
            .value();
        let devnet = crate::core::chain_config::Network::Devnet
            .chain_id()
            .value();

        assert!(!privacy_transfers_enabled(mainnet), "mainnet must stay off");
        assert!(!privacy_transfers_enabled(testnet), "testnet stays closed");
        assert!(privacy_transfers_enabled(devnet), "devnet must stay on");

        for unclaimed in [1u64, 42, 1337, 45263, u64::MAX] {
            assert!(
                !privacy_transfers_enabled(unclaimed),
                "chain id {unclaimed} must refuse the legacy privacy path"
            );
        }
    }

    #[test]
    fn mainnet_disables_privacy_execution_surface() {
        let mainnet = crate::core::chain_config::Network::Mainnet
            .chain_id()
            .value();
        let devnet = crate::core::chain_config::Network::Devnet
            .chain_id()
            .value();

        assert!(!privacy_transfers_enabled(mainnet));
        assert!(privacy_transfers_enabled(devnet));
    }

    // ===================== : testnet boundary =====================

    /// The chain ids this boundary is written against, read from the network
    /// table rather than repeated as literals.
    fn boundary_chain_ids() -> (u64, u64, u64) {
        use crate::core::chain_config::Network;
        (
            Network::Mainnet.chain_id().value(),
            Network::Testnet.chain_id().value(),
            Network::Devnet.chain_id().value(),
        )
    }

    /// Every on-chain door of the AI inference layer, built over one sender.
    ///
    /// The payloads are placeholders on purpose: the boundary refuses before
    /// any arm reads them, so a door that is missing from the guard shows up
    /// as a *different* refusal code (or as an accepted transaction), never as
    /// a payload error that hides the gap.
    fn ai_layer_doors(from: Address) -> Vec<TransactionType> {
        use crate::ai::types::{
            AiAgentPayment, AiExecutionProof, AiInferenceRequest, AiInferenceResult, AiModelId,
            AiModelSpec, AiRequestId, BoundedBytes,
        };
        let model_id = AiModelId::new([7u8; 32]);
        let request_id = AiRequestId::new([8u8; 32]);
        let spec = AiModelSpec {
            model_id,
            model_hash: [7u8; 32],
            owner: from,
            min_verifier_count: 1,
            agreement_threshold: 1,
            max_input_ref_bytes: 64,
            max_output_ref_bytes: 64,
            request_deadline_blocks: 10,
            result_deadline_blocks: 10,
            version: 1,
            active: true,
            require_execution_proof: false,
            execution_program_hash: None,
            execution_class: 0,
            execution_weights_digest: None,
            execution_dims: None,
            modalities: crate::ai_inference::perception::ModalitySet::text_only(),
        };
        vec![
            TransactionType::AiOperatorBond,
            TransactionType::AiOperatorUnbond,
            TransactionType::AiOperatorWithdraw,
            TransactionType::AiModelRegister(spec),
            TransactionType::AiModelDeactivate(model_id),
            TransactionType::AiModelReactivate(model_id),
            TransactionType::AiInferenceRequest(AiInferenceRequest {
                request_id,
                requester: from,
                model_id,
                input_commitment: [4u8; 32],
                input_ref: BoundedBytes::empty(),
                max_fee: 1,
                callback: None,
                submitted_at_block: 0,
                deadline_block: 10,
                perception: None,
                effort: crate::ai_inference::effort::EffortTier::default(),
            }),
            TransactionType::AiInferenceResult(AiInferenceResult {
                request_id,
                verifier: from,
                output_commitment: [5u8; 32],
                output_ref: BoundedBytes::empty(),
                result_nonce: 0,
                signature: Vec::new(),
                submitted_at_block: 0,
            }),
            TransactionType::AiAgentPayment(AiAgentPayment {
                payment_id: [10u8; 32],
                from_agent: from,
                to_agent: Address::from([26u8; 32]),
                amount: 1,
                request_id: None,
                require_proof: false,
                submitted_at_block: 0,
                expiry_block: 10,
            }),
            TransactionType::AiFeeReclaim(request_id),
            TransactionType::AiRequestCancel(request_id),
            TransactionType::AiDisputeSlash {
                request_id,
                verifier: from,
            },
            TransactionType::AiAgentPaymentRelease([9u8; 32]),
            TransactionType::AiAgentPaymentReclaim([9u8; 32]),
            TransactionType::AiAttachExecutionProof {
                request_id,
                proof: AiExecutionProof {
                    model_id,
                    input_commitment: [1u8; 32],
                    output_commitment: [2u8; 32],
                    program_hash: [3u8; 32],
                    proof_bytes: vec![0u8; 8],
                    steps: 1,
                    gas_used: 1,
                    weights_digest: None,
                    public_inputs: None,
                    model_weights: None,
                },
            },
        ]
    }

    /// Privacy remains closed on public networks until proof verification is wired.
    #[test]
    fn privacy_allowlist_closes_testnet_and_mainnet() {
        let (mainnet, testnet, devnet) = boundary_chain_ids();
        assert!(!privacy_transfers_enabled(mainnet), "mainnet stays closed");
        assert!(!privacy_transfers_enabled(testnet), "testnet stays closed");
        assert!(privacy_transfers_enabled(devnet), "devnet stays open");
    }

    /// Private transfer executes on devnet (`45262`), while mainnet (`45260`)
    /// still refuses without moving a note or balance.
    #[test]
    fn private_transfer_is_open_on_devnet() {
        let (mainnet, _, devnet) = boundary_chain_ids();
        assert!(privacy_transfers_enabled(devnet));
        let who = Address::from([21u8; 32]);
        let mut state = AccountState::new();
        state.add_balance(&who, 1_000);
        let c_in = budlum_note_packing::hash_from_field(11);
        let c_out = budlum_note_packing::hash_from_field(12);
        state.note_registry.insert_note(c_in).unwrap();
        let sub = crate::privacy::PrivateTransferSubmit {
            spent_commitments: vec![c_in],
            nullifiers: vec![budlum_note_packing::hash_from_field(13)],
            output_commitments: vec![c_out],
            nullifier_proofs: vec![budlum_note_packing::hash_from_field(14)],
            authorization_sig: vec![0u8; 64],
            // The digest must cover the nullifiers and outputs above, or the
            // digest door refuses before the bundle door is reached and this
            // test pins the wrong refusal. It used to be `[0u8; 32]`, which is
            // exactly the mistake the digest check exists to catch.
            public_digest: crate::privacy::PrivateTransferSubmit::compute_public_digest(
                &[budlum_note_packing::hash_from_field(13)],
                &[c_out],
            ),
            proof_bundle: None,
        };
        let tx_devnet = Transaction::new_with_chain_id(
            who,
            Address::zero(),
            0,
            100,
            0,
            vec![],
            devnet,
            TransactionType::PrivateTransferSubmit(Box::new(sub.clone())),
        );
        // The doors run in a fixed order, cheapest and most account-bound
        // first: shape, digest, authorization, bundle. On devnet - where
        // privacy transfers are open - an unsigned placeholder therefore
        // gets as far as the authorization door; the bundle door behind it is
        // pinned by the seven `private_transfer_no_proof_bundle` assertions in
        // `src/tests/privacy_ai_execution.rs`, which run on a chain where the
        // transfer is open and the signature is real.
        let err_devnet = Executor::apply_transaction_checked(&mut state, &tx_devnet)
            .expect_err("a bundle-less placeholder must fail at a door, not the devnet gate");
        assert_eq!(
            err_devnet.code(),
            "private_transfer_auth",
            "a placeholder signature is what a bundle-less transfer meets first on devnet"
        );

        let tx_mainnet = Transaction::new_with_chain_id(
            who,
            Address::zero(),
            0,
            100,
            0,
            vec![],
            mainnet,
            TransactionType::PrivateTransferSubmit(Box::new(sub)),
        );
        let err = Executor::apply_transaction_checked(&mut state, &tx_mainnet)
            .expect_err("a private transfer must remain refused on mainnet");
        assert_eq!(err.code(), "privacy_mainnet_disabled");
        assert!(
            state.note_registry.contains_commitment(&c_in),
            "a refusal mutates nothing"
        );
        assert!(
            !state.note_registry.contains_commitment(&c_out),
            "a refusal mutates nothing"
        );
        assert_eq!(state.get_balance(&who), 1_000, "no fee on a refusal");
    }

    /// Note insertion is open on devnet (`45262`) and refused on mainnet (`45260`).
    #[test]
    fn note_registry_is_open_on_devnet() {
        let (mainnet, _, devnet) = boundary_chain_ids();
        let who = Address::from([22u8; 32]);
        let mut state = AccountState::new();
        let deposit = crate::tokenomics::pool_deposit::policy_of(
            crate::tokenomics::pool_deposit::SharedPool::PrivacyNote,
        )
        .deposit;
        state.add_balance(&who, 1_000 + deposit);
        let c = budlum_note_packing::hash_from_field(42);
        let tx_devnet = Transaction::new_with_chain_id(
            who,
            Address::zero(),
            0,
            100,
            0,
            vec![],
            devnet,
            TransactionType::PrivacyNoteInsert(c),
        );
        Executor::apply_transaction_checked(&mut state, &tx_devnet)
            .expect("note insertion must succeed on devnet");
        assert!(state.note_registry.contains_commitment(&c));
        assert_eq!(
            state.pool_deposit_escrow.get(&who).copied(),
            Some(deposit),
            "the live row locks the table deposit"
        );

        let c_main = budlum_note_packing::hash_from_field(43);
        let tx_mainnet = Transaction::new_with_chain_id(
            who,
            Address::zero(),
            0,
            100,
            1,
            vec![],
            mainnet,
            TransactionType::PrivacyNoteInsert(c_main),
        );
        let err = Executor::apply_transaction_checked(&mut state, &tx_mainnet)
            .expect_err("note insertion must remain refused on mainnet");
        assert_eq!(err.code(), "privacy_mainnet_disabled");
        assert!(
            !state.note_registry.contains_commitment(&c_main),
            "a refusal mutates nothing"
        );
        assert_eq!(state.get_balance(&who), 900, "a refusal mutates nothing");
    }

    /// AI execution proofs are open on devnet (`45262`) and gated on mainnet (`45260`).
    #[test]
    fn ai_execution_proof_is_open_on_devnet() {
        let (mainnet, _, devnet) = boundary_chain_ids();
        let who = Address::from([23u8; 32]);
        let mut state = AccountState::new();
        state.add_balance(&who, 1_000);
        let proof = crate::ai::types::AiExecutionProof {
            model_id: crate::ai::types::AiModelId::new([7u8; 32]),
            input_commitment: [1u8; 32],
            output_commitment: [2u8; 32],
            program_hash: [3u8; 32],
            proof_bytes: vec![0u8; 8],
            steps: 1,
            gas_used: 1,
            weights_digest: None,
            public_inputs: None,
            model_weights: None,
        };
        let tx_devnet = Transaction::new_with_chain_id(
            who,
            Address::zero(),
            0,
            100,
            0,
            vec![],
            devnet,
            TransactionType::AiAttachExecutionProof {
                request_id: crate::ai::types::AiRequestId::new([8u8; 32]),
                proof: proof.clone(),
            },
        );
        let err_devnet = Executor::apply_transaction_checked(&mut state, &tx_devnet)
            .expect_err("unknown request must fail request lookup, not devnet closure");
        assert_ne!(err_devnet.code(), "ai_layer_testnet_closed");

        let tx_mainnet = Transaction::new_with_chain_id(
            who,
            Address::zero(),
            0,
            100,
            0,
            vec![],
            mainnet,
            TransactionType::AiAttachExecutionProof {
                request_id: crate::ai::types::AiRequestId::new([8u8; 32]),
                proof,
            },
        );
        let err = Executor::apply_transaction_checked(&mut state, &tx_mainnet)
            .expect_err("an AI execution proof must remain refused on mainnet");
        assert_eq!(err.code(), "ai_layer_testnet_closed");
        assert_eq!(state.get_balance(&who), 1_000, "a refusal mutates nothing");
        assert_eq!(
            state.ai_registry.state_root(),
            [0u8; 32],
            "a refusal mutates nothing"
        );
    }

    /// AI inference entry is open on devnet; public networks remain closed.
    #[test]
    fn ai_layer_is_open_on_devnet() {
        let (mainnet, testnet, devnet) = boundary_chain_ids();
        assert!(ai_layer_enabled(devnet), "devnet keeps the layer open");
        assert!(!ai_layer_enabled(testnet), "testnet keeps the layer closed");
        assert!(!ai_layer_enabled(mainnet), "mainnet stays closed");
        for unclaimed in [1u64, 42, 1337, 45263, u64::MAX] {
            assert!(!ai_layer_enabled(unclaimed), "chain id {unclaimed}");
        }

        let who = Address::from([24u8; 32]);
        for chain_id in [mainnet, testnet, 999_999] {
            for door in ai_layer_doors(who) {
                if is_ai_layer_exit(&door) {
                    continue;
                }
                let mut state = AccountState::new();
                state.add_balance(&who, 1_000_000);
                let tx = Transaction::new_with_chain_id(
                    who,
                    Address::zero(),
                    1_000,
                    100,
                    0,
                    vec![],
                    chain_id,
                    door,
                );
                let err = Executor::apply_transaction_checked(&mut state, &tx)
                    .expect_err("every AI door must refuse on a closed chain");
                assert_eq!(
                    err.code(),
                    "ai_layer_testnet_closed",
                    "chain {chain_id}: {:?}",
                    tx.tx_type
                );
                assert_eq!(
                    state.get_balance(&who),
                    1_000_000,
                    "a refusal mutates nothing"
                );
                assert_eq!(
                    state.ai_registry.state_root(),
                    [0u8; 32],
                    "a refusal mutates nothing"
                );
            }
        }
    }

    #[test]
    fn generic_ai_roles_share_the_boundary_without_closing_exits() {
        let mainnet = crate::core::chain_config::Network::Mainnet
            .chain_id()
            .value();
        let testnet = crate::core::chain_config::Network::Testnet
            .chain_id()
            .value();
        let devnet = crate::core::chain_config::Network::Devnet
            .chain_id()
            .value();
        for role in [
            crate::registry::role::roles::AI_VERIFIER.0,
            crate::registry::role::roles::AI_OPERATOR.0,
        ] {
            let bond = TransactionType::RoleBond { role };
            assert_eq!(
                check_transaction_features(mainnet, &bond)
                    .unwrap_err()
                    .code(),
                "ai_layer_testnet_closed"
            );
            assert_eq!(
                check_transaction_features(testnet, &bond)
                    .unwrap_err()
                    .code(),
                "ai_layer_testnet_closed"
            );
            assert!(check_transaction_features(devnet, &bond).is_ok());
            for exit in [
                TransactionType::RoleUnbond { role },
                TransactionType::RoleWithdraw { role },
            ] {
                assert!(is_ai_layer_transaction(&exit));
                assert!(is_ai_layer_exit(&exit));
                assert!(check_transaction_features(mainnet, &exit).is_ok());
                assert!(check_transaction_features(testnet, &exit).is_ok());
            }
        }
        let ordinary = TransactionType::RoleBond {
            role: crate::registry::role::roles::VALIDATOR.0,
        };
        assert!(check_transaction_features(mainnet, &ordinary).is_ok());
        assert!(check_transaction_features(testnet, &ordinary).is_ok());
    }

    #[test]
    fn data_market_is_not_closed_by_the_ai_layer_gate() {
        let (mainnet, _, _) = boundary_chain_ids();
        let who = Address::from([26u8; 32]);
        for door in [
            TransactionType::AiOfferData {
                cid: crate::bud::ContentId::public(b"ai-data"),
                price: 1,
            },
            TransactionType::AiPurchaseData { offer_id: 1 },
        ] {
            assert!(!is_ai_layer_transaction(&door));
            let mut state = AccountState::new();
            state.add_balance(&who, 1_000_000);
            let tx = Transaction::new_with_chain_id(
                who,
                Address::zero(),
                1_000,
                100,
                0,
                vec![],
                mainnet,
                door,
            );
            if let Err(err) = Executor::apply_transaction_checked(&mut state, &tx) {
                assert_ne!(err.code(), "ai_layer_testnet_closed");
            }
        }
    }

    use crate::data_market::offers;

    /// The content-listing deposit economy, end to end through the door.
    fn listing_tx(
        who: Address,
        nonce: u64,
        chain_id: u64,
        tag: &[u8],
    ) -> crate::core::transaction::Transaction {
        Transaction::new_with_chain_id(
            who,
            Address::zero(),
            0,
            100,
            nonce,
            vec![],
            chain_id,
            TransactionType::AiOfferData {
                cid: crate::bud::ContentId::public(tag),
                price: 1,
            },
        )
    }

    #[test]
    fn a_listing_locks_the_table_deposit_behind_a_row() {
        let (mainnet, _, _) = boundary_chain_ids();
        let policy = crate::tokenomics::pool_deposit::policy_of(
            crate::tokenomics::pool_deposit::SharedPool::ContentOffer,
        );
        let who = Address::from([31u8; 32]);
        let mut state = AccountState::new();
        state.add_balance(&who, policy.deposit * 3);
        Executor::apply_transaction_checked(&mut state, &listing_tx(who, 0, mainnet, b"d-d"))
            .expect("a funded listing enters");
        assert_eq!(
            state.pool_deposit_rows.get("content-offer:0"),
            Some(&(who, policy.deposit)),
            "the row records who locked exactly the table deposit"
        );
        assert_eq!(
            state.get_balance(&who),
            policy.deposit * 3 - policy.deposit - 100,
            "the deposit left the balance alongside the fee"
        );
        assert_eq!(
            state.pool_deposit_escrow.get(&who).copied(),
            Some(policy.deposit),
            "the deposit sits in escrow, not burned"
        );
        let offer = state.marketplace.get_offer(0).expect("live offer");
        assert_eq!(offer.created_at_block, state.current_block_height);
    }

    #[test]
    fn a_seller_who_cannot_cover_the_deposit_cannot_list() {
        let (mainnet, _, _) = boundary_chain_ids();
        let who = Address::from([32u8; 32]);
        let mut state = AccountState::new();
        state.add_balance(&who, 150);
        let err =
            Executor::apply_transaction_checked(&mut state, &listing_tx(who, 0, mainnet, b"d-d"))
                .expect_err("fee money alone must not occupy a slot");
        assert_eq!(err.code(), "offer_pool_deposit");
        assert!(
            state.marketplace.get_offer(0).is_none(),
            "a refused listing must not stay in the registry"
        );
        assert!(state.pool_deposit_rows.is_empty());
    }

    #[test]
    fn an_expired_listing_is_swept_and_refunded_by_the_next_listing() {
        let (mainnet, _, _) = boundary_chain_ids();
        let policy = crate::tokenomics::pool_deposit::policy_of(
            crate::tokenomics::pool_deposit::SharedPool::ContentOffer,
        );
        let crate::tokenomics::pool_deposit::PoolDepositClass::OwnerRefundable { ttl_blocks } =
            policy.class
        else {
            panic!("content offers are owner-refundable");
        };
        let squatter = Address::from([33u8; 32]);
        let newcomer = Address::from([34u8; 32]);
        let mut state = AccountState::new();
        state.add_balance(&squatter, policy.deposit * 2);
        state.add_balance(&newcomer, policy.deposit * 2);
        state.current_block_height = 1;
        Executor::apply_transaction_checked(
            &mut state,
            &listing_tx(squatter, 0, mainnet, b"stale"),
        )
        .expect("the squatter lists");
        state.current_block_height = 1 + ttl_blocks + 1;
        Executor::apply_transaction_checked(
            &mut state,
            &listing_tx(newcomer, 0, mainnet, b"fresh"),
        )
        .expect("the newcomer lists");
        assert!(
            state.marketplace.get_offer(0).is_none(),
            "the expired listing left the pool"
        );
        assert!(
            !state.pool_deposit_rows.contains_key("content-offer:0"),
            "the swept row is gone"
        );
        assert_eq!(
            state.get_balance(&squatter),
            policy.deposit * 2 - 100,
            "the sweep returned the deposit; only the fee was spent"
        );
        assert_eq!(
            state.pool_deposit_rows.get("content-offer:1"),
            Some(&(newcomer, policy.deposit)),
            "the newcomer's row is live"
        );
    }

    #[test]
    fn a_listing_of_unknown_age_is_never_ttl_swept() {
        let (mainnet, _, _) = boundary_chain_ids();
        let policy = crate::tokenomics::pool_deposit::policy_of(
            crate::tokenomics::pool_deposit::SharedPool::ContentOffer,
        );
        let elder = Address::from([35u8; 32]);
        let newcomer = Address::from([36u8; 32]);
        let mut state = AccountState::new();
        state.add_balance(&elder, policy.deposit * 2);
        state.add_balance(&newcomer, policy.deposit * 2);
        state.marketplace.offers.insert(
            5,
            offers::DataOffer {
                id: 5,
                seller: elder,
                cid: crate::bud::ContentId::public(b"pre-field"),
                price: 1,
                active: true,
                created_at_block: 0,
            },
        );
        state.marketplace.next_offer_id = 6;
        state
            .lock_pool_deposit_row("content-offer:5", &elder, policy.deposit)
            .expect("the elder row carries a deposit");
        state.current_block_height = u64::MAX / 2;
        Executor::apply_transaction_checked(
            &mut state,
            &listing_tx(newcomer, 0, mainnet, b"fresh"),
        )
        .expect("the newcomer lists");
        assert!(
            state.marketplace.get_offer(5).is_some(),
            "age-unknown rows are never evicted: a wrong eviction is not fail-closed"
        );
        assert_eq!(
            state.pool_deposit_rows.get("content-offer:5"),
            Some(&(elder, policy.deposit)),
        );
    }

    #[test]
    fn a_closed_listing_returns_its_deposit_on_the_next_sweep() {
        let (mainnet, _, _) = boundary_chain_ids();
        let policy = crate::tokenomics::pool_deposit::policy_of(
            crate::tokenomics::pool_deposit::SharedPool::ContentOffer,
        );
        let seller = Address::from([37u8; 32]);
        let newcomer = Address::from([38u8; 32]);
        let mut state = AccountState::new();
        state.add_balance(&seller, policy.deposit * 2);
        state.add_balance(&newcomer, policy.deposit * 2);
        state.current_block_height = 1;
        Executor::apply_transaction_checked(&mut state, &listing_tx(seller, 0, mainnet, b"sold"))
            .expect("the seller lists");
        state
            .marketplace
            .close_offer(0, &seller)
            .expect("the seller closes");
        state.current_block_height = 2;
        Executor::apply_transaction_checked(
            &mut state,
            &listing_tx(newcomer, 0, mainnet, b"fresh"),
        )
        .expect("the newcomer lists");
        assert!(
            !state.pool_deposit_rows.contains_key("content-offer:0"),
            "the closed row's deposit came back"
        );
        assert_eq!(
            state.get_balance(&seller),
            policy.deposit * 2 - 100,
            "closing cost the seller only the listing fee"
        );
        assert!(
            state.marketplace.get_offer(0).is_none(),
            "the sweep finished the registry's lazy prune"
        );
    }

    #[test]
    fn the_sweep_reclaims_at_most_sixteen_rows_per_listing() {
        let (mainnet, _, _) = boundary_chain_ids();
        let policy = crate::tokenomics::pool_deposit::policy_of(
            crate::tokenomics::pool_deposit::SharedPool::ContentOffer,
        );
        let elder = Address::from([39u8; 32]);
        let newcomer = Address::from([40u8; 32]);
        let mut state = AccountState::new();
        state.add_balance(&elder, policy.deposit * 32);
        state.add_balance(&newcomer, policy.deposit * 2);
        for id in 0..20u64 {
            state.marketplace.offers.insert(
                id,
                offers::DataOffer {
                    id,
                    seller: elder,
                    cid: crate::bud::ContentId::public(&id.to_le_bytes()),
                    price: 1,
                    active: true,
                    created_at_block: 1,
                },
            );
            state
                .lock_pool_deposit_row(&format!("content-offer:{id}"), &elder, policy.deposit)
                .expect("each row carries a deposit");
        }
        state.marketplace.next_offer_id = 20;
        let crate::tokenomics::pool_deposit::PoolDepositClass::OwnerRefundable { ttl_blocks } =
            policy.class
        else {
            panic!("content offers are owner-refundable");
        };
        state.current_block_height = 1 + ttl_blocks + 1;
        Executor::apply_transaction_checked(
            &mut state,
            &listing_tx(newcomer, 0, mainnet, b"fresh"),
        )
        .expect("the newcomer lists");
        let remaining_elder_rows = state
            .pool_deposit_rows
            .keys()
            .filter(|k| k.starts_with("content-offer:") && **k != format!("content-offer:{}", 20))
            .count();
        assert_eq!(
            remaining_elder_rows, 4,
            "exactly sixteen expired rows come back per listing"
        );
        assert_eq!(
            state.pool_deposit_escrow.get(&elder).copied(),
            Some(policy.deposit * 4),
            "sixteen deposits returned, four still occupy"
        );
    }

    /// Refusals mutate nothing, at the boundary itself: the guard runs before the liquidity probe,
    /// which creates the sender row. A refusal from an address that holds
    /// nothing must leave that address absent, not funded-with-zero.
    #[test]
    fn a_closed_ai_door_does_not_create_the_sender_account() {
        let (mainnet, _, _) = boundary_chain_ids();
        let stranger = Address::from([25u8; 32]);
        let mut state = AccountState::new();
        let tx = Transaction::new_with_chain_id(
            stranger,
            Address::zero(),
            0,
            1,
            0,
            vec![],
            mainnet,
            TransactionType::AiOperatorBond,
        );
        assert!(Executor::apply_transaction_checked(&mut state, &tx).is_err());
        assert!(
            !state.accounts.contains_key(&stranger),
            "a refused door must not create an account row"
        );
    }

    /// Closing the entry to a layer must not close its exit.
    ///
    /// The AI layer had no chain-id gate before , so an operator bond
    /// taken on testnet is legitimate existing state. `bond_ai_operator`
    /// debits the balance and `AiOperatorUnbond` -> `AiOperatorWithdraw` is
    /// the only path that returns it. A boundary guard that refuses those two
    /// doors does not close a feature, it confiscates a bond - the same bug
    /// `begin_unbonding` and the `Unstake` handler already document.
    #[test]
    fn a_bond_taken_before_the_closure_can_still_leave_testnet() {
        let (_, testnet, _) = boundary_chain_ids();
        let who = Address::from([27u8; 32]);
        let mut state = AccountState::new();
        let bond = state.required_ai_bond(testnet);
        state.add_balance(&who, bond + 10_000);
        state
            .bond_ai_operator(&who, bond, testnet)
            .expect("the bond was taken while the layer had no chain-id gate");
        let after_bond = state.get_balance(&who);
        assert_eq!(after_bond, 10_000, "the bond left the balance");

        let unbond = Transaction::new_with_chain_id(
            who,
            Address::zero(),
            0,
            1,
            0,
            vec![],
            testnet,
            TransactionType::AiOperatorUnbond,
        );
        Executor::apply_transaction_checked(&mut state, &unbond)
            .expect("closing the layer must not trap a bond taken while it was open");

        let delay = state.registry.params().unbonding_epochs;
        state.epoch_index = state.epoch_index.saturating_add(delay);
        let withdraw = Transaction::new_with_chain_id(
            who,
            Address::zero(),
            0,
            1,
            1,
            vec![],
            testnet,
            TransactionType::AiOperatorWithdraw,
        );
        Executor::apply_transaction_checked(&mut state, &withdraw)
            .expect("the exit door stays open on a closed chain");
        assert_eq!(
            state.get_balance(&who),
            after_bond + bond - 2,
            "the whole bond came back, less the two fees"
        );
    }

    /// Closing the layer must not close accountability either.
    ///
    /// `AiDisputeSlash` burns a bond for equivocation proven on a request that
    /// already exists. Refusing it for the whole dispute window lets the window
    /// expire, after which `operator_has_open_obligations` is false and the
    /// operator withdraws the full bond unslashed through the open exit.
    #[test]
    fn a_dispute_survives_the_closure_on_testnet() {
        let (mainnet, testnet, _) = boundary_chain_ids();
        assert!(!ai_layer_enabled(testnet));
        assert!(!ai_layer_enabled(mainnet));
        let who = Address::from([28u8; 32]);
        let dispute = ai_layer_doors(who)
            .into_iter()
            .find(|t| matches!(t, TransactionType::AiDisputeSlash { .. }))
            .expect("the door list carries a dispute");
        assert!(
            is_ai_layer_exit(&dispute),
            "an equivocator must not escape the bond by waiting out a refused window"
        );
    }

    #[test]
    fn block_nonce_failures_are_atomic() {
        use crate::core::transaction::DEFAULT_CHAIN_ID;

        let sender = Address::from([0x31; 32]);
        let recipient = Address::from([0x32; 32]);
        let transfer = |nonce, amount| {
            let mut tx = Transaction::new_with_chain_id(
                sender,
                recipient,
                amount,
                1,
                nonce,
                vec![],
                DEFAULT_CHAIN_ID,
                TransactionType::Transfer,
            );
            tx.hash = tx.calculate_hash();
            tx
        };

        let mut stale_state = AccountState::new();
        stale_state.add_balance(&sender, 100);
        let stale_root = stale_state.calculate_state_root();
        let error = Executor::apply_block_checked(
            &mut stale_state,
            &[transfer(0, 10), transfer(0, 1)],
            None,
        )
        .unwrap_err();
        assert_eq!(error.code(), "invalid_nonce");
        assert_eq!(stale_state.calculate_state_root(), stale_root);
        assert_eq!(stale_state.get_balance(&sender), 100);
        assert_eq!(stale_state.get_nonce(&sender), 0);

        let mut exhausted_state = AccountState::new();
        exhausted_state.add_balance(&sender, 100);
        exhausted_state.get_or_create(&sender).nonce = u64::MAX;
        let exhausted_root = exhausted_state.calculate_state_root();
        let error =
            Executor::apply_block_checked(&mut exhausted_state, &[transfer(u64::MAX, 1)], None)
                .unwrap_err();
        assert_eq!(error.code(), "nonce_exhausted");
        assert_eq!(exhausted_state.calculate_state_root(), exhausted_root);
        assert_eq!(exhausted_state.get_nonce(&sender), u64::MAX);
    }

    #[test]
    fn direct_execution_rejects_exhausted_nonce_before_mutation() {
        use crate::core::transaction::DEFAULT_CHAIN_ID;

        let sender = Address::from([0x35; 32]);
        let recipient = Address::from([0x36; 32]);
        let mut state = AccountState::new();
        state.add_balance(&sender, 100);
        state.get_or_create(&sender).nonce = u64::MAX;
        let root_before = state.calculate_state_root();
        let mut tx = Transaction::new_with_chain_id(
            sender,
            recipient,
            1,
            1,
            u64::MAX,
            vec![],
            DEFAULT_CHAIN_ID,
            TransactionType::Transfer,
        );
        tx.hash = tx.calculate_hash();

        let error = Executor::apply_transaction_checked(&mut state, &tx).unwrap_err();
        assert_eq!(error.code(), "nonce_exhausted");
        assert_eq!(state.calculate_state_root(), root_before);
        assert_eq!(state.get_balance(&sender), 100);
        assert_eq!(state.get_balance(&recipient), 0);
        assert_eq!(state.get_nonce(&sender), u64::MAX);
    }

    #[test]
    fn ai_attach_execution_proof_is_gated_on_testnet() {
        const { assert!(!crate::ai::FULL_AI_STARK_VERIFICATION_LIVE) };
        let owner = Address::from([0x31; 32]);
        let spec = crate::ai::execution::FixedPointMlpSpec {
            dims: vec![2, 1],
            weights: vec![2, 3],
            biases: vec![1],
        };
        let model_id = crate::ai::types::AiModelId::of(&owner, &[0x51; 32], 1);
        let mut registry = crate::ai::registry::AiRegistry::new();
        let err = registry
            .register_model(crate::ai::types::AiModelSpec {
                model_id,
                model_hash: [0x51; 32],
                owner,
                min_verifier_count: 1,
                agreement_threshold: 1,
                max_input_ref_bytes: 1024,
                max_output_ref_bytes: 1024,
                request_deadline_blocks: 100,
                result_deadline_blocks: 100,
                version: 1,
                active: true,
                require_execution_proof: true,
                execution_program_hash: Some(
                    crate::ai::execution::matmul_program_hash(&spec)
                        .expect("Mlp guest program hash"),
                ),
                execution_class: 1,
                execution_weights_digest: Some(crate::ai::execution::weights_digest(&spec)),
                execution_dims: Some(spec.dims),
                modalities: crate::ai_inference::perception::ModalitySet::text_only(),
            })
            .expect_err("proof-required AI stays closed until the opening gates pass");
        assert!(err.contains("not accepted until full AI STARK verification is live"));
    }

    #[test]
    fn suspended_validator_cannot_lift_suspension_via_stake_or_key_registration() {
        use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
        use crate::registry::RegistryParams;

        let mut state = AccountState::new();
        let validator = Address::from([0xE1; 32]);
        let min_stake = crate::core::chain_config::Network::from_chain_id(DEFAULT_CHAIN_ID)
            .map_or(1, |n| n.min_stake());
        state.add_balance(&validator, min_stake.saturating_add(500_000));
        state.add_validator(validator, min_stake);
        if let Some(v) = state.get_validator_mut(&validator) {
            v.bls_public_key = vec![0xBB; 48];
            v.lane_key = vec![0xCC; 64];
            v.pop_signature = vec![0xDD; 96];
            assert!(v.is_consensus_ready());
        }
        let params = RegistryParams::default();
        for epoch in 1..=params.liveness_max_missed_epochs {
            let _ = state
                .liveness
                .record_epoch(epoch, &[validator], |_| false, &params);
        }
        assert!(state.liveness.is_suspended(&validator));
        if let Some(v) = state.get_validator_mut(&validator) {
            v.active = false;
        }
        let stake_tx = Transaction::new_with_chain_id(
            validator,
            Address::zero(),
            1,
            10,
            0,
            Vec::new(),
            DEFAULT_CHAIN_ID,
            TransactionType::Stake,
        );
        Executor::apply_transaction_checked(&mut state, &stake_tx)
            .expect("stake top-up succeeds without lifting liveness suspension");
        assert!(
            !state.get_validator(&validator).unwrap().active,
            "1-unit Stake top-up must never lift a liveness suspension"
        );
        assert!(state.liveness.is_suspended(&validator));
    }

    #[test]
    fn self_unstake_clamps_vote_weight_and_zero_stake_resume_stays_inactive() {
        use crate::core::governance::{Proposal, ProposalType};
        use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
        use crate::registry::RegistryParams;

        let mut state = AccountState::new();
        let validator = Address::from([0xE2; 32]);
        let floor = crate::core::chain_config::Network::from_chain_id(DEFAULT_CHAIN_ID)
            .map_or(1_000, |n| n.min_stake().max(1_000));
        // Keep headroom above `min_stake` so the partial self-unstake below
        // stays active while clamping its snapshotted vote weight.
        let base_stake = floor.saturating_add(1_000);
        let topup = 600;
        state.add_balance(
            &validator,
            base_stake.saturating_add(topup).saturating_add(500_000),
        );
        state.add_validator(validator, base_stake);
        if let Some(v) = state.get_validator_mut(&validator) {
            v.bls_public_key = vec![0xBB; 48];
            v.lane_key = vec![0xCC; 64];
            v.pop_signature = vec![0xDD; 96];
        }
        state.sync_validator_registration_with_floor(&validator, base_stake);

        // Cast an active governance vote at `base_stake`.
        let mut proposal = Proposal::new(
            1,
            validator,
            ProposalType::ParameterUpdate("unbonding_epochs".into(), "240".into()),
            0,
            100,
        );
        proposal
            .cast_vote(validator, base_stake, 0, true, state.epoch_index)
            .unwrap();
        state.governance.proposals.push(proposal);

        // Top up self-stake after voting, then unstake the post-vote top-up:
        // snapshotted vote weight must remain `base_stake`, not drop by `topup`.
        let add_tx = Transaction::new_with_chain_id(
            validator,
            Address::zero(),
            topup,
            10,
            0,
            Vec::new(),
            DEFAULT_CHAIN_ID,
            TransactionType::Stake,
        );
        Executor::apply_transaction_checked(&mut state, &add_tx).unwrap();
        let exit_topup = Transaction::new_with_chain_id(
            validator,
            Address::zero(),
            topup,
            10,
            1,
            Vec::new(),
            DEFAULT_CHAIN_ID,
            TransactionType::Unstake,
        );
        Executor::apply_transaction_checked(&mut state, &exit_topup).unwrap();
        assert_eq!(
            state.governance.proposals[0].vote_weight_of(&validator),
            base_stake
        );

        // Unstaking into the pre-vote bond reduces the snapshotted vote weight to live stake.
        let exit_partial = Transaction::new_with_chain_id(
            validator,
            Address::zero(),
            400,
            10,
            2,
            Vec::new(),
            DEFAULT_CHAIN_ID,
            TransactionType::Unstake,
        );
        Executor::apply_transaction_checked(&mut state, &exit_partial).unwrap();
        assert_eq!(
            state.governance.proposals[0].vote_weight_of(&validator),
            base_stake - 400
        );

        // Suspend, unstake remaining self-stake to zero, request resume, advance epoch:
        // zero-stake validator must stay inactive and carry zero vote weight.
        let params = RegistryParams::default();
        for ep in 1..=params.liveness_max_missed_epochs {
            let _ = state
                .liveness
                .record_epoch(ep, &[validator], |_| false, &params);
        }
        if let Some(v) = state.get_validator_mut(&validator) {
            v.active = false;
        }
        let exit_rest = Transaction::new_with_chain_id(
            validator,
            Address::zero(),
            base_stake - 400,
            10,
            3,
            Vec::new(),
            DEFAULT_CHAIN_ID,
            TransactionType::Unstake,
        );
        Executor::apply_transaction_checked(&mut state, &exit_rest).unwrap();
        assert_eq!(state.governance.proposals[0].vote_weight_of(&validator), 0);
        state.liveness.request_resume(&validator, state.epoch_index);
        state.advance_epoch(1_000, DEFAULT_CHAIN_ID);
        state.advance_epoch(2_000, DEFAULT_CHAIN_ID);
        assert!(
            !state.get_validator(&validator).unwrap().active,
            "zero-stake validator must not re-activate on ResumeValidator"
        );
    }

    #[test]
    fn nft_transfer_and_burn_sync_bud_registry_ownership() {
        use crate::bud::limits::{BudLimits, Profile};
        use crate::bud::pipeline::prepare_public_upload;
        use crate::bud::tx::BudTx;
        use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
        use crate::socialfi::derive_bud_nft_id;

        let mut state = AccountState::new();
        let alice = Address::from([0xA1; 32]);
        let bob = Address::from([0xB2; 32]);
        state.add_balance(&alice, 1_000_000_000);
        state.add_balance(&bob, 1_000_000_000);
        for id in 10u8..14 {
            state.add_validator(Address::from([id; 32]), 50_000);
        }
        state.install_bud_directory();

        let profile = Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let payload = b"nft ownership synced with bud registry".repeat(5);
        let up = prepare_public_upload(
            &payload,
            &profile,
            &BudLimits::default(),
            crate::bud::pipeline::test_space(&profile),
        )
        .unwrap();
        let key = up.record.commitment;
        let cid = up.record.content_id;
        let reg_tx = Transaction::new_with_chain_id(
            alice,
            Address::zero(),
            0,
            10,
            0,
            Vec::new(),
            DEFAULT_CHAIN_ID,
            TransactionType::Bud(Box::new(BudTx::RegisterObject {
                record: up.record,
                lifetime_epochs: 10,
                gateway: None,
                max_fee: None,
                ticket: None,
            })),
        );
        Executor::apply_transaction_checked(&mut state, &reg_tx).unwrap();
        let due = state.epoch_index + state.bud.params().placement.seed_lag_epochs;
        state.step_bud_epoch(due);
        let holders: std::collections::BTreeSet<[u8; 32]> = state
            .bud
            .shares_of(&key)
            .iter()
            .map(|s| s.share.validator)
            .collect();
        for holder in &holders {
            state.bud.ack(&key, holder).unwrap();
        }

        let mint_with = |nonce: u64, object: [u8; 32], meta: crate::socialfi::NftMeta| {
            Transaction::new_with_chain_id(
                alice,
                Address::zero(),
                0,
                10,
                nonce,
                bincode::serialize(&crate::socialfi::NftMintData { object, meta }).unwrap(),
                DEFAULT_CHAIN_ID,
                TransactionType::NftMint,
            )
        };
        let public = crate::socialfi::NftMeta::Public {
            author_name: None,
            tags: Vec::new(),
        };
        // An object the chain does not hold, and sealed metadata over a
        // public object, are both refused without moving state.
        let unknown = mint_with(1, [0xEE; 32], public.clone());
        assert!(Executor::apply_transaction_checked(&mut state, &unknown).is_err());
        let sealed_over_public = mint_with(
            1,
            key,
            crate::socialfi::NftMeta::Sealed {
                meta_commitment: [0x4d; 32],
            },
        );
        assert!(Executor::apply_transaction_checked(&mut state, &sealed_over_public).is_err());
        assert!(state.nft_registry.nfts.is_empty());

        // The author name on a post is a name its author holds now: not one
        // nobody holds, not somebody else's, not one that has run out.
        let named = mint_with(
            1,
            key,
            crate::socialfi::NftMeta::Public {
                author_name: Some("alice.bud".into()),
                tags: Vec::new(),
            },
        );
        let epoch = state.epoch_index;
        for held in [None, Some((bob, epoch + 1)), Some((alice, epoch))] {
            let mut forged = state.clone();
            if let Some((owner, expires_at)) = held {
                forged
                    .bns_registry
                    .force_record_for_tests("alice.bud", owner, expires_at);
            }
            let refused = Executor::apply_transaction_checked(&mut forged, &named).unwrap_err();
            assert!(
                refused.to_string().contains("author name"),
                "{held:?}: {refused}"
            );
            assert!(forged.nft_registry.nfts.is_empty());
        }
        let mut signed = state.clone();
        signed
            .bns_registry
            .force_record_for_tests("alice.bud", alice, epoch + 1);
        Executor::apply_transaction_checked(&mut signed, &named).unwrap();
        let post = signed.nft_registry.nfts.values().next().unwrap();
        assert_eq!(post.author_name(), Some("alice.bud"));

        let mint_tx = mint_with(1, key, public);
        Executor::apply_transaction_checked(&mut state, &mint_tx).unwrap();
        let id = *state.nft_registry.nfts.keys().next().unwrap();
        // The NFT carries the content id the object's record holds.
        let minted = state.nft_registry.get_nft(id).unwrap();
        assert_eq!(minted.object, key);
        assert_eq!(minted.content_id, cid);
        let bud_nft_id = derive_bud_nft_id(id);

        let bind_tx = Transaction::new_with_chain_id(
            alice,
            Address::zero(),
            0,
            10,
            2,
            Vec::new(),
            DEFAULT_CHAIN_ID,
            TransactionType::Bud(Box::new(BudTx::BindNft {
                nft: bud_nft_id,
                object: key,
            })),
        );
        Executor::apply_transaction_checked(&mut state, &bind_tx).unwrap();
        assert_eq!(state.bud.nft_binding(&bud_nft_id), Some((key, alice.0)));

        let transfer_tx = Transaction::new_with_chain_id(
            alice,
            Address::zero(),
            0,
            10,
            3,
            bincode::serialize(&(id, bob)).unwrap(),
            DEFAULT_CHAIN_ID,
            TransactionType::NftTransfer,
        );
        // Nobody asks the receiver, so gifts could fill an account's list.
        // Past half of it the sender pays for the place, and the money goes
        // along with the NFT.
        let object = crate::bud::ContentId::from_public_digest([0xCD; 32], 0);
        for _ in 0..crate::socialfi::MAX_NFTS_PER_OWNER / 2 {
            let mint = crate::socialfi::NftMint::public(object.digest, object, None);
            state.nft_registry.mint(bob, mint, 0).unwrap();
        }
        let floor = crate::tokenomics::pool_deposit::crowding_floor(1, 2);
        let mut poor = state.clone();
        poor.get_or_create(&alice).balance = floor + transfer_tx.fee - 1;
        Executor::apply_transaction_checked(&mut poor, &transfer_tx).unwrap_err();
        state.add_balance(&alice, floor);
        let before = (state.get_balance(&alice), state.get_balance(&bob));
        let committed = state.total_bud_committed();
        Executor::apply_transaction_checked(&mut state, &transfer_tx).unwrap();
        assert_eq!(
            state.get_balance(&alice),
            before.0 - floor - transfer_tx.fee
        );
        assert_eq!(
            state.pool_deposit_rows.get(&AccountState::nft_row(id)),
            Some(&(bob, floor))
        );
        assert_eq!(state.nft_registry.get_nft(id).unwrap().owner, bob);
        assert_eq!(state.bud.nft_binding(&bud_nft_id), Some((key, bob.0)));
        assert_eq!(state.bud.object(&key).unwrap().owner, bob.0);

        let alice_stale_burn = Transaction::new_with_chain_id(
            alice,
            Address::zero(),
            0,
            10,
            4,
            bincode::serialize(&id).unwrap(),
            DEFAULT_CHAIN_ID,
            TransactionType::NftBurn,
        );
        assert!(Executor::apply_transaction_checked(&mut state, &alice_stale_burn).is_err());

        let bob_burn = Transaction::new_with_chain_id(
            bob,
            Address::zero(),
            0,
            10,
            0,
            bincode::serialize(&id).unwrap(),
            DEFAULT_CHAIN_ID,
            TransactionType::NftBurn,
        );
        Executor::apply_transaction_checked(&mut state, &bob_burn).unwrap();
        assert!(state.pool_deposit_rows.is_empty());
        assert_eq!(state.get_balance(&bob), before.1 + floor - bob_burn.fee);
        assert!(state.total_bud_committed() <= committed);
        assert!(state.nft_registry.get_nft(id).is_none());
        assert!(state.bud.nft_binding(&bud_nft_id).is_none());
        assert!(state.bud.object(&key).is_none());
        assert!(state.bud.is_tombstoned(&key));
    }

    /// A voted floor rises above a seated validator that has a ballot on an
    /// open proposal. Its next top-up, still below the floor, ends the seat;
    /// the ballot must not outlive the stake it was weighed by.
    #[test]
    fn a_top_up_that_ends_a_seat_takes_its_ballots_along() {
        let mut state = AccountState::new();
        let network = crate::core::chain_config::Network::Testnet;
        let chain_id = network.chain_id().value();
        let floor = network.min_stake();
        let val = Address::from([0x79u8; 32]);
        state.add_balance(&val, 1_000);
        state.add_validator_with_floor(val, floor, floor);
        assert_eq!(state.governance_weights_of(&val).0, floor);

        let mut proposal = crate::core::governance::Proposal::new(
            0,
            val,
            crate::core::governance::ProposalType::ChangeBaseFee(1),
            0,
            10,
        );
        proposal.cast_vote(val, floor, 0, true, 0).unwrap();
        state.governance.proposals.push(proposal);

        let mut params = *state.registry.params();
        params.min_stake = floor + 100;
        state.registry.set_params(params);
        let top_up = Transaction::new_with_chain_id(
            val,
            Address::zero(),
            1,
            10,
            0,
            Vec::new(),
            chain_id,
            TransactionType::Stake,
        );
        Executor::apply_transaction_checked(&mut state, &top_up).unwrap();

        assert_eq!(state.governance_weights_of(&val), (0, 0));
        let open = &state.governance.proposals[0];
        assert_eq!((open.vote_weight_of(&val), open.votes_for), (0, 0));
        assert!(open.voters.contains_key(&val), "it cannot vote twice");
    }

    #[test]
    fn unstake_below_network_floor_deactivates_validator_in_ledger_and_registry() {
        let mut state = AccountState::new();
        let network = crate::core::chain_config::Network::Testnet;
        let chain_id = network.chain_id().value();
        let floor = network.min_stake_full();
        let val = Address::from([0x77u8; 32]);
        state.add_balance(&val, 1_000);
        state.add_validator_with_floor(val, floor, floor);
        if let Some(entry) = state.get_validator_mut(&val) {
            entry.hcle = Some(crate::consensus::hash_chain_election::HcleRegistration::default());
            entry.active = true;
        }
        let unstake = Transaction::new_with_chain_id(
            val,
            Address::zero(),
            1,
            10,
            0,
            Vec::new(),
            chain_id,
            TransactionType::Unstake,
        );
        Executor::apply_transaction_checked(&mut state, &unstake)
            .expect("self-unstake of 1 atto succeeds");
        let after = state.get_validator(&val).expect("validator entry kept");
        assert_eq!(after.stake, floor - 1);
        assert!(
            !after.active,
            "full-seat validator below min_stake_full must be marked inactive"
        );
        assert!(
            !after.is_eligible(state.epoch_index),
            "underbonded full-seat validator must leave the eligible consensus set"
        );
        assert_eq!(
            state
                .registry
                .get(&val, crate::registry::roles::VALIDATOR)
                .map(|record| record.stake),
            Some(floor - 1),
            "permissionless registry keeps the remaining slashable stake synced"
        );
    }

    #[test]
    fn non_full_validator_self_unstake_below_network_floor_deactivates() {
        let mut state = AccountState::new();
        let network = crate::core::chain_config::Network::Testnet;
        let chain_id = network.chain_id().value();
        let floor = network.min_stake();
        let val = Address::from([0x78u8; 32]);
        state.add_balance(&val, 1_000);
        state.add_validator_with_floor(val, floor, floor);
        let unstake = Transaction::new_with_chain_id(
            val,
            Address::zero(),
            1,
            10,
            0,
            Vec::new(),
            chain_id,
            TransactionType::Unstake,
        );
        Executor::apply_transaction_checked(&mut state, &unstake)
            .expect("partial self-unstake succeeds");
        let after = state.get_validator(&val).expect("validator retained");
        assert_eq!(after.stake, floor - 1);
        assert!(
            !after.active,
            "non-full validator below network.min_stake() must be deactivated"
        );
        assert!(
            !after.is_eligible(state.epoch_index),
            "underbonded non-full validator must leave the eligible set"
        );
    }

    #[test]
    fn non_full_validator_self_unstake_below_governance_floor_deactivates() {
        let mut state = AccountState::new();
        let network = crate::core::chain_config::Network::Testnet;
        let chain_id = network.chain_id().value();
        let raised_floor = network.min_stake().saturating_add(500);
        let mut params = *state.registry.params();
        params.min_stake = raised_floor;
        state.registry.set_params(params);
        let val = Address::from([0x79u8; 32]);
        state.add_balance(&val, 1_000);
        state.add_validator_with_floor(val, raised_floor, raised_floor);
        let unstake = Transaction::new_with_chain_id(
            val,
            Address::zero(),
            1,
            10,
            0,
            Vec::new(),
            chain_id,
            TransactionType::Unstake,
        );
        Executor::apply_transaction_checked(&mut state, &unstake)
            .expect("partial self-unstake succeeds");
        let after = state.get_validator(&val).expect("validator retained");
        assert_eq!(after.stake, raised_floor - 1);
        assert!(
            !after.active,
            "validator below governance-raised registry min_stake must be deactivated"
        );
    }

    #[test]
    fn delegation_shield_and_exit_cannot_leave_underbonded_active_validator_on_live_networks() {
        for network in [
            crate::core::chain_config::Network::Testnet,
            crate::core::chain_config::Network::Mainnet,
        ] {
            let chain_id = network.chain_id().value();
            let floor = network.min_stake();

            // Path A: confederate delegates `floor`, validator unstakes own self-bond
            // down to 1 atom while aggregate stake stays above `floor`, then confederate
            // undelegates `floor`. Neither step may leave an active consensus seat or
            // duty-lane membership backed by sub-floor self-bond.
            let mut state = AccountState::new();
            let val = Address::from([0x81u8; 32]);
            let peer = Address::from([0x82u8; 32]);
            let confederate = Address::from([0x83u8; 32]);
            state.add_balance(&val, 10_000);
            state.add_balance(&confederate, floor.saturating_mul(3));
            state.add_validator_with_floor(val, floor, floor);
            state.add_validator_with_floor(peer, floor, floor);

            let delegate = Transaction::new_with_chain_id(
                confederate,
                Address::zero(),
                floor,
                10,
                0,
                Vec::new(),
                chain_id,
                TransactionType::Delegate { validator: val },
            );
            Executor::apply_transaction_checked(&mut state, &delegate)
                .expect("confederate delegation to full-floor validator succeeds");

            let drain_self = Transaction::new_with_chain_id(
                val,
                Address::zero(),
                floor - 1,
                10,
                0,
                Vec::new(),
                chain_id,
                TransactionType::Unstake,
            );
            Executor::apply_transaction_checked(&mut state, &drain_self)
                .expect("self-unstake executes");
            let after_self_drain = state.get_validator(&val).expect("validator retained");
            assert!(
                !after_self_drain.active,
                "validator with 1-atom self-bond below {network:?} floor must deactivate even when delegated stake shields aggregate stake"
            );
            assert!(
                !state.duty_lane_signers_for_chain(chain_id).contains(&val),
                "self-bond-drained validator must lose zero-fee duty-lane admission on {network:?}"
            );

            // A 1-atom Stake top-up must NOT reactivate the validator while its
            // self-bond (2 atoms) remains below the live network floor even though
            // aggregate stake (`floor + 2`) exceeds `floor`.
            let dust_topup = Transaction::new_with_chain_id(
                val,
                Address::zero(),
                1,
                10,
                1,
                Vec::new(),
                chain_id,
                TransactionType::Stake,
            );
            Executor::apply_transaction_checked(&mut state, &dust_topup)
                .expect("dust stake top-up executes");
            assert!(
                !state.get_validator(&val).expect("validator retained").active,
                "1-atom stake top-up must not reactivate sub-floor self-bond behind delegation on {network:?}"
            );

            // Also verify direct Undelegate and Redelegate exits when a validator's
            // aggregate stake drops below the network floor (e.g. after a governance
            // floor increase or delegated exit).
            let undelegate = Transaction::new_with_chain_id(
                confederate,
                Address::zero(),
                floor,
                10,
                1,
                Vec::new(),
                chain_id,
                TransactionType::Undelegate { validator: val },
            );
            Executor::apply_transaction_checked(&mut state, &undelegate)
                .expect("confederate undelegation succeeds");
            let after_undelegate = state.get_validator(&val).expect("validator retained");
            assert_eq!(after_undelegate.stake, 2);
            assert!(!after_undelegate.active);

            // Path B: governance raises min_stake above `peer`'s self-bond while `peer`
            // holds delegation; Undelegate and Redelegate dropping `peer` below the floor
            // must immediately deactivate `peer` and zero its open governance vote weight.
            let mut state_b = AccountState::new();
            state_b.add_balance(&confederate, floor.saturating_mul(3));
            state_b.add_validator_with_floor(val, floor, floor);
            state_b.add_validator_with_floor(peer, floor.saturating_mul(2), floor);
            let del_b = Transaction::new_with_chain_id(
                confederate,
                Address::zero(),
                floor,
                10,
                0,
                Vec::new(),
                chain_id,
                TransactionType::Delegate { validator: val },
            );
            Executor::apply_transaction_checked(&mut state_b, &del_b)
                .expect("initial delegation succeeds");
            let mut raised = *state_b.registry.params();
            raised.min_stake = floor.saturating_add(500);
            state_b.registry.set_params(raised);
            let redel = Transaction::new_with_chain_id(
                confederate,
                Address::zero(),
                floor,
                10,
                1,
                Vec::new(),
                chain_id,
                TransactionType::Redelegate {
                    from_validator: val,
                    to_validator: peer,
                },
            );
            Executor::apply_transaction_checked(&mut state_b, &redel)
                .expect("redelegation to well-bonded peer succeeds");
            let val_after_redel = state_b.get_validator(&val).expect("source retained");
            assert!(
                !val_after_redel.active,
                "redelegation dropping source validator below floor on {network:?} must deactivate source"
            );
            assert!(
                !state_b.duty_lane_signers_for_chain(chain_id).contains(&val),
                "deactivated source validator must leave duty lane on {network:?}"
            );

            // A validator whose self-bond sits below the network floor must refuse fresh delegations.
            let low_self_delegate = Transaction::new_with_chain_id(
                confederate,
                Address::zero(),
                1_000,
                10,
                2,
                Vec::new(),
                chain_id,
                TransactionType::Delegate { validator: val },
            );
            assert!(
                Executor::apply_transaction_checked(&mut state_b, &low_self_delegate).is_err(),
                "underbonded validator must refuse fresh delegation on {network:?}"
            );
        }
    }

    #[test]
    fn unbonded_or_slashed_directory_owner_excluded_from_duty_lane() {
        use crate::validators::{
            LeaderCommitment, SeatFields, ValidatorClass, ValidatorRegistration,
        };

        let network = crate::core::chain_config::Network::Testnet;
        let chain_id = network.chain_id().value();
        let consensus: std::sync::Arc<dyn crate::consensus::ConsensusEngine> =
            std::sync::Arc::new(crate::consensus::pos::PoSEngine::new(
                crate::consensus::pos::PoSConfig::default(),
                None,
            ));
        let mut chain = crate::chain::blockchain::Blockchain::new(consensus, None, chain_id, None);
        let full_floor = network.min_stake_full();
        let mobile_floor = network.min_stake_mobile();

        let unbonded_full = Address::from([0x81u8; 32]);
        let slashed_mobile = Address::from([0x82u8; 32]);
        let live_mobile = Address::from([0x83u8; 32]);

        chain
            .state
            .validator_directory
            .register(
                &ValidatorRegistration {
                    owner: unbonded_full,
                    class: ValidatorClass::Full,
                    operator_key: vec![0x11; 32],
                    bls_key: vec![0x22; 96],
                    bls_pop: vec![0x33; 48],
                    seat: Some(SeatFields {
                        lane_key: vec![0x55; 32],
                        leader_commitment: LeaderCommitment {
                            commitment: [0x66; 32],
                            length: 10,
                        },
                    }),
                    custody_quota_bytes: 1_000_000,
                    relay_offer: None,
                    gateway_offer: None,
                    peer_id: [0x11; 32],
                },
                full_floor,
                full_floor,
                0,
            )
            .expect("register full record");
        chain
            .state
            .validator_directory
            .register(
                &ValidatorRegistration {
                    owner: slashed_mobile,
                    class: ValidatorClass::Mobile,
                    operator_key: vec![0x12; 32],
                    bls_key: vec![0x23; 96],
                    bls_pop: vec![0x34; 48],
                    seat: None,
                    custody_quota_bytes: 1_000_000,
                    relay_offer: None,
                    gateway_offer: None,
                    peer_id: [0x12; 32],
                },
                mobile_floor,
                mobile_floor,
                0,
            )
            .expect("register slashed mobile record");
        chain
            .state
            .add_validator_with_floor(slashed_mobile, full_floor, full_floor);
        if let Some(v) = chain.state.get_validator_mut(&slashed_mobile) {
            v.slashed = true;
        }
        chain
            .state
            .validator_directory
            .register(
                &ValidatorRegistration {
                    owner: live_mobile,
                    class: ValidatorClass::Mobile,
                    operator_key: vec![0x13; 32],
                    bls_key: vec![0x24; 96],
                    bls_pop: vec![0x35; 48],
                    seat: None,
                    custody_quota_bytes: 1_000_000,
                    relay_offer: None,
                    gateway_offer: None,
                    peer_id: [0x13; 32],
                },
                mobile_floor,
                mobile_floor,
                0,
            )
            .expect("register live mobile record");

        let signers = chain.duty_validator_snapshot_for_test();
        assert!(
            !signers.contains(&unbonded_full),
            "Full directory record without active consensus seat must not get zero-fee duty lane"
        );
        assert!(
            !signers.contains(&slashed_mobile),
            "slashed owner must be stripped from zero-fee duty lane"
        );
        assert!(
            signers.contains(&live_mobile),
            "bonded unslashed mobile validator remains eligible for duty lane"
        );
    }
}
