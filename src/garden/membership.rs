//! Garden membership: join with an invite, leave by yourself.
//!
//! A member is a validator of the Garden chain: an entry in
//! [`AccountState::validators`] that the `PoA` engine reads as an authority.
//! The founder enters through the genesis; everyone else enters through a
//! [`crate::validators::ValidatorTx::GardenJoin`] that carries a valid invite
//! signed by a member. No member approves the join and no member can refuse
//! or hold it.
//!
//! The only way out is [`crate::validators::ValidatorTx::GardenLeave`], and
//! its sender is the member who leaves. There is no transaction that removes,
//! mutes or freezes someone else or closes the Garden. A silent member is not
//! removed either: the `PoA` round rule passes its slot to the next member
//! after a timeout, so the Garden never waits for anyone.
//!
//! Both transactions are refused outside a Garden chain id, so testnet and
//! mainnet state is untouched by this module.

use super::invite::{GardenInvite, InviteContext, InviteRefusal};
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;

const TAG_INVITE_USES: &[u8] = b"BDLM_GARDEN_INVITE_USES_V1";

/// A refused Garden transaction: a stable code and a sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipError {
    /// Stable code.
    pub code: &'static str,
    /// The reason, for a person.
    pub message: String,
}

impl MembershipError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl From<InviteRefusal> for MembershipError {
    fn from(refusal: InviteRefusal) -> Self {
        Self::new(refusal.code(), refusal.reason())
    }
}

/// The account whose nonce counts the joins an invite has admitted. It is an
/// ordinary state account, so the count is part of the state root, and it
/// exists only on a Garden chain.
#[must_use]
pub fn invite_uses_account(invite: &GardenInvite) -> Address {
    Address::from(hash_fields_bytes(&[TAG_INVITE_USES, &invite.id()]))
}

/// Whether `address` is a member of the Garden whose state this is.
#[must_use]
pub fn is_member(state: &AccountState, address: &Address) -> bool {
    state
        .validators
        .get(address)
        .is_some_and(|v| v.is_eligible(state.epoch_index))
}

/// The members, ordered by address.
#[must_use]
pub fn members(state: &AccountState) -> Vec<Address> {
    state
        .get_active_validators()
        .into_iter()
        .map(|v| v.address)
        .collect()
}

fn require_garden_chain(chain_id: u64) -> Result<(), MembershipError> {
    if super::is_garden_chain_id(chain_id) {
        Ok(())
    } else {
        Err(MembershipError::new(
            "garden_tx_outside_garden",
            format!("chain {chain_id} is not a Garden; Garden transactions are refused"),
        ))
    }
}

/// Check a join: a Garden chain, a joiner who is not a member, no value and
/// no fee, and an invite that verifies against the inviter's membership now.
///
/// # Errors
///
/// The first rule the join breaks, with the invite's own reason when it is
/// the invite.
pub fn check_join(
    state: &AccountState,
    chain_id: u64,
    joiner: &Address,
    amount: u64,
    fee: u64,
    invite: &GardenInvite,
) -> Result<(), MembershipError> {
    require_garden_chain(chain_id)?;
    if amount != 0 || fee != 0 {
        return Err(MembershipError::new(
            "garden_tx_moves_value",
            "a Garden moves no value: a join carries no amount and no fee",
        ));
    }
    if state.validators.contains_key(joiner) {
        return Err(MembershipError::new(
            "garden_already_member",
            "the joiner is already a member",
        ));
    }
    let uses = state
        .accounts
        .get(&invite_uses_account(invite))
        .map_or(0, |account| account.nonce);
    let inviter = Address::from(invite.inviter);
    invite.verify(&InviteContext {
        chain_id,
        now_unix_secs: state.current_block_unix_secs,
        inviter_is_member: is_member(state, &inviter),
        uses,
    })?;
    Ok(())
}

/// Apply a checked join: the joiner becomes a validator with no stake and
/// the invite's use count moves by one.
///
/// # Errors
///
/// The same as [`check_join`]; the state is unchanged on error.
pub fn apply_join(
    state: &mut AccountState,
    chain_id: u64,
    joiner: &Address,
    amount: u64,
    fee: u64,
    invite: &GardenInvite,
) -> Result<(), MembershipError> {
    check_join(state, chain_id, joiner, amount, fee, invite)?;
    let counter = invite_uses_account(invite);
    let account = state.get_or_create(&counter);
    account.nonce = account.nonce.checked_add(1).ok_or_else(|| {
        MembershipError::new("garden_invite_used_up", "the invite counter is full")
    })?;
    state.add_validator(*joiner, super::GARDEN_PROFILE.member_stake);
    Ok(())
}

/// Check a leave: a Garden chain and a sender who is a member. Leaving
/// names nobody but the sender, so no member can remove another.
///
/// # Errors
///
/// When the chain is not a Garden or the sender is not a member.
pub fn check_leave(
    state: &AccountState,
    chain_id: u64,
    member: &Address,
    amount: u64,
    fee: u64,
) -> Result<(), MembershipError> {
    require_garden_chain(chain_id)?;
    if amount != 0 || fee != 0 {
        return Err(MembershipError::new(
            "garden_tx_moves_value",
            "a Garden moves no value: a leave carries no amount and no fee",
        ));
    }
    if !state.validators.contains_key(member) {
        return Err(MembershipError::new(
            "garden_not_member",
            "only a member can leave, and only for itself",
        ));
    }
    Ok(())
}

/// Apply a checked leave: the sender is no longer a validator.
///
/// # Errors
///
/// The same as [`check_leave`]; the state is unchanged on error.
pub fn apply_leave(
    state: &mut AccountState,
    chain_id: u64,
    member: &Address,
    amount: u64,
    fee: u64,
) -> Result<(), MembershipError> {
    check_leave(state, chain_id, member, amount, fee)?;
    state.validators.remove(member);
    state.sync_validator_registration(member);
    state.keys_dirty = true;
    Ok(())
}
