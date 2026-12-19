//! The testnet duty of a Garden phone, as one state the app shows.
//!
//! The first time the switch goes on, the phone asks the faucet for the
//! stake, registers as a Mobile validator and waits until the registration
//! is final. The state it shows follows what the chain proves, never what
//! the phone asked for: "validator" appears only once the validator set at
//! a finalized height holds this phone as a Mobile validator.
//!
//! Leaving is one action: the phone releases every share it holds and
//! unbonds its stake. Gardens do not depend on the testnet and keep running.

use crate::bud::tx::BudTx;
use crate::core::address::Address;
use crate::core::transaction::TransactionType;
use crate::validators::{ValidatorClass, ValidatorRegistration};

/// What the app shows for the testnet duty.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestnetStep {
    /// The app carries no testnet endpoints yet: the public testnet is not open.
    NotOpen,
    /// The endpoints do not answer.
    Unreachable,
    /// The faucet asked this address or its network to wait until `retry_at`
    /// (Unix seconds). It is asked again then, by itself.
    WaitingFaucet {
        /// When to ask again.
        retry_at: u64,
    },
    /// Funded or funding, registration sent or about to be; not final yet.
    Registering,
    /// A finalized validator set holds this phone as a Mobile validator.
    Validator,
    /// Final, and suspended after the phone was away; it resumes by itself.
    Suspended,
    /// The user left; shares or stake are still held.
    Exiting,
    /// Not on the testnet, by the user's choice.
    Exited,
}

impl TestnetStep {
    /// The stable word the listener reports.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotOpen => "not_open",
            Self::Unreachable => "unreachable",
            Self::WaitingFaucet { .. } => "waiting_faucet",
            Self::Registering => "registering",
            Self::Validator => "validator",
            Self::Suspended => "suspended",
            Self::Exiting => "exiting",
            Self::Exited => "exited",
        }
    }
}

/// This phone as a finalized validator set lists it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinalizedEntry {
    /// The class the set holds.
    pub class: ValidatorClass,
    /// Whether the set holds it suspended.
    pub suspended: bool,
}

/// What the app knows, each field from its own source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Observation {
    /// The app carries testnet endpoints.
    pub endpoints: bool,
    /// The endpoints answered recently.
    pub reachable: bool,
    /// The user turned the testnet duty off.
    pub opted_out: bool,
    /// The faucet's last answer was a wait until this time.
    pub faucet_retry_at: Option<u64>,
    /// The address holds the stake it needs.
    pub funded: bool,
    /// This phone in the validator set at the last finalized height.
    pub finalized: Option<FinalizedEntry>,
    /// Shares or stake still held.
    pub holds_anything: bool,
}

/// The step the app shows for `o`.
#[must_use]
pub fn step(o: &Observation) -> TestnetStep {
    if o.opted_out {
        return if o.holds_anything || o.finalized.is_some() {
            TestnetStep::Exiting
        } else {
            TestnetStep::Exited
        };
    }
    if !o.endpoints {
        return TestnetStep::NotOpen;
    }
    if !o.reachable {
        return TestnetStep::Unreachable;
    }
    match o.finalized {
        Some(FinalizedEntry {
            class: ValidatorClass::Mobile,
            suspended: false,
        }) => TestnetStep::Validator,
        Some(FinalizedEntry {
            class: ValidatorClass::Mobile,
            suspended: true,
        }) => TestnetStep::Suspended,
        // Any other class is not what this phone registered as: not proven.
        Some(_) => TestnetStep::Registering,
        None => match o.faucet_retry_at {
            Some(retry_at) if !o.funded => TestnetStep::WaitingFaucet { retry_at },
            _ => TestnetStep::Registering,
        },
    }
}

/// When to ask the faucet again after it answered "retry in `retry_after`
/// seconds" at `now`. A wait is never shorter than a minute.
#[must_use]
pub fn faucet_retry_at(now: u64, retry_after: u64) -> u64 {
    now.saturating_add(retry_after.max(60))
}

/// The faucet's proof-of-work hash, the one `budlum-faucet` checks.
#[must_use]
pub fn faucet_pow_hash(chain_id: u64, token: &[u8; 16], address: &Address, nonce: u64) -> [u8; 32] {
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"budlum-faucet-v1");
    hasher.update(chain_id.to_le_bytes());
    hasher.update(token);
    hasher.update(address.as_bytes());
    hasher.update(nonce.to_le_bytes());
    let out = hasher.finalize();
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&out);
    hash
}

/// Whether `hash` starts with `bits` zero bits.
#[must_use]
pub fn meets_difficulty(hash: &[u8; 32], bits: u8) -> bool {
    let mut remaining = bits;
    for byte in hash {
        let need = remaining.min(8);
        if byte.leading_zeros() < u32::from(need) {
            return false;
        }
        remaining -= need;
        if remaining == 0 {
            return true;
        }
    }
    true
}

/// The first nonce below `limit` that answers the faucet's challenge.
#[must_use]
pub fn solve_faucet(chain_id: u64, token: &[u8; 16], address: &Address, bits: u8, limit: u64) -> Option<u64> {
    (0..limit).find(|n| meets_difficulty(&faucet_pow_hash(chain_id, token, address, *n), bits))
}

/// The registration a Garden phone sends: class Mobile, no seat, no relay or
/// gateway offer.
#[must_use]
pub fn mobile_registration(
    owner: Address,
    operator_key: Vec<u8>,
    bls_key: Vec<u8>,
    bls_pop: Vec<u8>,
    custody_quota_bytes: u64,
    peer_id: [u8; 32],
) -> ValidatorRegistration {
    ValidatorRegistration {
        owner,
        class: ValidatorClass::Mobile,
        operator_key,
        bls_key,
        bls_pop,
        seat: None,
        custody_quota_bytes,
        relay_offer: None,
        gateway_offer: None,
        peer_id,
    }
}

/// The transactions of leaving the testnet, in order: release every share
/// of every held object, lowering the declared quota to nothing, then
/// unbond the stake. Each is `(type, amount)`.
#[must_use]
pub fn exit_plan(held: &[[u8; 32]], quota_bytes: u64, bonded: u64) -> Vec<(TransactionType, u64)> {
    let mut plan: Vec<(TransactionType, u64)> = held
        .iter()
        .enumerate()
        .map(|(i, object)| {
            let tx = BudTx::ReleaseShares {
                object: *object,
                segment: None,
                // The quota drops once, with the first release.
                lower_quota_bytes: if i == 0 { quota_bytes } else { 0 },
            };
            (TransactionType::Bud(Box::new(tx)), 0)
        })
        .collect();
    if bonded > 0 {
        plan.push((TransactionType::Unstake, bonded));
    }
    plan
}
