//! HCLE Chain: hash-chain leader election.
//!
//! Every validator commits to a hash chain `x_0 = s`, `x_{j+1} = H(link, x_j)`
//! and registers `c = x_L`. Each proposal opens one link: the reveal `p` with
//! `H(link, p) = c`. After a canonical block the commitment becomes `p`.
//!
//! Eligibility for slot `t` is `y = H(elig, validator, p, epoch_randomness,
//! chain_id, slot)`, compared against the stake threshold by the same function the VRF
//! path used. Only the owner knows `p` before the reveal, so nobody else can
//! compute `y`. The proof is the 32-byte reveal. There is no VRF.
//!
//! Both the link hash and the eligibility output bind the validator identity.
//! Registering somebody else's commitment therefore gains nothing: a reveal that
//! opens `c` for validator A does not open it for validator B, and A's published
//! reveal gives B no eligibility value of its own.
//!
//! A chain ends: a full one opens a million blocks of its validator, months
//! of them on a small network. The next chain takes over three epochs after
//! its registration, and one seed holds many chains ([`HcleChains`]), so a
//! node registers the next one by itself and needs no new secret and no
//! restart.

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use zeroize::{Zeroize, Zeroizing};

/// Links in a full chain (`L = 2^20`).
pub const HCLE_CHAIN_LENGTH: u64 = 1 << 20;
/// One stored link per this many positions (32 KiB for a full chain).
const HCLE_CHECKPOINT_INTERVAL: u64 = 1024;
/// A validator registers its next chain once this part of a chain is left: a
/// sixteenth, 65,536 blocks of its own in production.
const HCLE_LOW_WATER_DIVISOR: u64 = 16;
/// How many chains one seed holds, one after another: eight million blocks of
/// one validator in production, a quarter of a million on a devnet.
const HCLE_CHAINS_PER_SEED: u32 = 8;
const HCLE_DEV_CHAINS_PER_SEED: u32 = 64;
/// Epochs between a registration and the first proposal it can open.
const HCLE_ACTIVATION_DELAY_EPOCHS: u64 = 3;
/// Links in the chain of a development or test key set. Mainnet registrations
/// carry [`HCLE_CHAIN_LENGTH`]; a full chain costs a million hashes to build.
const HCLE_DEV_CHAIN_LENGTH: u64 = 1 << 12;
/// Checkpoint interval of a development chain.
const HCLE_DEV_CHECKPOINT_INTERVAL: u64 = 1 << 6;

const LINK_TAG: &[u8] = b"BDLM_HCLE_LINK_V1";
const ELIG_TAG: &[u8] = b"BDLM_HCLE_ELIG_V1";
const EPOCH_TAG: &[u8] = b"BDLM_HCLE_EPOCH_V1";
const NEXT_SEED_TAG: &[u8] = b"BDLM_HCLE_NEXT_CHAIN_SEED_V1";

/// One link of the chain.
pub type Link = [u8; 32];

/// The identity a chain is bound to: the validator address bytes.
type ValidatorId = [u8; 32];

fn absorb(hasher: &mut Sha3_256, field: &[u8]) {
    hasher.update((field.len() as u64).to_le_bytes());
    hasher.update(field);
}

/// `x_{j+1}` from `x_j`, for one validator.
fn next_link(validator: &ValidatorId, x: &Link) -> Link {
    let mut hasher = Sha3_256::new();
    absorb(&mut hasher, LINK_TAG);
    absorb(&mut hasher, validator);
    absorb(&mut hasher, x);
    hasher.finalize().into()
}

/// Whether `reveal` is the preimage of `commitment` for this validator.
fn reveal_matches(validator: &ValidatorId, commitment: &Link, reveal: &Link) -> bool {
    next_link(validator, reveal) == *commitment
}

/// The eligibility output `y` of a validator holding reveal `p`.
#[must_use]
pub fn eligibility_output(
    validator: &ValidatorId,
    reveal: &Link,
    epoch_randomness: &[u8; 32],
    chain_id: u64,
    slot: u64,
) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    absorb(&mut hasher, ELIG_TAG);
    absorb(&mut hasher, validator);
    absorb(&mut hasher, reveal);
    absorb(&mut hasher, epoch_randomness);
    absorb(&mut hasher, &chain_id.to_le_bytes());
    absorb(&mut hasher, &slot.to_le_bytes());
    hasher.finalize().into()
}

/// Randomness of `epoch` from the canonical reveals of epoch `epoch - 2`, in
/// block order. The chain is fixed before the randomness exists, so a
/// validator cannot grind it; the one bit it keeps is withholding a reveal.
#[must_use]
pub fn epoch_randomness(chain_id: u64, epoch: u64, reveals: &[Link]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    absorb(&mut hasher, EPOCH_TAG);
    absorb(&mut hasher, &chain_id.to_le_bytes());
    absorb(&mut hasher, &epoch.to_le_bytes());
    absorb(&mut hasher, &(reveals.len() as u64).to_le_bytes());
    for reveal in reveals {
        absorb(&mut hasher, reveal);
    }
    hasher.finalize().into()
}

/// Why a chain could not be built or advanced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HcleError {
    /// The length is zero, above [`HCLE_CHAIN_LENGTH`], or not a multiple of
    /// the checkpoint interval.
    BadLength,
    /// Every link is spent; register a new chain.
    Exhausted,
    /// The registration epoch is too close to `u64::MAX` to schedule activation.
    EpochOverflow,
    /// The previous registration has not yet taken effect.
    PendingRegistration,
    /// No registered commitment can be used at this epoch.
    NotActive,
    /// A replacement is bound to a different validator identity.
    WrongValidator,
    /// The registered commitment is no link of the chains a node holds.
    NotHeld,
}

/// The secret side: a validator's chain with its checkpoints.
pub(crate) struct HcleChain {
    validator: ValidatorId,
    length: u64,
    interval: u64,
    /// `checkpoints[k] = x_{k * interval}`, up to and including `x_L`.
    checkpoints: Vec<Link>,
}

impl HcleChain {
    /// A full chain (`L = 2^20`, checkpoint every 1,024 links) from `seed`.
    ///
    /// # Errors
    ///
    /// Never for the fixed parameters; the signature matches
    /// [`Self::with_parameters`].
    fn new(validator: ValidatorId, seed: Link) -> Result<Self, HcleError> {
        Self::with_parameters(validator, seed, HCLE_CHAIN_LENGTH, HCLE_CHECKPOINT_INTERVAL)
    }

    /// A shorter chain for devnet and integration tests. Production validators
    /// use [`Self::new`] so their registered chain always has 2^20 links.
    ///
    /// # Errors
    ///
    /// Never for the fixed parameters.
    fn new_dev(validator: ValidatorId, seed: Link) -> Result<Self, HcleError> {
        Self::with_parameters(
            validator,
            seed,
            HCLE_DEV_CHAIN_LENGTH,
            HCLE_DEV_CHECKPOINT_INTERVAL,
        )
    }

    /// A chain of `length` links, one checkpoint per `interval`. Short chains
    /// exist for tests; production uses [`Self::new`].
    ///
    /// # Errors
    ///
    /// [`HcleError::BadLength`] unless `0 < length <= HCLE_CHAIN_LENGTH`,
    /// `interval > 0` and `interval` divides `length`.
    pub(crate) fn with_parameters(
        validator: ValidatorId,
        seed: Link,
        length: u64,
        interval: u64,
    ) -> Result<Self, HcleError> {
        if length == 0
            || length > HCLE_CHAIN_LENGTH
            || interval == 0
            || !length.is_multiple_of(interval)
        {
            return Err(HcleError::BadLength);
        }
        let mut checkpoints = Vec::new();
        let mut x = seed;
        checkpoints.push(x);
        for j in 1..=length {
            x = next_link(&validator, &x);
            if j % interval == 0 {
                checkpoints.push(x);
            }
        }
        x.zeroize();
        Ok(Self {
            validator,
            length,
            interval,
            checkpoints,
        })
    }

    /// The commitment the chain is registered with: its head, `x_L`.
    #[must_use]
    pub(crate) fn commitment(&self) -> Link {
        self.link_at(self.length)
    }

    /// The reveal that opens the commitment `x_remaining`, that is `x_{remaining - 1}`.
    ///
    /// The chain side tracks how many links are left, so a producer reads that
    /// number from the state and needs no cursor of its own: a block that is
    /// not canonical moves nothing.
    ///
    /// # Errors
    ///
    /// [`HcleError::Exhausted`] when `remaining` is zero and
    /// [`HcleError::BadLength`] when it is above the chain length.
    pub(crate) fn reveal_for_remaining(&self, remaining: u64) -> Result<Link, HcleError> {
        if remaining == 0 {
            return Err(HcleError::Exhausted);
        }
        if remaining > self.length {
            return Err(HcleError::BadLength);
        }
        Ok(self.link_at(remaining - 1))
    }

    /// The reveal of the first block a chain opens.
    #[cfg(test)]
    pub(crate) fn first_reveal(&self) -> Link {
        self.link_at(self.length - 1)
    }

    /// Links in this chain.
    #[must_use]
    pub(crate) const fn length(&self) -> u64 {
        self.length
    }

    /// `x_j`, recomputed from the nearest checkpoint below it.
    fn link_at(&self, j: u64) -> Link {
        let block = j / self.interval;
        let mut x = self.checkpoints[block as usize];
        for _ in 0..(j - block * self.interval) {
            x = next_link(&self.validator, &x);
        }
        x
    }
}

impl Drop for HcleChain {
    /// The seed and every unrevealed checkpoint let their holder compute all
    /// future reveals and eligibility values, so they are wiped on drop.
    fn drop(&mut self) {
        for link in &mut self.checkpoints {
            link.zeroize();
        }
    }
}

impl std::fmt::Debug for HcleChain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HcleChain")
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

/// The chains one seed holds, one after another: chain 0 starts at the seed,
/// chain `n` at a seed derived from it and `n`.
///
/// A node opens the chain the state names, whichever of its chains that is, so
/// a rotation needs no restart: the old chain opens the blocks of the three
/// epochs before the new one counts, and the new one the blocks after.
pub struct HcleChains {
    validator: ValidatorId,
    chain_id: u64,
    seed: Zeroizing<Link>,
    /// The two chains used last, the latest at the end: the one in force and
    /// the one after it.
    held: Vec<(u32, HcleChain)>,
    /// The last commitment no chain held, so a node that asks at every block
    /// does not hash every chain each time.
    absent: Option<HcleCommitment>,
}

impl HcleChains {
    /// The chains of `validator` under `seed` on `chain_id`. A chain is built
    /// when it is first asked for.
    #[must_use]
    pub const fn new(validator: ValidatorId, seed: Zeroizing<Link>, chain_id: u64) -> Self {
        Self {
            validator,
            chain_id,
            seed,
            held: Vec::new(),
            absent: None,
        }
    }

    /// How many chains the seed holds.
    fn count(&self) -> u32 {
        if chain_length_for_network(self.chain_id) == HCLE_CHAIN_LENGTH {
            HCLE_CHAINS_PER_SEED
        } else {
            HCLE_DEV_CHAINS_PER_SEED
        }
    }

    /// Chain `number`; `None` past the last one.
    fn hold(&mut self, number: u32) -> Option<&HcleChain> {
        if number >= self.count() {
            return None;
        }
        let entry = match self.held.iter().position(|(held, _)| *held == number) {
            Some(at) => self.held.remove(at),
            None => {
                let mut seed = if number == 0 {
                    *self.seed
                } else {
                    let mut hasher = Sha3_256::new();
                    absorb(&mut hasher, NEXT_SEED_TAG);
                    absorb(&mut hasher, self.seed.as_slice());
                    absorb(&mut hasher, &number.to_le_bytes());
                    hasher.finalize().into()
                };
                let built = chain_for_network(self.validator, seed, self.chain_id);
                seed.zeroize();
                (number, built.ok()?)
            }
        };
        self.held.push(entry);
        if self.held.len() > 2 {
            self.held.remove(0);
        }
        self.held.last().map(|(_, chain)| chain)
    }

    /// What chain `number` is registered with: its head and its length.
    /// `None` past the last chain of the seed.
    pub fn registration(&mut self, number: u32) -> Option<(Link, u64)> {
        self.hold(number)
            .map(|chain| (chain.commitment(), chain.length()))
    }

    /// The number of the chain `registered` is a link of; `None` when it is
    /// one of another seed or another validator.
    pub fn find(&mut self, registered: &HcleCommitment) -> Option<u32> {
        if registered.validator != self.validator || self.absent == Some(*registered) {
            return None;
        }
        // Chains are used in order: the one held last, then the ones after it.
        let first = self.held.last().map_or(0, |(number, _)| *number);
        let count = self.count();
        for step in 0..count {
            let number = first.saturating_add(step) % count;
            let at = registered.remaining;
            let holds = self.hold(number).is_some_and(|chain| {
                at <= chain.length && chain.link_at(at) == registered.commitment
            });
            if holds {
                return Some(number);
            }
        }
        self.absent = Some(*registered);
        None
    }

    /// The reveal that opens `registered`.
    ///
    /// # Errors
    ///
    /// [`HcleError::NotHeld`] when it is no link of these chains and
    /// [`HcleError::Exhausted`] when it is the last link of one.
    pub fn reveal_for(&mut self, registered: &HcleCommitment) -> Result<Link, HcleError> {
        let number = self.find(registered).ok_or(HcleError::NotHeld)?;
        self.hold(number)
            .ok_or(HcleError::NotHeld)?
            .reveal_for_remaining(registered.remaining)
    }

    /// The registration that follows the chain `registered` is a link of: the
    /// first chain of the seed when it is a link of none.
    pub fn registration_after(
        &mut self,
        registered: Option<&HcleCommitment>,
    ) -> Option<(Link, u64)> {
        let number = registered
            .and_then(|registered| self.find(registered))
            .map_or(0, |number| number.saturating_add(1));
        self.registration(number)
    }
}

impl std::fmt::Debug for HcleChains {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HcleChains")
            .field("validator", &self.validator)
            .field("held", &self.held)
            .finish_non_exhaustive()
    }
}

/// The chain side: one validator's registered commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HcleCommitment {
    validator: ValidatorId,
    commitment: Link,
    remaining: u64,
}

impl HcleCommitment {
    /// A registration of `commitment` over a chain of `length` links.
    ///
    /// # Errors
    ///
    /// [`HcleError::BadLength`] for a zero length or one above
    /// [`HCLE_CHAIN_LENGTH`].
    pub fn register(
        validator: ValidatorId,
        commitment: Link,
        length: u64,
    ) -> Result<Self, HcleError> {
        if length == 0 || length > HCLE_CHAIN_LENGTH {
            return Err(HcleError::BadLength);
        }
        Ok(Self {
            validator,
            commitment,
            remaining: length,
        })
    }

    /// The registered chain a node's answer names, at the link it names.
    #[must_use]
    pub const fn at(validator: ValidatorId, commitment: Link, remaining: u64) -> Self {
        Self {
            validator,
            commitment,
            remaining,
        }
    }

    /// The commitment the next reveal must hash to.
    #[must_use]
    pub const fn commitment(&self) -> &Link {
        &self.commitment
    }

    /// Links left. A validator at zero is not eligible.
    #[must_use]
    pub const fn remaining(&self) -> u64 {
        self.remaining
    }

    /// Whether this validator may be elected: it has a link left.
    #[must_use]
    pub const fn is_eligible(&self) -> bool {
        self.remaining > 0
    }

    /// Whether `reveal` opens the current commitment.
    #[must_use]
    pub fn accepts(&self, reveal: &Link) -> bool {
        self.is_eligible() && reveal_matches(&self.validator, &self.commitment, reveal)
    }

    /// Applies the reveal of a canonical block: the commitment becomes the
    /// reveal.
    ///
    /// # Errors
    ///
    /// [`HcleError::Exhausted`] when no link is left. A reveal that does not
    /// open the commitment leaves the state unchanged and returns `false`.
    pub fn apply(&mut self, reveal: &Link) -> Result<bool, HcleError> {
        if !self.is_eligible() {
            return Err(HcleError::Exhausted);
        }
        if !reveal_matches(&self.validator, &self.commitment, reveal) {
            return Ok(false);
        }
        self.commitment = *reveal;
        self.remaining -= 1;
        Ok(true)
    }
}

/// A validator's current chain and a replacement that cannot be used until
/// three full epoch boundaries have passed since its registration. The caller
/// must authenticate registrations and persist this value in consensus state;
/// merely receiving a proposal must not advance it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HcleRegistration {
    active: Option<HcleCommitment>,
    pending: Option<PendingHcleCommitment>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PendingHcleCommitment {
    chain: HcleCommitment,
    activation_epoch: u64,
}

impl HcleRegistration {
    /// The registration a genesis validator starts with: its chain is active
    /// from the first block, because there is no earlier block to wait on.
    ///
    /// # Errors
    ///
    /// [`HcleError::BadLength`] for a zero length or one above
    /// [`HCLE_CHAIN_LENGTH`].
    pub fn genesis(
        validator: ValidatorId,
        commitment: Link,
        length: u64,
    ) -> Result<Self, HcleError> {
        Ok(Self {
            active: Some(HcleCommitment::register(validator, commitment, length)?),
            pending: None,
        })
    }

    /// Schedule a new chain, including a replacement for an exhausted chain.
    /// A previous active chain remains usable until the new chain activates.
    /// An unactivated replacement cannot itself be overwritten. A replacement
    /// that has matured is the active chain already ([`Self::at_epoch`]), even
    /// if no reveal of it was applied yet: it is promoted here, so a validator
    /// that cannot reveal from it (a lost secret, a wrong commitment) is not
    /// locked out of registering again.
    ///
    /// # Errors
    ///
    /// Returns [`HcleError::PendingRegistration`] for an outstanding rotation,
    /// [`HcleError::EpochOverflow`] if activation cannot be represented,
    /// [`HcleError::WrongValidator`] if the active chain has another owner,
    /// or [`HcleError::BadLength`] for an invalid chain length.
    pub fn register(
        &mut self,
        validator: ValidatorId,
        commitment: Link,
        length: u64,
        current_epoch: u64,
    ) -> Result<(), HcleError> {
        let matured = match &self.pending {
            Some(pending) if current_epoch >= pending.activation_epoch => true,
            Some(_) => return Err(HcleError::PendingRegistration),
            None => false,
        };
        // The chain in force at `current_epoch` is the owner check.
        if self
            .at_epoch(current_epoch)
            .is_some_and(|in_force| in_force.validator != validator)
        {
            return Err(HcleError::WrongValidator);
        }
        let activation_epoch = current_epoch
            .checked_add(HCLE_ACTIVATION_DELAY_EPOCHS)
            .ok_or(HcleError::EpochOverflow)?;
        let chain = HcleCommitment::register(validator, commitment, length)?;
        // Every check passed: only now is the registration changed.
        if matured {
            if let Some(pending) = self.pending.take() {
                self.active = Some(pending.chain);
            }
        }
        self.pending = Some(PendingHcleCommitment {
            chain,
            activation_epoch,
        });
        Ok(())
    }

    /// The commitment required of a proposal in this epoch. A mature pending
    /// rotation supersedes the old chain even if that chain has unused links.
    #[must_use]
    pub fn at_epoch(&self, epoch: u64) -> Option<&HcleCommitment> {
        if let Some(pending) = &self.pending {
            if epoch >= pending.activation_epoch {
                return Some(&pending.chain);
            }
        }
        self.active.as_ref()
    }

    /// The chain that waits for its first epoch after `epoch`, and that epoch.
    #[must_use]
    pub fn waiting(&self, epoch: u64) -> Option<(&HcleCommitment, u64)> {
        self.pending
            .as_ref()
            .filter(|pending| epoch < pending.activation_epoch)
            .map(|pending| (&pending.chain, pending.activation_epoch))
    }

    /// The links the newest registered chain still opens.
    #[must_use]
    pub fn links_left(&self, epoch: u64) -> Option<u64> {
        self.waiting(epoch)
            .map(|(chain, _)| chain)
            .or_else(|| self.at_epoch(epoch))
            .map(HcleCommitment::remaining)
    }

    /// The chain in force at `epoch` when it is about to run out and nothing
    /// waits to replace it: the time to register the next one.
    #[must_use]
    pub fn running_out(&self, chain_id: u64, epoch: u64) -> Option<&HcleCommitment> {
        if self.waiting(epoch).is_some() {
            return None;
        }
        let low_water = chain_length_for_network(chain_id) / HCLE_LOW_WATER_DIVISOR;
        self.at_epoch(epoch)
            .filter(|in_force| in_force.remaining <= low_water)
    }

    /// Apply a reveal only after a block becomes canonical. A failed reveal
    /// must not activate a pending rotation or consume a link.
    ///
    /// # Errors
    ///
    /// Returns [`HcleError::NotActive`] when no chain is yet active and
    /// [`HcleError::Exhausted`] when its final link has already been spent.
    pub fn apply(&mut self, epoch: u64, reveal: &Link) -> Result<bool, HcleError> {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| epoch >= pending.activation_epoch)
        {
            let pending = self.pending.as_mut().ok_or(HcleError::NotActive)?;
            if !pending.chain.accepts(reveal) {
                return if pending.chain.is_eligible() {
                    Ok(false)
                } else {
                    Err(HcleError::Exhausted)
                };
            }
            let mut activated = self.pending.take().ok_or(HcleError::NotActive)?.chain;
            activated.apply(reveal)?;
            self.active = Some(activated);
            return Ok(true);
        }
        self.active
            .as_mut()
            .ok_or(HcleError::NotActive)?
            .apply(reveal)
    }
}

/// Environment variable naming the file that holds a validator's HCLE seed
/// (64 hex characters). The seed never enters the tree or a log.
pub const HCLE_SEED_FILE_ENV: &str = "BUDLUM_HCLE_SEED_FILE";

/// Read a HCLE seed file: 64 hex characters, surrounding whitespace allowed.
///
/// # Errors
///
/// An unreadable file or anything that is not 32 hex-encoded bytes. The
/// message never carries the file's content.
pub fn read_seed_file(path: &std::path::Path) -> Result<Link, String> {
    crate::crypto::key_file::require_owner_only(path)
        .map_err(|e| format!("the HCLE seed file: {e}"))?;
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read the HCLE seed file {}: {e}", path.display()))?;
    let bytes = hex::decode(text.trim())
        .map_err(|_| format!("the HCLE seed file {} is not hex", path.display()))?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
        format!(
            "the HCLE seed file {} does not hold 32 bytes",
            path.display()
        )
    })
}

/// This function is exposed for the tests in `src/tests/permissionless.rs`.
///
/// The number of links of the chain a validator registers on `chain_id`.
#[must_use]
pub fn chain_length_for_network(chain_id: u64) -> u64 {
    use crate::core::chain_config::Network;
    match Network::from_chain_id(chain_id) {
        Some(Network::Mainnet | Network::Testnet) => HCLE_CHAIN_LENGTH,
        _ => HCLE_DEV_CHAIN_LENGTH,
    }
}

/// The chain a validator registers on `chain_id`: a full chain on mainnet
/// and testnet, the short development chain elsewhere. The node and the CLI
/// both build it here, so the registered commitment is the one the node opens.
///
/// # Errors
///
/// Never for the fixed parameters.
pub(crate) fn chain_for_network(
    validator: ValidatorId,
    seed: Link,
    chain_id: u64,
) -> Result<HcleChain, HcleError> {
    use crate::core::chain_config::Network;
    match Network::from_chain_id(chain_id) {
        Some(Network::Mainnet | Network::Testnet) => HcleChain::new(validator, seed),
        _ => HcleChain::new_dev(validator, seed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: Link = [7u8; 32];
    const A: ValidatorId = [0xA1; 32];
    const B: ValidatorId = [0xB2; 32];

    fn short() -> HcleChain {
        HcleChain::with_parameters(A, SEED, 16, 4).unwrap()
    }

    /// The seed elects its validator: a file others can read is refused.
    #[cfg(unix)]
    #[test]
    fn a_seed_file_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hcle.seed");
        std::fs::write(&path, "07".repeat(32)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_seed_file(&path).unwrap_err().contains("chmod 600"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_seed_file(&path), Ok([7; 32]));
    }

    #[test]
    fn cross_implementation_known_answers() {
        // Python hashlib.sha3_256, with little-endian u64 length prefixes.
        let link = next_link(&A, &SEED);
        assert_eq!(
            hex::encode(link),
            "17780e23b2fc2f7eff18dda65ee3c325d099da1633094b8b8a6f3656708a6feb"
        );
        assert_eq!(
            hex::encode(eligibility_output(&A, &link, &[2; 32], 7, 5)),
            "42bb5fbc965965e898f5be8f63fa37138674eec8aff429df3342c3fcf264d0b2"
        );
    }

    #[test]
    fn link_is_deterministic_and_moves() {
        assert_eq!(next_link(&A, &SEED), next_link(&A, &SEED));
        assert_ne!(next_link(&A, &SEED), SEED);
        assert_ne!(next_link(&A, &SEED), next_link(&A, &[8u8; 32]));
    }

    #[test]
    fn commitment_is_the_end_of_the_chain() {
        let mut x = SEED;
        for _ in 0..16 {
            x = next_link(&A, &x);
        }
        assert_eq!(short().commitment(), x);
    }

    #[test]
    fn checkpoints_agree_with_the_plain_walk() {
        let chain = short();
        let mut x = SEED;
        for j in 0..=16u64 {
            assert_eq!(chain.link_at(j), x, "link {j}");
            x = next_link(&A, &x);
        }
    }

    #[test]
    fn valid_reveal_opens_the_commitment() {
        let chain = short();
        let reveal = chain.first_reveal();
        assert!(reveal_matches(&A, &chain.commitment(), &reveal));
    }

    #[test]
    fn wrong_preimage_is_refused() {
        let chain = short();
        let mut reveal = chain.first_reveal();
        reveal[0] ^= 1;
        assert!(!reveal_matches(&A, &chain.commitment(), &reveal));
        let registered = HcleCommitment::register(A, chain.commitment(), 16).unwrap();
        assert!(!registered.accepts(&reveal));
    }

    #[test]
    fn one_valid_reveal_per_commitment() {
        let chain = short();
        let valid = chain.first_reveal();
        for byte in 0..=255u8 {
            let guess = [byte; 32];
            if guess != valid {
                assert!(!reveal_matches(&A, &chain.commitment(), &guess));
            }
        }
    }

    #[test]
    fn commitment_follows_the_reveals() {
        let chain = short();
        let mut registered = HcleCommitment::register(A, chain.commitment(), 16).unwrap();
        for left in (0..16u64).rev() {
            let reveal = chain.reveal_for_remaining(registered.remaining()).unwrap();
            assert_eq!(registered.apply(&reveal), Ok(true));
            assert_eq!(registered.remaining(), left);
            assert_eq!(registered.commitment(), &chain.link_at(left));
        }
        // The last reveal was the seed itself.
        assert_eq!(registered.commitment(), &SEED);
    }

    #[test]
    fn apply_with_a_bad_reveal_changes_nothing() {
        let chain = short();
        let mut registered = HcleCommitment::register(A, chain.commitment(), 16).unwrap();
        let before = registered;
        assert_eq!(registered.apply(&[0u8; 32]), Ok(false));
        assert_eq!(registered, before);
    }

    #[test]
    fn exhausted_chain_is_not_eligible() {
        let chain = HcleChain::with_parameters(A, SEED, 4, 2).unwrap();
        let mut registered = HcleCommitment::register(A, chain.commitment(), 4).unwrap();
        for left in (1..=4).rev() {
            let reveal = chain.reveal_for_remaining(left).unwrap();
            assert_eq!(registered.apply(&reveal), Ok(true));
        }
        assert_eq!(
            chain.reveal_for_remaining(registered.remaining()),
            Err(HcleError::Exhausted)
        );
        assert!(!registered.is_eligible());
        assert!(!registered.accepts(&SEED));
        assert_eq!(registered.apply(&SEED), Err(HcleError::Exhausted));
    }

    /// The last sixteenth of a chain is the time to register the next, until
    /// a next one waits; and once that one counts, its own length does.
    #[test]
    fn a_chain_runs_out_in_its_last_sixteenth_until_the_next_one_waits() {
        const DEVNET: u64 = 45_262;
        let floor = HCLE_DEV_CHAIN_LENGTH / 16;
        let registered = |left| HcleRegistration::genesis(A, [left as u8; 32], left).unwrap();
        assert!(registered(floor + 1).running_out(DEVNET, 9).is_none());
        assert!(registered(floor).running_out(DEVNET, 9).is_some());
        assert_eq!(registered(floor).links_left(9), Some(floor));
        let mut rotating = registered(floor);
        rotating
            .register(A, [9; 32], HCLE_DEV_CHAIN_LENGTH, 9)
            .unwrap();
        for epoch in 9..9 + HCLE_ACTIVATION_DELAY_EPOCHS {
            assert!(rotating.waiting(epoch).is_some());
            assert!(rotating.running_out(DEVNET, epoch).is_none());
            assert_eq!(rotating.at_epoch(epoch).unwrap().remaining(), floor);
            assert_eq!(rotating.links_left(epoch), Some(HCLE_DEV_CHAIN_LENGTH));
        }
        let counts = 9 + HCLE_ACTIVATION_DELAY_EPOCHS;
        assert!(rotating.waiting(counts).is_none());
        assert!(rotating.running_out(DEVNET, counts).is_none());
        assert_eq!(rotating.links_left(counts), Some(HCLE_DEV_CHAIN_LENGTH));
        // Production: a sixteenth of a million is more blocks than the three
        // epochs before a chain counts, whoever leads them.
        for chain_id in [45_261, 45_260] {
            let network = crate::core::chain_config::Network::from_chain_id(chain_id).unwrap();
            let epochs = HCLE_ACTIVATION_DELAY_EPOCHS * network.consensus_params().epoch_len;
            assert!(chain_length_for_network(chain_id) / HCLE_LOW_WATER_DIVISOR > 10 * epochs);
        }
        assert!(HcleRegistration::default().running_out(DEVNET, 1).is_none());
        assert!(HcleRegistration::default().links_left(1).is_none());
    }

    /// One seed holds the chain a validator uses and every one it registers
    /// after it, and tells which of them the state names.
    #[test]
    fn the_chains_of_a_seed_follow_each_other() {
        const DEVNET: u64 = 45_262;
        let mut chains = HcleChains::new(A, SEED.into(), DEVNET);
        let first = chain_for_network(A, SEED, DEVNET).unwrap();
        assert_eq!(
            chains.registration_after(None),
            Some((first.commitment(), HCLE_DEV_CHAIN_LENGTH)),
            "chain 0 starts at the seed itself"
        );
        let mut heads = std::collections::BTreeSet::new();
        for number in 0..HCLE_DEV_CHAINS_PER_SEED {
            let (head, length) = chains.registration(number).unwrap();
            assert!(heads.insert(head), "chain {number} repeats a head");
            let registered = HcleCommitment::register(A, head, length).unwrap();
            assert_eq!(chains.find(&registered), Some(number));
            assert!(registered.accepts(&chains.reveal_for(&registered).unwrap()));
            assert_eq!(
                chains.registration_after(Some(&registered)),
                chains.registration(number + 1)
            );
        }
        assert!(chains.registration(HCLE_DEV_CHAINS_PER_SEED).is_none());

        // Deep in a chain, and at its end: the next one still follows.
        let deep = HcleCommitment::register(A, first.link_at(300), 300).unwrap();
        assert_eq!(chains.reveal_for(&deep), Ok(first.link_at(299)));
        let spent = HcleCommitment::at(A, SEED, 0);
        assert_eq!(chains.reveal_for(&spent), Err(HcleError::Exhausted));
        assert_eq!(
            chains.registration_after(Some(&spent)),
            chains.registration(1)
        );

        // A link at another place, of another validator or of another seed.
        for foreign in [
            HcleCommitment::register(A, first.link_at(300), 301).unwrap(),
            HcleCommitment::register(B, first.commitment(), HCLE_DEV_CHAIN_LENGTH).unwrap(),
            HcleCommitment::register(A, [3; 32], 16).unwrap(),
            HcleCommitment::register(A, first.commitment(), HCLE_CHAIN_LENGTH).unwrap(),
        ] {
            assert_eq!(chains.find(&foreign), None);
            assert_eq!(chains.reveal_for(&foreign), Err(HcleError::NotHeld));
        }
        assert_eq!(chains.find(&deep), Some(0));
        let shown = format!("{chains:?}");
        assert!(!shown.contains("[7, 7"), "the seed is not printed: {shown}");
    }

    #[test]
    fn bad_parameters_are_refused() {
        assert_eq!(
            HcleChain::with_parameters(A, SEED, 0, 4).unwrap_err(),
            HcleError::BadLength
        );
        assert_eq!(
            HcleChain::with_parameters(A, SEED, 10, 4).unwrap_err(),
            HcleError::BadLength
        );
        assert_eq!(
            HcleChain::with_parameters(A, SEED, HCLE_CHAIN_LENGTH + 1024, 1024).unwrap_err(),
            HcleError::BadLength
        );
        assert_eq!(
            HcleCommitment::register(A, [0u8; 32], 0).unwrap_err(),
            HcleError::BadLength
        );
    }

    #[test]
    fn eligibility_binds_every_input() {
        let p = [1u8; 32];
        let r = [2u8; 32];
        let base = eligibility_output(&A, &p, &r, 7, 100);
        assert_ne!(base, eligibility_output(&A, &[9u8; 32], &r, 7, 100));
        assert_ne!(base, eligibility_output(&A, &p, &[9u8; 32], 7, 100));
        assert_ne!(base, eligibility_output(&A, &p, &r, 8, 100));
        assert_ne!(base, eligibility_output(&A, &p, &r, 7, 101));
    }

    #[test]
    fn eligibility_is_unpredictable_without_the_reveal() {
        // Knowing the commitment, the epoch randomness, the chain and the slot
        // is not enough: the output moves with the reveal, and the commitment
        // is not the reveal.
        let chain = short();
        let r = [2u8; 32];
        let with_reveal = eligibility_output(&A, &chain.first_reveal(), &r, 7, 5);
        let with_commitment = eligibility_output(&A, &chain.commitment(), &r, 7, 5);
        assert_ne!(with_reveal, with_commitment);
    }

    #[test]
    fn eligibility_output_is_uniform_enough_for_the_threshold() {
        // A quarter threshold on the first eight bytes of the output must
        // elect about a quarter of the slots, the distribution the VRF
        // output had.
        let p = [3u8; 32];
        let r = [4u8; 32];
        let threshold = u64::MAX / 4;
        let slots = 4096u64;
        let hits = (0..slots)
            .filter(|slot| {
                let y = eligibility_output(&A, &p, &r, 1, *slot);
                let hash = Sha3_256::digest(y);
                u64::from_le_bytes(hash[0..8].try_into().unwrap()) < threshold
            })
            .count() as f64;
        let share = hits / slots as f64;
        assert!((0.20..0.30).contains(&share), "share {share}");
    }

    #[test]
    fn epoch_randomness_depends_on_order_and_context() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let base = epoch_randomness(1, 5, &[a, b]);
        assert_ne!(base, epoch_randomness(1, 5, &[b, a]));
        assert_ne!(base, epoch_randomness(2, 5, &[a, b]));
        assert_ne!(base, epoch_randomness(1, 6, &[a, b]));
        assert_ne!(base, epoch_randomness(1, 5, &[a]));
        assert_ne!(
            epoch_randomness(1, 5, &[]),
            epoch_randomness(1, 5, &[[0u8; 32]])
        );
    }

    #[test]
    fn another_validator_cannot_reuse_a_registered_commitment() {
        let chain = short();
        let reveal = chain.first_reveal();
        // B registers A's commitment verbatim.
        let copied = HcleCommitment::register(B, chain.commitment(), 16).unwrap();
        assert!(
            !copied.accepts(&reveal),
            "A's reveal does not open the same commitment for B"
        );
        assert!(!reveal_matches(&B, &chain.commitment(), &reveal));
        assert!(reveal_matches(&A, &chain.commitment(), &reveal));
    }

    #[test]
    fn published_reveal_gives_no_eligibility_to_another_validator() {
        let chain = short();
        let reveal = chain.first_reveal();
        let r = [2u8; 32];
        assert_ne!(
            eligibility_output(&A, &reveal, &r, 7, 5),
            eligibility_output(&B, &reveal, &r, 7, 5)
        );
    }

    #[test]
    fn development_chain_uses_bounded_checkpoints() {
        let chain = HcleChain::new_dev(A, SEED).unwrap();
        assert_eq!(chain.length(), HCLE_DEV_CHAIN_LENGTH);
        assert_eq!(chain.checkpoints.len(), 65);
    }

    #[test]
    fn state_cursor_selects_the_same_reveal_without_advance() {
        let chain = short();
        for remaining in 1..=chain.length() {
            let reveal = chain.reveal_for_remaining(remaining).unwrap();
            let mut commitment = HcleCommitment::register(A, chain.commitment(), 16).unwrap();
            for _ in remaining..16 {
                let next = chain.reveal_for_remaining(commitment.remaining()).unwrap();
                assert_eq!(commitment.apply(&next), Ok(true));
            }
            assert!(commitment.accepts(&reveal));
        }
        assert_eq!(chain.reveal_for_remaining(0), Err(HcleError::Exhausted));
        assert_eq!(chain.reveal_for_remaining(17), Err(HcleError::BadLength));
    }

    #[test]
    fn registration_waits_three_epochs_and_rotates_at_the_boundary() {
        let first = HcleChain::with_parameters(A, SEED, 4, 2).unwrap();
        let second = HcleChain::with_parameters(A, [8; 32], 4, 2).unwrap();
        let mut registration = HcleRegistration::default();
        registration.register(A, first.commitment(), 4, 5).unwrap();
        for epoch in 5..8 {
            assert!(registration.at_epoch(epoch).is_none());
            assert_eq!(
                registration.apply(epoch, &first.first_reveal()),
                Err(HcleError::NotActive)
            );
        }
        assert_eq!(registration.at_epoch(8).unwrap().remaining(), 4);
        let first_reveal = first.first_reveal();
        assert_eq!(registration.apply(8, &first_reveal), Ok(true));
        let before_rotation = registration.clone();
        assert_eq!(
            registration.register(B, second.commitment(), 4, 8),
            Err(HcleError::WrongValidator)
        );
        assert_eq!(registration, before_rotation);
        registration.register(A, second.commitment(), 4, 8).unwrap();
        assert_eq!(registration.at_epoch(10).unwrap().remaining(), 3);
        assert_eq!(
            registration.apply(10, &first.reveal_for_remaining(3).unwrap()),
            Ok(true)
        );
        assert_eq!(
            registration.at_epoch(11).unwrap().commitment(),
            &second.commitment()
        );
        let before = registration.clone();
        assert_eq!(
            registration.apply(11, &first.reveal_for_remaining(2).unwrap()),
            Ok(false)
        );
        assert_eq!(registration, before);
        assert_eq!(registration.apply(11, &second.first_reveal()), Ok(true));
        assert_eq!(registration.at_epoch(11).unwrap().remaining(), 3);
    }

    #[test]
    fn a_matured_rotation_that_was_never_revealed_does_not_lock_the_validator_out() {
        let chain = short();
        let mut registration = HcleRegistration::default();
        registration.register(A, chain.commitment(), 16, 1).unwrap();
        let matured = 1 + HCLE_ACTIVATION_DELAY_EPOCHS;
        // No reveal of the scheduled chain was ever applied; the validator
        // registers a replacement once it has matured.
        registration.register(A, [9; 32], 16, matured).unwrap();
        assert_eq!(
            registration.at_epoch(matured).map(|c| c.commitment),
            Some(chain.commitment()),
            "the matured chain is the active one until the replacement matures"
        );
        assert_eq!(
            registration
                .at_epoch(matured + HCLE_ACTIVATION_DELAY_EPOCHS)
                .map(|c| c.commitment),
            Some([9; 32])
        );
        // Another validator still cannot take the seat.
        assert_eq!(
            registration.register(B, [7; 32], 16, matured + 2 * HCLE_ACTIVATION_DELAY_EPOCHS),
            Err(HcleError::WrongValidator)
        );
    }

    #[test]
    fn unactivated_rotation_cannot_be_replaced_or_spent() {
        let chain = short();
        let mut registration = HcleRegistration::default();
        registration.register(A, chain.commitment(), 16, 1).unwrap();
        let before = registration.clone();
        assert_eq!(
            registration.register(A, [9; 32], 16, 2),
            Err(HcleError::PendingRegistration)
        );
        assert_eq!(registration, before);
        assert_eq!(
            registration.apply(3, &chain.first_reveal()),
            Err(HcleError::NotActive)
        );
        assert_eq!(registration, before);
        // At u64::MAX the rotation has matured, so the refusal is the
        // overflowing activation epoch, and nothing changes.
        assert_eq!(
            registration.register(A, [9; 32], 16, u64::MAX),
            Err(HcleError::EpochOverflow)
        );
        assert_eq!(registration, before);
        let mut fresh = HcleRegistration::default();
        assert_eq!(
            fresh.register(A, [9; 32], 16, u64::MAX),
            Err(HcleError::EpochOverflow)
        );
        assert_eq!(fresh, HcleRegistration::default());
    }

    #[test]
    fn chains_of_two_validators_from_one_seed_differ() {
        let a = HcleChain::with_parameters(A, SEED, 16, 4).unwrap();
        let b = HcleChain::with_parameters(B, SEED, 16, 4).unwrap();
        assert_ne!(a.commitment(), b.commitment());
    }
}
