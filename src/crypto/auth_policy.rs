//! Account authorisation policy (`AuthPolicy`) and address version 4.
//!
//! An account is governed by an ordered policy of keys: each entry names a
//! scheme, the digest of a public key and a role (transaction or root). All
//! signature domains sign the same 32-byte message, and a transaction needs
//! every live domain (AND across domains). Inside the BPQS-2 domain any
//! registered device key is enough; each device key has its own counter.
//!
//! - The address (version 4) is the digest of the **first** policy and never
//!   changes when keys rotate. The current policy digest and the policy
//!   counter live in the account state.
//! - The network minimum: (a) while a classical scheme is active, at least
//!   one classical transaction key; (b) at least one live hash-family
//!   transaction key; (c) while ML-DSA-87 is active, an ML-DSA-87
//!   transaction key; (d) a root key on SLH-DSA-SHAKE-256s. A policy below
//!   the minimum puts the account in restricted mode: only a policy change
//!   or a recovery.
//! - Account operations carry the delays and vetoes of the operations table:
//!   removing a device key and changing the policy wait 16 epochs, a
//!   recovery by the root alone waits 256 epochs and may be vetoed by the
//!   transaction keys, and a root change waits 1,024 epochs and may be
//!   vetoed by the root.
//!
//! WIRING: unwired - the account path of the transaction context
//! `BDLM/TX/V9` is not on the executor yet; until it is, the tests and the
//! signing lane's key registry (`src/ldf/keys.rs`) are its only readers.

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet};

use crate::crypto::ctx;
use crate::crypto::scheme::{SchemeFamily, SchemeId, SchemeStatus, SchemeStatusRegistry};

/// Domain tag of a policy digest.
pub const TAG_POLICY: &[u8] = b"BDLM_AUTH_POLICY_V1";
/// Domain tag of an address, version 4.
pub const TAG_ADDRESS: &[u8] = b"BDLM_ADDRESS_V4";
/// Domain tag of the message every domain signs.
pub const TAG_MESSAGE: &[u8] = b"BDLM_AUTH_MSG_V4";
/// Domain tag of the policy claim kept in the ledger.
pub const TAG_CLAIM: &[u8] = b"BDLM_AUTH_CLAIM_V1";

fn tagged(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update([u8::try_from(tag.len()).unwrap_or(u8::MAX)]);
    h.update(tag);
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn len32(bytes: &[u8]) -> [u8; 4] {
    u32::try_from(bytes.len()).unwrap_or(u32::MAX).to_be_bytes()
}

/// The role of a key in a policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum KeyRole {
    /// Signs transactions.
    Transaction,
    /// Signs only policy changes and recoveries; never a transaction alone.
    Root,
}

impl KeyRole {
    const fn byte(self) -> u8 {
        match self {
            Self::Transaction => 1,
            Self::Root => 2,
        }
    }
}

/// The digest of a public key under a scheme.
#[must_use]
pub fn key_digest(scheme: SchemeId, public_key: &[u8]) -> [u8; 32] {
    tagged(
        TAG_POLICY,
        &[
            b"key",
            &scheme.to_be_bytes(),
            &len32(public_key),
            public_key,
        ],
    )
}

/// One entry of a policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PolicyEntry {
    /// The scheme id.
    pub scheme: u16,
    /// The digest of the public key.
    pub key_digest: [u8; 32],
    /// The role.
    pub role: KeyRole,
}

/// The signature domain of a scheme: every BPQS-2 profile is one domain.
fn domain_of(scheme: SchemeId) -> u16 {
    if (0x0411..=0x0414).contains(&scheme.0) {
        0x0410
    } else {
        scheme.0
    }
}

/// An account policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthPolicy {
    /// Policy format version.
    pub version: u32,
    /// The entries, in order.
    pub entries: Vec<PolicyEntry>,
}

/// Which part of the network minimum a policy misses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MinimumRule {
    /// (a) no classical transaction key while a classical scheme is active.
    Classical,
    /// (b) no live hash-family transaction key.
    LiveHash,
    /// (c) no ML-DSA-87 transaction key while ML-DSA-87 is active.
    MlDsa87,
    /// (d) no SLH-DSA-SHAKE-256s root key.
    Root,
}

impl AuthPolicy {
    /// The policy digest.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let mut body = Vec::with_capacity(4 + 4 + self.entries.len() * 35);
        body.extend_from_slice(&self.version.to_be_bytes());
        body.extend_from_slice(
            &u32::try_from(self.entries.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for e in &self.entries {
            body.extend_from_slice(&e.scheme.to_be_bytes());
            body.extend_from_slice(&e.key_digest);
            body.push(e.role.byte());
        }
        tagged(TAG_POLICY, &[b"policy", &body])
    }

    /// The version-4 address of an account whose first policy is `self`.
    #[must_use]
    pub fn address_v4(&self) -> [u8; 32] {
        tagged(TAG_ADDRESS, &[&self.digest()])
    }

    /// The parts of the network minimum this policy misses under the chain's
    /// scheme statuses. Empty: the policy meets the minimum. A deprecated
    /// scheme does not count toward the minimum.
    #[must_use]
    pub fn minimum_violations(&self, registry: &SchemeStatusRegistry) -> Vec<MinimumRule> {
        let active = |id: u16| registry.scheme_status(SchemeId(id)) == Some(SchemeStatus::Active);
        let family = |id: u16| SchemeId(id).info().map(|i| i.family);
        let tx = || {
            self.entries
                .iter()
                .filter(|e| e.role == KeyRole::Transaction)
        };
        let mut missing = Vec::new();
        let classical_active = crate::crypto::scheme::SCHEMES.iter().any(|s| {
            s.family == SchemeFamily::Classical && s.id == SchemeId::ED25519 && active(s.id.0)
        });
        if classical_active
            && !tx().any(|e| family(e.scheme) == Some(SchemeFamily::Classical) && active(e.scheme))
        {
            missing.push(MinimumRule::Classical);
        }
        if !tx().any(|e| family(e.scheme) == Some(SchemeFamily::Hash) && active(e.scheme)) {
            missing.push(MinimumRule::LiveHash);
        }
        if active(SchemeId::ML_DSA_87.0) && !tx().any(|e| e.scheme == SchemeId::ML_DSA_87.0) {
            missing.push(MinimumRule::MlDsa87);
        }
        if !self.entries.iter().any(|e| {
            e.role == KeyRole::Root
                && e.scheme == SchemeId::SLH_DSA_SHAKE_256S.0
                && registry.scheme_verifies(SchemeId(e.scheme))
        }) {
            missing.push(MinimumRule::Root);
        }
        missing
    }

    /// Whether the account is in restricted mode.
    #[must_use]
    pub fn restricted(&self, registry: &SchemeStatusRegistry) -> bool {
        !self.minimum_violations(registry).is_empty()
    }

    /// The transaction-key domains that still verify: each needs a
    /// signature. A disabled scheme falls out of the AND.
    fn live_domains(&self, registry: &SchemeStatusRegistry) -> BTreeSet<u16> {
        self.entries
            .iter()
            .filter(|e| {
                e.role == KeyRole::Transaction && registry.scheme_verifies(SchemeId(e.scheme))
            })
            .map(|e| domain_of(SchemeId(e.scheme)))
            .collect()
    }

    fn holds(&self, scheme: SchemeId, digest: &[u8; 32], role: KeyRole) -> bool {
        self.entries
            .iter()
            .any(|e| e.scheme == scheme.0 && e.key_digest == *digest && e.role == role)
    }
}

/// The 32-byte message every domain signs.
#[must_use]
pub fn signing_message(policy_digest: &[u8; 32], chain_id: u64, tx_digest: &[u8; 32]) -> [u8; 32] {
    tagged(
        TAG_MESSAGE,
        &[
            policy_digest,
            &len32(ctx::TX_V9),
            ctx::TX_V9,
            &chain_id.to_be_bytes(),
            tx_digest,
        ],
    )
}

/// The policy claim the ledger keeps (`auth_claim`).
#[must_use]
pub fn auth_claim(
    policy_digest: &[u8; 32],
    message: &[u8; 32],
    witness_digest: &[u8; 32],
) -> [u8; 32] {
    tagged(TAG_CLAIM, &[policy_digest, message, witness_digest])
}

/// Where a BPQS-2 device signature sits in its key's leaf map.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceLeaf {
    /// The key's era.
    pub era: u32,
    /// The era's first device counter.
    pub era_first_counter: u64,
    /// The device counter of this signature.
    pub counter: u64,
    /// Attempt 0 or 1.
    pub attempt: u8,
}

/// One domain's signature in a transaction witness.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainSignature {
    /// The scheme.
    pub scheme: u16,
    /// The public key (registered once in the account state).
    pub public_key: Vec<u8>,
    /// The signature.
    pub signature: Vec<u8>,
    /// The leaf position, for a BPQS-2 device key.
    pub device: Option<DeviceLeaf>,
}

/// Why an authorisation was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthError {
    /// A signature names a key the policy does not hold in that role.
    KeyNotInPolicy(u16),
    /// A live domain has no valid signature.
    MissingDomain(u16),
    /// A signature did not verify.
    BadSignature(u16),
    /// The scheme has no verifier on the account path.
    Unsupported(u16),
    /// A device counter was reused or went backwards.
    DeviceCounter {
        /// The next counter the state allows.
        next: u64,
        /// The counter of the signature.
        got: u64,
    },
    /// The account is in restricted mode and the operation is not allowed.
    Restricted,
    /// The operation lacks the signatures it requires.
    Unauthorised(&'static str),
    /// No pending operation to veto or apply.
    NothingPending,
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KeyNotInPolicy(s) => write!(f, "key of scheme 0x{s:04x} is not in the policy"),
            Self::MissingDomain(d) => write!(f, "domain 0x{d:04x} has no valid signature"),
            Self::BadSignature(s) => write!(f, "signature of scheme 0x{s:04x} does not verify"),
            Self::Unsupported(s) => write!(f, "scheme 0x{s:04x} has no account verifier"),
            Self::DeviceCounter { next, got } => {
                write!(f, "device counter {got} is below the next allowed {next}")
            }
            Self::Restricted => write!(f, "restricted account: only a policy change or a recovery"),
            Self::Unauthorised(why) => write!(f, "unauthorised: {why}"),
            Self::NothingPending => write!(f, "no pending account operation"),
        }
    }
}

impl std::error::Error for AuthError {}

fn verify_one(
    registry: &SchemeStatusRegistry,
    s: &DomainSignature,
    message: &[u8; 32],
) -> Result<(), AuthError> {
    let scheme = SchemeId(s.scheme);
    if !registry.scheme_verifies(scheme) {
        return Err(AuthError::Unsupported(s.scheme));
    }
    let ok = if scheme == SchemeId::ED25519 {
        crate::crypto::primitives::verify_signature(message, &s.signature, &s.public_key).is_ok()
    } else if scheme == SchemeId::ML_DSA_87 || scheme == SchemeId::SLH_DSA_SHAKE_256S {
        crate::crypto::pq::verify_in(
            registry,
            scheme,
            &s.public_key,
            message,
            ctx::TX_V9,
            &s.signature,
        )
        .is_ok()
    } else if (0x0411..=0x0414).contains(&s.scheme) {
        let device = s.device.ok_or(AuthError::BadSignature(s.scheme))?;
        let profile = budlum_bpqs::Profile::from_scheme_id(s.scheme)
            .map_err(|_| AuthError::Unsupported(s.scheme))?;
        let pk = budlum_bpqs::PublicKey::from_bytes(&s.public_key)
            .map_err(|_| AuthError::BadSignature(s.scheme))?;
        let leaf = budlum_bpqs::leaf_map::account_device(
            profile,
            device.counter,
            device.era_first_counter,
            device.attempt,
        )
        .map_err(|_| AuthError::BadSignature(s.scheme))?;
        budlum_bpqs::verify_bytes(
            profile,
            &pk,
            device.era,
            leaf,
            ctx::TX_V9,
            message,
            &s.signature,
        )
        .is_ok()
    } else {
        return Err(AuthError::Unsupported(s.scheme));
    };
    if ok {
        Ok(())
    } else {
        Err(AuthError::BadSignature(s.scheme))
    }
}

/// Verify a transaction's domain signatures against the account policy:
/// every signature must come from a transaction key of the policy and
/// verify over the common message, and every live domain needs one.
/// Returns the signed message.
///
/// # Errors
///
/// [`AuthError`] naming the first failure.
///
/// WIRING: reached once the account path admits transactions through the policy; see the module note.
pub fn verify_transaction(
    registry: &SchemeStatusRegistry,
    policy: &AuthPolicy,
    chain_id: u64,
    tx_digest: &[u8; 32],
    signatures: &[DomainSignature],
) -> Result<[u8; 32], AuthError> {
    let message = signing_message(&policy.digest(), chain_id, tx_digest);
    let mut covered = BTreeSet::new();
    for s in signatures {
        let scheme = SchemeId(s.scheme);
        if !policy.holds(
            scheme,
            &key_digest(scheme, &s.public_key),
            KeyRole::Transaction,
        ) {
            return Err(AuthError::KeyNotInPolicy(s.scheme));
        }
        verify_one(registry, s, &message)?;
        covered.insert(domain_of(scheme));
    }
    if let Some(missing) = policy.live_domains(registry).difference(&covered).next() {
        return Err(AuthError::MissingDomain(*missing));
    }
    Ok(message)
}

/// An account operation of the operations table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccountOperation {
    /// An ordinary transaction.
    Ordinary,
    /// A BPQS-2 era handover (the old tree's handover leaf included).
    BpqsEraHandover,
    /// Add a device key (with the new key's leaf-0 ownership proof).
    AddDeviceKey,
    /// Remove a device key.
    RemoveDeviceKey,
    /// Change the policy.
    PolicyChange,
    /// Recovery after losing transaction keys: the root alone.
    Recovery,
    /// Root change after losing the root: the transaction keys alone.
    RootChange,
}

/// Who signed an account operation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signers {
    /// Every live transaction domain signed.
    pub all_transaction_keys: bool,
    /// The root key signed.
    pub root: bool,
}

impl AccountOperation {
    /// Whether the signers suffice.
    #[must_use]
    pub const fn authorised(self, s: Signers) -> bool {
        match self {
            Self::Ordinary | Self::BpqsEraHandover | Self::AddDeviceKey | Self::RootChange => {
                s.all_transaction_keys
            }
            Self::RemoveDeviceKey | Self::PolicyChange => s.all_transaction_keys && s.root,
            Self::Recovery => s.root,
        }
    }

    /// The delay, in epochs, before the operation takes effect (testnet
    /// defaults).
    #[must_use]
    pub const fn delay_epochs(self) -> u64 {
        match self {
            Self::Ordinary | Self::BpqsEraHandover | Self::AddDeviceKey => 0,
            Self::RemoveDeviceKey | Self::PolicyChange => 16,
            Self::Recovery => 256,
            Self::RootChange => 1_024,
        }
    }

    /// Whether `vetoer` may veto the pending operation during its delay.
    #[must_use]
    pub const fn vetoed_by(self, vetoer: Signers) -> bool {
        match self {
            Self::Recovery => vetoer.all_transaction_keys,
            Self::RootChange => vetoer.root,
            _ => false,
        }
    }

    /// Whether a restricted account may submit it.
    #[must_use]
    pub const fn allowed_when_restricted(self) -> bool {
        matches!(self, Self::PolicyChange | Self::Recovery)
    }
}

/// A delayed operation waiting in the account state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingOperation {
    /// The operation.
    pub operation: AccountOperation,
    /// The policy it installs.
    pub next_policy: AuthPolicy,
    /// The first epoch it takes effect.
    pub executes_at: u64,
}

/// The policy part of an account's state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountPolicyState {
    /// The address (digest of the first policy).
    pub address: [u8; 32],
    /// The current policy.
    pub policy: AuthPolicy,
    /// The policy counter: changes applied so far.
    pub policy_counter: u64,
    /// The next device counter by BPQS-2 key digest. Ordered: consensus data.
    #[serde(with = "crate::core::map_keys")]
    pub device_next: BTreeMap<[u8; 32], u64>,
    /// A delayed operation.
    pub pending: Option<PendingOperation>,
}

impl AccountPolicyState {
    /// A new account under its first policy.
    #[must_use]
    pub fn open(policy: AuthPolicy) -> Self {
        Self {
            address: policy.address_v4(),
            policy,
            policy_counter: 0,
            device_next: BTreeMap::new(),
            pending: None,
        }
    }

    /// Apply the device counter rule: a signature carries a counter at or
    /// above the next allowed one, which then moves past it.
    ///
    /// # Errors
    ///
    /// [`AuthError::DeviceCounter`] for a reused or older counter.
    ///
    /// WIRING: reached once the account path admits transactions through the policy; see the module note.
    pub fn accept_device_counter(&mut self, key: [u8; 32], counter: u64) -> Result<(), AuthError> {
        let next = self.device_next.get(&key).copied().unwrap_or(0);
        if counter < next {
            return Err(AuthError::DeviceCounter { next, got: counter });
        }
        self.device_next.insert(key, counter.saturating_add(1));
        Ok(())
    }

    /// Submit an operation that changes the policy (or, for an ordinary
    /// transaction, only checks the mode). Operations without a delay apply
    /// at once; the rest wait in `pending`, replacing nothing already
    /// pending.
    ///
    /// # Errors
    ///
    /// [`AuthError::Restricted`], [`AuthError::Unauthorised`].
    pub fn submit(
        &mut self,
        registry: &SchemeStatusRegistry,
        operation: AccountOperation,
        signers: Signers,
        next_policy: Option<AuthPolicy>,
        epoch: u64,
    ) -> Result<(), AuthError> {
        if self.policy.restricted(registry) && !operation.allowed_when_restricted() {
            return Err(AuthError::Restricted);
        }
        if !operation.authorised(signers) {
            return Err(AuthError::Unauthorised(
                "the operation needs other signatures",
            ));
        }
        let Some(next) = next_policy else {
            return if operation == AccountOperation::Ordinary {
                Ok(())
            } else {
                Err(AuthError::Unauthorised("the operation installs a policy"))
            };
        };
        if operation.delay_epochs() == 0 {
            self.install(next);
            return Ok(());
        }
        if self.pending.is_some() {
            return Err(AuthError::Unauthorised("another operation is pending"));
        }
        self.pending = Some(PendingOperation {
            operation,
            next_policy: next,
            executes_at: epoch.saturating_add(operation.delay_epochs()),
        });
        Ok(())
    }

    /// Veto the pending operation.
    ///
    /// # Errors
    ///
    /// [`AuthError::NothingPending`] or [`AuthError::Unauthorised`].
    pub fn veto(&mut self, vetoer: Signers, epoch: u64) -> Result<(), AuthError> {
        let p = self.pending.as_ref().ok_or(AuthError::NothingPending)?;
        if epoch >= p.executes_at || !p.operation.vetoed_by(vetoer) {
            return Err(AuthError::Unauthorised("no veto right over this operation"));
        }
        self.pending = None;
        Ok(())
    }

    /// Apply a pending operation whose delay has passed.
    pub fn enter_epoch(&mut self, epoch: u64) -> bool {
        match self.pending.take() {
            Some(p) if p.executes_at <= epoch => {
                self.install(p.next_policy);
                true
            }
            other => {
                self.pending = other;
                false
            }
        }
    }

    fn install(&mut self, policy: AuthPolicy) {
        self.policy = policy;
        self.policy_counter = self.policy_counter.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::scheme::TransitionSource;

    fn entry(scheme: SchemeId, pk: &[u8], role: KeyRole) -> PolicyEntry {
        PolicyEntry {
            scheme: scheme.0,
            key_digest: key_digest(scheme, pk),
            role,
        }
    }

    fn default_policy() -> AuthPolicy {
        AuthPolicy {
            version: 1,
            entries: vec![
                entry(SchemeId::ED25519, &[1; 32], KeyRole::Transaction),
                entry(SchemeId::ML_DSA_87, &[2; 2592], KeyRole::Transaction),
                entry(SchemeId::BPQS2_L5_H12, &[3; 64], KeyRole::Transaction),
                entry(SchemeId::SLH_DSA_SHAKE_256S, &[4; 64], KeyRole::Root),
            ],
        }
    }

    #[test]
    fn the_address_is_the_first_policy_and_survives_rotation() {
        let mut state = AccountPolicyState::open(default_policy());
        let address = state.address;
        assert_eq!(address, default_policy().address_v4());
        let mut rotated = default_policy();
        rotated.entries[2] = entry(SchemeId::BPQS2_L5_H12, &[9; 64], KeyRole::Transaction);
        assert_ne!(rotated.digest(), default_policy().digest());
        let reg = SchemeStatusRegistry::genesis();
        let all = Signers {
            all_transaction_keys: true,
            root: false,
        };
        state
            .submit(
                &reg,
                AccountOperation::BpqsEraHandover,
                all,
                Some(rotated.clone()),
                3,
            )
            .expect("era handover");
        assert_eq!(state.policy, rotated);
        assert_eq!(state.address, address);
        assert_eq!(state.policy_counter, 1);
    }

    #[test]
    fn the_network_minimum_and_restricted_mode() {
        let reg = SchemeStatusRegistry::genesis();
        assert!(default_policy().minimum_violations(&reg).is_empty());
        let mut no_hash = default_policy();
        no_hash.entries.remove(2);
        assert_eq!(
            no_hash.minimum_violations(&reg),
            vec![MinimumRule::LiveHash]
        );
        let mut no_root = default_policy();
        no_root.entries.pop();
        assert_eq!(no_root.minimum_violations(&reg), vec![MinimumRule::Root]);
        let mut no_classical = default_policy();
        no_classical.entries.remove(0);
        assert_eq!(
            no_classical.minimum_violations(&reg),
            vec![MinimumRule::Classical]
        );

        // Once ed25519 and ML-DSA-87 are retired, they leave the minimum.
        let mut later = reg.clone();
        for id in [SchemeId::ED25519, SchemeId::ML_DSA_87] {
            later
                .transition_scheme(id, SchemeStatus::Deprecated, TransitionSource::CanaryAlarm)
                .expect("deprecate");
        }
        let mut hash_only = default_policy();
        hash_only.entries.drain(0..2);
        assert!(hash_only.minimum_violations(&later).is_empty());
        assert_eq!(
            hash_only.minimum_violations(&reg),
            vec![MinimumRule::Classical, MinimumRule::MlDsa87]
        );

        let mut restricted = AccountPolicyState::open(no_hash);
        let all = Signers {
            all_transaction_keys: true,
            root: true,
        };
        assert_eq!(
            restricted.submit(&reg, AccountOperation::Ordinary, all, None, 1),
            Err(AuthError::Restricted)
        );
        restricted
            .submit(
                &reg,
                AccountOperation::PolicyChange,
                all,
                Some(default_policy()),
                1,
            )
            .expect("a restricted account may change its policy");
        assert!(!restricted.enter_epoch(16));
        assert!(restricted.enter_epoch(17));
        assert!(!restricted.policy.restricted(&reg));
    }

    #[test]
    fn delays_and_vetoes_follow_the_operations_table() {
        let reg = SchemeStatusRegistry::genesis();
        let tx = Signers {
            all_transaction_keys: true,
            root: false,
        };
        let root = Signers {
            all_transaction_keys: false,
            root: true,
        };
        let mut state = AccountPolicyState::open(default_policy());
        let mut next = default_policy();
        next.version = 2;

        assert!(state
            .submit(
                &reg,
                AccountOperation::PolicyChange,
                tx,
                Some(next.clone()),
                0
            )
            .is_err());
        assert!(state
            .submit(&reg, AccountOperation::Recovery, tx, Some(next.clone()), 0)
            .is_err());

        state
            .submit(
                &reg,
                AccountOperation::Recovery,
                root,
                Some(next.clone()),
                10,
            )
            .expect("recovery by the root");
        assert!(state.veto(root, 100).is_err());
        state
            .veto(tx, 100)
            .expect("transaction keys veto a recovery");
        assert!(state.pending.is_none());

        state
            .submit(
                &reg,
                AccountOperation::RootChange,
                tx,
                Some(next.clone()),
                10,
            )
            .expect("root change");
        assert!(state.veto(tx, 20).is_err());
        assert!(!state.enter_epoch(1_033));
        assert!(state.enter_epoch(1_034));
        assert_eq!(state.policy, next);

        assert_eq!(AccountOperation::RemoveDeviceKey.delay_epochs(), 16);
        assert_eq!(AccountOperation::AddDeviceKey.delay_epochs(), 0);
    }

    #[test]
    fn device_counters_are_per_key_and_never_reused() {
        let mut state = AccountPolicyState::open(default_policy());
        let (a, b) = ([1u8; 32], [2u8; 32]);
        state.accept_device_counter(a, 0).expect("first");
        state.accept_device_counter(b, 0).expect("other device");
        assert_eq!(
            state.accept_device_counter(a, 0),
            Err(AuthError::DeviceCounter { next: 1, got: 0 })
        );
        state
            .accept_device_counter(a, 5)
            .expect("skipping forward is allowed");
        assert!(state.accept_device_counter(a, 5).is_err());
    }

    #[test]
    fn the_wallet_mirror_derives_the_policy_address() {
        use crate::crypto::key_derivation::{PolicyProfile, PolicyRole, WalletV2};
        let to_policy = |account: &crate::crypto::key_derivation::PolicyAccount| AuthPolicy {
            version: crate::crypto::key_derivation::POLICY_VERSION,
            entries: account
                .public_keys
                .iter()
                .map(|(scheme, pk, role)| {
                    entry(
                        SchemeId(*scheme),
                        pk,
                        match role {
                            PolicyRole::Transaction => KeyRole::Transaction,
                            PolicyRole::Root => KeyRole::Root,
                        },
                    )
                })
                .collect(),
        };
        let reg = SchemeStatusRegistry::genesis();
        let account = crate::wallet::policy_account_from_entropy(&[0x42; 32], Some(&[0x43; 32]), 0)
            .expect("default profile");
        let policy = to_policy(&account);
        assert_eq!(policy.digest(), account.policy_digest);
        assert_eq!(policy.address_v4(), account.address);
        assert!(policy.minimum_violations(&reg).is_empty());
        assert!(account.root_source.protects_against_theft());

        let wallet = WalletV2::derive(&[0x42; 32], "", None).expect("single seed");
        let stateless = wallet
            .policy_account(0, &PolicyProfile::Stateless)
            .expect("stateless profile");
        let policy = to_policy(&stateless);
        assert_eq!(policy.address_v4(), stateless.address);
        assert!(policy.minimum_violations(&reg).is_empty());
        assert!(stateless.root_source.warning().is_some());
    }

    #[test]
    fn every_live_domain_signs_the_same_message() {
        use budlum_bpqs::{EraKey, MemoryStore, Profile, Signer};
        let reg = SchemeStatusRegistry::genesis();
        let ed = crate::crypto::primitives::KeyPair::generate().expect("ed25519 key");
        let ed_pk = ed.public_key_bytes().to_vec();
        let profile = Profile::H12;
        let device = EraKey::generate(profile, &[5; 32], 0);
        let device_pk = device.public_key().to_bytes().to_vec();
        let mut signer = Signer::open(device, MemoryStore::default(), None).expect("signer");
        let policy = AuthPolicy {
            version: 1,
            entries: vec![
                entry(SchemeId::ED25519, &ed_pk, KeyRole::Transaction),
                entry(SchemeId::BPQS2_L5_H12, &device_pk, KeyRole::Transaction),
                entry(SchemeId::SLH_DSA_SHAKE_256S, &[4; 64], KeyRole::Root),
            ],
        };
        let tx = [7u8; 32];
        let message = signing_message(&policy.digest(), 1, &tx);
        let ed_sig = DomainSignature {
            scheme: SchemeId::ED25519.0,
            public_key: ed_pk.clone(),
            signature: ed.sign(&message).to_vec(),
            device: None,
        };
        let leaf = budlum_bpqs::leaf_map::account_device(profile, 0, 0, 0).expect("leaf");
        let bpqs_sig = DomainSignature {
            scheme: SchemeId::BPQS2_L5_H12.0,
            public_key: device_pk,
            signature: signer
                .sign(leaf, ctx::TX_V9, &message)
                .expect("sign")
                .to_bytes(),
            device: Some(DeviceLeaf {
                era: 0,
                era_first_counter: 0,
                counter: 0,
                attempt: 0,
            }),
        };
        assert_eq!(
            verify_transaction(&reg, &policy, 1, &tx, &[ed_sig.clone(), bpqs_sig.clone()]),
            Ok(message)
        );
        // A domain left out, a signature moved to another transaction or
        // another chain, and a key outside the policy all refuse.
        assert_eq!(
            verify_transaction(&reg, &policy, 1, &tx, std::slice::from_ref(&ed_sig)),
            Err(AuthError::MissingDomain(0x0410))
        );
        assert!(verify_transaction(
            &reg,
            &policy,
            1,
            &[8; 32],
            &[ed_sig.clone(), bpqs_sig.clone()]
        )
        .is_err());
        assert!(
            verify_transaction(&reg, &policy, 2, &tx, &[ed_sig.clone(), bpqs_sig.clone()]).is_err()
        );
        let mut stranger = ed_sig;
        stranger.public_key = vec![9; 32];
        assert_eq!(
            verify_transaction(&reg, &policy, 1, &tx, &[stranger, bpqs_sig]),
            Err(AuthError::KeyNotInPolicy(SchemeId::ED25519.0))
        );
        let claim = auth_claim(&policy.digest(), &message, &[0; 32]);
        assert_ne!(claim, message);
    }
}
