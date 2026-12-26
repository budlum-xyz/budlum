//! A quorum domain changes its signing set.
//!
//! The hub finalizes a quorum domain only under the set its record commits
//! (`ConsensusDomain::validator_set_hash`). Without this door that set could
//! never change: a bank could not replace an authority that left or whose key
//! leaked, and a BFT domain whose one-time keys ran out stopped for good.
//!
//! The set decides about itself. More than two thirds of the current set sign
//! the change, any account carries it, and it takes effect in its block: the
//! next commitment of the domain is checked against the new set. A quorum of
//! the set can finalize any block of its domain already, so the door gives it
//! no power it lacked.
//!
//! What a signature covers is [`change_digest`]: the hub's chain, the domain,
//! how many changes the domain had before, the set that ends and the set that
//! begins. The count keeps a change from being replayed after the set came
//! back to an earlier one.
//!
//! Authorities sign with their composite keys, validators with their lane A
//! keys alone. A lane key has two one-time leaves for each height: a domain
//! block takes one, and this door takes the other one of the key's last
//! heights (`domain::quorum_keys::rotation_height`). A domain whose keys signed
//! their last block can still name its next set.
//!
//! A set that handed over has no power left: its signatures neither finalize
//! nor freeze anything. A block it signs twice after the change is refused as
//! a block of the wrong set, so a stolen old key cannot stop the domain that
//! replaced it.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use rand::Rng as _;
use serde::{Deserialize, Serialize};

use crate::chain::finality::{ValidatorEntry, ValidatorSetSnapshot};
use crate::consensus::ldf::sig::{Lane, LaneKey};
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::crypto::scheme::SchemeStatusRegistry;
use crate::domain::finality_adapter::{
    poa_pq_authority_set_hash, PoAAuthorityKey, PoAAuthoritySignature, PoAFinalityAdapter,
};
use crate::domain::follow::HubDomain;
use crate::domain::quorum_keys::{
    bft_validator_set_hash, check_authority_key, check_validator_entry, poa_authority_keys,
    rotation_height, sign_set_change, signs_block_at, DomainQuorumRecord, DomainValidatorRecord,
    QuorumKeys, AUTHORITY_SET_SIZES, SET_CHANGE_ROLE, VALIDATOR_SET_SIZES,
};
use crate::domain::types::{ConsensusDomain, ConsensusKind, DomainId, DomainStatus, Hash32};
use crate::settlement::domains::{SettlementTxContext, SettlementTxError};

/// The signers of a quorum domain, with their keys.
///
/// exposed for: [`DomainSetChange`] and [`SetChangePlan`], which carry it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SignerSet {
    /// The authorities of a `PoA` domain (or a DAG, `PoH` or `PoSpace` domain that
    /// registered an authority set): one authority, one vote.
    Authorities(Vec<PoAAuthorityKey>),
    /// The validators of a BFT or `PoS` domain, weighted by stake.
    Validators(Vec<ValidatorEntry>),
}

/// One validator's signature on a set change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetChangeSignature {
    pub member: Address,
    /// Which of the leaves the key keeps for set changes signed: slot 0 is
    /// the one of the key's last height. Each signer picks its own, so a proposal that never
    /// finished costs only those who signed it a slot.
    pub slot: u32,
    /// The lane A signature over [`lane_message`].
    pub signature: Vec<u8>,
}

/// The signatures of the current set on a change.
///
/// exposed for: [`DomainSetChange`], which carries it, and the share file of
/// `bud domain set-change-sign`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SetApproval {
    /// Composite authority signatures over [`change_digest`].
    Authorities(Vec<PoAAuthoritySignature>),
    /// Lane A signatures of the validators.
    Validators(Vec<SetChangeSignature>),
}

impl SetApproval {
    /// How many signatures it holds: what checking it costs.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Authorities(signatures) => signatures.len(),
            Self::Validators(signatures) => signatures.len(),
        }
    }

    /// Convenience: whether it holds no signature.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A change of one domain's signing set. The hub keeps only the hash of a set,
/// so the change carries both sets whole.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainSetChange {
    pub domain_id: DomainId,
    /// How many changes the domain had before this one.
    pub index: u64,
    pub current: SignerSet,
    pub next: SignerSet,
    pub approval: SetApproval,
}

impl SignerSet {
    /// The set of a public record (`bud domain quorum-init`): its authorities
    /// or its validators.
    ///
    /// # Errors
    ///
    /// A record of both kinds or of none, or a key that does not decode.
    fn from_record(record: &DomainQuorumRecord) -> Result<Self, String> {
        match (
            record.poa_authority_keys.is_empty(),
            record.bft_validators.is_empty(),
        ) {
            (false, true) => poa_authority_keys(&record.poa_authority_keys).map(Self::Authorities),
            (true, false) => record
                .bft_validators
                .iter()
                .map(DomainValidatorRecord::entry)
                .collect::<Result<_, _>>()
                .map(Self::Validators),
            _ => Err("a quorum record names authorities or validators, not both or none".into()),
        }
    }

    /// The addresses of the members, in the order the set names them.
    #[must_use]
    pub fn members(&self) -> Vec<Address> {
        match self {
            Self::Authorities(keys) => keys.iter().map(|key| key.authority).collect(),
            Self::Validators(entries) => entries.iter().map(|entry| entry.address).collect(),
        }
    }

    /// How many members the set names.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Authorities(keys) => keys.len(),
            Self::Validators(entries) => entries.len(),
        }
    }

    /// Convenience: whether the set names no member.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The hash `domain` registers for this set.
    ///
    /// # Errors
    ///
    /// An empty set, or a member that appears twice.
    pub fn hash(&self, domain: &ConsensusDomain) -> Result<Hash32, String> {
        match self {
            Self::Authorities(keys) => {
                let unique: BTreeSet<Address> = keys.iter().map(|key| key.authority).collect();
                if keys.is_empty() || unique.len() != keys.len() {
                    return Err("an authority set is empty or repeats an authority".into());
                }
                poa_pq_authority_set_hash(domain, keys).map_err(|e| e.to_string())
            }
            Self::Validators(entries) => bft_validator_set_hash(entries),
        }
    }

    /// Whether a domain of `kind` finalizes under a set of this form.
    const fn signs_for(&self, kind: &ConsensusKind) -> bool {
        match self {
            Self::Authorities(_) => matches!(
                kind,
                ConsensusKind::PoA
                    | ConsensusKind::Dag
                    | ConsensusKind::Poh
                    | ConsensusKind::Pospace
            ),
            Self::Validators(_) => matches!(
                kind,
                ConsensusKind::Bft
                    | ConsensusKind::PoS
                    | ConsensusKind::Dag
                    | ConsensusKind::Poh
                    | ConsensusKind::Pospace
            ),
        }
    }
}

/// What the current set signs to hand `domain` over to the set with hash
/// `next`. `index` is the number of changes before this one.
#[must_use]
pub fn change_digest(
    hub_chain_id: u64,
    domain: &ConsensusDomain,
    index: u64,
    next: &Hash32,
) -> Hash32 {
    crate::core::hash::hash_fields_bytes(&[
        b"BDLM_DOMAIN_SET_CHANGE_V1",
        &hub_chain_id.to_le_bytes(),
        &domain.id.to_le_bytes(),
        &domain.domain_chain_id.to_le_bytes(),
        &index.to_le_bytes(),
        &domain.validator_set_hash,
        next,
    ])
}

/// The message a validator's lane A key signs for a change: the lane tag, then
/// the digest.
#[must_use]
pub fn lane_message(digest: &Hash32) -> Vec<u8> {
    let mut message = vec![Lane::A.tag()];
    message.extend_from_slice(digest);
    message
}

/// Whether `approval` is a quorum of `current`, the registered set of
/// `domain`, over `digest`. `admitted` is the live admission set of a
/// permissioned `PoA` domain: only admitted authorities count, as they do for
/// its blocks.
///
/// # Errors
///
/// The first signature that does not count, or the missing weight.
fn check_approval(
    registry: &SchemeStatusRegistry,
    domain: &ConsensusDomain,
    current: &SignerSet,
    admitted: Option<&BTreeSet<Address>>,
    digest: &Hash32,
    approval: &SetApproval,
) -> Result<(), String> {
    match (current, approval) {
        (SignerSet::Authorities(authorities), SetApproval::Authorities(signatures)) => {
            let keys: BTreeMap<Address, &[u8]> = authorities
                .iter()
                .map(|key| (key.authority, key.public_key.as_slice()))
                .collect();
            let (signed, required) = PoAFinalityAdapter::default()
                .count_authorities(registry, domain.id, &keys, admitted, digest, signatures)?;
            if signed < required {
                return Err(format!(
                    "{signed} authorities of domain {} signed the change; it takes {required}",
                    domain.id
                ));
            }
            Ok(())
        }
        (SignerSet::Validators(entries), SetApproval::Validators(signatures)) => {
            check_validator_signatures(registry, entries, &lane_message(digest), signatures)
        }
        _ => Err("the approval is not signed by the kind of set the domain has".into()),
    }
}

fn check_validator_signatures(
    registry: &SchemeStatusRegistry,
    entries: &[ValidatorEntry],
    message: &[u8],
    signatures: &[SetChangeSignature],
) -> Result<(), String> {
    let mut signed = BTreeSet::new();
    let mut stake = 0u128;
    for attestation in signatures {
        let member = attestation.member;
        let entry = entries
            .iter()
            .find(|entry| entry.address == member)
            .ok_or_else(|| format!("{member} is not a validator of the domain"))?;
        if !signed.insert(member) {
            return Err(format!("validator {member} signed twice"));
        }
        let key = LaneKey::from_bytes(&entry.lane_key)
            .map_err(|_| format!("validator {member} registers no lane key"))?;
        if !registry.scheme_verifies(key.scheme_id()) {
            return Err(format!(
                "validator {member} registers a lane key of a scheme this chain no longer verifies"
            ));
        }
        let height = key
            .leaf_map()
            .and_then(|map| rotation_height(&map, attestation.slot))
            .ok_or_else(|| {
                format!(
                    "the lane key of validator {member} keeps no leaf {} for a set change",
                    attestation.slot
                )
            })?;
        key.verify_role(SET_CHANGE_ROLE, height, message, &attestation.signature)
            .map_err(|_| format!("the signature of validator {member} does not verify"))?;
        stake += u128::from(entry.stake);
    }
    let required = ValidatorSetSnapshot::new(0, entries.to_vec()).quorum_stake();
    if stake < required {
        return Err(format!(
            "stake {stake} signed the change; it takes {required}"
        ));
    }
    Ok(())
}

/// Whether `next` can take over `domain` from `current`: every member proves
/// its keys and can sign the domain's next block, and the set can change
/// again. `production` is whether the network takes production keys only.
///
/// # Errors
///
/// The first rule `next` breaks.
fn check_next_set(
    domain: &ConsensusDomain,
    current: &SignerSet,
    next: &SignerSet,
    admitted: Option<&BTreeSet<Address>>,
    production: bool,
) -> Result<(), String> {
    match (current, next) {
        (SignerSet::Authorities(_), SignerSet::Authorities(keys)) => {
            // An echo domain launches with 3f + 1 signers and stays there.
            let least = if crate::settlement::hub_echo::is_genesis_echo_domain(domain.id) {
                *VALIDATOR_SET_SIZES.start()
            } else {
                *AUTHORITY_SET_SIZES.start()
            };
            if keys.len() < least || keys.len() > *AUTHORITY_SET_SIZES.end() {
                return Err(format!(
                    "the next set of domain {} names {} authorities; it takes {least} to {}",
                    domain.id,
                    keys.len(),
                    AUTHORITY_SET_SIZES.end()
                ));
            }
            for key in keys {
                let authority = check_authority_key(&key.public_key)?;
                if authority != key.authority {
                    return Err(format!(
                        "the key of authority {} belongs to {authority}",
                        key.authority
                    ));
                }
                // A block counts admitted authorities only, so a set nobody
                // admitted would stop the domain in the act of repairing it.
                if admitted.is_some_and(|admitted| !admitted.contains(&authority)) {
                    return Err(format!(
                        "authority {authority} is not admitted to domain {}",
                        domain.id
                    ));
                }
            }
            Ok(())
        }
        (SignerSet::Validators(old), SignerSet::Validators(entries)) => {
            check_next_validators(domain, old, entries, production)
        }
        _ => Err("a domain keeps the kind of set it registered".into()),
    }
}

fn check_next_validators(
    domain: &ConsensusDomain,
    current: &[ValidatorEntry],
    next: &[ValidatorEntry],
    production: bool,
) -> Result<(), String> {
    if !VALIDATOR_SET_SIZES.contains(&next.len()) {
        return Err(format!(
            "the next set of domain {} names {} validators; it takes {} to {}",
            domain.id,
            next.len(),
            VALIDATOR_SET_SIZES.start(),
            VALIDATOR_SET_SIZES.end()
        ));
    }
    if let Some(why) = crate::domain::finality_adapter::lone_validator(&ValidatorSetSnapshot::new(
        0,
        next.to_vec(),
    )) {
        return Err(format!("the next set of domain {}: {why}", domain.id));
    }
    let next_height = domain.last_committed_height.saturating_add(1);
    let mut trees: Vec<LaneKey> = Vec::with_capacity(next.len());
    let mut bls_keys = BTreeSet::new();
    let old_keys: Vec<(&ValidatorEntry, LaneKey)> = current
        .iter()
        .filter_map(|entry| Some((entry, LaneKey::from_bytes(&entry.lane_key).ok()?)))
        .collect();
    for entry in next {
        let member = entry.address;
        if entry.stake == 0 {
            return Err(format!("validator {member} has no stake"));
        }
        let key = check_validator_entry(entry, domain.domain_chain_id, production)?;
        if !bls_keys.insert(entry.bls_public_key.as_slice())
            || trees.iter().any(|other| other.same_signer(&key))
        {
            return Err(format!(
                "a key of validator {member} appears twice in the next set"
            ));
        }
        // A tree that moves to another member, window or era would sign new
        // blocks with leaves it already spent.
        if old_keys.iter().any(|(old, old_key)| {
            old_key.same_signer(&key) && (old.address != member || *old_key != key)
        }) {
            return Err(format!(
                "validator {member} claims a lane key of the current set in another form"
            ));
        }
        if !key
            .leaf_map()
            .is_some_and(|map| signs_block_at(&map, next_height))
        {
            return Err(format!(
                "the lane key of validator {member} has no leaf for block {next_height}, the next one of domain {}",
                domain.id
            ));
        }
        trees.push(key);
    }
    Ok(())
}

/// A change before it is signed: what a proposer sends every signer, and what
/// each signer checks on its own machine.
///
/// exposed for: `bud domain set-change-plan`, `set-change-sign` and
/// `set-change-submit`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SetChangePlan {
    pub hub_chain_id: u64,
    /// The domain's record on the hub (`bud_getDomainInfo`).
    pub domain: ConsensusDomain,
    /// How many changes the domain had before this one.
    pub index: u64,
    pub current: SignerSet,
    pub next: SignerSet,
    /// The signature schemes the hub disabled, as it said last.
    #[serde(default)]
    pub disabled_schemes: Vec<u16>,
    /// The authorities the hub admits to the domain, as it said last; `None`
    /// counts the whole set.
    #[serde(default)]
    pub admitted: Option<BTreeSet<Address>>,
}

impl SetChangePlan {
    /// The plan that hands the domain `hub` holds from the signers of
    /// `current` to those of `next`.
    ///
    /// # Errors
    ///
    /// Records of another kind or chain, a current set the domain did not
    /// register, or a next set the hub would refuse.
    pub fn new(
        hub_chain_id: u64,
        hub: HubDomain,
        current: &DomainQuorumRecord,
        next: &DomainQuorumRecord,
    ) -> Result<Self, String> {
        let disabled_schemes = hub.schemes.disabled();
        let (domain, index, admitted) = (hub.record, hub.set_changes, hub.admitted);
        for record in [current, next] {
            if !record.bft_validators.is_empty() && record.chain_id != domain.domain_chain_id {
                return Err(format!(
                    "a quorum record is for chain {}, domain {} is chain {}",
                    record.chain_id, domain.id, domain.domain_chain_id
                ));
            }
        }
        let plan = Self {
            hub_chain_id,
            index,
            current: SignerSet::from_record(current)?,
            next: SignerSet::from_record(next)?,
            domain,
            disabled_schemes,
            admitted,
        };
        plan.check()?;
        Ok(plan)
    }

    /// Every rule the plan can be held against without the hub's state; the
    /// hash of the next set.
    fn check(&self) -> Result<Hash32, String> {
        if !self.current.signs_for(&self.domain.kind) {
            return Err(format!(
                "a {:?} domain does not finalize under this kind of set",
                self.domain.kind
            ));
        }
        if self.current.hash(&self.domain)? != self.domain.validator_set_hash {
            return Err(format!(
                "the current set is not the one domain {} registers",
                self.domain.id
            ));
        }
        let next = self.next.hash(&self.domain)?;
        if next == self.domain.validator_set_hash {
            return Err(format!("domain {} has this set already", self.domain.id));
        }
        check_next_set(
            &self.domain,
            &self.current,
            &self.next,
            self.admitted.as_ref(),
            takes_production_keys_only(self.hub_chain_id),
        )?;
        Ok(next)
    }

    /// What the signers sign.
    fn digest(&self) -> Result<Hash32, String> {
        Ok(change_digest(
            self.hub_chain_id,
            &self.domain,
            self.index,
            &self.check()?,
        ))
    }

    /// The signatures of every member of the current set whose keys the file
    /// at `key_file` holds.
    ///
    /// # Errors
    ///
    /// A plan the hub would refuse, or a key file without a key of the set.
    pub fn sign(&self, key_file: &Path) -> Result<SetApproval, String> {
        let digest = self.digest()?;
        match &self.current {
            SignerSet::Authorities(authorities) => {
                let schemes = SchemeStatusRegistry::with_disabled(&self.disabled_schemes)?;
                let mut signatures = Vec::new();
                for pair in QuorumKeys::load(key_file)?.authority_keypairs()? {
                    let public = pair.public_key();
                    let authority = Address::from(public.ed);
                    if !authorities.iter().any(|key| key.authority == authority)
                        || !self.counts(&authority)
                    {
                        continue;
                    }
                    let mut rnd = [0u8; 32];
                    rand::rng().fill_bytes(&mut rnd);
                    signatures.push(PoAAuthoritySignature {
                        authority,
                        signature: crate::consensus::authority_signature::sign_poa(
                            &schemes, &pair, &digest, &rnd,
                        )
                        .map_err(|e| e.to_string())?,
                    });
                }
                if signatures.is_empty() {
                    return Err(
                        "the key file holds no key of the current set that counts on the hub"
                            .into(),
                    );
                }
                Ok(SetApproval::Authorities(signatures))
            }
            SignerSet::Validators(entries) => {
                sign_set_change(key_file, entries, &lane_message(&digest))
                    .map(SetApproval::Validators)
            }
        }
    }

    /// Whether the hub counts a signature of `authority`.
    fn counts(&self, authority: &Address) -> bool {
        self.admitted
            .as_ref()
            .is_none_or(|admitted| admitted.contains(authority))
    }

    /// The plan under what `hub` says now of the disabled schemes and the
    /// admitted authorities: signatures are collected over days.
    ///
    /// # Errors
    ///
    /// An answer for another domain or for one that changed its set since.
    pub fn refreshed(mut self, hub: HubDomain) -> Result<Self, String> {
        if hub.record.id != self.domain.id || hub.set_changes != self.index {
            return Err(format!(
                "the plan is for set change {} of domain {}; the hub answered for change {} of domain {}",
                self.index, self.domain.id, hub.set_changes, hub.record.id
            ));
        }
        self.disabled_schemes = hub.schemes.disabled();
        self.admitted = hub.admitted;
        Ok(self)
    }

    /// The change with the signatures of `shares`, once they make a quorum. A
    /// signature of an authority the hub does not admit is left out: one of
    /// them would make the hub refuse the whole change.
    ///
    /// # Errors
    ///
    /// A plan the hub would refuse, a signature that does not verify, or a
    /// quorum that is not reached.
    pub fn complete(self, shares: Vec<SetApproval>) -> Result<DomainSetChange, String> {
        let digest = self.digest()?;
        let mut approval = match &self.current {
            SignerSet::Authorities(_) => SetApproval::Authorities(Vec::new()),
            SignerSet::Validators(_) => SetApproval::Validators(Vec::new()),
        };
        for share in shares {
            match (&mut approval, share) {
                (SetApproval::Authorities(all), SetApproval::Authorities(more)) => {
                    all.extend(more.into_iter().filter(|one| self.counts(&one.authority)));
                }
                (SetApproval::Validators(all), SetApproval::Validators(more)) => all.extend(more),
                _ => return Err("a share is not signed by the kind of set the domain has".into()),
            }
        }
        check_approval(
            &SchemeStatusRegistry::with_disabled(&self.disabled_schemes)?,
            &self.domain,
            &self.current,
            self.admitted.as_ref(),
            &digest,
            &approval,
        )?;
        Ok(DomainSetChange {
            domain_id: self.domain.id,
            index: self.index,
            current: self.current,
            next: self.next,
            approval,
        })
    }
}

/// Whether the hub with `chain_id` refuses test keys.
pub(super) fn takes_production_keys_only(chain_id: u64) -> bool {
    crate::core::chain_config::Network::from_chain_id(chain_id)
        .is_some_and(|network| network.is_public_network())
}

/// Hand a domain over to its next set.
///
/// # Errors
///
/// An unknown or retired domain, one without a registered set, a set that is
/// not the registered one, a count that is not the domain's, a missing quorum,
/// or a next set that breaks a rule of `check_next_set`. Nothing is written
/// then.
pub fn execute_set_change(
    state: &mut AccountState,
    ctx: &SettlementTxContext,
    change: &DomainSetChange,
) -> Result<(), SettlementTxError> {
    let next =
        verified_next_hash(state, ctx.chain_id, change).map_err(SettlementTxError::Refused)?;
    let tip = state
        .settlement
        .domains
        .change_signer_set(change.domain_id, next)
        .map_err(SettlementTxError::Refused)?;
    // Commitments waiting above the tip carry the old set's proofs. The old
    // set has no say about the blocks after its own end.
    let dropped = state
        .settlement
        .commitments
        .rollback_domain_above(change.domain_id, tip);
    tracing::info!(
        domain_id = change.domain_id,
        index = change.index,
        members = change.next.len(),
        dropped,
        "domain signer set changed"
    );
    Ok(())
}

/// Every check of a change, cheapest first; the hash of the next set.
fn verified_next_hash(
    state: &AccountState,
    hub_chain_id: u64,
    change: &DomainSetChange,
) -> Result<Hash32, String> {
    let id = change.domain_id;
    let domain = state
        .settlement
        .domains
        .get(id)
        .ok_or_else(|| format!("Unknown domain {id}"))?;
    // A frozen domain may change its set: replacing a stolen key comes before
    // the vote that opens the domain again.
    if domain.status == DomainStatus::Retired {
        return Err(format!("domain {id} is retired"));
    }
    if domain.validator_set_hash == [0u8; 32] {
        return Err(format!("domain {id} registered no signer set"));
    }
    if !change.current.signs_for(&domain.kind) {
        return Err(format!(
            "a {:?} domain does not finalize under this kind of set",
            domain.kind
        ));
    }
    let index = state.settlement.domains.signer_set_changes(id);
    if change.index != index {
        return Err(format!(
            "domain {id} changed its set {index} times; the change names {}",
            change.index
        ));
    }
    let most = *VALIDATOR_SET_SIZES.end();
    if change.current.len() > most || change.next.len() > most || change.approval.len() > most {
        return Err(format!(
            "a set or its approval names more than {most} members"
        ));
    }
    if change.current.hash(domain)? != domain.validator_set_hash {
        return Err(format!(
            "the current set is not the one domain {id} registers"
        ));
    }
    let next = change.next.hash(domain)?;
    if next == domain.validator_set_hash {
        return Err(format!("domain {id} has this set already"));
    }
    let admitted = state
        .poa_admission(id)
        .filter(|_| domain.kind == ConsensusKind::PoA);
    check_approval(
        &state.scheme_registry,
        domain,
        &change.current,
        admitted.as_ref(),
        &change_digest(hub_chain_id, domain, index, &next),
        &change.approval,
    )?;
    if let (true, SignerSet::Authorities(keys)) =
        (takes_production_keys_only(hub_chain_id), &change.current)
    {
        // The last admitted authority names no set of its own.
        let authorities = keys.iter().map(|key| key.authority).collect();
        if let Some(why) =
            crate::domain::finality_adapter::lone_authority(&authorities, admitted.as_ref())
        {
            return Err(format!("domain {id} has no quorum: {why}"));
        }
    }
    check_next_set(
        domain,
        &change.current,
        &change.next,
        admitted.as_ref(),
        takes_production_keys_only(hub_chain_id),
    )?;
    Ok(next)
}
