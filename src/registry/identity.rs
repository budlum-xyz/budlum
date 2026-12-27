//! Identity registry: `did:bud`, credential commitments, guardian recovery.
//!
//! The architecture this module lands is the registry-layer answer of the
//! identity design doc: no consensus mechanism is invented, no raw identity
//! data is ever placed on chain. What this type holds are *commitments* -
//! hash roots over fields the holder proved knowledge of - and the small
//! rules that make a commitment worth reading: who may write, when a key is
//! live, what a revocation costs, and which quorum can override a lost key.
//!
//! # The two halves
//!
//! [`IdentityRecord`] is the DID side: `did:bud:<address>` maps to the
//! address itself, and the record carries the verification methods (key
//! handles, [`MethodKind::AccountPolicy`] today: an account whose policy
//! signs, Ed25519, ML-DSA-87 and a device hash key together), the current
//! credential root, and the guardian set with its recovery threshold. [`CredentialCommitment`] is the
//! Verifiable-Credentials side: a closed field list where every field is a
//! [`FieldCommitment`] (a hash over schema, name, salt and value digest -
//! never the value), and the root is a plain Merkle fold over the fields, so
//! selective disclosure is a sibling path, not a new proof system.
//!
//! # Domain placement
//!
//! Write authority lives on the `PoA` domain; the gate is [`ConsensusKind::PoA`]
//! and it is enforced by the registry itself, not left to callers, because a
//! rule a caller can forget is a rule that will be forgotten. Other domains
//! verify against an anchored root - that part is the cross-domain anchor
//! slice and is deliberately absent here: this module is pure state, it has
//! no block access, and pretending otherwise would wire the anchor into the
//! wrong door.
//!
//! WIRING: the identity transaction door (the executor's
//! `TransactionType::Identity` arm, the did:bud RPC resolver and the
//! signature-checking doors) is the production caller of this registry. Until
//! that slice lands, the rules are pinned by this module's tests, and the
//! per-item notes below keep naming the door where it is more specific.
//!
//! # What "verified" can honestly mean off-chain
//!
//! [`IdentityRegistry::is_credential_valid`] answers "was this credential
//! issued to a registered subject, unrevoked, and unexpired at `now`, with a
//! root that recomputes from its own fields?" It does not and cannot answer
//! "is the data true" - the chain holds commitments to claims, the claims
//! live with their holders, and an issuer's signature is verified where the
//! signature is made (the grant-side precedent:
//! [`crate::bud::grants::GrantRow::verify_revocation`], checked by the
//! transaction door that revokes).
//!
//! # Disclosure binding
//!
//! A disclosure proves one field against a root. It does not say who is
//! reading. The consent flow this system is designed for - the wallet screen
//! that shows the requester which field will open, and the rule that the
//! opened value lands only in that requester's wallet - lives in the
//! view-grant layer, which already binds grants to grantees and revokes by
//! digest. Identity supplies the field commitments that make "which one
//! field" a checkable question rather than a sentence in a consent dialog.

use crate::bns::smt;
use crate::core::address::Address;
use crate::core::chunk_map::ChunkMap;
use crate::core::hash::hash_fields_bytes;
use crate::domain::ConsensusKind;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// A [`ConsensusKind::Custom`] label that must be written exactly this way
/// before a PoA-only write is refused: the gate matches on the constant, not
/// on a string an operator can mistype into an open door.
pub(crate) const DID_METHOD_NAME: &str = "did:bud";

/// Formats the DID for an address. Lowercase hex over the 32 address bytes,
/// so a DID survives case-folding in any wallet that stores it as text.
#[must_use]
pub fn did_of(address: &Address) -> String {
    let mut out = String::with_capacity(DID_METHOD_NAME.len() + 1 + 64);
    out.push_str(DID_METHOD_NAME);
    out.push(':');
    for byte in address.as_bytes() {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    out
}

///
/// WIRING: not yet called in production; the RPC resolver that reads DIDs
/// off the wire is the consumer this is written for.
/// Parses a `did:bud:<64 hex>` string back to an address. Anything else -
/// wrong method, odd length, non-hex - is `None`, silently, because the
/// parse has no opinion to report; callers that must distinguish refusals
/// use [`IdentityError`] errors on the registry doors instead.
#[must_use]
pub fn address_of_did(did: &str) -> Option<Address> {
    let hex = did.strip_prefix(DID_METHOD_NAME)?.strip_prefix(':')?;
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut raw = [0u8; 32];
    for (i, out) in raw.iter_mut().enumerate() {
        // The len==64 guard above makes these in-bounds today, but the gate
        // (indexing-is-not-new) refuses raw indexing in release paths: a future
        // edit that drops the guard would turn this into an abort, not a None.
        let hi = hex_val(*bytes.get(i * 2)?)?;
        let lo = hex_val(*bytes.get(i * 2 + 1)?)?;
        *out = (hi << 4) | lo;
    }
    // Lowercase-only rule: an "uppercase DID" is the same key two spellings
    // away from a different registry entry, which is exactly how a DID gets
    // duplicated by copy-paste. Refuse it here rather than normalize it later.
    if did_of(&Address(raw)) == did {
        Some(Address(raw))
    } else {
        None
    }
}

/// Lowercase hex for registry keys (see [`IdentityRegistry::credentials`]
/// for why ids are stored hexed rather than as byte arrays).
fn hex32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes {
        out.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        out.push(char::from_digit(u32::from(byte & 0x0f), 16).unwrap_or('0'));
    }
    out
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// Which signature scheme a key handle speaks. Closed on purpose: a registry
/// that accepts "some key" is a registry that accepts nothing verifiable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MethodKind {
    /// An account (its Address V5 is the key handle) that speaks with its
    /// account-policy signature, checked against the account state's policy
    /// at the doors that consume signatures.
    #[serde(alias = "MlDsa87")]
    AccountPolicy,
}

/// One verification method of a DID: a 32-byte key handle, the scheme it
/// speaks, and the epoch it was revoked at, if it was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationMethod {
    pub key_id: [u8; 32],
    pub kind: MethodKind,
    pub revoked_at: Option<u64>,
}

impl VerificationMethod {
    #[must_use]
    pub fn new(key_id: [u8; 32], kind: MethodKind) -> Self {
        Self {
            key_id,
            kind,
            revoked_at: None,
        }
    }

    /// Live at `now`: a revocation takes effect at its own epoch, not after
    /// it - a key revoked at 10 is not live at 10.
    #[must_use]
    pub fn is_live_at(&self, now: u64) -> bool {
        self.revoked_at.is_none_or(|epoch| now < epoch)
    }
}

/// Per-record ceiling on verification methods: the registry root re-folds
/// every method each block, so the vector length is consensus work.
pub(crate) const MAX_IDENTITY_METHODS: usize = 32;
/// Per-record ceiling on guardians, same consensus-work argument.
const MAX_IDENTITY_GUARDIANS: usize = 32;
/// Per-credential ceiling on committed fields: `root()` re-hashes every
/// field each block through the registry fold.
const MAX_CREDENTIAL_FIELDS: usize = 64;
/// Records the registry holds. A registration into a full registry retires
/// the dead records (no guardian, no live method, no live credential naming
/// them) to make room.
pub const MAX_IDENTITY_RECORDS: usize = 65_536;

/// The DID side of the registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityRecord {
    pub subject: Address,
    pub methods: Vec<VerificationMethod>,
    /// The credential root currently asserted for this subject: the Merkle
    /// root of the credential the subject last issued itself. Absent until
    /// the first credential is issued - there is no "empty root" state a
    /// reader could mistake for "issued, then revoked".
    pub credential_root: Option<[u8; 32]>,
    /// Every credential root ever asserted here. The
    /// single `credential_root` above is the LATEST; validity accepts any
    /// root still on record, so issuing a second credential no longer
    /// silently invalidates the first.
    #[serde(default)]
    pub credential_roots: BTreeSet<[u8; 32]>,
    pub guardians: Vec<Address>,
    pub recovery_threshold: usize,
    /// Count of every credential ever issued to this subject, including
    /// re-issues of a root already on record: the per-subject ceiling counts
    /// this, so one funded subject cannot fill the global credential pool
    /// with one root under fresh timestamps.
    #[serde(default)]
    pub issued_credentials: u64,
    /// Applied guardian recoveries. The recovery digest signs over this, so
    /// an applied quorum can never be replayed to roll the DID back inside
    /// the same epoch.
    #[serde(default)]
    pub recovery_nonce: u64,
}

impl IdentityRecord {
    ///
    /// WIRING: production entry arrives with the identity transaction door.
    /// Builds and validates a record in one step: a record that fails
    /// [`IdentityRecord::validate`] is not constructible from public types
    /// without going through the registry, which runs this first.
    ///
    /// # Errors
    ///
    /// The first [`IdentityError`] found.
    pub fn new(
        subject: Address,
        methods: Vec<VerificationMethod>,
        guardians: Vec<Address>,
        recovery_threshold: usize,
    ) -> Result<Self, IdentityError> {
        let record = Self {
            subject,
            methods,
            credential_root: None,
            credential_roots: BTreeSet::new(),
            guardians,
            recovery_threshold,
            issued_credentials: 0,
            recovery_nonce: 0,
        };
        record.validate()?;
        Ok(record)
    }

    /// # Errors
    ///
    /// First structural violation found.
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.subject == Address::zero() {
            return Err(IdentityError::BadApproval(
                "identity subject address cannot be zero".into(),
            ));
        }
        if self.methods.is_empty() {
            return Err(IdentityError::NoMethods {
                did: did_of(&self.subject),
            });
        }
        if self.methods.len() > MAX_IDENTITY_METHODS {
            return Err(IdentityError::TooMany {
                did: did_of(&self.subject),
                what: "verification methods",
                max: MAX_IDENTITY_METHODS,
            });
        }
        if self.guardians.len() > MAX_IDENTITY_GUARDIANS {
            return Err(IdentityError::TooMany {
                did: did_of(&self.subject),
                what: "guardians",
                max: MAX_IDENTITY_GUARDIANS,
            });
        }
        for (i, method) in self.methods.iter().enumerate() {
            if method.key_id == [0u8; 32] {
                return Err(IdentityError::BadApproval(
                    "verification method key handle cannot be all-zero".to_string(),
                ));
            }
            if self
                .methods
                .iter()
                .take(i)
                .any(|m| m.key_id == method.key_id)
            {
                return Err(IdentityError::DuplicateKeyId {
                    did: did_of(&self.subject),
                });
            }
        }
        for (i, guardian) in self.guardians.iter().enumerate() {
            if *guardian == Address::zero() {
                return Err(IdentityError::BadApproval(
                    "guardian address cannot be zero".into(),
                ));
            }
            if guardian == &self.subject {
                return Err(IdentityError::SubjectIsOwnGuardian {
                    did: did_of(&self.subject),
                });
            }
            if self.guardians.iter().take(i).any(|known| known == guardian) {
                return Err(IdentityError::DuplicateGuardian {
                    did: did_of(&self.subject),
                });
            }
        }
        if self.guardians.is_empty() {
            if self.recovery_threshold != 0 {
                return Err(IdentityError::ThresholdWithoutGuardians {
                    did: did_of(&self.subject),
                });
            }
        } else if self.recovery_threshold == 0 || self.recovery_threshold > self.guardians.len() {
            return Err(IdentityError::UnreachableQuorum {
                did: did_of(&self.subject),
                threshold: self.recovery_threshold,
                guardians: self.guardians.len(),
            });
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn live_method(&self, key_id: &[u8; 32], now: u64) -> Option<&VerificationMethod> {
        self.methods
            .iter()
            .find(|m| &m.key_id == key_id && m.is_live_at(now))
    }
}

/// A committed field: the only unit a credential discloses. The name is
/// public (the consent screen shows exactly these), the value is not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldCommitment {
    pub name: String,
    pub commitment: [u8; 32],
}

/// The commitment a field carries: `H(domain | schema | name | salt | value digest)`.
///
/// The salt is what makes this a commitment rather than a hash of a
/// low-entropy fact: a birth date hashed alone is a guessable dictionary,
/// and the chain must not be a place where "did this subject have
/// credential X" is answerable by trying every date. The value enters as a
/// digest so the preimage of the value itself never has to.
#[must_use]
pub fn field_commitment(
    schema: &str,
    name: &str,
    salt: &[u8; 32],
    value_digest: &[u8; 32],
) -> [u8; 32] {
    hash_fields_bytes(&[
        b"bud-vc-v1-field",
        schema.as_bytes(),
        name.as_bytes(),
        salt,
        value_digest,
    ])
}

/// Node-pair hash of the disclosure tree. Order matters and is baked into
/// the domain tag: the same fields in another order are another root, which
/// is what lets the read-back check refuse a reordered credential.
#[must_use]
fn field_pair_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[b"bud-vc-v1-node", left, right])
}

/// Promotion of an unpaired tail under its own tag, so it can never equal a pair hash.
#[must_use]
fn field_promote_hash(node: &[u8; 32]) -> [u8; 32] {
    hash_fields_bytes(&[b"bud-vc-v1-promote", node])
}

/// The Verifiable-Credential side: issuer, subject, schema, and the closed
/// field list. Values are not here; they cannot be, by construction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialCommitment {
    pub issuer: Address,
    pub subject: Address,
    pub schema: String,
    pub fields: Vec<FieldCommitment>,
    pub issued_at: u64,
    pub expires_at: Option<u64>,
}

impl CredentialCommitment {
    /// # Errors
    ///
    /// [`IdentityError::BadSchema`] for an empty/oversized schema label or a
    /// field name that is empty; [`IdentityError::NoFields`] for a credential
    /// committing to nothing (a root over an empty list is a constant, and a
    /// constant root means every such credential "matches" every other).
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.issuer == Address::zero() || self.subject == Address::zero() {
            return Err(IdentityError::BadApproval(
                "credential issuer and subject addresses cannot be zero".into(),
            ));
        }
        if self.fields.len() > MAX_CREDENTIAL_FIELDS {
            return Err(IdentityError::TooMany {
                did: did_of(&self.subject),
                what: "credential fields",
                max: MAX_CREDENTIAL_FIELDS,
            });
        }
        if self.schema.is_empty() || self.schema.len() > 64 || self.fields.is_empty() {
            if self.fields.is_empty() {
                return Err(IdentityError::NoFields);
            }
            return Err(IdentityError::BadSchema {
                schema: self.schema.clone(),
            });
        }
        for (i, field) in self.fields.iter().enumerate() {
            if field.name.is_empty() || field.name.len() > 64 {
                return Err(IdentityError::BadSchema {
                    schema: format!("field name `{}`", field.name),
                });
            }
            // `take(i)` instead of `[..i]`: `i` comes from the enumerate so
            // the range is in bounds today, but the indexing gate is right
            // that a future edit to the loop would turn this into an abort;
            // the iterator form cannot go out of range at all.
            if self.fields.iter().take(i).any(|f| f.name == field.name) {
                return Err(IdentityError::DuplicateField {
                    name: field.name.clone(),
                });
            }
        }
        Ok(())
    }

    /// The Merkle fold over the field commitments in order; an odd node at
    /// any level is paired with itself (the chain's own convention for
    /// binary folds: no leaf gets a special "I am alone" hash, so the proof
    /// walk needs no exceptions).
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        merkle_root(&self.field_leaves())
    }

    /// The leaves in document order - the exact sequence the disclosure
    /// tree is folded from, public so a wallet and a node build paths from
    /// the same list without conversing.
    #[must_use]
    pub fn field_leaves(&self) -> Vec<[u8; 32]> {
        self.fields.iter().map(|f| f.commitment).collect()
    }

    #[must_use]
    pub fn is_live_at(&self, now: u64) -> bool {
        self.issued_at <= now && self.expires_at.is_none_or(|exp| now < exp)
    }
}

/// A disclosure: one field's sibling path, positional. The positions come
/// with the proof, and the verifier re-walks them; there is no "trust me,
/// it was leaf 3" anywhere in the format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisclosureProof {
    pub leaf_index: usize,
    pub leaf_count: usize,
    pub siblings: Vec<[u8; 32]>,
}

/// Builds the proof for `leaf_index`.
#[must_use]
pub fn disclosure_proof(leaves: &[[u8; 32]], leaf_index: usize) -> Option<DisclosureProof> {
    if leaves.is_empty() || leaf_index >= leaves.len() {
        return None;
    }
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    let mut index = leaf_index;
    let mut siblings = Vec::new();
    while level.len() > 1 {
        let own = level.get(index).copied()?;
        // An odd last node has no partner. It is promoted under its own tag,
        // so a list and the same list with its tail repeated never share a root.
        if index.is_multiple_of(2) {
            if let Some(sibling) = level.get(index + 1).copied() {
                siblings.push(sibling);
            }
        } else {
            siblings.push(level.get(index - 1).copied().unwrap_or(own));
        }
        level = next_level(&level);
        index /= 2;
    }
    Some(DisclosureProof {
        leaf_index,
        leaf_count: leaves.len(),
        siblings,
    })
}

/// Recomputes the leaf from the disclosure material and walks it to a root.
///
/// True only if that root is the expected one; every failure mode (wrong
/// salt, wrong value digest, wrong name, tampered path) lands in `false`,
/// never in a panic or a "looks close enough".
#[must_use]
pub fn verify_disclosure(
    root: &[u8; 32],
    schema: &str,
    name: &str,
    salt: &[u8; 32],
    value_digest: &[u8; 32],
    proof: &DisclosureProof,
) -> bool {
    let mut level = proof.leaf_count;
    let mut index = proof.leaf_index;
    if level == 0 || index >= level {
        return false;
    }
    let mut current = field_commitment(schema, name, salt, value_digest);
    let mut siblings = proof.siblings.iter();
    while level > 1 {
        if index.is_multiple_of(2) && index + 1 == level {
            current = field_promote_hash(&current);
        } else {
            let Some(sibling) = siblings.next() else {
                return false;
            };
            current = if index.is_multiple_of(2) {
                field_pair_hash(&current, sibling)
            } else {
                field_pair_hash(sibling, &current)
            };
        }
        level = level.div_ceil(2);
        index /= 2;
    }
    siblings.next().is_none() && &current == root
}

fn next_level(level: &[[u8; 32]]) -> Vec<[u8; 32]> {
    crate::consensus::merkle_tree::merkle_parent_layer(level, field_pair_hash, field_promote_hash)
}

#[must_use]
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    crate::consensus::merkle_tree::merkle_root(leaves, field_pair_hash, field_promote_hash)
}

/// The registry. Pure state: it never touches a clock or a block. Every
/// method takes `now` and a `domain`, and the refusal rules are here rather
/// than at the doors, so any future caller inherits them by construction.
///
/// The rows are not walked to answer anything: a credential is issued against
/// the ones of its issuer and the ones that ended, and the root follows each
/// write in a sparse tree.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(from = "StoredIdentities")]
pub struct IdentityRegistry {
    records: ChunkMap<Address, IdentityRecord>,
    /// Credential id = H(root | issuer | `issued_at`): two credentials with
    /// the same fields at different times are different credentials, and
    /// neither can shadow the other's revocation.
    /// Hex-keyed on purpose: a `[u8; 32]` map key serializes as an array,
    /// and the snapshot is JSON - a populated registry would fail at
    /// write time, not at compile time. The id bytes stay the public handle;
    /// the encoding is this type's business. The same reasoning is the
    /// `Address` newtype's manual `Serialize`.
    credentials: ChunkMap<String, CredentialCommitment>,
    revoked: ChunkMap<String, ()>,
    retired: ChunkMap<Address, ()>,
    /// Accounts on other chains bound to hub addresses.
    bindings: crate::registry::account_binding::AccountBindings,
    /// What the rows above say, kept as they are written and made again from
    /// them when the registry is read back.
    index: IdentityIndex,
}

/// The rows of [`IdentityRegistry`] by what is asked of them.
#[derive(Debug, Clone, Default)]
struct IdentityIndex {
    /// The credentials in the pool by the epoch they expire at.
    by_expiry: ChunkMap<(u64, String), ()>,
    /// The credentials in the pool by their issuer.
    by_issuer: ChunkMap<(Address, String), ()>,
    /// The credentials in the pool that are revoked.
    revoked: ChunkMap<String, ()>,
    /// One leaf per record, credential, revocation and retired subject.
    tree: smt::Tree,
}

/// The stored form of the registry.
#[derive(Deserialize)]
struct StoredIdentities {
    records: ChunkMap<Address, IdentityRecord>,
    credentials: ChunkMap<String, CredentialCommitment>,
    revoked: BTreeSet<String>,
    #[serde(default)]
    retired: BTreeSet<Address>,
    #[serde(default)]
    bindings: crate::registry::account_binding::AccountBindings,
}

impl From<StoredIdentities> for IdentityRegistry {
    fn from(stored: StoredIdentities) -> Self {
        let mut registry = Self {
            bindings: stored.bindings,
            ..Self::default()
        };
        for (subject, record) in stored.records.iter() {
            registry.put_record(*subject, record.clone());
        }
        for (id, credential) in stored.credentials.iter() {
            registry.put_credential(id.clone(), credential.clone());
        }
        for id in stored.revoked {
            registry.mark_revoked(id);
        }
        for subject in stored.retired {
            registry.retire(subject);
        }
        registry
    }
}

impl Serialize for IdentityRegistry {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct as _;
        let bound = !self.bindings.is_empty();
        let fields = 4 + usize::from(bound);
        let mut stored = serializer.serialize_struct("IdentityRegistry", fields)?;
        stored.serialize_field("records", &self.records)?;
        stored.serialize_field("credentials", &self.credentials)?;
        stored.serialize_field("revoked", &self.revoked.keys().collect::<Vec<_>>())?;
        stored.serialize_field("retired", &self.retired.keys().collect::<Vec<_>>())?;
        if bound {
            stored.serialize_field("bindings", &self.bindings)?;
        } else {
            stored.skip_field("bindings")?;
        }
        stored.end()
    }
}

impl PartialEq for IdentityRegistry {
    fn eq(&self, other: &Self) -> bool {
        self.records == other.records
            && self.credentials == other.credentials
            && self.revoked == other.revoked
            && self.retired == other.retired
            && self.bindings == other.bindings
    }
}

impl Eq for IdentityRegistry {}

/// The place of a row in the tree of rows.
fn row_place(kind: &[u8], key: &[u8]) -> [u8; 32] {
    hash_fields_bytes(&[b"bud-identity-row", kind, key])
}

/// What the tree holds for a row that says no more than its key.
fn bare_row() -> [u8; 32] {
    hash_fields_bytes(&[b"bud-identity-bare-row"])
}

/// Every field of a record that decides anything.
fn record_row(record: &IdentityRecord) -> [u8; 32] {
    let mut methods = hash_fields_bytes(&[
        b"bud-identity-methods",
        &(record.methods.len() as u64).to_le_bytes(),
    ]);
    for method in &record.methods {
        let kind_tag: u8 = match method.kind {
            MethodKind::AccountPolicy => 1,
        };
        let present: u8 = u8::from(method.revoked_at.is_some());
        let revoked = method.revoked_at.unwrap_or(u64::MAX).to_le_bytes();
        methods = hash_fields_bytes(&[&methods, &[kind_tag, present], &method.key_id, &revoked]);
    }
    let credential_root = match record.credential_root {
        Some(r) => hash_fields_bytes(&[b"some-root", &r]),
        None => hash_fields_bytes(&[b"none-root"]),
    };
    let mut guardians = hash_fields_bytes(&[
        b"bud-identity-guardians",
        (record.recovery_threshold as u64).to_le_bytes().as_slice(),
        &(record.guardians.len() as u64).to_le_bytes(),
    ]);
    for guardian in &record.guardians {
        guardians = hash_fields_bytes(&[&guardians, guardian.as_bytes()]);
    }
    // The live root set decides `is_credential_valid` just as the latest-only
    // root above does, so it is folded in too: a node that serves a record
    // with a root silently dropped would otherwise keep a state root that
    // still verifies (`BTreeSet` order).
    let mut roots_input = Vec::with_capacity(record.credential_roots.len() * 32);
    for root in &record.credential_roots {
        roots_input.extend_from_slice(root);
    }
    let credential_roots = hash_fields_bytes(&[
        b"bud-identity-credential-roots",
        &(record.credential_roots.len() as u64).to_le_bytes(),
        roots_input.as_slice(),
    ]);
    hash_fields_bytes(&[
        b"bud-identity-record",
        record.subject.as_bytes(),
        &methods,
        &credential_root,
        &credential_roots,
        &guardians,
        &record.issued_credentials.to_le_bytes(),
        &record.recovery_nonce.to_le_bytes(),
    ])
}

/// Every field of a credential the validity check decides on. The id folds
/// root, issuer and `issued_at` only, yet validity reads the subject, the
/// schema and the expiry: the root and the decision must not disagree.
fn credential_row(credential: &CredentialCommitment) -> [u8; 32] {
    hash_fields_bytes(&[
        b"bud-identity-credential",
        credential.issuer.as_bytes(),
        credential.subject.as_bytes(),
        credential.schema.as_bytes(),
        &credential.root(),
        &credential.issued_at.to_le_bytes(),
        &[u8::from(credential.expires_at.is_some())],
        &credential.expires_at.unwrap_or(u64::MAX).to_le_bytes(),
    ])
}

/// Enforces the domain boundary shared by registry operations and the
/// transaction door. Recovery verifies approvals and mutates the registry
/// through a separate helper, so it must pass this same gate before doing
/// any operation-specific work.
fn require_poa_domain(domain: &ConsensusKind) -> Result<(), IdentityError> {
    if !matches!(domain, ConsensusKind::PoA) {
        return Err(IdentityError::NotPoaDomain {
            domain: format!("{domain:?}"),
        });
    }
    Ok(())
}

impl IdentityRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn put_record(&mut self, subject: Address, record: IdentityRecord) {
        let place = row_place(b"record", subject.as_bytes());
        self.index.tree.insert(place, record_row(&record));
        self.records.insert(subject, record);
    }

    /// Close a record for good: its subject never registers again.
    fn retire(&mut self, subject: Address) {
        self.records.remove(&subject);
        let tree = &mut self.index.tree;
        tree.remove(&row_place(b"record", subject.as_bytes()));
        tree.insert(row_place(b"retired", subject.as_bytes()), bare_row());
        self.retired.insert(subject, ());
    }

    fn put_credential(&mut self, id: String, credential: CredentialCommitment) {
        let index = &mut self.index;
        let place = row_place(b"credential", id.as_bytes());
        index.tree.insert(place, credential_row(&credential));
        if let Some(expiry) = credential.expires_at {
            index.by_expiry.insert((expiry, id.clone()), ());
        }
        index.by_issuer.insert((credential.issuer, id.clone()), ());
        if self.revoked.contains_key(&id) {
            index.revoked.insert(id.clone(), ());
        }
        self.credentials.insert(id, credential);
    }

    fn drop_credential(&mut self, id: &str) {
        let Some(credential) = self.credentials.remove(id) else {
            return;
        };
        let index = &mut self.index;
        index.tree.remove(&row_place(b"credential", id.as_bytes()));
        if let Some(expiry) = credential.expires_at {
            index.by_expiry.remove(&(expiry, id.to_string()));
        }
        index.by_issuer.remove(&(credential.issuer, id.to_string()));
        index.revoked.remove(id);
    }

    fn mark_revoked(&mut self, id: String) {
        let place = row_place(b"revoked", id.as_bytes());
        self.index.tree.insert(place, bare_row());
        if self.credentials.contains_key(&id) {
            self.index.revoked.insert(id.clone(), ());
        }
        self.revoked.insert(id, ());
    }

    /// The credentials in the pool past their expiry at `now`.
    fn expired(&self, now: u64) -> impl Iterator<Item = &String> {
        let rows = self.index.by_expiry.iter_from(&(0, String::new()));
        rows.map(|(row, ())| row)
            .take_while(move |(expiry, _)| *expiry <= now)
            .map(|(_, id)| id)
    }

    #[must_use]
    pub fn record_count(&self) -> usize {
        self.records.len()
    }

    #[must_use]
    pub fn credential_count(&self) -> usize {
        self.credentials.len()
    }

    #[must_use]
    pub fn revoked_count(&self) -> usize {
        self.revoked.len()
    }

    #[must_use]
    pub fn record(&self, subject: &Address) -> Option<&IdentityRecord> {
        self.records.get(subject)
    }

    /// Whether `account` is a live verification method of `subject` in epoch
    /// `now`.
    pub(super) fn speaks_for(&self, subject: &Address, account: &Address, now: u64) -> bool {
        self.record(subject).is_some_and(|record| {
            record
                .methods
                .iter()
                .any(|m| m.key_id == *account.as_bytes() && m.is_live_at(now))
        })
    }

    /// Whether a transaction `sender` signed acts for the DID `issuer`: an
    /// account that is a live method of its record, or the DID's own address
    /// while no recovery has replaced its keys. A recovery revokes the lost
    /// key everywhere: it must not keep issuing and revoking in the name of
    /// the DID it lost, and the key that replaced it must be able to.
    fn acts_for(&self, issuer: &Address, sender: &Address, now: u64) -> bool {
        if self.speaks_for(issuer, sender, now) {
            return true;
        }
        issuer == sender
            && self.record(issuer).is_none_or(|record| {
                record.recovery_nonce == 0
                    && !record
                        .methods
                        .iter()
                        .any(|m| m.key_id == *sender.as_bytes())
            })
    }

    /// The subjects that hold a record, in address order.
    pub fn subjects(&self) -> impl Iterator<Item = &Address> {
        self.records.keys()
    }

    /// The credentials an issuance at `now` prunes from the pool: the
    /// revoked ones and the ones past their expiry, as their hex ids. A
    /// pruned credential can no longer be revoked, so the issue door's
    /// caller closes their deposit rows.
    #[must_use]
    pub fn prunable_credential_ids(&self, now: u64) -> Vec<String> {
        let ended: BTreeSet<&String> = self.index.revoked.keys().chain(self.expired(now)).collect();
        ended.into_iter().cloned().collect()
    }

    #[must_use]
    pub fn credential(&self, id: &[u8; 32]) -> Option<&CredentialCommitment> {
        self.credentials.get(hex32(id).as_str())
    }

    /// Every credential the pool still holds, the revoked ones included.
    #[cfg(test)]
    pub(crate) fn credentials(&self) -> impl Iterator<Item = &CredentialCommitment> {
        self.credentials.values()
    }

    #[must_use]
    pub fn is_revoked(&self, id: &[u8; 32]) -> bool {
        self.revoked.contains_key(hex32(id).as_str())
    }

    /// The accounts bound to hub addresses.
    #[must_use]
    pub fn account_bindings(&self) -> &crate::registry::account_binding::AccountBindings {
        &self.bindings
    }

    /// The registry's mutation door. A non-PoA `domain` refuses anything
    /// before any state is read or validated: the write-authority rule does
    /// not leak even the shape of "would have been accepted". The transaction
    /// recovery path also checks this domain before entering its signature-
    /// verified low-level mutation helper.
    ///
    /// # Errors
    ///
    /// [`IdentityError::NotPoaDomain`] plus whatever the operation itself
    /// fails on.
    pub fn apply(
        &mut self,
        domain: &ConsensusKind,
        op: IdentityOp,
        now: u64,
    ) -> Result<(), IdentityError> {
        require_poa_domain(domain)?;
        match op {
            IdentityOp::Register { record } => self.register(record, now),
            IdentityOp::Issue { credential } => self.issue(credential, now),
            IdentityOp::Revoke { credential } => self.revoke(credential, now),
            IdentityOp::Recover { .. } => Err(IdentityError::BadApproval(
                "recover: unsigned IdentityOp::Recover is refused; use authorize_recovery_in"
                    .to_string(),
            )),
        }
    }

    fn register(&mut self, record: IdentityRecord, now: u64) -> Result<(), IdentityError> {
        record.validate()?;
        if record.credential_root.is_some() || !record.credential_roots.is_empty() {
            return Err(IdentityError::RootMismatch {
                did: did_of(&record.subject),
            });
        }
        // The two counters live outside the hand-built signing preimage, so
        // a relay could rewrite them on a signed registration. A fresh
        // record has spent nothing: anything else is a tampered payload and
        // would brick the DID (u64::MAX counters refuse every later issue
        // and never spend a recovery quorum).
        if record.issued_credentials != 0 || record.recovery_nonce != 0 {
            return Err(IdentityError::BadApproval(format!(
                "register: a fresh record carries no spent counters ({}, {})",
                record.issued_credentials, record.recovery_nonce
            )));
        }
        let subject = record.subject;
        if self.records.contains_key(&subject) || self.retired.contains_key(&subject) {
            return Err(IdentityError::AlreadyExists {
                did: did_of(&subject),
            });
        }
        let reclaimable: Vec<Address> = if self.records.len() >= MAX_IDENTITY_RECORDS {
            // The accounts a live credential still names, in one pass over
            // the credentials. Asking the credentials once per record was
            // MAX_IDENTITY_RECORDS x 262,144 steps inside a single
            // registration, on exactly the path a full registry takes.
            let named: BTreeSet<&Address> = self
                .credentials
                .iter()
                .filter(|(cid, cred)| {
                    !self.revoked.contains_key(cid.as_str()) && cred.is_live_at(now)
                })
                .flat_map(|(_, cred)| [&cred.subject, &cred.issuer])
                .collect();
            self.records
                .iter()
                .filter(|(addr, rec)| {
                    rec.guardians.is_empty()
                        && rec.methods.iter().all(|m| !m.is_live_at(now))
                        && !named.contains(addr)
                })
                .map(|(addr, _)| *addr)
                .collect()
        } else {
            Vec::new()
        };
        if self.records.len().saturating_sub(reclaimable.len()) >= MAX_IDENTITY_RECORDS {
            return Err(IdentityError::BadApproval(format!(
                "identity registry reached {MAX_IDENTITY_RECORDS} records"
            )));
        }
        for dead in reclaimable {
            self.retire(dead);
        }
        self.put_record(subject, record);
        Ok(())
    }

    fn issue(&mut self, credential: CredentialCommitment, now: u64) -> Result<(), IdentityError> {
        credential.validate()?;
        if credential.issued_at > now {
            return Err(IdentityError::FromTheFuture {
                issued_at: credential.issued_at,
                now,
            });
        }
        if let Some(expiry) = credential.expires_at {
            if expiry <= credential.issued_at {
                return Err(IdentityError::ExpiredAtIssuance {
                    issued_at: credential.issued_at,
                    expiry,
                });
            }
        }
        let subject = credential.subject;
        let issuer = credential.issuer;
        let id = credential_id(&credential);
        let id_hex = hex32(&id);
        let root = credential.root();
        let ended = self.prunable_credential_ids(now);
        {
            if !self.records.contains_key(&subject) {
                return Err(IdentityError::UnknownSubject {
                    did: did_of(&subject),
                });
            }
            // The issuer must be a REGISTERED DID - or
            // the subject themself (self-issuance). The old check also let
            // "any key_id on the SUBJECT's record" vouch for the issuer,
            // which an unregistered issuer could pass.
            let issuer_known = self.records.contains_key(&issuer) || issuer == subject;
            if !issuer_known {
                return Err(IdentityError::UnknownSubject {
                    did: did_of(&issuer),
                });
            }
            if self.credentials.contains_key(id_hex.as_str())
                || self.revoked.contains_key(id_hex.as_str())
            {
                return Err(IdentityError::AlreadyIssued {
                    did: did_of(&subject),
                });
            }
            // What ended gives its place back below.
            const MAX_IDENTITY_CREDENTIALS: usize = 262_144;
            const MAX_CREDENTIALS_PER_SUBJECT: usize = 256;
            let live_credentials = self.credentials.len() - ended.len();
            if live_credentials >= MAX_IDENTITY_CREDENTIALS {
                return Err(IdentityError::BadApproval(format!(
                    "identity registry reached {MAX_IDENTITY_CREDENTIALS} credentials"
                )));
            }
            let of_issuer = self.index.by_issuer.iter_from(&(issuer, String::new()));
            let issuer_live = of_issuer
                .take_while(|((by, _), ())| *by == issuer)
                .filter(|((_, id), ())| ended.binary_search(id).is_err())
                .count();
            if issuer_live >= MAX_CREDENTIALS_PER_SUBJECT {
                return Err(IdentityError::BadApproval(format!(
                    "issuer reached {MAX_CREDENTIALS_PER_SUBJECT} live credentials"
                )));
            }
            if let Some(record) = self.records.get(&subject) {
                if !record.credential_roots.contains(&root)
                    && record.credential_roots.len() >= MAX_CREDENTIALS_PER_SUBJECT
                {
                    return Err(IdentityError::BadApproval(format!(
                        "subject reached {MAX_CREDENTIALS_PER_SUBJECT} credential roots"
                    )));
                }
                // The root-set cap above counts distinct roots only; this
                // counts every issue, so re-issuing one root under fresh
                // timestamps cannot fill the global pool from one subject.
                if record.issued_credentials >= MAX_CREDENTIALS_PER_SUBJECT as u64 {
                    return Err(IdentityError::BadApproval(format!(
                        "subject reached {MAX_CREDENTIALS_PER_SUBJECT} issued credentials"
                    )));
                }
            }
        }
        for id in &ended {
            self.drop_credential(id);
        }
        self.put_credential(id_hex, credential);
        if let Some(mut record) = self.records.get(&subject).cloned() {
            record.issued_credentials = record.issued_credentials.saturating_add(1);
            record.credential_root = Some(root);
            // The root joins the record's live set
            // instead of replacing it - issuing a second credential no
            // longer silently invalidates the first.
            record.credential_roots.insert(root);
            self.put_record(subject, record);
        }
        Ok(())
    }

    fn revoke(&mut self, credential: CredentialCommitment, _now: u64) -> Result<(), IdentityError> {
        let id = hex32(&credential_id(&credential));
        if self.revoked.contains_key(&id) {
            return Err(IdentityError::AlreadyRevoked);
        }
        if !self.credentials.contains_key(&id) {
            return Err(IdentityError::UnknownCredential);
        }
        self.mark_revoked(id);
        Ok(())
    }

    /// Guardian recovery: a quorum of guardians rotates the DID to a new key
    /// and revokes every method older than `now`. The approvals are checked
    /// as *set membership and count* here - signature verification belongs
    /// to the transaction door that calls this (`verify_ml_dsa_87_signature`
    /// over a recovery digest), so this layer stays testable without key
    /// material.
    ///
    /// # Errors
    ///
    /// Quorum shortfalls, unknown DIDs, all-zero replacement keys, exceeding
    /// [`MAX_IDENTITY_METHODS`], and the new key colliding with any live or
    /// previously revoked method on the record.
    pub(crate) fn guardian_recovery(
        &mut self,
        subject: Address,
        new_key: [u8; 32],
        approvals: &[Address],
        now: u64,
    ) -> Result<(), IdentityError> {
        if new_key == [0u8; 32] {
            return Err(IdentityError::BadApproval(
                "recover: replacement key handle cannot be all-zero".to_string(),
            ));
        }
        let did = did_of(&subject);
        let mut record = self
            .records
            .get(&subject)
            .cloned()
            .ok_or_else(|| IdentityError::UnknownSubject { did: did.clone() })?;
        if record.guardians.is_empty() {
            return Err(IdentityError::NoGuardians { did });
        }
        let mut counted: Vec<Address> = Vec::new();
        for approval in approvals {
            if record.guardians.contains(approval) && !counted.contains(approval) {
                counted.push(*approval);
            }
        }
        if counted.len() < record.recovery_threshold {
            return Err(IdentityError::QuorumShort {
                did,
                need: record.recovery_threshold,
                got: counted.len(),
            });
        }
        if record.methods.iter().any(|m| m.key_id == new_key) {
            return Err(IdentityError::DuplicateKeyId { did });
        }
        if record.methods.len() >= MAX_IDENTITY_METHODS {
            return Err(IdentityError::TooMany {
                did,
                what: "verification methods",
                max: MAX_IDENTITY_METHODS,
            });
        }
        let next_recovery_nonce = record
            .recovery_nonce
            .checked_add(1)
            .ok_or_else(|| IdentityError::RecoveryNonceExhausted { did: did.clone() })?;
        for method in &mut record.methods {
            if method.revoked_at.is_none() {
                method.revoked_at = Some(now);
            }
        }
        record
            .methods
            .push(VerificationMethod::new(new_key, MethodKind::AccountPolicy));
        // The applied quorum is spent: the next recovery digest signs over
        // the incremented nonce, so these approvals can never run again.
        record.recovery_nonce = next_recovery_nonce;
        self.put_record(subject, record);
        Ok(())
    }

    /// The recovery nonce the next guardian quorum must sign over.
    #[must_use]
    pub(crate) fn recovery_nonce_of(&self, subject: &Address) -> u64 {
        self.records
            .get(subject)
            .map_or(0, |record| record.recovery_nonce)
    }

    /// Whether the registry carries any state at all. The account root uses
    /// this to decide whether to fold [`IdentityRegistry::root`] at all -
    /// "no identity state yet" and "identity state that hashes to zeros"
    /// must not become the same anchor the day a real registry appears.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
            && self.credentials.is_empty()
            && self.revoked.is_empty()
            && self.retired.is_empty()
            && self.bindings.is_empty()
    }

    /// Whether every record is of the subject it is filed under.
    pub(crate) fn subjects_agree(&self) -> bool {
        self.records
            .iter()
            .all(|(subject, record)| record.subject == *subject)
    }

    /// The deterministic root of the whole registry: a sparse tree with a leaf
    /// for every record (subject, methods with their revocation epochs,
    /// credential roots), every credential in the pool, every revocation and
    /// every retired subject, beside their counts. The tree depends on the rows
    /// alone, so two honest nodes with equal state compute equal roots without
    /// coordinating anything.
    ///
    /// The revocation set is inside on purpose: it is the `note_registry`
    /// lesson stated at the root level - a peer that drops revocations from
    /// what it serves would otherwise keep a state root that verifies.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let none = 0u64.to_le_bytes();
        // A registry without a row keeps the root it had as one long fold,
        // the one the genesis states carry.
        if self.is_empty() {
            let records = hash_fields_bytes(&[b"bud-identity-root-v3", &none]);
            let credentials = hash_fields_bytes(&[&records, b"cred-count", &none]);
            return hash_fields_bytes(&[&credentials, b"revoked-count", &none]);
        }
        let bindings = if self.bindings.is_empty() {
            Vec::new()
        } else {
            self.bindings.root().to_vec()
        };
        hash_fields_bytes(&[
            b"bud-identity-root-v4",
            &(self.records.len() as u64).to_le_bytes(),
            &(self.credentials.len() as u64).to_le_bytes(),
            &(self.revoked.len() as u64).to_le_bytes(),
            &(self.retired.len() as u64).to_le_bytes(),
            &self.index.tree.root(),
            &bindings,
        ])
    }

    /// The honest validity question, spelled out in parts so a caller can
    /// report *which* part failed instead of a bare "invalid".
    ///
    /// # Errors
    ///
    /// First violation found among: unknown credential, revoked, expired or
    /// not yet issued at `now`, subject unregistered, root mismatch against
    /// the credential's own fields.
    pub fn is_credential_valid(&self, id: &[u8; 32], now: u64) -> Result<(), IdentityError> {
        if self.is_revoked(id) {
            return Err(IdentityError::AlreadyRevoked);
        }
        let credential = self
            .credential(id)
            .ok_or(IdentityError::UnknownCredential)?;
        if !credential.is_live_at(now) {
            return Err(IdentityError::NotLive {
                issued_at: credential.issued_at,
                expiry: credential.expires_at,
                now,
            });
        }
        let record =
            self.record(&credential.subject)
                .ok_or_else(|| IdentityError::UnknownSubject {
                    did: did_of(&credential.subject),
                })?;
        // Any root still on record is valid - the
        // latest-only comparison invalidated every earlier credential the
        // moment a second one landed.
        if record.credential_root != Some(credential.root())
            && !record.credential_roots.contains(&credential.root())
        {
            return Err(IdentityError::RootMismatch {
                did: did_of(&credential.subject),
            });
        }
        Ok(())
    }
}

/// `H(root | issuer | issued_at)` - see `IdentityRegistry::issue` (private) for why
/// the time is inside the id.
#[must_use]
pub fn credential_id(credential: &CredentialCommitment) -> [u8; 32] {
    hash_fields_bytes(&[
        b"bud-vc-v1-id",
        &credential.root(),
        credential.issuer.as_bytes(),
        &credential.issued_at.to_le_bytes(),
    ])
}

/// The digest a credential's issuance signature is made over. Exactly like
/// the grant layer's `grant_issue_digest`: the signed material names the
/// object it authenticates, so a signature cannot be moved between a
/// different subject, a different root, a different chain, or a different
/// time. The root inside is the credential's own recomputed root - the
/// signer commits to "these fields, this order", not to a claimed hash.
#[must_use]
#[cfg(test)]
pub fn credential_issue_digest(credential: &CredentialCommitment, chain_id: u64) -> [u8; 32] {
    hash_fields_bytes(&[
        b"bud-identity-issue-v1",
        credential.issuer.as_bytes(),
        credential.subject.as_bytes(),
        credential.schema.as_bytes(),
        &credential.root(),
        &credential.issued_at.to_le_bytes(),
        &credential.expires_at.unwrap_or(u64::MAX).to_le_bytes(),
        &chain_id.to_le_bytes(),
    ])
}

/// The digest a revocation is signed over. Names the credential id (which
/// names the root, issuer and time: see [`credential_id`]) and the revoking
/// issuer, so a revocation cannot be replayed against another credential or
/// attributed to another issuer by accident.
#[must_use]
#[cfg(test)]
pub fn credential_revoke_digest(
    credential: &CredentialCommitment,
    issuer: &Address,
    chain_id: u64,
) -> [u8; 32] {
    hash_fields_bytes(&[
        b"bud-identity-revoke-v1",
        &credential_id(credential),
        issuer.as_bytes(),
        &chain_id.to_le_bytes(),
    ])
}

/// The digest a guardian's recovery approval is signed over. Carries the
/// DID being rotated, the new key, the epoch it takes effect at (a quorum
/// gathered at 20 must not be replayable at 21 against different methods),
/// and the chain. The registry counts quorums (`IdentityRegistry::guardian_recovery`);
/// the transaction door verifies this digest's signatures before calling in.
#[must_use]
pub fn recovery_digest(
    subject: &Address,
    new_key: &[u8; 32],
    epoch: u64,
    chain_id: u64,
    recovery_nonce: u64,
) -> [u8; 32] {
    hash_fields_bytes(&[
        b"bud-identity-recovery-v2",
        subject.as_bytes(),
        new_key,
        &epoch.to_le_bytes(),
        &chain_id.to_le_bytes(),
        &recovery_nonce.to_le_bytes(),
    ])
}

///
/// WIRING: the identity transaction door (full-cycle slice) is the
/// caller; the rules are unit-tested here exactly as it will use them.
/// The exact payload the identity transaction door will carry, and the
/// authorization rules beside it. Defined in the registry - not in
/// `core::transaction` - so the executor's future single arm is `match`
/// over this type and nothing else: the shape and its semantics cannot
/// drift, and the door's work stays one screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdentityTx {
    /// Register the sender's own DID document.
    Register { record: IdentityRecord },
    /// Issue a credential commitment to a registered subject.
    ///
    /// Unless the subject IS the issuer, the subject
    /// must consent - a signature by one of the subject's live methods over
    /// the issue-consent digest. Issuing to somebody else used to need only
    /// "sender == issuer", so any registered DID could plant credentials in
    /// (and overwrite the credential root of) any record.
    Issue {
        credential: CredentialCommitment,
        consent: Option<SubjectConsent>,
    },
    /// Revoke a credential the sender issued.
    Revoke { credential: CredentialCommitment },
    /// Rotate the DID to a new key on a guardian quorum.
    Recover {
        subject: Address,
        new_key: [u8; 32],
        approvals: Vec<GuardianApproval>,
    },
    /// Bind an account on another chain to the sender's hub address, with
    /// the account key's signature over the binding statement.
    BindAccount {
        /// The account, CAIP-10.
        account: String,
        /// The remote account the hub identity drives there, CAIP-10.
        remote_account: Option<String>,
        /// The account key's signature.
        proof: crate::registry::account_binding::ControlProof,
    },
    /// Revoke a binding of the sender's hub address.
    UnbindAccount {
        /// The account, CAIP-10.
        account: String,
    },
}

/// One guardian's word on a recovery, as bytes at the door: the guardian's
/// account, its opening keys while it has no policy (`PolicyOpening::encode`,
/// empty once it has one) and its `FULL` policy witness over
/// [`recovery_digest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianApproval {
    pub account: Address,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// The subject's word on an issuance aimed at them, at the transaction door:
/// the consenting account, the policy keys its signature reveals and its
/// account-policy signature over [`issue_consent_digest`]. The account must
/// be a live verification method of the subject record - a consent from an
/// account the subject never registered speaks for nobody.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectConsent {
    pub account: Address,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// What the identity door reads from account state to check a signed
/// statement: the scheme statuses, the account policies and the chain it was
/// signed for.
#[derive(Clone, Copy)]
pub struct StatementCheck<'a> {
    /// The chain's scheme statuses.
    pub schemes: &'a crate::crypto::scheme::SchemeStatusRegistry,
    /// The chain's account policies.
    pub policies: &'a crate::account_abstraction::auth_policy::AuthPolicyRegistry,
    /// The chain id.
    pub chain_id: u64,
}

impl StatementCheck<'_> {
    /// Check that `account` said `digest`: `signature` is a `FULL` witness
    /// of the account's policy in state under the identity context; `keys`
    /// is the account's opening while it has no policy (or carries the
    /// lattice key), and empty otherwise.
    fn verify(
        &self,
        account: &Address,
        keys: &[u8],
        signature: &[u8],
        digest: &[u8],
    ) -> Result<(), String> {
        self.policies
            .verify_statement(
                self.schemes,
                account,
                keys,
                crate::crypto::ctx::IDENTITY_V2,
                self.chain_id,
                digest,
                signature,
            )
            .map(|_| ())
            .map_err(|e| format!("signature: {e}"))
    }

    /// As [`Self::verify`], for a statement that stands: the account may have
    /// signed transactions since, with later leaves of the same device.
    pub(super) fn verify_standing(
        &self,
        account: &Address,
        keys: &[u8],
        signature: &[u8],
        digest: &[u8],
    ) -> Result<(), String> {
        let said = crate::crypto::auth_policy::VerifyRequest::full(
            crate::crypto::ctx::IDENTITY_V2,
            self.chain_id,
            account.as_bytes(),
            digest,
        );
        self.policies
            .verify_standing_statement(self.schemes, &said, keys, signature)
            .map_err(|e| format!("signature: {e}"))
    }
}

/// The digest a subject's issuance consent is made over: the credential's
/// id (which folds the fields root, the issuer and the issuance time), the
/// subject, the schema label, the public field names, the validity window, and
/// this chain.
///
/// The id alone is not enough. It commits to the fields root, the issuer and
/// the issuance time, but not to `subject` - the field that selects whose
/// record the credential lands in - and not to `expires_at`, the field
/// `is_credential_valid` enforces. An issuer holding one consent could
/// otherwise submit the same field set with the expiry removed and land a
/// credential that never lapses, on the strength of a signature the subject
/// gave for a bounded one. Revocation is issuer-only, so the subject could
/// not undo it.
///
/// Neither is the id enough for the label. It folds
/// `CredentialCommitment::root()`, a Merkle fold over the raw
/// `field.commitment` bytes, so the label that says what those bytes *mean* was
/// never in the signed material: an issuer holding a consent for one credential
/// could resubmit the identical commitments under another schema and another
/// field naming, and the published credential would read as a statement the
/// subject never saw. V3 binds both. A V2 digest, which bound neither, does not
/// verify here.
#[must_use]
pub fn issue_consent_digest(credential: &CredentialCommitment, chain_id: u64) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"BUDLUM_ID_ISSUE_CONSENT_V3");
    msg.extend_from_slice(&credential_id(credential));
    msg.extend_from_slice(credential.subject.as_bytes());
    msg.extend_from_slice(&(credential.schema.len() as u64).to_le_bytes());
    msg.extend_from_slice(credential.schema.as_bytes());
    msg.extend_from_slice(&(credential.fields.len() as u64).to_le_bytes());
    for field in &credential.fields {
        msg.extend_from_slice(&(field.name.len() as u64).to_le_bytes());
        msg.extend_from_slice(field.name.as_bytes());
        msg.extend_from_slice(&field.commitment);
    }
    match credential.expires_at {
        Some(expires_at) => {
            msg.push(1);
            msg.extend_from_slice(&expires_at.to_le_bytes());
        }
        None => msg.push(0),
    }
    msg.extend_from_slice(&chain_id.to_le_bytes());
    msg
}

/// Verify every approval at the crypto door, then run the rotation. The
/// two rules live here, not in the executor, because they ARE the recovery
/// semantics: the approving account is the one whose policy the keys belong
/// to (a guardian cannot sign its way into a different guardian's seat), and
/// the signature speaks this exact digest - subject, new key, the epoch it
/// takes effect at, this chain. A signature that does not verify is refused
/// through the same door: recovery is unavailable, never guessable.
///
/// A guardian who sends the transaction approves it by sending: the
/// transaction's own signature covers the DID and the new key. An approval of
/// theirs beside it is not read. It could not be: it was signed with an
/// earlier leaf than the transaction, and the transaction spends every leaf
/// before its own.
///
/// # Errors
///
/// [`IdentityError::TooMany`] for more approvals than a record can have
/// guardians, [`IdentityError::BadApproval`] at the first unsound approval,
/// then whatever [`IdentityRegistry::guardian_recovery`] refuses (unknown DID,
/// no guardians, quorum short, live key collision).
pub(crate) fn authorize_recovery_in(
    check: StatementCheck<'_>,
    registry: &mut IdentityRegistry,
    sender: &Address,
    subject: Address,
    new_key: [u8; 32],
    approvals: &[GuardianApproval],
    epoch: u64,
) -> Result<(), IdentityError> {
    // Each approval is verified, and no record has more guardians than this.
    if approvals.len() > MAX_IDENTITY_GUARDIANS {
        return Err(IdentityError::TooMany {
            did: did_of(&subject),
            what: "guardian approvals",
            max: MAX_IDENTITY_GUARDIANS,
        });
    }
    let digest = recovery_digest(
        &subject,
        &new_key,
        epoch,
        check.chain_id,
        registry.recovery_nonce_of(&subject),
    );
    // `guardian_recovery` counts guardians only: a sender who is none, the
    // DID's own account, adds nothing.
    let mut guardians = vec![*sender];
    for approval in approvals {
        if approval.account == *sender {
            continue;
        }
        check
            .verify(
                &approval.account,
                &approval.public_key,
                &approval.signature,
                &digest,
            )
            .map_err(|e| IdentityError::BadApproval(format!("approval {e}")))?;
        guardians.push(approval.account);
    }
    registry.guardian_recovery(subject, new_key, &guardians, epoch)
}

/// Verify the subject's consent at the crypto door - the same rules as
/// [`authorize_recovery_in`]: the consenting account must be a LIVE
/// verification method of the subject, its policy must sign, and the
/// signature must speak the issue-consent digest of THIS credential on THIS
/// chain.
///
/// # Errors
///
/// [`IdentityError::BadApproval`] for a consent that does not verify or
/// names an account that is not a live method of the subject;
/// [`IdentityError::UnknownSubject`] for a subject with no record.
fn authorize_issue_consent_in(
    check: StatementCheck<'_>,
    registry: &IdentityRegistry,
    credential: &CredentialCommitment,
    consent: &SubjectConsent,
    epoch: u64,
) -> Result<(), IdentityError> {
    let digest = issue_consent_digest(credential, check.chain_id);
    check
        .verify(
            &consent.account,
            &consent.public_key,
            &consent.signature,
            &digest,
        )
        .map_err(|e| IdentityError::BadApproval(format!("consent {e}")))?;
    if registry.record(&credential.subject).is_none() {
        return Err(IdentityError::UnknownSubject {
            did: did_of(&credential.subject),
        });
    }
    if !registry.speaks_for(&credential.subject, &consent.account, epoch) {
        return Err(IdentityError::BadApproval(format!(
            "consent: {} is not a live method of the subject",
            did_of(&consent.account)
        )));
    }
    Ok(())
}

/// The identity transaction over a fresh genesis and no opened accounts:
/// the test shorthand for [`execute_identity_tx_in`].
///
/// # Errors
///
/// See [`execute_identity_tx_in`].
#[cfg(test)]
pub fn execute_identity_tx(
    registry: &mut IdentityRegistry,
    from: &Address,
    tx: IdentityTx,
    domain: &ConsensusKind,
    epoch: u64,
    chain_id: u64,
) -> Result<(), IdentityError> {
    let schemes = crate::crypto::scheme::SchemeStatusRegistry::genesis();
    let policies = crate::account_abstraction::auth_policy::AuthPolicyRegistry::default();
    execute_identity_tx_in(
        StatementCheck {
            schemes: &schemes,
            policies: &policies,
            chain_id,
        },
        registry,
        from,
        tx,
        domain,
        epoch,
    )
}

/// The whole identity transaction, executed against the account state's
/// registry: the executor's `TransactionType::Identity` arm delegates here
/// with the chain's scheme statuses and account policies. The sender rules are here because
/// they are identity semantics, not plumbing: `from` must BE the subject
/// being registered, act for the issuer (the DID itself or a live method of
/// it, never a key a recovery revoked), or be the DID rotating its own key;
/// naming somebody else in the payload and hoping for a check is the shape
/// the hub app attestation refused for the same reason, in this same tree.
///
/// The domain this runs on is passed in, not assumed: the registry's `PoA`
/// gate still decides, so an executor wired to the wrong domain fails at
/// the door the rules live behind, not in a comment claiming the wiring.
///
/// # Errors
///
/// A non-PoA domain returns [`IdentityError::NotPoaDomain`] before
/// operation-specific checks. Sender, consent, signature, and registry
/// refusals are otherwise returned as [`IdentityError`].
pub fn execute_identity_tx_in(
    check: StatementCheck<'_>,
    registry: &mut IdentityRegistry,
    from: &Address,
    tx: IdentityTx,
    domain: &ConsensusKind,
    epoch: u64,
) -> Result<(), IdentityError> {
    // An account binding proves both of its halves itself (the sender's hub
    // signature on the transaction, the account key's signature over the
    // binding statement) and writes only the sender's own binding list, so
    // it needs no PoA write authority. It touches no DID record.
    match &tx {
        IdentityTx::BindAccount {
            account,
            remote_account,
            proof,
        } => {
            let hub = crate::unification::interop::AccountId::hub(check.chain_id, from);
            return registry
                .bindings
                .bind(
                    *from,
                    &hub,
                    account,
                    remote_account.as_deref(),
                    proof,
                    epoch,
                )
                .map_err(|e| IdentityError::BadApproval(format!("bind account: {e}")));
        }
        IdentityTx::UnbindAccount { account } => {
            return registry
                .bindings
                .unbind(from, account)
                .map_err(|e| IdentityError::BadApproval(format!("unbind account: {e}")));
        }
        _ => {}
    }
    // `Recover` validates signatures and writes through `authorize_recovery_in`
    // rather than `IdentityRegistry::apply`. Enforce the registry's domain
    // boundary here as well so every DID variant, including recovery, is
    // gated before inspecting its payload or touching registry state.
    require_poa_domain(domain)?;

    match tx {
        IdentityTx::Register { record } => {
            if &record.subject != from {
                return Err(IdentityError::BadApproval(format!(
                    "register: sender {} is not the subject {}",
                    did_of(from),
                    did_of(&record.subject)
                )));
            }
            registry.apply(domain, IdentityOp::Register { record }, epoch)
        }
        IdentityTx::Issue {
            credential,
            consent,
        } => {
            if !registry.acts_for(&credential.issuer, from, epoch) {
                return Err(IdentityError::BadApproval(format!(
                    "issue: sender {} is not the issuer {}",
                    did_of(from),
                    did_of(&credential.issuer)
                )));
            }
            // The subject consents unless the subject IS
            // the issuer (self-issuance - the sender already proves both).
            if credential.subject != credential.issuer {
                let consent = consent.ok_or_else(|| {
                    IdentityError::BadApproval(
                        "issue: the subject must consent to a third-party issuance".to_string(),
                    )
                })?;
                authorize_issue_consent_in(check, registry, &credential, &consent, epoch)?;
            }
            registry.apply(domain, IdentityOp::Issue { credential }, epoch)
        }
        IdentityTx::Revoke { credential } => {
            if !registry.acts_for(&credential.issuer, from, epoch) {
                return Err(IdentityError::BadApproval(format!(
                    "revoke: sender {} is not the issuer {}",
                    did_of(from),
                    did_of(&credential.issuer)
                )));
            }
            registry.apply(domain, IdentityOp::Revoke { credential }, epoch)
        }
        IdentityTx::Recover {
            subject,
            new_key,
            approvals,
        } => {
            if !matches!(domain, ConsensusKind::PoA) {
                return Err(IdentityError::NotPoaDomain {
                    domain: format!("{domain:?}"),
                });
            }
            if &subject != from {
                let is_guardian = registry
                    .record(&subject)
                    .is_some_and(|rec| rec.guardians.contains(from));
                if !is_guardian {
                    return Err(IdentityError::BadApproval(format!(
                        "recover: sender {} is neither the rotating DID {} nor a guardian",
                        did_of(from),
                        did_of(&subject)
                    )));
                }
            }
            authorize_recovery_in(check, registry, from, subject, new_key, &approvals, epoch)
        }
        // Applied above, before the PoA gate; never reached.
        IdentityTx::BindAccount { .. } | IdentityTx::UnbindAccount { .. } => Err(
            IdentityError::BadApproval("an account binding has its own door".to_string()),
        ),
    }
}

/// The mutations the `PoA` gate wraps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityOp {
    Register {
        record: IdentityRecord,
    },
    Issue {
        credential: CredentialCommitment,
    },
    Revoke {
        credential: CredentialCommitment,
    },
    Recover {
        subject: Address,
        new_key: [u8; 32],
        approvals: Vec<Address>,
    },
}

/// Why an identity write or a validity query was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityError {
    /// Only the `PoA` domain writes the identity registry.
    NotPoaDomain { domain: String },
    /// A DID was already registered; rotation goes through recovery, not a
    /// second registration.
    AlreadyExists { did: String },
    /// No record for this subject.
    UnknownSubject { did: String },
    /// The registry knows no credential with this id.
    UnknownCredential,
    /// Revoked already; a revocation is not a toggle.
    AlreadyRevoked,
    /// Same root, same issuer, same time: the exact re-issue, refused
    /// because the first answer would silently become two.
    AlreadyIssued { did: String },
    /// A DID with no verification method can sign nothing.
    NoMethods { did: String },
    /// Two methods, one handle: which one a signature authenticates is
    /// undefined, so the record is refused.
    DuplicateKeyId { did: String },
    /// A subject in its own guardian set defeats recovery entirely.
    SubjectIsOwnGuardian { did: String },
    /// A guardian listed twice counts once; the quorum math must not drift.
    DuplicateGuardian { did: String },
    /// A threshold with no one to meet it.
    ThresholdWithoutGuardians { did: String },
    /// A per-record vector exceeded its protocol ceiling; the registry root
    /// re-folds these vectors every block, so their length is consensus work.
    TooMany {
        did: String,
        what: &'static str,
        max: usize,
    },
    /// A threshold unreachable with the guardian set present.
    UnreachableQuorum {
        did: String,
        threshold: usize,
        guardians: usize,
    },
    /// Guardians were never configured, so no quorum can exist.
    NoGuardians { did: String },
    /// The approving guardians did not reach the threshold.
    QuorumShort {
        did: String,
        need: usize,
        got: usize,
    },
    /// Empty or oversized schema label, or an empty field name.
    BadSchema { schema: String },
    /// Two fields with one name: disclosure by name could pick either.
    DuplicateField { name: String },
    /// A credential committing to zero fields.
    NoFields,
    /// `issued_at` ahead of the present.
    FromTheFuture { issued_at: u64, now: u64 },
    /// `expires_at` at or before `issued_at`: born dead.
    ExpiredAtIssuance { issued_at: u64, expiry: u64 },
    /// Not live at `now`.
    NotLive {
        issued_at: u64,
        expiry: Option<u64>,
        now: u64,
    },
    /// The subject's on-chain root and the credential's own fields disagree.
    RootMismatch { did: String },
    /// A recovery approval failed at the crypto door before counting: the
    /// key does not derive an address, or the signature does not speak this
    /// digest with this key. An approval is either real or the whole
    /// operation is refused; a skipped approval is not "quorum short", it is
    /// a silent downgrade, which this crate names in its own headers.
    BadApproval(String),
    /// The subject's recovery nonce reached `u64::MAX` and cannot advance
    /// without making the last guardian quorum replayable.
    RecoveryNonceExhausted { did: String },
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotPoaDomain { domain } => {
                write!(
                    f,
                    "identity writes are PoA-domain authority; this ran on `{domain}`"
                )
            }
            Self::AlreadyExists { did } => {
                write!(f, "{did} is already registered; rotate via recovery")
            }
            Self::UnknownSubject { did } => write!(f, "no identity record for {did}"),
            Self::UnknownCredential => write!(f, "the registry has no credential with this id"),
            Self::AlreadyRevoked => write!(f, "already revoked; a revocation is not a toggle"),
            Self::AlreadyIssued { did } => {
                write!(
                    f,
                    "{did} already holds this exact credential (same root, same time)"
                )
            }
            Self::NoMethods { did } => {
                write!(f, "{did} has no method and can authenticate nothing")
            }
            Self::DuplicateKeyId { did } => write!(f, "{did} lists one key handle twice"),
            Self::SubjectIsOwnGuardian { did } => write!(f, "{did} is its own guardian"),
            Self::DuplicateGuardian { did } => write!(f, "{did} lists a guardian twice"),
            Self::TooMany { did, what, max } => {
                write!(f, "{did} exceeds the ceiling of {max} {what}")
            }
            Self::ThresholdWithoutGuardians { did } => {
                write!(f, "{did} sets a recovery threshold with no guardians")
            }
            Self::UnreachableQuorum {
                did,
                threshold,
                guardians,
            } => {
                write!(
                    f,
                    "{did} needs {threshold} of {guardians} guardians - unreachable"
                )
            }
            Self::NoGuardians { did } => {
                write!(f, "{did} has no guardians; recovery is impossible")
            }
            Self::QuorumShort { did, need, got } => {
                write!(f, "{did} recovery needs {need} approvals, got {got}")
            }
            Self::BadSchema { schema } => write!(f, "bad schema or field label `{schema}`"),
            Self::DuplicateField { name } => {
                write!(f, "field `{name}` appears twice in one credential")
            }
            Self::NoFields => write!(f, "a credential must commit to at least one field"),
            Self::FromTheFuture { issued_at, now } => {
                write!(f, "issued_at {issued_at} is ahead of now {now}")
            }
            Self::ExpiredAtIssuance { issued_at, expiry } => {
                write!(
                    f,
                    "expiry {expiry} at or before issuance {issued_at}: born dead"
                )
            }
            Self::NotLive {
                issued_at,
                expiry,
                now,
            } => write!(
                f,
                "not live at {now} (issued {issued_at}, expiry {})",
                expiry.map_or_else(|| "none".to_string(), |e| e.to_string())
            ),
            Self::RootMismatch { did } => {
                write!(
                    f,
                    "{did}'s on-chain root and this credential's own fields disagree"
                )
            }
            Self::BadApproval(why) => write!(f, "a recovery approval is not sound: {why}"),
            Self::RecoveryNonceExhausted { did } => {
                write!(f, "{did} exhausted its u64 recovery nonce space")
            }
        }
    }
}

impl std::error::Error for IdentityError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(byte: u8) -> Address {
        Address([byte; 32])
    }

    #[test]
    fn an_odd_tail_never_mimics_a_repeated_leaf() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let c = [3u8; 32];
        assert_ne!(merkle_root(&[a, b, c]), merkle_root(&[a, b, c, c]));
        let root = merkle_root(&[a, b, c]);
        for index in 0..3 {
            let proof = disclosure_proof(&[a, b, c], index).expect("proof");
            assert!(proof.leaf_count == 3 && proof.leaf_index == index);
        }
        let proof = disclosure_proof(&[a, b, c], 2).expect("tail proof");
        assert_eq!(proof.siblings.len(), 1);
        assert_ne!(root, [0u8; 32]);
    }

    fn field(name: &str, salt: u8, value: u8) -> (FieldCommitment, [u8; 32]) {
        let salt = [salt; 32];
        let value_digest = hash_fields_bytes(&[b"v", &[value]]);
        (
            FieldCommitment {
                name: name.to_string(),
                // The schema is part of the commitment preimage, so the
                // fixture must commit under the same schema the credential
                // carries and the disclosure test verifies against. A
                // mismatched literal here made every honest opening fail.
                commitment: field_commitment("kycc-lite-v1", name, &salt, &value_digest),
            },
            salt,
        )
    }

    fn credential() -> (CredentialCommitment, Vec<[u8; 32]>) {
        let (f1, _s1) = field("legal_name", 1, 10);
        let (f2, _s2) = field("birth_date", 2, 20);
        let (f3, _s3) = field("residency", 3, 30);
        (
            CredentialCommitment {
                issuer: addr(9),
                subject: addr(1),
                schema: "kycc-lite-v1".to_string(),
                fields: vec![f1, f2, f3],
                issued_at: 100,
                expires_at: Some(1_000),
            },
            vec![salt(1), salt(2), salt(3)],
        )
    }

    fn one_method() -> Vec<VerificationMethod> {
        vec![VerificationMethod::new([1; 32], MethodKind::AccountPolicy)]
    }

    fn issuer_record() -> IdentityRecord {
        let key = VerificationMethod::new(*addr(9).as_bytes(), MethodKind::AccountPolicy);
        IdentityRecord::new(addr(9), vec![key], vec![], 0).unwrap()
    }

    fn subject_record() -> IdentityRecord {
        let key = VerificationMethod::new(*addr(9).as_bytes(), MethodKind::AccountPolicy);
        IdentityRecord::new(addr(1), vec![key], vec![], 0).unwrap()
    }

    fn salt(n: u8) -> [u8; 32] {
        [n; 32]
    }

    fn value_digest(n: u8) -> [u8; 32] {
        hash_fields_bytes(&[b"v", &[n]])
    }

    /// The live root set is state, not decoration.
    ///
    /// `is_credential_valid` accepts any root in `credential_roots`, so a
    /// record served with one of those roots silently removed would decide a
    /// different authorization outcome. Both commitments the verifier reads
    /// must therefore cover the set: the registry state root here, and the
    /// signed identity preimage (`encode_identity_record`) covered by its own
    /// test next to the encoder.
    #[test]
    fn the_registry_root_covers_the_live_credential_root_set() {
        let mut registry = IdentityRegistry::default();
        let subject = subject_record().subject;
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Register {
                    record: subject_record(),
                },
                100,
            )
            .unwrap();
        let add_root = |registry: &mut IdentityRegistry, root: [u8; 32]| {
            let mut record = registry.record(&subject).unwrap().clone();
            record.credential_roots.insert(root);
            registry.put_record(subject, record);
        };
        let before = registry.root();

        add_root(&mut registry, [0x5au8; 32]);
        let after_one = registry.root();
        assert_ne!(
            before, after_one,
            "a root that decides validity must move the state root"
        );

        add_root(&mut registry, [0x5bu8; 32]);
        assert_ne!(
            after_one,
            registry.root(),
            "each root in the set must be committed, not just the count"
        );
    }

    /// A consent collected for one credential must not authorize another.
    ///
    /// `credential_id` folds the fields root, the issuer and the issuance time,
    /// so a credential that differs only in its subject or in its validity
    /// window hashes to the same id. Both of those are what the Issue door acts
    /// on - the subject picks the record, the expiry bounds validity - so both
    /// must move the consent digest. Otherwise an issuer could take one consent
    /// and land the same credential with the expiry stripped.
    #[test]
    fn the_issue_consent_covers_the_subject_and_the_validity_window() {
        let (credential, _) = credential();
        let base = issue_consent_digest(&credential, 1);

        let mut other_subject = credential.clone();
        other_subject.subject = addr(2);
        assert_eq!(
            credential_id(&other_subject),
            credential_id(&credential),
            "the fixture must differ only in a field the id does not fold, \
             or this test proves nothing"
        );
        assert_ne!(
            base,
            issue_consent_digest(&other_subject, 1),
            "a consent for one subject must not authorize another"
        );

        let mut never_expires = credential.clone();
        never_expires.expires_at = None;
        assert_eq!(
            credential_id(&never_expires),
            credential_id(&credential),
            "dropping the expiry must not change the id, or this test proves nothing"
        );
        assert_ne!(
            base,
            issue_consent_digest(&never_expires, 1),
            "a consent for a bounded credential must not authorize an unbounded one"
        );

        let mut later = credential.clone();
        later.expires_at = Some(2_000);
        assert_ne!(
            base,
            issue_consent_digest(&later, 1),
            "the consent must name the exact validity window"
        );

        assert_ne!(
            base,
            issue_consent_digest(&credential, 2),
            "and the chain it was given on"
        );
    }

    /// The label is a consent term too.
    ///
    /// `credential_id` folds `CredentialCommitment::root()`, a Merkle fold over
    /// the raw `field.commitment` bytes, so two credentials that carry the same
    /// commitments under different schema labels - or under the same label with
    /// the fields renamed - have the same id. Without the label in the digest an
    /// issuer could resubmit one consented commitment set as a credential about
    /// something else entirely, and the subject's signature would still verify.
    #[test]
    fn the_issue_consent_covers_the_schema_and_the_field_names() {
        let (credential, _) = credential();
        let base = issue_consent_digest(&credential, 1);

        let mut relabelled = credential.clone();
        relabelled.schema = "bud-vc-employment-v1".into();
        assert_eq!(
            credential_id(&relabelled),
            credential_id(&credential),
            "the fixture must differ only in a field the id does not fold, \
             or this test proves nothing"
        );
        assert_ne!(
            base,
            issue_consent_digest(&relabelled, 1),
            "a consent for one schema must not authorize another"
        );

        let mut renamed = credential;
        if let Some(field) = renamed.fields.first_mut() {
            field.name = "different-name".into();
        }
        assert_ne!(
            base,
            issue_consent_digest(&renamed, 1),
            "the field names the subject saw are part of what it consented to"
        );
    }

    #[test]
    fn dids_round_trip_lowercase_or_not_at_all() {
        let a = addr(0xab);
        let did = did_of(&a);
        assert_eq!(address_of_did(&did), Some(a));
        assert_eq!(address_of_did(&did.to_uppercase()), None);
        assert_eq!(address_of_did("did:example:abc"), None);
        assert_eq!(address_of_did("did:bud:zz"), None);
    }

    #[test]
    fn a_field_discloses_alone_and_only_alone() {
        let (credential, salts) = credential();
        let leaves = credential.field_leaves();
        let root = credential.root();
        for (index, salt) in salts.iter().enumerate() {
            let name = &credential.fields[index].name;
            let proof = disclosure_proof(&leaves, index).unwrap();
            let values = [10u8, 20, 30];
            let opens = verify_disclosure(
                &root,
                "kycc-lite-v1",
                name,
                salt,
                &value_digest(values[index]),
                &proof,
            );
            assert!(opens, "field {index} must open with its own salt");
            let wrong_value = value_digest(99);
            assert!(
                !verify_disclosure(&root, "kycc-lite-v1", name, salt, &wrong_value, &proof),
                "a guessed value must not open"
            );
        }
        let other_path = disclosure_proof(&leaves, 0).unwrap();
        assert!(
            !verify_disclosure(
                &root,
                "kycc-lite-v1",
                "residency",
                &salt(3),
                &value_digest(30),
                &other_path
            ),
            "the path for another leaf must fail"
        );
    }

    #[test]
    fn poa_is_the_only_door() {
        let mut registry = IdentityRegistry::new();
        let record = IdentityRecord::new(addr(1), one_method(), vec![addr(2)], 1).unwrap();
        let err = registry
            .apply(
                &ConsensusKind::PoS,
                IdentityOp::Register {
                    record: record.clone(),
                },
                1,
            )
            .unwrap_err();
        assert!(matches!(err, IdentityError::NotPoaDomain { .. }), "{err}");
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Register {
                    record: record.clone(),
                },
                1,
            )
            .unwrap();
        assert!(registry.record(&addr(1)).is_some());
        // Refused again, and the state of the refusal must not differ: the
        // gate runs before any read, so even "already exists" leaks nothing
        // about the registry's contents to a wrong-domain caller.
        let err = registry
            .apply(
                &ConsensusKind::Custom("poa-pretender".to_string()),
                IdentityOp::Register { record },
                1,
            )
            .unwrap_err();
        assert!(
            matches!(err, IdentityError::NotPoaDomain { .. }),
            "a Custom label is not a domain role"
        );
    }

    #[test]
    fn issue_revoke_and_the_life_of_a_credential() {
        let mut registry = IdentityRegistry::new();
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Register {
                    record: subject_record(),
                },
                100,
            )
            .unwrap();
        let issuer = IdentityRecord::new(
            addr(9),
            vec![VerificationMethod::new(
                *addr(9).as_bytes(),
                MethodKind::AccountPolicy,
            )],
            vec![],
            0,
        )
        .unwrap();
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Register { record: issuer },
                100,
            )
            .unwrap();
        let (credential, _) = credential();
        let id = credential_id(&credential);
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Issue {
                    credential: credential.clone(),
                },
                100,
            )
            .unwrap();
        registry.is_credential_valid(&id, 500).unwrap();
        // An hour past issuance and before expiry: still valid. Past expiry:
        // not - and revocation is permanent.
        assert!(matches!(registry.is_credential_valid(&id, 999), Ok(())));
        assert!(matches!(
            registry.is_credential_valid(&id, 1_000),
            Err(IdentityError::NotLive { .. })
        ));
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Revoke {
                    credential: credential.clone(),
                },
                500,
            )
            .unwrap();
        assert!(matches!(
            registry.is_credential_valid(&id, 500),
            Err(IdentityError::AlreadyRevoked)
        ));
        let again = registry.apply(
            &ConsensusKind::PoA,
            IdentityOp::Revoke {
                credential: credential.clone(),
            },
            500,
        );
        assert!(matches!(again, Err(IdentityError::AlreadyRevoked)));
        // The subject's root now points at this credential; re-issuing the
        // exact same one is refused; born-dead and from-the-future are refused.
        let dup = registry.apply(
            &ConsensusKind::PoA,
            IdentityOp::Issue {
                credential: credential.clone(),
            },
            100,
        );
        assert!(matches!(dup, Err(IdentityError::AlreadyIssued { .. })));
        let dead = CredentialCommitment {
            issued_at: 100,
            expires_at: Some(50),
            ..credential.clone()
        };
        let err = registry.apply(
            &ConsensusKind::PoA,
            IdentityOp::Issue { credential: dead },
            100,
        );
        assert!(matches!(err, Err(IdentityError::ExpiredAtIssuance { .. })));
        let future = CredentialCommitment {
            issued_at: 5_000,
            expires_at: None,
            ..credential
        };
        let err = registry.apply(
            &ConsensusKind::PoA,
            IdentityOp::Issue { credential: future },
            100,
        );
        assert!(matches!(err, Err(IdentityError::FromTheFuture { .. })));
    }

    #[test]
    fn a_root_reads_back_its_own_fields_or_dies() {
        let (mut credential, _) = credential();
        let root = credential.root();
        let original_id = credential_id(&credential);
        credential.fields[1].commitment = hash_fields_bytes(&[b"edited-after-sealing"]);
        assert_ne!(
            credential.root(),
            root,
            "editing a field must move the root"
        );
        // The registry catches the same disagreement through the subject's
        // stored root: is_credential_valid recomputes, and the recomputation
        // is the entire mechanism.
        let mut registry = IdentityRegistry::new();
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Register {
                    record: subject_record(),
                },
                100,
            )
            .unwrap();
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Register {
                    record: issuer_record(),
                },
                100,
            )
            .unwrap();
        // `credential` here has an edited field; issue stores its (edited)
        // root, and the original root's id is unknown, not "wrong": the
        // refusal an auditor sees is UnknownCredential, because a credential
        // is its fields - the edited object and the original id share no
        // identity.
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Issue {
                    credential: credential.clone(),
                },
                100,
            )
            .unwrap();
        // The result is the point - the edited
        // credential's id is unknown, and the refusal says so.
        assert!(matches!(
            registry.is_credential_valid(&original_id, 500),
            Err(IdentityError::UnknownCredential)
        ));
    }

    #[test]
    fn recovery_needs_the_quorum_it_promised() {
        let mut registry = IdentityRegistry::new();
        let record = IdentityRecord::new(
            addr(1),
            vec![VerificationMethod::new([1; 32], MethodKind::AccountPolicy)],
            vec![addr(2), addr(3), addr(4)],
            2,
        )
        .unwrap();
        registry
            .apply(&ConsensusKind::PoA, IdentityOp::Register { record }, 10)
            .unwrap();
        let short = registry
            .guardian_recovery(addr(1), [9; 32], &[addr(2)], 20)
            .unwrap_err();
        assert!(
            matches!(
                short,
                IdentityError::QuorumShort {
                    need: 2,
                    got: 1,
                    ..
                }
            ),
            "{short}"
        );
        // A stranger voting does not count toward the quorum...
        let one_stranger = registry.guardian_recovery(addr(1), [9; 32], &[addr(2), addr(77)], 20);
        assert!(matches!(
            one_stranger,
            Err(IdentityError::QuorumShort { got: 1, .. })
        ));
        // ...but two real guardians do, even if listed twice among approvals.
        registry
            .guardian_recovery(addr(1), [9; 32], &[addr(3), addr(2), addr(3)], 20)
            .unwrap();
        let record = registry.record(&addr(1)).unwrap();
        assert_eq!(record.methods.len(), 2);
        assert_eq!(record.methods[0].revoked_at, Some(20));
        assert!(
            record.live_method(&[1; 32], 20).is_none(),
            "the old key is dead from the moment recovery lands"
        );
        assert!(record.live_method(&[9; 32], 20).is_some());
    }

    #[test]
    fn the_registry_root_moves_with_every_axis_that_matters() {
        let empty = IdentityRegistry::new();
        assert!(empty.is_empty());
        let base = empty.root();
        assert_ne!(
            base, [0u8; 32],
            "the empty root is a domain tag, not a hole"
        );

        let mut with_record = IdentityRegistry::new();
        with_record
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Register {
                    record: subject_record(),
                },
                100,
            )
            .unwrap();
        let after_register = with_record.root();
        assert_ne!(base, after_register);

        let (issued, _) = credential();
        with_record
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Register {
                    record: issuer_record(),
                },
                100,
            )
            .unwrap();
        with_record
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Issue {
                    credential: issued.clone(),
                },
                100,
            )
            .unwrap();
        let after_issue = with_record.root();
        assert_ne!(after_register, after_issue, "issuance must move the root");

        with_record
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Revoke { credential: issued },
                150,
            )
            .unwrap();
        assert_ne!(
            after_issue,
            with_record.root(),
            "revocation must move the root"
        );

        // A second node that reached the same state by applying the same ops
        // agrees without exchanging anything but the root:
        let mut twin = IdentityRegistry::new();
        twin.apply(
            &ConsensusKind::PoA,
            IdentityOp::Register {
                record: subject_record(),
            },
            100,
        )
        .unwrap();
        twin.apply(
            &ConsensusKind::PoA,
            IdentityOp::Register {
                record: issuer_record(),
            },
            100,
        )
        .unwrap();
        let (fresh, _) = credential();
        twin.apply(
            &ConsensusKind::PoA,
            IdentityOp::Issue {
                credential: fresh.clone(),
            },
            100,
        )
        .unwrap();
        twin.apply(
            &ConsensusKind::PoA,
            IdentityOp::Revoke { credential: fresh },
            150,
        )
        .unwrap();
        assert_eq!(twin.root(), with_record.root());
    }

    #[test]
    fn digests_bind_everything_a_signature_must_not_be_moved_across() {
        let (credential, _) = credential();
        let chain = 42u64;
        let digest = credential_issue_digest(&credential, chain);
        // Another chain: another digest. A signature is never a portable
        // endorsement of "this credential object" across networks.
        assert_ne!(digest, credential_issue_digest(&credential, chain + 1));
        // One edited field moves the root, and the root is inside: the
        // signature does not survive the edit.
        let mut edited = credential.clone();
        edited.fields[0].commitment = [7; 32];
        assert_ne!(digest, credential_issue_digest(&edited, chain));
        // Same object, same chain: same digest (a re-signation is free, a
        // re-purposing is not).
        assert_eq!(digest, credential_issue_digest(&credential, chain));
        let revoke = credential_revoke_digest(&credential, &credential.issuer, chain);
        assert_ne!(
            revoke,
            credential_revoke_digest(&credential, &addr(8), chain)
        );
        assert_ne!(
            revoke,
            credential_revoke_digest(&edited, &credential.issuer, chain)
        );
        let rec = recovery_digest(&addr(1), &[9; 32], 20, chain, 0);
        assert_ne!(rec, recovery_digest(&addr(1), &[9; 32], 21, chain, 0));
        assert_ne!(rec, recovery_digest(&addr(2), &[9; 32], 20, chain, 0));
        // An applied quorum bumps the nonce, so its digest can never recur.
        assert_ne!(rec, recovery_digest(&addr(1), &[9; 32], 20, chain, 1));
        assert_ne!(rec, credential_issue_digest(&credential, chain));
        // Domain tags are part of the hash input; two rules must not be
        // able to collide on crafted material the way a bare concatenation
        // can.
        assert_ne!(rec, credential_revoke_digest(&credential, &addr(1), chain));
    }

    #[test]
    fn unsound_approvals_die_at_the_crypto_door_not_in_the_quorum() {
        // No key material is fabricated here on purpose: the point of the
        // rule is that the crypto door - not the registry's counting -
        // decides what an approval IS. Wrong lengths are the shape every
        // build, feature-gated or not, must refuse identically.
        let mut registry = IdentityRegistry::new();
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Register {
                    record: subject_record_with_guardians(),
                },
                10,
            )
            .unwrap();
        let junk = GuardianApproval {
            account: addr(2),
            public_key: vec![0u8; 8],
            signature: vec![],
        };
        let err = authorize_recovery(&mut registry, addr(1), [9; 32], &[junk], 20, 1).unwrap_err();
        assert!(matches!(err, IdentityError::BadApproval(_)), "{err}");
        // No approvals at all: the quorum door answers, and it answers short.
        assert!(matches!(
            authorize_recovery(&mut registry, addr(1), [9; 32], &[], 20, 1),
            Err(IdentityError::QuorumShort {
                need: 2,
                got: 0,
                ..
            })
        ));
    }

    /// The recovery door over a fresh genesis and no opened accounts.
    fn authorize_recovery(
        registry: &mut IdentityRegistry,
        subject: Address,
        new_key: [u8; 32],
        approvals: &[GuardianApproval],
        epoch: u64,
        chain_id: u64,
    ) -> Result<(), IdentityError> {
        let schemes = crate::crypto::scheme::SchemeStatusRegistry::genesis();
        let policies = crate::account_abstraction::auth_policy::AuthPolicyRegistry::default();
        super::authorize_recovery_in(
            StatementCheck {
                schemes: &schemes,
                policies: &policies,
                chain_id,
            },
            registry,
            &subject,
            subject,
            new_key,
            approvals,
            epoch,
        )
    }

    fn subject_record_with_guardians() -> IdentityRecord {
        IdentityRecord::new(addr(1), one_method(), vec![addr(2), addr(3)], 2).unwrap()
    }

    #[test]
    fn the_tx_body_binds_every_operation_to_its_sender() {
        let mut registry = IdentityRegistry::new();
        let other = addr(5);
        // Register a record whose subject is addr(1) - but sent by addr(5).
        let record = subject_record();
        let err = execute_identity_tx(
            &mut registry,
            &other,
            IdentityTx::Register {
                record: record.clone(),
            },
            &ConsensusKind::PoA,
            100,
            1,
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("register: sender") && msg.contains(&did_of(&other)),
            "{msg}"
        );
        // Same tx, right sender: through to the registry.
        execute_identity_tx(
            &mut registry,
            &record.subject,
            IdentityTx::Register {
                record: record.clone(),
            },
            &ConsensusKind::PoA,
            100,
            1,
        )
        .unwrap();
        execute_identity_tx(
            &mut registry,
            &record.subject,
            IdentityTx::Register {
                record: record.clone(),
            },
            &ConsensusKind::PoA,
            100,
            1,
        )
        .unwrap_err(); // already exists - the registry's answer survives the sender rule
                       // Issue by a non-issuer refuses; by the issuer passes.
        let (credential, _) = credential();
        let err = execute_identity_tx(
            &mut registry,
            &other,
            IdentityTx::Issue {
                credential: credential.clone(),
                consent: None,
            },
            &ConsensusKind::PoA,
            100,
            1,
        )
        .unwrap_err();
        assert!(err.to_string().contains("issue: sender"), "{err}");
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Register {
                    record: issuer_record(),
                },
                100,
            )
            .unwrap();
        // The issuer to a THIRD-PARTY subject needs the
        // subject's consent - refused at the door without one. The Op layer
        // below sets up the Revoke flow as the direct write it has always
        // been (consent is a door rule, like the sender rule above).
        let err = execute_identity_tx(
            &mut registry,
            &credential.issuer,
            IdentityTx::Issue {
                credential: credential.clone(),
                consent: None,
            },
            &ConsensusKind::PoA,
            100,
            1,
        )
        .unwrap_err();
        assert!(err.to_string().contains("consent"), "{err}");
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Issue {
                    credential: credential.clone(),
                },
                100,
            )
            .unwrap();
        // A correct issuer still cannot write from the wrong domain: the
        // domain gate runs before operation-specific checks.
        assert!(matches!(
            execute_identity_tx(
                &mut registry,
                &credential.issuer,
                IdentityTx::Revoke {
                    credential: credential.clone()
                },
                &ConsensusKind::PoS,
                100,
                1,
            ),
            Err(IdentityError::NotPoaDomain { .. })
        ));
        execute_identity_tx(
            &mut registry,
            &credential.issuer,
            IdentityTx::Revoke {
                credential: credential.clone(),
            },
            &ConsensusKind::PoA,
            150,
            1,
        )
        .unwrap();
        // Recover with junk approvals: the crypto door answers first, and
        // the rotation never half-happens.
        let junk = IdentityTx::Recover {
            subject: addr(1),
            new_key: [9; 32],
            approvals: vec![GuardianApproval {
                account: addr(2),
                public_key: vec![0u8; 4],
                signature: vec![],
            }],
        };
        assert!(matches!(
            execute_identity_tx(&mut registry, &addr(1), junk, &ConsensusKind::PoA, 200, 1),
            Err(IdentityError::BadApproval(_))
        ));
        let subject = registry.record(&addr(1)).unwrap();
        assert!(
            subject.live_method(addr(9).as_bytes(), 200).is_some(),
            "the original key must still be live: a refused rotation changed nothing"
        );
    }

    #[test]
    fn recovery_transaction_cannot_bypass_the_poa_domain_gate() {
        let mut registry = IdentityRegistry::new();
        let subject = addr(1);
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Register {
                    record: subject_record_with_guardians(),
                },
                10,
            )
            .unwrap();
        let before = registry.clone();
        let err = execute_identity_tx(
            &mut registry,
            &subject,
            IdentityTx::Recover {
                subject,
                new_key: [9; 32],
                approvals: Vec::new(),
            },
            &ConsensusKind::PoS,
            20,
            1,
        )
        .expect_err("identity recovery must remain PoA-only");
        assert!(matches!(err, IdentityError::NotPoaDomain { .. }), "{err}");
        assert_eq!(
            registry, before,
            "a refused recovery must not mutate the registry"
        );
    }

    #[test]
    fn structure_rules_refuse_before_any_write_semantics() {
        // No methods: refused.
        let no_methods = IdentityRecord::new(addr(1), vec![], vec![], 0);
        assert!(matches!(no_methods, Err(IdentityError::NoMethods { .. })));
        // Self-guardian: refused - recovery would let the subject approve its own rotation.
        let self_guardian = IdentityRecord::new(addr(1), one_method(), vec![addr(1)], 1);
        assert!(matches!(
            self_guardian,
            Err(IdentityError::SubjectIsOwnGuardian { .. })
        ));
        // Unreachable quorum: 4 of 3.
        let unreachable = IdentityRecord::new(addr(1), one_method(), vec![addr(2), addr(3)], 4);
        assert!(matches!(
            unreachable,
            Err(IdentityError::UnreachableQuorum { .. })
        ));
        // A credential over zero fields has a constant root: it must not
        // exist, or two empty credentials "match" each other.
        let empty = CredentialCommitment {
            issuer: addr(9),
            subject: addr(1),
            schema: "s".to_string(),
            fields: vec![],
            issued_at: 0,
            expires_at: None,
        };
        assert_eq!(empty.root(), [0u8; 32]);
        assert!(matches!(empty.validate(), Err(IdentityError::NoFields)));
    }

    /// A third-party issuance needs the subject's
    /// consent, signed by a live method key over the exact credential and
    /// this chain. Without one - or with a junk one - the door refuses and
    /// no credential lands. A self-issue needs no consent: the subject is
    /// the issuer.
    #[test]
    fn a_third_party_issuance_needs_the_subjects_consent() {
        let mut registry = IdentityRegistry::new();
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Register {
                    record: issuer_record(),
                },
                100,
            )
            .unwrap();
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Register {
                    record: subject_record(),
                },
                100,
            )
            .unwrap();
        let (credential, _) = credential();
        assert_ne!(
            credential.issuer, credential.subject,
            "the fixture must be a third-party issuance"
        );
        let err = execute_identity_tx(
            &mut registry,
            &credential.issuer,
            IdentityTx::Issue {
                credential: credential.clone(),
                consent: None,
            },
            &ConsensusKind::PoA,
            200,
            1,
        )
        .unwrap_err();
        assert!(err.to_string().contains("consent"), "{err}");
        let junk = crate::registry::identity::SubjectConsent {
            account: addr(1),
            public_key: vec![0u8; 4],
            signature: vec![],
        };
        let err = execute_identity_tx(
            &mut registry,
            &credential.issuer,
            IdentityTx::Issue {
                credential: credential.clone(),
                consent: Some(junk),
            },
            &ConsensusKind::PoA,
            200,
            1,
        )
        .unwrap_err();
        assert!(matches!(err, IdentityError::BadApproval(_)), "{err:?}");
        assert!(
            !registry.credential(&credential_id(&credential)).is_some(),
            "a refused issuance landed in the registry"
        );
        // Self-issue: subject == issuer, no consent gate at all.
        let mut self_cred = credential.clone();
        self_cred.subject = self_cred.issuer;
        execute_identity_tx(
            &mut registry,
            &credential.issuer,
            IdentityTx::Issue {
                credential: self_cred,
                consent: None,
            },
            &ConsensusKind::PoA,
            200,
            1,
        )
        .unwrap();
    }

    /// A second issue must not orphan the first. The
    /// record keeps every root it ever accepted and validity consults all
    /// of them, while the record root still answers to each issuance.
    #[test]
    fn a_second_issue_keeps_the_first_credential_valid() {
        let mut registry = IdentityRegistry::new();
        let issuer = issuer_record();
        let subject_id = subject_record().subject;
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Register { record: issuer },
                100,
            )
            .unwrap();
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Register {
                    record: subject_record(),
                },
                100,
            )
            .unwrap();
        let (first, _) = credential();
        let mut second = first.clone();
        // The id is H(root | issuer | issued_at) and the root folds the field
        // commitments only, so the second credential differs in a field.
        second.fields[0].commitment = hash_fields_bytes(&[b"a-different-legal-name"]);
        let first_id = credential_id(&first);
        let second_id = credential_id(&second);
        assert_ne!(first_id, second_id);
        // Setup through the Op layer: the consent door is pinned elsewhere.
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Issue {
                    credential: first.clone(),
                },
                150,
            )
            .unwrap();
        let root_after_first = registry.record(&subject_id).unwrap().credential_root;
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Issue {
                    credential: second.clone(),
                },
                150,
            )
            .unwrap();
        let record = registry.record(&subject_id).unwrap();
        let root_after_second = record.credential_root;
        assert_ne!(
            root_after_first, root_after_second,
            "the record root must answer to the second issuance too"
        );
        assert!(
            record.credential_roots.contains(&first.root())
                && record.credential_roots.contains(&second.root()),
            "the record must keep every accepted root, not just the latest"
        );
        assert!(registry.is_credential_valid(&first_id, 200).is_ok());
        assert!(registry.is_credential_valid(&second_id, 200).is_ok());
    }

    #[test]
    fn recover_enforces_poa_gate_guardian_sender_and_rejects_injected_roots() {
        let mut registry = IdentityRegistry::new();
        let mut injected = subject_record();
        injected.credential_root = Some([0xAA; 32]);
        assert!(matches!(
            registry.apply(
                &ConsensusKind::PoA,
                IdentityOp::Register { record: injected },
                10,
            ),
            Err(IdentityError::RootMismatch { .. })
        ));

        let record = subject_record_with_guardians();
        registry
            .apply(&ConsensusKind::PoA, IdentityOp::Register { record }, 10)
            .unwrap();

        let rec_tx = IdentityTx::Recover {
            subject: addr(1),
            new_key: [9u8; 32],
            approvals: Vec::new(),
        };
        assert!(matches!(
            execute_identity_tx(
                &mut registry,
                &addr(2),
                rec_tx.clone(),
                &ConsensusKind::PoS,
                20,
                1,
            ),
            Err(IdentityError::NotPoaDomain { .. })
        ));
        assert!(matches!(
            execute_identity_tx(
                &mut registry,
                &addr(99),
                rec_tx.clone(),
                &ConsensusKind::PoA,
                20,
                1,
            ),
            Err(IdentityError::BadApproval(_))
        ));
        assert!(matches!(
            execute_identity_tx(&mut registry, &addr(2), rec_tx, &ConsensusKind::PoA, 20, 1),
            Err(IdentityError::QuorumShort { .. })
        ));
    }

    #[test]
    fn identity_recover_refuses_non_poa_domain_without_mutation() {
        let mut registry = IdentityRegistry::new();
        let subject = addr(1);
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Register {
                    record: subject_record_with_guardians(),
                },
                10,
            )
            .unwrap();
        let before = registry.record(&subject).unwrap().clone();
        let error = execute_identity_tx(
            &mut registry,
            &subject,
            IdentityTx::Recover {
                subject,
                new_key: [9; 32],
                approvals: vec![GuardianApproval {
                    account: addr(2),
                    public_key: vec![0; 4],
                    signature: vec![],
                }],
            },
            &ConsensusKind::PoS,
            20,
            1,
        )
        .expect_err("identity recovery is writable only in the PoA domain");
        assert!(
            matches!(error, IdentityError::NotPoaDomain { .. }),
            "{error}"
        );
        assert_eq!(
            registry.record(&subject),
            Some(&before),
            "a refused recovery must leave the record unchanged"
        );
    }

    /// A test account: device 0 of a policy account on the test device row,
    /// which a non-public chain admits.
    fn policy_account(seed: u8) -> crate::crypto::key_derivation::PolicyAccount {
        crate::crypto::key_derivation::RootSecret::derive(&[seed; 32], "")
            .unwrap()
            .policy_account(
                0,
                0,
                0,
                &[0; 32],
                crate::crypto::auth_policy::DeviceRow::TestFast,
                0,
            )
            .unwrap()
    }

    /// `account`'s opening keys and its `FULL` policy witness over `digest`
    /// under the identity context on the test chain (chain id 1), spending
    /// `leaf`.
    fn policy_says(
        account: &mut crate::crypto::key_derivation::PolicyAccount,
        digest: &[u8],
        leaf: u32,
    ) -> (Vec<u8>, Vec<u8>) {
        let address = account.address;
        let witness = account
            .signer
            .sign_full(
                crate::crypto::ctx::IDENTITY_V2,
                1,
                &address,
                digest,
                leaf,
                true,
                &[0u8; 32],
            )
            .unwrap();
        (account.signer.keys().encode(), witness)
    }

    fn approval(
        account: &mut crate::crypto::key_derivation::PolicyAccount,
        digest: &[u8],
        leaf: u32,
    ) -> GuardianApproval {
        let (public_key, signature) = policy_says(account, digest, leaf);
        GuardianApproval {
            account: Address::from(account.address),
            public_key,
            signature,
        }
    }

    /// The happy paths that need a real account signature: a consented
    /// third-party Issue and a guardian-quorum Recover.
    #[test]
    fn a_real_consent_and_a_real_quorum_pass_the_door() {
        let mut registry = IdentityRegistry::new();
        let issuer = issuer_record();
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Register { record: issuer },
                100,
            )
            .unwrap();
        // The subject registers an account as a live method (its address is
        // the method handle) and two guardian accounts as the quorum.
        let mut subject_key = policy_account(0x41);
        let mut g1 = policy_account(0x42);
        let mut g2 = policy_account(0x43);
        let record = IdentityRecord::new(
            addr(1),
            vec![VerificationMethod::new(
                subject_key.address,
                MethodKind::AccountPolicy,
            )],
            vec![Address::from(g1.address), Address::from(g2.address)],
            2,
        )
        .unwrap();
        registry
            .apply(&ConsensusKind::PoA, IdentityOp::Register { record }, 100)
            .unwrap();
        // A real consent over the real digest passes the Issue door.
        let (credential, _) = credential();
        let msg = issue_consent_digest(&credential, 1);
        let (public_key, signature) = policy_says(&mut subject_key, &msg, 0);
        let consent = SubjectConsent {
            account: Address::from(subject_key.address),
            public_key: public_key.clone(),
            signature: signature.clone(),
        };
        // The same signature named as another account's speaks for nobody.
        let stolen = SubjectConsent {
            account: Address::from(g1.address),
            public_key,
            signature,
        };
        assert!(matches!(
            execute_identity_tx(
                &mut registry,
                &credential.issuer,
                IdentityTx::Issue {
                    credential: credential.clone(),
                    consent: Some(stolen),
                },
                &ConsensusKind::PoA,
                200,
                1,
            ),
            Err(IdentityError::BadApproval(_))
        ));
        execute_identity_tx(
            &mut registry,
            &credential.issuer,
            IdentityTx::Issue {
                credential: credential.clone(),
                consent: Some(consent),
            },
            &ConsensusKind::PoA,
            200,
            1,
        )
        .unwrap();
        assert!(registry.credential(&credential_id(&credential)).is_some());
        // A real guardian quorum over the real recovery digest passes.
        let subject = addr(1);
        let new_key = [9u8; 32];
        let msg = recovery_digest(
            &subject,
            &new_key,
            200,
            1,
            registry.recovery_nonce_of(&subject),
        );
        let approvals = vec![approval(&mut g1, &msg, 0), approval(&mut g2, &msg, 0)];
        execute_identity_tx(
            &mut registry,
            &subject,
            IdentityTx::Recover {
                subject,
                new_key,
                approvals,
            },
            &ConsensusKind::PoA,
            200,
            1,
        )
        .unwrap();
        let record = registry.record(&subject).unwrap();
        assert!(
            record.live_method(&new_key, 200).is_some(),
            "the quorum must have rotated the DID to the new key"
        );
        assert_eq!(registry.recovery_nonce_of(&subject), 1);

        // Replaying the applied quorum must fail: the digest now signs over
        // the bumped nonce, so the captured signatures no longer verify and
        // a guardian cannot roll the DID back inside the same epoch.
        let stale_msg = recovery_digest(&subject, &[11u8; 32], 200, 1, 0);
        let replay = vec![
            approval(&mut g1, &stale_msg, 1),
            approval(&mut g2, &stale_msg, 1),
        ];
        let rolled_back = execute_identity_tx(
            &mut registry,
            &subject,
            IdentityTx::Recover {
                subject,
                new_key: [11u8; 32],
                approvals: replay,
            },
            &ConsensusKind::PoA,
            200,
            1,
        )
        .expect_err("approvals signed over a spent nonce must be refused");
        assert!(matches!(rolled_back, IdentityError::BadApproval(_)));
    }

    /// The guardian who sends a recovery approves it by sending. Their own
    /// approval beside it is worthless: the transaction spent the leaf that
    /// signed it. With every guardian needed and the DID's key lost, no
    /// recovery would ever pass if it counted that one.
    #[test]
    fn a_guardian_who_sends_a_recovery_approves_it() {
        let mut registry = IdentityRegistry::new();
        let mut g1 = policy_account(0x52);
        let mut g2 = policy_account(0x53);
        let first = Address::from(g1.address);
        let subject = addr(1);
        let record = IdentityRecord::new(
            subject,
            one_method(),
            vec![first, Address::from(g2.address)],
            2,
        )
        .unwrap();
        registry
            .apply(&ConsensusKind::PoA, IdentityOp::Register { record }, 100)
            .unwrap();
        let new_key = [10; 32];
        let digest = recovery_digest(&subject, &new_key, 200, 1, 0);
        let other = approval(&mut g2, &digest, 0);
        let mut spent = approval(&mut g1, &digest, 0);
        spent.signature.clear();
        let mut recover = |from: &Address, approvals: Vec<GuardianApproval>| {
            let recover = IdentityTx::Recover {
                subject,
                new_key,
                approvals,
            };
            execute_identity_tx(&mut registry, from, recover, &ConsensusKind::PoA, 200, 1)
        };
        for (from, approvals) in [
            // The DID's own account is no guardian, and one guardian is not
            // two, however often they are named.
            (&subject, vec![other.clone()]),
            (&first, vec![]),
            (&first, vec![spent.clone()]),
        ] {
            assert!(matches!(
                recover(from, approvals),
                Err(IdentityError::QuorumShort {
                    need: 2,
                    got: 1,
                    ..
                })
            ));
        }
        recover(&first, vec![spent, other]).expect("two guardians agree");
        assert!(registry
            .record(&subject)
            .unwrap()
            .live_method(&new_key, 200)
            .is_some());
    }

    /// Every approval is verified, so a list longer than any guardian set is
    /// refused before the first of them, sound or not.
    #[test]
    fn a_recovery_padded_with_copies_of_one_approval_is_refused() {
        let mut registry = IdentityRegistry::new();
        let mut guardian = policy_account(0x54);
        let subject = addr(1);
        let guardians = vec![Address::from(guardian.address)];
        let record = IdentityRecord::new(subject, one_method(), guardians, 1).unwrap();
        registry
            .apply(&ConsensusKind::PoA, IdentityOp::Register { record }, 100)
            .unwrap();
        let new_key = [10; 32];
        let digest = recovery_digest(&subject, &new_key, 200, 1, 0);
        let sound = approval(&mut guardian, &digest, 0);
        let mut recover = |copies: usize| {
            let recover = IdentityTx::Recover {
                subject,
                new_key,
                approvals: vec![sound.clone(); copies],
            };
            let poa = ConsensusKind::PoA;
            execute_identity_tx(&mut registry, &subject, recover, &poa, 200, 1)
        };
        assert!(matches!(
            recover(MAX_IDENTITY_GUARDIANS + 1).unwrap_err(),
            IdentityError::TooMany {
                what: "guardian approvals",
                ..
            }
        ));
        recover(1).expect("one guardian of one agrees");
    }

    /// After a guardian recovery the lost key issues and revokes nothing in
    /// the DID's name, and the key that replaced it does both.
    #[test]
    fn a_recovered_did_is_spoken_for_by_its_new_key_alone() {
        // The DID's own address may or may not be one of its methods.
        for listed in [true, false] {
            let mut registry = IdentityRegistry::new();
            let (subject, guardian, new) = (addr(1), addr(5), addr(7));
            let methods = if listed {
                vec![VerificationMethod::new(
                    *subject.as_bytes(),
                    MethodKind::AccountPolicy,
                )]
            } else {
                vec![VerificationMethod::new([9; 32], MethodKind::AccountPolicy)]
            };
            let record = IdentityRecord::new(subject, methods, vec![guardian], 1).unwrap();
            registry
                .apply(&ConsensusKind::PoA, IdentityOp::Register { record }, 100)
                .unwrap();
            let own = |issued_at: u64| {
                let mut c = credential().0;
                (c.issuer, c.subject, c.issued_at) = (subject, subject, issued_at);
                c
            };
            let mut run = |from: &Address, tx: IdentityTx| {
                execute_identity_tx(&mut registry, from, tx, &ConsensusKind::PoA, 200, 1)
            };
            let issue = |credential| IdentityTx::Issue {
                credential,
                consent: None,
            };
            run(&subject, issue(own(100))).expect("the DID speaks for itself");
            assert!(run(&new, issue(own(101))).is_err());
            let recover = IdentityTx::Recover {
                subject,
                new_key: *new.as_bytes(),
                approvals: vec![],
            };
            run(&guardian, recover).expect("one guardian is the quorum");
            let revoke = IdentityTx::Revoke {
                credential: own(100),
            };
            for refused in [issue(own(101)), revoke.clone()] {
                assert!(matches!(
                    run(&subject, refused),
                    Err(IdentityError::BadApproval(_))
                ));
            }
            run(&new, revoke).expect("the new key revokes what the DID issued");
            run(&new, issue(own(101))).expect("the new key issues for the DID");
        }
    }

    #[test]
    fn identity_registry_caps_credential_roots_per_subject() {
        let mut registry = IdentityRegistry::new();
        let subject = Address::from([0x61u8; 32]);
        let issuer = Address::from([0x62u8; 32]);
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Register {
                    record: IdentityRecord::new(
                        subject,
                        vec![VerificationMethod::new(
                            [1u8; 32],
                            MethodKind::AccountPolicy,
                        )],
                        vec![],
                        0,
                    )
                    .unwrap(),
                },
                0,
            )
            .unwrap();
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Register {
                    record: IdentityRecord::new(
                        issuer,
                        vec![VerificationMethod::new(
                            [2u8; 32],
                            MethodKind::AccountPolicy,
                        )],
                        vec![],
                        0,
                    )
                    .unwrap(),
                },
                0,
            )
            .unwrap();
        for idx in 0u64..256 {
            let mut salt = [0u8; 32];
            salt[..8].copy_from_slice(&idx.to_le_bytes());
            let cred = CredentialCommitment {
                issuer,
                subject,
                schema: "cap".to_string(),
                fields: vec![FieldCommitment {
                    name: "seq".to_string(),
                    commitment: field_commitment("cap", "seq", &salt, &[0xAB; 32]),
                }],
                issued_at: idx,
                expires_at: None,
            };
            registry
                .apply(
                    &ConsensusKind::PoA,
                    IdentityOp::Issue { credential: cred },
                    idx,
                )
                .unwrap();
        }
        let overflow = CredentialCommitment {
            issuer,
            subject,
            schema: "cap".to_string(),
            fields: vec![FieldCommitment {
                name: "seq".to_string(),
                commitment: field_commitment("cap", "seq", &[0xFF; 32], &[0xCD; 32]),
            }],
            issued_at: 256,
            expires_at: None,
        };
        assert!(matches!(
            registry.apply(
                &ConsensusKind::PoA,
                IdentityOp::Issue {
                    credential: overflow
                },
                256
            ),
            Err(IdentityError::BadApproval(_))
        ));
    }

    #[test]
    fn a_relay_tampered_counter_cannot_enter_through_register() {
        // The counters ride the transaction payload outside the signing
        // preimage; the door refuses anything a fresh record cannot have.
        let mut registry = IdentityRegistry::new();
        let mut record = subject_record();
        record.issued_credentials = u64::MAX;
        assert!(matches!(
            registry.apply(&ConsensusKind::PoA, IdentityOp::Register { record }, 0),
            Err(IdentityError::BadApproval(_))
        ));
        let mut record = subject_record();
        record.recovery_nonce = 1;
        assert!(matches!(
            registry.apply(&ConsensusKind::PoA, IdentityOp::Register { record }, 0),
            Err(IdentityError::BadApproval(_))
        ));
        assert!(registry.record(&addr(1)).is_none());
    }

    #[test]
    fn oversized_method_guardian_and_field_vectors_are_refused() {
        // 33 methods: one over the ceiling.
        let methods: Vec<VerificationMethod> = (0u8..33)
            .map(|i| VerificationMethod::new([i; 32], MethodKind::AccountPolicy))
            .collect();
        let err = IdentityRecord::new(addr(1), methods, vec![], 0).unwrap_err();
        assert!(matches!(
            err,
            IdentityError::TooMany {
                what: "verification methods",
                ..
            }
        ));

        // 33 guardians: one over the ceiling.
        let guardians: Vec<Address> = (2u8..35).map(addr).collect();
        let err = IdentityRecord::new(addr(1), one_method(), guardians, 2).unwrap_err();
        assert!(matches!(
            err,
            IdentityError::TooMany {
                what: "guardians",
                ..
            }
        ));

        // 65 credential fields: one over the ceiling; the registry root
        // re-hashes every field each block, so this length is consensus work.
        let fields: Vec<FieldCommitment> = (0u8..65)
            .map(|i| FieldCommitment {
                name: format!("f{i}"),
                commitment: [i; 32],
            })
            .collect();
        let cred = CredentialCommitment {
            issuer: addr(1),
            subject: addr(1),
            schema: "cap".to_string(),
            fields,
            issued_at: 0,
            expires_at: None,
        };
        assert!(matches!(
            cred.validate().unwrap_err(),
            IdentityError::TooMany {
                what: "credential fields",
                ..
            }
        ));
    }

    #[test]
    fn reissuing_one_root_under_fresh_timestamps_cannot_pass_the_subject_ceiling() {
        let mut registry = IdentityRegistry::new();
        let subject = Address::from([0x63u8; 32]);
        registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Register {
                    record: IdentityRecord::new(
                        subject,
                        vec![VerificationMethod::new(
                            [3u8; 32],
                            MethodKind::AccountPolicy,
                        )],
                        vec![],
                        0,
                    )
                    .unwrap(),
                },
                0,
            )
            .unwrap();
        // The SAME credential root, re-issued under 256 fresh timestamps:
        // the distinct-root cap never trips, the issue counter must.
        let cred_at = |t: u64| CredentialCommitment {
            issuer: subject,
            subject,
            schema: "same".to_string(),
            fields: vec![FieldCommitment {
                name: "k".to_string(),
                commitment: [0x5A; 32],
            }],
            issued_at: t,
            expires_at: None,
        };
        for t in 0u64..256 {
            registry
                .apply(
                    &ConsensusKind::PoA,
                    IdentityOp::Issue {
                        credential: cred_at(t),
                    },
                    t,
                )
                .unwrap();
        }
        let err = registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Issue {
                    credential: cred_at(256),
                },
                256,
            )
            .unwrap_err();
        assert!(matches!(err, IdentityError::BadApproval(_)));

        // Expired and revoked credentials release their global map slots on later issuances
        // while keeping revoked IDs recorded in `revoked`.
        let mut bounded = IdentityRegistry::new();
        let s1 = addr(41);
        let s2 = addr(42);
        for (s, k) in [(s1, 41u8), (s2, 42u8)] {
            bounded
                .apply(
                    &ConsensusKind::PoA,
                    IdentityOp::Register {
                        record: IdentityRecord::new(
                            s,
                            vec![VerificationMethod::new([k; 32], MethodKind::AccountPolicy)],
                            vec![],
                            0,
                        )
                        .unwrap(),
                    },
                    0,
                )
                .unwrap();
        }
        let exp_cred = CredentialCommitment {
            issuer: s1,
            subject: s1,
            schema: "ephemeral".to_string(),
            fields: vec![FieldCommitment {
                name: "f".to_string(),
                commitment: [0x77; 32],
            }],
            issued_at: 1,
            expires_at: Some(5),
        };
        let exp_id = credential_id(&exp_cred);
        bounded
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Issue {
                    credential: exp_cred.clone(),
                },
                1,
            )
            .unwrap();
        bounded
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Revoke {
                    credential: exp_cred,
                },
                2,
            )
            .unwrap();
        let next_cred = CredentialCommitment {
            issuer: s2,
            subject: s2,
            schema: "live".to_string(),
            fields: vec![FieldCommitment {
                name: "f".to_string(),
                commitment: [0x88; 32],
            }],
            issued_at: 10,
            expires_at: Some(100),
        };
        bounded
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Issue {
                    credential: next_cred,
                },
                10,
            )
            .unwrap();
        assert!(
            bounded.is_revoked(&exp_id),
            "revocation marker must persist after reclaiming the expired/revoked credential slot"
        );
        assert!(
            bounded.credential(&exp_id).is_none(),
            "revoked/expired credential entry must be reclaimed from the active credentials pool"
        );
    }

    #[test]
    fn the_low_level_mutation_door_refuses_unsigned_recovery() {
        let mut registry = IdentityRegistry::default();
        let record = IdentityRecord::new(
            addr(1),
            vec![VerificationMethod::new(
                [1u8; 32],
                MethodKind::AccountPolicy,
            )],
            vec![addr(2), addr(3)],
            2,
        )
        .unwrap();
        registry
            .apply(&ConsensusKind::PoA, IdentityOp::Register { record }, 10)
            .unwrap();
        let root_before = registry.root();

        let err = registry
            .apply(
                &ConsensusKind::PoA,
                IdentityOp::Recover {
                    subject: addr(1),
                    new_key: [9u8; 32],
                    approvals: vec![addr(2), addr(3)],
                },
                20,
            )
            .expect_err("unsigned IdentityOp::Recover through apply must be refused");
        assert!(
            matches!(err, IdentityError::BadApproval(_)),
            "expected BadApproval refusal on unsigned recovery door, got {err:?}"
        );
        assert_eq!(
            registry.root(),
            root_before,
            "refused unsigned recovery must not mutate registry state"
        );
        assert_eq!(registry.recovery_nonce_of(&addr(1)), 0);
        assert!(
            registry
                .record(&addr(1))
                .unwrap()
                .live_method(&[1u8; 32], 20)
                .is_some(),
            "original key must remain live after refused unsigned recovery"
        );
    }

    #[test]
    fn guardian_recovery_refuses_revoked_key_resurrection() {
        let mut registry = IdentityRegistry::default();
        let record = IdentityRecord::new(
            addr(1),
            vec![VerificationMethod::new(
                [1u8; 32],
                MethodKind::AccountPolicy,
            )],
            vec![addr(2), addr(3)],
            2,
        )
        .unwrap();
        registry
            .apply(&ConsensusKind::PoA, IdentityOp::Register { record }, 5)
            .unwrap();

        registry
            .guardian_recovery(addr(1), [2u8; 32], &[addr(2), addr(3)], 10)
            .unwrap();
        let root_before = registry.root();

        let err = registry
            .guardian_recovery(addr(1), [1u8; 32], &[addr(2), addr(3)], 20)
            .expect_err("rotating back to a previously revoked key_id must be refused");
        assert!(
            matches!(err, IdentityError::DuplicateKeyId { .. }),
            "expected DuplicateKeyId when resurrecting a revoked key handle, got {err:?}"
        );
        assert_eq!(
            registry.root(),
            root_before,
            "refused revoked-key resurrection must leave registry state untouched"
        );
        assert_eq!(registry.recovery_nonce_of(&addr(1)), 1);
        registry
            .record(&addr(1))
            .unwrap()
            .validate()
            .expect("record must remain structurally valid");
    }

    #[test]
    fn guardian_recovery_enforces_the_per_did_method_ceiling() {
        let mut registry = IdentityRegistry::default();
        let record = IdentityRecord::new(
            addr(1),
            vec![VerificationMethod::new(
                [1u8; 32],
                MethodKind::AccountPolicy,
            )],
            vec![addr(2), addr(3)],
            2,
        )
        .unwrap();
        registry
            .apply(&ConsensusKind::PoA, IdentityOp::Register { record }, 1)
            .unwrap();

        for step in 2..=(MAX_IDENTITY_METHODS as u8) {
            registry
                .guardian_recovery(
                    addr(1),
                    [step; 32],
                    &[addr(2), addr(3)],
                    u64::from(step) * 10,
                )
                .unwrap();
        }
        assert_eq!(
            registry.record(&addr(1)).unwrap().methods.len(),
            MAX_IDENTITY_METHODS
        );
        registry
            .record(&addr(1))
            .unwrap()
            .validate()
            .expect("record at MAX_IDENTITY_METHODS ceiling must validate");
        let root_before = registry.root();

        let overflow_key = [(MAX_IDENTITY_METHODS as u8) + 1; 32];
        let err = registry
            .guardian_recovery(addr(1), overflow_key, &[addr(2), addr(3)], 9_999)
            .expect_err("guardian_recovery must refuse exceeding MAX_IDENTITY_METHODS");
        assert!(
            matches!(
                err,
                IdentityError::TooMany {
                    what: "verification methods",
                    max: MAX_IDENTITY_METHODS,
                    ..
                }
            ),
            "expected TooMany verification methods refusal, got {err:?}"
        );
        assert_eq!(
            registry.root(),
            root_before,
            "ceiling refusal must not revoke live methods or spend recovery_nonce"
        );
        assert_eq!(
            registry.recovery_nonce_of(&addr(1)),
            (MAX_IDENTITY_METHODS - 1) as u64
        );
        assert!(
            registry
                .record(&addr(1))
                .unwrap()
                .live_method(&[MAX_IDENTITY_METHODS as u8; 32], 9_999)
                .is_some(),
            "last valid rotated key must still be live after ceiling refusal"
        );
        registry
            .record(&addr(1))
            .unwrap()
            .validate()
            .expect("record must still pass validate() after refused overflow rotation");
    }

    #[test]
    fn guardian_recovery_and_validate_refuse_all_zero_key_handles() {
        let zero_record = IdentityRecord::new(
            addr(1),
            vec![VerificationMethod::new(
                [0u8; 32],
                MethodKind::AccountPolicy,
            )],
            vec![],
            0,
        );
        let zero_reg_err =
            zero_record.expect_err("registering an all-zero verification key handle must fail");
        assert!(
            matches!(zero_reg_err, IdentityError::BadApproval(_)),
            "expected BadApproval on all-zero initial method key_id, got {zero_reg_err:?}"
        );

        let mut registry = IdentityRegistry::default();
        let record = IdentityRecord::new(
            addr(1),
            vec![VerificationMethod::new(
                [1u8; 32],
                MethodKind::AccountPolicy,
            )],
            vec![addr(2), addr(3)],
            2,
        )
        .unwrap();
        registry
            .apply(&ConsensusKind::PoA, IdentityOp::Register { record }, 10)
            .unwrap();
        let root_before = registry.root();

        let err = registry
            .guardian_recovery(addr(1), [0u8; 32], &[addr(2), addr(3)], 20)
            .expect_err("rotating a DID to an all-zero key handle must be refused");
        assert!(
            matches!(err, IdentityError::BadApproval(_)),
            "expected BadApproval on all-zero replacement key_id, got {err:?}"
        );
        assert_eq!(
            registry.root(),
            root_before,
            "refused all-zero recovery must not mutate registry state"
        );
        assert_eq!(registry.recovery_nonce_of(&addr(1)), 0);
        assert!(
            registry
                .record(&addr(1))
                .unwrap()
                .live_method(&[1u8; 32], 20)
                .is_some(),
            "original key must remain live after refused all-zero recovery"
        );
    }

    #[test]
    fn a_zero_subject_guardian_or_key_is_refused() {
        let key = VerificationMethod::new([0x11; 32], MethodKind::AccountPolicy);
        let one = Address::from([1u8; 32]);
        let two = Address::from([2u8; 32]);
        assert!(IdentityRecord::new(Address::zero(), vec![key.clone()], vec![two], 1).is_err());
        assert!(IdentityRecord::new(one, vec![key], vec![Address::zero()], 1).is_err());
        assert!(IdentityRecord::new(
            one,
            vec![VerificationMethod::new(
                [0u8; 32],
                MethodKind::AccountPolicy
            )],
            vec![two],
            1,
        )
        .is_err());
    }

    /// Registrations, issues, revocations and recoveries at a moving epoch,
    /// held against plain maps that are walked for every answer. What the
    /// indexes say is what the walk says, a refusal writes nothing, and a
    /// registry read back from its file has the same root.
    #[test]
    fn a_random_history_keeps_the_indexes_and_the_root_of_the_rows() {
        type Plain = std::collections::BTreeMap<String, CredentialCommitment>;
        let mut seed = 0x5EED_0BAD_1234_0001_u64;
        let mut next = move |below: u64| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(9);
            (seed >> 33) % below
        };
        let mut reg = IdentityRegistry::new();
        let (mut pool, mut revoked) = (Plain::new(), BTreeSet::<String>::new());
        let mut seen: Vec<CredentialCommitment> = Vec::new();
        let (mut issued, mut again, mut pruned) = (0, 0, 0);
        for step in 0..2_500_u64 {
            let now = 10 + step / 25;
            let who = |n: u64| addr(n as u8 + 1);
            let before = (reg.clone(), reg.root());
            let gone = |id: &String, c: &CredentialCommitment, revoked: &BTreeSet<String>| {
                revoked.contains(id) || c.expires_at.is_some_and(|exp| exp <= now)
            };
            let done = match next(10) {
                0 => {
                    let subject = who(next(6));
                    let method = VerificationMethod::new([7; 32], MethodKind::AccountPolicy);
                    let guardians = vec![addr(90), addr(91)];
                    let record = IdentityRecord::new(subject, vec![method], guardians, 1).unwrap();
                    let known = reg.record(&subject).is_some();
                    let op = IdentityOp::Register { record };
                    let done = reg.apply(&ConsensusKind::PoA, op, now);
                    assert_eq!(done.is_err(), known);
                    done
                }
                1..=6 => {
                    let credential = if next(5) == 0 && !seen.is_empty() {
                        seen[next(seen.len() as u64) as usize].clone()
                    } else {
                        CredentialCommitment {
                            issuer: who(next(7)),
                            subject: who(next(7)),
                            schema: "degree".into(),
                            fields: vec![FieldCommitment {
                                name: "f".into(),
                                commitment: [next(4) as u8 + 1; 32],
                            }],
                            issued_at: now - next(3),
                            expires_at: (next(3) > 0).then(|| now + next(12)),
                        }
                    };
                    let id = hex32(&credential_id(&credential));
                    let known = |who: &Address| reg.record(who).is_some();
                    let full = reg
                        .record(&credential.subject)
                        .is_some_and(|r| r.issued_credentials >= 256);
                    let due = known(&credential.subject)
                        && (known(&credential.issuer))
                        && credential
                            .expires_at
                            .is_none_or(|exp| exp > credential.issued_at)
                        && !pool.contains_key(&id)
                        && !revoked.contains(&id)
                        && !full;
                    let ended: Vec<String> = pool
                        .iter()
                        .filter(|(id, c)| gone(id, c, &revoked))
                        .map(|(id, _)| id.clone())
                        .collect();
                    assert_eq!(reg.prunable_credential_ids(now), ended);
                    let op = IdentityOp::Issue {
                        credential: credential.clone(),
                    };
                    let done = reg.apply(&ConsensusKind::PoA, op, now);
                    assert_eq!(done.is_ok(), due, "{done:?}");
                    if due {
                        for id in &ended {
                            pool.remove(id);
                        }
                        pruned += ended.len();
                        issued += 1;
                        pool.insert(id, credential.clone());
                        seen.push(credential);
                    }
                    done
                }
                7 | 8 if !seen.is_empty() => {
                    let credential = seen[next(seen.len() as u64) as usize].clone();
                    let id = hex32(&credential_id(&credential));
                    let due = pool.contains_key(&id) && !revoked.contains(&id);
                    let op = IdentityOp::Revoke { credential };
                    let done = reg.apply(&ConsensusKind::PoA, op, now);
                    assert_eq!(done.is_ok(), due);
                    if due {
                        revoked.insert(id);
                    } else {
                        again += 1;
                    }
                    done
                }
                _ => reg.guardian_recovery(who(next(6)), [next(200) as u8; 32], &[addr(90)], now),
            };
            if done.is_err() {
                assert_eq!((&reg, reg.root()), (&before.0, before.1));
            } else {
                assert_ne!(reg.root(), before.1);
            }
            assert!(reg.credentials.iter().eq(pool.iter()));
            assert!(reg.revoked.keys().eq(revoked.iter()));
            if step % 50 == 0 {
                let json = serde_json::to_string(&reg).unwrap();
                let back: IdentityRegistry = serde_json::from_str(&json).unwrap();
                assert_eq!((&back, back.root()), (&reg, reg.root()));
                let index = |r: &IdentityRegistry| {
                    let IdentityIndex {
                        by_expiry,
                        by_issuer,
                        revoked,
                        tree,
                    } = r.index.clone();
                    (by_expiry, by_issuer, revoked, tree.len())
                };
                assert_eq!(index(&back), index(&reg));
                assert_eq!(serde_json::to_string(&back).unwrap(), json);
            }
        }
        assert!(
            issued > 300 && again > 50 && pruned > 100,
            "{issued} {again} {pruned}"
        );
    }

    #[test]
    fn a_registry_holding_only_retired_subjects_is_not_empty() {
        let mut reg = IdentityRegistry::new();
        let empty_root = reg.root();
        assert!(reg.is_empty());
        reg.retire(Address::from([0x77u8; 32]));
        assert_ne!(reg.root(), empty_root);
        assert!(!reg.is_empty(), "emptiness must agree with the root");
    }
}
