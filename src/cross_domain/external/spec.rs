//! The external-domain adapter interface: the contract a third party writes
//! against when they want Budlum to read finality from their system.
//!
//! # The abstraction level, and why it sits where it does
//!
//! The interface is deliberately *not* "give us your block header". A header
//! is a format, and formats are what change: a hard fork renames fields, a
//! new client serialises differently, a proof system changes its encoding. An
//! adapter that is handed a header must be updated for every such change, and
//! every update is a Budlum release.
//!
//! It is also not "give us a boolean". A boolean hides the security backing,
//! and the backing is the only thing a reader needs in order to price risk.
//!
//! So the boundary is exactly one step above both: an adapter takes **raw
//! evidence** (opaque bytes it alone understands, plus the two facts Budlum
//! needs in order to index it) and returns a **finality attestation** - a
//! height, a state root, a timestamp in the external system's own unit, and a
//! machine-readable statement of *what is backing this claim*. Everything
//! about the external system's internals stays inside the adapter; everything
//! a consumer needs stays in the attestation.
//!
//! # What the interface refuses to include
//!
//! - **No opinion about the domain.** Budlum does not decide whether a domain
//!   is good. It decides whether the evidence is a valid proof under the
//!   adapter's own declared rules. The profile a user sees
//!   (see [`crate::cross_domain::external::profile`]) is read off the domain's
//!   own registration; none of it is a score computed by us.
//! - **No fallback to "assume valid".** Every refusal path in this module
//!   returns an error. There is no `unwrap_or(default)`, no
//!   `unwrap_or_else(|| true)`, and no branch that treats an unparsable
//!   payload as an empty-but-acceptable one.
//! - **No version drift.** An adapter declares the evidence versions it
//!   accepts. An unknown version is a hard refusal, never a best-effort
//!   reinterpretation - see [`crate::cross_domain::external::versioning`].

use crate::core::address::Address;
use crate::crypto::facts::{CryptoObserver, ObservedScheme};
use crate::domain::types::Hash32;
use serde::{Deserialize, Serialize};

pub use crate::crypto::facts::AssumptionClass;

/// The identity of an adapter. Stable across upgrades of the adapter itself,
/// because it is the key the domain registry and every stored attestation
/// point at. Changing it is a new adapter, not a new version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AdapterId(pub [u8; 32]);

impl AdapterId {
    /// Derives an id from a human-readable name. Two adapters that want the
    /// same id must want the same name; the derivation is public so anybody
    /// can check that a registration means what it says.
    #[must_use]
    pub fn from_name(name: &str) -> Self {
        Self(crate::core::hash::hash_fields_bytes(&[
            b"bud-external-adapter-id-v1",
            name.as_bytes(),
        ]))
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The identity of a registered external domain. Distinct from [`AdapterId`]:
/// one adapter can serve many domains (one Ethereum verifier, ten networks),
/// and the bond, the profile and the status all live per domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DomainKey(pub [u8; 32]);

impl DomainKey {
    #[must_use]
    pub fn from_parts(adapter: &AdapterId, network: &str) -> Self {
        Self(crate::core::hash::hash_fields_bytes(&[
            b"bud-external-domain-v1",
            adapter.as_bytes(),
            network.as_bytes(),
        ]))
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// String map-key form, so `BTreeMap<DomainKey, _>` survives `serde_json`.
/// A named key type carries its own impl next to its definition (the same
/// convention `ContentId` and `AiRequestId` follow); the 64-hex form matches
/// the bare `[u8; 32]` impl in `core::map_keys`.
impl crate::core::map_keys::MapKey for DomainKey {
    fn to_key_string(&self) -> String {
        hex::encode(self.0)
    }
    fn from_key_string(s: &str) -> Result<Self, String> {
        crate::core::map_keys::parse_hex32(s).map(Self)
    }
}

/// What the external system hands over. `payload` is opaque to Budlum: only
/// the adapter that declares itself for it knows how to read it. The two
/// declared fields beside it exist so the network can index, deduplicate and
/// replay evidence without invoking the adapter at all.
///
/// A lying `declared_height` or `declared_root` is not a vulnerability - the
/// adapter must derive both from the payload and refuse a mismatch, which
/// [`VerificationPolicy::require_declared_match`] turns from a convention
/// into a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawConsensusEvidence {
    pub adapter: AdapterId,
    /// The evidence format's own version. Carried in the envelope rather than
    /// sniffed from the payload: a version that has to be guessed is a version
    /// that can be guessed wrong, and a wrong guess is a silent
    /// reinterpretation of somebody else's consensus.
    pub evidence_version: u32,
    /// The external network this evidence is from, so one adapter binary can
    /// serve several networks without ambiguity.
    pub network: String,
    pub payload: Vec<u8>,
    pub declared_height: u64,
    pub declared_root: [u8; 32],
    /// Who carried this evidence in. Bonding and slashability attach to this
    /// address, never to the adapter's author.
    pub submitter: Address,
}

impl RawConsensusEvidence {
    /// The digest this evidence is identified by. Everything that must not
    /// be replayed - attestations, receipts, slashings - commits to this, not
    /// to the payload bytes, so that a re-encoding of the same evidence
    /// cannot become a second event.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let mut acc = crate::core::hash::hash_fields_bytes(&[
            b"bud-external-evidence-v1",
            self.adapter.as_bytes(),
            &self.evidence_version.to_le_bytes(),
            self.network.as_bytes(),
            &self.declared_height.to_le_bytes(),
            &self.declared_root,
            self.submitter.as_bytes(),
        ]);
        acc = crate::core::hash::hash_fields_bytes(&[&acc, &self.payload]);
        acc
    }

    /// Submitter-independent digest of the consensus claim bytes carried by
    /// this envelope. Two bonded provers carrying the identical adapter,
    /// version, network, declared height, declared root, and payload derive
    /// the same substance digest even though their `submitter` addresses (and
    /// therefore [`Self::digest`]) differ.
    #[must_use]
    pub fn substance_digest(&self) -> [u8; 32] {
        let head = crate::core::hash::hash_fields_bytes(&[
            b"BDLM_EXT_EVIDENCE_SUBSTANCE_V1",
            self.adapter.as_bytes(),
            &self.evidence_version.to_le_bytes(),
            self.network.as_bytes(),
            &self.declared_height.to_le_bytes(),
            &self.declared_root,
        ]);
        crate::core::hash::hash_fields_bytes(&[&head, &self.payload])
    }
}

/// What is actually holding a claim up. This is the field a consumer reads in
/// order to price risk, and the reason it is an enum rather than a number: a
/// "security score" would let us rank a 512-validator committee against a
/// million-validator set, and we would be wrong in a way nobody could check.
///
/// Each variant states its own unit, so a reader never has to guess whether
/// `threshold` means signatures, stake or work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecurityBacking {
    /// A signature set over the claim. `signers` counts distinct signers, and
    /// `required` is the threshold the external protocol itself defines.
    /// `slashable` is carried because it is the difference between "the
    /// signers lose money if they lie" and "the signers lose nothing": an
    /// Ethereum sync committee is the second, and a reader is entitled to know
    /// that without having to read the Altair spec.
    ///
    /// It answers an economic question, and it has to answer the same question
    /// in every domain or a consumer comparing two routes is comparing two
    /// different things. One domain legitimately needs more: where the slashing
    /// evidence works by extracting the signing key, the guarantee is only as
    /// strong as that signature, so a breakable scheme makes the stake
    /// unreachable in practice. An adapter that reads the field off the
    /// observed scheme for that reason says so at the site with a
    /// `SLASHABLE-DEPENDS-ON-SCHEME:` note, and the gate
    /// `slashable-is-not-quietly-a-scheme-claim` fails when one does it
    /// silently. `grep SLASHABLE-DEPENDS-ON-SCHEME` is the list. `scheme` names what the
    /// signers signed with: BLS12-381 for a sync committee, secp256k1
    /// for an EVM validator set, an ML-DSA scheme for a post-quantum one.
    SignatureSet {
        scheme: ObservedScheme,
        signers: u64,
        required: u64,
        total_weight: u128,
        slashable: bool,
    },
    /// Accumulated proof of work above the claimed height.
    Work { difficulty_bits: u32 },
    /// A validity proof. `system` names the proof system so a consumer can
    /// look up its assumptions rather than trust ours.
    Zk {
        system: ProofSystem,
        public_inputs_digest: [u8; 32],
    },
    /// A fixed, permissioned authority set.
    Authority { count: u64 },
    /// Nothing cryptographic: the domain has not yet produced backing this
    /// cycle. Carried rather than omitted so "no backing yet" is a visible
    /// state and not a zero that looks like a small amount of backing.
    None,
}

impl SecurityBacking {
    /// The scheme a verified claim of this backing rests on, `None` when the
    /// backing names none (work, a bare authority set, nothing yet).
    #[must_use]
    pub const fn observed_scheme(&self) -> Option<ObservedScheme> {
        match self {
            Self::SignatureSet { scheme, .. } => Some(*scheme),
            Self::Zk { system, .. } => Some(ObservedScheme::Proof(system.assumption_class())),
            Self::Work { .. } | Self::Authority { .. } | Self::None => None,
        }
    }
}

/// Proof systems this chain can reason about by name. Closed on purpose: an
/// unnamed proof system is one whose assumptions nobody has read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofSystem {
    /// The chain's own STARK-based zkVM.
    BudlumZkVm,
    /// Groth16 over BN254: cheap to verify on an EVM chain, trusted setup.
    /// An external label only: Budlum never verifies it, because a pairing-based
    /// SNARK is not allowed on a verification path.
    Groth16,
    /// PLONK-family: universal setup, larger proofs. An external label only,
    /// like [`ProofSystem::Groth16`].
    Plonk,
    /// STARK: transparent setup, larger proofs, no trusted ceremony.
    Stark,
}

impl ProofSystem {
    /// What the system's soundness rests on: Groth16 and PLONK on a
    /// pairing over an elliptic curve, the STARK systems on a hash function.
    #[must_use]
    /// WIRING: cross-domain surface - the relayer/bridge doors that read it land with their wiring.
    pub const fn assumption_class(self) -> AssumptionClass {
        match self {
            Self::Groth16 | Self::Plonk => AssumptionClass::ClassicalPairing,
            Self::Stark | Self::BudlumZkVm => AssumptionClass::Hash,
        }
    }
}

/// What Budlum commits to. Uniform across every external system, which is the
/// whole point: the global header, the cross-domain message lifecycle and the
/// presentation layer all consume this and nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalityAttestation {
    pub adapter: AdapterId,
    pub domain: DomainKey,
    /// Height in the external system's own numbering. Never rescaled into
    /// Budlum heights: two chains with different block times have no honest
    /// exchange rate, and a rescaled height silently invents one.
    pub height: u64,
    /// The external state root the evidence commits to.
    pub state_root: [u8; 32],
    /// Finality time in the external system's own unit (slot, epoch, round),
    /// plus the unit's name so nobody has to guess.
    pub finalized_at: u64,
    pub time_unit: TimeUnit,
    pub security: SecurityBacking,
    /// The evidence this attestation was derived from.
    pub evidence_digest: [u8; 32],
    /// The adapter version that produced it. An attestation stays verifiable
    /// after the adapter upgrades, because the version travels with it.
    pub adapter_version: u32,
    pub evidence_version: u32,
    /// The block hash the evidence actually covers: for
    /// a sync-committee update this is the signed header's root. `None`
    /// means the adapter cannot attest one and the bridge must refuse a
    /// commitment that claims one.
    #[serde(default)]
    pub attested_block_hash: Option<Hash32>,
    /// The event root the evidence covers, where the adapter's evidence has
    /// one (the ZK program's event digest).
    #[serde(default)]
    pub attested_event_root: Option<Hash32>,
    /// The transaction root the evidence covers, where the adapter's
    /// evidence has one.
    #[serde(default)]
    pub attested_tx_root: Option<Hash32>,
}

const fn encode_optional_root(root: Option<&Hash32>) -> [u8; 33] {
    let mut out = [0u8; 33];
    if let Some(bytes) = root {
        if let Some((tag, body)) = out.split_first_mut() {
            *tag = 1;
            body.copy_from_slice(bytes);
        }
    }
    out
}

fn optional_root_ct_eq(left: Option<&Hash32>, right: Option<&Hash32>) -> subtle::Choice {
    use subtle::ConstantTimeEq;
    let a = encode_optional_root(left);
    let b = encode_optional_root(right);
    a.ct_eq(&b)
}

impl FinalityAttestation {
    /// Canonical commitment over every consensus-binding field of this
    /// attestation (`domain`, `adapter`, `height`, `evidence_version`,
    /// `state_root`, and the presence-tagged block, event, and transaction
    /// sub-roots). Quorum agreement and contradiction tracking key on this
    /// digest so two provers that agree on `state_root` while diverging on any
    /// attested sub-root never coalesce into the same claim.
    #[must_use]
    pub fn claim_digest(&self) -> [u8; 32] {
        let block = encode_optional_root(self.attested_block_hash.as_ref());
        let event = encode_optional_root(self.attested_event_root.as_ref());
        let tx = encode_optional_root(self.attested_tx_root.as_ref());
        crate::core::hash::hash_fields_bytes(&[
            b"BDLM_EXT_CLAIM_DIGEST_V1",
            self.domain.as_bytes(),
            self.adapter.as_bytes(),
            &self.height.to_le_bytes(),
            &self.evidence_version.to_le_bytes(),
            &self.state_root,
            &block,
            &event,
            &tx,
        ])
    }

    /// Constant-time equality over `state_root` and all three optional
    /// sub-roots (`attested_block_hash`, `attested_event_root`,
    /// `attested_tx_root`). Returns `false` if any root or presence flag
    /// diverges.
    ///
    /// WIRING: the rule `ExternalFinalityAdapter::contradicts` applies when an
    /// adapter names none of its own.
    #[must_use]
    pub fn commits_same_roots(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq;
        let same_state = self.state_root.ct_eq(&other.state_root);
        let same_block = optional_root_ct_eq(
            self.attested_block_hash.as_ref(),
            other.attested_block_hash.as_ref(),
        );
        let same_event = optional_root_ct_eq(
            self.attested_event_root.as_ref(),
            other.attested_event_root.as_ref(),
        );
        let same_tx = optional_root_ct_eq(
            self.attested_tx_root.as_ref(),
            other.attested_tx_root.as_ref(),
        );
        bool::from(same_state & same_block & same_event & same_tx)
    }
}

/// Named so a reader can tell "slot 4" from "epoch 4" from "round 4".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TimeUnit {
    Slot,
    Epoch,
    Round,
    Height,
    UnixSeconds,
}

impl TimeUnit {
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Slot => "slot",
            Self::Epoch => "epoch",
            Self::Round => "round",
            Self::Height => "height",
            Self::UnixSeconds => "unix-seconds",
        }
    }
}

/// What an adapter declares about itself, at registration time. Everything a
/// third party must commit to before anybody trusts an attestation from them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterDescriptor {
    pub id: AdapterId,
    /// Human-readable name. Not the id; the id is derived from it.
    pub name: String,
    /// The adapter's own version. Independent of the evidence version: an
    /// adapter can be rewritten without the evidence format changing, and the
    /// evidence format can fork without the adapter changing.
    pub adapter_version: u32,
    /// Evidence versions this adapter will accept. Declared, not sniffed.
    pub accepted_evidence_versions: Vec<u32>,
    /// What kind of consensus the target system runs, in the target's own
    /// words. Carried for the profile; not used to decide anything.
    pub consensus_kind: String,
    /// What kind of finality the target offers.
    pub finality_kind: FinalityKind,
    /// How deep the adapter insists on going before it will call a height
    /// final. Declared so a consumer can see the depth before relying on it.
    pub required_depth: u64,
    /// The time unit the attestation's `finalized_at` is expressed in.
    pub time_unit: TimeUnit,
    /// Whether the adapter's proofs are checkable by anybody with the
    /// evidence, or require a trusted party. This is the single most
    /// important line in the profile.
    pub trust_model: TrustModel,
}

/// What the target system's finality actually is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FinalityKind {
    /// Probabilistic: deep enough that reversal is uneconomic, never
    /// impossible.
    Probabilistic,
    /// Economic: reversal costs a bonded amount.
    EconomicFinality,
    /// Protocol: the protocol itself marks the height irreversible.
    ProtocolFinality,
    /// Validity-proven: a proof, not a vote.
    Proven,
}

/// Who has to be honest for the attestation to be true.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustModel {
    /// Anybody with the evidence can check it. No honest party is assumed.
    Trustless,
    /// An honest majority of a known, bounded set is assumed.
    HonestMajority { set_size: u64 },
    /// A specific party must behave. Named, not hidden.
    TrustedParty,
}

/// Whether an adapter checks the bytes the external network itself signs, or
/// a Budlum model of that family.
///
/// `Network` is earned, not declared: the family must hold at least
/// [`WireClass::NETWORK_MIN_VECTORS`] real mainnet vectors in its vector
/// directory, re-fetchable from a public source, and its adapter must accept
/// them. Every other family is `FamilyModel`: its guarantee is labelled as a
/// model of the family in RPC and docs and is never presented as the real
/// network's finality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireClass {
    /// The adapter verifies the external network's own signed bytes.
    Network,
    /// The adapter verifies Budlum's own encoding of the family.
    FamilyModel,
}

impl WireClass {
    /// Real mainnet vectors a family needs before it is classed `Network`.
    ///
    /// Public: exposed for the test that counts each `Network` family's vectors; the
    /// class of a family is fixed in code.
    pub const NETWORK_MIN_VECTORS: usize = 3;

    /// The label RPC and docs carry.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Network => "network",
            Self::FamilyModel => "family-model",
        }
    }
}

/// Rules the caller imposes on a verification. Separated from the adapter so
/// that a domain can be read more strictly than its adapter requires - a
/// bridge holding funds wants more depth than a display surface does - without
/// the adapter having to know who is asking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationPolicy {
    /// Refuse unless the evidence reaches at least this depth.
    pub min_depth: u64,
    /// Refuse unless the evidence's declared height and root match what the
    /// adapter derives from the payload. On by default in every caller here:
    /// the declaration is the only thing the network indexed before invoking
    /// the adapter, so a mismatch means the index and the truth disagree.
    pub require_declared_match: bool,
    /// Refuse evidence older than this many of the target's time units.
    pub max_age: u64,
    /// The target's current time, supplied by the caller so the adapter has
    /// no clock of its own. An adapter that reads a wall clock cannot be
    /// replayed deterministically, and cannot be tested.
    pub now: u64,
    /// Refuse unless the backing reaches this shape. Lets a caller say "I
    /// will not accept an unslashable signature set" without naming a system.
    pub require_slashable: bool,
}

impl VerificationPolicy {
    /// The policy every caller in this tree starts from. Deliberately strict:
    /// a caller loosens it on purpose, in writing, at the call site.
    ///
    /// For **vote-based** domains. Depth is a proxy for security in a system
    /// whose finality is a vote; a proven domain does not need the proxy, and
    /// asking one for depth makes it refuse - see [`Self::proven`].
    #[must_use]
    pub const fn strict(now: u64) -> Self {
        Self {
            min_depth: 1,
            require_declared_match: true,
            max_age: 0,
            now,
            require_slashable: false,
        }
    }

    /// The policy an adapter re-runs its own verification under before it
    /// reads a field out of evidence it already accepted: every structural,
    /// cryptographic and anchor rule applies, and none of the caller's depth,
    /// freshness, declaration or slashability preferences does. A field is
    /// read only from bytes this policy accepts.
    #[must_use]
    pub const fn reverification() -> Self {
        Self {
            min_depth: 0,
            require_declared_match: false,
            max_age: 0,
            now: 0,
            require_slashable: false,
        }
    }

    /// The policy for a **proven** domain: one whose finality is a validity
    /// proof rather than a vote.
    ///
    /// `min_depth` is zero because depth is not a property of a proof - it is
    /// valid or it is not. A proven adapter refuses a non-zero `min_depth`
    /// rather than ignoring it, so that a caller who asks for depth is told
    /// they are asking for something this attestation cannot give instead of
    /// silently receiving an attestation without it.
    ///
    /// `require_slashable` is false for the same reason: there is nobody to
    /// slash.
    #[must_use]
    pub const fn proven(now: u64) -> Self {
        Self {
            min_depth: 0,
            require_declared_match: true,
            max_age: 0,
            now,
            require_slashable: false,
        }
    }

    /// Whether this policy admits a backing an adapter attested.
    ///
    /// The rule every adapter in this tree applies, stated once: when the
    /// caller requires slashable backing, only a signature set whose signers
    /// hold a bond the chain can take satisfies it. Accumulated work costs
    /// energy but no miner has a bond Budlum can confiscate; a validity proof
    /// is valid or it is not, nobody is slashed for it; an authority set and
    /// an empty backing name nobody at all. Each adapter refuses these itself
    /// when asked for a bond, and the registry re-applies the same rule after
    /// the adapter returns, so an adapter that forgets does not open the door.
    ///
    /// # Errors
    ///
    /// [`AdapterError::UnslashableBacking`] when `require_slashable` is set
    /// and `security` is anything but a slashable signature set.
    pub const fn admits_backing(&self, security: &SecurityBacking) -> Result<(), AdapterError> {
        if !self.require_slashable {
            return Ok(());
        }
        match security {
            SecurityBacking::SignatureSet {
                slashable: true, ..
            } => Ok(()),
            SecurityBacking::SignatureSet {
                slashable: false, ..
            }
            | SecurityBacking::Work { .. }
            | SecurityBacking::Zk { .. }
            | SecurityBacking::Authority { .. }
            | SecurityBacking::None => Err(AdapterError::UnslashableBacking),
        }
    }
}

/// Why a verification was refused. Every variant names the rule, so a refusal
/// can be logged, metered and tested without reading the adapter's source.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AdapterError {
    /// The evidence names an adapter that is not this one.
    #[error("evidence names adapter {found}, this adapter is {expected}")]
    WrongAdapter { expected: String, found: String },
    /// The evidence format version is not one this adapter accepts.
    #[error("evidence version {version} is not accepted; accepted: {accepted}")]
    UnsupportedEvidenceVersion { version: u32, accepted: String },
    /// The payload could not be read at all.
    #[error("payload is unreadable at offset {offset}: {reason}")]
    Malformed { offset: usize, reason: String },
    /// The payload was read but does not satisfy the target's own rules.
    #[error("consensus rule refused: {rule}")]
    ConsensusRule { rule: String },
    /// The declared height or root disagrees with the derived one.
    #[error("declared {field} does not match what the payload derives")]
    DeclarationMismatch { field: &'static str },
    /// Not deep enough for the caller's policy.
    #[error("depth {observed} is below the required {required}")]
    InsufficientDepth { observed: u64, required: u64 },
    /// Older than the caller allows.
    #[error("evidence age {age} exceeds the allowed {max_age}")]
    Stale { age: u64, max_age: u64 },
    /// The backing is not slashable and the caller required slashable backing.
    #[error("the caller requires slashable backing; this evidence's backing is not")]
    UnslashableBacking,
    /// A cryptographic check failed.
    #[error("cryptographic verification failed: {what}")]
    Crypto { what: String },
    /// The adapter itself is in a state where it must refuse - for example a
    /// build without the crypto feature it needs. Refusing is the behaviour;
    /// guessing would be the bug.
    #[error("adapter cannot serve this request: {reason}")]
    Unavailable { reason: String },
}

/// The interface itself. Three methods are required. Optional methods default
/// to claims that are safe when an implementation says nothing: no golden
/// sample, no parent binding, and no pinned trust anchor.
pub trait ExternalFinalityAdapter: Send + Sync {
    /// Who this adapter says it is. Read at registration and compared on every
    /// call, so an adapter cannot be swapped under a domain that already
    /// points at an id.
    fn descriptor(&self) -> AdapterDescriptor;

    /// Reads raw evidence and produces the attestation Budlum commits to.
    ///
    /// # Errors
    ///
    /// Any [`AdapterError`]. Implementations must refuse rather than
    /// approximate: there is no partial attestation.
    fn verify(
        &self,
        evidence: &RawConsensusEvidence,
        policy: &VerificationPolicy,
    ) -> Result<FinalityAttestation, AdapterError>;

    /// [`Self::verify`], reporting the schemes the verification checked to
    /// `observer`. Nothing is reported for a refused evidence.
    ///
    /// The default reports the scheme the attestation's backing names. An
    /// adapter that checks more than its backing says (an EVM validator set
    /// signs with secp256k1 and the committee that finalises it with BLS)
    /// overrides this and names each one at the point it checks it.
    ///
    /// # Errors
    ///
    /// Whatever [`Self::verify`] refuses with.
    fn verify_observed(
        &self,
        evidence: &RawConsensusEvidence,
        policy: &VerificationPolicy,
        observer: &mut dyn CryptoObserver,
    ) -> Result<FinalityAttestation, AdapterError> {
        let attestation = self.verify(evidence, policy)?;
        if let Some(scheme) = attestation.security.observed_scheme() {
            observer.observe(scheme);
        }
        Ok(attestation)
    }

    /// The negative cases this adapter must refuse. Data, not code - see
    /// [`crate::cross_domain::external::selftest`] for why that distinction is
    /// the whole admission model.
    fn fault_probes(&self) -> Vec<crate::cross_domain::external::selftest::FaultProbe>;

    /// A canonical, known-good evidence sample for the current version. Used
    /// by the self-test harness to prove the adapter accepts what it should,
    /// so a probe suite that refuses everything is caught as the failure it
    /// is rather than passing by refusing.
    fn golden_evidence(&self) -> Option<RawConsensusEvidence> {
        None
    }

    /// The parent block digest this evidence binds, when the adapter's own
    /// verification checks one.
    ///
    /// This is the witness
    /// [`crate::cross_domain::external::falsity`] uses to refute an accepted
    /// attestation whose slot can no longer be re-proved - the abandoned-branch
    /// case. It is `None` by default, which is the honest default: an adapter
    /// that cannot bind a parent cannot answer an ancestry challenge, and
    /// guessing one would turn a slash into an unprovable claim.
    ///
    /// # Contract
    ///
    /// Callers invoke this only on evidence that [`Self::verify`] has already
    /// accepted, and an implementation must derive the digest from the same
    /// bytes `verify` checked - never from a caller-supplied field, and never
    /// from a value it did not authenticate. Returning `Some` claims "the proof
    /// I just verified binds this parent"; returning `None` claims nothing.
    fn attested_parent(&self, evidence: &RawConsensusEvidence) -> Option<[u8; 32]> {
        let _ = evidence;
        None
    }

    /// Whether `second`, verified for the slot `accepted` stands in, shows
    /// that one of the two is false.
    ///
    /// By default a slot has one true claim, so any difference in the roots is
    /// a contradiction. An adapter whose one block holds several claims the
    /// submitter may choose from (the shards of a block, the blobs of a
    /// namespace) overrides this: two claims out of one block are both true,
    /// and reading them as a contradiction takes the bond of an honest prover.
    fn contradicts(&self, accepted: &FinalityAttestation, second: &FinalityAttestation) -> bool {
        !second.commits_same_roots(accepted)
    }

    /// Returns `true` when this adapter instance holds a pinned trust anchor
    /// (validator committee, `PoW` checkpoint header, or ZK program/chain pin).
    ///
    /// The default is deliberately closed: a new or third-party adapter cannot
    /// claim an anchor merely by omitting this method. An implementation must
    /// derive `true` from its own instance state so
    /// [`crate::cross_domain::external::ExternalDomainFinalityBridge`] refuses
    /// unanchored evidence before evaluating untrusted bytes.
    fn has_pinned_trust_anchor(&self) -> bool {
        false
    }
}

/// Checks the [`ExternalFinalityAdapter::attested_parent`] contract on one
/// adapter: the verified golden binds `expected`, and the same evidence on
/// another network or with one payload byte flipped binds nothing.
#[cfg(test)]
pub(crate) fn assert_parent_is_read_only_from_verified_evidence(
    adapter: &dyn ExternalFinalityAdapter,
    golden: &RawConsensusEvidence,
    expected: [u8; 32],
) {
    assert_ne!(expected, [0u8; 32], "a fixture parent must be non-zero");
    assert!(
        adapter
            .verify(golden, &VerificationPolicy::reverification())
            .is_ok(),
        "the golden must verify"
    );
    assert_eq!(adapter.attested_parent(golden), Some(expected));

    let mut foreign = golden.clone();
    foreign.network.push_str("-foreign");
    assert_eq!(adapter.attested_parent(&foreign), None);

    for at in [golden.payload.len() / 3, golden.payload.len() / 2] {
        let mut flipped = golden.clone();
        if let Some(byte) = flipped.payload.get_mut(at) {
            *byte ^= 0x5A;
        }
        if adapter
            .verify(&flipped, &VerificationPolicy::reverification())
            .is_err()
        {
            assert_eq!(adapter.attested_parent(&flipped), None, "byte {at}");
        }
    }
}

#[cfg(test)]
mod policy_backing_tests {
    use super::{AdapterError, ProofSystem, SecurityBacking, VerificationPolicy};
    use crate::crypto::facts::ObservedScheme;
    use crate::crypto::scheme::SchemeId;

    fn bonded() -> SecurityBacking {
        SecurityBacking::SignatureSet {
            scheme: ObservedScheme::Scheme(SchemeId::ED25519),
            signers: 67,
            required: 67,
            total_weight: 100,
            slashable: true,
        }
    }

    fn unslashable() -> [SecurityBacking; 5] {
        [
            SecurityBacking::SignatureSet {
                scheme: ObservedScheme::Scheme(SchemeId::BLS12381_MINSIG),
                signers: 512,
                required: 342,
                total_weight: 512,
                slashable: false,
            },
            SecurityBacking::Work {
                difficulty_bits: 80,
            },
            SecurityBacking::Zk {
                system: ProofSystem::Stark,
                public_inputs_digest: [3; 32],
            },
            SecurityBacking::Authority { count: 4 },
            SecurityBacking::None,
        ]
    }

    /// Under the demand, exactly one shape passes: a slashable signature set.
    /// Work, a proof, an authority set, an empty backing and an unslashable
    /// set are refused with the one error every adapter uses for it.
    #[test]
    fn a_slashability_demand_admits_only_a_bonded_signature_set() {
        let demanding = VerificationPolicy {
            require_slashable: true,
            ..VerificationPolicy::strict(10)
        };
        assert_eq!(demanding.admits_backing(&bonded()), Ok(()));
        for security in unslashable() {
            assert_eq!(
                demanding.admits_backing(&security),
                Err(AdapterError::UnslashableBacking),
                "{security:?} must not satisfy require_slashable"
            );
        }
    }

    /// Without the demand the policy says nothing about the backing: every
    /// shape passes, so the rule refuses exactly what the caller asked for.
    #[test]
    fn without_the_demand_every_backing_is_admitted() {
        for policy in [
            VerificationPolicy::strict(10),
            VerificationPolicy::proven(10),
        ] {
            assert!(
                !policy.require_slashable,
                "the default policies make no demand"
            );
            assert_eq!(policy.admits_backing(&bonded()), Ok(()));
            for security in unslashable() {
                assert_eq!(policy.admits_backing(&security), Ok(()), "{security:?}");
            }
        }
    }

    /// An adapter that does not say it holds an anchor is read as holding
    /// none, so the bridge refuses its evidence before reading a byte.
    /// Silence is not a claim of trust.
    #[test]
    fn an_adapter_that_does_not_declare_an_anchor_is_read_as_unpinned() {
        use super::{
            AdapterDescriptor, ExternalFinalityAdapter, FinalityAttestation, RawConsensusEvidence,
        };

        struct Bare;
        impl ExternalFinalityAdapter for Bare {
            fn descriptor(&self) -> AdapterDescriptor {
                unimplemented!("only the anchor answer is exercised")
            }
            fn verify(
                &self,
                _evidence: &RawConsensusEvidence,
                _policy: &VerificationPolicy,
            ) -> Result<FinalityAttestation, AdapterError> {
                unimplemented!("only the anchor answer is exercised")
            }
            fn fault_probes(&self) -> Vec<crate::cross_domain::external::selftest::FaultProbe> {
                Vec::new()
            }
        }
        assert!(!Bare.has_pinned_trust_anchor());
    }
}
