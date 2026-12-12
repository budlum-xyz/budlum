//! Cryptographic facts of a domain.
//!
//! An adapter that verifies another system's finality names the schemes it
//! actually checked while it did so, through a [`CryptoObserver`]. The counts
//! end up in the domain profile as `crypto_facts`, and the weakest class among
//! them as `quantum_class`.
//!
//! Neither is a score. `crypto_facts` says which schemes were seen and how
//! often, `quantum_class` says which assumption family the weakest of them
//! rests on. What a reader makes of a classical-backed domain is theirs to
//! decide; the quantum canary alarm is what changes the chain's own reaction.

use serde::{Deserialize, Serialize};

use crate::crypto::scheme::{SchemeFamily, SchemeId};

/// The assumption family a scheme rests on, weakest against a quantum
/// attacker first. The order is the order of the variants.
///
/// The serialized variant index is fixed by hand: `Classical` is 0 and
/// `Hash` is 2, as they were before the lattice class was retired. Index 1
/// is refused on read, so a value stored before the retirement never decodes
/// as something it was not, and every stored `Hash` keeps its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuantumClass {
    /// Elliptic curve or pairing based. Broken by Shor's algorithm.
    Classical,
    /// Hash based. Only the hash function has to hold.
    Hash,
}

impl QuantumClass {
    /// The serialized variant index (see the type's documentation).
    const fn wire_index(self) -> u32 {
        match self {
            Self::Classical => 0,
            Self::Hash => 2,
        }
    }

    const fn variant_name(self) -> &'static str {
        match self {
            Self::Classical => "Classical",
            Self::Hash => "Hash",
        }
    }
}

impl Serialize for QuantumClass {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_unit_variant("QuantumClass", self.wire_index(), self.variant_name())
    }
}

impl<'de> Deserialize<'de> for QuantumClass {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Tag(QuantumClass);

        impl<'de> Deserialize<'de> for Tag {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct TagVisitor;
                impl serde::de::Visitor<'_> for TagVisitor {
                    type Value = Tag;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("the QuantumClass variant 0 (Classical) or 2 (Hash)")
                    }
                    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Tag, E> {
                        match v {
                            0 => Ok(Tag(QuantumClass::Classical)),
                            2 => Ok(Tag(QuantumClass::Hash)),
                            other => Err(E::invalid_value(
                                serde::de::Unexpected::Unsigned(other),
                                &self,
                            )),
                        }
                    }
                    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Tag, E> {
                        match v {
                            "Classical" => Ok(Tag(QuantumClass::Classical)),
                            "Hash" => Ok(Tag(QuantumClass::Hash)),
                            other => Err(E::unknown_variant(other, VARIANTS)),
                        }
                    }
                    fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Tag, E> {
                        match v {
                            b"Classical" => Ok(Tag(QuantumClass::Classical)),
                            b"Hash" => Ok(Tag(QuantumClass::Hash)),
                            _ => Err(E::invalid_value(serde::de::Unexpected::Bytes(v), &self)),
                        }
                    }
                }
                deserializer.deserialize_identifier(TagVisitor)
            }
        }

        struct EnumVisitor;
        impl<'de> serde::de::Visitor<'de> for EnumVisitor {
            type Value = QuantumClass;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("enum QuantumClass")
            }
            fn visit_enum<A: serde::de::EnumAccess<'de>>(
                self,
                data: A,
            ) -> Result<QuantumClass, A::Error> {
                use serde::de::VariantAccess;
                let (tag, variant) = data.variant::<Tag>()?;
                variant.unit_variant()?;
                Ok(tag.0)
            }
        }

        const VARIANTS: &[&str] = &["Classical", "Hash"];
        deserializer.deserialize_enum("QuantumClass", VARIANTS, EnumVisitor)
    }
}

/// The quantum class of one domain by its consensus kind: the signed blocks
/// of `PoS`, BFT and `PoA` domains rest on elliptic-curve or pairing keys and
/// are classical, proof of work and zk proofs are hash based, and a kind the
/// node cannot assess counts as classical (the weakest reading, never the
/// strongest).
#[must_use]
pub const fn domain_quantum_class(kind: &crate::domain::types::ConsensusKind) -> QuantumClass {
    use crate::domain::types::ConsensusKind;
    match kind {
        ConsensusKind::PoW | ConsensusKind::Zk => QuantumClass::Hash,
        _ => QuantumClass::Classical,
    }
}

impl QuantumClass {
    /// The lowercase name the profile prints.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Classical => "classical",
            Self::Hash => "hash",
        }
    }
}

/// What a proof system's soundness rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AssumptionClass {
    /// A pairing over an elliptic curve (Groth16 and PLONK over BN254).
    ClassicalPairing,
    /// A hash function only (STARK).
    Hash,
}

impl AssumptionClass {
    /// The quantum class of this assumption.
    #[must_use]
    pub const fn quantum_class(self) -> QuantumClass {
        match self {
            Self::ClassicalPairing => QuantumClass::Classical,
            Self::Hash => QuantumClass::Hash,
        }
    }
}

/// One thing an adapter saw while verifying.
///
/// `Secp256k1` has no row in the scheme table: Budlum never signs with it and
/// the table is the list of what Budlum speaks. An external chain that signs
/// with it is still a fact about that chain, so it is named here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObservedScheme {
    /// A scheme of the registry.
    Scheme(SchemeId),
    /// ECDSA over secp256k1, the account signature of an EVM chain.
    Secp256k1,
    /// A validity proof, by the assumption it rests on.
    Proof(AssumptionClass),
}

impl ObservedScheme {
    /// The quantum class. A scheme the registry does not list counts as
    /// classical: a fact the table cannot vouch for is not credited.
    #[must_use]
    pub const fn quantum_class(self) -> QuantumClass {
        match self {
            Self::Secp256k1 => QuantumClass::Classical,
            Self::Proof(class) => class.quantum_class(),
            Self::Scheme(id) => match id.info() {
                Some(info) => match info.family {
                    // Lattice signatures and key exchange earn no post-quantum
                    // credit: the post-quantum classes are hash-based only.
                    SchemeFamily::Classical
                    | SchemeFamily::Lattice
                    | SchemeFamily::LatticeKem
                    | SchemeFamily::HybridKem => QuantumClass::Classical,
                    SchemeFamily::Hash | SchemeFamily::Stark => QuantumClass::Hash,
                    // A rule over both lanes has no assumption of its own;
                    // as an observed scheme it earns no post-quantum credit.
                    SchemeFamily::PairConsensus => QuantumClass::Classical,
                },
                None => QuantumClass::Classical,
            },
        }
    }

    /// The name the profile prints: the registry short name, `secp256k1`, or
    /// `proof:<assumption>`.
    #[must_use]
    pub fn name(self) -> String {
        match self {
            Self::Secp256k1 => "secp256k1".to_string(),
            Self::Proof(AssumptionClass::ClassicalPairing) => "proof:classical-pairing".to_string(),
            Self::Proof(AssumptionClass::Hash) => "proof:hash".to_string(),
            Self::Scheme(id) => match id.short_name() {
                Some(short) => short.to_string(),
                None => format!("unlisted-0x{:04x}", id.0),
            },
        }
    }
}

/// The wire form of [`ObservedScheme`]. `SchemeId` carries no serde impl (the
/// scheme table is mounted by crates with no serde), so the identifier travels
/// as its `u16`.
#[derive(Serialize, Deserialize)]
enum ObservedWire {
    Scheme(u16),
    Secp256k1,
    Proof(AssumptionClass),
}

impl Serialize for ObservedScheme {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match *self {
            Self::Scheme(id) => ObservedWire::Scheme(id.0),
            Self::Secp256k1 => ObservedWire::Secp256k1,
            Self::Proof(class) => ObservedWire::Proof(class),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ObservedScheme {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match ObservedWire::deserialize(deserializer)? {
            ObservedWire::Scheme(id) => Self::Scheme(SchemeId(id)),
            ObservedWire::Secp256k1 => Self::Secp256k1,
            ObservedWire::Proof(class) => Self::Proof(class),
        })
    }
}

/// Where an adapter reports what it checked.
pub trait CryptoObserver {
    /// One check of `scheme` that passed.
    fn observe(&mut self, scheme: ObservedScheme);
}

/// An observer that keeps nothing, for callers that only want the verdict.
#[derive(Debug, Clone, Copy, Default)]
pub struct NullObserver;

impl CryptoObserver for NullObserver {
    fn observe(&mut self, _scheme: ObservedScheme) {}
}

/// A scheme and how many times it was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
pub struct ObservedCount {
    /// What was seen.
    pub scheme: ObservedScheme,
    /// How many verifications saw it.
    pub count: u64,
}

/// What a domain's adapters have observed so far.
///
/// A sorted list, not a map: the facts sit in consensus state and in the JSON
/// snapshot, and a list of pairs needs neither a map-key encoding nor an
/// iteration-order argument.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoFacts {
    observed: Vec<ObservedCount>,
}

impl CryptoFacts {
    /// Facts with nothing observed.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `count` observations of `scheme`. The count saturates.
    /// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
    pub fn record_many(&mut self, scheme: ObservedScheme, count: u64) {
        if count == 0 {
            return;
        }
        match self
            .observed
            .binary_search_by(|row| row.scheme.cmp(&scheme))
        {
            Ok(at) => {
                if let Some(row) = self.observed.get_mut(at) {
                    row.count = row.count.saturating_add(count);
                }
            }
            Err(at) => self.observed.insert(at, ObservedCount { scheme, count }),
        }
    }

    /// Adds one observation of `scheme`.
    pub fn record(&mut self, scheme: ObservedScheme) {
        self.record_many(scheme, 1);
    }

    /// Adds every observation of `other`.
    pub fn merge(&mut self, other: &Self) {
        for row in &other.observed {
            self.record_many(row.scheme, row.count);
        }
    }

    /// Every scheme observed, in scheme order.
    #[must_use]
    pub fn observed(&self) -> &[ObservedCount] {
        &self.observed
    }

    /// How often `scheme` was observed.
    #[must_use]
    pub fn count(&self, scheme: ObservedScheme) -> u64 {
        self.observed
            .iter()
            .find(|row| row.scheme == scheme)
            .map_or(0, |row| row.count)
    }

    /// Whether nothing was observed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.observed.is_empty()
    }

    /// The weakest class among the observed schemes, `None` when nothing was
    /// observed. "Nothing observed" is a different fact from any class.
    #[must_use]
    pub fn quantum_class(&self) -> Option<QuantumClass> {
        self.observed
            .iter()
            .map(|row| row.scheme.quantum_class())
            .min()
    }

    /// The observed names with counts, for a one-line display.
    #[must_use]
    pub fn summary(&self) -> String {
        self.observed
            .iter()
            .map(|row| format!("{}x{}", row.scheme.name(), row.count))
            .collect::<Vec<_>>()
            .join(",")
    }
}

impl CryptoObserver for CryptoFacts {
    fn observe(&mut self, scheme: ObservedScheme) {
        self.record(scheme);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The serialized index of each class is the one it had before the
    /// lattice class was retired, and the retired index is refused.
    #[test]
    fn the_class_keeps_its_serialized_index_and_refuses_the_retired_one() {
        let classical = bincode::serialize(&QuantumClass::Classical).expect("encodes");
        let hash = bincode::serialize(&QuantumClass::Hash).expect("encodes");
        assert_eq!(classical, 0u32.to_le_bytes());
        assert_eq!(hash, 2u32.to_le_bytes());
        for class in [QuantumClass::Classical, QuantumClass::Hash] {
            let bytes = bincode::serialize(&class).expect("encodes");
            assert_eq!(
                bincode::deserialize::<QuantumClass>(&bytes).expect("decodes"),
                class
            );
            let json = serde_json::to_string(&class).expect("json");
            assert_eq!(
                serde_json::from_str::<QuantumClass>(&json).expect("json decodes"),
                class
            );
        }
        assert_eq!(
            serde_json::to_string(&QuantumClass::Hash).expect("json"),
            "\"Hash\""
        );
        assert!(bincode::deserialize::<QuantumClass>(&1u32.to_le_bytes()).is_err());
        assert!(serde_json::from_str::<QuantumClass>("\"Lattice\"").is_err());
    }

    #[test]
    fn classes_follow_the_scheme_family() {
        for (scheme, class) in [
            (
                ObservedScheme::Scheme(SchemeId::ED25519),
                QuantumClass::Classical,
            ),
            (
                ObservedScheme::Scheme(SchemeId::BLS12381_MINSIG),
                QuantumClass::Classical,
            ),
            (ObservedScheme::Secp256k1, QuantumClass::Classical),
            // A lattice signature earns no post-quantum credit.
            (
                ObservedScheme::Scheme(SchemeId::ML_DSA_87),
                QuantumClass::Classical,
            ),
            // A burned identifier has no row in the table: it earns no credit.
            (
                ObservedScheme::Scheme(SchemeId::BURNED_0102),
                QuantumClass::Classical,
            ),
            (
                ObservedScheme::Scheme(SchemeId::SLH_DSA_SHAKE_256S),
                QuantumClass::Hash,
            ),
            (
                ObservedScheme::Scheme(SchemeId::BUDZERO_STARK_V2),
                QuantumClass::Hash,
            ),
            (
                ObservedScheme::Proof(AssumptionClass::ClassicalPairing),
                QuantumClass::Classical,
            ),
            (
                ObservedScheme::Proof(AssumptionClass::Hash),
                QuantumClass::Hash,
            ),
            (
                ObservedScheme::Scheme(SchemeId(0x7777)),
                QuantumClass::Classical,
            ),
        ] {
            assert_eq!(scheme.quantum_class(), class, "{}", scheme.name());
        }
    }

    #[test]
    fn counts_accumulate_and_the_class_is_the_weakest() {
        let mut facts = CryptoFacts::new();
        assert_eq!(facts.quantum_class(), None);
        facts.record(ObservedScheme::Scheme(SchemeId::LMS_SHA256));
        assert_eq!(facts.quantum_class(), Some(QuantumClass::Hash));
        facts.record(ObservedScheme::Scheme(SchemeId::BLS12381_MINSIG));
        facts.record(ObservedScheme::Scheme(SchemeId::BLS12381_MINSIG));
        assert_eq!(facts.quantum_class(), Some(QuantumClass::Classical));
        assert_eq!(
            facts.count(ObservedScheme::Scheme(SchemeId::BLS12381_MINSIG)),
            2
        );
        assert_eq!(facts.count(ObservedScheme::Secp256k1), 0);
    }

    #[test]
    fn the_list_stays_sorted_and_merge_adds() {
        let mut a = CryptoFacts::new();
        a.record(ObservedScheme::Secp256k1);
        a.record(ObservedScheme::Scheme(SchemeId::ED25519));
        let mut b = CryptoFacts::new();
        b.record(ObservedScheme::Scheme(SchemeId::ED25519));
        b.record(ObservedScheme::Proof(AssumptionClass::Hash));
        a.merge(&b);
        let schemes: Vec<ObservedScheme> = a.observed().iter().map(|row| row.scheme).collect();
        let mut sorted = schemes.clone();
        sorted.sort();
        assert_eq!(schemes, sorted);
        assert_eq!(a.count(ObservedScheme::Scheme(SchemeId::ED25519)), 2);
        assert_eq!(a.observed().len(), 3);
    }

    #[test]
    fn the_wire_form_round_trips_through_json_and_bincode() {
        let mut facts = CryptoFacts::new();
        facts.record(ObservedScheme::Scheme(SchemeId::BURNED_0102));
        facts.record(ObservedScheme::Secp256k1);
        facts.record(ObservedScheme::Proof(AssumptionClass::Hash));
        let json = serde_json::to_string(&facts).expect("json");
        let back: CryptoFacts = serde_json::from_str(&json).expect("json back");
        assert_eq!(back, facts);
        let bytes = bincode::serialize(&facts).expect("bincode");
        let back: CryptoFacts = bincode::deserialize(&bytes).expect("bincode back");
        assert_eq!(back, facts);
    }
}
