//! The aggregator key: an LMS key over SHA-256, the signature of the work
//! lane.
//!
//! An aggregator signs two things: the ownership attestation of every tick
//! segment it proves (`segment_auth_message(tick_pi)`) and its answer to a
//! backing challenge. Both are signed with one LMS key (RFC 8554,
//! `LMS_SHA256_M32_H20` with `LMOTS_SHA256_N32_W8` on a network, `H5` in
//! test builds), the registry row of the work lane the aggregators belong to
//! ([`AGGREGATOR_SCHEME`]). A key of another one-time type is no aggregator
//! key: its row is reserved and signs nothing. No aggregator statement is
//! signed with ML-DSA-87.
//!
//! The aggregator's address is the digest of its public key, so a segment
//! names its aggregator and carries the key that opens the address.
//!
//! LMS is stateful: every leaf signs once. [`AggregatorKey`] spends the next
//! leaf on every signature and, before it hands the signature out, reports
//! the new leaf counter to its journal; a journal that cannot record the
//! counter stops the signature. A node keeps the counter on disk and resumes
//! the key from it, so a restart never signs a leaf twice.

use budlum_budl::lms::{self, LmotsType, LmsHeight, LmsPublicKey, LmsSigner, PUBLIC_KEY_LEN};
use zeroize::Zeroizing;

use super::hash::h;
use crate::consensus::ldf::leaf_rows::LeafRowCache;
use crate::core::address::Address;
use crate::crypto::scheme::SchemeId;

/// Tag of an aggregator address: `H(tag || public_key)`.
const TAG_AGGREGATOR_ADDRESS: &[u8] = b"BDLM_AGGREGATOR_ADDRESS_V1";
/// Tag of the LMS key identifier `I` an aggregator seed derives.
const TAG_AGGREGATOR_LMS_ID: &[u8] = b"BDLM_AGGREGATOR_LMS_ID_V1";

/// The registry row of every aggregator key.
pub const AGGREGATOR_SCHEME: SchemeId = SchemeId::LMS_SHA256_W8;

/// The encoded length of an aggregator public key.
pub const AGGREGATOR_PUBLIC_KEY_LEN: usize = PUBLIC_KEY_LEN;

/// The shortest aggregator signature: the test height.
pub const MIN_AGGREGATOR_SIGNATURE_LEN: usize = LmsHeight::H5.signature_len_with(LmotsType::W8);

/// The height of an aggregator key on a network that is not a test build.
pub const NETWORK_HEIGHT: LmsHeight = LmsHeight::H20;

/// This type is exposed for callers of `with_journal`, which name it in their signatures.
///
/// Records a new leaf counter before a signature leaves the key.
pub type LeafJournal = Box<dyn FnMut(u32) -> Result<(), String> + Send>;

/// This type is exposed for callers of `sign`, which name it in their signatures.
///
/// Why an aggregator key refused to sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AggregatorKeyError {
    /// Every leaf of the tree has signed.
    Exhausted,
    /// The journal could not record the new leaf counter.
    Journal(String),
}

impl std::fmt::Display for AggregatorKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exhausted => write!(f, "the aggregator key has signed with every leaf"),
            Self::Journal(e) => write!(f, "the aggregator leaf journal refused: {e}"),
        }
    }
}

impl std::error::Error for AggregatorKeyError {}

/// The key of [`AGGREGATOR_SCHEME`] that `public_key` encodes.
fn parse(public_key: &[u8]) -> Result<LmsPublicKey, lms::LmsError> {
    let pk = LmsPublicKey::from_bytes(public_key)?;
    if pk.ots != LmotsType::W8 {
        return Err(lms::LmsError::BadEncoding);
    }
    Ok(pk)
}

/// The address of the aggregator holding `public_key`, `None` for bytes that
/// are not an aggregator public key.
#[must_use]
pub fn aggregator_address(public_key: &[u8]) -> Option<Address> {
    parse(public_key).ok()?;
    Some(Address::from(h(&[TAG_AGGREGATOR_ADDRESS, public_key])))
}

/// The encoded signature length of an aggregator public key, `None` for
/// bytes that are not an aggregator public key.
#[must_use]
pub fn signature_len(public_key: &[u8]) -> Option<usize> {
    parse(public_key).ok().map(|pk| pk.signature_len())
}

/// Verify an aggregator signature over `message`.
///
/// # Errors
///
/// [`lms::LmsError`] for a malformed key or signature, or one that does not
/// verify.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<u32, lms::LmsError> {
    let pk = parse(public_key)?;
    lms::verify(&pk, message, signature)
}

fn identifier(seed: &[u8; 32]) -> [u8; 16] {
    let digest = h(&[TAG_AGGREGATOR_LMS_ID, seed]);
    let mut out = [0u8; 16];
    out.iter_mut().zip(digest).for_each(|(o, d)| *o = d);
    out
}

/// An aggregator's signing key and its leaf counter.
pub struct AggregatorKey {
    signer: LmsSigner,
    address: Address,
    journal: Option<LeafJournal>,
    // The signer keeps its own copy; this one is what the key was made from,
    // zeroized on drop.
    _seed: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for AggregatorKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AggregatorKey")
            .field("address", &self.address)
            .field("next_leaf", &self.signer.next_leaf())
            .finish_non_exhaustive()
    }
}

impl AggregatorKey {
    /// The key `seed` derives at `height`, resumed at `next_leaf`.
    #[must_use]
    pub fn resume(seed: &Zeroizing<[u8; 32]>, height: LmsHeight, next_leaf: u32) -> Self {
        let signer =
            LmsSigner::resume_with(LmotsType::W8, height, **seed, identifier(seed), next_leaf);
        Self::of(signer, seed)
    }

    /// The key `seed` derives at `height`, resumed at `next_leaf`, with its
    /// leaves read from `rows` or derived into them: a network tree has a
    /// million leaves, and a node that derived it at every start would be
    /// away for minutes.
    ///
    /// # Errors
    ///
    /// A derivation that failed, as text.
    pub fn open(
        seed: &Zeroizing<[u8; 32]>,
        height: LmsHeight,
        next_leaf: u32,
        rows: &LeafRowCache,
    ) -> Result<Self, String> {
        let signer = rows
            .lms(height, seed, identifier(seed), 0, next_leaf.checked_sub(1))?
            .into_lms()
            .ok_or("the leaf row is not an LMS tree")?;
        Ok(Self::of(signer, seed))
    }

    fn of(signer: LmsSigner, seed: &Zeroizing<[u8; 32]>) -> Self {
        let address = Address::from(h(&[TAG_AGGREGATOR_ADDRESS, &signer.public().to_bytes()]));
        Self {
            signer,
            address,
            journal: None,
            _seed: seed.clone(),
        }
    }

    /// The key `seed` derives at `height`, with no leaf spent.
    #[must_use]
    pub fn new(seed: &Zeroizing<[u8; 32]>, height: LmsHeight) -> Self {
        Self::resume(seed, height, 0)
    }

    /// Record every new leaf counter through `journal` before a signature
    /// is handed out.
    #[must_use]
    pub fn with_journal(mut self, journal: LeafJournal) -> Self {
        self.journal = Some(journal);
        self
    }

    /// The aggregator address the key opens.
    #[must_use]
    pub const fn address(&self) -> Address {
        self.address
    }

    /// The encoded public key.
    #[must_use]
    pub fn public_key(&self) -> [u8; AGGREGATOR_PUBLIC_KEY_LEN] {
        self.signer.public().to_bytes()
    }

    /// The next unspent leaf.
    #[must_use]
    pub const fn next_leaf(&self) -> u32 {
        self.signer.next_leaf()
    }

    /// Sign `message` with the next leaf.
    ///
    /// # Errors
    ///
    /// [`AggregatorKeyError`] once the tree is spent or when the journal
    /// cannot record the counter; the leaf is spent either way.
    pub fn sign(&mut self, message: &[u8]) -> Result<Vec<u8>, AggregatorKeyError> {
        let signature = self
            .signer
            .sign(message)
            .map_err(|_| AggregatorKeyError::Exhausted)?;
        if let Some(journal) = self.journal.as_mut() {
            journal(self.signer.next_leaf()).map_err(AggregatorKeyError::Journal)?;
        }
        Ok(signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_aggregator_key_signs_and_its_address_opens_it() {
        let seed = Zeroizing::new([5u8; 32]);
        let mut key = AggregatorKey::new(&seed, LmsHeight::H5);
        let pk = key.public_key();
        assert_eq!(aggregator_address(&pk), Some(key.address()));
        assert_eq!(signature_len(&pk), Some(MIN_AGGREGATOR_SIGNATURE_LEN));
        let sig = key.sign(b"segment").unwrap();
        assert_eq!(verify(&pk, b"segment", &sig), Ok(0));
        assert!(verify(&pk, b"other", &sig).is_err());
        assert_eq!(key.next_leaf(), 1);
    }

    #[test]
    fn a_journal_that_refuses_stops_the_signature() {
        let seed = Zeroizing::new([6u8; 32]);
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let mut key = AggregatorKey::new(&seed, LmsHeight::H5).with_journal(Box::new(move |n| {
            log.lock().map_err(|e| e.to_string())?.push(n);
            if n >= 2 {
                return Err(String::from("disk full"));
            }
            Ok(())
        }));
        assert!(key.sign(b"a").is_ok());
        assert!(matches!(
            key.sign(b"b"),
            Err(AggregatorKeyError::Journal(_))
        ));
        assert_eq!(*seen.lock().unwrap(), vec![1, 2]);
    }

    #[test]
    fn a_resumed_key_never_signs_a_spent_leaf() {
        let seed = Zeroizing::new([7u8; 32]);
        let mut first = AggregatorKey::new(&seed, LmsHeight::H5);
        let a = first.sign(b"m").unwrap();
        let mut resumed = AggregatorKey::resume(&seed, LmsHeight::H5, first.next_leaf());
        let b = resumed.sign(b"m").unwrap();
        assert_eq!(lms::signature_leaf(&a), Ok(0));
        assert_eq!(lms::signature_leaf(&b), Ok(1));
        assert_eq!(resumed.address(), first.address());
    }

    /// The registry row the frames check is the one the keys are made on, and it
    /// signs: a key of the reserved row opened an address, signed segments, and
    /// every frame with one was refused.
    #[test]
    fn an_aggregator_key_is_of_a_row_the_chain_signs_with() {
        use crate::consensus::ldf::sig::LaneKey;
        let registry = crate::crypto::scheme::SchemeStatusRegistry::genesis();
        assert!(registry.scheme_verifies(AGGREGATOR_SCHEME));
        let seed = Zeroizing::new([8u8; 32]);
        let mut key = AggregatorKey::new(&seed, LmsHeight::H5);
        let as_lane_key = LaneKey::Lms {
            public_key: key.public_key().to_vec(),
            era_start: 0,
        };
        assert_eq!(as_lane_key.scheme_id(), AGGREGATOR_SCHEME);
        assert_eq!(
            key.sign(b"m").unwrap().len(),
            signature_len(&key.public_key()).unwrap()
        );

        let mut reserved = LmsSigner::new(LmsHeight::H5, [8; 32], [8; 16]);
        let pk = reserved.public().to_bytes();
        let signature = reserved.sign(b"m").unwrap();
        assert!(lms::verify(&reserved.public(), b"m", &signature).is_ok());
        assert_eq!(aggregator_address(&pk), None);
        assert!(verify(&pk, b"m", &signature).is_err());
    }

    /// A key opened through its stored leaf row is the derived one, and goes on
    /// at the counter.
    #[test]
    fn a_key_opened_from_its_leaf_row_is_the_same_key() {
        let dir = tempfile::tempdir().expect("temp dir");
        let rows = LeafRowCache::beside(&dir.path().join("aggregator.key"));
        let seed = Zeroizing::new([9u8; 32]);
        for next_leaf in [0, 3] {
            let mut opened = AggregatorKey::open(&seed, LmsHeight::H5, next_leaf, &rows).unwrap();
            let mut derived = AggregatorKey::resume(&seed, LmsHeight::H5, next_leaf);
            assert_eq!(opened.address(), derived.address());
            assert_eq!(opened.next_leaf(), next_leaf);
            assert_eq!(opened.sign(b"m"), derived.sign(b"m"));
        }
    }

    #[test]
    fn bytes_that_are_no_lms_key_open_no_address() {
        assert_eq!(aggregator_address(&[0u8; AGGREGATOR_PUBLIC_KEY_LEN]), None);
        assert_eq!(aggregator_address(&[]), None);
    }
}
