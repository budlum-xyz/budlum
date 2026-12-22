//! The aggregator key: an LMS key over SHA-256, the signature of the work
//! lane.
//!
//! An aggregator signs two things: the ownership attestation of every tick
//! segment it proves (`segment_auth_message(tick_pi)`) and its answer to a
//! backing challenge. Both are signed with one LMS key (RFC 8554,
//! `LMS_SHA256_M32_H20` with `LMOTS_SHA256_N32_W4` on a network, `H5` in
//! test builds), the key family of the work lane the aggregators belong to.
//! No aggregator statement is signed with ML-DSA-87.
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
use crate::core::address::Address;

/// Tag of an aggregator address: `H(tag || public_key)`.
const TAG_AGGREGATOR_ADDRESS: &[u8] = b"BDLM_AGGREGATOR_ADDRESS_V1";
/// Tag of the LMS key identifier `I` an aggregator seed derives.
const TAG_AGGREGATOR_LMS_ID: &[u8] = b"BDLM_AGGREGATOR_LMS_ID_V1";

/// The encoded length of an aggregator public key.
pub const AGGREGATOR_PUBLIC_KEY_LEN: usize = PUBLIC_KEY_LEN;

/// The one-time type of an aggregator key: the production LMS row
/// (`LMS_SHA256_W8`). The W4 row stays reserved, so a W4 key opens no
/// aggregator.
pub const AGGREGATOR_OTS: LmotsType = LmotsType::W8;

/// The shortest aggregator signature: the test height.
pub const MIN_AGGREGATOR_SIGNATURE_LEN: usize = LmsHeight::H5.signature_len_with(AGGREGATOR_OTS);

/// The public key, if `public_key` is an LMS key of the aggregator row.
fn aggregator_public(public_key: &[u8]) -> Option<LmsPublicKey> {
    LmsPublicKey::from_bytes(public_key)
        .ok()
        .filter(|pk| pk.ots == AGGREGATOR_OTS)
}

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

/// The address of the aggregator holding `public_key`, `None` for bytes that
/// are not an LMS public key of the aggregator row.
#[must_use]
pub fn aggregator_address(public_key: &[u8]) -> Option<Address> {
    aggregator_public(public_key)?;
    Some(Address::from(h(&[TAG_AGGREGATOR_ADDRESS, public_key])))
}

/// The encoded signature length of an aggregator public key, `None` for
/// bytes that are not an LMS public key of the aggregator row.
#[must_use]
pub fn signature_len(public_key: &[u8]) -> Option<usize> {
    aggregator_public(public_key).map(|pk| pk.signature_len())
}

/// Verify an aggregator signature over `message`.
///
/// # Errors
///
/// [`lms::LmsError`] for a malformed key or signature, a key outside the
/// aggregator row, or one that does not verify.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<u32, lms::LmsError> {
    let pk = LmsPublicKey::from_bytes(public_key)?;
    if pk.ots != AGGREGATOR_OTS {
        return Err(lms::LmsError::BadEncoding);
    }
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
            LmsSigner::resume_with(AGGREGATOR_OTS, height, **seed, identifier(seed), next_leaf);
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

    #[test]
    fn bytes_that_are_no_lms_key_open_no_address() {
        assert_eq!(aggregator_address(&[0u8; AGGREGATOR_PUBLIC_KEY_LEN]), None);
        assert_eq!(aggregator_address(&[]), None);
    }
}
