//! The memory structure in front of the public dedup index.
//!
//! Deduplication decides from the exact index alone. This filter sits in
//! front of it so content that was never held skips the lookup: a "no" from
//! the filter means the content is new, a "maybe" always consults the index.
//! The filter never decides on its own, and it has no false negatives: a key
//! the index holds always reads as "maybe".
//!
//! The structure is a node-local accelerator. It is not part of the chain
//! state: it is not hashed into the state root and it is not written to
//! snapshots, which carry the exact index only. A rebuilt filter answers the
//! same as the original, so nothing that follows from the index can depend on
//! the filter's history.
//!
//! The hashing is integers only, so two architectures agree bit for bit.

use std::collections::btree_map::{BTreeMap, IntoIter};

/// An object is named by its commitment.
pub type ObjectKey = [u8; 32];

/// Bits reserved per key at construction. The constant trades filter memory
/// against how often the filter says "maybe" and the index is consulted; it
/// cannot change an answer.
const BITS_PER_KEY: u64 = 16;

/// Independent bit positions per key.
const HASHES: u32 = 7;

/// The smallest filter, in bits.
const MIN_BITS: u64 = 64;

/// The key count a default-built filter is sized for. The filter grows from
/// the full key set when the count passes it.
const DEFAULT_EXPECTED: u64 = 1024;

/// A Bloom filter over content digests, sized for an expected key count.
#[derive(Debug, Clone)]
struct BloomFilter {
    words: Vec<u64>,
    bits: u64,
    hashes: u32,
    keys: u64,
    expected: u64,
}

/// Two 64-bit lanes squeezed out of a digest. Integers only: the same digest
/// gives the same lanes on every architecture.
fn two_hashes(digest: &[u8; 32]) -> [u64; 2] {
    let mut lanes = [0u64; 4];
    // The four lanes are filled by zipping with the array, not by indexing it:
    // a 32-byte digest has exactly four 8-byte chunks, and the shape that
    // cannot panic is the one the release profile needs.
    for (slot, chunk) in lanes.iter_mut().zip(digest.as_chunks::<8>().0) {
        let mut v = 0u64;
        for (j, b) in chunk.iter().enumerate() {
            v |= u64::from(*b) << (8 * j);
        }
        *slot = v;
    }
    [mix(lanes[0] ^ lanes[2]), mix(lanes[1] ^ lanes[3]) | 1]
}

/// An integer mixer (a 64-bit finalizer). No floats on this path.
const fn mix(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    x
}

impl Default for BloomFilter {
    fn default() -> Self {
        Self::with_expected(DEFAULT_EXPECTED)
    }
}

impl BloomFilter {
    /// A filter sized for `expected` keys.
    #[must_use]
    fn with_expected(expected: u64) -> Self {
        let expected = expected.max(1);
        let bits = expected.saturating_mul(BITS_PER_KEY).max(MIN_BITS);
        let words = bits.div_ceil(64) as usize;
        Self {
            words: vec![0u64; words],
            bits: words as u64 * 64,
            hashes: HASHES,
            keys: 0,
            expected,
        }
    }

    /// The key count the filter is sized for.
    #[must_use]
    pub const fn expected(&self) -> u64 {
        self.expected
    }

    /// How many keys were inserted, including repeats.
    #[must_use]
    pub const fn keys(&self) -> u64 {
        self.keys
    }

    /// Remember `digest`. The filter does not grow by itself; the owner that
    /// holds the full key set rebuilds it when [`Self::keys`] passes
    /// [`Self::expected`].
    pub fn insert(&mut self, digest: &[u8; 32]) {
        let [h1, h2] = two_hashes(digest);
        for i in 0..self.hashes {
            let bit = h1.wrapping_add(u64::from(i).wrapping_mul(h2)) % self.bits;
            let word = (bit / 64) as usize;
            if let Some(w) = self.words.get_mut(word) {
                *w |= 1u64 << (bit % 64);
            }
        }
        self.keys += 1;
    }

    /// Whether `digest` may have been inserted. "No" is definitive: the
    /// filter has no false negatives. "Yes" is a hint and never a match.
    #[must_use]
    fn maybe_contains(&self, digest: &[u8; 32]) -> bool {
        let [h1, h2] = two_hashes(digest);
        (0..self.hashes).all(|i| {
            let bit = h1.wrapping_add(u64::from(i).wrapping_mul(h2)) % self.bits;
            let word = (bit / 64) as usize;
            self.words
                .get(word)
                .is_some_and(|w| w & (1u64 << (bit % 64)) != 0)
        })
    }
}

/// How many objects may stand as candidates for one public digest. The
/// bound keeps the reader's verification loop constant-size and the root
/// fold bounded; the quality rule in the registry decides who stays when
/// the row is full.
const MAX_PUBLIC_CANDIDATES: usize = 3;

/// The public dedup index: content digest to the candidate objects claiming
/// it, with the filter in front.
///
/// A row holds up to `MAX_PUBLIC_CANDIDATES` object keys in canonical
/// (byte) order. The index itself never judges which candidate truly holds
/// the bytes - consensus cannot see bytes - so a reader verifies candidates
/// in order and takes the one whose commitment opens. First-writer-wins is
/// gone on purpose: a squatting row can no longer keep the true copy out.
#[derive(Debug, Clone, Default)]
pub struct DedupIndex {
    filter: BloomFilter,
    map: BTreeMap<[u8; 32], Vec<ObjectKey>>,
}

/// Equality is the exact index. The filter is a lookup accelerator with a
/// history of its own; two indexes that hold the same keys are the same index
/// whatever their filters look like.
impl PartialEq for DedupIndex {
    fn eq(&self, other: &Self) -> bool {
        self.map == other.map
    }
}

impl Eq for DedupIndex {}

impl FromIterator<([u8; 32], ObjectKey)> for DedupIndex {
    fn from_iter<T: IntoIterator<Item = ([u8; 32], ObjectKey)>>(iter: T) -> Self {
        let mut index = Self::default();
        for (digest, key) in iter {
            index.admit(digest, key);
        }
        index
    }
}

/// Rows flatten to `(digest, key)` pairs: a snapshot stores a multi-candidate
/// row as several pairs sharing a digest, and a pre-candidate snapshot - one
/// pair per digest - loads unchanged. The wire shape never moved.
impl IntoIterator for DedupIndex {
    type Item = ([u8; 32], ObjectKey);
    type IntoIter = std::iter::FlatMap<
        IntoIter<[u8; 32], Vec<ObjectKey>>,
        std::vec::IntoIter<([u8; 32], ObjectKey)>,
        fn(([u8; 32], Vec<ObjectKey>)) -> std::vec::IntoIter<([u8; 32], ObjectKey)>,
    >;

    fn into_iter(self) -> Self::IntoIter {
        fn explode(row: ([u8; 32], Vec<ObjectKey>)) -> std::vec::IntoIter<([u8; 32], ObjectKey)> {
            let (digest, keys) = row;
            keys.into_iter()
                .map(|key| (digest, key))
                .collect::<Vec<_>>()
                .into_iter()
        }
        self.map.into_iter().flat_map(explode)
    }
}

impl DedupIndex {
    /// Whether the exact index holds no mapping.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Iterate over all `(digest, candidates)` rows in deterministic order.
    pub fn iter(&self) -> std::collections::btree_map::Iter<'_, [u8; 32], Vec<ObjectKey>> {
        self.map.iter()
    }

    /// The contents of one basket, each with the first object that holds it.
    #[must_use]
    pub fn basket(&self, prefix: DigestPrefix) -> Vec<([u8; 32], ObjectKey)> {
        self.map
            .range(prefix.range())
            .filter_map(|(digest, row)| Some((*digest, *row.first()?)))
            .collect()
    }

    /// The candidates claiming `digest`, in canonical order. A filter "no"
    /// answers without the lookup; a "maybe" always consults the exact index.
    #[must_use]
    pub fn candidates(&self, digest: &[u8; 32]) -> &[ObjectKey] {
        if !self.filter.maybe_contains(digest) {
            return &[];
        }
        self.map.get(digest).map_or(&[], Vec::as_slice)
    }

    /// Enter `key` as a candidate for `digest`. Returns `true` when the key
    /// stands in the row afterwards - already present counts - and `false`
    /// only when the row is full of other candidates; the caller owns the
    /// quality rule that decides an eviction.
    pub fn admit(&mut self, digest: [u8; 32], key: ObjectKey) -> bool {
        if self.filter.keys() >= self.filter.expected() {
            // Sized by what stands, not by all that ever stood: the filter
            // counts insertions, and an index whose rows come and go would
            // otherwise double it for ever.
            let standing = u64::try_from(self.map.len()).unwrap_or(u64::MAX);
            self.rebuild(standing.saturating_mul(2).max(DEFAULT_EXPECTED));
        }
        let row = self.map.entry(digest).or_default();
        match row.binary_search(&key) {
            Ok(_) => true,
            Err(pos) => {
                if row.len() >= MAX_PUBLIC_CANDIDATES {
                    if row.is_empty() {
                        self.map.remove(&digest);
                    }
                    return false;
                }
                row.insert(pos, key);
                self.filter.insert(&digest);
                true
            }
        }
    }

    /// Swap one named candidate for another, keeping canonical order. Returns
    /// `false` when `evict` does not stand in the row; nothing moves then.
    pub fn replace_candidate(
        &mut self,
        digest: &[u8; 32],
        evict: &ObjectKey,
        key: ObjectKey,
    ) -> bool {
        let Some(row) = self.map.get_mut(digest) else {
            return false;
        };
        let Ok(pos) = row.binary_search(evict) else {
            return false;
        };
        row.remove(pos);
        if let Err(pos) = row.binary_search(&key) {
            row.insert(pos, key);
        }
        self.filter.insert(digest);
        true
    }

    /// Withdraw one candidate; the row leaves with its last candidate. The
    /// filter keeps its bits: a stale "maybe" only costs a lookup.
    pub fn remove_candidate(&mut self, digest: &[u8; 32], key: &ObjectKey) -> bool {
        let Some(row) = self.map.get_mut(digest) else {
            return false;
        };
        let Ok(pos) = row.binary_search(key) else {
            return false;
        };
        row.remove(pos);
        if row.is_empty() {
            self.map.remove(digest);
        }
        true
    }

    /// Drop the whole row for `digest`, returning its candidates.
    pub fn remove(&mut self, digest: &[u8; 32]) -> Option<Vec<ObjectKey>> {
        self.map.remove(digest)
    }

    /// Rebuild the filter from the full key set at a new expected count.
    fn rebuild(&mut self, expected: u64) {
        let mut filter = BloomFilter::with_expected(expected);
        for digest in self.map.keys() {
            filter.insert(digest);
        }
        self.filter = filter;
    }
}

/// The first 20 bits of a content digest: about a million baskets, so the
/// one who asks for a basket has named no file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DigestPrefix([u8; 3]);

impl DigestPrefix {
    /// Reads five hex digits.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() != 5 {
            return None;
        }
        let mut out = [0; 3];
        hex::decode_to_slice(format!("{text}0"), &mut out).ok()?;
        Some(Self(out))
    }

    /// The lowest and the highest digest of the basket.
    #[must_use]
    pub fn range(self) -> std::ops::RangeInclusive<[u8; 32]> {
        let [a, b, c] = self.0;
        let (mut low, mut high) = ([0; 32], [0xff; 32]);
        if let (Some(from), Some(to)) = (low.first_chunk_mut(), high.first_chunk_mut()) {
            (*from, *to) = ([a, b, c], [a, b, c | 0x0f]);
        }
        low..=high
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u64) -> [u8; 32] {
        let mut digest = [0u8; 32];
        digest[..8].copy_from_slice(&n.to_le_bytes());
        digest
    }

    #[test]
    fn the_filter_never_misses_a_key_the_index_holds() {
        let mut filter = BloomFilter::with_expected(64);
        let keys: Vec<[u8; 32]> = (0..64).map(key).collect();
        for digest in &keys {
            filter.insert(digest);
        }
        for digest in &keys {
            assert!(
                filter.maybe_contains(digest),
                "a filter miss on an inserted key cannot happen"
            );
        }
    }

    #[test]
    fn a_filter_no_skips_the_index_and_a_maybe_consults_it() {
        let mut index = DedupIndex::default();
        assert!(index.admit(key(1), [1u8; 32]));
        assert_eq!(index.candidates(&key(1)), &[[1u8; 32]]);
        // Never inserted: a "maybe" would consult the index and still find
        // nothing, so the answer is the same either way.
        assert!(index.candidates(&key(2)).is_empty());
        // Removal drops the mapping even if the filter keeps its bits.
        assert!(index.remove_candidate(&key(1), &[1u8; 32]));
        assert!(index.candidates(&key(1)).is_empty());
    }

    #[test]
    fn rows_that_come_and_go_do_not_grow_the_filter() {
        let mut index = DedupIndex::default();
        for n in 0..20 * DEFAULT_EXPECTED {
            assert!(index.admit(key(n), [1u8; 32]));
            assert!(index.remove_candidate(&key(n), &[1u8; 32]));
        }
        assert_eq!(index.filter.expected(), DEFAULT_EXPECTED);
        // One that keeps its rows still grows, and still finds each of them.
        for n in 0..4 * DEFAULT_EXPECTED {
            assert!(index.admit(key(n), [2u8; 32]));
        }
        assert!(index.filter.expected() > 2 * DEFAULT_EXPECTED);
        assert!((0..4 * DEFAULT_EXPECTED).all(|n| index.candidates(&key(n)) == [[2u8; 32]]));
    }

    #[test]
    fn a_row_holds_three_canonical_candidates_and_refuses_a_fourth() {
        let mut index = DedupIndex::default();
        assert!(index.admit(key(1), [3u8; 32]));
        assert!(index.admit(key(1), [1u8; 32]));
        assert!(index.admit(key(1), [2u8; 32]));
        assert_eq!(
            index.candidates(&key(1)),
            &[[1u8; 32], [2u8; 32], [3u8; 32]],
            "candidates stand in canonical byte order whatever order they came"
        );
        assert!(index.admit(key(1), [2u8; 32]), "already present counts");
        assert!(
            !index.admit(key(1), [4u8; 32]),
            "a full row refuses; the caller owns the eviction rule"
        );
        assert!(index.replace_candidate(&key(1), &[3u8; 32], [4u8; 32]));
        assert_eq!(
            index.candidates(&key(1)),
            &[[1u8; 32], [2u8; 32], [4u8; 32]]
        );
        assert!(!index.replace_candidate(&key(1), &[9u8; 32], [5u8; 32]));
    }

    #[test]
    fn rows_flatten_to_pairs_and_load_back_identically() {
        let mut index = DedupIndex::default();
        index.admit(key(1), [2u8; 32]);
        index.admit(key(1), [1u8; 32]);
        index.admit(key(7), [7u8; 32]);
        let pairs: Vec<([u8; 32], ObjectKey)> = index.clone().into_iter().collect();
        assert_eq!(
            pairs,
            vec![
                (key(1), [1u8; 32]),
                (key(1), [2u8; 32]),
                (key(7), [7u8; 32])
            ]
        );
        let reloaded: DedupIndex = pairs.into_iter().collect();
        assert_eq!(reloaded, index);
        // A pre-candidate snapshot is one pair per digest and loads unchanged.
        let legacy: DedupIndex = vec![(key(9), [9u8; 32])].into_iter().collect();
        assert_eq!(legacy.candidates(&key(9)), &[[9u8; 32]]);
    }

    #[test]
    fn the_index_grows_past_the_expected_count() {
        let mut index = DedupIndex::default();
        for n in 0..(DEFAULT_EXPECTED + 500) {
            index.admit(key(n), key(n));
        }
        for n in 0..(DEFAULT_EXPECTED + 500) {
            assert_eq!(index.candidates(&key(n)), &[key(n)], "key {n}");
        }
    }

    #[test]
    fn a_rebuilt_index_answers_the_same_as_the_original() {
        let mut index = DedupIndex::default();
        for n in 0..100u64 {
            index.admit(key(n), key(n));
        }
        index.remove(&key(7));
        let rebuilt: DedupIndex = index.clone().into_iter().collect();
        assert_eq!(rebuilt, index);
        for n in 0..100u64 {
            assert_eq!(
                rebuilt.candidates(&key(n)),
                index.candidates(&key(n)),
                "key {n}"
            );
        }
    }

    #[test]
    fn the_hashing_is_integers_only_and_stable() {
        // The same digest always reaches the same bits: two filters built the
        // same way agree bit for bit.
        let mut a = BloomFilter::with_expected(8);
        let mut b = BloomFilter::with_expected(8);
        for n in 0..8u64 {
            a.insert(&key(n));
            b.insert(&key(n));
        }
        assert_eq!(a.words, b.words);
        // And the mixer has no floating point state to diverge.
        assert_eq!(mix(0), 0);
    }

    #[test]
    fn a_basket_holds_what_shares_twenty_bits() {
        let mut index = DedupIndex::default();
        for (digest, key) in [
            ([0xab; 32], 1u8),
            ([0xac; 32], 2),
            (
                {
                    let mut d = [0; 32];
                    (d[0], d[1], d[2]) = (0xab, 0xab, 0xa0);
                    d
                },
                3,
            ),
            (
                {
                    let mut d = [0; 32];
                    (d[0], d[1], d[2]) = (0xab, 0xab, 0xb0);
                    d
                },
                4,
            ),
        ] {
            assert!(index.admit(digest, [key; 32]));
        }
        let basket = index.basket(DigestPrefix::parse("ababa").unwrap());
        let keys: Vec<u8> = basket.iter().map(|(_, k)| k[0]).collect();
        assert_eq!(keys, [3, 1]);
        assert!(DigestPrefix::parse("abab").is_none());
        assert!(DigestPrefix::parse("ababg").is_none());
    }
}
