//! Rule placement: which custodians hold which symbols of a segment.
//!
//! Placement is a pure function of the object commitment, the segment index,
//! the HCLE epoch seed and a snapshot of the custodian directory:
//! `place_segment(commitment, segment, seed, directory, rule)`. Every node
//! computes the same answer and no transaction carries it, so an uploader
//! cannot pile shares onto holders it chose.
//!
//! * Order. Each holder draws `h = H(tag, seed, commitment, segment, holder)`
//!   and is ranked by the weighted rendezvous rule: the score is
//!   `-ln(u) / quota` with `u = (h + 1) / 2^64`, smaller first. The logarithm
//!   is a Q32 fixed-point `log2` computed with integers only.
//!
//! A record says which placement rule reads it. Rule 2 is what a chain
//! registers under once `activation.custody_rule_2` has come; rule 1 stays
//! for the records registered before.
//!
//! * Fault base, rule 2. The uploader picks a [`Durability`]; with `n` Full
//!   holders it tolerates `f` failures ([`holder_faults`]). The segment's
//!   `k + 2` symbols go out unevenly ([`uneven_shares`]): with
//!   `a = floor((k + 2) / (n - f))` and `r` the remainder, the first `f + r`
//!   holders of the order take `a + 1` symbols and the rest `a`. Any `n - f`
//!   of them hold `k + 2`, and no whole-symbol placement holds fewer.
//! * Fault base, rule 1. Every Full holder takes
//!   `s = ceil((k + 2) / (n - f))` symbols with `f = floor((n - 1) / 3)`.
//! * Fewer than four Full holders is refused under either rule.
//! * Mobile shares are extra: they follow the Full shares in the symbol space
//!   and never count towards the base. Rule 2 adds them to the strongest
//!   class only, up to `mobile_extra_ppm` of `k`.
//! * Domain diversity, rule 2. One consensus domain has at most `f` holders
//!   of a segment, so losing a whole domain is a loss the segment tolerates.
//!   A population that cannot keep the bound still places, and
//!   [`SegmentPlacement::domain_safe`] says so. (Rule 1 bounded a domain to
//!   fewer than `k` symbols, which does not keep the segment.)
//! * Committed space. Rule 2 commits what the largest first placement of the
//!   segment's own `k` takes ([`segment_space`]): a renewal repeats the range
//!   of the share it replaces, so repairs need no room. Rule 1 commits
//!   [`repair_space`] and its repairs take fresh symbols from it.
//!
//! Which seed: a record registered in epoch `e` is placed with the HCLE seed
//! of epoch `e + 3` ([`crate::consensus::epoch_seed`]: the reveals of two
//! epochs back, with no block content), so the uploader cannot know its
//! holders while it chooses content or salt, and no proposer can move them.

use crate::hash::hash_fields_bytes;

/// Rendezvous draw tag.
const PLACEMENT_TAG: &[u8] = b"BDLM_BUD_PLACEMENT_V2";
/// Directory snapshot digest tag.
const DIRECTORY_TAG: &[u8] = b"BDLM_BUD_DIRECTORY_V1";

/// Holders up to which a class lets a fixed fraction go.
const FRACTION_HOLDERS: u32 = 128;

/// Full holders one segment may have at most: the length of the class table.
pub const MOST_FULL_HOLDERS: u32 = 1_024;

/// The steps above [`FRACTION_HOLDERS`], and the Full validators the directory
/// has to have more of before a vote takes one. A step nobody can fill would
/// only make every registration wait for holders that are not there.
const HOLDER_STEPS: [(u32, usize); 3] = [(256, 300), (512, 600), (MOST_FULL_HOLDERS, 1_200)];

/// The weight a Full custodian is drawn with when it declared less: a Full
/// validator runs a server, so its declared quota is never read below 1 TiB.
pub const FULL_QUOTA_FLOOR_BYTES: u64 = 1 << 40;

/// The custodian class as placement sees it.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum Class {
    /// Full validator.
    Full,
    /// Mobile validator (Android, or the opportunistic iOS class).
    Mobile,
}

impl Class {
    const fn tag(self) -> u8 {
        match self {
            Self::Full => 0,
            Self::Mobile => 1,
        }
    }
}

/// The placement rule of a record: equal shares, fresh symbols for repairs.
pub const RULE_1: u8 = 1;
/// The placement rule of a record: classes, uneven shares, repairs in place.
pub const RULE_2: u8 = 2;

/// How many holders of a segment may vanish: what the uploader picks and
/// pays for. It never changes after registration.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    serde::Serialize,
    serde::Deserialize,
)]
pub enum Durability {
    /// A third of the holders may go: about 1.49 times the bytes.
    #[default]
    Kale,
    /// A fifth may go: about 1.25 times.
    Denge,
    /// An eighth may go: about 1.15 times.
    Yalin,
}

impl Durability {
    /// Every class, strongest first.
    pub const ALL: [Self; 3] = [Self::Kale, Self::Denge, Self::Yalin];

    /// The class number a record hashes and signs.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Kale => 0,
            Self::Denge => 1,
            Self::Yalin => 2,
        }
    }

    /// The name the command line reads and prints.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Kale => "kale",
            Self::Denge => "denge",
            Self::Yalin => "yalin",
        }
    }

    /// The class called `name`.
    #[must_use]
    pub fn by_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.name() == name)
    }

    /// The share of holders the class lets go, in ppm, on a chain with
    /// `params`.
    #[must_use]
    pub const fn fault_ppm(self, params: &super::params::PlacementParams) -> u32 {
        let [kale, denge, yalin] = params.class_fault_ppm;
        match self {
            Self::Kale => kale,
            Self::Denge => denge,
            Self::Yalin => yalin,
        }
    }

    /// Extra Mobile symbols a segment of `k` source symbols takes: only the
    /// strongest class has any.
    #[must_use]
    fn mobile_room(self, k: u32, params: &super::params::PlacementParams) -> u32 {
        match self {
            Self::Kale => mobile_room(k, params.mobile_extra_ppm),
            Self::Denge | Self::Yalin => 0,
        }
    }
}

fn mobile_room(k: u32, ppm: u32) -> u32 {
    u32::try_from(u64::from(k) * u64::from(ppm) / 1_000_000).unwrap_or(u32::MAX)
}

/// The failures `n` Full holders tolerate at `ppm`:
/// `max(1, floor(n * ppm / 10^6))`. At 333 333 it is `floor((n - 1) / 3)`.
#[must_use]
fn class_faults(n: u32, ppm: u32) -> u32 {
    u32::try_from(u64::from(n) * u64::from(ppm) / 1_000_000)
        .unwrap_or(u32::MAX)
        .max(1)
}

/// The failures `class` tolerates among `n` Full holders. Up to
/// [`FRACTION_HOLDERS`] the chain's fraction `ppm` decides ([`class_faults`]);
/// past that the class keeps its aim with fewer, read from
/// [`super::class_table::CLASS_F`], so redundancy falls as holders join.
#[must_use]
fn holder_faults(n: u32, class: Durability, ppm: u32) -> u32 {
    if n <= FRACTION_HOLDERS {
        return class_faults(n, ppm);
    }
    let [kale, denge, yalin] = &super::class_table::CLASS_F;
    let row = match class {
        Durability::Kale => kale,
        Durability::Denge => denge,
        Durability::Yalin => yalin,
    };
    let at = n.min(MOST_FULL_HOLDERS) as usize;
    row.get(at).map_or(1, |f| u32::from(*f))
}

/// How `k + 2` symbols go out to `n` holders of which `f` may vanish.
///
/// Convenience: what `uneven_shares` returns; `src/bud/holdings.rs` calls it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnevenShares {
    /// Symbols of every holder: `a`.
    pub each: u32,
    /// The first holders that take one more: `f + r`, or none when the
    /// division leaves nothing.
    pub one_more: u32,
    /// Symbols over all holders: `S(k, n, f)`.
    pub total: u64,
}

/// The least whole symbols any placement keeps `k + 2` with after any `f` of
/// `n` holders vanish. `f` is read below `n`.
#[must_use]
pub fn uneven_shares(n: u32, k: u32, f: u32) -> UnevenShares {
    let left = n.saturating_sub(f).max(1);
    let need = k.saturating_add(2);
    let each = need / left;
    let r = need % left;
    let one_more = if r == 0 {
        0
    } else {
        f.saturating_add(r).min(n)
    };
    UnevenShares {
        each,
        one_more,
        total: u64::from(each) * u64::from(n) + u64::from(one_more),
    }
}

/// The symbols a segment of `k` source symbols commits under rule 2: the
/// largest first placement over every network size the chain allows, and the
/// Mobile room of `class`.
#[must_use]
pub fn segment_space(k: u32, class: Durability, params: &super::params::PlacementParams) -> u64 {
    let ppm = class.fault_ppm(params);
    // From four holders up, whatever the chain asks for a registration: a
    // population that shrinks before the draw still finds its space.
    let base = (4..=params.max_full_holders.max(4))
        .map(|n| uneven_shares(n, k, holder_faults(n, class, ppm)).total)
        .max()
        .unwrap_or(0);
    base + u64::from(class.mobile_room(k, params))
}

/// One custody share: a holder and a contiguous ESI range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Share {
    /// The holder.
    pub validator: [u8; 32],
    /// The holder's class.
    pub class: Class,
    /// First ESI of the share.
    pub first_esi: u32,
    /// Number of symbols.
    pub symbols: u32,
}

/// One custodian as a directory snapshot lists it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Holder {
    /// Address.
    pub address: [u8; 32],
    /// Class, from the directory, never from a transaction.
    pub class: Class,
    /// Declared custody quota in bytes: the weight of the draw.
    pub quota_bytes: u64,
    /// The consensus domain the holder belongs to.
    pub domain: u32,
}

/// A snapshot of the custodian directory: every class, ordered by address.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Directory {
    holders: Vec<Holder>,
}

impl Directory {
    /// Whether a vote may set the most Full holders of a segment to `most`
    /// with the validators that are here.
    #[must_use]
    pub fn opens_step(&self, most: u32) -> bool {
        let full = self
            .holders
            .iter()
            .filter(|h| h.class == Class::Full)
            .count();
        most <= FRACTION_HOLDERS
            || HOLDER_STEPS
                .iter()
                .any(|(step, needed)| *step == most && full > *needed)
    }

    /// A snapshot of `holders`: ordered by address, one entry per address,
    /// holders without quota dropped.
    #[must_use]
    pub fn new(mut holders: Vec<Holder>) -> Self {
        holders.retain(|h| h.quota_bytes > 0);
        holders.sort_by_key(|h| h.address);
        holders.dedup_by(|a, b| a.address == b.address);
        Self { holders }
    }

    /// The snapshot without the holders `lost` names.
    #[must_use]
    pub fn without(mut self, lost: &std::collections::BTreeMap<[u8; 32], u64>) -> Self {
        if !lost.is_empty() {
            self.holders.retain(|h| !lost.contains_key(&h.address));
        }
        self
    }

    /// The holders, ordered by address.
    #[must_use]
    pub fn holders(&self) -> &[Holder] {
        &self.holders
    }

    /// The custodian at `address`, with its class.
    #[must_use]
    pub fn get_custodian(&self, address: &[u8; 32]) -> Option<&Holder> {
        self.index_of(address).and_then(|i| self.holders.get(i))
    }

    /// The index of `address` in the snapshot.
    #[must_use]
    pub fn index_of(&self, address: &[u8; 32]) -> Option<usize> {
        self.holders
            .binary_search_by(|h| h.address.cmp(address))
            .ok()
    }

    /// The number of Full holders.
    #[must_use]
    pub fn full_count(&self) -> usize {
        self.holders
            .iter()
            .filter(|h| h.class == Class::Full)
            .count()
    }

    /// The digest the objects placed under this snapshot refer to.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let mut acc =
            hash_fields_bytes(&[DIRECTORY_TAG, &(self.holders.len() as u64).to_le_bytes()]);
        for h in &self.holders {
            acc = hash_fields_bytes(&[
                DIRECTORY_TAG,
                &acc,
                &h.address,
                &[h.class.tag()],
                &h.quota_bytes.to_le_bytes(),
                &h.domain.to_le_bytes(),
            ]);
        }
        acc
    }
}

/// The bounds placement runs with: from the chain parameters and the
/// record's committed symbol space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    /// Fewest Full holders.
    pub min_full: u32,
    /// Most Full holders of one segment.
    pub max_full: u32,
    /// Most Mobile holders of one segment.
    pub max_mobile: u32,
    /// Committed symbols of the segment (`E_max`).
    pub space: u32,
    /// Rule 2's numbers; `None` reads the segment under rule 1.
    pub uneven: Option<Uneven>,
}

/// What rule 2 adds to a [`Rule`]. An object keeps its own copy from the
/// epoch it is drawn in, so a later parameter change never moves its shares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Uneven {
    /// Full holders of every segment (`n`).
    pub full: u32,
    /// Full holders that may vanish (`f`).
    pub faults: u32,
    /// The object's class.
    pub class: Durability,
    /// The share of holders the class lets go up to [`FRACTION_HOLDERS`],
    /// in ppm.
    pub fault_ppm: u32,
    /// Most Mobile holders of one segment.
    pub max_mobile: u32,
    /// Mobile symbols of a segment, in ppm of `k`.
    pub mobile_extra_ppm: u32,
}

impl Uneven {
    /// The numbers `n` Full holders give `class` on a chain with `params`.
    #[must_use]
    pub fn new(n: u32, class: Durability, params: &super::params::PlacementParams) -> Self {
        let full = n.min(params.max_full_holders);
        let fault_ppm = class.fault_ppm(params);
        Self {
            full,
            faults: holder_faults(full, class, fault_ppm),
            class,
            fault_ppm,
            max_mobile: params.max_mobile_holders,
            mobile_extra_ppm: match class {
                Durability::Kale => params.mobile_extra_ppm,
                Durability::Denge | Durability::Yalin => 0,
            },
        }
    }

    /// The same class over the holders that exist at the draw: fewer than
    /// `full` when some left since the registration, never more, because
    /// that many were paid for.
    #[must_use]
    pub fn at_draw(self, population: u32) -> Self {
        let full = self.full.min(population);
        Self {
            full,
            faults: holder_faults(full, self.class, self.fault_ppm),
            ..self
        }
    }

    /// The symbols a segment of `k` source symbols places on Full holders.
    #[must_use]
    pub fn symbols(&self, k: u32) -> u64 {
        uneven_shares(self.full, k, self.faults).total
    }
}

impl Rule {
    /// The rule of `params` over a committed space of `space` symbols.
    #[must_use]
    pub const fn new(params: &super::params::PlacementParams, space: u32) -> Self {
        Self {
            min_full: params.min_full_holders,
            max_full: params.max_full_holders,
            max_mobile: params.max_mobile_holders,
            space,
            uneven: None,
        }
    }

    /// The rule-2 rule of an object that keeps `uneven`, over a committed
    /// space of `space` symbols.
    #[must_use]
    pub const fn uneven(uneven: Uneven, space: u32) -> Self {
        Self {
            min_full: 4,
            max_full: uneven.full,
            max_mobile: uneven.max_mobile,
            space,
            uneven: Some(uneven),
        }
    }
}

/// Why a segment cannot be placed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlacementError {
    /// Fewer Full holders than the fault base needs.
    NotEnoughHolders {
        /// Full holders in the snapshot.
        full: u32,
        /// Full holders the rule needs.
        needed: u32,
    },
    /// The committed space cannot take the first placement in its first half.
    SpaceTooSmall {
        /// Symbols the first placement needs.
        needed: u64,
        /// Committed symbols.
        space: u32,
    },
    /// The segment has no source symbols.
    EmptySegment,
}

/// The fault base of `n` Full holders over `k` source symbols: the tolerated
/// failures `f = floor((n - 1) / 3)` and the symbols per holder
/// `s = ceil((k + 2) / (n - f))`.
#[must_use]
pub const fn fault_base(n: u32, k: u32) -> (u32, u32) {
    if n == 0 {
        return (0, 0);
    }
    let f = (n - 1) / 3;
    let s = (k + 2).div_ceil(n - f);
    (f, s)
}

/// The largest Full range a first placement takes, over every network size
/// from four Full holders to `max_full`.
#[must_use]
fn base_bound(k: u32, max_full: u32) -> u64 {
    (4..=max_full.max(4))
        .map(|n| u64::from(n) * u64::from(fault_base(n, k).1))
        .max()
        .unwrap_or(0)
}

/// The symbols an uploader commits for a segment of `k` source symbols
/// (`E_max`): `multiplier * k`, and never less than twice the largest first
/// placement, so repairs always have room.
#[must_use]
pub fn repair_space(k: u32, multiplier: u32, max_full: u32) -> u64 {
    (u64::from(multiplier) * u64::from(k)).max(2 * base_bound(k, max_full))
}

/// `log2(x)` in Q32 fixed point for `x >= 1`, integers only.
fn log2_q32(x: u128) -> u64 {
    if x == 0 {
        return 0;
    }
    let int = 127 - u64::from(x.leading_zeros());
    // Normalise the mantissa to [1, 2) in Q62.
    let mut m: u128 = if int >= 62 {
        x >> (int - 62)
    } else {
        x << (62 - int)
    };
    let mut frac: u64 = 0;
    for bit in (0..32).rev() {
        m = (m * m) >> 62;
        if m >= 1u128 << 63 {
            m >>= 1;
            frac |= 1 << bit;
        }
    }
    (int << 32) | frac
}

/// `-log2(u)` in Q32 for `u = (h + 1) / 2^64`; at least 1 so no score is
/// zero.
fn neg_log2_unit_q32(h: u64) -> u64 {
    let v = u128::from(h) + 1;
    ((64u64 << 32).saturating_sub(log2_q32(v))).max(1)
}

fn draw(seed: &[u8; 32], commitment: &[u8; 32], segment: u64, holder: &[u8; 32]) -> u64 {
    let h = hash_fields_bytes(&[
        PLACEMENT_TAG,
        seed,
        commitment,
        &segment.to_le_bytes(),
        holder,
    ]);
    let mut b = [0u8; 8];
    b.copy_from_slice(h.get(..8).unwrap_or(&[0u8; 8]));
    u64::from_le_bytes(b)
}

/// The weighted rendezvous order of the `class` holders of `directory` for
/// one segment, best first, as indices into the snapshot.
#[must_use]
pub fn rank(
    seed: &[u8; 32],
    commitment: &[u8; 32],
    segment: u64,
    directory: &Directory,
    class: Class,
) -> Vec<usize> {
    let mut scored: Vec<Scored> = directory
        .holders
        .iter()
        .enumerate()
        .filter(|(_, h)| h.class == class && h.quota_bytes > 0)
        .map(|(i, h)| score(seed, commitment, segment, (i, h)))
        .collect();
    scored.sort_by(by_rank);
    scored.into_iter().map(|(_, _, i)| i).collect()
}

/// A holder's draw, its quota and its place in the snapshot.
type Scored = (u64, u64, usize);

fn score(
    seed: &[u8; 32],
    commitment: &[u8; 32],
    segment: u64,
    (index, holder): (usize, &Holder),
) -> Scored {
    let drawn = draw(seed, commitment, segment, &holder.address);
    (neg_log2_unit_q32(drawn), holder.quota_bytes, index)
}

/// Smaller `-ln(u) / quota` first: compares `l_a * q_b` with `l_b * q_a`.
fn by_rank(a: &Scored, b: &Scored) -> std::cmp::Ordering {
    let left = u128::from(a.0) * u128::from(b.1);
    let right = u128::from(b.0) * u128::from(a.1);
    left.cmp(&right).then(a.2.cmp(&b.2))
}

/// The first placement of one segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentPlacement {
    /// Full shares in ESI order, then Mobile shares.
    pub shares: Vec<Share>,
    /// Full holders of the segment (`n`).
    pub full: u32,
    /// Tolerated Full failures (`f`).
    pub faults: u32,
    /// The most symbols one holder takes (`s`, or `a + 1`).
    pub per_holder: u32,
    /// Whether every consensus domain stayed inside its bound. `false` when
    /// the population has too few domains, so one of them may hold more of
    /// the segment than it can lose.
    pub domain_safe: bool,
}

impl SegmentPlacement {
    /// The first ESI no share of the first placement uses.
    #[must_use]
    pub fn end_esi(&self) -> u32 {
        self.shares
            .iter()
            .map(|s| s.first_esi.saturating_add(s.symbols))
            .max()
            .unwrap_or(0)
    }
}

/// Place one segment of `k` source symbols.
///
/// # Errors
///
/// [`PlacementError::NotEnoughHolders`] below the Full minimum,
/// [`PlacementError::SpaceTooSmall`] when the committed space cannot take the
/// Full base in its first half, [`PlacementError::EmptySegment`] for `k = 0`.
pub fn place_segment(
    seed: &[u8; 32],
    commitment: &[u8; 32],
    segment: u64,
    k: u32,
    directory: &Directory,
    rule: &Rule,
) -> Result<SegmentPlacement, PlacementError> {
    if k == 0 {
        return Err(PlacementError::EmptySegment);
    }
    let full_ranked = rank(seed, commitment, segment, directory, Class::Full);
    let available = u32::try_from(full_ranked.len()).unwrap_or(u32::MAX);
    let needed = rule.min_full.max(4);
    if available < needed {
        return Err(PlacementError::NotEnoughHolders {
            full: available,
            needed,
        });
    }
    let n = available.min(rule.max_full.max(needed));
    // `each` symbols a holder and one more for the first `one_more` of the
    // order; `limit` is where the first placement must end; a domain keeps
    // at most `per_domain` holders while the population allows.
    let (f, each, one_more, limit, per_domain) = if let Some(kept) = rule.uneven {
        let f = kept.faults;
        let u = uneven_shares(n, k, f);
        (f, u.each, u.one_more, u64::from(rule.space), f.max(1))
    } else {
        let (f, s) = fault_base(n, k);
        let per_domain = (k - 1).checked_div(s).unwrap_or(u32::MAX);
        (f, s, 0, u64::from(rule.space) / 2, per_domain)
    };
    let base = u64::from(n) * u64::from(each) + u64::from(one_more);
    if base > limit {
        return Err(PlacementError::SpaceTooSmall {
            needed: if rule.uneven.is_some() {
                base
            } else {
                base.saturating_mul(2)
            },
            space: rule.space,
        });
    }
    let mut chosen: Vec<usize> = Vec::with_capacity(n as usize);
    let mut deferred: Vec<usize> = Vec::new();
    let mut members: std::collections::BTreeMap<u32, u32> = std::collections::BTreeMap::new();
    for &i in &full_ranked {
        if chosen.len() as u32 == n {
            break;
        }
        let Some(h) = directory.holders.get(i) else {
            continue;
        };
        let count = members.entry(h.domain).or_insert(0);
        if *count >= per_domain {
            deferred.push(i);
            continue;
        }
        *count += 1;
        chosen.push(i);
    }
    let mut domain_safe = true;
    for i in deferred {
        if chosen.len() as u32 == n {
            break;
        }
        domain_safe = false;
        chosen.push(i);
    }
    // ESIs follow rank order.
    let order: std::collections::BTreeMap<usize, usize> = full_ranked
        .iter()
        .enumerate()
        .map(|(pos, &i)| (i, pos))
        .collect();
    chosen.sort_by_key(|i| order.get(i).copied().unwrap_or(usize::MAX));
    let mut shares = Vec::with_capacity(chosen.len());
    let mut next: u32 = 0;
    for (i, place) in chosen.into_iter().zip(0u32..) {
        let Some(h) = directory.holders.get(i) else {
            continue;
        };
        let symbols = each + u32::from(place < one_more);
        if symbols == 0 {
            // Fewer symbols than holders: the rest hold nothing here.
            break;
        }
        shares.push(Share {
            validator: h.address,
            class: Class::Full,
            first_esi: next,
            symbols,
        });
        next = next.saturating_add(symbols);
    }
    // Mobile shares: extra redundancy after the base.
    let mut room = limit.saturating_sub(u64::from(next));
    if let Some(u) = rule.uneven {
        room = room.min(u64::from(mobile_room(k, u.mobile_extra_ppm)));
    }
    let mobile_slots =
        u64::from(rule.max_mobile).min(room.checked_div(u64::from(each)).unwrap_or(0));
    for i in rank(seed, commitment, segment, directory, Class::Mobile)
        .into_iter()
        .take(usize::try_from(mobile_slots).unwrap_or(0))
    {
        let Some(h) = directory.holders.get(i) else {
            continue;
        };
        shares.push(Share {
            validator: h.address,
            class: Class::Mobile,
            first_esi: next,
            symbols: each,
        });
        next = next.saturating_add(each);
    }
    Ok(SegmentPlacement {
        shares,
        full: n,
        faults: f,
        per_holder: each + u32::from(one_more > 0),
        domain_safe,
    })
}

/// The holder a lost share of a segment moves to: the best-ranked holder of
/// the same class (a Full holder when no Mobile one is left) that is not in
/// `exclude` and that `accept` lets in. `seed` is the seed of the epoch the
/// loss is final in.
#[must_use]
pub fn renewal_holder(
    seed: &[u8; 32],
    commitment: &[u8; 32],
    segment: u64,
    directory: &Directory,
    class: Class,
    exclude: &[[u8; 32]],
    accept: &dyn Fn(&Holder) -> bool,
) -> Option<Holder> {
    let exclude: std::collections::BTreeSet<&[u8; 32]> = exclude.iter().collect();
    // The excluded are left out before anything is drawn: where every holder
    // has the segment already the answer costs no hash at all.
    let pick = |c: Class| {
        directory
            .holders
            .iter()
            .enumerate()
            .filter(|(_, h)| h.class == c && h.quota_bytes > 0 && !exclude.contains(&h.address))
            .filter(|(_, h)| accept(h))
            .map(|holder| score(seed, commitment, segment, holder))
            .min_by(by_rank)
            .and_then(|(_, _, i)| directory.holders.get(i).copied())
    };
    match class {
        Class::Full => pick(Class::Full),
        Class::Mobile => pick(Class::Mobile).or_else(|| pick(Class::Full)),
    }
}

/// The table's generator, held against the table by the tests.
#[cfg(test)]
#[path = "../../../xtask/tools/src/class_rule.rs"]
mod class_rule;

#[cfg(test)]
mod tests {
    use super::*;

    fn holder(b: u8, class: Class, domain: u32) -> Holder {
        Holder {
            address: [b; 32],
            class,
            quota_bytes: 1 << 40,
            domain,
        }
    }

    fn full(n: u8) -> Directory {
        Directory::new((1..=n).map(|b| holder(b, Class::Full, 0)).collect())
    }

    const RULE: Rule = Rule {
        min_full: 4,
        max_full: 128,
        max_mobile: 1024,
        space: 16_384,
        uneven: None,
    };

    const PARAMS: crate::params::PlacementParams = crate::params::BudParams::TESTNET.placement;

    fn rule_2(n: u32, k: u32, class: Durability) -> Rule {
        Rule::uneven(
            Uneven::new(n, class, &PARAMS),
            u32::try_from(segment_space(k, class, &PARAMS)).unwrap(),
        )
    }

    /// Full holders in `domains` domains, in turn.
    fn spread(n: u32, domains: u32) -> Directory {
        Directory::new(
            (0..n)
                .map(|i| {
                    let mut address = [7u8; 32];
                    address[..4].copy_from_slice(&i.to_be_bytes());
                    Holder {
                        address,
                        class: Class::Full,
                        quota_bytes: 1 << 40,
                        domain: i % domains,
                    }
                })
                .collect(),
        )
    }

    #[test]
    fn a_renewal_goes_to_the_best_ranked_holder_left() {
        let mut holders: Vec<Holder> = (1..=40u8)
            .map(|b| {
                holder(
                    b,
                    if b % 4 == 0 {
                        Class::Mobile
                    } else {
                        Class::Full
                    },
                    0,
                )
            })
            .collect();
        for (n, h) in holders.iter_mut().enumerate() {
            h.quota_bytes = n as u64 % 7;
        }
        let directory = Directory::new(holders);
        let (seed, commitment) = ([3; 32], [4; 32]);
        for segment in 0..20u64 {
            for class in [Class::Full, Class::Mobile] {
                let mut exclude = Vec::new();
                let mut order = rank(&seed, &commitment, segment, &directory, class);
                if class == Class::Mobile {
                    order.extend(rank(&seed, &commitment, segment, &directory, Class::Full));
                }
                for i in order {
                    let best = directory.holders[i];
                    let picked = renewal_holder(
                        &seed,
                        &commitment,
                        segment,
                        &directory,
                        class,
                        &exclude,
                        &|_| true,
                    );
                    assert_eq!(picked, Some(best));
                    exclude.push(best.address);
                }
                assert_eq!(
                    renewal_holder(
                        &seed,
                        &commitment,
                        segment,
                        &directory,
                        class,
                        &exclude,
                        &|_| true
                    ),
                    None
                );
            }
        }
    }

    #[test]
    fn the_strongest_class_lets_go_of_the_fault_base_and_no_class_of_nobody() {
        for n in 4..=1024u32 {
            assert_eq!(class_faults(n, 333_333), (n - 1) / 3, "n = {n}");
        }
        for class in Durability::ALL {
            assert_eq!(class_faults(4, class.fault_ppm(&PARAMS)), 1);
            assert_eq!(Durability::by_name(class.name()), Some(class));
        }
        let at = |c: Durability| class_faults(128, c.fault_ppm(&PARAMS));
        assert_eq!(Durability::ALL.map(at), [42, 25, 16]);
    }

    use super::class_rule::{self, AIMS, FRACTION_HOLDERS as FRACTION, MOST_HOLDERS};

    #[test]
    fn the_class_table_is_what_the_rule_generates() {
        assert_eq!(
            (FRACTION, MOST_HOLDERS),
            (FRACTION_HOLDERS, MOST_FULL_HOLDERS)
        );
        for (aim, row) in AIMS.iter().zip(&super::super::class_table::CLASS_F) {
            for n in 4..=MOST_HOLDERS {
                let f = class_rule::faults(n, aim);
                assert_eq!(u32::from(row[n as usize]), f, "{} at {n}", aim.name);
            }
        }
    }

    #[test]
    fn the_class_table_matches_the_fraction_rule_up_to_128_holders() {
        for (class, row) in Durability::ALL
            .into_iter()
            .zip(&super::super::class_table::CLASS_F)
        {
            let ppm = class.fault_ppm(&PARAMS);
            for n in 4..=FRACTION_HOLDERS {
                assert_eq!(u32::from(row[n as usize]), class_faults(n, ppm));
                assert_eq!(holder_faults(n, class, ppm), class_faults(n, ppm));
            }
        }
        for (n, want) in [
            (128, [42, 25, 16]),
            (256, [66, 38, 24]),
            (512, [106, 59, 36]),
            (1_024, [177, 97, 57]),
        ] {
            let at = |c: Durability| holder_faults(n, c, c.fault_ppm(&PARAMS));
            assert_eq!(Durability::ALL.map(at), want, "n = {n}");
        }
    }

    /// The tail computed another way than the generator does it: in logs,
    /// far from any rounding error that could matter.
    #[test]
    fn no_class_lets_its_coalition_pass_its_target_at_any_holder_count_above_128() {
        let ln_fact: Vec<f64> = (0..=MOST_HOLDERS)
            .scan(0.0f64, |sum, i| {
                *sum += f64::from(i.max(1)).ln();
                Some(*sum)
            })
            .collect();
        let tail = |n: u32, f: u32, p: f64| -> f64 {
            (f + 1..=n)
                .map(|i| {
                    let choose =
                        ln_fact[n as usize] - ln_fact[i as usize] - ln_fact[(n - i) as usize];
                    (choose + f64::from(i) * p.ln() + f64::from(n - i) * (1.0 - p).ln()).exp()
                })
                .sum()
        };
        let targets = [(0.10, 41), (0.05, 29), (0.025, 25)];
        for (class, (p, bits)) in Durability::ALL.into_iter().zip(targets) {
            let most = 2.0f64.powi(-bits);
            for n in FRACTION_HOLDERS + 1..=MOST_FULL_HOLDERS {
                let f = holder_faults(n, class, class.fault_ppm(&PARAMS));
                assert!(tail(n, f, p) <= most * 1.000_001, "{class:?} at {n}");
                assert!(
                    tail(n, f - 1, p) > most * 0.999_999,
                    "{class:?} at {n}: one fewer"
                );
                // Every survivor set still decodes.
                assert!(uneven_shares(n, 4_096, f).total < 6_200);
            }
        }
    }

    #[test]
    fn a_thousand_holders_cost_a_fifth_more_than_the_bytes() {
        let mut wide = PARAMS;
        wide.max_full_holders = MOST_FULL_HOLDERS;
        for (class, most) in Durability::ALL.into_iter().zip([4_983, 4_583, 4_383]) {
            let rule = Uneven::new(5_000, class, &wide);
            assert_eq!(rule.full, MOST_FULL_HOLDERS);
            let placed = rule.symbols(4_096);
            assert!(placed <= most, "{class:?}: {placed}");
            assert!(placed <= segment_space(4_096, class, &wide));
            // A population that shrinks reads its own row.
            let left = rule.at_draw(200);
            assert_eq!(left.faults, holder_faults(200, class, rule.fault_ppm));
        }
    }

    #[test]
    fn the_first_placement_is_the_least_whole_symbols_allow() {
        for (k, want) in [(4096, 6114), (361, 573), (91, 177), (1, 45)] {
            assert_eq!(uneven_shares(128, k, 42).total, want, "k = {k}");
        }
        // Whatever f holders hold most of, the rest must keep k + 2: the
        // largest f shares are at least ceil((k + 2) / (n - f)) each.
        for n in 4..=160u32 {
            for f in 1..=(n - 1) / 3 {
                for k in [1u32, 2, 3, 17, 90, 361, 1000, 4095, 4096] {
                    let least =
                        u64::from(k + 2) + u64::from(f) * u64::from((k + 2).div_ceil(n - f));
                    assert_eq!(uneven_shares(n, k, f).total, least, "{n} {k} {f}");
                }
            }
        }
    }

    #[test]
    fn any_f_holders_may_go_and_k_plus_two_symbols_remain_with_uneven_shares() {
        for n in [4u32, 5, 7, 10, 16, 40, 127, 128] {
            let dir = spread(n, n);
            for class in Durability::ALL {
                for k in [1u32, 2, 17, 91, 400, 4096] {
                    let rule = rule_2(n, k, class);
                    let p = place_segment(&[3; 32], &[9; 32], 0, k, &dir, &rule).unwrap();
                    let mut sizes: Vec<u32> = p.shares.iter().map(|s| s.symbols).collect();
                    sizes.sort_unstable();
                    let kept: u32 = sizes.iter().take(sizes.len() - p.faults as usize).sum();
                    assert!(kept >= k + 2, "n = {n}, k = {k}, {class:?}");
                    let mut next = 0;
                    for s in &p.shares {
                        assert_eq!(s.first_esi, next);
                        next += s.symbols;
                    }
                    let u = Uneven::new(n, class, &PARAMS);
                    assert_eq!(u64::from(next), u.symbols(k));
                    assert!(next <= rule.space);
                }
            }
        }
    }

    #[test]
    fn a_segment_commits_what_its_own_k_can_place() {
        let space = |k, c| segment_space(k, c, &PARAMS);
        assert_eq!(space(4096, Durability::Kale), 8_204);
        assert_eq!(space(4096, Durability::Denge), 5_464);
        assert_eq!(space(4096, Durability::Yalin), 5_464);
        assert_eq!(space(1, Durability::Kale), 45);
    }

    #[test]
    fn the_loss_of_one_domain_never_takes_a_segment_when_the_population_allows() {
        // Domain 7 is half the population.
        let mut holders: Vec<Holder> = (1..=8).map(|b| holder(b, Class::Full, 7)).collect();
        holders.extend((9..=24).map(|b| holder(b, Class::Full, u32::from(b))));
        for dir in [Directory::new(holders), spread(128, 4), spread(40, 5)] {
            let n = u32::try_from(dir.full_count()).unwrap().min(16);
            let class = Durability::Kale;
            {
                for k in [1u32, 17, 600, 4096] {
                    let rule = rule_2(n, k, class);
                    for segment in 0..20 {
                        let p = place_segment(&[9; 32], &[1; 32], segment, k, &dir, &rule).unwrap();
                        assert!(p.domain_safe, "k = {k}, segment {segment}");
                        let domains: std::collections::BTreeSet<u32> =
                            dir.holders().iter().map(|h| h.domain).collect();
                        for gone in domains {
                            let kept: u32 = p
                                .shares
                                .iter()
                                .filter(|s| dir.get_custodian(&s.validator).unwrap().domain != gone)
                                .map(|s| s.symbols)
                                .sum();
                            assert!(kept >= k + 2, "k = {k}, domain {gone}: {kept} left");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_population_of_one_domain_still_places_and_says_so() {
        let dir = full(16);
        let p = place_segment(
            &[1; 32],
            &[2; 32],
            0,
            400,
            &dir,
            &rule_2(16, 400, Durability::Kale),
        )
        .unwrap();
        assert_eq!(p.shares.len(), 16);
        assert!(!p.domain_safe);
    }

    #[test]
    fn mobile_shares_join_the_strongest_class_only_and_stay_in_their_room() {
        let mut holders: Vec<Holder> = (1..=16)
            .map(|b| holder(b, Class::Full, u32::from(b)))
            .collect();
        holders.extend((20..220).map(|b| holder(b, Class::Mobile, 0)));
        let dir = Directory::new(holders);
        for class in Durability::ALL {
            let rule = rule_2(16, 4096, class);
            let p = place_segment(&[1; 32], &[2; 32], 0, 4096, &dir, &rule).unwrap();
            let mobile: Vec<&Share> = p
                .shares
                .iter()
                .filter(|s| s.class == Class::Mobile)
                .collect();
            let symbols: u32 = mobile.iter().map(|s| s.symbols).sum();
            assert_eq!(mobile.is_empty(), class != Durability::Kale);
            assert!(symbols <= 2048);
            assert!(p.end_esi() <= rule.space);
        }
    }

    #[test]
    fn the_fault_base_matches_the_table() {
        for (n, f, s) in [
            (4, 1, 1366),
            (7, 2, 820),
            (10, 3, 586),
            (16, 5, 373),
            (128, 42, 48),
        ] {
            assert_eq!(fault_base(n, 4096), (f, s), "n = {n}");
        }
        assert!(repair_space(4096, 4, 128) <= 16_384);
        assert!(repair_space(10, 4, 128) >= 2 * 128);
    }

    #[test]
    fn any_f_full_holders_may_go_and_k_plus_two_symbols_remain() {
        for n in [4u8, 5, 7, 10, 16, 40] {
            let dir = full(n);
            for k in [1u32, 2, 17, 400, 4096] {
                let rule = Rule {
                    space: u32::try_from(repair_space(k, 4, 128)).unwrap(),
                    ..RULE
                };
                let p = place_segment(&[3; 32], &[9; 32], 0, k, &dir, &rule).unwrap();
                assert_eq!(p.shares.len(), usize::from(n));
                let mut sizes: Vec<u32> = p.shares.iter().map(|s| s.symbols).collect();
                sizes.sort_unstable();
                // Remove the f largest shares: the rest still hold k + 2.
                let kept: u32 = sizes.iter().take(sizes.len() - p.faults as usize).sum();
                assert!(kept >= k + 2, "n = {n}, k = {k}");
                // Distinct, contiguous ESIs inside the first half.
                let mut next = 0;
                for s in &p.shares {
                    assert_eq!(s.first_esi, next);
                    next += s.symbols;
                }
                assert!(u64::from(next) <= u64::from(rule.space) / 2);
            }
        }
    }

    #[test]
    fn fewer_than_four_full_holders_is_refused_and_mobile_is_extra() {
        assert_eq!(
            place_segment(&[1; 32], &[2; 32], 0, 100, &full(3), &RULE),
            Err(PlacementError::NotEnoughHolders { full: 3, needed: 4 })
        );
        let mut holders: Vec<Holder> = (1..=4).map(|b| holder(b, Class::Full, 0)).collect();
        holders.extend((10..20).map(|b| holder(b, Class::Mobile, 0)));
        let dir = Directory::new(holders);
        let p = place_segment(&[1; 32], &[2; 32], 0, 100, &dir, &RULE).unwrap();
        let full_symbols: u32 = p
            .shares
            .iter()
            .filter(|s| s.class == Class::Full)
            .map(|s| s.symbols)
            .sum();
        let (_, s) = fault_base(4, 100);
        assert_eq!(full_symbols, 4 * s);
        assert_eq!(
            p.shares.iter().filter(|s| s.class == Class::Mobile).count(),
            10
        );
        // Mobile alone never satisfies the base.
        let mobile_only = Directory::new((10..20).map(|b| holder(b, Class::Mobile, 0)).collect());
        assert!(place_segment(&[1; 32], &[2; 32], 0, 100, &mobile_only, &RULE).is_err());
    }

    #[test]
    fn placement_is_the_same_everywhere_and_depends_on_the_seed() {
        let dir = Directory::new((1..=200).map(|b| holder(b, Class::Full, 0)).collect());
        let a = place_segment(&[5; 32], &[6; 32], 3, 4096, &dir, &RULE).unwrap();
        let b = place_segment(&[5; 32], &[6; 32], 3, 4096, &dir, &RULE).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.full, 128);
        let c = place_segment(&[7; 32], &[6; 32], 3, 4096, &dir, &RULE).unwrap();
        assert_ne!(a.shares, c.shares);
    }

    #[test]
    fn an_uploader_trying_salts_cannot_steer_its_holders() {
        // 32 Full holders, 128 slots? No: 200 holders, 128 chosen. For each
        // of 400 salts (commitments) count how often a fixed coalition of 20
        // holders is chosen. Without a seed the uploader controls, the rate
        // stays at its fair share, whatever salt is tried.
        let dir = Directory::new((1..=200).map(|b| holder(b, Class::Full, 0)).collect());
        let coalition: Vec<[u8; 32]> = (1..=20u8).map(|b| [b; 32]).collect();
        let seed = [42u8; 32];
        let mut best = 0usize;
        let mut total = 0usize;
        for salt in 0u32..400 {
            let mut commitment = [0u8; 32];
            commitment[..4].copy_from_slice(&salt.to_le_bytes());
            let p = place_segment(&seed, &commitment, 0, 4096, &dir, &RULE).unwrap();
            let hit = p
                .shares
                .iter()
                .filter(|s| coalition.contains(&s.validator))
                .count();
            best = best.max(hit);
            total += hit;
        }
        let fair = 20.0_f64 * 128.0 / 200.0;
        let mean = total as f64 / 400.0;
        assert!((mean - fair).abs() < 1.0, "mean {mean} vs fair {fair}");
        // The best salt still leaves the coalition far below the f bound.
        assert!(best < 42, "best salt gave the coalition {best} shares");
    }

    #[test]
    fn one_domain_keeps_fewer_than_k_symbols_when_the_population_allows() {
        // Domain 7 holds half the population; it must not reach k symbols.
        let mut holders: Vec<Holder> = (1..=8).map(|b| holder(b, Class::Full, 7)).collect();
        holders.extend((9..=16).map(|b| holder(b, Class::Full, u32::from(b))));
        let dir = Directory::new(holders);
        let k = 600;
        for segment in 0..20 {
            let p = place_segment(&[9; 32], &[1; 32], segment, k, &dir, &RULE).unwrap();
            let in_domain: u32 = p
                .shares
                .iter()
                .filter(|s| s.validator[0] <= 8)
                .map(|s| s.symbols)
                .sum();
            assert!(in_domain < k, "segment {segment}: domain holds {in_domain}");
        }
    }

    #[test]
    fn a_renewal_skips_current_holders_and_falls_back_to_full() {
        let mut holders: Vec<Holder> = (1..=5).map(|b| holder(b, Class::Full, 0)).collect();
        holders.push(holder(9, Class::Mobile, 0));
        let dir = Directory::new(holders);
        let exclude: Vec<[u8; 32]> = (1..=4u8).map(|b| [b; 32]).collect();
        let h = renewal_holder(&[1; 32], &[2; 32], 0, &dir, Class::Full, &exclude, &|_| {
            true
        })
        .unwrap();
        assert_eq!(h.address, [5; 32]);
        let m = renewal_holder(
            &[1; 32],
            &[2; 32],
            0,
            &dir,
            Class::Mobile,
            &exclude,
            &|_| true,
        )
        .unwrap();
        assert_eq!(m.address, [9; 32]);
        let mut all = exclude;
        all.push([5; 32]);
        all.push([9; 32]);
        assert!(
            renewal_holder(&[1; 32], &[2; 32], 0, &dir, Class::Mobile, &all, &|_| true).is_none()
        );
        assert_eq!(
            dir.get_custodian(&[9; 32]).map(|h| h.class),
            Some(Class::Mobile)
        );
    }
}
