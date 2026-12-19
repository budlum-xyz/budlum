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
//! * Fault base. With `n` Full holders the chain tolerates
//!   `f = floor((n - 1) / 3)` of them failing: every Full holder takes
//!   `s = ceil((k + 2) / (n - f))` symbols, so any `n - f` of them still hold
//!   `k + 2`. Redundancy is `n / (n - f)`, at most 1.5x. Fewer than four Full
//!   holders is refused.
//! * Mobile shares are extra: they follow the Full shares in the symbol space
//!   and never count towards the base.
//! * Domain diversity. When the population allows, the members of one
//!   consensus domain hold fewer than `k` symbols of a segment, so the loss of
//!   a whole domain never takes a segment with it.
//! * Repair space. The uploader commits `E_max` symbols of every segment
//!   ([`repair_space`]). The first placement takes at most the first half;
//!   repairs take fresh symbols from the rest.
//!
//! Which seed: a record registered in epoch `e` is placed with the HCLE seed
//! of epoch `e + 3` ([`crate::consensus::epoch_seed`]: the reveals of two
//! epochs back, with no block content), so the uploader cannot know its
//! holders while it chooses content or salt, and no proposer can move them.

use crate::core::hash::hash_fields_bytes;

/// Rendezvous draw tag.
const PLACEMENT_TAG: &[u8] = b"BDLM_BUD_PLACEMENT_V2";
/// Directory snapshot digest tag.
const DIRECTORY_TAG: &[u8] = b"BDLM_BUD_DIRECTORY_V1";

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
    /// A snapshot of `holders`: ordered by address, one entry per address,
    /// holders without quota dropped.
    #[must_use]
    pub fn new(mut holders: Vec<Holder>) -> Self {
        holders.retain(|h| h.quota_bytes > 0);
        holders.sort_by_key(|h| h.address);
        holders.dedup_by(|a, b| a.address == b.address);
        Self { holders }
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
    /// Committed symbols per segment (`E_max`).
    pub space: u32,
    /// The Garden profile's small-cluster rule: below four Full holders,
    /// every holder takes a share of every segment instead of the segment
    /// being refused. Off everywhere else.
    pub small_cluster: bool,
}

/// Below this many Full holders the small-cluster rule applies.
pub const SMALL_CLUSTER_BELOW: u32 = 4;

impl Rule {
    /// The rule of `params` over a committed space of `space` symbols.
    #[must_use]
    pub const fn new(params: &super::params::PlacementParams, space: u32) -> Self {
        Self {
            min_full: params.min_full_holders,
            max_full: params.max_full_holders,
            max_mobile: params.max_mobile_holders,
            space,
            small_cluster: false,
        }
    }

    /// The same rule with the small-cluster rule turned on or off.
    #[must_use]
    pub const fn with_small_cluster(mut self, on: bool) -> Self {
        self.small_cluster = on;
        self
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
    let mut scored: Vec<(u64, u64, usize)> = directory
        .holders
        .iter()
        .enumerate()
        .filter(|(_, h)| h.class == class && h.quota_bytes > 0)
        .map(|(i, h)| {
            (
                neg_log2_unit_q32(draw(seed, commitment, segment, &h.address)),
                h.quota_bytes,
                i,
            )
        })
        .collect();
    // Smaller -ln(u) / quota first: compare l_a * q_b with l_b * q_a.
    scored.sort_by(|a, b| {
        let left = u128::from(a.0) * u128::from(b.1);
        let right = u128::from(b.0) * u128::from(a.1);
        left.cmp(&right).then(a.2.cmp(&b.2))
    });
    scored.into_iter().map(|(_, _, i)| i).collect()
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
    /// Symbols per holder (`s`).
    pub per_holder: u32,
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
    if rule.small_cluster && available >= 1 && available < SMALL_CLUSTER_BELOW {
        return place_small_cluster(&full_ranked, k, directory, rule);
    }
    let needed = rule.min_full.max(4);
    if available < needed {
        return Err(PlacementError::NotEnoughHolders {
            full: available,
            needed,
        });
    }
    let n = available.min(rule.max_full.max(needed));
    let (f, s) = fault_base(n, k);
    let base = u64::from(n) * u64::from(s);
    let half = u64::from(rule.space) / 2;
    if base > half {
        return Err(PlacementError::SpaceTooSmall {
            needed: base.saturating_mul(2),
            space: rule.space,
        });
    }
    // Domain diversity: a domain keeps fewer than k symbols while the
    // population allows; the rest fill in rank order.
    let per_domain = (k - 1).checked_div(s).unwrap_or(u32::MAX);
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
    for i in deferred {
        if chosen.len() as u32 == n {
            break;
        }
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
    for i in chosen {
        let Some(h) = directory.holders.get(i) else {
            continue;
        };
        shares.push(Share {
            validator: h.address,
            class: Class::Full,
            first_esi: next,
            symbols: s,
        });
        next = next.saturating_add(s);
    }
    // Mobile shares: extra redundancy after the base, inside the first half.
    let room = half.saturating_sub(u64::from(next)) / u64::from(s.max(1));
    let mobile_slots = u64::from(rule.max_mobile).min(room);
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
            symbols: s,
        });
        next = next.saturating_add(s);
    }
    Ok(SegmentPlacement {
        shares,
        full: n,
        faults: f,
        per_holder: s,
    })
}

/// The small-cluster placement: with one to three Full holders every holder
/// takes the same number of symbols, as many as the first half of the
/// committed space allows up to `k + 2`, so each holder alone can decode the
/// segment when the space is wide enough. The tolerated failures are the
/// holders that can go while the rest still hold `k + 2`.
fn place_small_cluster(
    full_ranked: &[usize],
    k: u32,
    directory: &Directory,
    rule: &Rule,
) -> Result<SegmentPlacement, PlacementError> {
    let n = u32::try_from(full_ranked.len()).unwrap_or(u32::MAX);
    let need = k.saturating_add(2);
    let half = u64::from(rule.space) / 2;
    let fit = u32::try_from(half / u64::from(n.max(1))).unwrap_or(u32::MAX);
    let s = need.min(fit);
    if s == 0 || u64::from(s) * u64::from(n) < u64::from(need) {
        return Err(PlacementError::SpaceTooSmall {
            needed: u64::from(need).saturating_mul(2),
            space: rule.space,
        });
    }
    let holding = need.div_ceil(s);
    let faults = n.saturating_sub(holding);
    let mut shares = Vec::with_capacity(full_ranked.len());
    let mut next: u32 = 0;
    for &i in full_ranked {
        let Some(h) = directory.holders.get(i) else {
            continue;
        };
        shares.push(Share {
            validator: h.address,
            class: Class::Full,
            first_esi: next,
            symbols: s,
        });
        next = next.saturating_add(s);
    }
    Ok(SegmentPlacement {
        shares,
        full: n,
        faults,
        per_holder: s,
    })
}

/// The holder a lost share of a segment moves to: the best-ranked holder of
/// the same class (a Full holder when no Mobile one is left) that is not in
/// `exclude`. `seed` is the seed of the epoch the loss is final in.
#[must_use]
pub fn renewal_holder(
    seed: &[u8; 32],
    commitment: &[u8; 32],
    segment: u64,
    directory: &Directory,
    class: Class,
    exclude: &[[u8; 32]],
) -> Option<Holder> {
    let pick = |c: Class| {
        rank(seed, commitment, segment, directory, c)
            .into_iter()
            .filter_map(|i| directory.holders.get(i).copied())
            .find(|h| !exclude.contains(&h.address))
    };
    match class {
        Class::Full => pick(Class::Full),
        Class::Mobile => pick(Class::Mobile).or_else(|| pick(Class::Full)),
    }
}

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
        small_cluster: false,
    };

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
        let b = place_segment(&[5; 32], &[6; 32], 3, 4096, &dir.clone(), &RULE).unwrap();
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
        let h = renewal_holder(&[1; 32], &[2; 32], 0, &dir, Class::Full, &exclude).unwrap();
        assert_eq!(h.address, [5; 32]);
        let m = renewal_holder(&[1; 32], &[2; 32], 0, &dir, Class::Mobile, &exclude).unwrap();
        assert_eq!(m.address, [9; 32]);
        let mut all = exclude.clone();
        all.push([5; 32]);
        all.push([9; 32]);
        assert!(renewal_holder(&[1; 32], &[2; 32], 0, &dir, Class::Mobile, &all).is_none());
        assert_eq!(
            dir.get_custodian(&[9; 32]).map(|h| h.class),
            Some(Class::Mobile)
        );
    }
}
