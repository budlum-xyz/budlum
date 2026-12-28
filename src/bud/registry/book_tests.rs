//! Custody rule 2 on a chain with the testnet's parameters: placement,
//! acknowledgment, audits, loss, renewal, release and pay, each stated by
//! the epochs it takes.

use super::super::super::custody::{prove, symbol_leaf, CustodyProof};
use super::super::super::limits::{BudLimits, Profile};
use super::super::super::params::BudParams;
use super::super::super::pipeline::{prepare_public_upload, PreparedUpload, SpacePlan};
use super::super::super::placement::{place_segment, Directory, Durability, Holder, Rule};
use super::super::{storage_fee_for_epochs, FeeRecord, Registered, ShareHealth};
use super::*;

const P: Profile = Profile {
    id: 0,
    qr_version: 40,
    symbol_size: 128,
    fps: 10,
    k_max: 16,
};
const OWNER: Address = [0xEE; 32];

fn noise(tag: u64, len: usize) -> Vec<u8> {
    let mut x = tag.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn holder(i: u8) -> Address {
    [10 + i; 32]
}

/// `n` Full holders in domains of their own.
fn directory(n: u8) -> Directory {
    Directory::new(
        (0..n)
            .map(|i| Holder {
                address: holder(i),
                class: Class::Full,
                quota_bytes: 1 << 40,
                domain: u32::from(i),
            })
            .collect(),
    )
}

/// How a holder behaves in an epoch.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Does {
    /// Acknowledges and answers.
    Its,
    /// Neither.
    Nothing,
}

/// A registry with its uploads, stepped one epoch at a time.
struct Net {
    r: BudRegistry,
    ups: BTreeMap<ObjectKey, PreparedUpload>,
    all: Directory,
    epoch: u64,
}

impl Net {
    fn new(all: Directory) -> Self {
        let mut r = BudRegistry::default();
        r.set_params(BudParams::NEW_CHAIN);
        r.set_directory(all.clone());
        Self {
            r,
            ups: BTreeMap::new(),
            all,
            epoch: 0,
        }
    }

    /// `n` holders, eight of them on every segment: the others are there to
    /// take what a lost one leaves.
    fn with_spares(n: u8) -> Self {
        let mut net = Self::new(directory(n));
        let mut params = *net.r.params();
        params.placement.max_full_holders = 8;
        net.r.set_params(params);
        net
    }

    fn put_class(&mut self, content: &[u8], class: Durability, lifetime: u64) -> ObjectKey {
        let plan = SpacePlan::of(&P, self.r.params(), self.epoch, class).unwrap();
        let up = prepare_public_upload(content, &P, &BudLimits::default(), plan).unwrap();
        let out = self
            .r
            .register_object(OWNER, up.record.clone(), self.epoch, lifetime)
            .unwrap();
        let Registered::New(key) = out else {
            panic!("a new object");
        };
        self.ups.insert(key, up);
        key
    }

    fn put(&mut self, content: &[u8]) -> ObjectKey {
        self.put_class(content, Durability::Kale, 50_000)
    }

    /// The next epoch opens; nobody has done anything in it yet.
    fn open(&mut self) {
        self.epoch += 1;
        let seed =
            crate::core::hash::hash_fields_bytes(&[b"book test seed", &self.epoch.to_le_bytes()]);
        self.r.begin_epoch(self.epoch, seed, seed, self.all.clone());
    }

    fn proof(&self, key: &ObjectKey, audit: &Audit) -> CustodyProof {
        let up = &self.ups[key];
        let seg = usize::try_from(audit.segment).unwrap();
        let leaves: Vec<(u32, [u8; 32])> = up.segments[seg]
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
        let at = usize::try_from(audit.position).unwrap();
        let sub = usize::try_from(audit.sub_block).unwrap();
        prove(audit.segment, &leaves, at, &up.segments[seg][at].data, sub)
            .unwrap()
            .with_segment_path(up.segment_path(audit.segment).unwrap())
    }

    /// Answer the open audits of `who` that `keeps` says it can.
    fn answer(&mut self, who: &Address, keeps: impl Fn(&Audit) -> bool) {
        let mut open: Vec<(ObjectKey, Audit, u64)> = self.r.sampled_audits_for(who);
        open.retain(|(_, a, _)| keeps(a));
        open.sort_by_key(|(k, a, _)| (*k, a.segment));
        open.dedup_by_key(|(k, a, _)| (*k, a.segment));
        if open.is_empty() {
            return;
        }
        let answers: Vec<(ObjectKey, u64)> = open.iter().map(|(k, a, _)| (*k, a.segment)).collect();
        let proofs: Vec<CustodyProof> = open.iter().map(|(k, a, _)| self.proof(k, a)).collect();
        self.r
            .answer_audits(who, &answers, Some(&proofs), self.epoch)
            .unwrap();
    }

    fn acknowledge(&mut self, who: &Address) {
        for (epoch, _, said) in self.r.epochs_to_ack(who) {
            if said.is_none() {
                self.r.ack_epoch(who, epoch, Vec::new()).unwrap();
            }
        }
        for (key, _) in self.r.renewals_for(who) {
            self.r.ack(&key, who).unwrap();
        }
    }

    /// One epoch, every holder doing what `does` says.
    fn step(&mut self, does: impl Fn(&Address) -> Does) {
        self.open();
        for h in self.all.clone().holders() {
            if does(&h.address) == Does::Its {
                self.acknowledge(&h.address);
                self.answer(&h.address, |_| true);
            }
        }
    }

    fn steps(&mut self, n: u64) {
        for _ in 0..n {
            self.step(|_| Does::Its);
        }
    }

    /// Until everything registered is placed and acknowledged.
    fn settle(&mut self) {
        let lag = self.r.params().placement.seed_lag_epochs;
        self.steps(lag + 1);
        assert!(self.r.objects.values().all(|o| o.custody.settled));
    }

    fn view(&self, key: &ObjectKey) -> View<'_> {
        self.r.object_view(key).unwrap()
    }

    fn range(&self, key: &ObjectKey, who: &Address) -> Option<(u32, u32)> {
        self.view(key)
            .live_shares(0)
            .iter()
            .find(|s| s.share.validator == *who)
            .map(|s| (s.share.first_esi, s.share.symbols))
    }

    /// Every symbol range of segment 0, whoever holds it.
    fn ranges(&self, key: &ObjectKey) -> BTreeSet<(u32, u32)> {
        self.view(key)
            .live_shares(0)
            .iter()
            .map(|s| (s.share.first_esi, s.share.symbols))
            .collect()
    }

    fn first_holder(&self, key: &ObjectKey) -> Address {
        self.view(key).live_shares(0)[0].share.validator
    }
}

// ---- a renewal takes the lost range ---------------------------------

#[test]
fn a_renewal_takes_the_range_its_lost_holder_had() {
    let mut net = Net::with_spares(12);
    let key = net.put(&noise(1, 1_500));
    net.settle();
    let gone = net.first_holder(&key);
    let had = net.range(&key, &gone).unwrap();
    let all = net.ranges(&key);
    net.r
        .set_flag(&key, gone, Some(HolderFlag::Lost { since: net.epoch }));
    net.step(|h| if *h == gone { Does::Nothing } else { Does::Its });
    assert_eq!(net.range(&key, &gone), None);
    assert_eq!(net.ranges(&key), all);
    let row = net.view(&key).custody.renewals[0];
    assert_eq!((row.share.first_esi, row.share.symbols), had);
    assert!(row.acked && row.same_symbols && row.replaces == gone);
}

#[test]
fn a_segment_survives_a_thousand_renewals_without_a_new_space() {
    let mut net = Net::with_spares(12);
    let key = net.put_class(&noise(2, 1_500), Durability::Kale, 400_000);
    net.settle();
    let all = net.ranges(&key);
    for _ in 0..1_000 {
        let gone = net.first_holder(&key);
        net.r
            .set_flag(&key, gone, Some(HolderFlag::Lost { since: net.epoch }));
        net.step(|_| Does::Its);
        assert_eq!(net.range(&key, &gone), None, "the share moved on");
    }
    let custody = net.view(&key).custody.clone();
    assert_eq!(net.ranges(&key), all);
    assert!(custody.exhausted.is_empty() && custody.cursors.is_empty());
    assert!(custody.spaces.is_empty());
    assert!(custody.renewals.len() <= all.len());
}

#[test]
fn a_reclaim_before_the_ack_drops_the_same_range_renewal() {
    let mut net = Net::with_spares(12);
    let key = net.put(&noise(3, 1_500));
    net.settle();
    let gone = net.first_holder(&key);
    let had = net.range(&key, &gone);
    net.r.lose_holder(gone, net.epoch);
    // The renewal is drawn and nobody takes it.
    net.step(|_| Does::Nothing);
    assert_eq!(net.view(&key).custody.renewals.len(), 1);
    let challenges = net.r.return_challenges(&gone);
    let proofs: Vec<CustodyProof> = challenges.iter().map(|(k, a)| net.proof(k, a)).collect();
    net.r.reclaim_holder(&gone, Some(&proofs)).unwrap();
    assert!(net.view(&key).custody.renewals.is_empty());
    assert_eq!(net.range(&key, &gone), had);
}

#[test]
fn one_decode_rebuilds_every_lost_share_of_a_segment() {
    use super::super::super::duty::repair::{rebuild_renewal, repair_job, RebuiltSegment};
    use super::super::super::symbol_protocol::VerifiedSymbolItem;
    let mut net = Net::with_spares(12);
    let key = net.put(&noise(4, 1_500));
    net.settle();
    let lost: Vec<Address> = net
        .view(&key)
        .live_shares(0)
        .iter()
        .take(2)
        .map(|s| s.share.validator)
        .collect();
    for h in &lost {
        net.r
            .set_flag(&key, *h, Some(HolderFlag::Lost { since: net.epoch }));
    }
    net.open();
    let open = net.r.open_renewals();
    assert_eq!(open.len(), 2);
    let up = &net.ups[&key];
    let item = |esi: u32| VerifiedSymbolItem {
        symbol: up.segments[0][esi as usize].clone(),
        proof: {
            let leaves: Vec<(u32, [u8; 32])> = up.segments[0]
                .iter()
                .map(|s| (s.esi, symbol_leaf(&s.data)))
                .collect();
            prove(
                0,
                &leaves,
                esi as usize,
                &up.segments[0][esi as usize].data,
                0,
            )
            .unwrap()
            .with_segment_path(up.segment_path(0).unwrap())
        },
        hint: None,
    };
    let mut segment: Option<RebuiltSegment> = None;
    for (key, renewal) in open {
        let job = repair_job(&net.r, &key, &renewal, &renewal.repairer).unwrap();
        // Only what the sound holders keep: no lost range among it.
        let live: Vec<VerifiedSymbolItem> = job
            .sources
            .iter()
            .filter(|s| !lost.contains(&s.holder))
            .flat_map(|s| s.first_esi..s.first_esi + s.symbols)
            .map(item)
            .collect();
        // The first renewal decodes; the later ones are given nothing.
        let live = if segment.is_none() { live } else { Vec::new() };
        let share = rebuild_renewal(&job, &live, &mut segment).unwrap();
        let esis: Vec<u32> = share.iter().map(|i| i.symbol.esi).collect();
        assert_eq!(esis, job.fresh.clone().collect::<Vec<u32>>());
        for i in &share {
            assert_eq!(i.symbol, up.segments[0][i.symbol.esi as usize]);
        }
        assert!(segment.is_some());
    }
}

// ---- classes ---------------------------------------------------------

#[test]
fn any_f_holders_of_each_class_can_disappear_and_the_object_decodes() {
    use super::super::super::pipeline::{verify_object_symbols, view_public};
    for class in Durability::ALL {
        let mut net = Net::new(directory(16));
        let content = noise(5, 3_000);
        let key = net.put_class(&content, class, 50_000);
        net.settle();
        let view = net.view(&key);
        let f = view.custody.uneven.unwrap().faults as usize;
        let up = &net.ups[&key];
        // The f holders that leave the least: those with the most symbols.
        let mut kept = Vec::new();
        for segment in 0..view.segments() {
            let mut shares = view.live_shares(segment);
            shares.sort_by_key(|s| std::cmp::Reverse(s.share.symbols));
            let seg = usize::try_from(segment).unwrap();
            let left: Vec<_> = shares
                .iter()
                .skip(f)
                .flat_map(|s| s.share.first_esi..s.share.first_esi + s.share.symbols)
                .map(|esi| up.segments[seg][esi as usize].clone())
                .collect();
            let k = view.k(segment).unwrap() as usize;
            assert!(left.len() >= k + 2, "{class:?}: {} of {k}", left.len());
            kept.extend(left);
        }
        assert_eq!(
            view_public(&up.record, verify_object_symbols(&up.record, kept).unwrap()).unwrap(),
            content,
            "{class:?}"
        );
    }
}

#[test]
fn a_lean_object_pays_for_fewer_symbols() {
    let mut net = Net::new(directory(40));
    let mut content = noise(6, 60_000);
    let mut fees = Vec::new();
    let mut symbols = Vec::new();
    for class in Durability::ALL {
        // One owner stores one content in one class.
        content[0] = content[0].wrapping_add(1);
        let plan = SpacePlan::of(&P, net.r.params(), 0, class).unwrap();
        let up = prepare_public_upload(&content, &P, &BudLimits::default(), plan).unwrap();
        fees.push(net.r.registration_fee(&up.record, 20_000_000).unwrap());
        let key = net.put_class(&content, class, 20_000_000);
        symbols.push(net.r.billed(&net.ups[&key].record).user_physical_bytes);
    }
    assert!(fees[0] > fees[1] && fees[1] > fees[2], "{fees:?}");
    assert!(symbols[0] > symbols[1] && symbols[1] > symbols[2]);
}

#[test]
fn a_class_cannot_change_after_registration() {
    let mut net = Net::new(directory(16));
    let content = noise(7, 1_500);
    let kale = net.put_class(&content, Durability::Kale, 50_000);
    let yalin = net.put_class(&noise(70, 1_500), Durability::Yalin, 50_000);
    // The same bytes in another class are the same object, and it has one.
    let mut record = net.ups[&kale].record.clone();
    record.class = Durability::Yalin;
    assert!(net
        .r
        .register_object(OWNER, record, net.epoch, 50_000)
        .is_err());
    net.settle();
    let gone = net.first_holder(&yalin);
    net.r
        .set_flag(&yalin, gone, Some(HolderFlag::Lost { since: net.epoch }));
    let before = net.view(&yalin).custody.uneven;
    net.steps(2);
    assert_eq!(net.view(&yalin).custody.uneven, before);
    assert_eq!(
        net.r.object(&yalin).unwrap().record.class,
        Durability::Yalin
    );
}

#[test]
fn a_repairer_is_paid_what_the_lost_holder_forfeits() {
    let mut net = Net::with_spares(12);
    // One object, so every accrued atom is earned on it.
    let key = net.put(&noise(8, 40_000));
    net.settle();
    let gone = net.first_holder(&key);
    // An object this small unlocks less than an atom an epoch.
    net.r.book.extra += 1_000_000;
    for _ in 0..20 {
        net.open();
        for h in directory(12).holders() {
            if h.address != gone {
                net.answer(&h.address, |_| true);
            }
        }
    }
    let waiting = net.r.book.accrued.get(&gone).copied().unwrap();
    assert!(waiting > 0);
    net.r
        .set_flag(&key, gone, Some(HolderFlag::Lost { since: net.epoch }));
    assert_eq!(net.r.book.accrued.get(&gone), None);
    let _ = net.r.take_payouts();
    let credits = |net: &Net| net.r.custody_credits.values().sum::<u64>();
    assert_eq!(credits(&net), 0);
    // The renewals are drawn, and only they are acknowledged.
    net.open();
    let repairers: BTreeSet<Address> = net
        .r
        .open_renewals()
        .iter()
        .map(|(_, r)| r.repairer)
        .collect();
    for h in directory(12).holders() {
        if h.address != gone {
            net.acknowledge(&h.address);
        }
    }
    assert_eq!(credits(&net), waiting);
    let paid = net.r.take_payouts().0;
    assert_eq!(credits(&net), 0);
    assert_eq!(paid.values().sum::<u64>(), waiting);
    assert!(paid.keys().all(|h| repairers.contains(h)));
    assert!(!paid.contains_key(&gone));
}

// ---- the fee and the capacity count placed bytes --------------

#[test]
fn the_fee_counts_exactly_the_symbols_the_placement_hands_out() {
    let params = BudParams::NEW_CHAIN.placement;
    for class in Durability::ALL {
        for n in [4u16, 5, 7, 12, 31, 64, 100, 128, 200, 256] {
            let all = Directory::new(
                (0..n)
                    .map(|i| {
                        let mut address = [9; 32];
                        address[..2].copy_from_slice(&i.to_le_bytes());
                        Holder {
                            address,
                            class: Class::Full,
                            quota_bytes: 1 << 40,
                            domain: u32::from(i),
                        }
                    })
                    .collect(),
            );
            let uneven = Uneven::new(u32::from(n), class, &params);
            for k in [1u32, 2, 3, 16, 17, 100, 1_000, 4_095, 4_096] {
                let handed: u64 = place_segment(
                    &[7; 32],
                    &[8; 32],
                    0,
                    k,
                    &all,
                    &Rule {
                        min_full: 4,
                        max_full: params.max_full_holders,
                        max_mobile: 0,
                        space: u32::MAX,
                        uneven: Some(uneven),
                    },
                )
                .unwrap()
                .shares
                .iter()
                .map(|s| u64::from(s.symbols))
                .sum();
                assert_eq!(handed, uneven.symbols(k), "{class:?} n {n} k {k}");
            }
        }
    }
}

#[test]
fn the_plan_quotes_what_registration_charges() {
    let mut net = Net::new(directory(24));
    for (i, len) in [1usize, 700, 2_048, 2_049, 90_000].into_iter().enumerate() {
        for class in Durability::ALL {
            let plan = SpacePlan::of(&P, net.r.params(), 0, class).unwrap();
            let content = noise(100 + i as u64, len);
            let up = prepare_public_upload(&content, &P, &BudLimits::default(), plan).unwrap();
            let charged = net.r.registration_fee(&up.record, 9_000).unwrap();
            let billed = net.r.billed(&up.record);
            let quoted =
                storage_fee_for_epochs(billed.user_physical_bytes, 9_000, &net.r.fees_now())
                    .unwrap();
            assert_eq!(charged, quoted, "{len} bytes in {class:?}");
        }
    }
    // The plan speaks of the chain's own profile.
    let p0 = Profile::P0;
    let len = 3 * p0.segment_bytes() + 5;
    let quote = net
        .r
        .storage_plan(len, 9_000, 0, None, Durability::Denge)
        .unwrap();
    let uneven = net.r.plan_uneven(0, Durability::Denge).unwrap();
    let billed = FeeRecord::from_layout(len, &p0, Some(&uneven));
    let fee = storage_fee_for_epochs(billed.user_physical_bytes, 9_000, &net.r.fees_now()).unwrap();
    assert_eq!(quote.standalone.fee_atoms, fee);
    assert_eq!(
        quote.standalone.user_physical_bytes,
        billed.user_physical_bytes
    );
    net.settle();
}

#[test]
fn capacity_counts_placed_bytes_not_object_bytes() {
    let mut net = Net::with_spares(12);
    let key = net.put(&noise(9, 40_000));
    net.settle();
    let view = net.view(&key);
    let placed: u64 = (0..view.segments())
        .flat_map(|s| view.live_shares(s))
        .map(|s| u64::from(s.share.symbols) * u64::from(P.symbol_size))
        .sum();
    assert_eq!(net.r.local.physical_bytes, u128::from(placed));
    assert!(u128::from(placed) > net.r.stored_object_bytes());
    let held: u64 = net.r.book.held.values().sum();
    assert_eq!(held, placed);
}

#[test]
fn a_one_symbol_object_takes_the_room_of_every_symbol_it_places() {
    let mut net = Net::with_spares(12);
    let key = net.put(b"one symbol");
    net.settle();
    let symbols: u32 = net
        .view(&key)
        .live_shares(0)
        .iter()
        .map(|s| s.share.symbols)
        .sum();
    // k + 2 = 3 symbols over the holders any f of which may go.
    assert_eq!(symbols, 3 + net.view(&key).custody.uneven.unwrap().faults);
    assert_eq!(
        net.r.local.physical_bytes,
        u128::from(symbols) * u128::from(P.symbol_size)
    );
}

#[test]
fn mobile_share_bytes_are_recorded_and_counted_apart() {
    let mut holders = directory(12).holders().to_vec();
    holders.extend((0..20u8).map(|i| Holder {
        address: [100 + i; 32],
        class: Class::Mobile,
        quota_bytes: 1 << 30,
        domain: 100 + u32::from(i),
    }));
    let mut net = Net::new(Directory::new(holders));
    let key = net.put(&noise(10, 20_000));
    let full = net.r.local.physical_bytes;
    net.settle();
    let view = net.view(&key);
    let mobile: u64 = (0..view.segments())
        .flat_map(|s| view.live_shares(s))
        .filter(|s| s.share.class == Class::Mobile)
        .map(|s| u64::from(s.share.symbols) * u64::from(P.symbol_size))
        .sum();
    assert!(mobile > 0);
    assert_eq!(
        net.r.local.physical_bytes, full,
        "phones add no capacity use"
    );
    assert_eq!(net.r.local.mobile_bytes, u128::from(mobile));
    // Mobile symbols come after the Full range: the Full shares alone carry
    // the segment.
    let shares = view.live_shares(0);
    let last_full = shares
        .iter()
        .filter(|s| s.share.class == Class::Full)
        .map(|s| s.share.first_esi + s.share.symbols)
        .max()
        .unwrap();
    assert!(shares
        .iter()
        .filter(|s| s.share.class == Class::Mobile)
        .all(|s| s.share.first_esi >= last_full));
}

// ---- a holder that leaves hands its share over ----------------------

fn leaving() -> (Net, ObjectKey, Address, (u32, u32)) {
    let mut net = Net::with_spares(12);
    let key = net.put(&noise(11, 1_500));
    net.settle();
    let leaver = net.first_holder(&key);
    let had = net.range(&key, &leaver).unwrap();
    net.r
        .release_shares(&leaver, &key, None, 0, net.epoch)
        .unwrap();
    (net, key, leaver, had)
}

#[test]
fn a_released_share_moves_without_decoding_the_segment() {
    use super::super::super::duty::repair::{rebuild_renewal, repair_job};
    use super::super::super::symbol_protocol::VerifiedSymbolItem;
    let (net, key, leaver, had) = leaving();
    let (_, renewal) = net.r.open_renewals()[0];
    assert_eq!(renewal.repairer, leaver, "the leaver hands it over itself");
    let up = &net.ups[&key];
    let leaves: Vec<(u32, [u8; 32])> = up.segments[0]
        .iter()
        .map(|s| (s.esi, symbol_leaf(&s.data)))
        .collect();
    let live: Vec<VerifiedSymbolItem> = (had.0..had.0 + had.1)
        .map(|esi| VerifiedSymbolItem {
            symbol: up.segments[0][esi as usize].clone(),
            proof: prove(
                0,
                &leaves,
                esi as usize,
                &up.segments[0][esi as usize].data,
                0,
            )
            .unwrap()
            .with_segment_path(up.segment_path(0).unwrap()),
            hint: None,
        })
        .collect();
    let job = repair_job(&net.r, &key, &renewal, &leaver).unwrap();
    assert!(live.len() < job.needed_symbols() as usize);
    let mut segment = None;
    let share = rebuild_renewal(&job, &live, &mut segment).unwrap();
    assert_eq!(share.len(), had.1 as usize);
    assert!(segment.is_none(), "nothing was decoded");
}

#[test]
fn a_released_share_keeps_its_symbol_range() {
    let (mut net, key, leaver, had) = leaving();
    assert_eq!(net.range(&key, &leaver), Some(had), "it stands until taken");
    net.steps(1);
    assert_eq!(net.range(&key, &leaver), None);
    assert!(net.ranges(&key).contains(&had));
}

#[test]
fn a_leaver_is_audited_until_its_successor_acknowledges() {
    let (mut net, key, leaver, _) = leaving();
    let held = net.r.book.held.get(&leaver).copied();
    assert!(held.is_some(), "a leaver is still paid");
    net.r.request_audit(&key, 0).unwrap();
    net.open();
    assert_eq!(net.r.sampled_audits_for(&leaver).len(), 1);
    net.answer(&leaver, |_| true);
    assert_eq!(net.view(&key).health(&leaver), ShareHealth::Releasing);
    net.steps(1);
    assert_eq!(net.r.book.held.get(&leaver), None);
    net.r.request_audit(&key, 0).unwrap();
    net.open();
    assert!(net.r.sampled_audits_for(&leaver).is_empty());
}

#[test]
fn a_leaver_that_vanishes_midway_is_repaired_as_a_loss() {
    let (mut net, key, leaver, had) = leaving();
    net.r.request_audit(&key, 0).unwrap();
    let audit = net.r.params().audit_epochs();
    // No successor takes the share and the leaver answers nothing.
    let mut lost = false;
    for _ in 0..audit.full_loss + audit.full_window + 4 {
        net.open();
        for h in directory(12).holders() {
            if h.address != leaver {
                net.answer(&h.address, |_| true);
            }
        }
        if net.view(&key).health(&leaver) == ShareHealth::Lost {
            lost = true;
            break;
        }
    }
    assert!(lost, "a leaver past the loss time is lost as anyone");
    net.step(|h| {
        if *h == leaver {
            Does::Nothing
        } else {
            Does::Its
        }
    });
    assert_eq!(net.range(&key, &leaver), None);
    assert!(net.ranges(&key).contains(&had));
    let row = net.view(&key).custody.renewals[0];
    assert_ne!(row.repairer, leaver);
}

// ---- sampled audits --------------------------------------------------

#[test]
fn the_audits_of_an_epoch_do_not_grow_with_the_object_count() {
    let mut counts = Vec::new();
    for objects in [40u64, 400] {
        let mut net = Net::with_spares(12);
        for i in 0..objects {
            net.put(&noise(1_000 + i, 300));
        }
        net.settle();
        net.open();
        let opened = net
            .r
            .book
            .audits
            .values()
            .filter(|a| a.opened == net.epoch)
            .count();
        counts.push(opened);
        let bound = net.r.params().audit.segments_per_epoch as usize * 12;
        assert!(opened > 0 && opened <= bound, "{opened} of {bound}");
    }
    // Small objects reach three or so holders each; ten times the objects
    // open no more than the sampled segments allow either way.
    assert!(counts[1] <= 4 * 12, "{counts:?}");
}

#[test]
fn a_segment_is_drawn_in_proportion_to_the_symbols_it_places() {
    let mut net = Net::with_spares(12);
    // One symbol, one full segment, and four segments with a half tail.
    let small = net.put(&noise(20, 100));
    let one = net.put(&noise(21, 2_000));
    let many = net.put(&noise(22, 7_100));
    net.settle();
    let mut hits: BTreeMap<(ObjectKey, u64), u32> = BTreeMap::new();
    let rounds = 60_000u32;
    for i in 0..rounds {
        let seed = crate::core::hash::hash_fields_bytes(&[b"draw", &i.to_le_bytes()]);
        if let Some(hit) = net.r.try_segment(&seed, b"segment", 0) {
            *hits.entry(hit).or_default() += 1;
        }
    }
    let hit = |key, segment| f64::from(hits.get(&(key, segment)).copied().unwrap_or(0));
    // The tail of the long object is drawn as often as its symbols say.
    let view = net.view(&many);
    let uneven = view.custody.uneven.unwrap();
    let last = view.segments() - 1;
    let want = uneven.symbols(view.k(last).unwrap()) as f64 / uneven.symbols(16) as f64;
    let got = hit(many, last) / hit(many, 0);
    assert!((got - want).abs() < 0.08, "tail drawn {got}, places {want}");
    for s in 1..last {
        assert!((hit(many, s) / hit(many, 0) - 1.0).abs() < 0.08);
    }
    // Full segments of different objects are equally likely.
    assert!((hit(one, 0) / hit(many, 0) - 1.0).abs() < 0.08);
    // An object of one segment is never too rare to be audited.
    assert!(hit(small, 0) > 0.0);
}

#[test]
fn every_full_holder_of_a_drawn_segment_is_audited() {
    let mut net = Net::with_spares(12);
    for i in 0..5 {
        net.put(&noise(30 + i, 1_900));
    }
    net.settle();
    net.open();
    let mut drawn: BTreeMap<(ObjectKey, u64), BTreeSet<Address>> = BTreeMap::new();
    for a in net.r.book.audits.values().filter(|a| a.opened == net.epoch) {
        drawn
            .entry((a.object, a.audit.segment))
            .or_default()
            .insert(a.holder);
    }
    assert!(!drawn.is_empty());
    for ((key, segment), audited) in drawn {
        let holders: BTreeSet<Address> = net
            .view(&key)
            .live_shares(segment)
            .iter()
            .map(|s| s.share.validator)
            .collect();
        assert_eq!(audited, holders);
    }
}

#[test]
fn a_missed_sampled_audit_makes_the_holder_suspect_in_that_object() {
    let mut net = Net::with_spares(12);
    let key = net.put(&noise(40, 1_500));
    let other = net.put(&noise(41, 1_500));
    net.settle();
    let silent = net.first_holder(&key);
    net.r.request_audit(&key, 0).unwrap();
    net.open();
    let (_, _, deadline) = net
        .r
        .sampled_audits_for(&silent)
        .into_iter()
        .find(|(k, _, _)| *k == key)
        .unwrap();
    let window = net.r.params().audit_epochs().full_window;
    assert_eq!(deadline, net.epoch + window);
    // It answers for the other object all along.
    while net.epoch <= deadline {
        let kept: Vec<ObjectKey> = vec![other];
        let open = net.r.sampled_audits_for(&silent);
        for (k, a, _) in open.iter().filter(|(k, _, _)| kept.contains(k)) {
            let proof = net.proof(k, a);
            net.r
                .answer_audits(&silent, &[(*k, a.segment)], Some(&[proof]), net.epoch)
                .unwrap();
        }
        net.open();
    }
    assert_eq!(net.view(&key).health(&silent), ShareHealth::Suspect);
    assert_eq!(net.view(&other).health(&silent), ShareHealth::Healthy);
    let slice = net.epoch / net.r.params().score_slice_epochs();
    let (asked, answered) = net.r.book.scores[&silent].at(slice);
    assert!(answered < asked);
    // One good answer clears it.
    net.steps(1);
    assert_eq!(net.view(&key).health(&silent), ShareHealth::Healthy);
}

#[test]
fn a_requested_audit_opens_for_every_holder_of_the_segment() {
    let mut net = Net::with_spares(12);
    let key = net.put(&noise(42, 5_000));
    net.settle();
    let holders = net.view(&key).live_shares(2).len() as u64;
    let fee = net.r.request_fee(&key, 2).unwrap();
    assert_eq!(fee, holders * net.r.params().audit.request_fee);
    let extra = net.r.book.extra;
    net.r.request_audit(&key, 2).unwrap();
    assert_eq!(net.r.book.extra, extra + fee, "the fee pays the holders");
    assert!(net.r.request_audit(&key, 2).is_err(), "asked for already");
    assert!(net.r.request_audit(&key, 99).is_err());
    net.open();
    for s in net.view(&key).live_shares(2) {
        assert!(net.r.audit_open_on(&key, 2, &s.share.validator));
    }
}

// ---- the score, the loss everywhere and the sweep --------------------

#[test]
fn a_holder_that_keeps_four_fifths_of_its_symbols_is_lost_within_a_day() {
    let mut net = Net::with_spares(12);
    for i in 0..30 {
        net.put(&noise(200 + i, 6_000));
    }
    net.settle();
    let thief = holder(3);
    let mut lost_at = None;
    let start = net.epoch;
    let day = net.r.params().epochs_per_day();
    for _ in 0..day {
        net.open();
        for h in directory(12).holders() {
            net.acknowledge(&h.address);
            if h.address == thief {
                // One symbol in five is gone from its disk.
                net.answer(&thief, |a| a.position % 5 != 0);
            } else {
                net.answer(&h.address, |_| true);
            }
        }
        if net.r.is_lost_everywhere(&thief) {
            lost_at = Some(net.epoch - start);
            break;
        }
    }
    assert!(lost_at.is_some_and(|e| e < day), "{lost_at:?}");
    assert_eq!(net.r.book.lost.len(), 1, "the honest stay");
}

#[test]
fn a_globally_lost_holder_reads_as_lost_in_every_object_without_a_scan() {
    let mut net = Net::with_spares(12);
    let keys: Vec<ObjectKey> = (0..12).map(|i| net.put(&noise(300 + i, 1_900))).collect();
    net.settle();
    let gone = holder(5);
    let had: Vec<ObjectKey> = keys
        .iter()
        .filter(|k| net.range(k, &gone).is_some())
        .copied()
        .collect();
    assert!(had.len() > 1);
    net.r.lose_holder(gone, net.epoch);
    for key in &had {
        assert_eq!(net.view(key).health(&gone), ShareHealth::Lost);
        // Nothing was written into the object for it.
        assert_eq!(net.r.objects[key].custody.flag(&gone), None);
    }
}

#[test]
fn the_sweep_renews_a_lost_holders_shares_at_a_bounded_rate() {
    let mut net = Net::with_spares(12);
    let mut params = *net.r.params();
    params.repair.sweep_objects_per_epoch = 4;
    net.r.set_params(params);
    let keys: Vec<ObjectKey> = (0..20).map(|i| net.put(&noise(400 + i, 1_900))).collect();
    net.settle();
    let gone = holder(2);
    let had = |net: &Net| {
        keys.iter()
            .filter(|k| net.range(k, &gone).is_some())
            .count()
    };
    let mut left = had(&net);
    assert!(left > 8);
    net.r.lose_holder(gone, net.epoch);
    let mut epochs = 0;
    while left > 0 {
        net.step(|h| if *h == gone { Does::Nothing } else { Does::Its });
        let now = had(&net);
        assert!(left - now <= 8, "a sweep and a look at the waiting ones");
        left = now;
        epochs += 1;
        assert!(epochs < 40);
    }
    assert!(epochs >= 4, "{epochs}");
}

#[test]
fn a_segment_past_half_its_tolerance_jumps_the_sweep() {
    let mut net = Net::with_spares(16);
    let mut params = *net.r.params();
    params.repair.sweep_objects_per_epoch = 1;
    net.r.set_params(params);
    let keys: BTreeSet<ObjectKey> = (0..12).map(|i| net.put(&noise(500 + i, 1_900))).collect();
    net.settle();
    // The last in the sweep's order loses more than half of what it can.
    let last = *keys.iter().next_back().unwrap();
    let f = net.view(&last).custody.uneven.unwrap().faults;
    let lost: Vec<Address> = net
        .view(&last)
        .live_shares(0)
        .iter()
        .take(f as usize / 2 + 1)
        .map(|s| s.share.validator)
        .collect();
    for h in &lost {
        net.r.lose_holder(*h, net.epoch);
    }
    net.r.request_audit(&last, 0).unwrap();
    net.open();
    assert!(net.r.book.front.contains(&last));
    // One object an epoch, and only others past half go before it.
    for _ in 0..keys.len() {
        net.open();
    }
    assert!(!net.view(&last).custody.renewals.is_empty());
}

#[test]
fn a_holder_returns_by_proving_drawn_shares() {
    let mut net = Net::with_spares(12);
    for i in 0..20 {
        net.put(&noise(600 + i, 1_900));
    }
    net.settle();
    let back = holder(7);
    net.r.lose_holder(back, net.epoch);
    // The first renewals are taken, the rest wait.
    net.open();
    let taken: Vec<(ObjectKey, Address)> = net
        .r
        .open_renewals()
        .iter()
        .take(3)
        .map(|(k, r)| (*k, r.share.validator))
        .collect();
    for (key, who) in &taken {
        net.r.ack(key, who).unwrap();
    }
    let challenges = net.r.return_challenges(&back);
    assert!(!challenges.is_empty());
    assert!(challenges.len() <= net.r.params().audit.reclaim_challenges as usize);
    let mut proofs: Vec<CustodyProof> = challenges.iter().map(|(k, a)| net.proof(k, a)).collect();
    let good = proofs.clone();
    proofs.pop();
    assert_eq!(
        net.r.reclaim_holder(&back, Some(&proofs)),
        Err(RegistryError::BadProof)
    );
    net.r.reclaim_holder(&back, Some(&good)).unwrap();
    assert!(!net.r.is_lost_everywhere(&back));
    for (key, _) in &taken {
        assert_eq!(net.range(key, &back), None, "a renewed share stays away");
    }
    let healthy = net
        .ups
        .keys()
        .filter(|k| net.view(k).health(&back) == ShareHealth::Healthy)
        .count();
    assert!(healthy > 0);
    assert!(net.r.open_renewals().is_empty());
}

#[test]
fn renewal_records_never_outnumber_holders() {
    let mut net = Net::with_spares(12);
    let key = net.put(&noise(700, 1_900));
    net.settle();
    for i in 0..60u8 {
        let gone = holder(i % 12);
        if net.range(&key, &gone).is_some() {
            net.r
                .set_flag(&key, gone, Some(HolderFlag::Lost { since: net.epoch }));
        }
        net.steps(1);
        assert!(net.view(&key).custody.renewals.len() <= 12);
    }
}

// ---- epoch acknowledgments --------------------------------------------

/// Objects placed in one epoch and acknowledged by nobody yet.
fn just_placed(n: u64) -> (Net, Vec<ObjectKey>, u64) {
    let mut net = Net::with_spares(12);
    let keys = (0..n).map(|i| net.put(&noise(800 + i, 1_900))).collect();
    for _ in 0..net.r.params().placement.seed_lag_epochs {
        net.open();
    }
    let epoch = net.epoch;
    (net, keys, epoch)
}

#[test]
fn one_epoch_ack_confirms_every_share_placed_in_that_epoch() {
    let (mut net, keys, epoch) = just_placed(9);
    for h in directory(12).holders() {
        assert_eq!(net.r.ack_epoch(&h.address, epoch, Vec::new()), Ok(9));
    }
    for key in &keys {
        assert!(net.r.object(key).unwrap().custody_confirmed);
        for s in net.view(key).live_shares(0) {
            assert_eq!(
                net.view(key).health(&s.share.validator),
                ShareHealth::Healthy
            );
        }
    }
    assert!(net.r.ack_epoch(&holder(0), epoch, Vec::new()).is_err());
}

#[test]
fn an_excepted_object_stays_unacknowledged_for_that_holder() {
    let (mut net, keys, epoch) = just_placed(6);
    let lacks = keys[2];
    let who = net.first_holder(&lacks);
    for h in directory(12).holders() {
        let except = if h.address == who {
            vec![lacks]
        } else {
            Vec::new()
        };
        net.r.ack_epoch(&h.address, epoch, except).unwrap();
    }
    assert_ne!(net.view(&lacks).health(&who), ShareHealth::Healthy);
    for key in keys.iter().filter(|k| **k != lacks) {
        assert!(net.r.object(key).unwrap().custody_confirmed);
    }
    for _ in 0..net.r.params().ack_deadline_epochs() {
        net.open();
    }
    assert_eq!(net.view(&lacks).health(&who), ShareHealth::Lost);
}

#[test]
fn a_holder_without_an_epoch_ack_is_lost_in_the_objects_of_that_epoch() {
    let (mut net, keys, epoch) = just_placed(6);
    let silent = holder(4);
    for h in directory(12).holders() {
        if h.address != silent {
            net.r.ack_epoch(&h.address, epoch, Vec::new()).unwrap();
        }
    }
    let had: Vec<ObjectKey> = keys
        .iter()
        .filter(|k| net.range(k, &silent).is_some())
        .copied()
        .collect();
    assert!(!had.is_empty());
    for _ in 0..net.r.params().ack_deadline_epochs() {
        net.open();
    }
    for key in &had {
        assert_eq!(net.view(key).health(&silent), ShareHealth::Lost);
        assert!(!net.view(key).custody.renewals.is_empty());
    }
    assert!(!net.r.is_lost_everywhere(&silent), "only there");
}

#[test]
fn epoch_ack_rows_are_dropped_at_the_deadline() {
    let (mut net, _, epoch) = just_placed(3);
    for i in 0..5 {
        net.r.ack_epoch(&holder(i), epoch, Vec::new()).unwrap();
    }
    assert_eq!(net.r.book.epoch_acks.len(), 5);
    for _ in 0..net.r.params().ack_deadline_epochs() {
        net.open();
    }
    assert!(net.r.book.epoch_acks.is_empty());
    assert!(net.r.local.places.placed_in.is_empty());
    assert!(net.r.ack_epoch(&holder(6), epoch, Vec::new()).is_err());
}

#[test]
fn an_object_keeps_no_ack_bitmap_under_rule_two() {
    let mut net = Net::with_spares(12);
    let key = net.put(&noise(900, 1_900));
    net.settle();
    let custody = &net.r.object(&key).unwrap().custody;
    assert!(custody.acks.is_empty() && custody.flags.is_empty());
    assert!(custody.audits.is_empty());
}

// ---- the reward stream and the epoch step ------------------------------

#[test]
fn the_epoch_step_does_not_iterate_the_object_table() {
    let mut net = Net::with_spares(12);
    for i in 0..60 {
        net.put(&noise(1_300 + i, 1_900));
    }
    net.settle();
    net.steps(3);
    // An object the indexes do not name is one a step reads only by
    // walking the table: with a broken entry in it a walk would change it.
    let quiet: Vec<ObjectKey> = net
        .ups
        .keys()
        .filter(|k| {
            !net.r.local.places.unsettled.contains(*k)
                && !net.r.book.audits.values().any(|a| a.object == **k)
        })
        .take(10)
        .copied()
        .collect();
    assert!(!quiet.is_empty());
    let before: Vec<ObjectEntry> = quiet.iter().map(|k| (*net.r.objects[k]).clone()).collect();
    let text = include_str!("../registry.rs");
    for step in [
        "fn close_windows",
        "fn mark_losses",
        "fn renew_all",
        "fn open_audits(",
    ] {
        let body = text.split_once(step).unwrap().1;
        let body = body.split_once("\n    }\n").unwrap().0;
        assert!(
            !body.contains("self.objects.iter") && !body.contains("self.objects.keys"),
            "{step} walks every object"
        );
    }
    assert!(net.r.local.places.rule_1.is_empty());
    net.open();
    for (key, was) in quiet.iter().zip(&before) {
        assert_eq!(&*net.r.objects[key], was);
    }
}

#[test]
fn pooled_rewards_sum_to_the_epochs_unlock() {
    let mut net = Net::with_spares(12);
    for i in 0..8 {
        net.put(&noise(1_400 + i, 30_000));
    }
    let endowed: u64 = net
        .r
        .objects
        .values()
        .map(|o| net.r.unspent(o))
        .sum::<u64>()
        + net.r.book.extra;
    net.settle();
    let total = |r: &BudRegistry| {
        r.objects.values().map(|o| r.unspent(o)).sum::<u64>()
            + r.book.extra
            + r.book.accrued.values().sum::<u64>()
            + r.custody_credits.values().sum::<u64>()
            + r.forfeited_pool_total
    };
    // Nothing is made and nothing is lost, whatever the step pays.
    assert!(endowed > 0);
    let after = total(&net.r);
    for _ in 0..40 {
        net.steps(1);
        assert_eq!(total(&net.r), after);
    }
    assert_eq!(after, endowed);
}

#[test]
fn a_holder_that_misses_one_audit_in_a_hundred_loses_a_tenth_of_its_reward() {
    let mut net = Net::with_spares(12);
    net.put(&noise(1_500, 200_000));
    net.settle();
    let slice = net.epoch / net.r.params().score_slice_epochs();
    let (whole, missed) = (holder(0), holder(1));
    for (who, answered) in [(whole, 100), (missed, 99)] {
        net.r.book.scores.insert(
            who,
            Score {
                slice,
                now: (100, answered),
                before: (0, 0),
            },
        );
    }
    let rate = |net: &Net, who: &Address, before: u64| {
        let got = net.r.book.accrued.get(who).copied().unwrap_or(0) - before;
        got as f64 / net.r.book.held[who] as f64
    };
    let had = |net: &Net, who: &Address| net.r.book.accrued.get(who).copied().unwrap_or(0);
    let (a, b) = (had(&net, &whole), had(&net, &missed));
    net.r.book.extra += 1_000_000_000;
    net.r.pay_stream(net.epoch);
    let kept = rate(&net, &missed, b) / rate(&net, &whole, a);
    assert!((kept - 0.9).abs() < 1e-6, "{kept}");
}

#[test]
fn an_expiring_object_leaves_the_reward_stream_and_the_holder_counters() {
    let mut net = Net::with_spares(12);
    let stays = net.put_class(&noise(1_600, 1_900), Durability::Kale, 500);
    let ends = net.put_class(&noise(1_601, 30_000), Durability::Kale, 40);
    net.settle();
    let rate = net.r.book.rate;
    let held: u64 = net.r.book.held.values().sum();
    while net.r.object(&ends).is_some() {
        net.steps(1);
        net.r.expire(net.epoch);
        assert!(net.epoch < 60);
    }
    let one = net.r.objects[&stays].endowment.rate;
    assert!(rate > one);
    assert_eq!(net.r.book.rate, one);
    let left: u64 = net.r.book.held.values().sum();
    assert!(left < held);
    let mine: u64 = net.r.held_in(&net.r.objects[&stays]).values().sum();
    assert_eq!(left, mine);
    assert_eq!(net.r.book.rate_ends.len(), 1);
}

#[test]
fn local_indexes_rebuild_to_the_same_step_result() {
    let mut net = Net::with_spares(12);
    for i in 0..15 {
        net.put(&noise(1_700 + i, 1_900));
    }
    net.settle();
    net.r.lose_holder(holder(3), net.epoch);
    net.step(|h| {
        if *h == holder(3) || *h == holder(4) {
            Does::Nothing
        } else {
            Does::Its
        }
    });
    net.put(&noise(1_799, 1_900));
    let bytes = bincode::serialize(&net.r).unwrap();
    let back: BudRegistry = bincode::deserialize(&bytes).unwrap();
    assert_eq!(back.state_root(), net.r.state_root());
    let mut other = Net {
        r: back,
        ups: std::mem::take(&mut net.ups),
        all: net.all.clone(),
        epoch: net.epoch,
    };
    for _ in 0..12 {
        net.open();
        other.open();
        assert_eq!(net.r.state_root(), other.r.state_root());
    }
}

// ---- the read ----------------------------------------------------------------

#[test]
fn a_node_reports_the_custody_book_when_no_holder_is_named() {
    let mut net = Net::with_spares(12);
    net.put(&noise(1_900, 1_900));
    net.settle();
    net.r.lose_holder(holder(3), net.epoch);
    let answer = crate::bud::rpc::BudRpcService::default()
        .handle(
            "bud_storageGetCustody",
            &serde_json::json!({}),
            &net.r,
            &crate::bud::view::MemorySymbolNetwork::default(),
            1,
        )
        .unwrap();
    assert_eq!(answer["audited_objects"], 1);
    assert_eq!(answer["lost_holders"][0]["holder"], hex::encode(holder(3)));
    assert_eq!(answer["sweeping"], true);
}
