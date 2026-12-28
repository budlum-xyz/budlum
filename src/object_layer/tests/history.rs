//! A long random history of the object layer against a model of the home
//! chain: assets arrive, change hands, stand in offers, go out as guests,
//! depart and escape, and the events of the home chain reach the hub late and
//! in any order.

use super::*;
use crate::object_layer::ids::DepartureId;
use crate::object_layer::DEFAULT_CHALLENGE_WINDOW_BLOCKS;
use std::collections::{BTreeMap, BTreeSet};

const PEOPLE: [u8; 3] = [0xa1, 0xb0, 0xc3];
const HOME_SEEDS: [u8; 2] = [0x31, 0x32];
const ITEMS: u64 = 4;
const GUEST: DomainId = 99;
const REGISTRANT: Address = Address([9; 32]);

struct Dice(u64);

impl Dice {
    fn roll(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below.max(1)
    }

    fn person(&mut self) -> Address {
        Address([PEOPLE[self.roll(3) as usize]; 32])
    }
}

/// What the home chain's endpoint holds, and the events on their way.
#[derive(Default)]
struct Home {
    units: u128,
    items: BTreeSet<u8>,
    released: BTreeSet<DepartureId>,
    nonces: BTreeMap<u8, u64>,
    waiting: Vec<(HomeEventProof, Kind)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Arrive,
    Leave,
    Call,
    Adopt(Address),
}

struct Story {
    w: World,
    home: Home,
    dice: Dice,
    height: u64,
    guest_calls: u64,
    accepted: BTreeMap<&'static str, u64>,
}

impl Story {
    fn new(family: HomeVmFamily, seed: u64) -> Self {
        let mut w = World::new(family);
        let guest = if family == HomeVmFamily::Svm {
            HomeVmFamily::Evm
        } else {
            HomeVmFamily::Svm
        };
        let canonical = params(guest).canonical;
        w.reg.params.canonical.extend(canonical);
        let charter = charter_for(guest, fixture_for(guest));
        w.reg
            .charter(GUEST, charter, &good_proof(), true)
            .expect("a guest domain");
        Self {
            w,
            home: Home::default(),
            dice: Dice(seed),
            height: 1,
            guest_calls: 0,
            accepted: BTreeMap::new(),
        }
    }

    fn apply(&mut self, name: &'static str, signer: Address, tx: &ObjectLayerTx) -> bool {
        let active = |_: DomainId| true;
        let ctx = TxContext {
            height: self.height,
            signer,
            activation: ObjectLayerActivation { height: Some(0) },
            finality: &YES,
            domain_active: &active,
            home_state_root: None,
            require_home_state_proofs: false,
            home_stipend_verifier: None,
        };
        let before = self.w.reg.clone();
        let done = tx.apply(&mut self.w.reg, &ctx).is_ok();
        if done {
            *self.accepted.entry(name).or_default() += 1;
        } else {
            assert!(self.w.reg == before, "{name}: a refusal wrote something");
        }
        for (id, class) in &self.w.reg.classes {
            let was = before.classes[id].status;
            if matches!(
                was,
                ClassStatus::Frozen(
                    FreezeReason::CustodyDeficit | FreezeReason::UpgradeAuthorityChanged
                )
            ) {
                assert!(
                    matches!(
                        class.status,
                        ClassStatus::Frozen(
                            FreezeReason::CustodyDeficit | FreezeReason::UpgradeAuthorityChanged
                        )
                    ),
                    "{name} turned {was:?} into {:?}",
                    class.status
                );
            }
        }
        done
    }

    /// The home identities, and the people, that may hold something.
    fn holder(&mut self) -> Holder {
        if self.dice.roll(3) == 0 {
            let seed = HOME_SEEDS[self.dice.roll(2) as usize];
            self.identity(seed)
        } else {
            Holder::Account(self.dice.person())
        }
    }

    fn identity(&self, seed: u8) -> Holder {
        Holder::Home(HomeIdentity::derive(DOMAIN, &self.w.fx.address(seed)))
    }

    fn some_call(&mut self, from: Holder) -> Call {
        let to = self.holder();
        if self.dice.roll(2) == 0 {
            let item = self.dice.roll(ITEMS) as u8;
            self.w.unique_call(item, from, to)
        } else {
            let amount = u128::from(1 + self.dice.roll(40));
            self.w.fungible_call(from, to, amount)
        }
    }

    fn emit(&mut self, event: RawEndpointEvent, kind: Kind) {
        let proof = self.w.proof(event);
        self.home.waiting.push((proof, kind));
    }

    /// One step of the home chain.
    fn home_step(&mut self) {
        let fx = self.w.fx;
        let endpoint = self.w.endpoint.clone();
        let seed = HOME_SEEDS[self.dice.roll(2) as usize];
        let sender = fx.address(seed);
        match self.dice.roll(6) {
            0 | 1 => {
                let recipient = (self.dice.roll(3) > 0).then(|| self.dice.person());
                let item = self.dice.roll(ITEMS) as u8;
                let units = u128::from(1 + self.dice.roll(100));
                let unique = self.dice.roll(2) == 0;
                if unique && !self.home.items.insert(item) {
                    return;
                }
                let native = fx.native_id(item);
                let spec = if unique {
                    ArriveSpec {
                        kind: AssetKind::Unique,
                        contract: &self.w.unique,
                        native_id: &native,
                        amount: 1,
                        depositor: &sender,
                        recipient,
                    }
                } else {
                    self.home.units += units;
                    ArriveSpec {
                        kind: AssetKind::Fungible,
                        contract: &self.w.fungible,
                        native_id: &[],
                        amount: units,
                        depositor: &sender,
                        recipient,
                    }
                };
                let event = fx.arrive(&endpoint, spec);
                self.emit(event, Kind::Arrive);
            }
            2 | 3 => {
                // The endpoint pays a departure the hub recorded, once.
                let due: Vec<_> = self
                    .w
                    .reg
                    .departures
                    .iter()
                    .filter(|(id, _)| !self.home.released.contains(*id))
                    .map(|(id, d)| (*id, d.clone()))
                    .collect();
                let Some((id, departure)) =
                    due.get(self.dice.roll(due.len() as u64) as usize).cloned()
                else {
                    return;
                };
                if departure.class == self.w.class(AssetKind::Fungible) {
                    self.home.units -= departure.amount;
                } else {
                    let unique = self.w.class(AssetKind::Unique);
                    let item = (0..ITEMS as u8)
                        .find(|n| AssetId::derive(&unique, &fx.native_id(*n)) == departure.asset)
                        .expect("a known item");
                    if !self.home.items.remove(&item) {
                        return;
                    }
                }
                self.home.released.insert(id);
                let event = fx.released(&endpoint, &id);
                self.emit(event, Kind::Leave);
            }
            4 => {
                // An escape needs a silent hub, so nothing is on its way and
                // nothing is departing when it happens.
                let item = self.dice.roll(ITEMS) as u8;
                let quiet = self.home.waiting.is_empty() && self.w.reg.departures.is_empty();
                if !quiet || !self.home.items.remove(&item) {
                    return;
                }
                let event = fx.escaped(
                    &endpoint,
                    AssetKind::Unique,
                    &self.w.unique,
                    &fx.native_id(item),
                    &sender,
                );
                self.emit(event, Kind::Leave);
            }
            _ => {
                let nonce = self.home.nonces.get(&seed).copied().unwrap_or(0);
                let (payload, kind) = if self.dice.roll(3) == 0 {
                    let account = self.dice.person();
                    (account.as_bytes().to_vec(), Kind::Adopt(account))
                } else {
                    let call = self.some_call(self.identity(seed));
                    let bytes = postcard::to_allocvec(&vec![call]).expect("a call list");
                    (bytes, Kind::Call)
                };
                self.home.nonces.insert(seed, nonce + 1);
                let event = fx.call(&endpoint, &sender, nonce, &payload);
                self.emit(event, kind);
            }
        }
    }

    /// Carry one waiting event to the hub; a refused one stays waiting.
    fn carry(&mut self, at: usize) -> bool {
        let Some((proof, kind)) = self.home.waiting.get(at).cloned() else {
            return false;
        };
        let (name, signer, tx) = match kind {
            Kind::Arrive => ("arrive", REGISTRANT, ObjectLayerTx::Arrive(proof.clone())),
            Kind::Leave => (
                "leave",
                REGISTRANT,
                ObjectLayerTx::ConfirmDeparture(proof.clone()),
            ),
            Kind::Call => (
                "home call",
                REGISTRANT,
                ObjectLayerTx::HomeCall(proof.clone()),
            ),
            Kind::Adopt(account) => (
                "adopt",
                account,
                ObjectLayerTx::Adopt {
                    home: postcard::to_allocvec(&proof).expect("a proof"),
                },
            ),
        };
        if !self.apply(name, signer, &tx) {
            return false;
        }
        self.home.waiting.remove(at);
        assert!(
            !self.apply("twice", signer, &tx),
            "{name}: one home event was taken twice"
        );
        true
    }

    /// One transaction of a hub account.
    fn hub_step(&mut self) {
        let who = self.dice.person();
        let me = Holder::Account(who);
        let unique = self.w.class(AssetKind::Unique);
        let fungible = self.w.class(AssetKind::Fungible);
        let class = [unique, fungible][self.dice.roll(2) as usize];
        let item = self.w.fx.native_id(self.dice.roll(ITEMS) as u8);
        match self.dice.roll(16) {
            0..=3 => {
                let calls = (0..=self.dice.roll(2))
                    .map(|_| self.some_call(me))
                    .collect();
                self.apply("call", who, &ObjectLayerTx::Call { calls });
            }
            4 | 5 => {
                let calls = vec![self.some_call(me)];
                let wants = vec![Condition::Payment {
                    class: fungible,
                    to: me,
                    min_amount: u128::from(1 + self.dice.roll(20)),
                }];
                let expiry = self.height + self.dice.roll(30);
                let offer = ObjectLayerTx::Offer {
                    calls,
                    wants,
                    expiry,
                };
                self.apply("offer", who, &offer);
            }
            6 | 7 => {
                let offers = &self.w.reg.offers;
                let Some((id, offer)) = offers
                    .iter()
                    .nth(self.dice.roll(offers.len() as u64) as usize)
                    .map(|(id, offer)| (*id, offer.clone()))
                else {
                    return;
                };
                let price = u128::from(self.dice.roll(40));
                let calls = vec![self.w.fungible_call(me, offer.maker, price)];
                let owned = self.w.reg.balance(&fungible, &offer.maker);
                let accept = ObjectLayerTx::Accept { offer: id, calls };
                if self.apply("accept", who, &accept) {
                    let now = self.w.reg.balance(&fungible, &offer.maker);
                    assert!(now > owned, "a maker was not paid");
                }
            }
            8 => {
                let offers = &self.w.reg.offers;
                let at = self.dice.roll(offers.len() as u64) as usize;
                if let Some(offer) = offers.keys().nth(at).copied() {
                    self.apply("cancel", who, &ObjectLayerTx::CancelOffer { offer });
                }
            }
            9 | 10 => {
                let amount = u128::from(1 + self.dice.roll(60));
                let depart = ObjectLayerTx::Depart {
                    class,
                    native_id: if class == unique { item } else { Vec::new() },
                    amount,
                    home_to: self.w.fx.address(0x41),
                };
                self.apply("depart", who, &depart);
            }
            11 => {
                let guest_holder = if self.dice.roll(2) == 0 {
                    me
                } else {
                    self.guest_identity()
                };
                let place = ObjectLayerTx::GuestPlace {
                    class: unique,
                    native_id: item,
                    guest_domain: GUEST,
                    guest_holder,
                };
                self.apply("guest place", who, &place);
            }
            12 => self.guest_return(who, unique, item),
            13 => {
                self.apply("challenge", who, &ObjectLayerTx::Challenge { class });
            }
            14 => {
                self.apply("rebut", REGISTRANT, &ObjectLayerTx::Rebut { class });
            }
            _ if self.dice.roll(40) == 0 => {
                let audit = ObjectLayerTx::AuditCustody {
                    class,
                    home_custody: 0,
                };
                self.apply("audit", REGISTRANT, &audit);
            }
            _ => self.height += self.dice.roll(DEFAULT_CHALLENGE_WINDOW_BLOCKS / 4),
        }
    }

    fn guest_identity(&self) -> Holder {
        let fx = self.guest_fixture();
        Holder::Home(HomeIdentity::derive(GUEST, &fx.address(0x22)))
    }

    fn guest_fixture(&self) -> &'static dyn EventFixture {
        fixture_for(self.w.reg.charters[&GUEST].vm_family)
    }

    fn guest_return(&mut self, who: Address, class: AssetClassId, native_id: Vec<u8>) {
        let asset = AssetId::derive(&class, &native_id);
        let holder = self.w.reg.unique.get(&asset).and_then(|a| a.holder);
        let fx = self.guest_fixture();
        self.guest_calls += 1;
        let names_it = self.dice.roll(4) > 0;
        let payload = if names_it { asset.0 } else { [7; 32] };
        let mut proof = self.w.proof(fx.call(
            &fx.address(0xe0),
            &fx.address(0x22),
            self.guest_calls,
            &payload,
        ));
        proof.domain = GUEST;
        let back = ObjectLayerTx::GuestReturn {
            class,
            native_id,
            recipient: holder.unwrap_or(Holder::Account(who)),
            proof,
        };
        if self.apply("guest return", who, &back) {
            assert!(names_it, "a call about something else brought it back");
        }
    }

    fn check(&self) {
        let reg = &self.w.reg;
        assert!(
            reg.balances.values().all(|v| *v > 0),
            "an empty balance row"
        );
        for (id, asset) in &reg.unique {
            assert_eq!(
                asset.location == Location::Home,
                asset.holder.is_none(),
                "an asset at home has no holder here"
            );
            if let Location::Departing(d) = asset.location {
                assert_eq!(reg.departures[&d].asset, *id);
            }
        }
        for (id, departure) in &reg.departures {
            if let Some(asset) = reg.unique.get(&departure.asset) {
                assert_eq!(asset.location, Location::Departing(*id));
            }
        }
        for offer in reg.offers.values() {
            assert!(offer.expiry >= 1);
        }
    }

    /// Everything that moves value has arrived: the hub records what the
    /// endpoint holds, to the unit.
    fn settle(&mut self) {
        while (0..self.home.waiting.len()).any(|at| self.carry(at)) {}
        assert!(
            self.home
                .waiting
                .iter()
                .all(|(_, kind)| matches!(kind, Kind::Call | Kind::Adopt(_))),
            "an arrival or a release never found its place"
        );
        let fungible = self.w.class(AssetKind::Fungible);
        let unique = self.w.class(AssetKind::Unique);
        assert_eq!(self.w.reg.recorded_custody(&fungible), self.home.units);
        assert_eq!(
            self.w.reg.recorded_custody(&unique),
            self.home.items.len() as u128
        );
        let bytes = postcard::to_allocvec(&self.w.reg).expect("encodes");
        let back: ObjectLayerRegistry = postcard::from_bytes(&bytes).expect("decodes");
        assert!(back == self.w.reg, "a stored registry comes back changed");
    }
}

#[test]
fn a_random_history_of_objects_keeps_the_home_chains_custody() {
    let steps = std::env::var("HISTORY_STEPS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(400u64);
    let mut accepted: BTreeMap<&'static str, u64> = BTreeMap::new();
    for (n, family) in HomeVmFamily::ALL.into_iter().cycle().take(12).enumerate() {
        let mut story = Story::new(
            family,
            crate::tests::random_history::salt() ^ 0x9e37_79b9_7f4a_7c15 ^ (n as u64 + 1),
        );
        for step in 0..steps {
            match story.dice.roll(8) {
                0 | 1 => story.home_step(),
                2 | 3 => {
                    let at = story.dice.roll(story.home.waiting.len() as u64) as usize;
                    story.carry(at);
                }
                _ => story.hub_step(),
            }
            story.check();
            if step % 50 == 49 {
                story.settle();
            }
        }
        story.settle();
        for (name, times) in story.accepted {
            *accepted.entry(name).or_default() += times;
        }
    }
    for name in [
        "arrive",
        "leave",
        "home call",
        "adopt",
        "call",
        "offer",
        "accept",
        "cancel",
        "depart",
        "guest place",
        "guest return",
        "challenge",
        "rebut",
        "audit",
    ] {
        assert!(
            accepted.get(name).is_some_and(|n| *n > 0),
            "no {name} was ever accepted: {accepted:?}"
        );
    }
}

/// An unanswered challenge does not turn a deficit into a freeze the
/// registrant can lift alone.
#[test]
fn a_rebuttal_never_lifts_a_custody_deficit() {
    let mut w = World::new(HomeVmFamily::Evm);
    let holder = Address([0xa1; 32]);
    w.arrive_fungible(10, holder).expect("arrives");
    let class = w.class(AssetKind::Fungible);
    w.reg.challenge(holder, class, 1).expect("opens");
    w.reg.audit_custody(REGISTRANT, class, 0).expect("audits");
    let deficit = ClassStatus::Frozen(FreezeReason::CustodyDeficit);
    let late = 1 + DEFAULT_CHALLENGE_WINDOW_BLOCKS;
    assert_eq!(w.reg.challenge(holder, class, late), Ok(deficit));
    assert_eq!(
        w.reg.rebut(REGISTRANT, class),
        Err(Refusal::NoChallengeOpen)
    );
    assert_eq!(w.reg.classes[&class].status, deficit);
}
