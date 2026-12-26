//! A home: the circles of one device and all they need.
//!
//! The Data Root is never here. It comes in once, when the home is made or
//! its guardians change, gives the recovery box its public key, and goes.

use crate::bench::{clock, Bench, Purse, Tick};
use crate::kept::{Guardians, Kept, Meter, Rooms};
use crate::machine::Films;
use crate::ways::{Node, RelayAt, Route, Ways};
use crate::{no, Did, HomeError};
use bud_circle::recovery::RecoveryBox;
use bud_circle::shelf::Kit;
use bud_circle::Circle;
use bud_core::hash::hash_fields_bytes;
use bud_core::lane::METER_STEPS;
use bud_core::sealed_volume::Hash;
use bud_core::wallet_data::{Catalog, DataRoot};
use bud_lane::deck::Deck;
use bud_lane::hours::Hours;
use bud_lane::net::{collect, Speaker};
use bud_lane::owners::Owners;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;

const BOXED_TAG: &[u8] = b"BDLM_HOME_BOXED_V1";
/// Files read into the search index in one run.
const READ_AT_ONCE: usize = 64;

/// The seconds of this device's clock.
#[must_use]
pub fn seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The home of one device.
pub struct Home {
    /// Its directory.
    pub rooms: Rooms,
    /// What it keeps.
    pub kept: RefCell<Kept>,
    /// Its circles, the personal one first.
    pub circles: Vec<Circle>,
    /// This device's seconds.
    pub now: u64,
}

/// A home that is on the network, for one run.
pub struct Work<'w, 'n> {
    /// The network.
    pub bench: Bench<'w, 'n>,
    /// The circles.
    pub circles: &'w mut Vec<Circle>,
}

/// What a round of upkeep left to do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Upkeep {
    /// Volumes that are still on their way.
    pub on_the_way: usize,
    /// Tickets that came.
    pub tickets: usize,
    /// Volumes that end soon and have no ticket to live on.
    pub to_renew: Vec<Hash>,
    /// What could not be done now, in words.
    pub later: Vec<String>,
    /// A will is due.
    pub will_due: bool,
    /// Guardians nobody tested for 180 days.
    pub to_test: Vec<String>,
}

impl<'w> Work<'w, '_> {
    /// Works with the network, the machine and the owners.
    pub fn with<T>(&self, work: impl FnOnce(&mut Kit<'_>) -> T) -> T {
        kit(&self.bench, work)
    }

    /// The circle a person names: by its name, or by the start of its id;
    /// the personal one without a name.
    ///
    /// # Errors
    ///
    /// None, or more than one, is called that.
    pub fn circle(&mut self, name: Option<&str>) -> Did<&mut Circle> {
        let at = place_of(self.circles, name)?;
        self.circles
            .get_mut(at)
            .ok_or_else(|| HomeError::Asked("no such circle".into()))
    }

    /// Two circles at once: one a file goes out of, one it goes into.
    ///
    /// # Errors
    ///
    /// As [`Self::circle`], or both are one.
    pub fn two(&mut self, from: Option<&str>, to: &str) -> Did<(&mut Circle, &mut Circle)> {
        let (from, to) = (
            place_of(self.circles, from)?,
            place_of(self.circles, Some(to))?,
        );
        self.circles
            .get_disjoint_mut([from, to])
            .map(|[from, to]| (from, to))
            .map_err(|_| HomeError::Asked("a file is shared with another circle".into()))
    }

    /// One round: what is on its way goes on, tickets come in, every circle
    /// is read and tidied, what ends soon is renewed, the recovery box is
    /// written and the hour gets its word. What fails is told and tried
    /// again by the next round.
    ///
    /// # Errors
    ///
    /// The disk. The network's refusals are in [`Upkeep::later`].
    pub fn round(&mut self) -> Did<Upkeep> {
        let mut upkeep = Upkeep::default();
        match self.bench.carry_on() {
            Ok(left) => upkeep.on_the_way = left,
            Err(e) => upkeep.later.push(format!("sending volumes: {e}")),
        }
        self.tickets(&mut upkeep);
        let mut ending = Vec::new();
        let bench = self.bench;
        for circle in self.circles.iter_mut() {
            let done = kit(&bench, |kit| {
                circle.sync(kit)?;
                circle.tick(kit)?;
                circle.tidy(kit)?;
                circle.let_go(kit)
            });
            if let Err(e) = done {
                upkeep.later.push(format!("{}: {e}", circle.called()));
            }
            ending.extend(circle.to_renew(bench.tick.now));
        }
        self.box_keys(&mut upkeep)?;
        let kept = self.bench.kept;
        ending.extend(kept.borrow().recovery.to_renew(self.bench.tick.now));
        for object in ending {
            match self.bench.renew(&object) {
                Ok(true) => {}
                Ok(false) => upkeep.to_renew.push(object),
                Err(e) => upkeep.later.push(format!("renewing a volume: {e}")),
            }
        }
        if let Err(e) = self.bench.hours() {
            upkeep.later.push(format!("the hour's word: {e}"));
        }
        let kept = kept.borrow();
        let days = |n: u64| n.saturating_mul(86_400);
        let now = self.bench.tick.now;
        upkeep.will_due = kept
            .heirs
            .as_ref()
            .is_some_and(|h| now.saturating_sub(h.written) >= days(30));
        upkeep.to_test = kept
            .guardians
            .names
            .iter()
            .filter(|(_, (when, _))| now.saturating_sub(*when) >= days(180))
            .map(|(name, _)| name.clone())
            .collect();
        Ok(upkeep)
    }

    fn tickets(&self, upkeep: &mut Upkeep) {
        let mut kept = self.bench.kept.borrow_mut();
        let Kept { owners, deck, .. } = &mut *kept;
        if deck.waiting().next().is_none() {
            return;
        }
        match collect(&mut self.bench.lane(), owners, deck, self.bench.tick.epoch) {
            Ok((came, _)) => upkeep.tickets = came,
            Err(e) => upkeep.later.push(format!("the tickets: {e}")),
        }
    }

    /// Puts the keys of epochs that changed into the recovery box, and
    /// writes the box.
    fn box_keys(&self, upkeep: &mut Upkeep) -> Did<()> {
        let mut kept = self.bench.kept.borrow_mut();
        for circle in self.circles.iter() {
            for keys in circle.epoch_keys() {
                let name = format!("{}:{}", hex::encode(circle.id()), keys.epoch());
                let plain = serde_json::to_vec(&keys)
                    .map(zeroize::Zeroizing::new)
                    .map_err(|e| HomeError::Asked(e.to_string()))?;
                let digest = hash_fields_bytes(&[BOXED_TAG, &plain]);
                if kept.boxed.get(&name) != Some(&digest) {
                    kept.recovery.put(&keys)?;
                    kept.boxed.insert(name, digest);
                }
            }
        }
        if !kept.recovery.waits() {
            return Ok(());
        }
        // The box takes an owner and a ticket of the same wallet.
        let mut recovery = kept.recovery.clone();
        drop(kept);
        let done = self.with(|kit| recovery.flush(kit));
        self.bench.kept.borrow_mut().recovery = recovery;
        if let Err(e) = done {
            upkeep.later.push(format!("the recovery box: {e}"));
        }
        Ok(())
    }

    /// Reads what is new into the search index of `circle` and looks for
    /// `words`. They leave the device in no form.
    ///
    /// # Errors
    ///
    /// The network, for files that are not on this device.
    pub fn search(&mut self, name: Option<&str>, words: &str) -> Did<Vec<String>> {
        let bench = self.bench;
        let circle = self.circle(name)?;
        let mut index = bud_sync::search::Index::default();
        kit(&bench, |kit| {
            index.refresh(kit, circle)?;
            if index.read_new(kit, circle, READ_AT_ONCE)? > 0 {
                index.keep(kit, circle)?;
            }
            Ok::<_, HomeError>(())
        })?;
        let files = circle.files();
        Ok(index
            .search(&files, words)
            .iter()
            .filter_map(|id| Some(files.row(id)?.version.name.clone()))
            .collect())
    }
}

/// Works with the network, the machine and the owners of `bench`.
pub fn kit<T>(bench: &Bench<'_, '_>, work: impl FnOnce(&mut Kit<'_>) -> T) -> T {
    let (mut shelf, mut purse) = (*bench, Purse(bench.kept));
    work(&mut Kit {
        shelf: &mut shelf,
        machine: &Films,
        owners: &mut purse,
        now: bench.tick.now,
    })
}

fn place_of(circles: &[Circle], name: Option<&str>) -> Did<usize> {
    let all: Vec<usize> = circles
        .iter()
        .enumerate()
        .filter(|(_, c)| match name {
            None => c.is_personal(),
            Some(name) => {
                c.called() == name || (name.len() >= 6 && hex::encode(c.id()).starts_with(name))
            }
        })
        .map(|(at, _)| at)
        .collect();
    match (all.as_slice(), name) {
        ([at], _) => Ok(*at),
        ([], None) => no("this device has no personal circle"),
        ([], Some(name)) => no(format!("no circle is called {name}")),
        (_, None) => no("this device has two personal circles: name one"),
        (_, Some(name)) => no(format!(
            "two circles are called {name}: give the start of its id"
        )),
    }
}

impl Home {
    /// Makes a home for a person. `root` is let go of when this returns.
    ///
    /// # Errors
    ///
    /// There is a home in `dir`, or the disk.
    pub fn make(dir: &Path, (chain_id, route): (u64, Route), root: &DataRoot) -> Did<Self> {
        let rooms = Rooms::open(dir, true)?;
        let kept = Kept {
            chain_id,
            route,
            // The root of the owners is this device's own: a thief of
            // another device has none of them.
            owners: Owners::new(chain_id, rand::random(), 0),
            deck: Deck::default(),
            hours: Hours::default(),
            speaker: Speaker::default(),
            waiting: Vec::new(),
            stood: BTreeMap::new(),
            halves: BTreeMap::new(),
            idle: Vec::new(),
            opening: BTreeMap::new(),
            outbox: BTreeMap::new(),
            mine: BTreeMap::new(),
            meters: Vec::new(),
            recovery: RecoveryBox::new(root)?,
            links: Vec::new(),
            guardians: Guardians::default(),
            heirs: None,
            folders: BTreeMap::new(),
            shared: Vec::new(),
            boxed: BTreeMap::new(),
            apps: BTreeMap::new(),
            drive: hex::encode(rand::random::<[u8; 16]>()),
            taking: Vec::new(),
        };
        rooms.save(&kept)?;
        Ok(Self {
            rooms,
            kept: RefCell::new(kept),
            circles: Vec::new(),
            now: seconds(),
        })
    }

    /// Starts the personal circle, with the files the wallet had before.
    ///
    /// # Errors
    ///
    /// The disk.
    pub fn found(&mut self, personal: bool, called: &str, catalog: &Catalog) -> Did<Hash> {
        let circle = Circle::found(personal, called, catalog, self.now)?;
        let id = *circle.id();
        self.rooms.save_circle(&circle)?;
        self.circles.push(circle);
        Ok(id)
    }

    /// Opens the home in `dir`.
    ///
    /// # Errors
    ///
    /// There is none, or another program works in it.
    pub fn open(dir: &Path) -> Did<Self> {
        let rooms = Rooms::open(dir, false)?;
        let kept = rooms.load()?;
        let circles = rooms.circles()?;
        Ok(Self {
            rooms,
            kept: RefCell::new(kept),
            circles,
            now: seconds(),
        })
    }

    /// Writes everything down.
    ///
    /// # Errors
    ///
    /// The disk.
    pub fn save(&self) -> Did<()> {
        self.rooms.save(&self.kept.borrow())?;
        for circle in &self.circles {
            self.rooms.save_circle(circle)?;
        }
        Ok(())
    }

    /// Does `work` on the network. What was done stays done when it fails.
    ///
    /// # Errors
    ///
    /// The network, the disk, or what `work` returned.
    pub fn online<T>(
        &mut self,
        node: &dyn Node,
        work: impl FnOnce(&mut Work<'_, '_>) -> Did<T>,
    ) -> Did<T> {
        self.work(node, |ways, now| Ok(clock(ways, now)?), work)
    }

    /// Does `work` that needs no network, with it when it is there.
    ///
    /// # Errors
    ///
    /// The disk, or what `work` returned.
    pub fn anywhere<T>(
        &mut self,
        node: &dyn Node,
        work: impl FnOnce(&mut Work<'_, '_>) -> Did<T>,
    ) -> Did<T> {
        let hour = |ways: &Ways<'_>, now| Ok(clock(ways, now).unwrap_or(Tick::alone(now)));
        self.work(node, hour, work)
    }

    fn bench<'h, 'n>(&'h self, ways: &'h Ways<'n>, tick: Tick) -> Bench<'h, 'n> {
        Bench {
            ways,
            rooms: &self.rooms,
            kept: &self.kept,
            tick,
        }
    }

    fn work<T>(
        &mut self,
        node: &dyn Node,
        hour: impl FnOnce(&Ways<'_>, u64) -> Did<Tick>,
        work: impl FnOnce(&mut Work<'_, '_>) -> Did<T>,
    ) -> Did<T> {
        let route = self.kept.borrow().route.clone();
        let mut ways = Ways::new(node, &route).map_err(HomeError::Asked)?;
        self.now = seconds();
        let tick = hour(&ways, self.now)?;
        let metered_at = |bound: bool| {
            let kept = self.kept.borrow();
            let has = |m: &Meter| m.steps < METER_STEPS && (m.bound || !bound);
            let at = |r: &&RelayAt| kept.meters.iter().any(|m| m.relay == r.address && has(m));
            route.relays.iter().find(at).filter(|_| route.own.is_none())
        };
        // The first meter of all is waited for before another one opens.
        if metered_at(true).is_none() {
            if let Some(relay) = metered_at(false) {
                ways = Ways::over(node, &route, relay);
            }
        }
        // Without a meter the run goes on with what is carried freely.
        let mut metered = self.bench(&ways, tick).meter();
        // Until the meter of the relay that was drawn is final, the run goes
        // over one whose meter is.
        if !ways.is_paid() {
            if let Some(relay) = metered_at(true) {
                ways = Ways::over(node, &route, relay);
                metered = self.bench(&ways, tick).meter();
            }
        }
        let done = {
            let bench = Bench {
                ways: &ways,
                rooms: &self.rooms,
                kept: &self.kept,
                tick,
            };
            let done = work(&mut Work {
                bench,
                circles: &mut self.circles,
            });
            bench.settle();
            match (done, metered) {
                (Err(HomeError::Net(e)), Err(meter)) => {
                    Err(HomeError::Net(format!("{e} (and the meter: {meter})")))
                }
                (done, _) => done,
            }
        };
        self.save()?;
        done
    }
}
