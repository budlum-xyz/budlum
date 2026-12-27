//! The network as a circle of this device sees it.
//!
//! A volume is recorded in two steps: a blind ticket opens an owner whose
//! first word hides what it will do, and once that word is final the owner
//! does it. The bytes lie on the device's disk until the holders say that
//! they keep them, so a run that ends half way loses nothing: the next one
//! goes on ([`Bench::carry_on`]).

use crate::coded::code;
use crate::kept::{write_private, Kept, Meter, Mine, Out, Rooms};
use crate::ways::{Lane, Paying, Ways};
use bud_app::space::Post;
use bud_circle::shelf::{Found, OwnerSource, Put, Shelf, ShelfError, Standing};
use bud_client::blocking::{run, Device, Threads};
use bud_client::Registration;
use bud_core::client::{
    fetch_segment_via, record_from_answer, shares_from_answer, space_from_plan,
};
use bud_core::lane::{Act, Message, LEAF_ENVELOPE, LEAF_OBJECT, METER_STEPS};
use bud_core::pipeline::{PipelineError, SpacePlan};
use bud_core::sealed_volume::{is_volume, Class, Hash};
use bud_core::segment::{object_commitment, segment_digest, Segmentation};
use bud_core::stream::fetch_verified_segment;
use bud_core::ticket::Ticket;
use bud_lane::deck::{DeckError, For};
use bud_lane::line::piece_digest;
use bud_lane::net::{owner, season, submit, NetError, Row};
use bud_lane::owners::OwnerError;
use serde_json::{json, Value};
use std::cell::RefCell;
use std::time::Duration;

/// Looks at a word before a run stops waiting for it: ten minutes.
const LOOKS: u32 = 100;
/// Steps of a meter after which the next one opens. A name takes minutes to be
/// final and one run can carry half a meter, so the next one opens early: a
/// file is read right after a large upload.
const NEXT_METER: u16 = METER_STEPS / 8;
/// The wait between two looks.
const REST: Duration = Duration::from_secs(6);
/// The longest public content that is read into memory.
const LONGEST_PUBLIC: usize = 512 << 20;

/// The network's clock, as a node answers it.
#[derive(Debug, Clone, Copy)]
pub struct Tick {
    /// The epoch.
    pub epoch: u64,
    /// Its length in seconds.
    pub epoch_secs: u64,
    /// Epochs in a day.
    pub per_day: u64,
    /// The running hour.
    pub hour: u32,
    /// The running season.
    pub season: u16,
    /// This device's seconds.
    pub now: u64,
}

impl Tick {
    /// The clock of a device no node answers: enough to read and keep files.
    #[must_use]
    pub const fn alone(now: u64) -> Self {
        Self {
            epoch: 0,
            epoch_secs: 150,
            per_day: 576,
            hour: 0,
            season: 0,
            now,
        }
    }
}

/// The network, for one run.
#[derive(Clone, Copy)]
pub struct Bench<'h, 'n> {
    /// The way there.
    pub ways: &'h Ways<'n>,
    /// The disk.
    pub rooms: &'h Rooms,
    /// What is kept.
    pub kept: &'h RefCell<Kept>,
    /// The clock at the start of the run.
    pub tick: Tick,
}

/// The wallet's owners for the NFTs inside volumes.
pub struct Purse<'h>(pub &'h RefCell<Kept>);

impl OwnerSource for Purse<'_> {
    fn fresh(&mut self) -> Result<(u64, Hash), ShelfError> {
        let mut kept = self.0.borrow_mut();
        let n = kept.owners.draw(Ticket::S);
        let id = kept.owners.id(n).map_err(shelf)?;
        Ok((n, id))
    }
}

/// How far a volume is.
enum Step {
    Waits,
    Stands(Hash),
    Taken,
}

fn shelf(e: impl core::fmt::Display) -> ShelfError {
    ShelfError(e.to_string())
}

fn hash_at(value: &Value, name: &str) -> Option<Hash> {
    let mut out = [0; 32];
    hex::decode_to_slice(value.get(name)?.as_str()?, &mut out).ok()?;
    Some(out)
}

fn number_at(value: &Value, name: &str) -> Option<u64> {
    value.get(name)?.as_u64()
}

/// Asks the network for its clock.
///
/// # Errors
///
/// No node answered, or it is of a network without tickets.
pub fn clock(ways: &Ways<'_>, now: u64) -> Result<Tick, ShelfError> {
    let plan = ways
        .call("bud_storagePlan", &plan_params(Class::S))
        .map_err(shelf)?;
    let lane = ways.call("bud_ticketSeason", &json!({})).map_err(shelf)?;
    let read = || {
        Some(Tick {
            epoch: number_at(&plan, "epoch")?,
            epoch_secs: number_at(&plan, "epoch_secs")?,
            per_day: number_at(&plan, "epochs_per_day")?,
            hour: u32::try_from(number_at(&lane, "hour")?).ok()?,
            season: u16::try_from(number_at(&lane, "season")?).ok()?,
            now,
        })
    };
    read().ok_or_else(|| shelf("this network sells no tickets yet"))
}

fn plan_params(class: Class) -> Value {
    json!({ "object_len": class.object_len(), "lifetime_days": 90, "class": "kale" })
}

/// The contents of public objects, for the client that reads them.
struct Reader<'w, 'n>(&'w Ways<'n>);

impl Device for Reader<'_, '_> {
    fn call(&self, method: &str, params: &Value) -> Result<Value, String> {
        self.0.call(method, params)
    }

    fn register(&self, _: &Registration) -> Result<(), String> {
        Err("this device signs nothing".into())
    }

    fn play_film(&self, film: &[u8], sources: &[Vec<u8>]) -> Result<Vec<u8>, String> {
        bud_client::machine::play(film, sources)
    }
}

/// The ticket a volume needs, its owner and the periods it had.
type Wanting = (Ticket, (u64, u16));

impl<'h, 'n> Bench<'h, 'n> {
    /// The door for the lane's questions.
    #[must_use]
    pub const fn lane(&self) -> Lane<'h, 'n> {
        Lane(self.ways)
    }

    /// Writes the state down.
    ///
    /// # Errors
    ///
    /// The disk.
    pub fn save(&self) -> Result<(), ShelfError> {
        self.rooms.save(&self.kept.borrow()).map_err(shelf)
    }

    const fn end(&self, epoch: u64) -> u64 {
        let left = epoch.saturating_sub(self.tick.epoch);
        self.tick
            .now
            .saturating_add(left.saturating_mul(self.tick.epoch_secs))
    }

    fn plan(&self, class: Class) -> Result<SpacePlan, ShelfError> {
        let plan = self
            .ways
            .call("bud_storagePlan", &plan_params(class))
            .map_err(shelf)?;
        space_from_plan(&plan).map_err(shelf)
    }

    fn object(&self, object: &Hash) -> Result<Value, ShelfError> {
        self.ways
            .call(
                "bud_storageGetObject",
                &json!({ "object": hex::encode(object) }),
            )
            .map_err(shelf)
    }

    fn standing(&self, object: &Hash) -> Result<Option<Standing>, ShelfError> {
        let answer = self.object(object)?;
        if answer.get("status").and_then(Value::as_str) != Some("live") {
            return Ok(None);
        }
        let read = || {
            let len = usize::try_from(number_at(&answer, "object_len")?).ok()?;
            Some(Standing {
                object: *object,
                class: Class::of_object(len)?,
                end: self.end(number_at(&answer, "expires_at_epoch")?),
            })
        };
        // A stranger's public object under the tag is no volume.
        Ok(read())
    }

    /// Looks up an owner on the network and keeps what it learns.
    fn look(&self, n: u64) -> Result<Option<(Row, bool)>, ShelfError> {
        let id = self.kept.borrow().owners.id(n).map_err(shelf)?;
        let Some(row) = owner(&mut self.lane(), &id).map_err(shelf)? else {
            return Ok(None);
        };
        let mut kept = self.kept.borrow_mut();
        let ours = kept.owners.see(n, &row.seen).map_err(shelf)?;
        kept.opening.remove(&n);
        Ok(Some((row, ours)))
    }

    /// Sends one message; the network's refusal is an error.
    fn send(&self, message: Message) -> Result<(), ShelfError> {
        let answers = submit(&mut self.lane(), &[message]).map_err(shelf)?;
        if let Some(refused) = answers.into_iter().find_map(Result::err) {
            return Err(ShelfError(refused));
        }
        Ok(())
    }

    /// An owner of `ticket` that will do `act`: one that opened before and
    /// did nothing, or a new one. Its first message goes with the next step.
    fn engage(&self, ticket: Ticket, act: &[u8]) -> Result<u64, ShelfError> {
        let mut kept = self.kept.borrow_mut();
        let kept = &mut *kept;
        if let Some(at) = kept.idle.iter().position(|(t, _)| *t == ticket) {
            return Ok(kept.idle.swap_remove(at).1);
        }
        let card = kept
            .deck
            .draw(ticket, self.tick.season, self.tick.epoch)
            .map_err(|e| match e {
                DeckError::Empty => shelf(format!(
                    "no ticket for this is in hand: `bud tickets buy {}`",
                    word_of(ticket)
                )),
                e => shelf(e),
            })?;
        let For::Owner(n) = card.names else {
            return Err(shelf("the ticket names no owner"));
        };
        let signed = card.signed().map_err(shelf)?;
        let message = kept
            .owners
            .open(n, (card.season, &signed), act)
            .map_err(shelf)?;
        kept.opening.insert(n, message);
        Ok(n)
    }

    /// One step of owner `n` towards `act`. Returns its row once it is on
    /// the network, and whether the act was sent.
    fn urge(&self, n: u64, act: &[u8]) -> Result<Option<Row>, ShelfError> {
        let Some((row, ours)) = self.look(n)? else {
            let opening = self.kept.borrow().opening.get(&n).copied();
            // Not in a block yet: the same message goes again.
            if let Some(message) = opening {
                self.send(message)?;
            }
            return Ok(None);
        };
        if row.closed || row.object.is_some() || row.relay.is_some() {
            return Ok(Some(row));
        }
        let message = {
            let mut kept = self.kept.borrow_mut();
            if ours && row.seen.word.is_some() {
                kept.owners.act(n)
            } else {
                // Spoiled on its way, or the owner had another plan.
                kept.owners.word(n, act)
            }
        };
        match message {
            Ok(message) => {
                self.save()?;
                self.send(message)?;
            }
            Err(OwnerError::Wait) => {}
            Err(e) => return Err(shelf(e)),
        }
        Ok(Some(row))
    }

    /// One step of a volume on its way.
    fn step(&self, name: &str) -> Result<Step, ShelfError> {
        let out = self
            .kept
            .borrow()
            .outbox
            .get(name)
            .cloned()
            .ok_or_else(|| shelf("no such volume on its way"))?;
        if let Some(object) = out.object {
            return Ok(Step::Stands(object));
        }
        let recorded = |row: Option<Row>| row.and_then(|r| r.object);
        let seen = self.look(out.owner)?.map(|(row, _)| row);
        let mut object = recorded(seen);
        if object.is_none() {
            let tag = json!({ "tag": hex::encode(out.tag) });
            let there = self
                .ways
                .call("bud_storageGetCatalog", &tag)
                .map_err(shelf)?;
            if !there.is_null() {
                let mut kept = self.kept.borrow_mut();
                kept.outbox.remove(name);
                kept.owners.done(out.owner);
                let ticket = out.class.ticket();
                kept.idle.push((ticket, out.owner));
                drop(kept);
                let _ = std::fs::remove_file(self.rooms.volume(name));
                self.save()?;
                return Ok(Step::Taken);
            }
            let act = Act::Register(record(&out.record)?).encode();
            object = recorded(self.urge(out.owner, &act)?);
        }
        let Some(object) = object else {
            return Ok(Step::Waits);
        };
        let mut kept = self.kept.borrow_mut();
        kept.owners.done(out.owner);
        kept.mine.insert(
            hex::encode(object),
            Mine {
                owner: out.owner,
                class: out.class,
                record: out.record,
                receipt: None,
            },
        );
        if let Some(out) = kept.outbox.get_mut(name) {
            out.object = Some(object);
        }
        drop(kept);
        self.save()?;
        Ok(Step::Stands(object))
    }

    /// Goes on with everything on its way: records what was not recorded,
    /// hands out what was, and lets go of what its holders keep. Returns how
    /// many volumes are still on their way.
    ///
    /// # Errors
    ///
    /// The network or the disk; what was done stays done.
    pub fn carry_on(&self) -> Result<usize, ShelfError> {
        let names: Vec<String> = self.kept.borrow().outbox.keys().cloned().collect();
        for name in &names {
            let Step::Stands(object) = self.step(name)? else {
                continue;
            };
            if self.safe(&object)? {
                self.kept.borrow_mut().outbox.remove(name);
                self.save()?;
                let _ = std::fs::remove_file(self.rooms.volume(name));
            } else {
                self.deliver(name, &object)?;
            }
        }
        Ok(self.kept.borrow().outbox.len())
    }

    /// Hands out the shares of the segments whose holders are drawn. A
    /// volume that was handed out once and is not kept yet starts again.
    fn deliver(&self, name: &str, object: &Hash) -> Result<(), ShelfError> {
        let out = self.kept.borrow().outbox.get(name).cloned();
        let Some(out) = out else { return Ok(()) };
        let volume = std::fs::read(self.rooms.volume(name)).map_err(shelf)?;
        let plan = self.plan(out.class)?;
        let from = if out.next < out.coded.segments() {
            out.next
        } else {
            0
        };
        for segment in from..out.coded.segments() {
            let asked = json!({ "object": hex::encode(object), "segment": segment });
            let answer = self
                .ways
                .call("bud_storageGetPlacement", &asked)
                .map_err(shelf)?;
            let shares = shares_from_answer(segment, &answer);
            if shares.is_empty() {
                return Ok(());
            }
            let batches = out
                .coded
                .batches(&volume, segment, &plan, &shares)
                .map_err(ShelfError)?;
            for (holder, items) in batches {
                let params = json!({
                    "holder": hex::encode(holder),
                    "object": hex::encode(object),
                    "segment": segment,
                    "items": serde_json::to_value(items).map_err(shelf)?,
                });
                // A holder that is away now gets its share from the others.
                self.ways
                    .call("bud_storagePutSymbols", &params)
                    .map_err(shelf)?;
            }
            if let Some(out) = self.kept.borrow_mut().outbox.get_mut(name) {
                out.next = segment.saturating_add(1);
            }
            self.save()?;
        }
        Ok(())
    }

    fn safe(&self, object: &Hash) -> Result<bool, ShelfError> {
        let answer = self.object(object)?;
        Ok(answer.get("custody_confirmed").and_then(Value::as_bool) == Some(true))
    }

    /// The meter for the relay of this run: opened with a ticket when there
    /// is none, bound, and given to the way. The next one opens before it is
    /// used up. Without a carrying ticket the run goes on with what a relay
    /// carries for nothing.
    ///
    /// # Errors
    ///
    /// The network or the disk.
    pub fn meter(&self) -> Result<(), ShelfError> {
        let Some(relay) = self.ways.relay().copied() else {
            return Ok(());
        };
        let open: Vec<(u64, u16)> = {
            let kept = self.kept.borrow();
            kept.meters
                .iter()
                .filter(|m| m.relay == relay && m.steps < METER_STEPS)
                .map(|m| (m.owner, m.steps))
                .collect()
        };
        let mut open: Vec<u64> = match *open {
            [] => self.open_meter(&relay)?.into_iter().collect(),
            [(n, steps)] if steps >= NEXT_METER => core::iter::once(n)
                .chain(self.open_meter(&relay)?)
                .collect(),
            _ => open.into_iter().map(|(n, _)| n).collect(),
        };
        open.truncate(2);
        for n in open {
            self.bind_meter(n, &relay)?;
        }
        Ok(())
    }

    fn open_meter(&self, relay: &Hash) -> Result<Option<u64>, ShelfError> {
        let act = Act::Bind(*relay).encode();
        for ticket in [Ticket::Carry4G, Ticket::Carry64M, Ticket::Carry256G] {
            let idle = |kept: &Kept| kept.idle.iter().any(|(t, _)| *t == ticket);
            if !idle(&self.kept.borrow()) && self.kept.borrow().deck.left(ticket) == 0 {
                continue;
            }
            // Bought today: it rests until tomorrow.
            let Ok(owner) = self.engage(ticket, &act) else {
                continue;
            };
            self.kept.borrow_mut().meters.push(Meter {
                owner,
                relay: *relay,
                steps: 0,
                carried: 0,
                bound: false,
            });
            self.save()?;
            return Ok(Some(owner));
        }
        Ok(None)
    }

    fn bind_meter(&self, n: u64, relay: &Hash) -> Result<(), ShelfError> {
        let act = Act::Bind(*relay).encode();
        let Some(row) = self.urge(n, &act)? else {
            return Ok(());
        };
        if row.closed {
            self.kept.borrow_mut().meters.retain(|m| m.owner != n);
            return self.save();
        }
        let asked = json!({ "owner": row.seen.number });
        let answer = self.ways.near("bud_meterOpen", &asked).map_err(shelf)?;
        let bound = answer.get("bound").and_then(Value::as_bool) == Some(true);
        let mut kept = self.kept.borrow_mut();
        let kept = &mut *kept;
        let chain = kept.owners.chain(n).map_err(shelf)?;
        let ticket = kept.owners.get(n).map_or(Ticket::Carry64M, |h| h.ticket);
        if let Some(meter) = kept.meters.iter_mut().find(|m| m.owner == n) {
            meter.bound = bound;
            self.ways.pay_with(Paying {
                owner: n,
                number: row.seen.number,
                ticket,
                chain,
                steps: meter.steps,
                carried: meter.carried,
                bound,
            });
        }
        Ok(())
    }

    /// Writes down what the meters counted in this run.
    pub fn settle(&self) {
        let mut kept = self.kept.borrow_mut();
        for (owner, steps, carried) in self.ways.counted() {
            if let Some(meter) = kept.meters.iter_mut().find(|m| m.owner == owner) {
                (meter.steps, meter.carried) = (steps, carried);
            }
        }
    }

    /// Renews the volume of `object` with the ticket bought for it. `false`
    /// when there is none: it has to be bought.
    ///
    /// # Errors
    ///
    /// The network.
    pub fn renew(&self, object: &Hash) -> Result<bool, ShelfError> {
        let name = hex::encode(object);
        let Some(n) = self.kept.borrow().mine.get(&name).map(|m| m.owner) else {
            return Ok(false);
        };
        let Some((row, _)) = self.look(n)? else {
            return Ok(false);
        };
        let Some(card) = self.kept.borrow_mut().deck.renewal(n, row.periods) else {
            return Ok(false);
        };
        let signed = card.signed().map_err(shelf)?;
        let sent = self.send(Message::Renew {
            owner: row.seen.number,
            season: card.season,
            members: signed.members,
            ticket: signed.signature,
        });
        if sent.is_err() {
            self.kept.borrow_mut().deck.put_back(card);
        }
        self.save()?;
        sent.map(|()| true)
    }

    /// The volumes of `objects` that need a ticket to live on, with the
    /// periods they had, by class.
    ///
    /// # Errors
    ///
    /// The network.
    pub fn wanting(&self, objects: &[Hash]) -> Result<Vec<Wanting>, ShelfError> {
        let mut all = Vec::new();
        for object in objects {
            let mine = self.kept.borrow().mine.get(&hex::encode(object)).cloned();
            let Some(mine) = mine else { continue };
            if let Some((row, _)) = self.look(mine.owner)? {
                all.push((mine.class.ticket(), (mine.owner, row.periods)));
            }
        }
        Ok(all)
    }

    /// Takes a volume of this device off the network.
    ///
    /// # Errors
    ///
    /// The network. `false` while its word is not final yet.
    pub fn delete(&self, object: &Hash) -> Result<bool, ShelfError> {
        let name = hex::encode(object);
        let Some(n) = self.kept.borrow().mine.get(&name).map(|m| m.owner) else {
            return Err(shelf("another device recorded this volume"));
        };
        let act = Act::Delete.encode();
        for _ in 0..LOOKS {
            let Some((row, ours)) = self.look(n)? else {
                return Ok(true);
            };
            if row.closed {
                self.kept.borrow_mut().mine.remove(&name);
                self.save()?;
                return Ok(true);
            }
            let message = {
                let mut kept = self.kept.borrow_mut();
                if ours && row.seen.word.is_some() {
                    kept.owners.act(n)
                } else {
                    kept.owners.word(n, &act)
                }
            };
            match message {
                Ok(message) => {
                    self.save()?;
                    self.send(message)?;
                }
                Err(OwnerError::Wait) => {}
                Err(e) => return Err(shelf(e)),
            }
            self.ways.rest(REST);
        }
        Ok(false)
    }

    /// What the NFT's owner `id` wrote on the network when it handed the NFT
    /// over; `None` while it has it.
    ///
    /// # Errors
    ///
    /// The network.
    pub fn moved(&self, id: &Hash) -> Result<Option<Hash>, ShelfError> {
        let asked = json!({ "owner": hex::encode(id) });
        let answer = self.ways.call("bud_sealedMove", &asked).map_err(shelf)?;
        let mut state = [0; 32];
        Ok(answer
            .as_str()
            .and_then(|text| hex::decode_to_slice(text, &mut state).ok())
            .map(|()| state))
    }

    /// The commitment the network keeps for a volume.
    ///
    /// # Errors
    ///
    /// The network, or there is no such volume.
    pub fn meta(&self, volume: &Hash) -> Result<Hash, ShelfError> {
        hash_at(&self.object(volume)?, "meta_commitment")
            .ok_or_else(|| shelf("the network keeps no such volume"))
    }

    /// Owner `n` of an NFT writes the state `next` on the network: the NFT
    /// is another owner's from then on. `false` while its word is not final.
    ///
    /// # Errors
    ///
    /// The network, no ticket for it, or it was handed over before.
    pub fn hand_over(&self, n: u64, next: &Hash) -> Result<bool, ShelfError> {
        let id = self.kept.borrow().owners.id(n).map_err(shelf)?;
        let act = Act::Move(*next).encode();
        for _ in 0..LOOKS {
            match self.moved(&id)? {
                Some(state) if state == *next => {
                    self.kept.borrow_mut().owners.done(n);
                    self.save()?;
                    return Ok(true);
                }
                Some(_) => return Err(shelf("this NFT was handed over before")),
                None => {}
            }
            if self.urge(n, &act)?.is_none() && !self.kept.borrow().opening.contains_key(&n) {
                let mut kept = self.kept.borrow_mut();
                let kept = &mut *kept;
                let card = kept.deck.holder(n, self.tick.epoch).ok_or_else(|| {
                    shelf("its ticket is not here yet, or still rests: try again in an hour")
                })?;
                let signed = card.signed().map_err(shelf)?;
                let message = kept
                    .owners
                    .open(n, (card.season, &signed), &act)
                    .map_err(shelf)?;
                kept.opening.insert(n, message);
            }
            self.save()?;
            self.ways.rest(REST);
        }
        Ok(false)
    }

    /// Whether the running season has a board that signs.
    ///
    /// # Errors
    ///
    /// The network.
    pub fn sells(&self) -> Result<bool, NetError> {
        Ok(season(&mut self.lane())?.is_some_and(|(_, ready)| ready))
    }
}

/// The word a person types for a ticket.
#[must_use]
pub const fn word_of(ticket: Ticket) -> &'static str {
    match ticket {
        Ticket::S => "s",
        Ticket::M => "m",
        Ticket::L => "l",
        Ticket::Xl => "xl",
        Ticket::Carry64M => "carry64m",
        Ticket::Carry4G => "carry4g",
        Ticket::Carry256G => "carry256g",
        Ticket::Lane => "lane",
    }
}

fn record(bytes: &[u8]) -> Result<bud_core::lane::VolumeRecord, ShelfError> {
    match Act::decode(bytes) {
        Ok(Act::Register(record)) => Ok(record),
        _ => Err(shelf("the record of the volume is cut")),
    }
}

impl Shelf for Bench<'_, '_> {
    fn find(&mut self, tag: &Hash) -> Result<Found, ShelfError> {
        let answer = self
            .ways
            .call("bud_storageGetCatalog", &json!({ "tag": hex::encode(tag) }))
            .map_err(shelf)?;
        if answer.is_null() {
            return Ok(Found::Nothing);
        }
        let object = hash_at(&answer, "object").ok_or_else(|| shelf("no object under the tag"))?;
        Ok(self.standing(&object)?.map_or(Found::Lapsed, Found::Volume))
    }

    fn read(&mut self, object: &Hash) -> Result<Vec<u8>, ShelfError> {
        let near = self
            .kept
            .borrow()
            .outbox
            .iter()
            .find(|(_, out)| out.object == Some(*object))
            .map(|(name, _)| self.rooms.volume(name));
        if let Some(path) = near {
            return std::fs::read(path).map_err(shelf);
        }
        let record = record_from_answer(&self.object(object)?).map_err(shelf)?;
        let len = usize::try_from(record.object_len).map_err(shelf)?;
        if Class::of_object(len).is_none() {
            return Err(shelf("not the length of a volume"));
        }
        let seg = Segmentation::new(record.object_len, &record.profile)
            .ok_or_else(|| shelf("the record names no segments"))?;
        let call = |method: &str, params: Value| self.ways.call(method, &params);
        let why = RefCell::new(None);
        let mut fetch = |segment: u64| {
            fetch_segment_via(&call, object, &seg, segment).map_err(|e| {
                *why.borrow_mut() = Some(e.to_string());
                PipelineError::SegmentMissing(segment)
            })
        };
        let (mut volume, mut digests) = (Vec::with_capacity(len), Vec::new());
        for index in 0..seg.count() {
            let bytes = fetch_verified_segment(&record, &seg, index, &mut fetch).map_err(|e| {
                let why = why.take().unwrap_or_else(|| format!("{e:?}"));
                shelf(format!("segment {index} did not come: {why}"))
            })?;
            digests.push(segment_digest(index, &bytes));
            volume.extend_from_slice(&bytes);
        }
        // The record came from the node that was asked: the volume is held to
        // the name it was asked for, or to the record's under a scoped name.
        if object_commitment(&digests) != record.commitment || !is_volume(&volume) {
            return Err(shelf("the bytes that came are not the volume"));
        }
        Ok(volume)
    }

    fn put(&mut self, tag: &Hash, meta: &Hash, volume: &[u8]) -> Result<Put, ShelfError> {
        let class =
            Class::of_object(volume.len()).ok_or_else(|| shelf("not the length of a volume"))?;
        let content_id: Hash = volume
            .get(8..40)
            .and_then(|d| d.try_into().ok())
            .ok_or_else(|| shelf("not a volume"))?;
        let coded = code(volume, &self.plan(class)?).map_err(ShelfError)?;
        let record = Act::Register(coded.record(content_id, *meta, *tag)).encode();
        let name = hex::encode(coded.commitment);
        write_private(&self.rooms.volume(&name), volume).map_err(shelf)?;
        let owner = match self.engage(class.ticket(), &record) {
            Ok(owner) => owner,
            Err(e) => {
                let _ = std::fs::remove_file(self.rooms.volume(&name));
                return Err(e);
            }
        };
        {
            let mut kept = self.kept.borrow_mut();
            // Listed before anything of it leaves.
            let mut stream = [0; 16];
            stream.copy_from_slice(content_id.first_chunk::<16>().unwrap_or(&[0; 16]));
            kept.hours
                .list(
                    self.tick.hour,
                    LEAF_OBJECT,
                    stream,
                    volume.len() as u64,
                    piece_digest(&record),
                )
                .ok_or_else(|| shelf("the hour is full"))?;
            kept.outbox.insert(
                name.clone(),
                Out {
                    class,
                    owner,
                    record,
                    tag: *tag,
                    coded,
                    object: None,
                    next: 0,
                },
            );
        }
        self.save()?;
        for _ in 0..LOOKS {
            match self.step(&name)? {
                Step::Waits => self.ways.rest(REST),
                Step::Taken => return Ok(Put::Taken),
                Step::Stands(object) => {
                    let ninety = self.tick.per_day.saturating_mul(90);
                    let end = self.end(self.tick.epoch.saturating_add(ninety));
                    return Ok(Put::Stands(self.standing(&object)?.unwrap_or(Standing {
                        object,
                        class,
                        end,
                    })));
                }
            }
        }
        Err(shelf(
            "the network has not recorded the volume yet: it goes on by itself with the next `bud`",
        ))
    }

    fn is_safe(&mut self, object: &Hash) -> Result<bool, ShelfError> {
        self.safe(object)
    }

    fn public(&mut self, object: &Hash) -> Result<Vec<u8>, ShelfError> {
        let answer = self.object(object)?;
        let len = number_at(&answer, "content_len").unwrap_or(u64::MAX);
        if usize::try_from(len).map_or(true, |len| len > LONGEST_PUBLIC) {
            return Err(shelf("the public content is too long to lean on"));
        }
        let mut out = Vec::new();
        let reader = Reader(self.ways);
        run(bud_client::get(&Threads(&reader), object, None, &mut out)).map_err(shelf)?;
        Ok(out)
    }

    fn public_end(&mut self, object: &Hash) -> Result<Option<u64>, ShelfError> {
        let answer = self.object(object)?;
        let live = answer.get("status").and_then(Value::as_str) == Some("live");
        Ok(live
            .then(|| number_at(&answer, "expires_at_epoch"))
            .flatten()
            .map(|epoch| self.end(epoch)))
    }

    fn basket(&mut self, prefix: &str) -> Result<Vec<(Hash, Hash)>, ShelfError> {
        let answer = self
            .ways
            .call(
                "bud_publicDigestPrefix",
                &json!({ "bits": 20, "prefix": prefix }),
            )
            .map_err(shelf)?;
        let rows = answer
            .as_array()
            .or_else(|| answer.get("rows").and_then(Value::as_array));
        Ok(rows
            .into_iter()
            .flatten()
            .filter_map(|row| Some((hash_at(row, "digest")?, hash_at(row, "object")?)))
            .collect())
    }
}

impl Post for Bench<'_, '_> {
    fn leave(&mut self, tag: &Hash, envelope: Vec<u8>) -> Result<(), ShelfError> {
        self.kept
            .borrow_mut()
            .hours
            .list(
                self.tick.hour,
                LEAF_ENVELOPE,
                [0; 16],
                envelope.len() as u64,
                piece_digest(&envelope),
            )
            .ok_or_else(|| shelf("the hour is full"))?;
        self.save()?;
        self.ways.leave(tag, &envelope).map_err(ShelfError)
    }

    fn waiting(&mut self, tag: &Hash) -> Result<Vec<Vec<u8>>, ShelfError> {
        let mut found: Vec<Vec<u8>> = Vec::new();
        let mut last = Err(shelf("no node keeps envelopes"));
        for keeper in self.ways.keepers(tag).map_err(shelf)? {
            match self.wait_at(&keeper, tag) {
                Ok(came) => {
                    for one in came {
                        if !found.contains(&one) {
                            found.push(one);
                        }
                    }
                    last = Ok(());
                    // Five keep every envelope; two of them are asked.
                    if !found.is_empty() {
                        break;
                    }
                }
                Err(e) if last.is_err() => last = Err(e),
                Err(_) => {}
            }
        }
        last.map(|()| found)
    }
}

impl Bench<'_, '_> {
    fn wait_at(&self, keeper: &(Hash, Vec<u8>), tag: &Hash) -> Result<Vec<Vec<u8>>, ShelfError> {
        let (mut all, mut after) = (Vec::new(), None::<String>);
        loop {
            let asked = json!({ "tag": hex::encode(tag), "after": after });
            let answer = self
                .ways
                .at(keeper, "bud_mailboxWait", &asked)
                .map_err(ShelfError)?;
            let list = answer.get("envelopes").and_then(Value::as_array);
            let mut newest = None;
            for one in list.into_iter().flatten() {
                let bytes = one
                    .get("envelope")
                    .and_then(Value::as_str)
                    .and_then(|e| hex::decode(e).ok());
                all.extend(bytes);
                newest = one.get("name").and_then(Value::as_str).map(str::to_owned);
            }
            let more = answer.get("more").and_then(Value::as_bool) == Some(true);
            if !more || newest.is_none() || newest == after {
                return Ok(all);
            }
            after = newest;
        }
    }
}
