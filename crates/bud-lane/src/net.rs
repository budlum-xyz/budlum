//! What a device asks the network about its owners and tickets.
//!
//! The answers come from one node, which may lie. A lie costs time and
//! nothing else: a ticket is checked against the board's keys, a receipt
//! against the newest root, and a key leaves only when the device itself
//! knows the block before it to be final ([`Network::final_height`]).

use crate::deck::{Deck, DeckError};
use crate::hours::NetworkWay;
use crate::owners::{OwnerError, Owners, Seen};
use crate::shared::Place;
use crate::Hash;
use bud_core::lane::{Message, Proof, HOUR_WORDS};
use bud_core::ticket::{g2, BoardKeys, Ticket};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Why the network's answer was of no use.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NetError {
    /// The node did not answer, or refused.
    #[error("the network: {0}")]
    Refused(String),
    /// The answer has another shape.
    #[error("the node's answer to {0} cannot be read")]
    Answer(&'static str),
    /// The deck.
    #[error(transparent)]
    Deck(#[from] DeckError),
    /// The owner.
    #[error(transparent)]
    Owner(#[from] OwnerError),
}

/// A node that answers, straight or through a relay.
pub trait Network {
    /// Asks `method`.
    ///
    /// # Errors
    ///
    /// [`NetError::Refused`].
    fn ask(&mut self, method: &'static str, params: Value) -> Result<Value, NetError>;

    /// The newest final height this device checked itself. A device that
    /// follows no headers takes `answered`, the node's own word: a node that
    /// lies then can make it show a key early, which lets a stranger spoil
    /// one word and take nothing.
    fn final_height(&mut self, answered: u64) -> u64 {
        answered
    }
}

/// An owner as a node answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// What [`Owners::see`] takes.
    pub seen: Seen,
    /// The running hour of the network.
    pub hour: u32,
    /// The hour the owner is forgotten; none for a volume.
    pub ends: Option<u32>,
    /// How many words it said this hour.
    pub words: u8,
    /// How many times 90 days are paid.
    pub periods: u16,
    /// Whether it is closed.
    pub closed: bool,
    /// The object it recorded.
    pub object: Option<Hash>,
    /// The relay it pays.
    pub relay: Option<Hash>,
}

fn hash(value: Option<&Value>) -> Option<Hash> {
    let mut out = [0; 32];
    hex::decode_to_slice(value?.as_str()?, &mut out).ok()?;
    Some(out)
}

fn int<T: TryFrom<u64>>(value: Option<&Value>) -> Option<T> {
    T::try_from(value?.as_u64()?).ok()
}

fn bytes(value: Option<&Value>) -> Option<Vec<u8>> {
    hex::decode(value?.as_str()?).ok()
}

fn proof(value: Option<&Value>) -> Option<Proof> {
    let bytes = bytes(value)?;
    let mut left = &bytes[..];
    let proof = Proof::read(&mut left).ok()?;
    left.is_empty().then_some(proof)
}

/// Asks for the owner of name `id`; `None` when the network has none.
///
/// # Errors
///
/// [`NetError`].
pub fn owner(net: &mut impl Network, id: &Hash) -> Result<Option<Row>, NetError> {
    let answer = net.ask("bud_laneOwner", json!({ "id": hex::encode(id) }))?;
    if answer.is_null() {
        return Ok(None);
    }
    let read = |net: &mut dyn FnMut(u64) -> u64| -> Option<Row> {
        let word = match answer.get("word") {
            None | Some(Value::Null) => None,
            Some(w) => Some((hash(w.get("digest"))?, int(w.get("height"))?)),
        };
        let answered = int(answer.get("final_height"))?;
        Some(Row {
            seen: Seen {
                number: int(answer.get("owner"))?,
                at: int(answer.get("at"))?,
                word,
                height: int(answer.get("height"))?,
                final_height: net(answered),
            },
            hour: int(answer.get("hour"))?,
            ends: int(answer.get("ends_hour")),
            words: int(answer.get("words_this_hour"))?,
            periods: int(answer.get("periods"))?,
            closed: answer.get("closed")?.as_bool()?,
            object: hash(answer.get("object")),
            relay: hash(answer.get("relay")),
        })
    };
    read(&mut |answered| net.final_height(answered))
        .map(Some)
        .ok_or(NetError::Answer("bud_laneOwner"))
}

/// Hands messages to the network; one answer each: whether it was taken, or
/// why not.
///
/// # Errors
///
/// [`NetError`].
pub fn submit(
    net: &mut impl Network,
    messages: &[Message],
) -> Result<Vec<Result<(), String>>, NetError> {
    let list: Vec<String> = messages.iter().map(|m| hex::encode(m.encode())).collect();
    let answer = net.ask("bud_laneSubmit", json!({ "messages": list }))?;
    let all = answer.as_array().filter(|a| a.len() == messages.len());
    let all = all.ok_or(NetError::Answer("bud_laneSubmit"))?;
    Ok(all
        .iter()
        .map(|one| match one.get("status").and_then(Value::as_str) {
            Some("refused") | None => Err(one
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("refused")
                .to_owned()),
            Some(_) => Ok(()),
        })
        .collect())
}

/// The running season, and whether its board can sign.
///
/// # Errors
///
/// [`NetError`].
pub fn season(net: &mut impl Network) -> Result<Option<(u16, bool)>, NetError> {
    let answer = net.ask("bud_ticketSeason", json!({}))?;
    if answer.is_null() {
        return Ok(None);
    }
    let read = || {
        let keys = answer.get("keys")?.as_array()?.len();
        let quorum = bud_core::ticket::TICKET_QUORUM as usize;
        Some((int(answer.get("season"))?, keys >= quorum))
    };
    read().map(Some).ok_or(NetError::Answer("bud_ticketSeason"))
}

/// The keys of the board that sold tickets of `class` in `season`.
///
/// # Errors
///
/// [`NetError`].
pub fn board(net: &mut impl Network, season: u16, class: Ticket) -> Result<BoardKeys, NetError> {
    let answer = net.ask("bud_ticketSeason", json!({ "season": season }))?;
    let read = || {
        let mut board = BoardKeys::default();
        for one in answer.get("keys")?.as_array()? {
            let member: usize = int(one.get("member"))?;
            let keys = bytes(one.get("keys"))?;
            let key = keys.as_chunks::<96>().0.get(class.place())?;
            *board.get_mut(member)? = g2(key).ok()?;
        }
        Some(board)
    };
    read().ok_or(NetError::Answer("bud_ticketSeason"))
}

/// Fetches what the board signed of the purchases that wait. Returns how
/// many tickets came, and the purchases the network does not know: they are
/// not in a block yet, or their money went back.
///
/// # Errors
///
/// [`NetError`].
pub fn collect(
    net: &mut impl Network,
    owners: &Owners,
    deck: &mut Deck,
    epoch: u64,
) -> Result<(usize, Vec<Hash>), NetError> {
    let (mut came, mut unknown) = (0, Vec::new());
    for id in deck.waiting().collect::<Vec<_>>() {
        let answer = net.ask("bud_ticketPurchase", json!({ "purchase": hex::encode(id) }))?;
        if answer.is_null() {
            unknown.push(id);
            continue;
        }
        if answer.get("answered").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        let read = || {
            let season: u16 = int(answer.get("season"))?;
            let class = Ticket::decode(int(answer.get("class"))?).ok()?;
            let signed = answer
                .get("answers")?
                .as_array()?
                .iter()
                .map(|a| Some((int(a.get("member"))?, bytes(a.get("signed"))?)))
                .collect::<Option<Vec<(u8, Vec<u8>)>>>()?;
            Some((season, class, signed))
        };
        let (season, class, signed) = read().ok_or(NetError::Answer("bud_ticketPurchase"))?;
        let keys = board(net, season, class)?;
        came += deck.take(owners, &id, &signed, &keys, epoch)?;
    }
    Ok((came, unknown))
}

/// The network's half of a receipt for the message in the block at `height`,
/// and the newest root it leads to. Asked for once the hour has closed.
///
/// # Errors
///
/// [`NetError`].
pub fn way(
    net: &mut impl Network,
    height: u64,
    message: &Message,
) -> Result<(NetworkWay, Hash), NetError> {
    let leaf = hex::encode(message.leaf());
    let answer = net.ask("bud_laneReceipt", json!({ "height": height, "leaf": leaf }))?;
    let read = || {
        let way = NetworkWay {
            in_block: proof(answer.get("in_block"))?,
            height,
            block: hash(answer.get("message_block"))?,
            in_hour: proof(answer.get("in_hour"))?,
            in_network: proof(answer.get("in_network"))?,
        };
        Some((way, hash(answer.get("hours_root"))?))
    };
    read().ok_or(NetError::Answer("bud_laneReceipt"))
}

/// Gives a relay the root of `hour`.
///
/// # Errors
///
/// [`NetError`].
pub fn give(relay: &mut impl Network, hour: u32, root: &Hash) -> Result<(), NetError> {
    let params = json!({ "hour": hour, "root": hex::encode(root) });
    relay.ask("bud_sharedLaneGive", params).map(|_| ())
}

/// Asks a relay for the place of the root it was given; `None` before its
/// word.
///
/// # Errors
///
/// [`NetError`].
pub fn place(relay: &mut impl Network, hour: u32, root: &Hash) -> Result<Option<Place>, NetError> {
    let params = json!({ "hour": hour, "root": hex::encode(root) });
    let answer = relay.ask("bud_sharedLanePlace", params)?;
    if answer.is_null() {
        return Ok(None);
    }
    let read = || {
        let word = Message::decode(&bytes(answer.get("word"))?).ok()?;
        Some(Place {
            lane: hash(answer.get("lane"))?,
            way: proof(answer.get("way"))?,
            word,
            mark: hash(answer.get("mark"))?,
            height: int(answer.get("height"))?,
        })
    };
    read()
        .map(Some)
        .ok_or(NetError::Answer("bud_sharedLanePlace"))
}

/// A place as a relay answers it: the other end of [`place`].
#[must_use]
pub fn place_answer(place: &Place) -> Value {
    json!({
        "lane": hex::encode(place.lane),
        "way": hex::encode(place.way.encode()),
        "word": hex::encode(place.word.encode()),
        "mark": hex::encode(place.mark),
        "height": place.height,
    })
}

/// Hours before the end of a lane in which the next ticket is bought.
const AHEAD_HOURS: u32 = 7 * 24;

/// One lane that is kept open: what a relay says its devices' hours on, and
/// what a device without a relay says its own on.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Speaker {
    /// The owner that speaks now.
    lane: Option<u64>,
    /// When it ends.
    ends: Option<u32>,
    /// What is being said: the hour, its root, and the last message.
    saying: Option<(u32, Hash, Option<Message>)>,
}

/// What a word needed to stand.
///
/// Convenience: what `place` returns; `tests/end_to_end/tests/network.rs`
/// reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stood {
    /// The word.
    pub word: Message,
    /// Its mark.
    pub mark: Hash,
    /// The block it stands in.
    pub height: u64,
}

impl Speaker {
    /// The owner that speaks now.
    #[must_use]
    pub const fn lane(&self) -> Option<u64> {
        self.lane
    }

    /// Whether a ticket for the next lane should be bought at `hour`.
    #[must_use]
    pub fn wants_ticket(&self, deck: &Deck, hour: u32) -> bool {
        let covered = self
            .ends
            .is_some_and(|ends| ends > hour.saturating_add(AHEAD_HOURS));
        let asked = deck.waits_for(Ticket::Lane);
        !covered && !asked && deck.left(Ticket::Lane) == 0
    }

    /// Says `root` for `hour`, or finds out how far that is. Called again
    /// until it returns the word that stands; every call sends at most one
    /// message. A word a stranger spoiled on its way is said again.
    ///
    /// # Errors
    ///
    /// [`NetError`]; [`DeckError::Empty`] when no lane ticket is in hand.
    pub fn say(
        &mut self,
        net: &mut impl Network,
        (owners, deck): (&mut Owners, &mut Deck),
        (hour, root): (u32, Hash),
        epoch: u64,
    ) -> Result<Option<Stood>, NetError> {
        if self.saying.is_none_or(|(h, r, _)| (h, r) != (hour, root)) {
            self.saying = Some((hour, root, None));
        }
        let mut row = None;
        if let Some(n) = self.lane {
            row = owner(net, &owners.id(n)?)?;
            if row
                .as_ref()
                .is_some_and(|r| r.closed || r.ends.is_some_and(|ends| ends <= r.hour))
            {
                (self.lane, self.ends, row) = (None, None, None);
            }
        }
        let last = self.saying.and_then(|(_, _, last)| last);
        let Some(n) = self.lane else {
            return self.open(net, (owners, deck), root, epoch).map(|()| None);
        };
        let Some(row) = row else {
            // Not in a block yet: the same message goes again.
            if let Some(message) = last {
                submit(net, &[message])?;
            }
            return Ok(None);
        };
        self.ends = row.ends;
        let ours = owners.see(n, &row.seen)?;
        if let (true, Some(word), Some((_, height))) = (ours, last, row.seen.word) {
            let mark = owners.mark(n, row.seen.at, &root)?;
            if crate::owners::holds(&word, &root, &mark) {
                return Ok(Some(Stood { word, mark, height }));
            }
        }
        if row.words >= HOUR_WORDS {
            return Ok(None);
        }
        match owners.word(n, &root) {
            Ok(word) => {
                self.saying = Some((hour, root, Some(word)));
                submit(net, &[word])?;
                Ok(None)
            }
            Err(OwnerError::Wait) => Ok(None),
            Err(OwnerError::Spent) => {
                (self.lane, self.ends) = (None, None);
                Ok(None)
            }
            Err(e) => Err(e.into()),
        }
    }

    fn open(
        &mut self,
        net: &mut impl Network,
        (owners, deck): (&mut Owners, &mut Deck),
        root: Hash,
        epoch: u64,
    ) -> Result<(), NetError> {
        let (season, _) = season(net)?.ok_or(DeckError::Empty)?;
        let card = deck.draw(Ticket::Lane, season, epoch)?;
        let crate::deck::For::Owner(n) = card.names else {
            return Err(DeckError::Empty.into());
        };
        let signed = card.signed().map_err(DeckError::from)?;
        let message = owners.open(n, (card.season, &signed), &root)?;
        self.lane = Some(n);
        if let Some(saying) = &mut self.saying {
            saying.2 = Some(message);
        }
        if let Some(refused) = submit(net, &[message])?.into_iter().find_map(Result::err) {
            self.lane = None;
            return Err(NetError::Refused(refused));
        }
        Ok(())
    }
}
