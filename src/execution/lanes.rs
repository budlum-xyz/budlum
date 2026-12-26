//! The lane messages of a block, applied to the state its transactions left.
//!
//! The same rules run for the producer, the validator and the replay. Acts
//! and claims come first, so an act and a word that show the same key never
//! race: the act takes the key. Every ticket of the block is checked at
//! once, after the messages told whom each of them names; a block with one
//! wrong message is refused whole.

use super::sealed::record_volume;
use crate::bud::lane::{
    bytes_of, chain_name, owner_id, renewal_id, Act, Hash, LaneError, LaneRoots, LaneSection,
    Message, Owner, Place, Refusal, Seat, WORD_BUDGET_BYTES, WORD_BYTES,
};
use crate::bud::registry::RegistryError;
use crate::bud::ticket::{Shown, Ticket};
use crate::core::account::AccountState;
use std::collections::BTreeSet;

/// Whether the keys are checked, or were by whoever made the block final: a
/// block without its words shows no newest key, so its acts are taken as
/// they stand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trust {
    Check,
    Pruned,
}

fn registry(e: RegistryError) -> LaneError {
    LaneError::Registry(format!("{e:?}"))
}

/// Whether the block after this state carries lane messages.
#[must_use]
pub fn lanes_on(parent: &AccountState, height: u64) -> bool {
    height > 0 && parent.bud.params().lanes_at(parent.epoch_index)
}

/// The owner a message of the body leaves, by the owner's own rule.
fn after(o: &Owner, message: &Message, final_height: u64) -> Result<Owner, LaneError> {
    let mut o = o.clone();
    match message {
        Message::Act { at, key, act, .. } => o.act(*at, key, act, final_height)?,
        Message::Claim { at, key, .. } => {
            o.claim(*at, key)?;
        }
        Message::Renew { .. } => o.renew()?,
        Message::Word { .. } | Message::Open { .. } => return Err(Refusal::Shape.into()),
    }
    Ok(o)
}

/// Apply one message of the body. The state is untouched when it is refused.
/// Returns the ticket it spends, to be checked with the block's others.
fn apply_message(
    state: &mut AccountState,
    message: &Message,
    place: &Place,
    trust: Trust,
) -> Result<Option<Shown>, LaneError> {
    let epoch = state.epoch_index;
    let (Message::Act { owner, .. } | Message::Claim { owner, .. } | Message::Renew { owner, .. }) =
        message
    else {
        return open(state, message, place);
    };
    let seat = state.lanes.seat(*owner).ok_or(LaneError::Unknown)?;
    let id = seat.id;
    let (class, names) = (
        seat.owner.ticket.class(),
        renewal_id(&seat.owner.authority.name, seat.owner.periods),
    );
    let checked = match trust {
        Trust::Check => Some(after(&seat.owner, message, place.final_height)?),
        Trust::Pruned => None,
    };
    let mut ticket_shown = None;
    match message {
        Message::Act { act, .. } => apply_act(state, id, act)?,
        Message::Claim { at, .. } => {
            state.bud.claim_meter(&id, *at).map_err(registry)?;
        }
        Message::Renew {
            season,
            members,
            ticket,
            ..
        } => {
            state
                .bud
                .renew_volume(&id, *season, names)
                .map_err(registry)?;
            ticket_shown = Some(Shown {
                season: *season,
                class,
                names,
                members: *members,
                signature: *ticket,
            });
        }
        Message::Word { .. } | Message::Open { .. } => return Err(Refusal::Shape.into()),
    }
    debug_assert_eq!(state.epoch_index, epoch);
    match checked {
        Some(o) => state.lanes.put(*owner, Seat { id, owner: o }),
        None => state.lanes.settle(message, place)?,
    }
    Ok(ticket_shown)
}

/// A ticket opens a lane, a volume's owner or a meter.
fn open(
    state: &mut AccountState,
    message: &Message,
    place: &Place,
) -> Result<Option<Shown>, LaneError> {
    let Message::Open {
        class,
        season,
        nonce,
        anchor,
        members,
        ticket,
        ..
    } = message
    else {
        return Err(LaneError::Section("a word in the body"));
    };
    let sold = Ticket::decode(*class).map_err(|_| LaneError::Ticket)?;
    let names = owner_id(&chain_name(place.chain_id, sold.purpose(), nonce), anchor);
    let epoch = state.epoch_index;
    state
        .bud
        .open_owner(names, sold, *season, epoch)
        .map_err(registry)?;
    state.lanes.settle(message, place)?;
    Ok(Some(Shown {
        season: *season,
        class: *class,
        names,
        members: *members,
        signature: *ticket,
    }))
}

fn apply_act(state: &mut AccountState, id: Hash, act: &Act) -> Result<(), LaneError> {
    let epoch = state.epoch_index;
    match act {
        Act::Register(record) => record_volume(state, id, record)
            .map(|_| ())
            .map_err(|e| LaneError::Registry(e.to_string())),
        Act::Move(next) => state
            .bud
            .move_sealed_nft(id, *next, epoch)
            .map_err(registry),
        Act::Delete => {
            let object = state
                .bud
                .opened(&id)
                .and_then(|row| row.object)
                .ok_or(LaneError::Unknown)?;
            state
                .bud
                .delete_object(&object, &id, epoch)
                .map_err(registry)
        }
        Act::Bind(relay) => state.bud.bind_meter(&id, *relay).map_err(registry),
    }
}

/// Whether `message` could stand in the block after `state`: what a node
/// asks before it keeps and relays one. The ticket is returned unchecked.
///
/// # Errors
///
/// [`LaneError`] says why not.
pub fn check_message(
    state: &AccountState,
    message: &Message,
    place: &Place,
) -> Result<Option<Shown>, LaneError> {
    if state.lanes.is_stale() {
        return Err(LaneError::Stale);
    }
    let epoch = state.epoch_index;
    let (Message::Word { owner, .. }
    | Message::Act { owner, .. }
    | Message::Claim { owner, .. }
    | Message::Renew { owner, .. }) = message
    else {
        let Message::Open {
            class,
            season,
            nonce,
            anchor,
            members,
            ticket,
            ..
        } = message
        else {
            return Err(Refusal::Shape.into());
        };
        let sold = Ticket::decode(*class).map_err(|_| LaneError::Ticket)?;
        let names = owner_id(&chain_name(place.chain_id, sold.purpose(), nonce), anchor);
        state
            .bud
            .check_open(&names, sold, *season, epoch)
            .map_err(registry)?;
        return Ok(Some(Shown {
            season: *season,
            class: *class,
            names,
            members: *members,
            signature: *ticket,
        }));
    };
    if message.is_word() {
        state.lanes.after_word(message, place.height)?;
        return Ok(None);
    }
    let seat = state.lanes.seat(*owner).ok_or(LaneError::Unknown)?;
    after(&seat.owner, message, place.final_height)?;
    match message {
        Message::Act {
            act: Act::Register(record),
            ..
        } => {
            let size = state.bud.unused_size(&seat.id).map_err(registry)?;
            state
                .bud
                .check_sealed_volume(&seat.id, size, record, epoch)
                .map_err(registry)?;
        }
        Message::Renew {
            season,
            members,
            ticket,
            ..
        } => {
            let names = renewal_id(&seat.owner.authority.name, seat.owner.periods);
            state
                .bud
                .check_volume_renewal(&seat.id, *season, &names)
                .map_err(registry)?;
            return Ok(Some(Shown {
                season: *season,
                class: seat.owner.ticket.class(),
                names,
                members: *members,
                signature: *ticket,
            }));
        }
        _ => {}
    }
    Ok(None)
}

/// Apply the lane section of a block. `said` is what the block's header
/// says, which stands in for what a pruned section no longer shows. Returns
/// the roots the block must carry.
///
/// # Errors
///
/// [`LaneError`] for a section out of order, a refused message, a ticket
/// that is not one, or owners the header does not name.
pub fn apply_section(
    state: &mut AccountState,
    section: &LaneSection,
    said: &LaneRoots,
    place: &Place,
) -> Result<LaneRoots, LaneError> {
    section.check_shape()?;
    let body_root = section.body_root();
    // The words are gone: the header stands for them, and it stands for the
    // body too, which is still here to be checked against it.
    let lane_root = section.lane_root().unwrap_or(said.lane_root);
    // Owners unknown since a pruned block stay so until a block brings them.
    let trust = if section.is_cut() || (state.lanes.is_stale() && section.words_are_empty()) {
        Trust::Pruned
    } else {
        Trust::Check
    };
    state.lanes.enter(place);
    let mut tickets = Vec::new();
    for message in &section.body {
        tickets.extend(apply_message(state, message, place, trust)?);
    }
    if trust == Trust::Check {
        state
            .bud
            .check_tickets(place.chain_id, &tickets)
            .map_err(|_| LaneError::Ticket)?;
    }
    for word in section.words.iter().flatten() {
        state.lanes.word(word, place.height)?;
    }
    state.lanes.hours.seal(lane_root);
    if section.is_pruned() {
        state.lanes.set_stale();
    }
    if let Some(owners) = &section.owners {
        state
            .lanes
            .catch_up(owners, place.chain_id, &said.state_root)?;
    }
    Ok(LaneRoots {
        lane_root,
        body_root,
        hours_root: state.lanes.hours.root(place.chain_id),
        // Nothing here can say what the owners' newest keys were.
        state_root: if state.lanes.is_stale() {
            said.state_root
        } else {
            state.lanes.root(place.chain_id)
        },
    })
}

/// The messages a producer has to choose from, in the order it wants them.
#[derive(Debug, Clone, Default)]
pub struct LaneOffer {
    /// For the body.
    pub body: Vec<Message>,
    /// Words, the owner that said least this hour first.
    pub words: Vec<Message>,
    /// The bytes the body has for them.
    pub room: usize,
}

impl LaneOffer {
    /// The bytes of the body's messages, as far as there is room.
    #[must_use]
    pub fn body_bytes(&self) -> usize {
        bytes_of(&self.body).min(self.room)
    }
}

/// Apply what of `offer` can stand in the block, and return it as the
/// block's section with its roots. A message that cannot is left out: its
/// ticket stays good.
///
/// # Errors
///
/// [`LaneError::Stale`] on a node that lacks the owners' newest keys.
pub fn build_section(
    state: &mut AccountState,
    offer: &LaneOffer,
    place: &Place,
) -> Result<(LaneSection, LaneRoots), LaneError> {
    if state.lanes.is_stale() {
        return Err(LaneError::Stale);
    }
    let mut offered = LaneSection::new(offer.body.clone(), Vec::new()).body;
    let before = (!offered.is_empty()).then(|| state.clone());
    let body = loop {
        state.lanes.enter(place);
        let (mut body, mut tickets, mut room) = (Vec::new(), Vec::new(), offer.room);
        for (at, message) in offered.iter().enumerate() {
            let Some(left) = room.checked_sub(bytes_of(std::slice::from_ref(message))) else {
                continue;
            };
            if let Ok(shown) = apply_message(state, message, place, Trust::Check) {
                tickets.extend(shown.map(|s| (at, s)));
                body.push(*message);
                room = left;
            }
        }
        let shown: Vec<Shown> = tickets.iter().map(|(_, s)| *s).collect();
        if state.bud.check_tickets(place.chain_id, &shown).is_ok() {
            break body;
        }
        let wrong: BTreeSet<usize> = state
            .bud
            .wrong_tickets(place.chain_id, &shown)
            .into_iter()
            .filter_map(|at| tickets.get(at).map(|(place, _)| *place))
            .collect();
        // Every round leaves at least one message out. The others are all
        // tried again: a false ticket may have taken the place of a true one.
        offered = if wrong.is_empty() {
            Vec::new()
        } else {
            let keep = |(at, m): (usize, &Message)| (!wrong.contains(&at)).then_some(*m);
            offered.iter().enumerate().filter_map(keep).collect()
        };
        if let Some(before) = &before {
            state.clone_from(before);
        }
    };
    let (mut words, mut spoke) = (Vec::new(), BTreeSet::new());
    for word in &offer.words {
        let Message::Word { owner, .. } = word else {
            continue;
        };
        if (words.len() + 1) * WORD_BYTES > WORD_BUDGET_BYTES {
            break;
        }
        if !spoke.contains(owner) && state.lanes.word(word, place.height).is_ok() {
            spoke.insert(*owner);
            words.push(*word);
        }
    }
    let section = LaneSection {
        body,
        words: Some(words),
        owners: None,
    };
    let lane_root = section.lane_root().unwrap_or_default();
    state.lanes.hours.seal(lane_root);
    let roots = LaneRoots {
        lane_root,
        body_root: section.body_root(),
        hours_root: state.lanes.hours.root(place.chain_id),
        state_root: state.lanes.root(place.chain_id),
    };
    Ok((section, roots))
}
