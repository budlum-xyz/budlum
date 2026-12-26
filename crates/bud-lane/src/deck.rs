//! Tickets bought ahead of their use.
//!
//! A ticket bought and spent in the same minute would show who bought it. So
//! a deck holds at least [`LEAST`] of a kind, a ticket rests an epoch before
//! it is used, which one is used is drawn, and every renewal goes at a
//! moment of its own in the last thirty days of its volume.

use crate::owners::{OwnerError, Owners};
use crate::Hash;
use bud_core::ticket::{
    blind, blind_factor, ticket_point, unblind, verify_tickets, BoardKeys, Shown, Signed, Ticket,
    TicketError, MAX_PURCHASE,
};
use rand::RngExt as _;
use serde::{Deserialize, Serialize};

/// The fewest tickets one purchase asks for.
pub const LEAST: usize = 16;
/// Epochs a ticket rests before it is used.
pub const REST: u64 = 1;
/// The last days of a volume's 90 its renewal is drawn from.
pub const RENEWAL_DAYS: u64 = 30;

/// Why a deck gave nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DeckError {
    /// Fewer than [`LEAST`] or more than one purchase takes.
    #[error("a purchase is of {LEAST} to {MAX_PURCHASE} tickets; a lane is bought alone")]
    Count,
    /// No ticket of the kind is ready.
    #[error("no ticket of this kind is ready: buy a deck and wait an epoch")]
    Empty,
    /// The board's answer is not a ticket.
    #[error("the board's answer: {0}")]
    Board(#[from] TicketError),
    /// The purchase is not one of this deck.
    #[error("this deck made no such purchase")]
    Unknown,
    /// The owner a ticket names.
    #[error(transparent)]
    Owner(#[from] OwnerError),
}

/// Whom a ticket will name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum For {
    /// A new owner opens with it.
    Owner(u64),
    /// The volume of an owner gets 90 days, after this many periods.
    Renewal(u64, u16),
    /// The owner of an NFT inside a volume opens with it, to hand the NFT
    /// over. It is drawn for nothing else.
    Holder(u64),
}

#[derive(Clone, Serialize, Deserialize)]
struct Blank {
    names: For,
    random: Hash,
}

/// Points sent to the board and not answered yet.
#[derive(Clone, Serialize, Deserialize)]
pub struct Asked {
    /// The purchase's id on the chain, once it is known.
    pub id: Option<Hash>,
    /// The season.
    pub season: u16,
    /// The kind.
    pub class: Ticket,
    blanks: Vec<Blank>,
}

/// A ticket in hand.
#[derive(Clone, Serialize, Deserialize)]
pub struct Card {
    /// What it was sold as.
    pub class: Ticket,
    /// The season it was sold in: good in it and the next.
    pub season: u16,
    /// Whom it names.
    pub names: For,
    members: u8,
    signature: Vec<u8>,
    ready: u64,
}

impl Card {
    /// Its signature.
    ///
    /// # Errors
    ///
    /// [`TicketError::Shape`] for a deck file that was cut.
    pub fn signed(&self) -> Result<Signed, TicketError> {
        Ok(Signed {
            members: self.members,
            signature: self
                .signature
                .as_slice()
                .try_into()
                .map_err(|_| TicketError::Shape)?,
        })
    }
}

/// The tickets of a wallet.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Deck {
    asked: Vec<Asked>,
    cards: Vec<Card>,
}

impl Deck {
    /// Draws `count` new owners and returns the points the board signs. The
    /// board sees that tickets are bought and none of the owners.
    ///
    /// # Errors
    ///
    /// [`DeckError::Count`].
    pub fn ask(
        &mut self,
        owners: &mut Owners,
        class: Ticket,
        season: u16,
        count: usize,
    ) -> Result<Vec<u8>, DeckError> {
        // A lane stays open for ninety days and shows nothing of what goes
        // under it, so one is enough.
        let least = if class == Ticket::Lane { 1 } else { LEAST };
        if count < least || count > MAX_PURCHASE {
            return Err(DeckError::Count);
        }
        let names = (0..count).map(|_| For::Owner(owners.draw(class))).collect();
        self.ask_for(owners, (class, season), names)
    }

    /// Asks for tickets that renew volumes, filled up to [`LEAST`] with ones
    /// for new owners: a purchase tells how many it holds.
    ///
    /// # Errors
    ///
    /// [`DeckError::Count`] and [`DeckError::Owner`].
    pub fn ask_renewals(
        &mut self,
        owners: &mut Owners,
        (class, season): (Ticket, u16),
        volumes: &[(u64, u16)],
    ) -> Result<Vec<u8>, DeckError> {
        let mut names: Vec<For> = volumes
            .iter()
            .map(|(n, periods)| For::Renewal(*n, *periods))
            .collect();
        while names.len() < LEAST {
            names.push(For::Owner(owners.draw(class)));
        }
        self.ask_for(owners, (class, season), names)
    }

    /// Asks for the ticket that owner `n` of an NFT hands it over with,
    /// among others for new owners.
    ///
    /// # Errors
    ///
    /// [`DeckError::Owner`].
    pub fn ask_holder(
        &mut self,
        owners: &mut Owners,
        season: u16,
        n: u64,
    ) -> Result<Vec<u8>, DeckError> {
        let mut names = vec![For::Holder(n)];
        while names.len() < LEAST {
            names.push(For::Owner(owners.draw(Ticket::S)));
        }
        self.ask_for(owners, (Ticket::S, season), names)
    }

    fn ask_for(
        &mut self,
        owners: &Owners,
        (class, season): (Ticket, u16),
        names: Vec<For>,
    ) -> Result<Vec<u8>, DeckError> {
        if names.len() > MAX_PURCHASE {
            return Err(DeckError::Count);
        }
        let (mut points, mut blanks) = (Vec::new(), Vec::new());
        for names in names {
            let random: Hash = rand::random();
            let point = point_of(owners, (class, season), names)?;
            points.extend_from_slice(&blind(&point, &blind_factor(&random)));
            blanks.push(Blank { names, random });
        }
        self.asked.push(Asked {
            id: None,
            season,
            class,
            blanks,
        });
        Ok(points)
    }

    /// The last points asked for were bought under this id.
    pub fn bought(&mut self, id: Hash) {
        if let Some(asked) = self.asked.iter_mut().rev().find(|a| a.id.is_none()) {
            asked.id = Some(id);
        }
    }

    /// The last points asked for were not bought after all.
    pub fn not_bought(&mut self) {
        if let Some(at) = self.asked.iter().rposition(|a| a.id.is_none()) {
            self.asked.remove(at);
        }
    }

    /// The purchases that wait for the board.
    pub fn waiting(&self) -> impl Iterator<Item = Hash> + '_ {
        self.asked.iter().filter_map(|a| a.id)
    }

    /// Whether a purchase of this kind waits for the board.
    #[must_use]
    pub fn waits_for(&self, class: Ticket) -> bool {
        self.asked.iter().any(|a| a.class == class)
    }

    /// A purchase came back unpaid: the board was short.
    pub fn refunded(&mut self, id: &Hash) {
        self.asked.retain(|a| a.id.as_ref() != Some(id));
    }

    /// Whether the ticket that renews owner `n` after `periods` is in hand or
    /// was asked for.
    #[must_use]
    pub fn renews(&self, n: u64, periods: u16) -> bool {
        let one = For::Renewal(n, periods);
        self.cards.iter().any(|c| c.names == one)
            || self
                .asked
                .iter()
                .any(|a| a.blanks.iter().any(|b| b.names == one))
    }

    /// Takes the board's answers to purchase `id`, each member's place with
    /// what it signed, and checks every ticket against the board's keys. A
    /// ticket may be used [`REST`] epochs after `epoch`.
    ///
    /// # Errors
    ///
    /// [`DeckError::Board`] when an answer makes no ticket: the deck keeps
    /// waiting then.
    pub fn take(
        &mut self,
        owners: &Owners,
        id: &Hash,
        answers: &[(u8, Vec<u8>)],
        board: &BoardKeys,
        epoch: u64,
    ) -> Result<usize, DeckError> {
        let at = self
            .asked
            .iter()
            .position(|a| a.id.as_ref() == Some(id))
            .ok_or(DeckError::Unknown)?;
        let asked = self.asked.get(at).ok_or(DeckError::Unknown)?;
        let (mut cards, mut shown) = (Vec::new(), Vec::new());
        for (i, blank) in asked.blanks.iter().enumerate() {
            let mine: Vec<(u8, [u8; 48])> = answers
                .iter()
                .map(|(member, signed)| {
                    let one = signed.as_chunks::<48>().0.get(i).copied();
                    one.map(|s| (*member, s)).ok_or(TicketError::Shape)
                })
                .collect::<Result<_, _>>()?;
            let signed = unblind(&mine, &blind_factor(&blank.random))?;
            shown.push(Shown {
                season: asked.season,
                class: asked.class.class(),
                names: name_of(owners, blank.names)?,
                members: signed.members,
                signature: signed.signature,
            });
            cards.push(Card {
                class: asked.class,
                season: asked.season,
                names: blank.names,
                members: signed.members,
                signature: signed.signature.to_vec(),
                ready: epoch.saturating_add(REST),
            });
        }
        verify_tickets(owners.chain_id(), &shown, |_, _| Some(*board))?;
        self.asked.remove(at);
        let count = cards.len();
        self.cards.extend(cards);
        Ok(count)
    }

    /// How many tickets of `class` are in hand, rested or not.
    #[must_use]
    pub fn left(&self, class: Ticket) -> usize {
        self.cards
            .iter()
            .filter(|c| c.class == class && matches!(c.names, For::Owner(_)))
            .count()
    }

    /// One ticket of `class` for a new owner, drawn from those that rested.
    /// A lane does not rest.
    ///
    /// # Errors
    ///
    /// [`DeckError::Empty`].
    pub fn draw(&mut self, class: Ticket, season: u16, epoch: u64) -> Result<Card, DeckError> {
        self.cards.retain(|c| season <= c.season.saturating_add(1));
        let rested: Vec<usize> = self
            .cards
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                c.class == class
                    && matches!(c.names, For::Owner(_))
                    && (class == Ticket::Lane || c.ready <= epoch)
            })
            .map(|(at, _)| at)
            .collect();
        if rested.is_empty() {
            return Err(DeckError::Empty);
        }
        let pick = rand::rng().random_range(0..rested.len());
        let at = rested.get(pick).copied().ok_or(DeckError::Empty)?;
        Ok(self.cards.swap_remove(at))
    }

    /// The ticket that renews the volume of owner `n`.
    #[must_use]
    pub fn renewal(&mut self, n: u64, periods: u16) -> Option<Card> {
        let at = self
            .cards
            .iter()
            .position(|c| c.names == For::Renewal(n, periods))?;
        Some(self.cards.swap_remove(at))
    }

    /// Whether the ticket of the NFT's owner `n` is in hand or was asked for.
    #[must_use]
    pub fn holds(&self, n: u64) -> bool {
        let one = For::Holder(n);
        self.cards.iter().any(|c| c.names == one)
            || self
                .asked
                .iter()
                .any(|a| a.blanks.iter().any(|b| b.names == one))
    }

    /// The ticket that opens the NFT's owner `n`, once it has rested.
    pub fn holder(&mut self, n: u64, epoch: u64) -> Option<Card> {
        let at = self
            .cards
            .iter()
            .position(|c| c.names == For::Holder(n) && c.ready <= epoch)?;
        Some(self.cards.swap_remove(at))
    }

    /// Puts a card back whose message the network refused.
    pub fn put_back(&mut self, card: Card) {
        self.cards.push(card);
    }
}

fn name_of(owners: &Owners, names: For) -> Result<Hash, OwnerError> {
    match names {
        For::Owner(n) | For::Holder(n) => owners.id(n),
        For::Renewal(n, periods) => owners.renewal(n, periods),
    }
}

fn point_of(
    owners: &Owners,
    (class, season): (Ticket, u16),
    names: For,
) -> Result<bud_core::ticket::Point, OwnerError> {
    let name = name_of(owners, names)?;
    Ok(ticket_point(
        owners.chain_id(),
        season,
        class.class(),
        &name,
    ))
}

/// The epoch a volume that ends at `end` is renewed at: drawn once, from its
/// last thirty days, so no two renewals of a wallet show each other.
#[must_use]
pub fn renewal_moment(end: u64, epochs_a_day: u64) -> u64 {
    let span = RENEWAL_DAYS.saturating_mul(epochs_a_day).max(1);
    // The last epoch is no moment: a late block would end the volume.
    end.saturating_sub(1 + rand::rng().random_range(0..span))
}

/// How many tickets of each carrying kind last month's bytes ask for, with a
/// fifth to spare.
#[must_use]
pub fn suggestion(bytes_last_month: u64) -> Vec<(Ticket, usize)> {
    let mut left = u128::from(bytes_last_month) * 6 / 5;
    let mut out = Vec::new();
    for class in [Ticket::Carry256G, Ticket::Carry4G, Ticket::Carry64M] {
        let size = u128::from(class.bytes());
        let count = left / size;
        left %= size;
        if count > 0 {
            out.push((class, usize::try_from(count).unwrap_or(MAX_PURCHASE)));
        }
    }
    if left > 0 || out.is_empty() {
        out.push((Ticket::Carry64M, 1));
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use bud_core::ticket::{sign_blinded, ticket_public, ticket_secret};

    fn board(season: u16, class: Ticket) -> BoardKeys {
        core::array::from_fn(|i| {
            ticket_public(&ticket_secret(&[i as u8; 32], season, class.class()))
        })
    }

    fn answers(season: u16, class: Ticket, points: &[u8]) -> Vec<(u8, Vec<u8>)> {
        (0..5u8)
            .map(|i| {
                let secret = ticket_secret(&[i; 32], season, class.class());
                let signed = points.as_chunks::<48>().0.iter();
                let signed: Vec<_> = signed.map(|p| sign_blinded(&secret, p).unwrap()).collect();
                (i, signed.concat())
            })
            .collect()
    }

    #[test]
    fn a_deck_is_bought_whole_and_rests_an_epoch() {
        let mut owners = Owners::new(9, [1; 32], 0);
        let mut deck = Deck::default();
        assert_eq!(
            deck.ask(&mut owners, Ticket::S, 3, 15),
            Err(DeckError::Count)
        );
        let points = deck.ask(&mut owners, Ticket::S, 3, 16).unwrap();
        deck.bought([4; 32]);
        let keys = board(3, Ticket::S);
        let mut given = answers(3, Ticket::S, &points);
        given[2].1[50] ^= 1;
        assert!(deck.take(&owners, &[4; 32], &given, &keys, 10).is_err());
        let given = answers(3, Ticket::S, &points);
        assert_eq!(deck.take(&owners, &[4; 32], &given, &keys, 10).unwrap(), 16);
        assert_eq!(deck.draw(Ticket::S, 3, 10).err(), Some(DeckError::Empty));
        let card = deck.draw(Ticket::S, 3, 11).unwrap();
        assert!(matches!(card.names, For::Owner(_)));
        assert_eq!(deck.left(Ticket::S), 15);
        // Two seasons on it is worth nothing.
        assert_eq!(deck.draw(Ticket::S, 5, 99).err(), Some(DeckError::Empty));
    }

    #[test]
    fn a_renewal_hides_among_tickets_for_new_owners() {
        let mut owners = Owners::new(9, [1; 32], 0);
        let volume = owners.draw(Ticket::S);
        let mut deck = Deck::default();
        let points = deck
            .ask_renewals(&mut owners, (Ticket::S, 3), &[(volume, 1)])
            .unwrap();
        assert_eq!(points.len(), LEAST * 48);
        deck.bought([4; 32]);
        let given = answers(3, Ticket::S, &points);
        deck.take(&owners, &[4; 32], &given, &board(3, Ticket::S), 1)
            .unwrap();
        assert!(deck.renewal(volume, 2).is_none());
        assert!(deck.renewal(volume, 1).is_some());
        assert!(deck.renewal(volume, 1).is_none(), "a ticket renews once");
        assert_eq!(deck.left(Ticket::S), LEAST - 1);
    }

    #[test]
    fn renewals_of_one_day_go_on_different_ones() {
        let moments: std::collections::BTreeSet<u64> =
            (0..50).map(|_| renewal_moment(51_840, 576)).collect();
        assert!(moments.len() > 25);
        assert!(moments
            .iter()
            .all(|m| (51_840 - 30 * 576 - 1..51_840).contains(m)));
    }

    #[test]
    fn the_app_suggests_what_last_month_took() {
        assert_eq!(suggestion(0), vec![(Ticket::Carry64M, 1)]);
        let month = suggestion(10 << 30);
        assert_eq!(month[0], (Ticket::Carry4G, 3));
    }
}
