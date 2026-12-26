//! Blind tickets and what they pay for.
//!
//! A season lasts 90 days. Before it opens, the seed draws a board of seven
//! validators from both lanes, and each publishes one key for every class of
//! ticket. A buyer pays in the open for points nobody can read; five answers
//! make them tickets. What a ticket opens is written here by the name of a
//! one-time owner, never by an account.
//!
//! * **Money.** A purchase goes to the Custody Endowment. A spent ticket
//!   takes an even share of what the unspent ones of its season and class
//!   still hold: a volume's owner keeps it until the volume is recorded, a
//!   meter pays it to its relay step by step, a lane gives it to the Network
//!   Security Pool. When a season's tickets are void, so is what they hold.
//! * **Room.** A storing ticket holds the bytes of its class from the
//!   purchase on, so a ticket that was sold is honoured on a full network.
//! * **Price.** Two numbers, each the median of the validators' votes by
//!   stake, moved once a season and at most twofold.

use super::*;
use crate::bud::fees::FeeSplit;
use crate::bud::lane::{VolumeRecord, METER_STEPS};
use crate::bud::sealed_volume::Class as Size;
use crate::bud::ticket::{
    check_answers, check_possession, g2, is_blinded, lane_price, purchase_id, purchase_price,
    verify_tickets, wrong_tickets, BoardKeys, Price, Purpose, Shown, Ticket, TicketError,
    MAX_PURCHASE, TICKET_BOARD, TICKET_CLASSES, TICKET_QUORUM,
};
use crate::core::radix::{Radix, RadixRow};

const BOOK_TAG: &[u8] = b"BDLM_BUD_BLIND_BOOK_V1";
const BOARD_TAG: &[u8] = b"BDLM_BUD_TICKET_BOARD_V1";
const ISSUED_TAG: &[u8] = b"BDLM_NFT_SEALED_ISSUED_V1";

/// Epochs a board has to answer a purchase before it is refunded.
const ANSWER_EPOCHS: u64 = 2;
/// Seconds an answered purchase stays readable.
const ANSWERED_SECS: u64 = 24 * 60 * 60;
/// Seconds before a season in which its board is drawn.
const LEAD_SECS: u64 = 7 * 24 * 60 * 60;
/// Seconds a drawn board has to publish enough keys.
const SHORT_BOARD_SECS: u64 = 24 * 60 * 60;
/// Seconds a lane, a meter or an unused volume owner stays in the ledger:
/// 90 days, and a day so that a claim of the last hour still finds it.
const LEDGER_SECS: u64 = 91 * 24 * 60 * 60;
/// Of a hundred atoms a meter's step is worth, what the relay takes.
const RELAY_PERCENT: u64 = 95;
/// The bytes of a member's keys and of their proofs.
const KEYS_BYTES: usize = 96 * TICKET_CLASSES;
const PROOFS_BYTES: usize = 48 * TICKET_CLASSES;

/// The tickets of one class of one season.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Counted {
    /// Asked for and not yet answered.
    pub pending: u64,
    /// Answered.
    pub sold: u64,
    /// Used.
    pub spent: u64,
    /// The atoms the unspent ones hold together.
    pub atoms: u64,
}

/// One season.
///
/// Convenience: what `season` returns; `src/network/board_duty.rs` reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Season {
    /// Its board, ascending.
    pub board: Vec<Address>,
    /// The epoch the board was drawn in.
    pub drawn: u64,
    /// The keys of every member that published them, by its place.
    pub keys: BTreeMap<u8, Vec<u8>>,
    /// The tickets, by class.
    pub counted: [Counted; TICKET_CLASSES],
    /// Whom its spent tickets named.
    pub spent: Radix<[u8; 32], ()>,
}

/// A purchase the board answers.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Purchase {
    /// Who paid.
    pub buyer: Address,
    /// The season.
    pub season: u16,
    /// The class.
    pub class: Ticket,
    /// What was paid.
    pub atoms: u64,
    /// The epoch of the purchase, then the epoch it was answered in.
    pub epoch: u64,
    /// The blinded points, 48 bytes each.
    pub blinded: Vec<u8>,
    /// The answers, by the member's place.
    pub answers: BTreeMap<u8, Vec<u8>>,
}

impl Purchase {
    /// How many tickets it asks for.
    #[must_use]
    pub const fn count(&self) -> u64 {
        (self.blinded.len() / 48) as u64
    }

    /// Whether enough members answered.
    #[must_use]
    pub fn answered(&self) -> bool {
        self.answers.len() >= TICKET_QUORUM as usize
    }

    fn encoded(&self) -> Vec<u8> {
        let mut out = self.buyer.to_vec();
        out.extend_from_slice(&self.season.to_le_bytes());
        out.push(self.class.class());
        out.extend_from_slice(&self.atoms.to_le_bytes());
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&hash_fields_bytes(&[BOOK_TAG, &self.blinded]));
        for (place, answer) in &self.answers {
            out.push(*place);
            out.extend_from_slice(&hash_fields_bytes(&[BOOK_TAG, answer]));
        }
        out
    }
}

/// What a spent ticket still owes, by the name of the owner it opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Opened {
    /// The ticket.
    pub class: Ticket,
    /// The atoms it holds.
    pub atoms: u64,
    /// The relay a meter pays.
    pub relay: Option<Address>,
    /// Steps a meter has paid.
    pub steps: u16,
    /// The epoch the row ends in; a recorded volume ends its own.
    pub ends: u64,
    /// The volume it recorded.
    pub object: Option<ObjectKey>,
}

impl RadixRow for Opened {
    fn row(&self) -> Vec<u8> {
        let mut out = vec![self.class.class()];
        out.extend_from_slice(&self.atoms.to_le_bytes());
        out.extend_from_slice(&self.steps.to_le_bytes());
        out.extend_from_slice(&self.ends.to_le_bytes());
        for hash in [self.relay, self.object] {
            out.push(u8::from(hash.is_some()));
            out.extend_from_slice(&hash.unwrap_or_default());
        }
        out
    }
}

/// A validator's word on the two prices.
///
/// Convenience: a vote of `BudRegistry`; `src/bud/registry.rs` exports the
/// type with the state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PriceVote {
    /// The prices it wants.
    pub price: Price,
    /// Its stake when it voted.
    pub stake: u64,
}

/// Seasons, purchases, the ledger of opened owners, and the moves of sealed
/// NFTs.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BlindBook {
    /// The season the last epoch step was in.
    pub season: Option<u16>,
    /// The season's prices, once one has opened.
    pub price: Option<Price>,
    #[serde(with = "crate::core::map_keys")]
    votes: BTreeMap<Address, PriceVote>,
    /// The stake of every voter and those who did not, as the last vote saw
    /// it.
    electorate: u64,
    seasons: BTreeMap<u16, Season>,
    #[serde(with = "crate::core::map_keys")]
    purchases: BTreeMap<[u8; 32], Purchase>,
    ledger: Radix<[u8; 32], Opened>,
    /// Owners that opened with a storing ticket and recorded nothing yet, by
    /// class: their bytes are still held.
    waiting: [u64; 4],
    /// Lanes that are open.
    lanes: u64,
    /// The catalog tag each sealed volume took, to give it back.
    #[serde(with = "crate::core::map_keys")]
    tags: BTreeMap<ObjectKey, [u8; 32]>,
    /// The next state each owner of a sealed NFT gave: written once, kept.
    moves: Radix<[u8; 32], [u8; 32]>,
    /// The ledger rows by the epoch they end in; not state, rebuilt.
    #[serde(skip)]
    due: Due,
}

/// An index a node keeps beside the ledger.
#[derive(Debug, Clone, Default)]
struct Due(BTreeMap<u64, BTreeSet<[u8; 32]>>);

impl PartialEq for Due {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for Due {}

impl BlindBook {
    /// The book with the index of its ledger.
    pub(super) fn indexed(mut self) -> Self {
        self.due = Due::default();
        for (name, row) in self.ledger.iter() {
            self.due.0.entry(row.ends).or_default().insert(*name);
        }
        self
    }

    pub(super) fn digest(&self) -> [u8; 32] {
        let mut acc = hash_fields_bytes(&[BOOK_TAG]);
        let mut fold = |fields: &[&[u8]]| {
            let mut all: Vec<&[u8]> = vec![BOOK_TAG, &acc];
            all.extend_from_slice(fields);
            acc = hash_fields_bytes(&all);
        };
        if let Some(season) = self.season {
            fold(&[b"season", &season.to_le_bytes()]);
        }
        if let Some(p) = self.price {
            fold(&[
                b"price",
                &p.carry_tb.to_le_bytes(),
                &p.keep_tb_month.to_le_bytes(),
            ]);
        }
        for (voter, v) in &self.votes {
            fold(&[
                b"vote",
                voter,
                &v.price.carry_tb.to_le_bytes(),
                &v.price.keep_tb_month.to_le_bytes(),
                &v.stake.to_le_bytes(),
            ]);
        }
        fold(&[b"electorate", &self.electorate.to_le_bytes()]);
        for (number, s) in &self.seasons {
            let number = number.to_le_bytes();
            fold(&[
                b"board",
                &number,
                s.board.as_flattened(),
                &s.drawn.to_le_bytes(),
            ]);
            for (place, keys) in &s.keys {
                fold(&[b"keys", &number, &[*place], keys]);
            }
            for c in &s.counted {
                fold(&[
                    b"counted",
                    &c.pending.to_le_bytes(),
                    &c.sold.to_le_bytes(),
                    &c.spent.to_le_bytes(),
                    &c.atoms.to_le_bytes(),
                ]);
            }
            fold(&[b"spent", &s.spent.root()]);
        }
        for (id, p) in &self.purchases {
            fold(&[b"purchase", id, &p.encoded()]);
        }
        fold(&[b"ledger", &self.ledger.root()]);
        for n in self.waiting.iter().chain([&self.lanes]) {
            fold(&[b"open", &n.to_le_bytes()]);
        }
        for (object, tag) in &self.tags {
            fold(&[b"tag", object, tag]);
        }
        fold(&[b"moves", &self.moves.root()]);
        acc
    }

    fn counted(&mut self, season: u16, class: Ticket) -> Option<&mut Counted> {
        self.seasons
            .get_mut(&season)?
            .counted
            .get_mut(class.place())
    }

    fn wait(&mut self, class: Ticket, more: bool) {
        let count = match class.purpose() {
            Purpose::Volume => self.waiting.get_mut(class.place()),
            Purpose::Lane => Some(&mut self.lanes),
            Purpose::Meter => None,
        };
        if let Some(n) = count {
            *n = if more {
                n.saturating_add(1)
            } else {
                n.saturating_sub(1)
            };
        }
    }

    /// Tickets of `class` that hold their room: asked for, or sold and not
    /// yet turned into what they pay for.
    fn held(&self, class: Ticket) -> u64 {
        let open = match class.purpose() {
            Purpose::Volume => self.waiting.get(class.place()).copied().unwrap_or(0),
            Purpose::Lane => self.lanes,
            Purpose::Meter => 0,
        };
        self.seasons
            .values()
            .filter_map(|s| s.counted.get(class.place()))
            .map(|c| c.pending.saturating_add(c.sold).saturating_sub(c.spent))
            .fold(open, u64::saturating_add)
    }

    fn drop_row(&mut self, name: &[u8; 32]) -> Option<Opened> {
        let row = self.ledger.remove(name)?;
        if let Some(names) = self.due.0.get_mut(&row.ends) {
            names.remove(name);
            if names.is_empty() {
                self.due.0.remove(&row.ends);
            }
        }
        if row.object.is_none() {
            self.wait(row.class, false);
        }
        Some(row)
    }
}

/// The value half the stake is at or below.
fn median(mut votes: Vec<(u64, u64)>) -> Option<u64> {
    votes.sort_unstable();
    let all: u128 = votes.iter().map(|(_, stake)| u128::from(*stake)).sum();
    let mut below = 0u128;
    votes.into_iter().find_map(|(value, stake)| {
        below += u128::from(stake);
        (below * 2 >= all).then_some(value)
    })
}

/// `to`, no more than twice and no less than half of `from`.
fn within_twofold(from: u64, to: u64) -> u64 {
    to.clamp(from.div_ceil(2), from.saturating_mul(2))
}

impl From<TicketError> for RegistryError {
    fn from(e: TicketError) -> Self {
        Self::BadTicket(match e {
            TicketError::Shape => "not a ticket, a key or an answer",
            TicketError::Signature => "the board did not sign this",
            TicketError::NoKeys => "no board keys for this season and class",
        })
    }
}

impl BudRegistry {
    fn tickets_open(&self, epoch: u64) -> Result<(), RegistryError> {
        if self.params.sealed_tickets_at(epoch) {
            Ok(())
        } else {
            Err(RegistryError::BadTicket(
                "blind tickets open with sealed_tickets",
            ))
        }
    }

    /// The season `epoch` lies in.
    #[must_use]
    pub fn season_at(&self, epoch: u64) -> u16 {
        u16::try_from(epoch / self.params.season_epochs()).unwrap_or(u16::MAX)
    }

    /// The book of blind tickets.
    #[must_use]
    pub const fn blind(&self) -> &BlindBook {
        &self.blind
    }

    /// One season.
    #[must_use]
    pub fn season(&self, season: u16) -> Option<&Season> {
        self.blind.seasons.get(&season)
    }

    /// One purchase, until a day after it was answered.
    #[must_use]
    pub fn purchase(&self, id: &[u8; 32]) -> Option<&Purchase> {
        self.blind.purchases.get(id)
    }

    /// The purchases a board member has not answered.
    #[must_use]
    pub fn unanswered(&self, member: &Address) -> Vec<([u8; 32], &Purchase)> {
        self.blind
            .purchases
            .iter()
            .filter(|(_, p)| {
                !p.answered()
                    && self
                        .place_on_board(p.season, member)
                        .is_some_and(|at| !p.answers.contains_key(&at))
            })
            .map(|(id, p)| (*id, p))
            .collect()
    }

    /// A member's place on the board of `season`.
    #[must_use]
    pub fn place_on_board(&self, season: u16, member: &Address) -> Option<u8> {
        let at = self.season(season)?.board.binary_search(member).ok()?;
        u8::try_from(at).ok()
    }

    /// The ledger row of an owner.
    #[must_use]
    pub fn opened(&self, name: &[u8; 32]) -> Option<&Opened> {
        self.blind.ledger.get(name)
    }

    /// The next state an owner of a sealed NFT gave.
    #[must_use]
    pub fn sealed_move(&self, owner: &[u8; 32]) -> Option<&[u8; 32]> {
        self.blind.moves.get(owner)
    }

    // ---- prices ------------------------------------------------------------

    /// The prices of this season, the keeping one raised as the network
    /// fills.
    #[must_use]
    pub fn ticket_price(&self) -> Price {
        let mut price = self.blind.price.unwrap_or(Price {
            carry_tb: self.params.tickets.carry_tb,
            keep_tb_month: self.params.tickets.keep_tb_month,
        });
        let listed = u128::from(self.params.fees.price_per_gib_year.max(1));
        let now = u128::from(self.fees_now().price_per_gib_year);
        price.keep_tb_month =
            u64::try_from((u128::from(price.keep_tb_month) * now).div_ceil(listed))
                .unwrap_or(u64::MAX);
        price
    }

    /// What `count` tickets of `class` cost now, and whether the network has
    /// room for them.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadTicket`] for none or more than one purchase
    /// holds, or when every lane is taken, and
    /// [`RegistryError::CapacityExceeded`] when the network cannot keep what
    /// they would.
    pub fn ticket_quote(&self, class: Ticket, count: usize) -> Result<u64, RegistryError> {
        let price = self.ticket_price();
        let few = u8::try_from(count)
            .ok()
            .filter(|n| *n > 0 && count <= MAX_PURCHASE)
            .ok_or(RegistryError::BadTicket("one to 64 tickets a purchase"))?;
        match class.purpose() {
            Purpose::Meter => {}
            Purpose::Volume => {
                self.check_holders()?;
                let bytes = self.size_bytes(class).saturating_mul(u128::from(few));
                if bytes > self.physical_left() {
                    return Err(RegistryError::CapacityExceeded {
                        capacity_left: self.capacity_left(),
                    });
                }
            }
            Purpose::Lane => {
                let taken = self.blind.held(class);
                return (0..u64::from(few)).try_fold(0u64, |all, i| {
                    lane_price(
                        taken.saturating_add(i),
                        self.params.tickets.lane_places,
                        price,
                    )
                    .and_then(|one| all.checked_add(one))
                    .ok_or(RegistryError::BadTicket("every lane is taken"))
                });
            }
        }
        Ok(purchase_price(class, few, price))
    }

    /// The bytes Full holders keep of a volume of `class`; zero for a ticket
    /// that keeps nothing.
    fn size_bytes(&self, class: Ticket) -> u128 {
        Size::of_ticket(class).map_or(0, |size| {
            let profile = crate::bud::limits::Profile::P0;
            let uneven = self.uneven_for(Durability::Kale);
            let len = size.object_len() as u64;
            u128::from(FeeRecord::from_layout(len, &profile, Some(&uneven)).user_physical_bytes)
        })
    }

    /// The bytes storing tickets hold before their volumes are recorded.
    pub(super) fn held_by_tickets(&self) -> u128 {
        if self.blind.season.is_none() {
            return 0;
        }
        Size::ALL
            .into_iter()
            .map(|size| {
                let held = u128::from(self.blind.held(size.ticket()));
                if held == 0 {
                    0
                } else {
                    held.saturating_mul(self.size_bytes(size.ticket()))
                }
            })
            .fold(0, u128::saturating_add)
    }

    /// `VoteTicketPrice`: `voter`, whose stake the executor read from the
    /// validator set, says what it wants the next season to cost.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadTicket`] before tickets open, and
    /// [`RegistryError::NotAuthorized`] without stake.
    pub fn vote_ticket_price(
        &mut self,
        voter: Address,
        price: Price,
        (stake, electorate): (u64, u64),
        epoch: u64,
    ) -> Result<(), RegistryError> {
        self.tickets_open(epoch)?;
        if stake == 0 {
            return Err(RegistryError::NotAuthorized);
        }
        self.blind.votes.insert(voter, PriceVote { price, stake });
        self.blind.electorate = electorate;
        Ok(())
    }

    // ---- the board ---------------------------------------------------------

    /// `RegisterTicketKeys`: a member of a season's board publishes its key
    /// of every class, each with the proof that it holds the secret.
    ///
    /// # Errors
    ///
    /// [`RegistryError::NotAuthorized`] for an account that is not on the
    /// board, [`RegistryError::BadTicket`] for a second publication, a key
    /// that is not one, or a proof of another.
    pub fn register_ticket_keys(
        &mut self,
        (chain_id, epoch): (u64, u64),
        member: &Address,
        season: u16,
        keys: Vec<u8>,
        proofs: &[u8],
    ) -> Result<(), RegistryError> {
        self.tickets_open(epoch)?;
        let place = self
            .place_on_board(season, member)
            .ok_or(RegistryError::NotAuthorized)?;
        if keys.len() != KEYS_BYTES || proofs.len() != PROOFS_BYTES {
            return Err(RegistryError::BadTicket("one key and one proof a class"));
        }
        if self
            .season(season)
            .is_some_and(|s| s.keys.contains_key(&place))
        {
            return Err(RegistryError::BadTicket("the member's keys are published"));
        }
        let pairs = keys
            .as_chunks::<96>()
            .0
            .iter()
            .zip(proofs.as_chunks::<48>().0);
        for (class, (key, proof)) in Ticket::ALL.into_iter().zip(pairs) {
            check_possession((chain_id, season, class.class()), key, proof)?;
        }
        if let Some(s) = self.blind.seasons.get_mut(&season) {
            s.keys.insert(place, keys);
        }
        Ok(())
    }

    /// The published keys of one class; the zero of the group stands for a
    /// member that has none, so [`Self::signed_by_keys`] is asked first.
    fn board_of(&self, season: u16, class: u8) -> Option<BoardKeys> {
        let place = Ticket::decode(class).ok()?.place();
        let keys = &self.season(season)?.keys;
        let mut board = BoardKeys::default();
        for (member, slot) in board.iter_mut().enumerate() {
            let published = u8::try_from(member).ok().and_then(|m| keys.get(&m));
            if let Some(key) = published.and_then(|k| k.as_chunks::<96>().0.get(place)) {
                *slot = g2(key).ok()?;
            }
        }
        Some(board)
    }

    /// Whether every member a ticket names has published a key.
    fn signed_by_keys(&self, shown: &Shown) -> bool {
        self.season(shown.season).is_some_and(|s| {
            (0..8u8)
                .filter(|m| (shown.members >> m) & 1 == 1)
                .all(|m| s.keys.contains_key(&m))
        })
    }

    /// Check the tickets of a block, all at once.
    ///
    /// # Errors
    ///
    /// [`TicketError`] when one of them is not a ticket.
    pub fn check_tickets(&self, chain_id: u64, shown: &[Shown]) -> Result<(), TicketError> {
        if shown.is_empty() {
            return Ok(());
        }
        if !shown.iter().all(|s| self.signed_by_keys(s)) {
            return Err(TicketError::NoKeys);
        }
        verify_tickets(chain_id, shown, |season, class| {
            self.board_of(season, class)
        })
    }

    /// Whether this chain holds the keys of the board `shown` names.
    #[must_use]
    pub fn has_ticket_keys(&self, shown: &Shown) -> bool {
        self.signed_by_keys(shown)
    }

    /// Which of `shown` are not tickets.
    #[must_use]
    pub fn wrong_tickets(&self, chain_id: u64, shown: &[Shown]) -> BTreeSet<usize> {
        let (keyed, others): (Vec<usize>, Vec<usize>) =
            (0..shown.len()).partition(|at| shown.get(*at).is_some_and(|s| self.signed_by_keys(s)));
        let tried: Vec<Shown> = keyed
            .iter()
            .filter_map(|at| shown.get(*at))
            .copied()
            .collect();
        wrong_tickets(chain_id, &tried, &|season, class| {
            self.board_of(season, class)
        })
        .into_iter()
        .filter_map(|at| keyed.get(at).copied())
        .chain(others)
        .collect()
    }

    // ---- buying ------------------------------------------------------------

    /// `BuyTickets`: what the purchase costs. The points stay with the board
    /// for two epochs.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadTicket`] for another season than the running one,
    /// a board that is short of keys, points the board must not sign or a
    /// purchase of the wrong size, and what [`Self::ticket_quote`] refuses.
    pub fn check_purchase(
        &self,
        season: u16,
        class: u8,
        blinded: &[u8],
        epoch: u64,
    ) -> Result<(Ticket, u64), RegistryError> {
        self.tickets_open(epoch)?;
        let class = Ticket::decode(class)?;
        let open = match class.purpose() {
            Purpose::Volume => self.params.lane_owners_at(epoch),
            Purpose::Lane | Purpose::Meter => self.params.data_lanes_at(epoch),
        };
        if !open {
            return Err(RegistryError::BadTicket("nothing takes this ticket yet"));
        }
        if self.blind.season != Some(season) {
            return Err(RegistryError::BadTicket("another season is running"));
        }
        if self
            .season(season)
            .is_none_or(|s| s.keys.len() < TICKET_QUORUM as usize)
        {
            return Err(TicketError::NoKeys.into());
        }
        let (points, left) = blinded.as_chunks::<48>();
        if !left.is_empty() || points.len() > MAX_PURCHASE || !points.iter().all(is_blinded) {
            return Err(TicketError::Shape.into());
        }
        Ok((class, self.ticket_quote(class, points.len())?))
    }

    /// `BuyTickets`: write the purchase down. Returns its id and its price.
    ///
    /// # Errors
    ///
    /// What [`Self::check_purchase`] refuses.
    pub fn buy_tickets(
        &mut self,
        (buyer, nonce): (Address, u64),
        (season, class): (u16, u8),
        blinded: Vec<u8>,
        epoch: u64,
    ) -> Result<([u8; 32], u64), RegistryError> {
        let (class, atoms) = self.check_purchase(season, class, &blinded, epoch)?;
        let id = purchase_id(&buyer, nonce);
        let purchase = Purchase {
            buyer,
            season,
            class,
            atoms,
            epoch,
            blinded,
            answers: BTreeMap::new(),
        };
        if let Some(c) = self.blind.counted(season, class) {
            c.pending = c.pending.saturating_add(purchase.count());
        }
        self.blind.purchases.insert(id, purchase);
        Ok((id, atoms))
    }

    /// `AnswerTickets`: a member signs every point of purchases. The fifth
    /// answer sells the tickets of one. A purchase that was settled, or that
    /// the member signed, is passed over: it was open when the member
    /// looked.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadTicket`] when none of them waits or one answer is
    /// not under the member's key; nothing is written then.
    pub fn answer_tickets(
        &mut self,
        member: &Address,
        answers: Vec<([u8; 32], Vec<u8>)>,
    ) -> Result<(), RegistryError> {
        let mut taken = Vec::new();
        for (id, signed) in answers {
            let Some(p) = self.purchase(&id).filter(|p| !p.answered()) else {
                continue;
            };
            let Some(place) = self.place_on_board(p.season, member) else {
                return Err(RegistryError::NotAuthorized);
            };
            if p.answers.contains_key(&place) || taken.iter().any(|(at, _, _)| *at == id) {
                continue;
            }
            let key = self
                .season(p.season)
                .and_then(|s| s.keys.get(&place))
                .and_then(|k| k.as_chunks::<96>().0.get(p.class.place()))
                .ok_or(TicketError::NoKeys)?;
            let (given, left) = signed.as_chunks::<48>();
            if !left.is_empty() {
                return Err(TicketError::Shape.into());
            }
            check_answers(&g2(key)?, p.blinded.as_chunks::<48>().0, given)?;
            taken.push((id, place, signed));
        }
        if taken.is_empty() {
            return Err(RegistryError::BadTicket("none of the purchases waits"));
        }
        for (id, place, signed) in taken {
            self.write_answer(&id, place, signed);
        }
        Ok(())
    }

    fn write_answer(&mut self, id: &[u8; 32], place: u8, signed: Vec<u8>) {
        let epoch = self.epoch;
        let Some(p) = self.blind.purchases.get_mut(id) else {
            return;
        };
        p.answers.insert(place, signed);
        if p.answered() {
            p.epoch = epoch;
            let (season, class, count, atoms) = (p.season, p.class, p.count(), p.atoms);
            if let Some(c) = self.blind.counted(season, class) {
                c.pending = c.pending.saturating_sub(count);
                c.sold = c.sold.saturating_add(count);
                c.atoms = c.atoms.saturating_add(atoms);
            }
        }
    }

    // ---- spending ----------------------------------------------------------

    /// Whether a ticket of `class` that names `names` may still be spent.
    /// Its signature is checked with the rest of its block
    /// ([`Self::check_tickets`]).
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadTicket`] for a season that is over or not yet
    /// here, a name that was used, or more tickets than were sold.
    fn check_spend(
        &self,
        season: u16,
        class: Ticket,
        names: &[u8; 32],
    ) -> Result<(), RegistryError> {
        let now = self
            .blind
            .season
            .ok_or(RegistryError::BadTicket("no season is open"))?;
        if season > now || now - season > 1 {
            return Err(RegistryError::BadTicket("the ticket's season is not now"));
        }
        let s = self
            .season(season)
            .ok_or(RegistryError::BadTicket("the ticket's season is not now"))?;
        if s.spent.contains(names) {
            return Err(RegistryError::BadTicket("the ticket was spent"));
        }
        if s.counted
            .get(class.place())
            .is_none_or(|c| c.spent >= c.sold)
        {
            return Err(RegistryError::BadTicket("more tickets than were sold"));
        }
        Ok(())
    }

    /// Spend a ticket: an even share of what its class still holds.
    fn spend(&mut self, season: u16, class: Ticket, names: [u8; 32]) -> Result<u64, RegistryError> {
        self.check_spend(season, class, &names)?;
        if let Some(s) = self.blind.seasons.get_mut(&season) {
            s.spent.insert(names, ());
        }
        let Some(c) = self.blind.counted(season, class) else {
            return Ok(0);
        };
        let atoms = c
            .atoms
            .checked_div(c.sold.saturating_sub(c.spent))
            .unwrap_or(0);
        c.atoms = c.atoms.saturating_sub(atoms);
        c.spent = c.spent.saturating_add(1);
        Ok(atoms)
    }

    /// Whether an owner named `name` may open with a ticket.
    ///
    /// # Errors
    ///
    /// What [`Self::check_spend`] refuses, a rule that is not open, and a
    /// name that stands.
    pub fn check_open(
        &self,
        name: &[u8; 32],
        class: Ticket,
        season: u16,
        epoch: u64,
    ) -> Result<(), RegistryError> {
        let open = match class.purpose() {
            Purpose::Volume => self.params.lane_owners_at(epoch),
            Purpose::Lane | Purpose::Meter => self.params.data_lanes_at(epoch),
        };
        if !open {
            return Err(RegistryError::BadTicket("nothing takes this ticket yet"));
        }
        if self.blind.ledger.contains(name) {
            return Err(RegistryError::BadTicket("the owner stands"));
        }
        self.check_spend(season, class, name)
    }

    /// An owner named `name` opens with a ticket. No account is looked at.
    ///
    /// # Errors
    ///
    /// What [`Self::check_open`] refuses.
    pub fn open_owner(
        &mut self,
        name: [u8; 32],
        class: Ticket,
        season: u16,
        epoch: u64,
    ) -> Result<(), RegistryError> {
        self.check_open(&name, class, season, epoch)?;
        let mut atoms = self.spend(season, class, name)?;
        if class.purpose() == Purpose::Lane {
            // A lane costs its place, and nobody is paid for it.
            self.pay_pool(atoms);
            atoms = 0;
        }
        let ends = epoch.saturating_add(self.params.epochs_for(LEDGER_SECS));
        let row = Opened {
            class,
            atoms,
            relay: None,
            steps: 0,
            ends,
            object: None,
        };
        self.blind.ledger.insert(name, row);
        self.blind.due.0.entry(ends).or_default().insert(name);
        self.blind.wait(class, true);
        Ok(())
    }

    /// The meter `name` pays `relay` from now on.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadTicket`] for an owner that is not an unbound
    /// meter.
    pub fn bind_meter(&mut self, name: &[u8; 32], relay: Address) -> Result<(), RegistryError> {
        let mut row = *self
            .opened(name)
            .filter(|r| r.class.purpose() == Purpose::Meter && r.relay.is_none())
            .ok_or(RegistryError::BadTicket("no such meter waits"))?;
        row.relay = Some(relay);
        self.blind.ledger.insert(*name, row);
        Ok(())
    }

    /// The meter `name` has reached key `at`: every step up to it is paid,
    /// 95 of a hundred atoms to its relay and the rest to the pool, so
    /// carrying for oneself loses money.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadTicket`] for a meter that is not bound, or a key
    /// that pays nothing new.
    pub fn claim_meter(&mut self, name: &[u8; 32], at: u16) -> Result<u64, RegistryError> {
        let bad = RegistryError::BadTicket("the meter pays nothing for this key");
        let mut row = *self.opened(name).ok_or_else(|| bad.clone())?;
        // Key 1 named the relay.
        let steps = at.saturating_sub(1).min(METER_STEPS);
        let (Some(relay), Some(new)) = (row.relay, steps.checked_sub(row.steps).filter(|n| *n > 0))
        else {
            return Err(bad);
        };
        let left = u64::from(METER_STEPS - row.steps);
        let owed = u64::try_from(u128::from(row.atoms) * u128::from(new) / u128::from(left))
            .unwrap_or(row.atoms);
        let paid = u64::try_from(u128::from(owed) * u128::from(RELAY_PERCENT) / 100).unwrap_or(0);
        row.atoms = row.atoms.saturating_sub(owed);
        row.steps = steps;
        self.blind.ledger.insert(*name, row);
        self.give_back(relay, paid);
        self.pay_pool(owed.saturating_sub(paid));
        Ok(paid)
    }

    // ---- sealed volumes ----------------------------------------------------

    /// The record of a sealed volume: the class gives everything but the
    /// commitments, so two records of a class differ in random fields alone.
    fn volume_record(&self, size: Size, v: &VolumeRecord) -> Result<ObjectRecord, RegistryError> {
        let bad = RegistryError::BadRecord("not the layout of a sealed volume");
        let profile = crate::bud::limits::Profile::P0;
        let object_len = size.object_len() as u64;
        let seg = Segmentation::new(object_len, &profile).ok_or_else(|| bad.clone())?;
        let last = u32::try_from(seg.last_source_symbols()).map_err(|_| bad.clone())?;
        let space = |k: u32| {
            u32::try_from(segment_space(k, Durability::Kale, &self.params.placement))
                .map_err(|_| bad.clone())
        };
        Ok(ObjectRecord {
            content_id: ContentId {
                kind: ContentIdKind::Sealed,
                digest: v.content_id,
                len: 0,
            },
            object_len,
            commitment: v.commitment,
            profile,
            codec: 0,
            symbols_per_segment: space(profile.k_max)?,
            segments_root: v.segments_root,
            reference: super::super::reference::ReferenceFields::default(),
            class: Durability::Kale,
            placement_rule: RULE_2,
            tail_symbols: space(last)?,
        })
    }

    /// Whether a sealed volume may be recorded for `owner`, and under which
    /// key. Everything is asked here, before an NFT exists for it.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadRecord`] for a tag that is taken or zero, or an
    /// owner that has recorded this volume; what a registration refuses.
    pub fn check_sealed_volume(
        &self,
        owner: &Address,
        size: Size,
        v: &VolumeRecord,
        epoch: u64,
    ) -> Result<ObjectKey, RegistryError> {
        self.tickets_open(epoch)?;
        let record = self.volume_record(size, v)?;
        check_record(&record, &self.params, epoch)?;
        self.check_holders()?;
        if v.tag == [0; 32] || v.meta_commitment == [0; 32] || v.content_id == [0; 32] {
            return Err(RegistryError::BadRecord(
                "a sealed volume leaves a field out",
            ));
        }
        if self.catalogs.contains_key(&v.tag) {
            return Err(RegistryError::BadRecord("the tag is taken"));
        }
        // Whoever saw the commitment on its way and wrote it first does not
        // keep its owner out.
        let taken = |key: &ObjectKey| {
            self.objects.contains_key(key)
                || self.replacements.contains_key(key)
                || self.is_taken_down_key(key)
        };
        if !taken(&v.commitment) {
            return Ok(v.commitment);
        }
        let scoped = Self::claimant_scoped_key(&v.commitment, owner);
        if taken(&scoped)
            || self
                .objects
                .get(&v.commitment)
                .is_some_and(|o| o.owner == *owner)
        {
            return Err(RegistryError::BadRecord("the volume is recorded"));
        }
        Ok(scoped)
    }

    /// Record a sealed volume for 90 days on `atoms`, with its tag.
    fn put_sealed_volume(
        &mut self,
        owner: Address,
        size: Size,
        v: &VolumeRecord,
        atoms: u64,
        epoch: u64,
    ) -> Result<ObjectKey, RegistryError> {
        let key = self.check_sealed_volume(&owner, size, v, epoch)?;
        let record = self.volume_record(size, v)?;
        let expires_at = epoch
            .checked_add(self.params.season_epochs())
            .ok_or(RegistryError::LifetimeOverflow)?;
        let endowment = ObjectEndowment::new(self.billed(&record), whole(atoms));
        let custody = self.new_custody(&record, epoch);
        self.tombstones.remove(&key);
        self.insert_object(
            key,
            ObjectEntry {
                record,
                owner,
                references: BTreeSet::new(),
                expires_at,
                custody,
                endowment,
                custody_confirmed: false,
            },
        );
        self.catalogs.insert(
            v.tag,
            CatalogPointer {
                owner,
                object: key,
                epoch,
            },
        );
        self.blind.tags.insert(key, v.tag);
        Ok(key)
    }

    /// What `RegisterSealedVolume` costs an account.
    #[must_use]
    pub fn sealed_volume_fee(&self, size: Size) -> u64 {
        purchase_price(size.ticket(), 1, self.ticket_price())
    }

    /// Whether an account may record a sealed volume: the network must have
    /// room, as for any object.
    ///
    /// # Errors
    ///
    /// What [`Self::check_sealed_volume`] refuses, and
    /// [`RegistryError::CapacityExceeded`].
    pub fn check_paid_volume(
        &self,
        owner: &Address,
        size: Size,
        v: &VolumeRecord,
        epoch: u64,
    ) -> Result<ObjectKey, RegistryError> {
        let key = self.check_sealed_volume(owner, size, v, epoch)?;
        self.check_capacity(&self.volume_record(size, v)?)?;
        Ok(key)
    }

    /// `RegisterSealedVolume`, paid by an account.
    ///
    /// # Errors
    ///
    /// What [`Self::check_sealed_volume`] refuses, and
    /// [`RegistryError::CapacityExceeded`].
    pub fn register_sealed_volume(
        &mut self,
        owner: Address,
        size: Size,
        v: &VolumeRecord,
        epoch: u64,
    ) -> Result<(ObjectKey, u64), RegistryError> {
        self.check_paid_volume(&owner, size, v, epoch)?;
        let fee = self.sealed_volume_fee(size);
        self.put_sealed_volume(owner, size, v, fee, epoch)
            .map(|key| (key, fee))
    }

    /// The size the owner `name` paid for and has not used.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadTicket`] for an owner that recorded its volume,
    /// spent its ticket on a move, or never opened.
    pub fn unused_size(&self, name: &[u8; 32]) -> Result<Size, RegistryError> {
        self.opened(name)
            .filter(|r| r.object.is_none())
            .and_then(|r| Size::of_ticket(r.class))
            .ok_or(RegistryError::BadTicket(
                "the owner has no volume to record",
            ))
    }

    /// The owner `name` records the volume its ticket paid for. The room was
    /// held since the purchase, so a full network does not refuse it.
    ///
    /// # Errors
    ///
    /// What [`Self::unused_size`] and [`Self::check_sealed_volume`] refuse;
    /// the ticket stays.
    pub fn record_volume(
        &mut self,
        name: [u8; 32],
        v: &VolumeRecord,
        epoch: u64,
    ) -> Result<ObjectKey, RegistryError> {
        let size = self.unused_size(&name)?;
        let atoms = self.opened(&name).map_or(0, |r| r.atoms);
        let key = self.put_sealed_volume(name, size, v, atoms, epoch)?;
        if let Some(mut row) = self.opened(&name).copied() {
            if let Some(names) = self.blind.due.0.get_mut(&row.ends) {
                names.remove(&name);
            }
            self.blind.wait(row.class, false);
            row.atoms = 0;
            row.object = Some(key);
            row.ends = u64::MAX;
            self.blind.ledger.insert(name, row);
        }
        Ok(key)
    }

    /// Whether the volume of `name` may take another 90 days from a ticket.
    ///
    /// # Errors
    ///
    /// [`RegistryError::UnknownObject`] for an owner without a live volume,
    /// and what [`Self::check_spend`] refuses.
    pub fn check_volume_renewal(
        &self,
        name: &[u8; 32],
        season: u16,
        names: &[u8; 32],
    ) -> Result<(), RegistryError> {
        let row = self.opened(name).ok_or(RegistryError::UnknownObject)?;
        let key = row.object.ok_or(RegistryError::UnknownObject)?;
        let entry = self.objects.get(&key).ok_or(RegistryError::UnknownObject)?;
        entry
            .expires_at
            .checked_add(self.params.season_epochs())
            .ok_or(RegistryError::LifetimeOverflow)?;
        self.check_spend(season, row.class, names)
    }

    /// Another 90 days for the volume of `name`, paid by a ticket of its
    /// class, whoever holds it. Returns its new end.
    ///
    /// # Errors
    ///
    /// What [`Self::check_volume_renewal`] refuses.
    pub fn renew_volume(
        &mut self,
        name: &[u8; 32],
        season: u16,
        names: [u8; 32],
    ) -> Result<u64, RegistryError> {
        self.check_volume_renewal(name, season, &names)?;
        let row = *self.opened(name).ok_or(RegistryError::UnknownObject)?;
        let key = row.object.ok_or(RegistryError::UnknownObject)?;
        let atoms = self.spend(season, row.class, names)?;
        self.close_stream(&key);
        let obj = self
            .objects
            .get_mut(&key)
            .ok_or(RegistryError::UnknownObject)?;
        obj.endowment.deposit(whole(atoms));
        obj.expires_at = obj.expires_at.saturating_add(self.params.season_epochs());
        let ends = obj.expires_at;
        self.open_stream(&key);
        self.local.expiry.entry(ends).or_default().insert(key);
        if let Some(parity) = self.outer(&key).map(|o| o.object) {
            self.bond_base_lifetime(&parity, ends);
        }
        Ok(ends)
    }

    /// What a dropped object leaves here: its tag is free, and its owner is
    /// forgotten.
    pub(super) fn forget_sealed(&mut self, key: &ObjectKey, owner: &Address) {
        if let Some(tag) = self.blind.tags.remove(key) {
            if self.catalogs.get(&tag).is_some_and(|c| c.object == *key) {
                self.catalogs.remove(&tag);
            }
        }
        if self.opened(owner).is_some_and(|r| r.object == Some(*key)) {
            self.blind.drop_row(owner);
        }
    }

    // ---- sealed NFTs -------------------------------------------------------

    /// `MoveSealedNft`, or the move of a one-time owner: 32 bytes that name
    /// neither the NFT nor who has it now. Each owner moves once, for good.
    /// An owner that only moves gives its ticket to the pool.
    ///
    /// # Errors
    ///
    /// [`RegistryError::BadRecord`] before `sealed_moves` opens, for zero,
    /// or a second move.
    pub fn move_sealed_nft(
        &mut self,
        owner: Address,
        next: [u8; 32],
        epoch: u64,
    ) -> Result<(), RegistryError> {
        self.check_sealed_move(&owner, &next, epoch)?;
        self.blind.moves.insert(owner, next);
        if self.unused_size(&owner).is_ok() {
            let row = self.blind.drop_row(&owner);
            self.pay_pool(row.map_or(0, |r| r.atoms));
        }
        Ok(())
    }

    /// The checks of [`Self::move_sealed_nft`].
    ///
    /// # Errors
    ///
    /// The same.
    pub fn check_sealed_move(
        &self,
        owner: &Address,
        next: &[u8; 32],
        epoch: u64,
    ) -> Result<(), RegistryError> {
        if !self.params.sealed_moves_at(epoch) {
            return Err(RegistryError::BadRecord(
                "sealed NFTs move with sealed_moves",
            ));
        }
        if *next == [0; 32] {
            return Err(RegistryError::BadRecord("a move names the next state"));
        }
        if self.blind.moves.contains(owner) {
            return Err(RegistryError::BadRecord("this owner has moved its NFT"));
        }
        Ok(())
    }

    /// Mark that the sealed NFT `item`, last held by `owner`, stands on the
    /// chain as `nft`: it is neither moved nor issued again.
    ///
    /// # Errors
    ///
    /// What [`Self::check_sealed_move`] refuses.
    pub fn mark_issued(
        &mut self,
        owner: Address,
        item: &[u8; 32],
        nft: &NftId,
        epoch: u64,
    ) -> Result<(), RegistryError> {
        let mark = hash_fields_bytes(&[ISSUED_TAG, item, nft]);
        self.check_sealed_move(&owner, &mark, epoch)?;
        self.blind.moves.insert(owner, mark);
        Ok(())
    }

    // ---- the epoch step ----------------------------------------------------

    /// Turn the season, draw boards, give back what no board answered and
    /// forget what has ended.
    pub(super) fn step_tickets(&mut self, epoch: u64) {
        if !self.params.sealed_tickets_at(epoch) {
            return;
        }
        let season = self.season_at(epoch);
        if self.blind.season != Some(season) {
            self.turn_season(season);
        }
        self.draw_board(season, epoch);
        if self.season_at(epoch.saturating_add(self.params.epochs_for(LEAD_SECS))) > season {
            self.draw_board(season.saturating_add(1), epoch);
        }
        self.close_purchases(epoch);
        while let Some(entry) = self.blind.due.0.first_entry() {
            if *entry.key() > epoch {
                break;
            }
            for name in entry.remove() {
                // The volume it paid for, the bytes nobody carried: void.
                let row = self.blind.drop_row(&name);
                self.pay_pool(row.map_or(0, |r| r.atoms));
            }
        }
    }

    fn turn_season(&mut self, season: u16) {
        let price = self.blind.price.unwrap_or(Price {
            carry_tb: self.params.tickets.carry_tb,
            keep_tb_month: self.params.tickets.keep_tb_month,
        });
        let votes = std::mem::take(&mut self.blind.votes);
        let voted: u128 = votes.values().map(|v| u128::from(v.stake)).sum();
        // Fewer than half of the stake speak for nobody else.
        let heard = voted > 0 && voted * 2 >= u128::from(self.blind.electorate);
        let ask = |of: fn(&Price) -> u64| {
            let asked = votes.values().map(|v| (of(&v.price), v.stake)).collect();
            median(asked)
                .filter(|_| heard)
                .map_or_else(|| of(&price), |to| within_twofold(of(&price), to))
        };
        self.blind.price = Some(Price {
            carry_tb: ask(|p| p.carry_tb),
            keep_tb_month: ask(|p| p.keep_tb_month),
        });
        self.blind.season = Some(season);
        // A ticket is good in its own season and the next.
        let live = self.blind.seasons.split_off(&season.saturating_sub(1));
        let over = std::mem::replace(&mut self.blind.seasons, live);
        let void = over
            .values()
            .flat_map(|s| s.counted.iter())
            .fold(0u64, |all, c| all.saturating_add(c.atoms));
        self.pay_pool(void);
    }

    /// Draw the board of `season`, again if the one drawn left it short of
    /// keys for a day. Nothing was sold under a short board, and a member
    /// that has published keeps no seat it was not drawn for.
    fn draw_board(&mut self, season: u16, epoch: u64) {
        let patience = self.params.epochs_for(SHORT_BOARD_SECS);
        if self.season(season).is_some_and(|s| {
            s.keys.len() >= TICKET_QUORUM as usize || epoch < s.drawn.saturating_add(patience)
        }) {
            return;
        }
        let tag = hash_fields_bytes(&[BOARD_TAG, &season.to_le_bytes()]);
        let Ok(board) = select_members(&self.board_keys, &tag, &self.selection_seed) else {
            return;
        };
        debug_assert_eq!(board.len(), TICKET_BOARD);
        self.blind.seasons.insert(
            season,
            Season {
                board,
                drawn: epoch,
                ..Season::default()
            },
        );
    }

    fn close_purchases(&mut self, epoch: u64) {
        let kept = self.params.epochs_for(ANSWERED_SECS);
        let ended: Vec<[u8; 32]> = self
            .blind
            .purchases
            .iter()
            .filter(|(_, p)| {
                let wait = if p.answered() { kept } else { ANSWER_EPOCHS };
                p.epoch.saturating_add(wait) < epoch
            })
            .map(|(id, _)| *id)
            .collect();
        for id in ended {
            let Some(p) = self.blind.purchases.remove(&id) else {
                continue;
            };
            if p.answered() {
                continue;
            }
            if let Some(c) = self.blind.counted(p.season, p.class) {
                c.pending = c.pending.saturating_sub(p.count());
            }
            self.give_back(p.buyer, p.atoms);
        }
    }
}

/// All of it for the holders: a ticket has no gateway to pay.
const fn whole(atoms: u64) -> FeeSplit {
    FeeSplit {
        total_fee: atoms,
        endowment_share: atoms,
        gateway_share: 0,
    }
}
