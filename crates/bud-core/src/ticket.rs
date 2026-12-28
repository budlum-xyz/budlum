//! Blind storage tickets: a right to a volume, a lane or carried bytes that
//! was paid for in the open and is spent without saying by whom.
//!
//! A buyer blinds the name of a one-time owner and seven board members sign
//! what they cannot read. Five answers, unblinded and summed, are the
//! ticket: 48 bytes and one byte of members. It names its owner, so nobody
//! who sees it in flight can spend it.
//!
//! The signature is BLS12-381. Its blinding hides the owner from any
//! computer; a forged ticket would need the curve broken, and even then the
//! chain accepts no more tickets than it sold.
//!
//! No clock, no randomness: the caller hands every random byte in.

use crate::hash::hash_fields_bytes as h;
use bls12_381::hash_to_curve::{ExpandMsgXmd, HashToCurve};
use bls12_381::{
    multi_miller_loop, pairing, G1Affine, G1Projective, G2Affine, G2Prepared, G2Projective, Gt,
    Scalar,
};
use std::collections::BTreeMap;

/// A 32-byte digest.
pub type Hash = [u8; 32];

const TICKET_TAG: &[u8] = b"BDLM_BUD_TICKET_V1";
const TICKET_DST: &[u8] = b"BDLM_BUD_TICKET_V1_BLS12381G1_XMD:SHA-256_SSWU_RO_";
const WIDE_TAG: &[u8] = b"BDLM_BUD_TICKET_WIDE_V1";
const SECRET_TAG: &[u8] = b"BDLM_BUD_TICKET_SK_V1";
const BLIND_TAG: &[u8] = b"BDLM_BUD_TICKET_BLIND_V1";
const BATCH_TAG: &[u8] = b"BDLM_BUD_TICKET_BATCH_V1";
const POSSESSION_TAG: &[u8] = b"BDLM_BUD_TICKET_POP_V1";
const POSSESSION_DST: &[u8] = b"BDLM_BUD_TICKET_POP_V1_BLS12381G1_XMD:SHA-256_SSWU_RO_";

/// Members whose signatures make a ticket.
pub const TICKET_QUORUM: u32 = 5;
/// Members of a season's board.
pub const TICKET_BOARD: usize = 7;
/// Kinds of ticket.
pub const TICKET_CLASSES: usize = 8;
/// Tickets one purchase holds.
pub const MAX_PURCHASE: usize = 64;

/// The keys of one class of one season, in the order of the board.
pub type BoardKeys = [G2Affine; TICKET_BOARD];
/// A point a ticket signs, before it is blinded.
pub type Point = G1Projective;

/// Why a ticket step was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TicketError {
    /// An unknown class, a member that is not on the board, too few of them,
    /// or bytes that are not a point of the group.
    #[error("not a ticket")]
    Shape,
    /// The signature is not the board's over this name.
    #[error("the board did not sign this ticket")]
    Signature,
    /// The season or the class has no keys.
    #[error("no board keys for this season and class")]
    NoKeys,
}

/// What a blind ticket buys. A storing ticket keeps a volume of its class
/// for 90 days.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[repr(u8)]
pub enum Ticket {
    /// A volume of 64 scenes.
    S = 1,
    /// A volume of 512 scenes.
    M = 2,
    /// A volume of 4 096 scenes, one whole segment.
    L = 3,
    /// A volume of 262 144 scenes, 64 whole segments.
    Xl = 4,
    /// 64 MiB carried by a relay.
    Carry64M = 5,
    /// 4 GiB carried by a relay.
    Carry4G = 6,
    /// 256 GiB carried by a relay.
    Carry256G = 7,
    /// A lane for 90 days, from the price of a [`Self::Carry4G`] up.
    Lane = 8,
}

/// What the chain of keys a ticket opens is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Purpose {
    /// It says one word an hour.
    Lane = 1,
    /// It owns a volume, or an NFT that leaves one.
    Volume = 2,
    /// It pays a relay.
    Meter = 3,
}

impl Ticket {
    /// Every class, in order.
    pub const ALL: [Self; TICKET_CLASSES] = [
        Self::S,
        Self::M,
        Self::L,
        Self::Xl,
        Self::Carry64M,
        Self::Carry4G,
        Self::Carry256G,
        Self::Lane,
    ];

    /// The class with this number.
    ///
    /// # Errors
    ///
    /// [`TicketError::Shape`] for any other number.
    pub const fn decode(class: u8) -> Result<Self, TicketError> {
        Ok(match class {
            1 => Self::S,
            2 => Self::M,
            3 => Self::L,
            4 => Self::Xl,
            5 => Self::Carry64M,
            6 => Self::Carry4G,
            7 => Self::Carry256G,
            8 => Self::Lane,
            _ => return Err(TicketError::Shape),
        })
    }

    /// Its number.
    #[must_use]
    pub const fn class(self) -> u8 {
        self as u8
    }

    /// Its place among the classes, from 0.
    #[must_use]
    pub const fn place(self) -> usize {
        self as usize - 1
    }

    /// The bytes the price is counted on.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        match self {
            Self::S => 64 * 2_911,
            Self::M => 512 * 2_911,
            Self::L => 4_096 * 2_911,
            Self::Xl => 262_144 * 2_911,
            Self::Carry64M => 64 << 20,
            Self::Carry4G | Self::Lane => 4 << 30,
            Self::Carry256G => 256 << 30,
        }
    }

    /// What the chain it opens is for.
    #[must_use]
    pub const fn purpose(self) -> Purpose {
        match self {
            Self::Lane => Purpose::Lane,
            Self::S | Self::M | Self::L | Self::Xl => Purpose::Volume,
            Self::Carry64M | Self::Carry4G | Self::Carry256G => Purpose::Meter,
        }
    }
}

/// What a terabyte (10^12 bytes) costs, in atoms: to be carried once, and to
/// be kept for a month. There is no other price.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Price {
    /// To be carried once.
    pub carry_tb: u64,
    /// To be kept for a month.
    pub keep_tb_month: u64,
}

/// The price of `count` tickets, rounded up once for the whole purchase; one
/// purchase holds at most [`MAX_PURCHASE`].
#[must_use]
pub const fn purchase_price(ticket: Ticket, count: u8, price: Price) -> u64 {
    let atoms = match ticket.purpose() {
        Purpose::Volume => 3 * price.keep_tb_month as u128,
        Purpose::Lane | Purpose::Meter => price.carry_tb as u128,
    };
    let all = (ticket.bytes() as u128 * count as u128 * atoms).div_ceil(1_000_000_000_000);
    if all > u64::MAX as u128 {
        u64::MAX
    } else {
        all as u64
    }
}

/// The price of one lane: it doubles with every tenth of the network's lanes
/// that is taken, and `None` when all are. A sold ticket takes its place
/// until it expires.
#[must_use]
pub const fn lane_price(taken: u64, places: u64, price: Price) -> Option<u64> {
    if taken >= places {
        return None;
    }
    let doublings = taken as u128 * 10 / places as u128;
    Some(purchase_price(Ticket::Lane, 1, price).saturating_mul(1 << doublings))
}

fn scalar(fields: &[&[u8]]) -> Scalar {
    let base = h(fields);
    let mut wide = [0u8; 64];
    let halves = h(&[WIDE_TAG, &base, &[0]])
        .into_iter()
        .chain(h(&[WIDE_TAG, &base, &[1]]));
    wide.iter_mut()
        .zip(halves)
        .for_each(|(to, from)| *to = from);
    Scalar::from_bytes_wide(&wide)
}

fn to_curve(message: &[u8], dst: &[u8]) -> G1Projective {
    <G1Projective as HashToCurve<ExpandMsgXmd<sha2_010::Sha256>>>::hash_to_curve([message], dst)
}

/// The point a ticket signs: chain, season, class and whom it names, the
/// `owner_id` of a chain of keys or the `renewal_id` of a volume.
#[must_use]
pub fn ticket_point(chain_id: u64, season: u16, class: u8, names: &Hash) -> G1Projective {
    let season = u64::from(season).to_le_bytes();
    let message = h(&[
        TICKET_TAG,
        &chain_id.to_le_bytes(),
        &season,
        &[class],
        names,
    ]);
    to_curve(&message, TICKET_DST)
}

/// A board member's key of one season and one class.
#[must_use]
pub fn ticket_secret(board_secret: &Hash, season: u16, class: u8) -> Scalar {
    let season = u64::from(season).to_le_bytes();
    scalar(&[SECRET_TAG, board_secret, &season, &[class]])
}

/// The public key of `secret`.
#[must_use]
pub fn ticket_public(secret: &Scalar) -> G2Affine {
    (G2Projective::generator() * secret).into()
}

fn possession_point(chain_id: u64, season: u16, class: u8, public: &[u8; 96]) -> G1Projective {
    let message = h(&[
        POSSESSION_TAG,
        &chain_id.to_le_bytes(),
        &season.to_le_bytes(),
        &[class],
        public,
    ]);
    to_curve(&message, POSSESSION_DST)
}

/// Shows that whoever publishes a key holds it. Keys are added up, and
/// without this a member could publish a key that cancels the others.
#[must_use]
pub fn prove_possession(chain_id: u64, season: u16, class: u8, secret: &Scalar) -> [u8; 48] {
    let public = ticket_public(secret).to_compressed();
    G1Affine::from(possession_point(chain_id, season, class, &public) * secret).to_compressed()
}

/// The key `public` names, once `proof` shows its holder knows the secret.
///
/// # Errors
///
/// [`TicketError::Shape`] for bytes that are not a key, and
/// [`TicketError::Signature`] for a proof of another one.
pub fn check_possession(
    (chain_id, season, class): (u64, u16, u8),
    public: &[u8; 96],
    proof: &[u8; 48],
) -> Result<G2Affine, TicketError> {
    let key = g2(public)?;
    let proof = g1(proof)?;
    let point = G1Affine::from(possession_point(chain_id, season, class, public));
    if pairing(&proof, &G2Affine::generator()) == pairing(&point, &key) {
        Ok(key)
    } else {
        Err(TicketError::Signature)
    }
}

/// The key `bytes` names: a point of the group that is not its zero.
///
/// # Errors
///
/// [`TicketError::Shape`] for anything else.
pub fn g2(bytes: &[u8; 96]) -> Result<G2Affine, TicketError> {
    Option::<G2Affine>::from(G2Affine::from_compressed(bytes))
        .filter(|p| !bool::from(p.is_identity()))
        .ok_or(TicketError::Shape)
}

/// A point outside the group, or its zero, would leak a member's key.
fn g1(bytes: &[u8; 48]) -> Result<G1Affine, TicketError> {
    Option::<G1Affine>::from(G1Affine::from_compressed(bytes))
        .filter(|p| !bool::from(p.is_identity()))
        .ok_or(TicketError::Shape)
}

/// The id a purchase of `buyer` has when its transaction carries `nonce`.
#[must_use]
pub fn purchase_id(buyer: &Hash, nonce: u64) -> Hash {
    h(&[b"BDLM_BUD_TICKET_PURCHASE_V1", buyer, &nonce.to_le_bytes()])
}

/// The factor a buyer blinds a point with.
#[must_use]
pub fn blind_factor(random: &Hash) -> Scalar {
    scalar(&[BLIND_TAG, random])
}

/// The purchase sends only this point.
#[must_use]
pub fn blind(point: &G1Projective, factor: &Scalar) -> [u8; 48] {
    G1Affine::from(point * factor).to_compressed()
}

/// Whether `blinded` is a point a board may sign.
#[must_use]
pub fn is_blinded(blinded: &[u8; 48]) -> bool {
    g1(blinded).is_ok()
}

/// What a member returns; it cannot tell which owner it signed for.
///
/// # Errors
///
/// [`TicketError::Shape`] for a point it must not sign.
pub fn sign_blinded(secret: &Scalar, blinded: &[u8; 48]) -> Result<[u8; 48], TicketError> {
    Ok(G1Affine::from(g1(blinded)? * secret).to_compressed())
}

/// Checks a member's answers to a purchase at once: every `answers[i]` is
/// `blinded[i]` under `key`. An answer that fails here would only show once
/// the buyer unblinds it, too late to say whose it was.
///
/// # Errors
///
/// [`TicketError::Shape`] for lists of two lengths or a bad point, and
/// [`TicketError::Signature`] for a wrong answer.
pub fn check_answers(
    key: &G2Affine,
    blinded: &[[u8; 48]],
    answers: &[[u8; 48]],
) -> Result<(), TicketError> {
    if blinded.len() != answers.len() || blinded.is_empty() {
        return Err(TicketError::Shape);
    }
    let seed = h(&[
        &key.to_compressed(),
        blinded.as_flattened(),
        answers.as_flattened(),
    ]);
    let by = factors(&seed, blinded.len());
    let asked = blinded.iter().map(g1).collect::<Result<Vec<_>, _>>()?;
    let given = answers.iter().map(g1).collect::<Result<Vec<_>, _>>()?;
    let left = pairing(&sum(&given, &by).into(), &G2Affine::generator());
    if left == pairing(&sum(&asked, &by).into(), key) {
        Ok(())
    } else {
        Err(TicketError::Signature)
    }
}

/// Which members signed, and one 48-byte sum of their signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signed {
    /// One bit a member.
    pub members: u8,
    /// The sum of their signatures.
    pub signature: [u8; 48],
}

/// The ticket out of `answers`, each with its member's place on the board.
///
/// # Errors
///
/// [`TicketError::Shape`] for a member that is not on the board or answers
/// twice, or an answer that is not a point.
pub fn unblind(answers: &[(u8, [u8; 48])], factor: &Scalar) -> Result<Signed, TicketError> {
    let inverse = Option::<Scalar>::from(factor.invert()).ok_or(TicketError::Shape)?;
    let mut members = 0u8;
    let mut all = G1Projective::identity();
    for (member, answer) in answers {
        let bit = 1u8
            .checked_shl(u32::from(*member))
            .ok_or(TicketError::Shape)?;
        if usize::from(*member) >= TICKET_BOARD || members & bit != 0 {
            return Err(TicketError::Shape);
        }
        members |= bit;
        all += g1(answer)?;
    }
    let signature = G1Affine::from(all * inverse).to_compressed();
    Ok(Signed { members, signature })
}

/// A ticket as a block shows it: what it was sold as, whom it names, who
/// signed it, and the signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shown {
    /// The season it was sold in.
    pub season: u16,
    /// What it was sold as.
    pub class: u8,
    /// Whom it names.
    pub names: Hash,
    /// One bit a member.
    pub members: u8,
    /// The sum of their signatures.
    pub signature: [u8; 48],
}

impl Shown {
    fn bytes(&self) -> Vec<u8> {
        let head = [
            self.season.to_le_bytes().as_slice(),
            &[self.class],
            &self.names,
        ]
        .concat();
        [head.as_slice(), &[self.members], &self.signature].concat()
    }

    /// Its digest: two tickets that differ in a byte have two.
    #[must_use]
    pub fn digest(&self) -> Hash {
        h(&[BATCH_TAG, &self.bytes()])
    }
}

/// Factors no sender of a ticket can steer: they come from all of them.
fn factors(seed: &Hash, count: usize) -> Vec<u128> {
    (0..count as u64)
        .map(|i| {
            let f = h(&[BATCH_TAG, seed, &i.to_le_bytes()]);
            f.first_chunk::<16>()
                .map_or(1, |half| u128::from_le_bytes(*half) | 1)
        })
        .collect()
}

/// The sum of `points[i] * by[i]`, by buckets of 8 bits.
fn sum(points: &[G1Affine], by: &[u128]) -> G1Projective {
    let mut total = G1Projective::identity();
    for shift in (0..128u32).step_by(8).rev() {
        for _ in 0..8 {
            total = total.double();
        }
        let mut buckets = vec![G1Projective::identity(); 255];
        for (point, factor) in points.iter().zip(by) {
            let digit = ((factor >> shift) & 255) as usize;
            if let Some(bucket) = digit.checked_sub(1).and_then(|at| buckets.get_mut(at)) {
                *bucket += point;
            }
        }
        let (mut run, mut all) = (G1Projective::identity(), G1Projective::identity());
        for bucket in buckets.iter().rev() {
            run += bucket;
            all += run;
        }
        total += all;
    }
    total
}

/// Tickets of one key: the points they sign and their factors.
type Group = (Vec<G1Projective>, Vec<u128>);

/// Checks every ticket of a block at once: one more pairing than it has
/// different keys, and a few point additions a ticket. `board` gives the
/// keys of a season and a class.
///
/// Every validator gets the same answer, and no two wrong tickets cancel
/// out.
///
/// # Errors
///
/// [`TicketError`] when one of them is not a ticket.
pub fn verify_tickets(
    chain_id: u64,
    tickets: &[Shown],
    board: impl Fn(u16, u8) -> Option<BoardKeys>,
) -> Result<(), TicketError> {
    let all: Vec<Vec<u8>> = tickets.iter().map(Shown::bytes).collect();
    let seed = h(&all.iter().map(Vec::as_slice).collect::<Vec<_>>());
    let factors = factors(&seed, tickets.len());
    let mut signatures = Vec::with_capacity(tickets.len());
    let mut groups: BTreeMap<(u16, u8, u8), Group> = BTreeMap::new();
    for (ticket, factor) in tickets.iter().zip(&factors) {
        if ticket.members >> TICKET_BOARD != 0 || ticket.members.count_ones() < TICKET_QUORUM {
            return Err(TicketError::Shape);
        }
        signatures.push(
            Option::<G1Affine>::from(G1Affine::from_compressed(&ticket.signature))
                .ok_or(TicketError::Shape)?,
        );
        let (points, by) = groups
            .entry((ticket.season, ticket.class, ticket.members))
            .or_default();
        points.push(ticket_point(
            chain_id,
            ticket.season,
            ticket.class,
            &ticket.names,
        ));
        by.push(*factor);
    }
    let mut left = vec![G1Affine::from(-sum(&signatures, &factors))];
    let mut right = vec![G2Prepared::from(G2Affine::generator())];
    for ((season, class, members), (points, by)) in groups {
        let keys = board(season, class).ok_or(TicketError::NoKeys)?;
        let key: G2Projective = keys
            .iter()
            .enumerate()
            .filter(|(place, _)| (members >> place) & 1 == 1)
            .map(|(_, key)| G2Projective::from(key))
            .sum();
        let mut affine = vec![G1Affine::identity(); points.len()];
        G1Projective::batch_normalize(&points, &mut affine);
        left.push(sum(&affine, &by).into());
        right.push(G2Affine::from(key).into());
    }
    let terms: Vec<(&G1Affine, &G2Prepared)> = left.iter().zip(&right).collect();
    if multi_miller_loop(&terms).final_exponentiation() == Gt::identity() {
        Ok(())
    } else {
        Err(TicketError::Signature)
    }
}

/// Which of `tickets` do not pass: a batch that fails is halved until the
/// wrong ones stand alone, so one of them does not throw the others away.
#[must_use]
pub fn wrong_tickets(
    chain_id: u64,
    tickets: &[Shown],
    board: &impl Fn(u16, u8) -> Option<BoardKeys>,
) -> Vec<usize> {
    let mut wrong = Vec::new();
    let mut open = vec![(0usize, tickets)];
    while let Some((from, part)) = open.pop() {
        if verify_tickets(chain_id, part, board).is_ok() {
            continue;
        }
        if part.len() == 1 {
            wrong.push(from);
            continue;
        }
        let (low, high) = part.split_at(part.len() / 2);
        open.push((from + low.len(), high));
        open.push((from, low));
    }
    wrong
}

#[cfg(test)]
#[path = "ticket_tests.rs"]
mod tests;
