//! What a relay is owed.
//!
//! A meter has 64 steps, and the key of each opens the one before it, so the
//! newest key is worth every step up to it. A relay carries one step ahead
//! of the keys it holds and no further; before the meter names it in a
//! final block it lends one mebibyte. Once an hour it sends its newest keys
//! to the chain. A claim that is lost is made again with the next, for all
//! of it: the ledger is written to disk before a byte is carried on it.

use crate::Hash;
use bud_core::lane::{Message, Owner, Refusal, METER_STEPS};
use bud_core::ticket::Purpose;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// What is carried on trust before the meter names the relay.
pub const CREDIT_BYTES: u64 = 1 << 20;
/// What an envelope that waits in a mailbox counts: five copies for thirty
/// days.
pub const MAILBOX_TIMES: u64 = 26;

/// Why nothing more is carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CarryError {
    /// The relay does not know the meter.
    #[error("no such meter")]
    Unknown,
    /// The key of the next step is due.
    #[error("the key of the next step is due")]
    Due,
    /// The meter pays another relay or is no meter.
    #[error("the meter does not pay this relay")]
    NotMine,
    /// The key is not one.
    #[error("the meter's key: {0}")]
    Key(#[from] Refusal),
}

#[derive(Clone, Serialize, Deserialize)]
struct Meter {
    /// The chain as this relay has walked it.
    chain: Owner,
    /// Whether the act that names this relay is final.
    bound: bool,
    paid: u64,
    carried: u64,
    /// The newest place the network has taken, and the hour of the last
    /// claim.
    settled: u16,
    asked: Option<u32>,
}

/// The meters one relay carries for.
#[derive(Clone, Serialize, Deserialize)]
pub struct Ledger {
    relay: Hash,
    meters: BTreeMap<u64, Meter>,
}

impl Ledger {
    /// The ledger of the relay with this address.
    #[must_use]
    pub const fn new(relay: Hash) -> Self {
        Self {
            relay,
            meters: BTreeMap::new(),
        }
    }

    /// Takes meter `number` in, or what the network says of it now. `bound`:
    /// the act that names its relay is in a final block.
    ///
    /// # Errors
    ///
    /// [`CarryError::NotMine`] for a chain that pays somebody else.
    pub fn open(&mut self, number: u64, chain: &Owner, bound: bool) -> Result<(), CarryError> {
        let another = chain.relay.is_some_and(|relay| relay != self.relay);
        if chain.ticket.purpose() != Purpose::Meter || another || (bound && chain.relay.is_none()) {
            return Err(CarryError::NotMine);
        }
        if let Some(meter) = self.meters.get_mut(&number) {
            if !meter.bound {
                meter.chain = chain.clone();
                meter.bound = bound;
            }
            meter.settled = meter.settled.max(chain.authority.at);
            return Ok(());
        }
        self.meters.insert(
            number,
            Meter {
                chain: chain.clone(),
                bound,
                paid: 0,
                carried: 0,
                settled: chain.authority.at,
                asked: None,
            },
        );
        Ok(())
    }

    /// Counts `bytes` before they are carried.
    ///
    /// # Errors
    ///
    /// [`CarryError::Due`] when they would go more than a step past what is
    /// paid; nothing is counted then.
    pub fn carry(&mut self, number: u64, bytes: u64) -> Result<(), CarryError> {
        let meter = self.meters.get_mut(&number).ok_or(CarryError::Unknown)?;
        let ahead = if meter.bound {
            meter.chain.ticket.bytes() / u64::from(METER_STEPS)
        } else {
            CREDIT_BYTES
        };
        let after = meter.carried.saturating_add(bytes);
        if after > meter.paid.saturating_add(ahead) {
            return Err(CarryError::Due);
        }
        meter.carried = after;
        Ok(())
    }

    /// Takes the key of a step. Returns the bytes paid so far.
    ///
    /// # Errors
    ///
    /// [`CarryError::Key`] for a key that is not newer or not the meter's.
    pub fn pay(&mut self, number: u64, at: u16, key: &Hash) -> Result<u64, CarryError> {
        let meter = self.meters.get_mut(&number).ok_or(CarryError::Unknown)?;
        if !meter.bound {
            return Err(CarryError::NotMine);
        }
        let added = meter.chain.claim(at, key)?;
        meter.paid = meter.paid.saturating_add(added);
        Ok(meter.paid)
    }

    /// The claims of this hour: the newest key of every meter that owes.
    /// They are asked for again an hour later if no block has taken them.
    pub fn claims(&mut self, hour: u32) -> Vec<Message> {
        let mut out = Vec::new();
        for (number, meter) in &mut self.meters {
            let newest = &meter.chain.authority;
            if newest.at <= meter.settled || meter.asked == Some(hour) {
                continue;
            }
            meter.asked = Some(hour);
            out.push(Message::Claim {
                owner: *number,
                at: newest.at,
                key: newest.key,
            });
        }
        out
    }

    /// The network has taken the key at `at`.
    pub fn settled(&mut self, number: u64, at: u16) {
        if let Some(meter) = self.meters.get_mut(&number) {
            meter.settled = meter.settled.max(at);
        }
    }

    /// Forgets the meters that ended before `hour` or owe nothing more.
    pub fn sweep(&mut self, hour: u32) {
        self.meters.retain(|_, meter| {
            let over = meter.chain.ends().is_some_and(|ends| ends <= hour);
            let full = meter.settled > METER_STEPS;
            !over && !full
        });
    }

    /// The meters it carries for.
    pub fn meters(&self) -> impl Iterator<Item = u64> + '_ {
        self.meters.keys().copied()
    }

    /// Bytes a meter has carried and bytes it has paid.
    #[must_use]
    pub fn account(&self, number: u64) -> Option<(u64, u64)> {
        self.meters.get(&number).map(|m| (m.carried, m.paid))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::owners::{Owners, Seen};
    use bud_core::lane::{chain_name, Act};
    use bud_core::ticket::{Signed, Ticket};

    const RELAY: Hash = [6; 32];

    /// A meter as the chain holds it, before and after it names the relay.
    fn meter() -> (Owners, u64, Owner, Owner) {
        let mut owners = Owners::new(9, [1; 32], 0);
        let n = owners.draw(Ticket::Carry64M);
        let bind = Act::Bind(RELAY);
        let signed = Signed {
            members: 31,
            signature: [0; 48],
        };
        let Message::Open {
            nonce,
            anchor,
            digest,
            ..
        } = owners.open(n, (0, &signed), &bind.encode()).unwrap()
        else {
            unreachable!()
        };
        let name = chain_name(9, Purpose::Meter, &nonce);
        let open = Owner::open(Ticket::Carry64M, name, anchor, digest, 1, 0);
        let seen = Seen {
            number: 5,
            at: 0,
            word: open.authority.word,
            height: 3,
            final_height: 3,
        };
        owners.see(n, &seen).unwrap();
        let Message::Act { at, key, act, .. } = owners.act(n).unwrap() else {
            unreachable!()
        };
        let mut bound = open.clone();
        bound.act(at, &key, &act, 3).unwrap();
        (owners, n, open, bound)
    }

    #[test]
    fn a_relay_goes_one_step_ahead_and_no_further() {
        let (owners, n, open, bound) = meter();
        let mut ledger = Ledger::new(RELAY);
        assert_eq!(ledger.carry(5, 1), Err(CarryError::Unknown));
        ledger.open(5, &open, false).unwrap();
        ledger.carry(5, CREDIT_BYTES).unwrap();
        assert_eq!(ledger.carry(5, 1), Err(CarryError::Due));
        ledger.open(5, &bound, true).unwrap();
        // A step of the smallest meter is a mebibyte.
        assert_eq!(ledger.carry(5, 1), Err(CarryError::Due));
        let (at, key) = owners.pay(n, 1).unwrap();
        ledger.pay(5, at, &key).unwrap();
        ledger.carry(5, 1 << 20).unwrap();
        assert_eq!(ledger.carry(5, 1), Err(CarryError::Due));
        assert!(matches!(ledger.pay(5, at, &key), Err(CarryError::Key(_))));
        assert_eq!(
            Ledger::new([7; 32]).open(5, &bound, true),
            Err(CarryError::NotMine)
        );
    }

    #[test]
    fn a_lost_claim_is_made_again_for_all_of_it() {
        let (owners, n, _, bound) = meter();
        let mut ledger = Ledger::new(RELAY);
        ledger.open(5, &bound, true).unwrap();
        assert!(ledger.claims(1).is_empty(), "nothing is owed yet");
        let (at, key) = owners.pay(n, 3).unwrap();
        ledger.pay(5, at, &key).unwrap();
        assert_eq!(ledger.claims(1).len(), 1);
        assert!(ledger.claims(1).is_empty(), "one an hour");
        // The relay falls and reads its ledger back.
        let kept = serde_json::to_string(&ledger).unwrap();
        let mut ledger: Ledger = serde_json::from_str(&kept).unwrap();
        let (at, key) = owners.pay(n, 9).unwrap();
        ledger.pay(5, at, &key).unwrap();
        let claims = ledger.claims(2);
        let [Message::Claim { at, key, .. }] = claims[..] else {
            panic!("one claim")
        };
        let mut chain = bound;
        assert_eq!(chain.claim(at, &key).unwrap(), 9 << 20);
        ledger.settled(5, at);
        assert!(ledger.claims(3).is_empty());
        ledger.sweep(90 * 24);
        assert_eq!(ledger.meters().count(), 0);
    }
}
