//! A day of a thousand devices.
//!
//! Three and a half thousand envelopes, twenty-four thousand hours and every
//! meter are checked; it takes minutes, not seconds.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bud_core::lane::{Act, Message, LEAF_ENVELOPE, METER_STEPS};
use bud_core::mailbox::BoxKey;
use bud_core::relayed::LONGEST_ANSWER;
use bud_core::ticket::Ticket;
use bud_end_to_end::{random, Hash, Town, CHAIN, EPOCH};
use bud_home::ways::{Lane, Paying, Route, Ways};
use bud_lane::carry::MAILBOX_TIMES;
use bud_lane::deck::{Deck, For};
use bud_lane::hours::Hours;
use bud_lane::net::{collect, give, owner, place, season, submit, way};
use bud_lane::owners::Owners;
use budlum_core::core::address::Address;
use serde_json::json;
use std::collections::BTreeMap;

const DEVICES: usize = 1_000;
const RELAYS: u8 = 4;
const VALIDATORS: u8 = 7;
const HOURS: u32 = 24;
/// Devices whose tickets one hand bought. A shop, a school, a family: the
/// tickets are blind, so the one who pays knows of no device either.
const TOGETHER: usize = 50;
/// Envelopes one device sends in the day.
const LETTERS: u32 = 3;

struct Shop {
    owners: Owners,
    deck: Deck,
}

struct Device {
    /// Its shop and the owner of its meter there.
    meter: (usize, u64),
    number: u64,
    relay: usize,
    hours: Hours,
    /// What its ticket was worth when it opened.
    atoms: u64,
    steps: u16,
    carried: u64,
    /// The envelopes it left: hour, tag and the letter itself.
    left: Vec<(u32, Hash, Vec<u8>)>,
    /// The height of the relay's word over each hour.
    stood: BTreeMap<u32, u64>,
    receipts: usize,
}

fn piece_digest(envelope: &[u8]) -> Hash {
    bud_core::content_id::ContentId::public(envelope).digest
}

/// Lets a meter speak until it names its relay for good.
fn bind(town: &Town, shops: &mut [Shop], routes: &[Route], all: &[(usize, u64, usize)]) {
    let addresses: Vec<Hash> = routes.iter().map(|r| r.relays[0].address).collect();
    let ways: Vec<Ways<'_>> = routes.iter().map(|r| Ways::new(town, r).unwrap()).collect();
    let mut left: Vec<(usize, u64, usize)> = all.to_vec();
    for _ in 0..40 {
        let mut said: Vec<Vec<Message>> = vec![Vec::new(); ways.len()];
        left.retain(|&(shop, n, relay)| {
            let owners = &mut shops[shop].owners;
            let mut net = Lane(&ways[relay]);
            let Some(row) = owner(&mut net, &owners.id(n).unwrap()).unwrap() else {
                return true;
            };
            if row.relay.is_some() {
                assert_eq!(row.relay, Some(addresses[relay]));
                // The relay says when its name is final too.
                let asked = json!({ "owner": row.seen.number });
                let answer = ways[relay].near("bud_meterOpen", &asked).unwrap();
                return answer["bound"] != true;
            }
            let ours = owners.see(n, &row.seen).unwrap();
            assert!(ours, "nobody spoils a word in this town");
            if let Ok(act) = owners.act(n) {
                said[relay].push(act);
            }
            true
        });
        if left.is_empty() {
            return;
        }
        for (relay, messages) in said.iter().enumerate() {
            // As many as a relay carries for nothing: no meter pays yet.
            for some in messages.chunks(4) {
                let taken = submit(&mut Lane(&ways[relay]), some).unwrap();
                assert!(taken.iter().all(Result::is_ok), "{taken:?}");
            }
        }
        town.blocks(4).unwrap();
    }
    panic!("{} meters never named their relay", left.len());
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_thousand_devices_live_a_day_without_a_transaction() {
    let town = Town::new(VALIDATORS, RELAYS).unwrap();
    let buyer = town.account(0x51).unwrap();
    let whole = town.route();
    let routes: Vec<Route> = whole
        .relays
        .iter()
        .map(|r| Route {
            own: None,
            relays: vec![r.clone()],
        })
        .collect();
    assert_eq!(routes.len(), usize::from(RELAYS));

    // Everybody's tickets, bought blind before the day begins.
    let season = {
        let ways = Ways::new(&town, &whole).unwrap();
        let (season, sells) = season(&mut Lane(&ways)).unwrap().unwrap();
        assert!(sells);
        season
    };
    let mut shops: Vec<Shop> = (0..DEVICES / TOGETHER)
        .map(|_| Shop {
            owners: Owners::new(CHAIN, random(), 0),
            deck: Deck::default(),
        })
        .collect();
    for shop in &mut shops {
        let points = shop
            .deck
            .ask(&mut shop.owners, Ticket::Carry64M, season, TOGETHER)
            .unwrap();
        let order = json!({
            "season": season,
            "class": Ticket::Carry64M.class(),
            "blinded": hex::encode(points),
            "most_atoms": u64::MAX,
        });
        let id = town.buy(&buyer, &order).unwrap();
        shop.deck.bought(id);
    }
    town.blocks(20).unwrap();
    {
        let ways = Ways::new(&town, &whole).unwrap();
        for shop in &mut shops {
            let epoch = town.parts().chain.state.epoch_index;
            let (came, unknown) =
                collect(&mut Lane(&ways), &shop.owners, &mut shop.deck, epoch).unwrap();
            assert_eq!((came, unknown.len()), (TOGETHER, 0));
        }
    }
    town.blocks(2 * EPOCH).unwrap();

    // Every device opens a meter and names its relay.
    let mut meters = Vec::new();
    for at in 0..DEVICES {
        let (shop, relay) = (at / TOGETHER, at % routes.len());
        let epoch = town.parts().chain.state.epoch_index;
        let Shop { owners, deck } = &mut shops[shop];
        let card = deck.draw(Ticket::Carry64M, season, epoch).unwrap();
        let For::Owner(n) = card.names else {
            unreachable!()
        };
        let act = Act::Bind(routes[relay].relays[0].address).encode();
        let open = owners
            .open(n, (card.season, &card.signed().unwrap()), &act)
            .unwrap();
        let ways = Ways::new(&town, &routes[relay]).unwrap();
        let taken = submit(&mut Lane(&ways), &[open]).unwrap();
        assert_eq!(taken, [Ok(())]);
        meters.push((shop, n, relay));
        // The pool holds a few blocks' worth and no more.
        if at % 100 == 99 {
            town.blocks(1).unwrap();
        }
    }
    town.blocks(5).unwrap();
    bind(&town, &mut shops, &routes, &meters);

    let mut devices: Vec<Device> = meters
        .iter()
        .map(|&(shop, n, relay)| {
            let ways = Ways::new(&town, &routes[relay]).unwrap();
            let id = shops[shop].owners.id(n).unwrap();
            let row = owner(&mut Lane(&ways), &id).unwrap().unwrap();
            let asked = json!({ "owner": row.seen.number });
            let answer = ways.near("bud_meterOpen", &asked).unwrap();
            assert_eq!(answer["bound"], true);
            Device {
                meter: (shop, n),
                number: row.seen.number,
                relay,
                hours: Hours::default(),
                atoms: town.parts().chain.state.bud.opened(&id).unwrap().atoms,
                steps: 0,
                carried: 0,
                left: Vec::new(),
                stood: BTreeMap::new(),
                receipts: 0,
            }
        })
        .collect();

    // What the chain knew of accounts before the day.
    let nonces = |town: &Town| {
        let parts = town.parts();
        let who = Address::from(buyer.public_key_bytes());
        (
            parts.chain.state.get_nonce(&who),
            parts.chain.state.accounts.len(),
        )
    };
    let before = nonces(&town);
    let first_block = town.parts().chain.chain.len();

    let first = town.next_hour().unwrap();
    for now in first..first + HOURS + 2 {
        // Post goes out in a few hours of the day.
        for (at, d) in devices.iter_mut().enumerate() {
            let turn = (now - first).wrapping_add(at as u32) % (HOURS / LETTERS);
            if turn != 0 || now >= first + HOURS {
                continue;
            }
            let ways = Ways::new(&town, &routes[d.relay]).unwrap();
            let (shop, n) = d.meter;
            ways.pay_with(Paying {
                owner: n,
                number: d.number,
                ticket: Ticket::Carry64M,
                chain: shops[shop].owners.chain(n).unwrap(),
                steps: d.steps,
                carried: d.carried,
                bound: true,
            });
            let words = format!(
                "device {at} at {now}: {}",
                "a line of a letter. ".repeat(500)
            );
            let key = BoxKey(random());
            let (day, tag) = (0, key.tag(0));
            let envelope = key.seal(day, words.as_bytes()).unwrap();
            let bytes = envelope.len() as u64;
            // Listed first: what is under no leaf does not leave.
            d.hours
                .list(now, LEAF_ENVELOPE, [0; 16], bytes, piece_digest(&envelope))
                .unwrap();
            ways.leave(&tag, &envelope).unwrap();
            let (_, steps, carried) = ways.paid().unwrap();
            assert_eq!(carried, d.carried + bytes * MAILBOX_TIMES);
            (d.steps, d.carried) = (steps, carried);
            // Its reader finds it at a keeper, and nobody else can read it.
            let keeper = ways.keepers(&tag).unwrap().into_iter().next().unwrap();
            let asked = json!({ "tag": hex::encode(tag), "after": "" });
            let came = ways.at(&keeper, "bud_mailboxWait", &asked).unwrap();
            let found = came.to_string().contains(&hex::encode(&envelope));
            assert!(found, "the keeper gives the envelope back");
            // The relay carried that answer too.
            (_, d.steps, d.carried) = ways.paid().unwrap();
            assert_eq!(key.open(day, &envelope).unwrap(), words.as_bytes());
            d.left.push((now, tag, envelope));
        }
        // Everybody's hour is sealed, a silent one too.
        let last = now - 1;
        for d in &mut devices {
            let root = d.hours.close(last);
            let ways = Ways::new(&town, &routes[d.relay]).unwrap();
            give(&mut ways.door(0), last, &root).unwrap();
        }
        town.blocks(60).unwrap();
        for (at, d) in devices.iter_mut().enumerate() {
            let root = d.hours.close(last);
            let ways = Ways::new(&town, &routes[d.relay]).unwrap();
            let place = place(&mut ways.door(0), last, &root).unwrap();
            let place = place.unwrap_or_else(|| panic!("device {at}: no word over {last}"));
            assert!(place.holds(&root));
            d.stood.insert(last, place.height);
            d.hours.said(last, place.into());
        }
        // The words of the hour before stand in a closed hour now.
        for d in &mut devices {
            let Some(before) = last.checked_sub(1) else {
                continue;
            };
            let (Some(height), pieces) = (d.stood.get(&before), d.hours.pieces(before)) else {
                continue;
            };
            if pieces.is_empty() {
                continue;
            }
            let ways = Ways::new(&town, &routes[d.relay]).unwrap();
            let word = d.hours.word(before).unwrap().word;
            let (half, root) = way(&mut Lane(&ways), *height, &word).unwrap();
            for piece in pieces {
                let receipt = d.hours.receipt(before, piece.place, half.clone()).unwrap();
                receipt.verify(CHAIN, &root).unwrap();
                let letter = d.left.iter().find(|(h, ..)| *h == before).unwrap();
                assert_eq!(receipt.piece.digest, piece_digest(&letter.2));
                d.receipts += 1;
            }
        }
        town.next_hour().unwrap();
    }

    // Every piece has its receipt.
    for (at, d) in devices.iter().enumerate() {
        assert_eq!(d.receipts, d.left.len(), "device {at}");
        assert_eq!(d.left.len(), LETTERS as usize, "device {at}");
    }
    // Every meter paid for what it carried and little ahead, and the chain
    // gave its relay exactly that.
    let step = Ticket::Carry64M.bytes() / u64::from(METER_STEPS);
    let parts = town.parts();
    for (at, d) in devices.iter().enumerate() {
        let seat = parts.chain.state.lanes.seat(d.number).unwrap();
        assert_eq!(seat.owner.relay, Some(routes[d.relay].relays[0].address));
        assert_eq!(seat.owner.authority.at, d.steps + 1, "device {at}");
        let paid = u64::from(d.steps) * step;
        assert!(d.steps > 0 && d.carried <= paid + step, "device {at}");
        // A question is paid for as if its answer were the longest one.
        let ahead = step + LONGEST_ANSWER as u64;
        assert!(d.carried + ahead > paid, "device {at}");
        let row = parts.chain.state.bud.opened(&seat.id).unwrap();
        assert_eq!(row.steps, d.steps, "device {at}");
        let left = u64::from(METER_STEPS - d.steps);
        let fair = d.atoms * left / u64::from(METER_STEPS);
        assert!(d.atoms > 0 && row.atoms.abs_diff(fair) <= 2, "device {at}");
    }
    // Nobody's account moved but those of the validators, and no transaction
    // of the day is anybody else's.
    drop(parts);
    assert_eq!(nonces(&town), before);
    let parts = town.parts();
    let validators: Vec<Address> = parts.chain.state.validators.keys().copied().collect();
    for block in parts.chain.chain.iter().skip(first_block) {
        for tx in &block.transactions {
            assert!(validators.contains(&tx.from), "a stranger's transaction");
        }
    }
    let refused: Vec<&String> = parts.refused.iter().take(5).collect();
    assert!(refused.is_empty(), "{refused:?}");
}
