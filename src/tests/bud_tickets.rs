//! Blind tickets and what they pay for: sealed volumes, their NFTs, and the
//! bytes a relay carries.

use super::bud_lanes::{act, block, keys, name, network, opening, word, Board, EPOCH};
use crate::bud::lane::{renewal_id, Act, Chain, Hash, LaneSection, Message, VolumeRecord};
use crate::bud::registry::{BudRegistry, RegistryError};
use crate::bud::sealed_volume::{
    birth_proof, item_kind, owner_state, verify_history, BirthProof, Class, Frame, Item, MAX_OWNERS,
};
use crate::bud::ticket::{Price, Shown, Ticket, TICKET_QUORUM};
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::socialfi::NftVisibility;

fn record(n: u64) -> VolumeRecord {
    VolumeRecord {
        content_id: name("content", n),
        commitment: name("commitment", n),
        segments_root: name("segments", n),
        meta_commitment: name("meta", n),
        tag: name("tag", n),
    }
}

/// Opens an owner of `class` in block `height` whose first word is `first`.
pub(super) fn opened(
    state: &mut AccountState,
    board: &mut Board,
    (class, n, len): (Ticket, u64, u16),
    first: &Act,
    height: u64,
) -> (u64, Chain, Hash) {
    let (chain, id) = keys(class, n, len);
    let shown = board.sell(&mut state.bud, class, &[id])[0];
    let open = opening(n, &chain, &shown, &first.encode());
    let (section, _) = block(state, height, vec![open], Vec::new());
    assert_eq!(section.body, [open]);
    let number = state.lanes.number(&id).unwrap();
    (number, chain, id)
}

/// What the registry owes `who`, taken out.
fn owed(r: &mut BudRegistry, who: [u8; 32]) -> u64 {
    let (rows, _) = r.take_payouts();
    rows.into_iter()
        .filter(|(to, _)| *to == who)
        .map(|(_, atoms)| atoms)
        .sum()
}

#[test]
fn one_transaction_registers_mints_binds_and_names_a_volume() {
    let (mut state, mut board) = network();
    let v = record(1);
    let registers = Act::Register(v);
    let accounts = state.accounts.len();
    let (number, chain, id) = opened(&mut state, &mut board, (Ticket::S, 1, 9), &registers, 5);
    let (section, _) = block(
        &mut state,
        9,
        vec![act(number, &chain, 1, registers)],
        Vec::new(),
    );
    assert_eq!(section.body.len(), 1);
    let entry = state.bud.object(&v.commitment).unwrap();
    assert_eq!(entry.owner, id);
    assert_eq!(entry.record.object_len, Class::S.object_len() as u64);
    assert_eq!(state.bud.catalog(&v.tag).unwrap().object, v.commitment);
    let nft = state
        .nft_registry
        .get_nft(state.nft_registry.next_id - 1)
        .unwrap();
    assert_eq!(nft.owner, Address::from(id));
    assert_eq!(nft.visibility, NftVisibility::Sealed);
    assert_eq!(nft.meta_commitment, v.meta_commitment);
    assert_eq!(state.accounts.len(), accounts, "no account was opened");
}

#[test]
fn a_ticketed_registration_opens_no_account() {
    let (mut state, mut board) = network();
    let registers = Act::Register(record(2));
    let before = state.accounts.clone();
    let (number, chain, id) = opened(&mut state, &mut board, (Ticket::M, 2, 9), &registers, 5);
    block(
        &mut state,
        9,
        vec![act(number, &chain, 1, registers)],
        Vec::new(),
    );
    assert_eq!(state.accounts.len(), before.len());
    assert!(state.accounts.keys().eq(before.keys()));
    assert_eq!(state.get_balance(&Address::from(id)), 0);
}

#[test]
fn two_records_of_one_class_differ_only_in_random_fields() {
    let (mut state, _) = network();
    let r = &mut state.bud;
    for n in 1..=2 {
        r.register_sealed_volume(name("payer", n), Class::L, &record(n), EPOCH)
            .unwrap();
    }
    let [a, b] = [1, 2].map(|n| r.object(&record(n).commitment).unwrap().record.clone());
    let mut same = b;
    same.content_id.digest = a.content_id.digest;
    same.commitment = a.commitment;
    same.segments_root = a.segments_root;
    assert_eq!(same, a);
}

#[test]
fn a_ticket_is_spent_only_by_the_owner_it_names() {
    let (mut state, mut board) = network();
    let first = Act::Register(record(3));
    let (mine, my_id) = keys(Ticket::S, 30, 5);
    let (theirs, _) = keys(Ticket::S, 31, 5);
    let shown = board.sell(&mut state.bud, Ticket::S, &[my_id])[0];
    // Whoever saw the ticket on its way opens nothing with it.
    let stolen = opening(31, &theirs, &shown, &first.encode());
    let (section, _) = block(&mut state, 5, vec![stolen], Vec::new());
    assert!(section.body.is_empty());
    let mine = opening(30, &mine, &shown, &first.encode());
    let (section, _) = block(&mut state, 6, vec![stolen, mine], Vec::new());
    assert_eq!(section.body, [mine]);
    // And never twice.
    let (section, _) = block(&mut state, 7, vec![mine], Vec::new());
    assert!(section.body.is_empty());
}

#[test]
fn spent_tickets_never_exceed_sold_ones() {
    let (mut state, mut board) = network();
    let r = &mut state.bud;
    let names: Vec<Hash> = (0..3).map(|n| name("owner id", n)).collect();
    board.sell(r, Ticket::S, &names[..2]);
    let season = r.season_at(EPOCH);
    for n in &names[..2] {
        r.open_owner(*n, Ticket::S, season, EPOCH).unwrap();
    }
    // Even a signature the board never gave could not pass this.
    assert!(matches!(
        r.open_owner(names[2], Ticket::S, season, EPOCH),
        Err(RegistryError::BadTicket(_))
    ));
    let counted = r.season(season).unwrap().counted[Ticket::S.place()];
    assert_eq!((counted.sold, counted.spent, counted.atoms), (2, 2, 0));
}

#[test]
fn a_sold_ticket_is_honoured_on_a_full_network() {
    let (mut state, mut board) = network();
    let registers = Act::Register(record(4));
    let (number, chain, _) = opened(&mut state, &mut board, (Ticket::L, 4, 5), &registers, 5);
    // The network shrinks: four holders, that fill a millionth of a disk.
    let few = BudRegistry::full_directory(4);
    let mut params = *state.bud.params();
    params.placement.capacity_fill_ppm = 1;
    state.bud.set_params(params);
    state.bud.set_directory(few);
    assert!(matches!(
        state.bud.ticket_quote(Ticket::L, 1),
        Err(RegistryError::CapacityExceeded { .. })
    ));
    assert!(state
        .bud
        .check_paid_volume(&[1; 32], Class::L, &record(5), EPOCH)
        .is_err());
    let (section, _) = block(
        &mut state,
        9,
        vec![act(number, &chain, 1, registers)],
        Vec::new(),
    );
    assert_eq!(section.body.len(), 1, "it was sold, so it is kept");
}

#[test]
fn a_short_board_refunds_the_purchase() {
    let (mut state, mut board) = network();
    let r = &mut state.bud;
    let buyer = [0x51; 32];
    let (id, atoms) = board.ask(r, buyer, Ticket::M, &[name("n", 1), name("n", 2)]);
    assert!(atoms > 0);
    board.answer(r, &id, TICKET_QUORUM as usize - 1);
    board.step(r, EPOCH + 2);
    assert!(r.purchase(&id).is_some(), "two epochs are the board's");
    board.step(r, EPOCH + 3);
    assert!(r.purchase(&id).is_none());
    assert_eq!(owed(r, buyer), atoms, "every atom comes back");
    let counted = r.season(r.season_at(EPOCH)).unwrap().counted[Ticket::M.place()];
    assert_eq!((counted.pending, counted.sold), (0, 0));
}

#[test]
fn a_taken_tag_refuses_the_volume_and_keeps_the_ticket() {
    let (mut state, mut board) = network();
    let taken = record(6);
    state
        .bud
        .register_sealed_volume([1; 32], Class::S, &taken, EPOCH)
        .unwrap();
    let clash = VolumeRecord {
        tag: taken.tag,
        ..record(7)
    };
    let (_, _, id) = opened(
        &mut state,
        &mut board,
        (Ticket::S, 7, 9),
        &Act::Register(clash),
        5,
    );
    assert!(state.bud.record_volume(id, &clash, EPOCH).is_err());
    assert_eq!(state.bud.unused_size(&id), Ok(Class::S));
    state.bud.record_volume(id, &record(7), EPOCH).unwrap();
}

#[test]
fn a_taken_tag_keeps_the_ticket() {
    let (mut state, mut board) = network();
    let taken = record(8);
    state
        .bud
        .register_sealed_volume([1; 32], Class::S, &taken, EPOCH)
        .unwrap();
    let clash = Act::Register(VolumeRecord {
        tag: taken.tag,
        ..record(9)
    });
    let (number, chain, id) = opened(&mut state, &mut board, (Ticket::S, 9, 9), &clash, 5);
    let (section, _) = block(
        &mut state,
        9,
        vec![act(number, &chain, 1, clash)],
        Vec::new(),
    );
    assert!(section.body.is_empty());
    // The owner says another word and records the volume under another tag.
    let better = Act::Register(record(9));
    let said = Message::Word {
        owner: number,
        at: 1,
        key: chain.key(1).unwrap(),
        digest: chain.digest(1, &better.encode()).unwrap(),
    };
    block(&mut state, 10, Vec::new(), vec![said]);
    let (section, _) = block(
        &mut state,
        14,
        vec![act(number, &chain, 2, better)],
        Vec::new(),
    );
    assert_eq!(section.body.len(), 1);
    assert_eq!(state.bud.object(&record(9).commitment).unwrap().owner, id);
}

fn renewal(owner: u64, shown: &Shown) -> Message {
    Message::Renew {
        owner,
        season: shown.season,
        members: shown.members,
        ticket: shown.signature,
    }
}

#[test]
fn a_stranger_may_renew_with_a_ticket() {
    let (mut state, mut board) = network();
    let registers = Act::Register(record(10));
    let (number, chain, _) = opened(&mut state, &mut board, (Ticket::S, 10, 9), &registers, 5);
    block(
        &mut state,
        9,
        vec![act(number, &chain, 1, registers)],
        Vec::new(),
    );
    let key = record(10).commitment;
    let ends = state.bud.object(&key).unwrap().expires_at;
    // No key of the owner is needed: its name and its count are public.
    let names = renewal_id(&chain.name, 1);
    let gift = board.sell(&mut state.bud, Ticket::S, &[names])[0];
    let (section, _) = block(&mut state, 10, vec![renewal(number, &gift)], Vec::new());
    assert_eq!(section.body.len(), 1);
    let now = state.bud.object(&key).unwrap().expires_at;
    assert_eq!(now - ends, state.bud.params().season_epochs());
}

#[test]
fn the_same_ticket_never_renews_twice() {
    let (mut state, mut board) = network();
    let registers = Act::Register(record(11));
    let (number, chain, _) = opened(&mut state, &mut board, (Ticket::S, 11, 9), &registers, 5);
    block(
        &mut state,
        9,
        vec![act(number, &chain, 1, registers)],
        Vec::new(),
    );
    let [first, second] = <[Shown; 2]>::try_from(board.sell(
        &mut state.bud,
        Ticket::S,
        &[renewal_id(&chain.name, 1), renewal_id(&chain.name, 2)],
    ))
    .unwrap();
    let (section, _) = block(
        &mut state,
        10,
        vec![renewal(number, &first), renewal(number, &first)],
        Vec::new(),
    );
    assert_eq!(section.body.len(), 1);
    let (section, _) = block(&mut state, 11, vec![renewal(number, &first)], Vec::new());
    assert!(
        section.body.is_empty(),
        "the ticket names the first renewal"
    );
    let (section, _) = block(&mut state, 12, vec![renewal(number, &second)], Vec::new());
    assert_eq!(section.body.len(), 1);
    assert_eq!(state.lanes.seat(number).unwrap().owner.periods, 3);
}

#[test]
fn one_owner_address_registers_one_volume() {
    let (mut state, mut board) = network();
    let registers = Act::Register(record(12));
    let (number, chain, id) = opened(&mut state, &mut board, (Ticket::S, 12, 9), &registers, 5);
    block(
        &mut state,
        9,
        vec![act(number, &chain, 1, registers)],
        Vec::new(),
    );
    assert!(state.bud.record_volume(id, &record(13), EPOCH).is_err());
    let again = Act::Register(record(13));
    let said = Message::Word {
        owner: number,
        at: 2,
        key: chain.key(2).unwrap(),
        digest: chain.digest(2, &again.encode()).unwrap(),
    };
    block(&mut state, 10, Vec::new(), vec![said]);
    let (section, _) = block(
        &mut state,
        14,
        vec![act(number, &chain, 3, again)],
        Vec::new(),
    );
    assert!(section.body.is_empty());
}

// ---------------------------------------------------------------- the meters

/// A meter bound to `relay`: its number, its chain, its name, what it holds.
pub(super) fn meter(
    state: &mut AccountState,
    board: &mut Board,
    n: u64,
    relay: Hash,
) -> (u64, Chain, Hash, u64) {
    let bind = Act::Bind(relay);
    let (number, chain, id) = opened(state, board, (Ticket::Carry4G, n, 65), &bind, 5);
    block(state, 9, vec![act(number, &chain, 1, bind)], Vec::new());
    let atoms = state.bud.opened(&id).unwrap().atoms;
    (number, chain, id, atoms)
}

fn claim(owner: u64, chain: &Chain, at: u16) -> Message {
    Message::Claim {
        owner,
        at,
        key: chain.key(at).unwrap(),
    }
}

#[test]
fn a_late_claim_pays_every_step() {
    let relay = [0x71; 32];
    // One relay claims every hour, one only at the end.
    let run = |claims: &[u16]| {
        let (mut state, mut board) = network();
        let (number, chain, id, atoms) = meter(&mut state, &mut board, 1, relay);
        assert!(atoms > 64);
        for (height, at) in (10..).zip(claims) {
            let (section, _) = block(
                &mut state,
                height,
                vec![claim(number, &chain, *at)],
                Vec::new(),
            );
            assert_eq!(section.body.len(), 1);
        }
        assert_eq!(state.bud.opened(&id).unwrap().atoms, 0);
        (owed(&mut state.bud, relay), atoms)
    };
    let (often, atoms) = run(&[2, 9, 10, 40, 65]);
    // Two claims in one block: the later one pays for both.
    let (late, _) = run(&[65]);
    assert_eq!(late, atoms * 95 / 100);
    assert!(late - often <= 5, "a claim rounds one atom at most");
}

#[test]
fn a_relay_that_carries_for_itself_loses_five_percent() {
    let (mut state, mut board) = network();
    let relay = [0x72; 32];
    let (number, chain, _, atoms) = meter(&mut state, &mut board, 2, relay);
    block(&mut state, 10, vec![claim(number, &chain, 65)], Vec::new());
    let (rows, pool) = state.bud.take_payouts();
    let paid: u64 = rows.iter().filter(|r| *r.0 == relay).map(|r| r.1).sum();
    assert_eq!(paid, atoms * 95 / 100);
    assert_eq!(
        paid + pool,
        atoms,
        "the rest goes to the pool, none is lost"
    );
}

#[test]
fn a_meter_pays_nobody_before_it_is_bound() {
    let (mut state, mut board) = network();
    let bind = Act::Bind([1; 32]);
    let (number, chain, _) = opened(&mut state, &mut board, (Ticket::Carry64M, 3, 65), &bind, 5);
    let (section, _) = block(&mut state, 9, vec![claim(number, &chain, 9)], Vec::new());
    assert!(section.body.is_empty());
}

// ----------------------------------------------------------------- the price

#[test]
fn the_price_moves_at_most_twofold_in_a_season() {
    let (mut state, board) = network();
    let r = &mut state.bud;
    let start = r.ticket_price();
    let season = r.params().season_epochs();
    let ask = |r: &mut BudRegistry, votes: &[(u8, u64, u64)], all: u64| {
        for (voter, carry_tb, stake) in votes {
            let price = Price {
                carry_tb: *carry_tb,
                keep_tb_month: 1,
            };
            r.vote_ticket_price([*voter; 32], price, (*stake, all), r.epoch())
                .unwrap();
        }
    };
    // Every stake wants a hundred times as much: it doubles.
    ask(r, &[(1, start.carry_tb * 100, 10)], 10);
    board.step(r, season);
    assert_eq!(r.ticket_price().carry_tb, start.carry_tb * 2);
    assert_eq!(
        r.blind().price.unwrap().keep_tb_month,
        start.keep_tb_month.div_ceil(2)
    );
    // The median decides, not the loudest.
    let now = r.ticket_price().carry_tb;
    ask(r, &[(1, now + 7, 60), (2, now * 1_000, 40)], 100);
    board.step(r, 2 * season);
    assert_eq!(r.ticket_price().carry_tb, now + 7);
    // Less than half of the stake moves nothing.
    ask(r, &[(1, 1, 49)], 100);
    board.step(r, 3 * season);
    assert_eq!(r.ticket_price().carry_tb, now + 7);
    // Without stake there is no vote.
    let price = r.ticket_price();
    let now = r.epoch();
    assert_eq!(
        r.vote_ticket_price([3; 32], price, (0, 100), now),
        Err(RegistryError::NotAuthorized)
    );
}

// ----------------------------------------------------------- the sealed NFTs

fn item(n: u64, owner: Hash) -> Item {
    Item {
        slot: u16::try_from(n * 37 % 4_096).unwrap(),
        salt: [n as u8; 16],
        kind: item_kind::FILE,
        part: 0,
        parts: 1,
        digest: name("file", n),
        content_len: 1_000 + n,
        owner,
        owner_blind: [n as u8 + 1; 16],
        meta: format!("file {n}").into_bytes(),
        body: vec![n as u8; 50],
    }
}

/// A recorded volume with a sealed NFT of `owner` in it: the volume's NFT,
/// the item and its proof.
fn born(state: &mut AccountState, owner: Hash) -> (u64, Item, BirthProof, VolumeRecord) {
    let items: Vec<Item> = (0..5)
        .map(|n| item(n, if n == 3 { owner } else { name("other", n) }))
        .collect();
    let payload = crate::bud::sealed_volume::encode_items(&items);
    let frame = Frame {
        volume_no: 4,
        blind: name("blind", 1),
        refs: Vec::new(),
        codec: 0,
        raw_len: payload.len() as u64,
        payload,
    };
    let proof = birth_proof(&frame, &items, &items[3]).unwrap();
    let v = VolumeRecord {
        meta_commitment: frame.meta_commitment(&items).unwrap(),
        ..record(77)
    };
    crate::execution::sealed::store_volume(state, name("payer", 1), Class::S, &v).unwrap();
    let nft = state.nft_registry.next_id - 1;
    (nft, items[3].clone(), proof, v)
}

#[test]
fn a_sealed_nft_moves_once_per_address() {
    let (mut state, mut board) = network();
    let next = Act::Move(name("next", 1));
    let (number, chain, id) = opened(&mut state, &mut board, (Ticket::S, 20, 9), &next, 5);
    block(
        &mut state,
        9,
        vec![act(number, &chain, 1, next)],
        Vec::new(),
    );
    assert_eq!(state.bud.sealed_move(&id), Some(&name("next", 1)));
    // The same address says no second thing, by whatever door.
    assert!(state
        .bud
        .move_sealed_nft(id, name("next", 2), EPOCH)
        .is_err());
    // Its ticket paid for the move and keeps no room any more.
    assert!(state.bud.unused_size(&id).is_err());
}

#[test]
fn a_receiver_checks_the_whole_history_offline() {
    let (mut state, _) = network();
    let people: Vec<Hash> = (0..4).map(|n| name("person", n)).collect();
    let (_, item, proof, v) = born(&mut state, people[0]);
    let id = item.id();
    let owners: Vec<(Hash, [u8; 16])> = people
        .iter()
        .enumerate()
        .map(|(n, p)| {
            (
                *p,
                if n == 0 {
                    item.owner_blind
                } else {
                    [n as u8; 16]
                },
            )
        })
        .collect();
    for pair in owners.windows(2) {
        let next = owner_state(&id, &pair[1].0, &pair[1].1);
        state.bud.move_sealed_nft(pair[0].0, next, EPOCH).unwrap();
    }
    // What the receiver needs of the chain is one row an owner.
    let moved = |owner: &Hash| state.bud.sealed_move(owner).copied();
    let check = |owners: &[(Hash, [u8; 16])]| {
        verify_history(&v.meta_commitment, &id, &proof, owners, moved)
    };
    assert_eq!(check(&owners), Ok(people[3]));
    assert!(check(&owners[..3]).is_err(), "that owner gave it on");
    assert!(check(&owners[1..]).is_err(), "it was not born there");
    let mut wrong = owners.clone();
    wrong[2].1[0] ^= 1;
    assert!(check(&wrong).is_err());
    assert!(check(&vec![owners[0]; MAX_OWNERS + 1]).is_err());
}

#[test]
fn a_move_names_no_nft_and_no_receiver() {
    let (owner, receiver) = (name("person", 1), name("person", 2));
    let item = item(3, owner);
    let next = owner_state(&item.id(), &receiver, &[8; 16]);
    let (chain, _) = keys(Ticket::S, 21, 5);
    let sent = act(4, &chain, 1, Act::Move(next)).encode();
    for secret in [item.id(), item.digest, receiver, owner, item.state()] {
        assert!(!sent.windows(32).any(|w| w == secret));
    }
    // Two moves of one NFT to one person have nothing in common.
    assert_ne!(next, owner_state(&item.id(), &receiver, &[9; 16]));
}

#[test]
fn an_issued_nft_carries_the_epoch_of_its_volume() {
    let (mut state, _) = network();
    let owner = Address::from([0x61; 32]);
    let (volume, item, proof, _) = born(&mut state, *owner.as_bytes());
    // Years later its owner puts it on the chain, over an object of theirs.
    state.epoch_index = EPOCH + 40;
    let mine = record(90);
    state
        .bud
        .register_sealed_volume(*owner.as_bytes(), Class::S, &mine, EPOCH)
        .unwrap();
    let id = item.id();
    let owners = [(*owner.as_bytes(), item.owner_blind)];
    let given = (&id, &proof.encode()[..], &owners[..]);
    let nft = crate::execution::sealed::issue(&mut state, &owner, volume, given, &mine.commitment)
        .unwrap();
    let nft = state.nft_registry.get_nft(nft).unwrap();
    assert_eq!(nft.minted_at_epoch, EPOCH);
    assert_eq!(nft.owner, owner);
    assert_eq!(nft.meta_commitment, id);
}

#[test]
fn an_issued_nft_can_be_neither_issued_nor_moved_again() {
    let (mut state, _) = network();
    let owner = Address::from([0x62; 32]);
    let (volume, item, proof, _) = born(&mut state, *owner.as_bytes());
    for n in [91, 92] {
        state
            .bud
            .register_sealed_volume(*owner.as_bytes(), Class::S, &record(n), EPOCH)
            .unwrap();
    }
    let id = item.id();
    let owners = [(*owner.as_bytes(), item.owner_blind)];
    let given = (&id, &proof.encode()[..], &owners[..]);
    let issue = |state: &mut AccountState, n: u64| {
        let object = record(n).commitment;
        crate::execution::sealed::issue(state, &owner, volume, given, &object)
    };
    issue(&mut state, 91).unwrap();
    assert!(issue(&mut state, 92).is_err());
    assert!(state
        .bud
        .move_sealed_nft(*owner.as_bytes(), name("next", 1), EPOCH)
        .is_err());
}

#[test]
fn a_block_of_a_ticket_the_board_did_not_sign_is_refused_whole() {
    let (mut state, mut board) = network();
    let first = Act::Register(record(40)).encode();
    let (one, one_id) = keys(Ticket::S, 40, 3);
    let (two, two_id) = keys(Ticket::S, 41, 3);
    let sold = board.sell(&mut state.bud, Ticket::S, &[one_id, two_id]);
    let good = opening(40, &one, &sold[0], &first);
    let bad = opening(41, &two, &sold[0], &first);
    let mut built = state.clone();
    let (section, roots) = block(&mut built, 5, vec![good, bad], Vec::new());
    assert_eq!(section.body, [good], "a producer leaves the false one out");
    let both = LaneSection::new(vec![good, bad], Vec::new());
    assert!(crate::execution::lanes::apply_section(
        &mut state,
        &both,
        &roots,
        &super::bud_lanes::place(5)
    )
    .is_err());
}

/// The testnet's own genesis file, as a node starts with it.
fn testnet_params() -> crate::bud::params::BudParams {
    let genesis: crate::chain::genesis::GenesisConfig =
        serde_json::from_str(include_str!("../../config/testnet-genesis.json")).unwrap();
    genesis.bud_params()
}

#[test]
fn sealed_volumes_is_open_on_testnet() {
    let params = testnet_params();
    assert!(params.sealed_tickets_at(0) && params.sealed_moves_at(0));
    // A ticket bought in the open, a volume of an owner without an account,
    // and its NFT moved by one hash.
    let (mut state, mut board) = network();
    state.bud.set_params(params);
    let registers = Act::Register(record(31));
    let (number, chain, id) = opened(&mut state, &mut board, (Ticket::S, 31, 9), &registers, 5);
    let acts = vec![act(number, &chain, 1, registers)];
    let (section, _) = block(&mut state, 9, acts, Vec::new());
    assert_eq!(section.body.len(), 1);
    assert_eq!(state.bud.object(&record(31).commitment).unwrap().owner, id);
}

#[test]
fn data_lanes_is_open_on_testnet() {
    let params = testnet_params();
    assert!(params.data_lanes_at(0) && params.lane_owners_at(0));
    let (mut state, mut board) = network();
    state.bud.set_params(params);
    let (chain, id) = keys(Ticket::Lane, 32, 9);
    let shown = board.sell(&mut state.bud, Ticket::Lane, &[id])[0];
    let open = opening(32, &chain, &shown, b"the first hour");
    block(&mut state, 5, vec![open], Vec::new());
    let number = state.lanes.number(&id).unwrap();
    let said = word(number, &chain, 1, b"the second hour");
    let (section, roots) = block(&mut state, 9, Vec::new(), vec![said]);
    assert_eq!(section.words, Some(vec![said]));
    assert!(section.matches(&roots));
}

#[test]
fn relayed_questions_is_open_on_testnet() {
    use crate::bud::relayed::METHODS;
    let served: Vec<&str> = crate::bud::rpc::BUD_RPC_METHODS
        .iter()
        .chain(crate::bud::lane::rpc::LANE_METHODS)
        .copied()
        .collect();
    // What a person asks through a relay is what the door of every node
    // answers, and four things only the node behind the relay does.
    for method in METHODS {
        let by_the_node = [
            "bud_storagePutSymbols",
            "bud_mailboxWait",
            "bud_boardRelease",
            "bud_reportContent",
        ];
        let alone = ["bud_publicDigestPrefix", "bud_sealedMove"];
        assert!(
            served.contains(method) || by_the_node.contains(method) || alone.contains(method),
            "{method} is answered by nobody"
        );
    }
}
