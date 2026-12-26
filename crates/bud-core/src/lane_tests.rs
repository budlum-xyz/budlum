use super::*;
use crate::ticket::{lane_price, purchase_price, Price};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn chain(purpose: Purpose, len: u16) -> Chain {
    Chain::new(chain_name(1, purpose, &[7; 16]), &[9; 32], len)
}
fn open(c: &Chain, ticket: Ticket, first: &[u8], height: u64, now: u32) -> Owner {
    Owner::open(
        ticket,
        c.name,
        c.key(0).unwrap(),
        c.digest(0, first).unwrap(),
        height,
        now,
    )
}
/// The owner says `message` with key `at`.
fn say(
    o: &mut Owner,
    c: &Chain,
    at: u16,
    message: &[u8],
    height: u64,
    now: u32,
) -> Result<(), Refusal> {
    o.word(
        at,
        &c.key(at).unwrap(),
        c.digest(at, message).unwrap(),
        height,
        now,
    )
}
fn second(place: u64, bytes: u64, digest: Hash) -> Piece {
    Piece {
        kind: LEAF_CALL_SECOND,
        stream: [4; 16],
        place,
        bytes,
        digest,
    }
}
fn volume() -> VolumeRecord {
    VolumeRecord {
        content_id: [1; 32],
        commitment: [2; 32],
        segments_root: [3; 32],
        meta_commitment: [4; 32],
        tag: [5; 32],
    }
}

#[test]
fn an_hour_is_one_word() {
    let c = chain(Purpose::Lane, LANE_KEYS);
    let mut o = open(&c, Ticket::Lane, &[0; 32], 10, 100);
    for i in 1..=2_159u16 {
        say(
            &mut o,
            &c,
            i,
            &h(&[&i.to_le_bytes()]),
            10 + u64::from(i),
            100 + u32::from(i),
        )
        .unwrap();
    }
    assert_eq!((o.authority.at, o.words), (2_159, 1));
    // the word of an hour opens with the key of the next one and no other
    let (name, k) = (c.name, |i| c.key(i).unwrap());
    let (last, said) = (o.authority.word.unwrap().0, h(&[&2_159u16.to_le_bytes()]));
    assert_eq!(
        last,
        word_digest(&said, &mark(&name, 2_160, &k(2_160), &said))
    );
    assert_eq!((o.ends(), LIFE), (Some(100 + LIFE), 2_160));
}

#[test]
fn nobody_but_the_owner_speaks() {
    let c = chain(Purpose::Lane, LANE_KEYS);
    let mut o = open(&c, Ticket::Lane, &[0; 32], 10, 100);
    let before = o.clone();
    assert_eq!(o.word(1, &[3; 32], [0; 32], 11, 101), Err(Refusal::Key));
    assert_eq!(
        o.word(0, &c.key(0).unwrap(), [0; 32], 11, 101),
        Err(Refusal::Order)
    );
    assert_eq!(say(&mut o, &c, 65, &[], 11, 101), Err(Refusal::Order));
    assert_eq!(
        o.act(1, &c.key(1).unwrap(), &Act::Delete, 11),
        Err(Refusal::Order)
    );
    assert_eq!(o.claim(1, &c.key(1).unwrap()), Err(Refusal::Meter));
    assert_eq!(o, before);
    say(&mut o, &c, 1, &[], 11, 101).unwrap();
    assert_eq!(say(&mut o, &c, 1, &[], 12, 102), Err(Refusal::Order));
    // the network takes four words an hour and then waits for the next hour
    (2..=4).for_each(|i| say(&mut o, &c, i, &[], 12, 101).unwrap());
    assert_eq!(say(&mut o, &c, 5, &[], 12, 101), Err(Refusal::Rate));
    say(&mut o, &c, 5, &[], 13, 102).unwrap();
}

#[test]
fn a_spoiled_word_costs_one_key_and_a_spoiled_act_two() {
    let c = chain(Purpose::Volume, VOLUME_KEYS);
    let (k, reg) = (|i| c.key(i).unwrap(), Act::Register(volume()));
    // a stranger sees key 1 on its way and puts his own digest under it
    let mut o = open(&c, Ticket::S, &[], 10, 100);
    o.word(1, &k(1), [6; 32], 11, 100).unwrap();
    assert_eq!(o.act(2, &k(2), &reg, 12), Err(Refusal::Word));
    say(&mut o, &c, 2, &reg.encode(), 13, 100).unwrap();
    // the act comes first in a block, so his word with the same key is late
    let mut good = o.clone();
    good.act(3, &k(3), &reg, 14).unwrap();
    assert_eq!(good.word(3, &k(3), [6; 32], 15, 100), Err(Refusal::Order));
    // a proposer who turns the order around gains nothing but time
    o.word(3, &k(3), [6; 32], 15, 100).unwrap();
    assert_eq!(o.act(3, &k(3), &reg, 15), Err(Refusal::Order));
    say(&mut o, &c, 4, &reg.encode(), 16, 101).unwrap();
    o.act(5, &k(5), &reg, 17).unwrap();
    assert_eq!(o.record, Some(volume()));
}

#[test]
fn a_key_shown_before_its_word_is_final_belongs_to_whoever_saw_it() {
    // why the client waits: here the owner gave key 2 away while the state
    // was still at key 0, and a stranger speaks in its name
    let c = chain(Purpose::Volume, VOLUME_KEYS);
    let (k, theirs) = (
        |i| c.key(i).unwrap(),
        Act::Register(VolumeRecord {
            tag: [6; 32],
            ..volume()
        }),
    );
    let mut o = open(&c, Ticket::S, &[], 10, 100);
    let said = theirs.encode();
    o.word(
        1,
        &k(1),
        word_digest(&said, &mark(&c.name, 2, &k(2), &said)),
        11,
        100,
    )
    .unwrap();
    assert_eq!(o.act(2, &k(2), &theirs, 10), Err(Refusal::NotFinal));
    assert_eq!(o.act(2, &k(2), &theirs, 11), Ok(()));
    // so key 2 waits until a final block holds place 1, whoever wrote it
    assert_eq!(
        (c.show(1, 0), c.show(2, 0), c.show(2, 1)),
        (c.key(1), None, c.key(2))
    );
}

#[test]
fn a_volume_is_registered_moved_and_deleted_without_a_signature() {
    let c = chain(Purpose::Volume, VOLUME_KEYS);
    let (k, reg) = (|i| c.key(i).unwrap(), Act::Register(volume()));
    let mut o = open(&c, Ticket::S, &reg.encode(), 10, 100);
    assert_eq!(
        o.act(1, &k(1), &Act::Bind([2; 32]), 12),
        Err(Refusal::Order)
    );
    assert_eq!(o.act(1, &k(1), &Act::Delete, 12), Err(Refusal::Order));
    assert_eq!(o.act(1, &k(1), &reg, 9), Err(Refusal::NotFinal));
    let other = Act::Register(VolumeRecord {
        tag: [6; 32],
        ..volume()
    });
    assert_eq!(o.act(1, &k(1), &other, 12), Err(Refusal::Word));
    assert_eq!(o.renew(), Err(Refusal::Order));
    o.act(1, &k(1), &reg, 12).unwrap();
    let first = renewal_id(&c.name, o.periods);
    o.renew().unwrap();
    assert!(o.periods == 2 && renewal_id(&c.name, o.periods) != first && o.ends().is_none());
    for (i, act) in [(2u16, Act::Move([7; 32])), (4, Act::Delete)] {
        say(&mut o, &c, i, &act.encode(), 20, 100).unwrap();
        o.act(i + 1, &k(i + 1), &act, 21).unwrap();
        assert_eq!(o.act(i + 1, &k(i + 1), &act, 21), Err(Refusal::Order));
    }
    assert_eq!((o.record, o.moved, o.closed), (None, Some([7; 32]), true));
    assert_eq!(
        say(&mut o, &c, 6, &reg.encode(), 30, 101),
        Err(Refusal::Order)
    );
}

#[test]
fn an_nft_of_a_volume_moves_once_with_an_owner_of_its_own() {
    let c = chain(Purpose::Volume, 4);
    let (k, next) = (|i| c.key(i).unwrap(), Act::Move([8; 32]));
    let mut o = open(&c, Ticket::S, &next.encode(), 10, 100);
    o.act(1, &k(1), &next, 12).unwrap();
    assert_eq!(
        (o.record, o.moved, o.renew()),
        (None, Some([8; 32]), Err(Refusal::Order))
    );
    say(&mut o, &c, 2, &next.encode(), 20, 100).unwrap();
    assert_eq!(o.act(3, &k(3), &next, 21), Err(Refusal::Order));
    let mut lane = open(&c, Ticket::Lane, &next.encode(), 10, 100);
    assert_eq!(lane.act(1, &k(1), &next, 12), Err(Refusal::Order));
}

#[test]
fn a_meter_is_bound_to_its_relay_and_pays_forward_only() {
    let c = chain(Purpose::Meter, METER_KEYS);
    let (k, bind) = (|i| c.key(i).unwrap(), Act::Bind([2; 32]));
    let mut o = open(&c, Ticket::Carry64M, &bind.encode(), 10, 100);
    assert_eq!(
        o.act(1, &k(1), &Act::Register(volume()), 11),
        Err(Refusal::Order)
    );
    assert_eq!(o.act(1, &k(1), &Act::Bind([3; 32]), 11), Err(Refusal::Word));
    o.act(1, &k(1), &bind, 11).unwrap();
    assert_eq!(o.claim(2, &k(2)), Ok(1 << 20));
    assert_eq!(o.claim(34, &k(34)), Ok(32 << 20));
    assert_eq!(o.claim(34, &k(34)), Err(Refusal::Order));
    assert_eq!(o.claim(66, &[0; 32]), Err(Refusal::Meter));
    assert_eq!(o.claim(40, &k(42)), Err(Refusal::Key));
    // the payer cannot walk the chain past what the relay has earned
    assert_eq!(o.word(60, &k(60), [0; 32], 12, 101), Err(Refusal::Order));
    assert_eq!(o.claim(65, &k(65)), Ok(31 << 20));
    assert_eq!((o.relay, o.authority.at), (Some([2; 32]), METER_KEYS));
}

#[test]
fn messages_have_one_length() {
    let act = |act| Message::Act {
        owner: 6,
        at: 3,
        key: [1; 32],
        act,
    };
    let all = [
        (
            Message::Word {
                owner: 6,
                at: 2,
                key: [1; 32],
                digest: [2; 32],
            },
            75,
        ),
        (
            Message::Open {
                class: 1,
                season: 3,
                nonce: [8; 16],
                anchor: [1; 32],
                digest: [2; 32],
                members: 0x1f,
                ticket: [3; 48],
            },
            133,
        ),
        (act(Act::Register(volume())), 204),
        (act(Act::Move([7; 32])), 76),
        (act(Act::Delete), 44),
        (act(Act::Bind([2; 32])), 76),
        (
            Message::Claim {
                owner: 6,
                at: 9,
                key: [1; 32],
            },
            43,
        ),
        (
            Message::Renew {
                owner: 6,
                season: 4,
                members: 0x1f,
                ticket: [3; 48],
            },
            60,
        ),
    ];
    for (m, len) in all {
        let b = m.encode();
        assert_eq!((b.len(), Message::decode(&b)), (len, Ok(m)));
        assert!(Message::decode(&b[..len - 1]).is_err());
        assert_eq!(
            Message::decode(&[&b[..], &[0]].concat()),
            Err(Refusal::Shape)
        );
    }
    // any bytes are a message or a refusal, and a message has one encoding
    for seed in 0..60_000u64 {
        let r = h(&[&seed.to_le_bytes()]);
        let mut b: Vec<u8> = r
            .iter()
            .cycle()
            .take(seed as usize % 210)
            .copied()
            .collect();
        if let Some(x) = b.first_mut() {
            *x = r[31] % 7
        }
        if b.len() > 43 {
            b[43] = r[30] % 6
        }
        if let Ok(m) = Message::decode(&b) {
            assert_eq!(m.encode(), b)
        }
    }
}

#[test]
fn every_leaf_of_every_small_list_proves_itself_and_no_other() {
    let mut roots = std::collections::HashSet::new();
    for n in 0..=70u64 {
        let all: Vec<Hash> = (0..n).map(|i| second(i, 120, [1; 32]).leaf()).collect();
        let mut t = Tree::default();
        all.iter().for_each(|l| t.push(*l));
        let root = t.root(&[8; 32]);
        assert!(roots.insert(root) && roots.insert(t.root(&[9; 32])));
        assert!(Proof::of(&all, n).is_none());
        for i in 0..n {
            let p = Proof::of(&all, i).unwrap();
            let leaf = &all[i as usize];
            assert_eq!(p.root(&[8; 32], leaf), Ok(root));
            assert_ne!(p.root(&[8; 32], &[0; 32]), Ok(root));
            for (place, leaves) in [
                ((i + 1) % n, n),
                (i, n + 1),
                (i, n - 1),
                (i + n, n),
                (i, u64::MAX),
            ] {
                assert!(
                    (place, leaves) == (i, n)
                        || Proof {
                            place,
                            leaves,
                            ..p.clone()
                        }
                        .root(&[8; 32], leaf)
                            != Ok(root)
                );
            }
            let mut q = p.clone();
            q.hashes.push([0; 32]);
            assert_eq!(q.root(&[8; 32], leaf), Err(Refusal::Proof));
        }
    }
}

/// An hour of a call, sent by one of 1 000 devices of a shared lane, in one
/// of 700 messages of one of 600 blocks of one of 5 000 hours.
fn receipt() -> (Hash, Receipt) {
    let lane = chain(Purpose::Lane, LANE_KEYS);
    let list =
        |tag: &[u8], n: u64| -> Vec<Hash> { (0..n).map(|i| h(&[tag, &i.to_le_bytes()])).collect() };
    let root = |all: &[Hash], under: &Hash| {
        let mut t = Tree::default();
        all.iter().for_each(|l| t.push(*l));
        t.root(under)
    };
    let secret = h(&[b"secret"]);
    let piece = |i: u64| second(i, 9_250, h(&[b"second", &i.to_le_bytes()]));
    let mut pieces: Vec<Hash> = (0..3_600).map(|i| piece(i).leaf()).collect();
    pad(&mut pieces, &secret);
    let mut devices = list(b"device", 1_000);
    devices[417] = root(&pieces, &under(&secret));
    let said = root(&devices, &lane.name);
    let word = Message::Word {
        owner: 5,
        at: 9,
        key: lane.key(9).unwrap(),
        digest: lane.digest(9, &said).unwrap(),
    };
    let mut messages = list(b"message", 700);
    messages[33] = word.leaf();
    let (height, block) = (1_234_567, h(&[b"block"]));
    let mut blocks = list(b"block", 600);
    blocks[367] = block_leaf(height, &block, &root(&messages, &MESSAGES));
    let mut hours = list(b"hour", 5_000);
    hours[2_057] = root(&blocks, &hour_name(1, 2_057));
    let r = Receipt {
        piece: piece(3_599),
        under: under(&secret),
        in_device: Proof::of(&pieces, 3_599).unwrap(),
        in_lane: Proof::of(&devices, 417).map(|p| (lane.name, p)),
        word,
        mark: lane.mark(9, &said).unwrap(),
        in_block: Proof::of(&messages, 33).unwrap(),
        height,
        block,
        in_hour: Proof::of(&blocks, 367).unwrap(),
        in_network: Proof::of(&hours, 2_057).unwrap(),
    };
    (root(&hours, &hours_name(1)), r)
}

#[test]
fn one_root_proves_a_second_of_a_call() {
    let (root, r) = receipt();
    assert_eq!(r.verify(1, &root), Ok(2_057));
    assert!(r.verify(2, &root).is_err() && r.verify(1, &[0; 32]).is_err());
    let spoil: [fn(&mut Receipt); 13] = [
        |r| r.piece.digest[0] ^= 1,
        |r| r.piece.bytes += 1,
        |r| r.under[0] ^= 1,
        |r| r.in_device.hashes[3][0] ^= 1,
        |r| r.in_lane = None,
        |r| r.in_lane.as_mut().unwrap().0[0] ^= 1,
        |r| r.mark[0] ^= 1,
        |r| r.in_block.place ^= 1,
        |r| r.height += 1,
        |r| r.block[0] ^= 1,
        |r| r.in_hour.hashes[0][0] ^= 1,
        |r| r.in_network.place += 1,
        |r| {
            r.word = Message::Claim {
                owner: 5,
                at: 9,
                key: [0; 32],
            }
        },
    ];
    for f in spoil {
        let mut bad = r.clone();
        f(&mut bad);
        assert!(bad.verify(1, &root).is_err());
    }
    // the receipt says when; who said it shows once key 10 is out
    let (lane, p) = r.in_lane.clone().unwrap();
    let said = p
        .root(&lane, &r.in_device.root(&r.under, &r.piece.leaf()).unwrap())
        .unwrap();
    assert_eq!(
        r.mark,
        mark(
            &lane,
            10,
            &chain(Purpose::Lane, LANE_KEYS).key(10).unwrap(),
            &said
        )
    );
}

#[test]
fn a_receipt_is_one_qr_code() {
    let (_, r) = receipt();
    let b = r.encode();
    assert_eq!(b.len(), 2_538);
    assert!(b.len() <= 2_953, "version 40-L holds 2 953 bytes");
    assert_eq!(Receipt::decode(&b), Ok(r.clone()));
    let own = Receipt { in_lane: None, ..r };
    assert_eq!(Receipt::decode(&own.encode()), Ok(own));
    (0..b.len()).for_each(|n| assert!(Receipt::decode(&b[..n]).is_err()));
    assert_eq!(
        Receipt::decode(&[&b[..], &[0]].concat()),
        Err(Refusal::Shape)
    );
    // any change is refused or is another receipt with one encoding
    for i in 0..b.len() {
        let mut c = b.clone();
        c[i] ^= 1 << (i % 8);
        if let Ok(other) = Receipt::decode(&c) {
            assert_eq!(other.encode(), c)
        }
    }
}

#[test]
fn a_padded_hour_shows_only_its_size_class() {
    let secret = [8; 32];
    for (n, full) in [
        (0usize, 1usize),
        (1, 1),
        (3, 4),
        (3_600, 4_096),
        (4_096, 4_096),
        (4_097, 8_192),
    ] {
        let mut all = vec![[1; 32]; n];
        pad(&mut all, &secret);
        assert_eq!(all.len(), full);
        assert_eq!(
            Proof::of(&all, 0).unwrap().hashes.len(),
            full.ilog2() as usize
        );
        // what a receipt shows does not make the filling leaves again
        let mut guess = vec![[1; 32]; n];
        pad(&mut guess, &under(&secret));
        assert!(guess[n..].iter().zip(&all[n..]).all(|(g, a)| g != a));
    }
}

#[test]
fn a_ticket_costs_its_bytes_and_nothing_for_being_sent() {
    // a million atoms to the dollar: 0.25 dollars to carry, 1.25 to keep a month
    let price = Price {
        carry_tb: 250_000,
        keep_tb_month: 1_250_000,
    };
    let p = |t, n| purchase_price(t, n, price);
    assert_eq!(
        [
            p(Ticket::Carry64M, 1),
            p(Ticket::Carry4G, 1),
            p(Ticket::Carry256G, 1),
            p(Ticket::Lane, 1)
        ],
        [17, 1_074, 68_720, 1_074]
    );
    assert_eq!(
        [
            p(Ticket::S, 16),
            p(Ticket::M, 16),
            p(Ticket::L, 16),
            p(Ticket::Xl, 16)
        ],
        [12, 90, 716, 45_787]
    );
    assert!((1..=8).all(|c| Ticket::decode(c).unwrap().class() == c));
    assert_eq!(
        [Ticket::decode(0), Ticket::decode(9)],
        [Err(crate::ticket::TicketError::Shape); 2]
    );
    let l = |taken| lane_price(taken, 1_000, price);
    assert_eq!(
        [l(0), l(99), l(100), l(500), l(999), l(1_000)],
        [
            Some(1_074),
            Some(1_074),
            Some(2_148),
            Some(34_368),
            Some(549_888),
            None
        ]
    );
    let most = Price {
        carry_tb: u64::MAX,
        keep_tb_month: u64::MAX,
    };
    assert_eq!(
        [
            purchase_price(Ticket::Carry256G, 64, most),
            lane_price(999, 1_000, most).unwrap()
        ],
        [u64::MAX; 2]
    );
}

#[test]
fn the_lane_vectors_are_byte_for_byte_those_of_the_second_implementation() {
    let (lane, vol, met) = (
        chain(Purpose::Lane, LANE_KEYS),
        chain(Purpose::Volume, VOLUME_KEYS),
        chain(Purpose::Meter, METER_KEYS),
    );
    let (root, r) = receipt();
    let reg = Act::Register(volume());
    let opens = Message::Open {
        class: 1,
        season: 3,
        nonce: [7; 16],
        anchor: vol.key(0).unwrap(),
        digest: vol.digest(0, &reg.encode()).unwrap(),
        members: 0x1f,
        ticket: [3; 48],
    };
    let out = [
        (
            "lane name",
            "06ed02251f1d7a3db66dc63ab0d20ee92db0a8d85241479c0e20558f32f0976c",
            lane.name,
        ),
        (
            "lane anchor",
            "79e95a8db409b4d02ba95094baa3aab0a127808bb51397edd4066aaf48f155b4",
            lane.key(0).unwrap(),
        ),
        (
            "lane key 1",
            "6ab48ba51326507ae82e7f486cdc5b2c102d1d51cb462af95c6006d22d815e74",
            lane.key(1).unwrap(),
        ),
        (
            "lane last key",
            "3c42f303fb70ccaa0db10e627a623ad6d8166d83f14899bfb4f6c658bde03020",
            lane.key(LANE_KEYS).unwrap(),
        ),
        (
            "piece",
            "322f4a70fda4220b10d9a255b054cc07949bfa5a66710285ae8c4da6f5dddfbf",
            r.piece.leaf(),
        ),
        (
            "word",
            "9e3a798b7052c048966f07d2934afc909f9d51fb3ab81f95764ec43c7624b69e",
            h(&[&r.word.encode()]),
        ),
        (
            "word leaf",
            "a6f28bda6f16b74a147c78eecfb33da046c1f56160b6292bf3579fffade9dfac",
            r.word.leaf(),
        ),
        (
            "network root",
            "1ceefa827ca4a73cc71da628c6a7b14c540c359cb8bd22a2e19e156b602a8773",
            root,
        ),
        (
            "receipt",
            "8005d230abe0df10da98b2c89aedce38821560ca9de4353b163f50f94ea375a7",
            h(&[&r.encode()]),
        ),
        (
            "owner id",
            "dcbc1d92b1a25c60604201c0302d6b55802cf9011ff00998c8fcc310ce91c1d1",
            owner_id(&vol.name, &vol.key(0).unwrap()),
        ),
        (
            "volume opens",
            "a70d511f84e741a2bbc0b5218c04848f9f7a1d66ada9c82636b5501aa2ddc1c2",
            h(&[&opens.encode()]),
        ),
        (
            "volume registers",
            "906814d23283cef82f32aee0883e5b60ef95c9ccb292fadc9a89c1cd3c2bc134",
            h(&[&Message::Act {
                owner: 6,
                at: 1,
                key: vol.key(1).unwrap(),
                act: reg,
            }
            .encode()]),
        ),
        (
            "meter anchor",
            "cc6fbd3655770946d8c6a0742ef5410f620b53e09bf1ab8ecdcdda137df3c2ef",
            met.key(0).unwrap(),
        ),
        (
            "meter bind",
            "9133cc27d14cc230adddb7a8d59cd49c4fa955b84047e9963daae8de4086bef0",
            met.digest(0, &Act::Bind([2; 32]).encode()).unwrap(),
        ),
        (
            "meter claim",
            "51a6497946dabb39686c96562d23a0b05b72360ace2148146f1de8fe9a68c6a7",
            h(&[&Message::Claim {
                owner: 7,
                at: 65,
                key: met.key(65).unwrap(),
            }
            .encode()]),
        ),
        (
            "volume renews",
            "e03ef00d003fda9b7b2f34103192acc17d12bbf3e9a3616b0a5431e6056500bc",
            h(&[
                &renewal_id(&vol.name, 1),
                &Message::Renew {
                    owner: 6,
                    season: 4,
                    members: 0x1f,
                    ticket: [3; 48],
                }
                .encode(),
            ]),
        ),
    ];
    for (name, expected, got) in out {
        assert_eq!(hex(&got), expected, "{name}");
    }
}
