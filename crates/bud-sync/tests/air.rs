//! Two devices that see each other's screens and nothing else.
#![allow(clippy::unwrap_used, reason = "a test that fails may stop")]

use bud_circle::memory::Lines;
use bud_circle::shelf::Machine;
use bud_core::content_id::ContentId;
use bud_core::lane::{
    block_leaf, chain_name, hour_name, hours_name, under, word_digest, Chain, Message, Piece,
    Proof, Receipt, Tree, LANE_KEYS, LEAF_CALL_SECOND, MESSAGES,
};
use bud_core::qr::matrix::QrMatrix;
use bud_core::qr::optical::png_to_optical_frame;
use bud_core::qr::png::matrix_to_png;
use bud_core::ticket::Purpose;
use bud_sync::air::{AirError, Heard, Offer, Receiver, Sender, Source};

const SESSION: [u8; 5] = *b"night";

/// Lines nobody packs, so that what is played can be counted.
fn lines(seed: u64, n: usize) -> Vec<u8> {
    let mut x = seed | 1;
    let mut out = Vec::new();
    for _ in 0..n {
        for _ in 0..6 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            out.extend(format!("{x:016x}").bytes());
        }
        out.push(b'\n');
    }
    out
}

fn digest(content: &[u8]) -> [u8; 32] {
    ContentId::public(content).digest
}

/// A report whose second version changes one line, offered as the
/// difference to the first.
fn report(symbol: u16) -> (Vec<u8>, Vec<u8>, Sender) {
    let old = lines(3, 400);
    let mut new = old.clone();
    new.splice(970..970, lines(5, 1));
    let film = Lines.write(&new, std::slice::from_ref(&old)).unwrap();
    let source = Source {
        digest: digest(&old),
        film: Lines.write(&old, &[]).unwrap(),
    };
    let name = ("/home/me/report.txt", "text/plain");
    let sender = Sender::new(SESSION, name, digest(&new), film, vec![source], symbol).unwrap();
    (old, new, sender)
}

/// What a camera reads off a screen: a drawn code, looked at as pixels.
fn seen(code: &[u8]) -> Vec<u8> {
    let png = matrix_to_png(&QrMatrix::encode(code).unwrap()).unwrap();
    png_to_optical_frame(&png).unwrap()
}

/// Plays until the receiver is done; `lost` says which frames nobody saw.
/// The answer is the frames shown.
fn play(sender: &mut Sender, receiver: &mut Receiver, lost: impl Fn(u64) -> bool) -> u64 {
    assert_eq!(sender.hear(&receiver.show()), Ok(Heard::Play));
    for n in 0..10_000 {
        let code = sender.show().unwrap().unwrap();
        if !lost(n) && receiver.see(&code, &Lines).unwrap().is_some() {
            assert_eq!(sender.hear(&receiver.show()), Ok(Heard::Done));
            assert_eq!(sender.show(), Ok(None));
            return n + 1;
        }
    }
    panic!("it never ends");
}

#[test]
fn a_receiver_with_the_sources_gets_only_the_difference() {
    let (old, new, mut sender) = report(2_911);
    let offer = sender.show().unwrap().unwrap();
    let mut has = Receiver::new(&offer, |d| (*d == digest(&old)).then(|| old.clone())).unwrap();
    let shown = play(&mut sender, &mut has, |_| false);
    assert_eq!(shown, 1, "a line is one code");
    let came = has.see(&offer, &Lines).unwrap().unwrap();
    assert_eq!((came.name.as_str(), &came.content), ("report.txt", &new));
    assert!(came.sources.is_empty());

    let (_, _, mut sender) = report(2_911);
    let mut bare = Receiver::new(&offer, |_| None).unwrap();
    let shown = play(&mut sender, &mut bare, |_| false);
    assert_eq!(Some(shown), sender.codes());
    assert!(shown > 10, "{shown}");
    let came = bare.see(&offer, &Lines).unwrap().unwrap();
    assert_eq!((&came.content, &came.sources), (&new, &vec![old]));

    // Another content under the right digest is not taken for the source.
    let wrong = Receiver::new(&offer, |_| Some(b"another".to_vec())).unwrap();
    assert_eq!(
        wrong.show(),
        Receiver::new(&offer, |_| None).unwrap().show()
    );
}

#[test]
fn a_lost_frame_costs_one_more_frame_and_nothing_else() {
    let offer = report(900).2.show().unwrap().unwrap();
    let count = |lost: &[u64]| {
        let mut sender = report(900).2;
        let mut receiver = Receiver::new(&offer, |_| None).unwrap();
        let shown = play(&mut sender, &mut receiver, |n| lost.contains(&n));
        (shown, receiver.progress().0)
    };
    let (whole, read) = count(&[]);
    assert_eq!(whole, read);
    for at in [0, whole / 2, whole - 1] {
        assert_eq!(count(&[at]), (whole + 1, read));
    }
    // The receiver never says which were lost, and frames seen twice or of
    // another film do no harm.
    let mut sender = report(900).2;
    let mut receiver = Receiver::new(&offer, |_| None).unwrap();
    sender.hear(&receiver.show()).unwrap();
    let first = sender.show().unwrap().unwrap();
    for _ in 0..3 {
        assert_eq!(receiver.see(&first, &Lines), Ok(None));
    }
    let mut other = first.clone();
    other[13] ^= 1;
    assert_eq!(receiver.see(&other, &Lines), Err(AirError::Frame));
    assert_eq!(receiver.progress().0, 1);
}

#[test]
fn the_camera_line_needs_no_network() {
    // Everything one device learns of the other is read off a picture.
    let (_, new, mut sender) = report(900);
    let offer = seen(&sender.show().unwrap().unwrap());
    let mut receiver = Receiver::new(&offer, |_| None).unwrap();
    sender.hear(&seen(&receiver.show())).unwrap();
    let mut n = 0;
    while let Some(code) = sender.show().unwrap() {
        n += 1;
        // A hand before the lens now and then.
        if n % 5 == 0 {
            continue;
        }
        if receiver.see(&seen(&code), &Lines).unwrap().is_some() {
            sender.hear(&seen(&receiver.show())).unwrap();
        }
    }
    let came = receiver.see(&offer, &Lines).unwrap().unwrap();
    assert_eq!(came.content, new);
    // And the module that does it names no way out of the device.
    let source = include_str!("../src/air.rs");
    for way in ["std::net", "Shelf", "std::fs", "std::process", "http"] {
        assert!(!source.contains(way), "{way}");
    }
}

#[test]
fn an_offer_nobody_could_take_in_is_refused() {
    let (_, _, mut sender) = report(900);
    let code = sender.show().unwrap().unwrap();
    let offer = Offer::decode(&code).unwrap();
    assert_eq!(offer.encode(), code);
    for n in 0..code.len() {
        assert!(Offer::decode(&code[..n]).is_err());
    }
    for film in [0, u64::MAX, 1 << 40] {
        let bad = Offer {
            film,
            ..offer.clone()
        };
        assert_eq!(Offer::decode(&bad.encode()), Err(AirError::TooLarge));
    }
    for name in ["../../.bashrc", "a\nb", "c:\\x"] {
        let bad = Offer {
            name: name.into(),
            ..offer.clone()
        };
        assert_eq!(Offer::decode(&bad.encode()), Err(AirError::Frame));
    }
    assert_eq!(sender.hear(b"BAL1night\xff\0\0\0"), Err(AirError::Frame));
    assert_eq!(sender.hear(b"BAD1other"), Err(AirError::Frame));
}

/// A second of a call sent over a shared lane in a busy network.
fn receipt() -> ([u8; 32], Receipt) {
    let h = |tag: &str, i: u64| digest(format!("{tag} {i}").as_bytes());
    let list = |tag: &str, n: u64| (0..n).map(|i| h(tag, i)).collect::<Vec<_>>();
    let name = chain_name(1, Purpose::Lane, &[7; 16]);
    let lane = Chain::new(name, &h("seed", 0), LANE_KEYS);
    let piece = |i: u64| Piece {
        kind: LEAF_CALL_SECOND,
        stream: [3; 16],
        place: i,
        bytes: 9_250,
        digest: h("second", i),
    };
    let secret = h("secret", 0);
    let mut pieces: Vec<_> = (0..3_600).map(|i| piece(i).leaf()).collect();
    bud_core::lane::pad(&mut pieces, &secret);
    let mut devices = list("device", 1_000);
    devices[417] = Tree::of(&pieces).root(&under(&secret));
    let said = Tree::of(&devices).root(&name);
    let mark = lane.mark(9, &said).unwrap();
    let word = Message::Word {
        owner: 5,
        at: 9,
        key: lane.key(9).unwrap(),
        digest: word_digest(&said, &mark),
    };
    let mut messages = list("message", 700);
    messages[33] = word.leaf();
    let (height, block) = (1_234_567, h("block", 0));
    let mut blocks = list("blocks", 600);
    blocks[367] = block_leaf(height, &block, &Tree::of(&messages).root(&MESSAGES));
    let mut hours = list("hour", 5_000);
    hours[2_057] = Tree::of(&blocks).root(&hour_name(1, 2_057));
    let r = Receipt {
        piece: piece(3_599),
        under: under(&secret),
        in_device: Proof::of(&pieces, 3_599).unwrap(),
        in_lane: Proof::of(&devices, 417).map(|p| (name, p)),
        word,
        mark,
        in_block: Proof::of(&messages, 33).unwrap(),
        height,
        block,
        in_hour: Proof::of(&blocks, 367).unwrap(),
        in_network: Proof::of(&hours, 2_057).unwrap(),
    };
    (Tree::of(&hours).root(&hours_name(1)), r)
}

#[test]
fn a_receipt_prints_as_one_frame_and_reads_back() {
    let (root, r) = receipt();
    let file = r.encode();
    assert_eq!(file.len(), 2_538);
    let read = seen(&file);
    assert_eq!(read, file, "one code, byte for byte");
    let r = Receipt::decode(&read).unwrap();
    assert_eq!(r.verify(1, &root), Ok(2_057));
    assert!(r.verify(2, &root).is_err());
}
