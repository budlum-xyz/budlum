//! What a month of one person's life leaves behind.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bud_circle::circle::DELAY_SECS;
use bud_core::content_id::ContentId;
use bud_core::lane::{LEAF_CALL_SECOND, METER_STEPS};
use bud_core::ticket::Ticket;
use bud_core::wallet_data::{Catalog, DataRoot};
use bud_end_to_end::{Hash, Town, CHAIN, EPOCH};
use bud_home::acts;
use bud_home::home::Home;
use bud_origin::record::{Clip, Editor, Place, Source};
use budlum_core::crypto::primitives::KeyPair;
use serde_json::Value;
use std::path::Path;

const ME: u8 = 0x61;
const FRIEND: u8 = 0x62;

fn home(town: &Town, name: &str, seed: u8) -> Home {
    let root = DataRoot::from_seed(&[seed; 32]);
    let mut home = Home::make(&town.room(name), (CHAIN, town.route()), &root).unwrap();
    home.found(true, "home", &Catalog::new()).unwrap();
    home
}

/// Buys what a home asked for with a person's main account, and waits for
/// the board and for the tickets to rest.
fn buy(town: &Town, home: &mut Home, key: &KeyPair, class: Ticket, count: usize) {
    let order = home
        .online(town, |w| acts::ask_tickets(w, class, count))
        .unwrap();
    paid(town, home, key, &order);
}

fn paid(town: &Town, home: &mut Home, key: &KeyPair, order: &Value) {
    let id = town.buy(key, order).unwrap();
    acts::bought(home, Some(id));
    home.save().unwrap();
    town.blocks(10).unwrap();
    home.online(town, |w| w.round()).unwrap();
    town.blocks(2 * EPOCH).unwrap();
}

/// The rounds a phone does by itself until nothing is on its way.
fn settled(town: &Town, home: &mut Home) {
    for _ in 0..20 {
        let upkeep = home.online(town, |w| w.round()).unwrap();
        // A meter can end in the middle of a round, for how much a round
        // carries is drawn. The next round opens another and goes on where
        // this one stopped; nothing else may wait.
        let other = |why: &&String| !why.ends_with("the next one opens by itself");
        assert_eq!(upkeep.later.iter().find(other), None, "{:?}", upkeep.later);
        if upkeep.on_the_way == 0 && upkeep.later.is_empty() {
            return;
        }
        town.blocks(20).unwrap();
    }
    panic!("a volume is still on its way");
}

fn write(dir: &Path, name: &str, content: &[u8]) {
    std::fs::write(dir.join(name), content).unwrap();
}

/// What must stand nowhere: names and digests of files, raw, as hex and as
/// the list of numbers JSON writes.
struct Secret {
    what: String,
    forms: Vec<Vec<u8>>,
}

impl Secret {
    fn new(what: &str, bytes: &[u8]) -> Self {
        Self {
            what: what.to_owned(),
            forms: vec![
                bytes.to_vec(),
                hex::encode(bytes).into_bytes(),
                hex::encode_upper(bytes).into_bytes(),
                bytes
                    .iter()
                    .map(u8::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
                    .into_bytes(),
            ],
        }
    }
}

fn contains(all: &[u8], one: &[u8]) -> bool {
    let Some(first) = one.first() else {
        return false;
    };
    all.iter()
        .enumerate()
        .filter(|(_, b)| *b == first)
        .any(|(at, _)| all[at..].starts_with(one))
}

#[test]
#[allow(clippy::too_many_lines)]
fn a_private_month_leaves_only_volumes_on_chain() {
    let town = Town::new(12, 3).unwrap();
    let (mine, theirs) = (town.account(ME).unwrap(), town.account(FRIEND).unwrap());
    let mut me = home(&town, "me", ME);
    let mut friend = home(&town, "friend", FRIEND);
    for (home, key) in [(&mut me, &mine), (&mut friend, &theirs)] {
        buy(&town, home, key, Ticket::Carry64M, 16);
        buy(&town, home, key, Ticket::S, 32);
        buy(&town, home, key, Ticket::M, 16);
    }

    // Forty files.
    let files = town.room("files");
    std::fs::create_dir_all(&files).unwrap();
    let names: Vec<String> = (0..40)
        .map(|n| format!("private-paper-{n:02}-of-the-month.txt"))
        .collect();
    let mut contents = Vec::new();
    for (n, name) in names.iter().enumerate() {
        let line = format!("line of paper {n}, written on day {}\n", n % 30);
        let mut content = line.repeat(20 + n * 7).into_bytes();
        // A part nothing can shorten, as a photo has it.
        content.extend((0..200).flat_map(|_| bud_end_to_end::random()));
        write(&files, name, &content);
        contents.push(content);
    }
    me.online(&town, |w| {
        for name in &names {
            acts::put(w, None, &files.join(name), name)?;
        }
        acts::flush(w, None)
    })
    .unwrap();
    settled(&town, &mut me);
    let mut digests = Vec::new();
    for (name, content) in names.iter().zip(&contents) {
        let back = me.online(&town, |w| acts::get(w, None, name)).unwrap();
        assert_eq!(&back, content, "{name}");
        digests.push(ContentId::public(content).digest);
    }

    // A circle with a friend, and one file for it.
    me.found(false, "family", &Catalog::new()).unwrap();
    let wish = acts::wish(&friend).unwrap();
    let invitation = me
        .online(&town, |w| acts::invite(w, Some("family"), &wish, true))
        .unwrap();
    assert_eq!(acts::enter(&mut friend, &invitation).unwrap(), "family");
    me.online(&town, |w| acts::grant(w, None, &names[3], "family"))
        .unwrap();
    me.online(&town, |w| acts::flush(w, Some("family")))
        .unwrap();
    settled(&town, &mut me);
    let read = friend
        .online(&town, |w| acts::get(w, Some("family"), &names[3]))
        .unwrap();
    assert_eq!(read, contents[3]);

    // The NFT of another file goes to the friend.
    let sold = &names[7];
    let order = me
        .online(&town, |w| acts::ask_holder(w, None, sold))
        .unwrap();
    paid(&town, &mut me, &mine, &order);
    let to = acts::taker(&friend).unwrap();
    let letter = me
        .online(&town, |w| acts::hand_over(w, None, (sold, &to)))
        .unwrap()
        .expect("the network takes the move");
    let name = friend
        .online(&town, |w| acts::take_over(w, None, &letter))
        .unwrap();
    assert_eq!(&name, sold);
    // The letter can be written again; the NFT goes to nobody else.
    let again = me.online(&town, |w| acts::hand_over(w, None, (sold, &to)));
    assert!(again.unwrap().is_some());
    let other = acts::taker(&friend).unwrap();
    let again = me.online(&town, |w| acts::hand_over(w, None, (sold, &other)));
    assert!(again.is_err(), "an NFT is handed over once");
    let twice = friend.online(&town, |w| acts::take_over(w, None, &letter));
    assert!(twice.is_err(), "a letter brings its NFT once");
    settled(&town, &mut friend);
    let read = friend.online(&town, |w| acts::get(w, None, sold)).unwrap();
    assert_eq!(read, contents[7]);

    let sounds = call(&town, &mut me, &mut friend);

    // Three files go for good.
    for name in &names[..3] {
        me.online(&town, |w| acts::fate(w, None, name, acts::Fates::Gone))
            .unwrap();
    }
    // A deletion shows at a drawn hour, not now.
    const { assert!(DELAY_SECS > 0) };
    settled(&town, &mut me);
    let gone = me.online(&town, |w| acts::get(w, None, &names[0]));
    assert!(gone.is_err(), "a deleted file is not read");

    // Now everything that anybody but the two could have written down.
    let mut secrets: Vec<Secret> = names
        .iter()
        .zip(&digests)
        .flat_map(|(name, digest)| {
            [
                Secret::new(name, name.as_bytes()),
                Secret::new(&format!("digest of {name}"), digest),
            ]
        })
        .collect();
    secrets.push(Secret::new("a file's words", b"line of paper"));
    secrets.push(Secret::new("a circle's name", b"family"));
    secrets.push(Secret::new("a voice", &sounds));

    let parts = town.parts();
    let state = &parts.chain.state;
    let mut written: Vec<(&str, Vec<u8>)> = vec![
        ("the registry", postcard::to_allocvec(&state.bud).unwrap()),
        (
            "the NFTs",
            postcard::to_allocvec(&state.nft_registry).unwrap(),
        ),
    ];
    for block in &parts.chain.chain {
        written.push(("a block", serde_json::to_vec(block).unwrap()));
    }
    written.push(("a node's log", parts.heard.join("\n").into_bytes()));
    written.push(("a relay's log", parts.carried.join("\n").into_bytes()));
    for (place, bytes) in &written {
        for secret in &secrets {
            for form in &secret.forms {
                assert!(!contains(bytes, form), "{place} holds {}", secret.what);
            }
        }
    }

    // The main accounts paid for tickets: nothing says for which volume.
    let of = |home: &Home| home.kept.borrow().mine.keys().cloned().collect::<Vec<_>>();
    let volumes: Vec<Hash> = [of(&me), of(&friend)]
        .concat()
        .iter()
        .map(|name| hex::decode(name).unwrap().try_into().unwrap())
        .filter(|key| state.bud.object(key).is_some())
        .collect();
    assert!(volumes.len() >= 3, "{} volumes", volumes.len());
    for key in [&mine, &theirs] {
        let who = key.public_key_bytes();
        for volume in &volumes {
            let entry = state.bud.object(volume).unwrap();
            assert_ne!(entry.owner, who, "{} has an owner", hex::encode(volume));
        }
        let forms = Secret::new("a main account", &who).forms;
        let named = |text: &[u8]| forms.iter().any(|f| contains(text, f));
        let with_volume = |text: &[u8]| {
            volumes
                .iter()
                .flat_map(|v| Secret::new("", v).forms)
                .any(|f| contains(text, &f))
        };
        let mut paid = 0;
        for tx in parts.chain.chain.iter().flat_map(|b| &b.transactions) {
            let text = serde_json::to_vec(tx).unwrap();
            if named(&text) {
                paid += 1;
                assert!(!with_volume(&text), "a payment names a volume");
            }
        }
        assert!(paid >= 3, "the tickets were paid by it");
        for line in parts.heard.iter().chain(&parts.carried) {
            assert!(!named(line.as_bytes()), "a node or relay saw the account");
        }
    }
}

/// A minute of voice between the two through a relay's room. Returns a
/// piece of what was said.
fn call(town: &Town, me: &mut Home, friend: &mut Home) -> Vec<u8> {
    use bud_call::listen::{Listener, Out};
    use bud_call::room::Rooms;
    use bud_call::talk::{CallSecret, Talker};
    use bud_call::wire::Unit;
    use bud_core::call::VOICE;

    let secret = |home: &Home| {
        let circle = home.circles.iter().find(|c| c.called() == "family");
        CallSecret::new(&circle.unwrap().call_key().unwrap(), &[7; 16])
    };
    let mut talker = Talker::new(&secret(me), 0);
    let mut listener = Listener::new(secret(friend), vec![0, 1]);
    let room = secret(me).room();
    let mut rooms: Rooms<u8> = Rooms::default();
    rooms.join(room, 0, 1, 0).unwrap();
    rooms.join(room, 1, 2, 0).unwrap();
    let sound = [0x5a_u8, 0xc3, 0x17, 0x99].repeat(VOICE / 4 + 1);
    let sound: [u8; VOICE] = sound[..VOICE].try_into().unwrap();
    let hour = town.parts().chain.state.lanes.hours.hour();
    let (mut heard, mut second) = (0, ContentId::public(b"").digest);
    for packet in 0..1_000_u64 {
        let now = packet * 60;
        rooms.join(room, 1, 2, now).unwrap();
        let bytes = talker.voice(&sound).unwrap().encode();
        second = bud_lane::line::second_digest(&second, &bytes);
        let copies = rooms.pass(&room, &0, now).unwrap();
        assert_eq!(copies.to, [1]);
        let line = format!("room {} {}", hex::encode(room), hex::encode(&bytes));
        town.parts().carried.push(line);
        listener.take(&Unit::decode(&bytes).unwrap(), now).unwrap();
        for (seat, out) in listener.play(now) {
            if let Out::Voice(voice) = out {
                assert_eq!((seat, &voice[..]), (0, &sound[..]));
                heard += 1;
            }
        }
    }
    assert!(heard > 950, "{heard} of 1000 packets were heard");
    let listed = me.kept.borrow_mut().hours.list(
        hour,
        LEAF_CALL_SECOND,
        [7; 16],
        (VOICE * 1_000) as u64,
        second,
    );
    assert!(listed.is_some(), "the call is under a leaf of its hour");
    sound[..16].to_vec()
}

#[test]
fn an_edit_shows_its_sources_and_their_hours() {
    let town = Town::new(12, 3).unwrap();
    let mine = town.account(ME).unwrap();
    let mut me = home(&town, "me", ME);
    buy(&town, &mut me, &mine, Ticket::Carry64M, 16);
    buy(&town, &mut me, &mine, Ticket::S, 16);
    let files = town.room("clips");
    std::fs::create_dir_all(&files).unwrap();

    // Two clips, brought in two hours of the network.
    let mut hours = Vec::new();
    let mut clips = Vec::new();
    for (n, name) in ["harbour.mov", "market.mov"].into_iter().enumerate() {
        let content = [n as u8 + 1; 5_000];
        write(&files, name, &content);
        let begun = town.next_hour().unwrap();
        let id = me
            .online(&town, |w| {
                let id = acts::put(w, None, &files.join(name), name)?;
                acts::flush(w, None)?;
                Ok(id)
            })
            .unwrap();
        settled(&town, &mut me);
        hours.push(begun..=town.next_hour().unwrap());
        clips.push(Clip {
            source: Source {
                content_id: ContentId::public(&content).digest,
                name: name.to_owned(),
                place: Place::Own(id),
                rate: (30, 1),
                body: Vec::new(),
            },
            size: (32, 18),
            first: 60,
            count: 90,
            turn: 0,
            colour: bud_origin::PLAIN,
            look: 0,
        });
    }
    let edit = Editor {
        size: (32, 18),
        rate: (30, 1),
        clips,
        letters: Vec::new(),
        looks: Vec::new(),
        light: None,
        score: None,
        sounds: Vec::new(),
    };
    write(&files, "day.edit", &edit.record().unwrap().encode());
    me.online(&town, |w| {
        acts::put(w, None, &files.join("day.edit"), "day.edit")
    })
    .unwrap();

    // The receipts of the clips come with the rounds after their hours: the
    // relay takes the root, says its word, and the hour of the word closes.
    for _ in 0..3 {
        town.next_hour().unwrap();
        for _ in 0..2 {
            me.online(&town, |w| w.round()).unwrap();
            town.blocks(80).unwrap();
        }
    }
    let shown = me
        .online(&town, |w| acts::lineage(w, None, "day.edit"))
        .unwrap();
    let spans = shown.as_array().unwrap();
    assert_eq!(spans.len(), 2, "{shown}");
    for (n, (span, name)) in spans.iter().zip(["harbour.mov", "market.mov"]).enumerate() {
        let from = n as u64 * 3_000;
        assert_eq!(span["source"], name);
        assert_eq!(
            (&span["from_ms"], &span["to_ms"]),
            (&from.into(), &(from + 3_000).into())
        );
        assert_eq!(span["source_from_ms"], 2_000);
        assert_eq!(span["source_to_ms"], 5_000);
        let hour = span["hour"].as_u64().expect("the clip has its receipt");
        // It names the hour of the word: by then the clip was there. The
        // relay takes the root an hour later, and speaks in the next.
        let by = *hours[n].start()..=*hours[n].end() + 2;
        assert!(by.contains(&u32::try_from(hour).unwrap()), "{by:?} {shown}");
    }
}

#[test]
fn a_meter_that_is_used_up_makes_room_for_the_next() {
    let town = Town::new(12, 1).unwrap();
    let mine = town.account(ME).unwrap();
    let mut me = home(&town, "me", ME);
    buy(&town, &mut me, &mine, Ticket::Carry64M, 16);
    buy(&town, &mut me, &mine, Ticket::M, 32);
    buy(&town, &mut me, &mine, Ticket::S, 32);
    let files = town.room("films");
    std::fs::create_dir_all(&files).unwrap();
    let full = |me: &Home| {
        let kept = me.kept.borrow();
        let full = kept.meters.iter().filter(|m| m.steps >= METER_STEPS);
        (full.count(), kept.meters.len())
    };
    for n in 0..32 {
        let film: Vec<u8> = (0..40_000).flat_map(|_| bud_end_to_end::random()).collect();
        let name = format!("{n}.bin");
        write(&files, &name, &film);
        me.online(&town, |w| {
            acts::put(w, None, &files.join(&name), &name)?;
            acts::flush(w, None)
        })
        .unwrap();
        settled(&town, &mut me);
        let read = me.online(&town, |w| acts::get(w, None, &name)).unwrap();
        assert!(read == film, "{name}");
        if full(&me).0 == 1 {
            assert_eq!(full(&me).1, 2, "one after the other");
            return;
        }
    }
    panic!("{:?} meters were used up", full(&me));
}
