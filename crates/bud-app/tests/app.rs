//! Apps, the drive and the tunnel over one network in memory.
#![allow(clippy::unwrap_used)]

use bud_app::drive::Drive;
use bud_app::http::{self, Request};
use bud_app::space::{Apps, Post, Space, SMALL, TOGETHER_MS};
use bud_app::tunnel::{address, Tunnel, TunnelError, MTU};
use bud_circle::circle::Circle;
use bud_circle::memory::{Lines, Network};
use bud_circle::shelf::ShelfError;
use bud_circle::tree::Joiner;
use bud_core::sealed_volume::Hash;
use bud_core::wallet_data::Catalog;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Ipv6Addr, TcpStream};

#[derive(Default)]
struct Boxes(BTreeMap<Hash, Vec<Vec<u8>>>);

impl Post for Boxes {
    fn leave(&mut self, tag: &Hash, envelope: Vec<u8>) -> Result<(), ShelfError> {
        self.0.entry(*tag).or_default().push(envelope);
        Ok(())
    }

    fn waiting(&mut self, tag: &Hash) -> Result<Vec<Vec<u8>>, ShelfError> {
        Ok(self.0.get(tag).cloned().unwrap_or_default())
    }
}

fn network() -> Network {
    Network {
        now: 1_800_000_000,
        ..Network::default()
    }
}

fn found(net: &Network, called: &str) -> Circle {
    Circle::found(true, called, &Catalog::new(), net.now).unwrap()
}

fn join(net: &mut Network, first: &mut Circle) -> Circle {
    let joiner = Joiner::new().unwrap();
    let package = joiner.key_package.clone();
    let invitation = net
        .with(&Lines, |kit| first.invite(kit, vec![package], true))
        .unwrap();
    Circle::join(joiner, &invitation, net.now).unwrap()
}

#[test]
fn one_app_cannot_read_another_apps_space() {
    let mut net = network();
    let mut post = Boxes::default();
    let mut apps = Apps::default();
    let notes = apps
        .give("notes", Space::new(found(&net, "notes")))
        .unwrap();
    let game = apps.give("game", Space::new(found(&net, "game"))).unwrap();
    assert!(apps.give("game", Space::new(found(&net, "x"))).is_err());
    net.with(&Lines, |kit| {
        let space = apps.space(&notes.pass).unwrap();
        space.put(kit, "pin", b"1234".to_vec(), 0).unwrap();
        space.tick(kit, &mut post, TOGETHER_MS).unwrap();
    });
    // The other app asks with its own pass, for the same name.
    let other = net.with(&Lines, |kit| {
        let space = apps.space(&game.pass).unwrap();
        space.refresh(kit, &mut post).unwrap();
        space.get(kit, "pin").unwrap()
    });
    assert_eq!(other, None);
    assert!(apps.space("").is_err());
    assert!(apps.space(&"0".repeat(64)).is_err());
    // Even with every envelope of the other in its hands: the keys differ.
    let all: Vec<Vec<u8>> = post.0.values().flatten().cloned().collect();
    assert_eq!(all.len(), 1);
    struct Every(Vec<Vec<u8>>);
    impl Post for Every {
        fn leave(&mut self, _: &Hash, _: Vec<u8>) -> Result<(), ShelfError> {
            Ok(())
        }
        fn waiting(&mut self, _: &Hash) -> Result<Vec<Vec<u8>>, ShelfError> {
            Ok(self.0.clone())
        }
    }
    let changes = net.with(&Lines, |kit| {
        apps.space(&game.pass)
            .unwrap()
            .refresh(kit, &mut Every(all))
            .unwrap()
    });
    assert_eq!(changes, 0);
}

#[test]
fn a_hundred_small_writes_are_one_envelope() {
    let mut net = network();
    let mut post = Boxes::default();
    let mut circle = found(&net, "app");
    let second = join(&mut net, &mut circle);
    let (mut a, mut b) = (Space::new(circle), Space::new(second));
    net.with(&Lines, |kit| {
        for n in 0..100u32 {
            a.put(
                kit,
                &format!("row/{n}"),
                n.to_le_bytes().to_vec(),
                u64::from(n),
            )
            .unwrap();
        }
        assert_eq!(a.tick(kit, &mut post, TOGETHER_MS - 1).unwrap(), 0);
        assert_eq!(a.tick(kit, &mut post, TOGETHER_MS).unwrap(), 1);
        assert_eq!(a.tick(kit, &mut post, 2 * TOGETHER_MS).unwrap(), 0);
    });
    assert_eq!(post.0.values().flatten().count(), 1);
    net.with(&Lines, |kit| {
        assert_eq!(b.refresh(kit, &mut post).unwrap(), 100);
        assert_eq!(b.get(kit, "row/7").unwrap().unwrap(), 7u32.to_le_bytes());
    });
    let seen = b.watch("row/", 0);
    assert_eq!(seen.len(), 100);
    let last = seen.last().unwrap().at;
    assert!(b.watch("row/", last).is_empty());
    // Two devices write the same record: both end with the same one.
    net.with(&Lines, |kit| {
        a.put(kit, "row/7", b"from a".to_vec(), 9_000).unwrap();
        b.put(kit, "row/7", b"from b".to_vec(), 9_000).unwrap();
        b.remove("row/8", 9_000).unwrap();
        a.tick(kit, &mut post, 20_000).unwrap();
        b.tick(kit, &mut post, 20_000).unwrap();
        a.refresh(kit, &mut post).unwrap();
        b.refresh(kit, &mut post).unwrap();
        assert_eq!(a.get(kit, "row/7").unwrap(), b.get(kit, "row/7").unwrap());
        assert_eq!(a.get(kit, "row/8").unwrap(), None);
    });
    assert_eq!(b.watch("row/", last).len(), 2);
}

#[test]
fn a_large_record_is_a_file_and_the_small_ones_outlive_their_envelope() {
    let mut net = network();
    let mut post = Boxes::default();
    let mut circle = found(&net, "app");
    let second = join(&mut net, &mut circle);
    let mut a = Space::new(circle);
    let large = vec![5; SMALL];
    net.with(&Lines, |kit| {
        a.put(kit, "small", b"s".to_vec(), 0).unwrap();
        a.put(kit, "large", large.clone(), 0).unwrap();
        a.tick(kit, &mut post, TOGETHER_MS).unwrap();
        a.circle().flush(kit).unwrap();
    });
    // The mailboxes have forgotten; the volumes have not.
    let mut b = Space::new(second);
    net.with(&Lines, |kit| {
        b.refresh(kit, &mut Boxes::default()).unwrap();
        assert_eq!(b.get(kit, "small").unwrap().unwrap(), b"s");
        assert_eq!(b.get(kit, "large").unwrap().unwrap(), large);
    });
    let (circle, records) = b.save(&[3; 32]).unwrap();
    assert!(Space::load(&[4; 32], &circle, &records).is_err());
    let mut again = Space::load(&[3; 32], &circle, &records).unwrap();
    net.with(&Lines, |kit| {
        assert_eq!(again.get(kit, "small").unwrap().unwrap(), b"s");
    });
    // A live piece opens at the other device and at no other app's.
    let sent = a.stream().unwrap().seal(b"now", 5).unwrap();
    assert_eq!(again.stream().unwrap().open(&sent, 5).unwrap().1, b"now");
    let mut stranger = Space::new(found(&net, "other"));
    let _ = stranger.circle();
    assert!(stranger.stream().unwrap().open(&sent, 5).is_err());
}

/// Asks the drive over a real socket, as any program does.
fn ask(
    net: &mut Network,
    drive: &mut Drive,
    circle: &mut Circle,
    apps: &mut Apps,
    ask: impl Fn(u16) -> String,
) -> (u16, String, Vec<u8>) {
    let listener = http::listen(0).unwrap();
    let port = listener.local_addr().unwrap().port();
    let text = ask(port);
    let client = std::thread::spawn(move || {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.write_all(text.as_bytes()).unwrap();
        let mut out = Vec::new();
        stream.read_to_end(&mut out).unwrap();
        out
    });
    let (stream, _) = listener.accept().unwrap();
    net.with(&Lines, |kit| {
        http::answer(stream, port, &mut |request: Request| {
            drive.answer(kit, circle, apps, &request)
        })
        .unwrap();
    });
    let out = client.join().unwrap();
    let end = out.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8(out[..end].to_vec()).unwrap();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, head, out[end + 4..].to_vec())
}

#[test]
fn a_document_opens_in_an_app_that_never_heard_of_budlum() {
    let mut net = network();
    let mut circle = found(&net, "mine");
    let mut drive = Drive::at("secret".into());
    let mut apps = Apps::default();
    let go = |net: &mut Network,
              drive: &mut Drive,
              circle: &mut Circle,
              apps: &mut Apps,
              line: &str,
              more: &str,
              body: &str| {
        let (line, more, body) = (line.to_owned(), more.to_owned(), body.to_owned());
        ask(net, drive, circle, apps, move |port| {
            format!(
                "{line} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{more}Content-Length: {}\r\n\r\n{body}",
                body.len()
            )
        })
    };
    // An editor saves, lists, reads a part, renames and saves again.
    let put = go(
        &mut net,
        &mut drive,
        &mut circle,
        &mut apps,
        "PUT /secret/a%20b/letter.txt",
        "",
        "dear friend",
    );
    assert_eq!(put.0, 201);
    net.with(&Lines, |kit| circle.flush(kit)).unwrap();
    let list = go(
        &mut net,
        &mut drive,
        &mut circle,
        &mut apps,
        "PROPFIND /secret/a%20b/",
        "Depth: 1\r\n",
        "",
    );
    assert_eq!(list.0, 207);
    let list = String::from_utf8(list.2).unwrap();
    assert!(list.contains("/secret/a%20b/letter.txt"), "{list}");
    assert!(list.contains("<D:getcontentlength>11</D:getcontentlength>"));
    let whole = go(
        &mut net,
        &mut drive,
        &mut circle,
        &mut apps,
        "GET /secret/a%20b/letter.txt",
        "",
        "",
    );
    assert_eq!((whole.0, whole.2.as_slice()), (200, &b"dear friend"[..]));
    let part = go(
        &mut net,
        &mut drive,
        &mut circle,
        &mut apps,
        "GET /secret/a%20b/letter.txt",
        "Range: bytes=5-10\r\n",
        "",
    );
    assert_eq!((part.0, part.2.as_slice()), (206, &b"friend"[..]));
    let moved = go(
        &mut net,
        &mut drive,
        &mut circle,
        &mut apps,
        "MOVE /secret/a%20b/letter.txt",
        "Destination: http://127.0.0.1/secret/letter.txt\r\n",
        "",
    );
    assert_eq!(moved.0, 201);
    assert_eq!(
        go(
            &mut net,
            &mut drive,
            &mut circle,
            &mut apps,
            "GET /secret/a%20b/letter.txt",
            "",
            ""
        )
        .0,
        404
    );
    let put = go(
        &mut net,
        &mut drive,
        &mut circle,
        &mut apps,
        "PUT /secret/letter.txt",
        "",
        "dear friend,",
    );
    assert_eq!(put.0, 204);
    net.with(&Lines, |kit| circle.flush(kit)).unwrap();
    let files = circle.files();
    let file = files.named()["letter.txt"].version.file;
    assert_eq!(files.history(&file).len(), 3, "each save is a version");
    let gone = go(
        &mut net,
        &mut drive,
        &mut circle,
        &mut apps,
        "DELETE /secret/letter.txt",
        "",
        "",
    );
    assert_eq!(gone.0, 204);
    // Who does not know the drive's address finds nothing, and neither does
    // a page in a browser that guesses it.
    assert_eq!(
        go(
            &mut net,
            &mut drive,
            &mut circle,
            &mut apps,
            "GET /guess/letter.txt",
            "",
            ""
        )
        .0,
        404
    );
    let page = go(
        &mut net,
        &mut drive,
        &mut circle,
        &mut apps,
        "GET /secret/letter.txt",
        "Origin: https://evil.example\r\n",
        "",
    );
    assert_eq!(page.0, 403);
    let rebound = ask(&mut net, &mut drive, &mut circle, &mut apps, |_| {
        "GET /secret/letter.txt HTTP/1.1\r\nHost: evil.example\r\n\r\n".to_owned()
    });
    assert_eq!(rebound.0, 403);
    let up = go(
        &mut net,
        &mut drive,
        &mut circle,
        &mut apps,
        "PUT /secret/../../etc/passwd",
        "",
        "x",
    );
    assert_eq!(up.0, 403);
    // The app interface asks for a pass.
    assert_eq!(
        go(
            &mut net,
            &mut drive,
            &mut circle,
            &mut apps,
            "GET /v1/records/x",
            "",
            ""
        )
        .0,
        401
    );
    let given = apps.give("app", Space::new(found(&net, "app"))).unwrap();
    let pass = format!("Authorization: Bearer {}\r\n", given.pass);
    assert_eq!(
        go(
            &mut net,
            &mut drive,
            &mut circle,
            &mut apps,
            "PUT /v1/records/x",
            &pass,
            "value"
        )
        .0,
        204
    );
    let got = go(
        &mut net,
        &mut drive,
        &mut circle,
        &mut apps,
        "GET /v1/records/x",
        &pass,
        "",
    );
    assert_eq!(got.2, b"value");
    let watched = go(
        &mut net,
        &mut drive,
        &mut circle,
        &mut apps,
        "GET /v1/watch?after=0",
        &pass,
        "",
    );
    assert_eq!(watched.2, br#"[{"at":1,"name":"x","there":true}]"#);
}

fn packet(from: Ipv6Addr, to: Ipv6Addr, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x60, 0, 0, 0];
    out.extend(u16::try_from(body.len()).unwrap().to_be_bytes());
    out.extend([17, 64]);
    out.extend(from.octets());
    out.extend(to.octets());
    out.extend(body);
    out
}

#[test]
fn the_tunnel_reaches_only_the_persons_own_circle() {
    let mut net = network();
    let mut first = found(&net, "mine");
    let second = join(&mut net, &mut first);
    let other = found(&net, "somebody");
    let now = 1_000_000;
    let mut a = Tunnel::new(&first).unwrap();
    let mut b = Tunnel::new(&second).unwrap();
    let mut c = Tunnel::new(&other).unwrap();
    assert_eq!(a.address(), address(first.id(), first.device()));
    assert_eq!(a.peers().count(), 1);
    assert_eq!(a.address().octets()[0], 0xfd);
    let hello = packet(a.address(), b.address(), b"hello");
    let (seat, sent) = a.send(&hello, now).unwrap();
    assert_eq!(Some(seat), first.seat(second.device()));
    assert_eq!(b.receive(&sent, now + 20).unwrap(), hello);
    assert!(c.receive(&sent, now + 20).is_err());
    // A packet as large as the system may make crosses whole.
    let largest = packet(a.address(), b.address(), &vec![7; MTU - 40]);
    assert_eq!(largest.len(), MTU);
    let (_, sent) = a.send(&largest, now + 30).unwrap();
    assert_eq!(b.receive(&sent, now + 50).unwrap(), largest);
    // Nothing leaves for the internet, a broadcast or another circle.
    for to in [
        "2606:4700::1111",
        "ff02::1",
        "::1",
        &c.address().to_string(),
    ] {
        let out = packet(a.address(), to.parse().unwrap(), b"x");
        assert_eq!(a.send(&out, now), Err(TunnelError::Address), "{to}");
    }
    let forged = packet(c.address(), b.address(), b"x");
    assert_eq!(a.send(&forged, now), Err(TunnelError::Address));
    assert_eq!(a.send(&hello[..30], now), Err(TunnelError::Shape));
    // A device that was taken out has no way in.
    let gone = second.device();
    net.with(&Lines, |kit| first.remove(kit, vec![gone]))
        .unwrap();
    let mut a = Tunnel::new(&first).unwrap();
    assert_eq!(a.peers().count(), 0);
    let (_, late) = b
        .send(&packet(b.address(), a.address(), b"x"), now)
        .unwrap();
    assert!(a.receive(&late, now).is_err());
}
