//! Circles on several devices over one network in memory.
#![allow(clippy::unwrap_used)]

use bud_circle::circle::{Circle, CircleError, New, AWAY_SECS, DELAY_SECS, LAST_TAGS};
use bud_circle::link::{Given, Inside, Link, LinkError};
use bud_circle::memory::{Lines, Network, TERM};
use bud_circle::nft::{next_state, Handover, HandoverError};
use bud_circle::recovery::{open_sheet, restore, sheet, RecoveryBox};
use bud_circle::report::{self, Report};
use bud_circle::share::{share, unshare, Shared};
use bud_circle::tree::{Applied, Change, Joiner, Tree};
use bud_core::circle_book::{Fate, Id, Place, DAY};
use bud_core::content_id::ContentId;
use bud_core::sealed_volume::{item_kind, Class, SYMBOL};
use bud_core::wallet_data::{Catalog, DataRoot, GuardianShare};

const M: Lines = Lines;

fn network() -> Network {
    Network {
        now: 1_800_000_000,
        ..Network::default()
    }
}

fn founded(net: &Network, personal: bool) -> Circle {
    Circle::found(personal, "home", &Catalog::new(), net.now).unwrap()
}

fn joined(net: &mut Network, circle: &mut Circle, history: bool) -> Circle {
    let joiner = Joiner::new().unwrap();
    let package = joiner.key_package.clone();
    let invitation = net
        .with(&M, |kit| circle.invite(kit, vec![package], history))
        .unwrap();
    Circle::join(joiner, &invitation, net.now).unwrap()
}

/// Bytes that do not get shorter.
fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            u8::try_from(x >> 56).unwrap()
        })
        .collect()
}

fn put(net: &mut Network, circle: &mut Circle, name: &str, content: &[u8]) -> Id {
    let id = stage(net, circle, name, content);
    net.with(&M, |kit| circle.flush(kit)).unwrap();
    id
}

fn stage(net: &mut Network, circle: &mut Circle, name: &str, content: &[u8]) -> Id {
    let new = New {
        name: name.into(),
        kind: "application/octet-stream".into(),
        time: net.now,
        over: Vec::new(),
    };
    net.with(&M, |kit| circle.add(kit, new, content.to_vec()))
        .unwrap()
}

fn sync(net: &mut Network, circle: &mut Circle) {
    net.with(&M, |kit| circle.sync(kit)).unwrap();
}

fn read(net: &mut Network, circle: &mut Circle, id: &Id) -> Result<Vec<u8>, CircleError> {
    net.with(&M, |kit| circle.read(kit, id))
}

#[test]
fn a_wallet_starts_with_a_personal_circle() {
    let mut net = network();
    let mut catalog = Catalog::new();
    let entry = bud_core::wallet_data::CatalogEntry {
        device: 7,
        index: 0,
        object: [3; 32],
        name: "old".into(),
        kind: "text/plain".into(),
        visibility: bud_core::wallet_data::EntryVisibility::Sealed,
        len: 1,
        nft: None,
    };
    catalog
        .append(7, bud_core::wallet_data::CatalogOp::Add(entry))
        .unwrap();
    let mut circle = Circle::found(true, "mine", &catalog, net.now).unwrap();
    assert!(circle.is_personal());
    assert_eq!(circle.devices(), [circle.device()]);
    // The catalog the wallet had is its journal, and it reaches the others.
    assert_eq!(circle.catalog().view().entries.len(), 1);
    let mut second = joined(&mut net, &mut circle, true);
    put(&mut net, &mut circle, "a", b"a");
    sync(&mut net, &mut second);
    assert_eq!(second.catalog().view().entries.len(), 1);
}

#[test]
fn two_concurrent_commits_leave_one_epoch() {
    let mut net = network();
    let mut a = founded(&net, true);
    let mut b = joined(&mut net, &mut a, true);
    let mut c = joined(&mut net, &mut a, true);
    sync(&mut net, &mut b);
    // Both take a device in at the same time: b looks at the network before
    // a's record stands, and brings its own after.
    let (d, e) = (Joiner::new().unwrap(), Joiner::new().unwrap());
    let before = net.clone();
    let one = net
        .with(&M, |kit| a.invite(kit, vec![d.key_package.clone()], false))
        .unwrap();
    let mut slow = Slow {
        real: &mut net,
        old: Some(before),
    };
    let two = slow
        .with(|kit| b.invite(kit, vec![e.key_package.clone()], false))
        .unwrap();
    let mut d = Circle::join(d, &one, net.now).unwrap();
    let e = Circle::join(e, &two, net.now).unwrap();
    for circle in [&mut a, &mut b, &mut c, &mut d] {
        sync(&mut net, circle);
        assert_eq!(circle.epoch(), e.epoch());
        assert_eq!(circle.devices(), e.devices());
        assert_eq!(circle.call_key(), e.call_key());
        for device in e.devices() {
            assert_eq!(circle.seat(device), e.seat(device));
        }
    }
    assert_eq!(a.devices().len(), 5);
}

/// A network whose first look under the record's tag is out of date.
struct Slow<'a> {
    real: &'a mut Network,
    old: Option<Network>,
}

impl Slow<'_> {
    fn with<T>(&mut self, work: impl FnOnce(&mut bud_circle::shelf::Kit<'_>) -> T) -> T {
        struct Owners;
        impl bud_circle::shelf::OwnerSource for Owners {
            fn fresh(&mut self) -> Result<(u64, bud_circle::Hash), bud_circle::shelf::ShelfError> {
                Ok((0, rand::random()))
            }
        }
        let now = self.real.now;
        work(&mut bud_circle::shelf::Kit {
            shelf: self,
            machine: &M,
            owners: &mut Owners,
            now,
        })
    }
}

impl bud_circle::shelf::Shelf for Slow<'_> {
    fn find(
        &mut self,
        tag: &bud_circle::Hash,
    ) -> Result<bud_circle::shelf::Found, bud_circle::shelf::ShelfError> {
        match &mut self.old {
            Some(old) => old.find(tag),
            None => self.real.find(tag),
        }
    }
    fn read(&mut self, o: &bud_circle::Hash) -> Result<Vec<u8>, bud_circle::shelf::ShelfError> {
        self.real.read(o)
    }
    fn put(
        &mut self,
        tag: &bud_circle::Hash,
        meta: &bud_circle::Hash,
        volume: &[u8],
    ) -> Result<bud_circle::shelf::Put, bud_circle::shelf::ShelfError> {
        self.old = None;
        self.real.put(tag, meta, volume)
    }
    fn is_safe(&mut self, o: &bud_circle::Hash) -> Result<bool, bud_circle::shelf::ShelfError> {
        self.real.is_safe(o)
    }
    fn public(&mut self, o: &bud_circle::Hash) -> Result<Vec<u8>, bud_circle::shelf::ShelfError> {
        self.real.public(o)
    }
    fn public_end(
        &mut self,
        o: &bud_circle::Hash,
    ) -> Result<Option<u64>, bud_circle::shelf::ShelfError> {
        self.real.public_end(o)
    }
    fn basket(
        &mut self,
        p: &str,
    ) -> Result<Vec<(bud_circle::Hash, bud_circle::Hash)>, bud_circle::shelf::ShelfError> {
        self.real.basket(p)
    }
}

#[test]
fn two_devices_never_share_a_volume_number() {
    let mut net = network();
    let mut a = founded(&net, true);
    let mut b = joined(&mut net, &mut a, true);
    let mine = stage(&mut net, &mut a, "a", b"from a");
    let theirs = stage(&mut net, &mut b, "b", b"from b");
    // b does not see a's volume when it chooses its number.
    let before = net.clone();
    net.with(&M, |kit| a.flush(kit)).unwrap();
    let mut slow = Slow {
        real: &mut net,
        old: Some(before),
    };
    slow.with(|kit| b.flush(kit)).unwrap();
    sync(&mut net, &mut a);
    let at = |c: &Circle, id: &Id| -> Vec<_> {
        c.files().row(id).unwrap().version.at.volumes().collect()
    };
    assert_ne!(at(&a, &mine), at(&a, &theirs));
    assert_eq!(at(&a, &theirs), at(&b, &theirs));
    assert_eq!(read(&mut net, &mut a, &theirs).unwrap(), b"from b");
    assert_eq!(read(&mut net, &mut b, &mine).unwrap(), b"from a");
}

#[test]
fn a_removed_device_cannot_open_the_next_volume() {
    let mut net = network();
    let mut a = founded(&net, true);
    let mut b = joined(&mut net, &mut a, true);
    let old = put(&mut net, &mut a, "old", b"old");
    sync(&mut net, &mut b);
    let b_number = b.device();
    net.with(&M, |kit| a.remove(kit, vec![b_number])).unwrap();
    let new = put(&mut net, &mut a, "new", b"new");
    assert_eq!(
        net.with(&M, |kit| b.sync(kit)),
        Err(CircleError::Out),
        "the record tells it so"
    );
    assert_eq!(read(&mut net, &mut b, &old).unwrap(), b"old");
    assert_eq!(read(&mut net, &mut b, &new), Err(CircleError::Unknown));
    // None of its keys opens the volume, whatever it tries.
    let at = a.files().row(&new).unwrap().version.at.clone();
    assert!(at.volumes().all(|v| !b.has_key(v)));
    assert_ne!(a.call_key(), b.call_key());
}

#[test]
fn a_new_member_reads_only_what_came_after_joining() {
    let mut net = network();
    let mut a = founded(&net, false);
    let old = put(&mut net, &mut a, "old", b"old");
    let mut b = joined(&mut net, &mut a, false);
    let new = put(&mut net, &mut a, "new", b"new");
    sync(&mut net, &mut b);
    assert_eq!(read(&mut net, &mut b, &old), Err(CircleError::Unknown));
    assert_eq!(read(&mut net, &mut b, &new).unwrap(), b"new");
    // Joining the old volumes later shows it nothing either.
    for n in 0..9u8 {
        put(&mut net, &mut a, &format!("n{n}"), &[n]);
    }
    net.with(&M, |kit| a.tidy(kit)).unwrap();
    sync(&mut net, &mut b);
    assert_eq!(read(&mut net, &mut b, &old), Err(CircleError::Unknown));
    // Who invites may give the epochs before as well.
    let mut c = joined(&mut net, &mut a, true);
    sync(&mut net, &mut c);
    assert_eq!(read(&mut net, &mut c, &old).unwrap(), b"old");
}

#[test]
fn a_device_away_for_a_year_is_invited_again() {
    let mut net = network();
    let mut a = founded(&net, true);
    let mut b = joined(&mut net, &mut a, true);
    net.now += AWAY_SECS + 1;
    assert_eq!(net.with(&M, |kit| b.sync(kit)), Err(CircleError::Away));
    // The others take it out and let it in as a new device.
    sync_alone(&mut net, &mut a);
    let number = b.device();
    net.with(&M, |kit| a.remove(kit, vec![number])).unwrap();
    let mut b = joined(&mut net, &mut a, true);
    let id = put(&mut net, &mut a, "x", b"x");
    sync(&mut net, &mut b);
    assert_eq!(read(&mut net, &mut b, &id).unwrap(), b"x");
}

/// A device that was on all along looked in between.
fn sync_alone(net: &mut Network, circle: &mut Circle) {
    let now = net.now;
    net.now -= AWAY_SECS / 2;
    sync(net, circle);
    net.now = now;
    sync(net, circle);
}

#[test]
fn a_record_of_the_members_is_renewed_until_all_have_it() {
    let mut net = network();
    let mut a = founded(&net, true);
    let mut b = joined(&mut net, &mut a, true);
    let _c = joined(&mut net, &mut a, true);
    let near = net.now + TERM - DAY;
    assert!(!a.to_renew(near).is_empty(), "b and c have not shown it");
    put(&mut net, &mut b, "b", b"b");
    sync(&mut net, &mut a);
    // c has written in no epoch yet, so the records stay.
    assert!(!a.to_renew(near).is_empty());
}

#[test]
fn two_circles_of_one_person_share_no_identifier() {
    let (one, _) = Tree::found().unwrap();
    let (two, _) = Tree::found().unwrap();
    assert_ne!(one.circle(), two.circle());
    assert_ne!(one.devices(), two.devices());
    assert!(one
        .signing_keys()
        .iter()
        .all(|k| !two.signing_keys().contains(k)));
    let (a, b) = (one.secrets().unwrap(), two.secrets().unwrap());
    assert_ne!(*a.name, *b.name);
    // Nothing of one is in what the network has of the other.
    let mut net = network();
    let mut a = founded(&net, true);
    let mut b = founded(&net, false);
    put(&mut net, &mut a, "a", b"a");
    put(&mut net, &mut b, "a", b"a");
    let volumes: Vec<&Vec<u8>> = net.volumes.values().map(|v| &v.bytes).collect();
    let [x, y] = volumes.as_slice() else {
        panic!("two volumes")
    };
    let same = x.chunks(16).zip(y.chunks(16)).filter(|(p, q)| p == q);
    assert_eq!(same.count(), 0, "even the header's digest differs");
}

#[test]
fn a_circle_of_sixty_four_removes_a_device_in_under_22_kilobytes() {
    let (mut first, _) = Tree::found().unwrap();
    let joiners: Vec<Joiner> = (0..63).map(|_| Joiner::new().unwrap()).collect();
    let change = Change {
        add: joiners.iter().map(|j| j.key_package.clone()).collect(),
        remove: Vec::new(),
    };
    let proposed = first.propose(&change).unwrap();
    first.settle().unwrap();
    // A record that takes in 63 devices at once still fits a volume.
    assert!(proposed.commit.len() < Class::M.inner_len());
    let welcome = proposed.welcome.unwrap();
    let mut all: Vec<Tree> = joiners
        .into_iter()
        .map(|j| j.enter(&welcome).unwrap())
        .collect();
    all.insert(0, first);
    // The tree fills as the members renew their keys.
    for turn in 0..all.len() {
        let commit = all[turn].propose(&Change::default()).unwrap().commit;
        for (n, tree) in all.iter_mut().enumerate() {
            if n == turn {
                tree.settle().unwrap();
            } else {
                tree.apply(&commit).unwrap();
            }
        }
    }
    let gone = all[40].devices()[13];
    let gone = if all[0].devices()[0] == gone {
        all[0].devices()[1]
    } else {
        gone
    };
    let own = all
        .iter()
        .position(|t| {
            let mut probe = Tree::load(&t.save().unwrap()).unwrap();
            probe
                .propose(&Change {
                    add: Vec::new(),
                    remove: vec![gone],
                })
                .is_ok()
        })
        .unwrap();
    let commit = all[own]
        .propose(&Change {
            add: Vec::new(),
            remove: vec![gone],
        })
        .unwrap()
        .commit;
    assert!(commit.len() < 22 * 1_024, "{} bytes", commit.len());
    all[own].settle().unwrap();
    let mut out = 0;
    for (n, tree) in all.iter_mut().enumerate().filter(|(n, _)| *n != own) {
        if tree.apply(&commit).unwrap() == Applied::Out {
            out += 1;
            assert!(!tree.is_in(), "{n}");
        }
    }
    assert_eq!(out, 1);
}

#[test]
fn a_shared_circle_and_a_kept_one_come_back_from_the_device() {
    let mut net = network();
    let mut a = founded(&net, true);
    let id = put(&mut net, &mut a, "a", b"hello");
    stage(&mut net, &mut a, "b", b"waits");
    let kept = a.save(&[9; 32]).unwrap();
    assert!(Circle::load(&[8; 32], &kept).is_err());
    let mut a = Circle::load(&[9; 32], &kept).unwrap();
    assert_eq!(read(&mut net, &mut a, &id).unwrap(), b"hello");
    assert_eq!(a.waiting().count(), 1);
    let mut b = joined(&mut net, &mut a, true);
    put(&mut net, &mut a, "c", b"c");
    sync(&mut net, &mut b);
    assert_eq!(b.files().standing().count(), 3);
}

// ------------------------------------------------------------- volumes

#[test]
fn eight_small_volumes_become_one_and_the_old_ones_expire() {
    let mut net = network();
    let mut a = founded(&net, true);
    let mut b = joined(&mut net, &mut a, true);
    let mut ids = Vec::new();
    for n in 0..8u64 {
        ids.push((
            n,
            put(&mut net, &mut a, &format!("f{n}"), &noise(n, 100_000)),
        ));
    }
    let old: Vec<_> = ids
        .iter()
        .flat_map(|(_, id)| {
            a.files()
                .row(id)
                .unwrap()
                .version
                .at
                .volumes()
                .collect::<Vec<_>>()
        })
        .collect();
    net.with(&M, |kit| a.tidy(kit)).unwrap();
    let class = |net: &Network, class| net.standing().filter(|v| v.standing.class == class).count();
    assert_eq!(class(&net, Class::M), 1);
    // Nothing deletes the old ones: they are not renewed and run out.
    let near = net.now + TERM - DAY;
    let renew = a.to_renew(near);
    assert_eq!(
        renew
            .iter()
            .filter(|o| net.volumes[*o].standing.class == Class::M)
            .count(),
        1
    );
    // Beside it only the record of the members: b has written nothing since.
    let record: Vec<_> = renew
        .iter()
        .filter(|o| net.volumes[*o].standing.class == Class::S)
        .copied()
        .collect();
    assert_eq!(record.len(), 1);
    for object in renew {
        let end = net.renew(&object).unwrap();
        a.renewed(&object, end);
    }
    sync(&mut net, &mut b);
    net.now += 8 * DAY;
    net.with(&M, |kit| a.tidy(kit)).unwrap();
    net.with(&M, |kit| b.tidy(kit)).unwrap();
    assert!(old.iter().all(|at| !a.has_key(*at) && !b.has_key(*at)));
    net.now += TERM;
    let left: Vec<_> = net
        .standing()
        .filter(|v| v.standing.class == Class::S)
        .map(|v| v.standing.object)
        .collect();
    assert_eq!(left, record, "the small volumes ran out");
    for (n, id) in &ids {
        assert_eq!(read(&mut net, &mut b, id).unwrap(), noise(*n, 100_000));
    }
}

#[test]
fn a_private_file_that_is_already_public_stores_no_bytes() {
    let mut net = network();
    let film = noise(1, 3_000_000);
    net.publish(&film, net.now + 400 * DAY);
    let mut a = founded(&net, true);
    let id = put(&mut net, &mut a, "film", &film);
    assert!(net.brought <= Class::S.object_len() as u64);
    assert_eq!(read(&mut net, &mut a, &id).unwrap(), film);
    // Only the first 20 bits of the digest were asked for.
    let digest = hex::encode(ContentId::public(&film).digest);
    assert!(net
        .asked
        .iter()
        .any(|q| *q == format!("basket {}", &digest[..5])));
    assert!(net.asked.iter().all(|q| !q.contains(&digest[..8])));
    // Thirty days before it ends the circle takes it in.
    net.now += 371 * DAY - 1;
    let mut near = net.clone();
    let mut a2 = a;
    near.now = net.now;
    near.with(&M, |kit| a2.tidy(kit)).unwrap();
    near.with(&M, |kit| a2.flush(kit)).unwrap();
    near.now += 40 * DAY;
    assert_eq!(read(&mut near, &mut a2, &id).unwrap(), film);
}

#[test]
fn a_finished_volume_leaves_at_a_moment_nobody_can_tell() {
    let mut net = network();
    let mut a = founded(&net, true);
    for n in 0..3u64 {
        stage(&mut net, &mut a, &format!("{n}"), &noise(n, 80_000));
    }
    let due = a.due().expect("an S volume is full");
    assert!((net.now..=net.now + DELAY_SECS).contains(&due));
    net.now = due;
    assert!(net.with(&M, |kit| a.tick(kit)).unwrap());
    assert_eq!(a.waiting().count(), 0);
}

#[test]
fn a_large_file_lies_in_parts_nobody_can_join() {
    let mut net = network();
    let mut a = founded(&net, true);
    let content = noise(3, 25_000_000);
    let id = put(&mut net, &mut a, "big", &content);
    let row = a.files().row(&id).unwrap().clone();
    assert_eq!(row.version.at.volumes().count(), 3);
    assert_eq!(read(&mut net, &mut a, &id).unwrap(), content);
}

#[test]
fn an_edit_of_a_known_file_stores_only_the_difference() {
    let mut net = network();
    let mut a = founded(&net, true);
    let mut text: Vec<u8> = Vec::new();
    for n in 0..3_000u64 {
        text.extend(hex::encode(noise(n, 60)).bytes());
        text.push(b'\n');
    }
    let first = put(&mut net, &mut a, "book", &text);
    text.extend_from_slice(b"one more line\n");
    let new = New {
        name: "book".into(),
        kind: "text/plain".into(),
        time: net.now,
        over: vec![first],
    };
    let second = net.with(&M, |kit| a.add(kit, new, text.clone())).unwrap();
    let before = net.brought;
    net.with(&M, |kit| a.flush(kit)).unwrap();
    assert_eq!(
        net.brought - before,
        Class::S.object_len() as u64 * if text.len() > 182_000 { 2 } else { 1 },
        "360 kilobytes went as a difference and its row"
    );
    assert_eq!(read(&mut net, &mut a, &second).unwrap(), text);
    assert_eq!(a.files().standing().count(), 1);
}

// ------------------------------------------------------------- sharing

#[test]
fn sharing_never_hands_out_a_key_to_another_file() {
    let mut net = network();
    let mut home = founded(&net, true);
    let secret = stage(&mut net, &mut home, "secret", b"secret");
    let shown = put(&mut net, &mut home, "shown", b"shown");
    assert!(home.alone(&shown).is_none(), "two files lie in the volume");
    let mut family = founded(&net, false);
    let mut friend = joined(&mut net, &mut family, false);
    let there = net
        .with(&M, |kit| share(kit, &mut home, &mut family, &shown))
        .unwrap();
    assert!(matches!(there, Shared::ByVolume(_)));
    net.with(&M, |kit| family.flush(kit)).unwrap();
    sync(&mut net, &mut friend);
    assert_eq!(
        read(&mut net, &mut friend, &there.version()).unwrap(),
        b"shown"
    );
    assert_eq!(
        read(&mut net, &mut friend, &secret),
        Err(CircleError::Unknown)
    );
    // No key of the home circle is in anything the friend has.
    let given = friend.files();
    assert!(given.rows().all(|r| match &r.version.at {
        Place::Volumes(parts) => parts
            .iter()
            .all(|p| matches!(p.volume, bud_core::circle_book::Holder::Own(_))),
        _ => true,
    }));
}

#[test]
fn a_large_file_is_shared_without_uploading_a_byte() {
    let mut net = network();
    let mut home = founded(&net, true);
    let content = noise(5, 13_000_000);
    let big = put(&mut net, &mut home, "film", &content);
    let mut family = founded(&net, false);
    let mut friend = joined(&mut net, &mut family, false);
    let before = net.volumes.len();
    let there = net
        .with(&M, |kit| share(kit, &mut home, &mut family, &big))
        .unwrap();
    assert!(matches!(there, Shared::ByKey(_)));
    net.with(&M, |kit| family.flush(kit)).unwrap();
    assert_eq!(net.volumes.len(), before + 1, "only the journal's row");
    sync(&mut net, &mut friend);
    assert_eq!(
        read(&mut net, &mut friend, &there.version()).unwrap(),
        content
    );
}

#[test]
fn a_shared_file_is_stored_once() {
    let mut net = network();
    let mut home = founded(&net, true);
    let mut ids = Vec::new();
    for n in 0..8u64 {
        ids.push(put(&mut net, &mut home, &format!("{n}"), &noise(n, 90_000)));
    }
    let mut family = founded(&net, false);
    let there = net
        .with(&M, |kit| share(kit, &mut home, &mut family, &ids[0]))
        .unwrap();
    let row = home.files().row(&ids[0]).unwrap().clone();
    assert_eq!(
        row.version.at,
        Place::Shared {
            circle: *family.id(),
            version: there.version()
        }
    );
    // The next writing of the home volumes leaves it out.
    net.with(&M, |kit| home.tidy(kit)).unwrap();
    let merged = net
        .volumes
        .values()
        .find(|v| v.standing.class == Class::M)
        .unwrap();
    let object = merged.standing.object;
    assert_eq!(object, merged.standing.object);
    assert!(home
        .files()
        .placed
        .iter()
        .filter(|(at, _)| !home.files().forgetting.contains_key(at))
        .all(|(_, (_, held))| !held.contains(&ids[0])));
    let content = net
        .with(&M, |kit| {
            bud_circle::share::read(kit, &mut home, &mut [&mut family], &ids[0])
        })
        .unwrap();
    assert_eq!(content, noise(0, 90_000));
}

#[test]
fn only_the_one_who_added_a_file_deletes_it() {
    let mut net = network();
    let mut a = founded(&net, false);
    let mut b = joined(&mut net, &mut a, false);
    let id = put(&mut net, &mut a, "a", b"a");
    sync(&mut net, &mut b);
    assert_eq!(b.delete(&[id], net.now), Err(CircleError::NotYours));
    assert_eq!(b.bin(&[id], net.now), Err(CircleError::NotYours));
    // A device that says so all the same is not believed.
    b.say(bud_core::circle_book::CircleOp::Gone {
        versions: vec![id],
        when: net.now,
    });
    net.with(&M, |kit| b.flush(kit)).unwrap();
    sync(&mut net, &mut a);
    assert_eq!(a.files().row(&id).unwrap().fate, Fate::Kept);
    a.delete(&[id], net.now).unwrap();
    net.with(&M, |kit| a.flush(kit)).unwrap();
    sync(&mut net, &mut b);
    assert_eq!(read(&mut net, &mut b, &id), Err(CircleError::Deleted));
}

#[test]
fn an_unshared_file_leaves_the_circle() {
    let mut net = network();
    let mut home = founded(&net, true);
    let mut family = founded(&net, false);
    let mut friend = joined(&mut net, &mut family, false);
    for (name, content) in [("small", noise(1, 50_000)), ("large", noise(2, 13_000_000))] {
        let id = put(&mut net, &mut home, name, &content);
        let there = net
            .with(&M, |kit| share(kit, &mut home, &mut family, &id))
            .unwrap()
            .version();
        net.with(&M, |kit| family.flush(kit)).unwrap();
        sync(&mut net, &mut friend);
        let shown = friend.files().row(&there).unwrap().version.at.clone();
        assert_eq!(read(&mut net, &mut friend, &there).unwrap(), content);
        net.with(&M, |kit| unshare(kit, &mut home, &mut family, &id, &there))
            .unwrap();
        net.with(&M, |kit| family.flush(kit)).unwrap();
        sync(&mut net, &mut friend);
        assert_eq!(
            read(&mut net, &mut friend, &there),
            Err(CircleError::Deleted)
        );
        assert_eq!(read(&mut net, &mut home, &id).unwrap(), content);
        // What the friend was shown is not where the file is now.
        let now = home.files().row(&id).unwrap().version.at.clone();
        assert_ne!(now, shown);
        if let Place::Volumes(parts) = &now {
            assert!(parts.iter().all(|p| match &p.volume {
                bud_core::circle_book::Holder::Own(at) => home.has_key(*at),
                bud_core::circle_book::Holder::Given { .. } => false,
            }));
        }
    }
}

// ------------------------------------------------------------ recovery

fn root() -> DataRoot {
    DataRoot::from_seed(&[42; 32])
}

#[test]
fn a_device_writes_the_recovery_box_and_cannot_open_it() {
    let mut net = network();
    let mut a = founded(&net, true);
    let id = put(&mut net, &mut a, "a", b"mine");
    let mut safe = RecoveryBox::new(&root()).unwrap();
    for keys in a.epoch_keys() {
        safe.put(&keys).unwrap();
    }
    net.with(&M, |kit| safe.flush(kit)).unwrap();
    assert!(!safe.waits());
    // What the device keeps of the box holds no key of an epoch.
    let kept = serde_json::to_string(&safe).unwrap();
    let keys = serde_json::to_string(&a.epoch_keys()).unwrap();
    let secret = keys
        .split('[')
        .filter(|part| part.matches(',').count() >= 31)
        .map(|part| part.split(']').next().unwrap())
        .collect::<Vec<_>>();
    assert!(!secret.is_empty());
    assert!(secret.iter().all(|s| !kept.contains(*s)));
    // The root opens it.
    let restored = net.with(&M, |kit| restore(kit, &root())).unwrap();
    let mut again = Circle::recovered(restored[a.id()].clone(), net.now).unwrap();
    sync(&mut net, &mut again);
    assert_eq!(read(&mut net, &mut again, &id).unwrap(), b"mine");
    let other = net
        .with(&M, |kit| restore(kit, &DataRoot::from_seed(&[1; 32])))
        .unwrap();
    assert!(other.is_empty());
}

#[test]
fn three_of_five_guardians_restore_every_circle() {
    let mut net = network();
    let mut home = founded(&net, true);
    let mut family = founded(&net, false);
    let one = put(&mut net, &mut home, "one", b"one");
    let two = put(&mut net, &mut family, "two", b"two");
    let mut safe = RecoveryBox::new(&root()).unwrap();
    for keys in home.epoch_keys().iter().chain(&family.epoch_keys()) {
        safe.put(keys).unwrap();
    }
    net.with(&M, |kit| safe.flush(kit)).unwrap();
    let shares = root()
        .guardian_shares(3, 5, &mut |out| out.copy_from_slice(&noise(7, out.len())))
        .unwrap();
    assert!(DataRoot::recover(&shares[..2]).is_err());
    let few: Vec<GuardianShare> = [&shares[4], &shares[0], &shares[2]]
        .into_iter()
        .map(|s| GuardianShare::from_bytes(&s.to_bytes()).unwrap())
        .collect();
    let back = DataRoot::recover(&few).unwrap();
    let all = net.with(&M, |kit| restore(kit, &back)).unwrap();
    assert_eq!(all.len(), 2);
    for (circle, id, content) in [(&home, one, b"one"), (&family, two, b"two")] {
        let mut again = Circle::recovered(all[circle.id()].clone(), net.now).unwrap();
        sync(&mut net, &mut again);
        assert_eq!(read(&mut net, &mut again, &id).unwrap(), content);
        assert_eq!(again.is_personal(), circle.is_personal());
    }
}

#[test]
fn a_restored_wallet_finds_every_volume_from_its_tags() {
    let mut net = network();
    let mut a = founded(&net, true);
    let mut ids = Vec::new();
    for turn in 0..3u8 {
        for n in 0..5u8 {
            let content = vec![turn * 16 + n; 40];
            let id = put(&mut net, &mut a, &format!("{turn}-{n}"), &content);
            ids.push((id, content));
        }
        let mut b = joined(&mut net, &mut a, true);
        ids.push((put(&mut net, &mut b, "b", &[turn; 9]), vec![turn; 9]));
        sync(&mut net, &mut a);
    }
    // Volumes that were joined and let go leave holes among the numbers.
    net.with(&M, |kit| a.tidy(kit)).unwrap();
    for object in a.to_renew(net.now + TERM - DAY) {
        net.renew(&object).unwrap();
    }
    let mut safe = RecoveryBox::new(&root()).unwrap();
    for keys in a.epoch_keys() {
        safe.put(&keys).unwrap();
    }
    net.now += TERM - 2 * DAY;
    net.with(&M, |kit| safe.flush(kit)).unwrap();
    // b's own volumes are renewed by b.
    let theirs: Vec<_> = net.volumes.keys().copied().collect();
    for object in theirs {
        let v = &net.volumes[&object];
        if v.standing.end > net.now && v.standing.end - net.now < 3 * DAY {
            net.renew(&object);
        }
    }
    net.now += 3 * DAY;
    let keys = net.with(&M, |kit| restore(kit, &root())).unwrap();
    let mut again = Circle::recovered(keys[a.id()].clone(), net.now).unwrap();
    sync(&mut net, &mut again);
    for (id, content) in ids {
        assert_eq!(read(&mut net, &mut again, &id).unwrap(), content);
    }
    assert!(net.asked.len() as u64 > u64::from(LAST_TAGS));
}

#[test]
fn the_recovery_sheet_is_one_scene() {
    let words = "sekiz kelimelik uzun bir parola";
    let page = sheet(&root(), words).unwrap();
    assert_eq!(page.len(), SYMBOL);
    assert_eq!(open_sheet(&page, words).unwrap(), root());
    assert!(open_sheet(&page, "another passphrase").is_none());
    let mut changed = page.clone();
    changed[60] ^= 1;
    assert!(open_sheet(&changed, words).is_none());
    changed = page;
    changed[SYMBOL - 1] = 1;
    assert!(open_sheet(&changed, words).is_none());
    assert!(sheet(&root(), "short").is_err());
}

#[test]
fn a_stolen_device_reads_nothing_written_after_its_removal() {
    let mut net = network();
    let mut a = founded(&net, true);
    let mut phone = joined(&mut net, &mut a, true);
    let mut safe = RecoveryBox::new(&root()).unwrap();
    put(&mut net, &mut a, "before", b"before");
    sync(&mut net, &mut phone);
    let number = phone.device();
    net.with(&M, |kit| a.remove(kit, vec![number])).unwrap();
    let after = put(&mut net, &mut a, "after", b"after");
    for keys in a.epoch_keys() {
        safe.put(&keys).unwrap();
    }
    net.with(&M, |kit| safe.flush(kit)).unwrap();
    // The thief has everything the phone kept: its circle and the box.
    let _ = net.with(&M, |kit| phone.sync(kit));
    assert_eq!(
        read(&mut net, &mut phone, &after),
        Err(CircleError::Unknown)
    );
    let at = a.files().row(&after).unwrap().version.at.clone();
    assert!(at.volumes().all(|v| !phone.has_key(v)));
}

#[test]
fn what_was_there_before_is_sealed_again_when_it_is_asked_for() {
    let mut net = network();
    let mut a = founded(&net, false);
    let mut b = joined(&mut net, &mut a, true);
    let mut out = joined(&mut net, &mut a, true);
    // Small files of one volume, one over several volumes, one deleted, one
    // of another member.
    let small: Vec<_> = (0..3u64)
        .map(|n| stage(&mut net, &mut a, &format!("s{n}"), &noise(n, 9_000)))
        .collect();
    net.with(&M, |kit| a.flush(kit)).unwrap();
    let long = noise(77, 12_000_000);
    let big = put(&mut net, &mut a, "big", &long);
    assert!(a.pieces(&big).unwrap() > 1);
    let gone = put(&mut net, &mut a, "gone", b"gone");
    a.delete(&[gone], net.now).unwrap();
    net.with(&M, |kit| a.flush(kit)).unwrap();
    sync(&mut net, &mut b);
    let theirs = put(&mut net, &mut b, "theirs", b"theirs");
    for circle in [&mut a, &mut b, &mut out] {
        sync(&mut net, circle);
    }
    let number = out.device();
    net.with(&M, |kit| a.remove(kit, vec![number])).unwrap();
    let epoch = a.epoch();
    let before: Vec<_> = net.standing().map(|v| v.standing.object).collect();

    assert!(net.with(&M, |kit| a.seal_again(kit)).unwrap() > 1);
    assert_eq!(net.with(&M, |kit| a.seal_again(kit)), Ok(0), "once");
    let _ = net.with(&M, |kit| out.sync(kit));
    sync(&mut net, &mut b);
    let files = a.files();
    for (id, content) in small
        .iter()
        .enumerate()
        .map(|(n, id)| (id, noise(n as u64, 9_000)))
        .chain([(&big, long)])
    {
        let at: Vec<_> = files.row(id).unwrap().version.at.volumes().collect();
        assert!(!at.is_empty() && at.iter().all(|v| v.epoch == epoch));
        assert!(at.iter().all(|v| !out.has_key(*v)));
        assert_eq!(read(&mut net, &mut a, id).unwrap(), content);
        assert_eq!(read(&mut net, &mut b, id).unwrap(), content);
    }
    // A deleted file is not brought back, and everybody looks after their own.
    assert_eq!(read(&mut net, &mut b, &gone), Err(CircleError::Deleted));
    let at = |c: &Circle| c.files().row(&theirs).unwrap().version.at.volumes().next();
    assert!(at(&a).unwrap().epoch < epoch);
    assert_eq!(net.with(&M, |kit| b.seal_again(kit)), Ok(1));
    sync(&mut net, &mut a);
    assert_eq!(at(&a).unwrap().epoch, epoch);
    assert_eq!(read(&mut net, &mut a, &theirs).unwrap(), b"theirs");
    // Of the old volumes only the small records of the members are renewed.
    let near = net.now + TERM - DAY;
    let renewed = [a.to_renew(near), b.to_renew(near)].concat();
    let large = |o: &bud_circle::Hash| net.volumes[o].standing.class != Class::S;
    assert!(before.iter().any(large) && renewed.iter().any(large));
    assert!(!renewed.iter().any(|o| before.contains(o) && large(o)));
}

// ------------------------------------------------------------- deleting

#[test]
fn a_deleted_file_has_no_key_on_any_device_after_seven_days() {
    let mut net = network();
    let mut a = founded(&net, true);
    let mut b = joined(&mut net, &mut a, true);
    let gone = stage(&mut net, &mut a, "gone", b"gone");
    let kept = put(&mut net, &mut a, "kept", b"kept");
    sync(&mut net, &mut b);
    let at: Vec<_> = a.files().row(&gone).unwrap().version.at.volumes().collect();
    a.delete(&[gone], net.now).unwrap();
    net.with(&M, |kit| a.flush(kit)).unwrap();
    sync(&mut net, &mut b);
    assert_eq!(read(&mut net, &mut b, &gone), Err(CircleError::Deleted));
    net.now += 6 * DAY + 3_600;
    net.with(&M, |kit| a.tidy(kit)).unwrap();
    net.with(&M, |kit| b.tidy(kit)).unwrap();
    net.now += DAY - 3_600;
    net.with(&M, |kit| a.tidy(kit)).unwrap();
    net.with(&M, |kit| b.tidy(kit)).unwrap();
    for circle in [&mut a, &mut b] {
        assert!(at.iter().all(|v| !circle.has_key(*v)));
        assert_eq!(read(&mut net, circle, &kept).unwrap(), b"kept");
    }
}

#[test]
fn a_deleted_file_leaves_the_network_within_one_season() {
    let mut net = network();
    let mut a = founded(&net, true);
    let gone = put(&mut net, &mut a, "gone", &noise(1, 500_000));
    a.delete(&[gone], net.now).unwrap();
    net.with(&M, |kit| a.flush(kit)).unwrap();
    net.now += 7 * DAY;
    net.with(&M, |kit| a.tidy(kit)).unwrap();
    for _ in 0..4 {
        net.now += 25 * DAY;
        net.with(&M, |kit| a.tidy(kit)).unwrap();
        for object in a.to_renew(net.now) {
            assert_eq!(net.volumes[&object].standing.class, Class::S);
            let end = net.renew(&object).unwrap();
            a.renewed(&object, end);
        }
    }
    assert!(net.standing().all(|v| v.standing.class == Class::S));
}

#[test]
fn what_leans_on_a_deleted_file_stands_alone_first() {
    let mut net = network();
    let mut a = founded(&net, true);
    let mut text = Vec::new();
    for n in 0..1_500u64 {
        text.extend(hex::encode(noise(n, 60)).bytes());
        text.push(b'\n');
    }
    let first = put(&mut net, &mut a, "v1", &text);
    text.extend_from_slice(b"more\n");
    let new = New {
        name: "v2".into(),
        kind: "text/plain".into(),
        time: net.now,
        over: vec![first],
    };
    let second = net.with(&M, |kit| a.add(kit, new, text.clone())).unwrap();
    net.with(&M, |kit| a.flush(kit)).unwrap();
    a.delete(&[first], net.now).unwrap();
    net.now += 7 * DAY;
    net.with(&M, |kit| a.tidy(kit)).unwrap();
    assert_eq!(read(&mut net, &mut a, &second).unwrap(), text);
}

#[test]
fn a_report_opens_one_item_and_no_other() {
    let mut net = network();
    let mut a = founded(&net, true);
    stage(&mut net, &mut a, "private", b"nobody sees this");
    let bad = put(&mut net, &mut a, "bad", b"reported");
    let report = net
        .with(&M, |kit| report::of(kit, &mut a, &bad, "it is stolen"))
        .unwrap();
    let meta = net.volumes[&report.object].meta;
    let item = report.check(&meta).unwrap();
    assert_eq!(item.body, b"reported");
    assert_eq!(item.kind, item_kind::FILE);
    let bytes = serde_json::to_string(&report).unwrap();
    assert!(!bytes.contains(&hex::encode(b"nobody sees this")));
    assert!(!bytes.contains(&hex::encode(b"private")));
}

#[test]
fn a_report_cannot_show_content_the_seal_does_not_hold() {
    let mut net = network();
    let mut a = founded(&net, true);
    let good = put(&mut net, &mut a, "good", b"innocent");
    let report = net
        .with(&M, |kit| report::of(kit, &mut a, &good, ""))
        .unwrap();
    let meta = net.volumes[&report.object].meta;
    let text = serde_json::to_string(&report).unwrap();
    let forged = text.replace(&hex::encode(b"innocent"), &hex::encode(b"criminal"));
    let forged: Report = serde_json::from_str(&forged).unwrap();
    assert!(forged.check(&meta).is_err());
    // Nor may a row be made up for it.
    let mut b = founded(&net, true);
    let evil = put(&mut net, &mut b, "evil", b"criminal");
    let mut other = net
        .with(&M, |kit| report::of(kit, &mut b, &evil, ""))
        .unwrap();
    other.object = report.object;
    assert!(other.check(&meta).is_err());
}

// ---------------------------------------------------------------- links

fn given() -> Given {
    Given {
        name: "letter.txt".into(),
        kind: "text/plain".into(),
        content: b"dear friend".to_vec(),
    }
}

#[test]
fn a_link_opens_one_file_and_no_other() {
    let mut net = network();
    let (one, two) = (Link::new(false, 0), Link::new(true, net.now + DAY));
    let first = net
        .with(&M, |kit| bud_circle::link::write(kit, &one, &given(), ""))
        .unwrap()
        .object;
    let second = net
        .with(&M, |kit| {
            bud_circle::link::write(kit, &two, &given(), "a passphrase")
        })
        .unwrap()
        .object;
    let open = |link: &Link, object: &[u8; 32], passphrase: &str, now: u64| {
        let items = match link.open(&net.volumes[object].bytes, passphrase, now)? {
            Inside::Items(items) => items,
            Inside::Film(film) => bud_circle::shelf::Machine::play(&M, &film, &[]).unwrap(),
        };
        bud_core::link::given(&items)
    };
    let one = Link::parse(&format!("https://gate.example{}", one.path())).unwrap();
    assert_eq!(open(&one, &first, "", net.now), Ok(given()));
    assert!(open(&one, &second, "", net.now).is_err());
    let two = Link::parse(&two.path()).unwrap();
    assert!(two.locked);
    assert!(open(&two, &second, "wrong", net.now).is_err());
    assert_eq!(open(&two, &second, "a passphrase", net.now), Ok(given()));
    assert_eq!(
        open(&two, &second, "a passphrase", net.now + 2 * DAY),
        Err(LinkError::Ended)
    );
    // Its last day is part of the key: it cannot be taken off the address.
    let longer = two.path().replace(&format!("p{:x}", two.until), "p0");
    let longer = Link::parse(&longer).unwrap();
    assert!(open(&longer, &second, "a passphrase", net.now + 2 * DAY).is_err());
}

#[test]
fn a_revoked_link_opens_nothing() {
    let mut net = network();
    let link = Link::new(false, 0);
    let object = net
        .with(&M, |kit| bud_circle::link::write(kit, &link, &given(), ""))
        .unwrap()
        .object;
    let find = |net: &mut Network| bud_circle::shelf::Shelf::find(net, &link.tag()).unwrap();
    assert!(matches!(
        find(&mut net),
        bud_circle::shelf::Found::Volume(_)
    ));
    // Taking it back closes the volume; nobody renews it.
    net.volumes.remove(&object);
    assert_eq!(find(&mut net), bud_circle::shelf::Found::Lapsed);
}

#[test]
fn a_link_key_never_reaches_the_gateway() {
    let link = Link::new(false, 0);
    let path = link.path();
    let (sent, kept) = path.split_once('#').unwrap();
    // A browser sends what stands before `#`. The key is not in it, nor is
    // anything the key could be found from but by trying every key.
    assert_eq!(sent, format!("/c/{}", hex::encode(link.tag())));
    assert!(!sent.contains(&kept[..16]));
    assert!(Link::parse(sent).is_none());
    // Another key does not fit the tag.
    let mut wrong = path.clone().into_bytes();
    let at = path.find('#').unwrap() + 1;
    wrong[at] = if wrong[at] == b'0' { b'1' } else { b'0' };
    assert!(Link::parse(core::str::from_utf8(&wrong).unwrap()).is_none());
}

// ---------------------------------------------------------- sealed NFTs

#[test]
fn a_receiver_walks_the_whole_way_before_it_takes_an_nft() {
    let mut net = network();
    let mut a = founded(&net, true);
    let id = put(&mut net, &mut a, "painting", b"a painting");
    let (item, object, proof) = net.with(&M, |kit| a.born(kit, &id)).unwrap();
    let meta = net.volumes[&object].meta;
    let first = (item.owner, item.owner_blind);
    let me = ([7; 32], [8; 16]);
    let hand = Handover::new(&item, object, proof, &[first], me);
    let hand = Handover::from_bytes(&hand.to_bytes().unwrap()).unwrap();
    let moved = |net: &Network, owner: &[u8; 32]| net.moved.get(owner).copied();
    // Before the giver has told the chain there is nothing to take.
    assert_eq!(
        hand.receive(&meta, &me, |o| moved(&net, o)),
        Err(HandoverError::History)
    );
    net.moved.insert(first.0, next_state(&item, &me));
    let got = hand.receive(&meta, &me, |o| moved(&net, o)).unwrap();
    assert_eq!(got.body, b"a painting");
    // The same NFT is not given to a second person.
    let other = ([9; 32], [9; 16]);
    let twice = Handover::new(&item, object, hand.proof.clone(), &[first], other);
    assert_eq!(
        twice.receive(&meta, &other, |o| moved(&net, o)),
        Err(HandoverError::History)
    );
    assert_eq!(
        hand.receive(&meta, &other, |o| moved(&net, o)),
        Err(HandoverError::NotYou)
    );
}

// --------------------------------------------------------- inheritance

#[test]
fn a_will_opens_with_five_of_seven_and_restores_what_was_left() {
    use bud_circle::inheritance::{wills, write, Clock, Will, WillError, WILL_KIND};
    use bud_core::board::reseal_share;
    use bud_core::grants::Capsule;
    use bud_core::hpke::HpkeKeyPair;

    let mut net = network();
    let mut home = founded(&net, true);
    let mut heirs = founded(&net, false);
    let mut heir = joined(&mut net, &mut heirs, false);
    let deed = put(&mut net, &mut home, "deed", b"the house is yours");
    let members: Vec<([u8; 32], HpkeKeyPair)> = (1..=7u8)
        .map(|n| ([n; 32], HpkeKeyPair::from_seed(&[n; 32]).unwrap()))
        .collect();
    let named: Vec<([u8; 32], Vec<u8>)> = members
        .iter()
        .map(|(m, k)| (*m, k.public_key().to_vec()))
        .collect();
    let clock = Clock {
        epoch: 1_000,
        per_day: 576,
    };
    let circles = home.epoch_keys();
    let new = |days| write(&circles, (&[3; 32], &[4; 32]), &named, days, clock);
    assert_eq!(new(10).err(), Some(WillError::Silence));
    assert_eq!(new(80).err(), Some(WillError::Silence));
    let (will, grant) = new(60).unwrap();
    assert_eq!(u64::from(grant.row.opens_at_epoch), 1_000 + 60 * 576);
    assert!(grant.row.expires_at_epoch <= 1_000 + 90 * 576);
    let id = net
        .with(&M, |kit| {
            let new = New {
                name: "will".into(),
                kind: WILL_KIND.into(),
                time: 0,
                over: Vec::new(),
            };
            heirs.add(kit, new, serde_json::to_vec(&will).unwrap())
        })
        .unwrap();
    net.with(&M, |kit| heirs.flush(kit)).unwrap();
    sync(&mut net, &mut heir);
    assert_eq!(wills(&heir), [id]);
    let read = read(&mut net, &mut heir, &id).unwrap();
    let will: Will = serde_json::from_slice(&read).unwrap();
    // The board releases to the heir's key once the silence is over.
    let mine = HpkeKeyPair::from_seed(&[9; 32]).unwrap();
    let capsule = Capsule::from_bytes(&hex::decode(will.capsule()).unwrap()).unwrap();
    let shares: Vec<([u8; 32], Vec<u8>)> = members
        .iter()
        .map(|(m, k)| {
            let share = reseal_share(&capsule, (m, k), &will.tag, mine.public_key());
            (*m, share.unwrap())
        })
        .collect();
    assert!(will.open(&mine, &shares[..4]).is_err());
    let left = will.open(&mine, &shares[1..6]).unwrap();
    let mut again = Circle::recovered(left[home.id()].clone(), net.now).unwrap();
    sync(&mut net, &mut again);
    let deed = net.with(&M, |kit| again.read(kit, &deed)).unwrap();
    assert_eq!(deed, b"the house is yours");
}
