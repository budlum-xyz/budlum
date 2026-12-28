//! Room on a phone, and archives of other services.
#![allow(clippy::unwrap_used)]

use bud_circle::circle::{Circle, New};
use bud_circle::memory::{Lines, Network};
use bud_core::circle_book::{Id, DAY};
use bud_core::wallet_data::Catalog;
use bud_sync::about::About;
use bud_sync::import::import;
use bud_sync::room::{make, order, Original, Phone};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Write};
use std::path::PathBuf;

const NOW: u64 = 1_800_000_000;

struct Handset {
    size: u64,
    files: BTreeMap<Id, Vec<u8>>,
    small: BTreeMap<Id, Option<Vec<u8>>>,
}

impl Phone for Handset {
    fn free(&mut self) -> io::Result<u64> {
        let used: usize = self.files.values().map(Vec::len).sum();
        Ok(self.size - used as u64)
    }

    fn read(&mut self, version: &Id) -> io::Result<Vec<u8>> {
        Ok(self.files[version].clone())
    }

    fn picture(&mut self, _: &Id) -> Option<Vec<u8>> {
        None
    }

    fn swap(&mut self, version: &Id, preview: Option<&[u8]>) -> io::Result<()> {
        self.files.remove(version);
        self.small.insert(*version, preview.map(<[u8]>::to_vec));
        Ok(())
    }
}

/// Bytes with nothing in common with those of another seed.
fn noise(seed: u32, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x.to_le_bytes()[0]
        })
        .collect()
}

/// A picture with the grain a lens leaves, which no format packs well.
fn photo(seed: u8) -> Vec<u8> {
    let grain = noise(u32::from(seed) + 1, 2_000 * 1_200);
    let picture = image::RgbImage::from_fn(2_000, 1_200, |x, y| {
        let g = grain[(y * 2_000 + x) as usize] % 16;
        let of = |v: u32| u8::try_from(v % 240).unwrap() + g;
        image::Rgb([of(u32::from(seed)), of(x / 8), of(y / 5)])
    });
    let mut out = io::Cursor::new(Vec::new());
    picture.write_to(&mut out, image::ImageFormat::Png).unwrap();
    out.into_inner()
}

struct Setting {
    net: Network,
    circle: Circle,
    phone: Handset,
    originals: Vec<Original>,
}

fn setting(files: Vec<(Vec<u8>, &str, u64)>) -> Setting {
    let mut net = Network {
        now: NOW,
        ..Network::default()
    };
    let mut circle = Circle::found(true, "mine", &Catalog::new(), NOW).unwrap();
    let mut phone = Handset {
        size: 0,
        files: BTreeMap::new(),
        small: BTreeMap::new(),
    };
    let mut originals = Vec::new();
    net.with(&Lines, |kit| {
        for (n, (content, kind, days)) in files.into_iter().enumerate() {
            let taken = NOW - days * DAY;
            let new = New {
                name: format!("{n}"),
                kind: kind.into(),
                time: taken,
                over: Vec::new(),
            };
            originals.push(Original {
                version: [0; 16],
                kind: kind.into(),
                len: content.len() as u64,
                taken,
                starred: false,
            });
            phone.size += content.len() as u64;
            let version = circle.add(kit, new, content.clone()).unwrap();
            originals.last_mut().unwrap().version = version;
            phone.files.insert(version, content);
        }
        circle.flush(kit).unwrap();
    });
    Setting {
        net,
        circle,
        phone,
        originals,
    }
}

impl Setting {
    fn make(&mut self, wanted: u64) -> Vec<Id> {
        self.net.with(&Lines, |kit| {
            make(
                kit,
                &mut self.circle,
                &mut self.phone,
                &self.originals,
                wanted,
            )
            .unwrap()
        })
    }
}

#[test]
fn an_original_leaves_the_phone_only_after_a_read_back() {
    let mut s = setting(vec![(noise(1, 50_000), "application/pdf", 100)]);
    let object = *s.net.volumes.keys().next().unwrap();
    // The holders have not said that they keep it.
    s.net.unsure.insert(object);
    assert!(s.make(1).is_empty());
    s.net.unsure.clear();
    // They said so, and give other bytes.
    let kept = s.net.volumes.get_mut(&object).unwrap();
    let whole = kept.bytes.clone();
    kept.bytes[100] ^= 1;
    assert!(s.make(1).is_empty());
    assert_eq!(s.phone.files.len(), 1);
    // Or nothing at all.
    let away = s.net.volumes.remove(&object).unwrap();
    assert!(s.make(1).is_empty());
    s.net.volumes.insert(object, away);
    s.net.volumes.get_mut(&object).unwrap().bytes = whole;
    let before = s.net.asked.len();
    assert_eq!(s.make(1).len(), 1);
    assert!(s.net.asked[before..].iter().any(|a| a.starts_with("read ")));
    assert!(s.phone.files.is_empty());
}

#[test]
fn a_freed_photo_opens_from_its_preview() {
    let content = photo(9);
    let mut s = setting(vec![(content.clone(), "image/png", 100)]);
    let gone = s.make(1);
    assert_eq!(gone.len(), 1);
    let small = s.phone.small[&gone[0]].clone().unwrap();
    assert!(small.len() < content.len());
    let small = image::load_from_memory(&small).unwrap();
    assert_eq!((small.width(), small.height()), (1_024, 614));
    // A touch, and the photo itself streams in, bit for bit.
    let back = s.net.with(&Lines, |kit| {
        let pieces = s.circle.pieces(&gone[0]).unwrap();
        (0..pieces)
            .flat_map(|n| s.circle.piece(kit, &gone[0], n).unwrap())
            .collect::<Vec<u8>>()
    });
    assert_eq!(back, content);
    // A picture whose preview would take as much room stays.
    let mut dot = io::Cursor::new(Vec::new());
    image::RgbImage::new(8, 8)
        .write_to(&mut dot, image::ImageFormat::Png)
        .unwrap();
    let mut s = setting(vec![(dot.into_inner(), "image/png", 100)]);
    assert!(s.make(1).is_empty());
    // A film nobody can make a picture of stays.
    let mut s = setting(vec![(noise(3, 9_000), "video/mp4", 100)]);
    assert!(s.make(1).is_empty());
}

#[test]
fn the_last_thirty_days_never_leave_the_phone() {
    let mut s = setting(vec![
        (noise(1, 9_000), "application/pdf", 29),
        (noise(2, 9_000), "application/pdf", 31),
        (noise(3, 9_000), "application/pdf", 400),
    ]);
    s.originals[2].starred = true;
    let gone = s.make(u64::MAX);
    assert_eq!(gone, [s.originals[1].version]);
    assert_eq!(s.phone.files.len(), 2);
}

#[test]
fn a_phone_keeps_the_space_its_owner_asked_for() {
    let mut s = setting(vec![
        (noise(1, 10_000), "application/pdf", 40),
        (noise(2, 90_000), "application/pdf", 900),
        (noise(3, 60_000), "application/pdf", 800),
        (noise(4, 1_000), "application/pdf", 900),
    ]);
    let first: Vec<u64> = order(&s.originals, NOW).iter().map(|o| o.len).collect();
    assert_eq!(first, [90_000, 60_000, 1_000, 10_000]);
    assert_eq!(s.make(100_000).len(), 2);
    assert_eq!(s.phone.free().unwrap(), 150_000);
    assert!(s.make(100_000).is_empty(), "no more leaves than was asked");
}

fn zip(files: &[(&str, &[u8])], dir: &std::path::Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    let mut out = zip::ZipWriter::new(File::create(&path).unwrap());
    for (name, body) in files {
        let options = zip::write::SimpleFileOptions::default();
        out.start_file(*name, options).unwrap();
        out.write_all(body).unwrap();
    }
    out.finish().unwrap();
    path
}

#[test]
fn a_takeout_archive_imports_without_being_unpacked() {
    let dir = tempfile::tempdir().unwrap();
    let side = br#"{"title":"beach.jpg","description":"the first day",
        "photoTakenTime":{"timestamp":"1500000000","formatted":"x"},
        "geoData":{"latitude":38.4237,"longitude":27.1428,"altitude":0.0},"favorited":true}"#;
    let picture = noise(5, 5_000);
    let edited = noise(6, 5_000);
    let first = zip(
        &[
            ("Takeout/Google Photos/Photos from 2017/beach.jpg", &picture),
            (
                "Takeout/Google Photos/Photos from 2017/beach-edited.jpg",
                &edited,
            ),
            ("Takeout/Google Photos/Izmir/beach.jpg", &picture),
            ("Takeout/Drive/list.json", b"[1, 2]"),
            ("../../up.txt", b"up"),
        ],
        dir.path(),
        "takeout-001.zip",
    );
    // The date lies in another part, which is a tar.
    let second = dir.path().join("takeout-002.tgz");
    let gz =
        flate2::write::GzEncoder::new(File::create(&second).unwrap(), flate2::Compression::fast());
    let mut tar = tar::Builder::new(gz);
    let mut header = tar::Header::new_gnu();
    header.set_size(side.len() as u64);
    header.set_mode(0o644);
    tar.append_data(
        &mut header,
        "Takeout/Google Photos/Photos from 2017/beach.jpg.supplemental-metadata.json",
        &side[..],
    )
    .unwrap();
    tar.into_inner().unwrap().finish().unwrap();
    let mut net = Network {
        now: NOW,
        ..Network::default()
    };
    let mut circle = Circle::found(true, "mine", &Catalog::new(), NOW).unwrap();
    let archives = [first, second];
    let did = net
        .with(&Lines, |kit| import(kit, &mut circle, &archives))
        .unwrap();
    assert_eq!((did.files, did.known, did.dated), (4, 1, 3));
    assert_eq!(did.left, Vec::<String>::new());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    let files = circle.files();
    let named = files.named();
    let names: Vec<&str> = named.keys().map(String::as_str).collect();
    assert_eq!(
        names,
        [
            "Drive/list.json",
            "Google Photos/Photos from 2017/beach-edited.jpg",
            "Google Photos/Photos from 2017/beach.jpg",
            "about",
            "up.txt",
        ]
    );
    let beach = named["Google Photos/Photos from 2017/beach.jpg"];
    assert_eq!(beach.version.time, 1_500_000_000);
    let about = net
        .with(&Lines, |kit| About::all(kit, &mut circle))
        .unwrap();
    let known = &about[&hex::encode(beach.version.version)];
    assert_eq!(known.place, Some((38_423_700, 27_142_800)));
    assert_eq!(known.words, "the first day");
    assert!(known.starred);
    let back = net
        .with(&Lines, |kit| circle.read(kit, &beach.version.version))
        .unwrap();
    assert_eq!(back, picture, "the photo keeps its bytes");
    // Once more: everything is there.
    let did = net
        .with(&Lines, |kit| import(kit, &mut circle, &archives))
        .unwrap();
    assert_eq!((did.files, did.known), (0, 5));
}

/// Finds a shared stretch by the lines it holds, as [`Lines`] writes it.
struct Traced;

impl bud_circle::shelf::Machine for Traced {
    fn write(&self, content: &[u8], sources: &[Vec<u8>]) -> Option<Vec<u8>> {
        Lines.write(content, sources)
    }

    fn play(&self, film: &[u8], sources: &[Vec<u8>]) -> Result<Vec<u8>, String> {
        Lines.play(film, sources)
    }

    fn traces(&self, content: &[u8]) -> (Vec<String>, Vec<String>) {
        Lines.traces(content)
    }
}

#[test]
fn an_import_finds_the_edits_of_its_own_clips() {
    let dir = tempfile::tempdir().unwrap();
    let line = |seed: u32| {
        let mut l: Vec<u8> = noise(seed, 200).iter().map(|b| b'a' + b % 26).collect();
        l.push(b'\n');
        l
    };
    let clip: Vec<u8> = (0..15_000).flat_map(|n| line(n + 1)).collect();
    // The cut film: two stretches of the clip and a title.
    let half = 5_000 * 201;
    let cut = [&clip[..half], b"title\n", &clip[2 * half..]].concat();
    let stamp = |name: &str, at: u64| {
        format!(r#"{{"title":"{name}","photoTakenTime":{{"timestamp":"{at}"}}}}"#).into_bytes()
    };
    let (late, early) = (stamp("a-film.mov", 2_000), stamp("clip.mov", 1_000));
    // The film comes first in the archive and was made last.
    let path = zip(
        &[
            ("a-film.mov", &cut),
            ("a-film.mov.json", &late),
            ("clip.mov", &clip),
            ("clip.mov.json", &early),
        ],
        dir.path(),
        "x.zip",
    );
    let brought = |archives: &[PathBuf]| {
        let mut net = Network {
            now: NOW,
            ..Network::default()
        };
        let mut circle = Circle::found(true, "mine", &Catalog::new(), NOW).unwrap();
        let did = net
            .with(&Traced, |kit| import(kit, &mut circle, archives))
            .unwrap();
        for row in circle.files().named().values() {
            net.with(&Traced, |kit| circle.read(kit, &row.version.version))
                .unwrap();
        }
        (did.files, net.brought)
    };
    let alone = zip(&[("clip.mov", &clip)], dir.path(), "y.zip");
    let (one, clip_cost) = brought(&[alone]);
    let (two, both_cost) = brought(&[path]);
    assert_eq!((one, two), (1, 2));
    assert!(
        both_cost - clip_cost < cut.len() as u64 / 2,
        "{clip_cost} and then {both_cost}"
    );
}
