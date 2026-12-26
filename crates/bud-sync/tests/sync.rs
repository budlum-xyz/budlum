//! Folders of two devices over one network in memory.
#![allow(clippy::unwrap_used)]

use bud_circle::circle::Circle;
use bud_circle::memory::{Lines, Network};
use bud_circle::tree::Joiner;
use bud_core::circle_book::DAY;
use bud_core::wallet_data::Catalog;
use bud_sync::export::export;
use bud_sync::folder::{path_of, restore, sync, Did, Memory};
use bud_sync::search::Index;
use std::fs;
use std::path::Path;

struct Device {
    circle: Circle,
    dir: tempfile::TempDir,
    memory: Memory,
}

impl Device {
    fn new(circle: Circle) -> Self {
        Self {
            circle,
            dir: tempfile::tempdir().unwrap(),
            memory: Memory::default(),
        }
    }

    fn sync(&mut self, net: &mut Network) -> Did {
        net.now += 60;
        net.with(&Lines, |kit| {
            sync(kit, &mut self.circle, self.dir.path(), &mut self.memory)
        })
        .unwrap()
    }

    fn write(&self, name: &str, content: &[u8]) {
        let path = self.dir.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn read(&self, name: &str) -> Option<Vec<u8>> {
        fs::read(self.dir.path().join(name)).ok()
    }

    /// Everything in the folder.
    fn all(&self) -> Vec<(String, Vec<u8>)> {
        fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.ends_with(".bud") {
                    continue;
                }
                if path.is_dir() {
                    walk(root, &path, out);
                } else {
                    let name = path.strip_prefix(root).unwrap().display().to_string();
                    out.push((name, fs::read(&path).unwrap()));
                }
            }
        }
        let mut out = Vec::new();
        walk(self.dir.path(), self.dir.path(), &mut out);
        out.sort();
        out
    }
}

fn two() -> (Network, Device, Device) {
    let mut net = Network {
        now: 1_800_000_000,
        ..Network::default()
    };
    let mut a = Circle::found(true, "mine", &Catalog::new(), net.now).unwrap();
    let joiner = Joiner::new().unwrap();
    let package = joiner.key_package.clone();
    let invitation = net
        .with(&Lines, |kit| a.invite(kit, vec![package], true))
        .unwrap();
    let b = Circle::join(joiner, &invitation, net.now).unwrap();
    (net, Device::new(a), Device::new(b))
}

#[test]
fn two_devices_converge_after_offline_edits() {
    let (mut net, mut a, mut b) = two();
    a.write("notes/one.txt", b"one");
    a.write("two.txt", b"two");
    a.write("three.txt", b"three");
    assert_eq!(a.sync(&mut net).sent.len(), 3);
    assert_eq!(b.sync(&mut net).written.len(), 3);
    assert_eq!(a.all(), b.all());
    // Both are away: one edits and moves, the other deletes and adds.
    a.write("notes/one.txt", b"one, longer");
    fs::rename(a.dir.path().join("two.txt"), a.dir.path().join("zwei.txt")).unwrap();
    fs::remove_file(b.dir.path().join("three.txt")).unwrap();
    b.write("four.txt", b"four");
    for _ in 0..2 {
        a.sync(&mut net);
        b.sync(&mut net);
    }
    assert_eq!(a.all(), b.all());
    let names: Vec<String> = a.all().into_iter().map(|(n, _)| n).collect();
    assert_eq!(names, ["four.txt", "notes/one.txt", "zwei.txt"]);
    assert_eq!(b.read("notes/one.txt").unwrap(), b"one, longer");
    // A moved file stays the same file.
    let files = a.circle.files();
    let moved = files.named()["zwei.txt"].version.file;
    assert_eq!(files.history(&moved).len(), 2);
    // Nothing is left to do.
    assert_eq!(a.sync(&mut net), Did::default());
    assert_eq!(b.sync(&mut net), Did::default());
}

#[test]
fn a_conflict_keeps_both_files() {
    let (mut net, mut a, mut b) = two();
    a.write("doc.txt", b"start");
    a.sync(&mut net);
    b.sync(&mut net);
    a.write("doc.txt", b"start, by a");
    b.write("doc.txt", b"start, and by b");
    for _ in 0..2 {
        a.sync(&mut net);
        b.sync(&mut net);
    }
    assert_eq!(a.all(), b.all());
    let contents: Vec<Vec<u8>> = a.all().into_iter().map(|(_, c)| c).collect();
    assert_eq!(contents.len(), 2);
    assert!(contents.contains(&b"start, by a".to_vec()));
    assert!(contents.contains(&b"start, and by b".to_vec()));
    assert!(a.read("doc.txt").is_some());
    // An edit wins over a deletion that had not seen it.
    b.write("doc.txt", b"edited once more");
    fs::remove_file(a.dir.path().join("doc.txt")).unwrap();
    b.sync(&mut net);
    a.sync(&mut net);
    assert_eq!(a.read("doc.txt").unwrap(), b"edited once more");
}

#[test]
fn a_file_removed_today_comes_back_within_thirty_days() {
    let (mut net, mut a, mut b) = two();
    a.write("photo.raw", b"a photo");
    a.sync(&mut net);
    b.sync(&mut net);
    fs::remove_file(b.dir.path().join("photo.raw")).unwrap();
    assert_eq!(b.sync(&mut net).binned, ["photo.raw"]);
    assert_eq!(a.sync(&mut net).binned, ["photo.raw"]);
    assert!(a.read("photo.raw").is_none());
    net.now += 29 * DAY;
    net.with(&Lines, |kit| a.circle.tidy(kit)).unwrap();
    restore(&mut a.circle, "photo.raw", net.now).unwrap();
    a.sync(&mut net);
    b.sync(&mut net);
    assert_eq!(a.read("photo.raw").unwrap(), b"a photo");
    assert_eq!(b.read("photo.raw").unwrap(), b"a photo");
    // After thirty days it is gone.
    fs::remove_file(a.dir.path().join("photo.raw")).unwrap();
    a.sync(&mut net);
    net.now += 31 * DAY;
    net.with(&Lines, |kit| a.circle.tidy(kit)).unwrap();
    assert!(restore(&mut a.circle, "photo.raw", net.now).is_err());
}

#[test]
fn a_name_from_another_device_stays_inside_the_folder() {
    let root = Path::new("/tmp/x");
    assert_eq!(path_of(root, "a/b"), Some(root.join("a/b")));
    for bad in [
        "",
        "/etc/passwd",
        "../up",
        "a/../../up",
        "a//b",
        ".",
        "a\\b",
        "c:x",
        ".bud/coming",
        "a\n",
        "end.",
    ] {
        assert_eq!(path_of(root, bad), None, "{bad:?}");
    }
    // Not through a link either.
    let (mut net, mut a, mut b) = two();
    a.write("way/out.txt", b"x");
    a.sync(&mut net);
    #[cfg(unix)]
    {
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), b.dir.path().join("way")).unwrap();
        let did = net.with(&Lines, |kit| {
            sync(kit, &mut b.circle, b.dir.path(), &mut b.memory)
        });
        assert!(did.is_err());
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
    }
    let _ = &mut b;
}

#[test]
fn an_export_opens_without_budlum() {
    let (mut net, mut a, _) = two();
    a.write("notes/one.txt", b"first");
    a.sync(&mut net);
    a.write("notes/one.txt", b"second");
    a.write("two.bin", &[0, 1, 2]);
    a.sync(&mut net);
    let out = tempfile::tempdir().unwrap();
    let path = out.path().join("export.tar");
    let done = net
        .with(&Lines, |kit| {
            export(kit, &mut a.circle, fs::File::create(&path).unwrap())
        })
        .unwrap();
    assert_eq!((done.files, done.versions), (2, 1));
    // Any computer's own program opens it.
    let status = std::process::Command::new("tar")
        .args(["-xf", "export.tar"])
        .current_dir(out.path())
        .status()
        .unwrap();
    assert!(status.success());
    let read = |name: &str| fs::read(out.path().join(name)).unwrap();
    assert_eq!(read("files/notes/one.txt"), b"second");
    assert_eq!(read("files/two.bin"), [0, 1, 2]);
    let journal: serde_json::Value = serde_json::from_slice(&read("journal.json")).unwrap();
    assert_eq!(journal.as_array().unwrap().len(), 3);
    let old = journal
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|l| l["path"].as_str())
        .find(|p| p.starts_with("versions/"))
        .unwrap();
    assert_eq!(read(old), b"first");
}

/// A PDF of one page with one line of text.
fn pdf(line: &str) -> Vec<u8> {
    use lopdf::content::{Content, Operation};
    use lopdf::{dictionary, Document, Object, Stream};
    let mut doc = Document::with_version("1.5");
    let pages = doc.new_object_id();
    let font = doc.add_object(dictionary! {
        "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Courier",
        "Encoding" => "WinAnsiEncoding",
    });
    let resources = doc.add_object(dictionary! { "Font" => dictionary! { "F1" => font } });
    let content = Content {
        operations: vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 12.into()]),
            Operation::new("Td", vec![100.into(), 600.into()]),
            Operation::new("Tj", vec![Object::string_literal(line)]),
            Operation::new("ET", vec![]),
        ],
    };
    let stream = doc.add_object(Stream::new(dictionary! {}, content.encode().unwrap()));
    let page = doc.add_object(dictionary! {
        "Type" => "Page", "Parent" => pages, "Contents" => stream,
    });
    doc.objects.insert(
        pages,
        Object::Dictionary(dictionary! {
            "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1,
            "Resources" => resources, "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        }),
    );
    let catalog = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
    doc.trailer.set("Root", catalog);
    doc.compress();
    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

fn names(files: &bud_core::circle_book::Files, found: &[[u8; 16]]) -> Vec<String> {
    found
        .iter()
        .map(|v| files.row(v).unwrap().version.name.clone())
        .collect()
}

#[test]
fn a_search_finds_a_word_inside_a_pdf() {
    let (mut net, mut a, _) = two();
    a.write("lease.pdf", &pdf("the landlord returns the deposit"));
    a.write("other.pdf", &pdf("nothing of that kind"));
    a.write("not.txt", b"a plain file");
    a.sync(&mut net);
    let mut index = Index::default();
    let read = net
        .with(&Lines, |kit| index.read_new(kit, &mut a.circle, 100))
        .unwrap();
    assert_eq!(read, 3);
    let files = a.circle.files();
    let find = |q: &str| names(&files, &index.search(&files, q));
    assert_eq!(find("Landlord"), ["lease.pdf"]);
    assert_eq!(find("depos retur"), ["lease.pdf"]);
    assert_eq!(find("other"), ["other.pdf"]);
    assert_eq!(find("plain"), ["not.txt"]);
    assert!(find("landlady").is_empty());
}

#[test]
fn a_new_device_gets_the_index_from_the_circle() {
    let (mut net, mut a, mut b) = two();
    a.write(
        "tale.txt",
        "Bir varm\u{131}\u{15f} bir yokmu\u{15f}".as_bytes(),
    );
    a.write("list.txt", b"bread and butter");
    a.sync(&mut net);
    let mut index = Index::default();
    net.with(&Lines, |kit| {
        index.read_new(kit, &mut a.circle, 100).unwrap();
        assert!(index.keep(kit, &mut a.circle).unwrap());
        a.circle.flush(kit).unwrap();
    });
    net.with(&Lines, |kit| b.circle.sync(kit)).unwrap();
    let mut fresh = Index::default();
    net.with(&Lines, |kit| fresh.refresh(kit, &mut b.circle))
        .unwrap();
    let files = b.circle.files();
    assert!(fresh.unread(&files).is_empty(), "no file is read again");
    assert_eq!(names(&files, &fresh.search(&files, "yokmus")), ["tale.txt"]);
    // It is a file of the wallet's own: the folder does not show it.
    b.sync(&mut net);
    assert_eq!(b.all().len(), 2);
    // A deleted file leaves the index with its words.
    let gone = files.named()["tale.txt"].version.version;
    a.circle.delete(&[gone], net.now).unwrap();
    net.with(&Lines, |kit| {
        a.circle.flush(kit).unwrap();
        index.refresh(kit, &mut a.circle).unwrap();
        assert!(index.keep(kit, &mut a.circle).unwrap());
        a.circle.flush(kit).unwrap();
        b.circle.sync(kit).unwrap();
        fresh.refresh(kit, &mut b.circle).unwrap();
    });
    let files = b.circle.files();
    assert!(fresh.search(&files, "yokmus").is_empty());
    assert_eq!(names(&files, &fresh.search(&files, "butter")), ["list.txt"]);
}

#[test]
fn a_search_sends_no_word_to_the_network() {
    let (mut net, mut a, _) = two();
    a.write("diary.txt", b"a secret place");
    a.sync(&mut net);
    let mut index = Index::default();
    net.with(&Lines, |kit| index.read_new(kit, &mut a.circle, 100))
        .unwrap();
    let before = net.asked.len();
    let files = a.circle.files();
    assert_eq!(index.search(&files, "secret").len(), 1);
    assert_eq!(net.asked.len(), before, "nobody was asked anything");
    // Nor does the index it leaves in the network show a word.
    net.with(&Lines, |kit| {
        index.keep(kit, &mut a.circle).unwrap();
        a.circle.flush(kit).unwrap();
    });
    assert!(net
        .volumes
        .values()
        .all(|v| !v.bytes.windows(6).any(|w| w == b"secret")));
}
