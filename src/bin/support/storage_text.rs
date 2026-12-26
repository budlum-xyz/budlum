//! `bud storage text`: an object's canonical text, written and read as a
//! stream, and the text as one more view beside the frame containers.
//!
//! The text is a view of the object, never stored: writing it reads the
//! object's verified bytes into a spool file and writes the text from
//! there, one segment in memory; reading it writes the object's bytes into
//! a spool file a segment at a time and holds them to the commitment the
//! last line names. The content then opens the way `get` opens it.

use super::super::{ObjectKey, ObjectRecord, Session, TempFile};
use super::{
    open_offline, open_spool, spool_object, spool_path, view_local, write_container, write_out,
    OfflineIndex, Presentation,
};
use budlum_core::bud::armor::{is_armored, read as read_armor, Armor};
use budlum_core::bud::bof1::Header;
use budlum_core::bud::client;
use budlum_core::bud::content_id::{ContentIdKind, ContentKey};
use budlum_core::bud::fountain::FountainError;
use budlum_core::bud::limits::BudLimits;
use budlum_core::bud::meter::Meter;
use budlum_core::bud::pipeline::PipelineError;
use budlum_core::bud::segment::SegmentStreamCommitter;
use budlum_core::bud::text::{read_text_stream, write_text_stream, TextObject, TEXT_MAGIC};
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// The extension of an object's text beside its containers:
/// `<commitment hex>.bud.txt`.
pub(super) const TEXT_EXTENSION: &str = "bud.txt";

/// The most bytes of a map's payload `--explain` reads.
const MAX_EXPLAINED_MAP: u64 = 64 << 20;

/// Whether the file at `path` begins as an object's text.
pub(super) fn is_text(path: &Path) -> bool {
    let mut head = [0u8; TEXT_MAGIC.len() + 1];
    path.is_file()
        && File::open(path)
            .and_then(|mut f| f.read_exact(&mut head))
            .is_ok()
        && head.get(..TEXT_MAGIC.len()) == Some(TEXT_MAGIC.as_bytes())
        && head.last() == Some(&b'\n')
}

/// The meter a text read runs under: the object's bytes and its payload,
/// each at most the largest object.
fn text_meter() -> Meter {
    Meter::for_object(BudLimits::default().max_object_bytes.saturating_mul(2))
}

/// A writer that counts what passes through it.
struct Counted<'w> {
    inner: &'w mut dyn Write,
    written: u64,
}

impl Write for Counted<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Write the canonical text of the object `object` yields, which must make
/// `commitment`. Returns the text's length in bytes.
fn write_text(
    object: &mut dyn Read,
    object_len: u64,
    commitment: &ObjectKey,
    out: &mut dyn Write,
) -> Result<u64, String> {
    let mut counted = Counted {
        inner: out,
        written: 0,
    };
    let made = write_text_stream(object, object_len, &mut counted)
        .map_err(|e| format!("text form: {e:?}"))?;
    if made != *commitment {
        return Err(format!(
            "the bytes make {}, not {}",
            hex::encode(made),
            hex::encode(commitment)
        ));
    }
    Ok(counted.written)
}

/// Read a text from `input` into a new spool file at `spool`: the file,
/// rewound, holds the object's bytes, held to the commitment the text
/// names.
pub(super) fn read_into(
    input: &mut dyn BufRead,
    spool: &Path,
) -> Result<(File, TextObject), String> {
    let mut file = open_spool(spool)?;
    let text = {
        let mut writer = BufWriter::new(&mut file);
        let text = read_text_stream(&mut *input, &mut writer, &mut text_meter())
            .map_err(|e| format!("text: {e:?}"))?;
        writer.flush().map_err(|e| e.to_string())?;
        text
    };
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    Ok((file, text))
}

/// The text at `path` (`-` for standard input), read into a spool file
/// under `spool_dir`; the spool's guard comes with it.
fn read_path(path: &Path, spool_dir: &Path) -> Result<(File, TextObject, TempFile), String> {
    std::fs::create_dir_all(spool_dir).map_err(|e| format!("{}: {e}", spool_dir.display()))?;
    let spool = spool_dir.join(format!(".bud-text-import-{}", std::process::id()));
    let guard = TempFile::new(&spool);
    let (file, text) = if path.as_os_str() == "-" {
        let stdin = std::io::stdin();
        let mut lock = stdin.lock();
        read_into(&mut lock, &spool)?
    } else {
        let f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        read_into(&mut BufReader::new(f), &spool).map_err(|e| format!("{}: {e}", path.display()))?
    };
    Ok((file, text, guard))
}

/// `text <target> --armor <name>`: the object's bytes in that alphabet, to
/// `out` or to standard output. Of a public QR video the video itself is
/// written, without the object's header: on one scene that is one line.
pub(crate) fn print_armor(
    s: &Session,
    object: &ObjectKey,
    armor: Armor,
    out: Option<&Path>,
) -> Result<(), String> {
    std::fs::create_dir_all(&s.state_dir).map_err(|e| format!("{}: {e}", s.state_dir.display()))?;
    let spool = spool_path(&s.state_dir, "text", object);
    let _guard = TempFile::new(&spool);
    let (mut file, record) = spool_object(s, object, &spool)?;
    if record.codec == bud_codec::QRV {
        let mut head = Vec::new();
        Read::by_ref(&mut file)
            .take(4096)
            .read_to_end(&mut head)
            .map_err(|e| e.to_string())?;
        let (_, used) = Header::decode_prefix(&head).map_err(|e| format!("{e:?}"))?;
        file.seek(SeekFrom::Start(used as u64))
            .map_err(|e| e.to_string())?;
    }
    let mut reader = BufReader::new(file);
    match out {
        Some(out) => write_out(out, |w| {
            let mut counted = Counted {
                inner: w,
                written: 0,
            };
            armor
                .write(&mut reader, &mut counted)
                .map_err(|e| e.to_string())?;
            Ok(counted.written)
        })
        .map(|len| println!("wrote {len} text bytes to {}", out.display())),
        None => {
            let stdout = std::io::stdout();
            let mut w = BufWriter::new(stdout.lock());
            armor
                .write(&mut reader, &mut w)
                .map_err(|e| e.to_string())?;
            w.flush().map_err(|e| e.to_string())
        }
    }
}

/// The bytes an armored text at `input` carries, in a spool file; nothing
/// when the text is not armored.
fn read_armored(input: &Path, spool_dir: &Path) -> Result<Option<(File, u64, TempFile)>, String> {
    if input.as_os_str() == "-" || !input.is_file() {
        return Ok(None);
    }
    let bad = |e: String| format!("{}: {e}", input.display());
    let mut text = BufReader::new(File::open(input).map_err(|e| bad(e.to_string()))?);
    if !is_armored(text.fill_buf().map_err(|e| bad(e.to_string()))?) {
        return Ok(None);
    }
    std::fs::create_dir_all(spool_dir).map_err(|e| format!("{}: {e}", spool_dir.display()))?;
    let spool = spool_dir.join(format!(".bud-text-import-{}", std::process::id()));
    let guard = TempFile::new(&spool);
    let mut file = open_spool(&spool)?;
    let len = {
        let mut w = BufWriter::new(&mut file);
        let (_, len) = read_armor(&mut text, &mut w).map_err(|e| bad(e.to_string()))?;
        w.flush().map_err(|e| e.to_string())?;
        len
    };
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    Ok(Some((file, len, guard)))
}

/// The object whose bytes `file` holds, as a text names it.
fn object_in(file: &mut File, len: u64) -> Result<TextObject, String> {
    let mut head = Vec::new();
    Read::by_ref(file)
        .take(4096)
        .read_to_end(&mut head)
        .map_err(|e| e.to_string())?;
    let (header, _) = Header::decode_prefix(&head).map_err(|e| format!("the bytes: {e:?}"))?;
    let profile = header
        .profile()
        .ok_or("the text names an unregistered profile")?;
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut committer =
        SegmentStreamCommitter::new(len, &profile).ok_or("no object is as long as the text's")?;
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        committer
            .push(buf.get(..n).unwrap_or_default())
            .map_err(|e| format!("{e:?}"))?;
    }
    let commitment = committer.finish().map_err(|e| format!("{e:?}"))?;
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    Ok(TextObject {
        header,
        object_len: len,
        commitment,
    })
}

/// The directory beside `path`, where its bases are looked for.
fn beside(path: &Path) -> PathBuf {
    path.parent()
        .filter(|d| !d.as_os_str().is_empty() && path.as_os_str() != "-")
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

/// `text <target> --bof`: the object's canonical text to `out`, or to
/// standard output, byte for byte: no line end is added.
pub(crate) fn print_text(
    s: &Session,
    object: &ObjectKey,
    out: Option<&Path>,
) -> Result<(), String> {
    std::fs::create_dir_all(&s.state_dir).map_err(|e| format!("{}: {e}", s.state_dir.display()))?;
    let spool = spool_path(&s.state_dir, "text", object);
    let guard = TempFile::new(&spool);
    let (file, record) = spool_object(s, object, &spool)?;
    let mut reader = BufReader::new(file);
    let r = match out {
        Some(out) => write_out(out, |w| {
            write_text(&mut reader, record.object_len, object, w)
        })
        .map(|len| println!("wrote {len} text bytes to {}", out.display())),
        None => {
            let stdout = std::io::stdout();
            let mut w = BufWriter::new(stdout.lock());
            write_text(&mut reader, record.object_len, object, &mut w)
                .and_then(|_| w.flush().map_err(|e| e.to_string()))
        }
    };
    drop(guard);
    r
}

/// What a text import opens: with a node, the record's commitment and the
/// catalog key, if any; without one, the commitment the text must name.
pub(crate) enum ImportCheck<'k> {
    /// A node answers; `key_for` finds a sealed object's catalog key.
    Online(&'k dyn Fn(&ObjectKey) -> Option<ContentKey>),
    /// No node: the text must name this commitment, and a derivative's or
    /// a map's bases come from the containers and texts beside it.
    Offline(ObjectKey),
}

/// `text --import <file|->`: the content of the object the text carries,
/// to `out`, opened the way `get` opens it. Returns the content length.
pub(crate) fn import(
    s: &Session,
    input: &Path,
    check: &ImportCheck<'_>,
    out: &Path,
) -> Result<u64, String> {
    let dir = beside(input);
    let (file, text, guard) = match read_armored(input, &s.state_dir)? {
        Some((mut file, len, guard)) => {
            let mut magic = [0u8; budlum_core::bud::film::MAGIC.len()];
            let film = len >= magic.len() as u64
                && file.read_exact(&mut magic).is_ok()
                && magic == budlum_core::bud::film::MAGIC;
            file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
            if film {
                // A QR video under its own name: it holds its content.
                let expect = match check {
                    ImportCheck::Offline(expect) => Some(*expect),
                    ImportCheck::Online(_) => None,
                };
                let spool = guard.0.clone().ok_or("the spool has no path")?;
                return write_out(out, |w| s.play_text(&spool, expect.as_ref(), w));
            }
            let text = object_in(&mut file, len)?;
            (file, text, guard)
        }
        None => read_path(input, &s.state_dir)?,
    };
    let len = match check {
        ImportCheck::Offline(expect) => {
            if text.commitment != *expect {
                return Err(format!(
                    "the text carries {}, not the expected commitment",
                    hex::encode(text.commitment)
                ));
            }
            let mut index = OfflineIndex::new(&dir, &s.state_dir);
            write_out(out, |w| {
                open_offline(&mut index, file, text.object_len, &text.commitment, w)
            })?
        }
        ImportCheck::Online(key_for) => {
            let (record, _) = s.record_of(&text.commitment)?;
            if record.object_len != text.object_len {
                return Err(format!(
                    "the record of {} is {} bytes long, the text {}",
                    hex::encode(text.commitment),
                    record.object_len,
                    text.object_len
                ));
            }
            let key = key_for(&text.commitment);
            *s.local.borrow_mut() = Some(dir);
            write_out(out, |w| {
                view_local(s, &text.commitment, &record, key.as_ref(), file, w)
            })?
        }
    };
    drop(guard);
    Ok(len)
}

/// `qr --from-text <file> --out <path>`: the frames of the object a text
/// carries, with no node. Returns the commitment and the frames written.
pub(crate) fn frames_from_text(
    spool_dir: &Path,
    input: &Path,
    pres: &Presentation,
    dest: &Path,
) -> Result<(ObjectKey, u64), String> {
    let (file, text, guard) = read_path(input, spool_dir)?;
    let profile = text
        .header
        .profile()
        .ok_or("the text names an unregistered profile")?;
    let (frames, _video) = write_container(
        &mut BufReader::new(file),
        text.object_len,
        &text.commitment,
        &profile,
        pres,
        dest,
    )?;
    drop(guard);
    Ok((text.commitment, frames))
}

/// `qr --play <path> --text-out <file>`: the text of the object the
/// container holds, which must make `commitment`. Returns the frames read
/// and the text's length.
pub(crate) fn text_from_frames(
    spool_dir: &Path,
    path: &Path,
    planes: u8,
    commitment: &ObjectKey,
    record: Option<&ObjectRecord>,
    text_out: &Path,
) -> Result<(u64, u64), String> {
    std::fs::create_dir_all(spool_dir).map_err(|e| format!("{}: {e}", spool_dir.display()))?;
    let spool = spool_path(spool_dir, "text", commitment);
    let guard = TempFile::new(&spool);
    let profile = record.map_or(budlum_core::bud::limits::Profile::P0, |r| r.profile);
    let (file, played) = super::assemble(
        path,
        planes,
        record.map(|r| r.object_len),
        commitment,
        &profile,
        &spool,
    )?;
    let len = write_out(text_out, |w| {
        write_text(&mut BufReader::new(file), played.object_len, commitment, w)
    })?;
    drop(guard);
    Ok((played.frames, len))
}

/// Print a map's entries the way a person reads them: which base, which
/// range, how many bytes ride in the map itself. A presentation, not the
/// canonical text.
fn explain_payload(payload: &mut dyn Read, out: &mut dyn Write) -> Result<(), String> {
    let mut lines = Vec::new();
    let mut copied = 0u64;
    let mut literal = 0u64;
    let mut coded = 0u64;
    let bases = bud_codec::walk_map(payload, |entry| match *entry {
        bud_codec::MapEntry::Copy {
            base_index,
            offset,
            len,
            ..
        } => {
            copied = copied.saturating_add(len);
            lines.push((Some(base_index), offset, len, 0));
        }
        bud_codec::MapEntry::Literal { len, coded_len, .. } => {
            literal = literal.saturating_add(len);
            coded = coded.saturating_add(coded_len);
            lines.push((None, 0, len, coded_len));
        }
    })
    .map_err(|e| format!("map: {e:?}"))?;
    let io = |e: std::io::Error| e.to_string();
    for (i, base) in bases.iter().enumerate() {
        writeln!(out, "base {i} content {}", hex::encode(base)).map_err(io)?;
    }
    let mut at = 0u64;
    for (base, offset, len, coded_len) in &lines {
        match base {
            Some(b) => writeln!(
                out,
                "{at:>14} copy    {len} bytes of base {b} from {offset}"
            ),
            None => writeln!(out, "{at:>14} literal {len} bytes, {coded_len} in the map"),
        }
        .map_err(io)?;
        at = at.saturating_add(*len);
    }
    writeln!(
        out,
        "{} entries, {} bases: {copied} bytes by reference, {literal} bytes literal ({coded} in the map)",
        lines.len(),
        bases.len()
    )
    .map_err(io)
}

/// `text <target> --explain`: the entries of the map `object` is.
pub(crate) fn explain(
    s: &Session,
    object: &ObjectKey,
    key: Option<&ContentKey>,
) -> Result<(), String> {
    let (record, seg) = s.record_of(object)?;
    if record.reference.map.is_none() {
        return Err(format!("{} is not a map", hex::encode(object)));
    }
    if record.object_len > MAX_EXPLAINED_MAP {
        return Err("the map is longer than --explain reads".into());
    }
    std::fs::create_dir_all(&s.state_dir).map_err(|e| format!("{}: {e}", s.state_dir.display()))?;
    let spool = spool_path(&s.state_dir, "explain", object);
    let guard = TempFile::new(&spool);
    let mut file = if record.content_id.kind == ContentIdKind::Public {
        let (mut file, _) = spool_object(s, object, &spool)?;
        let mut head = Vec::new();
        Read::by_ref(&mut file)
            .take(4096)
            .read_to_end(&mut head)
            .map_err(|e| e.to_string())?;
        let (_, used) = Header::decode_prefix(&head).map_err(|e| format!("{e:?}"))?;
        file.seek(SeekFrom::Start(used as u64))
            .map_err(|e| e.to_string())?;
        file
    } else {
        let key = key.ok_or("a sealed map is explained with its catalog key")?;
        let mut file = open_spool(&spool)?;
        {
            let mut w = BufWriter::new(&mut file);
            client::open_view_stream(&record, Some(key), &mut w, |segment| {
                s.fetch_segment(object, &seg, segment)
                    .map_err(|e| PipelineError::Fountain(FountainError::Io(e)))
            })
            .map_err(|e| e.to_string())?;
            w.flush().map_err(|e| e.to_string())?;
        }
        file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        file
    };
    let stdout = std::io::stdout();
    let mut w = BufWriter::new(stdout.lock());
    let r = explain_payload(&mut BufReader::new(&mut file), &mut w)
        .and_then(|()| w.flush().map_err(|e| e.to_string()));
    drop(guard);
    r
}

#[cfg(test)]
mod tests {
    use super::super::{container_path, play_offline, Optical, QrFormat, QrRaster};
    use super::*;
    use budlum_core::bud::bof1::Object;
    use budlum_core::bud::composite::{map_over, MapChild};
    use budlum_core::bud::content_id::ContentId;
    use budlum_core::bud::limits::Profile;
    use budlum_core::bud::qr::container::ContainerKind;
    use budlum_core::bud::segment::commit_object;

    /// A public object with the raw codec, built the way the chain checks it.
    /// The canonical text of `object`, through the streaming writer.
    fn text_of(object: &Object) -> Vec<u8> {
        let bytes = object.encode().unwrap();
        let mut out = Vec::new();
        write_text_stream(&mut bytes.as_slice(), bytes.len() as u64, &mut out).unwrap();
        out
    }

    /// The object a canonical text names, through the streaming reader.
    fn object_of_text(text: &[u8]) -> Object {
        let mut bytes = Vec::new();
        read_text_stream(text, &mut bytes, &mut text_meter()).unwrap();
        Object::decode(&bytes, &mut text_meter()).unwrap()
    }

    fn raw_object(content: &[u8]) -> Object {
        Object::public_coded(budlum_core::bud::bof1::CODEC_RAW, content.to_vec(), content)
            .expect("raw content")
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bud-text-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn content(seed: u8, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(29).wrapping_add(seed) ^ (i >> 9) as u8)
            .collect()
    }

    /// Write the text of `object` beside the others in `dir`; its
    /// commitment and the text's path.
    fn put_text(dir: &Path, object: &Object) -> (ObjectKey, PathBuf) {
        let bytes = object.encode().unwrap();
        let commitment = commit_object(&bytes, &Profile::P0).unwrap();
        let path = dir.join(format!("{}.{TEXT_EXTENSION}", hex::encode(commitment)));
        write_out(&path, |w| {
            write_text(&mut bytes.as_slice(), bytes.len() as u64, &commitment, w)
        })
        .unwrap();
        (commitment, path)
    }

    /// The import with no node: a session is not needed to read a text.
    fn import_offline(
        dir: &Path,
        input: &Path,
        expect: &ObjectKey,
        out: &Path,
    ) -> Result<u64, String> {
        let (file, text, guard) = read_path(input, dir)?;
        if text.commitment != *expect {
            return Err("another commitment".into());
        }
        let mut index = OfflineIndex::new(&beside(input), dir);
        let len = write_out(out, |w| {
            open_offline(&mut index, file, text.object_len, &text.commitment, w)
        });
        drop(guard);
        len
    }

    const FRAMES: Presentation = Presentation {
        format: QrFormat::Frames,
        raster: QrRaster::Screen,
        planes: 1,
        tiles: (1, 1),
        optical: Optical::P0,
        repair: 1,
        self_contained: false,
    };

    #[test]
    fn the_cli_text_form_is_the_canonical_text_byte_for_byte() {
        let dir = temp_dir("canonical");
        let text = content(5, 3 * 2911 + 17);
        let object = raw_object(&text);
        let (_, path) = put_text(&dir, &object);
        let written = std::fs::read(&path).unwrap();
        // The bytes are the canonical text, with no line end added after
        // the last line, and the reader takes them back to the object.
        assert_eq!(written, text_of(&object));
        assert_eq!(object_of_text(&written), object);
        assert!(is_text(&path));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn text_imports_back_to_the_content_it_came_from() {
        let dir = temp_dir("import");
        let text = content(6, 70_000);
        let (commitment, path) = put_text(&dir, &raw_object(&text));
        let out = dir.join("content.bin");
        let len = import_offline(&dir, &path, &commitment, &out).unwrap();
        assert_eq!(len, text.len() as u64);
        assert_eq!(std::fs::read(&out).unwrap(), text);

        // A text held to another commitment writes nothing.
        let wrong = dir.join("wrong.bin");
        assert!(import_offline(&dir, &path, &[7; 32], &wrong).is_err());
        assert!(!wrong.exists());

        // One changed symbol character is refused before any content is
        // written.
        let mut bytes = std::fs::read(&path).unwrap();
        let at = bytes.len() / 2;
        bytes[at] = if bytes[at] == b'A' { b'B' } else { b'A' };
        let bent = dir.join("bent.txt");
        std::fs::write(&bent, &bytes).unwrap();
        let bent_out = dir.join("bent.bin");
        assert!(import_offline(&dir, &bent, &commitment, &bent_out).is_err());
        assert!(!bent_out.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn text_and_frames_convert_both_ways_without_the_chain() {
        let dir = temp_dir("convert");
        let text = content(7, 12_000);
        let (commitment, path) = put_text(&dir, &raw_object(&text));

        // Text to frames: the frame stream plays back to the content.
        let stream = container_path(&dir, &commitment, ContainerKind::Frames);
        let (named, frames) = frames_from_text(&dir, &path, &FRAMES, &stream).unwrap();
        assert_eq!(named, commitment);
        assert!(frames > 0);
        let played = dir.join("played.bin");
        play_offline(&dir, &stream, 1, &commitment, &played).unwrap();
        assert_eq!(std::fs::read(&played).unwrap(), text);

        // Frames to text: the same text, byte for byte.
        let again = dir.join("again.txt");
        let (read, len) = text_from_frames(&dir, &stream, 1, &commitment, None, &again).unwrap();
        assert_eq!(read, frames);
        assert_eq!(
            std::fs::read(&again).unwrap(),
            std::fs::read(&path).unwrap()
        );
        assert_eq!(len, std::fs::metadata(&path).unwrap().len());

        // A play held to another commitment writes no text.
        let wrong = dir.join("wrong.txt");
        assert!(text_from_frames(&dir, &stream, 1, &[9; 32], None, &wrong).is_err());
        assert!(!wrong.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A map over `parts`, each a public object whose text is beside it.
    fn map_of(dir: &Path, parts: &[Vec<u8>]) -> Object {
        let children: Vec<MapChild> = parts
            .iter()
            .map(|part| {
                let (key, _) = put_text(dir, &raw_object(part));
                MapChild {
                    key,
                    digest: ContentId::public(part).digest,
                    len: part.len() as u64,
                    own: true,
                }
            })
            .collect();
        let plan = map_over(&children).unwrap();
        let whole: Vec<u8> = parts.concat();
        Object::public_map(plan.payload, ContentId::public(&whole)).unwrap()
    }

    #[test]
    fn the_text_of_a_fully_referenced_content_fits_in_one_kibibyte() {
        let dir = temp_dir("one-base");
        let base = content(8, 300_000);
        let map = map_of(&dir, &[base]);
        let text = text_of(&map);
        assert!(text.len() <= 1024, "{} bytes", text.len());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_map_text_imports_to_the_whole_content() {
        let dir = temp_dir("map-import");
        let parts = vec![content(9, 9_000), content(10, 4_000), content(11, 15_000)];
        let map = map_of(&dir, &parts);
        let (commitment, path) = put_text(&dir, &map);
        let mut explained = Vec::new();
        let used = Header::decode_prefix(&map.encode().unwrap()).unwrap().1;
        explain_payload(&mut &map.encode().unwrap()[used..], &mut explained).unwrap();
        let explained = String::from_utf8(explained).unwrap();
        assert!(explained.contains("3 entries, 3 bases"), "{explained}");
        assert!(
            explained.contains("28000 bytes by reference"),
            "{explained}"
        );

        // The bases are read from the texts beside the map's, and the
        // content is held to the content id the map names.
        let out = dir.join("whole.bin");
        import_offline(&dir, &path, &commitment, &out).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), parts.concat());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_thousand_part_map_text_fits_in_sixty_four_kibibytes() {
        // 1 024 parts of up to 16 GiB each are named by digest and length
        // alone; their bytes are never read to write the map.
        let children: Vec<MapChild> = (0..1024u32)
            .map(|i| {
                let mut digest = [0u8; 32];
                digest[..4].copy_from_slice(&i.to_be_bytes());
                let mut key = digest;
                key[31] = 1;
                MapChild {
                    key,
                    digest,
                    len: 16 << 30,
                    own: true,
                }
            })
            .collect();
        let plan = map_over(&children).unwrap();
        let id = ContentId {
            kind: ContentIdKind::Public,
            digest: [3; 32],
            len: 1024 * (16u64 << 30),
        };
        let map = Object::public_map(plan.payload, id).unwrap();
        let text = text_of(&map);
        assert!(text.len() <= 64 << 10, "{} bytes", text.len());
    }
}
