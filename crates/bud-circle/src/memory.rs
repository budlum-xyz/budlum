//! A network in memory, for tests and rehearsals: it keeps what a chain
//! keeps of a volume and nothing more, and writes down what it was asked.

use crate::shelf::{Found, Kit, Machine, OwnerSource, Put, Shelf, ShelfError, Standing};
use bud_core::content_id::ContentId;
use bud_core::hash::hash_fields_bytes;
use bud_core::sealed_volume::{Class, Hash};
use std::collections::{BTreeMap, BTreeSet};

/// The days a volume stands after it was paid for.
///
/// Convenience: `crates/bud-circle/tests/circle.rs` moves its clock by it.
pub const TERM: u64 = 90 * 86_400;

/// What the network keeps of a volume.
#[derive(Debug, Clone)]
pub struct Kept {
    /// Its bytes.
    pub bytes: Vec<u8>,
    /// What its NFT carries.
    pub meta: Hash,
    /// Its standing.
    pub standing: Standing,
}

/// The network.
#[derive(Debug, Clone, Default)]
pub struct Network {
    /// Tag to object.
    pub tags: BTreeMap<Hash, Hash>,
    /// Object to volume.
    pub volumes: BTreeMap<Hash, Kept>,
    /// Public digest to object, content and end.
    pub public: BTreeMap<Hash, (Hash, Vec<u8>, u64)>,
    /// The moves of sealed NFTs: an owner to the state after it.
    pub moved: BTreeMap<Hash, Hash>,
    /// What was asked, in words.
    pub asked: Vec<String>,
    /// The sealed bytes it was brought.
    pub brought: u64,
    /// The clock.
    pub now: u64,
    /// Objects whose shares were not acknowledged yet.
    pub unsure: BTreeSet<Hash>,
    /// How many owners were drawn.
    pub owners: u64,
}

impl Network {
    /// A public content.
    pub fn publish(&mut self, content: &[u8], end: u64) -> Hash {
        let digest = ContentId::public(content).digest;
        let object = hash_fields_bytes(&[b"public", &digest]);
        self.public.insert(digest, (object, content.to_vec(), end));
        object
    }

    /// Adds 90 days to a volume; when it ends then.
    pub fn renew(&mut self, object: &Hash) -> Option<u64> {
        let volume = self.volumes.get_mut(object)?;
        volume.standing.end = volume.standing.end.saturating_add(TERM);
        Some(volume.standing.end)
    }

    /// The volumes that stand now.
    pub fn standing(&self) -> impl Iterator<Item = &Kept> {
        self.volumes.values().filter(|v| v.standing.end > self.now)
    }

    /// Works with `machine` at the network's clock.
    pub fn with<T>(&mut self, machine: &dyn Machine, work: impl FnOnce(&mut Kit<'_>) -> T) -> T {
        let mut owners = Numbers(self.owners);
        let now = self.now;
        let out = work(&mut Kit {
            shelf: self,
            machine,
            owners: &mut owners,
            now,
        });
        self.owners = owners.0;
        out
    }
}

impl Shelf for Network {
    fn find(&mut self, tag: &Hash) -> Result<Found, ShelfError> {
        self.asked.push(format!("find {}", hex::encode(tag)));
        let Some(object) = self.tags.get(tag) else {
            return Ok(Found::Nothing);
        };
        Ok(match self.volumes.get(object) {
            Some(v) if v.standing.end > self.now => Found::Volume(v.standing),
            _ => Found::Lapsed,
        })
    }

    fn read(&mut self, object: &Hash) -> Result<Vec<u8>, ShelfError> {
        self.asked.push(format!("read {}", hex::encode(object)));
        self.volumes
            .get(object)
            .filter(|v| v.standing.end > self.now)
            .map(|v| v.bytes.clone())
            .ok_or_else(|| ShelfError("no such volume".into()))
    }

    fn put(&mut self, tag: &Hash, meta: &Hash, volume: &[u8]) -> Result<Put, ShelfError> {
        if self.tags.contains_key(tag) {
            return Ok(Put::Taken);
        }
        let class = Class::of_object(volume.len())
            .ok_or_else(|| ShelfError("not the length of a volume".into()))?;
        let object = hash_fields_bytes(&[b"object", volume]);
        let standing = Standing {
            object,
            class,
            end: self.now.saturating_add(TERM),
        };
        self.brought = self.brought.saturating_add(volume.len() as u64);
        self.tags.insert(*tag, object);
        self.volumes.insert(
            object,
            Kept {
                bytes: volume.to_vec(),
                meta: *meta,
                standing,
            },
        );
        Ok(Put::Stands(standing))
    }

    fn is_safe(&mut self, object: &Hash) -> Result<bool, ShelfError> {
        Ok(self.volumes.contains_key(object) && !self.unsure.contains(object))
    }

    fn public(&mut self, object: &Hash) -> Result<Vec<u8>, ShelfError> {
        self.public
            .values()
            .find(|(o, _, end)| o == object && *end > self.now)
            .map(|(_, content, _)| content.clone())
            .ok_or_else(|| ShelfError("no such public object".into()))
    }

    fn public_end(&mut self, object: &Hash) -> Result<Option<u64>, ShelfError> {
        Ok(self
            .public
            .values()
            .find(|(o, _, _)| o == object)
            .map(|(_, _, end)| *end))
    }

    fn basket(&mut self, prefix: &str) -> Result<Vec<(Hash, Hash)>, ShelfError> {
        self.asked.push(format!("basket {prefix}"));
        Ok(self
            .public
            .iter()
            .filter(|(digest, _)| hex::encode(digest).starts_with(prefix))
            .map(|(digest, (object, _, _))| (*digest, *object))
            .collect())
    }
}

/// Owners by number alone.
struct Numbers(u64);

impl OwnerSource for Numbers {
    fn fresh(&mut self) -> Result<(u64, Hash), ShelfError> {
        self.0 = self.0.saturating_add(1);
        Ok((
            self.0,
            hash_fields_bytes(&[b"owner", &self.0.to_le_bytes()]),
        ))
    }
}

/// A machine that finds what a content shares with its sources line by
/// line. It is no QR video; it stands in for one where the machine itself
/// is not what is tested.
#[derive(Debug, Clone, Copy, Default)]
pub struct Lines;

const LINE: usize = 256;

fn known(sources: &[Vec<u8>]) -> Vec<&[u8]> {
    sources.iter().flat_map(|s| lines(s)).collect()
}

fn lines(bytes: &[u8]) -> Vec<&[u8]> {
    bytes
        .split_inclusive(|b| *b == b'\n')
        .flat_map(|l| l.chunks(LINE))
        .collect()
}

impl Machine for Lines {
    fn write(&self, content: &[u8], sources: &[Vec<u8>]) -> Option<Vec<u8>> {
        let known: BTreeMap<&[u8], usize> = known(sources)
            .into_iter()
            .enumerate()
            .map(|(n, line)| (line, n))
            .collect();
        let mut out = Vec::new();
        for line in lines(content) {
            if let Some(n) = known.get(line) {
                out.push(1);
                out.extend_from_slice(&u32::try_from(*n).ok()?.to_le_bytes());
            } else {
                out.push(0);
                out.extend_from_slice(&u16::try_from(line.len()).ok()?.to_le_bytes());
                out.extend_from_slice(line);
            }
        }
        Some(out)
    }

    fn play(&self, film: &[u8], sources: &[Vec<u8>]) -> Result<Vec<u8>, String> {
        let known = known(sources);
        let short = || "a short film".to_owned();
        let mut out = Vec::new();
        let mut rest = film;
        while let Some((kind, tail)) = rest.split_first() {
            if *kind == 1 {
                let (n, tail) = tail.split_first_chunk().ok_or_else(short)?;
                let n = usize::try_from(u32::from_le_bytes(*n)).map_err(|e| e.to_string())?;
                out.extend_from_slice(known.get(n).ok_or_else(short)?);
                rest = tail;
            } else {
                let (len, tail) = tail.split_first_chunk().ok_or_else(short)?;
                let (line, tail) = tail
                    .split_at_checked(usize::from(u16::from_le_bytes(*len)))
                    .ok_or_else(short)?;
                out.extend_from_slice(line);
                rest = tail;
            }
        }
        Ok(out)
    }

    fn traces(&self, content: &[u8]) -> (Vec<String>, Vec<String>) {
        let mut all: Vec<String> = lines(content)
            .into_iter()
            .map(|l| {
                hex::encode(
                    hash_fields_bytes(&[l])
                        .first_chunk::<8>()
                        .unwrap_or(&[0; 8]),
                )
            })
            .collect();
        all.sort();
        all.dedup();
        all.truncate(64);
        (all, Vec::new())
    }
}
