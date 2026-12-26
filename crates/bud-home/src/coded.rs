//! A sealed volume as the network stores it: its record, and the symbols of
//! one segment at a time, coded again when they are handed out.

use bud_core::client::{Cutter, Share};
use bud_core::custody::{prove_segment_root, segments_root};
use bud_core::fountain::{SegmentEncoder, Symbol};
use bud_core::lane::VolumeRecord;
use bud_core::limits::Profile;
use bud_core::pipeline::{code_committed, SpacePlan};
use bud_core::sealed_volume::Hash;
use bud_core::segment::{object_commitment, segment_digest, SegmentHint, Segmentation};
use bud_core::symbol_items::VerifiedSymbolItem;
use serde::{Deserialize, Serialize};

/// Segments coded at once: each takes about 40 MB while it is.
const AT_ONCE: usize = 4;

/// The roots of a volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coded {
    /// Its commitment.
    pub commitment: Hash,
    roots: Vec<Hash>,
    digests: Vec<Hash>,
}

fn cut(volume: &[u8], index: u64) -> Option<(Segmentation, &[u8])> {
    let seg = Segmentation::new(volume.len() as u64, &Profile::P0)?;
    let from = usize::try_from(seg.offset(index)?).ok()?;
    let len = usize::try_from(seg.len(index)?).ok()?;
    let bytes = volume.get(from..from.checked_add(len)?)?;
    Some((seg, bytes))
}

fn symbols(volume: &[u8], index: u64, plan: &SpacePlan) -> Result<(Vec<Symbol>, Hash), String> {
    let (_, bytes) = cut(volume, index).ok_or("no such segment")?;
    let enc = SegmentEncoder::new(index, bytes, &Profile::P0).map_err(|e| format!("{e:?}"))?;
    code_committed(&enc, plan).map_err(|e| format!("{e:?}"))
}

/// Codes `volume` once for its roots.
///
/// # Errors
///
/// The volume does not code.
pub fn code(volume: &[u8], plan: &SpacePlan) -> Result<Coded, String> {
    let (seg, _) = cut(volume, 0).ok_or("not a volume")?;
    let all: Vec<u64> = (0..seg.count()).collect();
    let (mut roots, mut digests) = (Vec::new(), Vec::new());
    for some in all.chunks(AT_ONCE) {
        let made: Vec<Result<(Hash, Hash), String>> = std::thread::scope(|scope| {
            let running: Vec<_> = some
                .iter()
                .map(|index| {
                    scope.spawn(move || {
                        let (_, bytes) = cut(volume, *index).ok_or("no such segment")?;
                        let (_, root) = symbols(volume, *index, plan)?;
                        Ok((root, segment_digest(*index, bytes)))
                    })
                })
                .collect();
            running
                .into_iter()
                .map(|t| t.join().unwrap_or_else(|_| Err("coding stopped".into())))
                .collect()
        });
        for one in made {
            let (root, digest) = one?;
            roots.push(root);
            digests.push(digest);
        }
    }
    Ok(Coded {
        commitment: object_commitment(&digests),
        roots,
        digests,
    })
}

impl Coded {
    /// What only the network adds to the volume's class.
    #[must_use]
    pub fn record(&self, content_id: Hash, meta_commitment: Hash, tag: Hash) -> VolumeRecord {
        VolumeRecord {
            content_id,
            commitment: self.commitment,
            segments_root: segments_root(&self.roots),
            meta_commitment,
            tag,
        }
    }

    /// How many segments there are.
    #[must_use]
    pub fn segments(&self) -> u64 {
        self.roots.len() as u64
    }

    /// The batches of every holder of segment `index` of `object`.
    ///
    /// # Errors
    ///
    /// A share outside the segment's space: the plan is another chain's.
    pub fn batches(
        &self,
        (object, volume): (&Hash, &[u8]),
        index: u64,
        plan: &SpacePlan,
        shares: &[Share],
    ) -> Result<Vec<(Hash, Vec<VerifiedSymbolItem>)>, String> {
        let (symbols, root) = symbols(volume, index, plan)?;
        let place = usize::try_from(index).map_err(|e| e.to_string())?;
        let path = (self.roots.get(place) == Some(&root))
            .then(|| prove_segment_root(&self.roots, place))
            .flatten()
            .ok_or("the volume changed on its way")?;
        let hint = SegmentHint::of(&self.digests, index);
        let cutter = Cutter::new(object, &symbols, &path, hint.as_ref());
        let mut out = Vec::new();
        for share in shares {
            for batch in cutter.cut(share).map_err(|e| e.to_string())? {
                out.push((share.holder, batch));
            }
        }
        Ok(out)
    }
}
