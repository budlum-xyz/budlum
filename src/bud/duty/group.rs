//! Repair through the outer code: a segment whose own holders cannot give
//! it back is rebuilt from the other segments of its group
//! ([`super::super::outer`]).
//!
//! Every segment read is held to its own object's commitment before it
//! enters the sum, and what comes out has to code to the root the chain
//! committed. The path to that root is put together from the paths of the
//! neighbours: nobody is left to show the lost segment's own.

use super::super::custody::{
    path_from_others, path_neighbour, symbol_root, verify_segment_root, ProvenRoot,
};
use super::super::fountain::SegmentEncoder;
use super::super::holdings::ObjectRoots;
use super::super::outer::{GroupCode, Layout, GROUP};
use super::super::pipeline::{ObjectRecord, PipelineError};
use super::super::placement::Class;
use super::super::registry::{Address, BudRegistry, ObjectKey};
use super::super::repair::RepairError;
use super::super::segment::Segmentation;
use super::super::stream::{fetch_verified_segment, SegmentFetch};
use super::super::symbol_protocol::VerifiedSymbolItem;
use super::repair::{segment_sources, RebuiltSegment, RepairJob, SourceShare};

/// One segment the repairer reads, and who has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberSource {
    /// Whether it is a segment of the parity object.
    pub parity: bool,
    /// The segment, in its own object.
    pub segment: u64,
    /// Its acknowledged live shares.
    pub sources: Vec<SourceShare>,
}

impl MemberSource {
    /// Symbols of `record` to gather for this segment, starting from its
    /// source symbols: `gathered` has enough when it holds all of them, or
    /// two more symbols than they are.
    #[must_use]
    pub fn is_gathered(&self, record: &ObjectRecord, gathered: &[VerifiedSymbolItem]) -> bool {
        let Some(k) = Segmentation::new(record.object_len, &record.profile)
            .and_then(|seg| seg.source_symbols(self.segment))
        else {
            return true;
        };
        let sources = gathered
            .iter()
            .filter(|i| u64::from(i.symbol.esi) < k)
            .count() as u64;
        sources >= k || gathered.len() as u64 >= k.saturating_add(2)
    }
}

/// The outer group of a lost segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupJob {
    /// The data object's key and record.
    pub data: (ObjectKey, ObjectRecord),
    /// The parity object's key and record.
    pub parity: (ObjectKey, ObjectRecord),
    /// Parity rows of the group.
    pub rows: u8,
    /// The group.
    pub group: u64,
    /// Whether the lost segment is a parity row.
    pub lost_parity: bool,
    /// The group's other segments, the data first.
    pub members: Vec<MemberSource>,
    /// A segment outside the group whose path the lost one's needs: one
    /// symbol of it is enough.
    pub witness: Option<MemberSource>,
}

/// The data and parity objects `object` belongs with, and the group and row
/// of its `segment`.
fn placed_in(
    registry: &BudRegistry,
    object: &ObjectKey,
    segment: u64,
) -> Option<(ObjectKey, ObjectKey, Layout, u64)> {
    let lost_parity = registry.outer_of(object).is_some();
    let data = registry.outer_of(object).copied().unwrap_or(*object);
    let outer = registry.outer(&data)?;
    let record = &registry.object(&data)?.record;
    let layout = Layout::new(record.object_len, &record.profile, outer.parity)?;
    let group = if lost_parity {
        segment / u64::from(outer.parity)
    } else {
        segment / GROUP
    };
    (group < layout.groups()).then_some((data, outer.object, layout, group))
}

/// Who repairs `segment` of `object` through its group: the Full holders of
/// the group's first parity row, or of its second when the first is lost.
pub(super) fn repairers(registry: &BudRegistry, object: &ObjectKey, segment: u64) -> Vec<Address> {
    let Some((_, parity, layout, group)) = placed_in(registry, object, segment) else {
        return Vec::new();
    };
    let Some(view) = registry.object_view(&parity) else {
        return Vec::new();
    };
    (0..layout.parity())
        .map(|row| {
            view.live_shares(layout.parity_segment(group, row))
                .iter()
                .filter(|s| {
                    s.acked && s.share.class == Class::Full && !view.lost(&s.share.validator)
                })
                .map(|s| s.share.validator)
                .collect::<Vec<_>>()
        })
        .find(|holders| !holders.is_empty())
        .unwrap_or_default()
}

impl GroupJob {
    /// The group of `segment` of `object`, read by `repairer`. `None` when
    /// the object has no parity or a side of it is gone.
    #[must_use]
    pub fn of(
        registry: &BudRegistry,
        object: &ObjectKey,
        segment: u64,
        repairer: &Address,
    ) -> Option<Self> {
        let (data, parity, layout, group) = placed_in(registry, object, segment)?;
        let lost_parity = *object == parity;
        let (data_view, parity_view) =
            (registry.object_view(&data)?, registry.object_view(&parity)?);
        let member = |of_parity: bool, at: u64| {
            let view = if of_parity { &parity_view } else { &data_view };
            let mut sources = segment_sources(view, at, repairer);
            // Source symbols first: a segment read from them alone is not
            // decoded.
            sources.sort_by_key(|s| s.first_esi);
            MemberSource {
                parity: of_parity,
                segment: at,
                sources,
            }
        };
        let mut members: Vec<MemberSource> = layout
            .members(group)
            .filter(|at| lost_parity || *at != segment)
            .map(|at| member(false, at))
            .collect();
        members.extend(
            (0..layout.parity())
                .map(|row| layout.parity_segment(group, row))
                .filter(|at| !lost_parity || *at != segment)
                .map(|at| member(true, at)),
        );
        let record = if lost_parity {
            parity_view.record
        } else {
            data_view.record
        };
        let count = Segmentation::new(record.object_len, &record.profile)?.count();
        let witness = path_neighbour(count, segment)
            .filter(|at| {
                !members
                    .iter()
                    .any(|m| m.parity == lost_parity && m.segment == *at)
            })
            .map(|at| member(lost_parity, at));
        Some(Self {
            data: (data, data_view.record.clone()),
            parity: (parity, parity_view.record.clone()),
            rows: layout.parity(),
            group,
            lost_parity,
            members,
            witness,
        })
    }

    /// The object a member belongs to: its key and record.
    #[must_use]
    pub const fn object_of(&self, member: &MemberSource) -> &(ObjectKey, ObjectRecord) {
        if member.parity {
            &self.parity
        } else {
            &self.data
        }
    }
}

/// A group being put together. It keeps one buffer a parity row and the
/// roots it saw, never the segments.
pub struct GroupRebuild {
    job: GroupJob,
    layout: Layout,
    code: GroupCode,
    proven: Vec<ProvenRoot>,
}

impl GroupRebuild {
    /// An empty group. `None` when the job's numbers give no layout.
    #[must_use]
    pub fn new(job: GroupJob) -> Option<Self> {
        let record = &job.data.1;
        let layout = Layout::new(record.object_len, &record.profile, job.rows)?;
        let members = layout.members(job.group);
        let width = Segmentation::new(record.object_len, &record.profile)?.len(members.start)?;
        let code = GroupCode::new(
            usize::try_from(members.end.checked_sub(members.start)?).ok()?,
            usize::from(job.rows),
            usize::try_from(width).ok()?,
        )?;
        Some(Self {
            job,
            layout,
            code,
            proven: Vec::new(),
        })
    }

    /// Whether what was taken gives every missing segment back.
    #[must_use]
    pub fn is_enough(&self) -> bool {
        // A parity row is the sum of all data, so none of it may miss
        // without another row standing in: the code counts both alike.
        self.code.is_enough()
    }

    /// Note the root an item proves for its segment.
    fn note(&mut self, member: &MemberSource, items: &[VerifiedSymbolItem]) {
        if member.parity != self.job.lost_parity {
            return;
        }
        let roots = ObjectRoots::of_record(&self.job.object_of(member).1);
        let found = items.iter().map(|i| &i.proof).find(|proof| {
            verify_segment_root(
                &roots.segments_root,
                roots.segments,
                member.segment,
                &proof.segment_root,
                &proof.segment_path,
            )
        });
        if let Some(proof) = found {
            self.proven.push(ProvenRoot {
                segment: member.segment,
                root: proof.segment_root,
                path: proof.segment_path.clone(),
            });
        }
    }

    /// Take the witness's symbols: only the path they prove is kept.
    pub fn take_witness(&mut self, items: &[VerifiedSymbolItem]) {
        if let Some(witness) = self.job.witness.clone() {
            self.note(&witness, items);
        }
    }

    /// Take the symbols gathered for `member`. False when they do not give
    /// its committed bytes: the group then has one more segment to make up
    /// for.
    pub fn take(&mut self, member: &MemberSource, items: Vec<VerifiedSymbolItem>) -> bool {
        let record = self.job.object_of(member).1.clone();
        let Some(seg) = Segmentation::new(record.object_len, &record.profile) else {
            return false;
        };
        self.note(member, &items);
        let roots = items
            .first()
            .map(|i| (i.proof.segment_root, i.proof.segment_path.clone()))
            .into_iter()
            .collect();
        let mut fetched = Some(SegmentFetch {
            items,
            roots,
            ..SegmentFetch::default()
        });
        let bytes = fetch_verified_segment(&record, &seg, member.segment, &mut |at| {
            fetched.take().ok_or(PipelineError::SegmentMissing(at))
        });
        let Ok(mut bytes) = bytes else {
            return false;
        };
        if member.parity {
            let first = self.layout.parity_segment(self.job.group, 0);
            // A whole row of a short group: what follows its width is zero.
            bytes.truncate(self.code.width());
            usize::try_from(member.segment.saturating_sub(first))
                .is_ok_and(|row| self.code.add_parity(row, &bytes))
        } else {
            let first = self.layout.members(self.job.group).start;
            usize::try_from(member.segment.saturating_sub(first))
                .is_ok_and(|at| self.code.add_data(at, &bytes))
        }
    }

    /// The lost segment of `job`, held to its committed root.
    ///
    /// # Errors
    ///
    /// [`RepairError::SegmentUnrecoverable`] while too much is missing, and
    /// [`RepairError::RootMismatch`] when the result is not the committed
    /// segment.
    pub fn finish(self, job: &RepairJob) -> Result<RebuiltSegment, RepairError> {
        let Self {
            job: group,
            layout,
            code,
            proven,
        } = self;
        let back = code.recover().ok_or(RepairError::SegmentUnrecoverable)?;
        let (made, first) = if group.lost_parity {
            (back.parity, layout.parity_segment(group.group, 0))
        } else {
            (back.data, layout.members(group.group).start)
        };
        let seg = Segmentation::new(group.record().object_len, &group.record().profile)
            .ok_or(RepairError::SegmentUnrecoverable)?;
        // The zeros a short segment was padded with, or a row was cut by,
        // are put right before anything is coded.
        let mut segments: Vec<(u64, Vec<u8>)> = Vec::with_capacity(made.len());
        for (at, mut bytes) in made {
            let at = first.saturating_add(at as u64);
            let len = seg
                .len(at)
                .and_then(|len| usize::try_from(len).ok())
                .ok_or(RepairError::SegmentUnrecoverable)?;
            bytes.resize(len, 0);
            segments.push((at, bytes));
        }
        let place = segments
            .iter()
            .position(|(at, _)| *at == job.segment)
            .ok_or(RepairError::SegmentUnrecoverable)?;
        let (_, bytes) = segments.swap_remove(place);
        let count = job.roots.segments;
        RebuiltSegment::from_bytes(job, bytes, |_| {
            path_from_others(count, job.segment, &proven, &[]).or_else(|| {
                // A sibling was lost as well: its root comes from its bytes.
                let made: Option<Vec<(u64, [u8; 32])>> = segments
                    .iter()
                    .map(|(at, bytes)| Some((*at, coded_root(job, *at, bytes)?)))
                    .collect();
                path_from_others(count, job.segment, &proven, &made?)
            })
        })
    }
}

impl GroupJob {
    const fn record(&self) -> &ObjectRecord {
        if self.lost_parity {
            &self.parity.1
        } else {
            &self.data.1
        }
    }
}

/// The root the committed space of `segment` with `bytes` codes to.
fn coded_root(job: &RepairJob, segment: u64, bytes: &[u8]) -> Option<[u8; 32]> {
    let enc = SegmentEncoder::new(segment, bytes, &job.profile).ok()?;
    let mut symbols = enc.source_symbols();
    let repair = job.roots.space_of(segment).checked_sub(enc.k())?;
    symbols.extend(enc.repair_symbols(0, repair).ok()?);
    Some(symbol_root(&super::super::custody::symbol_leaves(&symbols)))
}
