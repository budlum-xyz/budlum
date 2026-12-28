//! The outer code end to end in one process: an object and its parity are
//! registered, placed and acknowledged, one segment loses every share, and
//! the renewals of its holders are served from its group.
//!
//! `BUD_OUTER_TEST_BYTES` sets the length of the object of
//! [`a_one_gib_object_survives_the_loss_of_a_whole_segment`]: 30 MiB by
//! default, 1 GiB in the nightly run.

use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::time::Instant;

use crate::bud::custody::{symbol_leaves, symbol_root};
use crate::bud::duty::{self, GroupRebuild, MemberSource, RepairJob};
use crate::bud::fountain::{SegmentEncoder, Symbol};
use crate::bud::limits::{BudLimits, Profile};
use crate::bud::outer::{Layout, ParityWriter};
use crate::bud::params::BudParams;
use crate::bud::pipeline::{ObjectRecord, SpacePlan};
use crate::bud::placement::{Directory, Durability};
use crate::bud::registry::{
    Address, BudRegistry, NftId, ObjectKey, Registered, RegistryError, TombstoneKind,
};
use crate::bud::repair::RepairError;
use crate::bud::segment::Segmentation;
use crate::bud::stream::{FileSource, StreamUpload};
use crate::bud::symbol_protocol::{
    build_symbol_range_response_with_path, verify_item_against_entry, SymbolRangeRequest,
    VerifiedSymbolItem, MAX_SYMBOLS_PER_REQUEST,
};

const SMALL: Profile = Profile {
    id: 0,
    qr_version: 40,
    symbol_size: 128,
    fps: 10,
    k_max: 16,
};
const OWNER: Address = [1; 32];
const LIFETIME: u64 = 100_000;
/// Holders that place the objects, four to a segment, and those there after
/// the loss.
const FIRST: u8 = 200;
const LATER: u8 = 220;

/// An object as its holders keep it: its bytes, from which any segment's
/// symbols are coded again.
struct Held {
    bytes: std::path::PathBuf,
    record: ObjectRecord,
    roots: Vec<[u8; 32]>,
}

impl Held {
    fn segment(&self, segment: u64) -> Vec<u8> {
        let seg = Segmentation::new(self.record.object_len, &self.record.profile).unwrap();
        let mut file = std::fs::File::open(&self.bytes).unwrap();
        file.seek(SeekFrom::Start(seg.offset(segment).unwrap()))
            .unwrap();
        let mut out = vec![0; usize::try_from(seg.len(segment).unwrap()).unwrap()];
        file.read_exact(&mut out).unwrap();
        out
    }
}

/// A chain's registry with the holders' stores.
struct Net {
    reg: BudRegistry,
    held: BTreeMap<ObjectKey, Held>,
    data: ObjectKey,
    parity: ObjectKey,
    epoch: u64,
    /// The segments last coded, one an object.
    coded: BTreeMap<ObjectKey, (u64, Vec<Symbol>)>,
    /// Segments whose shares are gone from every store.
    wiped: Vec<(ObjectKey, u64)>,
}

fn holders(n: u8) -> Directory {
    BudRegistry::full_directory(n)
}

/// Few holders a segment, so losing one leaves the others standing.
fn params() -> BudParams {
    let mut params = BudParams::NEW_CHAIN;
    params.placement.max_full_holders = 4;
    params
}

fn plan(profile: &Profile) -> SpacePlan {
    SpacePlan::of(profile, &params(), 0, Durability::Kale).unwrap()
}

fn registry() -> BudRegistry {
    let mut reg = BudRegistry::with_full_custodians(FIRST);
    reg.set_params(params());
    reg
}

/// The data object of a file of `len` bytes and its parity object.
fn made(dir: &Path, len: u64, profile: &Profile, rows: u8) -> (Held, Held) {
    let content = dir.join("content");
    let mut file = std::io::BufWriter::new(std::fs::File::create(&content).unwrap());
    let (mut state, mut left) = (0x9E37_79B9_7F4A_7C15u64, len);
    while left > 0 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let n = left.min(8);
        file.write_all(&state.to_le_bytes()[..usize::try_from(n).unwrap()])
            .unwrap();
        left -= n;
    }
    file.flush().unwrap();
    let limits = BudLimits::TESTNET;
    let source = FileSource::open(&content).unwrap();
    let upload = StreamUpload::public(&source, profile, &limits, plan(profile), dir).unwrap();
    let (record, roots) = upload.record().unwrap();
    let layout = Layout::new(record.object_len, profile, rows).unwrap();
    let (bytes, parity_bytes) = (dir.join("object"), dir.join("parity"));
    let mut object = std::io::BufWriter::new(std::fs::File::create(&bytes).unwrap());
    let mut writer = ParityWriter::new(
        layout,
        std::io::BufWriter::new(std::fs::File::create(&parity_bytes).unwrap()),
    );
    upload
        .for_each_segment_bytes(|segment| {
            object.write_all(segment).unwrap();
            writer.push(segment).unwrap();
            Ok(())
        })
        .unwrap();
    object.flush().unwrap();
    drop(writer.finish().unwrap());
    let parity_source = FileSource::open(&parity_bytes).unwrap();
    let parity = StreamUpload::bare(&parity_source, profile, &limits, SpacePlan::from(&record))
        .unwrap()
        .record()
        .unwrap();
    let data = Held {
        bytes,
        record,
        roots,
    };
    let parity = Held {
        bytes: parity_bytes,
        record: parity.0,
        roots: parity.1,
    };
    (data, parity)
}

impl Net {
    fn new(dir: &Path, len: u64, profile: &Profile, rows: u8) -> Self {
        let (data, parity) = made(dir, len, profile, rows);
        let (key, parity_key) = (data.record.commitment, parity.record.commitment);
        let mut reg = registry();
        reg.register_object(OWNER, data.record.clone(), 0, LIFETIME)
            .unwrap();
        assert_eq!(
            reg.register_outer(OWNER, &key, rows, parity.record.clone(), 0),
            Ok(Registered::New(parity_key))
        );
        let epoch = reg.place_pending(0);
        // A holder drawn for neither object has nothing to acknowledge.
        for h in holders(FIRST).holders() {
            let _ = reg.ack_epoch(&h.address, epoch, Vec::new());
        }
        Self {
            reg,
            held: BTreeMap::from([(key, data), (parity_key, parity)]),
            data: key,
            parity: parity_key,
            epoch,
            coded: BTreeMap::new(),
            wiped: Vec::new(),
        }
    }

    /// Every holder of `segment` is lost in `object`, its shares with it;
    /// others take the renewals.
    fn lose_segment(&mut self, object: ObjectKey, segment: u64) {
        self.wiped.push((object, segment));
        let gone: Vec<Address> = self
            .reg
            .object_view(&object)
            .unwrap()
            .live_shares(segment)
            .iter()
            .map(|s| s.share.validator)
            .collect();
        assert_eq!(gone.len(), 4);
        for h in gone {
            self.reg.mark_lost(&object, h, self.epoch);
        }
        for _ in 0..50 {
            if self
                .reg
                .open_renewals()
                .iter()
                .any(|(k, r)| *k == object && r.segment == segment)
            {
                return;
            }
            self.epoch += 1;
            let seed = [u8::try_from(self.epoch % 251).unwrap(); 32];
            self.reg.begin_epoch(self.epoch, seed, seed, holders(LATER));
        }
        panic!("no renewal of the lost segment");
    }

    /// What the holders of `segment` serve of `first..first + count`.
    fn served(
        &mut self,
        object: &ObjectKey,
        segment: u64,
        first: u32,
        count: u32,
    ) -> Vec<VerifiedSymbolItem> {
        if self.wiped.contains(&(*object, segment)) {
            return Vec::new();
        }
        let held = &self.held[object];
        if self.coded.get(object).map(|(at, _)| *at) != Some(segment) {
            let enc =
                SegmentEncoder::new(segment, &held.segment(segment), &held.record.profile).unwrap();
            let count = Segmentation::new(held.record.object_len, &held.record.profile)
                .unwrap()
                .count();
            let space = held.record.spaces().at(segment, count);
            let mut symbols = enc.source_symbols();
            symbols.extend(enc.repair_symbols(0, space - enc.k()).unwrap());
            self.coded.insert(*object, (segment, symbols));
        }
        let symbols = &self.coded[object].1;
        let leaves = symbol_leaves(symbols);
        assert_eq!(
            symbol_root(&leaves),
            held.roots[usize::try_from(segment).unwrap()]
        );
        let path =
            crate::bud::custody::prove_segment_root(&held.roots, usize::try_from(segment).unwrap())
                .unwrap();
        let mut out = Vec::new();
        let mut at = first;
        while at < first + count {
            let n = (first + count - at).min(MAX_SYMBOLS_PER_REQUEST);
            let request = SymbolRangeRequest {
                object: *object,
                segment,
                first_esi: at,
                count: n,
            };
            out.extend(
                build_symbol_range_response_with_path(&request, &leaves, &path, symbols)
                    .unwrap()
                    .items,
            );
            at += n;
        }
        out
    }

    fn gathered(&mut self, object: &ObjectKey, member: &MemberSource) -> Vec<VerifiedSymbolItem> {
        let record = self.held[object].record.clone();
        let mut out = Vec::new();
        for s in &member.sources {
            if member.is_gathered(&record, &out) {
                break;
            }
            out.extend(self.served(object, member.segment, s.first_esi, s.symbols));
        }
        out
    }

    /// The job of the first open renewal of `segment`.
    fn job(&self, object: &ObjectKey, segment: u64) -> (RepairJob, Address) {
        let (_, renewal) = self
            .reg
            .open_renewals()
            .into_iter()
            .find(|(k, r)| k == object && r.segment == segment)
            .unwrap();
        let at = duty::DutyAt {
            node: renewal.repairer,
            epoch: self.epoch,
            height: renewal.assigned_epoch * 25,
            blocks_per_epoch: 25,
            lane_bytes: crate::mempool::pool::DEFAULT_DUTY_BLOCK_BYTES,
            batches: 1,
        };
        let repairer = duty::repairer_at(&self.reg, object, &renewal, &at).unwrap();
        let job = duty::repair_job(&self.reg, object, &renewal, &repairer).unwrap();
        (job, repairer)
    }

    fn rebuilt(&mut self, job: &RepairJob) -> Result<duty::RebuiltSegment, RepairError> {
        let group = job.group.clone().unwrap();
        let mut rebuild = GroupRebuild::new(group.clone()).unwrap();
        for member in &group.members {
            if rebuild.is_enough() {
                break;
            }
            let object = group.object_of(member).0;
            let items = self.gathered(&object, member);
            assert_eq!(rebuild.take(member, items.clone()), !items.is_empty());
        }
        if let Some(witness) = &group.witness {
            let object = group.object_of(witness).0;
            let source = witness.sources[0];
            let items = self.served(&object, witness.segment, source.first_esi, 1);
            rebuild.take_witness(&items);
        }
        rebuild.finish(job)
    }

    /// Repair `segment` of `object` for every open renewal and hold each
    /// share to the chain as its new holder does.
    fn repair(&mut self, object: ObjectKey, segment: u64) {
        let (job, repairer) = self.job(&object, segment);
        assert!(job.group.is_some(), "the segment's own holders are gone");
        assert!(holders(FIRST).get_custodian(&repairer).is_some());
        let mut made = self.rebuilt(&job).unwrap();
        let renewals: Vec<_> = self
            .reg
            .open_renewals()
            .into_iter()
            .filter(|(k, r)| *k == object && r.segment == segment)
            .collect();
        let view = self.reg.object_view(&object).unwrap();
        for (_, renewal) in renewals {
            let job = duty::repair_job(&self.reg, &object, &renewal, &repairer).unwrap();
            let items = made.share(&job).unwrap();
            assert_eq!(items.len(), renewal.share.symbols as usize);
            for item in &items {
                verify_item_against_entry(&view, &renewal.share.validator, segment, item).unwrap();
            }
        }
    }
}

#[test]
fn a_segment_with_no_holder_left_is_repaired_through_its_group() {
    let segment = SMALL.segment_bytes();
    // Two whole segments and a short one; then two groups with a tail
    // group of one segment, whose neighbour is in the other group.
    for (len, lost) in [
        (2 * segment + 300, vec![0u64, 1, 2]),
        (64 * segment + 300, vec![5, 63, 64]),
    ] {
        for at in lost {
            let dir = tempfile::tempdir().unwrap();
            let mut net = Net::new(dir.path(), len, &SMALL, 1);
            net.lose_segment(net.data, at);
            net.repair(net.data, at);
        }
    }
}

#[test]
fn a_lost_parity_segment_and_two_lost_neighbours_come_back() {
    let segment = SMALL.segment_bytes();
    let dir = tempfile::tempdir().unwrap();
    let mut net = Net::new(dir.path(), 5 * segment + 77, &SMALL, 2);
    net.lose_segment(net.parity, 1);
    net.repair(net.parity, 1);

    // Segments 2 and 3 are each other's sibling in the tree of roots, so
    // each path goes through the other's recovered bytes.
    let dir = tempfile::tempdir().unwrap();
    let mut net = Net::new(dir.path(), 5 * segment + 77, &SMALL, 2);
    net.wiped.push((net.data, 3));
    net.lose_segment(net.data, 2);
    net.repair(net.data, 2);

    // Three losses are one more than two rows make up for.
    net.wiped.push((net.data, 4));
    let (job, _) = net.job(&net.data, 2);
    assert_eq!(
        net.rebuilt(&job).err(),
        Some(RepairError::SegmentUnrecoverable)
    );
}

#[test]
fn an_outer_parity_object_lives_and_dies_with_its_data_object() {
    let len = 3 * SMALL.segment_bytes() + 9;
    let dir = tempfile::tempdir().unwrap();
    let (data, parity) = made(dir.path(), len, &SMALL, 2);
    let (key, parity_key) = (data.record.commitment, parity.record.commitment);
    let mut reg = registry();
    let other: Address = [2; 32];
    let refused = |reg: &BudRegistry, signer: &Address, rows: u8, record: &ObjectRecord| {
        reg.outer_fee(signer, &key, rows, record, 0).unwrap_err()
    };
    assert_eq!(
        refused(&reg, &OWNER, 2, &parity.record),
        RegistryError::UnknownObject
    );
    reg.register_object(OWNER, data.record.clone(), 0, 1_000)
        .unwrap();
    assert_eq!(
        refused(&reg, &other, 2, &parity.record),
        RegistryError::NotAuthorized
    );
    for (rows, record) in [(1, &parity.record), (4, &parity.record), (2, &data.record)] {
        assert!(matches!(
            refused(&reg, &OWNER, rows, record),
            RegistryError::BadRecord(_)
        ));
    }
    let before = reg.state_root();
    let fee = reg.outer_fee(&OWNER, &key, 2, &parity.record, 0).unwrap();
    assert_eq!(
        fee,
        reg.registration_fee(&parity.record, 1_000).unwrap(),
        "the parity pays like any object of its bytes"
    );
    reg.register_outer(OWNER, &key, 2, parity.record.clone(), 0)
        .unwrap();
    assert_ne!(reg.state_root(), before);
    assert_eq!(reg.outer(&key).unwrap().object, parity_key);
    assert_eq!(reg.outer_of(&parity_key), Some(&key));
    assert!(matches!(
        refused(&reg, &OWNER, 2, &parity.record),
        RegistryError::BadRecord(_)
    ));
    let entry = reg.object(&parity_key).unwrap();
    assert_eq!((entry.owner, entry.expires_at), (OWNER, 1_000));
    assert_eq!(entry.record.class, data.record.class);

    // Nothing is done to the parity by itself.
    assert!(reg.renewal_fee(&parity_key, 5).is_err());
    assert!(reg.renew(&parity_key, 5).is_err());
    assert!(reg.delete_object(&parity_key, &OWNER, 1).is_err());
    let nft: NftId = [3; 32];
    assert!(reg
        .can_bind_nft(nft, OWNER, Some(OWNER), &parity_key)
        .is_err());

    // One renewal prices and extends both.
    let alone = {
        let mut lone = registry();
        lone.register_object(OWNER, data.record.clone(), 0, 1_000)
            .unwrap();
        lone.renewal_fee(&key, 500).unwrap()
    };
    let both = reg.renewal_fee(&key, 500).unwrap();
    assert!(both > alone, "{both} against {alone}");
    assert_eq!(reg.renew(&key, 500), Ok(1_500));
    assert_eq!(reg.object(&parity_key).unwrap().expires_at, 1_500);

    // The state survives a reload.
    let back: BudRegistry = bincode::deserialize(&bincode::serialize(&reg).unwrap()).unwrap();
    assert_eq!(back.state_root(), reg.state_root());
    assert_eq!(back.outer(&key), reg.outer(&key));

    // They expire together, and a deletion takes both.
    let gone = |reg: &BudRegistry| reg.object(&key).is_none() && reg.object(&parity_key).is_none();
    let mut expired = reg.clone();
    for epoch in [1_499, 1_500, 1_501] {
        expired.expire(epoch);
        assert_eq!(
            expired.object(&key).is_none(),
            expired.object(&parity_key).is_none()
        );
    }
    assert!(gone(&expired));
    assert!(expired.outer(&key).is_none() && expired.outer_of(&parity_key).is_none());
    // Only what its holders confirmed leaves a tombstone.
    reg.confirm_for_tests(&key);
    reg.confirm_for_tests(&parity_key);
    reg.delete_object(&key, &OWNER, 2).unwrap();
    for epoch in 3..200 {
        if gone(&reg) {
            break;
        }
        reg.begin_epoch(epoch, [3; 32], [3; 32], holders(FIRST));
    }
    assert!(gone(&reg));
    assert_eq!(
        reg.tombstone_record(&parity_key).map(|t| t.kind),
        Some(TombstoneKind::OwnerDeleted)
    );
}

#[test]
fn a_one_gib_object_survives_the_loss_of_a_whole_segment() {
    let len: u64 = std::env::var("BUD_OUTER_TEST_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30 << 20);
    let dir = tempfile::tempdir().unwrap();
    let mut net = Net::new(dir.path(), len, &Profile::P0, 1);
    let (data, lost) = (net.data, 1u64);
    let original = net.held[&data].segment(lost);
    net.lose_segment(data, lost);
    let (job, _) = net.job(&data, lost);
    let members = job.group.as_ref().unwrap().members.len();
    let started = Instant::now();
    let mut made = net.rebuilt(&job).unwrap();
    let items = made.share(&job).unwrap();
    println!(
        "outer repair: {members} members of a {len}-byte object read, checked and summed in {} ms",
        started.elapsed().as_millis()
    );
    assert_eq!(items.len(), job.fresh.len());
    let view = net.reg.object_view(&data).unwrap();
    for item in &items {
        verify_item_against_entry(&view, &job.target, lost, item).unwrap();
    }
    assert_eq!(made.bytes(), original);
}
