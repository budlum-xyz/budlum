use super::*;
use crate::bud::content_id::ContentId;
use crate::bud::limits::BudLimits;
use crate::bud::params::BudParams;
use crate::bud::pipeline::{
    committed_symbols, decode_object, prepare_public_map, prepare_public_upload,
    prepare_sealed_map, prepare_sealed_upload, verify_object_symbols, view_public, view_sealed,
    ObjectRecord, PreparedUpload,
};
use crate::bud::registry::{BudRegistry, Registered};
use std::io::Cursor;

/// A ceiling that cuts content into 64 KiB parts.
const CEILING: u64 = PART_HEADROOM + (64 << 10);

fn params() -> BudParams {
    let mut p = BudParams::default();
    p.limits.max_object_bytes = CEILING;
    p
}

fn limits() -> BudLimits {
    params().limits
}

fn sps() -> u32 {
    committed_symbols(&Profile::P0, &params()).unwrap()
}

fn content(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed;
    (0..len)
        .map(|_| {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (x >> 33) as u8
        })
        .collect()
}

/// Every object of the test, viewable from its prepared symbols.
#[derive(Default)]
struct Viewer {
    objects: BTreeMap<ObjectKey, PreparedUpload>,
}

impl Viewer {
    fn add(&mut self, prepared: PreparedUpload) -> ObjectRecord {
        let record = prepared.record.clone();
        self.objects.insert(record.commitment, prepared);
        record
    }

    fn object_bytes(&self, key: &ObjectKey) -> Vec<u8> {
        let p = self.objects.get(key).expect("a registered object");
        let symbols = p.segments.iter().flatten().cloned().collect::<Vec<_>>();
        let verified = verify_object_symbols(&p.record, symbols).unwrap();
        decode_object(&p.record, verified).unwrap()
    }
}

impl BaseViewer for Viewer {
    fn digest(&mut self, key: &ObjectKey) -> Result<[u8; 32], String> {
        self.objects
            .get(key)
            .map(|p| p.record.content_id.digest)
            .ok_or_else(|| "unknown".to_owned())
    }

    fn view(
        &mut self,
        key: &ObjectKey,
        content_key: Option<&ContentKey>,
        out: &mut dyn Write,
    ) -> Result<u64, String> {
        let p = self.objects.get(key).ok_or("unknown")?;
        let symbols = p.segments.iter().flatten().cloned().collect::<Vec<_>>();
        let verified = verify_object_symbols(&p.record, symbols).map_err(|e| format!("{e:?}"))?;
        let bytes = match content_key {
            Some(k) => view_sealed(&p.record, k, verified),
            None => view_public(&p.record, verified),
        }
        .map_err(|e| format!("{e:?}"))?;
        out.write_all(&bytes).map_err(|e| e.to_string())?;
        Ok(bytes.len() as u64)
    }
}

/// Cut `data` into public parts, register them in `viewer`, and map them.
fn public_composite(viewer: &mut Viewer, data: &[u8]) -> (Vec<ObjectRecord>, MapPlan) {
    let span = part_span(CEILING, false).unwrap();
    let mut children = Vec::new();
    let mut records = Vec::new();
    for (offset, len) in part_ranges(data.len() as u64, span) {
        let piece = data
            .get(offset as usize..(offset + len) as usize)
            .expect("a part lies inside the content");
        let record =
            viewer.add(prepare_public_upload(piece, &Profile::P0, &limits(), sps()).unwrap());
        children.push(MapChild {
            key: record.commitment,
            digest: record.content_id.digest,
            len,
            own: true,
        });
        records.push(record);
    }
    (records, map_over(&children).unwrap())
}

#[test]
fn content_longer_than_one_object_registers_as_parts_and_a_map() {
    let data = content(200 << 10, 1);
    assert!(needs_parts(data.len() as u64, CEILING));
    let mut viewer = Viewer::default();
    let (parts, plan) = public_composite(&mut viewer, &data);
    assert_eq!(parts.len(), 4);
    assert_eq!(plan.parts.len(), 4, "every part is the map's own");
    let mut r = BudRegistry::with_full_custodians(4);
    r.set_params(params());
    for record in &parts {
        assert!(matches!(
            r.register_placed([1; 32], record.clone(), 0, 100),
            Ok(Registered::New(_))
        ));
    }
    let map = prepare_public_map(
        plan.payload.clone(),
        ContentId::public(&data),
        &plan.bases,
        &Profile::P0,
        sps(),
    )
    .unwrap();
    let epoch = r.epoch();
    let Ok(Registered::New(key)) =
        r.register_map([1; 32], map.record, &plan.bases, &plan.parts, epoch, 100)
    else {
        panic!("the map registers");
    };
    for record in &parts {
        assert_eq!(r.map_of_part(&record.commitment), Some(key));
    }
    assert!(r.map_edges_agree());
}

#[test]
fn a_composite_round_trips_byte_for_byte_with_one_segment_in_memory() {
    let data = content((200 << 10) + 17, 2);
    let mut viewer = Viewer::default();
    let (parts, plan) = public_composite(&mut viewer, &data);
    let map = viewer.add(
        prepare_public_map(
            plan.payload.clone(),
            ContentId::public(&data),
            &plan.bases,
            &Profile::P0,
            sps(),
        )
        .unwrap(),
    );
    let object = viewer.object_bytes(&map.commitment);
    let digests = map_digests(plan.payload.as_slice()).unwrap();
    let spool = tempfile::tempdir().unwrap();
    let mut out = Vec::new();
    let spooled = {
        let mut bases =
            SpooledBases::new(&mut viewer, plan.bases.clone(), digests, None, spool.path())
                .unwrap();
        let len = rebuild_public_map(
            Cursor::new(object),
            &map.content_id.digest,
            &mut bases,
            &mut out,
        )
        .unwrap();
        assert_eq!(len, data.len() as u64);
        bases.spooled()
    };
    assert_eq!(out, data);
    // Each part is viewed once, into the one spool file, which is gone.
    assert_eq!(spooled, parts.len() as u64);
    assert_eq!(std::fs::read_dir(spool.path()).unwrap().count(), 0);
}

#[test]
fn a_composite_reads_part_after_part_with_one_segment_in_memory() {
    let data = content(130 << 10, 3);
    let mut viewer = Viewer::default();
    let (_, plan) = public_composite(&mut viewer, &data);
    // A base whose record names another digest than the map is refused.
    let mut digests = map_digests(plan.payload.as_slice()).unwrap();
    digests[0][0] ^= 1;
    let spool = tempfile::tempdir().unwrap();
    let mut bases =
        SpooledBases::new(&mut viewer, plan.bases.clone(), digests, None, spool.path()).unwrap();
    let mut out = Vec::new();
    assert!(rebuild_sealed_map(Cursor::new(plan.payload.clone()), &mut bases, &mut out).is_err());
}

#[test]
fn one_grant_opens_every_part_of_a_sealed_composite() {
    let data = content(150 << 10, 4);
    let span = part_span(CEILING, true).unwrap();
    assert!(span < part_span(CEILING, false).unwrap());
    let top = ContentKey([7; 32]);
    let shape = CompositeShape::of(data.len() as u64, span).unwrap();
    let mut viewer = Viewer::default();
    let mut children = Vec::new();
    for (i, (offset, len)) in part_ranges(data.len() as u64, span).enumerate() {
        let piece = data
            .get(offset as usize..(offset + len) as usize)
            .expect("a part lies inside the content");
        let key = leaf_key(&top, &shape, i as u64);
        assert_eq!(key.0, part_key(&top, i as u64).0);
        let prepared = prepare_sealed_upload(
            piece,
            &key,
            [i as u8 + 1; 32],
            &Profile::P0,
            &limits(),
            sps(),
        )
        .unwrap();
        assert!(prepared.record.object_len <= CEILING - PART_HEADROOM);
        let record = viewer.add(prepared);
        children.push(MapChild {
            key: record.commitment,
            digest: record.content_id.digest,
            len,
            own: true,
        });
    }
    let plan = map_over(&children).unwrap();
    let map = viewer.add(
        prepare_sealed_map(&plan.payload, &top, [9; 32], &plan.bases, &limits(), sps()).unwrap(),
    );
    assert!(map.reference.map.is_some());
    // The grantee holds the map's key alone.
    let mut plaintext = Vec::new();
    viewer
        .view(&map.commitment, Some(&top), &mut plaintext)
        .unwrap();
    let digests = map_digests(plaintext.as_slice()).unwrap();
    let spool = tempfile::tempdir().unwrap();
    let mut out = Vec::new();
    {
        let mut bases = SpooledBases::new(
            &mut viewer,
            plan.bases.clone(),
            digests,
            Some(top),
            spool.path(),
        )
        .unwrap();
        rebuild_sealed_map(Cursor::new(plaintext), &mut bases, &mut out).unwrap();
    }
    assert_eq!(out, data);
}

#[test]
fn an_interrupted_composite_upload_resumes_without_registering_twice() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("big.bin");
    let journal_path = ResumeJournal::path_for(&source);
    let mut journal = ResumeJournal {
        content_len: 4 * 1000 + 1,
        span: 1000,
        parts: Vec::new(),
        maps: Vec::new(),
        unpadded: false,
    };
    assert_eq!(journal.missing(), vec![0, 1, 2, 3, 4]);
    journal.record(1, &[1; 32], None);
    journal.record(0, &[0; 32], Some(&[5; 32]));
    std::fs::write(&journal_path, journal.encode().unwrap()).unwrap();
    let back = ResumeJournal::load(&journal_path, 4001, 1000)
        .unwrap()
        .unwrap();
    assert_eq!(back, journal);
    assert_eq!(
        back.missing(),
        vec![2, 3, 4],
        "registered parts are not registered again"
    );
    assert_eq!(back.part(0).unwrap().salt, hex::encode([5; 32]));
    let mut with_map = back.clone();
    with_map.record_map(1, 0, &[9; 32], Some(&[4; 32]));
    assert_eq!(with_map.map(1, 0).unwrap().object, hex::encode([9; 32]));
    assert!(with_map.map(1, 1).is_none() && with_map.map(2, 0).is_none());
    // A journal for another source length is not this upload's.
    assert!(ResumeJournal::load(&journal_path, 4002, 1000)
        .unwrap()
        .is_none());
}

#[test]
fn more_than_1024_parts_go_under_intermediate_maps() {
    let shape = CompositeShape::of(2_000 * 10, 10).unwrap();
    assert_eq!(
        shape,
        CompositeShape {
            parts: 2_000,
            levels: 2
        }
    );
    assert_eq!(shape.maps_per_level(), vec![2, 1]);
    assert_eq!(CompositeShape::of(1_024, 1).unwrap().levels, 1);
    assert_eq!(CompositeShape::of(1_025, 1).unwrap().levels, 2);
    assert_eq!(
        CompositeShape::of(1 << 31, 1),
        Err(CompositeError::TooLong),
        "past three levels"
    );
    let top = ContentKey([3; 32]);
    let deep = CompositeShape {
        parts: 5_000,
        levels: 2,
    };
    assert_eq!(
        leaf_key(&top, &deep, 1_030).0,
        part_key(&part_key(&top, 1), 6).0
    );
}

#[test]
fn the_plan_prices_a_composite_as_the_sum_of_its_parts() {
    let fees = BudParams::TESTNET.fee_schedule();
    let span = 1 << 20;
    let len = 3 * span + 5;
    let quote = composite_quote(len, span, false, 1_000, (&fees, None)).unwrap();
    let price = |object_len: u64| {
        storage_fee_for_epochs(
            FeeRecord::from_layout(object_len, &Profile::P0, None).user_physical_bytes,
            1_000,
            &fees,
        )
        .unwrap()
    };
    let expected = 3 * price(public_object_bound(span))
        + price(public_object_bound(5))
        + price(map_object_bound(4, false));
    assert_eq!(
        quote,
        CompositeQuote {
            parts: 4,
            levels: 1,
            fee_atoms: expected
        }
    );
}

/// An object read by position, counting the bytes it hands out.
struct Counted<'a> {
    bytes: &'a [u8],
    read: u64,
}

impl ObjectAt for Counted<'_> {
    fn object_len(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn read_at(&mut self, pos: u64, buf: &mut [u8]) -> Result<(), String> {
        self.read += buf.len() as u64;
        let mut inner = self.bytes;
        inner.read_at(pos, buf)
    }
}

#[test]
fn a_range_of_a_raw_base_is_read_from_its_source_symbols() {
    let data = content(64 << 10, 5);
    let object = crate::bud::bof1::Object::raw_public(&data)
        .encode()
        .unwrap();
    let mut at = Counted {
        bytes: &object,
        read: 0,
    };
    let mut buf = vec![0u8; 500];
    assert!(read_public_range(&mut at, 40_000, 0, &mut buf).unwrap());
    assert_eq!(buf, data.get(40_000..40_500).expect("the range is inside"));
    // The header and the range: nothing else of the object is read.
    assert!(at.read <= 512 + 500, "read {} bytes", at.read);
    // A range past the content is the caller's to refuse.
    let mut past = vec![0u8; 10];
    assert!(!read_public_range(&mut at, (64 << 10) - 5, 0, &mut past).unwrap());
}

#[test]
fn a_range_of_a_framed_base_is_read_through_its_hint() {
    let block = 1_024usize;
    let data = content(3 * block + 100, 6);
    let mut payload = vec![bud_codec::BLOCK_FRAME as u8, 1];
    payload.extend_from_slice(&(block as u32).to_le_bytes());
    let mut hints = Vec::new();
    for chunk in data.chunks(block) {
        hints.push(payload.len() as u64 + 1);
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        payload.extend_from_slice(chunk);
    }
    let object =
        crate::bud::bof1::Object::public_coded(bud_codec::BLOCK_FRAME, payload, &data).unwrap();
    let bytes = object.encode().unwrap();
    let mut at = Counted {
        bytes: &bytes,
        read: 0,
    };
    let mut buf = vec![0u8; 100];
    assert!(read_public_range(&mut at, 2 * block as u64 + 7, hints[2], &mut buf).unwrap());
    assert_eq!(
        buf,
        data.get(2 * block + 7..2 * block + 107)
            .expect("the range is inside")
    );
    assert!(
        at.read < 512 + 6 + 6 + block as u64 + 100,
        "one block is read"
    );
    // Without a hint, or across a block's end, the base is viewed whole.
    assert!(!read_public_range(&mut at, 7, 0, &mut buf).unwrap());
    assert!(!read_public_range(&mut at, block as u64 - 50, hints[0], &mut buf).unwrap());
    // A wrong hint reads another block's bytes: the map's digest refuses them.
    let mut wrong = vec![0u8; 100];
    assert!(read_public_range(&mut at, 2 * block as u64 + 7, hints[1], &mut wrong).unwrap());
    assert_ne!(wrong, buf);
}

#[test]
fn the_documented_fee_examples_hold() {
    use crate::bud::placement::{Durability, Uneven};
    // The storage guide's table: 128 Full holders, a network less than 60
    // percent full, 1 BUD (10^6 atoms) a GiB-year, 150-second epochs.
    let params = BudParams::NEW_CHAIN;
    let fees = params.fee_schedule();
    let day = params.epochs_for(86_400);
    let year = 365 * day;
    let gib = 1u64 << 30;
    // By class: 1 GiB and 16 GiB for a year, 100 GiB for ten years, and
    // 1 TiB for a year as 64 parts of 16 GiB.
    let table = [
        (
            Durability::Kale,
            [1_492_735, 23_882_859, 1_492_675_897, 1_528_502_976],
        ),
        (
            Durability::Denge,
            [1_244_695, 19_914_076, 1_244_629_209, 1_274_500_864],
        ),
        (
            Durability::Yalin,
            [1_145_028, 18_320_303, 1_145_019_683, 1_172_499_392],
        ),
    ];
    for (class, [one, sixteen, hundred, tib]) in table {
        let rule = Uneven::new(128, class, &params.placement);
        let fee = |len: u64, epochs: u64| {
            let placed = FeeRecord::from_layout(len, &Profile::P0, Some(&rule));
            storage_fee_for_epochs(placed.user_physical_bytes, epochs, &fees).unwrap()
        };
        assert_eq!(fee(1 << 20, 30 * day), 1_000, "the least fee");
        assert_eq!(fee(gib, params.epochs_for(40 * 60)), 1_000, "the least fee");
        assert_eq!(fee(gib, year), one, "{class:?}");
        assert_eq!(fee(16 * gib, year), sixteen, "{class:?}");
        assert_eq!(fee(100 * gib, 10 * year), hundred, "{class:?}");
        assert_eq!(64 * fee(16 * gib, year), tib, "{class:?}");
        // Each part priced at its own coded length lands within a hundredth
        // of the guide's figure, the map included.
        let quote = composite_quote(1 << 40, 16 << 30, false, year, (&fees, Some(&rule))).unwrap();
        assert_eq!(quote.parts, 64);
        assert!(quote.fee_atoms.abs_diff(tib) < tib / 100, "{quote:?}");
    }
}
