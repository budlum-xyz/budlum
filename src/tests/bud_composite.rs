//! A composite in the chain's registry, and what the nodes answer about it.

use crate::bud::composite::{
    map_over, needs_parts, part_ranges, part_span, MapChild, PART_HEADROOM,
};
use crate::bud::content_id::ContentId;
use crate::bud::limits::Profile;
use crate::bud::params::BudParams;
use crate::bud::pipeline::{committed_symbols, prepare_public_map, prepare_public_upload};
use crate::bud::registry::{BudRegistry, Registered};

/// A ceiling that cuts content into 64 KiB parts.
const CEILING: u64 = PART_HEADROOM + (64 << 10);

fn params() -> BudParams {
    let mut p = BudParams::default();
    p.limits.max_object_bytes = CEILING;
    p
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

#[test]
fn content_longer_than_one_object_registers_as_parts_and_a_map() {
    let data = content(200 << 10, 1);
    assert!(needs_parts(data.len() as u64, CEILING));
    let span = part_span(CEILING, false).unwrap();
    let parts: Vec<_> = part_ranges(data.len() as u64, span)
        .map(|(offset, len)| {
            let piece = &data[offset as usize..(offset + len) as usize];
            prepare_public_upload(piece, &Profile::P0, &params().limits, sps())
                .unwrap()
                .record
        })
        .collect();
    let children: Vec<MapChild> = parts
        .iter()
        .map(|r| MapChild {
            key: r.commitment,
            digest: r.content_id.digest,
            len: r.content_id.len,
            own: true,
        })
        .collect();
    let plan = map_over(&children).unwrap();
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

/// Nodes hold shares of objects, never their contents, so no node can
/// say which public objects hold a given run: a content's references
/// come only from the objects its uploader names and from the
/// whole-object similarity index. Neither service answers a run lookup.
#[test]
fn reference_discovery_is_closed_on_testnet() {
    use crate::bud::rpc::{BUD_LOCAL_METHODS, BUD_RPC_METHODS};
    for method in BUD_RPC_METHODS.iter().chain(BUD_LOCAL_METHODS) {
        let lower = method.to_ascii_lowercase();
        assert!(
            !lower.contains("anchor") && !lower.contains("chunk") && !lower.contains("run"),
            "{method} would look a run up"
        );
    }
    assert!(BUD_RPC_METHODS.contains(&"bud_storageFindBase"));
    let mut index = crate::bud::reference::SketchIndex::default();
    let bytes = content(1 << 20, 7);
    let sketch = crate::bud::reference::sketch(&bytes).unwrap();
    index.insert([9; 32], sketch);
    // The index answers whole objects, by a sketch of a whole content.
    assert_eq!(index.find(&sketch).first().map(|(k, _)| *k), Some([9; 32]));
}
