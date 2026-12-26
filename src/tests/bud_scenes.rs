//! What a file is as a QR video, as `bud_storagePlan` tells it before
//! anything is uploaded.

use crate::bud::armor::{Armor, SCENE_BYTES};
use crate::bud::composite::public_object_bound;
use crate::bud::custody::MemorySymbolNetwork;
use crate::bud::registry::BudRegistry;
use crate::bud::rpc::BudRpcService;
use serde_json::json;

/// A photo and the video the machine writes of it; the machine's own tests
/// hold the second to the first.
const PHOTO: &[u8] = include_bytes!("../../crates/bud-qrv/tests/data/larger.jpg");
const VIDEO: &[u8] = include_bytes!("../../crates/bud-qrv/tests/data/larger.bqv3");

#[test]
fn the_plan_reports_scenes_and_characters_from_a_real_encoding() {
    let registry = BudRegistry::with_full_custodians(40);
    let network = MemorySymbolNetwork::default();
    let mut service = BudRpcService::default();
    let mut ask = |stored: &[u8], is_video: bool| {
        let request = json!({
            "object_len": public_object_bound(stored.len() as u64),
            "lifetime_epochs": 10_000,
            "content_bytes": PHOTO.len(),
            "stored_bytes": stored.len(),
            "is_video": is_video,
            "held_bytes": 0,
        });
        let answer = service
            .handle("bud_storagePlan", &request, &registry, &network, 1)
            .unwrap();
        (answer["scenes"].clone(), answer["standalone"].clone())
    };
    let (video, alone) = ask(VIDEO, true);
    assert_eq!(video["content_bytes"], PHOTO.len());
    assert_eq!(video["content_scenes"], PHOTO.len().div_ceil(SCENE_BYTES));
    assert_eq!(video["stored_bytes"], VIDEO.len());
    assert_eq!(video["stored_scenes"], VIDEO.len().div_ceil(SCENE_BYTES));
    assert_eq!(video["fee_atoms"], alone["fee_atoms"]);
    let mut text = Vec::new();
    Armor::B94.write(&mut { VIDEO }, &mut text).unwrap();
    let text = String::from_utf8(text).unwrap();
    assert_eq!(video["text_characters"], text.trim_end().chars().count());

    // The video is the smaller of the two in every measure.
    let (raw, _) = ask(PHOTO, false);
    for field in ["stored_bytes", "text_characters"] {
        assert!(video[field].as_u64() < raw[field].as_u64(), "{field}");
    }
    // Who only asks for a price gets no scenes.
    let plain = json!({ "object_len": 5_000, "lifetime_epochs": 10_000 });
    let answer = service
        .handle("bud_storagePlan", &plain, &registry, &network, 1)
        .unwrap();
    assert!(answer["scenes"].is_null());
}
