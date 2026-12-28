//! Writing a link: one file in a volume of its own, for somebody without a
//! wallet. The link itself, and how it opens, is `bud_core::link`, which a
//! browser builds too. To take a link back is not to renew its volume and to
//! delete it; who has downloaded the file keeps it.

use crate::circle::{sealed, CircleError, ItemMeta};
use crate::shelf::{Kit, Put, Standing};
use bud_core::content_id::ContentId;
pub use bud_core::link::{Given, Inside, Link, LinkError};
use bud_core::sealed_volume::{encode_items, item_kind, Class, Frame, Item};

/// Writes `file` into a volume of its own under the link's tag.
///
/// # Errors
///
/// [`CircleError`]; a file longer than the largest volume is refused.
pub fn write(
    kit: &mut Kit<'_>,
    link: &Link,
    file: &Given,
    passphrase: &str,
) -> Result<Standing, CircleError> {
    let state = |e: &str| CircleError::State(e.to_owned());
    let key = link
        .key(passphrase)
        .ok_or_else(|| state("the passphrase gives no key"))?;
    let meta = ItemMeta {
        version: rand::random(),
        name: file.name.clone(),
        kind: file.kind.clone(),
        time: 0,
    };
    let (_, owner) = kit.owners.fresh()?;
    let item = Item {
        slot: rand::random::<u16>() % 4_096,
        salt: rand::random(),
        kind: item_kind::FILE,
        part: 0,
        parts: 1,
        digest: ContentId::public(&file.content).digest,
        content_len: file.content.len() as u64,
        owner,
        owner_blind: rand::random(),
        meta: serde_json::to_vec(&meta).map_err(|e| state(&e.to_string()))?,
        body: file.content.clone(),
    };
    let raw = encode_items(core::slice::from_ref(&item));
    // It stands alone: its reader has no other volume.
    let film = kit
        .machine
        .write(&raw, &[])
        .filter(|film| film.len() < raw.len());
    let frame = Frame {
        volume_no: 1,
        blind: rand::random(),
        refs: Vec::new(),
        codec: 0,
        raw_len: 0,
        payload: Vec::new(),
    };
    let (volume, meta) = sealed(frame, &[item], film.as_deref(), &key, Class::S)?;
    match kit.shelf.put(&link.tag(), &meta, &volume)? {
        Put::Stands(standing) => Ok(standing),
        Put::Taken => Err(state("the link is used")),
    }
}
