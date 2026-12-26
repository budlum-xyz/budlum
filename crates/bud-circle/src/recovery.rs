//! What brings a person back who lost every device.
//!
//! No device keeps the Data Root. It is in the 24 words, in the guardians'
//! shares and on the recovery sheet. Every device seals the keys of every
//! epoch of every circle it is in to the root's public key and writes them
//! into the recovery box: it can put in and cannot take out. A thief with a
//! phone has that phone's epochs and none that began after it was taken out.

use crate::circle::{plain_item, sealed, CircleError, EpochKeys};
use crate::shelf::{Found, Kit, Put};
use bud_core::content_id::ContentKey;
use bud_core::hash::hash_fields_bytes;
use bud_core::hpke::{HpkeEnvelope, HpkeKeyPair};
use bud_core::sealed_volume::{
    circle_tag, decode_items, item_kind, open, Class, Frame, Hash, SYMBOL,
};
use bud_core::wallet_data::DataRoot;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const SLOT_TAG: &[u8] = b"BDLM_RECOVERY_SLOT_V1";
const KEY_TAG: &[u8] = b"BDLM_RECOVERY_KEY_V1";
const BOX_INFO: &[u8] = b"BDLM_RECOVERY_BOX_V1";
const SHEET_TAG: &[u8] = b"BDLM_RECOVERY_SHEET_V1";
/// So many empty tags in a row end the search.
const LAST: u64 = 1_024;

/// The recovery box as a device keeps it: it writes and cannot read.
#[derive(Clone, Serialize, Deserialize)]
pub struct RecoveryBox {
    name: Zeroizing<Hash>,
    public: Vec<u8>,
    /// What was sealed, by a name only the person's devices compute.
    sealed: BTreeMap<String, Vec<u8>>,
    next: u64,
    /// The newest volume of the box, and when it ends.
    standing: Option<(Hash, u64)>,
    changed: bool,
}

/// What a volume of the box carries: names and sealed keys.
type Boxed = BTreeMap<String, String>;

fn slot(name: &Hash, circle: &Hash, epoch: u64) -> String {
    hex::encode(hash_fields_bytes(&[
        SLOT_TAG,
        name,
        circle,
        &epoch.to_le_bytes(),
    ]))
}

fn volume_key(name: &Hash, n: u64) -> ContentKey {
    ContentKey(hash_fields_bytes(&[KEY_TAG, name, &n.to_le_bytes()]))
}

impl RecoveryBox {
    /// The box under a Data Root, while the person has it at hand.
    ///
    /// # Errors
    ///
    /// [`CircleError::State`] if the root gives no key.
    pub fn new(root: &DataRoot) -> Result<Self, CircleError> {
        let pair = root
            .recovery_key()
            .map_err(|e| CircleError::State(format!("{e:?}")))?;
        Ok(Self {
            name: Zeroizing::new(root.recovery_name()),
            public: pair.public_key().to_vec(),
            sealed: BTreeMap::new(),
            next: 1,
            standing: None,
            changed: false,
        })
    }

    /// Puts the keys of an epoch in. A key that was forgotten since the last
    /// time leaves the box with this.
    ///
    /// # Errors
    ///
    /// [`CircleError::State`].
    pub fn put(&mut self, keys: &EpochKeys) -> Result<(), CircleError> {
        let name = slot(&self.name, &keys.circle, keys.epoch());
        let plain = serde_json::to_vec(keys)
            .map(Zeroizing::new)
            .map_err(|e| CircleError::State(e.to_string()))?;
        let envelope = HpkeEnvelope::seal(&self.public, BOX_INFO, name.as_bytes(), &plain)
            .map_err(|e| CircleError::State(format!("{e:?}")))?;
        self.sealed.insert(name, envelope.to_bytes());
        self.changed = true;
        Ok(())
    }

    /// Whether the box waits to be written.
    #[must_use]
    pub const fn waits(&self) -> bool {
        self.changed
    }

    /// The newest volume of the box, when it has to be renewed at `now`.
    #[must_use]
    pub fn to_renew(&self, now: u64) -> Option<Hash> {
        self.standing
            .filter(|(_, end)| *end > now && end.saturating_sub(now) <= crate::circle::RENEW_SECS)
            .map(|(object, _)| object)
    }

    /// The box was renewed until `end`.
    pub fn renewed(&mut self, until: u64) {
        if let Some((_, end)) = &mut self.standing {
            *end = (*end).max(until);
        }
    }

    /// Writes the box: one volume with everything in it, after what the
    /// other devices put in since. The older ones are not renewed.
    ///
    /// # Errors
    ///
    /// [`CircleError`]; the box still waits then.
    pub fn flush(&mut self, kit: &mut Kit<'_>) -> Result<(), CircleError> {
        loop {
            let tag = circle_tag(&self.name, self.next);
            match kit.shelf.find(&tag)? {
                Found::Nothing => {}
                Found::Lapsed => {
                    self.next = self.next.saturating_add(1);
                    continue;
                }
                Found::Volume(standing) => {
                    let bytes = kit.shelf.read(&standing.object)?;
                    if let Some(theirs) = read_box(&bytes, &volume_key(&self.name, self.next)) {
                        for (name, sealed) in theirs {
                            // This device's own newest word stays.
                            self.sealed.entry(name).or_insert(sealed);
                        }
                    }
                    self.standing = Some((standing.object, standing.end));
                    self.next = self.next.saturating_add(1);
                    continue;
                }
            }
            let boxed: Boxed = self
                .sealed
                .iter()
                .map(|(name, sealed)| (name.clone(), hex::encode(sealed)))
                .collect();
            let body = serde_json::to_vec(&boxed).map_err(|e| CircleError::State(e.to_string()))?;
            let frame = Frame {
                volume_no: self.next,
                blind: rand::random(),
                refs: Vec::new(),
                codec: 0,
                raw_len: 0,
                payload: Vec::new(),
            };
            let item = plain_item(item_kind::RECOVERY, body);
            let key = volume_key(&self.name, self.next);
            let (volume, meta) = sealed(frame, &[item], None, &key, Class::S)?;
            if let Put::Stands(standing) = kit.shelf.put(&tag, &meta, &volume)? {
                self.standing = Some((standing.object, standing.end));
                self.next = self.next.saturating_add(1);
                self.changed = false;
                return Ok(());
            }
        }
    }
}

fn read_box(volume: &[u8], key: &ContentKey) -> Option<BTreeMap<String, Vec<u8>>> {
    let frame = open(volume, key).ok()?;
    let items = decode_items(&frame.payload).ok()?;
    let item = items.iter().find(|i| i.kind == item_kind::RECOVERY)?;
    let boxed: Boxed = serde_json::from_slice(&item.body).ok()?;
    boxed
        .into_iter()
        .map(|(name, sealed)| Some((name, hex::decode(sealed).ok()?)))
        .collect()
}

/// Opens the recovery box with the Data Root: the keys of every epoch of
/// every circle, circle by circle.
///
/// # Errors
///
/// [`CircleError`] when the network does not answer.
pub fn restore(
    kit: &mut Kit<'_>,
    root: &DataRoot,
) -> Result<BTreeMap<Hash, Vec<EpochKeys>>, CircleError> {
    let name = Zeroizing::new(root.recovery_name());
    let pair = root
        .recovery_key()
        .map_err(|e| CircleError::State(format!("{e:?}")))?;
    let mut all: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let (mut n, mut empty) = (1u64, 0u64);
    while empty < LAST {
        if let Found::Volume(standing) = kit.shelf.find(&circle_tag(&name, n))? {
            let bytes = kit.shelf.read(&standing.object)?;
            all.extend(read_box(&bytes, &volume_key(&name, n)).unwrap_or_default());
            empty = 0;
        } else {
            empty = empty.saturating_add(1);
        }
        n = n.saturating_add(1);
    }
    let mut out: BTreeMap<Hash, Vec<EpochKeys>> = BTreeMap::new();
    for (slot, sealed) in all {
        if let Some(keys) = open_boxed(&pair, &slot, &sealed) {
            out.entry(keys.circle).or_default().push(keys);
        }
    }
    Ok(out)
}

fn open_boxed(pair: &HpkeKeyPair, slot: &str, sealed: &[u8]) -> Option<EpochKeys> {
    let envelope = HpkeEnvelope::from_bytes(sealed).ok()?;
    let plain = pair.open(BOX_INFO, slot.as_bytes(), &envelope).ok()?;
    serde_json::from_slice(&plain).ok()
}

// ------------------------------------------------------------ the sheet

/// The salt, then the sealed Data Root: with its nonce and tag it is far
/// inside one scene.
const SALT: usize = 16;
/// Argon2id: 256 MiB, three passes, one lane.
const MEMORY_KIB: u32 = 256 * 1_024;

pub(crate) fn passphrase_key(passphrase: &str, salt: &[u8]) -> Option<Zeroizing<Hash>> {
    let params = argon2::Params::new(MEMORY_KIB, 3, 1, Some(32)).ok()?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = Zeroizing::new([0; 32]);
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
        .ok()?;
    Some(key)
}

/// The recovery sheet: the Data Root sealed under a passphrase, one scene
/// that prints as one QR frame.
///
/// # Errors
///
/// [`CircleError::State`] for a passphrase of fewer than twelve characters.
pub fn sheet(root: &DataRoot, passphrase: &str) -> Result<Vec<u8>, CircleError> {
    if passphrase.chars().count() < 12 {
        return Err(CircleError::State(
            "a recovery sheet needs a passphrase of twelve characters or more".into(),
        ));
    }
    let salt: [u8; SALT] = rand::random();
    let failed = || CircleError::State("the sheet does not seal".into());
    let key = passphrase_key(passphrase, &salt).ok_or_else(failed)?;
    let sealed = crate::keep::lock(&key, SHEET_TAG, &*root.to_bytes()).ok_or_else(failed)?;
    let mut out = b"BRS1".to_vec();
    out.extend_from_slice(&salt);
    out.extend_from_slice(&sealed);
    out.resize(SYMBOL, 0);
    Ok(out)
}

/// The length of a sheet before its padding: magic, salt, nonce, root, tag.
const SHEET: usize = 4 + SALT + 24 + 32 + 16;

/// Opens a recovery sheet; `None` for another passphrase or changed bytes.
#[must_use]
pub fn open_sheet(sheet: &[u8], passphrase: &str) -> Option<DataRoot> {
    let (body, padding) = sheet.split_at_checked(SHEET)?;
    if sheet.len() != SYMBOL || padding.iter().any(|b| *b != 0) {
        return None;
    }
    let (salt, sealed) = body.strip_prefix(b"BRS1")?.split_at_checked(SALT)?;
    let key = passphrase_key(passphrase, salt)?;
    let root = crate::keep::unlock(&key, SHEET_TAG, sealed)?;
    Some(DataRoot::from_bytes(root.as_slice().try_into().ok()?))
}
