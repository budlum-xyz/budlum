//! One file for somebody without a wallet: `/c/<tag>#<key>`.
//!
//! The file is written into a volume of its own. What stands behind `#`
//! stays in the browser, which opens the volume itself; the gateway hands
//! out sealed bytes and never sees the key. A link may ask for a passphrase
//! and may name its last day; both are checked where it is opened.

use crate::circle::{sealed, CircleError, ItemMeta};
use crate::recovery_key;
use crate::shelf::{Kit, Put, Standing};
use bud_core::content_id::{ContentId, ContentKey};
use bud_core::hash::hash_fields_bytes;
use bud_core::sealed_volume::{
    decode_items, item_kind, open, Class, Frame, Hash, Item, CODEC_FILM,
};

const TAG_TAG: &[u8] = b"BDLM_LINK_TAG_V1";
const KEY_TAG: &[u8] = b"BDLM_LINK_KEY_V1";

/// A link to one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// The secret behind `#`.
    secret: Hash,
    /// Whether a passphrase is asked for as well.
    pub locked: bool,
    /// Its last second; zero for none.
    pub until: u64,
}

/// What a link opens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Given {
    /// The file's name.
    pub name: String,
    /// Its media type.
    pub kind: String,
    /// Its bytes.
    pub content: Vec<u8>,
}

impl Link {
    /// A fresh link.
    #[must_use]
    pub fn new(locked: bool, until: u64) -> Self {
        Self {
            secret: rand::random(),
            locked,
            until,
        }
    }

    /// The tag its volume stands under. It tells nothing of the key.
    #[must_use]
    pub fn tag(&self) -> Hash {
        hash_fields_bytes(&[TAG_TAG, &self.secret])
    }

    fn key(&self, passphrase: &str) -> Option<ContentKey> {
        let until = self.until.to_le_bytes();
        let word = if self.locked {
            *recovery_key(passphrase, &self.tag())?
        } else {
            [0; 32]
        };
        Some(ContentKey(hash_fields_bytes(&[
            KEY_TAG,
            &self.secret,
            &until,
            &word,
        ])))
    }

    /// The path and the fragment, to be put behind a gateway's address.
    #[must_use]
    pub fn path(&self) -> String {
        format!(
            "/c/{}#{}{}{:x}",
            hex::encode(self.tag()),
            hex::encode(self.secret),
            if self.locked { "p" } else { "o" },
            self.until
        )
    }

    /// The link in an address.
    #[must_use]
    pub fn parse(address: &str) -> Option<Self> {
        let (path, fragment) = address.split_once('#')?;
        let (_, tag) = path.rsplit_once("/c/")?;
        let (secret, rest) = fragment.split_at_checked(64)?;
        let mut link = Self {
            secret: [0; 32],
            locked: false,
            until: 0,
        };
        hex::decode_to_slice(secret, &mut link.secret).ok()?;
        let until = match rest.split_at_checked(1)? {
            ("p", until) => {
                link.locked = true;
                until
            }
            ("o", until) => until,
            _ => return None,
        };
        link.until = u64::from_str_radix(until, 16).ok()?;
        (hex::encode(link.tag()) == tag).then_some(link)
    }

    /// Writes `file` into a volume of its own under the link's tag.
    ///
    /// # Errors
    ///
    /// [`CircleError`]; a file longer than the largest volume is refused.
    pub fn write(
        &self,
        kit: &mut Kit<'_>,
        file: &Given,
        passphrase: &str,
    ) -> Result<Standing, CircleError> {
        let key = self
            .key(passphrase)
            .ok_or_else(|| CircleError::State("the passphrase gives no key".into()))?;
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
            meta: serde_json::to_vec(&meta).map_err(|e| CircleError::State(e.to_string()))?,
            body: file.content.clone(),
        };
        let raw = bud_core::sealed_volume::encode_items(core::slice::from_ref(&item));
        // It stands alone: a reader has no other volume.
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
        match kit.shelf.put(&self.tag(), &meta, &volume)? {
            Put::Stands(standing) => Ok(standing),
            Put::Taken => Err(CircleError::State("the link is used".into())),
        }
    }

    /// Opens the volume the link leads to. `play` plays a QR video that
    /// stands alone.
    ///
    /// # Errors
    ///
    /// [`CircleError::Deleted`] after its last second, and
    /// [`CircleError::Volume`] for another passphrase.
    pub fn read(
        &self,
        volume: &[u8],
        passphrase: &str,
        now: u64,
        play: impl Fn(&[u8]) -> Result<Vec<u8>, String>,
    ) -> Result<Given, CircleError> {
        if self.until != 0 && now > self.until {
            return Err(CircleError::Deleted);
        }
        let key = self
            .key(passphrase)
            .ok_or_else(|| CircleError::State("the passphrase gives no key".into()))?;
        let frame = open(volume, &key)?;
        if !frame.refs.is_empty() {
            return Err(CircleError::Content);
        }
        let raw = if frame.codec == CODEC_FILM {
            play(&frame.payload).map_err(CircleError::Machine)?
        } else {
            frame.payload
        };
        let mut items = decode_items(&raw)?;
        let item = items.pop().ok_or(CircleError::Content)?;
        if !items.is_empty()
            || item.kind != item_kind::FILE
            || ContentId::public(&item.body).digest != item.digest
        {
            return Err(CircleError::Content);
        }
        let meta: ItemMeta =
            serde_json::from_slice(&item.meta).map_err(|_| CircleError::Content)?;
        Ok(Given {
            name: meta.name,
            kind: meta.kind,
            content: item.body,
        })
    }
}
