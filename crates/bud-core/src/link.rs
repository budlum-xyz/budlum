//! One file for somebody without a wallet: `/c/<tag>#<key>`.
//!
//! The file lies in a sealed volume of its own. What stands behind `#` stays
//! in the browser, which opens the volume itself; the gateway hands out
//! sealed bytes and never sees the key. A link may ask for a passphrase and
//! may name its last day; both are part of the key's making, so neither can
//! be taken off the address.
//!
//! WIRING: library - `crates/bud-circle` writes links and `crates/bud-client`
//! opens them in a page; a node only carries what is sealed.

use crate::content_id::{ContentId, ContentKey};
use crate::hash::hash_fields_bytes;
use crate::sealed_volume::{decode_items, item_kind, open, Hash, VolumeRefusal, CODEC_FILM};
use serde::Deserialize;
use zeroize::Zeroizing;

const TAG_TAG: &[u8] = b"BDLM_LINK_TAG_V1";
const KEY_TAG: &[u8] = b"BDLM_LINK_KEY_V1";

/// Argon2id: 64 MiB, three passes, one lane: what a phone's browser bears.
const LINK_MEMORY_KIB: u32 = 64 * 1_024;

/// Stretches a passphrase with Argon2id over `memory_kib` in three passes.
#[must_use]
pub fn stretched(passphrase: &str, salt: &[u8], memory_kib: u32) -> Option<Zeroizing<Hash>> {
    let params = argon2::Params::new(memory_kib, 3, 1, Some(32)).ok()?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = Zeroizing::new([0; 32]);
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
        .ok()?;
    Some(key)
}

/// A link to one file.
#[derive(Clone, PartialEq, Eq)]
pub struct Link {
    /// The secret behind `#`.
    secret: Hash,
    /// Whether a passphrase is asked for as well.
    pub locked: bool,
    /// Its last second; zero for none.
    pub until: u64,
}

impl core::fmt::Debug for Link {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Link")
            .field("locked", &self.locked)
            .field("until", &self.until)
            .finish_non_exhaustive()
    }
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

/// Why a link opens nothing.
///
/// Convenience: the refusal of a link, which `crates/bud-circle/src/link.rs`
/// returns.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LinkError {
    /// Its last day is over.
    #[error("the link has ended")]
    Ended,
    /// Another passphrase, another volume, or a changed byte.
    #[error("the link does not open this: {0}")]
    Shut(#[from] VolumeRefusal),
    /// The volume holds something else than one file.
    #[error("the volume holds no file of a link")]
    Content,
    /// The passphrase cannot be stretched here.
    #[error("the passphrase gives no key")]
    Passphrase,
}

/// The payload of an opened volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inside {
    /// The items themselves: [`given`] reads them.
    Items(Vec<u8>),
    /// A QR video that stands alone and plays back into them.
    Film(Vec<u8>),
}

#[derive(Deserialize)]
struct Meta {
    name: String,
    kind: String,
}

/// The file in a volume's items.
///
/// # Errors
///
/// [`LinkError::Content`] for anything but one whole file.
pub fn given(items: &[u8]) -> Result<Given, LinkError> {
    let mut items = decode_items(items)?;
    let item = items.pop().ok_or(LinkError::Content)?;
    if !items.is_empty()
        || item.kind != item_kind::FILE
        || ContentId::public(&item.body).digest != item.digest
    {
        return Err(LinkError::Content);
    }
    let meta: Meta = serde_json::from_slice(&item.meta).map_err(|_| LinkError::Content)?;
    Ok(Given {
        name: meta.name,
        kind: meta.kind,
        content: item.body,
    })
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

    /// The key of its volume; `None` when the passphrase cannot be
    /// stretched.
    #[must_use]
    pub fn key(&self, passphrase: &str) -> Option<ContentKey> {
        let until = self.until.to_le_bytes();
        let word = if self.locked {
            stretched(passphrase, &self.tag(), LINK_MEMORY_KIB)?
        } else {
            Zeroizing::new([0; 32])
        };
        Some(ContentKey(hash_fields_bytes(&[
            KEY_TAG,
            &self.secret,
            &until,
            &*word,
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

    /// Opens the volume the link leads to at `now`.
    ///
    /// # Errors
    ///
    /// [`LinkError`] says why it stays closed.
    pub fn open(&self, volume: &[u8], passphrase: &str, now: u64) -> Result<Inside, LinkError> {
        if self.until != 0 && now > self.until {
            return Err(LinkError::Ended);
        }
        let key = self.key(passphrase).ok_or(LinkError::Passphrase)?;
        let frame = open(volume, &key)?;
        if !frame.refs.is_empty() {
            return Err(LinkError::Content);
        }
        Ok(if frame.codec == CODEC_FILM {
            Inside::Film(frame.payload)
        } else {
            Inside::Items(frame.payload)
        })
    }
}
