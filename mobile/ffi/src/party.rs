//! Party sessions on the phone: messages and calls between validators, kept
//! by their parties alone (`crates/bud-party`).
//!
//! A [`PartyPhone`] is the phone's connection and its sessions. It reaches
//! the others through the relays Full validators offer, for nobody can dial
//! a phone, and it lives as long as the object does: the app closes it when
//! it goes to sleep and makes it again when it wakes. The calls block: run
//! them off the main thread.

use crate::storage::{StorageDevice, StorageError};
use bud_core::party::session::PartyKind;
use bud_party::file_store::FileKv;
use bud_party::phone::{Directory, Identity, Phone};
use bud_party::service::PartyConfig;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

/// The most bytes of sessions a phone keeps unless the app says otherwise.
const DEFAULT_KEPT_BYTES: u64 = 2 << 30;

/// The longest message a phone sends at once.
const MAX_MESSAGE_BYTES: usize = 64 << 20;

fn failed(why: impl std::fmt::Display) -> StorageError {
    StorageError::Failed {
        reason: why.to_string(),
    }
}

fn id(bytes: &[u8], what: &str) -> Result<[u8; 32], StorageError> {
    bytes
        .try_into()
        .map_err(|_| failed(format!("{what} is not 32 bytes")))
}

/// Who the phone is, and where its sessions are.
#[derive(uniffi::Record)]
pub struct PartyIdentity {
    /// The phone's 32-byte validator address.
    pub address: Vec<u8>,
    /// The 32-byte secret of the transport key it registered.
    pub transport_seed: Vec<u8>,
    /// The wallet's 32-byte data root: the session secrets are kept under it.
    pub data_root: Vec<u8>,
    /// The folder of the sessions, outside every backup.
    pub dir: String,
    /// The most bytes of sessions kept; 2 GiB when none is given.
    #[uniffi(default = None)]
    pub kept_bytes: Option<u64>,
}

/// One message or call segment that came.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PartyPiece {
    /// Its sender's validator address.
    pub sender: Vec<u8>,
    /// Its first link.
    pub first: u64,
    /// Its last link.
    pub last: u64,
    /// The bytes.
    pub content: Vec<u8>,
}

impl From<bud_party::service::PartyMessage> for PartyPiece {
    fn from(m: bud_party::service::PartyMessage) -> Self {
        Self {
            sender: m.sender.to_vec(),
            first: m.first_seq,
            last: m.last_seq,
            content: m.content,
        }
    }
}

/// The validator directory, read from the node the app talks to.
struct Asked(Arc<dyn StorageDevice>);

/// A record's transport key.
fn transport_key(record: &serde_json::Value) -> Option<[u8; 32]> {
    let text = record.get("peerId")?.as_str()?;
    let bytes = hex::decode(text.strip_prefix("0x").unwrap_or(text)).ok()?;
    bytes.try_into().ok()
}

impl Asked {
    fn call(&self, method: &str, params: &serde_json::Value) -> Option<serde_json::Value> {
        let answer = self.0.call(method.to_owned(), params.to_string()).ok()?;
        serde_json::from_str(&answer).ok()
    }
}

impl Directory for Asked {
    fn peer_key(&self, address: &[u8; 32]) -> Option<[u8; 32]> {
        let owner = serde_json::json!(format!("0x{}", hex::encode(address)));
        transport_key(&self.call("bud_getValidator", &owner)?)
    }

    fn relays(&self) -> Vec<([u8; 32], Vec<String>)> {
        let answer = self.call("bud_listRelays", &serde_json::Value::Null);
        let read = |record: &serde_json::Value| {
            let offered = record.pointer("/relayOffer/multiaddrs")?.as_array()?;
            let addrs = offered
                .iter()
                .filter_map(|a| Some(a.as_str()?.to_owned()))
                .collect();
            Some((transport_key(record)?, addrs))
        };
        answer
            .as_ref()
            .and_then(|a| a.get("relays")?.as_array())
            .map(|list| list.iter().filter_map(read).collect())
            .unwrap_or_default()
    }
}

/// The phone's sessions and its connection to their parties.
#[derive(uniffi::Object)]
pub struct PartyPhone(Mutex<Option<Arc<Phone>>>);

impl PartyPhone {
    fn on(&self) -> Result<Arc<Phone>, StorageError> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or_else(|| failed("the party connection is stopped"))
    }
}

#[uniffi::export]
impl PartyPhone {
    /// Connect. `device` answers for the validator directory: who a session
    /// is shared with hangs on it, so it must ask a node the owner trusts.
    ///
    /// # Errors
    ///
    /// An identity out of shape, or a folder or socket the system refuses.
    #[uniffi::constructor]
    pub fn new(
        device: Arc<dyn StorageDevice>,
        identity: PartyIdentity,
    ) -> Result<Self, StorageError> {
        let who = Identity {
            address: id(&identity.address, "the address")?,
            transport_seed: id(&identity.transport_seed, "the transport secret")?,
            data_root: id(&identity.data_root, "the data root")?,
        };
        let kv = FileKv::open(PathBuf::from(identity.dir)).map_err(failed)?;
        let config = PartyConfig {
            store_max_bytes: identity.kept_bytes.unwrap_or(DEFAULT_KEPT_BYTES),
            ..PartyConfig::default()
        };
        let phone =
            Phone::start(&who, Box::new(kv), &config, Arc::new(Asked(device))).map_err(failed)?;
        Ok(Self(Mutex::new(Some(Arc::new(phone)))))
    }

    /// Open a session with the validators `with`, for messages or, with
    /// `call`, for a call: its 32-byte id. A party that is away takes it
    /// when it comes back.
    ///
    /// # Errors
    ///
    /// The step that refused.
    pub fn open(&self, with: Vec<Vec<u8>>, call: bool) -> Result<Vec<u8>, StorageError> {
        let with = with
            .iter()
            .map(|a| id(a, "a party's address"))
            .collect::<Result<Vec<_>, _>>()?;
        let kind = if call {
            PartyKind::Call
        } else {
            PartyKind::Message
        };
        let session = self.on()?.open(&with, kind).map_err(failed)?;
        Ok(session.to_vec())
    }

    /// Send `content`, a voice message or a file of at most 64 MiB, whole:
    /// the number of its last link.
    ///
    /// # Errors
    ///
    /// The step that refused.
    pub fn send(&self, session: Vec<u8>, content: Vec<u8>) -> Result<u64, StorageError> {
        if content.len() > MAX_MESSAGE_BYTES {
            return Err(failed("a message is at most 64 MiB"));
        }
        let (_, last) = self
            .on()?
            .send(&id(&session, "the session")?, &content)
            .map_err(failed)?;
        Ok(last)
    }

    /// The next message that came whole, if one waits.
    ///
    /// # Errors
    ///
    /// An unknown session, or a link that does not open.
    pub fn next(&self, session: Vec<u8>) -> Result<Option<PartyPiece>, StorageError> {
        let message = self
            .on()?
            .next(&id(&session, "the session")?)
            .map_err(failed)?;
        Ok(message.map(PartyPiece::from))
    }

    /// Send one segment of a call: the number of the link it goes in.
    ///
    /// # Errors
    ///
    /// The step that refused.
    pub fn call_push(&self, session: Vec<u8>, segment: Vec<u8>) -> Result<u64, StorageError> {
        self.on()?
            .call_push(&id(&session, "the session")?, &segment)
            .map_err(failed)
    }

    /// The call segments that came, at most `max` of them, each sender's in
    /// order.
    ///
    /// # Errors
    ///
    /// An unknown session, or a link that does not open.
    pub fn call_next(&self, session: Vec<u8>, max: u32) -> Result<Vec<PartyPiece>, StorageError> {
        let segments = self
            .on()?
            .call_next(&id(&session, "the session")?, max)
            .map_err(failed)?;
        Ok(segments.into_iter().map(PartyPiece::from).collect())
    }

    /// Close the session: true when every party holds the same links.
    ///
    /// # Errors
    ///
    /// A party that did not answer.
    pub fn close(&self, session: Vec<u8>) -> Result<bool, StorageError> {
        let session = id(&session, "the session")?;
        let phone = self.on()?;
        phone.close(&session).map_err(failed)?;
        Ok(phone.service().is_closed(&session))
    }

    /// The phone changed networks: every connection is made again.
    pub fn network_changed(&self) {
        if let Ok(phone) = self.on() {
            phone.moved();
        }
    }

    /// Hang up and give the battery back; what is sent waits in the folder
    /// for the next [`PartyPhone`].
    pub fn stop(&self) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).take();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::StorageProgress;

    /// A node whose directory holds one validator, which offers a relay.
    struct OneValidator;

    impl StorageDevice for OneValidator {
        fn call(&self, method: String, params: String) -> Result<String, StorageError> {
            let record = serde_json::json!({
                "peerId": format!("0x{}", "11".repeat(32)),
                "relayOffer": { "multiaddrs": ["/ip4/192.0.2.1/tcp/4001"], "capacityKbps": 8_000 },
            });
            match method.as_str() {
                "bud_getValidator" if params.contains(&"07".repeat(32)) => Ok(record.to_string()),
                "bud_getValidator" => Ok("null".into()),
                "bud_listRelays" => {
                    Ok(serde_json::json!({ "count": 1, "relays": [record] }).to_string())
                }
                _ => Err(failed("no such method")),
            }
        }

        fn register(&self, _: String) -> Result<(), StorageError> {
            Err(failed("not asked here"))
        }

        fn progress(&self, _: StorageProgress) {}
    }

    #[test]
    fn a_phone_reads_the_directory_the_node_answers() {
        let asked = Asked(Arc::new(OneValidator));
        assert_eq!(asked.peer_key(&[7; 32]), Some([0x11; 32]));
        assert_eq!(asked.peer_key(&[8; 32]), None);
        assert_eq!(
            asked.relays(),
            vec![([0x11; 32], vec!["/ip4/192.0.2.1/tcp/4001".to_owned()])]
        );
    }

    #[test]
    fn a_stopped_phone_answers_that_it_is_stopped() {
        let dir = tempfile::tempdir().expect("a folder");
        let identity = |seed: Vec<u8>| PartyIdentity {
            address: vec![7; 32],
            transport_seed: seed,
            data_root: vec![9; 32],
            dir: dir.path().display().to_string(),
            kept_bytes: None,
        };
        assert!(PartyPhone::new(Arc::new(OneValidator), identity(vec![1; 31])).is_err());
        let phone = PartyPhone::new(Arc::new(OneValidator), identity(vec![1; 32])).expect("starts");
        // Nobody but the phone itself is a validator of this directory.
        assert!(phone.open(vec![vec![8; 32]], false).is_err());
        assert!(phone.next(vec![0; 32]).is_err());
        phone.network_changed();
        phone.stop();
        assert!(phone.send(vec![0; 32], b"hello".to_vec()).is_err());
    }
}
