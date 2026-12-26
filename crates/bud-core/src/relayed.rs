//! Asking a node through another one.
//!
//! The device seals its question to the X-Wing key of the node that answers
//! and hands it to a relay. The relay knows who asks and not what; the node
//! that answers knows what and not who. Every question opens a context of
//! its own, so two of them share no byte that ties them together, and both
//! ways are padded to a few fixed lengths.

use super::hpke::{HpkeEnvelope, HpkeKeyPair};
use super::sealed_volume::SYMBOL;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use serde_json::{json, Value};
use std::io::{Read, Write};
use zeroize::Zeroizing;

/// The protocol between a relay and the node that answers.
pub const RELAYED_PROTOCOL: &str = "/budlum/bud/relayed/1";
/// What a question is as long as: one scene for everything that reads, and
/// two larger sizes for what a device uploads.
pub const ASK_SIZES: [usize; 3] = [SYMBOL, 16 * SYMBOL, 256 * SYMBOL];
/// What an answer is as long as.
pub const ANSWER_SIZES: [usize; 4] = [SYMBOL, FREE_ANSWER, 256 * SYMBOL, LONGEST_ANSWER];
/// The question of one scene: what a meter counts as one.
pub const SHORT_ASK: usize = {
    let [short, _, _] = ASK_SIZES;
    short
};
/// The longest answer a relay carries without a meter: sixteen scenes.
pub const FREE_ANSWER: usize = 16 * SYMBOL;
/// The longest answer.
pub const LONGEST_ANSWER: usize = 512 * SYMBOL;
/// The longest question.
pub const LONGEST_ASK: usize = {
    let [_, _, long] = ASK_SIZES;
    long
};
/// Symbols in every read of a sealed object: the whole of an S volume, and
/// of a larger one a window.
pub const WINDOW: u32 = 64;

/// The longest message under the seal, unpacked: a window of symbols with
/// their proofs is under a megabyte.
const LONGEST_PLAIN: usize = LONGEST_ANSWER;

const INFO: &[u8] = b"BDLM_BUD_RELAYED_ASK_V1";
const ENVELOPE: usize = 6 + super::hpke::HPKE_ENCAPPED_KEY_LEN + 16;
const REPLY_NONCE: usize = 24;

/// What may be asked through a relay: what a person reads, uploads and says
/// on a lane. Nothing here names an account.
pub const METHODS: &[&str] = &[
    "bud_storageGetObject",
    "bud_storageGetPlacement",
    "bud_storageGetSymbols",
    "bud_storageGetCatalog",
    "bud_storagePlan",
    "bud_storageGetGrant",
    "bud_storagePutSymbols",
    "bud_publicDigestPrefix",
    "bud_laneSubmit",
    "bud_laneOwner",
    "bud_laneReceipt",
    "bud_laneHour",
    "bud_ticketSeason",
    "bud_ticketPurchase",
    "bud_storageGetBoard",
    "bud_sealedMove",
    "bud_mailboxWait",
    "bud_boardRelease",
    "bud_reportContent",
];

/// Why a sealed question or answer was refused.
///
/// Convenience: the refusal of `ask` and `hear`, which
/// `src/network/relayed_io.rs` and `crates/bud-home/src/ways.rs` call.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RelayedError {
    /// Longer than the largest size.
    #[error("too long for one sealed message")]
    Long,
    /// Of no fixed length, or not sealed to this key.
    #[error("not a sealed message for this key")]
    Sealed,
    /// A method that is not asked through a relay, or a read that is not a
    /// whole window.
    #[error("not asked through a relay: {0}")]
    Method(String),
    /// What the node answered.
    #[error("{0}")]
    Answer(String),
}

/// Pads `body` behind its length to the smallest of `sizes` less `over`.
fn pad(body: &[u8], sizes: &[usize], over: usize) -> Result<Zeroizing<Vec<u8>>, RelayedError> {
    let size = sizes
        .iter()
        .filter_map(|s| s.checked_sub(over))
        .find(|room| body.len().saturating_add(4) <= *room)
        .ok_or(RelayedError::Long)?;
    let len = u32::try_from(body.len()).map_err(|_| RelayedError::Long)?;
    let mut out = Zeroizing::new(Vec::with_capacity(size));
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(body);
    out.resize(size, 0);
    Ok(out)
}

/// The bytes of a message as they are padded. JSON writes the bytes of a
/// symbol as numbers, near four letters each: packed, a window of symbols is
/// a quarter as long. Only the two ends see how well it packed, for the
/// length on the way is one of a few.
fn pack(body: &[u8]) -> Result<Zeroizing<Vec<u8>>, RelayedError> {
    let mut packer = DeflateEncoder::new(Vec::new(), Compression::fast());
    packer.write_all(body).map_err(|_| RelayedError::Long)?;
    packer
        .finish()
        .map(Zeroizing::new)
        .map_err(|_| RelayedError::Long)
}

/// The message `packed` holds, which may be `most` bytes long.
fn unpack(packed: &[u8], most: usize) -> Result<Zeroizing<Vec<u8>>, RelayedError> {
    let mut body = Zeroizing::new(Vec::new());
    let more = most as u64 + 1;
    DeflateDecoder::new(packed)
        .take(more)
        .read_to_end(&mut body)
        .map_err(|_| RelayedError::Sealed)?;
    if body.len() > most {
        return Err(RelayedError::Long);
    }
    Ok(body)
}

fn unpad(padded: &[u8]) -> Result<&[u8], RelayedError> {
    let (len, rest) = padded
        .split_first_chunk::<4>()
        .ok_or(RelayedError::Sealed)?;
    let len = usize::try_from(u32::from_le_bytes(*len)).map_err(|_| RelayedError::Sealed)?;
    let (body, zeros) = rest.split_at_checked(len).ok_or(RelayedError::Sealed)?;
    if zeros.iter().any(|b| *b != 0) {
        return Err(RelayedError::Sealed);
    }
    Ok(body)
}

/// The asker's half of one question: it opens the answer and nothing else.
pub struct Asking {
    reply: Zeroizing<[u8; 32]>,
}

/// Seals a question to the node with this X-Wing key.
///
/// # Errors
///
/// [`RelayedError::Method`] for one that is not asked through a relay,
/// [`RelayedError::Long`], and [`RelayedError::Sealed`] for a key that is
/// not one.
pub fn ask(
    server_public: &[u8],
    method: &str,
    params: &Value,
) -> Result<(Vec<u8>, Asking), RelayedError> {
    check(method, params)?;
    let reply: Zeroizing<[u8; 32]> = Zeroizing::new(rand::random());
    let mut body = Zeroizing::new(reply.to_vec());
    let question = serde_json::to_vec(&json!([method, params]))
        .map_err(|e| RelayedError::Method(e.to_string()))?;
    body.extend_from_slice(&question);
    if body.len() > LONGEST_PLAIN {
        return Err(RelayedError::Long);
    }
    let padded = pad(&pack(&body)?, &ASK_SIZES, ENVELOPE)?;
    let sealed = HpkeEnvelope::seal(server_public, INFO, b"", &padded)
        .map_err(|_| RelayedError::Sealed)?
        .to_bytes();
    Ok((sealed, Asking { reply }))
}

impl Asking {
    /// Opens the answer.
    ///
    /// # Errors
    ///
    /// [`RelayedError::Sealed`] for bytes of another question, and
    /// [`RelayedError::Answer`] for what the node refused.
    pub fn read(self, sealed: &[u8]) -> Result<Value, RelayedError> {
        let (nonce, cipher) = sealed
            .split_first_chunk::<REPLY_NONCE>()
            .ok_or(RelayedError::Sealed)?;
        let padded = XChaCha20Poly1305::new((&*self.reply).into())
            .decrypt(&XNonce::from(*nonce), cipher)
            .map_err(|_| RelayedError::Sealed)?;
        let body = unpack(unpad(&padded)?, LONGEST_PLAIN)?;
        let answer: Value = serde_json::from_slice(&body).map_err(|_| RelayedError::Sealed)?;
        match (answer.get("ok"), answer.get("error")) {
            (Some(ok), None) => Ok(ok.clone()),
            (None, Some(e)) => Err(RelayedError::Answer(
                e.as_str().unwrap_or("refused").to_owned(),
            )),
            _ => Err(RelayedError::Sealed),
        }
    }
}

/// A question the node with the key has opened.
pub struct Heard {
    /// The method.
    pub method: String,
    /// Its parameters.
    pub params: Value,
    reply: Zeroizing<[u8; 32]>,
}

/// Opens a question sealed to `keys`.
///
/// # Errors
///
/// [`RelayedError::Sealed`] and [`RelayedError::Method`].
pub fn hear(keys: &HpkeKeyPair, sealed: &[u8]) -> Result<Heard, RelayedError> {
    if !ASK_SIZES.contains(&sealed.len()) {
        return Err(RelayedError::Sealed);
    }
    let envelope = HpkeEnvelope::from_bytes(sealed).map_err(|_| RelayedError::Sealed)?;
    let padded = Zeroizing::new(
        keys.open(INFO, b"", &envelope)
            .map_err(|_| RelayedError::Sealed)?
            .to_vec(),
    );
    let body = unpack(unpad(&padded)?, LONGEST_PLAIN)?;
    let (reply, question) = body.split_first_chunk::<32>().ok_or(RelayedError::Sealed)?;
    let (method, params): (String, Value) =
        serde_json::from_slice(question).map_err(|_| RelayedError::Sealed)?;
    check(&method, &params)?;
    Ok(Heard {
        method,
        params,
        reply: Zeroizing::new(*reply),
    })
}

/// Whether a relay may carry this question. A read of symbols asks for a
/// whole window, so its length says nothing of the file.
fn check(method: &str, params: &Value) -> Result<(), RelayedError> {
    if !METHODS.contains(&method) {
        return Err(RelayedError::Method(method.to_owned()));
    }
    if method == "bud_storageGetSymbols" {
        let count = params.get("count").and_then(Value::as_u64);
        if count != Some(u64::from(WINDOW)) {
            return Err(RelayedError::Method(format!(
                "a read is of {WINDOW} symbols"
            )));
        }
    }
    Ok(())
}

impl Heard {
    /// Seals the answer for the one who asked. A question that comes twice
    /// is answered under another nonce.
    ///
    /// # Errors
    ///
    /// [`RelayedError::Long`] when not even a refusal fits, which it does.
    pub fn answer(self, answer: Result<Value, String>) -> Result<Vec<u8>, RelayedError> {
        let seal = |value: &Value| -> Result<Vec<u8>, RelayedError> {
            let body = Zeroizing::new(serde_json::to_vec(value).map_err(|_| RelayedError::Long)?);
            if body.len() > LONGEST_PLAIN {
                return Err(RelayedError::Long);
            }
            let padded = pad(&pack(&body)?, &ANSWER_SIZES, REPLY_NONCE + 16)?;
            let nonce: [u8; REPLY_NONCE] = rand::random();
            let cipher = XChaCha20Poly1305::new((&*self.reply).into())
                .encrypt(&XNonce::from(nonce), padded.as_slice())
                .map_err(|_| RelayedError::Sealed)?;
            Ok([nonce.as_slice(), &cipher].concat())
        };
        let value = match answer {
            Ok(ok) => json!({ "ok": ok }),
            Err(e) => json!({ "error": e.chars().take(400).collect::<String>() }),
        };
        match seal(&value) {
            Err(RelayedError::Long) => seal(&json!({ "error": "the answer is too long" })),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(object: &str) -> Value {
        json!({ "holder": "aa", "object": object, "segment": 0, "first_esi": 0, "count": 64 })
    }

    #[test]
    fn the_relay_sees_no_object_and_the_server_sees_no_reader() {
        let server = HpkeKeyPair::generate();
        let object = "1f".repeat(32);
        let (sealed, asking) =
            ask(server.public_key(), "bud_storageGetSymbols", &read(&object)).unwrap();
        // The relay holds this and the asker's address.
        assert_eq!(sealed.len(), SYMBOL);
        let raw = hex::decode(&object).unwrap();
        assert!(!sealed.windows(32).any(|w| w == raw));
        assert!(!sealed.windows(64).any(|w| w == object.as_bytes()));
        // The server holds the question, and nothing in it is the asker's.
        let heard = hear(&server, &sealed).unwrap();
        assert_eq!(heard.method, "bud_storageGetSymbols");
        assert_eq!(heard.params, read(&object));
        let sealed = heard.answer(Ok(json!({ "items": [1, 2] }))).unwrap();
        assert_eq!(asking.read(&sealed).unwrap(), json!({ "items": [1, 2] }));
        assert!(hear(&HpkeKeyPair::generate(), &sealed).is_err());
    }

    #[test]
    fn two_requests_of_one_wallet_share_no_context() {
        let server = HpkeKeyPair::generate();
        let ask = || ask(server.public_key(), "bud_storageGetSymbols", &read("00")).unwrap();
        let ((one, first), (two, second)) = (ask(), ask());
        // Past the six bytes that name the suite nothing is alike.
        let same = one[6..].iter().zip(&two[6..]).filter(|(a, b)| a == b);
        assert!(same.count() < 60);
        let answer = |sealed: &[u8]| {
            let heard = hear(&server, sealed).unwrap();
            heard.answer(Ok(json!(1))).unwrap()
        };
        let (a, b) = (answer(&one), answer(&two));
        assert!(first.read(&b).is_err(), "an answer opens for its question");
        assert_eq!(second.read(&b).unwrap(), json!(1));
        // A relay that asks twice gets two answers under two nonces.
        assert_ne!(a[..24], answer(&one)[..24]);
    }

    #[test]
    fn every_sealed_read_is_a_whole_window() {
        let server = HpkeKeyPair::generate();
        for count in [1, 63, 65] {
            let mut params = read("00");
            params["count"] = json!(count);
            assert!(ask(server.public_key(), "bud_storageGetSymbols", &params).is_err());
        }
        assert!(ask(server.public_key(), "bud_sendRawTransaction", &json!({})).is_err());
        assert!(ask(server.public_key(), "bud_adminSentryStatus", &json!({})).is_err());
    }

    #[test]
    fn an_upload_hides_its_sender_from_the_server() {
        let server = HpkeKeyPair::generate();
        let items: String = (0..100_000)
            .map(|_| hex::encode([rand::random::<u8>()]))
            .collect();
        let params = json!({ "object": "00", "items": items });
        let (sealed, _) = ask(server.public_key(), "bud_storagePutSymbols", &params).unwrap();
        assert_eq!(sealed.len(), 256 * SYMBOL);
        // All the server reads is the upload itself.
        let heard = hear(&server, &sealed).unwrap();
        assert_eq!(heard.params, params);
        let long = json!({ "items": "ab".repeat(1 << 20) });
        assert_eq!(
            ask(server.public_key(), "bud_storagePutSymbols", &long).err(),
            Some(RelayedError::Long)
        );
    }

    #[test]
    fn a_window_of_symbols_with_their_proofs_goes_either_way() {
        let bytes = |n: usize| -> Vec<u8> { (0..n).map(|_| rand::random()).collect() };
        let hashes = |n: usize| -> Vec<Vec<u8>> { (0..n).map(|_| bytes(32)).collect() };
        let items = |count: usize| -> Value {
            let one = |_| {
                json!({
                    "symbol": { "esi": u32::MAX, "data": bytes(SYMBOL) },
                    "proof": { "sub_block": bytes(64), "path": hashes(20) },
                    "hint": { "digest": bytes(32), "path": hashes(20) },
                })
            };
            (0..count).map(one).collect()
        };
        let server = HpkeKeyPair::generate();
        let window = items(WINDOW as usize);
        let params = json!({ "holder": "ff".repeat(32), "object": "ff".repeat(32),
            "segment": u64::MAX, "items": window });
        let (sealed, asking) = ask(server.public_key(), "bud_storagePutSymbols", &params).unwrap();
        let heard = hear(&server, &sealed).unwrap();
        assert_eq!(heard.params, params);
        let answer = heard.answer(Ok(params.clone())).unwrap();
        assert_eq!(answer.len(), 256 * SYMBOL);
        assert_eq!(asking.read(&answer).unwrap(), params);
        // What one of a dozen holders has of a small volume is carried
        // without a meter.
        let (sealed, _) = ask(server.public_key(), "bud_storagePlan", &json!({})).unwrap();
        let few = hear(&server, &sealed).unwrap().answer(Ok(items(6)));
        assert_eq!(few.unwrap().len(), FREE_ANSWER);
    }

    #[test]
    fn a_small_seal_does_not_unpack_into_a_large_message() {
        let bomb = pack(&vec![b' '; 64 << 20]).unwrap();
        assert!(bomb.len() < LONGEST_ASK);
        assert_eq!(unpack(&bomb, LONGEST_PLAIN), Err(RelayedError::Long));
        let server = HpkeKeyPair::generate();
        let padded = pad(&bomb, &ASK_SIZES, ENVELOPE).unwrap();
        let sealed = HpkeEnvelope::seal(server.public_key(), INFO, b"", &padded).unwrap();
        assert!(hear(&server, &sealed.to_bytes()).is_err());
    }

    #[test]
    fn an_answer_that_is_too_long_says_so() {
        let server = HpkeKeyPair::generate();
        let (sealed, asking) = ask(server.public_key(), "bud_storagePlan", &json!({})).unwrap();
        let long = json!("a".repeat(512 * SYMBOL));
        let answer = hear(&server, &sealed).unwrap().answer(Ok(long)).unwrap();
        assert!(matches!(asking.read(&answer), Err(RelayedError::Answer(_))));
    }
}
