//! Envelopes that wait for a device that is off.
//!
//! An envelope has one of three lengths and carries one message of a
//! circle's key tree. Where it waits is a tag of the box and the day: only
//! who shares a circle with its owner can make one, and tomorrow's says
//! nothing of today's. The five validators nearest to the tag keep it for
//! thirty days; the chain hears nothing of it.

use super::hash::hash_fields_bytes as h;
use super::ids::Address;
use super::sealed_volume::SYMBOL;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

/// The three lengths, in bytes: 1, 8 and 64 scenes.
///
/// Convenience: the lengths `src/rpc/tests.rs` expects of an envelope.
pub const ENVELOPE_SIZES: [usize; 3] = [SYMBOL, 8 * SYMBOL, 64 * SYMBOL];
/// The longest envelope.
pub const LONGEST_ENVELOPE: usize = {
    let [_, _, long] = ENVELOPE_SIZES;
    long
};
/// How many validators keep one.
const KEEPERS: usize = 5;
/// For how many days.
pub const KEPT_DAYS: u64 = 30;
/// Seconds of a day, the unit of a tag.
pub const DAY_SECS: u64 = 86_400;

const NONCE: usize = 24;
const OVER: usize = NONCE + 16 + 4;

/// Why an envelope was refused.
///
/// Convenience: the refusal of `BoxKey`, which `crates/bud-app/src/space.rs`
/// opens boxes with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MailError {
    /// Longer than the largest envelope holds.
    #[error("too long for one envelope: put it in a volume")]
    Long,
    /// Of none of the three lengths, or not of this box.
    #[error("not an envelope of this box")]
    Sealed,
}

/// The secret of a mailbox. Its owner tells it to the circles it is in.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BoxKey(pub [u8; 32]);

impl core::fmt::Debug for BoxKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("BoxKey")
    }
}

impl Drop for BoxKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl BoxKey {
    /// Where an envelope of `day` waits.
    #[must_use]
    pub fn tag(&self, day: u64) -> [u8; 32] {
        h(&[b"BDLM_MAILBOX_TAG_V1", &self.0, &day.to_le_bytes()])
    }

    fn seal_key(&self, tag: &[u8; 32]) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(h(&[b"BDLM_MAILBOX_SEAL_V1", &self.0, tag]))
    }

    /// The envelope of `message` for `day`: the smallest of the three
    /// lengths that holds it.
    ///
    /// # Errors
    ///
    /// [`MailError::Long`].
    pub fn seal(&self, day: u64, message: &[u8]) -> Result<Vec<u8>, MailError> {
        let size = ENVELOPE_SIZES
            .into_iter()
            .find(|size| message.len() <= size - OVER)
            .ok_or(MailError::Long)?;
        let len = u32::try_from(message.len()).map_err(|_| MailError::Long)?;
        let mut plain = Zeroizing::new(len.to_le_bytes().to_vec());
        plain.extend_from_slice(message);
        plain.resize(size - NONCE - 16, 0);
        let nonce: [u8; NONCE] = rand::random();
        let sealed = XChaCha20Poly1305::new((&*self.seal_key(&self.tag(day))).into())
            .encrypt(&XNonce::from(nonce), plain.as_slice())
            .map_err(|_| MailError::Sealed)?;
        Ok([&nonce[..], &sealed].concat())
    }

    /// The message in an envelope that waited at the tag of `day`.
    ///
    /// # Errors
    ///
    /// [`MailError::Sealed`].
    pub fn open(&self, day: u64, envelope: &[u8]) -> Result<Vec<u8>, MailError> {
        if !is_envelope(envelope) {
            return Err(MailError::Sealed);
        }
        let (nonce, sealed) = envelope
            .split_first_chunk::<NONCE>()
            .ok_or(MailError::Sealed)?;
        let plain = Zeroizing::new(
            XChaCha20Poly1305::new((&*self.seal_key(&self.tag(day))).into())
                .decrypt(&XNonce::from(*nonce), sealed)
                .map_err(|_| MailError::Sealed)?,
        );
        let (len, rest) = plain.split_first_chunk::<4>().ok_or(MailError::Sealed)?;
        let len = usize::try_from(u32::from_le_bytes(*len)).map_err(|_| MailError::Sealed)?;
        let (message, zeros) = rest.split_at_checked(len).ok_or(MailError::Sealed)?;
        if zeros.iter().any(|b| *b != 0) {
            return Err(MailError::Sealed);
        }
        Ok(message.to_vec())
    }
}

/// Whether these bytes have a length of an envelope.
#[must_use]
pub fn is_envelope(bytes: &[u8]) -> bool {
    ENVELOPE_SIZES.contains(&bytes.len())
}

/// The validators that keep what waits at `tag`, the nearest first.
#[must_use]
pub fn keepers(tag: &[u8; 32], validators: &[Address]) -> Vec<Address> {
    let mut all: Vec<([u8; 32], Address)> = validators
        .iter()
        .map(|v| (h(&[b"BDLM_MAILBOX_NEAR_V1", tag, v]), *v))
        .collect();
    all.sort_unstable();
    all.dedup();
    all.into_iter().take(KEEPERS).map(|(_, v)| v).collect()
}

/// All a push service is told: which phone to wake.
///
/// WIRING: what the push server of an app posts. No node sends one; a test in
/// `crates/bud-core/src/mailbox.rs` shows that it says nothing.
#[must_use]
pub fn push_body(token: &str) -> serde_json::Value {
    serde_json::json!({ "token": token, "data": { "look": "1" } })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn every_envelope_has_one_of_three_lengths() {
        let key = BoxKey([1; 32]);
        for (len, size) in [
            (0, SYMBOL),
            (SYMBOL - OVER, SYMBOL),
            (SYMBOL - OVER + 1, 8 * SYMBOL),
            (64 * SYMBOL - OVER, 64 * SYMBOL),
        ] {
            let envelope = key.seal(3, &vec![7; len]).unwrap();
            assert_eq!(envelope.len(), size);
            assert_eq!(key.open(3, &envelope).unwrap(), vec![7; len]);
            assert_eq!(key.open(4, &envelope), Err(MailError::Sealed));
        }
        let long = vec![0; 64 * SYMBOL];
        assert_eq!(key.seal(3, &long), Err(MailError::Long));
    }

    #[test]
    fn two_days_of_one_mailbox_share_no_tag() {
        let key = BoxKey([1; 32]);
        let tags: std::collections::BTreeSet<_> = (0..400).map(|day| key.tag(day)).collect();
        assert_eq!(tags.len(), 400);
        assert_ne!(key.tag(1), BoxKey([2; 32]).tag(1));
        let validators: Vec<Address> = (0..40).map(|i| [i; 32]).collect();
        let near = keepers(&key.tag(1), &validators);
        assert_eq!(near.len(), KEEPERS);
        assert_ne!(near, keepers(&key.tag(2), &validators));
        assert_eq!(keepers(&key.tag(1), &validators[..3]).len(), 3);
    }

    #[test]
    fn a_push_carries_no_content_and_no_sender() {
        assert_eq!(
            push_body("phone").to_string(),
            r#"{"data":{"look":"1"},"token":"phone"}"#
        );
    }
}
