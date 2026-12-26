//! A proof that is larger than one transaction, posted in parts.
//!
//! The proof of the smallest `BudZKVM` run takes about 930,000 bytes, and one
//! transaction holds at most [`MAX_TX_BYTES`]. So a prover posts the proof in
//! parts first (`SettlementTx::PostProofPart`), a few in a block, and the
//! submission that needs the proof names the parts by their ids.
//!
//! A part is addressed by what it holds: nobody can put another one in its
//! place, it does not matter who posted it, and posting it again only extends
//! its time. Parts leave the state `PROOF_PART_LIFETIME_BLOCKS` blocks after
//! they were posted, so what the table can hold follows from what that many
//! blocks can carry, and nobody has to pay for a place in it.
//!
//! [`MAX_TX_BYTES`]: crate::consensus::budget::MAX_TX_BYTES

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::core::hash::hash_fields_bytes;
use crate::domain::types::Hash32;

/// The most bytes one part holds. Three such transactions fit a block.
const MAX_PROOF_PART_BYTES: usize = 128 * 1024;

/// The most parts one proof is made of.
const MAX_PROOF_PARTS: usize = 16;

/// How many blocks a posted part stays.
const PROOF_PART_LIFETIME_BLOCKS: u64 = 60;

/// The bytes of one part. Shared, because the state is cloned for every block;
/// hex in JSON, where a list of numbers would take twice the room of a block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofPart(Arc<[u8]>);

impl ProofPart {
    /// `proof` cut into parts, in order.
    ///
    /// Convenience: `bud domain zk-proof` posts them.
    pub fn cut(proof: &[u8]) -> impl Iterator<Item = Self> + '_ {
        proof
            .chunks(MAX_PROOF_PART_BYTES)
            .map(|chunk| Self(chunk.into()))
    }

    /// What a submission names this part by.
    #[must_use]
    pub fn id(&self) -> Hash32 {
        hash_fields_bytes(&[b"BDLM_PROOF_PART_V1", &self.0])
    }
}

impl Serialize for ProofPart {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(&self.0))
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for ProofPart {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = if deserializer.is_human_readable() {
            hex::decode(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)?
        } else {
            Vec::<u8>::deserialize(deserializer)?
        };
        Ok(Self(bytes.into()))
    }
}

/// A part the state holds, and the last block it is there for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Held {
    part: ProofPart,
    until: u64,
}

/// The parts posted lately, by their ids.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofParts {
    #[serde(with = "crate::core::map_keys")]
    parts: BTreeMap<Hash32, Held>,
}

impl ProofParts {
    /// True when no part is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.parts.is_empty()
    }

    /// Hold `part` for `PROOF_PART_LIFETIME_BLOCKS` blocks from `height`.
    ///
    /// # Errors
    ///
    /// An empty part or one that is too large.
    pub fn post(&mut self, part: &ProofPart, height: u64) -> Result<(), String> {
        let len = part.0.len();
        if len == 0 || len > MAX_PROOF_PART_BYTES {
            return Err(format!(
                "a proof part holds 1 to {MAX_PROOF_PART_BYTES} bytes, not {len}"
            ));
        }
        let held = Held {
            part: part.clone(),
            until: height.saturating_add(PROOF_PART_LIFETIME_BLOCKS),
        };
        self.parts.insert(part.id(), held);
        Ok(())
    }

    /// The proof made of the parts `ids`, in that order.
    ///
    /// # Errors
    ///
    /// Too many parts, or one the state does not hold.
    pub fn assemble(&self, ids: &[Hash32]) -> Result<Vec<u8>, String> {
        if ids.len() > MAX_PROOF_PARTS {
            return Err(format!(
                "a proof is made of at most {MAX_PROOF_PARTS} parts, not {}",
                ids.len()
            ));
        }
        let mut proof = Vec::new();
        for id in ids {
            let held = self.parts.get(id).ok_or_else(|| {
                format!(
                    "proof part {} is not posted, or was posted more than \
                     {PROOF_PART_LIFETIME_BLOCKS} blocks ago",
                    hex::encode(id)
                )
            })?;
            proof.extend_from_slice(&held.part.0);
        }
        Ok(proof)
    }

    /// Drop the parts whose time ended with block `height`.
    pub fn sweep(&mut self, height: u64) {
        self.parts.retain(|_, held| held.until > height);
    }

    /// The root over the held parts: an id stands for the bytes.
    #[must_use]
    pub fn root(&self) -> Hash32 {
        let leaves: Vec<Hash32> = self
            .parts
            .iter()
            .map(|(id, held)| {
                hash_fields_bytes(&[b"BDLM_PROOF_PART_LEAF_V1", id, &held.until.to_le_bytes()])
            })
            .collect();
        crate::settlement::commitment_tree::merkle_root(&leaves)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cut(proof: &[u8]) -> (Vec<ProofPart>, Vec<Hash32>) {
        let parts: Vec<ProofPart> = ProofPart::cut(proof).collect();
        let ids = parts.iter().map(ProofPart::id).collect();
        (parts, ids)
    }

    /// The parts give the proof back in the order the submission names them,
    /// until their time is over; posting one again extends its time.
    #[test]
    fn a_proof_comes_back_from_its_parts_until_they_leave() {
        let proof: Vec<u8> = (0..MAX_PROOF_PART_BYTES * 2 + 5)
            .map(|at| u8::try_from(at % 251).expect("small"))
            .collect();
        let (parts, ids) = cut(&proof);
        assert_eq!(ids.len(), 3);
        let mut held = ProofParts::default();
        for part in &parts {
            held.post(part, 10).expect("held");
        }
        assert_eq!(held.assemble(&ids).expect("the proof"), proof);
        let swapped = [ids[1], ids[0], ids[2]];
        assert_ne!(held.assemble(&swapped).expect("another order"), proof);
        let root = held.root();
        held.post(&parts[0], 11).expect("posted again");
        assert_ne!(held.root(), root, "how long a part stays is in the root");
        held.sweep(10 + PROOF_PART_LIFETIME_BLOCKS - 1);
        assert_eq!(held.assemble(&ids).expect("still there"), proof);
        held.sweep(10 + PROOF_PART_LIFETIME_BLOCKS);
        let err = held.assemble(&ids).expect_err("two parts left");
        assert!(err.contains(&hex::encode(ids[1])), "{err}");
        assert!(held.assemble(&ids[..1]).is_ok());
        held.sweep(11 + PROOF_PART_LIFETIME_BLOCKS);
        assert!(held.is_empty());
    }

    #[test]
    fn a_part_is_bounded_and_so_is_their_number() {
        let mut held = ProofParts::default();
        let part = |len: usize| ProofPart(vec![7; len].into());
        assert!(held.post(&part(0), 1).is_err());
        assert!(held.post(&part(MAX_PROOF_PART_BYTES + 1), 1).is_err());
        assert!(held.is_empty());
        held.post(&part(MAX_PROOF_PART_BYTES), 1).expect("held");
        let id = part(MAX_PROOF_PART_BYTES).id();
        assert!(held.assemble(&[id; MAX_PROOF_PARTS]).is_ok());
        assert!(held.assemble(&[id; MAX_PROOF_PARTS + 1]).is_err());
    }

    /// The JSON of the block store and the binary form of the wire read back
    /// as the same part.
    #[test]
    fn a_part_survives_both_encodings() {
        let part = ProofPart(vec![0, 1, 254, 255].into());
        let json = serde_json::to_string(&part).expect("json");
        assert_eq!(json, "\"0001feff\"");
        assert_eq!(
            serde_json::from_str::<ProofPart>(&json).expect("json"),
            part
        );
        let wire = bincode::serialize(&part).expect("bincode");
        assert_eq!(
            bincode::deserialize::<ProofPart>(&wire).expect("bincode"),
            part
        );
        let mut held = ProofParts::default();
        held.post(&part, 3).expect("held");
        let text = serde_json::to_string(&held).expect("json");
        assert_eq!(
            serde_json::from_str::<ProofParts>(&text).expect("json"),
            held
        );
    }
}
