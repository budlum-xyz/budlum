//! One module root, proven from a certified state root.
//!
//! Every module of the account state (the `.bud` name registry, the B.U.D.
//! registry, governance and the rest) answers with one 32-byte root. The
//! roots are the leaves of the Module Root Tree, the tree root and the
//! accounts root make the state root body, and the body with the latest
//! global header's hash makes the state root both lanes certify. A client
//! that verified a checkpoint ([`crate::ldf::follow_checkpoint`]) therefore
//! needs one [`ModuleProof`] and no trusted server to know a module's root at
//! that checkpoint, and with it checks whatever the module proves: a name, an
//! object, a proposal.
//!
//! The digests are byte-identical to the node's
//! (`src/core/module_tree.rs`, `AccountState::root_from_opening`); the node's
//! tests verify node-built proofs with this module.

use serde::{Deserialize, Serialize};

use crate::ldf::{hash_fields, hex32};

/// The keyed tree domain of the Module Root Tree.
const MODULE_TREE_DOMAIN: &[u8] = b"BDLM_MODULE_TREE_V1";
/// The domain of the state root body.
const STATE_BODY_DOMAIN: &[u8] = b"BDLM_STATE_ROOT_BODY_V2";
/// The domain that folds the latest global header into the state root.
const STATE_ROOT_DOMAIN: &[u8] = b"BDLM_STATE_ROOT_GLOBAL_HEADER_V1";

/// Serde: a list of 32-byte values as hex.
mod hex32_list {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[[u8; 32]], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(v.iter().map(hex::encode))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 32]>, D::Error> {
        Vec::<String>::deserialize(d)?
            .iter()
            .map(|text| {
                let text = text.strip_prefix("0x").unwrap_or(text);
                hex::decode(text)
                    .map_err(serde::de::Error::custom)?
                    .try_into()
                    .map_err(|_| serde::de::Error::custom("expected 32 bytes"))
            })
            .collect()
    }
}

/// A module's root with its path to the state root of a checkpoint
/// (`bud_getModuleProof`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModuleProof {
    /// The checkpoint height.
    pub height: u64,
    /// The module's leaf tag, such as `bns_v1`.
    pub tag: String,
    /// The module's root.
    #[serde(with = "hex32")]
    pub module_root: [u8; 32],
    /// The leaf's position in tag order.
    pub index: u64,
    /// How many modules the tree holds. It says which way the path takes and
    /// is not proven: with a wrong count the path opens the same module root
    /// or none, since the leaf holds the tag.
    pub leaf_count: u64,
    /// The siblings from the leaf up; a level where the node moved up
    /// unpaired contributes none.
    #[serde(with = "hex32_list")]
    pub siblings: Vec<[u8; 32]>,
    /// The accounts root beside the tree root.
    #[serde(with = "hex32")]
    pub accounts_root: [u8; 32],
    /// The hash of the latest global header, zero before the first.
    #[serde(with = "hex32")]
    pub global_header_summary: [u8; 32],
}

impl ModuleProof {
    /// The state root this proof opens, or `None` when the path does not fit
    /// a tree of `leaf_count` leaves.
    #[must_use]
    pub fn state_root(&self) -> Option<[u8; 32]> {
        let tree_root = self.tree_root()?;
        let body = hash_fields(&[STATE_BODY_DOMAIN, &self.accounts_root, &tree_root]);
        if self.global_header_summary == [0u8; 32] {
            return Some(body);
        }
        Some(hash_fields(&[
            STATE_ROOT_DOMAIN,
            &body,
            &self.global_header_summary,
        ]))
    }

    /// The root of `tag`'s module, when this proof is about `tag` at
    /// `height` and opens `state_root`: the state root of the checkpoint at
    /// that height the caller verified. `None` refuses it.
    #[must_use]
    pub fn verified_root(&self, tag: &str, height: u64, state_root: &[u8; 32]) -> Option<[u8; 32]> {
        (self.tag == tag && self.height == height && self.state_root()? == *state_root)
            .then_some(self.module_root)
    }

    fn tree_root(&self) -> Option<[u8; 32]> {
        if self.index >= self.leaf_count {
            return None;
        }
        let node = |left: &[u8; 32], right: &[u8; 32]| {
            hash_fields(&[MODULE_TREE_DOMAIN, &[0x01], left, right])
        };
        let mut acc = hash_fields(&[
            MODULE_TREE_DOMAIN,
            &[0x00],
            self.tag.as_bytes(),
            &self.module_root,
        ]);
        let (mut index, mut count) = (self.index, self.leaf_count);
        let mut siblings = self.siblings.iter();
        while count > 1 {
            if index % 2 == 1 {
                acc = node(siblings.next()?, &acc);
            } else if index + 1 < count {
                acc = node(&acc, siblings.next()?);
            }
            index /= 2;
            count = count.div_ceil(2);
        }
        siblings.next().is_none().then_some(acc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proof() -> ModuleProof {
        ModuleProof {
            height: 20,
            tag: "bns_v1".into(),
            module_root: [1; 32],
            index: 2,
            leaf_count: 3,
            siblings: vec![[9; 32]],
            accounts_root: [2; 32],
            global_header_summary: [3; 32],
        }
    }

    #[test]
    fn a_module_root_is_known_only_under_the_state_root_it_opens() {
        let proof = proof();
        let root = proof.state_root().unwrap();
        assert_eq!(proof.verified_root("bns_v1", 20, &root), Some([1; 32]));
        assert_eq!(proof.verified_root("bns_v1", 25, &root), None);
        assert_eq!(proof.verified_root("bud_v1", 20, &root), None);
        assert_eq!(proof.verified_root("bns_v1", 20, &[0; 32]), None);
        for forged in [
            ModuleProof {
                module_root: [7; 32],
                ..proof.clone()
            },
            ModuleProof {
                accounts_root: [7; 32],
                ..proof.clone()
            },
            ModuleProof {
                global_header_summary: [0; 32],
                ..proof.clone()
            },
            ModuleProof {
                index: 0,
                ..proof.clone()
            },
        ] {
            assert_eq!(forged.verified_root("bns_v1", 20, &root), None);
        }
        let json = serde_json::to_string(&proof).unwrap();
        assert_eq!(serde_json::from_str::<ModuleProof>(&json).unwrap(), proof);
    }

    #[test]
    fn a_path_that_does_not_fit_the_tree_opens_nothing() {
        let long = ModuleProof {
            siblings: vec![[9; 32]; 2],
            ..proof()
        };
        assert_eq!(long.state_root(), None);
        // A count that leaves the path as it is changes nothing it proves.
        let root = proof().state_root().unwrap();
        for leaf_count in 1..40 {
            let counted = ModuleProof {
                leaf_count,
                ..proof()
            };
            let opened = counted.verified_root("bns_v1", 20, &root);
            assert_eq!(opened, (leaf_count == 3).then_some([1; 32]));
        }
        let short = ModuleProof {
            siblings: Vec::new(),
            ..proof()
        };
        assert_eq!(short.state_root(), None);
        let outside = ModuleProof {
            index: 3,
            ..proof()
        };
        assert_eq!(outside.state_root(), None);
        let empty = ModuleProof {
            index: 0,
            leaf_count: 0,
            ..proof()
        };
        assert_eq!(empty.state_root(), None);
    }
}
