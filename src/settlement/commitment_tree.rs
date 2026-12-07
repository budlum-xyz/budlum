use crate::core::hash::hash_fields_bytes;
use crate::domain::types::Hash32;

/// Tagged node hash: the settlement binding of the shared tree primitive's
/// binary combine. The tag cannot collide with a leaf domain or the
/// promotion tag, so a node digest is never mistaken for either.
pub(crate) fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> Hash32 {
    hash_fields_bytes(&[b"BDLM_MERKLE_NODE_V1", left, right])
}

/// Tagged promotion hash: the settlement binding of the shared tree
/// primitive's unary combine. An unpaired tail is promoted under its own
/// domain tag rather than paired with itself. The self-pairing made the odd
/// tail contribute exactly what a duplicated leaf would, so the root of
/// [a, b, c] equalled the root of [a, b, c, c]: two different commitments,
/// one digest. The promotion tag cannot collide with a node tag, so a
/// promoted digest is never mistaken for a paired one.
pub(crate) fn merkle_odd_promote_hash(node: &[u8; 32]) -> Hash32 {
    hash_fields_bytes(&[b"BDLM_MERKLE_ODD_PROMOTE_V1", node])
}

/// The settlement Merkle root: the one shared tree shape
/// (`consensus::merkle_tree`) under this module's tagged binding, so the
/// settlement, event and QC trees cannot drift apart on tree shape again.
pub fn merkle_root(leaves: &[Hash32]) -> Hash32 {
    if leaves.is_empty() {
        return hash_fields_bytes(&[b"BDLM_EMPTY_MERKLE_ROOT_V1"]);
    }
    crate::consensus::merkle_tree::merkle_root(leaves, merkle_node_hash, merkle_odd_promote_hash)
}

/// The sorted-key Merkle root of a record: one leaf per `(field, key)` of
/// every map-like top-level field and one per other top-level field, each
/// leaf binding its field name, its key and the canonical JSON of its value,
/// the leaves ordered by `(field, key)`. Unlike the digest of the whole
/// encoded record, the root opens one entry with a path of logarithmic size.
///
/// # Errors
///
/// The serializer's message when the record cannot be encoded, or when it is
/// not a record.
pub fn sorted_key_root<T: serde::Serialize>(tag: &[u8], record: &T) -> Result<Hash32, String> {
    let serde_json::Value::Object(fields) =
        serde_json::to_value(record).map_err(|e| e.to_string())?
    else {
        return Err("a sorted-key root is taken over a record".into());
    };
    let leaf = |field: &str, key: &str, value: &serde_json::Value| -> Result<Hash32, String> {
        let bytes = serde_json::to_vec(value).map_err(|e| e.to_string())?;
        let field_len = u64::try_from(field.len()).unwrap_or(u64::MAX);
        let key_len = u64::try_from(key.len()).unwrap_or(u64::MAX);
        Ok(hash_fields_bytes(&[
            tag,
            &field_len.to_le_bytes(),
            field.as_bytes(),
            &key_len.to_le_bytes(),
            key.as_bytes(),
            &bytes,
        ]))
    };
    let mut leaves: std::collections::BTreeMap<(String, String), Hash32> =
        std::collections::BTreeMap::new();
    for (field, value) in fields {
        match value {
            serde_json::Value::Object(entries) if !entries.is_empty() => {
                for (key, entry) in entries {
                    let digest = leaf(&field, &key, &entry)?;
                    leaves.insert((field.clone(), key), digest);
                }
            }
            other => {
                let digest = leaf(&field, "", &other)?;
                leaves.insert((field, String::new()), digest);
            }
        }
    }
    Ok(merkle_root(&leaves.into_values().collect::<Vec<_>>()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Serialize)]
    struct Record {
        entries: std::collections::BTreeMap<String, u64>,
        flag: bool,
    }

    #[test]
    fn the_sorted_key_root_binds_every_entry_and_its_key() {
        let mut record = Record {
            entries: [("a".to_string(), 1), ("b".to_string(), 2)].into(),
            flag: false,
        };
        let base = sorted_key_root(b"T", &record).expect("root");
        assert_eq!(base, sorted_key_root(b"T", &record).expect("root"));
        assert_ne!(base, sorted_key_root(b"U", &record).expect("root"));
        record.entries.insert("b".into(), 3);
        let changed = sorted_key_root(b"T", &record).expect("root");
        assert_ne!(base, changed);
        record.entries.remove("b");
        record.entries.insert("c".into(), 3);
        assert_ne!(changed, sorted_key_root(b"T", &record).expect("root"));
        record.flag = true;
        assert!(sorted_key_root(b"T", &7u64).is_err());
    }

    #[test]
    fn root_is_deterministic() {
        let a = hash_fields_bytes(&[b"a"]);
        let b = hash_fields_bytes(&[b"b"]);
        assert_eq!(merkle_root(&[a, b]), merkle_root(&[a, b]));
        assert_ne!(merkle_root(&[a, b]), merkle_root(&[b, a]));
    }

    /// The ambiguity this root must not have: duplicating the odd tail
    /// leaf produced the same digest as the three-leaf tree, because the
    /// self-paired tail and a real fourth leaf hashed identically. The
    /// promoted tail must differ from a paired one.
    #[test]
    fn an_odd_tail_never_mimics_a_duplicated_leaf() {
        let a = hash_fields_bytes(&[b"a"]);
        let b = hash_fields_bytes(&[b"b"]);
        let c = hash_fields_bytes(&[b"c"]);
        assert_ne!(
            merkle_root(&[a, b, c]),
            merkle_root(&[a, b, c, c]),
            "the three-leaf and duplicated-tail trees must not share a root"
        );
        let d = hash_fields_bytes(&[b"d"]);
        assert_ne!(merkle_root(&[a, b, c]), merkle_root(&[a, b, c, d]));
        assert_ne!(
            merkle_root(&[c]),
            merkle_root(&[c, c]),
            "a lone leaf and a self-paired pair must not share a root"
        );
    }
}
