//! The heir relayer: turns the heir ledger's `Entry` events and an
//! `eth_getProof` answer into a [`HeirSync`] lane transaction.
//!
//! Anyone may relay: the chain checks `count` and `acc` against the heir's
//! state root it anchored and replays the entries against `acc`, so a
//! relayer can only deliver the ledger as it is. `bud validator heir-sync`
//! drives this module against an Ethereum JSON-RPC endpoint; the
//! `tools/heir-relayer/` directory documents the loop.

use crate::consensus::ldf::succession::{
    heir_acc, keccak, HeirProof, HeirSync, ACC_SLOT, COUNT_SLOT,
};
use serde_json::Value;

/// The topic of `Entry(uint64 indexed sequence, bytes32 acc, bytes data)`.
#[must_use]
pub fn entry_topic() -> [u8; 32] {
    keccak(b"Entry(uint64,bytes32,bytes)")
}

fn hex_bytes(value: &Value, what: &str) -> Result<Vec<u8>, String> {
    let s = value
        .as_str()
        .ok_or_else(|| format!("{what} is not a hex string"))?;
    hex::decode(s.trim_start_matches("0x")).map_err(|_| format!("{what} is not hex"))
}

/// A 32-byte word. `eth_getProof` writes a storage value, and some nodes the
/// key, as a quantity: without leading zeros, and so with an odd number of
/// digits half the time.
fn hex32(value: &Value, what: &str) -> Result<[u8; 32], String> {
    let digits = value
        .as_str()
        .ok_or_else(|| format!("{what} is not a hex string"))?
        .trim_start_matches("0x");
    if digits.len() > 64 {
        return Err(format!("{what} is longer than 32 bytes"));
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(format!("{digits:0>64}"), &mut out)
        .map_err(|_| format!("{what} is not hex"))?;
    Ok(out)
}

/// The field `name` of an answer; `null` when it holds none.
fn field<'a>(answer: &'a Value, name: &str) -> &'a Value {
    answer.get(name).unwrap_or(&Value::Null)
}

fn word_u64(word: &[u8]) -> Result<u64, String> {
    word.split_last_chunk::<8>()
        .filter(|(high, _)| *high == [0u8; 24])
        .map(|(_, low)| u64::from_be_bytes(*low))
        .ok_or_else(|| "an ABI word does not hold a u64".into())
}

/// One decoded `Entry` event.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LedgerEntry {
    /// Its position.
    pub sequence: u64,
    /// The digest chain after it.
    pub acc: [u8; 32],
    /// Its bytes.
    pub data: Vec<u8>,
}

/// Decode one `eth_getLogs` log of the ledger.
///
/// # Errors
///
/// The log is not an `Entry` event or its data is not ABI-encoded as
/// `(bytes32, bytes)`.
fn decode_entry(log: &Value) -> Result<LedgerEntry, String> {
    let topics = field(log, "topics")
        .as_array()
        .ok_or("the log carries no topics")?;
    let [topic, sequence] = topics.as_slice() else {
        return Err("the log is not an Entry event".into());
    };
    if hex32(topic, "topic 0")? != entry_topic() {
        return Err("the log is not an Entry event".into());
    }
    let sequence = word_u64(&hex32(sequence, "the sequence topic")?)?;
    let data = hex_bytes(field(log, "data"), "the log data")?;
    let (acc, rest) = data
        .split_first_chunk::<32>()
        .ok_or("the log data is too short")?;
    let acc = *acc;
    let offset = rest.get(..32).ok_or("the log data is too short")?;
    let offset = usize::try_from(word_u64(offset)?).map_err(|_| "offset")?;
    let len_end = offset.checked_add(32).ok_or("offset overflow")?;
    let len = usize::try_from(word_u64(data.get(offset..len_end).ok_or("bad offset")?)?)
        .map_err(|_| "length")?;
    let body = data
        .get(len_end..len_end.checked_add(len).ok_or("length overflow")?)
        .ok_or("the entry bytes run past the log data")?
        .to_vec();
    Ok(LedgerEntry {
        sequence,
        acc,
        data: body,
    })
}

/// The entries after `cursor_count` up to `count`, in order, checked
/// against the digest each event states, starting from `cursor_acc`.
///
/// # Errors
///
/// A log does not decode, an entry is missing or repeated, or the digest
/// chain disagrees with the events.
fn entries_between(
    logs: &[Value],
    cursor_count: u64,
    cursor_acc: [u8; 32],
    count: u64,
) -> Result<Vec<Vec<u8>>, String> {
    let mut by_seq = std::collections::BTreeMap::new();
    for log in logs {
        let entry = decode_entry(log)?;
        if entry.sequence > cursor_count && entry.sequence <= count {
            by_seq.insert(entry.sequence, entry);
        }
    }
    let mut acc = cursor_acc;
    let mut out = Vec::new();
    for sequence in cursor_count + 1..=count {
        let entry = by_seq
            .remove(&sequence)
            .ok_or_else(|| format!("the logs miss entry {sequence}"))?;
        acc = heir_acc(&acc, &entry.data);
        if acc != entry.acc {
            return Err(format!(
                "entry {sequence} does not chain to its stated digest"
            ));
        }
        out.push(entry.data);
    }
    Ok(out)
}

/// The proof, `count` and `acc` of an `eth_getProof(ledger, [slot0, slot1])`
/// answer.
///
/// # Errors
///
/// The answer is malformed or does not hold both slots.
fn proof_from_get_proof(answer: &Value) -> Result<(HeirProof, u64, [u8; 32]), String> {
    let nodes = |v: &Value, what: &str| -> Result<Vec<Vec<u8>>, String> {
        v.as_array()
            .ok_or_else(|| format!("{what} is not a list"))?
            .iter()
            .map(|n| hex_bytes(n, what))
            .collect()
    };
    let account_proof = nodes(field(answer, "accountProof"), "accountProof")?;
    let storage = field(answer, "storageProof")
        .as_array()
        .ok_or("storageProof is not a list")?;
    let mut count = None;
    let mut acc = None;
    for slot in storage {
        let key = hex32(field(slot, "key"), "the storage key")?;
        let value = hex32(field(slot, "value"), "the storage value")?;
        let proof = nodes(field(slot, "proof"), "the storage proof")?;
        if key == COUNT_SLOT {
            count = Some((word_u64(&value)?, proof));
        } else if key == ACC_SLOT {
            acc = Some((value, proof));
        }
    }
    let (count, count_proof) = count.ok_or("the answer holds no count slot")?;
    let (acc, acc_proof) = acc.ok_or("the answer holds no acc slot")?;
    Ok((
        HeirProof::Evm {
            account_proof,
            count_proof,
            acc_proof,
        },
        count,
        acc,
    ))
}

/// Assemble the sync from the chain's cursor to the ledger's state at the
/// heir root `root_ref`.
///
/// # Errors
///
/// As [`proof_from_get_proof`] and [`entries_between`]; and a ledger that
/// holds nothing new.
pub fn assemble(
    root_ref: [u8; 32],
    get_proof: &Value,
    logs: &[Value],
    cursor_count: u64,
    cursor_acc: [u8; 32],
) -> Result<HeirSync, String> {
    let (proof, count, acc) = proof_from_get_proof(get_proof)?;
    if count <= cursor_count {
        return Err("the ledger holds nothing past the cursor".into());
    }
    let entries = entries_between(logs, cursor_count, cursor_acc, count)?;
    if entries.iter().fold(cursor_acc, |a, e| heir_acc(&a, e)) != acc {
        return Err("the entries do not chain to the ledger's acc".into());
    }
    Ok(HeirSync {
        root_ref,
        count,
        acc,
        proof,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn abi_log(sequence: u64, acc: [u8; 32], data: &[u8]) -> Value {
        let mut body = acc.to_vec();
        let mut word = [0u8; 32];
        word[31] = 64;
        body.extend_from_slice(&word);
        let mut len = [0u8; 32];
        len[24..].copy_from_slice(&(data.len() as u64).to_be_bytes());
        body.extend_from_slice(&len);
        body.extend_from_slice(data);
        body.resize(body.len().div_ceil(32) * 32, 0);
        let mut seq = [0u8; 32];
        seq[24..].copy_from_slice(&sequence.to_be_bytes());
        json!({
            "topics": [format!("0x{}", hex::encode(entry_topic())), format!("0x{}", hex::encode(seq))],
            "data": format!("0x{}", hex::encode(body)),
        })
    }

    fn ledger(data: &[&[u8]]) -> (Vec<Value>, [u8; 32]) {
        let mut acc = [0u8; 32];
        let mut logs = Vec::new();
        for (i, d) in data.iter().enumerate() {
            acc = heir_acc(&acc, d);
            logs.push(abi_log(i as u64 + 1, acc, d));
        }
        (logs, acc)
    }

    #[test]
    fn decodes_the_ledger_and_checks_its_chain() {
        let (logs, acc) = ledger(&[b"\x01one", b"\x02two", b"\x03three"]);
        let entries = entries_between(&logs, 0, [0; 32], 3).unwrap();
        assert_eq!(
            entries,
            vec![
                b"\x01one".to_vec(),
                b"\x02two".to_vec(),
                b"\x03three".to_vec()
            ]
        );
        assert_eq!(entries.iter().fold([0u8; 32], |a, e| heir_acc(&a, e)), acc);
        // From a cursor in the middle.
        let first = heir_acc(&[0; 32], b"\x01one");
        assert_eq!(entries_between(&logs, 1, first, 3).unwrap().len(), 2);
    }

    #[test]
    fn a_missing_or_altered_entry_is_refused() {
        let (mut logs, _) = ledger(&[b"a", b"b", b"c"]);
        let removed = logs.remove(1);
        assert!(entries_between(&logs, 0, [0; 32], 3).is_err());
        logs.insert(1, removed);
        logs[2] = abi_log(3, [7; 32], b"c");
        assert!(entries_between(&logs, 0, [0; 32], 3).is_err());
    }

    #[test]
    fn reads_count_and_acc_from_get_proof() {
        let answer = json!({
            "accountProof": ["0xc0"],
            "storageProof": [
                {"key": format!("0x{}", hex::encode(COUNT_SLOT)), "value": "0x3", "proof": ["0xc1"]},
                {"key": "0x1", "value": format!("0x{}", hex::encode([9u8; 32])), "proof": ["0xc2"]},
            ],
        });
        let (proof, c, a) = proof_from_get_proof(&answer).unwrap();
        assert_eq!((c, a), (3, [9; 32]));
        assert!(matches!(proof, HeirProof::Evm { .. }));
    }
}
