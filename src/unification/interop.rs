//! The outside names of Budlum things, in the standards wallets and other
//! chains already read.
//!
//! * **CAIP-2 / CAIP-10.** A domain is `namespace:reference`; an account is
//!   `namespace:reference:address`. The hub itself is `budlum:<chain id>`.
//! * **ERC-7930.** The interoperable binary address: version, chain type
//!   (the CAIP-350 namespace code), chain reference and address, each with
//!   its length. Hub messages to EVM and Solana carry it.
//! * **ERC-7828.** Its readable form, `address@namespace:reference#checksum`,
//!   with the checksum over the binary form so a mistyped chain is caught.
//! * **ERC-7683.** A relayer intent seen as a cross-chain order, so existing
//!   solver networks can fill Budlum intents.
//! * **ERC-7786.** The payload hash the hub and the EVM gateway
//!   (`contracts/erc7786/BudlumGateway.sol`) agree on for one message.
//!
//! IBC v2 is served by the `wasm-ldf` light client
//! (`contracts/object-layer/cosmwasm`); EIP-2537 is what the `evm-ldf`
//! verifier stands on. Neither needs a name mapping here.

use sha3::{Digest, Keccak256};

use crate::core::hash::hash_fields_bytes;

/// The CAIP-2 namespace of the hub.
const BUDLUM_NAMESPACE: &str = "budlum";

/// The ERC-7930 version this module writes.
const ERC7930_VERSION: u16 = 1;

/// This type is exposed for callers of `address_bytes`, `interop_json`, `parse`, which name it in their signatures.
///
/// Why a name was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InteropError {
    /// Not a CAIP-2 chain id.
    #[error("not a CAIP-2 chain id: {0}")]
    ChainId(String),
    /// Not a CAIP-10 account id.
    #[error("not a CAIP-10 account id: {0}")]
    AccountId(String),
    /// The namespace has no CAIP-350 chain type this module knows.
    #[error("no ERC-7930 chain type is known for namespace {0}")]
    ChainType(String),
    /// A malformed binary or readable address.
    #[error("malformed interoperable address: {0}")]
    Malformed(String),
}

/// A CAIP-2 chain id.
///
/// Convenience: the chain half of `AccountId`, which `src/registry/account_binding.rs` uses.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ChainId {
    /// `[-a-z0-9]{3,8}`.
    pub namespace: String,
    /// `[-_a-zA-Z0-9]{1,32}`.
    pub reference: String,
}

impl ChainId {
    /// Parse `namespace:reference`.
    ///
    /// # Errors
    ///
    /// [`InteropError::ChainId`] when either part breaks the CAIP-2 grammar.
    pub fn parse(s: &str) -> Result<Self, InteropError> {
        let (namespace, reference) = s
            .split_once(':')
            .ok_or_else(|| InteropError::ChainId(s.to_string()))?;
        let id = Self {
            namespace: namespace.to_string(),
            reference: reference.to_string(),
        };
        if id.is_valid() {
            Ok(id)
        } else {
            Err(InteropError::ChainId(s.to_string()))
        }
    }

    /// The hub's own chain id.
    #[must_use]
    pub fn hub(chain_id: u64) -> Self {
        Self {
            namespace: BUDLUM_NAMESPACE.to_string(),
            reference: chain_id.to_string(),
        }
    }

    fn is_valid(&self) -> bool {
        let ns = self.namespace.as_bytes();
        let rf = self.reference.as_bytes();
        (3..=8).contains(&ns.len())
            && ns
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
            && (1..=32).contains(&rf.len())
            && rf
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    }
}

impl std::fmt::Display for ChainId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.namespace, self.reference)
    }
}

/// A CAIP-10 account id.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountId {
    /// The chain.
    pub chain: ChainId,
    /// `[-.%a-zA-Z0-9]{1,128}`.
    pub address: String,
}

impl AccountId {
    /// Parse `namespace:reference:address`.
    ///
    /// # Errors
    ///
    /// [`InteropError::AccountId`] when it breaks the CAIP-10 grammar.
    pub fn parse(s: &str) -> Result<Self, InteropError> {
        let (chain, address) = s
            .rsplit_once(':')
            .ok_or_else(|| InteropError::AccountId(s.to_string()))?;
        let chain = ChainId::parse(chain).map_err(|_| InteropError::AccountId(s.to_string()))?;
        let ok = (1..=128).contains(&address.len())
            && address
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'%'));
        if !ok {
            return Err(InteropError::AccountId(s.to_string()));
        }
        Ok(Self {
            chain,
            address: address.to_string(),
        })
    }

    /// A hub account: `budlum:<chain id>:0x<address>`.
    #[must_use]
    pub fn hub(chain_id: u64, address: &crate::core::address::Address) -> Self {
        Self {
            chain: ChainId::hub(chain_id),
            address: format!("0x{}", hex::encode(address.as_bytes())),
        }
    }

    /// The account's address bytes, for the namespaces whose address is hex
    /// (`eip155`, `budlum`) or base58 (`solana`).
    ///
    /// # Errors
    ///
    /// [`InteropError::Malformed`] for an address that does not decode.
    pub fn address_bytes(&self) -> Result<Vec<u8>, InteropError> {
        match self.chain.namespace.as_str() {
            "eip155" | BUDLUM_NAMESPACE => {
                let hex_part = self.address.strip_prefix("0x").unwrap_or(&self.address);
                hex::decode(hex_part).map_err(|e| InteropError::Malformed(e.to_string()))
            }
            "solana" => base58_decode(&self.address),
            other => Err(InteropError::ChainType(other.to_string())),
        }
    }
}

impl std::fmt::Display for AccountId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.chain, self.address)
    }
}

/// The CAIP-2 id of an external chain the hub settles.
#[must_use]
fn external_chain_caip2(chain: crate::core::transaction::ExternalChain) -> String {
    use crate::core::transaction::ExternalChain;
    match chain {
        ExternalChain::Ethereum => "eip155:1".into(),
        ExternalChain::Polygon => "eip155:137".into(),
        ExternalChain::Arbitrum => "eip155:42161".into(),
        ExternalChain::Optimism => "eip155:10".into(),
        ExternalChain::Avalanche => "eip155:43114".into(),
        ExternalChain::Solana => "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp".into(),
        ExternalChain::Bitcoin => "bip122:000000000019d6689c085ae165831e93".into(),
        ExternalChain::Custom(id) => format!("bdomain:{id}"),
    }
}

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58_encode(bytes: &[u8]) -> String {
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    let mut digits: Vec<u8> = Vec::with_capacity(bytes.len() * 2);
    for &byte in bytes.iter().skip(zeros) {
        let mut carry = u32::from(byte);
        for digit in &mut digits {
            carry += u32::from(*digit) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    out.extend(std::iter::repeat_n('1', zeros));
    out.extend(digits.iter().rev().filter_map(|d| {
        BASE58_ALPHABET
            .get(usize::from(*d))
            .copied()
            .map(char::from)
    }));
    out
}

fn base58_decode(s: &str) -> Result<Vec<u8>, InteropError> {
    let zeros = s.bytes().take_while(|b| *b == b'1').count();
    let mut bytes: Vec<u8> = Vec::with_capacity(s.len());
    for c in s.bytes().skip(zeros) {
        let mut carry = BASE58_ALPHABET
            .iter()
            .position(|a| *a == c)
            .ok_or_else(|| InteropError::Malformed(format!("not base58: {s}")))?
            as u32;
        for byte in &mut bytes {
            carry += u32::from(*byte) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; zeros];
    out.extend(bytes.iter().rev());
    Ok(out)
}

/// The CAIP-350 chain type of a namespace, as ERC-7930 carries it.
#[must_use]
pub fn chain_type(namespace: &str) -> Option<u16> {
    match namespace {
        "eip155" => Some(0x0000),
        "solana" => Some(0x0002),
        _ => None,
    }
}

const fn namespace_of(chain_type: u16) -> Option<&'static str> {
    match chain_type {
        0x0000 => Some("eip155"),
        0x0002 => Some("solana"),
        _ => None,
    }
}

/// An EVM chain id in its one decimal spelling: `01` names no chain, or one
/// account would have as many names as leading zeros.
#[must_use]
pub fn evm_chain_id(reference: &str) -> Option<u64> {
    reference
        .parse::<u64>()
        .ok()
        .filter(|id| id.to_string() == reference)
}

/// The chain reference bytes ERC-7930 carries: an EVM chain id as its
/// minimal big-endian bytes, a Solana genesis reference as its base58 bytes.
fn reference_bytes(chain: &ChainId) -> Result<Vec<u8>, InteropError> {
    match chain.namespace.as_str() {
        "eip155" => {
            let id = evm_chain_id(&chain.reference)
                .ok_or_else(|| InteropError::ChainId(chain.to_string()))?;
            let bytes = id.to_be_bytes();
            let first = bytes.iter().position(|b| *b != 0).unwrap_or(7);
            Ok(bytes.iter().skip(first).copied().collect())
        }
        "solana" => base58_decode(&chain.reference),
        other => Err(InteropError::ChainType(other.to_string())),
    }
}

fn reference_string(namespace: &str, bytes: &[u8]) -> Result<String, InteropError> {
    match namespace {
        "eip155" => {
            // Minimal bytes only, as `reference_bytes` writes them.
            if bytes.is_empty() || bytes.len() > 8 || (bytes.len() > 1 && bytes.first() == Some(&0))
            {
                return Err(InteropError::Malformed("an EVM chain reference".into()));
            }
            let value = bytes
                .iter()
                .fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte));
            Ok(value.to_string())
        }
        "solana" => Ok(base58_encode(bytes)),
        other => Err(InteropError::ChainType(other.to_string())),
    }
}

/// The ERC-7930 binary form of a CAIP-10 account:
/// `version ‖ chain type ‖ len ‖ reference ‖ len ‖ address`.
///
/// # Errors
///
/// An unknown namespace, an address or reference that does not decode, or
/// one longer than 255 bytes.
pub fn to_erc7930(account: &AccountId) -> Result<Vec<u8>, InteropError> {
    let kind = chain_type(&account.chain.namespace)
        .ok_or_else(|| InteropError::ChainType(account.chain.namespace.clone()))?;
    let reference = reference_bytes(&account.chain)?;
    let address = account.address_bytes()?;
    let ref_len = u8::try_from(reference.len())
        .map_err(|_| InteropError::Malformed("chain reference over 255 bytes".into()))?;
    let addr_len = u8::try_from(address.len())
        .map_err(|_| InteropError::Malformed("address over 255 bytes".into()))?;
    let mut out = Vec::with_capacity(6 + reference.len() + address.len());
    out.extend_from_slice(&ERC7930_VERSION.to_be_bytes());
    out.extend_from_slice(&kind.to_be_bytes());
    out.push(ref_len);
    out.extend_from_slice(&reference);
    out.push(addr_len);
    out.extend_from_slice(&address);
    Ok(out)
}

/// Read an ERC-7930 binary address back into a CAIP-10 account.
///
/// # Errors
///
/// [`InteropError::Malformed`] for a wrong version, a length that runs past
/// the end, trailing bytes, or an unknown chain type.
fn from_erc7930(bytes: &[u8]) -> Result<AccountId, InteropError> {
    let bad = |m: &str| InteropError::Malformed(m.to_string());
    if bytes.len() < 6 {
        return Err(bad("shorter than the fixed fields"));
    }
    if u16::from_be_bytes([bytes[0], bytes[1]]) != ERC7930_VERSION {
        return Err(bad("unknown version"));
    }
    let kind = u16::from_be_bytes([bytes[2], bytes[3]]);
    let namespace = namespace_of(kind).ok_or_else(|| bad("unknown chain type"))?;
    let ref_len = usize::from(bytes[4]);
    let ref_end = 5 + ref_len;
    let past_end = || bad("the chain reference runs past the end");
    let reference = bytes.get(5..ref_end).ok_or_else(past_end)?;
    let addr_len = usize::from(*bytes.get(ref_end).ok_or_else(past_end)?);
    let addr_start = ref_end + 1;
    if bytes.len() != addr_start + addr_len {
        return Err(bad("the address length does not match"));
    }
    let address = bytes.get(addr_start..).unwrap_or_default();
    let address = match namespace {
        "eip155" => format!("0x{}", hex::encode(address)),
        _ => base58_encode(address),
    };
    Ok(AccountId {
        chain: ChainId {
            namespace: namespace.to_string(),
            reference: reference_string(namespace, reference)?,
        },
        address,
    })
}

/// The ERC-7828 checksum: the first four bytes of `keccak256` over the
/// ERC-7930 form without its version, upper-case hex.
#[must_use]
fn erc7828_checksum(binary: &[u8]) -> String {
    let body = binary.get(2..).unwrap_or_default();
    let digest = Keccak256::digest(body);
    hex::encode_upper(digest.get(..4).unwrap_or_default())
}

/// The ERC-7828 readable form: `address@namespace:reference#checksum`.
///
/// # Errors
///
/// What [`to_erc7930`] refuses.
fn to_erc7828(account: &AccountId) -> Result<String, InteropError> {
    let binary = to_erc7930(account)?;
    Ok(format!(
        "{}@{}#{}",
        account.address,
        account.chain,
        erc7828_checksum(&binary)
    ))
}

/// Read an ERC-7828 readable address, checking its checksum.
///
/// # Errors
///
/// A malformed form, or a checksum that does not match.
fn from_erc7828(s: &str) -> Result<AccountId, InteropError> {
    let (rest, checksum) = s
        .rsplit_once('#')
        .ok_or_else(|| InteropError::Malformed("no checksum".into()))?;
    let (address, chain) = rest
        .split_once('@')
        .ok_or_else(|| InteropError::Malformed("no chain".into()))?;
    let account = AccountId::parse(&format!("{chain}:{address}"))?;
    let binary = to_erc7930(&account)?;
    if !erc7828_checksum(&binary).eq_ignore_ascii_case(checksum) {
        return Err(InteropError::Malformed(
            "the checksum does not match".into(),
        ));
    }
    Ok(account)
}

/// Read an account in any of the three forms (CAIP-10, ERC-7828, or ERC-7930
/// hex) and give all three (`bud_interopAddress`).
///
/// # Errors
///
/// A form none of the three readers accepts, or an account whose namespace
/// has no ERC-7930 chain type.
pub fn interop_json(input: &str) -> Result<serde_json::Value, InteropError> {
    let trimmed = input.trim();
    let account = if trimmed.contains('@') {
        from_erc7828(trimmed)?
    } else if let Some(hex_part) = trimmed.strip_prefix("0x") {
        let bytes = hex::decode(hex_part).map_err(|e| InteropError::Malformed(e.to_string()))?;
        from_erc7930(&bytes)?
    } else {
        AccountId::parse(trimmed)?
    };
    let binary = to_erc7930(&account)?;
    Ok(serde_json::json!({
        "caip10": account.to_string(),
        "caip2": account.chain.to_string(),
        "erc7930": format!("0x{}", hex::encode(&binary)),
        "erc7828": to_erc7828(&account)?,
    }))
}

/// WIRING: library - the hash an ERC-7786 gateway and a hub client both
/// compute; the EVM side recomputes it in Solidity.
///
/// The payload hash of one ERC-7786 message: what the EVM gateway puts in the
/// log the hub reads. Both addresses are the bytes the sender named them with.
#[must_use]
pub fn erc7786_payload_hash(sender: &[u8], recipient: &[u8], payload: &[u8]) -> [u8; 32] {
    hash_fields_bytes(&[b"BDLM_ERC7786_PAYLOAD_V1", sender, recipient, payload])
}

/// This type is exposed for readers of the `max_spent`, `min_received` field(s) that carry it.
///
/// One output of an ERC-7683 order.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Erc7683Output {
    /// The token, as a 32-byte word (zero: the native unit).
    pub token: String,
    /// The amount, decimal.
    pub amount: String,
    /// The recipient, as a 32-byte word.
    pub recipient: String,
    /// The chain id, decimal (CAIP-2 reference for EVM chains).
    pub chain_id: String,
}

/// This type is exposed for readers of the `fill_instructions` field(s) that carry it.
///
/// One fill instruction of an ERC-7683 order.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Erc7683FillInstruction {
    /// The destination chain, CAIP-2.
    pub destination_chain: String,
    /// The settler on the destination, as given by the intent.
    pub destination_settler: String,
    /// What the filler executes: the action's payload hash.
    pub origin_data: String,
}

/// This type is exposed for callers of `erc7683_order`, which name it in their signatures.
///
/// A relayer intent as an ERC-7683 resolved cross-chain order.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Erc7683ResolvedOrder {
    /// The intent owner, as a 32-byte word.
    pub user: String,
    /// The origin chain, CAIP-2 (the hub).
    pub origin_chain: String,
    /// The order id: the intent id.
    pub order_id: String,
    /// The block after which the order can no longer be filled.
    pub fill_deadline: u64,
    /// What the user spends at most: the escrowed fee.
    pub max_spent: Vec<Erc7683Output>,
    /// What the user receives: nothing on the hub; the effect is the fill.
    pub min_received: Vec<Erc7683Output>,
    /// How a filler fills it.
    pub fill_instructions: Vec<Erc7683FillInstruction>,
}

/// WIRING: library - the order a solver network reads; wallets and solvers
/// build it, the hub never fills an order itself.
///
/// The ERC-7683 view of a relayer intent. Only an external transaction
/// intent is an order a solver network fills; the others are hub reads.
#[must_use]
pub fn erc7683_order(
    intent: &crate::relayer::policy::UserIntent,
    hub_chain_id: u64,
) -> Option<Erc7683ResolvedOrder> {
    let crate::relayer::policy::RelayerActionKind::ExternalTransaction {
        chain,
        target_address,
        payload_hash,
    } = &intent.action
    else {
        return None;
    };
    let hex32 = |b: &[u8]| format!("0x{}", hex::encode(b));
    let hub = ChainId::hub(hub_chain_id).to_string();
    let destination = external_chain_caip2(*chain);
    Some(Erc7683ResolvedOrder {
        user: hex32(intent.owner.as_bytes()),
        origin_chain: hub.clone(),
        order_id: hex32(&intent.intent_id),
        fill_deadline: intent.deadline_block,
        max_spent: vec![Erc7683Output {
            token: hex32(&[0u8; 32]),
            amount: intent.max_fee.to_string(),
            recipient: hex32(&[0u8; 32]),
            chain_id: hub,
        }],
        min_received: Vec::new(),
        fill_instructions: vec![Erc7683FillInstruction {
            destination_chain: destination,
            destination_settler: target_address.clone(),
            origin_data: hex32(payload_hash),
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caip_ids_parse_print_and_refuse_their_grammar() {
        let chain = ChainId::parse("eip155:1").unwrap();
        assert_eq!(chain.to_string(), "eip155:1");
        assert!(ChainId::parse("EIP155:1").is_err());
        assert!(ChainId::parse("ab:1").is_err());
        assert!(ChainId::parse("eip155:").is_err());
        let account =
            AccountId::parse("eip155:1:0xab16a96D359eC26a11e2C2b3d8f8B8942d5Bfcdb").unwrap();
        assert_eq!(account.chain.reference, "1");
        assert!(AccountId::parse("eip155:1:").is_err());
        assert_eq!(ChainId::hub(45_262).to_string(), "budlum:45262");
        let hub = AccountId::hub(45_262, &crate::core::address::Address::from([1u8; 32]));
        assert_eq!(
            hub.to_string(),
            format!("budlum:45262:0x{}", "01".repeat(32))
        );
    }

    #[test]
    fn the_erc7930_form_matches_the_standards_example_and_round_trips() {
        // The ERC-7930 example: an EVM address on Ethereum mainnet.
        let account =
            AccountId::parse("eip155:1:0xd8da6bf26964af9d7eed9e03e53415d37aa96045").unwrap();
        let binary = to_erc7930(&account).unwrap();
        assert_eq!(
            hex::encode(&binary),
            "00010000010114d8da6bf26964af9d7eed9e03e53415d37aa96045"
        );
        assert_eq!(from_erc7930(&binary).unwrap(), account);
        let mut truncated = binary.clone();
        truncated.pop();
        assert!(from_erc7930(&truncated).is_err());
        let mut versioned = binary;
        versioned[1] = 2;
        assert!(from_erc7930(&versioned).is_err());
        // A chain reference with a leading zero is a second binary name.
        let mut padded = hex::decode("0001000002000114").unwrap();
        padded.extend_from_slice(&[0xd8; 20]);
        assert!(from_erc7930(&padded).is_err());
        let sol = AccountId::parse(
            "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:9WzDXwBbmkg8ZTbNMqUxvQRAyrZzDsGYdLVL9zYtAWWM",
        )
        .unwrap();
        assert_eq!(from_erc7930(&to_erc7930(&sol).unwrap()).unwrap(), sol);
        assert!(to_erc7930(&AccountId::parse("cosmos:hub:abc").unwrap()).is_err());
    }

    #[test]
    fn the_readable_form_catches_a_wrong_chain() {
        let account =
            AccountId::parse("eip155:1:0xd8da6bf26964af9d7eed9e03e53415d37aa96045").unwrap();
        let readable = to_erc7828(&account).unwrap();
        assert!(readable.starts_with("0xd8da6bf26964af9d7eed9e03e53415d37aa96045@eip155:1#"));
        assert_eq!(from_erc7828(&readable).unwrap(), account);
        let wrong_chain = readable.replace("@eip155:1#", "@eip155:10#");
        assert!(from_erc7828(&wrong_chain).is_err());
    }

    #[test]
    fn an_external_transaction_intent_is_an_erc7683_order() {
        let intent = crate::relayer::policy::UserIntent {
            intent_id: [3u8; 32],
            owner: crate::core::address::Address::from([1u8; 32]),
            source_domain: 0,
            target_domain: 1,
            action: crate::relayer::policy::RelayerActionKind::ExternalTransaction {
                chain: crate::core::transaction::ExternalChain::Ethereum,
                target_address: "0x00000000000000000000000000000000000000aa".into(),
                payload_hash: [4u8; 32],
            },
            max_fee: 500,
            deadline_block: 90,
            replay_nonce: 1,
            policy_hash: [0u8; 32],
            expected_emitter: crate::core::address::Address::from([2u8; 32]),
            chain_id: 45_262,
        };
        let order = erc7683_order(&intent, 45_262).unwrap();
        assert_eq!(order.origin_chain, "budlum:45262");
        assert_eq!(order.fill_instructions[0].destination_chain, "eip155:1");
        assert_eq!(order.max_spent[0].amount, "500");
        assert_eq!(order.fill_deadline, 90);
    }

    /// Cross-language known answer: contracts/test/Erc7786Gateway.t.sol pins
    /// the same value for `BudlumGateway.payloadHash`.
    #[test]
    fn the_erc7786_payload_hash_matches_the_gateway() {
        assert_eq!(
            hex::encode(erc7786_payload_hash(
                &[0, 1],
                &[0x22; 20],
                &[0xc0, 0xff, 0xee]
            )),
            "f5b19acf6dbe397011d80dd9b487b207665d3720c0d5c49190eecdef6db6aa2c"
        );
    }
}
