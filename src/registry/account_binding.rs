//! Account binding: one hub identity and its accounts on other chains.
//!
//! A user binds an account on another chain (an EVM address, a Solana key)
//! to their hub address. The remote key signs the binding statement
//! ([`binding_statement`]): the hub account and the remote account in CAIP-10
//! form and a one-time number the hub keeps per hub address. The hub
//! transaction's own signature speaks for the hub side, so neither side can
//! claim the other alone, and a captured statement cannot be replayed once
//! the number moves on.
//!
//! The binding lives in the identity registry and is committed with it. It
//! needs no `PoA` write authority: each half proves itself, and the only
//! state it writes is the sender's own binding list. A BNS name resolves to
//! its hub address and every account bound to it; hub messages name those
//! accounts in their ERC-7930 binary form. An account binds to one hub
//! address at a time, and either the hub side or a fresh remote signature
//! is needed to change that: the hub owner revokes with a transaction.
//!
//! A binding may also name the remote account the hub identity controls on
//! that chain (a `BudlumRemoteAccountFactory` deployment): verified hub
//! messages drive it, so the asset never leaves its chain.
//!
//! WIRING: `IdentityTx::BindAccount` and `IdentityTx::UnbindAccount` run
//! through `execute_identity_tx_in`, `bud_bnsResolveFull` lists a name's
//! bound accounts through [`accounts_json`], and `bud_identityAccounts` answers
//! an address's bindings with the number its next statement carries through
//! [`bindings_json`].

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use crate::unification::interop::{evm_chain_id, to_erc7930, AccountId};

/// Accounts one hub address may bind.
const MAX_BINDINGS_PER_ACCOUNT: usize = 8;

/// One bound account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountBinding {
    /// The account, canonical CAIP-10.
    pub account: String,
    /// The remote account the hub identity drives on that chain, CAIP-10.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_account: Option<String>,
    /// The epoch it was bound at.
    pub bound_at: u64,
}

/// The remote key's signature over the binding statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlProof {
    /// An EVM account: an EIP-191 personal signature, `r ‖ s ‖ v`.
    Eip191 {
        /// 65 bytes.
        signature: Vec<u8>,
    },
    /// A Solana account: an Ed25519 signature by the account's own key.
    Ed25519 {
        /// 64 bytes.
        signature: Vec<u8>,
    },
}

/// Why a binding was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BindingError {
    /// Not a CAIP-10 account this binding accepts.
    #[error("not a bindable account: {0}")]
    Account(String),
    /// The proof does not show control of the account.
    #[error("the control proof does not verify: {0}")]
    Proof(String),
    /// The account is bound already (here or to another hub address).
    #[error("the account is bound already")]
    Taken,
    /// The hub address holds its most bindings.
    #[error("a hub address binds at most {MAX_BINDINGS_PER_ACCOUNT} accounts")]
    Full,
    /// The account is not bound to the hub address.
    #[error("the account is not bound to this hub address")]
    Unknown,
}

/// The account in canonical CAIP-10 form: an EVM address in lowercase hex, on
/// a chain id in its one decimal spelling. A second spelling would be a second
/// key, and one account could then bind to two hub addresses.
///
/// # Errors
///
/// [`BindingError::Account`] for an account outside `eip155` and `solana`,
/// or an address of the wrong length.
pub fn canonical_account(account: &str) -> Result<AccountId, BindingError> {
    let bad = || BindingError::Account(account.to_string());
    let parsed = AccountId::parse(account).map_err(|_| bad())?;
    let bytes = parsed.address_bytes().map_err(|_| bad())?;
    match (parsed.chain.namespace.as_str(), bytes.len()) {
        ("eip155", 20) if evm_chain_id(&parsed.chain.reference).is_some() => Ok(AccountId {
            chain: parsed.chain,
            address: format!("0x{}", hex::encode(bytes)),
        }),
        ("solana", 32) => Ok(parsed),
        _ => Err(bad()),
    }
}

/// The statement the remote key signs.
#[must_use]
pub fn binding_statement(hub: &AccountId, account: &AccountId, nonce: u64) -> String {
    format!("Budlum account binding\nhub: {hub}\naccount: {account}\nnonce: {nonce}")
}

/// The EIP-191 digest of `statement`.
fn eip191_digest(statement: &str) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(b"\x19Ethereum Signed Message:\n");
    hasher.update(statement.len().to_string().as_bytes());
    hasher.update(statement.as_bytes());
    hasher.finalize().into()
}

/// Check that `proof` is the account's own signature over `statement`.
///
/// # Errors
///
/// [`BindingError::Proof`] when it is not, or names another account kind.
pub fn verify_control(
    account: &AccountId,
    statement: &str,
    proof: &ControlProof,
) -> Result<(), BindingError> {
    let address = account
        .address_bytes()
        .map_err(|e| BindingError::Account(e.to_string()))?;
    match (account.chain.namespace.as_str(), proof) {
        ("eip155", ControlProof::Eip191 { signature }) => {
            let (rs, v) = signature
                .split_first_chunk::<64>()
                .filter(|(_, rest)| rest.len() == 1)
                .and_then(|(rs, rest)| rest.first().map(|v| (rs, *v)))
                .ok_or_else(|| BindingError::Proof("an EIP-191 signature is 65 bytes".into()))?;
            let recovery =
                k256::ecdsa::RecoveryId::from_byte(if v >= 27 { v.wrapping_sub(27) } else { v })
                    .ok_or_else(|| BindingError::Proof("bad recovery byte".into()))?;
            let signature = k256::ecdsa::Signature::from_slice(rs)
                .map_err(|e| BindingError::Proof(e.to_string()))?;
            let key = k256::ecdsa::VerifyingKey::recover_from_prehash(
                &eip191_digest(statement),
                &signature,
                recovery,
            )
            .map_err(|e| BindingError::Proof(e.to_string()))?;
            let point = key.to_sec1_point(false);
            let public = point
                .as_bytes()
                .get(1..)
                .ok_or_else(|| BindingError::Proof("empty public key".into()))?;
            let hashed: [u8; 32] = Keccak256::digest(public).into();
            if hashed.get(12..) != Some(address.as_slice()) {
                return Err(BindingError::Proof("signed by another EVM account".into()));
            }
            Ok(())
        }
        ("solana", ControlProof::Ed25519 { signature }) => {
            let key: [u8; 32] = address
                .as_slice()
                .try_into()
                .map_err(|_| BindingError::Account("a Solana key is 32 bytes".into()))?;
            let signature: [u8; 64] = signature
                .as_slice()
                .try_into()
                .map_err(|_| BindingError::Proof("an Ed25519 signature is 64 bytes".into()))?;
            let key = ed25519_dalek::VerifyingKey::from_bytes(&key)
                .map_err(|e| BindingError::Proof(e.to_string()))?;
            key.verify_strict(
                statement.as_bytes(),
                &ed25519_dalek::Signature::from_bytes(&signature),
            )
            .map_err(|e| BindingError::Proof(e.to_string()))
        }
        (namespace, _) => Err(BindingError::Proof(format!(
            "this proof does not speak for a {namespace} account"
        ))),
    }
}

/// Every hub address's bound accounts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountBindings {
    bindings: BTreeMap<Address, Vec<AccountBinding>>,
    /// The bound account to its hub address.
    owners: BTreeMap<String, Address>,
    /// The next statement number of each hub address.
    nonces: BTreeMap<Address, u64>,
}

impl AccountBindings {
    /// Whether nothing was ever bound.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty() && self.nonces.is_empty()
    }

    /// The accounts bound to `hub`.
    #[must_use]
    pub(crate) fn accounts_of(&self, hub: &Address) -> &[AccountBinding] {
        self.bindings.get(hub).map_or(&[], Vec::as_slice)
    }

    /// The hub address an account is bound to.
    #[must_use]
    pub fn owner_of(&self, account: &str) -> Option<Address> {
        canonical_account(account)
            .ok()
            .and_then(|a| self.owners.get(&a.to_string()).copied())
    }

    /// The number the next binding statement of `hub` carries.
    #[must_use]
    pub(crate) fn nonce_of(&self, hub: &Address) -> u64 {
        self.nonces.get(hub).copied().unwrap_or(0)
    }

    /// Bind `account` to `hub` with the remote key's `proof` over the
    /// statement at the current number, which then moves on.
    ///
    /// # Errors
    ///
    /// A bad account or proof, an account bound already, or a full list.
    pub fn bind(
        &mut self,
        hub: Address,
        hub_account: &AccountId,
        account: &str,
        remote_account: Option<&str>,
        proof: &ControlProof,
        epoch: u64,
    ) -> Result<(), BindingError> {
        let account = canonical_account(account)?;
        let remote_account = remote_account
            .map(|r| canonical_account(r).map(|a| a.to_string()))
            .transpose()?;
        let key = account.to_string();
        if self.owners.contains_key(&key) {
            return Err(BindingError::Taken);
        }
        if self.accounts_of(&hub).len() >= MAX_BINDINGS_PER_ACCOUNT {
            return Err(BindingError::Full);
        }
        let nonce = self.nonce_of(&hub);
        verify_control(
            &account,
            &binding_statement(hub_account, &account, nonce),
            proof,
        )?;
        self.nonces.insert(hub, nonce.saturating_add(1));
        self.owners.insert(key.clone(), hub);
        self.bindings.entry(hub).or_default().push(AccountBinding {
            account: key,
            remote_account,
            bound_at: epoch,
        });
        Ok(())
    }

    /// Revoke the binding of `account` to `hub`.
    ///
    /// # Errors
    ///
    /// [`BindingError::Unknown`] when it is not bound to `hub`.
    pub fn unbind(&mut self, hub: &Address, account: &str) -> Result<(), BindingError> {
        let key = canonical_account(account)?.to_string();
        if self.owners.get(&key) != Some(hub) {
            return Err(BindingError::Unknown);
        }
        self.owners.remove(&key);
        if let Some(list) = self.bindings.get_mut(hub) {
            list.retain(|b| b.account != key);
            if list.is_empty() {
                self.bindings.remove(hub);
            }
        }
        Ok(())
    }

    /// The bindings' commitment.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        let mut acc = hash_fields_bytes(&[b"BDLM_ACCOUNT_BINDINGS_V1"]);
        for (hub, list) in &self.bindings {
            for b in list {
                let remote = b.remote_account.as_deref().unwrap_or("");
                acc = hash_fields_bytes(&[
                    &acc,
                    hub.as_bytes(),
                    b.account.as_bytes(),
                    remote.as_bytes(),
                    &b.bound_at.to_le_bytes(),
                ]);
            }
        }
        for (hub, nonce) in &self.nonces {
            acc = hash_fields_bytes(&[&acc, b"nonce", hub.as_bytes(), &nonce.to_le_bytes()]);
        }
        acc
    }
}

/// The bindings of `hub` as a wallet reads them before it binds another
/// account: the hub account and the number the next statement carries, so the
/// remote key signs exactly what the door checks ([`binding_statement`]).
#[must_use]
pub fn bindings_json(
    bindings: &AccountBindings,
    chain_id: u64,
    hub: &Address,
) -> serde_json::Value {
    serde_json::json!({
        "hubAccount": AccountId::hub(chain_id, hub).to_string(),
        "nextNonce": bindings.nonce_of(hub),
        "accounts": accounts_json(bindings, chain_id, hub),
    })
}

/// The accounts `hub` answers for: the hub account itself, then each bound
/// account, in CAIP-10 and ERC-7930 forms.
#[must_use]
pub(crate) fn accounts_json(
    bindings: &AccountBindings,
    chain_id: u64,
    hub: &Address,
) -> serde_json::Value {
    let row = |account: &AccountId, remote: Option<&str>| {
        serde_json::json!({
            "caip10": account.to_string(),
            "erc7930": to_erc7930(account).ok().map(|b| format!("0x{}", hex::encode(b))),
            "remoteAccount": remote,
        })
    };
    let mut rows = vec![row(&AccountId::hub(chain_id, hub), None)];
    for b in bindings.accounts_of(hub) {
        if let Ok(account) = AccountId::parse(&b.account) {
            rows.push(row(&account, b.remote_account.as_deref()));
        }
    }
    serde_json::Value::Array(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: u64 = 45_261;

    fn evm_key() -> (k256::ecdsa::SigningKey, String) {
        let key = k256::ecdsa::SigningKey::from_slice(&[0x42; 32]).unwrap();
        let point = key.verifying_key().to_sec1_point(false);
        let hashed: [u8; 32] = Keccak256::digest(&point.as_bytes()[1..]).into();
        let address = format!("eip155:1:0x{}", hex::encode(&hashed[12..]));
        (key, address)
    }

    fn eip191_sign(key: &k256::ecdsa::SigningKey, statement: &str) -> ControlProof {
        let (signature, recovery) = key.sign_prehash_recoverable(&eip191_digest(statement));
        let mut bytes = signature.to_bytes().to_vec();
        bytes.push(recovery.to_byte() + 27);
        ControlProof::Eip191 { signature: bytes }
    }

    #[test]
    fn an_evm_account_binds_resolves_and_is_revoked() {
        let hub = Address::from([1u8; 32]);
        let hub_account = AccountId::hub(CHAIN, &hub);
        let (key, account) = evm_key();
        let mut bindings = AccountBindings::default();
        let parsed = canonical_account(&account).unwrap();
        let proof = eip191_sign(&key, &binding_statement(&hub_account, &parsed, 0));
        bindings
            .bind(hub, &hub_account, &account, None, &proof, 3)
            .unwrap();
        assert_eq!(bindings.owner_of(&account), Some(hub));
        assert_eq!(bindings.nonce_of(&hub), 1);
        // The hub address and the bound account both answer.
        let rows = accounts_json(&bindings, CHAIN, &hub);
        assert_eq!(rows.as_array().unwrap().len(), 2);
        assert_eq!(rows[1]["caip10"], account);
        assert!(rows[1]["erc7930"].is_string());
        // The same statement cannot bind again, here or elsewhere.
        assert_eq!(
            bindings.bind(hub, &hub_account, &account, None, &proof, 4),
            Err(BindingError::Taken)
        );
        bindings.unbind(&hub, &account).unwrap();
        assert_eq!(bindings.owner_of(&account), None);
        // After the revocation the old statement is spent: the number moved.
        assert!(matches!(
            bindings.bind(hub, &hub_account, &account, None, &proof, 5),
            Err(BindingError::Proof(_))
        ));
        assert_eq!(bindings.unbind(&hub, &account), Err(BindingError::Unknown));
    }

    /// `eip155:01` is no second name of `eip155:1`: the account would bind to
    /// two hub addresses at once.
    #[test]
    fn a_chain_id_has_one_spelling() {
        let address = "0x".to_string() + &"ab".repeat(20);
        assert!(canonical_account(&format!("eip155:1:{address}")).is_ok());
        for reference in ["01", "001", "one", "18446744073709551616"] {
            assert!(
                canonical_account(&format!("eip155:{reference}:{address}")).is_err(),
                "{reference}"
            );
        }
    }

    #[test]
    fn a_signature_by_another_key_binds_nothing() {
        let hub = Address::from([2u8; 32]);
        let hub_account = AccountId::hub(CHAIN, &hub);
        let (_, account) = evm_key();
        let other = k256::ecdsa::SigningKey::from_slice(&[0x43; 32]).unwrap();
        let parsed = canonical_account(&account).unwrap();
        let proof = eip191_sign(&other, &binding_statement(&hub_account, &parsed, 0));
        let mut bindings = AccountBindings::default();
        assert!(matches!(
            bindings.bind(hub, &hub_account, &account, None, &proof, 1),
            Err(BindingError::Proof(_))
        ));
        assert!(bindings.is_empty());
    }

    #[test]
    fn a_solana_key_binds_with_its_own_signature() {
        use ed25519_dalek::Signer;
        let hub = Address::from([3u8; 32]);
        let hub_account = AccountId::hub(CHAIN, &hub);
        let key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let address = bs58_encode(key.verifying_key().as_bytes());
        let account = format!("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp:{address}");
        let parsed = canonical_account(&account).unwrap();
        let statement = binding_statement(&hub_account, &parsed, 0);
        let proof = ControlProof::Ed25519 {
            signature: key.sign(statement.as_bytes()).to_bytes().to_vec(),
        };
        let mut bindings = AccountBindings::default();
        bindings
            .bind(hub, &hub_account, &account, None, &proof, 1)
            .unwrap();
        assert_eq!(bindings.accounts_of(&hub).len(), 1);
    }

    fn bs58_encode(bytes: &[u8]) -> String {
        const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        let mut digits: Vec<u8> = vec![0];
        for byte in bytes {
            let mut carry = u32::from(*byte);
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
        let zeros = bytes.iter().take_while(|b| **b == 0).count();
        let mut out = "1".repeat(zeros);
        out.extend(
            digits
                .iter()
                .rev()
                .skip_while(|d| **d == 0)
                .map(|d| ALPHABET[usize::from(*d)] as char),
        );
        out
    }
}
