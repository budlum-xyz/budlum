//! Who signs a transaction a client door sends, and the one way it leaves.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use budlum_core::core::address::Address;
use budlum_core::core::transaction::TransactionType;
use budlum_core::crypto::primitives::{KeyPair, ValidatorKeys};
use budlum_core::domain::quorum_keys::QuorumKeys;

use super::{
    check_key_file_mode, open_wallet_file, parse_positive_fee, rpc_call, send_signed_with,
    send_v5_hash, v5_template, WalletKey,
};

/// How long `--wait` waits for a block to take the transaction.
const INCLUSION_WAIT: Duration = Duration::from_secs(120);

/// Who signs a transaction a client door sends: a wallet, a lane A validator
/// key set (`bud validator init`), or an authority of a `PoA` domain.
/// Governance takes the validator's own account; a work-lane member votes from
/// its wallet; an authority applies for its own membership.
#[derive(clap::Args, Clone, Debug)]
pub(super) struct DoorSigner {
    /// The validator key set `bud validator init` wrote.
    #[arg(
        long,
        conflicts_with_all = ["key_file", "quorum_keys"],
        required_unless_present_any = ["key_file", "quorum_keys"]
    )]
    pub(super) validator_key_file: Option<PathBuf>,
    /// A wallet key file (`bud wallet create` or `import`).
    #[arg(long, conflicts_with = "quorum_keys")]
    pub(super) key_file: Option<PathBuf>,
    /// A file holding the wallet password; else `BUD_WALLET_PASSWORD`.
    #[arg(long, requires = "key_file")]
    pub(super) password_file: Option<PathBuf>,
    /// The key file of a `PoA` domain's authorities (`bud domain quorum-init`):
    /// the transaction comes from the authority's own address. Mainnet takes
    /// wallet accounts only.
    #[arg(long)]
    pub(super) quorum_keys: Option<PathBuf>,
    /// Which authority of `--quorum-keys` signs, counted from 0; needed when
    /// the file holds more than one.
    #[arg(long, requires = "quorum_keys")]
    pub(super) authority: Option<usize>,
    /// Fee (base units; defaults to the network's quote via `bud_estimateGas`,
    /// which carries the escalating price of a governance proposal).
    #[arg(long, value_parser = parse_positive_fee)]
    pub(super) fee: Option<u64>,
    /// Return once the transaction is in a block, and fail when it does not
    /// get there: a node takes a transaction before the chain has judged it.
    #[arg(long)]
    pub(super) wait: bool,
}

enum DoorKey {
    /// A validator's or an authority's Ed25519 key.
    Pair(Box<KeyPair>),
    Wallet(Box<WalletKey>),
}

/// A [`DoorSigner`] with its key file open.
pub(super) struct OpenDoor {
    key: DoorKey,
    fee: Option<u64>,
    wait: bool,
}

impl DoorSigner {
    /// Open the key file this signer names.
    pub(super) fn open(&self) -> Result<OpenDoor, String> {
        let key = if let Some(path) = &self.validator_key_file {
            check_key_file_mode(path)?;
            let keys = ValidatorKeys::load(path)
                .map_err(|e| format!("cannot load {}: {e}", path.display()))?;
            DoorKey::Pair(Box::new(keys.sig_key))
        } else if let Some(path) = &self.quorum_keys {
            DoorKey::Pair(Box::new(authority_key(path, self.authority)?))
        } else {
            let path = self
                .key_file
                .as_deref()
                .ok_or("name a signer: --key-file, --validator-key-file or --quorum-keys")?;
            DoorKey::Wallet(Box::new(open_wallet_file(
                path,
                self.password_file.as_deref(),
            )?))
        };
        Ok(OpenDoor {
            key,
            fee: self.fee,
            wait: self.wait,
        })
    }
}

/// The account key of authority `index` in the key file at `path`.
fn authority_key(path: &Path, index: Option<usize>) -> Result<KeyPair, String> {
    let keys = QuorumKeys::load(path)?;
    match (index, keys.authorities.len()) {
        (_, 0) => Err(format!("{} holds no authority key", path.display())),
        (None, 1) => keys.authority_account(0),
        (None, count) => Err(format!(
            "{} holds {count} authorities: name one with --authority",
            path.display()
        )),
        (Some(index), _) => keys.authority_account(index),
    }
}

impl OpenDoor {
    /// The account the transactions come from.
    pub(super) fn address(&self) -> Address {
        match &self.key {
            DoorKey::Pair(pair) => Address::from(pair.public_key_bytes()),
            DoorKey::Wallet(key) => key.address(),
        }
    }

    /// The wallet this door signs with; a consent and an approval need its
    /// account policy.
    pub(super) fn wallet(&self) -> Result<&WalletKey, String> {
        match &self.key {
            DoorKey::Wallet(key) => Ok(key),
            DoorKey::Pair(_) => Err("this statement is signed with a wallet: --key-file".into()),
        }
    }

    /// Sign `tx_type` and send it. Returns the transaction hash.
    pub(super) fn send(&self, rpc_url: &str, tx_type: TransactionType) -> Result<String, String> {
        self.send_to(rpc_url, tx_type, Address::zero(), 0, Vec::new())
    }

    /// As [`Self::send`], with a recipient, an amount and a payload.
    pub(super) fn send_to(
        &self,
        rpc_url: &str,
        tx_type: TransactionType,
        to: Address,
        amount: u64,
        data: Vec<u8>,
    ) -> Result<String, String> {
        let hash = self.hand_in(rpc_url, tx_type, to, amount, data)?;
        if self.wait {
            wait_for_receipt(rpc_url, &hash)?;
        }
        Ok(hash)
    }

    /// As [`Self::send`], and wait for the block with or without `--wait`:
    /// what comes next needs this write on the chain.
    pub(super) fn send_landed(
        &self,
        rpc_url: &str,
        tx_type: TransactionType,
    ) -> Result<(), String> {
        let hash = self.hand_in(rpc_url, tx_type, Address::zero(), 0, Vec::new())?;
        wait_for_receipt(rpc_url, &hash)
    }

    fn hand_in(
        &self,
        rpc_url: &str,
        tx_type: TransactionType,
        to: Address,
        amount: u64,
        data: Vec<u8>,
    ) -> Result<String, String> {
        match &self.key {
            DoorKey::Pair(pair) => {
                let sent = send_signed_with(rpc_url, pair, to, amount, self.fee, data, tx_type)?;
                println!("sent: {sent}");
                Ok(sent)
            }
            DoorKey::Wallet(key) => {
                let mut tx = v5_template(tx_type, amount, self.fee);
                tx.to = to;
                tx.data = data;
                send_v5_hash(rpc_url, key, tx, None)
            }
        }
    }

    /// Whether the chain holds no account policy of this wallet yet. Brings
    /// the key file up to the leaves the chain has seen first.
    pub(super) fn is_unopened(&self, rpc_url: &str) -> Result<bool, String> {
        let policy = rpc_call(
            rpc_url,
            "bud_getAuthPolicy",
            serde_json::json!([format!("0x{}", self.address().to_hex())]),
        )?;
        self.wallet()?
            .catch_up(&budlum_core::wallet::handover::ListedDevices::from_json(
                &policy,
            )?)?;
        Ok(policy.is_null())
    }
}

/// Wait until transaction `hash` is in a block.
///
/// Bounded: a chain that never includes it has refused it, and that is a
/// failure to report, not a wait to extend.
pub(super) fn wait_for_receipt(rpc_url: &str, hash: &str) -> Result<(), String> {
    let deadline = Instant::now() + INCLUSION_WAIT;
    loop {
        let receipt = rpc_call(
            rpc_url,
            "bud_getTransactionReceipt",
            serde_json::json!([hash]),
        )?;
        if !receipt.is_null() {
            println!(
                "in block: {}",
                receipt
                    .get("blockNumber")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("?")
            );
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err(format!(
                "transaction {hash} is not in a block after {} s: the chain refused it or is \
                 slow (`bud_txPrecheck` names the reason)",
                INCLUSION_WAIT.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use budlum_core::domain::quorum_keys::generate_poa;

    /// An authority signs from the address its domain lists for it, and a
    /// file with several authorities does not pick one by itself.
    #[test]
    fn an_authority_signs_from_the_address_its_domain_lists() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("authorities.json");
        let (keys, _) = generate_poa(3, 45_261).expect("generates");
        keys.write_new(&path, None).expect("writes");
        let signer = |authority| DoorSigner {
            validator_key_file: None,
            key_file: None,
            password_file: None,
            quorum_keys: Some(path.clone()),
            authority,
            fee: None,
            wait: false,
        };
        let listed: Vec<Address> = keys
            .authority_keypairs()
            .expect("pairs")
            .iter()
            .map(|pair| Address::from(pair.public_key().ed))
            .collect();
        for (index, address) in listed.iter().enumerate() {
            let door = signer(Some(index)).open().expect("opens");
            assert_eq!(door.address(), *address);
            assert!(door.wallet().is_err());
        }
        let several = signer(None).open().err().expect("three authorities");
        assert!(several.contains("--authority"), "{several}");
        assert!(signer(Some(3)).open().is_err());
    }
}
