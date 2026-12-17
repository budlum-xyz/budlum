//! B.U.D. CLI helpers the `bud conformance` probe runs (`src/bin/bud.rs`):
//! account aliases, the legacy faucet proof of work and the default fee rule.

use serde::{Deserialize, Serialize};

use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;

/// Domain tag deriving deterministic cross-environment account aliases (`bud alias show`).
const DOMAIN_CLI_ALIAS: &[u8] = b"BDLM_BUD_CLI_ALIAS_V1";

/// Legacy B.U.D. CLI `PoW` test domain; NOT the testnet faucet's wire algorithm.
/// The testnet service uses SHA-256 over `budlum-faucet-v1`, chain ID,
/// challenge, recipient and nonce (see `src/bin/budlum-faucet.rs`).
const DOMAIN_CLI_FAUCET_POW: &[u8] = b"BDLM_BUD_CLI_FAUCET_POW_V1";

/// Errors returned by B.U.D. CLI command handlers.
///
/// Convenience: `src/bin/bud.rs` prints it when the conformance probe fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliBudError {
    /// `--signing-chain-id` was missing or zero.
    MissingSigningChainId,
    /// Network `base_fee` was zero or unavailable.
    UnavailableNetworkBaseFee,
    /// Proof-of-work search exhausted `max_attempts` without meeting `difficulty_bits`.
    PowExhausted,
}

impl std::fmt::Display for CliBudError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingSigningChainId => {
                f.write_str("`--signing-chain-id` must be explicitly set and non-zero")
            }
            Self::UnavailableNetworkBaseFee => {
                f.write_str("network base_fee must be queried and non-zero when --fee is omitted")
            }
            Self::PowExhausted => f.write_str("faucet PoW search exhausted max_attempts"),
        }
    }
}

impl std::error::Error for CliBudError {}

/// Resolve the transaction fee for a CLI invocation.
/// The `bud conformance` probe in `src/bin/bud.rs` runs it.
///
/// Requires a non-zero `signing_chain_id`, uses `explicit_fee` when provided,
/// and otherwise reads `network_base_fee` from the connected node.
///
/// # Errors
///
/// Returns [`CliBudError`] if `signing_chain_id == 0` or the fee is zero.
pub const fn resolve_cli_fee_default(
    signing_chain_id: u64,
    explicit_fee: Option<u64>,
    network_base_fee: Option<u64>,
) -> Result<u64, CliBudError> {
    if signing_chain_id == 0 {
        return Err(CliBudError::MissingSigningChainId);
    }
    match explicit_fee {
        Some(f) if f > 0 => Ok(f),
        Some(_) => Err(CliBudError::UnavailableNetworkBaseFee),
        None => match network_base_fee {
            Some(base) if base > 0 => Ok(base),
            _ => Err(CliBudError::UnavailableNetworkBaseFee),
        },
    }
}

/// Cross-environment alias projection (`bud alias show <address>`).
///
/// Convenience: `src/bin/bud.rs` prints its fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountAliases {
    pub native: Address,
    pub evm_address: [u8; 20],
    pub wasm_address: [u8; 32],
    pub svm_address: [u8; 32],
    pub move_address: [u8; 32],
}

/// Compute deterministic per-environment aliases for a native `Address`.
/// The `bud conformance` probe in `src/bin/bud.rs` runs it.
#[must_use]
pub fn cli_alias_show(address: Address) -> AccountAliases {
    let derive = |env_label: &[u8]| -> [u8; 32] {
        hash_fields_bytes(&[DOMAIN_CLI_ALIAS, env_label, address.as_bytes()])
    };
    let evm_full = derive(b"evm");
    let mut evm_address = [0u8; 20];
    if let Some(tail) = evm_full.get(12..32) {
        evm_address.copy_from_slice(tail);
    }
    AccountAliases {
        native: address,
        evm_address,
        wasm_address: derive(b"wasm"),
        svm_address: derive(b"svm"),
        move_address: derive(b"move"),
    }
}

/// Count leading zero bits in a 32-byte digest.
fn leading_zero_bits(digest: &[u8; 32]) -> u32 {
    let mut total = 0u32;
    for &b in digest {
        if b == 0 {
            total = total.saturating_add(8);
        } else {
            total = total.saturating_add(b.leading_zeros());
            break;
        }
    }
    total
}

/// Solve the legacy B.U.D. CLI `PoW` test vector, not a production faucet
/// challenge. No `bud faucet request` command currently calls this function;
/// using it against the live faucet would generate an incompatible proof.
///
/// # Errors
///
/// Returns [`CliBudError::PowExhausted`] if no nonce in `0..max_attempts` meets
/// `difficulty_bits`.
pub fn solve_faucet_pow(
    address: &Address,
    challenge_seed: &[u8; 32],
    difficulty_bits: u32,
    max_attempts: u64,
) -> Result<(u64, [u8; 32]), CliBudError> {
    for nonce in 0..max_attempts {
        let digest = hash_fields_bytes(&[
            DOMAIN_CLI_FAUCET_POW,
            challenge_seed,
            address.as_bytes(),
            &nonce.to_le_bytes(),
        ]);
        if leading_zero_bits(&digest) >= difficulty_bits {
            return Ok((nonce, digest));
        }
    }
    Err(CliBudError::PowExhausted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_fee_default_reads_network_base_fee() {
        assert_eq!(
            resolve_cli_fee_default(0, Some(10), Some(5)),
            Err(CliBudError::MissingSigningChainId)
        );
        assert_eq!(
            resolve_cli_fee_default(45261, None, None),
            Err(CliBudError::UnavailableNetworkBaseFee)
        );
        assert_eq!(resolve_cli_fee_default(45261, None, Some(17)).unwrap(), 17);
        assert_eq!(
            resolve_cli_fee_default(45261, Some(25), Some(17)).unwrap(),
            25
        );
    }

    #[test]
    fn cli_alias_and_faucet_pow_work() {
        let addr = Address([0x77; 32]);
        let a1 = cli_alias_show(addr);
        let a2 = cli_alias_show(addr);
        assert_eq!(a1, a2);
        assert_ne!(a1.evm_address, [0u8; 20]);
        assert_ne!(a1.wasm_address, a1.svm_address);

        let (nonce, digest) = solve_faucet_pow(&addr, &[0xAB; 32], 8, 100_000).unwrap();
        assert!(leading_zero_bits(&digest) >= 8);
        let _ = nonce;
    }
}
