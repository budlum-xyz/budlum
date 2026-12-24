//! What `bud alias` shows: the address one Budlum account answers under in
//! each execution environment.

use serde::{Deserialize, Serialize};

use crate::core::address::Address;
use crate::execution::coordinator::alias::{
    derive_evm_alias, derive_move_alias, derive_svm_alias, derive_wasm_alias,
};

/// The aliases of one account, as the coordinator derives them.
///
/// Convenience: `src/bin/bud.rs` prints its fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountAliases {
    /// Native Budlum address.
    pub native: Address,
    /// 20-byte EVM address.
    pub evm_address: [u8; 20],
    /// Bech32 WASM address.
    pub wasm_address: String,
    /// 32-byte Solana address, off the ed25519 curve.
    pub svm_address: [u8; 32],
    /// 32-byte Move address.
    pub move_address: [u8; 32],
}

/// The aliases of `address`.
///
/// They are the coordinator's own derivations: money sent to any other
/// address reaches an account nobody holds a key for.
///
/// # Errors
///
/// No Solana alias off the curve exists for the address.
pub fn cli_alias_show(address: Address) -> Result<AccountAliases, String> {
    Ok(AccountAliases {
        native: address,
        evm_address: derive_evm_alias(&address),
        wasm_address: derive_wasm_alias(&address),
        svm_address: derive_svm_alias(&address)?.0,
        move_address: derive_move_alias(&address),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::coordinator::alias::derive_alias_bytes;
    use budlum_uel_abi::EeId;

    /// The command shows the address the chain pays, for every environment.
    #[test]
    fn the_shown_aliases_are_the_ones_the_chain_derives() {
        let addr = Address([0x77; 32]);
        let shown = cli_alias_show(addr).unwrap();
        assert_eq!(shown.native, addr);
        for (ee, bytes) in [
            (EeId::EVM, shown.evm_address.to_vec()),
            (EeId::WASM, shown.wasm_address.clone().into_bytes()),
            (EeId::SVM, shown.svm_address.to_vec()),
            (EeId::MOVE, shown.move_address.to_vec()),
        ] {
            assert_eq!(derive_alias_bytes(&addr, ee).unwrap(), bytes);
        }
    }
}
