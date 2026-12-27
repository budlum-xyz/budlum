//! The client's side of B.U.D., with the transactions it signs. The coding,
//! share cutting, sealing and viewing are `crates/bud-core/src/client.rs`,
//! re-exported here.

pub use bud_core::client::*;

use super::grants::{compute_grant_tag, GrantRow};
use super::registry::NftId;
use super::tx::BudTx;
use super::wallet_data::DataRoot;

/// Build a grant: the 112-byte row and the `IssueViewGrant` transaction
/// that carries its capsule ([`grant_row`]).
///
/// # Errors
///
/// [`ClientError::Grant`] if sealing the capsule or checking the row fails.
pub fn grant(
    root: &DataRoot,
    req: &GrantRequest<'_>,
    current_epoch: u64,
) -> Result<(GrantRow, BudTx), ClientError> {
    let (row, capsule) = grant_row(root, req, current_epoch)?;
    Ok((
        row,
        BudTx::IssueViewGrant {
            nft: req.nft,
            grant_nonce: req.grant_nonce,
            row,
            capsule,
        },
    ))
}

/// The transaction revoking the grant `(nft, grant_nonce)`: it reveals the
/// secret the row's lock commits to.
#[must_use]
pub fn revoke(root: &DataRoot, nft: &NftId, grant_nonce: &[u8; 32]) -> BudTx {
    BudTx::RevokeViewGrant {
        grant_tag: compute_grant_tag(nft, grant_nonce),
        revoke_secret: root.revoke_secret(nft, grant_nonce),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bud::grants::GrantPolicy;

    #[test]
    fn a_grant_row_and_its_revocation_derive_from_the_data_root() {
        let root = DataRoot::from_seed(&[3u8; 32]);
        let receiver = crate::crypto::hpke::HpkeKeyPair::from_seed(&[4u8; 32]).unwrap();
        let key = root.content_key(0, 7);
        let req = GrantRequest {
            nft: [9u8; 32],
            grant_nonce: [8u8; 32],
            object: [6u8; 32],
            content_key: &key,
            receive_public: receiver.public_key(),
            policy: GrantPolicy::default(),
            expires_at_epoch: 50,
        };
        let (row, tx) = grant(&root, &req, 10).unwrap();
        assert_eq!(row.grant_tag, compute_grant_tag(&[9u8; 32], &[8u8; 32]));
        assert!(matches!(tx, BudTx::IssueViewGrant { .. }));
        match revoke(&root, &[9u8; 32], &[8u8; 32]) {
            BudTx::RevokeViewGrant {
                grant_tag,
                revoke_secret,
            } => {
                assert_eq!(grant_tag, row.grant_tag);
                assert_eq!(
                    row.revoke_lock,
                    crate::bud::grants::revoke_lock(&grant_tag, &revoke_secret)
                );
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
