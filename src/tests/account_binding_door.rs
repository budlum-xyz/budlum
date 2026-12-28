//! Account binding through the identity door: an EVM account binds to a hub
//! address on a hub that is not the `PoA` domain, the hub address then
//! answers for two accounts, and the owner revokes the binding.

use sha3::{Digest, Keccak256};

use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
use crate::execution::executor::Executor;
use crate::registry::account_binding::{
    accounts_json, binding_statement, canonical_account, ControlProof,
};
use crate::registry::IdentityTx;
use crate::unification::interop::AccountId;

fn identity_tx(from: Address, nonce: u64, inner: IdentityTx) -> Transaction {
    Transaction::new_with_chain_id(
        from,
        Address::zero(),
        0,
        1,
        nonce,
        Vec::new(),
        DEFAULT_CHAIN_ID,
        TransactionType::Identity(inner),
    )
}

fn apply(state: &mut AccountState, t: &Transaction) -> Result<(), String> {
    Executor::apply_transaction_checked(state, t).map_err(|e| e.to_string())
}

fn eip191(key: &k256::ecdsa::SigningKey, statement: &str) -> ControlProof {
    let mut hasher = Keccak256::new();
    hasher.update(b"\x19Ethereum Signed Message:\n");
    hasher.update(statement.len().to_string().as_bytes());
    hasher.update(statement.as_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    let (signature, recovery) = key.sign_prehash_recoverable(&digest);
    let mut bytes = signature.to_bytes().to_vec();
    bytes.push(recovery.to_byte() + 27);
    ControlProof::Eip191 { signature: bytes }
}

/// The account of the EVM key `seed`, and its binding to `user` at the
/// statement number `number`.
pub(super) fn signed_binding(user: &Address, seed: u8, number: u64) -> (String, IdentityTx) {
    let hub = AccountId::hub(DEFAULT_CHAIN_ID, user);
    let key = k256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
    let point = key.verifying_key().to_sec1_point(false);
    let hashed: [u8; 32] = Keccak256::digest(&point.as_bytes()[1..]).into();
    let account = format!("eip155:8453:0x{}", hex::encode(&hashed[12..]));
    let parsed = canonical_account(&account).unwrap();
    let proof = eip191(&key, &binding_statement(&hub, &parsed, number));
    let inner = IdentityTx::BindAccount {
        account: account.clone(),
        remote_account: None,
        proof,
    };
    (account, inner)
}

/// A binding proves the remote side with a classical signature and stays
/// taken: from Restrict on, a new one is refused, and an old one may still be
/// revoked.
#[test]
fn the_quantum_alarm_takes_no_new_binding() {
    use crate::security::quantum_canary::{CanaryClaim, CanaryId};
    let user = Address::from([5u8; 32]);
    let bind = |seed: u8, number: u64, nonce: u64| {
        let (account, inner) = signed_binding(&user, seed, number);
        (account, identity_tx(user, nonce, inner))
    };
    let mut state = AccountState::new();
    state.add_balance(&user, 1_000);
    let (first, tx) = bind(0x77, 0, 0);
    apply(&mut state, &tx).unwrap();
    let claim = CanaryClaim {
        commit_height: 1,
        claimer: Address([1; 32]),
        accepted_height: 2,
    };
    state
        .settlement
        .quantum
        .force_solved(CanaryId::Ecc224, claim);
    let (_, tx) = bind(0x78, 1, 1);
    let refusal = apply(&mut state.clone(), &tx).expect_err("no new binding");
    assert!(refusal.contains("quantum alarm"), "{refusal}");
    let revoke = IdentityTx::UnbindAccount { account: first };
    apply(&mut state, &identity_tx(user, 1, revoke)).unwrap();
}

#[test]
fn an_evm_account_binds_answers_and_is_revoked_through_the_door() {
    let user = Address::from([5u8; 32]);
    let mut state = AccountState::new();
    assert_eq!(
        state.execution_domain,
        crate::domain::ConsensusKind::PoS,
        "the hub is not the PoA domain"
    );
    state.add_balance(&user, 1_000);
    let key = k256::ecdsa::SigningKey::from_slice(&[0x77; 32]).unwrap();
    let point = key.verifying_key().to_sec1_point(false);
    let hashed: [u8; 32] = Keccak256::digest(&point.as_bytes()[1..]).into();
    let account = format!("eip155:8453:0x{}", hex::encode(&hashed[12..]));
    let parsed = canonical_account(&account).unwrap();
    let hub = AccountId::hub(DEFAULT_CHAIN_ID, &user);
    let empty_root = state.identity.root();

    // A statement for the wrong number binds nothing.
    let stale = eip191(&key, &binding_statement(&hub, &parsed, 7));
    assert!(apply(
        &mut state,
        &identity_tx(
            user,
            0,
            IdentityTx::BindAccount {
                account: account.clone(),
                remote_account: None,
                proof: stale,
            }
        )
    )
    .is_err());

    let proof = eip191(&key, &binding_statement(&hub, &parsed, 0));
    apply(
        &mut state,
        &identity_tx(
            user,
            0,
            IdentityTx::BindAccount {
                account: account.clone(),
                remote_account: None,
                proof,
            },
        ),
    )
    .unwrap();
    let bindings = state.identity.account_bindings();
    assert_eq!(bindings.owner_of(&account), Some(user));
    assert_ne!(
        state.identity.root(),
        empty_root,
        "the binding is committed"
    );
    let accounts = accounts_json(bindings, DEFAULT_CHAIN_ID, &user);
    let rows = accounts.as_array().unwrap();
    assert_eq!(rows.len(), 2, "the hub address and the EVM account");
    assert_eq!(rows[0]["caip10"], hub.to_string());
    assert_eq!(rows[1]["caip10"], account);

    // Only the owner revokes.
    let stranger = Address::from([6u8; 32]);
    state.add_balance(&stranger, 1_000);
    assert!(apply(
        &mut state,
        &identity_tx(
            stranger,
            0,
            IdentityTx::UnbindAccount {
                account: account.clone()
            }
        )
    )
    .is_err());
    apply(
        &mut state,
        &identity_tx(
            user,
            1,
            IdentityTx::UnbindAccount {
                account: account.clone(),
            },
        ),
    )
    .unwrap();
    assert_eq!(state.identity.account_bindings().owner_of(&account), None);
    assert_eq!(
        accounts_json(state.identity.account_bindings(), DEFAULT_CHAIN_ID, &user)
            .as_array()
            .unwrap()
            .len(),
        1
    );
}
