use crate::core::address::Address;
#[cfg(test)]
fn test_addr_from_byte(byte: u8) -> crate::core::address::Address {
    let mut b = [0u8; 32];
    b[0] = byte;
    crate::core::address::Address::from(b)
}

use crate::core::governance::ProposalType;
use crate::crypto::primitives::{verify_signature, KeyPair};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use tracing::debug;

/// Devnet's chain id, and the value used wherever a chain id is implied
/// rather than configured.
///
/// Was 1337, which is Geth Testnet in the public `chainid.network` registry.
/// See `Network::chain_id` for why the three ids moved.
pub const DEFAULT_CHAIN_ID: u64 = 45262;
/// Version tags carried by transaction wire data. V4 (Ed25519) remains a
/// dev/test compatibility format and V10 is the account-policy form. Legacy V5
/// raw ML-DSA-87 and V6 standalone multisig tags remain identifiable but are
/// rejected by admission: ML-DSA-87 is permitted only inside `AuthPolicy`.
///
/// There is no downgrade between active forms: a V4 signature verifies only
/// against `from` read as an Ed25519 public key, while V10 is checked against
/// the sender's account policy in state.
pub const SIGNATURE_VERSION_V4: u32 = 4;
pub const SIGNATURE_VERSION_V5: u32 = 5;
/// The transaction form that carries multisig authorization.
///
/// V5 carries a single signature and `from` is the hash of the key that produced it. That
/// cannot express a spend by a multi-signature account: the account abstraction
/// layer's `MultisigPolicy` performed a real `t-of-n` check, but
/// no transaction could bring it an authorization, because the schema carried a single
/// signature. The rule existed in code with no path to apply it.
///
/// V6 opens that path: the signature field stays empty, `authorization` takes its place, and
/// `from` is the hash not of a single key but of the **owner set**. That way
/// which set spends is bound to the address itself; an attacker cannot spend
/// somebody else's address with their own owner set.
pub(crate) const SIGNATURE_VERSION_V6: u32 = 6;
/// The account policy form, `TxV10` (`crate::crypto::auth_policy`).
///
/// `signature` carries the policy witness (`FULL`, `SESSION`, `STAMPED`,
/// `ROOT` or `RECOVERY`); the keys it is checked against are the sender's
/// policy in state. `signer_public_key` is empty, except on the account's
/// first transaction, where it carries the opening keys that derive the
/// sender's Address V5. A witness is complete only against the state:
/// [`Transaction::verify_in`] checks its shape (and an opening transaction
/// in full), and `AccountState::validate_transaction_with_context` and the
/// executor check every leg against the policy
/// (`AuthPolicyRegistry::check_tx`).
pub const SIGNATURE_VERSION_V10: u32 = 10;
/// This constant is exposed for the tests in `src/network/proto_conversions.rs`.
///
/// Legacy V6 wire label. V6 is disabled because standalone ML-DSA-87
/// multisig is outside the approved AuthPolicy/account-policy role. The label
/// is retained only so old payloads can be identified and rejected; it is not
/// an active or migratable profile.
pub const ML_DSA_87_SCHEME_ID: &str = "ml-dsa-87-fips204-v1";

/// Wire-level owner/signature cap for V6 threshold authorizations.
pub(crate) const MAX_V6_THRESHOLD_OWNERS: usize = 16;

/// The address of a multisig account: the ML-DSA profile, owner set and threshold.
///
/// The address is derived from the set itself. The threshold has to enter the
/// derivation as well: `2-of-3` and `3-of-3` policies over the same three owners are two different
/// security statements, and if they shared an address the lower threshold would spend
/// the funds of the higher one.
#[must_use]
#[cfg(test)]
pub(crate) fn multisig_address(
    owners: &[[u8; crate::crypto::primitives::ML_DSA_87_PUBLIC_KEY_LEN]],
    threshold: usize,
) -> Address {
    let mut sorted: Vec<_> = owners.to_vec();
    sorted.sort_unstable();
    let mut hasher = Sha3_256::new();
    hasher.update(b"BDLM_TX_V6_MULTISIG_ADDRESS");
    // Commit the algorithm profile to the account identity as well as to the
    // signed transaction. A future V6 profile cannot alias this account by
    // reusing the same owner set and threshold.
    hasher.update((ML_DSA_87_SCHEME_ID.len() as u64).to_le_bytes());
    hasher.update(ML_DSA_87_SCHEME_ID.as_bytes());
    hasher.update((sorted.len() as u64).to_le_bytes());
    for owner in &sorted {
        hasher.update((owner.len() as u64).to_le_bytes());
        hasher.update(owner);
    }
    hasher.update((threshold as u64).to_le_bytes());
    let digest: [u8; 32] = hasher.finalize().into();
    Address::from(digest)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct GasSchedule {
    pub base_fee: u64,
    pub gas_per_byte: u64,
    pub gas_per_signature: u64,
    pub transfer_gas: u64,
    pub stake_gas: u64,
    pub vote_gas: u64,
    pub contract_call_gas: u64,
}

/// Stand-in bytes used when a transaction value cannot be serialized.
///
/// Cannot fire for these derived-`Serialize` owned types. A distinct
/// non-empty marker rather than a panic: these bytes feed hashes that every
/// node recomputes, so aborting would stop the set, while empty bytes would
/// let two different values hash alike.
const TX_SERIALIZE_FAILED: &[u8] = b"budlum/serialize-failed/transaction";

impl crate::core::chain_config::Network {
    #[must_use]
    pub const fn gas_schedule(&self) -> GasSchedule {
        match self {
            Self::Mainnet => GasSchedule {
                base_fee: 10,
                gas_per_byte: 2,
                gas_per_signature: 1_000,
                transfer_gas: 21_000,
                stake_gas: 45_000,
                vote_gas: 35_000,
                contract_call_gas: 50_000,
            },
            Self::Testnet => GasSchedule {
                base_fee: 1,
                gas_per_byte: 1,
                gas_per_signature: 500,
                transfer_gas: 21_000,
                stake_gas: 35_000,
                vote_gas: 25_000,
                contract_call_gas: 35_000,
            },
            Self::Devnet => GasSchedule {
                base_fee: 1,
                gas_per_byte: 1,
                gas_per_signature: 100,
                transfer_gas: 1_000,
                stake_gas: 2_000,
                vote_gas: 1_500,
                contract_call_gas: 5_000,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExternalChain {
    Ethereum,
    Solana,
    Bitcoin,
    Avalanche,
    Polygon,
    Arbitrum,
    Optimism,
    Custom(u32),
}

impl ExternalChain {
    /// Canonical domain id used by the consensus-owned external-root anchor
    /// Registry. These ids are part of the bridge wire contract and must not
    /// Be derived from an untrusted relayer payload.
    #[must_use]
    pub const fn domain_id(self) -> u32 {
        match self {
            Self::Ethereum => 1,
            Self::Solana => 2,
            Self::Bitcoin => 3,
            Self::Avalanche => 4,
            Self::Polygon => 5,
            Self::Arbitrum => 6,
            Self::Optimism => 7,
            Self::Custom(id) => id,
        }
    }

    /// The chain the id names, if it names one of the canonical chains.
    ///
    /// The inverse of [`Self::domain_id`] over the named variants. `Custom(id)`
    /// is deliberately not matched: every unclaimed id is a custom chain, and
    /// treating them all as canonical ids would make the set unbounded.
    #[must_use]
    pub const fn from_domain_id(id: u32) -> Option<Self> {
        match id {
            1 => Some(Self::Ethereum),
            2 => Some(Self::Solana),
            3 => Some(Self::Bitcoin),
            4 => Some(Self::Avalanche),
            5 => Some(Self::Polygon),
            6 => Some(Self::Arbitrum),
            7 => Some(Self::Optimism),
            _ => None,
        }
    }

    /// The chain's own identifier on its own network: the EIP-155 chain id where
    /// the chain has one, `101` for Solana, `0` for Bitcoin (whose identity is
    /// its genesis hash, not a numeric id).
    ///
    /// A consensus domain registered for one of these chains carries this value
    /// in `ConsensusDomain::domain_chain_id`, which is what lets the external
    /// root anchor tell "the domain of Ethereum" from "a domain that happened to
    /// pick id 1".
    #[must_use]
    pub const fn canonical_chain_id(self) -> u64 {
        match self {
            Self::Ethereum => 1,
            Self::Solana => 101,
            Self::Bitcoin => 0,
            Self::Avalanche => 43_114,
            Self::Polygon => 137,
            Self::Arbitrum => 42_161,
            Self::Optimism => 10,
            Self::Custom(id) => id as u64,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalTransaction {
    pub chain: ExternalChain,
    pub target_address: String,
    pub payload: Vec<u8>,
    pub external_nonce: u64,
}

/// Payload of [`TransactionType::BridgeBurn`].
///
/// The burn is the debit half of a bridge mint: it takes the minted units back
/// from the transfer's recipient and registers the burn message the far side
/// unlocks against. It moves value and writes `bridge_state`, both of which are
/// in the state root, so it is a transaction and not an RPC mutation - a node
/// that served the call and a node that did not must not disagree.
///
/// Every field is a claim the executor re-derives: the transfer row supplies
/// the amount and the burner, `bridge_state.burn_with_event` re-checks the
/// status and the expiry against the row it holds. The payload carries ids and
/// heights only, never an amount or an actor.
///
/// WIRING: `executor.rs` destructures one from every `BridgeBurn` it applies
/// and verifies the holder's authorization; `tests/bridge_lifecycle.rs` builds
/// and signs one from the holder's side, theft and re-pointed payout included.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BridgeBurnTx {
    /// The transfer being burned back out of this domain.
    pub message_id: crate::cross_domain::message::MessageId,
    /// The domain the burn happens on; must be the domain the transfer was
    /// minted on.
    pub domain: crate::domain::types::DomainId,
    pub domain_height: u64,
    pub event_index: u32,
    /// Height after which an unrelayed burn returns to `Minted`. Zero means no
    /// expiry.
    pub expiry_height: u64,
    /// The Ethereum destination the burner declares; committed in the burn
    /// payload hash.
    pub recipient_eth: [u8; 20],
    /// The holder's key. The burn destroys the minted units of the transfer's
    /// recipient and picks the address they leave to, so the payload has to
    /// carry the holder's own consent: the executor verifies it against the
    /// row's holder before anything moves. Without this, any funded account
    /// could burn somebody else's minted balance.
    ///
    /// Empty, together with `holder_signature`, when the holder sends the
    /// transaction itself: its transaction signature covers this whole
    /// payload and is the consent. That is the only way an account-policy
    /// holder can burn, since this key opens only an Ed25519-keyed address.
    pub holder_public_key: Vec<u8>,
    /// The holder's signature over `BridgeBurnTx::authorization_hash`.
    pub holder_signature: Vec<u8>,
}

/// Domain tag for the holder's burn authorization.
///
/// A separate tag from the transaction preimage: the holder authorizes *the
/// burn*, and the fee payer authorizes *the transaction*. One may be the other
/// (a holder submitting their own transaction signs both) and neither is
/// implied by the other.
const BRIDGE_BURN_AUTHORIZATION_TAG: &[u8] = b"BDLM_BRIDGE_BURN_AUTHORIZATION_V1";

impl BridgeBurnTx {
    /// What the holder signs: every effect the burn will have, bound to the
    /// chain it happens on.
    ///
    /// `holder_signature` itself is not in here (it is the result of signing
    /// this value), and neither is an amount: the amount comes from the
    /// transfer row, which the row's own id pins.
    #[must_use]
    pub(crate) fn authorization_hash(&self, chain_id: u64) -> [u8; 32] {
        crate::core::hash::hash_fields_bytes(&[
            BRIDGE_BURN_AUTHORIZATION_TAG,
            &chain_id.to_le_bytes(),
            &self.message_id,
            &self.domain.to_le_bytes(),
            &self.domain_height.to_le_bytes(),
            &self.event_index.to_le_bytes(),
            &self.expiry_height.to_le_bytes(),
            &self.recipient_eth,
        ])
    }

    /// Signs the authorization with the holder's Ed25519 account key.
    ///
    /// The V4 derivation makes the key bytes the address itself, so the
    /// authorization is self-identifying: the executor derives the address from
    /// [`BridgeBurnTx::holder_public_key`] and requires it to be the row's
    /// holder.
    ///
    /// WIRING: library - for a client that burns with a legacy Ed25519 key;
    /// exercised in `src/tests/bridge_lifecycle.rs`.
    pub fn sign_holder_authorization(
        &mut self,
        keypair: &crate::crypto::primitives::KeyPair,
        chain_id: u64,
    ) {
        self.holder_public_key = keypair.public_key_bytes().to_vec();
        self.holder_signature = keypair.sign(&self.authorization_hash(chain_id)).to_vec();
    }

    /// Verifies that `holder` authorized this exact burn.
    ///
    /// # Errors
    ///
    /// A missing authorization, a key that is not the holder, or a signature
    /// that does not open over the authorization hash.
    /// Convenience: kept for the CLI and stateless callers; chain execution calls
    /// [`Self::verify_holder_authorization_in`].
    #[cfg(test)]
    pub fn verify_holder_authorization(
        &self,
        holder: crate::core::address::Address,
        chain_id: u64,
    ) -> Result<(), String> {
        self.verify_holder_authorization_in(
            &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
            holder,
            chain_id,
        )
    }

    /// WIRING: wired into `Executor` bridge-burn verification so a quantum-alarm
    /// disable of classical or ML-DSA-87 schemes takes effect immediately.
    pub fn verify_holder_authorization_in(
        &self,
        scheme_registry: &crate::crypto::scheme::SchemeStatusRegistry,
        holder: crate::core::address::Address,
        chain_id: u64,
    ) -> Result<(), String> {
        if self.holder_public_key.is_empty() || self.holder_signature.is_empty() {
            return Err("a bridge burn carries no holder authorization".into());
        }
        if self.holder_public_key.len() == 32 {
            if !scheme_registry.scheme_verifies(crate::crypto::scheme::SchemeId::ED25519) {
                return Err("bridge burn holder scheme Ed25519 is disabled".to_string());
            }
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&self.holder_public_key);
            if crate::core::address::Address::from(pk) != holder {
                return Err(
                    "bridge burn authorization is not from the transfer's holder".to_string(),
                );
            }
            return crate::crypto::primitives::verify_signature(
                &self.authorization_hash(chain_id),
                &self.holder_signature,
                &self.holder_public_key,
            )
            .map_err(|e| format!("bridge burn holder signature does not verify: {e}"));
        }
        let addr = crate::crypto::primitives::wallet_address_from_ml_dsa_87_public_key(
            &self.holder_public_key,
        )
        .map_err(|e| format!("bridge burn holder key is invalid: {e}"))?;
        if addr != holder {
            return Err("bridge burn authorization is not from the transfer's holder".to_string());
        }
        crate::crypto::primitives::verify_ml_dsa_87_signature_in(
            scheme_registry,
            crate::crypto::ctx::BRIDGE_V1,
            &self.authorization_hash(chain_id),
            &self.holder_signature,
            &self.holder_public_key,
        )
        .map_err(|e| format!("bridge burn holder signature does not verify: {e}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayerExternalResult {
    pub chain: ExternalChain,
    pub tx_hash: String,
    pub success: bool,
    /// Optional cross-domain message associated with this result (e.g. for inbound bridge)
    pub message: Option<crate::cross_domain::message::CrossDomainMessage>,
    /// Merkle proof of the transaction receipt on the external chain.
    pub receipt_proof: Vec<u8>,
    /// The state root of the external chain that anchors this proof.
    pub external_state_root: [u8; 32],
}

impl RelayerExternalResult {
    /// The result-fact leaf this result commits to.
    ///
    /// # Panics
    ///
    /// Panics if the chain discriminator cannot be serialised. `ExternalChain`
    /// is a small C-like enum, so the only way that happens is allocation
    /// failure - a bug rather than an input. The alternative, folding the
    /// failure into empty bytes, would give every chain the same leaf and turn
    /// a bug into a silent cross-domain replay.
    #[must_use]
    pub fn result_leaf(&self) -> [u8; 32] {
        // `unwrap_or_default()` here meant a serialize failure produced an
        // EMPTY discriminator, so every chain would have hashed to the same
        // leaf - the exact cross-domain replay this tag exists to prevent.
        // `ExternalChain` is a small C-like enum; the only way bincode fails
        // on it is allocation failure, which is a bug rather than an input.
        let chain_bytes =
            bincode::serialize(&self.chain).unwrap_or_else(|_| TX_SERIALIZE_FAILED.to_vec());
        let mut hasher = sha2::Sha256::new();
        hasher.update(b"BDLM_RELAYER_RESULT_V2");
        hasher.update(&chain_bytes);
        hasher.update(self.tx_hash.as_bytes());
        hasher.update([u8::from(self.success)]);
        if let Some(ref msg) = self.message {
            hasher.update(msg.message_id);
            // The executor acts on these message fields (bridge
            // state, unlock domain, correlation). Left out of the leaf, a
            // valid anchored result could be reused with a different kind or
            // correlation id and settle a transfer it never proved.
            hasher.update(b"BDLM_RELAYER_RESULT_MSG_V1");
            let kind_bytes =
                bincode::serialize(&msg.kind).unwrap_or_else(|_| TX_SERIALIZE_FAILED.to_vec());
            hasher.update(
                u64::try_from(kind_bytes.len())
                    .unwrap_or(u64::MAX)
                    .to_be_bytes(),
            );
            hasher.update(&kind_bytes);
            match msg.correlation_id {
                Some(correlation) => {
                    hasher.update([1u8]);
                    hasher.update(correlation);
                }
                None => hasher.update([0u8]),
            }
            hasher.update(msg.source_domain.to_be_bytes());
            hasher.update(msg.target_domain.to_be_bytes());
        }
        hasher.finalize().into()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConsensusKeyRegistration {
    pub scheme_id: String,
    pub bls_public_key: Vec<u8>,
    pub pop_signature: Vec<u8>,
    /// The validator's lane A key ([`crate::consensus::ldf::sig::LaneKey`],
    /// a BUDL SHAKE-256 epoch-tree root), in its canonical encoding.
    pub lane_key: Vec<u8>,
    /// The head of the validator's lane A HCLE chain: the commitment its
    /// first reveal must open. It elects the validator for slots and feeds
    /// the epoch seed.
    #[serde(default)]
    pub hcle_commitment: [u8; 32],
    /// The number of links of that chain.
    #[serde(default)]
    pub hcle_length: u64,
}

impl ConsensusKeyRegistration {
    pub fn validate(&self, validator: Address, chain_id: u64) -> Result<(), String> {
        if self.scheme_id != crate::chain::finality::BLS_SCHEME_RFC9380_V1 {
            return Err(format!(
                "Expected BLS scheme {}, got {}",
                crate::chain::finality::BLS_SCHEME_RFC9380_V1,
                self.scheme_id
            ));
        }
        if self.hcle_commitment == [0u8; 32] {
            return Err("the HCLE anchor must not be all zero".into());
        }
        if self.hcle_length == 0
            || self.hcle_length > crate::consensus::hash_chain_election::HCLE_CHAIN_LENGTH
        {
            return Err(format!(
                "the HCLE chain length {} is out of range",
                self.hcle_length
            ));
        }
        let entry = crate::chain::finality::ValidatorEntry {
            address: validator,
            stake: 0,
            bls_public_key: self.bls_public_key.clone(),
            pop_signature: self.pop_signature.clone(),
            lane_key: self.lane_key.clone(),
        };
        if !crate::chain::finality::verify_pop(&entry, chain_id) {
            return Err("BLS public key or RFC 9380 proof of possession is invalid".into());
        }
        let key = crate::consensus::ldf::sig::LaneKey::from_bytes(&self.lane_key)
            .map_err(|e| format!("lane key does not decode: {e:?}"))?;
        if key.lane() != crate::consensus::ldf::sig::Lane::A {
            return Err("a validator registers a lane A (BUDL) key".into());
        }
        let production_network = chain_id
            == crate::core::chain_config::Network::Mainnet
                .chain_id()
                .value()
            || chain_id
                == crate::core::chain_config::Network::Testnet
                    .chain_id()
                    .value();
        if production_network && !key.is_production() {
            return Err("testnet and mainnet accept only the production BUDL row".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum TransactionType {
    Transfer,
    Stake,
    Unstake,
    /// Delegate the signed amount to an existing validator.
    Delegate {
        validator: Address,
    },
    /// Begin unbonding the signed amount from an active delegation.
    Undelegate {
        validator: Address,
    },
    /// Withdraw a matured delegation exit back to the signed sender.
    WithdrawDelegation {
        validator: Address,
    },
    /// Set the validator's bounded, epoch-rate-limited delegation commission.
    SetValidatorCommission {
        commission_ppm: u32,
    },
    Vote,
    ContractCall,
    BnsCreateOffer,
    BnsCancelOffer,
    BnsBuyName,
    BnsSetAddress,
    BnsSetPrimary,
    BnsSetRecords,
    BnsSetContent,
    BnsRegisterSubdomain,
    BnsRemoveSubdomain,
    BnsSetSubdomainContent,
    BnsSetStorage,
    NftMint,
    NftTransfer,
    NftBurn,
    NftBoost {
        nft_id: u64,
        amount: u64,
    },
    NftUpdateLight {
        nft_id: u64,
        delta_mcd: i64,
    },
    NftTag {
        nft_id: u64,
        tag: String,
    },
    UniversalRelay(ExternalTransaction),
    RelayerResult(RelayerExternalResult),
    AiOfferData {
        cid: crate::bud::ContentId,
        price: u64,
    },
    AiPurchaseData {
        offer_id: u64,
    },
    BudlumxyzRegisterApp {
        name: String,
        category: crate::budlumxyz::types::AppCategory,
        website_url: String,
        manifest_id: Option<crate::bud::ContentId>,
    },
    /// The developer's own claim that an app record is theirs.
    ///
    /// Sets `developer_attested`, and nothing else. It is ownership proof,
    /// not audit: `verified` is the governance badge and moves only through
    /// `ProposalType::VerifyHubApp`.
    ///
    /// Carries the id alone. The claimant is `tx.from`, already signed, and
    /// the executor refuses unless that address is the app's registered
    /// developer. A developer field in the payload would let a caller name
    /// somebody else and depend on the check being present.
    BudlumxyzAttestApp {
        app_id: u64,
    },
    /// Register AI model specification (`AiVerifier` attestation target).
    AiModelRegister(crate::ai::types::AiModelSpec),
    /// Submit AI inference attestation request.
    AiInferenceRequest(crate::ai::types::AiInferenceRequest),
    /// Submit an AI inference layer inference result by an active bonded RoleId(8) operator.
    AiInferenceResult(crate::ai::types::AiInferenceResult),
    /// Reclaim escrowed `max_fee` for expired unfinalized AI request.
    AiFeeReclaim(crate::ai::types::AiRequestId),
    /// Deactivate an AI model (owner-only, prevents new requests).
    AiModelDeactivate(crate::ai::types::AiModelId),
    /// Reactivate a previously deactivated AI model.
    AiModelReactivate(crate::ai::types::AiModelId),
    /// Cancel a pending AI inference request (requester-only).
    /// Returns escrowed `max_fee` for refund by the executor layer.
    AiRequestCancel(crate::ai::types::AiRequestId),
    /// Register a Pollen `DataAsset` (owner-submitted).
    PollenRegisterDataAsset(crate::data_market::DataAsset),
    /// Register a seller/owner sale authorization for `DataAsset` pollen.
    PollenAuthorizeSale(crate::data_market::SaleAuthorization),
    /// Register an owner-submitted `AccessGrant`.
    PollenGrantAccess(crate::data_market::AccessGrant),
    /// Revoke a Pollen `AccessGrant` by id (owner-only in executor).
    PollenRevokeGrant(crate::data_market::GrantId),
    /// Revoke a Pollen `DataAsset` by id (owner-only in executor).
    PollenRevokeDataAsset(crate::data_market::AssetId),
    /// Slash a verifier for equivocation.
    AiDisputeSlash {
        request_id: crate::ai::types::AiRequestId,
        verifier: crate::core::address::Address,
    },
    /// Agent-to-Agent payment in the Agentic Economy.
    /// Enables trustless value transfer between AI agents, with optional
    /// Escrow gating by inference outcome finalization and execution proof.
    AiAgentPayment(crate::ai::types::AiAgentPayment),
    /// Release an escrowed agent payment to the recipient.
    /// Called after the linked inference outcome is finalized.
    AiAgentPaymentRelease([u8; 32]),
    /// Reclaim an expired escrowed agent payment back to the sender.
    AiAgentPaymentReclaim([u8; 32]),
    /// Submit private transfer (note commitments + nullifiers).
    /// Mainnet opcode activation is separate; chain registry updates here.
    /// Boxed: the zero-knowledge bundle inside it is the largest payload of
    /// any transaction type by a wide margin (clippy measures 2392 bytes
    /// against AI's 472), and every `TransactionType` is that large on the
    /// stack wherever one is built or matched. The `Box` costs an allocation
    /// on a path that already runs four STARK verifiers; the variant no
    /// longer costs every other transaction 1.9 KB of enum width.
    PrivateTransferSubmit(Box<crate::privacy::PrivateTransferSubmit>),
    /// Faucet/test helper - insert a live note commitment (governance/tests).
    PrivacyNoteInsert([u8; 32]),
    /// AI execution layer: attach `BudZKVM` execution proof to a result
    /// (active RoleId(8) operator-submitted; structural verify on the chain).
    AiAttachExecutionProof {
        request_id: crate::ai::types::AiRequestId,
        proof: crate::ai::types::AiExecutionProof,
    },
    /// AI inference layer production onboarding: bond `amount` from the signed sender into
    /// The permissionless `AI_OPERATOR` role (`RoleId` 8).
    AiOperatorBond,
    /// Begin RoleId(8) unbonding after all observable tasks/disputes close.
    AiOperatorUnbond,
    /// Withdraw the complete RoleId(8) principal after the unbonding epoch.
    AiOperatorWithdraw,
    /// Register the validator's consensus public keys and RFC 9380 BLS `PoP`.
    /// The outer Ed25519 transaction signature binds these keys to `from`.
    RegisterConsensusKeys(ConsensusKeyRegistration),
    /// Domain settlement: apply the nonce writes a verified domain commitment
    /// carries (decision 50, C3). Replaces the out-of-block account nonce
    /// writes the live commitment path used to perform; the executor validates
    /// and applies them inside block execution.
    StateUpdate {
        domain_id: crate::domain::types::DomainId,
        domain_height: u64,
        state_updates: Vec<(Address, u64)>,
    },
    /// Write to the identity master registry (`src/registry/identity.rs`):
    /// DID registration, credential issue/revoke, guardian-quorum recovery.
    ///
    /// Carries the registry's own `IdentityTx` and nothing else. No domain
    /// field is defined here: the executor's single arm supplies the kind
    /// read from state, because a caller-declared "this is `PoA`" is authority
    /// fabrication - the same refusal the domain-freeze path applies in
    /// `chain/blockchain.rs`, applied at the identity door.
    Identity(crate::registry::IdentityTx),
    /// A folder mutation on the social-fi vault (`src/socialfi/nft_folders.rs`).
    ///
    /// Ids only, like the identity door: no owner fields, no folder names -
    /// what a folder is and what it may hold is the business of the nft
    /// registry and the vault layer, consulted at every operation. (Named
    /// in prose deliberately: the signing gate reads the enum body's
    /// identifiers to resolve carried payload types, and a registry type
    /// named in a doc comment here was resolved as if a transaction
    /// carried the whole registry.)
    Vault(crate::socialfi::VaultTx),
    /// `PoA` admission door: a candidate applies for themselves, an admin of
    /// the target domain decides, and the admin set changes only through
    /// admins or governance. Ids, a dossier commitment and reasons - no
    /// authority fields, because the sender IS the claimed actor at the one
    /// execution body. (Written without naming types: the signing gate reads
    /// the enum body's identifiers to resolve carried payload types.)
    PoaOnboarding(crate::registry::poa_onboarding::PoAOnboardingTx),
    /// Bond into a permissionless role (testnet
    /// The role id and the bond amount in the signed
    /// header, nothing else. The verifier family registers at the floor;
    /// the relayer, prover and storage operator roles also take a top-up of
    /// an active bond. The relayer, prover and storage operator seats were
    /// reachable only through operator RPCs that wrote the registry outside
    /// a block, and the verifier family had no production path at all.
    RoleBond {
        role: u32,
    },
    /// A bonded relayer registers a cross-domain message, applied in block.
    /// The sender is `tx.from`, and the message's
    /// own sender field must name the same account, so the transaction
    /// signature is the authentication; the message's separate signature
    /// envelope must be empty. Replaces the out-of-block registration the
    /// public RPC and the gossip handler used to perform. (Written without
    /// naming types: the signing gate reads the enum body's identifiers to
    /// resolve carried payload types.)
    RelayCrossDomainMessage(crate::cross_domain::message::CrossDomainMessage),
    /// Begin unbonding the signer's bond in one permissionless role, applied
    /// in block. The role id is the only payload;
    /// the bond stays locked and slashable until the governance unbonding
    /// window has passed. Replaces the operator RPC that wrote the registry
    /// outside a block.
    RoleUnbond {
        role: u32,
    },
    /// Withdraw the signer's matured role bond back into its balance,
    /// applied in block. Refused inside the
    /// unbonding window; the registration is removed on success, so the
    /// same bond cannot be withdrawn twice.
    RoleWithdraw {
        role: u32,
    },
    /// An external-domain write, applied in block:
    /// Registration, evidence, a prover bond, readmission, a version
    /// fork or a quorum policy. The sender is `tx.from`, and a payload that
    /// names an account (the poster, the submitter) must name the sender.
    /// The signing preimage commits every field. Replaces the operator RPCs
    /// that wrote the intake outside a block. (Written without naming
    /// types: the signing gate reads the enum body's identifiers to resolve
    /// carried payload types.)
    ExternalDomain(crate::cross_domain::external::ExternalDomainTx),
    /// A domain settlement write, applied in block:
    /// A domain registration, a commitment with its finality proof,
    /// a sovereign template, a ZK program allowlist change or a ZK proof.
    /// The sender is `tx.from`; a payload that names an account (the
    /// operator, the proof submitter) must name the sender. Replaces the
    /// operator RPCs, the gossip side channel and the startup rewrite that
    /// wrote the domain registries outside a block. (Written without naming
    /// types: the signing gate reads the enum body's identifiers to resolve
    /// carried payload types.)
    Settlement(crate::settlement::domains::SettlementTx),
    /// A bridge write, applied in block: an
    /// asset registration, a lock, a mint or an unlock against a verified
    /// domain event, a burn, or a relay proof. The sender is `tx.from`: the
    /// home domain's operator, the owner, the carrier of a proof, or the
    /// transfer's recipient. Replaces the operator RPCs that wrote the bridge
    /// state, the relayer ledger and balances outside a block. (Written
    /// without naming types: the signing gate reads the enum body's
    /// identifiers to resolve carried payload types.)
    Bridge(crate::cross_domain::bridge_tx::BridgeTx),
    /// Extend a live BNS registration from its existing expiry. The payload in
    /// `Transaction::data` is `(name, duration)` and the header amount is the
    /// consensus-calculated renewal cost.
    BnsRenew,
    /// Move a live BNS registration to a new owner. The payload in
    /// `Transaction::data` is `(name, new_owner)`; the signed sender is the
    /// current owner.
    BnsTransfer,
    /// Step one of a quantum canary claim: the commitment
    /// `H(canary, proof, claimer)`. The claimer is `tx.from`. Applied in block
    /// against the canary book of the settlement registries.
    CanaryCommit {
        commitment: [u8; 32],
    },
    /// Step two: the proof that solves puzzle `canary` (its wire code). The
    /// block that accepts a valid reveal applies the alarm effect in the same
    /// block. The claimer is `tx.from`.
    CanaryReveal {
        canary: u8,
        proof: Vec<u8>,
    },
    /// Register a HCLE Chain: the top link `commitment` of a
    /// hash chain of `length` links bound to `tx.from`. It becomes the
    /// validator's leader-election commitment three epoch boundaries later
    /// (`consensus::hash_chain_election::HcleRegistration`). The sender must be a
    /// validator; the outer signature binds the commitment to it.
    RegisterHcle {
        commitment: [u8; 32],
        length: u64,
    },
    /// Move an active delegation from one validator to another. Appended last
    /// on purpose: bincode encodes the variant index, so inserting it earlier
    /// would renumber every type after it.
    Redelegate {
        from_validator: Address,
        to_validator: Address,
    },
    /// Claim the delegator rewards an epoch close credited to the sender.
    ClaimRewards {
        validator: Address,
    },
    /// Burn a minted bridge transfer back out of this domain.
    ///
    /// Appended last on purpose: `bincode` encodes the variant index, so the
    /// enum order is the encoding and nothing may be inserted mid-enum. The
    /// wire tag is 50 (the pre-rework number), which is why the renumbered
    /// testnet variants start at 52.
    BridgeBurn(BridgeBurnTx),
    /// Submit a cross-domain message into the on-chain registry as a
    /// transaction rather than an operator RPC (the registry is in the state
    /// root, so a node that served the call and one that did not must not
    /// disagree).
    CrossDomainMessage(crate::cross_domain::message::CrossDomainMessage),
    /// The validator door: registration, class change, operator key
    /// rotation and the operator-signed custody quota increase. Appended last
    /// because `bincode` encodes the variant index. The owner is `tx.from`
    /// except for the quota update, whose payload names the owner and carries
    /// the operator key's signature.
    Validator(crate::validators::ValidatorTx),
    /// The B.U.D. storage door (`BudTx`). The signer is
    /// `tx.from`. Appended last because `bincode` encodes the variant index.
    Bud(Box<crate::bud::tx::BudTx>),
    /// Phase 5 split-STARK verification transaction. Carries commitments,
    /// public values, and out-of-domain opened values (zero FRI proof bytes);
    /// the corresponding `Claim::Poly` digest travels in `tx.claim_refs` and
    /// the chain executes Stage 2 (`verify_algebra`) against `AirRegistry`.
    /// Appended last because `bincode` encodes the variant index.
    VerifyStark(Box<crate::aggregation::programs::pcs_claim::VerifyStarkTx>),
    /// A lane write, applied in block: joining, renewing and leaving the work
    /// lane (`WORK_VALIDATOR`), and the lane evidence door (a lock
    /// equivocation or an LMS leaf reuse). The sender is the member; the
    /// amount is the bond of a registration and zero otherwise. Appended last
    /// because `bincode` encodes the variant index.
    Lane(crate::consensus::ldf::lane_tx::LaneTx),
    /// An account policy change, authorized by the account's root key: add
    /// or remove a device, replace the Ed25519 and ML-DSA-87 keys, or replace
    /// the root key. Any sender may carry it and pay its fee, so an account
    /// that lost every device recovers through its root key alone. Appended
    /// last because `bincode` encodes the variant index.
    AuthPolicy(Box<crate::account_abstraction::auth_policy::AuthPolicyTx>),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Transaction {
    pub from: Address,
    pub to: Address,
    pub amount: u64,
    pub fee: u64,
    #[serde(default)]
    pub max_fee: u64,
    #[serde(default)]
    pub priority_fee: u64,
    pub nonce: u64,
    pub data: Vec<u8>,
    pub timestamp: u128,
    pub hash: String,
    pub signature: Option<Vec<u8>>,
    /// ML-DSA-87 (FIPS 204) public key for V5 user signatures.
    ///
    /// `from` is still the 32-byte account address, but because ML-DSA keys
    /// are 2592 bytes and cannot be inferred from the address, the
    /// transaction must carry the key that produced the signature. Admission
    /// rejects a V5 transaction whose key does not hash to `from`.
    #[serde(default)]
    pub signer_public_key: Vec<u8>,
    /// V6 multi-signature authorization: the owner set, the threshold and the signatures.
    ///
    /// Must be `None` for V4/V5. A V5 transaction carrying this field is
    /// refused: an unchecked authorization sitting next to a transaction verified by a single
    /// signature would leave every reader to guess which one binds.
    #[serde(default)]
    pub authorization: Option<MultisigAuthorizationV6>,
    pub chain_id: u64,
    #[serde(default)]
    pub signature_version: u32,
    pub tx_type: TransactionType,
    /// `TxAuth::Claimed(d)`: the digest of the claim that stands for the
    /// signature of this transaction. `None` is `TxAuth::Inline`, the
    /// signature travels with the transaction.
    ///
    /// A claimed transaction carries no signature and no key; the block
    /// frame proves that the signature was verified once. The digest is a
    /// function of the signing hash, so it stays outside it; the witness
    /// bytes carry it, and through them the witness root of the block.
    #[serde(default)]
    pub auth_claim: Option<[u8; 32]>,
    /// The digests of the other claims this transaction uses. Inside the
    /// signing hash: a relay cannot add or drop one.
    #[serde(default, deserialize_with = "deserialize_bounded_claim_refs")]
    pub claim_refs: Vec<[u8; 32]>,
    /// The proofs this transaction carries (a proof-carrying transaction):
    /// binding proofs it verifies and records, or ids of facts the Fact
    /// Ledger holds. The executor checks them before the action. Inside the
    /// signing hash: a relay cannot add or drop one. Serialized even when
    /// empty: `bincode` is not self describing, and a skipped field shortens
    /// the stored record so the reader runs into the next one.
    #[serde(default, deserialize_with = "deserialize_bounded_proofs")]
    pub proofs: Vec<crate::settlement::binding_proof::ProofAttachment>,
    /// The custody proofs a `CustodyAnswers` or `ReclaimHolder` answers
    /// with, one for each answer. Witness, like the signature: the body
    /// commits to them by `proofs_digest`, a node drops them after finality
    /// and an archive keeps them.
    #[serde(default, deserialize_with = "deserialize_bounded_custody_proofs")]
    pub custody_proofs: Vec<crate::bud::custody::CustodyProof>,
}

/// The most custody proofs one transaction carries in its witness.
pub const MAX_CUSTODY_PROOFS_PER_TX: usize = 256;

fn deserialize_bounded_custody_proofs<'de, D>(
    deserializer: D,
) -> Result<Vec<crate::bud::custody::CustodyProof>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_bounded_vec::<D, crate::bud::custody::CustodyProof, MAX_CUSTODY_PROOFS_PER_TX>(
        deserializer,
    )
}

/// The digest a transaction body commits to its custody proofs with.
#[must_use]
pub fn custody_proofs_digest(proofs: &[crate::bud::custody::CustodyProof]) -> [u8; 32] {
    let mut bytes = Vec::new();
    for proof in proofs {
        encode_bud_proof(proof, &mut bytes);
    }
    crate::core::hash::hash_fields_bytes(&[
        TX_CUSTODY_PROOFS_TAG,
        &(proofs.len() as u64).to_le_bytes(),
        &bytes,
    ])
}

fn deserialize_bounded_proofs<'de, D>(
    deserializer: D,
) -> Result<Vec<crate::settlement::binding_proof::ProofAttachment>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_bounded_vec::<
        D,
        crate::settlement::binding_proof::ProofAttachment,
        { crate::settlement::binding_proof::MAX_PROOFS_PER_TX },
    >(deserializer)
}

/// Most claims one transaction refers to. A reference is 32 bytes and every
/// one is looked up in the block frame.
pub const MAX_CLAIM_REFS_PER_TX: usize = 16;

fn deserialize_bounded_claim_refs<'de, D>(deserializer: D) -> Result<Vec<[u8; 32]>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_bounded_vec::<D, [u8; 32], MAX_CLAIM_REFS_PER_TX>(deserializer)
}

fn deserialize_bounded_vec<'de, D, T: Deserialize<'de>, const MAX: usize>(
    deserializer: D,
) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct BoundedSeqVisitor<T, const MAX: usize>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de>, const MAX: usize> serde::de::Visitor<'de>
        for BoundedSeqVisitor<T, MAX>
    {
        type Value = Vec<T>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(formatter, "a sequence of at most {MAX} elements")
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            if let Some(hint) = seq.size_hint() {
                if hint > MAX {
                    return Err(serde::de::Error::invalid_length(hint, &self));
                }
            }
            let cap = seq.size_hint().unwrap_or(0).min(MAX);
            let mut out = Vec::with_capacity(cap);
            while let Some(item) = seq.next_element()? {
                if out.len() >= MAX {
                    return Err(serde::de::Error::invalid_length(out.len() + 1, &self));
                }
                out.push(item);
            }
            Ok(out)
        }
    }

    deserializer.deserialize_seq(BoundedSeqVisitor::<T, MAX>(std::marker::PhantomData))
}

fn deserialize_bounded_owners<'de, D>(deserializer: D) -> Result<Vec<Vec<u8>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_bounded_vec::<D, Vec<u8>, { MAX_V6_THRESHOLD_OWNERS }>(deserializer)
}

type RawOwnerSignatures = Vec<(Vec<u8>, Vec<u8>)>;

fn deserialize_bounded_signatures<'de, D>(deserializer: D) -> Result<RawOwnerSignatures, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_bounded_vec::<D, (Vec<u8>, Vec<u8>), { MAX_V6_THRESHOLD_OWNERS }>(deserializer)
}

/// The owner set and signatures that authorize a V6 transaction.
///
/// # Why the owner set lives inside the transaction
///
/// The set could be stored in chain state, but then verifying a transaction
/// would require reading account state and `verify()` would stop being
/// stateless. Instead the set travels with the transaction, and because the
/// `from` address is derived from the set, a transaction bringing the wrong set
/// cannot point at somebody else's account: the address will not match.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MultisigAuthorizationV6 {
    /// Explicit algorithm/profile id. Empty or unknown ids are refused; the
    /// verifier must never infer a scheme from a key length alone.
    pub scheme_id: String,
    /// The owner ML-DSA-87 public keys.
    #[serde(deserialize_with = "deserialize_bounded_owners")]
    pub owners: Vec<Vec<u8>>,
    /// The number of valid signatures required.
    pub threshold: u32,
    /// `(owner public key, signature)` pairs.
    #[serde(deserialize_with = "deserialize_bounded_signatures")]
    pub signatures: Vec<(Vec<u8>, Vec<u8>)>,
}
/// The witness of a transaction: everything that authorizes the body and is
/// not part of the signing hash.
///
/// A normal node prunes witnesses after finality; an archive node keeps them.
/// `witness_hash` binds a witness to its transaction id, so the witness root of
/// a block commits to the exact witnesses without the body.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TxWitness {
    /// The V5 key, or the opening keys of a V10 account's first transaction.
    pub signer_public_key: Vec<u8>,
    /// The single signature (V4, V5) or the V10 policy witness, or empty.
    pub signature: Vec<u8>,
    /// The V6 owner signatures, empty for other versions.
    #[serde(deserialize_with = "deserialize_bounded_signatures")]
    pub authorization_signatures: Vec<(Vec<u8>, Vec<u8>)>,
    /// The custody proofs the body's `proofs_digest` commits to.
    #[serde(skip)]
    pub custody_proofs: Vec<crate::bud::custody::CustodyProof>,
}

/// Follows the witness of a transaction with custody proofs, before them.
const CUSTODY_WITNESS_MARKER: u8 = 0x02;

/// Follows the serialized witness of a claimed transaction, before its claim
/// digest.
const CLAIMED_WITNESS_MARKER: u8 = 0x01;

/// The domain tag that binds the claim references of a transaction into its
/// signing hash.
const TX_CLAIM_REFS_TAG: &[u8] = b"BDLM_TX_CLAIM_REFS_V1";
const TX_PROOFS_TAG: &[u8] = b"BDLM_TX_PROOFS_V1";
const TX_CUSTODY_PROOFS_TAG: &[u8] = b"BDLM_TX_CUSTODY_PROOFS_V1";

/// The domain tag of a witness hash.
const TX_WITNESS_TAG: &[u8] = b"BDLM_TX_WITNESS_V1";

impl TxWitness {
    /// The hash of this witness for the transaction `txid`: every field is
    /// length prefixed, and the id is part of the preimage.
    #[must_use]
    pub fn hash(&self, txid: &[u8; 32]) -> [u8; 32] {
        let mut hasher = Sha3_256::new();
        hasher.update(TX_WITNESS_TAG);
        hasher.update(txid);
        let mut put = |bytes: &[u8]| {
            hasher.update((bytes.len() as u64).to_be_bytes());
            hasher.update(bytes);
        };
        put(&self.signer_public_key);
        put(&self.signature);
        put(&(self.authorization_signatures.len() as u64).to_be_bytes());
        for (key, sig) in &self.authorization_signatures {
            put(key);
            put(sig);
        }
        if !self.custody_proofs.is_empty() {
            put(&custody_proofs_digest(&self.custody_proofs));
        }
        hasher.finalize().into()
    }
}

impl Transaction {
    #[must_use]
    pub fn new(from: Address, to: Address, amount: u64, data: Vec<u8>) -> Self {
        Self::new_with_chain_id(
            from,
            to,
            amount,
            0,
            0,
            data,
            DEFAULT_CHAIN_ID,
            TransactionType::Transfer,
        )
    }

    /// A lane transaction: zero recipient, empty data, and an amount only for
    /// a work-lane registration (its bond).
    #[must_use]
    pub fn new_lane(
        from: Address,
        lane_tx: crate::consensus::ldf::lane_tx::LaneTx,
        amount: u64,
        fee: u64,
        nonce: u64,
        chain_id: u64,
    ) -> Self {
        Self::new_with_chain_id(
            from,
            Address::zero(),
            amount,
            fee,
            nonce,
            vec![],
            chain_id,
            TransactionType::Lane(lane_tx),
        )
    }

    /// The registration of a validator's HCLE chain: its head and its length.
    #[must_use]
    pub(crate) fn new_hcle_registration(
        from: Address,
        (commitment, length): ([u8; 32], u64),
        nonce: u64,
        chain_id: u64,
    ) -> Self {
        Self::new_with_chain_id(
            from,
            Address::zero(),
            0,
            0,
            nonce,
            vec![],
            chain_id,
            TransactionType::RegisterHcle { commitment, length },
        )
    }

    #[must_use]
    pub fn new_stake(from: Address, amount: u64, nonce: u64) -> Self {
        Self::new_with_chain_id(
            from,
            Address::zero(),
            amount,
            0,
            nonce,
            vec![],
            DEFAULT_CHAIN_ID,
            TransactionType::Stake,
        )
    }

    #[must_use]
    pub fn new_proposal(from: Address, p_type: ProposalType, duration: u64, nonce: u64) -> Self {
        let mut data = Vec::new();
        data.extend_from_slice(&duration.to_le_bytes());
        data.extend_from_slice(
            &serde_json::to_vec(&p_type).unwrap_or_else(|_| TX_SERIALIZE_FAILED.to_vec()),
        );

        Self::new_with_chain_id(
            from,
            Address::zero(),
            0,
            1,
            nonce,
            data,
            DEFAULT_CHAIN_ID,
            TransactionType::Vote,
        )
    }

    #[must_use]
    pub fn new_vote(from: Address, proposal_id: u64, vote_for: bool, nonce: u64) -> Self {
        let mut data = Vec::new();
        data.push(u8::from(vote_for));
        data.extend_from_slice(&proposal_id.to_le_bytes());

        Self::new_with_chain_id(
            from,
            Address::zero(),
            0,
            1,
            nonce,
            data,
            DEFAULT_CHAIN_ID,
            TransactionType::Vote,
        )
    }

    /// Build a contract call that names its application fee recipient.
    ///
    /// The zero-recipient constructor remains the compatibility form for
    /// bytecode-only calls. A non-zero `to` is an explicit application identity
    /// and enables the testnet application revenue split at block settlement.
    #[must_use]
    #[cfg(test)]
    pub(crate) fn new_contract_call_to(
        from: Address,
        to: Address,
        fee: u64,
        nonce: u64,
        bytecode: Vec<u8>,
    ) -> Self {
        Self::new_with_chain_id(
            from,
            to,
            0,
            fee,
            nonce,
            bytecode,
            DEFAULT_CHAIN_ID,
            TransactionType::ContractCall,
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new_with_chain_id(
        from: Address,
        to: Address,
        amount: u64,
        fee: u64,
        nonce: u64,
        data: Vec<u8>,
        chain_id: u64,
        tx_type: TransactionType,
    ) -> Self {
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let mut tx = Self {
            from,
            to,
            amount,
            fee,
            max_fee: fee,
            priority_fee: 0,
            nonce,
            data,
            timestamp,
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id,
            signature_version: SIGNATURE_VERSION_V5,
            tx_type,
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        tx.hash = tx.calculate_hash();
        tx
    }
    /// This constructor is exposed for the aggregation devnet test (`tests/aggregation/agg_devnet.rs`).
    #[must_use]
    pub fn new_with_fee(
        from: Address,
        to: Address,
        amount: u64,
        fee: u64,
        nonce: u64,
        data: Vec<u8>,
    ) -> Self {
        Self::new_with_chain_id(
            from,
            to,
            amount,
            fee,
            nonce,
            data,
            DEFAULT_CHAIN_ID,
            TransactionType::Transfer,
        )
    }
    #[must_use]
    pub fn genesis() -> Self {
        let mut tx = Self {
            from: Address::zero(),
            to: Address::zero(),
            amount: 0,
            fee: 0,
            max_fee: 0,
            priority_fee: 0,
            nonce: 0,
            data: b"BUDLUM_GENESIS_TX".to_vec(),
            timestamp: 0,
            hash: String::new(),
            signature: None,
            signer_public_key: Vec::new(),
            authorization: None,
            chain_id: DEFAULT_CHAIN_ID,
            signature_version: SIGNATURE_VERSION_V5,
            tx_type: TransactionType::Transfer,
            auth_claim: None,
            claim_refs: Vec::new(),
            custody_proofs: Vec::new(),
            proofs: Vec::new(),
        };
        tx.hash = tx.calculate_hash();
        tx
    }
    /// The hash the sender signs, and the id of the transaction.
    ///
    /// The preimage names every field one by one and ends with the payload in
    /// its wire form, so two transactions with one hash execute alike. A
    /// variant without fields ends with its named part, which is all a
    /// transfer-only wallet has to reproduce.
    #[must_use]
    pub fn signing_hash(&self) -> [u8; 32] {
        let mut preimage = Vec::new();
        put_u8(&mut preimage, transaction_type_tag(&self.tx_type));
        put_fixed(&mut preimage, self.from.as_bytes());
        put_fixed(&mut preimage, self.to.as_bytes());
        put_u64(&mut preimage, self.amount);
        put_u64(&mut preimage, self.fee);
        put_u64(&mut preimage, self.max_fee);
        put_u64(&mut preimage, self.priority_fee);
        put_u64(&mut preimage, self.nonce);
        put_bytes(&mut preimage, &self.data);
        put_u128(&mut preimage, self.timestamp);
        put_u64(&mut preimage, self.chain_id);
        put_u32(&mut preimage, self.signature_version);
        // V6: the owner set and the threshold enter the scope of the signature;
        // the signatures themselves do not. Had the set stayed outside, an
        // intermediary could swap the set and carry the signatures over
        // unchanged; and if the signatures were included the signature would be
        // signing itself.
        if let Some(auth) = &self.authorization {
            // The exact algorithm/profile is signed, not merely carried as
            // metadata. A relay cannot relabel a signature as another scheme.
            put_string(&mut preimage, &auth.scheme_id);
            let mut sorted: Vec<&Vec<u8>> = auth.owners.iter().collect();
            sorted.sort_unstable();
            put_u64(&mut preimage, sorted.len() as u64);
            for owner in sorted {
                put_bytes(&mut preimage, owner);
            }
            put_u32(&mut preimage, auth.threshold);
        }
        encode_transaction_type_payload(&self.tx_type, &mut preimage);
        // The fields above are named by hand, and a nested one is easy to
        // miss: the kind and length of a content id, the message envelope and
        // most of a user intent were signed by nobody, so a relay could
        // rewrite them under the same signature, transaction id and block
        // hash. The payload's own bytes leave nothing out. Four bytes are the
        // variant index of a payload without fields, which the tag signs.
        let payload =
            bincode::serialize(&self.tx_type).unwrap_or_else(|_| TX_SERIALIZE_FAILED.to_vec());
        if payload.len() > 4 {
            put_bytes(&mut preimage, &payload);
        }

        let mut hasher = Sha3_256::new();
        let domain = if self.signature_version == SIGNATURE_VERSION_V10 {
            b"BDLM_TX_V10".as_slice()
        } else if self.signature_version == SIGNATURE_VERSION_V6 {
            b"BDLM_TX_V6".as_slice()
        } else if self.signature_version == SIGNATURE_VERSION_V5 {
            b"BDLM_TX_V5".as_slice()
        } else {
            b"BDLM_TX_V4".as_slice()
        };
        hasher.update(domain);
        hasher.update(preimage);
        let mut base: [u8; 32] = hasher.finalize().into();
        if !self.proofs.is_empty() {
            // The attachments wrap the base hash under a tag of their own,
            // one 32-byte digest each; a transaction without them hashes as
            // it did before the field existed.
            let mut wrapped = Sha3_256::new();
            wrapped.update(TX_PROOFS_TAG);
            wrapped.update(base);
            wrapped.update(
                u32::try_from(self.proofs.len())
                    .unwrap_or(u32::MAX)
                    .to_be_bytes(),
            );
            for proof in &self.proofs {
                wrapped.update(proof.digest());
            }
            base = wrapped.finalize().into();
        }
        if self.claim_refs.is_empty() {
            // A transaction that uses no claim hashes exactly as it did
            // before the field existed.
            return base;
        }
        // The references wrap the base hash under a tag of their own. The
        // base is 32 bytes, the count is fixed-width and every reference is
        // 32 bytes, so the preimage has one reading.
        let mut wrapped = Sha3_256::new();
        wrapped.update(TX_CLAIM_REFS_TAG);
        wrapped.update(base);
        wrapped.update(
            u32::try_from(self.claim_refs.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes(),
        );
        for reference in &self.claim_refs {
            wrapped.update(reference);
        }
        wrapped.finalize().into()
    }
    #[must_use]
    pub fn calculate_hash(&self) -> String {
        hex::encode(self.signing_hash())
    }
    /// Sign with a legacy Ed25519 keypair. Produces a V4 transaction whose
    /// `from` is the 32-byte Ed25519 public key. Retained so existing
    /// validator/test helpers continue to work; wallets sign with
    /// [`Transaction::sign_v10`].
    pub fn sign(&mut self, keypair: &KeyPair) {
        let expected_from = Address::from(keypair.public_key_bytes());
        if self.from != expected_from {
            debug!(
                "Warning: TX.from ({}) doesn't match keypair pubkey ({})",
                self.from, expected_from
            );
        }
        // Set the version first so both the signature and the stored hash
        // commit to the same signing domain (V4 Ed25519).
        self.signature_version = SIGNATURE_VERSION_V4;
        self.signer_public_key = Vec::new();
        let signing_hash = self.signing_hash();
        let signature = keypair.sign(&signing_hash);
        self.signature = Some(signature.to_vec());
        self.hash = self.calculate_hash();
    }

    /// Sign under the sender's account policy (`TxV10`, `FULL` mode) with
    /// the device leaf `leaf`. `from` is kept: the caller names the account
    /// (its Address V5). `opening` says the account has no policy yet: the
    /// transaction then carries the opening keys, and the lattice key travels
    /// there instead of in the witness.
    ///
    /// # Errors
    ///
    /// A message when the leaf is spent or out of range, or a component
    /// cannot sign.
    pub fn sign_v10(
        &mut self,
        signer: &mut crate::crypto::auth_policy::PolicySigner,
        leaf: u32,
        opening: bool,
        rnd: &[u8; 32],
    ) -> Result<(), String> {
        self.signature_version = SIGNATURE_VERSION_V10;
        self.authorization = None;
        self.signer_public_key = if opening {
            signer.keys().encode()
        } else {
            Vec::new()
        };
        let signing_hash = self.signing_hash();
        let witness = signer
            .sign_full(
                crate::crypto::ctx::TX_V10,
                self.chain_id,
                self.from.as_bytes(),
                &signing_hash,
                leaf,
                opening,
                rnd,
            )
            .map_err(|e| e.to_string())?;
        self.signature = Some(witness);
        self.hash = self.calculate_hash();
        Ok(())
    }

    /// Sign with the account's SLH-DSA-SHAKE-256s root key (`TxV10`,
    /// `ROOT` mode): the witness signs the whole transaction, fee and nonce
    /// included. Only a root change of the sender's own policy stands under
    /// it; it is how a wallet restored from its words lists its new device.
    ///
    /// # Errors
    ///
    /// A root seed of the wrong length.
    pub fn sign_v10_root(&mut self, root_seed: &[u8]) -> Result<(), String> {
        self.signature_version = SIGNATURE_VERSION_V10;
        self.authorization = None;
        self.signer_public_key = Vec::new();
        let signing_hash = self.signing_hash();
        let digest = crate::crypto::auth_policy::root_tx_digest(
            self.chain_id,
            self.from.as_bytes(),
            &signing_hash,
        );
        let signature =
            crate::crypto::auth_policy::sign_root(root_seed, &digest).map_err(|e| e.to_string())?;
        let mut witness = Vec::with_capacity(1 + signature.len());
        witness.push(crate::crypto::auth_policy::Mode::Root.byte());
        witness.extend_from_slice(&signature);
        self.signature = Some(witness);
        self.hash = self.calculate_hash();
        Ok(())
    }

    /// Sign under open session `session_id` of the signer's device
    /// (`TxV10`, `SESSION` mode).
    ///
    /// # Errors
    ///
    /// A message when the leaf is spent or out of range.
    pub fn sign_v10_session(
        &mut self,
        signer: &mut crate::crypto::auth_policy::PolicySigner,
        leaf: u32,
        session_id: u32,
    ) -> Result<(), String> {
        self.signature_version = SIGNATURE_VERSION_V10;
        self.authorization = None;
        self.signer_public_key = Vec::new();
        let signing_hash = self.signing_hash();
        let witness = signer
            .sign_session(
                crate::crypto::ctx::TX_V10,
                self.chain_id,
                self.from.as_bytes(),
                &signing_hash,
                leaf,
                session_id,
            )
            .map_err(|e| e.to_string())?;
        self.signature = Some(witness);
        self.hash = self.calculate_hash();
        Ok(())
    }

    /// Check a V10 transaction against its sender's policy in `policies`
    /// without changing anything: the opening, the mode, the session rules
    /// and every live leg.
    ///
    /// # Errors
    ///
    /// The policy's refusal, or a message for a transaction of another form.
    pub fn check_policy(
        &self,
        policies: &crate::account_abstraction::auth_policy::AuthPolicyRegistry,
        schemes: &crate::crypto::scheme::SchemeStatusRegistry,
        height: u64,
        alarm_restrict: bool,
    ) -> Result<crate::account_abstraction::auth_policy::Authorized, String> {
        let hash = self.signing_hash();
        let auth = self.policy_auth(&hash, height, alarm_restrict)?;
        policies.check_tx(schemes, &auth).map_err(|e| e.to_string())
    }

    /// Check a V10 transaction and commit it to `policies`: open the policy
    /// on the first transaction, move the signing devices past their leaves,
    /// charge the session.
    ///
    /// # Errors
    ///
    /// As [`Transaction::check_policy`].
    pub fn authorize_policy(
        &self,
        policies: &mut crate::account_abstraction::auth_policy::AuthPolicyRegistry,
        schemes: &crate::crypto::scheme::SchemeStatusRegistry,
        height: u64,
        alarm_restrict: bool,
    ) -> Result<crate::account_abstraction::auth_policy::Authorized, String> {
        let hash = self.signing_hash();
        let auth = self.policy_auth(&hash, height, alarm_restrict)?;
        policies
            .authorize_tx(schemes, &auth)
            .map_err(|e| e.to_string())
    }

    fn policy_auth<'a>(
        &'a self,
        hash: &'a [u8; 32],
        height: u64,
        alarm_restrict: bool,
    ) -> Result<crate::account_abstraction::auth_policy::TxAuth<'a>, String> {
        if self.signature_version != SIGNATURE_VERSION_V10 {
            return Err("not a policy transaction".into());
        }
        Ok(crate::account_abstraction::auth_policy::TxAuth {
            from: &self.from,
            chain_id: self.chain_id,
            signing_hash: hash,
            opening: &self.signer_public_key,
            witness: self.signature.as_deref().unwrap_or_default(),
            tx_type: &self.tx_type,
            amount: self.amount,
            fee: self.fee,
            height,
            alarm_restrict,
            // A stamped block proves the lattice leg of its transactions;
            // stamps are checked with the block, so a transaction alone
            // never stands as stamped.
            stamped: false,
        })
    }

    /// The V10 check a transaction meets on its own: a witness of a known
    /// mode within the size bound, no multisig authorization, and, on the
    /// account's first transaction, the whole signature against the policy
    /// its opening creates. Every other V10 witness is complete only against
    /// the state (`AuthPolicyRegistry::check_tx`).
    fn verify_v10(&self, registry: &crate::crypto::scheme::SchemeStatusRegistry) -> bool {
        use crate::crypto::auth_policy::{PolicyOpening, PolicyWitness, VerifyRequest};
        /// The largest witness: a mode byte and an SLH-DSA-SHAKE-256s
        /// signature.
        const MAX_WITNESS: usize = 1 + crate::account_abstraction::auth_policy::ROOT_SIGNATURE_LEN;
        if self.authorization.is_some() {
            debug!("a V10 transaction carries no multisig authorization");
            return false;
        }
        let Some(witness) = self.signature.as_deref() else {
            debug!("V10 transaction carries no witness");
            return false;
        };
        if witness.len() > MAX_WITNESS || PolicyWitness::mode_of(witness).is_err() {
            debug!("V10 witness is malformed");
            return false;
        }
        if self.signer_public_key.is_empty() {
            return true;
        }
        let Ok(opening) = PolicyOpening::decode(&self.signer_public_key) else {
            debug!("V10 opening keys are malformed");
            return false;
        };
        if Address::from(opening.address()) != self.from {
            debug!("V10 opening keys do not derive the sender");
            return false;
        }
        if opening.device.row.is_test()
            && crate::account_abstraction::auth_policy::is_public_network(self.chain_id)
        {
            debug!("a public network refuses the test device row");
            return false;
        }
        let hash = self.signing_hash();
        let mut req = VerifyRequest::full(
            crate::crypto::ctx::TX_V10,
            self.chain_id,
            self.from.as_bytes(),
            &hash,
        );
        req.opening_lattice = Some(&opening.ml_dsa_87);
        match crate::crypto::auth_policy::verify_v5(registry, &opening.view(), &req, witness) {
            Ok(_) => true,
            Err(e) => {
                debug!("V10 opening signature refused: {e}");
                false
            }
        }
    }

    /// The canonical bytes of this transaction's witness, as the block's
    /// witness root and the witness protocol carry them.
    #[must_use]
    pub fn witness_bytes(&self) -> Vec<u8> {
        // Owned plain data: serializing cannot fail; a fixed marker keeps the
        // root identical on every node if it ever did. Never
        // `unwrap_or_default`: an empty Vec would commit two different
        // witnesses to one digest (tests/hash_input_serialize_locks).
        let mut bytes = bincode::serialize(&self.witness())
            .unwrap_or_else(|_| b"budlum/serialize-failed/witness".to_vec());
        // A claimed transaction has an empty witness; what authorizes it is
        // the claim digest. The serialized witness delimits itself, so the
        // marker and the 32 bytes after it have one reading, and an inline
        // transaction keeps the bytes it always had.
        if let Some(claim) = &self.auth_claim {
            bytes.push(CLAIMED_WITNESS_MARKER);
            bytes.extend_from_slice(claim);
        }
        if !self.custody_proofs.is_empty() {
            bytes.push(CUSTODY_WITNESS_MARKER);
            bytes.extend_from_slice(&(self.custody_proofs.len() as u64).to_le_bytes());
            for proof in &self.custody_proofs {
                encode_bud_proof(proof, &mut bytes);
            }
        }
        bytes
    }

    /// Whether a claim stands for the signature of this transaction
    /// (`TxAuth::Claimed`).
    #[must_use]
    pub const fn is_claimed(&self) -> bool {
        self.auth_claim.is_some()
    }

    /// Whether this transaction uses the aggregation layer at all.
    #[must_use]
    pub const fn uses_claims(&self) -> bool {
        self.auth_claim.is_some() || !self.claim_refs.is_empty()
    }

    /// Whether a claimed transaction has the one shape it may have: no
    /// signature, no key and no multi-signature authorization. A claimed
    /// transaction that still carried a signature would have two sources of
    /// authority, and only one of them would be checked.
    #[must_use]
    pub fn claimed_shape_is_canonical(&self) -> bool {
        self.auth_claim.is_some()
            && self.signature.is_none()
            && self.signer_public_key.is_empty()
            && self.authorization.is_none()
            && self.signature_version == SIGNATURE_VERSION_V5
            && self.hash == self.calculate_hash()
    }

    /// The witness of this transaction: the material that authorizes it and
    /// that the signing hash does not cover.
    #[must_use]
    pub fn witness(&self) -> TxWitness {
        TxWitness {
            signer_public_key: self.signer_public_key.clone(),
            signature: self.signature.clone().unwrap_or_default(),
            authorization_signatures: self
                .authorization
                .as_ref()
                .map(|a| a.signatures.clone())
                .unwrap_or_default(),
            custody_proofs: self.custody_proofs.clone(),
        }
    }

    /// The digest and the number of custody proofs the body commits to;
    /// `None` for a transaction that takes no custody proof.
    #[must_use]
    fn committed_custody_proofs(&self) -> Option<([u8; 32], Option<usize>)> {
        use crate::bud::tx::BudTx;
        let TransactionType::Bud(payload) = &self.tx_type else {
            return None;
        };
        match payload.as_ref() {
            BudTx::CustodyAnswers {
                answers,
                proofs_digest,
            } => Some((*proofs_digest, Some(answers.len()))),
            BudTx::ReclaimHolder { proofs_digest } => Some((*proofs_digest, None)),
            _ => None,
        }
    }

    /// Whether the witness carries exactly the custody proofs the body
    /// commits to: none for a transaction that commits to none.
    #[must_use]
    pub fn custody_proofs_are_bound(&self) -> bool {
        match self.committed_custody_proofs() {
            Some((digest, count)) => {
                count.is_none_or(|n| n == self.custody_proofs.len())
                    && digest == custody_proofs_digest(&self.custody_proofs)
            }
            None => self.custody_proofs.is_empty(),
        }
    }

    /// The bytes this transaction costs a block, by the block size rule: its
    /// JSON and the byte between two entries. One with custody proofs is
    /// counted in binary, body and witness, as it travels and is stored: a
    /// proof in JSON is more than three times its size. A transaction that
    /// does not serialize never enters a block and counts as infinite.
    #[must_use]
    pub fn block_bytes(&self) -> usize {
        let bytes = if self.custody_proofs.is_empty() {
            serde_json::to_vec(self).map(|b| b.len()).ok()
        } else {
            bincode::serialized_size(self)
                .ok()
                .and_then(|n| usize::try_from(n).ok())
        };
        bytes.map_or(usize::MAX, |n| n.saturating_add(1))
    }

    /// Split into the body and its witness. The body keeps the transaction id
    /// (`hash`): that is the hash of the body alone, so it does not change.
    #[must_use]
    pub fn split_witness(mut self) -> (Self, TxWitness) {
        let witness = self.witness();
        self.signer_public_key = Vec::new();
        self.signature = None;
        self.custody_proofs = Vec::new();
        if let Some(auth) = &mut self.authorization {
            auth.signatures = Vec::new();
        }
        (self, witness)
    }

    /// Put a witness back on a body.
    /// Test fixture: blocks keep their witnesses; pruned bodies are not re-signed.
    #[cfg(test)]
    pub(crate) fn attach_witness(&mut self, witness: TxWitness) {
        self.signer_public_key = witness.signer_public_key;
        self.signature = if witness.signature.is_empty() {
            None
        } else {
            Some(witness.signature)
        };
        self.custody_proofs = witness.custody_proofs;
        if let Some(auth) = &mut self.authorization {
            auth.signatures = witness.authorization_signatures;
        }
    }

    /// Verify under the scheme statuses of a fresh genesis. Every path that
    /// decides on behalf of a chain calls [`Self::verify_in`] with the
    /// chain-state registry.
    #[cfg(test)]
    #[must_use]
    pub fn verify(&self) -> bool {
        self.verify_in(&crate::crypto::scheme::SchemeStatusRegistry::genesis())
    }

    /// Verify under the scheme statuses of a chain: a family the registry
    /// deprecated past use or disabled stops authorizing in the same block on
    /// every node.
    pub fn verify_in(&self, registry: &crate::crypto::scheme::SchemeStatusRegistry) -> bool {
        // The canonical genesis transaction is the one `Transaction::genesis`
        // builds, field for field. A predicate that named some fields left
        // `max_fee`, `priority_fee`, `signer_public_key` and `authorization`
        // free, so a crafted zero-address transaction with a recomputed hash
        // passed here with no signature at all.
        let canonical_genesis = self.from == Address::zero() && *self == Self::genesis();
        if self.signature_version != SIGNATURE_VERSION_V10
            && self.signature_version != SIGNATURE_VERSION_V4
            && !canonical_genesis
        {
            return false;
        }
        if !self.custody_proofs_are_bound() {
            debug!("TX witness does not carry the custody proofs its body commits to");
            return false;
        }
        if self.hash != self.calculate_hash() {
            debug!("TX hash does not match canonical transaction hash");
            return false;
        }
        if canonical_genesis {
            return true;
        }
        // A claimed transaction carries no signature: nothing here can
        // verify it. Its authority is the claim in the frame of its block,
        // and only block validation, which checked that frame, may accept it.
        if self.auth_claim.is_some() {
            debug!("a claimed transaction cannot be verified on its own");
            return false;
        }
        // Mainnet accepts the account-policy form alone. Legacy V4
        // (Ed25519), V5 (raw ML-DSA-87) and V6 (ML-DSA-87 multisig) do not
        // meet the policy's three-domain rule; V5/V6 are rejected above and
        // V4 is refused on mainnet here.
        if self.signature_version != SIGNATURE_VERSION_V10
            && crate::core::chain_config::Network::from_chain_id(self.chain_id)
                == Some(crate::core::chain_config::Network::Mainnet)
        {
            debug!(
                "signature version {} is refused on mainnet",
                self.signature_version
            );
            return false;
        }
        if self.signature_version == SIGNATURE_VERSION_V10 {
            return self.verify_v10(registry);
        }
        // Legacy authorization payloads have no active signer profile. V4
        // transactions cannot carry a second authority source.
        if self.authorization.is_some() {
            debug!("a V4 transaction cannot carry a legacy multisig authorization");
            return false;
        }
        let signature = if let Some(s) = &self.signature {
            s
        } else {
            debug!("TX has no signature");
            return false;
        };
        let signing_hash = self.signing_hash();
        // V4 (retired Ed25519) path.
        //
        // The wallet crate is ML-DSA-87 only. V4 signatures are accepted only
        // so the existing test/production-validator Ed25519 keypair helpers
        // continue to produce verifiable transactions. A V4 transaction must
        // NOT carry a signer_public_key, and the 32-byte `from` is the public
        // key itself (legacy Ed25519 address derivation).
        if !self.signer_public_key.is_empty() {
            debug!("V4 transaction must not carry a V5 signer_public_key");
            return false;
        }
        // Ed25519 is the only thing that speaks for such an account. Once the
        // chain disabled it (its cutoff, or a 256-bit curve that fell), the
        // signature proves nothing: whoever breaks the curve writes it.
        if !registry.scheme_verifies(crate::crypto::scheme::SchemeId::ED25519) {
            debug!("V4 transaction refused: Ed25519 is disabled");
            return false;
        }
        match verify_signature(&signing_hash, signature, self.from.as_bytes()) {
            Ok(()) => true,
            Err(e) => {
                debug!("TX Ed25519 signature verification failed: {e}");
                false
            }
        }
    }

    #[cfg(test)]
    pub fn is_valid(&self) -> bool {
        if !self.verify() {
            return false;
        }
        if self.from == Address::zero() {
            return true;
        }
        match &self.tx_type {
            TransactionType::Transfer => {
                if self.to == Address::zero() {
                    debug!("Transfer TX has empty 'to' address");
                    return false;
                }
            }
            TransactionType::Stake => {
                if self.amount == 0 {
                    debug!("Stake amount cannot be 0");
                    return false;
                }
            }
            TransactionType::Redelegate { .. } => {
                if self.amount == 0 || self.to != Address::zero() || !self.data.is_empty() {
                    debug!(
                        "redelegation requires a positive amount, zero recipient, and empty data"
                    );
                    return false;
                }
            }
            TransactionType::ClaimRewards { .. } => {
                if self.amount != 0 || self.to != Address::zero() || !self.data.is_empty() {
                    debug!("claiming rewards requires zero amount, zero recipient, and empty data");
                    return false;
                }
            }
            TransactionType::Delegate { .. } | TransactionType::Undelegate { .. } => {
                if self.amount == 0 || self.to != Address::zero() || !self.data.is_empty() {
                    debug!("delegation transactions require a positive amount, zero recipient, and empty data");
                    return false;
                }
            }
            TransactionType::WithdrawDelegation { .. }
            | TransactionType::SetValidatorCommission { .. } => {
                if self.amount != 0 || self.to != Address::zero() || !self.data.is_empty() {
                    debug!("delegation withdrawal and commission transactions require zero amount, zero recipient, and empty data");
                    return false;
                }
            }
            TransactionType::BnsRenew => {
                if self.amount == 0 || self.to != Address::zero() || self.data.is_empty() {
                    debug!(
                        "BNS renewal requires a positive amount, zero recipient, and encoded data"
                    );
                    return false;
                }
            }
            TransactionType::BnsTransfer => {
                if self.amount != 0 || self.to != Address::zero() || self.data.is_empty() {
                    debug!("BNS transfer requires zero amount, zero recipient, and encoded data");
                    return false;
                }
            }
            TransactionType::RegisterConsensusKeys(registration) => {
                if self.amount != 0 || self.to != Address::zero() || !self.data.is_empty() {
                    debug!(
                        "Consensus key registration requires zero amount/recipient and empty data"
                    );
                    return false;
                }
                if registration.scheme_id != crate::chain::finality::BLS_SCHEME_RFC9380_V1
                    || registration.bls_public_key.len() != 96
                    || registration.pop_signature.len() != 48
                    || registration.lane_key.is_empty()
                {
                    debug!("Consensus key registration payload shape is invalid");
                    return false;
                }
            }
            TransactionType::AiOperatorBond => {
                if self.amount == 0 || self.to != Address::zero() || !self.data.is_empty() {
                    debug!(
                        "AI inference layer operator bond requires amount > 0, zero recipient, and empty data"
                    );
                    return false;
                }
            }
            TransactionType::AiOperatorUnbond | TransactionType::AiOperatorWithdraw => {
                if self.amount != 0 || self.to != Address::zero() || !self.data.is_empty() {
                    debug!(
                        "AI inference layer unbond/withdraw requires zero amount, zero recipient, and empty data"
                    );
                    return false;
                }
            }
            TransactionType::Unstake => {
                if self.amount == 0 {
                    debug!("Unstake amount cannot be 0");
                    return false;
                }
                if self.fee == 0 {
                    debug!("Unstake fee cannot be 0 (cost-floor)");
                    return false;
                }
                if !self.data.is_empty() {
                    debug!("Unstake TX data must be empty");
                    return false;
                }
            }
            TransactionType::Vote => {
                if self.fee == 0 {
                    debug!("Vote fee cannot be 0 (cost-floor)");
                    return false;
                }
                if self.data.len() < 9 {
                    debug!("Vote TX data too short (need 9 bytes for vote or >8 for proposal)");
                    return false;
                }
            }
            TransactionType::RelayCrossDomainMessage(message) => {
                if self.amount != 0 || self.to != Address::zero() || !self.data.is_empty() {
                    debug!(
                        "Relayed cross-domain message requires zero amount, zero recipient, and empty data"
                    );
                    return false;
                }
                if message.sender != self.from {
                    debug!("Relayed cross-domain message sender is not the transaction signer");
                    return false;
                }
            }
            TransactionType::RoleUnbond { .. } | TransactionType::RoleWithdraw { .. } => {
                if self.amount != 0 || self.to != Address::zero() || !self.data.is_empty() {
                    debug!(
                        "Role unbond/withdraw requires zero amount, zero recipient, and empty data"
                    );
                    return false;
                }
            }
            TransactionType::AuthPolicy(_) => {
                if self.amount != 0 || self.to != Address::zero() || !self.data.is_empty() {
                    debug!("A policy change requires zero amount, zero recipient and empty data");
                    return false;
                }
                if self.fee == 0 {
                    debug!("Policy change fee cannot be 0 (cost-floor)");
                    return false;
                }
            }
            TransactionType::Lane(lane_tx) => {
                // Only a registration carries value: its bond.
                let bonded = matches!(
                    lane_tx,
                    crate::consensus::ldf::lane_tx::LaneTx::RegisterWork { .. }
                );
                if (!bonded && self.amount != 0)
                    || self.to != Address::zero()
                    || !self.data.is_empty()
                {
                    debug!(
                        "Lane transactions require zero recipient and empty data; only a work-lane registration carries an amount"
                    );
                    return false;
                }
                if self.fee == 0 && !self.relays_the_heir() {
                    debug!("Lane transaction fee cannot be 0 (cost-floor)");
                    return false;
                }
            }
            TransactionType::ExternalDomain(_) => {
                // Bonds are named in the payload and escrowed by the door;
                // the header carries no value.
                if self.amount != 0 || self.to != Address::zero() || !self.data.is_empty() {
                    debug!(
                        "External-domain transactions require zero amount, zero recipient, and empty data"
                    );
                    return false;
                }
            }
            TransactionType::Settlement(_) => {
                // The operator bond is named in the domain record and escrowed
                // by the door; the header carries no value.
                if self.amount != 0 || self.to != Address::zero() || !self.data.is_empty() {
                    debug!(
                        "Settlement transactions require zero amount, zero recipient, and empty data"
                    );
                    return false;
                }
            }
            TransactionType::Bridge(_) => {
                // A lock names its amount in the payload and the door debits
                // it; the header carries no value.
                if self.amount != 0 || self.to != Address::zero() || !self.data.is_empty() {
                    debug!(
                        "Bridge transactions require zero amount, zero recipient, and empty data"
                    );
                    return false;
                }
            }
            TransactionType::CanaryCommit { .. } => {
                if self.amount != 0 || self.to != Address::zero() || !self.data.is_empty() {
                    debug!("Canary commit requires zero amount, zero recipient, and empty data");
                    return false;
                }
            }
            TransactionType::CanaryReveal { canary, proof } => {
                if self.amount != 0 || self.to != Address::zero() || !self.data.is_empty() {
                    debug!("Canary reveal requires zero amount, zero recipient, and empty data");
                    return false;
                }
                if crate::security::quantum_canary::CanaryId::from_code(*canary).is_none() {
                    debug!("Canary reveal names no puzzle: code {canary}");
                    return false;
                }
                if proof.len() > crate::security::quantum_canary::MAX_CANARY_PROOF_BYTES {
                    debug!("Canary reveal proof is over {} bytes", proof.len());
                    return false;
                }
            }
            TransactionType::RegisterHcle { length, .. } => {
                if self.amount != 0 || self.to != Address::zero() || !self.data.is_empty() {
                    debug!(
                        "HCLE registration requires zero amount, zero recipient, and empty data"
                    );
                    return false;
                }
                if *length == 0
                    || *length > crate::consensus::hash_chain_election::HCLE_CHAIN_LENGTH
                {
                    debug!("HCLE registration length {length} is out of range");
                    return false;
                }
            }
            TransactionType::ContractCall => {
                if self.amount != 0 {
                    debug!("Contract call TX amount must be 0");
                    return false;
                }
                if !crate::execution::coordinator::is_contract_call_data(&self.data) {
                    debug!(
                        "Contract call TX data must be BudZKVM bytecode (multiple of 8) or a contract envelope"
                    );
                    return false;
                }
            }
            _ => {}
        }
        true
    }
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_else(|_| TX_SERIALIZE_FAILED.to_vec())
    }

    /// Whether the transaction relays the heir's ledger or its light client:
    /// a system transaction that may carry no fee. Every one that moves
    /// nothing is refused, so what a block takes for free is bounded by the
    /// heir's own progress.
    #[must_use]
    pub const fn relays_the_heir(&self) -> bool {
        use crate::consensus::ldf::lane_tx::LaneTx;
        matches!(
            &self.tx_type,
            TransactionType::Lane(LaneTx::HeirSync(_) | LaneTx::HeirHeader(_))
        ) && self.proofs.is_empty()
    }

    /// The liquid debit this transaction actually charges.
    ///
    /// Fee-only doors move bonded, delegated or reward value inside the state
    /// machine; their signed `amount` is not a second debit from the sender's
    /// liquid balance. The AI-operator withdrawal exit preserves its existing
    /// zero liquid cost. Admission, pending-balance projection and execution
    /// share this classification; `None` is a refusal, never a saturated cost.
    #[must_use]
    pub const fn checked_liquid_cost(&self) -> Option<u64> {
        match self.tx_type {
            TransactionType::AiOperatorWithdraw => Some(0),
            TransactionType::Unstake
            | TransactionType::Vote
            | TransactionType::Undelegate { .. }
            | TransactionType::WithdrawDelegation { .. }
            | TransactionType::SetValidatorCommission { .. }
            | TransactionType::Redelegate { .. }
            | TransactionType::ClaimRewards { .. } => Some(self.fee),
            _ => self.checked_total_cost(),
        }
    }

    /// Return a compatibility estimate of the transaction debit.
    ///
    /// Do not use this helper for admission or state transitions. Those paths
    /// must use `checked_liquid_cost` and reject overflow.
    #[must_use]
    pub fn total_cost(&self) -> u64 {
        self.checked_total_cost().unwrap_or(u64::MAX)
    }

    #[must_use]
    pub(crate) const fn checked_total_cost(&self) -> Option<u64> {
        self.amount.checked_add(self.fee)
    }
}

#[cfg(test)]
impl Transaction {
    #[must_use]
    pub(crate) fn new_consensus_key_registration(
        from: Address,
        fee: u64,
        nonce: u64,
        chain_id: u64,
        registration: ConsensusKeyRegistration,
    ) -> Self {
        Self::new_with_chain_id(
            from,
            Address::zero(),
            0,
            fee,
            nonce,
            Vec::new(),
            chain_id,
            TransactionType::RegisterConsensusKeys(registration),
        )
    }

    #[must_use]
    pub(crate) fn new_ai_operator_bond(
        from: Address,
        amount: u64,
        fee: u64,
        nonce: u64,
        chain_id: u64,
    ) -> Self {
        Self::new_with_chain_id(
            from,
            Address::zero(),
            amount,
            fee,
            nonce,
            vec![],
            chain_id,
            TransactionType::AiOperatorBond,
        )
    }

    #[must_use]
    pub(crate) fn new_ai_operator_unbond(
        from: Address,
        fee: u64,
        nonce: u64,
        chain_id: u64,
    ) -> Self {
        Self::new_with_chain_id(
            from,
            Address::zero(),
            0,
            fee,
            nonce,
            vec![],
            chain_id,
            TransactionType::AiOperatorUnbond,
        )
    }

    #[must_use]
    pub(crate) fn new_ai_operator_withdraw(
        from: Address,
        fee: u64,
        nonce: u64,
        chain_id: u64,
    ) -> Self {
        Self::new_with_chain_id(
            from,
            Address::zero(),
            0,
            fee,
            nonce,
            vec![],
            chain_id,
            TransactionType::AiOperatorWithdraw,
        )
    }

    #[must_use]
    pub(crate) fn new_contract_call(
        from: Address,
        fee: u64,
        nonce: u64,
        bytecode: Vec<u8>,
    ) -> Self {
        Self::new_contract_call_to(from, Address::zero(), fee, nonce, bytecode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_row_encoding_is_its_chain_form() {
        let row = crate::bud::grants::GrantRow {
            grant_tag: [1; 32],
            revoke_lock: [2; 32],
            capsule: [3; 32],
            expires_at_epoch: 0x0102_0304_0506_0708,
            policy: crate::bud::grants::GrantPolicy(0x0A0B_0C0D),
            opens_at_epoch: 0x1122_3344,
        };
        let mut out = Vec::new();
        encode_grant_row(&row, &mut out);
        assert_eq!(out, row.to_bytes().to_vec());
    }

    #[test]
    fn auth_policy_encoding_is_its_bincode() {
        use crate::account_abstraction::auth_policy::{
            AuthPolicyTx, DeviceRecord, PolicyChange, PolicyOpening, RecoveredPolicy,
        };
        let device = DeviceRecord {
            scheme: 0x0417,
            param: [6; 16],
            root: [7; 32],
            era_start: 1_024,
        };
        let openings = [
            None,
            Some(PolicyOpening {
                ed25519: [1; 32],
                ml_dsa_87_digest: [2; 32],
                device_tag: 3,
                first_device: device,
                recovery_lock: [4; 32],
            }),
        ];
        let changes = [
            PolicyChange::AddDevice { tag: 2, device },
            PolicyChange::RemoveDevice { tag: 0 },
            PolicyChange::RemoveDevice { tag: 9 },
            PolicyChange::ReplaceKeys {
                classical: Some((1, [8; 32])),
                lattice: None,
            },
            PolicyChange::ReplaceKeys {
                classical: None,
                lattice: Some((0x0103, [9; 32])),
            },
            PolicyChange::ReplaceRoot {
                root_digest: [10; 32],
            },
            PolicyChange::SetRecoveryLock { lock: [11; 32] },
            PolicyChange::SetThreshold { threshold: 2 },
            PolicyChange::OpenSession {
                device_tag: 1,
                expires_height: 99,
                budget: 1_000,
                classes: 0b11,
            },
            PolicyChange::CloseSession { session_id: 4 },
            PolicyChange::PinLatticeKey { key: vec![5; 40] },
            PolicyChange::UnpinLatticeKey,
            PolicyChange::DeviceHandover {
                device_tag: 1,
                successor_root: [12; 32],
            },
            PolicyChange::RecoveryCommit {
                commitment: [13; 32],
            },
            PolicyChange::RecoveryReveal {
                secret: [14; 32],
                new_policy: RecoveredPolicy {
                    c_scheme: 1,
                    classical: [15; 32],
                    l_scheme: 0x0103,
                    lattice_digest: [16; 32],
                    root_digest: [17; 32],
                    recovery_lock: [18; 32],
                    device_tag: 5,
                    device,
                    max_fee: 77,
                },
            },
        ];
        for opening in &openings {
            for change in &changes {
                for (root_key, root_signature) in [(vec![], vec![]), (vec![5; 40], vec![6; 70])] {
                    let tx = AuthPolicyTx {
                        account: test_addr_from_byte(9),
                        opening: opening.clone(),
                        change: change.clone(),
                        root_key,
                        root_signature,
                    };
                    let mut out = Vec::new();
                    encode_auth_policy_tx(&tx, &mut out);
                    let mut want = Vec::new();
                    put_bytes(&mut want, &bincode::serialize(&tx).unwrap());
                    assert_eq!(out, want, "{tx:?}");
                }
            }
        }
    }

    #[test]
    fn settlement_signing_tags_separate_awards_from_shared_security() {
        use crate::settlement::domains::SettlementTx;
        let award =
            SettlementTx::RelayerIntent(Box::new(crate::relayer::policy::RelayerIntentTx::Award {
                intent_id: [1; 32],
                solver: Address::from([9; 32]),
            }));
        let other_award =
            SettlementTx::RelayerIntent(Box::new(crate::relayer::policy::RelayerIntentTx::Award {
                intent_id: [2; 32],
                solver: Address::from([9; 32]),
            }));
        let shared = SettlementTx::SharedSecurity(Box::new(
            crate::settlement::shared_security::SharedSecurityTx::SetRegistrar {
                domain_key: 1,
                registrar: vec![1; 20],
            },
        ));
        let (mut a, mut b, mut c) = (Vec::new(), Vec::new(), Vec::new());
        encode_settlement_tx(&award, &mut a);
        encode_settlement_tx(&other_award, &mut b);
        encode_settlement_tx(&shared, &mut c);
        assert_eq!(a[0], 9);
        assert_eq!(c[0], 7);
        assert_ne!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn object_layer_and_relayer_intent_have_distinct_signed_tags() {
        use crate::settlement::domains::SettlementTx;
        let intent =
            SettlementTx::RelayerIntent(Box::new(crate::relayer::policy::RelayerIntentTx::Award {
                intent_id: [3; 32],
                solver: Address::from([9; 32]),
            }));
        let object = SettlementTx::ObjectLayer(Box::new(
            crate::object_layer::ObjectLayerTx::SetTentativeConsent { consent: false },
        ));
        let mut intent_preimage = Vec::new();
        let mut object_preimage = Vec::new();
        encode_settlement_tx(&intent, &mut intent_preimage);
        encode_settlement_tx(&object, &mut object_preimage);
        assert_eq!(intent_preimage.first(), Some(&9));
        assert_eq!(object_preimage.first(), Some(&10));
        assert_ne!(intent_preimage, object_preimage);
    }

    #[test]
    fn redelegation_and_claim_carry_their_addresses_and_pass_validation() {
        let delegator = test_addr_from_byte(7u8);
        let from = test_addr_from_byte(1u8);
        let to = test_addr_from_byte(2u8);
        let move_tx = Transaction::new_with_chain_id(
            delegator,
            Address::zero(),
            100,
            5,
            1,
            Vec::new(),
            45_261,
            TransactionType::Redelegate {
                from_validator: from,
                to_validator: to,
            },
        );
        assert_eq!(
            move_tx.tx_type,
            TransactionType::Redelegate {
                from_validator: from,
                to_validator: to
            }
        );
        assert_eq!(transaction_type_tag(&move_tx.tx_type), 65);

        let claim_tx = Transaction::new_with_chain_id(
            delegator,
            Address::zero(),
            0,
            5,
            2,
            Vec::new(),
            45_261,
            TransactionType::ClaimRewards { validator: from },
        );
        assert_eq!(
            claim_tx.tx_type,
            TransactionType::ClaimRewards { validator: from }
        );
        assert_eq!(transaction_type_tag(&claim_tx.tx_type), 66);

        // both types survive the consensus encoding unchanged
        for tx in [&move_tx, &claim_tx] {
            let bytes = bincode::serialize(tx).unwrap();
            let back: Transaction = bincode::deserialize(&bytes).unwrap();
            assert_eq!(back.tx_type, tx.tx_type);
        }
    }

    #[test]
    fn test_transaction_creation() {
        let recipient = test_addr_from_byte(1u8);
        let tx = Transaction::new(Address::zero(), recipient, 100, vec![]);
        assert_eq!(tx.amount, 100);
        assert_eq!(tx.tx_type, TransactionType::Transfer);
        assert!(tx.signature.is_none());
    }
    #[test]
    fn test_transaction_with_fee() {
        let recipient = test_addr_from_byte(1u8);
        let tx = Transaction::new_with_fee(Address::zero(), recipient, 100, 5, 1, vec![]);
        assert_eq!(tx.fee, 5);
        assert_eq!(tx.nonce, 1);
        assert_eq!(tx.total_cost(), 105);
        assert_eq!(tx.checked_total_cost(), Some(105));
    }

    #[test]
    fn checked_total_cost_rejects_overflow() {
        let recipient = test_addr_from_byte(1u8);
        let tx = Transaction::new_with_fee(Address::zero(), recipient, u64::MAX, 1, 1, vec![]);
        assert_eq!(tx.checked_total_cost(), None);
        assert_eq!(tx.total_cost(), u64::MAX);
    }

    #[test]
    fn checked_liquid_cost_matches_fee_only_and_amount_bearing_doors() {
        let validator = test_addr_from_byte(2u8);
        let fee_only = [
            TransactionType::Unstake,
            TransactionType::Vote,
            TransactionType::Undelegate { validator },
            TransactionType::WithdrawDelegation { validator },
            TransactionType::SetValidatorCommission {
                commission_ppm: 100_000,
            },
            TransactionType::Redelegate {
                from_validator: validator,
                to_validator: test_addr_from_byte(3u8),
            },
            TransactionType::ClaimRewards { validator },
        ];
        for tx_type in fee_only {
            let mut tx = Transaction::new_with_fee(
                test_addr_from_byte(1u8),
                Address::zero(),
                100,
                5,
                1,
                vec![],
            );
            tx.tx_type = tx_type;
            assert_eq!(tx.checked_liquid_cost(), Some(5));
            // A signed amount that is not a liquid debit cannot overflow the fee.
            tx.amount = u64::MAX;
            assert_eq!(tx.checked_liquid_cost(), Some(5));
        }

        let mut transfer =
            Transaction::new_with_fee(test_addr_from_byte(1u8), validator, u64::MAX, 1, 1, vec![]);
        transfer.tx_type = TransactionType::Transfer;
        assert_eq!(transfer.checked_liquid_cost(), None);

        let mut withdrawal = transfer;
        withdrawal.tx_type = TransactionType::AiOperatorWithdraw;
        assert_eq!(withdrawal.checked_liquid_cost(), Some(0));
    }

    #[test]
    fn test_genesis_transaction() {
        let genesis = Transaction::genesis();
        assert!(genesis.verify());
        assert!(genesis.is_valid());
    }

    /// Every field of the genesis transaction is pinned: a zero-address
    /// transaction that differs in a field the old predicate did not name
    /// is not genesis and has no signature to fall back on.
    #[test]
    fn a_zero_address_transaction_off_genesis_by_any_field_is_refused() {
        type Edit = Box<dyn Fn(&mut Transaction)>;
        let variants: Vec<Edit> = vec![
            Box::new(|tx| tx.max_fee = 1),
            Box::new(|tx| tx.priority_fee = 1),
            Box::new(|tx| tx.signer_public_key = vec![1u8; 32]),
            Box::new(|tx| {
                tx.authorization = Some(MultisigAuthorizationV6 {
                    scheme_id: ML_DSA_87_SCHEME_ID.to_string(),
                    owners: vec![vec![1u8; 32]],
                    threshold: 1,
                    signatures: Vec::new(),
                });
            }),
            Box::new(|tx| tx.signature_version = SIGNATURE_VERSION_V4),
            Box::new(|tx| tx.amount = 1),
        ];
        for (i, mutate) in variants.iter().enumerate() {
            let mut tx = Transaction::genesis();
            mutate(&mut tx);
            tx.hash = tx.calculate_hash();
            assert!(!tx.verify(), "variant {i} must not pass as genesis");
            assert!(!tx.is_valid(), "variant {i} must not be valid");
        }
    }

    /// A V4 (Ed25519) signature verifies only against `from` read as an
    /// Ed25519 public key; a policy account's `from` is the Address V5 hash
    /// of its opening policy, so no V4 signature spends it.
    #[test]
    fn a_v4_signature_cannot_spend_a_policy_account() {
        let account = Address::from(crate::crypto::auth_policy::address_v5(&[0x5A; 32]));
        let ed = KeyPair::generate().unwrap();
        let mut tx = Transaction::new_with_fee(account, test_addr_from_byte(7u8), 5, 1, 0, vec![]);
        tx.sign(&ed);
        assert_eq!(tx.signature_version, SIGNATURE_VERSION_V4);
        assert_eq!(tx.from, account, "the account under attack");
        assert!(
            !tx.verify(),
            "an Ed25519 key cannot sign for a key-hash address"
        );
    }
    #[test]
    fn test_stake_transaction() {
        let tx = Transaction::new_stake(Address::zero(), 500, 1);
        assert_eq!(tx.amount, 500);
        assert_eq!(tx.tx_type, TransactionType::Stake);
    }
    #[test]
    fn ai_operator_bond_signature_commits_amount_and_opcode() {
        let keypair = KeyPair::generate().unwrap();
        let operator = Address::from(keypair.public_key_bytes());
        let mut tx = Transaction::new_ai_operator_bond(operator, 1_000, 1, 0, DEFAULT_CHAIN_ID);
        tx.sign(&keypair);
        assert!(tx.verify());
        assert!(tx.is_valid());

        tx.amount += 1;
        assert!(
            !tx.verify(),
            "bond amount tampering must invalidate signature"
        );
    }
    #[test]
    fn test_sign_and_verify() {
        let keypair = KeyPair::generate().unwrap();
        let alice = Address::from(keypair.public_key_bytes());
        let recipient = test_addr_from_byte(1u8);
        let mut tx = Transaction::new_with_fee(alice, recipient, 50, 1, 0, vec![]);
        assert!(!tx.verify());
        tx.sign(&keypair);
        assert!(tx.verify());
        assert!(tx.is_valid());
    }

    #[test]
    fn test_verify_rejects_non_canonical_hash() {
        let keypair = KeyPair::generate().unwrap();
        let alice = Address::from(keypair.public_key_bytes());
        let recipient = test_addr_from_byte(1u8);
        let mut tx = Transaction::new_with_fee(alice, recipient, 50, 1, 0, vec![]);
        tx.sign(&keypair);
        tx.hash = "00".repeat(32);

        assert!(!tx.verify());
        assert!(!tx.is_valid());
    }
}

// Canonical signing helpers. All variable-sized values carry a u64 LE
// Length; enum and Option values have explicit tags.
/// An `AuthPolicy` payload: the canonical bincode bytes of the whole record,
/// length-prefixed. The bytes are written here field by field in bincode's
/// layout (a string and a byte vector as a `u64` length and the bytes, an
/// option as a `0`/`1` tag, an enum as its `u32` variant index, an array as
/// its bytes), so every field is visibly signed and no encoder can fail on
/// the signing path; `auth_policy_encoding_is_its_bincode` holds the
/// equality for every variant. The fields went through `bincode::serialize`
/// with an empty `Vec` on failure: two payloads that failed would have
/// signed alike.
fn encode_auth_policy_tx(
    policy_tx: &crate::account_abstraction::auth_policy::AuthPolicyTx,
    out: &mut Vec<u8>,
) {
    use crate::account_abstraction::auth_policy::{
        AuthPolicyTx, DeviceRecord, PolicyChange, PolicyOpening, RecoveredPolicy,
    };
    fn device(record: &DeviceRecord, body: &mut Vec<u8>) {
        let DeviceRecord {
            scheme,
            param,
            root,
            era_start,
        } = record;
        put_fixed(body, &scheme.to_le_bytes());
        put_fixed(body, param);
        put_fixed(body, root);
        put_u64(body, *era_start);
    }
    fn slot(value: &Option<(u16, [u8; 32])>, body: &mut Vec<u8>) {
        match value {
            None => put_u8(body, 0),
            Some((scheme, key)) => {
                put_u8(body, 1);
                put_fixed(body, &scheme.to_le_bytes());
                put_fixed(body, key);
            }
        }
    }
    // Naming every field makes a new one a compile error here until someone
    // decides how it is signed. Each is then read as `policy_tx.<field>`, so
    // the preimage names it where the signed-fields gate reads.
    let AuthPolicyTx {
        account: _,
        opening: _,
        change: _,
        root_key: _,
        root_signature: _,
    } = policy_tx;
    let mut body = Vec::new();
    // `Address` serializes as its lowercase hex string.
    put_string(&mut body, &policy_tx.account.to_hex());
    match &policy_tx.opening {
        None => put_u8(&mut body, 0),
        Some(PolicyOpening {
            ed25519,
            ml_dsa_87_digest,
            device_tag,
            first_device,
            recovery_lock,
        }) => {
            put_u8(&mut body, 1);
            put_fixed(&mut body, ed25519);
            put_fixed(&mut body, ml_dsa_87_digest);
            put_u32(&mut body, *device_tag);
            device(first_device, &mut body);
            put_fixed(&mut body, recovery_lock);
        }
    }
    match &policy_tx.change {
        PolicyChange::AddDevice {
            tag,
            device: record,
        } => {
            put_u32(&mut body, 0);
            put_u32(&mut body, *tag);
            device(record, &mut body);
        }
        PolicyChange::RemoveDevice { tag } => {
            put_u32(&mut body, 1);
            put_u32(&mut body, *tag);
        }
        PolicyChange::ReplaceKeys { classical, lattice } => {
            put_u32(&mut body, 2);
            slot(classical, &mut body);
            slot(lattice, &mut body);
        }
        PolicyChange::ReplaceRoot { root_digest } => {
            put_u32(&mut body, 3);
            put_fixed(&mut body, root_digest);
        }
        PolicyChange::SetRecoveryLock { lock } => {
            put_u32(&mut body, 4);
            put_fixed(&mut body, lock);
        }
        PolicyChange::SetThreshold { threshold } => {
            put_u32(&mut body, 5);
            put_u8(&mut body, *threshold);
        }
        PolicyChange::OpenSession {
            device_tag,
            expires_height,
            budget,
            classes,
        } => {
            put_u32(&mut body, 6);
            put_u32(&mut body, *device_tag);
            put_u64(&mut body, *expires_height);
            put_u64(&mut body, *budget);
            put_u32(&mut body, *classes);
        }
        PolicyChange::CloseSession { session_id } => {
            put_u32(&mut body, 7);
            put_u32(&mut body, *session_id);
        }
        PolicyChange::PinLatticeKey { key } => {
            put_u32(&mut body, 8);
            put_bytes(&mut body, key);
        }
        PolicyChange::UnpinLatticeKey => put_u32(&mut body, 9),
        PolicyChange::DeviceHandover {
            device_tag,
            successor_root,
        } => {
            put_u32(&mut body, 10);
            put_u32(&mut body, *device_tag);
            put_fixed(&mut body, successor_root);
        }
        PolicyChange::RecoveryCommit { commitment } => {
            put_u32(&mut body, 11);
            put_fixed(&mut body, commitment);
        }
        PolicyChange::RecoveryReveal { secret, new_policy } => {
            let RecoveredPolicy {
                c_scheme,
                classical,
                l_scheme,
                lattice_digest,
                root_digest,
                recovery_lock,
                device_tag,
                device: record,
                max_fee,
            } = new_policy;
            put_u32(&mut body, 12);
            put_fixed(&mut body, secret);
            put_fixed(&mut body, &c_scheme.to_le_bytes());
            put_fixed(&mut body, classical);
            put_fixed(&mut body, &l_scheme.to_le_bytes());
            put_fixed(&mut body, lattice_digest);
            put_fixed(&mut body, root_digest);
            put_fixed(&mut body, recovery_lock);
            put_u32(&mut body, *device_tag);
            device(record, &mut body);
            put_u64(&mut body, *max_fee);
        }
    }
    put_bytes(&mut body, &policy_tx.root_key);
    put_bytes(&mut body, &policy_tx.root_signature);
    put_bytes(out, &body);
}

/// A view grant row in its 112-byte chain form, field by field: byte for
/// byte what `GrantRow::to_bytes` writes (`grant_row_encoding_is_its_chain_form`
/// holds it).
fn encode_grant_row(row: &crate::bud::grants::GrantRow, out: &mut Vec<u8>) {
    // Naming every field makes a new one a compile error here until it is
    // signed.
    let crate::bud::grants::GrantRow {
        grant_tag: _,
        revoke_lock: _,
        capsule: _,
        expires_at_epoch: _,
        policy: _,
        opens_at_epoch: _,
    } = row;
    put_fixed(out, &row.grant_tag);
    put_fixed(out, &row.revoke_lock);
    put_fixed(out, &row.capsule);
    put_fixed(out, &row.expires_at_epoch.to_le_bytes());
    put_fixed(out, &row.policy.0.to_le_bytes());
    put_fixed(out, &row.opens_at_epoch.to_le_bytes());
}

fn put_u8(out: &mut Vec<u8>, value: u8) {
    out.push(value);
}
fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn put_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn put_u128(out: &mut Vec<u8>, value: u128) {
    out.extend_from_slice(&value.to_le_bytes());
}
fn put_fixed(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(value);
}
fn put_bytes(out: &mut Vec<u8>, value: &[u8]) {
    put_u64(out, value.len() as u64);
    put_fixed(out, value);
}
fn put_string(out: &mut Vec<u8>, value: &str) {
    put_bytes(out, value.as_bytes());
}
fn put_option_fixed32(out: &mut Vec<u8>, value: Option<[u8; 32]>) {
    match value {
        Some(v) => {
            put_u8(out, 1);
            put_fixed(out, &v);
        }
        None => put_u8(out, 0),
    }
}
fn put_option_u64(out: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(v) => {
            put_u8(out, 1);
            put_u64(out, v);
        }
        None => put_u8(out, 0),
    }
}

fn put_option_address(out: &mut Vec<u8>, value: Option<Address>) {
    match value {
        Some(v) => {
            put_u8(out, 1);
            put_fixed(out, v.as_bytes());
        }
        None => put_u8(out, 0),
    }
}

impl TransactionType {
    /// Whether this is one of the data market's operations on an asset, a
    /// sale policy or a grant. Their signing tags are 31 to 35 and frozen.
    #[must_use]
    pub const fn is_data_asset_operation(&self) -> bool {
        matches!(transaction_type_tag(self), 31..=35)
    }
}
const fn transaction_type_tag(tx_type: &TransactionType) -> u8 {
    match tx_type {
        TransactionType::Transfer => 0,
        TransactionType::Stake => 1,
        TransactionType::Unstake => 2,
        TransactionType::Vote => 3,
        TransactionType::ContractCall => 4,
        // Tag 5 retired with BnsRegister removal; never reuse.
        TransactionType::BnsSetContent => 6,
        TransactionType::BnsRegisterSubdomain => 7,
        TransactionType::BnsSetStorage => 8,
        TransactionType::NftMint => 9,
        TransactionType::NftTransfer => 10,
        TransactionType::NftBurn => 11,
        TransactionType::NftBoost { .. } => 12,
        TransactionType::NftUpdateLight { .. } => 13,
        TransactionType::NftTag { .. } => 14,
        TransactionType::UniversalRelay(_) => 15,
        TransactionType::RelayerResult(_) => 16,
        TransactionType::AiOfferData { .. } => 17,
        TransactionType::AiPurchaseData { .. } => 18,
        TransactionType::BudlumxyzRegisterApp { .. } => 19,
        TransactionType::AiModelRegister(_) => 20,
        TransactionType::AiInferenceRequest(_) => 21,
        TransactionType::AiInferenceResult(_) => 22,
        TransactionType::AiFeeReclaim(_) => 23,
        TransactionType::AiModelDeactivate(_) => 24,
        TransactionType::AiModelReactivate(_) => 25,
        TransactionType::AiRequestCancel(_) => 26,
        TransactionType::AiDisputeSlash { .. } => 27,
        TransactionType::AiAgentPayment(_) => 28,
        TransactionType::AiAgentPaymentRelease(_) => 29,
        TransactionType::AiAgentPaymentReclaim(_) => 30,
        TransactionType::PollenRegisterDataAsset(_) => 31,
        TransactionType::PollenAuthorizeSale(_) => 32,
        TransactionType::PollenGrantAccess(_) => 33,
        TransactionType::PollenRevokeGrant(_) => 34,
        TransactionType::PollenRevokeDataAsset(_) => 35,
        TransactionType::PrivateTransferSubmit(_) => 36,
        TransactionType::PrivacyNoteInsert(_) => 37,
        TransactionType::AiAttachExecutionProof { .. } => 38,
        TransactionType::AiOperatorBond => 39,
        TransactionType::AiOperatorUnbond => 40,
        TransactionType::AiOperatorWithdraw => 41,
        TransactionType::RegisterConsensusKeys(_) => 42,
        TransactionType::BudlumxyzAttestApp { .. } => 43,
        TransactionType::StateUpdate { .. } => 44,
        TransactionType::Identity(_) => 45,
        TransactionType::Vault(_) => 46,
        // Tag 47 retired with the legacy storage door; never reuse.
        TransactionType::PoaOnboarding(_) => 48,
        TransactionType::RoleBond { .. } => 49,
        TransactionType::BridgeBurn(_) => 50,
        TransactionType::CrossDomainMessage(_) => 51,
        TransactionType::RelayCrossDomainMessage(_) => 52,
        // The two role-bond doors take the next free numbers rather than a
        // slot beside `RoleBond`: every tag below them is already signed
        // history, and renumbering it would change a preimage a peer signed.
        TransactionType::ExternalDomain(_) => 53,
        TransactionType::Settlement(_) => 54,
        TransactionType::Bridge(_) => 55,
        TransactionType::BnsRenew => 56,
        TransactionType::BnsTransfer => 57,
        TransactionType::Delegate { .. } => 58,
        TransactionType::Undelegate { .. } => 59,
        TransactionType::WithdrawDelegation { .. } => 60,
        TransactionType::SetValidatorCommission { .. } => 61,
        TransactionType::CanaryCommit { .. } => 62,
        TransactionType::CanaryReveal { .. } => 63,
        TransactionType::RegisterHcle { .. } => 64,
        TransactionType::Redelegate { .. } => 65,
        TransactionType::ClaimRewards { .. } => 66,
        TransactionType::RoleUnbond { .. } => 67,
        TransactionType::RoleWithdraw { .. } => 68,
        TransactionType::Validator(_) => 69,
        TransactionType::Bud(_) => 70,
        TransactionType::BnsCreateOffer => 71,
        TransactionType::BnsCancelOffer => 72,
        TransactionType::BnsBuyName => 73,
        TransactionType::BnsSetAddress => 74,
        TransactionType::BnsSetPrimary => 75,
        TransactionType::BnsSetRecords => 76,
        TransactionType::BnsRemoveSubdomain => 77,
        TransactionType::BnsSetSubdomainContent => 79,
        TransactionType::VerifyStark(_) => 80,
        TransactionType::Lane(_) => 81,
        TransactionType::AuthPolicy(_) => 82,
    }
}
fn encode_chain(chain: ExternalChain, out: &mut Vec<u8>) {
    match chain {
        ExternalChain::Ethereum => put_u8(out, 0),
        ExternalChain::Solana => put_u8(out, 1),
        ExternalChain::Bitcoin => put_u8(out, 2),
        ExternalChain::Avalanche => put_u8(out, 3),
        ExternalChain::Polygon => put_u8(out, 4),
        ExternalChain::Arbitrum => put_u8(out, 5),
        ExternalChain::Optimism => put_u8(out, 6),
        ExternalChain::Custom(id) => {
            put_u8(out, 7);
            put_u32(out, id);
        }
    }
}
fn encode_message_kind(kind: &crate::cross_domain::message::MessageKind, out: &mut Vec<u8>) {
    use crate::cross_domain::message::MessageKind;
    match kind {
        MessageKind::BridgeLock => put_u8(out, 0),
        MessageKind::BridgeMint => put_u8(out, 1),
        MessageKind::BridgeBurn => put_u8(out, 2),
        MessageKind::BridgeUnlock => put_u8(out, 3),
        MessageKind::Custom(bytes) => {
            put_u8(out, 4);
            put_bytes(out, bytes);
        }
    }
}
fn encode_message(message: &crate::cross_domain::message::CrossDomainMessage, out: &mut Vec<u8>) {
    put_fixed(out, &message.message_id);
    put_option_fixed32(out, message.correlation_id);
    put_u32(out, message.source_domain);
    put_u32(out, message.target_domain);
    put_u64(out, message.source_height);
    put_u32(out, message.event_index);
    put_u64(out, message.nonce);
    put_fixed(out, message.sender.as_bytes());
    put_fixed(out, message.recipient.as_bytes());
    put_fixed(out, &message.payload_hash);
    encode_message_kind(&message.kind, out);
    put_u64(out, message.expiry_height);
    put_u8(
        out,
        crate::cross_domain::message::quantum_class_code(message.source_quantum_class),
    );
    put_bytes(out, &message.sender_public_key);
    put_bytes(out, &message.sender_signature);
}
/// Canonical preimage of a `PoA` admission transaction.
///
/// Operation tag, domain id, and the addresses/commitments/reasons each arm
/// carries - every field the execution body reads is under the signature, so
/// a relay cannot retarget a decision or swap a dossier without changing the
/// signing hash. Strings are length-prefixed; horizons are fixed-width.
fn encode_poa_onboarding_tx(
    tx: &crate::registry::poa_onboarding::PoAOnboardingTx,
    out: &mut Vec<u8>,
) {
    use crate::registry::poa_onboarding::PoAOnboardingTx as T;
    match tx {
        T::AddAdmin { domain, admin } => {
            put_u8(out, 0);
            put_u32(out, *domain);
            put_fixed(out, admin.as_bytes());
        }
        T::RemoveAdmin { domain, admin } => {
            put_u8(out, 1);
            put_u32(out, *domain);
            put_fixed(out, admin.as_bytes());
        }
        T::SubmitApplication {
            domain,
            kyc_commitment,
        } => {
            put_u8(out, 2);
            put_u32(out, *domain);
            put_fixed(out, kyc_commitment);
        }
        T::Approve {
            domain,
            member,
            validity_horizon,
        } => {
            put_u8(out, 3);
            put_u32(out, *domain);
            put_fixed(out, member.as_bytes());
            put_u64(out, *validity_horizon);
        }
        T::Reject {
            domain,
            member,
            reason,
        } => {
            put_u8(out, 4);
            put_u32(out, *domain);
            put_fixed(out, member.as_bytes());
            put_string(out, reason);
        }
        T::Revoke {
            domain,
            member,
            reason,
        } => {
            put_u8(out, 5);
            put_u32(out, *domain);
            put_fixed(out, member.as_bytes());
            put_string(out, reason);
        }
        T::RenewKyc {
            domain,
            member,
            kyc_commitment,
            validity_horizon,
        } => {
            put_u8(out, 6);
            put_u32(out, *domain);
            put_fixed(out, member.as_bytes());
            put_fixed(out, kyc_commitment);
            put_u64(out, *validity_horizon);
        }
        T::Withdraw { domain } => {
            put_u8(out, 7);
            put_u32(out, *domain);
        }
    }
}

/// Canonical preimage of a vault transaction. Fixed-width ids throughout -
/// there is nothing variable-length to length-prefix here, and the
/// operation tag is the only separation the shape needs (an id is an id in
/// every arm, so `AddMember{1,2}` and `ExtractMember{1,2}` must not be able
/// to sign for each other; the tag byte is what keeps them apart).
fn encode_vault_tx(tx: &crate::socialfi::VaultTx, out: &mut Vec<u8>) {
    match tx {
        crate::socialfi::VaultTx::RegisterFolder { folder } => {
            put_u8(out, 0);
            put_u64(out, *folder);
        }
        crate::socialfi::VaultTx::CloseFolder { folder } => {
            put_u8(out, 1);
            put_u64(out, *folder);
        }
        crate::socialfi::VaultTx::AddMember { folder, member } => {
            put_u8(out, 2);
            put_u64(out, *folder);
            put_u64(out, *member);
        }
        crate::socialfi::VaultTx::ExtractMember { folder, member } => {
            put_u8(out, 3);
            put_u64(out, *folder);
            put_u64(out, *member);
        }
        crate::socialfi::VaultTx::MoveMember { from, to, member } => {
            put_u8(out, 4);
            put_u64(out, *from);
            put_u64(out, *to);
            put_u64(out, *member);
        }
    }
}

/// Canonical preimage of a validator transaction: every field of every carried
/// struct, written explicitly (the signature preimage is the consensus
/// commitment; bincode is only the wire format).
fn encode_validator_tx(tx: &crate::validators::ValidatorTx, out: &mut Vec<u8>) {
    use crate::validators::ValidatorTx;
    match tx {
        ValidatorTx::Register(registration) => {
            put_u8(out, 0);
            put_fixed(out, registration.owner.as_bytes());
            put_u8(out, registration.class.tag());
            put_bytes(out, &registration.operator_key);
            put_bytes(out, &registration.bls_key);
            put_bytes(out, &registration.bls_pop);
            encode_validator_seat(registration.seat.as_ref(), out);
            put_u64(out, registration.custody_quota_bytes);
            match &registration.relay_offer {
                Some(relay) => {
                    put_u8(out, 1);
                    put_u64(out, relay.multiaddrs.len() as u64);
                    for addr in &relay.multiaddrs {
                        put_string(out, addr);
                    }
                    put_u64(out, relay.capacity_kbps);
                }
                None => put_u8(out, 0),
            }
            match &registration.gateway_offer {
                Some(gateway) => {
                    put_u8(out, 1);
                    put_string(out, &gateway.address);
                }
                None => put_u8(out, 0),
            }
            put_fixed(out, &registration.peer_id);
        }
        ValidatorTx::ChangeClass { new_class, seat } => {
            put_u8(out, 1);
            put_u8(out, new_class.tag());
            encode_validator_seat(seat.as_ref(), out);
        }
        ValidatorTx::RotateOperatorKey { new_operator_key } => {
            put_u8(out, 2);
            put_bytes(out, new_operator_key);
        }
        ValidatorTx::UpdateCustodyQuota {
            owner,
            new_quota_bytes,
            seq,
            operator_signature,
        } => {
            put_u8(out, 3);
            put_fixed(out, owner.as_bytes());
            put_u64(out, *new_quota_bytes);
            put_u64(out, *seq);
            put_bytes(out, operator_signature);
        }
        ValidatorTx::Resume => {
            put_u8(out, 4);
        }
        ValidatorTx::Leave => {
            put_u8(out, 5);
        }
    }
}

fn encode_validator_seat(seat: Option<&crate::validators::SeatFields>, out: &mut Vec<u8>) {
    match seat {
        Some(seat) => {
            put_u8(out, 1);
            put_bytes(out, &seat.lane_key);
            put_fixed(out, &seat.leader_commitment.commitment);
            put_u64(out, seat.leader_commitment.length);
        }
        None => put_u8(out, 0),
    }
}

/// Canonical preimage of an identity transaction. Every pub field of every
/// carried struct is written explicitly - nothing is bincode-ed here: bincode
/// is the wire format, and the signature preimage is the consensus commitment
/// (the `wire-fields-are-signed` gate enforces the coverage in both
/// directions of drift).
fn encode_identity_tx(tx: &crate::registry::IdentityTx, out: &mut Vec<u8>) {
    match tx {
        crate::registry::IdentityTx::Register { record } => {
            put_u8(out, 0);
            encode_identity_record(record, out);
        }
        crate::registry::IdentityTx::Issue {
            credential,
            consent,
        } => {
            put_u8(out, 1);
            encode_credential_commitment(credential, out);
            // The consent is committed whole, key and signature
            // included, so a relay cannot strip it or swap another valid one.
            match consent {
                Some(consent) => {
                    put_u8(out, 1);
                    put_fixed(out, consent.account.as_bytes());
                    put_bytes(out, &consent.public_key);
                    put_bytes(out, &consent.signature);
                }
                None => put_u8(out, 0),
            }
        }
        crate::registry::IdentityTx::Revoke { credential } => {
            put_u8(out, 2);
            encode_credential_commitment(credential, out);
        }
        crate::registry::IdentityTx::Recover {
            subject,
            new_key,
            approvals,
        } => {
            put_u8(out, 3);
            put_fixed(out, subject.as_bytes());
            put_fixed(out, new_key);
            put_u64(out, approvals.len() as u64);
            for approval in approvals {
                put_fixed(out, approval.account.as_bytes());
                put_bytes(out, &approval.public_key);
                put_bytes(out, &approval.signature);
            }
        }
        crate::registry::IdentityTx::BindAccount {
            account,
            remote_account,
            proof,
        } => {
            put_u8(out, 4);
            put_bytes(out, account.as_bytes());
            match remote_account {
                Some(remote) => {
                    put_u8(out, 1);
                    put_bytes(out, remote.as_bytes());
                }
                None => put_u8(out, 0),
            }
            match proof {
                crate::registry::account_binding::ControlProof::Eip191 { signature } => {
                    put_u8(out, 1);
                    put_bytes(out, signature);
                }
                crate::registry::account_binding::ControlProof::Ed25519 { signature } => {
                    put_u8(out, 2);
                    put_bytes(out, signature);
                }
            }
        }
        crate::registry::IdentityTx::UnbindAccount { account } => {
            put_u8(out, 5);
            put_bytes(out, account.as_bytes());
        }
    }
}
fn encode_identity_record(record: &crate::registry::IdentityRecord, out: &mut Vec<u8>) {
    put_fixed(out, record.subject.as_bytes());
    put_u64(out, record.methods.len() as u64);
    for method in &record.methods {
        put_fixed(out, &method.key_id);
        // A closed set today: one scheme, one tag. When `MethodKind` grows,
        // this match must grow with it - a new scheme folding into the old
        // tag would sign two different records alike.
        put_u8(
            out,
            match method.kind {
                crate::registry::MethodKind::AccountPolicy => 0,
            },
        );
        match method.revoked_at {
            None => put_u8(out, 0),
            Some(revoked_at) => {
                put_u8(out, 1);
                put_u64(out, revoked_at);
            }
        }
    }
    put_option_fixed32(out, record.credential_root);
    // Every asserted root feeds `is_credential_valid`, so each one is inside
    // the signed preimage: a relay must not be able to add or drop a root on a
    // record whose signature still verifies. `BTreeSet` fixes the order.
    put_u64(out, record.credential_roots.len() as u64);
    for root in &record.credential_roots {
        put_fixed(out, root);
    }
    put_u64(out, record.guardians.len() as u64);
    for guardian in &record.guardians {
        put_fixed(out, guardian.as_bytes());
    }
    put_u64(out, record.recovery_threshold as u64);
    // The per-subject credential ceiling reads `issued_credentials`, and the
    // recovery digest reads `recovery_nonce` to refuse a replayed guardian
    // quorum. Both ride on the wire, so both are inside the signed preimage:
    // otherwise a relay could lower the counter or rewind the nonce on a
    // record whose signature still verifies.
    put_u64(out, record.issued_credentials);
    put_u64(out, record.recovery_nonce);
}
fn encode_credential_commitment(
    credential: &crate::registry::CredentialCommitment,
    out: &mut Vec<u8>,
) {
    put_fixed(out, credential.issuer.as_bytes());
    put_fixed(out, credential.subject.as_bytes());
    put_string(out, &credential.schema);
    put_u64(out, credential.fields.len() as u64);
    for field in &credential.fields {
        put_string(out, &field.name);
        put_fixed(out, &field.commitment);
    }
    put_u64(out, credential.issued_at);
    match credential.expires_at {
        None => put_u8(out, 0),
        Some(expires_at) => {
            put_u8(out, 1);
            put_u64(out, expires_at);
        }
    }
}

fn encode_pollen_asset(asset: &crate::data_market::DataAsset, out: &mut Vec<u8>) {
    put_fixed(out, &asset.asset_id.0);
    put_fixed(out, asset.owner.as_bytes());
    encode_bud_content_id(&asset.manifest_id, out);
    put_fixed(out, &asset.metadata_commitment);
    put_u8(out, u8::from(asset.encrypted));
    put_u8(
        out,
        match asset.status {
            crate::data_market::DataAssetStatus::Active => 1,
            crate::data_market::DataAssetStatus::Revoked => 2,
        },
    );
}

fn encode_pollen_grant(grant: &crate::data_market::AccessGrant, out: &mut Vec<u8>) {
    put_fixed(out, &grant.grant_id.0);
    put_fixed(out, &grant.asset_id.0);
    put_fixed(out, grant.owner.as_bytes());
    put_fixed(out, grant.grantee.as_bytes());
    put_fixed(out, grant.payer.as_bytes());
    put_u64(out, grant.price_paid);
    put_u64(out, grant.issued_at_block);
    put_u64(out, grant.expires_at_block);
    put_u32(out, grant.max_reads);
    put_u32(out, grant.reads_used);
    put_fixed(out, &grant.purpose_hash);
    put_u8(
        out,
        match grant.status {
            crate::data_market::AccessGrantStatus::Active => 1,
            crate::data_market::AccessGrantStatus::Revoked => 2,
        },
    );
    put_fixed(out, grant.owner_signature.as_bytes());
    // Written only when bound, so an unbound record keeps its preimage.
    if grant.bud_grant_tag != [0u8; 32] {
        put_fixed(out, &grant.bud_grant_tag);
    }
}

fn encode_pollen_sale_authorization(
    authorization: &crate::data_market::SaleAuthorization,
    out: &mut Vec<u8>,
) {
    put_fixed(out, &authorization.authorization_id.0);
    put_fixed(out, &authorization.asset_id.0);
    put_fixed(out, authorization.seller.as_bytes());
    put_u64(out, authorization.unit_price);
    put_u64(out, authorization.valid_from_block);
    put_u64(out, authorization.expires_at_block);
    put_u32(out, authorization.max_grants);
    put_u32(out, authorization.grants_issued);
    put_fixed(out, &authorization.terms_hash);
    put_fixed(out, authorization.seller_signature.as_bytes());
}

fn encode_app_category(category: &crate::budlumxyz::types::AppCategory, out: &mut Vec<u8>) {
    use crate::budlumxyz::types::AppCategory;
    put_u8(
        out,
        match category {
            AppCategory::SocialFi => 0,
            AppCategory::DeFi => 1,
            AppCategory::Storage => 2,
            AppCategory::Gaming => 3,
            AppCategory::Infrastructure => 4,
            AppCategory::Other => 5,
        },
    );
}
fn encode_model_spec(spec: &crate::ai::types::AiModelSpec, out: &mut Vec<u8>) {
    put_fixed(out, &spec.model_id.0);
    put_fixed(out, &spec.model_hash);
    put_fixed(out, spec.owner.as_bytes());
    put_u32(out, spec.min_verifier_count);
    put_u32(out, spec.agreement_threshold);
    put_u64(out, spec.max_input_ref_bytes);
    put_u64(out, spec.max_output_ref_bytes);
    put_u64(out, spec.request_deadline_blocks);
    put_u64(out, spec.result_deadline_blocks);
    put_u32(out, spec.version);
    put_u8(out, u8::from(spec.active));
    put_u8(out, u8::from(spec.require_execution_proof));
    put_u8(out, spec.execution_class);
    match spec.execution_program_hash {
        Some(ph) => {
            put_u8(out, 1);
            put_fixed(out, &ph);
        }
        None => put_u8(out, 0),
    }
    // The weights digest is what separates two models that share an
    // architecture: the guest program for a fixed-point MLP is a function of
    // the layer shape alone, so `execution_program_hash` cannot tell them
    // apart, and `verify_execution_proof_structural_with_model` refuses a
    // proof whose digest is not the registered one. Leaving it out of the
    // preimage let a relaying node rewrite a signed registration to name a
    // different weight set, and the signature still verified.
    put_option_fixed32(out, spec.execution_weights_digest);
    // Same reasoning for the dims. `guest_program_for_model` rebuilds the
    // exact instruction words a proof is checked against from this field
    // alone, so rewriting it in flight changes which program the chain
    // verifies against without touching the signature.
    match &spec.execution_dims {
        Some(dims) => {
            put_u8(out, 1);
            put_u64(out, dims.len() as u64);
            for dim in dims {
                put_u32(out, u32::from(*dim));
            }
        }
        None => put_u8(out, 0),
    }
    // Modalities are part of the model's contract (the admission gate keys
    // off this declaration); leaving them out of the preimage let a relaying
    // node rewrite a signed registration to advertise a modality the owner
    // never declared, and the signature still verified.
    put_u32(out, spec.modalities.bits());
}
fn encode_transaction_type_payload(tx_type: &TransactionType, out: &mut Vec<u8>) {
    match tx_type {
        TransactionType::Transfer
        | TransactionType::Stake
        | TransactionType::Unstake
        | TransactionType::Vote
        | TransactionType::ContractCall
        | TransactionType::BnsCreateOffer
        | TransactionType::BnsCancelOffer
        | TransactionType::BnsBuyName
        | TransactionType::BnsSetAddress
        | TransactionType::BnsSetPrimary
        | TransactionType::BnsSetRecords
        | TransactionType::BnsSetContent
        | TransactionType::BnsRegisterSubdomain
        | TransactionType::BnsRemoveSubdomain
        | TransactionType::BnsSetSubdomainContent
        | TransactionType::BnsSetStorage
        | TransactionType::BnsRenew
        | TransactionType::BnsTransfer
        | TransactionType::NftMint
        | TransactionType::NftTransfer
        | TransactionType::NftBurn
        | TransactionType::AiOperatorBond
        | TransactionType::AiOperatorUnbond
        | TransactionType::AiOperatorWithdraw => {}
        TransactionType::Delegate { validator }
        | TransactionType::Undelegate { validator }
        | TransactionType::WithdrawDelegation { validator } => {
            put_fixed(out, validator.as_bytes());
        }
        TransactionType::SetValidatorCommission { commission_ppm } => {
            put_u32(out, *commission_ppm);
        }
        TransactionType::Redelegate {
            from_validator,
            to_validator,
        } => {
            put_fixed(out, from_validator.as_bytes());
            put_fixed(out, to_validator.as_bytes());
        }
        TransactionType::ClaimRewards { validator } => {
            put_fixed(out, validator.as_bytes());
        }
        TransactionType::RegisterConsensusKeys(registration) => {
            put_string(out, &registration.scheme_id);
            put_bytes(out, &registration.bls_public_key);
            put_bytes(out, &registration.pop_signature);
            put_bytes(out, &registration.lane_key);
            put_fixed(out, &registration.hcle_commitment);
            put_u64(out, registration.hcle_length);
        }
        TransactionType::NftBoost { nft_id, amount } => {
            put_u64(out, *nft_id);
            put_u64(out, *amount);
        }
        TransactionType::NftUpdateLight { nft_id, delta_mcd } => {
            put_u64(out, *nft_id);
            put_i64(out, *delta_mcd);
        }
        TransactionType::NftTag { nft_id, tag } => {
            put_u64(out, *nft_id);
            put_string(out, tag);
        }
        TransactionType::UniversalRelay(ext) => {
            encode_chain(ext.chain, out);
            put_string(out, &ext.target_address);
            put_bytes(out, &ext.payload);
            put_u64(out, ext.external_nonce);
        }
        TransactionType::RelayerResult(res) => {
            encode_chain(res.chain, out);
            put_string(out, &res.tx_hash);
            put_u8(out, u8::from(res.success));
            match &res.message {
                Some(msg) => {
                    put_u8(out, 1);
                    encode_message(msg, out);
                }
                None => put_u8(out, 0),
            }
            put_bytes(out, &res.receipt_proof);
            put_fixed(out, &res.external_state_root);
        }
        TransactionType::AiOfferData { cid, price } => {
            encode_bud_content_id(cid, out);
            put_u64(out, *price);
        }
        TransactionType::AiPurchaseData { offer_id } => put_u64(out, *offer_id),
        TransactionType::BudlumxyzRegisterApp {
            name,
            category,
            website_url,
            manifest_id,
        } => {
            put_string(out, name);
            encode_app_category(category, out);
            put_string(out, website_url);
            match manifest_id {
                Some(id) => {
                    put_u8(out, 1);
                    encode_bud_content_id(id, out);
                }
                None => put_u8(out, 0),
            }
        }
        TransactionType::BudlumxyzAttestApp { app_id } => put_u64(out, *app_id),
        TransactionType::AiModelRegister(spec) => encode_model_spec(spec, out),
        TransactionType::AiInferenceRequest(req) => {
            put_fixed(out, &req.request_id.0);
            put_fixed(out, req.requester.as_bytes());
            put_fixed(out, &req.model_id.0);
            put_fixed(out, &req.input_commitment);
            put_bytes(out, req.input_ref.as_slice());
            put_u64(out, req.max_fee);
            put_option_address(out, req.callback);
            put_u64(out, req.submitted_at_block);
            put_u64(out, req.deadline_block);
            // The tier is how much work the requester is paying for.
            // `calculate_id` hashes it, so a rewrite already breaks
            // `verify_id`, but the envelope has to bind it too: the signature
            // is what a node checks first, and a preimage that omits a field
            // the wire carries is a field a relaying node may edit.
            put_u32(out, u32::from(req.effort.tenths()));
            // Perception is in the signature preimage (the wire-fields-are-signed gate):
            // the perception declaration is part of the request meaning; if a relay node
            // could change it the signature would still pass.
            match &req.perception {
                Some(p) => {
                    put_u8(out, 1);
                    put_fixed(out, &p.asset_id.0);
                    encode_bud_content_id(&p.content_id, out);
                    put_u8(out, p.kind.perception_tag());
                    put_u32(out, p.declared_units);
                }
                None => put_u8(out, 0),
            }
        }
        TransactionType::AiInferenceResult(res) => {
            put_fixed(out, &res.request_id.0);
            put_fixed(out, res.verifier.as_bytes());
            put_fixed(out, &res.output_commitment);
            put_bytes(out, res.output_ref.as_slice());
            put_u64(out, res.result_nonce);
            put_bytes(out, &res.signature);
            put_u64(out, res.submitted_at_block);
        }
        TransactionType::AiFeeReclaim(request_id) => put_fixed(out, &request_id.0),
        TransactionType::AiModelDeactivate(model_id) => put_fixed(out, &model_id.0),
        TransactionType::AiModelReactivate(model_id) => put_fixed(out, &model_id.0),
        TransactionType::AiRequestCancel(request_id) => put_fixed(out, &request_id.0),
        TransactionType::PollenRegisterDataAsset(asset) => encode_pollen_asset(asset, out),
        TransactionType::PollenAuthorizeSale(authorization) => {
            encode_pollen_sale_authorization(authorization, out);
        }
        TransactionType::PollenGrantAccess(grant) => encode_pollen_grant(grant, out),
        TransactionType::PollenRevokeGrant(grant_id) => put_fixed(out, &grant_id.0),
        TransactionType::PollenRevokeDataAsset(asset_id) => put_fixed(out, &asset_id.0),
        TransactionType::AiDisputeSlash {
            request_id,
            verifier,
        } => {
            put_fixed(out, &request_id.0);
            put_fixed(out, &verifier.0);
        }
        TransactionType::AiAgentPayment(payment) => {
            put_fixed(out, &payment.payment_id);
            put_fixed(out, payment.from_agent.as_bytes());
            put_fixed(out, payment.to_agent.as_bytes());
            put_u64(out, payment.amount);
            match payment.request_id {
                Some(ref rid) => {
                    put_u8(out, 1);
                    put_fixed(out, &rid.0);
                }
                None => put_u8(out, 0),
            }
            put_u8(out, u8::from(payment.require_proof));
            put_u64(out, payment.submitted_at_block);
            put_u64(out, payment.expiry_block);
        }
        TransactionType::AiAgentPaymentRelease(payment_id) => {
            put_fixed(out, payment_id);
        }
        TransactionType::AiAgentPaymentReclaim(payment_id) => {
            put_fixed(out, payment_id);
        }
        TransactionType::PrivateTransferSubmit(sub) => {
            put_u64(out, sub.spent_commitments.len() as u64);
            for c in &sub.spent_commitments {
                put_fixed(out, c);
            }
            put_u64(out, sub.nullifiers.len() as u64);
            for n in &sub.nullifiers {
                put_fixed(out, n);
            }
            put_u64(out, sub.nullifier_proofs.len() as u64);
            for pr in &sub.nullifier_proofs {
                put_fixed(out, pr);
            }
            put_u64(out, sub.output_commitments.len() as u64);
            for c in &sub.output_commitments {
                put_fixed(out, c);
            }
            put_bytes(out, &sub.authorization_sig);
            put_fixed(out, &sub.public_digest);
            // The bundle's own bytes are signed with the whole payload at the
            // end of the preimage (`signing_hash`); here only its presence.
            put_u8(out, u8::from(sub.proof_bundle.is_some()));
        }
        TransactionType::PrivacyNoteInsert(commitment) => put_fixed(out, commitment),
        TransactionType::AiAttachExecutionProof { request_id, proof } => {
            put_fixed(out, &request_id.0);
            put_fixed(out, &proof.model_id.0);
            put_fixed(out, &proof.input_commitment);
            put_fixed(out, &proof.output_commitment);
            put_fixed(out, &proof.program_hash);
            put_bytes(out, &proof.proof_bytes);
            put_u64(out, proof.steps);
            put_u64(out, proof.gas_used);
            // Both of these are what the verifier checks the proof against.
            // `weights_digest` is compared with the model's registered digest
            // and `public_inputs` is the bundle
            // `verify_execution_proof_stark` hashes against the envelope, so a
            // node that could rewrite either could point a signed attachment
            // at a different claim.
            put_option_fixed32(out, proof.weights_digest);
            match &proof.public_inputs {
                Some(pi) => {
                    put_u8(out, 1);
                    put_u64(out, pi.chain_id);
                    put_fixed(out, &pi.program_hash);
                    put_fixed(out, &pi.initial_state_root);
                    put_fixed(out, &pi.final_state_root);
                    put_u64(out, pi.sender);
                    put_u64(out, pi.nonce);
                    put_u64(out, pi.block_height);
                    put_u64(out, pi.gas_limit);
                    put_u64(out, pi.gas_used);
                    put_u64(out, pi.exit_code);
                    put_u64(out, pi.trace_len);
                    put_fixed(out, &pi.event_digest);
                    put_fixed(out, &pi.state_writes_digest);
                    put_u64(out, pi.memory_words);
                }
                None => put_u8(out, 0),
            }
            // The weights the verifier rebuilds the initial image from. They
            // are checked against the registered digest, and a relay that
            // swapped them would turn a signed attachment into another claim.
            match &proof.model_weights {
                Some(w) => {
                    put_u8(out, 1);
                    put_u64(out, w.weights.len() as u64);
                    for x in &w.weights {
                        put_u64(out, u64::from(x.cast_unsigned()));
                    }
                    put_u64(out, w.biases.len() as u64);
                    for x in &w.biases {
                        put_u64(out, u64::from(x.cast_unsigned()));
                    }
                }
                None => put_u8(out, 0),
            }
        }
        TransactionType::StateUpdate {
            domain_id,
            domain_height,
            state_updates,
        } => {
            put_u32(out, *domain_id);
            put_u64(out, *domain_height);
            put_u64(out, state_updates.len() as u64);
            for (addr, nonce) in state_updates {
                put_fixed(out, addr.as_bytes());
                put_u64(out, *nonce);
            }
        }
        TransactionType::Identity(identity_tx) => encode_identity_tx(identity_tx, out),
        TransactionType::PoaOnboarding(poa_tx) => encode_poa_onboarding_tx(poa_tx, out),
        TransactionType::RoleBond { role } => {
            put_u8(out, 49);
            put_u32(out, *role);
        }
        TransactionType::Vault(vault_tx) => encode_vault_tx(vault_tx, out),
        TransactionType::RelayCrossDomainMessage(message) => encode_message(message, out),
        TransactionType::RoleUnbond { role } => {
            put_u8(out, 51);
            put_u32(out, *role);
        }
        TransactionType::RoleWithdraw { role } => {
            put_u8(out, 52);
            put_u32(out, *role);
        }
        TransactionType::Validator(validator_tx) => encode_validator_tx(validator_tx, out),
        // The whole payload is signed: its canonical bincode bytes,
        // length-prefixed.
        TransactionType::Bud(storage_tx) => {
            put_u8(out, 70);
            encode_bud_tx(storage_tx, out);
        }
        TransactionType::VerifyStark(verify_tx) => {
            put_u8(out, 80);
            encode_verify_stark_tx(verify_tx, out);
        }
        TransactionType::Lane(lane_tx) => {
            put_u8(out, 81);
            encode_lane_tx(lane_tx, out);
        }
        // The whole payload is signed: its canonical bincode bytes,
        // length-prefixed.
        TransactionType::AuthPolicy(policy_tx) => {
            put_u8(out, 82);
            encode_auth_policy_tx(policy_tx, out);
        }
        TransactionType::ExternalDomain(external_tx) => {
            put_u8(out, 53);
            encode_external_domain_tx(external_tx, out);
        }
        TransactionType::Settlement(settlement_tx) => {
            put_u8(out, 54);
            encode_settlement_tx(settlement_tx, out);
        }
        TransactionType::Bridge(bridge_tx) => {
            put_u8(out, 55);
            encode_bridge_tx(bridge_tx, out);
        }
        TransactionType::CanaryCommit { commitment } => {
            put_u8(out, 56);
            put_fixed(out, commitment);
        }
        TransactionType::CanaryReveal { canary, proof } => {
            put_u8(out, 57);
            put_u8(out, *canary);
            put_bytes(out, proof);
        }
        TransactionType::RegisterHcle { commitment, length } => {
            put_u8(out, 58);
            put_fixed(out, commitment);
            put_u64(out, *length);
        }
        TransactionType::BridgeBurn(burn) => {
            put_u8(out, 50);
            put_fixed(out, &burn.message_id);
            put_u32(out, burn.domain);
            put_u64(out, burn.domain_height);
            put_u32(out, burn.event_index);
            put_u64(out, burn.expiry_height);
            put_fixed(out, &burn.recipient_eth);
            // The holder's authorization is part of the preimage: the executor
            // verifies it, so a relaying node that swapped it for another
            // holder's - or for garbage the gate then rejects - would otherwise
            // change the executed outcome under an unchanged transaction hash.
            put_bytes(out, &burn.holder_public_key);
            put_bytes(out, &burn.holder_signature);
        }
        TransactionType::CrossDomainMessage(message) => {
            put_u8(out, 51);
            // Every field is written out: the id binds them too, but the id is
            // a hash the sender computed, and a signature over the id alone
            // would not commit to WHICH fields the executor is about to insert.
            put_fixed(out, &message.message_id);
            match message.correlation_id {
                None => put_u8(out, 0),
                Some(correlation) => {
                    put_u8(out, 1);
                    put_fixed(out, &correlation);
                }
            }
            put_u32(out, message.source_domain);
            put_u32(out, message.target_domain);
            put_u64(out, message.source_height);
            put_u32(out, message.event_index);
            put_u64(out, message.nonce);
            put_fixed(out, message.sender.as_bytes());
            put_fixed(out, message.recipient.as_bytes());
            put_fixed(out, &message.payload_hash);
            put_bytes(out, &message.kind.as_bytes());
            put_u64(out, message.expiry_height);
            put_bytes(out, &message.sender_public_key);
            // The sender's own signature is part of the preimage too: the
            // executor verifies it against `sender`.
            put_bytes(out, &message.sender_signature);
            // The source domain's quantum class travels with the message and
            // the door refuses a class that differs from the one the chain
            // derives, so it is committed here rather than left to the
            // receiver's lookup.
            put_u8(
                out,
                match message.source_quantum_class {
                    None => 0,
                    Some(crate::crypto::facts::QuantumClass::Classical) => 1,
                    Some(crate::crypto::facts::QuantumClass::Hash) => 3,
                },
            );
        }
    }
}

/// Canonical preimage of a Merkle inclusion proof: the leaf, its index and
/// every sibling, in order.
fn encode_merkle_proof(proof: &crate::cross_domain::MerkleProof, out: &mut Vec<u8>) {
    put_fixed(out, &proof.leaf);
    put_u64(out, u64::try_from(proof.index).unwrap_or(u64::MAX));
    put_u64(out, u64::try_from(proof.siblings.len()).unwrap_or(u64::MAX));
    for sibling in &proof.siblings {
        put_fixed(out, sibling);
    }
}

/// Canonical preimage of a domain event with its inclusion proof. The event
/// is committed through its leaf hash, the value the proof places under the
/// committed event root.
fn encode_proven_bridge_event(
    proven: &crate::cross_domain::bridge_tx::ProvenBridgeEvent,
    out: &mut Vec<u8>,
) {
    put_u32(out, proven.domain);
    put_u64(out, proven.height);
    put_u64(out, proven.sequence);
    put_fixed(out, &proven.expected_block_hash);
    put_fixed(out, &proven.event.leaf_hash());
    encode_merkle_proof(&proven.proof, out);
}

/// Canonical preimage of a bridge transaction. Every pub field of every
/// carried struct is written explicitly (the `wire-fields-are-signed` gate
/// enforces the coverage).
fn encode_bridge_tx(tx: &crate::cross_domain::bridge_tx::BridgeTx, out: &mut Vec<u8>) {
    use crate::cross_domain::bridge_tx::BridgeTx;
    match tx {
        BridgeTx::RegisterAsset { asset_id, domain } => {
            put_u8(out, 0);
            put_fixed(out, &asset_id.0);
            put_u32(out, *domain);
        }
        BridgeTx::Lock(request) => {
            put_u8(out, 1);
            put_u32(out, request.source_domain);
            put_u32(out, request.target_domain);
            put_u64(out, request.source_height);
            put_u32(out, request.event_index);
            put_fixed(out, &request.asset_id.0);
            put_fixed(out, request.recipient.as_bytes());
            put_u64(out, request.amount);
            put_u64(out, request.expiry_height);
        }
        BridgeTx::Mint(proven) => {
            put_u8(out, 2);
            encode_proven_bridge_event(proven, out);
        }
        BridgeTx::BurnWithEvent(request) => {
            put_u8(out, 3);
            put_fixed(out, &request.message_id);
            put_u32(out, request.domain);
            put_u64(out, request.domain_height);
            put_u32(out, request.event_index);
            put_u64(out, request.expiry_height);
            put_fixed(out, &request.recipient_eth);
        }
        BridgeTx::Unlock(proven) => {
            put_u8(out, 4);
            encode_proven_bridge_event(proven, out);
        }
        BridgeTx::RelayProof {
            message_id,
            source_domain,
            proof,
        } => {
            put_u8(out, 5);
            put_fixed(out, message_id);
            put_u32(out, *source_domain);
            encode_merkle_proof(proof, out);
        }
        BridgeTx::PostProverBond { domain, bond_atoms } => {
            put_u8(out, 6);
            put_u32(out, *domain);
            put_u64(out, *bond_atoms);
        }
        BridgeTx::PinProver {
            domain,
            prover_ed25519_pubkey,
        } => {
            put_u8(out, 7);
            put_u32(out, *domain);
            put_fixed(out, prover_ed25519_pubkey);
        }
        BridgeTx::ReportDoubleRoot {
            domain,
            domain_height,
            state_root_a,
            ed25519_sig_a,
            state_root_b,
            ed25519_sig_b,
        } => {
            put_u8(out, 8);
            put_u32(out, *domain);
            put_u64(out, *domain_height);
            put_fixed(out, state_root_a);
            put_bytes(out, ed25519_sig_a);
            put_fixed(out, state_root_b);
            put_bytes(out, ed25519_sig_b);
        }
        BridgeTx::UnbondProver { domain } => {
            put_u8(out, 9);
            put_u32(out, *domain);
        }
        BridgeTx::WithdrawProverBond { domain } => {
            put_u8(out, 10);
            put_u32(out, *domain);
        }
    }
}

/// What a zk submission says beside the proof its payload hash binds: the
/// states it opens and publishes, and the posted parts its bytes come from.
fn encode_zk_state_and_parts(submission: &crate::prover::ZkProofSubmission, out: &mut Vec<u8>) {
    for state in [&submission.parent_state, &submission.state] {
        put_u64(out, state.len() as u64);
        for (slot, value) in state {
            put_u64(out, *slot);
            put_u64(out, *value);
        }
    }
    put_u64(out, submission.proof_parts.len() as u64);
    for part in &submission.proof_parts {
        put_fixed(out, part);
    }
}

/// Canonical preimage of a settlement transaction. Every pub field of every
/// carried struct is written explicitly, or through the hash that commits all
/// of it: a commitment's leaf hash, a finality proof's hash, a ZK proof's
/// payload binding hash, or the canonical proof-market task-kind bytes (the
/// `wire-fields-are-signed` gate enforces the coverage).
fn encode_settlement_tx(tx: &crate::settlement::domains::SettlementTx, out: &mut Vec<u8>) {
    use crate::settlement::domains::SettlementTx;
    match tx {
        SettlementTx::RegisterDomain(domain) => {
            put_u8(out, 0);
            put_u32(out, domain.id);
            put_bytes(out, &domain.kind.as_bytes());
            put_u8(
                out,
                match domain.status {
                    crate::domain::DomainStatus::Active => 0,
                    crate::domain::DomainStatus::Frozen => 1,
                    crate::domain::DomainStatus::Retired => 2,
                },
            );
            put_u64(out, domain.domain_chain_id);
            put_option_address(out, domain.operator);
            put_u64(out, domain.operator_bond);
            put_fixed(out, &domain.config_hash);
            put_fixed(out, &domain.validator_set_hash);
            put_string(out, &domain.finality_adapter);
            put_u64(out, domain.min_confirmations);
            put_u8(out, u8::from(domain.bridge_enabled));
            put_bytes(out, &domain.block_hash_scheme.as_bytes());
            put_bytes(out, &domain.state_root_scheme.as_bytes());
            put_bytes(out, &domain.tx_root_scheme.as_bytes());
            put_u64(out, domain.last_committed_height);
            put_fixed(out, &domain.last_committed_hash);
            match &domain.pow_parameters {
                Some(params) => {
                    put_u8(out, 1);
                    put_u32(out, params.min_difficulty_bits);
                    put_u32(out, params.max_difficulty_bits);
                    put_u128(out, params.min_cumulative_work);
                    put_u32(out, params.max_headers);
                }
                None => put_u8(out, 0),
            }
            put_u64(
                out,
                u64::try_from(domain.zk_program_allowlist.len()).unwrap_or(u64::MAX),
            );
            for program in &domain.zk_program_allowlist {
                put_fixed(out, program);
            }
            put_option_fixed32(out, domain.plugin_code_hash);
            put_fixed(out, &domain.genesis_state_root);
        }
        SettlementTx::SubmitCommitment(payload) => {
            put_u8(out, 1);
            put_fixed(out, &payload.commitment.leaf_hash());
            // A proof bincode cannot encode cannot cross the wire either, and
            // the door refuses it; the marker keeps the preimage total.
            match crate::domain::hash_finality_proof(&payload.proof) {
                Ok(hash) => {
                    put_u8(out, 1);
                    put_fixed(out, &hash);
                }
                Err(_) => put_u8(out, 0),
            }
        }
        SettlementTx::RegisterSovereignTemplate(template) => {
            put_u8(out, 2);
            put_fixed(out, &template.template_id);
            put_u32(out, template.domain_id);
            match &template.class {
                crate::domain::sovereign::SovereignDomainClass::Cbdc => put_u8(out, 0),
                crate::domain::sovereign::SovereignDomainClass::PublicSector => put_u8(out, 1),
                crate::domain::sovereign::SovereignDomainClass::EnterprisePoa => put_u8(out, 2),
                crate::domain::sovereign::SovereignDomainClass::Consortium => put_u8(out, 3),
                crate::domain::sovereign::SovereignDomainClass::Custom(label) => {
                    put_u8(out, 4);
                    put_string(out, label);
                }
            }
            put_bytes(out, &template.consensus_kind.as_bytes());
            put_fixed(out, template.operator.as_bytes());
            put_u8(out, u8::from(template.requires_kyc));
            put_fixed(out, &template.compliance.root());
            put_u8(out, template.lifecycle.tag());
        }
        SettlementTx::SetZkProgram {
            domain_id,
            program,
            allow,
        } => {
            put_u8(out, 3);
            put_u32(out, *domain_id);
            put_fixed(out, program);
            put_u8(out, u8::from(*allow));
        }
        SettlementTx::SubmitZkProof(submission) => {
            put_u8(out, 4);
            encode_message(&submission.message, out);
            put_fixed(
                out,
                &crate::prover::ZkProofSubmission::payload_binding_hash(
                    &submission.proof,
                    &submission.public_inputs,
                    &submission.program,
                    submission.message.target_domain,
                    submission.message.source_height,
                ),
            );
            encode_zk_state_and_parts(submission, out);
        }
        SettlementTx::ProofMarket(market_tx) => {
            put_u8(out, 5);
            encode_proof_market_tx(market_tx, out);
        }
        SettlementTx::RelayerIntent(intent_tx) => {
            // 7 belongs to SharedSecurity. A distinct tag prevents signatures
            // crossing settlement transaction variants.
            put_u8(out, 9);
            encode_relayer_intent_tx(intent_tx, out);
        }
        SettlementTx::AppBinding(_) => {
            put_u8(out, 6);
            // AppBinding carries several bounded byte fields and an external
            // proof. They are signed with the whole payload at the end of the
            // preimage (`signing_hash`); the door performs the semantic and
            // size checks before writing state.
        }
        SettlementTx::SharedSecurity(_) => {
            put_u8(out, 7);
            // Same convention as AppBinding: the whole payload signed at the
            // end of the preimage carries it; the door bounds every field.
        }
        SettlementTx::DeliverMessage(delivery) => {
            put_u8(out, 8);
            put_u32(out, delivery.domain_id);
            put_u64(out, delivery.domain_height);
            put_u64(out, delivery.sequence);
            put_fixed(out, &delivery.block_hash);
            // The event is committed whole with the payload at the end of
            // the preimage (`signing_hash`): the event leaf binds the message
            // id, and the message body is in the leaf's preimage through it.
            put_fixed(out, &delivery.proof.leaf);
            put_u64(out, delivery.proof.index as u64);
            put_u64(out, delivery.proof.siblings.len() as u64);
            for sibling in &delivery.proof.siblings {
                put_fixed(out, sibling);
            }
        }
        SettlementTx::ObjectLayer(_) => {
            // Keep this tag distinct from RelayerIntent (9): a signed
            // settlement preimage must not cross transaction variants.
            put_u8(out, 10);
            // The bytes of this variant are signed once, whole, at the end of
            // the preimage (`signing_hash`); the tag keeps variants apart.
        }
        SettlementTx::NotaryAnchor { root, entry_count } => {
            put_u8(out, 11);
            put_fixed(out, root);
            put_u64(out, *entry_count);
        }
        // Tag 12 carried LDF certificates; they travel in the block body now.
        SettlementTx::DeepLock(lock) => {
            put_u8(out, 13);
            encode_ldf_certificate(&lock.certificate, out);
            put_option_fixed32(out, lock.previous);
            put_u64(out, lock.bridge.len() as u64);
            for a in &lock.bridge {
                put_fixed(out, &a.member);
                put_bytes(out, &a.signature);
            }
        }
        SettlementTx::Swap(_) => {
            put_u8(out, 14);
            // The bytes of this variant are signed once, whole, at the end of
            // the preimage (`signing_hash`); the tag keeps variants apart.
        }
        SettlementTx::Outbox(_) => {
            put_u8(out, 15);
            // The bytes of this variant are signed once, whole, at the end of
            // the preimage (`signing_hash`); the tag keeps variants apart.
        }
        SettlementTx::ContentFacts(_) => {
            put_u8(out, 16);
            // The bytes of this variant are signed once, whole, at the end of
            // the preimage (`signing_hash`); the tag keeps variants apart.
        }
        SettlementTx::Bundle(_) => {
            put_u8(out, 17);
            // The bytes of this variant are signed once, whole, at the end of
            // the preimage (`signing_hash`); the tag keeps variants apart.
        }
        SettlementTx::ChangeSignerSet(change) => {
            put_u8(out, 18);
            put_u64(out, change.domain_id.into());
            put_u64(out, change.index);
            put_u64(out, change.current.len() as u64);
            put_u64(out, change.next.len() as u64);
            put_u64(out, change.approval.len() as u64);
            // The bytes of this variant are signed once, whole, at the end of
            // the preimage (`signing_hash`); the tag keeps variants apart.
        }
        SettlementTx::PostProofPart(part) => {
            put_u8(out, 19);
            put_fixed(out, &part.id());
        }
        SettlementTx::RetireDomain { domain_id } => {
            put_u8(out, 20);
            put_u64(out, (*domain_id).into());
        }
    }
}

fn encode_relayer_intent_tx(tx: &crate::relayer::policy::RelayerIntentTx, out: &mut Vec<u8>) {
    use crate::relayer::policy::RelayerIntentTx;
    match tx {
        RelayerIntentTx::Open { intent, policy } => {
            put_u8(out, 0);
            put_fixed(out, &intent.intent_id);
            put_fixed(out, &intent.policy_hash);
            put_fixed(out, &policy.policy_hash());
        }
        RelayerIntentTx::Bid(bid) => {
            put_u8(out, 1);
            put_fixed(out, &bid.intent_id);
            put_fixed(out, bid.relayer.as_bytes());
            put_u64(out, bid.quoted_fee);
            put_fixed(out, &bid.proof_commitment);
            put_u64(out, bid.bond);
            put_u64(out, bid.expires_at_block);
        }
        RelayerIntentTx::Settle {
            intent_id,
            paid_fee,
            result,
        } => {
            put_u8(out, 2);
            put_fixed(out, intent_id);
            put_u64(out, *paid_fee);
            // result_leaf commits to every result fact, including an optional
            // message. The receipt bytes and anchored root are written too,
            // so changing either cannot preserve the signed preimage.
            put_fixed(out, &result.result_leaf());
            put_bytes(out, &result.receipt_proof);
            put_fixed(out, &result.external_state_root);
        }
        RelayerIntentTx::Expire { intent_id } => {
            put_u8(out, 3);
            put_fixed(out, intent_id);
        }
        RelayerIntentTx::Award { intent_id, solver } => {
            put_u8(out, 4);
            put_fixed(out, intent_id);
            // The named solver is part of the signed preimage: without it a
            // relayer could redirect an owner's award to another bid.
            put_fixed(out, solver.as_bytes());
        }
    }
}

fn encode_proof_market_tx(tx: &crate::settlement::proof_market::ProofMarketTx, out: &mut Vec<u8>) {
    use crate::settlement::proof_market::ProofMarketTx;
    match tx {
        ProofMarketTx::FundEscrow { amount } => {
            put_u8(out, 0);
            put_u64(out, *amount);
        }
        ProofMarketTx::CreateTask {
            kind,
            deadline_epoch,
            reward,
            slash_condition_hash,
            min_prover_stake,
        } => {
            put_u8(out, 1);
            put_bytes(out, &kind.canonical_bytes());
            put_u64(out, *deadline_epoch);
            put_u64(out, *reward);
            put_fixed(out, slash_condition_hash);
            put_u64(out, *min_prover_stake);
        }
        ProofMarketTx::AssignTask { task_id } => {
            put_u8(out, 2);
            put_fixed(out, task_id);
        }
        ProofMarketTx::SubmitZkProof {
            task_id,
            submission,
        } => {
            put_u8(out, 3);
            put_fixed(out, task_id);
            encode_message(&submission.message, out);
            put_fixed(out, &submission.expected_payload_hash());
            encode_zk_state_and_parts(submission, out);
        }
        ProofMarketTx::SubmitReceipt { task_id, proof } => {
            put_u8(out, 6);
            put_fixed(out, task_id);
            put_fixed(out, &proof.commitment.leaf_hash());
            match crate::domain::hash_finality_proof(&proof.proof) {
                Ok(hash) => {
                    put_u8(out, 1);
                    put_fixed(out, &hash);
                }
                Err(_) => put_u8(out, 0),
            }
        }
        ProofMarketTx::PayReceipt { task_id } => {
            put_u8(out, 4);
            put_fixed(out, task_id);
        }
        ProofMarketTx::RefundExpired { task_id } => {
            put_u8(out, 5);
            put_fixed(out, task_id);
        }
        ProofMarketTx::WithdrawEscrow { amount } => {
            // Appended after every existing canonical tag so adding the
            // recovery door cannot change any already-signed preimage.
            put_u8(out, 7);
            put_u64(out, *amount);
        }
    }
}

/// Canonical preimage of a B.U.D. storage transaction. Every pub field of
/// every carried variant and struct is written explicitly; nothing is bincode-ed
/// (enforced by `wire-fields-are-signed`).
fn encode_bud_content_id(content_id: &crate::bud::content_id::ContentId, out: &mut Vec<u8>) {
    use crate::bud::content_id::ContentIdKind;
    match content_id.kind {
        ContentIdKind::Public => put_u8(out, 0),
        ContentIdKind::Sealed => put_u8(out, 1),
    }
    put_fixed(out, &content_id.digest);
    put_u64(out, content_id.len);
}

fn encode_bud_profile(profile: &crate::bud::limits::Profile, out: &mut Vec<u8>) {
    out.extend_from_slice(&profile.id.to_le_bytes());
    put_u8(out, profile.qr_version);
    out.extend_from_slice(&profile.symbol_size.to_le_bytes());
    out.extend_from_slice(&profile.fps.to_le_bytes());
    put_u32(out, profile.k_max);
}

fn encode_bud_record(record: &crate::bud::pipeline::ObjectRecord, out: &mut Vec<u8>) {
    encode_bud_content_id(&record.content_id, out);
    put_u64(out, record.object_len);
    put_fixed(out, &record.commitment);
    encode_bud_profile(&record.profile, out);
    out.extend_from_slice(&record.codec.to_le_bytes());
    put_u32(out, record.symbols_per_segment);
    put_fixed(out, &record.segments_root);
    // The base, the sketch and `no_base` are signed: a relay cannot point a
    // registration at another base.
    out.extend_from_slice(&record.reference.encode());
}

/// The placement fields of `record` and the most its signer pays, signed only
/// under the variant tags that carry them: a rule-1 record without a bound
/// keeps the bytes it always had, and no two forms share a tag.
fn encode_bud_placement(
    record: &crate::bud::pipeline::ObjectRecord,
    max_fee: Option<u64>,
    out: &mut Vec<u8>,
) {
    put_u8(out, record.placement_rule);
    put_u8(out, record.class.tag());
    put_u32(out, record.tail_symbols);
    put_option_u64(out, max_fee);
}

fn encode_member_set(set: &crate::bud::volume::MemberSet, out: &mut Vec<u8>) {
    put_fixed(out, &set.root);
    put_u32(out, set.count);
    put_u64(out, set.bytes);
    put_u8(out, u8::from(set.own));
}

fn encode_member_proof(member: &crate::bud::volume::MemberProof, out: &mut Vec<u8>) {
    put_u32(out, member.index);
    put_fixed(out, &member.row.owner);
    put_u32(out, member.row.len);
    put_u8(out, member.row.flags);
    put_fixed(out, &member.content);
    put_u64(out, member.path.len() as u64);
    for step in &member.path {
        put_option_fixed32(out, *step);
    }
}

fn encode_film_head(head: &crate::bud::film::FilmHead, out: &mut Vec<u8>) {
    put_bytes(out, &head.symbol);
    put_u64(out, head.symbol_path.len() as u64);
    for step in &head.symbol_path {
        put_option_fixed32(out, *step);
    }
    put_fixed(out, &head.segment_root);
    put_u64(out, head.segment_path.len() as u64);
    for step in &head.segment_path {
        put_option_fixed32(out, *step);
    }
}

fn encode_bud_proof(proof: &crate::bud::custody::CustodyProof, out: &mut Vec<u8>) {
    put_u64(out, proof.segment);
    put_u32(out, proof.esi);
    put_u64(out, proof.position);
    put_u64(out, proof.sub_block);
    put_fixed(out, &proof.bytes);
    put_u64(out, proof.symbol_path.len() as u64);
    for step in &proof.symbol_path {
        put_option_fixed32(out, *step);
    }
    put_u64(out, proof.root_path.len() as u64);
    for step in &proof.root_path {
        put_option_fixed32(out, *step);
    }
    put_fixed(out, &proof.segment_root);
    put_u64(out, proof.segment_path.len() as u64);
    for step in &proof.segment_path {
        put_option_fixed32(out, *step);
    }
}

fn encode_bud_shred_auth(auth: &crate::bud::delete::GrantShredAuth, out: &mut Vec<u8>) {
    put_fixed(out, &auth.grant_tag);
    put_fixed(out, &auth.revoke_secret);
}

fn encode_block_lock(lock: &crate::consensus::ldf::lock::BlockLock, out: &mut Vec<u8>) {
    put_bytes(out, &lock.message());
    put_bytes(out, &lock.signature);
}
fn encode_signed_lane_message(
    m: &crate::consensus::ldf::lane_tx::SignedLaneMessage,
    out: &mut Vec<u8>,
) {
    put_u64(out, m.height);
    put_bytes(out, &m.message);
    put_bytes(out, &m.signature);
}
fn encode_ldf_certificate(
    cert: &crate::consensus::ldf::certificate::LdfCertificate,
    out: &mut Vec<u8>,
) {
    put_bytes(
        out,
        &cert.subject.message(crate::consensus::ldf::sig::Lane::A),
    );
    for lane in [&cert.lane_a, &cert.lane_b] {
        put_u64(out, lane.len() as u64);
        for a in lane {
            put_fixed(out, &a.member);
            put_bytes(out, &a.signature);
        }
    }
}
fn encode_optional_lane_key(key: Option<&crate::consensus::ldf::sig::LaneKey>, out: &mut Vec<u8>) {
    match key {
        None => put_u8(out, 0),
        Some(key) => {
            put_u8(out, 1);
            put_bytes(out, &key.to_bytes());
        }
    }
}
fn encode_lane_tx(tx: &crate::consensus::ldf::lane_tx::LaneTx, out: &mut Vec<u8>) {
    use crate::consensus::ldf::lane_tx::{LaneEvidence, LaneTx};
    match tx {
        LaneTx::RegisterWork {
            key,
            hcle_commitment,
        } => {
            put_u8(out, 0);
            put_bytes(out, &key.to_bytes());
            put_fixed(out, hcle_commitment);
        }
        LaneTx::RefreshWorkHcle { hcle_commitment } => {
            put_u8(out, 1);
            put_fixed(out, hcle_commitment);
        }
        LaneTx::ExitWork => put_u8(out, 2),
        LaneTx::WithdrawWork => put_u8(out, 3),
        LaneTx::HandoverLaneA {
            next_key,
            next_standby,
        } => {
            put_u8(out, 5);
            put_bytes(out, &next_key.to_bytes());
            encode_optional_lane_key(next_standby.as_ref(), out);
        }
        LaneTx::HandoverLaneB {
            next_key,
            next_standby,
        } => {
            put_u8(out, 6);
            put_bytes(out, &next_key.to_bytes());
            encode_optional_lane_key(next_standby.as_ref(), out);
        }
        LaneTx::SetStandby { key } => {
            put_u8(out, 7);
            put_bytes(out, &key.to_bytes());
        }
        LaneTx::HeirSync(sync) => {
            use crate::consensus::ldf::succession::HeirProof;
            let put_list = |out: &mut Vec<u8>, items: &[Vec<u8>]| {
                put_u64(out, items.len() as u64);
                for item in items {
                    put_bytes(out, item);
                }
            };
            put_u8(out, 8);
            put_fixed(out, &sync.root_ref);
            put_u64(out, sync.count);
            put_fixed(out, &sync.acc);
            match &sync.proof {
                HeirProof::Evm {
                    account_proof,
                    count_proof,
                    acc_proof,
                } => {
                    put_u8(out, 0);
                    put_list(out, account_proof);
                    put_list(out, count_proof);
                    put_list(out, acc_proof);
                }
                HeirProof::Fake => put_u8(out, 1),
                HeirProof::Held => put_u8(out, 2),
            }
            put_list(out, &sync.entries);
            put_u64(out, sync.rest.len() as u64);
            for digest in &sync.rest {
                put_fixed(out, digest);
            }
            match &sync.below {
                Some(below) => {
                    put_u8(out, 1);
                    put_fixed(out, below);
                }
                None => put_u8(out, 0),
            }
        }
        LaneTx::HeirHeader(header) => {
            put_u8(out, 9);
            put_bytes(out, &header.committee);
            put_bytes(out, &header.update);
            match &header.next {
                None => put_u8(out, 0),
                Some(next) => {
                    put_u8(out, 1);
                    put_fixed(out, &next.root);
                    put_u64(out, next.branch.len() as u64);
                    for node in &next.branch {
                        put_fixed(out, node);
                    }
                }
            }
        }
        LaneTx::SubmitEvidence(evidence) => {
            put_u8(out, 4);
            match evidence.as_ref() {
                LaneEvidence::LockEquivocation(e) => {
                    put_u8(out, 0);
                    encode_block_lock(&e.first, out);
                    encode_block_lock(&e.second, out);
                }
                LaneEvidence::LeafReuse(r) => {
                    put_u8(out, 1);
                    put_fixed(out, &r.member);
                    encode_signed_lane_message(&r.first, out);
                    encode_signed_lane_message(&r.second, out);
                }
                LaneEvidence::ConflictingCertificates(c) => {
                    put_u8(out, 2);
                    encode_ldf_certificate(&c.first, out);
                    encode_ldf_certificate(&c.second, out);
                }
            }
        }
    }
}
fn encode_verify_stark_tx(
    tx: &crate::aggregation::programs::pcs_claim::VerifyStarkTx,
    out: &mut Vec<u8>,
) {
    put_fixed(out, &tx.air_id);
    put_u8(out, tx.degree_bits);
    put_u64(out, tx.public_values.len() as u64);
    for &pv in &tx.public_values {
        put_u64(out, pv);
    }
    put_bytes(out, &tx.air_aux_data);
    put_fixed(out, &tx.commitments.trace);
    put_option_fixed32(out, tx.commitments.aux_trace);
    put_fixed(out, &tx.commitments.quotient_chunks);
    put_option_fixed32(out, tx.commitments.random);

    let put_ext_slice = |out: &mut Vec<u8>, slice: &[[u64; 3]]| {
        put_u64(out, slice.len() as u64);
        for limbs in slice {
            for &limb in limbs {
                put_u64(out, limb);
            }
        }
    };
    let put_opt_ext_slice = |out: &mut Vec<u8>, opt: Option<&Vec<[u64; 3]>>| match opt {
        Some(v) => {
            put_u8(out, 1);
            put_ext_slice(out, v);
        }
        None => put_u8(out, 0),
    };
    put_ext_slice(out, &tx.opened_values.trace_local);
    put_opt_ext_slice(out, tx.opened_values.trace_next.as_ref());
    put_opt_ext_slice(out, tx.opened_values.aux_trace_local.as_ref());
    put_opt_ext_slice(out, tx.opened_values.aux_trace_next.as_ref());
    put_opt_ext_slice(out, tx.opened_values.preprocessed_local.as_ref());
    put_opt_ext_slice(out, tx.opened_values.preprocessed_next.as_ref());
    put_u64(out, tx.opened_values.quotient_chunks.len() as u64);
    for chunk in &tx.opened_values.quotient_chunks {
        put_ext_slice(out, chunk);
    }
    put_opt_ext_slice(out, tx.opened_values.random.as_ref());
}

fn encode_bud_tx(tx: &crate::bud::tx::BudTx, out: &mut Vec<u8>) {
    use crate::bud::tx::BudTx;
    match tx {
        BudTx::RegisterObject {
            record,
            lifetime_epochs,
            gateway,
            max_fee,
            ticket,
        } => {
            if let Some(ticket) = ticket {
                put_u8(out, 48);
                encode_bud_placement(record, *max_fee, out);
                put_fixed(out, ticket);
            } else if record.placement_fields().is_some() || max_fee.is_some() {
                put_u8(out, 40);
                encode_bud_placement(record, *max_fee, out);
            } else {
                put_u8(out, 0);
            }
            encode_bud_record(record, out);
            put_u64(out, *lifetime_epochs);
            // The gateway is signed: a relay cannot redirect its share.
            put_option_fixed32(out, *gateway);
        }
        BudTx::CustodyAck { object } => {
            put_u8(out, 1);
            put_fixed(out, object);
        }
        BudTx::CustodyProofBatch { proofs } => {
            put_u8(out, 2);
            put_u64(out, proofs.len() as u64);
            for (object, proof) in proofs {
                put_fixed(out, object);
                encode_bud_proof(proof, out);
            }
        }
        BudTx::ReclaimShare { object, proofs } => {
            put_u8(out, 15);
            put_fixed(out, object);
            put_u64(out, proofs.len() as u64);
            for proof in proofs {
                encode_bud_proof(proof, out);
            }
        }
        BudTx::BindNft { nft, object } => {
            put_u8(out, 4);
            put_fixed(out, nft);
            put_fixed(out, object);
        }
        BudTx::BurnReference { nft } => {
            put_u8(out, 5);
            put_fixed(out, nft);
        }
        BudTx::DeleteObject { object } => {
            put_u8(out, 14);
            put_fixed(out, object);
        }
        BudTx::RenewObject {
            object,
            extra_epochs,
            max_fee,
        } => {
            if max_fee.is_some() {
                put_u8(out, 42);
                put_option_u64(out, *max_fee);
            } else {
                put_u8(out, 6);
            }
            put_fixed(out, object);
            put_u64(out, *extra_epochs);
        }
        BudTx::DeclineContent { content } => {
            put_u8(out, 7);
            encode_bud_content_id(content, out);
        }
        BudTx::IssueViewGrant {
            nft,
            grant_nonce,
            row,
            capsule,
        } => {
            put_u8(out, 8);
            put_fixed(out, nft);
            put_fixed(out, grant_nonce);
            encode_grant_row(row, out);
            put_bytes(out, capsule);
        }
        BudTx::RevokeViewGrant {
            grant_tag,
            revoke_secret,
        } => {
            put_u8(out, 9);
            put_fixed(out, grant_tag);
            put_fixed(out, revoke_secret);
        }
        BudTx::SocialDelete { nft, grant_shreds } => {
            put_u8(out, 10);
            put_fixed(out, nft);
            put_u64(out, grant_shreds.len() as u64);
            for auth in grant_shreds {
                encode_bud_shred_auth(auth, out);
            }
        }
        BudTx::ReleaseShares {
            object,
            segment,
            lower_quota_bytes,
        } => {
            put_u8(out, 11);
            put_fixed(out, object);
            match segment {
                Some(seg) => {
                    put_u8(out, 1);
                    put_u64(out, *seg);
                }
                None => put_u8(out, 0),
            }
            put_u64(out, *lower_quota_bytes);
        }
        BudTx::ReplaceObject {
            old_object,
            new_record,
            attestations,
            proposer_stake,
        } => {
            if new_record.placement_fields().is_some() {
                put_u8(out, 43);
                encode_bud_placement(new_record, None, out);
            } else {
                put_u8(out, 12);
            }
            put_fixed(out, old_object);
            encode_bud_record(new_record, out);
            put_u64(out, attestations.len() as u64);
            for att in attestations {
                put_fixed(out, &att.validator);
                encode_bud_content_id(&att.verified_content_id, out);
                put_fixed(out, &att.new_commitment);
                put_bytes(out, &att.signature);
            }
            put_u64(out, *proposer_stake);
        }
        BudTx::PayFallbackView {
            object,
            receipt_id,
            amount_atoms,
        } => {
            put_u8(out, 13);
            put_fixed(out, object);
            put_fixed(out, receipt_id);
            put_u64(out, *amount_atoms);
        }
        BudTx::Takedown { content } => {
            put_u8(out, 16);
            encode_bud_content_id(content, out);
        }
        BudTx::SetCatalog { tag, object } => {
            put_u8(out, 17);
            put_fixed(out, tag);
            put_fixed(out, object);
        }
        BudTx::SetPointer { tag, object, prev } => {
            put_u8(out, 65);
            put_fixed(out, tag);
            put_fixed(out, object);
            put_u8(out, u8::from(prev.is_some()));
            if let Some(prev) = prev {
                put_fixed(out, prev);
            }
        }
        BudTx::MoveNft {
            nft,
            object,
            sealed_meta,
        } => {
            put_u8(out, 18);
            put_fixed(out, nft);
            put_fixed(out, object);
            match sealed_meta {
                Some(meta) => {
                    put_u8(out, 1);
                    put_fixed(out, meta);
                }
                None => put_u8(out, 0),
            }
        }
        BudTx::RegisterBoardKey { kem_public, lane } => {
            put_u8(out, 19);
            put_bytes(out, kem_public);
            put_u8(
                out,
                match lane {
                    None => 0,
                    Some(crate::consensus::ldf::sig::Lane::A) => 1,
                    Some(crate::consensus::ldf::sig::Lane::B) => 2,
                },
            );
        }
        BudTx::ConsumeGrant {
            grant_tag,
            ephemeral_public,
            fee_atoms,
            height,
        } => {
            put_u8(out, 20);
            put_fixed(out, grant_tag);
            put_bytes(out, ephemeral_public);
            put_u64(out, *fee_atoms);
            put_u64(out, *height);
        }
        BudTx::ReportRelease { grant_tag } => {
            put_u8(out, 21);
            put_fixed(out, grant_tag);
        }
        BudTx::CompleteRetire { object, evidence } => {
            put_u8(out, 22);
            put_fixed(out, object);
            put_u64(out, evidence.len() as u64);
            for ev in evidence {
                put_fixed(out, &ev.nft);
                put_u64(out, ev.links.len() as u64);
                for link in &ev.links {
                    put_bytes(out, &link.encode());
                }
                put_fixed(out, &ev.head);
                for (epoch, inclusion) in [&ev.old_inclusion, &ev.new_inclusion] {
                    put_u64(out, *epoch);
                    put_fixed(out, &inclusion.key);
                    put_fixed(out, &inclusion.owner);
                    encode_bud_record(&inclusion.record, out);
                    put_u64(out, inclusion.expires_at);
                    put_fixed(out, &inclusion.state_digest);
                    put_u64(out, inclusion.proof.index);
                    put_u64(out, inclusion.proof.leaf_count);
                    put_u64(out, inclusion.proof.siblings.len() as u64);
                    for sibling in &inclusion.proof.siblings {
                        put_fixed(out, sibling);
                    }
                }
                put_fixed(out, &ev.proof_object);
            }
        }
        BudTx::ListForSale {
            nft,
            object,
            price_atoms,
            key_digest,
            receive_key,
            board_grant,
            bond_atoms,
            preview,
        } => {
            put_u8(out, 23);
            put_fixed(out, nft);
            put_fixed(out, object);
            put_u64(out, *price_atoms);
            put_fixed(out, key_digest);
            put_bytes(out, receive_key);
            match board_grant {
                Some((tag, nonce)) => {
                    put_u8(out, 1);
                    put_fixed(out, tag);
                    put_fixed(out, nonce);
                }
                None => put_u8(out, 0),
            }
            put_u64(out, *bond_atoms);
            match preview {
                Some(p) => {
                    put_u8(out, 1);
                    put_fixed(out, p);
                }
                None => put_u8(out, 0),
            }
        }
        BudTx::BuySale {
            listing,
            encapsulated,
        } => {
            put_u8(out, 24);
            put_fixed(out, listing);
            put_bytes(out, encapsulated);
        }
        BudTx::AnswerSale { sale, masked_key } => {
            put_u8(out, 25);
            put_fixed(out, sale);
            put_fixed(out, masked_key);
        }
        BudTx::DisputeSale { sale, seed } => {
            put_u8(out, 26);
            put_fixed(out, sale);
            put_fixed(out, seed);
        }
        BudTx::CloseSale { sale } => {
            put_u8(out, 27);
            put_fixed(out, sale);
        }
        BudTx::Delist { listing } => {
            put_u8(out, 28);
            put_fixed(out, listing);
        }
        BudTx::CustodyAckBatch { objects } => {
            put_u8(out, 29);
            put_u64(out, objects.len() as u64);
            for object in objects {
                put_fixed(out, object);
            }
        }
        BudTx::RegisterMap {
            record,
            bases,
            parts,
            lifetime_epochs,
            gateway,
            max_fee,
            ticket,
        } => {
            if let Some(ticket) = ticket {
                put_u8(out, 49);
                encode_bud_placement(record, *max_fee, out);
                put_fixed(out, ticket);
            } else if record.placement_fields().is_some() || max_fee.is_some() {
                put_u8(out, 41);
                encode_bud_placement(record, *max_fee, out);
            } else {
                put_u8(out, 30);
            }
            encode_bud_record(record, out);
            put_u64(out, bases.len() as u64);
            for base in bases {
                put_fixed(out, base);
            }
            put_u64(out, parts.len() as u64);
            for part in parts {
                out.extend_from_slice(&part.to_le_bytes());
            }
            put_u64(out, *lifetime_epochs);
            put_option_fixed32(out, *gateway);
        }
        BudTx::RegisterPartyRecord {
            session_id,
            parties,
            heads,
            lifetime_epochs,
        } => {
            put_u8(out, 31);
            put_fixed(out, session_id);
            put_u64(out, parties.len() as u64);
            for party in parties {
                put_fixed(out, party);
            }
            put_u64(out, heads.len() as u64);
            for head in heads {
                put_fixed(out, &head.head);
                put_u64(out, head.objects);
                put_u64(out, head.bytes);
            }
            put_u64(out, *lifetime_epochs);
        }
        BudTx::ConfirmPartyRecord { record } => {
            put_u8(out, 32);
            put_fixed(out, record);
        }
        BudTx::BindPartyNft { nft, record } => {
            put_u8(out, 33);
            put_fixed(out, nft);
            put_fixed(out, record);
        }
        BudTx::UnbindPartyNft { nft } => {
            put_u8(out, 34);
            put_fixed(out, nft);
        }
        BudTx::RenewPartyRecord {
            record,
            extra_epochs,
        } => {
            put_u8(out, 35);
            put_fixed(out, record);
            put_u64(out, *extra_epochs);
        }
        BudTx::LeavePartyRecord { record } => {
            put_u8(out, 36);
            put_fixed(out, record);
        }
        BudTx::CustodyAckEpoch { epoch, except } => {
            put_u8(out, 44);
            put_u64(out, *epoch);
            put_u64(out, except.len() as u64);
            for object in except {
                put_fixed(out, object);
            }
        }
        BudTx::CustodyAnswers {
            answers,
            proofs_digest,
        } => {
            put_u8(out, 45);
            put_u64(out, answers.len() as u64);
            for (object, segment) in answers {
                put_fixed(out, object);
                put_u64(out, *segment);
            }
            put_fixed(out, proofs_digest);
        }
        BudTx::ReclaimHolder { proofs_digest } => {
            put_u8(out, 46);
            put_fixed(out, proofs_digest);
        }
        BudTx::RequestAudit {
            object,
            segment,
            max_fee,
        } => {
            put_u8(out, 47);
            put_fixed(out, object);
            put_u64(out, *segment);
            put_u64(out, *max_fee);
        }
        BudTx::RegisterVolume {
            record,
            members,
            lifetime_epochs,
            gateway,
            max_fee,
        } => {
            put_u8(out, 50);
            encode_bud_placement(record, *max_fee, out);
            encode_bud_record(record, out);
            encode_member_set(members, out);
            put_u64(out, *lifetime_epochs);
            put_option_fixed32(out, *gateway);
        }
        BudTx::DeleteMember { volume, member } => {
            put_u8(out, 51);
            put_fixed(out, volume);
            encode_member_proof(member, out);
        }
        BudTx::MintMemberNft {
            volume,
            member,
            meta,
        } => {
            put_u8(out, 52);
            put_fixed(out, volume);
            encode_member_proof(member, out);
            put_bytes(out, meta);
        }
        BudTx::BindMemberNft {
            nft,
            volume,
            member,
        } => {
            put_u8(out, 53);
            put_fixed(out, nft);
            put_fixed(out, volume);
            encode_member_proof(member, out);
        }
        BudTx::CompactVolume {
            old,
            record,
            members,
            leaves,
            max_fee,
        } => {
            put_u8(out, 54);
            put_fixed(out, old);
            encode_bud_placement(record, *max_fee, out);
            encode_bud_record(record, out);
            encode_member_set(members, out);
            put_u64(out, leaves.len() as u64);
            for leaf in leaves {
                put_fixed(out, leaf);
            }
        }
        BudTx::ContinueCompaction { old, leaves } => {
            put_u8(out, 55);
            put_fixed(out, old);
            put_u64(out, leaves.len() as u64);
            for leaf in leaves {
                put_fixed(out, leaf);
            }
        }
        BudTx::OpenUploadTicket { terms, nonce } => {
            put_u8(out, 56);
            put_u64(out, terms.max_bytes);
            put_u64(out, terms.lifetime_epochs);
            put_u8(out, terms.class.tag());
            put_fixed(out, &terms.gateway);
            put_u64(out, terms.max_fee);
            put_u64(out, *nonce);
        }
        BudTx::CloseUploadTicket {
            ticket,
            claim,
            keys,
            signature,
        } => {
            use crate::bud::registry::TicketClaim;
            put_u8(out, 57);
            put_fixed(out, ticket);
            match claim {
                TicketClaim::Members(atoms) => {
                    put_u8(out, 0);
                    put_u64(out, *atoms);
                }
                TicketClaim::Bytes(bytes) => {
                    put_u8(out, 1);
                    put_u64(out, *bytes);
                }
            }
            put_bytes(out, keys);
            put_bytes(out, signature);
        }
        BudTx::RegisterOuter {
            record,
            outer_of,
            parity,
            max_fee,
        } => {
            put_u8(out, 58);
            encode_bud_placement(record, *max_fee, out);
            encode_bud_record(record, out);
            put_fixed(out, outer_of);
            put_u8(out, *parity);
        }
        BudTx::RegisterFilm {
            record,
            sources,
            head,
            lifetime_epochs,
            max_fee,
        } => {
            put_u8(out, 59);
            encode_bud_placement(record, *max_fee, out);
            encode_bud_record(record, out);
            put_u64(out, sources.len() as u64);
            for source in sources {
                put_fixed(out, source);
            }
            encode_film_head(head, out);
            put_u64(out, *lifetime_epochs);
        }
        BudTx::ReencodeObject { old, new, max_bond } => {
            put_u8(out, 60);
            put_fixed(out, old);
            put_fixed(out, new);
            put_u64(out, *max_bond);
        }
        BudTx::VoteReencode { old, new, accept } => {
            put_u8(out, 61);
            put_fixed(out, old);
            put_fixed(out, new);
            put_u8(out, u8::from(*accept));
        }
        BudTx::ChallengeReencode { old, max_deposit } => {
            put_u8(out, 62);
            put_fixed(out, old);
            put_u64(out, *max_deposit);
        }
        BudTx::ReencodeSealed { old, new } => {
            put_u8(out, 63);
            put_fixed(out, old);
            put_fixed(out, new);
        }
        BudTx::RollbackReencode { old } => {
            put_u8(out, 64);
            put_fixed(out, old);
        }
        BudTx::RegisterTicketKeys {
            season,
            keys,
            proofs,
        } => {
            put_u8(out, 66);
            put_u64(out, u64::from(*season));
            put_bytes(out, keys);
            put_bytes(out, proofs);
        }
        BudTx::VoteTicketPrice {
            price,
            stake,
            electorate,
        } => {
            put_u8(out, 67);
            put_u64(out, price.carry_tb);
            put_u64(out, price.keep_tb_month);
            put_u64(out, *stake);
            put_u64(out, *electorate);
        }
        BudTx::BuyTickets {
            season,
            class,
            blinded,
            max_fee,
            nonce,
        } => {
            put_u8(out, 68);
            put_u64(out, u64::from(*season));
            put_u8(out, *class);
            put_bytes(out, blinded);
            put_option_u64(out, *max_fee);
            put_u64(out, *nonce);
        }
        BudTx::AnswerTickets { answers } => {
            put_u8(out, 69);
            put_u64(out, answers.len() as u64);
            for (purchase, signed) in answers {
                put_fixed(out, purchase);
                put_bytes(out, signed);
            }
        }
        BudTx::RegisterSealedVolume {
            class,
            record,
            max_fee,
        } => {
            put_u8(out, 70);
            put_u8(out, *class as u8);
            put_fixed(out, &record.content_id);
            put_fixed(out, &record.commitment);
            put_fixed(out, &record.segments_root);
            put_fixed(out, &record.meta_commitment);
            put_fixed(out, &record.tag);
            put_option_u64(out, *max_fee);
        }
        BudTx::MoveSealedNft { next } => {
            put_u8(out, 71);
            put_fixed(out, next);
        }
        BudTx::IssueSealedNft {
            volume_nft,
            item,
            proof,
            moves,
            object,
        } => {
            put_u8(out, 72);
            put_u64(out, *volume_nft);
            put_fixed(out, item);
            put_bytes(out, proof);
            put_u64(out, moves.len() as u64);
            for (owner, blind) in moves {
                put_fixed(out, owner);
                put_fixed(out, blind);
            }
            put_fixed(out, object);
        }
    }
}

/// Canonical preimage of an external-domain transaction. Every pub field of
/// every carried struct is written explicitly, nested policies included;
/// nothing is bincode-ed (the `wire-fields-are-signed` gate enforces the
/// coverage).
fn encode_external_domain_tx(
    tx: &crate::cross_domain::external::ExternalDomainTx,
    out: &mut Vec<u8>,
) {
    use crate::cross_domain::external::ExternalDomainTx;
    match tx {
        ExternalDomainTx::Register(request) => {
            put_u8(out, 0);
            encode_adapter_spec(&request.spec, out);
            encode_verification_policy(&request.policy, out);
            encode_domain_economics(&request.economics, out);
            encode_version_policy(&request.versions, out);
            put_u128(out, request.bond_atoms);
            put_fixed(out, request.poster.as_bytes());
            encode_raw_evidence(&request.golden, out);
        }
        ExternalDomainTx::SubmitEvidence(evidence) => {
            put_u8(out, 1);
            encode_raw_evidence(evidence, out);
        }
        ExternalDomainTx::BondProver { domain, bond_atoms } => {
            put_u8(out, 2);
            put_fixed(out, &domain.0);
            put_u128(out, *bond_atoms);
        }
        ExternalDomainTx::Readmit { domain, reason } => {
            put_u8(out, 3);
            put_fixed(out, &domain.0);
            put_string(out, reason);
        }
        ExternalDomainTx::ScheduleFork {
            domain,
            old_version,
            new_version,
            fork_height,
            grace_heights,
        } => {
            put_u8(out, 4);
            put_fixed(out, &domain.0);
            put_u32(out, *old_version);
            put_u32(out, *new_version);
            put_u64(out, *fork_height);
            put_u64(out, *grace_heights);
        }
        ExternalDomainTx::SetQuorumPolicy { domain, policy } => {
            put_u8(out, 5);
            put_fixed(out, &domain.0);
            put_u64(
                out,
                u64::try_from(policy.agreement_threshold).unwrap_or(u64::MAX),
            );
            put_u64(
                out,
                u64::try_from(policy.max_participants).unwrap_or(u64::MAX),
            );
            put_u8(
                out,
                match policy.dispute {
                    crate::cross_domain::external::DisputeBehavior::ReturnError => 0,
                    crate::cross_domain::external::DisputeBehavior::AcceptMostCommon => 1,
                },
            );
            put_u8(
                out,
                match policy.low_participants {
                    crate::cross_domain::external::LowParticipantsBehavior::ReturnError => 0,
                    crate::cross_domain::external::LowParticipantsBehavior::AcceptMostCommon => 1,
                },
            );
        }
        // Tag 6: cryptographic contradiction challenge, appended first.
        ExternalDomainTx::ChallengeContradiction(evidence) => {
            put_u8(out, 6);
            encode_raw_evidence(evidence, out);
        }
        // Tag 7: cross-slot ancestry challenge.
        ExternalDomainTx::ChallengeAncestry(evidence) => {
            put_u8(out, 7);
            encode_raw_evidence(evidence, out);
        }
        // Tag 8: objective protocol equivocation or BitVM2 single-step fault proof.
        ExternalDomainTx::SubmitFaultProof { domain, proof } => {
            put_u8(out, 8);
            put_fixed(out, &domain.0);
            encode_objective_fault_proof(proof, out);
        }
        // Tag 9: permissionless committee or validator-set rotation proof, appended last.
        ExternalDomainTx::RotateCommittee { domain, proof } => {
            put_u8(out, 9);
            put_fixed(out, &domain.0);
            encode_committee_rotation_proof(proof, out);
        }
        // Tags 10 to 12: the bond exit and retirement doors, appended last.
        ExternalDomainTx::Unbond { domain } => {
            put_u8(out, 10);
            put_fixed(out, &domain.0);
        }
        ExternalDomainTx::Withdraw { domain } => {
            put_u8(out, 11);
            put_fixed(out, &domain.0);
        }
        ExternalDomainTx::Retire { domain, reason } => {
            put_u8(out, 12);
            put_fixed(out, &domain.0);
            put_string(out, reason);
        }
        // Tag 13: refutation of a fork waiting out its challenge window.
        ExternalDomainTx::ChallengeScheduledFork(challenge) => {
            put_u8(out, 13);
            put_fixed(out, &challenge.domain.0);
            encode_raw_evidence(&challenge.refuting_evidence, out);
            put_fixed(out, challenge.challenger.as_bytes());
        }
        // Tag 14: rollup registration on an Ethereum parent domain.
        ExternalDomainTx::RegisterRollup(request) => {
            let crate::cross_domain::external::rollup_l1::RollupRegistrationRequest {
                spec,
                economics,
                bond_atoms,
                poster,
            } = request.as_ref();
            put_u8(out, 14);
            encode_rollup_domain_spec(spec, out);
            encode_domain_economics(economics, out);
            put_u128(out, *bond_atoms);
            put_fixed(out, poster.as_bytes());
        }
        // Tag 15: one rollup batch proven against a finalized parent height.
        ExternalDomainTx::SubmitRollupStateProof(proof) => {
            let crate::cross_domain::external::rollup_l1::RollupStateProofSubmission {
                rollup_domain,
                l1_height,
                account_proof,
                state_root_proof,
                batch_height_proof,
                model_slot_proof,
                data_commitment_proof,
                da_height,
                submitter,
            } = proof.as_ref();
            put_u8(out, 15);
            put_fixed(out, &rollup_domain.0);
            put_u64(out, *l1_height);
            for nodes in [
                account_proof,
                state_root_proof,
                batch_height_proof,
                model_slot_proof,
                data_commitment_proof,
            ] {
                put_u64(out, nodes.len() as u64);
                for node in nodes {
                    put_bytes(out, node);
                }
            }
            match da_height {
                Some(height) => {
                    put_u8(out, 1);
                    put_u64(out, *height);
                }
                None => put_u8(out, 0),
            }
            put_fixed(out, submitter.as_bytes());
        }
        // Tag 16: rollup retirement.
        ExternalDomainTx::RetireRollup { domain } => {
            put_u8(out, 16);
            put_fixed(out, &domain.0);
        }
    }
}

/// The signed preimage of a rollup domain spec.
pub(crate) fn encode_rollup_domain_spec(
    spec: &crate::cross_domain::external::rollup_l1::RollupDomainSpec,
    out: &mut Vec<u8>,
) {
    use crate::cross_domain::external::rollup_l1::{RollupDaBinding, RollupProofModel};
    let crate::cross_domain::external::rollup_l1::RollupDomainSpec {
        rollup_network,
        parent_domain,
        l1_rollup_contract,
        expected_code_hash,
        state_root_slot,
        batch_height_slot,
        proof_model,
        da_binding,
    } = spec;
    put_string(out, rollup_network);
    put_fixed(out, &parent_domain.0);
    put_fixed(out, l1_rollup_contract);
    put_option_fixed32(out, *expected_code_hash);
    put_fixed(out, state_root_slot);
    put_fixed(out, batch_height_slot);
    match proof_model {
        RollupProofModel::OptimisticFaultProof {
            proposal_timestamp_slot,
            challenge_window_secs,
        } => {
            put_u8(out, 0);
            put_fixed(out, proposal_timestamp_slot);
            put_u64(out, *challenge_window_secs);
        }
        RollupProofModel::ValidityProof {
            verifier_program_commitment,
            program_commitment_slot,
        } => {
            put_u8(out, 1);
            put_fixed(out, verifier_program_commitment);
            put_option_fixed32(out, *program_commitment_slot);
        }
        RollupProofModel::MultiProver {
            required_provers,
            total_provers,
            attestation_bitmap_slot,
        } => {
            put_u8(out, 2);
            put_u8(out, *required_provers);
            put_u8(out, *total_provers);
            put_fixed(out, attestation_bitmap_slot);
        }
    }
    match da_binding {
        RollupDaBinding::ParentL1 => put_u8(out, 0),
        RollupDaBinding::ExternalDaDomain {
            da_domain,
            min_samples,
            data_commitment_slot,
        } => {
            put_u8(out, 1);
            put_fixed(out, &da_domain.0);
            put_fixed(out, &min_samples.to_le_bytes());
            put_fixed(out, data_commitment_slot);
        }
    }
}

fn encode_committee_rotation_proof(
    proof: &crate::cross_domain::external::CommitteeRotationProof,
    out: &mut Vec<u8>,
) {
    use crate::cross_domain::external::CommitteeRotationProof;
    match proof {
        CommitteeRotationProof::EthereumSyncSsz(eth) => {
            put_u8(out, 0);
            put_u64(out, eth.next_period);
            put_u64(out, eth.next_member_pubkeys.len() as u64);
            for pk in &eth.next_member_pubkeys {
                put_bytes(out, pk);
            }
            put_bytes(out, &eth.next_aggregate_pubkey);
            put_fixed(out, &eth.finalized_state_root);
            put_u64(out, eth.next_sync_committee_gindex);
            put_u64(out, eth.next_sync_committee_branch.len() as u64);
            for node in &eth.next_sync_committee_branch {
                put_fixed(out, node);
            }
            put_u64(out, eth.finalized_root_gindex);
            put_fixed(out, &eth.subsequent_committee_root);
        }
        CommitteeRotationProof::TendermintSkip {
            anchor_commit,
            update,
            next_validators_proof,
            trusting_period_secs,
        } => {
            put_u8(out, 1);
            encode_tendermint_commit_evidence(anchor_commit, out);
            encode_tendermint_commit_evidence(update, out);
            match next_validators_proof {
                Some((root, merkle)) => {
                    put_u8(out, 1);
                    put_fixed(out, root);
                    put_u64(out, merkle.index as u64);
                    put_u64(out, merkle.total as u64);
                    put_u64(out, merkle.aunts.len() as u64);
                    for aunt in &merkle.aunts {
                        put_fixed(out, aunt);
                    }
                }
                None => put_u8(out, 0),
            }
            put_u64(out, *trusting_period_secs);
        }
        CommitteeRotationProof::TendermintBisection {
            anchor_commit,
            steps,
            trusting_period_secs,
        } => {
            put_u8(out, 2);
            encode_tendermint_commit_evidence(anchor_commit, out);
            put_u64(out, *trusting_period_secs);
            put_u64(out, steps.len() as u64);
            for step in steps {
                encode_tendermint_commit_evidence(step, out);
            }
        }
        CommitteeRotationProof::GrandpaScheduledChange {
            handoff,
            next_authorities,
            next_golden,
        } => {
            put_u8(out, 3);
            put_bytes(out, handoff);
            put_u64(out, next_authorities.len() as u64);
            for authority in next_authorities {
                let crate::cross_domain::external::polkadot_grandpa::GrandpaAuthority {
                    authority_id,
                    ed25519_pubkey,
                    weight,
                } = authority;
                put_string(out, authority_id);
                put_fixed(out, ed25519_pubkey);
                put_u64(out, *weight);
            }
            encode_raw_evidence(next_golden, out);
        }
        CommitteeRotationProof::AvalanchePChainHandoff {
            handoff,
            next_p_chain_height,
            next_validators,
            next_golden,
        } => {
            put_u8(out, 4);
            put_bytes(out, handoff);
            put_u64(out, *next_p_chain_height);
            encode_avalanche_validators(next_validators, out);
            encode_raw_evidence(next_golden, out);
        }
    }
}

fn encode_objective_fault_proof(
    proof: &crate::cross_domain::external::ObjectiveFaultProof,
    out: &mut Vec<u8>,
) {
    use crate::cross_domain::external::ObjectiveFaultProof;
    match proof {
        ObjectiveFaultProof::HotStuffEquivocation(hs) => {
            put_u8(out, 0);
            put_u64(out, hs.epoch);
            put_u64(out, hs.view);
            put_fixed(out, &hs.block_hash_a);
            put_fixed(out, &hs.block_hash_b);
            for vote in [&hs.vote_a, &hs.vote_b] {
                put_fixed(out, &vote.signer_pubkey);
                put_bytes(out, &vote.ed25519_sig);
                put_bytes(out, &vote.pq_sig);
            }
        }
        ObjectiveFaultProof::CasperFfgEquivocation(ffg) => {
            put_u8(out, 1);
            for vote in [&ffg.vote_a, &ffg.vote_b] {
                put_fixed(out, &vote.signer);
                put_u64(out, vote.source_epoch);
                put_fixed(out, &vote.source_root);
                put_u64(out, vote.target_epoch);
                put_fixed(out, &vote.target_root);
                put_bytes(out, &vote.signature);
                put_bytes(out, &vote.pq_signature);
            }
        }
        ObjectiveFaultProof::MysticetiEquivocation(my) => {
            put_u8(out, 2);
            for vertex in [&my.vertex_a, &my.vertex_b] {
                put_fixed(out, &vertex.author);
                put_u64(out, vertex.epoch);
                put_u64(out, vertex.round);
                put_fixed(out, &vertex.payload_digest);
                put_u64(out, vertex.parents.len() as u64);
                for parent in &vertex.parents {
                    put_fixed(out, parent);
                }
                put_bytes(out, &vertex.ed25519_sig);
                put_bytes(out, &vertex.pq_sig);
            }
        }
        ObjectiveFaultProof::BitVmDisprove(bv) => {
            put_u8(out, 3);
            put_fixed(out, &bv.claim.state_root);
            put_fixed(out, &bv.claim.tx_root);
            put_fixed(out, &bv.claim.event_root);
            put_fixed(out, &bv.claim.program_hash);
            put_fixed(out, &bv.claim.trace_merkle_root);
            put_u32(out, bv.claim.trace_chunk_count);
            put_u64(out, bv.claim.claim_pow_height);
            put_bytes(out, &bv.claim.operator_ed25519_sig);
            put_bytes(out, &bv.claim.operator_pq_sig);
            put_u32(out, bv.disputed_chunk.chunk_index);
            put_fixed(out, &bv.disputed_chunk.pre_state);
            put_fixed(out, &bv.disputed_chunk.claimed_post_state);
            put_u8(out, bv.disputed_chunk.step_opcode);
            put_fixed(out, &bv.disputed_chunk.step_witness);
            put_u64(out, bv.trace_merkle_proof.len() as u64);
            for step in &bv.trace_merkle_proof {
                put_fixed(out, &step.sibling);
                put_u8(out, u8::from(step.sibling_is_left));
            }
        }
        ObjectiveFaultProof::DagEquivocation(dag) => {
            use crate::cross_domain::external::dag_bft::DagEquivocationProof;
            put_u8(out, 4);
            match dag.as_ref() {
                DagEquivocationProof::AnchorCertificate {
                    round,
                    first_anchor_digest,
                    first_sigs,
                    second_anchor_digest,
                    second_sigs,
                } => {
                    put_u8(out, 0);
                    put_u64(out, *round);
                    put_fixed(out, first_anchor_digest);
                    put_u64(out, first_sigs.len() as u64);
                    for s in first_sigs {
                        put_fixed(out, &s.signer_pubkey);
                        put_bytes(out, &s.ed25519_sig);
                        put_bytes(out, &s.pq_sig);
                    }
                    put_fixed(out, second_anchor_digest);
                    put_u64(out, second_sigs.len() as u64);
                    for s in second_sigs {
                        put_fixed(out, &s.signer_pubkey);
                        put_bytes(out, &s.ed25519_sig);
                        put_bytes(out, &s.pq_sig);
                    }
                }
                DagEquivocationProof::CausalParent { first, second } => {
                    put_u8(out, 1);
                    for cp in [first, second] {
                        put_u64(out, cp.round);
                        put_fixed(out, &cp.author);
                        put_fixed(out, &cp.payload_root);
                        put_fixed(out, &cp.digest);
                        put_bytes(out, &cp.author_ed25519_sig);
                        put_bytes(out, &cp.author_pq_sig);
                    }
                }
                DagEquivocationProof::VoterVertex { first, second } => {
                    put_u8(out, 2);
                    for vv in [first, second] {
                        put_u64(out, vv.round);
                        put_fixed(out, &vv.author);
                        put_u64(out, vv.parent_digests.len() as u64);
                        for pd in &vv.parent_digests {
                            put_fixed(out, pd);
                        }
                        put_fixed(out, &vv.digest);
                        put_bytes(out, &vv.ed25519_sig);
                        put_bytes(out, &vv.pq_sig);
                    }
                }
            }
        }
        ObjectiveFaultProof::TendermintMisbehaviour {
            trusted,
            params: light_params,
            evidence: misbehaviour,
        } => {
            put_u8(out, 5);
            put_string(out, &trusted.chain_id);
            put_u64(out, trusted.height);
            put_u64(out, trusted.time_secs);
            put_u64(out, trusted.trusting_period_secs);
            put_u64(out, trusted.validators.len() as u64);
            for v in &trusted.validators {
                put_fixed(out, &v.address);
                put_fixed(out, &v.public_key);
                put_u64(out, v.voting_power);
            }
            put_fixed(out, &trusted.next_validators_hash);
            put_u64(out, light_params.trusting_period_secs);
            put_u64(out, light_params.unbonding_period_secs);
            put_u64(out, light_params.max_clock_drift_secs);
            put_u64(out, light_params.max_height_drift);
            encode_tendermint_commit_evidence(&misbehaviour.header_1, out);
            match &misbehaviour.header_2 {
                Some(h2) => {
                    put_u8(out, 1);
                    encode_tendermint_commit_evidence(h2, out);
                }
                None => put_u8(out, 0),
            }
        }
        ObjectiveFaultProof::BabylonEotsEquivocation(proof) => {
            use crate::cross_domain::external::babylon_eots::EotsEquivocationProof;
            put_u8(out, 6);
            put_fixed(out, &proof.provider);
            put_fixed(out, &proof.eots_key);
            put_bytes(out, &proof.first_message);
            put_bytes(out, &proof.second_message);
            put_bytes(out, &proof.first_signature);
            put_bytes(out, &proof.second_signature);
            put_fixed(out, &proof.first_state_root);
            put_fixed(out, &proof.second_state_root);
            let EotsEquivocationProof {
                first_checkpoint,
                second_checkpoint,
                proof_digest,
                ..
            } = proof.as_ref();
            put_fixed(out, &first_checkpoint.block_hash);
            put_u64(out, first_checkpoint.btc_height);
            put_fixed(out, &first_checkpoint.mmr_root);
            put_fixed(out, &second_checkpoint.block_hash);
            put_u64(out, second_checkpoint.btc_height);
            put_fixed(out, &second_checkpoint.mmr_root);
            put_fixed(out, proof_digest);
        }
        ObjectiveFaultProof::HoneyBadgerRbcEquivocation(proof) => {
            let crate::cross_domain::external::honeybadger_bft::RbcEquivocationProof {
                genesis_hash,
                committee_epoch,
                acs_epoch,
                proposer_index,
                first_root,
                second_root,
            } = proof.as_ref();
            put_u8(out, 7);
            put_fixed(out, genesis_hash);
            put_u64(out, *committee_epoch);
            put_u64(out, *acs_epoch);
            put_u64(out, u64::from(*proposer_index));
            put_fixed(out, first_root);
            put_fixed(out, second_root);
        }
        ObjectiveFaultProof::NearDoomslugSlash(proof) => {
            let crate::cross_domain::external::near_doomslug::NearApprovalSlashProof {
                inner_a,
                target_a,
                sig_a,
                inner_b,
                target_b,
                sig_b,
            } = proof.as_ref();
            put_u8(out, 8);
            encode_near_approval_inner(inner_a, out);
            put_u64(out, *target_a);
            encode_near_approval_sig(sig_a, out);
            encode_near_approval_inner(inner_b, out);
            put_u64(out, *target_b);
            encode_near_approval_sig(sig_b, out);
        }
        ObjectiveFaultProof::PoSpaceDoubleSignage { first, second } => {
            put_u8(out, 9);
            encode_signed_pospace_signage(first, out);
            encode_signed_pospace_signage(second, out);
        }
        // Tag 10: proof-of-work reorganisation witness, appended last.
        ObjectiveFaultProof::WorkReorg(reorg) => {
            put_u8(out, 10);
            put_u64(out, reorg.height);
            put_u32(out, reorg.evidence_version);
            put_bytes(out, &reorg.shared_headers);
            put_bytes(out, &reorg.attested_tail);
            put_bytes(out, &reorg.witness_tail);
        }
        ObjectiveFaultProof::GrandpaEquivocation(proof) => {
            let crate::cross_domain::external::polkadot_grandpa::GrandpaEquivocationProof {
                set_id,
                round,
                first,
                second,
            } = proof.as_ref();
            put_u8(out, 11);
            put_u64(out, *set_id);
            put_u64(out, *round);
            encode_grandpa_signed_precommit(first, out);
            encode_grandpa_signed_precommit(second, out);
        }
        ObjectiveFaultProof::AvalancheWarpContradiction(proof) => {
            let crate::cross_domain::external::avalanche_warp::AvalancheWarpContradictionProof {
                height,
                first_block_hash,
                first_sig,
                second_block_hash,
                second_sig,
            } = proof.as_ref();
            put_u8(out, 12);
            put_u64(out, *height);
            put_fixed(out, first_block_hash);
            encode_avalanche_warp_signature(first_sig, out);
            put_fixed(out, second_block_hash);
            encode_avalanche_warp_signature(second_sig, out);
        }
        ObjectiveFaultProof::DataAvailabilityFault(proof) => {
            put_u8(out, 13);
            encode_da_fault(proof, out);
        }
        ObjectiveFaultProof::JolteonEquivocation(proof) => {
            put_u8(out, 14);
            encode_jolteon_equivocation(proof, out);
        }
    }
}

fn encode_jolteon_equivocation(
    proof: &crate::cross_domain::external::aptos_jolteon_bft::JolteonEquivocationProof,
    out: &mut Vec<u8>,
) {
    use crate::cross_domain::external::aptos_jolteon_bft::{
        JolteonEquivocationProof, JolteonValidatorSig,
    };
    let JolteonEquivocationProof {
        epoch,
        round,
        first_target,
        second_target,
        first_sig,
        second_sig,
    } = proof;
    put_u64(out, *epoch);
    put_u64(out, *round);
    for ((block_hash, state_root), sig) in [(first_target, first_sig), (second_target, second_sig)]
    {
        let JolteonValidatorSig {
            signer_pubkey,
            ed25519_sig,
            pq_sig,
        } = sig;
        put_fixed(out, block_hash);
        put_fixed(out, state_root);
        put_fixed(out, signer_pubkey);
        put_bytes(out, ed25519_sig);
        put_bytes(out, pq_sig);
    }
}

fn encode_da_fault(
    proof: &crate::cross_domain::external::da_sampling::DaFaultProof,
    out: &mut Vec<u8>,
) {
    use crate::cross_domain::external::da_sampling::{
        DaAttestationSig, DaCellOpening, DaFaultKind, DaFaultProof, DaHeader,
    };
    let signed = |header: &DaHeader, signatures: &[DaAttestationSig], out: &mut Vec<u8>| {
        let DaHeader {
            height,
            time_secs,
            square_size,
            nmt_roots_root,
            row_roots_root,
            col_roots_root,
            data_root,
        } = header;
        put_u64(out, *height);
        put_u64(out, *time_secs);
        put_u32(out, u32::from(*square_size));
        for root in [nmt_roots_root, row_roots_root, col_roots_root, data_root] {
            put_fixed(out, root);
        }
        put_u64(out, signatures.len() as u64);
        for sig in signatures {
            let DaAttestationSig {
                signer_pubkey,
                ed25519_sig,
                pq_sig,
            } = sig;
            put_fixed(out, signer_pubkey);
            put_bytes(out, ed25519_sig);
            put_bytes(out, pq_sig);
        }
    };
    let opening = |cell: &DaCellOpening, out: &mut Vec<u8>| {
        let DaCellOpening {
            share_digest,
            axis_root,
            share_to_axis_branch,
            axis_to_header_branch,
        } = cell;
        put_fixed(out, share_digest);
        put_fixed(out, axis_root);
        for branch in [share_to_axis_branch, axis_to_header_branch] {
            put_u64(out, branch.len() as u64);
            for sibling in branch {
                put_fixed(out, sibling);
            }
        }
    };
    let DaFaultProof {
        header,
        signatures,
        kind,
    } = proof;
    signed(header, signatures, out);
    match kind {
        DaFaultKind::HeaderEquivocation {
            conflicting_header,
            conflicting_signatures,
        } => {
            put_u8(out, 0);
            signed(conflicting_header, conflicting_signatures, out);
        }
        DaFaultKind::AxisCellMismatch {
            row,
            col,
            in_row,
            in_col,
        } => {
            put_u8(out, 1);
            put_u32(out, u32::from(*row));
            put_u32(out, u32::from(*col));
            opening(in_row, out);
            opening(in_col, out);
        }
    }
}

fn encode_avalanche_warp_signature(
    sig: &crate::cross_domain::external::avalanche_warp::AvalancheWarpSignature,
    out: &mut Vec<u8>,
) {
    let crate::cross_domain::external::avalanche_warp::AvalancheWarpSignature { node_id, bls_sig } =
        sig;
    put_fixed(out, node_id);
    put_bytes(out, bls_sig);
}

fn encode_avalanche_validators(
    validators: &[crate::cross_domain::external::avalanche_warp::AvalancheSubnetValidator],
    out: &mut Vec<u8>,
) {
    put_u64(out, validators.len() as u64);
    for validator in validators {
        let crate::cross_domain::external::avalanche_warp::AvalancheSubnetValidator {
            node_id,
            bls_pubkey,
            weight,
        } = validator;
        put_fixed(out, node_id);
        put_bytes(out, bls_pubkey);
        put_u64(out, *weight);
    }
}

fn encode_grandpa_signed_precommit(
    precommit: &crate::cross_domain::external::polkadot_grandpa::GrandpaSignedPrecommit,
    out: &mut Vec<u8>,
) {
    let crate::cross_domain::external::polkadot_grandpa::GrandpaSignedPrecommit {
        target_hash,
        target_number,
        authority_pubkey,
        ed25519_sig,
    } = precommit;
    put_fixed(out, target_hash);
    put_u64(out, *target_number);
    put_fixed(out, authority_pubkey);
    put_bytes(out, ed25519_sig);
}

fn encode_near_approval_inner(
    inner: &crate::cross_domain::external::near_doomslug::NearApprovalInner,
    out: &mut Vec<u8>,
) {
    use crate::cross_domain::external::near_doomslug::NearApprovalInner;
    match inner {
        NearApprovalInner::Endorsement {
            parent_hash,
            parent_height,
        } => {
            put_u8(out, 0);
            put_fixed(out, parent_hash);
            put_u64(out, *parent_height);
        }
        NearApprovalInner::Skip { source_height } => {
            put_u8(out, 1);
            put_u64(out, *source_height);
        }
    }
}

fn encode_near_approval_sig(
    sig: &crate::cross_domain::external::near_doomslug::NearApprovalSig,
    out: &mut Vec<u8>,
) {
    let crate::cross_domain::external::near_doomslug::NearApprovalSig {
        signer_pubkey,
        ed25519_sig,
        pq_sig,
    } = sig;
    put_fixed(out, signer_pubkey);
    put_bytes(out, ed25519_sig);
    put_bytes(out, pq_sig);
}

fn encode_signed_pospace_signage(
    signage: &crate::cross_domain::external::pospace_vdf::SignedPoSpaceSignage,
    out: &mut Vec<u8>,
) {
    let crate::cross_domain::external::pospace_vdf::SignedPoSpaceSignage {
        network,
        sub_slot,
        signage_index,
        infusion_block_hash,
        signer_pq_pubkey,
        signature,
    } = signage;
    put_string(out, network);
    put_u64(out, *sub_slot);
    put_u8(out, *signage_index);
    put_fixed(out, infusion_block_hash);
    put_bytes(out, signer_pq_pubkey);
    put_bytes(out, signature);
}

fn encode_tendermint_commit_evidence(
    c: &crate::cross_domain::external::tendermint::TendermintCommitEvidence,
    out: &mut Vec<u8>,
) {
    put_string(out, &c.chain_id);
    put_u64(out, c.height);
    put_u64(out, c.round.cast_unsigned());
    put_fixed(out, &c.block_hash);
    put_u32(out, c.parts_total);
    put_fixed(out, &c.parts_hash);
    put_u64(out, c.version_block);
    put_fixed(out, &c.last_block_hash);
    put_u32(out, c.last_parts_total);
    put_fixed(out, &c.last_parts_hash);
    put_fixed(out, &c.last_commit_hash);
    put_fixed(out, &c.data_hash);
    put_fixed(out, &c.validators_hash);
    put_fixed(out, &c.next_validators_hash);
    put_fixed(out, &c.consensus_hash);
    put_fixed(out, &c.app_hash);
    put_fixed(out, &c.last_results_hash);
    put_fixed(out, &c.evidence_hash);
    put_fixed(out, &c.proposer_address);
    put_u64(out, c.commit_time);
    put_u32(out, c.commit_time_nanos);
    put_u64(out, c.validators.len() as u64);
    for v in &c.validators {
        put_fixed(out, &v.address);
        put_fixed(out, &v.public_key);
        put_u64(out, v.voting_power);
    }
    put_u64(out, c.signatures.len() as u64);
    for sig in &c.signatures {
        put_fixed(out, &sig.address);
        put_u64(out, sig.timestamp_seconds.cast_unsigned());
        put_u32(out, sig.timestamp_nanos);
        put_bytes(out, &sig.signature);
    }
}

fn encode_adapter_spec(spec: &crate::cross_domain::external::AdapterSpec, out: &mut Vec<u8>) {
    use crate::cross_domain::external::AdapterSpec;
    match spec {
        AdapterSpec::EthereumSync { network, committee } => {
            put_u8(out, 0);
            put_string(out, network);
            match committee {
                Some(pin) => {
                    put_u8(out, 1);
                    put_u64(out, pin.period);
                    put_bytes(out, &pin.aggregate_pubkey);
                    put_fixed(out, &pin.next_committee_root);
                }
                None => put_u8(out, 0),
            }
        }
        AdapterSpec::ZkVm {
            network,
            program_hash,
            chain_id,
        } => {
            put_u8(out, 1);
            put_string(out, network);
            put_option_fixed32(out, *program_hash);
            match chain_id {
                Some(id) => {
                    put_u8(out, 1);
                    put_u64(out, *id);
                }
                None => put_u8(out, 0),
            }
        }
        // Tag 2: appended, never inserted. Tags 0 and 1 keep their bytes so
        // every registration already signed under them stays verifiable.
        AdapterSpec::BitcoinSpv { network, anchor } => {
            put_u8(out, 2);
            put_string(out, network);
            match anchor {
                Some(pin) => {
                    put_u8(out, 1);
                    put_u64(out, pin.height);
                    put_fixed(out, &pin.block_hash);
                    put_u32(out, pin.bits);
                }
                None => put_u8(out, 0),
            }
        }
        // Tag 3: appended, never inserted. Tags 0, 1 and 2 keep their bytes so
        // every registration already signed under them stays verifiable.
        AdapterSpec::TendermintCommit {
            network,
            chain_id,
            validator_set_hash,
        } => {
            put_u8(out, 3);
            put_string(out, network);
            put_string(out, chain_id);
            match validator_set_hash {
                Some(hash) => {
                    put_u8(out, 1);
                    put_fixed(out, hash);
                }
                None => put_u8(out, 0),
            }
        }
        // Tag 4: modular 2D DAS + NMT data-availability adapter, appended last.
        AdapterSpec::DataAvailability { network, committee } => {
            put_u8(out, 4);
            put_string(out, network);
            match committee {
                Some(pin) => {
                    put_u8(out, 1);
                    put_fixed(out, &pin.namespace_id);
                    put_u64(out, u64::from(pin.min_samples));
                    put_u64(out, u64::from(pin.min_square_size));
                    put_u64(out, pin.members.len() as u64);
                    for member in &pin.members {
                        let crate::cross_domain::external::da_sampling::DaCommitteeMember {
                            ed25519_pubkey,
                            voting_weight,
                            pq_pubkey,
                        } = member;
                        put_fixed(out, ed25519_pubkey);
                        put_u64(out, *voting_weight);
                        put_bytes(out, pq_pubkey);
                    }
                }
                None => put_u8(out, 0),
            }
        }
        // Tag 5: linear chained BFT (HotStuff 3-chain QC) adapter, appended last.
        AdapterSpec::HotStuffQc { network, committee } => {
            put_u8(out, 5);
            put_string(out, network);
            match committee {
                Some(pin) => {
                    put_u8(out, 1);
                    put_u64(out, pin.epoch);
                    put_u64(out, pin.members.len() as u64);
                    for member in &pin.members {
                        let crate::cross_domain::external::hotstuff::HotStuffValidator {
                            ed25519_pubkey,
                            voting_weight,
                            pq_pubkey,
                        } = member;
                        put_fixed(out, ed25519_pubkey);
                        put_u64(out, *voting_weight);
                        put_bytes(out, pq_pubkey);
                    }
                }
                None => put_u8(out, 0),
            }
        }
        // Tag 6: stake-weighted round-DAG BFT (Bullshark) adapter, appended last.
        AdapterSpec::DagCertificate { network, committee } => {
            put_u8(out, 6);
            put_string(out, network);
            match committee {
                Some(pin) => {
                    put_u8(out, 1);
                    put_u64(out, pin.epoch);
                    put_u64(out, pin.members.len() as u64);
                    for member in &pin.members {
                        let crate::cross_domain::external::dag_bft::DagBftValidator {
                            ed25519_pubkey,
                            voting_weight,
                            pq_pubkey,
                        } = member;
                        put_fixed(out, ed25519_pubkey);
                        put_u64(out, *voting_weight);
                        put_bytes(out, pq_pubkey);
                    }
                }
                None => put_u8(out, 0),
            }
        }
        // Tag 7: dual-quorum Casper-FFG checkpoint adapter, appended last.
        AdapterSpec::CasperFfg { network, committee } => {
            put_u8(out, 7);
            put_string(out, network);
            match committee {
                Some(pin) => {
                    put_u8(out, 1);
                    put_u64(out, pin.epoch);
                    put_u64(out, pin.validators.len() as u64);
                    for member in &pin.validators {
                        let crate::cross_domain::external::casper_ffg::FfgValidator {
                            pubkey,
                            stake,
                            pq_pubkey,
                        } = member;
                        put_fixed(out, pubkey);
                        put_u64(out, *stake);
                        put_bytes(out, pq_pubkey);
                    }
                }
                None => put_u8(out, 0),
            }
        }
        // Tag 8: uncertified 3-round Mysticeti DAG adapter, appended last.
        AdapterSpec::MysticetiDag { network, committee } => {
            put_u8(out, 8);
            put_string(out, network);
            match committee {
                Some(pin) => {
                    put_u8(out, 1);
                    put_u64(out, pin.epoch);
                    put_u64(out, pin.members.len() as u64);
                    for member in &pin.members {
                        let crate::cross_domain::external::mysticeti_dag::MysticetiMember {
                            ed25519_pubkey,
                            voting_weight,
                            pq_pubkey,
                        } = member;
                        put_fixed(out, ed25519_pubkey);
                        put_u64(out, *voting_weight);
                        put_bytes(out, pq_pubkey);
                    }
                }
                None => put_u8(out, 0),
            }
        }
        // Tag 9: BitVM2 / DisproveScript PoW covenant adapter, appended last.
        AdapterSpec::BitVmCovenant { network, anchor } => {
            put_u8(out, 9);
            put_string(out, network);
            match anchor {
                Some(pin) => {
                    put_u8(out, 1);
                    put_u64(out, pin.height);
                    put_fixed(out, &pin.block_hash);
                    put_u32(out, pin.bits);
                    put_fixed(out, &pin.program_hash);
                    put_u64(out, pin.min_pow_confirmations);
                    put_u64(out, pin.challenge_blocks);
                    put_fixed(out, &pin.operator_ed25519_pubkey);
                    put_bytes(out, &pin.operator_pq_pubkey);
                }
                None => put_u8(out, 0),
            }
        }
        // Tags 10..14: append-only additional consensus families, encoded
        // explicitly field-by-field with destructuring so adding any field to
        // a pinned anchor fails to compile until signed.
        AdapterSpec::SolanaTowerBft { network, pinned } => {
            put_u8(out, 10);
            put_string(out, network);
            match pinned {
                Some(pin) => {
                    let crate::cross_domain::external::solana_tower_bft::PinnedSolEpoch {
                        genesis_hash_hex,
                        epoch,
                        first_slot,
                        last_slot,
                        has_bonded_slash_escrow,
                        validators,
                    } = pin;
                    put_u8(out, 1);
                    put_string(out, genesis_hash_hex);
                    put_u64(out, *epoch);
                    put_u64(out, *first_slot);
                    put_u64(out, *last_slot);
                    put_u8(out, u8::from(*has_bonded_slash_escrow));
                    put_u64(out, validators.len() as u64);
                    for v in validators {
                        let crate::cross_domain::external::solana_tower_bft::SolanaValidator {
                            vote_account,
                            stake_lamports,
                            ed25519_pubkey,
                            pq_pubkey,
                        } = v;
                        put_fixed(out, vote_account);
                        put_u64(out, *stake_lamports);
                        put_fixed(out, ed25519_pubkey);
                        put_bytes(out, pq_pubkey);
                    }
                }
                None => put_u8(out, 0),
            }
        }
        AdapterSpec::PoSpaceVdf { network, pinned } => {
            put_u8(out, 11);
            put_string(out, network);
            match pinned {
                Some(pin) => {
                    let crate::cross_domain::external::pospace_vdf::PinnedPoSpaceAnchor {
                        genesis_challenge,
                        genesis_height,
                        min_plot_k,
                        min_iterations_per_block,
                        max_iterations_per_block,
                        required_depth,
                        min_cumulative_weight,
                        require_pq_attestation,
                        pq_attestor_pubkey,
                    } = pin;
                    put_u8(out, 1);
                    put_fixed(out, genesis_challenge);
                    put_u64(out, *genesis_height);
                    put_u8(out, *min_plot_k);
                    put_u64(out, *min_iterations_per_block);
                    put_u64(out, *max_iterations_per_block);
                    put_u32(out, *required_depth);
                    put_u128(out, *min_cumulative_weight);
                    put_u8(out, u8::from(*require_pq_attestation));
                    match pq_attestor_pubkey {
                        Some(pk) => {
                            put_u8(out, 1);
                            put_bytes(out, pk);
                        }
                        None => put_u8(out, 0),
                    }
                }
                None => put_u8(out, 0),
            }
        }
        AdapterSpec::AptosJolteonBft { network, pinned } => {
            put_u8(out, 12);
            put_string(out, network);
            match pinned {
                Some(pin) => {
                    let crate::cross_domain::external::aptos_jolteon_bft::PinnedJolteonEpochState {
                        epoch,
                        validators,
                    } = pin;
                    put_u8(out, 1);
                    put_u64(out, *epoch);
                    put_u64(out, validators.len() as u64);
                    for v in validators {
                        let crate::cross_domain::external::aptos_jolteon_bft::JolteonValidator {
                            ed25519_pubkey,
                            voting_power,
                            pq_pubkey,
                        } = v;
                        put_fixed(out, ed25519_pubkey);
                        put_u64(out, *voting_power);
                        put_bytes(out, pq_pubkey);
                    }
                }
                None => put_u8(out, 0),
            }
        }
        AdapterSpec::NearDoomslugBft { network, pinned } => {
            put_u8(out, 13);
            put_string(out, network);
            match pinned {
                Some(pin) => {
                    let crate::cross_domain::external::near_doomslug::PinnedNearEpoch {
                        epoch_id,
                        next_epoch_id,
                        next_bp_hash,
                        block_producers,
                    } = pin;
                    put_u8(out, 1);
                    put_fixed(out, epoch_id);
                    put_fixed(out, next_epoch_id);
                    put_fixed(out, next_bp_hash);
                    put_u64(out, block_producers.len() as u64);
                    for bp in block_producers {
                        let crate::cross_domain::external::near_doomslug::NearBlockProducer {
                            account_id,
                            ed25519_pubkey,
                            stake,
                            pq_pubkey,
                        } = bp;
                        put_string(out, account_id);
                        put_fixed(out, ed25519_pubkey);
                        put_u128(out, *stake);
                        put_bytes(out, pq_pubkey);
                    }
                }
                None => put_u8(out, 0),
            }
        }
        AdapterSpec::ChainKeyNiDkg { network, pinned } => {
            put_u8(out, 14);
            put_string(out, network);
            match pinned {
                Some(pin) => {
                    let crate::cross_domain::external::chain_key_ni_dkg::PinnedChainKeyRoot {
                        subnet_id,
                        root_bls_pubkey,
                        root_pq_pubkey,
                        dkg_interval_length,
                        min_registry_version,
                    } = pin;
                    put_u8(out, 1);
                    put_fixed(out, subnet_id);
                    put_bytes(out, root_bls_pubkey);
                    put_bytes(out, root_pq_pubkey);
                    put_u64(out, *dkg_interval_length);
                    put_u64(out, *min_registry_version);
                }
                None => put_u8(out, 0),
            }
        }
        AdapterSpec::BabylonEots { network, pinned } => {
            put_u8(out, 15);
            put_string(out, network);
            match pinned {
                Some(pin) => {
                    put_u8(out, 1);
                    put_u64(out, pin.chain_id);
                    put_fixed(out, &pin.anchor.tip_block_hash);
                    put_u64(out, pin.anchor.tip_height);
                    put_u64(out, pin.anchor.required_confirmations);
                    put_u64(out, pin.epoch_keys.len() as u64);
                    for (epoch, key) in &pin.epoch_keys {
                        put_u64(out, *epoch);
                        put_fixed(out, &key.x_only);
                    }
                    put_u64(out, pin.epoch_pq_keys.len() as u64);
                    for (epoch, key) in &pin.epoch_pq_keys {
                        put_u64(out, *epoch);
                        put_bytes(out, key);
                    }
                }
                None => put_u8(out, 0),
            }
        }
        // Tag 16: sublinear NIPoPoW superblock adapter.
        //
        // Every pinned field reaches the preimage: a relay that could lower
        // `min_superblocks_m` or widen `pow_target` on a signed registration
        // would be choosing how much work its own evidence must prove.
        AdapterSpec::NipopowSuperblock { network, genesis } => {
            put_u8(out, 16);
            put_string(out, network);
            match genesis {
                Some(pin) => {
                    put_u8(out, 1);
                    put_fixed(out, &pin.genesis_id);
                    put_u64(out, pin.genesis_height);
                    put_fixed(out, &pin.pow_target);
                    put_u32(out, pin.min_superblocks_m);
                    put_u8(out, pin.min_superblock_level);
                    put_u32(out, pin.min_suffix_k);
                }
                None => put_u8(out, 0),
            }
        }
        // Tag 17: PHANTOM-GHOSTDAG blockDAG adapter.
        //
        // The whole checkpoint reaches the preimage, not just its hash: a
        // relay that could lower `required_blue_depth`, widen `k`, or raise the
        // merge-depth bound on a signed registration would be choosing how much
        // parallelism and how much depth its own DAG certificate must survive.
        AdapterSpec::Ghostdag { network, anchor } => {
            put_u8(out, 17);
            put_string(out, network);
            match anchor {
                Some(pin) => {
                    put_u8(out, 1);
                    put_fixed(out, &pin.anchor_hash);
                    put_u64(out, pin.anchor_daa_score);
                    put_u64(out, pin.anchor_blue_score);
                    for limb in pin.anchor_blue_work {
                        put_u64(out, limb);
                    }
                    put_u64(out, pin.anchor_timestamp_secs);
                    put_u8(out, pin.k);
                    put_u8(out, pin.max_parents);
                    put_u64(out, pin.merge_depth_bound);
                    put_u32(out, pin.max_target_bits);
                    put_u64(out, pin.required_blue_depth);
                    put_u64(out, pin.max_future_drift_secs);
                }
                None => put_u8(out, 0),
            }
        }
        // Tag 18: leaderless asynchronous HoneyBadgerBFT adapter.
        //
        // The committee metadata reaches the preimage: every validator id and
        // weight, plus the genesis, epoch and lowest accepted ACS epoch. This
        // adapter's signature profile is disabled; no signature key is stored.
        AdapterSpec::HoneyBadgerBft { network, committee } => {
            put_u8(out, 18);
            put_string(out, network);
            match committee {
                Some(pin) => {
                    put_u8(out, 1);
                    put_string(out, &pin.network_id);
                    put_fixed(out, &pin.genesis_hash);
                    put_u64(out, pin.committee_epoch);
                    put_u64(out, pin.min_acs_epoch);
                    put_u64(out, pin.validators.len() as u64);
                    for v in &pin.validators {
                        put_fixed(out, &v.validator_id);
                        put_u64(out, v.weight);
                    }
                }
                None => put_u8(out, 0),
            }
        }
        AdapterSpec::HeterogeneousMultiProver { network, pinned } => {
            put_u8(out, 19);
            put_string(out, network);
            match pinned {
                Some(pin) => {
                    let crate::cross_domain::external::heterogeneous_multiprover::PinnedMultiProverConfig {
                        stark_program_hash,
                        chain_id,
                        challenge_window_secs,
                        min_fault_bond_atoms,
                        fault_proposers,
                        expected_measurement,
                        committee,
                        require_canonical_stark_set,
                        require_pq_leg,
                    } = pin;
                    put_u8(out, 1);
                    put_fixed(out, stark_program_hash);
                    put_u64(out, *chain_id);
                    put_u64(out, *challenge_window_secs);
                    put_u128(out, *min_fault_bond_atoms);
                    put_u64(out, fault_proposers.len() as u64);
                    for p in fault_proposers {
                        let crate::cross_domain::external::heterogeneous_multiprover::PinnedFaultProposer {
                            ed25519_pk,
                            pq_pk,
                        } = p;
                        put_fixed(out, ed25519_pk);
                        put_bytes(out, pq_pk);
                    }
                    put_fixed(out, expected_measurement);
                    put_u64(out, committee.len() as u64);
                    for member in committee {
                        let crate::cross_domain::external::heterogeneous_multiprover::MultiProverCommitteeMember {
                            ed25519_pk,
                            pq_pk,
                            weight,
                        } = member;
                        put_fixed(out, ed25519_pk);
                        put_bytes(out, pq_pk);
                        put_u64(out, *weight);
                    }
                    put_u8(out, u8::from(*require_canonical_stark_set));
                    put_u8(out, u8::from(*require_pq_leg));
                }
                None => put_u8(out, 0),
            }
        }
        AdapterSpec::StarkValidityRollup { network, pinned } => {
            put_u8(out, 20);
            put_string(out, network);
            match pinned {
                Some(pin) => {
                    let crate::cross_domain::external::stark_validity_rollup::PinnedStarkRollupConfig {
                        network_id,
                        chain_id,
                        pinned_program_hash,
                        trusted_batch_number,
                        trusted_state_root,
                        expected_forced_queue_head,
                        max_forced_inclusion_lag_batches,
                        require_canonical_program,
                    } = pin;
                    put_u8(out, 1);
                    put_string(out, network_id);
                    put_u64(out, *chain_id);
                    put_fixed(out, pinned_program_hash);
                    put_u64(out, *trusted_batch_number);
                    put_fixed(out, trusted_state_root);
                    put_fixed(out, expected_forced_queue_head);
                    put_u64(out, *max_forced_inclusion_lag_batches);
                    put_u8(out, u8::from(*require_canonical_program));
                }
                None => put_u8(out, 0),
            }
        }
        // Tags 21..28: the families whose verifier existed before a
        // registration could reach it, appended in this order. Each pin is
        // written by its own function, whose destructuring is exhaustive.
        AdapterSpec::AuxPowPop { network, pinned } => {
            put_u8(out, 21);
            put_string(out, network);
            match pinned {
                Some(pin) => {
                    put_u8(out, 1);
                    encode_auxpow_pop_pin(pin, out);
                }
                None => put_u8(out, 0),
            }
        }
        AdapterSpec::BasedPreconf { network, pinned } => {
            put_u8(out, 22);
            put_string(out, network);
            match pinned {
                Some(pin) => {
                    put_u8(out, 1);
                    encode_based_preconf_pin(pin, out);
                }
                None => put_u8(out, 0),
            }
        }
        AdapterSpec::MinaSuccinctRecursive { network, pinned } => {
            put_u8(out, 23);
            put_string(out, network);
            match pinned {
                Some(pin) => {
                    put_u8(out, 1);
                    encode_mina_succinct_recursive_pin(pin, out);
                }
                None => put_u8(out, 0),
            }
        }
        AdapterSpec::OuroborosMithril { network, pinned } => {
            put_u8(out, 24);
            put_string(out, network);
            match pinned {
                Some(pin) => {
                    put_u8(out, 1);
                    encode_ouroboros_mithril_pin(pin, out);
                }
                None => put_u8(out, 0),
            }
        }
        AdapterSpec::RestakingAvs { network, pinned } => {
            put_u8(out, 25);
            put_string(out, network);
            match pinned {
                Some(pin) => {
                    put_u8(out, 1);
                    encode_restaking_avs_pin(pin, out);
                }
                None => put_u8(out, 0),
            }
        }
        AdapterSpec::SimplexBft { network, pinned } => {
            put_u8(out, 26);
            put_string(out, network);
            match pinned {
                Some(pin) => {
                    put_u8(out, 1);
                    encode_simplex_bft_pin(pin, out);
                }
                None => put_u8(out, 0),
            }
        }
        AdapterSpec::StellarScp { network, pinned } => {
            put_u8(out, 27);
            put_string(out, network);
            match pinned {
                Some(pin) => {
                    put_u8(out, 1);
                    encode_stellar_scp_pin(pin, out);
                }
                None => put_u8(out, 0),
            }
        }
        AdapterSpec::TonCatchainBft { network, pinned } => {
            put_u8(out, 28);
            put_string(out, network);
            match pinned {
                Some(pin) => {
                    put_u8(out, 1);
                    encode_ton_catchain_bft_pin(pin, out);
                }
                None => put_u8(out, 0),
            }
        }
        AdapterSpec::PolkadotGrandpa { network, pinned } => {
            put_u8(out, 29);
            put_string(out, network);
            match pinned {
                Some(pin) => {
                    put_u8(out, 1);
                    encode_polkadot_grandpa_pin(pin, out);
                }
                None => put_u8(out, 0),
            }
        }
        AdapterSpec::AvalancheWarp { network, pinned } => {
            put_u8(out, 30);
            put_string(out, network);
            match pinned {
                Some(pin) => {
                    put_u8(out, 1);
                    encode_avalanche_subnet_pin(pin, out);
                }
                None => put_u8(out, 0),
            }
        }
    }
}

/// The signed preimage of an `AdapterSpec::AuxPowPop` pin.
///
/// One function per family: the destructuring is exhaustive on purpose, so a
/// field added to the pinned type stops compiling here instead of quietly
/// leaving the new field outside the signature.
fn encode_auxpow_pop_pin(
    pin: &crate::cross_domain::external::auxpow_pop::PinnedAuxPowAnchor,
    out: &mut Vec<u8>,
) {
    let crate::cross_domain::external::auxpow_pop::PinnedAuxPowAnchor {
        aux_chain_id,
        trusted_parent_hash,
        max_target_bits,
        min_cumulative_work,
        min_confirmations,
        pop_signers,
    } = pin;
    put_u32(out, *aux_chain_id);
    put_fixed(out, trusted_parent_hash);
    put_u32(out, *max_target_bits);
    put_fixed(out, min_cumulative_work);
    put_u64(out, *min_confirmations);
    put_u64(out, pop_signers.len() as u64);
    for signer in pop_signers {
        let crate::cross_domain::external::auxpow_pop::PopAnchorSigner {
            ed25519_pubkey,
            bond_weight,
            pq_pubkey,
        } = signer;
        put_fixed(out, ed25519_pubkey);
        put_u64(out, *bond_weight);
        put_bytes(out, pq_pubkey);
    }
}

/// The signed preimage of an `AdapterSpec::BasedPreconf` pin.
fn encode_based_preconf_pin(
    pin: &crate::cross_domain::external::based_preconf::PinnedBasedPreconfCommittee,
    out: &mut Vec<u8>,
) {
    let crate::cross_domain::external::based_preconf::PinnedBasedPreconfCommittee {
        epoch,
        l1_chain_id,
        require_focil,
        members,
    } = pin;
    put_u64(out, *epoch);
    put_u64(out, *l1_chain_id);
    put_u8(out, u8::from(*require_focil));
    put_u64(out, members.len() as u64);
    for member in members {
        let crate::cross_domain::external::based_preconf::BasedPreconfValidator {
            ed25519_pubkey,
            voting_weight,
            pq_pubkey,
        } = member;
        put_fixed(out, ed25519_pubkey);
        put_u64(out, *voting_weight);
        put_bytes(out, pq_pubkey);
    }
}

/// The signed preimage of an `AdapterSpec::MinaSuccinctRecursive` pin.
fn encode_mina_succinct_recursive_pin(
    pin: &crate::cross_domain::external::mina_recursive::PinnedSuccinctGenesis,
    out: &mut Vec<u8>,
) {
    let crate::cross_domain::external::mina_recursive::PinnedSuccinctGenesis {
        genesis_state_hash,
        genesis_staking_ledger_root,
        step_program_hash,
        slots_per_sub_window,
        slots_per_epoch,
        min_window_density_slots,
        aggregator_ed25519_pubkey,
    } = pin;
    put_fixed(out, genesis_state_hash);
    put_fixed(out, genesis_staking_ledger_root);
    put_fixed(out, step_program_hash);
    put_u64(out, *slots_per_sub_window);
    put_u64(out, *slots_per_epoch);
    put_u64(out, *min_window_density_slots);
    put_fixed(out, aggregator_ed25519_pubkey);
}

/// The signed preimage of an `AdapterSpec::OuroborosMithril` pin.
fn encode_ouroboros_mithril_pin(
    pin: &crate::cross_domain::external::ouroboros_mithril::PinnedPraosEpochs,
    out: &mut Vec<u8>,
) {
    let crate::cross_domain::external::ouroboros_mithril::PinnedPraosEpochs { chain_id, epochs } =
        pin;
    put_u64(out, *chain_id);
    put_u64(out, epochs.len() as u64);
    for stake in epochs {
        let crate::cross_domain::external::ouroboros_mithril::EpochStake { epoch, signers } = stake;
        put_u64(out, *epoch);
        put_u64(out, signers.len() as u64);
        for signer in signers {
            let crate::cross_domain::external::ouroboros_mithril::EpochSigner { public_key, stake } =
                signer;
            put_fixed(out, public_key);
            put_u128(out, *stake);
        }
    }
}

/// The signed preimage of an `AdapterSpec::RestakingAvs` pin.
fn encode_restaking_avs_pin(
    pin: &crate::cross_domain::external::restaking_avs::PinnedRestakingAvsSet,
    out: &mut Vec<u8>,
) {
    let crate::cross_domain::external::restaking_avs::PinnedRestakingAvsSet {
        epoch,
        min_withdrawal_delay,
        max_shared_avs_per_operator,
        min_effective_restaked_stake,
        native_validators,
        restaked_operators,
        eots_providers,
    } = pin;
    put_u64(out, *epoch);
    put_u64(out, *min_withdrawal_delay);
    put_u32(out, *max_shared_avs_per_operator);
    put_u128(out, *min_effective_restaked_stake);
    put_avs_quorum_members(out, native_validators);
    put_u64(out, restaked_operators.len() as u64);
    for operator in restaked_operators {
        let crate::cross_domain::external::restaking_avs::RestakedOperator {
            ed25519_pubkey,
            raw_stake,
            shared_avs_count,
            pq_pubkey,
        } = operator;
        put_fixed(out, ed25519_pubkey);
        put_u64(out, *raw_stake);
        put_u32(out, *shared_avs_count);
        put_bytes(out, pq_pubkey);
    }
    put_avs_quorum_members(out, eots_providers);
}

/// The signed preimage of an `AdapterSpec::SimplexBft` pin.
fn encode_simplex_bft_pin(
    pin: &crate::cross_domain::external::simplex_bft::PinnedSimplexCommittee,
    out: &mut Vec<u8>,
) {
    let crate::cross_domain::external::simplex_bft::PinnedSimplexCommittee { epoch, validators } =
        pin;
    put_u64(out, *epoch);
    put_u64(out, validators.len() as u64);
    for validator in validators {
        let crate::cross_domain::external::simplex_bft::SimplexValidator {
            ed25519_pubkey,
            stake_weight,
            pq_pubkey,
        } = validator;
        put_fixed(out, ed25519_pubkey);
        put_u64(out, *stake_weight);
        put_bytes(out, pq_pubkey);
    }
}

/// The signed preimage of an `AdapterSpec::StellarScp` pin.
fn encode_stellar_scp_pin(
    pin: &crate::cross_domain::external::stellar_fba::PinnedScpTier,
    out: &mut Vec<u8>,
) {
    let crate::cross_domain::external::stellar_fba::PinnedScpTier {
        network_passphrase,
        has_bonded_slash_escrow,
        nodes,
    } = pin;
    put_string(out, network_passphrase);
    put_u8(out, u8::from(*has_bonded_slash_escrow));
    put_u64(out, nodes.len() as u64);
    for node in nodes {
        let crate::cross_domain::external::stellar_fba::ScpValidatorNode {
            ed25519_pubkey,
            quorum_set,
            pq_pubkey,
        } = node;
        put_fixed(out, ed25519_pubkey);
        put_scp_quorum_set(out, quorum_set);
        put_bytes(out, pq_pubkey);
    }
}

/// The signed preimage of an `AdapterSpec::TonCatchainBft` pin.
fn encode_ton_catchain_bft_pin(
    pin: &crate::cross_domain::external::ton_catchain::PinnedTonMasterchainAnchor,
    out: &mut Vec<u8>,
) {
    let crate::cross_domain::external::ton_catchain::PinnedTonMasterchainAnchor {
        key_block_seqno,
        utime_since,
        utime_until,
        workchain_id,
        account_prefix,
        validators,
    } = pin;
    put_u64(out, *key_block_seqno);
    put_u64(out, *utime_since);
    put_u64(out, *utime_until);
    put_fixed(out, &workchain_id.to_le_bytes());
    put_u64(out, *account_prefix);
    put_u64(out, validators.len() as u64);
    for validator in validators {
        let crate::cross_domain::external::ton_catchain::TonValidator {
            ed25519_pubkey,
            weight,
            pq_pubkey,
        } = validator;
        put_fixed(out, ed25519_pubkey);
        put_u64(out, *weight);
        put_bytes(out, pq_pubkey);
    }
}

/// The signed preimage of an `AdapterSpec::PolkadotGrandpa` pin.
fn encode_polkadot_grandpa_pin(
    pin: &crate::cross_domain::external::polkadot_grandpa::PinnedGrandpaSet,
    out: &mut Vec<u8>,
) {
    let crate::cross_domain::external::polkadot_grandpa::PinnedGrandpaSet {
        set_id,
        authorities,
        has_slashable_bond_escrow,
    } = pin;
    put_u64(out, *set_id);
    put_u8(out, u8::from(*has_slashable_bond_escrow));
    put_u64(out, authorities.len() as u64);
    for authority in authorities {
        let crate::cross_domain::external::polkadot_grandpa::GrandpaAuthority {
            authority_id,
            ed25519_pubkey,
            weight,
        } = authority;
        put_string(out, authority_id);
        put_fixed(out, ed25519_pubkey);
        put_u64(out, *weight);
    }
}

/// The signed preimage of an `AdapterSpec::AvalancheWarp` pin.
fn encode_avalanche_subnet_pin(
    pin: &crate::cross_domain::external::avalanche_warp::PinnedAvalancheSubnet,
    out: &mut Vec<u8>,
) {
    let crate::cross_domain::external::avalanche_warp::PinnedAvalancheSubnet {
        network_id,
        subnet_id,
        blockchain_id,
        p_chain_height,
        quorum_numerator,
        quorum_denominator,
        validators,
    } = pin;
    put_u32(out, *network_id);
    put_fixed(out, subnet_id);
    put_fixed(out, blockchain_id);
    put_u64(out, *p_chain_height);
    put_u64(out, *quorum_numerator);
    put_u64(out, *quorum_denominator);
    encode_avalanche_validators(validators, out);
}

/// An AVS quorum member list, in declaration order.
///
/// `PinnedRestakingAvsSet` carries two lists of the same shape
/// (`native_validators`, `eots_providers`); one helper keeps the two from
/// drifting apart in the preimage.
fn put_avs_quorum_members(
    out: &mut Vec<u8>,
    members: &[crate::cross_domain::external::restaking_avs::AvsQuorumMember],
) {
    put_u64(out, members.len() as u64);
    for member in members {
        let crate::cross_domain::external::restaking_avs::AvsQuorumMember {
            ed25519_pubkey,
            stake_weight,
            pq_pubkey,
        } = member;
        put_fixed(out, ed25519_pubkey);
        put_u64(out, *stake_weight);
        put_bytes(out, pq_pubkey);
    }
}

/// An SCP quorum set, including its nested inner sets.
///
/// Two tiers that differ only inside an inner set are different trust
/// assumptions and must not produce the same signed bytes, so the preimage
/// follows the recursion.
fn put_scp_quorum_set(
    out: &mut Vec<u8>,
    set: &crate::cross_domain::external::stellar_fba::ScpQuorumSet,
) {
    let crate::cross_domain::external::stellar_fba::ScpQuorumSet {
        threshold,
        validators,
        inner_sets,
    } = set;
    put_u32(out, *threshold);
    put_u64(out, validators.len() as u64);
    for validator in validators {
        put_fixed(out, validator);
    }
    put_u64(out, inner_sets.len() as u64);
    for inner in inner_sets {
        put_scp_quorum_set(out, inner);
    }
}

fn encode_verification_policy(
    policy: &crate::cross_domain::external::VerificationPolicy,
    out: &mut Vec<u8>,
) {
    put_u64(out, policy.min_depth);
    put_u8(out, u8::from(policy.require_declared_match));
    put_u64(out, policy.max_age);
    put_u64(out, policy.now);
    put_u8(out, u8::from(policy.require_slashable));
}

fn encode_domain_economics(
    economics: &crate::cross_domain::external::DomainEconomics,
    out: &mut Vec<u8>,
) {
    put_u128(out, economics.routing_ceiling_atoms);
    put_u128(out, economics.fee.base_atoms);
    put_u32(out, economics.fee.value_bps);
    put_u32(out, economics.challenge.bps_of_slash);
    put_u128(out, economics.challenge.floor_atoms);
    put_u64(out, economics.unbonding_heights);
}

fn encode_version_policy(
    versions: &crate::cross_domain::external::VersionPolicy,
    out: &mut Vec<u8>,
) {
    put_fixed(out, &versions.adapter.0);
    put_u64(
        out,
        u64::try_from(versions.windows.len()).unwrap_or(u64::MAX),
    );
    for window in &versions.windows {
        put_u32(out, window.version);
        put_u64(out, window.valid_from_height);
        match window.sunset_height {
            Some(height) => {
                put_u8(out, 1);
                put_u64(out, height);
            }
            None => put_u8(out, 0),
        }
    }
    put_u64(out, versions.max_grace_heights);
}

fn encode_raw_evidence(
    evidence: &crate::cross_domain::external::RawConsensusEvidence,
    out: &mut Vec<u8>,
) {
    put_fixed(out, &evidence.adapter.0);
    put_u32(out, evidence.evidence_version);
    put_string(out, &evidence.network);
    put_bytes(out, &evidence.payload);
    put_u64(out, evidence.declared_height);
    put_fixed(out, &evidence.declared_root);
    put_fixed(out, evidence.submitter.as_bytes());
}

#[cfg(test)]
mod v29_signing_tests {
    use super::*;

    fn signed_variant(tx_type: TransactionType) -> Transaction {
        let keypair = KeyPair::generate().unwrap();
        let from = Address::from(keypair.public_key_bytes());
        let mut tx = Transaction::new_with_fee(from, test_addr_from_byte(7u8), 0, 1, 0, vec![]);
        tx.tx_type = tx_type;
        tx.sign(&keypair);
        assert!(tx.verify());
        tx
    }

    #[test]
    fn bond_exit_transactions_keep_their_wire_and_signing_tags() {
        use crate::cross_domain::external::{DomainKey, ExternalDomainTx};

        let domain = DomainKey([4u8; 32]);
        let cases = [
            (ExternalDomainTx::Unbond { domain }, 10u8),
            (ExternalDomainTx::Withdraw { domain }, 11u8),
            (
                ExternalDomainTx::Retire {
                    domain,
                    reason: "done".to_string(),
                },
                12u8,
            ),
        ];
        for (tx, tag) in &cases {
            let wire = bincode::serialize(tx).expect("serializes");
            assert_eq!(wire[..4], u32::from(*tag).to_le_bytes(), "bincode index");
            let mut bytes = Vec::new();
            encode_external_domain_tx(tx, &mut bytes);
            assert_eq!(bytes[0], *tag, "signing preimage tag");
            assert_eq!(&bytes[1..33], &domain.0);
        }
        let a = signed_variant(TransactionType::ExternalDomain(ExternalDomainTx::Retire {
            domain,
            reason: "a".to_string(),
        }));
        let b = signed_variant(TransactionType::ExternalDomain(ExternalDomainTx::Retire {
            domain,
            reason: "b".to_string(),
        }));
        assert_ne!(a.signing_hash(), b.signing_hash(), "the reason is signed");
    }

    #[test]
    fn a_fork_challenge_keeps_its_wire_tag_and_signs_every_field() {
        use crate::cross_domain::external::{
            AdapterId, DomainKey, ExternalDomainTx, RawConsensusEvidence, ScheduledForkChallenge,
        };

        let base = ScheduledForkChallenge {
            domain: DomainKey([0x71; 32]),
            refuting_evidence: RawConsensusEvidence {
                adapter: AdapterId::from_name("eth"),
                evidence_version: 2,
                network: "sepolia".to_string(),
                payload: vec![1, 2, 3, 4],
                declared_height: 520,
                declared_root: [0x82; 32],
                submitter: test_addr_from_byte(3),
            },
            challenger: test_addr_from_byte(3),
        };
        let tx = ExternalDomainTx::ChallengeScheduledFork(Box::new(base.clone()));
        let wire = bincode::serialize(&tx).expect("serializes");
        assert_eq!(wire[..4], 13u32.to_le_bytes(), "bincode index");
        let mut bytes = Vec::new();
        encode_external_domain_tx(&tx, &mut bytes);
        assert_eq!(bytes[0], 13, "signing preimage tag");

        let hash = |c: ScheduledForkChallenge| {
            signed_variant(TransactionType::ExternalDomain(
                ExternalDomainTx::ChallengeScheduledFork(Box::new(c)),
            ))
            .signing_hash()
        };
        let base_hash = hash(base.clone());
        let mut other = base.clone();
        other.domain = DomainKey([0x72; 32]);
        assert_ne!(hash(other), base_hash, "the domain is signed");
        let mut other = base.clone();
        other.refuting_evidence.declared_height = 521;
        assert_ne!(hash(other), base_hash, "the evidence is signed");
        let mut other = base;
        other.challenger = test_addr_from_byte(4);
        assert_ne!(hash(other), base_hash, "the challenger is signed");
    }

    #[test]
    fn rollup_doors_keep_their_wire_tags_and_sign_every_field() {
        use crate::cross_domain::external::rollup_l1::{
            RollupDaBinding, RollupDomainSpec, RollupProofModel, RollupRegistrationRequest,
            RollupStateProofSubmission,
        };
        use crate::cross_domain::external::{DomainEconomics, DomainKey, ExternalDomainTx};

        let poster = test_addr_from_byte(5);
        let request = RollupRegistrationRequest {
            spec: RollupDomainSpec {
                rollup_network: "op-rollup".to_string(),
                parent_domain: DomainKey([0x44; 32]),
                l1_rollup_contract: [0x22; 20],
                expected_code_hash: Some([0x33; 32]),
                state_root_slot: [0x01; 32],
                batch_height_slot: [0x02; 32],
                proof_model: RollupProofModel::OptimisticFaultProof {
                    proposal_timestamp_slot: [0x03; 32],
                    challenge_window_secs: 604_800,
                },
                da_binding: RollupDaBinding::ExternalDaDomain {
                    da_domain: DomainKey([0x55; 32]),
                    min_samples: 16,
                    data_commitment_slot: [0x04; 32],
                },
            },
            economics: DomainEconomics::default(),
            bond_atoms: 250_000,
            poster,
        };
        let proof = RollupStateProofSubmission {
            rollup_domain: DomainKey([0x77; 32]),
            l1_height: 100,
            account_proof: vec![vec![1, 2, 3]],
            state_root_proof: vec![vec![4, 5]],
            batch_height_proof: vec![vec![6, 7]],
            model_slot_proof: vec![vec![8, 9]],
            data_commitment_proof: vec![vec![10]],
            da_height: Some(50),
            submitter: poster,
        };
        let txs = [
            (
                ExternalDomainTx::RegisterRollup(Box::new(request.clone())),
                14u8,
            ),
            (
                ExternalDomainTx::SubmitRollupStateProof(Box::new(proof.clone())),
                15,
            ),
            (
                ExternalDomainTx::RetireRollup {
                    domain: DomainKey([0x77; 32]),
                },
                16,
            ),
        ];
        for (tx, tag) in &txs {
            let wire = bincode::serialize(tx).expect("serializes");
            assert_eq!(wire[..4], u32::from(*tag).to_le_bytes(), "bincode index");
            let mut bytes = Vec::new();
            encode_external_domain_tx(tx, &mut bytes);
            assert_eq!(bytes[0], *tag, "signing preimage tag");
        }

        let reg_hash = |r: RollupRegistrationRequest| {
            signed_variant(TransactionType::ExternalDomain(
                ExternalDomainTx::RegisterRollup(Box::new(r)),
            ))
            .signing_hash()
        };
        let base = reg_hash(request.clone());
        let mut other = request.clone();
        other.spec.da_binding = RollupDaBinding::ExternalDaDomain {
            da_domain: DomainKey([0x55; 32]),
            min_samples: 16,
            data_commitment_slot: [0x05; 32],
        };
        assert_ne!(reg_hash(other), base, "the DA commitment slot is signed");
        let mut other = request;
        other.bond_atoms += 1;
        assert_ne!(reg_hash(other), base, "the deposit is signed");

        let proof_hash = |p: RollupStateProofSubmission| {
            signed_variant(TransactionType::ExternalDomain(
                ExternalDomainTx::SubmitRollupStateProof(Box::new(p)),
            ))
            .signing_hash()
        };
        let base = proof_hash(proof.clone());
        let mut other = proof.clone();
        other.da_height = Some(51);
        assert_ne!(proof_hash(other), base, "the DA height is signed");
        let mut other = proof.clone();
        other.data_commitment_proof = vec![vec![11]];
        assert_ne!(proof_hash(other), base, "the DA commitment proof is signed");
        let mut other = proof;
        other.model_slot_proof.clear();
        assert_ne!(proof_hash(other), base, "the model slot proof is signed");
    }

    #[test]
    fn proof_market_withdrawal_amount_and_operation_are_signed() {
        use crate::settlement::domains::SettlementTx;
        use crate::settlement::proof_market::ProofMarketTx;

        let withdraw = |amount| {
            TransactionType::Settlement(SettlementTx::ProofMarket(Box::new(
                ProofMarketTx::WithdrawEscrow { amount },
            )))
        };
        let base = signed_variant(withdraw(10));
        let base_hash = base.signing_hash();

        let mut changed = base;
        changed.tx_type = withdraw(11);
        assert_ne!(
            changed.signing_hash(),
            base_hash,
            "a relay cannot raise a signed withdrawal"
        );

        changed.tx_type = TransactionType::Settlement(SettlementTx::ProofMarket(Box::new(
            ProofMarketTx::FundEscrow { amount: 10 },
        )));
        assert_ne!(
            changed.signing_hash(),
            base_hash,
            "funding and withdrawal have distinct signed operation tags"
        );
    }

    /// Every field an external-domain transaction carries reaches the
    /// signing preimage: flip one at a time, the hash must change. Nested
    /// policies are written field by field, so a relay cannot loosen a
    /// registration's verification policy or swap its golden sample.
    #[test]
    fn external_domain_preimage_covers_every_field_it_claims() {
        use crate::cross_domain::external::{
            AdapterId, AdapterSpec, DomainKey, ExternalDomainTx, IntakeState, QuorumPolicy,
            RawConsensusEvidence, RegistrationRequest, VerificationPolicy, VersionPolicy,
        };
        let evidence = RawConsensusEvidence {
            adapter: AdapterId::from_name("eth"),
            evidence_version: 2,
            network: "sepolia".to_string(),
            payload: vec![1, 2, 3],
            declared_height: 64,
            declared_root: [9u8; 32],
            submitter: test_addr_from_byte(1u8),
        };
        let request = RegistrationRequest {
            spec: AdapterSpec::ZkVm {
                network: "sepolia".to_string(),
                program_hash: Some([3u8; 32]),
                chain_id: Some(11_155_111),
            },
            policy: VerificationPolicy::strict(1_000),
            economics: IntakeState::conservative_economics(1_000_000),
            versions: VersionPolicy::single(AdapterId::from_name("eth"), 2, 0),
            bond_atoms: 5_000,
            poster: test_addr_from_byte(1u8),
            golden: evidence,
        };
        let register = |r: RegistrationRequest| {
            TransactionType::ExternalDomain(ExternalDomainTx::Register(Box::new(r)))
        };
        let base = signed_variant(register(request.clone())).signing_hash();
        let mut variants: Vec<RegistrationRequest> = Vec::new();
        let mut r = request.clone();
        r.policy.max_age += 1;
        variants.push(r);
        let mut r = request.clone();
        r.policy.require_slashable = !r.policy.require_slashable;
        variants.push(r);
        let mut r = request.clone();
        r.economics.challenge.bps_of_slash += 1;
        variants.push(r);
        let mut r = request.clone();
        r.economics.unbonding_heights += 1;
        variants.push(r);
        let mut r = request.clone();
        r.versions.max_grace_heights += 1;
        variants.push(r);
        let mut r = request.clone();
        r.bond_atoms += 1;
        variants.push(r);
        let mut r = request.clone();
        r.golden.payload.push(4);
        variants.push(r);
        let mut r = request.clone();
        r.spec = AdapterSpec::ZkVm {
            network: "sepolia".to_string(),
            program_hash: Some([4u8; 32]),
            chain_id: Some(11_155_111),
        };
        variants.push(r);
        for (i, changed) in variants.into_iter().enumerate() {
            let mut tx = signed_variant(register(request.clone()));
            tx.tx_type = register(changed);
            assert_ne!(
                tx.signing_hash(),
                base,
                "registration field {i} is not signed"
            );
        }

        let policy = |p: QuorumPolicy| {
            TransactionType::ExternalDomain(ExternalDomainTx::SetQuorumPolicy {
                domain: DomainKey([8u8; 32]),
                policy: p,
            })
        };
        let strict = signed_variant(policy(QuorumPolicy::strict(2, 3)));
        let mut loose = strict.clone();
        loose.tx_type = policy(QuorumPolicy {
            dispute: crate::cross_domain::external::DisputeBehavior::AcceptMostCommon,
            ..QuorumPolicy::strict(2, 3)
        });
        assert_ne!(strict.signing_hash(), loose.signing_hash());

        assert_bft_fault_proof_preimages();
        assert_dag_and_bitvm_fault_proof_preimages();
        assert_babylon_preimages();
        assert_nipopow_preimages();
        assert_ghostdag_preimages();
        assert_honeybadger_preimages();
    }

    /// The `HoneyBadgerBFT` registration carries its whole epoch committee under
    /// family tag 18 (17 GHOSTDAG, 16 `NIPoPoW`, 15 Babylon, 10..14 spoken for),
    /// and each committee field reaches the signing preimage.
    fn assert_honeybadger_preimages() {
        use crate::cross_domain::external::honeybadger_bft::{
            HoneyBadgerValidator, PinnedHoneyBadgerCommittee,
        };
        use crate::cross_domain::external::AdapterSpec;

        let validator = |id: u8| HoneyBadgerValidator {
            validator_id: [id; 32],
            weight: 25,
        };
        let base = PinnedHoneyBadgerCommittee {
            network_id: "hbbft-mainnet".to_string(),
            genesis_hash: [0x42; 32],
            committee_epoch: 3,
            min_acs_epoch: 10,
            validators: vec![validator(1), validator(2), validator(3), validator(4)],
        };
        let encode = |committee: Option<PinnedHoneyBadgerCommittee>| {
            let mut out = Vec::new();
            encode_adapter_spec(
                &AdapterSpec::HoneyBadgerBft {
                    network: "hbbft-mainnet".to_string(),
                    committee,
                },
                &mut out,
            );
            out
        };
        let base_bytes = encode(Some(base.clone()));
        assert_eq!(
            base_bytes.first().copied(),
            Some(18),
            "the HoneyBadgerBFT spec must keep wire tag 18"
        );
        assert_ne!(
            encode(None),
            base_bytes,
            "the presence of the pin must be signed"
        );

        let mut variants = Vec::new();
        let mut v = base.clone();
        v.network_id = "hbbft-other".to_string();
        variants.push(("network_id", v));
        let mut v = base.clone();
        v.genesis_hash = [0x43; 32];
        variants.push(("genesis_hash", v));
        let mut v = base.clone();
        v.committee_epoch += 1;
        variants.push(("committee_epoch", v));
        let mut v = base.clone();
        v.min_acs_epoch += 1;
        variants.push(("min_acs_epoch", v));
        let mut v = base.clone();
        v.validators[0].weight += 1;
        variants.push(("validator weight", v));
        let mut v = base.clone();
        v.validators[3].validator_id = [0x99; 32];
        variants.push(("validator id", v));
        let mut v = base;
        v.validators.truncate(3);
        variants.push(("validator count", v));
        for (field, changed) in variants {
            assert_ne!(
                encode(Some(changed)),
                base_bytes,
                "committee field {field} is not covered by the signing preimage"
            );
        }
    }

    /// The GHOSTDAG registration carries its checkpoint and `k`-cluster
    /// parameters under family tag 17 (16 is `NIPoPoW`'s, 15 Babylon's, 10..14
    /// are spoken for), and every pinned field reaches the signing preimage.
    fn assert_ghostdag_preimages() {
        use crate::cross_domain::external::ghostdag::PinnedGhostdagAnchor;
        use crate::cross_domain::external::AdapterSpec;

        let base = PinnedGhostdagAnchor {
            anchor_hash: [0xA0; 32],
            anchor_daa_score: 1_000,
            anchor_blue_score: 5_000,
            anchor_blue_work: [100, 0, 0, 0],
            anchor_timestamp_secs: 1_700_000_000,
            k: 2,
            max_parents: 8,
            merge_depth_bound: 64,
            max_target_bits: 0x207F_FFFF,
            required_blue_depth: 4,
            max_future_drift_secs: 120,
        };
        let encode = |anchor: Option<PinnedGhostdagAnchor>| {
            let mut out = Vec::new();
            encode_adapter_spec(
                &AdapterSpec::Ghostdag {
                    network: "kaspa-mainnet".to_string(),
                    anchor,
                },
                &mut out,
            );
            out
        };
        let base_bytes = encode(Some(base.clone()));
        assert_eq!(
            base_bytes.first().copied(),
            Some(17),
            "the GHOSTDAG spec must keep wire tag 17; renumbering rewrites the signed meaning of every stored registration"
        );
        assert_ne!(
            encode(None),
            base_bytes,
            "the presence of the pin must be signed"
        );

        let mut variants = Vec::new();
        let mut v = base.clone();
        v.anchor_hash = [0xA1; 32];
        variants.push(("anchor_hash", v));
        let mut v = base.clone();
        v.anchor_daa_score += 1;
        variants.push(("anchor_daa_score", v));
        let mut v = base.clone();
        v.anchor_blue_score += 1;
        variants.push(("anchor_blue_score", v));
        let mut v = base.clone();
        v.anchor_blue_work = [101, 0, 0, 0];
        variants.push(("anchor_blue_work", v));
        let mut v = base.clone();
        v.anchor_timestamp_secs += 1;
        variants.push(("anchor_timestamp_secs", v));
        let mut v = base.clone();
        v.k += 1;
        variants.push(("k", v));
        let mut v = base.clone();
        v.max_parents += 1;
        variants.push(("max_parents", v));
        let mut v = base.clone();
        v.merge_depth_bound += 1;
        variants.push(("merge_depth_bound", v));
        let mut v = base.clone();
        v.max_target_bits += 1;
        variants.push(("max_target_bits", v));
        let mut v = base.clone();
        v.required_blue_depth += 1;
        variants.push(("required_blue_depth", v));
        let mut v = base;
        v.max_future_drift_secs += 1;
        variants.push(("max_future_drift_secs", v));
        for (field, changed) in variants {
            assert_ne!(
                encode(Some(changed)),
                base_bytes,
                "pinned field {field} is not covered by the signing preimage"
            );
        }
    }

    /// The `NIPoPoW` registration carries its pinned genesis and KMZ `(m, k)`
    /// parameters under family tag 16 (15 is Babylon's, 10..14 are spoken
    /// for), and every pinned field reaches the signing preimage: a relay that
    /// could move one of them would be choosing how much work its own evidence
    /// has to prove.
    fn assert_nipopow_preimages() {
        use crate::cross_domain::external::nipopow::PinnedNipopowGenesis;
        use crate::cross_domain::external::AdapterSpec;

        let base = PinnedNipopowGenesis {
            genesis_id: [0x11; 32],
            genesis_height: 7,
            pow_target: [0x7F; 32],
            min_superblocks_m: 3,
            min_superblock_level: 3,
            min_suffix_k: 4,
        };
        let encode = |genesis: Option<PinnedNipopowGenesis>| {
            let mut out = Vec::new();
            encode_adapter_spec(
                &AdapterSpec::NipopowSuperblock {
                    network: "ergo-mainnet".to_string(),
                    genesis,
                },
                &mut out,
            );
            out
        };
        let base_bytes = encode(Some(base.clone()));
        assert_eq!(
            base_bytes.first().copied(),
            Some(16),
            "the NIPoPoW spec must keep wire tag 16; renumbering rewrites the \n             signed meaning of every stored registration"
        );
        assert_ne!(
            encode(None),
            base_bytes,
            "the presence of the pin must be signed"
        );

        let mut variants = Vec::new();
        let mut v = base.clone();
        v.genesis_id = [0x12; 32];
        variants.push(("genesis_id", v));
        let mut v = base.clone();
        v.genesis_height += 1;
        variants.push(("genesis_height", v));
        let mut v = base.clone();
        v.pow_target = [0x7E; 32];
        variants.push(("pow_target", v));
        let mut v = base.clone();
        v.min_superblocks_m += 1;
        variants.push(("min_superblocks_m", v));
        let mut v = base.clone();
        v.min_superblock_level += 1;
        variants.push(("min_superblock_level", v));
        let mut v = base;
        v.min_suffix_k += 1;
        variants.push(("min_suffix_k", v));
        for (field, changed) in variants {
            assert_ne!(
                encode(Some(changed)),
                base_bytes,
                "pinned field {field} is not covered by the signing preimage"
            );
        }
    }

    /// The Babylon registration carries the pinned epoch-key table under family
    /// tag 15 (10..14 are spoken for), and every field of an EOTS equivocation
    /// proof reaches the signing preimage: the pinned key, either signature,
    /// either checkpoint, and the digest itself.
    fn assert_babylon_preimages() {
        use crate::cross_domain::external::babylon_eots::{
            test_support, BtcCheckpoint, BtcWeakSubjectivityAnchor, EotsEquivocationProof,
            PinnedBabylonEots,
        };
        use crate::cross_domain::external::{
            AdapterSpec, DomainKey, ExternalDomainTx, IntakeState, ObjectiveFaultProof,
            RegistrationRequest, VersionPolicy,
        };

        let pin = test_support::pinned();
        let request = |spec: AdapterSpec| {
            let golden = test_support::golden_evidence();
            let mut policy = crate::cross_domain::external::VerificationPolicy::strict(0);
            policy.require_slashable = false;
            let economics = IntakeState::conservative_economics(1_000);
            RegistrationRequest {
                versions: VersionPolicy::single(golden.adapter, golden.evidence_version, 0),
                spec,
                policy,
                economics,
                bond_atoms: economics.required_bond_atoms(),
                poster: test_addr_from_byte(1u8),
                golden,
            }
        };
        let register = |spec: AdapterSpec| {
            TransactionType::ExternalDomain(ExternalDomainTx::Register(Box::new(request(spec))))
        };
        let network = test_support::NETWORK.to_string();
        let base = signed_variant(register(AdapterSpec::BabylonEots {
            network: network.clone(),
            pinned: Some(pin.clone()),
        }))
        .signing_hash();

        // Family tag: the byte after the tx-type byte and before the network
        // string is 15, and a tag-9 reading of the same bytes is impossible.
        let mut bytes = Vec::new();
        encode_external_domain_tx(
            &ExternalDomainTx::Register(Box::new(request(AdapterSpec::BabylonEots {
                network: network.clone(),
                pinned: Some(pin.clone()),
            }))),
            &mut bytes,
        );
        assert_eq!(bytes[0], 0, "Register is external tx 0");
        assert_eq!(bytes[1], 15, "BabylonEots is adapter family 15");

        let variants = [
            AdapterSpec::BabylonEots {
                network: "babylon-testnet".to_string(),
                pinned: Some(pin.clone()),
            },
            AdapterSpec::BabylonEots {
                network: network.clone(),
                pinned: None,
            },
            AdapterSpec::BabylonEots {
                network: network.clone(),
                pinned: Some(PinnedBabylonEots {
                    anchor: BtcWeakSubjectivityAnchor {
                        tip_block_hash: pin.anchor.tip_block_hash,
                        tip_height: pin.anchor.tip_height + 1,
                        required_confirmations: pin.anchor.required_confirmations,
                    },
                    ..pin.clone()
                }),
            },
            AdapterSpec::BabylonEots {
                network,
                pinned: Some(PinnedBabylonEots {
                    epoch_pq_keys: vec![(test_support::EPOCH, vec![9, 9])],
                    ..pin.clone()
                }),
            },
        ];
        for (i, variant) in variants.into_iter().enumerate() {
            assert_ne!(
                signed_variant(register(variant)).signing_hash(),
                base,
                "Babylon registration field {i} is not signed"
            );
        }

        let proof = test_support::equivocation_proof(&pin, test_support::PINNED_SEED);
        let submit_fault = |proof: EotsEquivocationProof| {
            TransactionType::ExternalDomain(ExternalDomainTx::SubmitFaultProof {
                domain: DomainKey([6u8; 32]),
                proof: ObjectiveFaultProof::BabylonEotsEquivocation(Box::new(proof)),
            })
        };
        let proof_base = signed_variant(submit_fault(proof.clone())).signing_hash();
        let mut proof_bytes = Vec::new();
        encode_objective_fault_proof(
            &ObjectiveFaultProof::BabylonEotsEquivocation(Box::new(proof.clone())),
            &mut proof_bytes,
        );
        assert_eq!(
            proof_bytes[0], 6,
            "BabylonEotsEquivocation is fault proof 6"
        );

        let mut second_sig = proof.clone();
        second_sig.second_signature.push(0);
        assert_ne!(
            signed_variant(submit_fault(second_sig)).signing_hash(),
            proof_base
        );
        let mut second_checkpoint = proof.clone();
        second_checkpoint.second_checkpoint = BtcCheckpoint {
            block_hash: [0x77; 32],
            btc_height: proof.second_checkpoint.btc_height + 1,
            mmr_root: [0x78; 32],
        };
        assert_ne!(
            signed_variant(submit_fault(second_checkpoint)).signing_hash(),
            proof_base
        );
        let mut second_root = proof.clone();
        second_root.second_state_root[0] ^= 1;
        assert_ne!(
            signed_variant(submit_fault(second_root)).signing_hash(),
            proof_base
        );
        let mut digest = proof;
        digest.proof_digest[31] ^= 1;
        assert_ne!(
            signed_variant(submit_fault(digest)).signing_hash(),
            proof_base
        );
    }

    fn assert_bft_fault_proof_preimages() {
        use crate::cross_domain::external::casper_ffg::{FfgEquivocationProof, FfgVote};
        use crate::cross_domain::external::hotstuff::{HotStuffEquivocationProof, HotStuffVoteSig};
        use crate::cross_domain::external::{DomainKey, ExternalDomainTx, ObjectiveFaultProof};

        let submit_fault = |domain: DomainKey, proof: ObjectiveFaultProof| {
            TransactionType::ExternalDomain(ExternalDomainTx::SubmitFaultProof { domain, proof })
        };
        let hs_base = HotStuffEquivocationProof {
            epoch: 7,
            view: 12,
            block_hash_a: [0x11; 32],
            block_hash_b: [0x22; 32],
            vote_a: HotStuffVoteSig {
                signer_pubkey: [0x33; 32],
                ed25519_sig: vec![1, 2],
                pq_sig: vec![3, 4],
            },
            vote_b: HotStuffVoteSig {
                signer_pubkey: [0x33; 32],
                ed25519_sig: vec![5, 6],
                pq_sig: vec![7, 8],
            },
        };
        let hs_h0 = signed_variant(submit_fault(
            DomainKey([1u8; 32]),
            ObjectiveFaultProof::HotStuffEquivocation(Box::new(hs_base.clone())),
        ))
        .signing_hash();
        let mut hs_mut = hs_base.clone();
        hs_mut.vote_b.pq_sig.push(9);
        assert_ne!(
            hs_h0,
            signed_variant(submit_fault(
                DomainKey([1u8; 32]),
                ObjectiveFaultProof::HotStuffEquivocation(Box::new(hs_mut)),
            ))
            .signing_hash()
        );
        assert_ne!(
            hs_h0,
            signed_variant(submit_fault(
                DomainKey([2u8; 32]),
                ObjectiveFaultProof::HotStuffEquivocation(Box::new(hs_base)),
            ))
            .signing_hash()
        );

        let ffg_base = FfgEquivocationProof {
            vote_a: FfgVote {
                signer: [0x41; 32],
                source_epoch: 1,
                source_root: [0x42; 32],
                target_epoch: 3,
                target_root: [0x43; 32],
                signature: vec![1],
                pq_signature: vec![2],
            },
            vote_b: FfgVote {
                signer: [0x41; 32],
                source_epoch: 2,
                source_root: [0x44; 32],
                target_epoch: 4,
                target_root: [0x45; 32],
                signature: vec![3],
                pq_signature: vec![4],
            },
        };
        let ffg_h0 = signed_variant(submit_fault(
            DomainKey([3u8; 32]),
            ObjectiveFaultProof::CasperFfgEquivocation(Box::new(ffg_base.clone())),
        ))
        .signing_hash();
        let mut ffg_mut = ffg_base;
        ffg_mut.vote_b.pq_signature.push(5);
        assert_ne!(
            ffg_h0,
            signed_variant(submit_fault(
                DomainKey([3u8; 32]),
                ObjectiveFaultProof::CasperFfgEquivocation(Box::new(ffg_mut)),
            ))
            .signing_hash()
        );
    }

    fn assert_dag_and_bitvm_fault_proof_preimages() {
        use crate::cross_domain::external::bitvm_covenant::{
            BitVmPegClaim, DisproveScriptProof, MerkleStep, TraceChunkStep,
        };
        use crate::cross_domain::external::mysticeti_dag::{
            MysticetiEquivocationProof, MysticetiVertex,
        };
        use crate::cross_domain::external::{DomainKey, ExternalDomainTx, ObjectiveFaultProof};

        let submit_fault = |domain: DomainKey, proof: ObjectiveFaultProof| {
            TransactionType::ExternalDomain(ExternalDomainTx::SubmitFaultProof { domain, proof })
        };
        let my_base = MysticetiEquivocationProof {
            vertex_a: MysticetiVertex {
                author: [0x51; 32],
                epoch: 2,
                round: 10,
                payload_digest: [0x52; 32],
                parents: vec![[0x53; 32]],
                ed25519_sig: vec![1],
                pq_sig: vec![2],
            },
            vertex_b: MysticetiVertex {
                author: [0x51; 32],
                epoch: 2,
                round: 10,
                payload_digest: [0x54; 32],
                parents: vec![[0x55; 32]],
                ed25519_sig: vec![3],
                pq_sig: vec![4],
            },
        };
        let my_h0 = signed_variant(submit_fault(
            DomainKey([4u8; 32]),
            ObjectiveFaultProof::MysticetiEquivocation(Box::new(my_base.clone())),
        ))
        .signing_hash();
        let mut my_mut = my_base;
        my_mut.vertex_b.parents.push([0x56; 32]);
        assert_ne!(
            my_h0,
            signed_variant(submit_fault(
                DomainKey([4u8; 32]),
                ObjectiveFaultProof::MysticetiEquivocation(Box::new(my_mut)),
            ))
            .signing_hash()
        );

        let bv_base = DisproveScriptProof {
            claim: BitVmPegClaim {
                state_root: [0x61; 32],
                tx_root: [0x62; 32],
                event_root: [0x63; 32],
                program_hash: [0x64; 32],
                trace_merkle_root: [0x65; 32],
                trace_chunk_count: 2,
                claim_pow_height: 51,
                operator_ed25519_sig: vec![1],
                operator_pq_sig: vec![2],
            },
            disputed_chunk: TraceChunkStep {
                chunk_index: 0,
                pre_state: [0x66; 32],
                claimed_post_state: [0x67; 32],
                step_opcode: 3,
                step_witness: [0x68; 32],
            },
            trace_merkle_proof: vec![MerkleStep {
                sibling: [0x69; 32],
                sibling_is_left: false,
            }],
        };
        let bv_h0 = signed_variant(submit_fault(
            DomainKey([5u8; 32]),
            ObjectiveFaultProof::BitVmDisprove(Box::new(bv_base.clone())),
        ))
        .signing_hash();
        let mut bv_mut = bv_base;
        if let Some(step) = bv_mut.trace_merkle_proof.first_mut() {
            step.sibling_is_left = true;
        }
        assert_ne!(
            bv_h0,
            signed_variant(submit_fault(
                DomainKey([5u8; 32]),
                ObjectiveFaultProof::BitVmDisprove(Box::new(bv_mut)),
            ))
            .signing_hash()
        );
    }

    /// Every field a settlement transaction carries reaches the signing
    /// preimage: flip one at a time, the hash must change. A relay cannot
    /// raise a domain's committed history, swap its finality proof or loosen
    /// a template's compliance evidence under the sender's signature.
    #[test]
    fn settlement_preimage_covers_every_field_it_claims() {
        use crate::domain::sovereign::{
            ComplianceEvidence, DomainLifecycleState, SovereignDomainClass,
        };
        use crate::domain::{
            ConsensusDomain, ConsensusKind, DomainCommitment, DomainStatus, FinalityProof,
            PoWDomainParameters, RootScheme, SovereignDomainTemplate, VerifiedDomainCommitment,
        };
        use crate::settlement::domains::SettlementTx;

        let hash_of = |tx_type: TransactionType| signed_variant(tx_type).signing_hash();
        let hash_with = |base: &Transaction, tx_type: TransactionType| {
            let mut tx = base.clone();
            tx.tx_type = tx_type;
            tx.signing_hash()
        };

        let domain = ConsensusDomain {
            id: 9,
            kind: ConsensusKind::Bft,
            status: DomainStatus::Active,
            domain_chain_id: 45_263,
            operator: Some(test_addr_from_byte(1u8)),
            operator_bond: 1_000,
            config_hash: [1u8; 32],
            validator_set_hash: [2u8; 32],
            finality_adapter: "bft-quorum-commit".to_string(),
            min_confirmations: 1,
            bridge_enabled: false,
            block_hash_scheme: RootScheme::Sha3_256,
            state_root_scheme: RootScheme::Sha3_256,
            tx_root_scheme: RootScheme::Sha3_256,
            last_committed_height: 0,
            last_committed_hash: [0u8; 32],
            pow_parameters: None,
            zk_program_allowlist: vec![[3u8; 32]],
            plugin_code_hash: None,
            genesis_state_root: [0u8; 32],
        };
        let register = |d: ConsensusDomain| {
            TransactionType::Settlement(SettlementTx::RegisterDomain(Box::new(d)))
        };
        let base_tx = signed_variant(register(domain.clone()));
        let base = base_tx.signing_hash();
        let mut variants: Vec<ConsensusDomain> = Vec::new();
        let mut d = domain.clone();
        d.status = DomainStatus::Frozen;
        variants.push(d);
        let mut d = domain.clone();
        d.operator = None;
        variants.push(d);
        let mut d = domain.clone();
        d.operator_bond += 1;
        variants.push(d);
        let mut d = domain.clone();
        d.validator_set_hash = [4u8; 32];
        variants.push(d);
        let mut d = domain.clone();
        d.min_confirmations += 1;
        variants.push(d);
        let mut d = domain.clone();
        d.last_committed_height = 5;
        variants.push(d);
        let mut d = domain.clone();
        d.pow_parameters = Some(PoWDomainParameters {
            min_difficulty_bits: 1,
            max_difficulty_bits: 2,
            min_cumulative_work: 3,
            max_headers: 4,
        });
        variants.push(d);
        let mut d = domain.clone();
        d.zk_program_allowlist.push([5u8; 32]);
        variants.push(d);
        let mut d = domain.clone();
        d.plugin_code_hash = Some([6u8; 32]);
        variants.push(d);
        let mut d = domain;
        d.genesis_state_root = [7u8; 32];
        variants.push(d);
        for (i, changed) in variants.into_iter().enumerate() {
            assert_ne!(
                hash_with(&base_tx, register(changed)),
                base,
                "domain field {i} is not signed"
            );
        }

        let commitment = DomainCommitment {
            domain_id: 9,
            domain_height: 1,
            domain_block_hash: [7u8; 32],
            parent_domain_block_hash: [0u8; 32],
            state_root: [8u8; 32],
            tx_root: [9u8; 32],
            event_root: [10u8; 32],
            finality_proof_hash: [11u8; 32],
            consensus_kind: ConsensusKind::PoA,
            validator_set_hash: [0u8; 32],
            timestamp_ms: 1,
            sequence: 1,
            producer: None,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        };
        let proof = FinalityProof::PoA {
            authorities: vec![test_addr_from_byte(2u8)],
            signatures: vec![],
        };
        let submit = |c: DomainCommitment, p: FinalityProof| {
            TransactionType::Settlement(SettlementTx::SubmitCommitment(Box::new(
                VerifiedDomainCommitment {
                    commitment: c,
                    proof: p,
                },
            )))
        };
        let base_tx = signed_variant(submit(commitment.clone(), proof.clone()));
        let base = base_tx.signing_hash();
        let mut c = commitment.clone();
        c.state_updates.insert(test_addr_from_byte(3u8), 4);
        assert_ne!(hash_with(&base_tx, submit(c, proof)), base);
        let swapped = FinalityProof::PoA {
            authorities: vec![test_addr_from_byte(4u8)],
            signatures: vec![],
        };
        assert_ne!(hash_with(&base_tx, submit(commitment, swapped)), base);

        let template = SovereignDomainTemplate::new(
            9,
            SovereignDomainClass::Consortium,
            ConsensusKind::PoA,
            test_addr_from_byte(1u8),
            false,
            ComplianceEvidence {
                policy_hash: [1u8; 32],
                authority_set_hash: [2u8; 32],
                jurisdiction_hash: [3u8; 32],
                audit_commitment: [4u8; 32],
            },
            DomainLifecycleState::Draft,
        );
        let tmpl = |t: SovereignDomainTemplate| {
            TransactionType::Settlement(SettlementTx::RegisterSovereignTemplate(Box::new(t)))
        };
        let base_tx = signed_variant(tmpl(template.clone()));
        let base = base_tx.signing_hash();
        let mut t = template.clone();
        t.requires_kyc = true;
        assert_ne!(hash_with(&base_tx, tmpl(t)), base);
        let mut t = template.clone();
        t.compliance.audit_commitment = [9u8; 32];
        assert_ne!(hash_with(&base_tx, tmpl(t)), base);
        let mut t = template;
        t.lifecycle = DomainLifecycleState::Active;
        assert_ne!(hash_with(&base_tx, tmpl(t)), base);

        let program = |allow: bool| {
            TransactionType::Settlement(SettlementTx::SetZkProgram {
                domain_id: 9,
                program: [5u8; 32],
                allow,
            })
        };
        assert_ne!(hash_of(program(true)), hash_of(program(false)));
        let base_tx = signed_variant(program(true));
        assert_ne!(
            hash_with(&base_tx, program(false)),
            base_tx.signing_hash(),
            "the allow flag is not signed"
        );
    }

    /// the source quantum class of a relayed message is under the
    /// relay transaction's signature, so a relaying node cannot rewrite what
    /// the receiver reads.
    #[test]
    fn relayed_message_preimage_covers_the_source_quantum_class() {
        use crate::crypto::facts::QuantumClass;
        let message = crate::cross_domain::message::CrossDomainMessage::new(
            crate::cross_domain::message::CrossDomainMessageParams {
                source_domain: 1,
                target_domain: 2,
                source_height: 10,
                event_index: 0,
                nonce: 1,
                sender: test_addr_from_byte(3u8),
                recipient: test_addr_from_byte(4u8),
                payload_hash: [5u8; 32],
                kind: crate::cross_domain::message::MessageKind::BridgeLock,
                expiry_height: 100,
            },
        );
        let base = signed_variant(TransactionType::RelayCrossDomainMessage(message.clone()));
        let hash_with_class = |class: Option<QuantumClass>| {
            let mut tx = base.clone();
            tx.tx_type = TransactionType::RelayCrossDomainMessage(
                message.clone().with_source_quantum_class(class),
            );
            tx.signing_hash()
        };
        let hashes = [
            hash_with_class(None),
            hash_with_class(Some(QuantumClass::Classical)),
            hash_with_class(Some(QuantumClass::Hash)),
        ];
        let distinct: std::collections::BTreeSet<&[u8; 32]> = hashes.iter().collect();
        assert_eq!(distinct.len(), hashes.len(), "a class shares a preimage");

        // The class alone, with the id left stale: the preimage still moves.
        let mut stale = message;
        stale.source_quantum_class = Some(QuantumClass::Hash);
        let mut tx = base.clone();
        tx.tx_type = TransactionType::RelayCrossDomainMessage(stale);
        assert_ne!(tx.signing_hash(), hashes[0]);
    }

    /// every field a bridge transaction carries reaches the signing
    /// preimage: a relaying node that rewrites one breaks the signature.
    #[test]
    fn bridge_preimage_covers_every_field_it_claims() {
        use crate::cross_domain::bridge_tx::{
            BridgeTx, BurnRequest, LockRequest, ProvenBridgeEvent,
        };
        use crate::cross_domain::{AssetId, DomainEvent, DomainEventKind, MerkleProof};

        // One sender for every payload, so only the payload can move the hash.
        let base = signed_variant(TransactionType::Bridge(BridgeTx::RegisterAsset {
            asset_id: AssetId([0u8; 32]),
            domain: 0,
        }));
        let hash_of = |tx: BridgeTx| {
            let mut signed = base.clone();
            signed.tx_type = TransactionType::Bridge(tx);
            signed.signing_hash()
        };
        let distinct = |hashes: Vec<[u8; 32]>| {
            let set: std::collections::BTreeSet<&[u8; 32]> = hashes.iter().collect();
            assert_eq!(
                set.len(),
                hashes.len(),
                "two bridge payloads share a preimage"
            );
        };

        let lock = LockRequest {
            source_domain: 1,
            target_domain: 2,
            source_height: 10,
            event_index: 0,
            asset_id: AssetId([4u8; 32]),
            recipient: test_addr_from_byte(2u8),
            amount: 500,
            expiry_height: 900,
        };
        let mut locks = vec![lock.clone()];
        let mut l = lock.clone();
        l.source_domain = 3;
        locks.push(l);
        let mut l = lock.clone();
        l.target_domain = 4;
        locks.push(l);
        let mut l = lock.clone();
        l.source_height += 1;
        locks.push(l);
        let mut l = lock.clone();
        l.event_index += 1;
        locks.push(l);
        let mut l = lock.clone();
        l.asset_id = AssetId([5u8; 32]);
        locks.push(l);
        let mut l = lock.clone();
        l.recipient = test_addr_from_byte(3u8);
        locks.push(l);
        let mut l = lock.clone();
        l.amount += 1;
        locks.push(l);
        let mut l = lock;
        l.expiry_height += 1;
        locks.push(l);
        distinct(
            locks
                .into_iter()
                .map(|l| hash_of(BridgeTx::Lock(l)))
                .collect(),
        );

        let burn = BurnRequest {
            message_id: [6u8; 32],
            domain: 2,
            domain_height: 11,
            event_index: 1,
            expiry_height: 950,
            recipient_eth: [7u8; 20],
        };
        let mut burns = vec![burn.clone()];
        let mut b = burn.clone();
        b.message_id = [8u8; 32];
        burns.push(b);
        let mut b = burn.clone();
        b.domain = 5;
        burns.push(b);
        let mut b = burn.clone();
        b.domain_height += 1;
        burns.push(b);
        let mut b = burn.clone();
        b.event_index += 1;
        burns.push(b);
        let mut b = burn.clone();
        b.expiry_height += 1;
        burns.push(b);
        let mut b = burn;
        b.recipient_eth = [9u8; 20];
        burns.push(b);
        distinct(
            burns
                .into_iter()
                .map(|b| hash_of(BridgeTx::BurnWithEvent(b)))
                .collect(),
        );

        let proof = MerkleProof {
            leaf: [1u8; 32],
            index: 0,
            siblings: vec![[2u8; 32]],
        };
        let event = DomainEvent {
            domain_id: 1,
            domain_height: 10,
            event_index: 0,
            kind: DomainEventKind::BridgeLocked,
            emitter: test_addr_from_byte(1u8),
            payload_hash: [3u8; 32],
            message: None,
        };
        let proven = ProvenBridgeEvent {
            domain: 1,
            height: 10,
            sequence: 0,
            expected_block_hash: [4u8; 32],
            event,
            proof: proof.clone(),
        };
        let mut provens = vec![proven.clone()];
        let mut p = proven.clone();
        p.domain = 2;
        provens.push(p);
        let mut p = proven.clone();
        p.height += 1;
        provens.push(p);
        let mut p = proven.clone();
        p.sequence += 1;
        provens.push(p);
        let mut p = proven.clone();
        p.expected_block_hash = [5u8; 32];
        provens.push(p);
        let mut p = proven.clone();
        p.event.payload_hash = [6u8; 32];
        provens.push(p);
        let mut p = proven.clone();
        p.proof.leaf = [7u8; 32];
        provens.push(p);
        let mut p = proven.clone();
        p.proof.index = 1;
        provens.push(p);
        let mut p = proven.clone();
        p.proof.siblings.push([8u8; 32]);
        provens.push(p);
        let mut hashes: Vec<[u8; 32]> = provens
            .iter()
            .cloned()
            .map(|p| hash_of(BridgeTx::Mint(Box::new(p))))
            .collect();
        hashes.push(hash_of(BridgeTx::Unlock(Box::new(proven))));
        distinct(hashes);

        distinct(vec![
            hash_of(BridgeTx::RegisterAsset {
                asset_id: AssetId([1u8; 32]),
                domain: 1,
            }),
            hash_of(BridgeTx::RegisterAsset {
                asset_id: AssetId([2u8; 32]),
                domain: 1,
            }),
            hash_of(BridgeTx::RegisterAsset {
                asset_id: AssetId([1u8; 32]),
                domain: 2,
            }),
            hash_of(BridgeTx::RelayProof {
                message_id: [1u8; 32],
                source_domain: 1,
                proof: proof.clone(),
            }),
            hash_of(BridgeTx::RelayProof {
                message_id: [2u8; 32],
                source_domain: 1,
                proof: proof.clone(),
            }),
            hash_of(BridgeTx::RelayProof {
                message_id: [1u8; 32],
                source_domain: 2,
                proof: proof.clone(),
            }),
            hash_of(BridgeTx::RelayProof {
                message_id: [1u8; 32],
                source_domain: 1,
                proof: MerkleProof {
                    leaf: [9u8; 32],
                    ..proof
                },
            }),
            hash_of(BridgeTx::PostProverBond {
                domain: 1,
                bond_atoms: 5,
            }),
            hash_of(BridgeTx::PostProverBond {
                domain: 2,
                bond_atoms: 5,
            }),
            hash_of(BridgeTx::PostProverBond {
                domain: 1,
                bond_atoms: 6,
            }),
            hash_of(BridgeTx::PinProver {
                domain: 1,
                prover_ed25519_pubkey: [5u8; 32],
            }),
            hash_of(BridgeTx::PinProver {
                domain: 1,
                prover_ed25519_pubkey: [6u8; 32],
            }),
            hash_of(BridgeTx::PinProver {
                domain: 2,
                prover_ed25519_pubkey: [5u8; 32],
            }),
            hash_of(BridgeTx::UnbondProver { domain: 1 }),
            hash_of(BridgeTx::UnbondProver { domain: 2 }),
            hash_of(BridgeTx::WithdrawProverBond { domain: 1 }),
            hash_of(BridgeTx::WithdrawProverBond { domain: 2 }),
        ]);

        let report = |domain_height: u64, root_a: u8, sig_a: u8, root_b: u8, sig_b: u8| {
            hash_of(BridgeTx::ReportDoubleRoot {
                domain: 1,
                domain_height,
                state_root_a: [root_a; 32],
                ed25519_sig_a: vec![sig_a; 64],
                state_root_b: [root_b; 32],
                ed25519_sig_b: vec![sig_b; 64],
            })
        };
        distinct(vec![
            report(7, 1, 2, 3, 4),
            report(8, 1, 2, 3, 4),
            report(7, 9, 2, 3, 4),
            report(7, 1, 9, 3, 4),
            report(7, 1, 2, 9, 4),
            report(7, 1, 2, 3, 9),
            hash_of(BridgeTx::ReportDoubleRoot {
                domain: 2,
                domain_height: 7,
                state_root_a: [1; 32],
                ed25519_sig_a: vec![2; 64],
                state_root_b: [3; 32],
                ed25519_sig_b: vec![4; 64],
            }),
        ]);
    }

    /// Every field an identity transaction carries must reach the signing
    /// preimage: flip one at a time, the hash must change. The
    /// `wire-fields-are-signed` gate proves the encoder MENTIONS each field;
    /// this proves the mention actually appends bytes. The issue/revoke pair
    /// pins the operation tag: one struct, two meanings, and only the tag
    /// distinguishes them.
    #[test]
    fn identity_preimage_covers_every_field_it_claims() {
        use crate::registry::{
            CredentialCommitment, FieldCommitment, GuardianApproval, IdentityRecord, IdentityTx,
            MethodKind, VerificationMethod,
        };
        let base_record = IdentityRecord {
            subject: test_addr_from_byte(1u8),
            methods: vec![VerificationMethod {
                key_id: [7u8; 32],
                kind: MethodKind::AccountPolicy,
                revoked_at: None,
            }],
            credential_root: None,
            credential_roots: Default::default(),
            guardians: vec![],
            recovery_threshold: 0,
            issued_credentials: 0,
            recovery_nonce: 0,
        };
        let base_credential = CredentialCommitment {
            issuer: test_addr_from_byte(2u8),
            subject: test_addr_from_byte(1u8),
            schema: "kyc".to_string(),
            fields: vec![FieldCommitment {
                name: "age".to_string(),
                commitment: [3u8; 32],
            }],
            issued_at: 10,
            expires_at: Some(20),
        };
        let base_approval = GuardianApproval {
            account: test_addr_from_byte(6u8),
            public_key: vec![4u8; 8],
            signature: vec![5u8; 9],
        };
        let hash_of = |tx_type: TransactionType| -> String {
            let mut tx = Transaction::new_with_fee(
                test_addr_from_byte(1u8),
                test_addr_from_byte(7u8),
                0,
                1,
                0,
                vec![],
            );
            tx.tx_type = tx_type;
            tx.calculate_hash()
        };
        let register =
            |record: IdentityRecord| TransactionType::Identity(IdentityTx::Register { record });
        let issue = |credential: CredentialCommitment| {
            TransactionType::Identity(IdentityTx::Issue {
                credential,
                consent: None,
            })
        };

        let base_register = hash_of(register(base_record.clone()));
        let mut r = base_record.clone();
        r.subject = test_addr_from_byte(9u8);
        assert_ne!(base_register, hash_of(register(r)), "subject");
        let mut r = base_record.clone();
        r.methods[0].key_id = [8u8; 32];
        assert_ne!(base_register, hash_of(register(r)), "method key_id");
        let mut r = base_record.clone();
        r.methods[0].revoked_at = Some(5);
        assert_ne!(base_register, hash_of(register(r)), "method revoked_at");
        let mut r = base_record.clone();
        r.methods.push(VerificationMethod {
            key_id: [9u8; 32],
            kind: MethodKind::AccountPolicy,
            revoked_at: None,
        });
        assert_ne!(base_register, hash_of(register(r)), "methods count");
        let mut r = base_record.clone();
        r.credential_root = Some([6u8; 32]);
        assert_ne!(base_register, hash_of(register(r)), "credential_root");
        // The live root set decides `is_credential_valid`, so a relay that
        // added or dropped one would be changing an authorization outcome
        // behind a signature that still verifies. Both the presence of a root
        // and the identity of each root must move the preimage.
        let mut r = base_record.clone();
        r.credential_roots.insert([6u8; 32]);
        let with_one = hash_of(register(r.clone()));
        assert_ne!(base_register, with_one, "credential_roots");
        let mut r2 = r;
        r2.credential_roots.insert([7u8; 32]);
        assert_ne!(with_one, hash_of(register(r2)), "each credential root");
        let mut r = base_record.clone();
        r.guardians = vec![test_addr_from_byte(4u8)];
        assert_ne!(base_register, hash_of(register(r)), "guardians");
        let mut r = base_record.clone();
        r.recovery_threshold = 1;
        assert_ne!(base_register, hash_of(register(r)), "recovery_threshold");
        // `issued_credentials` is the per-subject ceiling the credential door
        // reads, and `recovery_nonce` is what stops an applied guardian quorum
        // from being replayed into the same epoch. A record carries both on the
        // wire, so a relay that lowered the counter or rewound the nonce would
        // otherwise be editing an authorization outcome behind a signature that
        // still verifies.
        let mut r = base_record.clone();
        r.issued_credentials = 7;
        assert_ne!(
            base_register,
            hash_of(register(r)),
            "issued_credentials must be in the signed preimage"
        );
        let mut r = base_record;
        r.recovery_nonce = 3;
        assert_ne!(
            base_register,
            hash_of(register(r)),
            "recovery_nonce must be in the signed preimage"
        );

        let base_issue = hash_of(issue(base_credential.clone()));
        let mut c = base_credential.clone();
        c.issuer = test_addr_from_byte(8u8);
        assert_ne!(base_issue, hash_of(issue(c)), "issuer");
        let mut c = base_credential.clone();
        c.subject = test_addr_from_byte(9u8);
        assert_ne!(base_issue, hash_of(issue(c)), "credential subject");
        let mut c = base_credential.clone();
        c.schema = "kyc2".to_string();
        assert_ne!(base_issue, hash_of(issue(c)), "schema");
        let mut c = base_credential.clone();
        c.fields[0].name = "older".to_string();
        assert_ne!(base_issue, hash_of(issue(c)), "field name");
        let mut c = base_credential.clone();
        c.fields[0].commitment = [4u8; 32];
        assert_ne!(base_issue, hash_of(issue(c)), "field commitment");
        let mut c = base_credential.clone();
        c.issued_at = 11;
        assert_ne!(base_issue, hash_of(issue(c)), "issued_at");
        let mut c = base_credential.clone();
        c.expires_at = None;
        assert_ne!(base_issue, hash_of(issue(c)), "expires_at");

        // Issue and Revoke carry the same struct; only the operation tag
        // separates them. If the tag were dropped from the preimage, a
        // signed revocation would verify as an issuance.
        assert_ne!(
            base_issue,
            hash_of(TransactionType::Identity(IdentityTx::Revoke {
                credential: base_credential
            })),
            "issue vs revoke is only the operation tag"
        );

        // The vault door's same-shape pair: AddMember and ExtractMember
        // carry identical id tuples with opposite meanings, and a missing
        // tag here would let a signed "put it in" be replayed as a
        // "take it out".
        use crate::socialfi::VaultTx;
        let add = hash_of(TransactionType::Vault(VaultTx::AddMember {
            folder: 1,
            member: 2,
        }));
        let extract = hash_of(TransactionType::Vault(VaultTx::ExtractMember {
            folder: 1,
            member: 2,
        }));
        let close = hash_of(TransactionType::Vault(VaultTx::CloseFolder { folder: 1 }));
        assert_ne!(add, extract, "add vs extract is only the operation tag");
        assert_ne!(add, close, "folder-only ops must not alias membership ops");
        // Field coverage: every id, in every position.
        let add_moved = hash_of(TransactionType::Vault(VaultTx::AddMember {
            folder: 1,
            member: 3,
        }));
        assert_ne!(add, add_moved, "member must reach the preimage");
        let move_ = hash_of(TransactionType::Vault(VaultTx::MoveMember {
            from: 1,
            to: 2,
            member: 3,
        }));
        let move_other_target = hash_of(TransactionType::Vault(VaultTx::MoveMember {
            from: 1,
            to: 9,
            member: 3,
        }));
        assert_ne!(move_, move_other_target, "move destination must reach it");
        let move_other_source = hash_of(TransactionType::Vault(VaultTx::MoveMember {
            from: 8,
            to: 2,
            member: 3,
        }));
        assert_ne!(move_, move_other_source, "move source must reach it");

        let recover = |subject: Address, new_key: [u8; 32], approvals: Vec<GuardianApproval>| {
            TransactionType::Identity(IdentityTx::Recover {
                subject,
                new_key,
                approvals,
            })
        };
        let base_recover = hash_of(recover(
            test_addr_from_byte(1u8),
            [9u8; 32],
            vec![base_approval.clone()],
        ));
        assert_ne!(
            base_recover,
            hash_of(recover(
                test_addr_from_byte(8u8),
                [9u8; 32],
                vec![base_approval.clone()]
            )),
            "recover subject"
        );
        assert_ne!(
            base_recover,
            hash_of(recover(
                test_addr_from_byte(1u8),
                [10u8; 32],
                vec![base_approval.clone()]
            )),
            "new_key"
        );
        let mut other_account = base_approval.clone();
        other_account.account = test_addr_from_byte(7u8);
        assert_ne!(
            base_recover,
            hash_of(recover(
                test_addr_from_byte(1u8),
                [9u8; 32],
                vec![other_account]
            )),
            "approval account"
        );
        let mut other_key = base_approval.clone();
        other_key.public_key = vec![4u8; 9];
        assert_ne!(
            base_recover,
            hash_of(recover(
                test_addr_from_byte(1u8),
                [9u8; 32],
                vec![other_key]
            )),
            "approval public_key"
        );
        let mut other_sig = base_approval.clone();
        other_sig.signature = vec![6u8; 9];
        assert_ne!(
            base_recover,
            hash_of(recover(
                test_addr_from_byte(1u8),
                [9u8; 32],
                vec![other_sig]
            )),
            "approval signature"
        );
        assert_ne!(
            base_recover,
            hash_of(recover(test_addr_from_byte(1u8), [9u8; 32], vec![])),
            "approval count zero"
        );
        assert_ne!(
            base_recover,
            hash_of(recover(
                test_addr_from_byte(1u8),
                [9u8; 32],
                vec![base_approval.clone(), base_approval]
            )),
            "approval count two"
        );
    }

    #[test]
    fn nft_boost_payload_tampering_invalidates_signature() {
        let mut tx = signed_variant(TransactionType::NftBoost {
            nft_id: 7,
            amount: 100,
        });
        let original_hash = tx.hash.clone();
        tx.tx_type = TransactionType::NftBoost {
            nft_id: 7,
            amount: 999_999,
        };
        assert_ne!(tx.calculate_hash(), original_hash);
        assert!(!tx.verify());
    }

    #[test]
    fn nft_tag_payload_tampering_invalidates_signature() {
        let mut tx = signed_variant(TransactionType::NftTag {
            nft_id: 7,
            tag: "safe".into(),
        });
        tx.tx_type = TransactionType::NftTag {
            nft_id: 7,
            tag: "tampered".into(),
        };
        assert!(!tx.verify());
    }

    #[test]
    fn state_update_payload_tampering_invalidates_signature() {
        let mut tx = signed_variant(TransactionType::StateUpdate {
            domain_id: 7,
            domain_height: 42,
            state_updates: vec![
                (test_addr_from_byte(3u8), 10),
                (test_addr_from_byte(9u8), 11),
            ],
        });
        let original_hash = tx.hash.clone();
        if let TransactionType::StateUpdate { state_updates, .. } = &mut tx.tx_type {
            state_updates[0].1 = 999;
        } else {
            unreachable!("variant must stay StateUpdate");
        }
        assert_ne!(tx.calculate_hash(), original_hash);
        assert!(!tx.verify());
    }

    #[test]
    fn ai_fee_reclaim_payload_tampering_invalidates_signature() {
        let mut tx = signed_variant(TransactionType::AiFeeReclaim(
            crate::ai::types::AiRequestId([1u8; 32]),
        ));
        tx.tx_type = TransactionType::AiFeeReclaim(crate::ai::types::AiRequestId([2u8; 32]));
        assert!(!tx.verify());
    }

    #[test]
    fn consensus_key_payload_is_canonically_signed() {
        let registration = ConsensusKeyRegistration {
            scheme_id: crate::chain::finality::BLS_SCHEME_RFC9380_V1.to_string(),
            bls_public_key: vec![2; 96],
            pop_signature: vec![3; 48],
            lane_key: vec![4; 64],
            hcle_commitment: [5; 32],
            hcle_length: 4096,
        };
        let mut tx = signed_variant(TransactionType::RegisterConsensusKeys(registration));
        let TransactionType::RegisterConsensusKeys(keys) = &mut tx.tx_type else {
            unreachable!();
        };
        keys.hcle_commitment[0] ^= 1;
        assert!(!tx.verify());
    }

    /// A model registration names its weights and its architecture, and the
    /// signature has to cover both.
    ///
    /// `execution_weights_digest` is what separates two models that share a
    /// layer shape: the guest program for a fixed-point MLP depends on the
    /// architecture alone, so `execution_program_hash` cannot tell them apart,
    /// and `verify_execution_proof_structural_with_model` refuses a proof
    /// whose digest is not the registered one. Previously the preimage
    /// skipped it while the protobuf carried it, so a relaying node could
    /// point a signed registration at a different weight set and the
    /// signature still verified.
    #[test]
    fn model_weights_digest_tampering_invalidates_signature() {
        let spec = crate::ai::types::AiModelSpec {
            model_id: crate::ai::types::AiModelId([9u8; 32]),
            model_hash: [8u8; 32],
            owner: test_addr_from_byte(3u8),
            min_verifier_count: 1,
            agreement_threshold: 1,
            max_input_ref_bytes: 64,
            max_output_ref_bytes: 64,
            request_deadline_blocks: 10,
            result_deadline_blocks: 10,
            version: 1,
            active: true,
            require_execution_proof: true,
            execution_program_hash: Some([7u8; 32]),
            execution_class: 1,
            execution_weights_digest: Some([1u8; 32]),
            execution_dims: Some(vec![4, 1]),
            modalities: crate::ai_inference::perception::ModalitySet::text_only(),
        };
        let mut tx = signed_variant(TransactionType::AiModelRegister(spec.clone()));
        let TransactionType::AiModelRegister(registered) = &mut tx.tx_type else {
            unreachable!();
        };
        registered.execution_weights_digest = Some([2u8; 32]);
        assert!(
            !tx.verify(),
            "a rewritten weights digest names a different weight set under the \
             same signature"
        );

        // And the architecture, for the same reason: `guest_program_for_model`
        // rebuilds the instruction words a proof is checked against from the
        // dims alone.
        let mut tx = signed_variant(TransactionType::AiModelRegister(spec));
        let TransactionType::AiModelRegister(registered) = &mut tx.tx_type else {
            unreachable!();
        };
        registered.execution_dims = Some(vec![8, 1]);
        assert!(
            !tx.verify(),
            "a rewritten dims list changes which program the chain verifies \
             a proof against"
        );
    }

    /// The effort tier is inside the request id and now inside the envelope.
    ///
    /// `calculate_id` hashes the tier, so rewriting it already breaks
    /// `verify_id` inside `submit_request`. That is the second door. The
    /// signature is the first one a node checks, and a preimage that omits a
    /// field the wire carries is a field a relaying node may edit before
    /// anything looks at the id.
    #[test]
    fn inference_request_effort_tampering_invalidates_signature() {
        let mut req = crate::ai::types::AiInferenceRequest {
            request_id: crate::ai::types::AiRequestId([0u8; 32]),
            requester: test_addr_from_byte(4u8),
            model_id: crate::ai::types::AiModelId([5u8; 32]),
            input_commitment: [6u8; 32],
            input_ref: crate::ai::types::BoundedBytes::empty(),
            max_fee: 100,
            callback: None,
            submitted_at_block: 1,
            deadline_block: 100,
            effort: crate::ai_inference::effort::EffortTier::DEEPEST,
            perception: None,
        };
        req.request_id = req.calculate_id();
        assert!(req.verify_id(), "the fixture must start honest");

        let mut tx = signed_variant(TransactionType::AiInferenceRequest(req));
        let TransactionType::AiInferenceRequest(submitted) = &mut tx.tx_type else {
            unreachable!();
        };
        submitted.effort = crate::ai_inference::effort::EffortTier::FASTEST;
        assert!(
            !tx.verify(),
            "an operator that can rewrite 10.0x to 0.5x in flight does the \
             cheap work and claims the deep fee"
        );
    }

    /// An execution proof carries the two values the verifier checks it
    /// against, so both belong in the preimage.
    #[test]
    fn execution_proof_claims_are_signed() {
        let public_inputs = crate::ai::types::AiExecutionPublicInputs {
            chain_id: 1,
            program_hash: [7u8; 32],
            initial_state_root: [2u8; 32],
            final_state_root: [3u8; 32],
            sender: 0,
            nonce: 0,
            block_height: 0,
            memory_words: 1 << 29,
            gas_limit: 1_000,
            gas_used: 500,
            exit_code: 0,
            trace_len: 16,
            event_digest: [0u8; 32],
            state_writes_digest: [0u8; 32],
        };
        let proof = crate::ai::types::AiExecutionProof {
            model_id: crate::ai::types::AiModelId([5u8; 32]),
            input_commitment: [6u8; 32],
            output_commitment: [4u8; 32],
            program_hash: [7u8; 32],
            proof_bytes: vec![1, 2, 3],
            steps: 16,
            gas_used: 500,
            weights_digest: Some([1u8; 32]),
            public_inputs: Some(public_inputs),
            model_weights: None,
        };

        let mut tx = signed_variant(TransactionType::AiAttachExecutionProof {
            request_id: crate::ai::types::AiRequestId([0u8; 32]),
            proof: proof.clone(),
        });
        let TransactionType::AiAttachExecutionProof {
            proof: attached, ..
        } = &mut tx.tx_type
        else {
            unreachable!();
        };
        attached.weights_digest = Some([9u8; 32]);
        assert!(
            !tx.verify(),
            "the digest is what the model is compared against; rewriting it \
             aims the proof at a different registration"
        );

        let proof_with_writes = proof.clone();
        let mut tx = signed_variant(TransactionType::AiAttachExecutionProof {
            request_id: crate::ai::types::AiRequestId([0u8; 32]),
            proof,
        });
        let TransactionType::AiAttachExecutionProof {
            proof: attached, ..
        } = &mut tx.tx_type
        else {
            unreachable!();
        };
        if let Some(pi) = attached.public_inputs.as_mut() {
            pi.initial_state_root = [9u8; 32];
        }
        assert!(
            !tx.verify(),
            "the public inputs are the claim the STARK is checked against"
        );

        let mut tx = signed_variant(TransactionType::AiAttachExecutionProof {
            request_id: crate::ai::types::AiRequestId([0u8; 32]),
            proof: proof_with_writes,
        });
        let TransactionType::AiAttachExecutionProof {
            proof: attached, ..
        } = &mut tx.tx_type
        else {
            unreachable!();
        };
        if let Some(pi) = attached.public_inputs.as_mut() {
            pi.state_writes_digest = [9u8; 32];
        }
        assert!(
            !tx.verify(),
            "the write-set digest is part of the claim; it is signed like the rest"
        );
    }

    /// The weights a proof carries and the memory size of its statement are
    /// signed: a relay that swaps either changes the claim the signature covers.
    #[test]
    fn execution_proof_weights_and_memory_size_are_signed() {
        let public_inputs = crate::ai::types::AiExecutionPublicInputs {
            chain_id: 1,
            program_hash: [7u8; 32],
            initial_state_root: [2u8; 32],
            final_state_root: [3u8; 32],
            sender: 0,
            nonce: 0,
            block_height: 0,
            memory_words: 1 << 29,
            gas_limit: 1_000,
            gas_used: 500,
            exit_code: 0,
            trace_len: 16,
            event_digest: [0u8; 32],
            state_writes_digest: [0u8; 32],
        };
        let proof = crate::ai::types::AiExecutionProof {
            model_id: crate::ai::types::AiModelId([5u8; 32]),
            input_commitment: [6u8; 32],
            output_commitment: [4u8; 32],
            program_hash: [7u8; 32],
            proof_bytes: vec![1, 2, 3],
            steps: 16,
            gas_used: 500,
            weights_digest: Some([1u8; 32]),
            public_inputs: Some(public_inputs),
            model_weights: Some(crate::ai::types::AiExecutionWeights {
                weights: vec![3, -4],
                biases: vec![5],
            }),
        };
        let attach = |p: crate::ai::types::AiExecutionProof| {
            signed_variant(TransactionType::AiAttachExecutionProof {
                request_id: crate::ai::types::AiRequestId([0u8; 32]),
                proof: p,
            })
        };
        assert!(
            attach(proof.clone()).verify(),
            "the fixture must start honest"
        );

        let mut tx = attach(proof.clone());
        let TransactionType::AiAttachExecutionProof {
            proof: attached, ..
        } = &mut tx.tx_type
        else {
            unreachable!();
        };
        if let Some(w) = attached.model_weights.as_mut() {
            w.weights[1] = 4;
        }
        assert!(!tx.verify(), "swapped weights must break the signature");

        let mut tx = attach(proof.clone());
        let TransactionType::AiAttachExecutionProof {
            proof: attached, ..
        } = &mut tx.tx_type
        else {
            unreachable!();
        };
        attached.model_weights = None;
        assert!(!tx.verify(), "dropped weights must break the signature");

        let mut tx = attach(proof);
        let TransactionType::AiAttachExecutionProof {
            proof: attached, ..
        } = &mut tx.tx_type
        else {
            unreachable!();
        };
        if let Some(pi) = attached.public_inputs.as_mut() {
            pi.memory_words = 1 << 20;
        }
        assert!(
            !tx.verify(),
            "a rewritten memory size must break the signature"
        );
    }

    /// The absent case has to be distinguishable from the present one.
    ///
    /// `put_option_fixed32` writes a tag byte before the value, so `None` and
    /// `Some` cannot collide. A preimage that skipped the tag would let a
    /// registration with no digest and one with a digest of all-zeroes hash
    /// alike.
    #[test]
    fn an_absent_optional_field_is_not_the_same_preimage_as_a_present_one() {
        let base = crate::ai::types::AiModelSpec {
            model_id: crate::ai::types::AiModelId([9u8; 32]),
            model_hash: [8u8; 32],
            owner: test_addr_from_byte(3u8),
            min_verifier_count: 1,
            agreement_threshold: 1,
            max_input_ref_bytes: 64,
            max_output_ref_bytes: 64,
            request_deadline_blocks: 10,
            result_deadline_blocks: 10,
            version: 1,
            active: true,
            require_execution_proof: false,
            execution_program_hash: None,
            execution_class: 0,
            execution_weights_digest: None,
            execution_dims: None,
            modalities: crate::ai_inference::perception::ModalitySet::text_only(),
        };
        let mut absent = Vec::new();
        encode_model_spec(&base, &mut absent);

        let mut zeroed = base.clone();
        zeroed.execution_weights_digest = Some([0u8; 32]);
        let mut present = Vec::new();
        encode_model_spec(&zeroed, &mut present);
        assert_ne!(
            absent, present,
            "no digest and an all-zero digest must not share a preimage"
        );

        let mut empty_dims = base;
        empty_dims.execution_dims = Some(Vec::new());
        let mut empty = Vec::new();
        encode_model_spec(&empty_dims, &mut empty);
        assert_ne!(
            absent, empty,
            "no dims and an empty dims list must not share a preimage"
        );
    }

    #[test]
    fn fee_field_tampering_invalidates_signature() {
        let mut tx = signed_variant(TransactionType::Transfer);
        tx.max_fee = tx.max_fee.saturating_add(1);
        assert!(!tx.verify(), "max_fee is execution-relevant and signed");

        let mut tx = signed_variant(TransactionType::Transfer);
        tx.priority_fee = 1;
        assert!(
            !tx.verify(),
            "priority_fee is execution-relevant and signed"
        );
    }

    #[test]
    fn legacy_v5_and_v6_wallet_profiles_are_rejected() {
        let from = test_addr_from_byte(8);
        let to = test_addr_from_byte(9);
        let mut v5 = Transaction::new_with_fee(from, to, 5, 1, 0, vec![]);
        v5.signature_version = SIGNATURE_VERSION_V5;
        v5.signer_public_key = vec![0xA5; crate::crypto::primitives::ML_DSA_87_PUBLIC_KEY_LEN];
        v5.signature = Some(vec![
            0x5A;
            crate::crypto::primitives::ML_DSA_87_SIGNATURE_LEN
        ]);
        v5.hash = v5.calculate_hash();
        assert!(!v5.verify(), "raw ML-DSA-87 V5 is outside AuthPolicy");

        let mut v6 = Transaction::new_with_fee(from, to, 5, 1, 0, vec![]);
        v6.signature_version = SIGNATURE_VERSION_V6;
        v6.signature = None;
        v6.authorization = Some(MultisigAuthorizationV6 {
            scheme_id: ML_DSA_87_SCHEME_ID.to_string(),
            owners: vec![vec![
                0xA5;
                crate::crypto::primitives::ML_DSA_87_PUBLIC_KEY_LEN
            ]],
            threshold: 1,
            signatures: vec![(
                vec![0xA5; crate::crypto::primitives::ML_DSA_87_PUBLIC_KEY_LEN],
                vec![0x5A; crate::crypto::primitives::ML_DSA_87_SIGNATURE_LEN],
            )],
        });
        v6.hash = v6.calculate_hash();
        assert!(
            !v6.verify(),
            "standalone ML-DSA-87 multisig is outside AuthPolicy"
        );

        assert!(
            Transaction::genesis().verify(),
            "canonical genesis remains valid"
        );
    }

    /// An `AdapterSpec` is written twice: persisted with bincode, which
    /// names a variant by its declaration index, and hashed into the signed
    /// registration by `encode_adapter_spec`, which writes a tag byte by
    /// hand. The two must be one number. If they drifted, a spec read back
    /// from storage would verify as a different consensus family from the
    /// one whose signature was checked, and neither side would report it.
    /// Index `i` carries tag `i`, with no gap and no repeat.
    #[test]
    fn adapter_spec_wire_tag_is_its_bincode_index() {
        use crate::cross_domain::external::intake::variant_table;

        let specs = variant_table::every_variant_unpinned();
        assert_eq!(specs.len(), variant_table::VARIANT_NAMES.len());
        let mut tags = Vec::new();
        for spec in &specs {
            let name = variant_table::variant_name(spec);
            let mut out = Vec::new();
            encode_adapter_spec(spec, &mut out);
            let tag = *out.first().expect("the tag is written first");
            let stored = bincode::serialize(spec).expect("a spec serializes");
            let index = u32::from_le_bytes([stored[0], stored[1], stored[2], stored[3]]);
            assert_eq!(
                u32::from(tag),
                index,
                "{name}: bincode index {index} signs wire tag {tag}"
            );
            assert!(!tags.contains(&tag), "{name}: wire tag {tag} is used twice");
            tags.push(tag);
        }
        let expected: Vec<u8> = (0..u8::try_from(specs.len()).expect("fits")).collect();
        assert_eq!(
            tags, expected,
            "the wire tags drifted from declaration order"
        );
    }

    /// Every inline-pinned family's pin is inside the Register transaction's
    /// signing preimage, not only inside `encode_adapter_spec`'s own output.
    /// Dropping the pin or changing one scalar of it changes both the
    /// Register payload bytes and the signed hash under a fixed signer.
    #[test]
    fn every_pinned_family_pin_reaches_the_signed_register_payload() {
        use crate::cross_domain::external::intake::variant_table;
        use crate::cross_domain::external::{
            AdapterId, AdapterSpec, ExternalDomainTx, IntakeState, RawConsensusEvidence,
            RegistrationRequest, VerificationPolicy, VersionPolicy,
        };

        fn variant_body(value: &mut serde_json::Value) -> &mut serde_json::Value {
            value
                .as_object_mut()
                .expect("externally tagged")
                .values_mut()
                .next()
                .expect("one variant")
        }
        fn flip_first_scalar(value: &mut serde_json::Value) -> bool {
            match value {
                serde_json::Value::Number(n) => {
                    *value = serde_json::Value::Number(serde_json::Number::from(
                        n.as_u64().unwrap_or(0) ^ 1,
                    ));
                    true
                }
                serde_json::Value::String(s) => {
                    *value = serde_json::Value::String(format!("{s}x"));
                    true
                }
                serde_json::Value::Bool(b) => {
                    *value = serde_json::Value::Bool(!*b);
                    true
                }
                serde_json::Value::Array(items) => items.iter_mut().any(flip_first_scalar),
                serde_json::Value::Object(map) => map.values_mut().any(flip_first_scalar),
                serde_json::Value::Null => false,
            }
        }

        let specs = variant_table::inline_pinned_family_specs();
        assert!(!specs.is_empty());
        for spec in specs {
            let name = variant_table::variant_name(&spec);
            let base = serde_json::to_value(&spec).expect("spec serializes");
            let with_pin = |edit: &dyn Fn(&mut serde_json::Value)| -> AdapterSpec {
                let mut value = base.clone();
                let pin = variant_body(&mut value)
                    .get_mut("pinned")
                    .expect("inline families carry their pin as `pinned`");
                edit(pin);
                serde_json::from_value(value).expect("spec deserializes")
            };
            let unpinned = with_pin(&|pin| *pin = serde_json::Value::Null);
            let mutated = with_pin(&|pin| {
                assert!(flip_first_scalar(pin), "every pin carries a scalar");
            });
            assert_ne!(mutated, spec, "{name}: the mutation changed nothing");

            let request = |s: AdapterSpec| {
                let golden = RawConsensusEvidence {
                    adapter: AdapterId::from_name("chain-pin-v1"),
                    evidence_version: 1,
                    network: s.network().to_string(),
                    payload: vec![1, 2, 3],
                    declared_height: 0,
                    declared_root: [9u8; 32],
                    submitter: test_addr_from_byte(1u8),
                };
                let economics = IntakeState::conservative_economics(1_000_000);
                RegistrationRequest {
                    versions: VersionPolicy::single(golden.adapter, golden.evidence_version, 0),
                    spec: s,
                    policy: VerificationPolicy::strict(0),
                    economics,
                    bond_atoms: economics.required_bond_atoms(),
                    poster: test_addr_from_byte(1u8),
                    golden,
                }
            };
            let payload = |s: AdapterSpec| {
                let mut out = Vec::new();
                encode_external_domain_tx(
                    &ExternalDomainTx::Register(Box::new(request(s))),
                    &mut out,
                );
                out
            };
            // A fixed signer: a fresh key per call would change `from` in the
            // preimage and make every hash comparison pass vacuously.
            let sign = |s: AdapterSpec| {
                let keypair = KeyPair::from_seed(&[0x5A; 32]).expect("fixed seed keypair");
                let from = Address::from(keypair.public_key_bytes());
                let mut tx =
                    Transaction::new_with_fee(from, test_addr_from_byte(7u8), 0, 1, 0, vec![]);
                tx.tx_type = TransactionType::ExternalDomain(ExternalDomainTx::Register(Box::new(
                    request(s),
                )));
                tx.sign(&keypair);
                assert!(tx.verify());
                tx.signing_hash()
            };

            let pinned_bytes = payload(spec.clone());
            assert_ne!(
                pinned_bytes,
                payload(unpinned.clone()),
                "{name}: the pin bytes are not in the Register payload"
            );
            assert_ne!(
                pinned_bytes,
                payload(mutated.clone()),
                "{name}: a changed pin leaves the Register payload unchanged"
            );
            let pinned_hash = sign(spec.clone());
            assert_ne!(
                pinned_hash,
                sign(unpinned),
                "{name}: an unpinned spec signs like a pinned one"
            );
            assert_ne!(
                pinned_hash,
                sign(mutated),
                "{name}: a changed pin signs like the original"
            );
        }
    }

    /// Every field of a pinned Solana epoch is consensus state, so each one
    /// must reach the Register payload: a relay that could rewrite one field
    /// without breaking the signature could swap the stake table a domain is
    /// verified against.
    #[test]
    fn solana_registration_payload_covers_every_pin_field() {
        use crate::cross_domain::external::solana_tower_bft::{PinnedSolEpoch, SolanaValidator};
        use crate::cross_domain::external::{
            AdapterId, AdapterSpec, ExternalDomainTx, IntakeState, RawConsensusEvidence,
            RegistrationRequest, VerificationPolicy, VersionPolicy,
        };
        let pin = PinnedSolEpoch {
            genesis_hash_hex: "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp".into(),
            epoch: 700,
            first_slot: 100,
            last_slot: 200,
            has_bonded_slash_escrow: true,
            validators: vec![SolanaValidator {
                vote_account: [0x11; 32],
                stake_lamports: 5_000,
                ed25519_pubkey: [0x12; 32],
                pq_pubkey: Vec::new(),
            }],
        };
        let payload = |pinned: PinnedSolEpoch| {
            let golden = RawConsensusEvidence {
                adapter: AdapterId::from_name("sol"),
                evidence_version: 2,
                network: "solana-mainnet".to_string(),
                payload: vec![1, 2, 3],
                declared_height: 100,
                declared_root: [9u8; 32],
                submitter: test_addr_from_byte(1u8),
            };
            let economics = IntakeState::conservative_economics(1_000_000);
            let request = RegistrationRequest {
                spec: AdapterSpec::SolanaTowerBft {
                    network: "solana-mainnet".to_string(),
                    pinned: Some(pinned),
                },
                policy: VerificationPolicy::strict(1_000),
                economics,
                versions: VersionPolicy::single(golden.adapter, golden.evidence_version, 0),
                bond_atoms: economics.required_bond_atoms(),
                poster: test_addr_from_byte(1u8),
                golden,
            };
            let mut out = Vec::new();
            encode_external_domain_tx(&ExternalDomainTx::Register(Box::new(request)), &mut out);
            out
        };
        let base = payload(pin.clone());
        assert_eq!(base, payload(pin.clone()), "the payload is deterministic");

        let mut genesis = pin.clone();
        genesis.genesis_hash_hex.push('x');
        let mut epoch = pin.clone();
        epoch.epoch += 1;
        let mut first_slot = pin.clone();
        first_slot.first_slot += 1;
        let mut last_slot = pin.clone();
        last_slot.last_slot += 1;
        let mut escrow = pin.clone();
        escrow.has_bonded_slash_escrow = false;
        let mut vote_account = pin.clone();
        vote_account.validators[0].vote_account = [0x14; 32];
        let mut stake = pin.clone();
        stake.validators[0].stake_lamports += 1;
        let mut ed25519 = pin.clone();
        ed25519.validators[0].ed25519_pubkey = [0x15; 32];
        let mut dropped = pin;
        dropped.validators.clear();

        for (field, variant) in [
            ("genesis_hash_hex", genesis),
            ("epoch", epoch),
            ("first_slot", first_slot),
            ("last_slot", last_slot),
            ("has_bonded_slash_escrow", escrow),
            ("validator vote account", vote_account),
            ("validator stake", stake),
            ("validator ed25519 key", ed25519),
            ("validator set", dropped),
        ] {
            assert_ne!(
                payload(variant),
                base,
                "{field} is not in the Register payload: a relay could rewrite it"
            );
        }
    }
}

#[cfg(test)]
mod relayer_result_leaf_tests {
    use super::*;
    use crate::cross_domain::message::{CrossDomainMessage, CrossDomainMessageParams, MessageKind};

    fn result_with(kind: MessageKind, correlation: Option<[u8; 32]>) -> RelayerExternalResult {
        let params = CrossDomainMessageParams {
            source_domain: 1,
            target_domain: 2,
            source_height: 10,
            event_index: 0,
            nonce: 7,
            sender: Address::from([1u8; 32]),
            recipient: Address::from([2u8; 32]),
            payload_hash: [3u8; 32],
            kind,
            expiry_height: 100,
        };
        let message = match correlation {
            Some(c) => CrossDomainMessage::new_correlated(params, c),
            None => CrossDomainMessage::new(params),
        };
        RelayerExternalResult {
            chain: ExternalChain::Solana,
            tx_hash: "0xabc".into(),
            success: true,
            message: Some(message),
            receipt_proof: vec![1],
            external_state_root: [9u8; 32],
        }
    }

    /// A valid anchored result cannot be reused under another
    /// message kind, correlation id, or domain pair.
    #[test]
    fn leaf_binds_message_kind_correlation_and_domains() {
        let lock = result_with(MessageKind::BridgeLock, None);
        let burn = result_with(MessageKind::BridgeBurn, None);
        assert_ne!(lock.result_leaf(), burn.result_leaf());

        let uncorrelated = result_with(MessageKind::BridgeBurn, None);
        let correlated = result_with(MessageKind::BridgeBurn, Some([5u8; 32]));
        assert_ne!(uncorrelated.result_leaf(), correlated.result_leaf());

        let mut other_domain = result_with(MessageKind::BridgeBurn, None);
        if let Some(ref mut m) = other_domain.message {
            m.target_domain = 3;
        }
        assert_ne!(uncorrelated.result_leaf(), other_domain.result_leaf());

        let same = result_with(MessageKind::BridgeBurn, None);
        assert_eq!(uncorrelated.result_leaf(), same.result_leaf());
    }
}

#[cfg(test)]
mod v10_tests {
    use super::*;
    use crate::account_abstraction::auth_policy::AuthPolicyRegistry;
    use crate::crypto::auth_policy::{DeviceRow, PolicySigner};
    use crate::crypto::key_derivation::RootSecret;
    use crate::crypto::scheme::{SchemeId, SchemeStatus, SchemeStatusRegistry, TransitionSource};

    fn signer(row: DeviceRow) -> PolicySigner {
        RootSecret::derive(&[7u8; 32], "")
            .unwrap()
            .policy_device(0, 0, 0, &[0xD0; 32], row, 0)
            .unwrap()
    }

    fn transfer(signer: &PolicySigner, chain_id: u64, nonce: u64) -> Transaction {
        Transaction::new_with_chain_id(
            Address::from(signer.address()),
            test_addr_from_byte(9),
            5,
            1,
            nonce,
            vec![],
            chain_id,
            TransactionType::Transfer,
        )
    }

    fn signed(chain_id: u64, row: DeviceRow) -> Transaction {
        let mut s = signer(row);
        let mut tx = transfer(&s, chain_id, 0);
        tx.sign_v10(&mut s, 0, true, &[3u8; 32]).unwrap();
        tx
    }

    #[test]
    fn a_v10_opening_verifies_and_its_id_ignores_the_witness() {
        let tx = signed(DEFAULT_CHAIN_ID, DeviceRow::TestFast);
        assert_eq!(tx.signature_version, SIGNATURE_VERSION_V10);
        assert!(tx.verify());
        let id = tx.hash.clone();
        let (body, witness) = tx.clone().split_witness();
        assert_eq!(body.calculate_hash(), id);
        assert!(!body.verify(), "a body without its witness must not verify");
        let mut rejoined = body;
        rejoined.attach_witness(witness.clone());
        assert_eq!(rejoined, tx);
        assert!(rejoined.verify());
        let txid = tx.signing_hash();
        assert_ne!(witness.hash(&txid), witness.hash(&[0u8; 32]));
    }

    #[test]
    fn a_v10_opening_refuses_a_tampered_body_signature_or_key() {
        let tx = signed(DEFAULT_CHAIN_ID, DeviceRow::TestFast);
        let mut body = tx.clone();
        body.amount += 1;
        body.hash = body.calculate_hash();
        assert!(!body.verify());
        // One byte in each leg: classical, lattice, the device signature.
        for at in [1usize, 100, 0] {
            let mut sig = tx.clone();
            if let Some(s) = &mut sig.signature {
                let index = if at == 0 { s.len() - 1 } else { at };
                s[index] ^= 1;
            }
            assert!(!sig.verify(), "a flipped signature byte at {at}");
        }
        let mut other = tx.clone();
        other.from = test_addr_from_byte(1);
        other.hash = other.calculate_hash();
        assert!(!other.verify());
        let mut key = tx;
        key.signer_public_key[40] ^= 1;
        assert!(!key.verify());
    }

    #[test]
    fn a_v10_witness_is_checked_against_the_policy_in_state() {
        let mut s = signer(DeviceRow::TestFast);
        let schemes = SchemeStatusRegistry::genesis();
        let mut policies = AuthPolicyRegistry::default();
        let mut first = transfer(&s, DEFAULT_CHAIN_ID, 0);
        first.sign_v10(&mut s, 0, true, &[0; 32]).unwrap();
        first
            .authorize_policy(&mut policies, &schemes, 1, false)
            .unwrap();
        // The second transaction carries no keys at all.
        let mut second = transfer(&s, DEFAULT_CHAIN_ID, 1);
        second.sign_v10(&mut s, 1, false, &[0; 32]).unwrap();
        assert!(second.signer_public_key.is_empty());
        assert!(second.verify(), "its shape stands on its own");
        assert!(second.check_policy(&policies, &schemes, 2, false).is_ok());
        // A forged witness of the right shape is refused by the state.
        let mut forged = second.clone();
        if let Some(w) = &mut forged.signature {
            w[10] ^= 1;
        }
        assert!(forged.verify(), "the shape check cannot see the keys");
        assert!(forged.check_policy(&policies, &schemes, 2, false).is_err());
        second
            .authorize_policy(&mut policies, &schemes, 2, false)
            .unwrap();
        // The leaf is spent: the same transaction does not authorize twice.
        assert!(second.check_policy(&policies, &schemes, 3, false).is_err());
    }

    #[test]
    fn a_v10_opening_is_refused_when_ml_dsa_is_disabled() {
        let tx = signed(DEFAULT_CHAIN_ID, DeviceRow::TestFast);
        let mut registry = SchemeStatusRegistry::genesis();
        assert!(tx.verify_in(&registry));
        for to in [SchemeStatus::Deprecated, SchemeStatus::Disabled] {
            registry
                .transition_scheme(SchemeId::ML_DSA_87, to, TransitionSource::CanaryAlarm)
                .unwrap();
        }
        // The lattice leg is dead: a witness that still carries it is a
        // reject (the dead-leg rule).
        assert!(!tx.verify_in(&registry));
    }

    #[test]
    fn only_the_policy_form_stands_on_mainnet() {
        let mainnet = crate::core::chain_config::Network::Mainnet
            .chain_id()
            .value();
        assert!(signed(mainnet, DeviceRow::D3W8).verify());
        assert!(
            !signed(mainnet, DeviceRow::TestFast).verify(),
            "the test device row never signs on a public network"
        );
        let kp = KeyPair::generate().unwrap();
        let mut v4 = Transaction::new_with_chain_id(
            Address::from(kp.public_key_bytes()),
            test_addr_from_byte(9),
            1,
            1,
            0,
            vec![],
            mainnet,
            TransactionType::Transfer,
        );
        v4.sign(&kp);
        assert!(
            !v4.verify(),
            "an Ed25519 only transaction cannot stand on mainnet"
        );
        v4.chain_id = DEFAULT_CHAIN_ID;
        v4.sign(&kp);
        assert!(v4.verify(), "it stays valid on devnet");
    }

    #[test]
    fn a_v10_transaction_cannot_carry_a_multisig_authorization_or_a_short_key() {
        let tx = signed(DEFAULT_CHAIN_ID, DeviceRow::TestFast);
        let mut with_auth = tx.clone();
        with_auth.authorization = Some(MultisigAuthorizationV6 {
            scheme_id: ML_DSA_87_SCHEME_ID.to_string(),
            owners: vec![],
            threshold: 1,
            signatures: vec![],
        });
        assert!(!with_auth.verify());
        let mut short = tx;
        short.signer_public_key.truncate(2592);
        assert!(!short.verify());
    }
}

#[cfg(test)]
mod signing_bytes_tests {
    use super::*;

    #[test]
    fn objective_fault_proof_preimage_covers_dag_and_tendermint_fields() {
        use crate::cross_domain::external::dag_bft::{
            DagBftSig, DagCausalParent, DagEquivocationProof, DagVoterVertex,
        };
        use crate::cross_domain::external::tendermint::{
            TendermintCommitEvidence, TendermintLightParams, TendermintMisbehaviour,
            TendermintSignature, TendermintValidator, TrustedTendermintState,
        };
        use crate::cross_domain::external::{DomainKey, ExternalDomainTx, ObjectiveFaultProof};

        let domain = DomainKey([0x44; 32]);
        let base_tx = Transaction::new_with_chain_id(
            Address::from([1u8; 32]),
            Address::from([2u8; 32]),
            0,
            1,
            0,
            Vec::new(),
            DEFAULT_CHAIN_ID,
            TransactionType::Transfer,
        );
        let hash_of = |proof: ObjectiveFaultProof| {
            let mut tx = base_tx.clone();
            tx.tx_type = TransactionType::ExternalDomain(ExternalDomainTx::SubmitFaultProof {
                domain,
                proof,
            });
            tx.signing_hash()
        };

        let base_sig = DagBftSig {
            signer_pubkey: [1u8; 32],
            ed25519_sig: vec![2u8; 64],
            pq_sig: vec![3u8; 8],
        };
        let anchor_base = DagEquivocationProof::AnchorCertificate {
            round: 4,
            first_anchor_digest: [0xA1; 32],
            first_sigs: vec![base_sig.clone()],
            second_anchor_digest: [0xA2; 32],
            second_sigs: vec![base_sig],
        };
        let mut anchor_round = anchor_base.clone();
        if let DagEquivocationProof::AnchorCertificate { round, .. } = &mut anchor_round {
            *round = 6;
        }
        let mut anchor_pq = anchor_base.clone();
        if let DagEquivocationProof::AnchorCertificate { second_sigs, .. } = &mut anchor_pq {
            second_sigs[0].pq_sig.push(9);
        }

        let parent_base = DagCausalParent {
            round: 3,
            author: [0xB1; 32],
            payload_root: [0xB2; 32],
            digest: [0xB3; 32],
            author_ed25519_sig: vec![4u8; 64],
            author_pq_sig: vec![5u8; 8],
        };
        let mut parent_alt = parent_base.clone();
        parent_alt.payload_root[0] ^= 1;

        let voter_base = DagVoterVertex {
            round: 5,
            author: [0xC1; 32],
            parent_digests: vec![[0xC2; 32]],
            digest: [0xC3; 32],
            ed25519_sig: vec![6u8; 64],
            pq_sig: vec![7u8; 8],
        };
        let mut voter_alt = voter_base.clone();
        voter_alt.parent_digests.push([0xC4; 32]);

        let tm_val = TendermintValidator {
            address: [0x11; 20],
            public_key: [0x22; 32],
            voting_power: 100,
        };
        let tm_header = TendermintCommitEvidence {
            chain_id: "cosmoshub-4".to_string(),
            height: 50,
            round: 0,
            block_hash: [0x31; 32],
            parts_total: 1,
            parts_hash: [0x32; 32],
            version_block: 11,
            last_block_hash: [0x33; 32],
            last_parts_total: 1,
            last_parts_hash: [0x34; 32],
            last_commit_hash: [0x35; 32],
            data_hash: [0x36; 32],
            validators_hash: [0x37; 32],
            next_validators_hash: [0x38; 32],
            consensus_hash: [0x39; 32],
            app_hash: [0x3A; 32],
            last_results_hash: [0x3B; 32],
            evidence_hash: [0x3C; 32],
            proposer_address: [0x3D; 20],
            commit_time: 1_700_000_000,
            commit_time_nanos: 42,
            validators: vec![tm_val],
            signatures: vec![TendermintSignature {
                address: [0x11; 20],
                timestamp_seconds: 1_700_000_000,
                timestamp_nanos: 42,
                signature: vec![8u8; 64],
            }],
        };
        let tm_trusted = TrustedTendermintState {
            chain_id: "cosmoshub-4".to_string(),
            height: 49,
            time_secs: 1_699_999_990,
            trusting_period_secs: 1_209_600,
            validators: vec![tm_val],
            next_validators_hash: [0x37; 32],
        };
        let tm_params = TendermintLightParams {
            trusting_period_secs: 1_209_600,
            unbonding_period_secs: 1_814_400,
            max_clock_drift_secs: 10,
            max_height_drift: 10_000,
        };
        let mut tm_header_2 = tm_header.clone();
        tm_header_2.block_hash[0] ^= 0xFF;

        let mut tm_params_alt = tm_params;
        tm_params_alt.max_height_drift += 1;

        let hashes = [
            hash_of(ObjectiveFaultProof::DagEquivocation(Box::new(anchor_base))),
            hash_of(ObjectiveFaultProof::DagEquivocation(Box::new(anchor_round))),
            hash_of(ObjectiveFaultProof::DagEquivocation(Box::new(anchor_pq))),
            hash_of(ObjectiveFaultProof::DagEquivocation(Box::new(
                DagEquivocationProof::CausalParent {
                    first: parent_base.clone(),
                    second: parent_base,
                },
            ))),
            hash_of(ObjectiveFaultProof::DagEquivocation(Box::new(
                DagEquivocationProof::CausalParent {
                    first: parent_alt.clone(),
                    second: parent_alt,
                },
            ))),
            hash_of(ObjectiveFaultProof::DagEquivocation(Box::new(
                DagEquivocationProof::VoterVertex {
                    first: voter_base.clone(),
                    second: voter_base,
                },
            ))),
            hash_of(ObjectiveFaultProof::DagEquivocation(Box::new(
                DagEquivocationProof::VoterVertex {
                    first: voter_alt.clone(),
                    second: voter_alt,
                },
            ))),
            hash_of(ObjectiveFaultProof::TendermintMisbehaviour {
                trusted: Box::new(tm_trusted.clone()),
                params: tm_params,
                evidence: Box::new(TendermintMisbehaviour {
                    header_1: tm_header.clone(),
                    header_2: None,
                }),
            }),
            hash_of(ObjectiveFaultProof::TendermintMisbehaviour {
                trusted: Box::new(tm_trusted.clone()),
                params: tm_params,
                evidence: Box::new(TendermintMisbehaviour {
                    header_1: tm_header.clone(),
                    header_2: Some(tm_header_2),
                }),
            }),
            hash_of(ObjectiveFaultProof::TendermintMisbehaviour {
                trusted: Box::new(tm_trusted),
                params: tm_params_alt,
                evidence: Box::new(TendermintMisbehaviour {
                    header_1: tm_header,
                    header_2: None,
                }),
            }),
        ];
        let unique: std::collections::BTreeSet<[u8; 32]> = hashes.into_iter().collect();
        assert_eq!(
            unique.len(),
            hashes.len(),
            "every DagEquivocation and TendermintMisbehaviour field must move signing_hash"
        );
    }

    /// Every byte of a committee fault that decodes to another proof signs as
    /// another transaction.
    #[test]
    fn a_committee_fault_is_signed_to_the_last_byte() {
        use crate::cross_domain::external::aptos_jolteon_bft::tests::two_votes;
        use crate::cross_domain::external::da_sampling::tests::{split_square, two_roots};
        use crate::cross_domain::external::ObjectiveFaultProof;

        for proof in [
            ObjectiveFaultProof::DataAvailabilityFault(Box::new(two_roots(&[0, 2], &[1, 2]))),
            ObjectiveFaultProof::DataAvailabilityFault(Box::new(split_square(&[0, 1, 2]))),
            ObjectiveFaultProof::JolteonEquivocation(Box::new(two_votes(4, 1, 2))),
        ] {
            let signed = |proof: &ObjectiveFaultProof| {
                let mut out = Vec::new();
                encode_objective_fault_proof(proof, &mut out);
                out
            };
            let bytes = bincode::serialize(&proof).expect("a proof encodes");
            let mut read = 0;
            for at in 4..bytes.len() {
                let mut changed = bytes.clone();
                changed[at] ^= 1;
                let Ok(other) = crate::network::bounded_bincode::decode_bounded_bincode::<
                    ObjectiveFaultProof,
                >(&changed, 1 << 20) else {
                    continue;
                };
                read += 1;
                assert_ne!(signed(&other), signed(&proof), "byte {at} is not signed");
            }
            assert!(read > bytes.len() / 2, "only {read} changed bytes decoded");
        }
    }

    #[test]
    fn appended_adapter_specs_have_distinct_append_only_signing_bytes() {
        use crate::cross_domain::external::AdapterSpec;
        let cases: [(u8, AdapterSpec); 11] = [
            (
                10,
                AdapterSpec::SolanaTowerBft {
                    network: "solana".into(),
                    pinned: None,
                },
            ),
            (
                11,
                AdapterSpec::PoSpaceVdf {
                    network: "chia".into(),
                    pinned: None,
                },
            ),
            (
                12,
                AdapterSpec::AptosJolteonBft {
                    network: "aptos".into(),
                    pinned: None,
                },
            ),
            (
                13,
                AdapterSpec::NearDoomslugBft {
                    network: "near".into(),
                    pinned: None,
                },
            ),
            (
                14,
                AdapterSpec::ChainKeyNiDkg {
                    network: "ic".into(),
                    pinned: None,
                },
            ),
            (
                15,
                AdapterSpec::BabylonEots {
                    network: "babylon".into(),
                    pinned: None,
                },
            ),
            (
                16,
                AdapterSpec::NipopowSuperblock {
                    network: "nipopow".into(),
                    genesis: None,
                },
            ),
            (
                17,
                AdapterSpec::Ghostdag {
                    network: "kaspa".into(),
                    anchor: None,
                },
            ),
            (
                18,
                AdapterSpec::HoneyBadgerBft {
                    network: "hbbft".into(),
                    committee: None,
                },
            ),
            (
                19,
                AdapterSpec::HeterogeneousMultiProver {
                    network: "rollup".into(),
                    pinned: None,
                },
            ),
            (
                20,
                AdapterSpec::StarkValidityRollup {
                    network: "starknet".into(),
                    pinned: None,
                },
            ),
        ];
        let mut encoded = Vec::with_capacity(cases.len());
        for (tag, spec) in cases {
            let mut first = Vec::new();
            let mut second = Vec::new();
            encode_adapter_spec(&spec, &mut first);
            encode_adapter_spec(&spec, &mut second);
            assert_eq!(first, second, "signing bytes must be deterministic");
            assert_eq!(first.first().copied(), Some(tag), "tags are append-only");
            encoded.push(first);
        }
        let unique: std::collections::BTreeSet<Vec<u8>> = encoded.into_iter().collect();
        assert_eq!(
            unique.len(),
            11,
            "every appended family must have distinct canonical signing bytes"
        );
    }
}
