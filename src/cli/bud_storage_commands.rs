//! B.U.D. CLI command builders and handlers (`bud storage *`, `bud validator *`,
//! `bud alias show`, `bud faucet request`, and network base-fee default resolution;
//! Section 6.22, Section 7.3).
//! exposed for CLI binary subcommands, wallet SDK scripts, and integration tests.

use serde::{Deserialize, Serialize};

use crate::bud::content_gateway::{BudContentGateway, ContentGatewayError};
use crate::bud::content_id::ContentKey;
use crate::bud::content_ref::{ContentRef, ContentRefError};
use crate::bud::delete::GrantShredAuth;
use crate::bud::grants::{
    build_grant, compute_grant_tag, Capsule, GrantBudError, GrantPolicy, GrantRow, GrantTerms,
};
use crate::bud::limits::Profile;
use crate::bud::params::BudParams;
use crate::bud::pipeline::{
    committed_symbols, prepare_public_upload_two_path, view_public_optical, PipelineError,
    PreparedUpload,
};
use crate::bud::placement::{Class, PlacementError};
use crate::bud::qr::OpticalSecond;
use crate::bud::registry::{BudRegistry, NftId, ObjectKey, RegistryError};
use crate::bud::tx::BudTx;
use crate::bud::upload::{FinishedUploadSession, UploadError, UploadSessionManager};
use crate::bud::view::{NetworkSymbolSource, PaidViewReceipt, ViewBudError};
use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;

/// Domain tag deriving deterministic cross-environment account aliases (`bud alias show`).
pub const DOMAIN_CLI_ALIAS: &[u8] = b"BDLM_BUD_CLI_ALIAS_V1";

/// Legacy B.U.D. CLI `PoW` test domain; NOT the testnet faucet's wire algorithm.
/// The testnet service uses SHA-256 over `budlum-faucet-v1`, chain ID,
/// challenge, recipient and nonce (see `src/bin/budlum-faucet.rs`).
pub const DOMAIN_CLI_FAUCET_POW: &[u8] = b"BDLM_BUD_CLI_FAUCET_POW_V1";

/// Minimum Full-class validator stake in base BUD atoms (`10_000 BUD`, `1 BUD = 10^6`).
pub const FULL_VALIDATOR_MIN_STAKE_ATOMS: u64 = 10_000_000_000;

/// Minimum Mobile-class validator stake in base BUD atoms (`100 BUD`, `1 BUD = 10^6`).
pub const MOBILE_VALIDATOR_MIN_STAKE_ATOMS: u64 = 100_000_000;

/// Minimum Mobile custody quota (`1 GiB`).
pub const MOBILE_MIN_CUSTODY_QUOTA_BYTES: u64 = 1 << 30;

/// Errors returned by B.U.D. CLI command handlers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliBudError {
    /// `--signing-chain-id` was missing or zero.
    MissingSigningChainId,
    /// Network `base_fee` was zero or unavailable.
    UnavailableNetworkBaseFee,
    /// Streaming upload session error.
    Upload(UploadError),
    /// Optical two-path pipeline error.
    Pipeline(PipelineError),
    /// Placement error during optical upload preparation.
    Placement(PlacementError),
    /// Content gateway error.
    Gateway(ContentGatewayError),
    /// Network view reconstruction error.
    View(ViewBudError),
    /// Invalid `ContentRef`.
    InvalidContentRef(ContentRefError),
    /// On-chain B.U.D. registry error.
    Registry(RegistryError),
    /// Grant row or capsule error.
    Grant(GrantBudError),
    /// Invalid validator registration parameters.
    InvalidValidatorRegistration(&'static str),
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
            Self::Upload(e) => write!(f, "cli upload error: {e:?}"),
            Self::Pipeline(e) => write!(f, "cli pipeline error: {e:?}"),
            Self::Placement(e) => write!(f, "cli placement error: {e:?}"),
            Self::Gateway(e) => write!(f, "cli gateway error: {e:?}"),
            Self::View(e) => write!(f, "cli view error: {e:?}"),
            Self::InvalidContentRef(e) => write!(f, "cli ContentRef error: {e:?}"),
            Self::Registry(e) => write!(f, "cli registry error: {e:?}"),
            Self::Grant(e) => write!(f, "cli grant error: {e:?}"),
            Self::InvalidValidatorRegistration(msg) => {
                write!(f, "invalid validator command: {msg}")
            }
            Self::PowExhausted => f.write_str("faucet PoW search exhausted max_attempts"),
        }
    }
}

impl std::error::Error for CliBudError {}

/// Resolve the transaction fee for a CLI invocation.
/// exposed for `bud` CLI transaction builders.
///
/// Requires a non-zero `signing_chain_id`, uses `explicit_fee` when provided,
/// and otherwise reads `network_base_fee` from the connected node.
///
/// # Errors
///
/// Returns [`CliBudError`] if `signing_chain_id == 0` or the fee is zero.
pub fn resolve_cli_fee_default(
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

/// Parameters controlling a streaming `bud storage upload` CLI session.
#[derive(Debug, Clone, Copy)]
pub struct CliUploadParams {
    pub uploader: [u8; 32],
    pub signing_chain_id: u64,
    pub chunk_size: usize,
    pub profile: Profile,
    pub lifetime_epochs: u64,
    pub now_secs: u64,
}

/// Stream-upload content via `UploadSessionManager` (`bud storage upload`) and
/// construct the ready-to-sign [`BudTx::RegisterObject`] transaction.
/// exposed for `bud storage upload` CLI command.
///
/// # Errors
///
/// Returns [`CliBudError`] if `signing_chain_id == 0` or the upload session fails.
pub fn cli_storage_upload(
    sessions: &mut UploadSessionManager,
    bud: &BudRegistry,
    params: &CliUploadParams,
    payload: &[u8],
) -> Result<FinishedUploadSession, CliBudError> {
    if params.signing_chain_id == 0 {
        return Err(CliBudError::MissingSigningChainId);
    }
    let step = params.chunk_size.max(1);
    let sid = sessions
        .open_session(
            (params.uploader, [0u8; 16]),
            payload.len() as u64,
            0,
            params.lifetime_epochs,
            false,
            params.now_secs,
        )
        .map_err(CliBudError::Upload)?;

    for chunk in payload.chunks(step) {
        sessions
            .append_chunk(sid, chunk, params.now_secs)
            .map_err(CliBudError::Upload)?;
    }

    sessions
        .finish_session(sid, &params.profile, bud, params.now_secs)
        .map_err(CliBudError::Upload)
}

/// Retrieve and verify content via `BudContentGateway` / `bud::view` (`bud storage view`).
/// exposed for `bud storage view` CLI command.
///
/// # Errors
///
/// Returns [`CliBudError`] if view authorization or symbol recovery fails.
pub fn cli_storage_view<N: NetworkSymbolSource>(
    bud: &BudRegistry,
    network: &N,
    object_commitment: &ObjectKey,
    nft_id: Option<NftId>,
    content_key: Option<&ContentKey>,
    paid_receipt: Option<&PaidViewReceipt>,
) -> Result<Vec<u8>, CliBudError> {
    let (_, entry) = bud
        .resolve_live_object(object_commitment)
        .ok_or(CliBudError::Registry(RegistryError::UnknownObject))?;
    let cref = ContentRef::new(entry.record.content_id, *object_commitment, nft_id)
        .map_err(CliBudError::InvalidContentRef)?;

    if let Some(receipt) = paid_receipt {
        return BudContentGateway::serve_paid_public_fallback(bud, &cref, receipt, network)
            .map_err(CliBudError::Gateway);
    }

    let bundle = BudContentGateway::fetch_symbol_bundle(bud, &cref, network)
        .map_err(CliBudError::Gateway)?;
    BudContentGateway::decode_symbol_bundle(&bundle, content_key).map_err(CliBudError::View)
}

/// Prepare a public upload through optical two-path verification (Y10-Y12).
///
/// Builds the verified `ObjectRecord`, committing the repair space of the
/// chain's `bud_params`, and its unsigned `RegisterObject` transaction. The
/// holders are drawn by rule after registration. exposed for
/// `bud storage upload --optical` and `bud conformance`.
///
/// # Errors
///
/// Returns [`CliBudError`] if `signing_chain_id == 0`, the repair space does
/// not fit the protocol ceiling, or two-path optical verification fails.
pub fn cli_storage_upload_optical(
    params: &CliUploadParams,
    payload: &[u8],
    bud_params: &BudParams,
) -> Result<(PreparedUpload, [u8; 32], BudTx), CliBudError> {
    if params.signing_chain_id == 0 {
        return Err(CliBudError::MissingSigningChainId);
    }
    let symbols_per_segment =
        committed_symbols(&params.profile, bud_params).map_err(CliBudError::Pipeline)?;
    let (prepared, video_commitment) = prepare_public_upload_two_path(
        payload,
        &params.profile,
        &bud_params.limits,
        symbols_per_segment,
    )
    .map_err(CliBudError::Pipeline)?;
    let tx = BudTx::RegisterObject {
        record: prepared.record.clone(),
        lifetime_epochs: params.lifetime_epochs,
        gateway: None,
    };
    Ok((prepared, video_commitment, tx))
}

/// Reconstruct and verify a public object through the G5 optical view path
/// against the registered on-chain [`BudRegistry`] record.
/// exposed for `bud storage view --optical` and `bud conformance`.
///
/// # Errors
///
/// Returns [`CliBudError`] if the object is unknown or optical decoding/content
/// verification fails.
pub fn cli_storage_view_optical(
    bud: &BudRegistry,
    object_commitment: &ObjectKey,
    seconds: &[OpticalSecond],
) -> Result<Vec<u8>, CliBudError> {
    let entry = bud
        .object(object_commitment)
        .ok_or(CliBudError::Registry(RegistryError::UnknownObject))?;
    view_public_optical(&entry.record, seconds).map_err(CliBudError::Pipeline)
}

/// Build a `bud storage renew` transaction (`BudTx::RenewObject`).
/// exposed for `bud storage` lifecycle CLI commands.
#[must_use]
pub fn cli_storage_renew(object: ObjectKey, extra_epochs: u64) -> BudTx {
    BudTx::RenewObject {
        object,
        extra_epochs,
    }
}

/// Build a `bud storage burn` transaction (`BurnReference` or `SocialDelete`).
/// exposed for `bud storage burn` CLI command.
#[must_use]
pub fn cli_storage_burn(nft: NftId, grant_shreds: Vec<GrantShredAuth>) -> BudTx {
    if grant_shreds.is_empty() {
        BudTx::BurnReference { nft }
    } else {
        BudTx::SocialDelete { nft, grant_shreds }
    }
}

/// Parameters used to build a `bud storage grant` row and its capsule.
pub struct CliGrantRequest<'a> {
    pub nft_id: NftId,
    pub grant_nonce: [u8; 32],
    /// The secret whose reveal revokes the grant (`derive_grant_revoke_secret`).
    pub revoke_secret: [u8; 32],
    pub object: ObjectKey,
    pub content_key: &'a ContentKey,
    /// The grantee's X-Wing receive key, or the key a link secret opens
    /// (`link_receive_key`).
    pub receive_public: &'a [u8],
    pub policy: GrantPolicy,
}

/// Build an unlinkable `bud storage grant` (`BudTx::IssueViewGrant`): the
/// 112-byte row and the capsule bytes the transaction carries beside it.
/// exposed for `bud storage grant` CLI command.
///
/// # Errors
///
/// Returns [`CliBudError::Grant`] if X-Wing sealing or grant validation fails.
pub fn cli_storage_grant(
    req: CliGrantRequest<'_>,
    expires_at_epoch: u64,
    current_epoch: u64,
) -> Result<(GrantRow, BudTx), CliBudError> {
    let tag = compute_grant_tag(&req.nft_id, &req.grant_nonce);
    let capsule = Capsule::direct(req.receive_public, &tag, &req.object, req.content_key)
        .map_err(CliBudError::Grant)?;
    let terms = GrantTerms {
        revoke_secret: &req.revoke_secret,
        capsule: &capsule,
        policy: req.policy,
        expires_at_epoch,
    };
    let (row, capsule) = build_grant(&req.nft_id, &req.grant_nonce, &terms, current_epoch)
        .map_err(CliBudError::Grant)?;
    Ok((
        row,
        BudTx::IssueViewGrant {
            nft: req.nft_id,
            grant_nonce: req.grant_nonce,
            row,
            capsule,
        },
    ))
}

/// Build a `bud storage revoke` transaction (`BudTx::RevokeViewGrant`): it
/// reveals the secret the row's lock commits to.
/// exposed for `bud storage revoke` CLI command.
#[must_use]
pub const fn cli_storage_revoke(grant_tag: [u8; 32], revoke_secret: [u8; 32]) -> BudTx {
    BudTx::RevokeViewGrant {
        grant_tag,
        revoke_secret,
    }
}

/// Validated `bud validator register --class full|mobile` descriptor (Section 7.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorRegisterSpec {
    pub validator: Address,
    pub class: Class,
    pub stake_atoms: u64,
    pub custody_quota_bytes: u64,
    pub signing_chain_id: u64,
}

/// Validate `bud validator register --class full|mobile` arguments.
/// exposed for `bud validator register` CLI command.
///
/// # Errors
///
/// Returns [`CliBudError`] if stake floor, Mobile custody quota, or chain id fails.
pub fn cli_validator_register(
    validator: Address,
    class_flag: &str,
    stake_atoms: u64,
    custody_quota_bytes: u64,
    signing_chain_id: u64,
) -> Result<ValidatorRegisterSpec, CliBudError> {
    if signing_chain_id == 0 {
        return Err(CliBudError::MissingSigningChainId);
    }
    if validator == Address::zero() {
        return Err(CliBudError::InvalidValidatorRegistration(
            "validator address cannot be zero",
        ));
    }
    let class = match class_flag.trim().to_ascii_lowercase().as_str() {
        "full" => {
            if stake_atoms < FULL_VALIDATOR_MIN_STAKE_ATOMS {
                return Err(CliBudError::InvalidValidatorRegistration(
                    "Full validator requires >= 10_000 BUD stake",
                ));
            }
            Class::Full
        }
        "mobile" => {
            if stake_atoms < MOBILE_VALIDATOR_MIN_STAKE_ATOMS {
                return Err(CliBudError::InvalidValidatorRegistration(
                    "Mobile validator requires >= 100 BUD stake",
                ));
            }
            if custody_quota_bytes < MOBILE_MIN_CUSTODY_QUOTA_BYTES {
                return Err(CliBudError::InvalidValidatorRegistration(
                    "Mobile validator requires >= 1 GiB custody quota",
                ));
            }
            Class::Mobile
        }
        _ => {
            return Err(CliBudError::InvalidValidatorRegistration(
                "unknown --class flag; expected `full` or `mobile`",
            ))
        }
    };

    Ok(ValidatorRegisterSpec {
        validator,
        class,
        stake_atoms,
        custody_quota_bytes,
        signing_chain_id,
    })
}

/// Cross-environment alias projection (`bud alias show <address>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountAliases {
    pub native: Address,
    pub evm_address: [u8; 20],
    pub wasm_address: [u8; 32],
    pub svm_address: [u8; 32],
    pub move_address: [u8; 32],
}

/// Compute deterministic per-environment aliases for a native `Address`.
/// exposed for `bud alias show` CLI command.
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
    use crate::bud::limits::BudLimits;
    use crate::bud::tx::apply as apply_bud_tx;
    use crate::bud::view::MemorySymbolNetwork;

    const P: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 128,
        fps: 10,
        k_max: 16,
    };

    /// Draw the placement of `key`, registered at `epoch`, have its holders
    /// acknowledge, and push every holder its share and segment roots.
    fn place_and_push(
        bud: &mut BudRegistry,
        net: &mut MemorySymbolNetwork,
        key: &ObjectKey,
        epoch: u64,
        finished: &FinishedUploadSession,
    ) -> usize {
        bud.place_pending(epoch);
        bud.ack_all(key);
        net.store_segment_roots(*key, &finished.segment_roots);
        let view = bud.object_view(key).unwrap();
        let mut pushed = 0;
        for seg in 0..view.segments() {
            for live in view.live_shares(seg) {
                let start = live.share.first_esi as usize;
                let end = start + live.share.symbols as usize;
                net.store_holder_share(
                    live.share.validator,
                    *key,
                    seg,
                    finished.segments[seg as usize][start..end].to_vec(),
                );
                pushed += 1;
            }
        }
        pushed
    }

    #[test]
    fn cli_storage_upload_view_round_trip() {
        let mut sessions = UploadSessionManager::new(BudLimits::default());
        let mut bud = BudRegistry::with_full_custodians(4);

        let uploader = [0x42; 32];
        let payload = b"bud cli streaming upload and view round trip".repeat(8);
        let finished = cli_storage_upload(
            &mut sessions,
            &bud,
            &CliUploadParams {
                uploader,
                signing_chain_id: 45261,
                chunk_size: 199,
                profile: P,
                lifetime_epochs: 20,
                now_secs: 100,
            },
            &payload,
        )
        .unwrap();

        let key = finished.record.commitment;
        let nft_id = [0x88; 32];
        apply_bud_tx(&mut bud, uploader, finished.unsigned_tx.clone(), 1).unwrap();
        let mut net = MemorySymbolNetwork::default();
        place_and_push(&mut bud, &mut net, &key, 1, &finished);
        bud.bind_nft(nft_id, uploader, Some(uploader), &key)
            .unwrap();

        let viewed = cli_storage_view(&bud, &net, &key, Some(nft_id), None, None).unwrap();
        assert_eq!(viewed, payload);
    }

    #[test]
    fn cli_storage_optical_upload_and_view_round_trip() {
        let mut bud = BudRegistry::with_full_custodians(4);
        let uploader = [0x43; 32];
        let payload = b"bud cli g5 optical two-path upload and view round trip".to_vec();
        let params = CliUploadParams {
            uploader,
            signing_chain_id: 45261,
            chunk_size: 128,
            profile: P,
            lifetime_epochs: 20,
            now_secs: 100,
        };
        let (prepared, video_commitment, tx) =
            cli_storage_upload_optical(&params, &payload, bud.params()).unwrap();
        assert_ne!(video_commitment, [0u8; 32]);
        let key = prepared.record.commitment;
        apply_bud_tx(&mut bud, uploader, tx, 1).unwrap();
        bud.place_pending(1);

        let selected = bud_codec::select(&payload);
        let object =
            crate::bud::bof1::Object::public_coded(selected.codec, selected.payload, &payload)
                .unwrap();
        let seconds = crate::bud::qr::render_optical_seconds(&object, &P, 2).unwrap();
        let viewed = cli_storage_view_optical(&bud, &key, &seconds).unwrap();
        assert_eq!(viewed, payload);
    }

    #[test]
    fn cli_validator_register_mobile_class() {
        let addr = Address([0x19; 32]);
        assert!(cli_validator_register(addr, "mobile", 50_000_000, 1 << 30, 45261).is_err());
        assert!(cli_validator_register(addr, "mobile", 100_000_000, 512, 45261).is_err());

        let ok = cli_validator_register(addr, "mobile", 100_000_000, 2 << 30, 45261).unwrap();
        assert_eq!(ok.class, Class::Mobile);

        let full =
            cli_validator_register(addr, "full", FULL_VALIDATOR_MIN_STAKE_ATOMS, 0, 45261).unwrap();
        assert_eq!(full.class, Class::Full);
    }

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

    #[test]
    fn cli_storage_view_fetches_each_share_once() {
        use core::sync::atomic::{AtomicUsize, Ordering};

        struct CountingNetwork<'a> {
            inner: &'a MemorySymbolNetwork,
            calls: AtomicUsize,
        }
        impl NetworkSymbolSource for CountingNetwork<'_> {
            fn fetch_holder_symbols(
                &self,
                holder: &crate::bud::registry::Address,
                object: &ObjectKey,
                segment: u64,
                first_esi: u32,
                count: u32,
            ) -> Vec<crate::bud::fountain::Symbol> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                self.inner
                    .fetch_holder_symbols(holder, object, segment, first_esi, count)
            }

            fn fetch_segment_path(
                &self,
                holder: &crate::bud::registry::Address,
                object: &ObjectKey,
                segment: u64,
            ) -> Option<([u8; 32], Vec<crate::bud::custody::PathStep>)> {
                self.inner.fetch_segment_path(holder, object, segment)
            }
        }

        let uploader = [0x41; 32];
        let mut sessions = UploadSessionManager::new(BudLimits::default());
        let mut bud = BudRegistry::with_full_custodians(4);
        let mut net = MemorySymbolNetwork::default();
        let payload = b"single pass cli storage view".repeat(4);
        let finished = cli_storage_upload(
            &mut sessions,
            &bud,
            &CliUploadParams {
                uploader,
                signing_chain_id: 45261,
                chunk_size: 199,
                profile: P,
                lifetime_epochs: 20,
                now_secs: 100,
            },
            &payload,
        )
        .unwrap();
        let key = finished.record.commitment;
        apply_bud_tx(&mut bud, uploader, finished.unsigned_tx.clone(), 1).unwrap();
        let expected_shares = place_and_push(&mut bud, &mut net, &key, 1, &finished);
        let counting = CountingNetwork {
            inner: &net,
            calls: AtomicUsize::new(0),
        };
        let recovered = cli_storage_view(&bud, &counting, &key, None, None, None).unwrap();
        assert_eq!(recovered, payload);
        assert_eq!(counting.calls.load(Ordering::Relaxed), expected_shares);
    }
}
