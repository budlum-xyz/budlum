//! B.U.D. content gateway (`bud::content_gateway`,  item 8).
//! exposed for HTTP/RPC content gateway endpoints and symbol exchange handlers.
//!
//! Replaces legacy gateway serving with B.U.D.'s two-mode delivery:
//! 1. **Default client-decoded delivery (G3/G4)**: collects `>= k + 2` verified
//!    RFC 6330 symbols per segment from placement holders (Full class first,
//!    Mobile class second) and returns [`GatewaySymbolBundle`] so the viewer's
//!    own device decodes and verifies the BOF-1 object (and decrypts sealed
//!    objects locally with its grant key).
//! 2. **Optional G8 fallback decode (`serve_paid_public_fallback`)**: runs
//!    server-side decoding ONLY for `ContentIdKind::Public` when accompanied by
//!    a valid [`PaidViewReceipt`]; sealed objects are unconditionally refused.

use super::content_id::{ContentIdKind, ContentKey};
use super::content_ref::ContentRef;
use super::fountain::Symbol;
use super::pipeline::{view_public, view_sealed, ObjectRecord};
use super::registry::BudRegistry;
use super::symbol_protocol::{
    verify_symbol_range_response, LinkMetering, MobileServePolicy, SymbolPeerLimiter,
    SymbolProtocolError, SymbolRangeRequest, SymbolRangeResponse,
};
use super::view::{
    collect_symbols_full_then_mobile, fallback_decode_public, NetworkSymbolSource, PaidViewReceipt,
    ViewBudError,
};

/// The largest object a web gateway serves or caches, in bytes. Larger
/// objects are viewed through the client-decoded path.
pub const MAX_GATEWAY_CONTENT_BYTES: usize = 10 * 1024 * 1024;

/// Alias for [`ViewBudError`] returned by [`BudContentGateway`] operations.
pub type ContentGatewayError = ViewBudError;

/// Bundle of `>= k + 2` symbols per segment returned by [`BudContentGateway`]
/// for client-side verification and decoding.
#[derive(Debug, Clone)]
pub struct GatewaySymbolBundle {
    /// On-chain record binding `content_id`, `commitment`, and `symbol_roots`.
    pub record: ObjectRecord,
    /// Collected symbols ordered Full-first, Mobile-second per segment.
    pub symbols: Vec<Symbol>,
}

/// Stateless B.U.D. content gateway facade over [`BudRegistry`] and [`NetworkSymbolSource`].
#[derive(Debug, Default, Clone, Copy)]
pub struct BudContentGateway;

impl BudContentGateway {
    /// Collect `>= k + 2` symbols per segment for `content_ref` so the client
    /// decodes locally (works for both public and sealed objects; the gateway
    /// never sees sealed keys or plaintext).
    ///
    /// # Errors
    ///
    /// [`ViewBudError`] if the object is unknown/tombstoned or `content_id` mismatches.
    pub fn fetch_symbol_bundle<N: NetworkSymbolSource>(
        registry: &BudRegistry,
        content_ref: &ContentRef,
        network: &N,
    ) -> Result<GatewaySymbolBundle, ViewBudError> {
        let _ = registry
            .resolve_live_object(&content_ref.object_commitment)
            .ok_or(ViewBudError::UnknownObject)?;
        if let Some(nft) = content_ref.nft_id {
            let Some((bound_key, _)) = registry.nft_binding(&nft) else {
                return Err(ViewBudError::AccessDenied);
            };
            if bound_key != content_ref.object_commitment
                && !registry.nft_matches_object(&nft, &content_ref.object_commitment)
            {
                return Err(ViewBudError::AccessDenied);
            }
        }
        let (record, symbols) =
            collect_symbols_full_then_mobile(registry, &content_ref.object_commitment, network)?;
        if record.content_id != content_ref.content_id {
            return Err(ViewBudError::AccessDenied);
        }
        Ok(GatewaySymbolBundle { record, symbols })
    }

    /// Decode and verify content from an already-fetched [`GatewaySymbolBundle`]
    /// without repeating network symbol fetches.
    ///
    /// # Errors
    ///
    /// [`ViewBudError`] if a sealed object lacks `grant_key` or object/content
    /// verification fails.
    pub fn decode_symbol_bundle(
        bundle: &GatewaySymbolBundle,
        grant_key: Option<&ContentKey>,
    ) -> Result<Vec<u8>, ViewBudError> {
        match bundle.record.content_id.kind {
            ContentIdKind::Public => {
                Ok(view_public(&bundle.record, bundle.symbols.iter().cloned())?)
            }
            ContentIdKind::Sealed => {
                let key = grant_key.ok_or(ViewBudError::AccessDenied)?;
                Ok(view_sealed(
                    &bundle.record,
                    key,
                    bundle.symbols.iter().cloned(),
                )?)
            }
        }
    }

    /// G8 Validator Fallback Decode: decode and return public content bytes on
    /// behalf of a thin client that paid `receipt`. Sealed content is always refused.
    ///
    /// # Errors
    ///
    /// [`ViewBudError::SealedFallbackForbidden`], [`ViewBudError::UnpaidFallbackView`],
    /// or [`ViewBudError::Pipeline`].
    pub fn serve_paid_public_fallback<N: NetworkSymbolSource>(
        registry: &BudRegistry,
        content_ref: &ContentRef,
        receipt: &PaidViewReceipt,
        network: &N,
    ) -> Result<Vec<u8>, ViewBudError> {
        let (_, entry) = registry
            .resolve_live_object(&content_ref.object_commitment)
            .ok_or(ViewBudError::UnknownObject)?;
        if let Some(nft) = content_ref.nft_id {
            if !registry.nft_matches_object(&nft, &content_ref.object_commitment) {
                return Err(ViewBudError::AccessDenied);
            }
        }
        if entry.record.content_id != content_ref.content_id {
            return Err(ViewBudError::AccessDenied);
        }
        fallback_decode_public(registry, &content_ref.object_commitment, receipt, network)
    }

    /// Enforce peer symbol-request rate limits, Mobile Wi-Fi/cellular link policy,
    /// and Merkle range verification on `/budlum/bud/symbols/1`.
    /// Convenience: exposed for symbol request-response handler and RPC symbol serving.
    ///
    /// # Errors
    ///
    /// Returns `SymbolExchangeError` if rate limits, link policy, or Merkle verification fail.
    pub fn serve_verified_symbol_exchange(
        limiter: &mut SymbolPeerLimiter,
        mobile_policy: &mut MobileServePolicy,
        peer_link: (&[u8; 32], LinkMetering, u64),
        req: &SymbolRangeRequest,
        resp: &SymbolRangeResponse,
        root_meta: ([u8; 32], u64, u16),
    ) -> Result<bool, SymbolProtocolError> {
        let (peer, link, now_sec) = peer_link;
        let (symbol_root, symbol_count, symbol_size) = root_meta;
        limiter.check_symbol_request(peer, req, now_sec)?;
        let max_items =
            usize::try_from(req.count).map_err(|_| SymbolProtocolError::InvalidSymbolCount)?;
        if resp.items.len() > max_items {
            return Err(SymbolProtocolError::InvalidSymbolCount);
        }
        let end_esi = req
            .first_esi
            .checked_add(req.count)
            .ok_or(SymbolProtocolError::InvalidSymbolCount)?;
        if resp
            .items
            .iter()
            .any(|item| item.symbol.esi < req.first_esi || item.symbol.esi >= end_esi)
        {
            return Err(SymbolProtocolError::BadMerkleProof);
        }
        verify_symbol_range_response(req.segment, symbol_root, symbol_count, symbol_size, resp)?;
        let item_count = u64::try_from(resp.items.len()).unwrap_or(u64::MAX);
        let bytes = item_count
            .max(u64::from(req.count))
            .saturating_mul(u64::from(symbol_size));
        Ok(mobile_policy.admit_serve(link, bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::super::limits::{BudLimits, Profile};
    use super::super::pipeline::{prepare_public_upload, view_public};
    use super::super::placement::{Class, Share};
    use super::super::view::{MemorySymbolNetwork, MIN_PAID_VIEW_FEE_ATOMS};
    use super::*;

    #[test]
    fn gateway_serves_symbol_bundle_and_enforces_paid_public_fallback() {
        let profile = Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let up = prepare_public_upload(
            b"gateway delivered bud content",
            &profile,
            &BudLimits::default(),
            6,
        )
        .unwrap();
        let key = up.record.commitment;
        let cref = ContentRef::new(up.record.content_id, key, None).unwrap();

        let mut reg = BudRegistry::default();
        let holder = [21u8; 32];
        let holder2 = [22u8; 32];
        reg.register_object(
            [1; 32],
            up.record,
            vec![
                (
                    0,
                    Share {
                        validator: holder,
                        class: Class::Full,
                        first_esi: 0,
                        symbols: 3,
                    },
                ),
                (
                    0,
                    Share {
                        validator: holder2,
                        class: Class::Full,
                        first_esi: 3,
                        symbols: 3,
                    },
                ),
            ],
            0,
            10,
        )
        .unwrap();
        let mut net = MemorySymbolNetwork::default();
        net.store_holder_share(holder, key, 0, up.segments[0][..3].to_vec());
        net.store_holder_share(holder2, key, 0, up.segments[0][3..].to_vec());

        let bundle = BudContentGateway::fetch_symbol_bundle(&reg, &cref, &net).unwrap();
        assert_eq!(
            view_public(&bundle.record, bundle.symbols).unwrap(),
            b"gateway delivered bud content"
        );

        let receipt_id = [0x99; 32];
        reg.record_paid_view([9; 32], key, receipt_id, MIN_PAID_VIEW_FEE_ATOMS, 1)
            .unwrap();
        let fallback = BudContentGateway::serve_paid_public_fallback(
            &reg,
            &cref,
            &PaidViewReceipt {
                payer: [9; 32],
                object: key,
                receipt_id,
                fee_paid_atoms: MIN_PAID_VIEW_FEE_ATOMS,
            },
            &net,
        )
        .unwrap();
        assert_eq!(fallback, b"gateway delivered bud content");
    }

    #[test]
    fn gateway_follows_finalized_replacement_with_nft_ref() {
        use super::super::bof1::Object;
        use super::super::custody::{symbol_leaf, symbol_root};
        use super::super::fountain::SegmentEncoder;
        use super::super::pipeline::ObjectRecord;
        use super::super::registry::Address;
        use super::super::replace::sign_replace_attestation;
        use super::super::segment::commit_object;
        use crate::crypto::pq::ml_dsa_public_key;
        use crate::crypto::scheme::SchemeId;
        use std::collections::BTreeMap;

        let profile = Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let payload = b"gateway redirect payload for nft ".repeat(6);
        let up_old = prepare_public_upload(&payload, &profile, &BudLimits::default(), 16).unwrap();
        let old_key = up_old.record.commitment;
        let nft = [0x88; 32];

        let raw_obj = Object::raw_public(&payload);
        let raw_bytes = raw_obj.encode();
        let new_commit = commit_object(&raw_bytes, &profile).unwrap();
        let enc_raw = SegmentEncoder::new(0, &raw_bytes, &profile).unwrap();
        let k_raw = enc_raw.k();
        let mut syms_new = enc_raw.source_symbols();
        syms_new.extend(enc_raw.repair_symbols(0, 16 - k_raw).unwrap());
        let leaves_new: Vec<(u32, [u8; 32])> = syms_new
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
        let new_record = ObjectRecord {
            content_id: up_old.record.content_id,
            object_len: raw_bytes.len() as u64,
            commitment: new_commit,
            profile,
            codec: raw_obj.header.codec,
            symbols_per_segment: 16,
            symbol_roots: vec![symbol_root(&leaves_new)],
        };

        let validators = [[61u8; 32], [62u8; 32], [63u8; 32]];
        let shares = vec![
            (
                0,
                Share {
                    validator: validators[0],
                    class: Class::Full,
                    first_esi: 0,
                    symbols: 6,
                },
            ),
            (
                0,
                Share {
                    validator: validators[1],
                    class: Class::Full,
                    first_esi: 6,
                    symbols: 6,
                },
            ),
            (
                0,
                Share {
                    validator: validators[2],
                    class: Class::Full,
                    first_esi: 12,
                    symbols: 4,
                },
            ),
        ];

        let mut reg = BudRegistry::default();
        reg.register_object([1; 32], up_old.record.clone(), shares.clone(), 0, 40)
            .unwrap();
        for v in &validators {
            reg.ack(&old_key, v).unwrap();
        }
        reg.bind_nft(nft, [1; 32], Some([1; 32]), &old_key).unwrap();
        let cref_old = ContentRef::new(up_old.record.content_id, old_key, Some(nft)).unwrap();

        let validator_keys: BTreeMap<Address, Vec<u8>> = [61u8, 62, 63]
            .into_iter()
            .map(|v| {
                (
                    [v; 32],
                    ml_dsa_public_key(SchemeId::ML_DSA_65, &[v; 32]).unwrap(),
                )
            })
            .collect();
        let attestations: Vec<_> = [61u8, 62, 63]
            .into_iter()
            .map(|v| {
                sign_replace_attestation([v; 32], &[v; 32], &old_key, &new_record, &shares).unwrap()
            })
            .collect();
        let new_key = reg
            .replace_object(
                (validators[0], 10_000),
                &old_key,
                new_record,
                shares,
                &attestations,
                (
                    crate::core::transaction::DEFAULT_CHAIN_ID,
                    1,
                    &validator_keys,
                ),
            )
            .unwrap();

        // While the replacement is pending (unfinalized), `nfts[nft]` already moved
        // to `new_key`, whereas `old_key` still holds the live confirmed shares.
        // Reading via `cref_old` must still authorize and recover from `old_key`,
        // while an unbound/wrong NFT id is denied.
        let mut net_pending = MemorySymbolNetwork::default();
        let old_syms = &up_old.segments[0];
        net_pending.store_holder_share(validators[0], old_key, 0, old_syms[0..6].to_vec());
        net_pending.store_holder_share(validators[1], old_key, 0, old_syms[6..12].to_vec());
        net_pending.store_holder_share(validators[2], old_key, 0, old_syms[12..16].to_vec());
        let pending_bundle =
            BudContentGateway::fetch_symbol_bundle(&reg, &cref_old, &net_pending).unwrap();
        assert_eq!(
            BudContentGateway::decode_symbol_bundle(&pending_bundle, None).unwrap(),
            payload
        );
        let wrong_ref =
            ContentRef::new(up_old.record.content_id, old_key, Some([0x77; 32])).unwrap();
        assert!(matches!(
            BudContentGateway::fetch_symbol_bundle(&reg, &wrong_ref, &net_pending),
            Err(ViewBudError::AccessDenied)
        ));

        for v in &validators {
            reg.ack(&new_key, v).unwrap();
        }

        let mut net = MemorySymbolNetwork::default();
        net.store_holder_share(validators[0], new_key, 0, syms_new[0..6].to_vec());
        net.store_holder_share(validators[1], new_key, 0, syms_new[6..12].to_vec());
        net.store_holder_share(validators[2], new_key, 0, syms_new[12..16].to_vec());

        let bundle = BudContentGateway::fetch_symbol_bundle(&reg, &cref_old, &net).unwrap();
        assert_eq!(
            BudContentGateway::decode_symbol_bundle(&bundle, None).unwrap(),
            payload
        );
    }

    #[test]
    fn symbol_exchange_enforces_requested_range_count_and_no_quota_burn_on_bad_proof() {
        use super::super::custody::{symbol_leaf, symbol_root};
        use super::super::symbol_protocol::build_symbol_range_response;

        let profile = Profile {
            id: 0,
            qr_version: 40,
            symbol_size: 128,
            fps: 10,
            k_max: 16,
        };
        let up = prepare_public_upload(b"range bound check", &profile, &BudLimits::default(), 6)
            .unwrap();
        let syms = up.segments.first().unwrap();
        let leaves: Vec<(u32, [u8; 32])> =
            syms.iter().map(|s| (s.esi, symbol_leaf(&s.data))).collect();
        let root = symbol_root(&leaves);
        let peer = [0x42u8; 32];

        // Build valid 4-symbol response for ESIs [0..4), then pair it with a 1-symbol request.
        let wide_req = SymbolRangeRequest {
            object: up.record.commitment,
            segment: 0,
            first_esi: 0,
            count: 4,
        };
        let wide_resp = build_symbol_range_response(&wide_req, &leaves, syms).unwrap();
        assert_eq!(wide_resp.items.len(), 4);

        let narrow_req = SymbolRangeRequest {
            object: up.record.commitment,
            segment: 0,
            first_esi: 0,
            count: 1,
        };
        let mut limiter = SymbolPeerLimiter::default();
        let mut policy = MobileServePolicy {
            daily_cellular_cap_bytes: 256,
            served_cellular_today_bytes: 0,
        };
        assert_eq!(
            BudContentGateway::serve_verified_symbol_exchange(
                &mut limiter,
                &mut policy,
                (&peer, LinkMetering::MeteredCellular, 100),
                &narrow_req,
                &wide_resp,
                (root, leaves.len() as u64, profile.symbol_size),
            ),
            Err(SymbolProtocolError::InvalidSymbolCount),
            "response exceeding req.count must not slip past a 1-symbol cellular check"
        );
        assert_eq!(
            policy.served_cellular_today_bytes, 0,
            "refused exchange must not consume cellular quota"
        );

        // Response of length 1 for ESI 0 must be refused when req asks for ESI [2..3).
        let esi0_resp = build_symbol_range_response(&narrow_req, &leaves, syms).unwrap();
        let shifted_req = SymbolRangeRequest {
            object: up.record.commitment,
            segment: 0,
            first_esi: 2,
            count: 1,
        };
        assert_eq!(
            BudContentGateway::serve_verified_symbol_exchange(
                &mut limiter,
                &mut policy,
                (&peer, LinkMetering::MeteredCellular, 100),
                &shifted_req,
                &esi0_resp,
                (root, leaves.len() as u64, profile.symbol_size),
            ),
            Err(SymbolProtocolError::BadMerkleProof)
        );
        assert_eq!(policy.served_cellular_today_bytes, 0);

        // Clock regression must not reset a peer's exhausted 16 req/s window.
        let mut clock_limiter = SymbolPeerLimiter::default();
        for _ in 0..super::super::symbol_protocol::MAX_SYMBOL_REQUESTS_PER_SEC {
            clock_limiter
                .check_symbol_request(&peer, &narrow_req, 500)
                .unwrap();
        }
        assert_eq!(
            clock_limiter.check_symbol_request(&peer, &narrow_req, 499),
            Err(SymbolProtocolError::RateLimited),
            "backward clock step must not reset per-second peer request quota"
        );
    }
}
