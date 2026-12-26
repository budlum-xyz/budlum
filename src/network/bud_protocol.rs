//! Wire codecs and cryptographic response verification for B.U.D. P2P
//! symbol transfer (`/budlum/bud/symbols/2`) and custody share delivery
//! (`/budlum/bud/custody/2`).

use std::collections::BTreeSet;
use std::io;

use futures::prelude::*;
use libp2p::{identity, request_response, PeerId, StreamProtocol};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::bud::registry::{Address, ObjectKey, ObjectRoots};
use crate::bud::symbol_protocol::{
    SymbolRangeRequest, SymbolRangeResponse, VerifiedSymbolItem, MAX_SYMBOLS_PER_REQUEST,
};
use crate::core::hash::hash_fields_bytes;
use crate::network::bounded_bincode::decode_bounded_bincode;

/// Maximum serialized byte size of one `/budlum/bud/symbols/2` request.
const MAX_BUD_SYMBOL_REQUEST_BYTES: usize = 1_024;
/// Maximum serialized byte size of one `/budlum/bud/symbols/2` response (up to 64 P0 symbols + proofs).
const MAX_BUD_SYMBOL_RESPONSE_BYTES: usize = 512 * 1024;
/// Maximum serialized byte size of one `/budlum/bud/custody/2` share push request.
const MAX_BUD_CUSTODY_REQUEST_BYTES: usize = 512 * 1024;
/// Maximum serialized byte size of one `/budlum/bud/custody/2` receipt response.
const MAX_BUD_CUSTODY_RESPONSE_BYTES: usize = 1_024;

/// Request payload on `/budlum/bud/symbols/2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudSymbolsRequest {
    /// Validator address expected to hold the requested share.
    pub holder: Address,
    /// Object, segment, and bounded ESI range (`1..=64`).
    pub range: SymbolRangeRequest,
}

/// Response payload on `/budlum/bud/symbols/2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BudSymbolsResponse {
    /// Merkle-authenticated symbols held for the requested range.
    Symbols(SymbolRangeResponse),
    /// Peer refused, was rate-limited, or does not hold the requested symbols.
    Unavailable(String),
}

/// Request payload on `/budlum/bud/custody/2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudCustodyRequest {
    /// Target validator holder whose custody slot receives the symbols.
    pub holder: Address,
    /// Object commitment registered on-chain.
    pub object: ObjectKey,
    /// Segment index within `object`.
    pub segment: u64,
    /// Bounded batch (`1..=64`) of symbols with custody Merkle proofs.
    pub items: Vec<VerifiedSymbolItem>,
}

/// Response payload on `/budlum/bud/custody/2`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BudCustodyResponse {
    /// Holder verified the symbols against consensus roots and persisted them locally.
    Accepted {
        /// Number of verified symbol items admitted.
        stored: usize,
        /// Domain-separated receipt digest binding `(holder, object, segment, stored)`.
        receipt_digest: [u8; 32],
    },
    /// Holder rejected the custody push (unregistered object, invalid proof, or capacity limit).
    Rejected(String),
}

/// Domain-separated digest binding a custody push acknowledgement to `(holder, object, segment, stored)`.
#[must_use]
pub fn custody_receipt_digest(
    holder: &Address,
    object: &ObjectKey,
    segment: u64,
    stored: usize,
) -> [u8; 32] {
    let stored_u64 = u64::try_from(stored).unwrap_or(u64::MAX);
    hash_fields_bytes(&[
        b"BDLM_BUD_CUSTODY_RECEIPT_V1",
        holder,
        object,
        &segment.to_le_bytes(),
        &stored_u64.to_le_bytes(),
    ])
}

/// Convert a validator's 32-byte Ed25519 transport public key (`ValidatorRecord::peer_id`)
/// into its libp2p [`PeerId`].
///
/// # Errors
///
/// Returns an error if `key` is zero or not a valid Ed25519 public key.
/// The 32-byte Ed25519 public key of a node identity: what a validator's
/// directory record names as its peer ([`ed25519_key_to_peer_id`] turns it
/// back into the node's `PeerId`). `None` for a key of another type.
#[must_use]
pub fn identity_peer_key(keypair: &identity::Keypair) -> Option<[u8; 32]> {
    keypair
        .public()
        .try_into_ed25519()
        .ok()
        .map(|key| key.to_bytes())
}

pub fn ed25519_key_to_peer_id(key: &[u8; 32]) -> Result<PeerId, String> {
    if *key == [0u8; 32] {
        return Err(String::from("validator peer_id is zero"));
    }
    let pk = identity::ed25519::PublicKey::try_from_bytes(key)
        .map_err(|e| format!("invalid validator Ed25519 peer key: {e}"))?;
    Ok(PeerId::from(identity::PublicKey::from(pk)))
}

/// Verify a `/budlum/bud/symbols/2` response against the original request and
/// the object's consensus roots (`symbol_size`, [`ObjectRoots`]) before
/// accepting any symbol bytes: each proof carries its segment root and the
/// path to the record's segments root.
///
/// # Errors
///
/// Returns an error string if the peer reported unavailability, exceeded the
/// requested ESI window or symbol cap, duplicated ESIs, returned wrong symbol
/// lengths, or failed Merkle/sub-block verification against consensus roots.
pub fn verify_bud_symbols_response(
    req: &BudSymbolsRequest,
    resp: &BudSymbolsResponse,
    symbol_size: u16,
    roots: &ObjectRoots,
) -> Result<Vec<VerifiedSymbolItem>, String> {
    let BudSymbolsResponse::Symbols(range_resp) = resp else {
        let BudSymbolsResponse::Unavailable(reason) = resp else {
            return Err(String::from("B.U.D. symbols unavailable"));
        };
        return Err(format!("peer refused B.U.D. symbols: {reason}"));
    };
    if symbol_size == 0 || req.range.count == 0 || req.range.count > MAX_SYMBOLS_PER_REQUEST {
        return Err(String::from("invalid B.U.D. symbol request metadata"));
    }
    let max_requested = usize::try_from(req.range.count).unwrap_or(64);
    if range_resp.items.len() > max_requested {
        return Err(format!(
            "peer returned {} symbols exceeding requested count {}",
            range_resp.items.len(),
            req.range.count
        ));
    }
    let Some(end_esi) = req.range.first_esi.checked_add(req.range.count) else {
        return Err(String::from("B.U.D. symbol request ESI range overflow"));
    };
    let mut seen_esis = BTreeSet::new();
    for item in &range_resp.items {
        if item.symbol.segment != req.range.segment
            || item.symbol.esi < req.range.first_esi
            || item.symbol.esi >= end_esi
            || !seen_esis.insert(item.symbol.esi)
        {
            return Err(String::from(
                "peer returned out-of-range or duplicate B.U.D. ESI",
            ));
        }
        crate::bud::symbol_protocol::verify_item(roots, symbol_size, req.range.segment, item)
            .map_err(|e| format!("B.U.D. symbol rejected against consensus roots: {e:?}"))?;
    }
    Ok(range_resp.items.clone())
}

/// Verify a `/budlum/bud/custody/2` response against the original custody push request.
///
/// # Errors
///
/// Returns an error if the remote holder rejected the push, stored fewer items
/// than pushed, or returned a mismatched receipt digest.
pub fn verify_bud_custody_response(
    req: &BudCustodyRequest,
    resp: &BudCustodyResponse,
) -> Result<usize, String> {
    match resp {
        BudCustodyResponse::Accepted {
            stored,
            receipt_digest,
        } => {
            if *stored != req.items.len() {
                return Err(format!(
                    "custody holder stored {stored} of {} pushed symbols",
                    req.items.len()
                ));
            }
            let expected = custody_receipt_digest(&req.holder, &req.object, req.segment, *stored);
            if *receipt_digest != expected {
                return Err(String::from(
                    "custody receipt digest mismatch from remote holder",
                ));
            }
            Ok(*stored)
        }
        BudCustodyResponse::Rejected(reason) => Err(format!(
            "remote holder rejected B.U.D. custody push: {reason}"
        )),
    }
}

async fn read_bounded_bytes<T>(io: &mut T, limit: usize) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    let mut buf = Vec::new();
    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    let mut limited = io.take(cap);
    limited.read_to_end(&mut buf).await?;
    if buf.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("B.U.D. frame exceeds {limit} bytes"),
        ));
    }
    Ok(buf)
}

fn decode_bounded_frame<T: DeserializeOwned>(bytes: &[u8], limit: usize) -> io::Result<T> {
    decode_bounded_bincode(bytes, limit).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn encode_bounded_frame<T: Serialize>(value: &T, limit: usize) -> io::Result<Vec<u8>> {
    let bytes = bincode::serialize(value)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    if bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("B.U.D. outbound frame exceeds {limit} bytes"),
        ));
    }
    Ok(bytes)
}

/// libp2p codec for `/budlum/bud/symbols/2`.
#[derive(Debug, Clone, Default)]
pub struct BudSymbolsCodec;

impl request_response::Codec for BudSymbolsCodec {
    type Protocol = StreamProtocol;
    type Request = BudSymbolsRequest;
    type Response = BudSymbolsResponse;

    async fn read_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes = read_bounded_bytes(io, MAX_BUD_SYMBOL_REQUEST_BYTES).await?;
        let req: BudSymbolsRequest = decode_bounded_frame(&bytes, MAX_BUD_SYMBOL_REQUEST_BYTES)?;
        if req.range.count == 0
            || req.range.count > MAX_SYMBOLS_PER_REQUEST
            || req.range.first_esi.checked_add(req.range.count).is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid B.U.D. symbol request count or ESI range",
            ));
        }
        Ok(req)
    }

    async fn read_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes = read_bounded_bytes(io, MAX_BUD_SYMBOL_RESPONSE_BYTES).await?;
        let resp: BudSymbolsResponse = decode_bounded_frame(&bytes, MAX_BUD_SYMBOL_RESPONSE_BYTES)?;
        if let BudSymbolsResponse::Symbols(ref r) = resp {
            if usize::try_from(MAX_SYMBOLS_PER_REQUEST).is_ok_and(|max| r.items.len() > max) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "B.U.D. symbol response exceeds 64 symbols",
                ));
            }
        }
        Ok(resp)
    }

    async fn write_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let bytes = encode_bounded_frame(&req, MAX_BUD_SYMBOL_REQUEST_BYTES)?;
        io.write_all(&bytes).await?;
        io.close().await?;
        Ok(())
    }

    async fn write_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        resp: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let bytes = encode_bounded_frame(&resp, MAX_BUD_SYMBOL_RESPONSE_BYTES)?;
        io.write_all(&bytes).await?;
        io.close().await?;
        Ok(())
    }
}

/// libp2p codec for `/budlum/bud/custody/2`.
#[derive(Debug, Clone, Default)]
pub struct BudCustodyCodec;

impl request_response::Codec for BudCustodyCodec {
    type Protocol = StreamProtocol;
    type Request = BudCustodyRequest;
    type Response = BudCustodyResponse;

    async fn read_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes = read_bounded_bytes(io, MAX_BUD_CUSTODY_REQUEST_BYTES).await?;
        let req: BudCustodyRequest = decode_bounded_frame(&bytes, MAX_BUD_CUSTODY_REQUEST_BYTES)?;
        let max_items = usize::try_from(MAX_SYMBOLS_PER_REQUEST).unwrap_or(64);
        if req.items.is_empty() || req.items.len() > max_items {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "B.U.D. custody push item count outside 1..=64",
            ));
        }
        Ok(req)
    }

    async fn read_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes = read_bounded_bytes(io, MAX_BUD_CUSTODY_RESPONSE_BYTES).await?;
        decode_bounded_frame(&bytes, MAX_BUD_CUSTODY_RESPONSE_BYTES)
    }

    async fn write_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let bytes = encode_bounded_frame(&req, MAX_BUD_CUSTODY_REQUEST_BYTES)?;
        io.write_all(&bytes).await?;
        io.close().await?;
        Ok(())
    }

    async fn write_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        resp: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let bytes = encode_bounded_frame(&resp, MAX_BUD_CUSTODY_RESPONSE_BYTES)?;
        io.write_all(&bytes).await?;
        io.close().await?;
        Ok(())
    }
}

/// `/budlum/bud/party/1`: party requests and answers in their canonical
/// encoding, each bounded before it is read.
#[derive(Debug, Clone, Default)]
pub struct BudPartyCodec;

fn party_wire(e: crate::bud::party::PartyError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

impl request_response::Codec for BudPartyCodec {
    type Protocol = StreamProtocol;
    type Request = crate::bud::party::wire::PartyRequest;
    type Response = crate::bud::party::wire::PartyResponse;

    async fn read_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes =
            read_bounded_bytes(io, crate::bud::party::wire::MAX_PARTY_REQUEST_BYTES).await?;
        crate::bud::party::wire::PartyRequest::decode(&bytes).map_err(party_wire)
    }

    async fn read_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes =
            read_bounded_bytes(io, crate::bud::party::wire::MAX_PARTY_RESPONSE_BYTES).await?;
        crate::bud::party::wire::PartyResponse::decode(&bytes).map_err(party_wire)
    }

    async fn write_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&req.encode()).await?;
        io.close().await?;
        Ok(())
    }

    async fn write_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        resp: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&resp.encode()).await?;
        io.close().await?;
        Ok(())
    }
}

/// `/budlum/bud/live/1`: the slices of a live stream, in their canonical
/// encoding, each message bounded before it is read.
#[derive(Debug, Clone, Default)]
pub struct BudLiveCodec;

fn live_wire() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "not a live message")
}

impl request_response::Codec for BudLiveCodec {
    type Protocol = StreamProtocol;
    type Request = crate::bud::live_broadcast::LiveRequest;
    type Response = crate::bud::live_broadcast::LiveResponse;

    async fn read_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes =
            read_bounded_bytes(io, crate::bud::live_broadcast::MAX_LIVE_REQUEST_BYTES).await?;
        Self::Request::decode(&bytes).ok_or_else(live_wire)
    }

    async fn read_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let bytes =
            read_bounded_bytes(io, crate::bud::live_broadcast::MAX_LIVE_RESPONSE_BYTES).await?;
        Self::Response::decode(&bytes).ok_or_else(live_wire)
    }

    async fn write_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&req.encode()).await?;
        io.close().await?;
        Ok(())
    }

    async fn write_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        resp: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&resp.encode()).await?;
        io.close().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use futures::io::Cursor;
    use libp2p::request_response::Codec;

    use super::*;
    use crate::bud::custody::{prove_segment_root, segments_root, symbol_leaf, symbol_root};
    use crate::bud::fountain::Symbol;
    use crate::bud::registry::SegmentSpace;
    use crate::bud::symbol_protocol::{
        build_symbol_range_response, build_symbol_range_response_with_path, CUSTODY_PROTOCOL_ID,
        SYMBOLS_PROTOCOL_ID,
    };

    #[test]
    fn a_node_identitys_peer_key_names_the_same_peer() {
        let keypair = identity::Keypair::generate_ed25519();
        let key = identity_peer_key(&keypair).expect("an Ed25519 identity has a peer key");
        assert_eq!(
            ed25519_key_to_peer_id(&key).expect("the key names a peer"),
            keypair.public().to_peer_id()
        );
        assert!(ed25519_key_to_peer_id(&[0u8; 32]).is_err());
    }

    type SampleSymbols = (Vec<Symbol>, Vec<(u32, [u8; 32])>, ObjectRoots);

    /// A one-segment object's response for `range`, with the segment root's
    /// path to the segments root in every proof.
    fn respond(
        range: &SymbolRangeRequest,
        leaves: &[(u32, [u8; 32])],
        syms: &[Symbol],
    ) -> SymbolRangeResponse {
        let path = prove_segment_root(&[symbol_root(leaves)], 0).unwrap();
        build_symbol_range_response_with_path(range, leaves, &path, syms).unwrap()
    }

    fn sample_symbols() -> SampleSymbols {
        let syms: Vec<Symbol> = (0..4u32)
            .map(|esi| Symbol {
                segment: 0,
                esi,
                data: vec![0x30u8.wrapping_add(u8::try_from(esi).unwrap_or(0)); 128],
            })
            .collect();
        let leaves: Vec<(u32, [u8; 32])> =
            syms.iter().map(|s| (s.esi, symbol_leaf(&s.data))).collect();
        let roots = ObjectRoots {
            segments_root: segments_root(&[symbol_root(&leaves)]),
            segments: 1,
            symbols_per_segment: 4,
            tail_symbols: 0,
            spaces: Vec::new(),
        };
        (syms, leaves, roots)
    }

    #[tokio::test]
    async fn bud_symbols_codec_roundtrips_and_rejects_oversize_or_malformed_frames() {
        let (syms, leaves, root) = sample_symbols();
        let req = BudSymbolsRequest {
            holder: [11; 32],
            range: SymbolRangeRequest {
                object: [22; 32],
                segment: 0,
                first_esi: 1,
                count: 2,
            },
        };
        let mut codec = BudSymbolsCodec;
        let proto = StreamProtocol::new(SYMBOLS_PROTOCOL_ID);
        let mut wire = Vec::new();
        codec
            .write_request(&proto, &mut wire, req.clone())
            .await
            .unwrap();
        let decoded_req = codec
            .read_request(&proto, &mut Cursor::new(wire))
            .await
            .unwrap();
        assert_eq!(decoded_req, req);

        // Zero-count request must be rejected on read.
        let bad_req = BudSymbolsRequest {
            holder: [11; 32],
            range: SymbolRangeRequest {
                object: [22; 32],
                segment: 0,
                first_esi: 0,
                count: 0,
            },
        };
        let mut bad_wire = Vec::new();
        codec
            .write_request(&proto, &mut bad_wire, bad_req)
            .await
            .unwrap();
        assert!(codec
            .read_request(&proto, &mut Cursor::new(bad_wire))
            .await
            .is_err());

        let range_resp = respond(&req.range, &leaves, &syms);
        let resp = BudSymbolsResponse::Symbols(range_resp);
        let mut resp_wire = Vec::new();
        codec
            .write_response(&proto, &mut resp_wire, resp.clone())
            .await
            .unwrap();
        let decoded_resp = codec
            .read_response(&proto, &mut Cursor::new(resp_wire))
            .await
            .unwrap();
        let verified = verify_bud_symbols_response(&req, &decoded_resp, 128, &root).unwrap();
        assert_eq!(verified.len(), 2);

        // Forged bincode count header must fail without allocating.
        let mut forged = vec![0x00u8; 16];
        forged[4..12].copy_from_slice(&0x00FF_FFFF_FFFFu64.to_le_bytes());
        assert!(codec
            .read_response(&proto, &mut Cursor::new(forged))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn bud_symbols_verifier_rejects_tampered_bytes_and_custody_receipt_verifies() {
        let (syms, leaves, root) = sample_symbols();
        let req = BudSymbolsRequest {
            holder: [5; 32],
            range: SymbolRangeRequest {
                object: [6; 32],
                segment: 0,
                first_esi: 0,
                count: 2,
            },
        };
        let mut range_resp = respond(&req.range, &leaves, &syms);
        range_resp.items[0].symbol.data[90] ^= 0xFF;
        let err = verify_bud_symbols_response(
            &req,
            &BudSymbolsResponse::Symbols(range_resp.clone()),
            128,
            &root,
        )
        .unwrap_err();
        assert!(err.contains("Merkle"), "{err}");

        // Valid custody push codec + receipt verification.
        let valid_resp = respond(&req.range, &leaves, &syms);
        let push_req = BudCustodyRequest {
            holder: [5; 32],
            object: [6; 32],
            segment: 0,
            items: valid_resp.items,
        };
        let mut ccodec = BudCustodyCodec;
        let cproto = StreamProtocol::new(CUSTODY_PROTOCOL_ID);
        let mut cwire = Vec::new();
        ccodec
            .write_request(&cproto, &mut cwire, push_req.clone())
            .await
            .unwrap();
        let back_req = ccodec
            .read_request(&cproto, &mut Cursor::new(cwire))
            .await
            .unwrap();
        assert_eq!(back_req, push_req);

        let digest = custody_receipt_digest(&push_req.holder, &push_req.object, 0, 2);
        let ok_ack = BudCustodyResponse::Accepted {
            stored: 2,
            receipt_digest: digest,
        };
        assert_eq!(verify_bud_custody_response(&push_req, &ok_ack), Ok(2));

        let bad_ack = BudCustodyResponse::Accepted {
            stored: 2,
            receipt_digest: [0x99; 32],
        };
        assert!(verify_bud_custody_response(&push_req, &bad_ack)
            .unwrap_err()
            .contains("digest mismatch"));
    }

    #[test]
    fn ed25519_key_to_peer_id_accepts_valid_key_and_refuses_zero() {
        assert!(ed25519_key_to_peer_id(&[0u8; 32])
            .unwrap_err()
            .contains("zero"));
        let seed = [0x42u8; 32];
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        let raw = signing.verifying_key().to_bytes();
        let kp = identity::Keypair::ed25519_from_bytes(seed).unwrap();
        assert_eq!(
            ed25519_key_to_peer_id(&raw).unwrap(),
            kp.public().to_peer_id()
        );
    }

    #[tokio::test]
    async fn repaired_root_nonzero_first_esi_and_empty_custody_rejected() {
        let repaired_syms: Vec<Symbol> = (10..14u32)
            .map(|esi| Symbol {
                segment: 0,
                esi,
                data: vec![0x50u8.wrapping_add(u8::try_from(esi).unwrap_or(0)); 128],
            })
            .collect();
        let leaves: Vec<(u32, [u8; 32])> = repaired_syms
            .iter()
            .map(|s| (s.esi, symbol_leaf(&s.data)))
            .collect();
        // A space the chain opened after the committed one ran out: its root
        // is on chain, so the proofs carry no segment path.
        let repaired_root = ObjectRoots {
            segments_root: [0xAB; 32],
            segments: 1,
            symbols_per_segment: 10,
            tail_symbols: 0,
            spaces: vec![SegmentSpace {
                segment: 0,
                root: symbol_root(&leaves),
                first_esi: 10,
                count: 4,
            }],
        };
        let req = BudSymbolsRequest {
            holder: [7; 32],
            range: SymbolRangeRequest {
                object: [8; 32],
                segment: 0,
                first_esi: 11,
                count: 2,
            },
        };
        let resp = build_symbol_range_response(&req.range, &leaves, &repaired_syms).unwrap();
        let verified = verify_bud_symbols_response(
            &req,
            &BudSymbolsResponse::Symbols(resp),
            128,
            &repaired_root,
        )
        .unwrap();
        assert_eq!(verified.len(), 2);
        assert_eq!(verified[0].symbol.esi, 11);
        assert_eq!(verified[1].proof.position, 2);

        // Empty custody push batch must be rejected by the codec on read.
        let mut ccodec = BudCustodyCodec;
        let cproto = StreamProtocol::new(CUSTODY_PROTOCOL_ID);
        let empty_req = BudCustodyRequest {
            holder: [7; 32],
            object: [8; 32],
            segment: 0,
            items: Vec::new(),
        };
        let mut wire = Vec::new();
        ccodec
            .write_request(&cproto, &mut wire, empty_req)
            .await
            .unwrap();
        assert!(ccodec
            .read_request(&cproto, &mut Cursor::new(wire))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn bud_symbols_rejects_overflowing_esi_range() {
        let (_, _, root) = sample_symbols();
        let req = BudSymbolsRequest {
            holder: [7; 32],
            range: SymbolRangeRequest {
                object: [8; 32],
                segment: 0,
                first_esi: u32::MAX,
                count: 2,
            },
        };
        let mut codec = BudSymbolsCodec;
        let proto = StreamProtocol::new(SYMBOLS_PROTOCOL_ID);
        let mut wire = Vec::new();
        codec
            .write_request(&proto, &mut wire, req.clone())
            .await
            .unwrap();
        assert!(codec
            .read_request(&proto, &mut Cursor::new(wire))
            .await
            .is_err());
        let empty = BudSymbolsResponse::Symbols(SymbolRangeResponse { items: Vec::new() });
        assert!(verify_bud_symbols_response(&req, &empty, 128, &root)
            .unwrap_err()
            .contains("overflow"));
    }
}
