//! Native verification of a heavy object and the claim it stands for.

use super::claim::Claim;
use super::envelope::{Envelope, ObjectKind};
use super::params::AggParams;
use super::programs::pcs_claim::{verify_pcs_opening, PcsOpeningObject};
use super::programs::prog_claim::{verify_vm_proof, StarkProofObject};
use super::schemes::agg_scheme;
use crate::crypto::scheme::{SchemeId, SchemeStatusRegistry};

/// Why an object was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectError {
    /// The scheme is not in the aggregation scheme registry.
    UnknownScheme(u16),
    /// The payload is longer than the limit of its kind.
    PayloadTooLarge(usize),
    /// Native verification failed.
    Invalid,
    /// The node does not aggregate objects of this kind yet.
    KindNotEnabled(ObjectKind),
}

impl std::fmt::Display for ObjectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownScheme(id) => write!(f, "scheme {id:#06x} cannot be claimed"),
            Self::PayloadTooLarge(len) => write!(f, "payload of {len} bytes is over the limit"),
            Self::Invalid => write!(f, "the object does not verify"),
            Self::KindNotEnabled(kind) => write!(f, "objects of kind {kind:?} are not aggregated"),
        }
    }
}

impl std::error::Error for ObjectError {}

/// Inflate a raw deflate stream that must be the whole of `body`, refusing
/// every encoding a relay could alter without changing what it inflates to:
/// bytes past the end of the stream, and set padding bits after the final
/// end-of-block code. The padding rule is the RFC 1951 bit layout, not any one
/// compressor's output, so every node judges an object the same way whatever
/// version of the deflate library it links.
///
/// An object's id is the hash of its wire bytes, so an object whose padding a
/// relay could set would travel under a second id that the pool has not
/// seen.
///
/// # Errors
///
/// [`ObjectError::Invalid`] when the stream is malformed, inflates past
/// `limit` bytes, leaves bytes unread or carries set padding bits.
pub(crate) fn inflate_exact(body: &[u8], limit: usize) -> Result<Vec<u8>, ObjectError> {
    let raw = inflate_all(body, limit)?;
    // The padding sits above the last code bit of the final byte. Clearing the
    // highest set bit of that byte leaves the inflated bytes unchanged exactly
    // when that bit was padding: a code bit changes the decoded symbol, so the
    // output changes or the stream no longer ends where the body does.
    if let Some((&last, head)) = body.split_last() {
        if last != 0 {
            let top = 1u8 << (7 - last.leading_zeros());
            let mut cleared = head.to_vec();
            cleared.push(last & !top);
            if inflate_all(&cleared, limit).is_ok_and(|other| other == raw) {
                return Err(ObjectError::Invalid);
            }
        }
    }
    Ok(raw)
}

/// Inflate `body`, which must end exactly where the deflate stream ends.
fn inflate_all(body: &[u8], limit: usize) -> Result<Vec<u8>, ObjectError> {
    use std::io::Read;
    let mut decoder = flate2::read::DeflateDecoder::new(body);
    let mut raw = Vec::new();
    decoder
        .by_ref()
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|_| ObjectError::Invalid)?;
    if raw.len() > limit || usize::try_from(decoder.total_in()).ok() != Some(body.len()) {
        return Err(ObjectError::Invalid);
    }
    Ok(raw)
}

/// The largest payload an object of this kind may carry (admission rule 1).
///
/// # Errors
///
/// [`ObjectError::UnknownScheme`] for a signature of a scheme outside the
/// registry (admission rule 2).
pub fn max_payload_bytes(
    params: &AggParams,
    kind: ObjectKind,
    scheme: SchemeId,
) -> Result<usize, ObjectError> {
    match kind {
        ObjectKind::Signature => agg_scheme(scheme)
            .map(super::schemes::AggScheme::max_object_bytes)
            .ok_or(ObjectError::UnknownScheme(scheme.0)),
        ObjectKind::StarkProof => Ok(params.max_stark_object_bytes),
        ObjectKind::PcsOpening => Ok(params.max_pcs_object_bytes),
    }
}

/// Verify the object of an envelope natively and derive its claim.
///
/// A signature object is checked against the hash of the transaction the
/// envelope names. The hash of a transaction is its signing hash, so the
/// claim is the one the account rule asks for:
/// `Claim::Sig { scheme, signer, msg_hash: tx.signing_hash() }`. The signer is
/// the account the public key controls, so a claim for an account cannot be
/// derived from another key.
///
/// # Errors
///
/// [`ObjectError`] when the scheme is unknown, the object does not verify or
/// its kind is not aggregated yet.
pub fn derive_claim(
    registry: &SchemeStatusRegistry,
    envelope: &Envelope,
) -> Result<Claim, ObjectError> {
    match envelope.kind {
        ObjectKind::Signature => {
            let scheme =
                agg_scheme(envelope.scheme).ok_or(ObjectError::UnknownScheme(envelope.scheme.0))?;
            // Guardrail 4: a proof states only the lattice leg of an account
            // policy.
            crate::core::constitution::guard::check_proof_statement(
                scheme.id,
                crate::core::constitution::guard::SignatureRole::AccountPolicyLattice,
            )
            .map_err(|_| ObjectError::Invalid)?;
            let signer = scheme
                .verify_object(registry, &envelope.payload, &envelope.tx_hash)
                .ok_or(ObjectError::Invalid)?;
            Ok(Claim::Sig {
                scheme: scheme.id,
                signer,
                msg_hash: envelope.tx_hash,
            })
        }
        ObjectKind::StarkProof => {
            if envelope.scheme != SchemeId(0) {
                return Err(ObjectError::Invalid);
            }
            let obj = StarkProofObject::decode(&envelope.payload)?;
            verify_vm_proof(envelope.domain, &obj)
        }
        ObjectKind::PcsOpening => {
            if envelope.scheme != SchemeId(0) {
                return Err(ObjectError::Invalid);
            }
            let obj = PcsOpeningObject::decode(&envelope.payload)?;
            verify_pcs_opening(&obj)
        }
    }
}
