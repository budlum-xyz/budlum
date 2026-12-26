//! The wire and storage encoding of an LDF certificate.
//!
//! A certificate of a large lane A set is a few hundred kilobytes (one BUDL L5
//! signature per lane A signer, one LMS signature per committee seat), so it
//! travels between peers as numbered chunks of [`LDF_CHUNK_BYTES`] and is
//! stored under one key per checkpoint height. Every decode is bounded before
//! it allocates: the bound follows from the member count the receiver
//! accepts, never from the bytes the sender announces.

use bincode::Options;

use super::certificate::LdfCertificate;

/// Version byte in front of every encoded certificate.
const LDF_WIRE_VERSION: u8 = 1;
/// Bytes of one transfer chunk.
pub const LDF_CHUNK_BYTES: usize = 256 * 1024;
/// The largest lane signature either lane can carry: BUDL L5 (2,676 bytes)
/// on lane A and LMS H20 (2,828 bytes), the largest height a lane B key file
/// accepts, rounded up.
pub const MAX_LANE_SIGNATURE_BYTES: usize = 4_096;
const _: () = assert!(
    budlum_budl::BudlSignature::<budlum_budl::ParamsL5>::encoded_len() <= MAX_LANE_SIGNATURE_BYTES
        && budlum_budl::lms::LmsHeight::H20.signature_len() <= MAX_LANE_SIGNATURE_BYTES
);
/// Bytes of a certificate besides its attestations: the subject and the
/// length prefixes.
const SUBJECT_BYTES: usize = 1_024;
/// Bytes of one attestation besides its signature: member id and length
/// prefix.
const ATTESTATION_OVERHEAD: usize = 32 + 8;

/// The largest encoded certificate for `members` attestations across both
/// lanes.
#[must_use]
pub const fn ldf_certificate_max_bytes(members: usize) -> usize {
    1 + SUBJECT_BYTES + members * (ATTESTATION_OVERHEAD + MAX_LANE_SIGNATURE_BYTES)
}

fn options(limit: usize) -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(limit as u64)
}

impl LdfCertificate {
    /// The versioned wire encoding.
    ///
    /// # Errors
    ///
    /// The encoder's refusal, as text.
    pub fn to_wire(&self) -> Result<Vec<u8>, String> {
        let body = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .serialize(self)
            .map_err(|e| format!("LDF certificate does not encode: {e}"))?;
        let mut out = Vec::with_capacity(1 + body.len());
        out.push(LDF_WIRE_VERSION);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decode a certificate of at most `max_members` attestations.
    ///
    /// # Errors
    ///
    /// A wrong version, more bytes than the bound allows, trailing bytes or a
    /// body that does not decode.
    pub fn from_wire(bytes: &[u8], max_members: usize) -> Result<Self, String> {
        let limit = ldf_certificate_max_bytes(max_members);
        if bytes.len() > limit {
            return Err(format!(
                "LDF certificate of {} bytes exceeds the bound of {limit}",
                bytes.len()
            ));
        }
        let (version, body) = bytes
            .split_first()
            .ok_or_else(|| "LDF certificate is empty".to_string())?;
        if *version != LDF_WIRE_VERSION {
            return Err(format!("LDF certificate wire version {version} is unknown"));
        }
        let cert: Self = options(limit)
            .deserialize(body)
            .map_err(|e| format!("LDF certificate does not decode: {e}"))?;
        if cert.lane_a.len() + cert.lane_b.len() > max_members {
            return Err("LDF certificate carries more attestations than the bound".into());
        }
        Ok(cert)
    }

    /// The checkpoint block hash in the chain's hex form.
    #[must_use]
    pub fn block_hash_hex(&self) -> String {
        hex::encode(self.subject.block_hash)
    }
}

/// Reassembles a certificate from numbered chunks, bounded by the member count
/// before the first chunk is stored.
#[derive(Debug)]
pub struct LdfCertificateAssembler {
    max_members: usize,
    expected_chunks: usize,
    chunks: Vec<Option<Vec<u8>>>,
    received_bytes: usize,
}

impl LdfCertificateAssembler {
    /// A new assembler for a certificate announced as `chunk_count` chunks.
    ///
    /// # Errors
    ///
    /// The announced count is zero or more than the bound allows.
    pub fn new(max_members: usize, chunk_count: usize) -> Result<Self, String> {
        let max_chunks = ldf_certificate_max_bytes(max_members).div_ceil(LDF_CHUNK_BYTES);
        if chunk_count == 0 || chunk_count > max_chunks {
            return Err(format!(
                "LDF certificate announced as {chunk_count} chunks, the bound allows 1 to {max_chunks}"
            ));
        }
        Ok(Self {
            max_members,
            expected_chunks: chunk_count,
            chunks: vec![None; chunk_count],
            received_bytes: 0,
        })
    }

    /// Store chunk `index`. A repeated index is refused.
    ///
    /// # Errors
    ///
    /// Out-of-range index, repeated index, or an oversize chunk.
    pub fn push(&mut self, index: usize, chunk: Vec<u8>) -> Result<(), String> {
        if chunk.len() > LDF_CHUNK_BYTES {
            return Err("LDF certificate chunk exceeds the chunk size".into());
        }
        let slot = self
            .chunks
            .get_mut(index)
            .ok_or_else(|| format!("LDF certificate chunk index {index} is out of range"))?;
        if slot.is_some() {
            return Err(format!("LDF certificate chunk {index} arrived twice"));
        }
        self.received_bytes += chunk.len();
        *slot = Some(chunk);
        Ok(())
    }

    /// Whether every chunk has arrived.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.chunks.iter().all(Option::is_some)
    }

    /// The decoded certificate once every chunk is in.
    ///
    /// # Errors
    ///
    /// A missing chunk, a short chunk that is not the last, or bytes that do
    /// not decode.
    pub fn finish(self) -> Result<LdfCertificate, String> {
        let mut bytes = Vec::with_capacity(self.received_bytes);
        for (i, chunk) in self.chunks.into_iter().enumerate() {
            let chunk = chunk.ok_or_else(|| format!("LDF certificate chunk {i} is missing"))?;
            if i + 1 < self.expected_chunks && chunk.len() != LDF_CHUNK_BYTES {
                return Err(format!(
                    "LDF certificate chunk {i} is short but not the last"
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        LdfCertificate::from_wire(&bytes, self.max_members)
    }
}

#[cfg(test)]
mod tests {
    /// Every lane signature a member can produce fits the cap the decoder
    /// refuses above: BUDL L5 on lane A, and every LMS height a lane B key
    /// may use, H20 the largest.
    #[test]
    fn the_lane_signature_cap_holds_the_largest_signature_of_either_lane() {
        use budlum_budl::lms::LmsHeight;
        let lane_a = budlum_budl::BudlSignature::<budlum_budl::ParamsL5>::encoded_len();
        assert_eq!(lane_a, 2_676);
        assert!(lane_a <= super::MAX_LANE_SIGNATURE_BYTES);
        for height in [
            LmsHeight::H5,
            LmsHeight::H10,
            LmsHeight::H15,
            LmsHeight::H20,
        ] {
            assert!(height.signature_len() <= super::MAX_LANE_SIGNATURE_BYTES);
        }
        assert_eq!(LmsHeight::H20.signature_len(), 2_828);
    }

    use super::*;
    use crate::consensus::ldf::certificate::tests::{certify, lanes, subject};

    #[test]
    fn a_certificate_round_trips_through_chunks() {
        let mut l = lanes(3);
        let s = subject(&l, 10, 1);
        let cert = certify(&mut l, s, 3, 3);
        let wire = cert.to_wire().unwrap();
        assert_eq!(LdfCertificate::from_wire(&wire, 6).unwrap(), cert);
        let chunks: Vec<_> = wire.chunks(LDF_CHUNK_BYTES).collect();
        let mut asm = LdfCertificateAssembler::new(6, chunks.len()).unwrap();
        for (i, c) in chunks.iter().enumerate() {
            asm.push(i, c.to_vec()).unwrap();
        }
        assert!(asm.is_complete());
        assert_eq!(asm.finish().unwrap(), cert);
    }

    #[test]
    fn bounds_hold_before_decoding() {
        let mut l = lanes(3);
        let s = subject(&l, 10, 1);
        let cert = certify(&mut l, s, 3, 3);
        let wire = cert.to_wire().unwrap();
        assert!(LdfCertificate::from_wire(&wire, 5).is_err());
        let mut bad = wire.clone();
        bad[0] = 9;
        assert!(LdfCertificate::from_wire(&bad, 6).is_err());
        let mut trailing = wire;
        trailing.push(0);
        assert!(LdfCertificate::from_wire(&trailing, 6).is_err());
        assert!(LdfCertificateAssembler::new(6, 0).is_err());
        assert!(LdfCertificateAssembler::new(6, 1_000).is_err());
    }
}
