//! LM-OTS (RFC 8554 section 4), SHA-256, `n = 32`.

use sha2::{Digest, Sha256};

use super::params::{OtsType, I_LEN, N};
use super::LmsError;

/// Domain separator of the public-key compression.
/// exposed for: RFC 8554 test vectors and independent verifiers.
pub(crate) const D_PBLC: u16 = 0x8080;
/// Domain separator of the message hash.
/// exposed for: RFC 8554 test vectors and independent verifiers.
pub(crate) const D_MESG: u16 = 0x8181;

/// `H(parts...)`.
pub(crate) fn h(parts: &[&[u8]]) -> [u8; N] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// `coef(S, i, w)`.
fn coef(s: &[u8], i: usize, w: u32) -> u32 {
    let w = w as usize;
    let mask = (1u32 << w) - 1;
    let byte = u32::from(s[i * w / 8]);
    let shift = 8 - (w * (i % (8 / w)) + w);
    (byte >> shift) & mask
}

/// `Q || Cksm(Q)`: the 34 bytes whose digits select the chain positions.
fn digits_source(ots: OtsType, q: &[u8; N]) -> [u8; N + 2] {
    let w = ots.w();
    let max = (1u32 << w) - 1;
    let count = N * 8 / w as usize;
    let mut sum: u32 = 0;
    for i in 0..count {
        sum += max - coef(q, i, w);
    }
    let cksm = (sum << ots.ls()) as u16;
    let mut out = [0u8; N + 2];
    out[..N].copy_from_slice(q);
    out[N..].copy_from_slice(&cksm.to_be_bytes());
    out
}

/// The chain positions a message selects.
fn positions(ots: OtsType, id: &[u8; I_LEN], q: u32, c: &[u8; N], msg: &[u8]) -> Vec<u32> {
    let digest = h(&[id, &q.to_be_bytes(), &D_MESG.to_be_bytes(), c, msg]);
    let source = digits_source(ots, &digest);
    (0..ots.p()).map(|i| coef(&source, i, ots.w())).collect()
}

/// Walk chain `i` from position `from` to position `to`.
fn chain(id: &[u8; I_LEN], q: u32, i: usize, from: u32, to: u32, start: [u8; N]) -> [u8; N] {
    let mut tmp = start;
    let i16 = (i as u16).to_be_bytes();
    let qb = q.to_be_bytes();
    for j in from..to {
        tmp = h(&[id, &qb, &i16, &[j as u8], &tmp]);
    }
    tmp
}

/// The secret value of chain `i` at leaf `q` (RFC 8554 Appendix A, with the
/// leaf's own seed in place of the master seed).
pub(crate) fn secret(id: &[u8; I_LEN], q: u32, i: usize, leaf_seed: &[u8; N]) -> [u8; N] {
    h(&[
        id,
        &q.to_be_bytes(),
        &(i as u16).to_be_bytes(),
        &[0xff],
        leaf_seed,
    ])
}

/// The randomizer `C` of leaf `q`. Deterministic: a leaf signs once.
pub(crate) fn randomizer(id: &[u8; I_LEN], q: u32, leaf_seed: &[u8; N]) -> [u8; N] {
    h(&[
        id,
        &q.to_be_bytes(),
        &0xfffd_u16.to_be_bytes(),
        &[0xff],
        leaf_seed,
    ])
}

/// The LM-OTS public key hash `K` of leaf `q`.
pub(crate) fn public_key(ots: OtsType, id: &[u8; I_LEN], q: u32, leaf_seed: &[u8; N]) -> [u8; N] {
    let top = (1u32 << ots.w()) - 1;
    let mut hasher = Sha256::new();
    hasher.update(id);
    hasher.update(q.to_be_bytes());
    hasher.update(D_PBLC.to_be_bytes());
    for i in 0..ots.p() {
        hasher.update(chain(id, q, i, 0, top, secret(id, q, i, leaf_seed)));
    }
    hasher.finalize().into()
}

/// Sign `msg` at leaf `q`: `u32str(type) || C || y[0] || ... || y[p-1]`.
pub(crate) fn sign(
    ots: OtsType,
    id: &[u8; I_LEN],
    q: u32,
    leaf_seed: &[u8; N],
    msg: &[u8],
) -> Vec<u8> {
    let c = randomizer(id, q, leaf_seed);
    let mut out = Vec::with_capacity(ots.signature_len());
    out.extend_from_slice(&ots.code().to_be_bytes());
    out.extend_from_slice(&c);
    for (i, a) in positions(ots, id, q, &c, msg).into_iter().enumerate() {
        out.extend_from_slice(&chain(id, q, i, 0, a, secret(id, q, i, leaf_seed)));
    }
    out
}

/// RFC 8554 Algorithm 4b: the candidate public key hash of an LM-OTS
/// signature.
///
/// # Errors
///
/// [`LmsError::Malformed`] when the type or the length does not match.
pub(crate) fn candidate(
    expected: OtsType,
    id: &[u8; I_LEN],
    q: u32,
    sig: &[u8],
    msg: &[u8],
) -> Result<[u8; N], LmsError> {
    if sig.len() < 4 {
        return Err(LmsError::Malformed("short LM-OTS signature"));
    }
    let code = u32::from_be_bytes([sig[0], sig[1], sig[2], sig[3]]);
    if OtsType::from_code(code) != Some(expected) {
        return Err(LmsError::Malformed("LM-OTS type does not match the key"));
    }
    if sig.len() != expected.signature_len() {
        return Err(LmsError::Malformed("LM-OTS signature length"));
    }
    let mut c = [0u8; N];
    c.copy_from_slice(&sig[4..4 + N]);
    let top = (1u32 << expected.w()) - 1;
    let mut hasher = Sha256::new();
    hasher.update(id);
    hasher.update(q.to_be_bytes());
    hasher.update(D_PBLC.to_be_bytes());
    for (i, a) in positions(expected, id, q, &c, msg).into_iter().enumerate() {
        let at = 4 + N + i * N;
        let mut y = [0u8; N];
        y.copy_from_slice(&sig[at..at + N]);
        hasher.update(chain(id, q, i, a, top, y));
    }
    Ok(hasher.finalize().into())
}

#[cfg(test)]
mod ots_tests {
    use super::*;

    #[test]
    fn coef_reads_the_rfc_example() {
        // RFC 8554 section 3.1.3: S = 0x1234.
        let s = [0x12, 0x34];
        assert_eq!(coef(&s, 7, 1), 0);
        assert_eq!(coef(&s, 0, 4), 1);
        assert_eq!(coef(&s, 1, 4), 2);
        assert_eq!(coef(&s, 3, 4), 4);
        assert_eq!(coef(&s, 0, 8), 0x12);
    }

    #[test]
    fn a_signature_verifies_and_a_changed_message_does_not() {
        for ots in [OtsType::W1, OtsType::W2, OtsType::W4, OtsType::W8] {
            let id = [7u8; I_LEN];
            let seed = [9u8; N];
            let k = public_key(ots, &id, 3, &seed);
            let sig = sign(ots, &id, 3, &seed, b"lock");
            assert_eq!(sig.len(), ots.signature_len());
            assert_eq!(candidate(ots, &id, 3, &sig, b"lock"), Ok(k));
            assert_ne!(candidate(ots, &id, 3, &sig, b"lack"), Ok(k));
            assert_ne!(candidate(ots, &id, 4, &sig, b"lock"), Ok(k));
        }
    }

    #[test]
    fn the_checksum_excludes_domination() {
        // Raising any message digit lowers the checksum, so no digit vector
        // of one message dominates that of another. Exhaustive on w = 8 for
        // single-digit raises of a fixed digest.
        let ots = OtsType::W8;
        let base = [0x10u8; N];
        let src = digits_source(ots, &base);
        for i in 0..N {
            let mut raised = base;
            raised[i] = 0x11;
            let other = digits_source(ots, &raised);
            assert!(other[N..] < src[N..], "checksum did not drop for digit {i}");
        }
    }
}
