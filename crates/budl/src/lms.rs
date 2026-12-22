//! LMS over SHA-256: the hash signature of the work lane (lane B).
//!
//! Budlum's two local lanes sign with two different hash families, so a
//! break of one family alone forges nothing: lane A signs with BUDL over
//! SHAKE-256 ([`crate::CanonicalHash`]) and lane B signs with this LMS
//! construction over SHA-256. The byte layout follows RFC 8554 (Leighton-Micali
//! hash-based signatures) with the parameter sets
//! `LMOTS_SHA256_N32_W4` and `LMS_SHA256_M32_H{5,10,15,20}`; the private key is
//! derived from a 32-byte seed by the pseudorandom key generation of RFC 8554
//! appendix A.
//!
//! LMS is stateful: every leaf `q` signs once. [`LmsSigner`] keeps the next
//! unused leaf and refuses to sign once the tree is spent; the chain keeps
//! each work-lane member's leaf counter (`work_lane_v1`) and refuses a
//! signature whose leaf is not above the last one it accepted, so a leaf
//! reused by a buggy or malicious signer is caught on the chain too.
//!
//! Sizes for `W4`, `H20`, the height of a production key: public key 56
//! bytes, signature `4 + (4 + 32 + 67 * 32) + 4 + 20 * 32 = 2,828` bytes; the
//! signer keeps the whole tree, `2^21` nodes of 32 bytes (64 MiB).

use alloc::vec::Vec;

use sha2::{Digest, Sha256};

/// Hash output length `n = m = 32`.
pub const N: usize = 32;
/// Winternitz parameter of `LMOTS_SHA256_N32_W4`.
pub const W: u32 = 4;
/// Chain count of `LMOTS_SHA256_N32_W4`.
pub const P: usize = 67;
/// Checksum left shift of `LMOTS_SHA256_N32_W4`.
const LS: u32 = 4;
/// RFC 8554 type code of `LMOTS_SHA256_N32_W4`.
const LMOTS_SHA256_N32_W4: u32 = 3;

const D_PBLC: u16 = 0x8080;
const D_MESG: u16 = 0x8181;
const D_LEAF: u16 = 0x8282;
const D_INTR: u16 = 0x8383;
/// PRF index of the per-signature randomizer `C` (RFC 8554 appendix A).
const C_INDEX: u16 = 0xFFFD;

/// An LMS tree height and its RFC 8554 type code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LmsHeight {
    /// `LMS_SHA256_M32_H5`: 32 signatures. Tests and development keys.
    H5,
    /// `LMS_SHA256_M32_H10`: 1,024 signatures.
    H10,
    /// `LMS_SHA256_M32_H15`: 32,768 signatures.
    H15,
    /// `LMS_SHA256_M32_H20`: 1,048,576 signatures. The production height.
    H20,
}

impl LmsHeight {
    /// The tree height `h`.
    #[must_use]
    pub const fn height(self) -> u32 {
        match self {
            Self::H5 => 5,
            Self::H10 => 10,
            Self::H15 => 15,
            Self::H20 => 20,
        }
    }

    /// The RFC 8554 type code.
    #[must_use]
    const fn type_code(self) -> u32 {
        match self {
            Self::H5 => 5,
            Self::H10 => 6,
            Self::H15 => 7,
            Self::H20 => 8,
        }
    }

    /// The height a type code names.
    #[must_use]
    const fn from_type_code(code: u32) -> Option<Self> {
        match code {
            5 => Some(Self::H5),
            6 => Some(Self::H10),
            7 => Some(Self::H15),
            8 => Some(Self::H20),
            _ => None,
        }
    }

    /// How many signatures one tree gives.
    #[must_use]
    pub const fn leaves(self) -> u32 {
        1 << self.height()
    }

    /// The encoded signature length.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        4 + (4 + N + P * N) + 4 + (self.height() as usize) * N
    }
}

/// Encoded public key length: `u32 lms_type || u32 ots_type || I(16) || T[1](32)`.
pub const PUBLIC_KEY_LEN: usize = 4 + 4 + 16 + N;

/// Why an LMS operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LmsError {
    /// Every leaf of the tree has signed.
    Exhausted,
    /// The encoding is malformed: length or type code.
    BadEncoding,
    /// The signature did not verify.
    Rejected,
}

/// An LMS public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LmsPublicKey {
    /// The tree height.
    pub height: LmsHeight,
    /// The key identifier `I`.
    pub identifier: [u8; 16],
    /// The tree root `T[1]`.
    pub root: [u8; N],
}

impl LmsPublicKey {
    /// The RFC 8554 encoding.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut out = [0u8; PUBLIC_KEY_LEN];
        out[0..4].copy_from_slice(&self.height.type_code().to_be_bytes());
        out[4..8].copy_from_slice(&LMOTS_SHA256_N32_W4.to_be_bytes());
        out[8..24].copy_from_slice(&self.identifier);
        out[24..].copy_from_slice(&self.root);
        out
    }

    /// Decode the RFC 8554 encoding.
    ///
    /// # Errors
    ///
    /// [`LmsError::BadEncoding`] for a wrong length or an unknown type code.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LmsError> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(LmsError::BadEncoding);
        }
        let height =
            LmsHeight::from_type_code(be_u32(&bytes[0..4])).ok_or(LmsError::BadEncoding)?;
        if be_u32(&bytes[4..8]) != LMOTS_SHA256_N32_W4 {
            return Err(LmsError::BadEncoding);
        }
        let mut identifier = [0u8; 16];
        identifier.copy_from_slice(&bytes[8..24]);
        let mut root = [0u8; N];
        root.copy_from_slice(&bytes[24..]);
        Ok(Self {
            height,
            identifier,
            root,
        })
    }
}

fn be_u32(bytes: &[u8]) -> u32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&bytes[..4]);
    u32::from_be_bytes(b)
}

fn sha256(parts: &[&[u8]]) -> [u8; N] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn prf(identifier: &[u8; 16], q: u32, i: u16, seed: &[u8; 32]) -> [u8; N] {
    sha256(&[
        identifier,
        &q.to_be_bytes(),
        &i.to_be_bytes(),
        &[0xFF],
        seed,
    ])
}

/// Winternitz digit `i` of `s` (`w = 4`: one nibble).
fn coef(s: &[u8], i: usize) -> u32 {
    let byte = s[i / 2];
    let nibble = if i.is_multiple_of(2) {
        byte >> 4
    } else {
        byte & 0x0F
    };
    u32::from(nibble)
}

/// The `p` digits a message hash `Q` is signed with: `Q || Cksm(Q)`.
fn digits(q_hash: &[u8; N]) -> [u32; P] {
    let max = (1u32 << W) - 1;
    let mut sum = 0u32;
    for i in 0..(N * 8 / W as usize) {
        sum += max - coef(q_hash, i);
    }
    let cksm = (sum << LS) as u16;
    let mut ext = [0u8; N + 2];
    ext[..N].copy_from_slice(q_hash);
    ext[N..].copy_from_slice(&cksm.to_be_bytes());
    let mut out = [0u32; P];
    for (i, d) in out.iter_mut().enumerate() {
        *d = coef(&ext, i);
    }
    out
}

fn chain(identifier: &[u8; 16], q: u32, i: u16, from: u32, to: u32, start: [u8; N]) -> [u8; N] {
    let mut tmp = start;
    for j in from..to {
        tmp = sha256(&[
            identifier,
            &q.to_be_bytes(),
            &i.to_be_bytes(),
            &[u8::try_from(j).unwrap_or(u8::MAX)],
            &tmp,
        ]);
    }
    tmp
}

fn message_hash(identifier: &[u8; 16], q: u32, c: &[u8; N], message: &[u8]) -> [u8; N] {
    sha256(&[
        identifier,
        &q.to_be_bytes(),
        &D_MESG.to_be_bytes(),
        c,
        message,
    ])
}

fn ots_public_hash(identifier: &[u8; 16], q: u32, seed: &[u8; 32]) -> [u8; N] {
    let max = (1u32 << W) - 1;
    let mut h = Sha256::new();
    h.update(identifier);
    h.update(q.to_be_bytes());
    h.update(D_PBLC.to_be_bytes());
    for i in 0..P {
        let idx = u16::try_from(i).unwrap_or(u16::MAX);
        let x = prf(identifier, q, idx, seed);
        h.update(chain(identifier, q, idx, 0, max, x));
    }
    h.finalize().into()
}

fn leaf_node(identifier: &[u8; 16], node: u32, ots_hash: &[u8; N]) -> [u8; N] {
    sha256(&[
        identifier,
        &node.to_be_bytes(),
        &D_LEAF.to_be_bytes(),
        ots_hash,
    ])
}

fn inner_node(identifier: &[u8; 16], node: u32, left: &[u8; N], right: &[u8; N]) -> [u8; N] {
    sha256(&[
        identifier,
        &node.to_be_bytes(),
        &D_INTR.to_be_bytes(),
        left,
        right,
    ])
}

/// A stateful LMS signer.
#[derive(Clone)]
pub struct LmsSigner {
    seed: [u8; 32],
    public: LmsPublicKey,
    /// `T[r]` for every node `r` in `1..2^(h+1)`; index 0 is unused.
    nodes: Vec<[u8; N]>,
    next_leaf: u32,
}

impl core::fmt::Debug for LmsSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LmsSigner")
            .field("public", &self.public)
            .field("next_leaf", &self.next_leaf)
            .finish_non_exhaustive()
    }
}

impl LmsSigner {
    /// Derive the whole tree from `seed` and `identifier`, starting at leaf 0.
    #[must_use]
    pub fn new(height: LmsHeight, seed: [u8; 32], identifier: [u8; 16]) -> Self {
        Self::resume(height, seed, identifier, 0)
    }

    /// Derive the tree and continue at `next_leaf`, for a signer whose
    /// earlier leaves are spent. Resuming below the real counter reuses
    /// leaves; the chain refuses those signatures.
    #[must_use]
    pub fn resume(height: LmsHeight, seed: [u8; 32], identifier: [u8; 16], next_leaf: u32) -> Self {
        let leaves = height.leaves();
        let mut nodes = alloc::vec![[0u8; N]; 2 * leaves as usize];
        for q in 0..leaves {
            let r = leaves + q;
            nodes[r as usize] = leaf_node(&identifier, r, &ots_public_hash(&identifier, q, &seed));
        }
        for r in (1..leaves).rev() {
            let left = nodes[2 * r as usize];
            let right = nodes[2 * r as usize + 1];
            nodes[r as usize] = inner_node(&identifier, r, &left, &right);
        }
        let public = LmsPublicKey {
            height,
            identifier,
            root: nodes[1],
        };
        Self {
            seed,
            public,
            nodes,
            next_leaf,
        }
    }

    /// The public key.
    #[must_use]
    pub const fn public(&self) -> &LmsPublicKey {
        &self.public
    }

    /// The next unused leaf.
    #[must_use]
    pub const fn next_leaf(&self) -> u32 {
        self.next_leaf
    }

    /// Continue at `leaf`, for a signer that learns its key signed elsewhere
    /// up to there. A signer already above `leaf` stays where it is: a spent
    /// leaf is never opened again.
    pub const fn skip_to(&mut self, leaf: u32) {
        if leaf > self.next_leaf {
            self.next_leaf = leaf;
        }
    }

    /// Signatures left.
    #[must_use]
    pub const fn remaining(&self) -> u32 {
        self.public.height.leaves().saturating_sub(self.next_leaf)
    }

    /// Sign `message` with the next leaf and spend it.
    ///
    /// # Errors
    ///
    /// [`LmsError::Exhausted`] once every leaf has signed.
    pub fn sign(&mut self, message: &[u8]) -> Result<Vec<u8>, LmsError> {
        let height = self.public.height;
        let q = self.next_leaf;
        if q >= height.leaves() {
            return Err(LmsError::Exhausted);
        }
        self.next_leaf += 1;
        let id = self.public.identifier;
        let c = prf(&id, q, C_INDEX, &self.seed);
        let qh = message_hash(&id, q, &c, message);
        let a = digits(&qh);
        let mut out = Vec::with_capacity(height.signature_len());
        out.extend_from_slice(&q.to_be_bytes());
        out.extend_from_slice(&LMOTS_SHA256_N32_W4.to_be_bytes());
        out.extend_from_slice(&c);
        for (i, digit) in a.iter().enumerate() {
            let idx = u16::try_from(i).unwrap_or(u16::MAX);
            let x = prf(&id, q, idx, &self.seed);
            out.extend_from_slice(&chain(&id, q, idx, 0, *digit, x));
        }
        out.extend_from_slice(&height.type_code().to_be_bytes());
        let mut r = height.leaves() + q;
        for _ in 0..height.height() {
            out.extend_from_slice(&self.nodes[(r ^ 1) as usize]);
            r /= 2;
        }
        Ok(out)
    }
}

/// This function is exposed for the tests in `src/aggregation/agg_key.rs`.
///
/// The leaf a signature names, without verifying it.
///
/// # Errors
///
/// [`LmsError::BadEncoding`] for a signature shorter than four bytes.
pub fn signature_leaf(signature: &[u8]) -> Result<u32, LmsError> {
    if signature.len() < 4 {
        return Err(LmsError::BadEncoding);
    }
    Ok(be_u32(&signature[0..4]))
}

/// Verify `signature` over `message` under `public`, and return its leaf.
///
/// # Errors
///
/// [`LmsError::BadEncoding`] for a malformed signature and
/// [`LmsError::Rejected`] for one that does not verify.
pub fn verify(public: &LmsPublicKey, message: &[u8], signature: &[u8]) -> Result<u32, LmsError> {
    let height = public.height;
    if signature.len() != height.signature_len() {
        return Err(LmsError::BadEncoding);
    }
    let q = be_u32(&signature[0..4]);
    if q >= height.leaves() || be_u32(&signature[4..8]) != LMOTS_SHA256_N32_W4 {
        return Err(LmsError::BadEncoding);
    }
    let mut c = [0u8; N];
    c.copy_from_slice(&signature[8..8 + N]);
    let ys = &signature[8 + N..8 + N + P * N];
    let rest = &signature[8 + N + P * N..];
    if be_u32(&rest[0..4]) != height.type_code() {
        return Err(LmsError::BadEncoding);
    }
    let path = &rest[4..];
    let id = public.identifier;
    let a = digits(&message_hash(&id, q, &c, message));
    let max = (1u32 << W) - 1;
    let mut h = Sha256::new();
    h.update(id);
    h.update(q.to_be_bytes());
    h.update(D_PBLC.to_be_bytes());
    for (i, digit) in a.iter().enumerate() {
        let mut y = [0u8; N];
        y.copy_from_slice(&ys[i * N..(i + 1) * N]);
        let idx = u16::try_from(i).unwrap_or(u16::MAX);
        h.update(chain(&id, q, idx, *digit, max, y));
    }
    let kc: [u8; N] = h.finalize().into();
    let mut node = height.leaves() + q;
    let mut tmp = leaf_node(&id, node, &kc);
    for level in 0..height.height() as usize {
        let mut sibling = [0u8; N];
        sibling.copy_from_slice(&path[level * N..(level + 1) * N]);
        tmp = if node % 2 == 1 {
            inner_node(&id, node / 2, &sibling, &tmp)
        } else {
            inner_node(&id, node / 2, &tmp, &sibling)
        };
        node /= 2;
    }
    if tmp == public.root {
        Ok(q)
    } else {
        Err(LmsError::Rejected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer() -> LmsSigner {
        LmsSigner::new(LmsHeight::H5, [7u8; 32], [9u8; 16])
    }

    #[test]
    fn every_leaf_signs_once_and_verifies() {
        let mut s = signer();
        let pk = *s.public();
        assert_eq!(LmsPublicKey::from_bytes(&pk.to_bytes()), Ok(pk));
        for q in 0..LmsHeight::H5.leaves() {
            let sig = s.sign(b"checkpoint").unwrap();
            assert_eq!(sig.len(), LmsHeight::H5.signature_len());
            assert_eq!(verify(&pk, b"checkpoint", &sig), Ok(q));
            assert_eq!(signature_leaf(&sig), Ok(q));
        }
        assert_eq!(s.sign(b"one more"), Err(LmsError::Exhausted));
    }

    /// A signer goes forward to a leaf and never back, and past its last leaf
    /// it signs nothing.
    #[test]
    fn a_signer_skips_forward_only() {
        let mut s = signer();
        s.skip_to(5);
        assert_eq!(signature_leaf(&s.sign(b"checkpoint").unwrap()), Ok(5));
        for behind in [0, 5, 6] {
            s.skip_to(behind);
            assert_eq!(s.next_leaf(), 6);
        }
        assert_eq!(s.remaining(), LmsHeight::H5.leaves() - 6);
        s.skip_to(u32::MAX);
        assert_eq!(s.remaining(), 0);
        assert_eq!(s.sign(b"one more"), Err(LmsError::Exhausted));
    }

    #[test]
    fn a_changed_message_key_or_byte_is_refused() {
        let mut s = signer();
        let pk = *s.public();
        let sig = s.sign(b"subject").unwrap();
        assert_eq!(verify(&pk, b"other", &sig), Err(LmsError::Rejected));
        let other = *LmsSigner::new(LmsHeight::H5, [8u8; 32], [9u8; 16]).public();
        assert_eq!(verify(&other, b"subject", &sig), Err(LmsError::Rejected));
        for pos in [10usize, 8 + N + 5, sig.len() - 1] {
            let mut bad = sig.clone();
            bad[pos] ^= 1;
            assert_eq!(verify(&pk, b"subject", &bad), Err(LmsError::Rejected));
        }
        assert_eq!(
            verify(&pk, b"subject", &sig[1..]),
            Err(LmsError::BadEncoding)
        );
    }

    #[test]
    fn the_signatures_have_the_documented_sizes() {
        assert_eq!(LmsHeight::H10.signature_len(), 2_508);
        assert_eq!(LmsHeight::H20.signature_len(), 2_828);
        assert_eq!(LmsHeight::H20.leaves(), 1 << 20);
        assert_eq!(PUBLIC_KEY_LEN, 56);
    }

    #[test]
    fn every_height_has_its_rfc_8554_type_code() {
        for (height, code) in [
            (LmsHeight::H5, 5),
            (LmsHeight::H10, 6),
            (LmsHeight::H15, 7),
            (LmsHeight::H20, 8),
        ] {
            assert_eq!(height.type_code(), code);
            assert_eq!(LmsHeight::from_type_code(code), Some(height));
        }
        assert_eq!(LmsHeight::from_type_code(9), None);
    }
}
