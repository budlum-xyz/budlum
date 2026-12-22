//! LMS over SHA-256: the hash signature of the work lane (lane B).
//!
//! Budlum's two local lanes sign with two different hash families, so a
//! break of one family alone forges nothing: lane A signs with BUDL over
//! SHAKE-256 ([`crate::CanonicalHash`]) and lane B signs with this LMS
//! construction over SHA-256. The byte layout follows RFC 8554 (Leighton-Micali
//! hash-based signatures) with the one-time parameter sets
//! `LMOTS_SHA256_N32_W8` (type 4, the production lane B row `LMS_SHA256_W8`)
//! and `LMOTS_SHA256_N32_W4` (type 3, the reserved row `LMS_SHA256`), and the
//! tree sets `LMS_SHA256_M32_H{5,10,15,20}`; the private key is derived from
//! a 32-byte seed by the pseudorandom key generation of RFC 8554 appendix A.
//! The implementation is checked byte for byte against the published test
//! cases of RFC 8554 appendix F, which come from an independent
//! implementation.
//!
//! LMS is stateful: every leaf `q` signs once. [`LmsSigner`] keeps the next
//! unused leaf and refuses to sign once the tree is spent; the chain keeps
//! each work-lane member's leaf counter (`work_lane_v1`) and refuses a
//! signature whose leaf is not above the last one it accepted, so a leaf
//! reused by a buggy or malicious signer is caught on the chain too.
//!
//! Leaf rule: a lane B key signs leaf `q = 2 * (slot - era_start) + role`
//! ([`LmsSigner::sign_leaf`]), the same slot clock as lane A; the signer
//! keeps no counter file, only the floor below which it never signs again.
//!
//! Sizes for `W8`, `H20`, the production key: public key 56 bytes, signature
//! `4 + (4 + 32 + 34 * 32) + 4 + 20 * 32 = 1,772` bytes. For `W4`: 2,828
//! bytes. The signer keeps the whole tree, `2^21` nodes of 32 bytes (64 MiB).

use alloc::vec::Vec;

use sha2::{Digest, Sha256};

/// Hash output length `n = m = 32`.
pub const N: usize = 32;
/// Winternitz parameter of `LMOTS_SHA256_N32_W4`.
pub const W: u32 = 4;
/// Chain count of `LMOTS_SHA256_N32_W4`.
pub const P: usize = 67;
/// The largest chain count of any one-time type (`W4`).
const MAX_P: usize = 67;

const D_PBLC: u16 = 0x8080;
const D_MESG: u16 = 0x8181;
const D_LEAF: u16 = 0x8282;
const D_INTR: u16 = 0x8383;
/// PRF index of the per-signature randomizer `C` (RFC 8554 appendix A).
const C_INDEX: u16 = 0xFFFD;

/// An LM-OTS parameter set and its RFC 8554 type code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LmotsType {
    /// `LMOTS_SHA256_N32_W4` (type 3): the reserved row `LMS_SHA256`.
    W4,
    /// `LMOTS_SHA256_N32_W8` (type 4): the production row `LMS_SHA256_W8`.
    W8,
}

impl LmotsType {
    /// The Winternitz parameter `w` in bits.
    #[must_use]
    pub const fn w(self) -> u32 {
        match self {
            Self::W4 => 4,
            Self::W8 => 8,
        }
    }

    /// The chain count `p`.
    #[must_use]
    pub const fn p(self) -> usize {
        match self {
            Self::W4 => 67,
            Self::W8 => 34,
        }
    }

    /// The checksum left shift `ls`.
    #[must_use]
    const fn ls(self) -> u32 {
        match self {
            Self::W4 => 4,
            Self::W8 => 0,
        }
    }

    /// The RFC 8554 type code.
    #[must_use]
    pub const fn type_code(self) -> u32 {
        match self {
            Self::W4 => 3,
            Self::W8 => 4,
        }
    }

    /// The type a code names.
    #[must_use]
    pub const fn from_type_code(code: u32) -> Option<Self> {
        match code {
            3 => Some(Self::W4),
            4 => Some(Self::W8),
            _ => None,
        }
    }

    /// The encoded one-time signature length: `4 + n * (p + 1)`.
    #[must_use]
    pub const fn ots_len(self) -> usize {
        4 + N * (self.p() + 1)
    }
}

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

    /// The encoded signature length of the reserved `W4` one-time type.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        self.signature_len_with(LmotsType::W4)
    }

    /// The encoded signature length with one-time type `ots`:
    /// `4 + ots_len + 4 + h * m`.
    #[must_use]
    pub const fn signature_len_with(self, ots: LmotsType) -> usize {
        4 + ots.ots_len() + 4 + (self.height() as usize) * N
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
    /// The one-time type.
    pub ots: LmotsType,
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
        out[4..8].copy_from_slice(&self.ots.type_code().to_be_bytes());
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
        let ots = LmotsType::from_type_code(be_u32(&bytes[4..8])).ok_or(LmsError::BadEncoding)?;
        let mut identifier = [0u8; 16];
        identifier.copy_from_slice(&bytes[8..24]);
        let mut root = [0u8; N];
        root.copy_from_slice(&bytes[24..]);
        Ok(Self {
            height,
            ots,
            identifier,
            root,
        })
    }

    /// The encoded signature length under this key.
    #[must_use]
    pub const fn signature_len(&self) -> usize {
        self.height.signature_len_with(self.ots)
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

/// Winternitz digit `i` of `s` for `w` bits per digit (RFC 8554 `coef`).
fn coef(s: &[u8], i: usize, w: u32) -> u32 {
    let w = w as usize;
    let per_byte = 8 / w;
    let byte = s[i * w / 8];
    let shift = 8 - (w * (i % per_byte) + w);
    u32::from((byte >> shift) & ((1u16 << w) - 1) as u8)
}

/// The `p` digits a message hash `Q` is signed with: `Q || Cksm(Q)`.
fn digits(ots: LmotsType, q_hash: &[u8; N]) -> [u32; MAX_P] {
    let w = ots.w();
    let max = (1u32 << w) - 1;
    let mut sum = 0u32;
    for i in 0..(N * 8 / w as usize) {
        sum += max - coef(q_hash, i, w);
    }
    let cksm = (sum << ots.ls()) as u16;
    let mut ext = [0u8; N + 2];
    ext[..N].copy_from_slice(q_hash);
    ext[N..].copy_from_slice(&cksm.to_be_bytes());
    let mut out = [0u32; MAX_P];
    for (i, d) in out.iter_mut().take(ots.p()).enumerate() {
        *d = coef(&ext, i, w);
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

fn ots_public_hash(ots: LmotsType, identifier: &[u8; 16], q: u32, seed: &[u8; 32]) -> [u8; N] {
    let max = (1u32 << ots.w()) - 1;
    let mut h = Sha256::new();
    h.update(identifier);
    h.update(q.to_be_bytes());
    h.update(D_PBLC.to_be_bytes());
    for i in 0..ots.p() {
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
    /// The lowest leaf this signer may still sign.
    next_leaf: u32,
    /// Leaves at or above `next_leaf` already signed (the other role of the
    /// current slot signed out of order).
    spent_ahead: alloc::collections::BTreeSet<u32>,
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
    /// Derive the whole tree of the reserved `W4` type from `seed` and
    /// `identifier`, starting at leaf 0.
    #[must_use]
    pub fn new(height: LmsHeight, seed: [u8; 32], identifier: [u8; 16]) -> Self {
        Self::resume_with(LmotsType::W4, height, seed, identifier, 0)
    }

    /// Derive the whole tree of one-time type `ots` from `seed` and
    /// `identifier`, starting at leaf 0.
    #[must_use]
    pub fn new_with(
        ots: LmotsType,
        height: LmsHeight,
        seed: [u8; 32],
        identifier: [u8; 16],
    ) -> Self {
        Self::resume_with(ots, height, seed, identifier, 0)
    }

    /// Derive the `W4` tree and continue at `next_leaf`.
    #[must_use]
    pub fn resume(height: LmsHeight, seed: [u8; 32], identifier: [u8; 16], next_leaf: u32) -> Self {
        Self::resume_with(LmotsType::W4, height, seed, identifier, next_leaf)
    }

    /// Derive the tree and continue at `next_leaf`, for a signer whose
    /// earlier leaves are spent. Resuming below the real floor reuses
    /// leaves; the chain refuses those signatures and slashes them.
    #[must_use]
    pub fn resume_with(
        ots: LmotsType,
        height: LmsHeight,
        seed: [u8; 32],
        identifier: [u8; 16],
        next_leaf: u32,
    ) -> Self {
        let row = Self::derive_leaves(ots, height, &seed, &identifier, 0..height.leaves());
        Self::fold(ots, height, seed, identifier, next_leaf, &row)
    }

    /// The leaf nodes `range` of the tree. Every leaf is independent, so a
    /// caller with threads splits the row of a production tree over its cores
    /// and hands the parts to [`LmsSigner::from_derived_leaves`].
    ///
    /// exposed for: the lane signer of the node crate, which has threads; this
    /// crate has none.
    #[must_use]
    pub fn derive_leaves(
        ots: LmotsType,
        height: LmsHeight,
        seed: &[u8; 32],
        identifier: &[u8; 16],
        range: core::ops::Range<u32>,
    ) -> Vec<[u8; N]> {
        let leaves = height.leaves();
        (range.start..range.end.min(leaves))
            .map(|q| {
                leaf_node(
                    identifier,
                    leaves + q,
                    &ots_public_hash(ots, identifier, q, seed),
                )
            })
            .collect()
    }

    /// The signer whose whole leaf row the caller derived with
    /// [`LmsSigner::derive_leaves`] from the same arguments; `None` for a row
    /// of the wrong length. A row from anywhere else goes through
    /// [`LmsSigner::from_leaf_row`].
    ///
    /// exposed for: the lane signer of the node crate, as above.
    #[must_use]
    pub fn from_derived_leaves(
        ots: LmotsType,
        height: LmsHeight,
        seed: [u8; 32],
        identifier: [u8; 16],
        next_leaf: u32,
        leaf_row: &[[u8; N]],
    ) -> Option<Self> {
        (leaf_row.len() == height.leaves() as usize)
            .then(|| Self::fold(ots, height, seed, identifier, next_leaf, leaf_row))
    }

    /// The signer of `public` from its seed and a stored leaf row, without
    /// deriving the tree again; `None` for a row that does not fold to the
    /// root of `public`, or a seed that does not derive the first leaf the
    /// signer may still sign (the last leaf of a key that has none left). The
    /// row is public data.
    ///
    /// exposed for: the lane signer of the node crate, as above.
    #[must_use]
    pub fn from_leaf_row(
        public: &LmsPublicKey,
        seed: [u8; 32],
        next_leaf: u32,
        leaf_row: &[[u8; N]],
    ) -> Option<Self> {
        let first = next_leaf.min(public.height.leaves().saturating_sub(1));
        let derived = Self::derive_leaves(
            public.ots,
            public.height,
            &seed,
            &public.identifier,
            first..first.checked_add(1)?,
        );
        if derived.first() != Some(leaf_row.get(first as usize)?) {
            return None;
        }
        let signer = Self::from_derived_leaves(
            public.ots,
            public.height,
            seed,
            public.identifier,
            next_leaf,
            leaf_row,
        )?;
        (signer.public == *public).then_some(signer)
    }

    /// The leaf nodes of the tree: public data that
    /// [`LmsSigner::from_leaf_row`] takes back.
    #[must_use]
    pub fn leaf_row(&self) -> &[[u8; N]] {
        self.nodes
            .get(self.public.height.leaves() as usize..)
            .unwrap_or(&[])
    }

    fn fold(
        ots: LmotsType,
        height: LmsHeight,
        seed: [u8; 32],
        identifier: [u8; 16],
        next_leaf: u32,
        leaf_row: &[[u8; N]],
    ) -> Self {
        let leaves = height.leaves();
        let mut nodes = alloc::vec![[0u8; N]; 2 * leaves as usize];
        for (node, leaf) in nodes.iter_mut().skip(leaves as usize).zip(leaf_row) {
            *node = *leaf;
        }
        for r in (1..leaves).rev() {
            let left = nodes[2 * r as usize];
            let right = nodes[2 * r as usize + 1];
            nodes[r as usize] = inner_node(&identifier, r, &left, &right);
        }
        let public = LmsPublicKey {
            height,
            ots,
            identifier,
            root: nodes[1],
        };
        Self {
            seed,
            public,
            nodes,
            next_leaf,
            spent_ahead: alloc::collections::BTreeSet::new(),
        }
    }

    /// The public key.
    #[must_use]
    pub const fn public(&self) -> &LmsPublicKey {
        &self.public
    }

    /// The lowest leaf this signer may still sign.
    #[must_use]
    pub const fn next_leaf(&self) -> u32 {
        self.next_leaf
    }

    /// Continue at `leaf`, for a signer that learns its key signed elsewhere
    /// up to there. A signer already above `leaf` stays where it is: a spent
    /// leaf is never opened again.
    pub fn skip_to(&mut self, leaf: u32) {
        if leaf > self.next_leaf {
            self.next_leaf = leaf;
            self.spent_ahead.retain(|q| *q >= leaf);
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
        let mut q = self.next_leaf;
        while self.spent_ahead.contains(&q) {
            q = q.saturating_add(1);
        }
        self.sign_leaf(q, 1, message)
    }

    /// Sign `message` with leaf `q` of a key with `roles` leaves per slot
    /// (`q = roles * (slot - era_start) + role`), and spend it. The signer
    /// refuses a leaf below its floor or one it already signed; after the
    /// signature its floor is at least the first leaf of `q`'s slot, so no
    /// earlier slot can be signed again.
    ///
    /// # Errors
    ///
    /// [`LmsError::Exhausted`] for a leaf past the tree, a leaf below the
    /// floor or a leaf already spent.
    pub fn sign_leaf(&mut self, q: u32, roles: u32, message: &[u8]) -> Result<Vec<u8>, LmsError> {
        let height = self.public.height;
        if q >= height.leaves() || q < self.next_leaf || self.spent_ahead.contains(&q) {
            return Err(LmsError::Exhausted);
        }
        let roles = roles.max(1);
        let slot_first = q - q % roles;
        self.spent_ahead.insert(q);
        if slot_first > self.next_leaf {
            self.next_leaf = slot_first;
        }
        while self.spent_ahead.remove(&self.next_leaf) {
            self.next_leaf = self.next_leaf.saturating_add(1);
        }
        let floor = self.next_leaf;
        self.spent_ahead.retain(|leaf| *leaf >= floor);
        Ok(self.sign_unchecked(q, message))
    }

    fn sign_unchecked(&self, q: u32, message: &[u8]) -> Vec<u8> {
        let height = self.public.height;
        let ots = self.public.ots;
        let id = self.public.identifier;
        let c = prf(&id, q, C_INDEX, &self.seed);
        let qh = message_hash(&id, q, &c, message);
        let a = digits(ots, &qh);
        let mut out = Vec::with_capacity(height.signature_len_with(ots));
        out.extend_from_slice(&q.to_be_bytes());
        out.extend_from_slice(&ots.type_code().to_be_bytes());
        out.extend_from_slice(&c);
        for (i, digit) in a.iter().take(ots.p()).enumerate() {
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
        out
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
    let ots = public.ots;
    let p = ots.p();
    if signature.len() != public.signature_len() {
        return Err(LmsError::BadEncoding);
    }
    let q = be_u32(&signature[0..4]);
    if q >= height.leaves() || be_u32(&signature[4..8]) != ots.type_code() {
        return Err(LmsError::BadEncoding);
    }
    let mut c = [0u8; N];
    c.copy_from_slice(&signature[8..8 + N]);
    let ys = &signature[8 + N..8 + N + p * N];
    let rest = &signature[8 + N + p * N..];
    if be_u32(&rest[0..4]) != height.type_code() {
        return Err(LmsError::BadEncoding);
    }
    let path = &rest[4..];
    let id = public.identifier;
    let a = digits(ots, &message_hash(&id, q, &c, message));
    let max = (1u32 << ots.w()) - 1;
    let mut h = Sha256::new();
    h.update(id);
    h.update(q.to_be_bytes());
    h.update(D_PBLC.to_be_bytes());
    for (i, digit) in a.iter().take(p).enumerate() {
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

    /// A signer from a stored leaf row, or from a row derived in parts, is the
    /// signer of the whole derivation; a row of another key is refused.
    #[test]
    fn a_stored_leaf_row_signs_like_the_derived_tree() {
        let (ots, height) = (LmotsType::W8, LmsHeight::H5);
        let mut whole = LmsSigner::resume_with(ots, height, [7; 32], [9; 16], 4);
        let mut row = Vec::new();
        for range in [0..3, 3..4, 4..99] {
            row.extend(LmsSigner::derive_leaves(
                ots, height, &[7; 32], &[9; 16], range,
            ));
        }
        assert_eq!(row, whole.leaf_row());
        let public = *whole.public();
        let mut parts =
            LmsSigner::from_derived_leaves(ots, height, [7; 32], [9; 16], 4, &row).unwrap();
        let mut stored = LmsSigner::from_leaf_row(&public, [7; 32], 4, &row).unwrap();
        let expected = whole.sign(b"m").unwrap();
        assert_eq!(parts.sign(b"m").unwrap(), expected);
        assert_eq!(stored.sign(b"m").unwrap(), expected);
        assert_eq!(verify(&public, b"m", &expected), Ok(4));

        let mut bent = row.clone();
        bent[20][0] ^= 1;
        assert!(LmsSigner::from_leaf_row(&public, [7; 32], 4, &bent).is_none());
        assert!(LmsSigner::from_leaf_row(&public, [8; 32], 4, &row).is_none());
        let spent = LmsSigner::from_leaf_row(&public, [7; 32], 32, &row).unwrap();
        assert_eq!(spent.remaining(), 0);
        assert!(LmsSigner::from_leaf_row(&public, [7; 32], 4, &row[1..]).is_none());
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

    fn unhex(s: &str) -> Vec<u8> {
        let s = s.trim();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or_else(|e| panic!("{e}")))
            .collect()
    }

    /// Split an HSS signature (RFC 8554 section 6.2) of two levels into the
    /// top LMS signature, the second level public key and the final
    /// signature.
    fn split_hss(sig: &[u8], top: &LmsPublicKey) -> (Vec<u8>, LmsPublicKey, Vec<u8>) {
        assert_eq!(be_u32(&sig[0..4]), 1, "Nspk");
        let top_len = top.signature_len();
        let sig0 = sig[4..4 + top_len].to_vec();
        let pub1 = LmsPublicKey::from_bytes(&sig[4 + top_len..4 + top_len + PUBLIC_KEY_LEN])
            .unwrap_or_else(|e| panic!("{e:?}"));
        let last = sig[4 + top_len + PUBLIC_KEY_LEN..].to_vec();
        (sig0, pub1, last)
    }

    /// RFC 8554 appendix F, test cases 1 and 2: the published vectors of an
    /// independent implementation verify under this one, for both one-time
    /// types; the appendix A key derivation of test case 2 gives the
    /// published public keys.
    #[test]
    fn rfc8554_test_cases() {
        // Test case 1: two levels of LMS_SHA256_M32_H5 with
        // LMOTS_SHA256_N32_W8.
        let pk1 = unhex(include_str!("../kat/rfc8554/test_case_1_public_key.hex"));
        assert_eq!(be_u32(&pk1[0..4]), 2, "two HSS levels");
        let top1 = LmsPublicKey::from_bytes(&pk1[4..]).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(top1.ots, LmotsType::W8);
        assert_eq!(top1.height, LmsHeight::H5);
        let msg1 = unhex(include_str!("../kat/rfc8554/test_case_1_message.hex"));
        let sig1 = unhex(include_str!("../kat/rfc8554/test_case_1_signature.hex"));
        let (sig0, pub1, last) = split_hss(&sig1, &top1);
        assert_eq!(verify(&top1, &pub1.to_bytes(), &sig0), Ok(5));
        assert_eq!(pub1.ots, LmotsType::W8);
        assert_eq!(verify(&pub1, &msg1, &last), Ok(10));
        assert_eq!(
            verify(&pub1, b"another message", &last),
            Err(LmsError::Rejected)
        );

        // Test case 2: LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W4 on top,
        // LMS_SHA256_M32_H5 / LMOTS_SHA256_N32_W8 below, with the seeds.
        let pk2 = unhex(include_str!("../kat/rfc8554/test_case_2_public_key.hex"));
        let top2 = LmsPublicKey::from_bytes(&pk2[4..]).unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(top2.ots, LmotsType::W4);
        assert_eq!(top2.height, LmsHeight::H10);
        let msg2 = unhex(include_str!("../kat/rfc8554/test_case_2_message.hex"));
        let sig2 = unhex(include_str!("../kat/rfc8554/test_case_2_signature.hex"));
        let (sig0, pub1, last) = split_hss(&sig2, &top2);
        assert_eq!(verify(&top2, &pub1.to_bytes(), &sig0), Ok(3));
        assert_eq!(pub1.ots, LmotsType::W8);
        assert_eq!(pub1.height, LmsHeight::H5);
        assert_eq!(verify(&pub1, &msg2, &last), Ok(4));

        let private = unhex(include_str!("../kat/rfc8554/test_case_2_private_key.hex"));
        let take32 = |at: usize| -> [u8; 32] {
            let mut out = [0u8; 32];
            out.copy_from_slice(&private[at..at + 32]);
            out
        };
        let take16 = |at: usize| -> [u8; 16] {
            let mut out = [0u8; 16];
            out.copy_from_slice(&private[at..at + 16]);
            out
        };
        let top_signer = LmsSigner::new_with(LmotsType::W4, LmsHeight::H10, take32(0), take16(32));
        assert_eq!(
            top_signer.public(),
            &top2,
            "appendix A key derivation, top level"
        );
        let mut second = LmsSigner::new_with(LmotsType::W8, LmsHeight::H5, take32(48), take16(80));
        assert_eq!(
            second.public(),
            &pub1,
            "appendix A key derivation, second level"
        );
        // Our own W8 signature at the published leaf verifies under the
        // published key.
        let ours = second
            .sign_leaf(4, 1, &msg2)
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(verify(&pub1, &msg2, &ours), Ok(4));
    }

    /// The W8 signer and verifier agree with the independent implementation
    /// behind the RFC 8554 vectors: our key derivation reproduces its
    /// public key, and each side verifies what the other signed.
    #[test]
    fn lms_w8_cross_implementation_agreement() {
        let pk2 = unhex(include_str!("../kat/rfc8554/test_case_2_public_key.hex"));
        let top2 = LmsPublicKey::from_bytes(&pk2[4..]).unwrap_or_else(|e| panic!("{e:?}"));
        let sig2 = unhex(include_str!("../kat/rfc8554/test_case_2_signature.hex"));
        let (_, theirs_pk, theirs_sig) = split_hss(&sig2, &top2);
        let msg2 = unhex(include_str!("../kat/rfc8554/test_case_2_message.hex"));
        let private = unhex(include_str!("../kat/rfc8554/test_case_2_private_key.hex"));
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&private[48..80]);
        let mut id = [0u8; 16];
        id.copy_from_slice(&private[80..96]);
        let mut ours = LmsSigner::new_with(LmotsType::W8, LmsHeight::H5, seed, id);
        assert_eq!(*ours.public(), theirs_pk);
        assert_eq!(verify(ours.public(), &msg2, &theirs_sig), Ok(4));
        for q in [0u32, 4, 31] {
            let sig = ours
                .sign_leaf(q, 1, b"cross-check")
                .unwrap_or_else(|e| panic!("{e:?}"));
            assert_eq!(sig.len(), LmsHeight::H5.signature_len_with(LmotsType::W8));
            assert_eq!(verify(&theirs_pk, b"cross-check", &sig), Ok(q));
        }
    }

    #[test]
    fn w8_sizes_match_the_directive() {
        assert_eq!(LmsHeight::H20.signature_len_with(LmotsType::W8), 1_772);
        assert_eq!(LmsHeight::H20.signature_len_with(LmotsType::W4), 2_828);
        assert_eq!(LmotsType::W8.p(), 34);
        assert_eq!(LmotsType::W8.type_code(), 4);
        assert_eq!(LmsHeight::H20.type_code(), 8);
    }

    /// The slot leaf rule: `q = 2 * (slot - era_start) + role`. The two
    /// roles of one slot may sign in either order; an earlier slot never
    /// signs again, and a spent leaf never signs twice.
    #[test]
    fn lms_leaf_follows_the_slot_rule() {
        let mut s = LmsSigner::new_with(LmotsType::W8, LmsHeight::H5, [3u8; 32], [4u8; 16]);
        let pk = *s.public();
        let attest = s
            .sign_leaf(7, 2, b"checkpoint")
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(s.next_leaf(), 6, "role 0 of slot 3 is still open");
        let seal = s
            .sign_leaf(6, 2, b"block")
            .unwrap_or_else(|e| panic!("{e:?}"));
        assert_eq!(s.next_leaf(), 8);
        assert_eq!(verify(&pk, b"checkpoint", &attest), Ok(7));
        assert_eq!(verify(&pk, b"block", &seal), Ok(6));
        assert_eq!(s.sign_leaf(6, 2, b"again"), Err(LmsError::Exhausted));
        assert_eq!(s.sign_leaf(5, 2, b"late"), Err(LmsError::Exhausted));
        // Jumping to slot 6 closes slots 4 and 5.
        assert!(s.sign_leaf(13, 2, b"jump").is_ok());
        assert_eq!(s.next_leaf(), 12);
        assert_eq!(s.sign_leaf(11, 2, b"late"), Err(LmsError::Exhausted));
        assert!(s.sign_leaf(12, 2, b"role zero").is_ok());
        assert_eq!(s.next_leaf(), 14);
    }
}
