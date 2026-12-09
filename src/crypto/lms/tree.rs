//! LMS (RFC 8554 section 5): the Merkle tree over LM-OTS keys, key
//! generation from a forward-secure seed chain, signing and verification.
//!
//! WIRING: verified from `src/ldf/` (block locks, attestations) in this
//! package.

use zeroize::Zeroize;

use super::ots::{self, h};
use super::params::{LmsType, OtsType, I_LEN, N, PUBLIC_KEY_LEN};
use super::LmsError;

/// Domain separator of a leaf node.
const D_LEAF: u16 = 0x8282;
/// Domain separator of an interior node.
const D_INTR: u16 = 0x8383;
/// Domain tag of the forward-secure leaf-seed chain.
const TAG_FS: &[u8] = b"BDLM_LMS_FS_V1";

/// An LMS public key: `u32str(type) || u32str(otstype) || I || T[1]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey {
    /// The tree's parameter set.
    pub lms: LmsType,
    /// The leaves' parameter set.
    pub ots: OtsType,
    /// The key identifier `I`.
    pub id: [u8; I_LEN],
    /// The root `T[1]`.
    pub root: [u8; N],
}

impl PublicKey {
    /// The 56-byte encoding.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut out = [0u8; PUBLIC_KEY_LEN];
        out[..4].copy_from_slice(&self.lms.code().to_be_bytes());
        out[4..8].copy_from_slice(&self.ots.code().to_be_bytes());
        out[8..8 + I_LEN].copy_from_slice(&self.id);
        out[8 + I_LEN..].copy_from_slice(&self.root);
        out
    }

    /// Read the 56-byte encoding.
    ///
    /// # Errors
    ///
    /// [`LmsError::Malformed`] for another length or an unknown type code.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, LmsError> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(LmsError::Malformed("LMS public key length"));
        }
        let word =
            |o: usize| u32::from_be_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
        let lms = LmsType::from_code(word(0)).ok_or(LmsError::Malformed("LMS type"))?;
        let ots = OtsType::from_code(word(4)).ok_or(LmsError::Malformed("LM-OTS type"))?;
        let mut id = [0u8; I_LEN];
        id.copy_from_slice(&bytes[8..8 + I_LEN]);
        let mut root = [0u8; N];
        root.copy_from_slice(&bytes[8 + I_LEN..]);
        Ok(Self { lms, ots, id, root })
    }
}

fn leaf_node(id: &[u8; I_LEN], r: u32, k: &[u8; N]) -> [u8; N] {
    h(&[id, &r.to_be_bytes(), &D_LEAF.to_be_bytes(), k])
}

fn interior_node(id: &[u8; I_LEN], r: u32, left: &[u8; N], right: &[u8; N]) -> [u8; N] {
    h(&[id, &r.to_be_bytes(), &D_INTR.to_be_bytes(), left, right])
}

/// The leaf-seed chain: seed `q + 1` is the image of seed `q`, so a seed
/// below the ratchet cannot be recomputed from the chain's state.
#[derive(Clone)]
struct SeedChain {
    position: u32,
    seed: [u8; N],
}

impl SeedChain {
    fn start(master: &[u8; N], id: &[u8; I_LEN]) -> Self {
        let seed = h(&[&[TAG_FS.len() as u8], TAG_FS, id, master]);
        Self { position: 0, seed }
    }

    fn step(&mut self) {
        let next = h(&[&[TAG_FS.len() as u8], TAG_FS, &self.seed]);
        self.seed.zeroize();
        self.seed = next;
        self.position += 1;
    }

    fn advance_to(&mut self, q: u32) -> Result<(), LmsError> {
        if q < self.position {
            return Err(LmsError::LeafErased(q));
        }
        while self.position < q {
            self.step();
        }
        Ok(())
    }
}

impl Drop for SeedChain {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

/// A private LMS key: the parameter sets, `I`, the whole tree (not secret)
/// and the seed chain at its ratchet position.
pub struct PrivateKey {
    lms: LmsType,
    ots: OtsType,
    id: [u8; I_LEN],
    /// `T[1..2^(h+1))`, index 0 unused.
    nodes: Vec<[u8; N]>,
    chain: SeedChain,
}

impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PrivateKey")
            .field("lms", &self.lms)
            .field("ots", &self.ots)
            .field("next_q", &self.chain.position)
            .finish_non_exhaustive()
    }
}

impl PrivateKey {
    /// Generate the key of `master` and `id`. The whole tree is built:
    /// `2^h` LM-OTS public keys.
    #[must_use]
    pub fn generate(lms: LmsType, ots: OtsType, id: [u8; I_LEN], master: &[u8; N]) -> Self {
        let leaves = lms.leaves();
        let mut nodes = vec![[0u8; N]; 2 * leaves as usize];
        let mut walk = SeedChain::start(master, &id);
        for q in 0..leaves {
            let k = ots::public_key(ots, &id, q, &walk.seed);
            let r = leaves + q;
            nodes[r as usize] = leaf_node(&id, r, &k);
            walk.step();
        }
        for r in (1..leaves).rev() {
            let (l, rt) = (nodes[2 * r as usize], nodes[2 * r as usize + 1]);
            nodes[r as usize] = interior_node(&id, r, &l, &rt);
        }
        Self {
            lms,
            ots,
            id,
            nodes,
            chain: SeedChain::start(master, &id),
        }
    }

    /// Rebuild a key from its parts and set the ratchet to `next_q`.
    ///
    /// # Errors
    ///
    /// [`LmsError::CounterExhausted`] when `next_q` is past the tree.
    pub fn restore(
        lms: LmsType,
        ots: OtsType,
        id: [u8; I_LEN],
        master: &[u8; N],
        next_q: u32,
    ) -> Result<Self, LmsError> {
        if u64::from(next_q) > u64::from(lms.leaves()) {
            return Err(LmsError::CounterExhausted);
        }
        let mut key = Self::generate(lms, ots, id, master);
        key.chain.advance_to(next_q)?;
        Ok(key)
    }

    /// The tree nodes `T[1..2^(h+1))`, the non-secret cache a node keeps on
    /// disk so a restart does not rebuild `2^h` LM-OTS keys.
    #[must_use]
    pub fn tree_bytes(&self) -> Vec<u8> {
        self.nodes[1..].iter().flatten().copied().collect()
    }

    /// Rebuild a key from its parts and a cached tree. The interior of the
    /// tree is recomputed from the cached leaves and must reach
    /// `expected_root`; a damaged leaf is caught by the self-check of every
    /// signature.
    ///
    /// # Errors
    ///
    /// [`LmsError::Malformed`] for a cache of the wrong length or one that
    /// does not reach the root, [`LmsError::CounterExhausted`] when `next_q`
    /// is past the tree.
    pub fn restore_with_tree(
        lms: LmsType,
        ots: OtsType,
        id: [u8; I_LEN],
        master: &[u8; N],
        next_q: u32,
        tree: &[u8],
        expected_root: &[u8; N],
    ) -> Result<Self, LmsError> {
        let leaves = lms.leaves() as usize;
        if tree.len() != (2 * leaves - 1) * N {
            return Err(LmsError::Malformed("cached LMS tree length"));
        }
        if u64::from(next_q) > u64::from(lms.leaves()) {
            return Err(LmsError::CounterExhausted);
        }
        let mut nodes = vec![[0u8; N]; 2 * leaves];
        for (slot, chunk) in nodes[1..].iter_mut().zip(tree.chunks_exact(N)) {
            slot.copy_from_slice(chunk);
        }
        for r in (1..leaves).rev() {
            let (l, rt) = (nodes[2 * r], nodes[2 * r + 1]);
            if nodes[r] != interior_node(&id, r as u32, &l, &rt) {
                return Err(LmsError::Malformed("cached LMS tree is inconsistent"));
            }
        }
        if &nodes[1] != expected_root {
            return Err(LmsError::Malformed("cached LMS tree has another root"));
        }
        let mut chain = SeedChain::start(master, &id);
        chain.advance_to(next_q)?;
        Ok(Self {
            lms,
            ots,
            id,
            nodes,
            chain,
        })
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            lms: self.lms,
            ots: self.ots,
            id: self.id,
            root: self.nodes[1],
        }
    }

    /// The next leaf this key can sign with.
    #[must_use]
    pub fn next_q(&self) -> u32 {
        self.chain.position
    }

    /// Sign `msg` with leaf `q` and move the ratchet past it.
    ///
    /// # Errors
    ///
    /// [`LmsError::LeafErased`] for a leaf below the ratchet,
    /// [`LmsError::CounterExhausted`] past the tree.
    pub fn sign_at(&mut self, q: u32, msg: &[u8]) -> Result<Vec<u8>, LmsError> {
        if q >= self.lms.leaves() {
            return Err(LmsError::CounterExhausted);
        }
        self.chain.advance_to(q)?;
        let mut out = Vec::with_capacity(self.lms.signature_len(self.ots));
        out.extend_from_slice(&q.to_be_bytes());
        out.extend_from_slice(&ots::sign(self.ots, &self.id, q, &self.chain.seed, msg));
        out.extend_from_slice(&self.lms.code().to_be_bytes());
        let mut node = self.lms.leaves() + q;
        while node > 1 {
            out.extend_from_slice(&self.nodes[(node ^ 1) as usize]);
            node >>= 1;
        }
        self.chain.step();
        Ok(out)
    }
}

/// The leaf counter `q` a signature carries.
///
/// # Errors
///
/// [`LmsError::Malformed`] for fewer than four bytes.
pub fn signature_counter(sig: &[u8]) -> Result<u32, LmsError> {
    if sig.len() < 4 {
        return Err(LmsError::Malformed("short LMS signature"));
    }
    Ok(u32::from_be_bytes([sig[0], sig[1], sig[2], sig[3]]))
}

/// RFC 8554 Algorithm 6a: verify `sig` over `msg` under `pk`.
///
/// # Errors
///
/// [`LmsError::Malformed`] for a signature that does not parse under the
/// key's parameter sets, [`LmsError::CounterExhausted`] for a leaf outside
/// the tree and [`LmsError::BadSignature`] when the root differs.
pub fn verify(pk: &PublicKey, msg: &[u8], sig: &[u8]) -> Result<(), LmsError> {
    let expected_len = pk.lms.signature_len(pk.ots);
    if sig.len() != expected_len {
        return Err(LmsError::Malformed("LMS signature length"));
    }
    let q = signature_counter(sig)?;
    if q >= pk.lms.leaves() {
        return Err(LmsError::CounterExhausted);
    }
    let ots_end = 4 + pk.ots.signature_len();
    let kc = ots::candidate(pk.ots, &pk.id, q, &sig[4..ots_end], msg)?;
    let code = u32::from_be_bytes([
        sig[ots_end],
        sig[ots_end + 1],
        sig[ots_end + 2],
        sig[ots_end + 3],
    ]);
    if LmsType::from_code(code) != Some(pk.lms) {
        return Err(LmsError::Malformed("LMS type does not match the key"));
    }
    let path = &sig[ots_end + 4..];
    let mut node = pk.lms.leaves() + q;
    let mut tmp = leaf_node(&pk.id, node, &kc);
    for sibling in path.chunks_exact(N) {
        let mut s = [0u8; N];
        s.copy_from_slice(sibling);
        tmp = if node & 1 == 1 {
            interior_node(&pk.id, node / 2, &s, &tmp)
        } else {
            interior_node(&pk.id, node / 2, &tmp, &s)
        };
        node /= 2;
    }
    if tmp == pk.root {
        Ok(())
    } else {
        Err(LmsError::BadSignature)
    }
}
