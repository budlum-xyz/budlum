//! Public keys, signatures, the message digest and verification.
//!
//! What is signed is always a 32-byte message digest and a context string.
//! The randomizer `R` is derived from the leaf seed, the era, the leaf, the
//! context and the message (deterministic: no random number generator is on
//! the signing path). The digest `D` hashes the tag, `R`, both halves of the
//! public key, the era, the leaf, the context and the message; its 64
//! nibbles and the FIPS 205 checksum select the chain positions.
//!
//! Wire form of a signature: era (4) | leaf (4) | `R` (32) | 67 chain values
//! (2 144) | authentication path (32 per level).
//!
//! WIRING: the signing lane of the node (`src/ldf`) drives this crate; items
//! only a test vector or an independent verifier reaches are public for them.

use crate::adrs::Adrs;
use crate::error::Error;
use crate::params::{Profile, LEN, N};
use crate::shake::shake256_32;
use crate::wots::{digits, leaf_adrs, Ctx};
use crate::xmss::root_from_leaf;

/// Domain tag of the message digest.
pub(crate) const TAG_MSG: &[u8] = b"BDLM_BPQS2_MSG_V1";
/// Domain tag of the randomizer.
pub(crate) const TAG_PRF: &[u8] = b"BDLM_BPQS2_PRF_V1";

/// A BPQS-2 public key: `PK.seed || PK.root`, 64 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey {
    /// The public seed of the era.
    pub pk_seed: [u8; N],
    /// The root of the era's tree.
    pub pk_root: [u8; N],
}

impl PublicKey {
    /// The 64-byte encoding.
    pub fn to_bytes(&self) -> [u8; 2 * N] {
        let mut out = [0u8; 2 * N];
        out[..N].copy_from_slice(&self.pk_seed);
        out[N..].copy_from_slice(&self.pk_root);
        out
    }

    /// Read the 64-byte encoding.
    ///
    /// # Errors
    ///
    /// [`Error::WrongLength`] for any other length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != 2 * N {
            return Err(Error::WrongLength {
                expected: 2 * N,
                got: bytes.len(),
            });
        }
        let mut pk_seed = [0u8; N];
        let mut pk_root = [0u8; N];
        pk_seed.copy_from_slice(&bytes[..N]);
        pk_root.copy_from_slice(&bytes[N..]);
        Ok(Self { pk_seed, pk_root })
    }
}

/// A BPQS-2 signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    /// The era of the signing key.
    pub era: u32,
    /// The leaf the leaf map assigned.
    pub leaf: u32,
    /// The randomizer.
    pub randomizer: [u8; N],
    /// The 67 chain values.
    pub chains: [[u8; N]; LEN],
    /// The authentication path, bottom first.
    pub auth_path: Vec<[u8; N]>,
}

impl Signature {
    /// The wire encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + N * (1 + LEN + self.auth_path.len()));
        out.extend_from_slice(&self.era.to_be_bytes());
        out.extend_from_slice(&self.leaf.to_be_bytes());
        out.extend_from_slice(&self.randomizer);
        for c in &self.chains {
            out.extend_from_slice(c);
        }
        for node in &self.auth_path {
            out.extend_from_slice(node);
        }
        out
    }

    /// Read the wire encoding of a signature under `profile`.
    ///
    /// # Errors
    ///
    /// [`Error::WrongLength`] unless the length is exactly the profile's.
    pub fn from_bytes(profile: Profile, bytes: &[u8]) -> Result<Self, Error> {
        let expected = profile.signature_len();
        if bytes.len() != expected {
            return Err(Error::WrongLength {
                expected,
                got: bytes.len(),
            });
        }
        let word = |o: usize| {
            let mut w = [0u8; 4];
            w.copy_from_slice(&bytes[o..o + 4]);
            u32::from_be_bytes(w)
        };
        let node = |o: usize| {
            let mut n = [0u8; N];
            n.copy_from_slice(&bytes[o..o + N]);
            n
        };
        let mut chains = [[0u8; N]; LEN];
        for (i, c) in chains.iter_mut().enumerate() {
            *c = node(8 + N + i * N);
        }
        let path_at = 8 + N + LEN * N;
        let auth_path = (0..profile.tree_height() as usize)
            .map(|i| node(path_at + i * N))
            .collect();
        Ok(Self {
            era: word(0),
            leaf: word(4),
            randomizer: node(8),
            chains,
            auth_path,
        })
    }
}

fn ctx_len(context: &[u8]) -> Result<[u8; 1], Error> {
    u8::try_from(context.len())
        .map(|l| [l])
        .map_err(|_| Error::ContextTooLong(context.len()))
}

/// The randomizer `R`.
pub(crate) fn randomizer(
    leaf_seed: &[u8; N],
    era: u32,
    leaf: u32,
    context: &[u8],
    msg: &[u8; N],
) -> Result<[u8; N], Error> {
    let cl = ctx_len(context)?;
    let mut perms = 0;
    Ok(shake256_32(
        &[
            &[TAG_PRF.len() as u8],
            TAG_PRF,
            leaf_seed,
            &era.to_be_bytes(),
            &leaf.to_be_bytes(),
            &cl,
            context,
            msg,
        ],
        &mut perms,
    ))
}

/// The message digest `D`.
pub(crate) fn message_digest(
    ctx: &mut Ctx<'_>,
    r: &[u8; N],
    pk: &PublicKey,
    era: u32,
    leaf: u32,
    context: &[u8],
    msg: &[u8; N],
) -> Result<[u8; N], Error> {
    let cl = ctx_len(context)?;
    Ok(shake256_32(
        &[
            &[TAG_MSG.len() as u8],
            TAG_MSG,
            r,
            &pk.pk_seed,
            &pk.pk_root,
            &era.to_be_bytes(),
            &leaf.to_be_bytes(),
            &cl,
            context,
            msg,
        ],
        &mut ctx.perms,
    ))
}

/// The base address of the tree of `era` under `profile`.
pub(crate) fn tree_base(profile: Profile, era: u32) -> Adrs {
    Adrs::new(0, Adrs::tree_address(era, profile.profile_id()))
}

/// Verify `sig` and return the number of Keccak permutations it took.
///
/// # Errors
///
/// [`Error::WrongEra`] or [`Error::WrongLeaf`] when the signature carries
/// another era or leaf than the context assigns, [`Error::BadSignature`] when
/// the recomputed root differs, and the encoding errors of the inputs.
pub fn verify_counting(
    profile: Profile,
    pk: &PublicKey,
    expected_era: u32,
    expected_leaf: u32,
    context: &[u8],
    msg: &[u8; N],
    sig: &Signature,
) -> Result<u64, Error> {
    if sig.era != expected_era {
        return Err(Error::WrongEra {
            expected: expected_era,
            got: sig.era,
        });
    }
    if sig.leaf != expected_leaf {
        return Err(Error::WrongLeaf {
            expected: expected_leaf,
            got: sig.leaf,
        });
    }
    if u64::from(sig.leaf) >= profile.leaves() {
        return Err(Error::LeafOutOfRange(u64::from(sig.leaf)));
    }
    if sig.auth_path.len() != profile.tree_height() as usize {
        return Err(Error::WrongLength {
            expected: profile.tree_height() as usize,
            got: sig.auth_path.len(),
        });
    }
    let mut ctx = Ctx::new(&pk.pk_seed);
    let d = message_digest(
        &mut ctx,
        &sig.randomizer,
        pk,
        sig.era,
        sig.leaf,
        context,
        msg,
    )?;
    let base = tree_base(profile, sig.era);
    let leaf_node = ctx.pk_from_sig(&sig.chains, &digits(&d), &leaf_adrs(&base, sig.leaf));
    let root = root_from_leaf(&mut ctx, &base, sig.leaf, leaf_node, &sig.auth_path);
    if root != pk.pk_root {
        return Err(Error::BadSignature);
    }
    Ok(ctx.perms)
}

/// Verify `sig` over `msg` in `context` at the leaf the leaf map assigns.
///
/// # Errors
///
/// As [`verify_counting`].
pub fn verify(
    profile: Profile,
    pk: &PublicKey,
    expected_era: u32,
    expected_leaf: u32,
    context: &[u8],
    msg: &[u8; N],
    sig: &Signature,
) -> Result<(), Error> {
    verify_counting(profile, pk, expected_era, expected_leaf, context, msg, sig).map(|_| ())
}

/// Decode and verify a wire signature in one call.
///
/// # Errors
///
/// As [`Signature::from_bytes`] and [`verify`].
pub fn verify_bytes(
    profile: Profile,
    pk: &PublicKey,
    expected_era: u32,
    expected_leaf: u32,
    context: &[u8],
    msg: &[u8; N],
    sig: &[u8],
) -> Result<(), Error> {
    let sig = Signature::from_bytes(profile, sig)?;
    verify(profile, pk, expected_era, expected_leaf, context, msg, &sig)
}
