//! Winternitz core, in the shape every hash-based signature's reference
//! implementation carries.
//!
//! Message encoding: the digest (its first `P::N` bytes; lanes are 32-byte
//! wide with the tail zeroed) becomes `P::LEN1` base-`w` digits (nibbles,
//! high nibble first, at `w = 16`; bytes at `w = 256`); a checksum over the
//! digits fills `P::LEN2` more digits, so a forger that needs to raise one
//! digit must lower another - which the one-way chains refuse.
//!
//! Sign step for digit value `d`: chain segment starting at step `d`.
//! Verify step: continue the segment to the chain end and compare.
//!
//! Hardening (BUDL-2, signer and position binding): every chain step and
//! the key compression bind the public signer parameter `P` and the
//! absolute seed-chain position of the one-time key ([`Tweak`]), so a hash
//! target belongs to exactly one signer, one position and one chain step.
//!
//! Width discipline: every lane is a 32-byte value whose meaningful prefix
//! is `P::N` bytes; all hashes read exactly that prefix and zero-fill the
//! rest, so chains of 192-bit rows stay canonically padded.

use alloc::vec::Vec;

use crate::domains;
use crate::hash::{BudlHash, FourChains};
use crate::params::BudlParams;

/// The public context every hash of one one-time key binds: the signer
/// parameter `P` (public, the same for every era of one signer) and the
/// absolute position on the signer's seed chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Tweak {
    /// The 16-byte public signer parameter.
    pub param: [u8; 16],
    /// The absolute seed-chain position (`era_start + leaf`).
    pub position: u64,
}

fn lane<P: BudlParams>(x: &[u8; 32]) -> [u8; 32] {
    // Canonicalize to the meaningful `P::N`-byte prefix without panicking in
    // debug builds when untrusted or fuzzed segments carry non-zero tail bytes.
    // `sign::verify_*` rejects non-canonical padding up front in both debug
    // and release builds via `check_canonical`.
    let mut out = [0u8; 32];
    out[..P::N].copy_from_slice(&x[..P::N]);
    out
}

/// Expand the per-epoch seed into the `P::LEN` secret chain roots (the epoch
/// secret key material). The expansion is unchanged by the hardening: the
/// seed is already unique per signer and position.
pub fn epoch_secret_chains<H: BudlHash, P: BudlParams>(epoch_seed: &[u8; 32]) -> [[u8; 32]; 256] {
    // Every parameter row has LEN <= 256; the flat buffer is indexed so the
    // function is panic-free.
    let mut out = [[0u8; 32]; 256];
    for (i, slot) in out.iter_mut().take(P::LEN).enumerate() {
        let wide = H::digest32(
            domains::WOTS_CHAIN_SEED,
            &[epoch_seed, &(i as u32).to_le_bytes()],
        );
        slot[..P::N].copy_from_slice(&wide[..P::N]);
        debug_assert!(slot[P::N..].iter().all(|b| *b == 0));
    }
    out
}

/// One step of a chain:
/// `H(WOTS_CHAIN_STEP, P, position, value, chain, step)`.
///
/// The step index is bound so a digest computed for position `k` can never
/// be replayed as position `j`; the signer parameter and the seed-chain
/// position are bound so the value can never be replayed under another key
/// or another one-time key of the same signer.
///
/// exposed for: the known-answer tests in `crates/budl/src/tests.rs`.
pub fn chain_step<H: BudlHash, P: BudlParams>(
    tweak: &Tweak,
    x: &[u8; 32],
    chain: u32,
    step: u32,
) -> [u8; 32] {
    let lane = lane::<P>(x);
    let wide = H::digest32(
        domains::WOTS_CHAIN_STEP,
        &[
            &tweak.param,
            &tweak.position.to_le_bytes(),
            &lane[..P::N],
            &chain.to_le_bytes(),
            &step.to_le_bytes(),
        ],
    );
    let mut out = [0u8; 32];
    out[..P::N].copy_from_slice(&wide[..P::N]);
    out
}

fn chain_walk<H: BudlHash, P: BudlParams>(
    tweak: &Tweak,
    x: &[u8; 32],
    steps: usize,
    chain: u32,
    start_step: u32,
) -> [u8; 32] {
    let mut cur = lane::<P>(x);
    for k in 0..steps {
        cur = chain_step::<H, P>(tweak, &cur, chain, start_step.saturating_add(k as u32));
    }
    cur
}

/// The ends of the chains `first .. first + 4` from their roots, walked side
/// by side: what four [`chain_walk`]s over the whole chain give.
fn four_chain_ends<H: BudlHash, P: BudlParams>(
    tweak: &Tweak,
    roots: &[[u8; 32]; 4],
    first: u32,
) -> [[u8; 32]; 4] {
    H::walk_four(
        &FourChains {
            domain: domains::WOTS_CHAIN_STEP,
            param: tweak.param,
            position: tweak.position.to_le_bytes(),
            numbers: core::array::from_fn(|i| first.saturating_add(i as u32).to_le_bytes()),
            width: P::N,
            steps: max_digit::<P>(),
        },
        &roots.map(|root| lane::<P>(&root)),
    )
}

/// The largest digit of the row: `w - 1`.
const fn max_digit<P: BudlParams>() -> u32 {
    P::WIN - 1
}

/// Message digest -> digits (message digits + checksum digits).
///
/// At `w = 16` every byte gives two nibble digits (high first); at
/// `w = 256` every byte is one digit. The checksum
/// `sum(w - 1 - d_i)` is written in `P::LEN2` base-`w` digits, most
/// significant first.
///
/// exposed for: `crates/budl/examples/checksum_domination_exact.rs`.
pub fn digits_of<P: BudlParams>(msg: &[u8; 32]) -> [u8; 256] {
    let mut digits = [0u8; 256];
    let mut cursor = 0usize;
    if P::WIN == 256 {
        for byte in msg.iter().take(P::N) {
            digits[cursor] = *byte;
            cursor += 1;
        }
    } else {
        for byte in msg.iter().take(P::N) {
            digits[cursor] = byte >> 4;
            digits[cursor + 1] = byte & 0x0f;
            cursor += 2;
        }
    }
    debug_assert_eq!(cursor, P::LEN1);
    let mut checksum: u32 = 0;
    for d in digits.iter().take(P::LEN1) {
        checksum += max_digit::<P>() - u32::from(*d);
    }
    let (bits, mask) = if P::WIN == 256 { (8, 0xff) } else { (4, 0x0f) };
    for i in 0..P::LEN2 {
        let shift = bits * (P::LEN2 - 1 - i);
        digits[cursor + i] = ((checksum >> shift) & mask) as u8;
    }
    digits
}

/// Compress chain heads into the single epoch verification digest (the Merkle
/// leaf's committed value): `H(WOTS_VK_COMPRESS, P, position, heads)`.
fn vk_compress<H: BudlHash, P: BudlParams>(tweak: &Tweak, heads: &[[u8; 32]; 256]) -> [u8; 32] {
    let mut concat = Vec::with_capacity(P::LEN * P::N);
    for h in heads.iter().take(P::LEN) {
        concat.extend_from_slice(&h[..P::N]);
    }
    let wide = H::digest32(
        domains::WOTS_VK_COMPRESS,
        &[&tweak.param, &tweak.position.to_le_bytes(), &concat],
    );
    let mut out = [0u8; 32];
    out[..P::N].copy_from_slice(&wide[..P::N]);
    out
}

/// The verification digest of the epoch key: every chain walked to its end.
pub fn vk_of_chains<H: BudlHash, P: BudlParams>(
    tweak: &Tweak,
    chains: &[[u8; 32]; 256],
) -> [u8; 32] {
    let mut heads = [[0u8; 32]; 256];
    let rows = heads[..P::LEN]
        .chunks_mut(4)
        .zip(chains[..P::LEN].chunks(4));
    for (row, (ends, roots)) in rows.enumerate() {
        // The last row of a length that is no multiple of four walks zero
        // chains in the empty places; nothing reads their ends.
        let mut four = [[0u8; 32]; 4];
        four[..roots.len()].copy_from_slice(roots);
        let walked = four_chain_ends::<H, P>(tweak, &four, (row * 4) as u32);
        ends.copy_from_slice(&walked[..ends.len()]);
        four.fill([0u8; 32]);
        core::hint::black_box(&mut four);
    }
    vk_compress::<H, P>(tweak, &heads)
}

/// Sign the bound message with the epoch chains: the signature segment of
/// chain `i` starts at digit `d_i`.
pub fn sign_chains<H: BudlHash, P: BudlParams>(
    tweak: &Tweak,
    chains: &[[u8; 32]; 256],
    msg_digest: &[u8; 32],
) -> [[u8; 32]; 256] {
    let digits = digits_of::<P>(msg_digest);
    let mut seg = [[0u8; 32]; 256];
    for (i, part) in seg.iter_mut().take(P::LEN).enumerate() {
        *part = chain_walk::<H, P>(tweak, &chains[i], digits[i] as usize, i as u32, 0);
    }
    seg
}

/// Rebuild the epoch verification digest from a signature: every chain
/// segment is continued by `w - 1 - d_i` steps to the head, then compressed.
/// Refusal class: the rebuilt digest not matching the Merkle leaf's
/// committed value becomes `BadAuthPath` at the caller (chain verification
/// shows up as a leaf mismatch upstream).
pub fn verify_chains<H: BudlHash, P: BudlParams>(
    tweak: &Tweak,
    sig_chains: &[[u8; 32]; 256],
    msg_digest: &[u8; 32],
) -> [u8; 32] {
    let digits = digits_of::<P>(msg_digest);
    let mut heads = [[0u8; 32]; 256];
    for (i, head) in heads.iter_mut().take(P::LEN).enumerate() {
        let remaining = max_digit::<P>() as usize - digits[i] as usize;
        *head = chain_walk::<H, P>(
            tweak,
            &sig_chains[i],
            remaining,
            i as u32,
            u32::from(digits[i]),
        );
    }
    vk_compress::<H, P>(tweak, &heads)
}

#[cfg(test)]
mod wots_tests {
    use super::*;
    use crate::hash::Sha3_256Hash;
    use crate::params::{ParamsTestFast, ParamsTestFastL3W8, ParamsTestFastW8};

    type P = ParamsTestFast;

    const TW: Tweak = Tweak {
        param: [5u8; 16],
        position: 3,
    };

    fn test_chains() -> [[u8; 32]; 256] {
        epoch_secret_chains::<Sha3_256Hash, P>(&[9u8; 32])
    }

    #[test]
    fn sign_then_verify_roundtrips() {
        let chains = test_chains();
        let msg = [0xAB; 32];
        let sig = sign_chains::<Sha3_256Hash, P>(&TW, &chains, &msg);
        let rebuilt = verify_chains::<Sha3_256Hash, P>(&TW, &sig, &msg);
        let expected = vk_of_chains::<Sha3_256Hash, P>(&TW, &chains);
        assert_eq!(rebuilt, expected);
    }

    #[test]
    fn win256_sign_then_verify_roundtrips() {
        fn roundtrip<Q: BudlParams>() {
            let chains = epoch_secret_chains::<Sha3_256Hash, Q>(&[4u8; 32]);
            for msg in [[0u8; 32], [0xFF; 32], [0x5A; 32]] {
                let sig = sign_chains::<Sha3_256Hash, Q>(&TW, &chains, &msg);
                assert_eq!(
                    verify_chains::<Sha3_256Hash, Q>(&TW, &sig, &msg),
                    vk_of_chains::<Sha3_256Hash, Q>(&TW, &chains)
                );
            }
        }
        roundtrip::<ParamsTestFastW8>();
        roundtrip::<ParamsTestFastL3W8>();
    }

    #[test]
    fn win256_digits_are_bytes_with_a_two_digit_checksum() {
        type W = ParamsTestFastW8;
        let d = digits_of::<W>(&[0xFF; 32]);
        assert!(d[..W::LEN1].iter().all(|x| *x == 0xFF));
        assert_eq!(&d[W::LEN1..W::LEN], &[0, 0]);
        let z = digits_of::<W>(&[0x00; 32]);
        // checksum = 32 * 255 = 8160 = 0x1FE0.
        assert_eq!(&z[W::LEN1..W::LEN], &[0x1F, 0xE0]);
    }

    #[test]
    fn chain_step_binds_signer_and_position() {
        let x = [0x42u8; 32];
        let base = chain_step::<Sha3_256Hash, P>(&TW, &x, 1, 2);
        let other_signer = Tweak {
            param: [6u8; 16],
            ..TW
        };
        let other_position = Tweak { position: 4, ..TW };
        assert_ne!(base, chain_step::<Sha3_256Hash, P>(&other_signer, &x, 1, 2));
        assert_ne!(
            base,
            chain_step::<Sha3_256Hash, P>(&other_position, &x, 1, 2)
        );
        assert_ne!(base, chain_step::<Sha3_256Hash, P>(&TW, &x, 2, 2));
        assert_ne!(base, chain_step::<Sha3_256Hash, P>(&TW, &x, 1, 3));
        let chains = test_chains();
        assert_ne!(
            vk_of_chains::<Sha3_256Hash, P>(&TW, &chains),
            vk_of_chains::<Sha3_256Hash, P>(&other_position, &chains)
        );
    }

    #[test]
    fn a_tampered_segment_breaks_the_digest() {
        let chains = test_chains();
        let msg = [0x11; 32];
        let mut sig = sign_chains::<Sha3_256Hash, P>(&TW, &chains, &msg);
        sig[3][0] ^= 0x01;
        let rebuilt = verify_chains::<Sha3_256Hash, P>(&TW, &sig, &msg);
        let expected = vk_of_chains::<Sha3_256Hash, P>(&TW, &chains);
        assert_ne!(
            rebuilt, expected,
            "tampered chain segment must change the vk digest"
        );
    }

    #[test]
    fn a_different_message_refuses() {
        let chains = test_chains();
        let sig = sign_chains::<Sha3_256Hash, P>(&TW, &chains, &[0x22; 32]);
        let rebuilt = verify_chains::<Sha3_256Hash, P>(&TW, &sig, &[0x33; 32]);
        let expected = vk_of_chains::<Sha3_256Hash, P>(&TW, &chains);
        assert_ne!(rebuilt, expected);
    }

    #[test]
    fn chains_walked_four_at_a_time_end_where_each_ends_alone() {
        fn holds<H: BudlHash, Q: BudlParams>() {
            let chains = epoch_secret_chains::<H, Q>(&[7u8; 32]);
            let mut heads = [[0u8; 32]; 256];
            for (i, head) in heads.iter_mut().take(Q::LEN).enumerate() {
                *head = chain_walk::<H, Q>(&TW, &chains[i], max_digit::<Q>() as usize, i as u32, 0);
            }
            assert_eq!(
                vk_of_chains::<H, Q>(&TW, &chains),
                vk_compress::<H, Q>(&TW, &heads)
            );
        }
        holds::<Sha3_256Hash, P>();
        holds::<Sha3_256Hash, ParamsTestFastL3W8>();
        holds::<crate::shake256::Shake256Hash, P>();
        holds::<crate::shake256::Shake256Hash, ParamsTestFastW8>();
        holds::<crate::shake256::Shake256Hash, ParamsTestFastL3W8>();
    }

    #[test]
    fn checksum_digits_are_present() {
        let d = digits_of::<P>(&[0xFF; 32]);
        assert!(d[..P::LEN1].iter().all(|x| *x == 15));
        assert!(d[P::LEN1..P::LEN].iter().all(|x| *x == 0));
    }

    #[test]
    fn lanes_are_canonically_padded_after_every_walk() {
        let chains = epoch_secret_chains::<Sha3_256Hash, ParamsTestFastL3W8>(&[9u8; 32]);
        let head = chain_walk::<Sha3_256Hash, ParamsTestFastL3W8>(&TW, &chains[0], 3, 0, 0);
        assert!(head[24..].iter().all(|b| *b == 0));
    }
}
