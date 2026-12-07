//! The obligations of the design record: the cross test against SLH-DSA,
//! the refusals, the exhaustive domination count and the sign-once
//! scenarios (crash, torn write, restored backup, fault injection).

use slh_dsa::{Shake256s, SigningKey};

use crate::adrs::Adrs;
use crate::leaf_map;
use crate::params::{Profile, LEN, N};
use crate::shake::shake256_into;
use crate::signature::{verify, verify_bytes, verify_counting, Signature};
use crate::signer::{verify_handover, verify_ownership, EraKey, FileStore, MemoryStore, Signer};
use crate::wots::{digits, digits_with, leaf_adrs, Ctx};
use crate::xmss::{root_from_leaf, Tree};
use crate::{Error, SignOnceStore};

const SK_SEED: [u8; N] = [0x11; N];
const SK_PRF: [u8; N] = [0x22; N];
const PK_SEED: [u8; N] = [0x33; N];

fn slh_tree_address(tree: u64) -> [u8; 12] {
    let mut t = [0u8; 12];
    t[4..].copy_from_slice(&tree.to_be_bytes());
    t
}

/// With every leaf seed set to `SK.seed`, the tree builder of BUDL at
/// height 8 and layer address 7 is the top XMSS tree of
/// SLH-DSA-SHAKE-256s, so its root is `PK.root` of the SLH-DSA key.
#[test]
fn tree_builder_reproduces_the_slh_dsa_shake_256s_public_root() {
    let sk = SigningKey::<Shake256s>::slh_keygen_internal(&SK_SEED, &SK_PRF, &PK_SEED);
    let vk: &slh_dsa::VerifyingKey<Shake256s> = sk.as_ref();
    let vk_bytes = vk.to_bytes();
    assert_eq!(&vk_bytes[..N], &PK_SEED);
    let mut ctx = Ctx::new(&PK_SEED);
    let tree = Tree::build(&mut ctx, &Adrs::new(7, [0u8; 12]), 8, |_| SK_SEED);
    assert_eq!(&vk_bytes[N..], &tree.root());
}

/// The top-layer XMSS signature inside an SLH-DSA-SHAKE-256s signature
/// verifies through the BUDL WOTS+ and path code to `PK.root`.
#[test]
fn slh_dsa_top_layer_signature_verifies_through_the_budl_path() {
    let sk = SigningKey::<Shake256s>::slh_keygen_internal(&SK_SEED, &SK_PRF, &PK_SEED);
    let vk: &slh_dsa::VerifyingKey<Shake256s> = sk.as_ref();
    let vk_bytes = vk.to_bytes();
    let pk_root: [u8; N] = vk_bytes[N..].try_into().expect("32 bytes");
    let message = b"cross test message";
    let opt_rand = [0x44u8; N];
    let sig = sk.slh_sign_internal(&[message], Some(&opt_rand)).to_bytes();
    assert_eq!(sig.len(), 29_792);

    // H_msg(R, PK.seed, PK.root, M) = SHAKE256(R || PK.seed || PK.root || M, 8m), m = 47.
    let r = &sig[..N];
    let mut digest = [0u8; 47];
    shake256_into(&[r, &PK_SEED, &pk_root, message], &mut digest);
    let mut idx = [0u8; 8];
    idx[1..].copy_from_slice(&digest[39..46]);
    let idx_tree = u64::from_be_bytes(idx);
    let layer6_tree = idx_tree >> 48;
    let top_leaf = u32::try_from(layer6_tree & 0xff).expect("eight bits");

    // The message the top layer signs is the root of the layer-6 tree.
    let mut ctx = Ctx::new(&PK_SEED);
    let layer6 = Tree::build(
        &mut ctx,
        &Adrs::new(6, slh_tree_address(layer6_tree)),
        8,
        |_| SK_SEED,
    );
    let top_msg = layer6.root();

    let xmss = &sig[sig.len() - (LEN + 8) * N..];
    let mut chains = [[0u8; N]; LEN];
    for (i, c) in chains.iter_mut().enumerate() {
        c.copy_from_slice(&xmss[i * N..(i + 1) * N]);
    }
    let auth: Vec<[u8; N]> = (0..8)
        .map(|k| {
            let mut n = [0u8; N];
            n.copy_from_slice(&xmss[(LEN + k) * N..(LEN + k + 1) * N]);
            n
        })
        .collect();
    let base = Adrs::new(7, [0u8; 12]);
    let leaf_node = ctx.pk_from_sig(&chains, &digits(&top_msg), &leaf_adrs(&base, top_leaf));
    assert_eq!(
        root_from_leaf(&mut ctx, &base, top_leaf, leaf_node, &auth),
        pk_root
    );
}

fn small() -> Profile {
    Profile::test_only(5).expect("small profile")
}

fn signer(era: u32) -> Signer<MemoryStore> {
    let key = EraKey::generate(small(), &[0x55; N], era);
    Signer::open(key, MemoryStore::default(), None).expect("fresh store")
}

#[test]
fn sign_and_verify_round_trip_at_the_mapped_leaf() {
    let mut s = signer(3);
    let pk = s.key().public_key();
    let msg = [0xA5u8; N];
    let leaf = leaf_map::validator_proposal(small(), 10, 9, 0).expect("in era");
    let sig = s.sign(leaf, b"BDLM/LDF_PROPOSAL/V1", &msg).expect("signs");
    assert_eq!(sig.to_bytes().len(), small().signature_len());
    verify(small(), &pk, 3, leaf, b"BDLM/LDF_PROPOSAL/V1", &msg, &sig).expect("verifies");
    verify_bytes(
        small(),
        &pk,
        3,
        leaf,
        b"BDLM/LDF_PROPOSAL/V1",
        &msg,
        &sig.to_bytes(),
    )
    .expect("wire form verifies");
}

#[test]
fn verify_refuses_wrong_leaf_era_context_message_and_flipped_bytes() {
    let mut s = signer(1);
    let pk = s.key().public_key();
    let msg = [7u8; N];
    let ctx = b"BDLM/LDF_VOTE/V1";
    let sig = s.sign(6, ctx, &msg).expect("signs");
    assert_eq!(
        verify(small(), &pk, 1, 7, ctx, &msg, &sig),
        Err(Error::WrongLeaf {
            expected: 7,
            got: 6
        })
    );
    assert_eq!(
        verify(small(), &pk, 2, 6, ctx, &msg, &sig),
        Err(Error::WrongEra {
            expected: 2,
            got: 1
        })
    );
    assert_eq!(
        verify(small(), &pk, 1, 6, b"BDLM/LDF_LOCK/V1", &msg, &sig),
        Err(Error::BadSignature)
    );
    assert_eq!(
        verify(small(), &pk, 1, 6, ctx, &[8u8; N], &sig),
        Err(Error::BadSignature)
    );
    // One byte of every region flipped.
    let wire = sig.to_bytes();
    for at in [8usize, 40, 40 + 31 * N, wire.len() - 1] {
        let mut bad = wire.clone();
        bad[at] ^= 0x01;
        assert!(
            verify_bytes(small(), &pk, 1, 6, ctx, &msg, &bad).is_err(),
            "flip at {at}"
        );
    }
    // A cut path is a length error, never a parse of something shorter.
    assert!(matches!(
        Signature::from_bytes(small(), &wire[..wire.len() - N]),
        Err(Error::WrongLength { .. })
    ));
    let mut short = sig.clone();
    short.auth_path.pop();
    assert!(matches!(
        verify(small(), &pk, 1, 6, ctx, &msg, &short),
        Err(Error::WrongLength { .. })
    ));
}

/// Advancing one chain by a step is what a forger can do with a used
/// signature: it turns the signature into one on a message whose digit is
/// one higher. The checksum of that message is lower in at least one
/// checksum digit, which would need a step back along a one-way chain, so
/// the forged signature recomputes another key.
#[test]
fn a_digit_raised_with_its_honest_checksum_does_not_verify() {
    let pk_seed = [9u8; N];
    let seed = [10u8; N];
    let mut ctx = Ctx::new(&pk_seed);
    let base = Adrs::new(0, Adrs::tree_address(0, 0xFF05));
    let adrs = leaf_adrs(&base, 4);
    let pk = ctx.pk_gen(&seed, &adrs);
    let msg = [0x10u8; N];
    let d = digits(&msg);
    let mut sig = ctx.sign(&d, &seed, &adrs);
    let mut raised = msg;
    raised[0] = 0x20;
    let d2 = digits(&raised);
    assert_eq!(d2[0], d[0] + 1);
    assert!(d2[64..].iter().zip(&d[64..]).any(|(a, b)| a < b));
    let mut step = adrs;
    step.set_chain(0);
    step.set_hash(d[0]);
    sig[0] = ctx.f(&step, &sig[0]);
    assert_ne!(ctx.pk_from_sig(&sig, &d2, &adrs), pk);
}

/// Exhaustive count on parameters small enough to enumerate: with the FIPS
/// 205 checksum, no digit vector dominates another, so no single signature
/// yields a forgery on any other message by walking chains forward.
#[test]
fn no_signature_dominates_another_message_exhaustive_count() {
    for (lg_w, len1, len2, msg_bytes) in [(2u32, 4usize, 2usize, 1usize), (4, 3, 2, 2)] {
        let total = 1usize << (lg_w as usize * len1);
        let vectors: Vec<Vec<u32>> = (0..total)
            .map(|m| {
                let shifted = m << (msg_bytes * 8 - lg_w as usize * len1);
                let be = (shifted as u32).to_be_bytes();
                digits_with(&be[4 - msg_bytes..], lg_w, len1, len2)
            })
            .collect();
        let mut dominated = 0u64;
        for (i, a) in vectors.iter().enumerate() {
            for (j, b) in vectors.iter().enumerate() {
                if i != j && a.iter().zip(b).all(|(x, y)| x >= y) {
                    dominated += 1;
                }
            }
        }
        assert_eq!(dominated, 0, "lg_w={lg_w} len1={len1}");
    }
}

#[test]
fn sign_once_returns_the_stored_signature_and_refuses_a_second_message() {
    let mut s = signer(0);
    let a = s.sign(9, b"ctx", &[1u8; N]).expect("first");
    let again = s.sign(9, b"ctx", &[1u8; N]).expect("same message");
    assert_eq!(a, again);
    assert_eq!(
        s.sign(9, b"ctx", &[2u8; N]),
        Err(Error::LeafAlreadyUsed { era: 0, leaf: 9 })
    );
    assert_eq!(
        s.sign(9, b"other", &[1u8; N]),
        Err(Error::LeafAlreadyUsed { era: 0, leaf: 9 })
    );
}

#[test]
fn file_store_survives_a_crash_drops_a_torn_tail_and_detects_a_restored_backup() {
    let dir = std::env::temp_dir().join(format!("budl-store-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("journal");
    let _ = std::fs::remove_file(&path);
    let backup = dir.join("journal.bak");

    let key = || EraKey::generate(small(), &[0x66; N], 0);
    {
        let store = FileStore::open(&path).expect("open");
        let mut s = Signer::open(key(), store, None).expect("fresh");
        s.sign(4, b"ctx", &[1u8; N]).expect("leaf 4");
        std::fs::copy(&path, &backup).expect("backup after leaf 4");
        s.sign(8, b"ctx", &[2u8; N]).expect("leaf 8");
        // The process dies here: the signer is dropped without any shutdown.
    }
    {
        let store = FileStore::open(&path).expect("reopen");
        let mut s = Signer::open(key(), store, Some(8)).expect("store knows leaf 8");
        assert_eq!(
            s.sign(8, b"ctx", &[3u8; N]),
            Err(Error::LeafAlreadyUsed { era: 0, leaf: 8 })
        );
    }
    // A torn tail (the write died after a partial record) is dropped.
    {
        let mut bytes = std::fs::read(&path).expect("read");
        bytes.extend_from_slice(&[0u8; 20]);
        std::fs::write(&path, &bytes).expect("write torn tail");
        let store = FileStore::open(&path).expect("torn tail tolerated");
        assert_eq!(store.high_water(0).expect("read"), Some(8));
    }
    // The backup does not know leaf 8, which the chain has seen used.
    let restored = FileStore::open(&backup).expect("open backup");
    assert!(matches!(
        Signer::open(key(), restored, Some(8)),
        Err(Error::StoreBehindChain {
            local: Some(4),
            chain: 8
        })
    ));
    let empty = FileStore::open(&dir.join("never-written")).expect("empty");
    assert!(matches!(
        Signer::open(key(), empty, Some(0)),
        Err(Error::StoreBehindChain {
            local: None,
            chain: 0
        })
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_faulty_signature_is_never_released_or_stored() {
    let mut s = signer(0);
    let good = s.sign(5, b"ctx", &[1u8; N]).expect("good");
    let mut bad = good.clone();
    bad.leaf = 6;
    bad.chains[3][0] ^= 1;
    assert_eq!(
        s.release_for_test(bad, b"ctx", &[1u8; N]),
        Err(Error::SelfCheckFailed)
    );
    // Leaf 6 is still free: the faulty signature was not recorded.
    s.sign(6, b"ctx", &[9u8; N]).expect("leaf 6 still free");
}

#[test]
fn the_ratchet_makes_old_leaves_unsignable() {
    let mut s = signer(0);
    s.advance_ratchet(12);
    assert_eq!(s.sign(11, b"ctx", &[1u8; N]), Err(Error::SeedErased(11)));
    s.sign(12, b"ctx", &[1u8; N]).expect("at the ratchet");
    s.sign(20, b"ctx", &[1u8; N]).expect("above the ratchet");
}

#[test]
fn ownership_proof_and_handover_use_the_management_leaves() {
    let mut old = signer(0);
    let next = EraKey::generate(small(), &crate::next_era_master(&[0x55; N], 0), 1);
    let next_pk = next.public_key();
    let old_pk = old.key().public_key();
    let proof = old.ownership_proof().expect("leaf 0");
    assert_eq!(proof.leaf, leaf_map::OWNERSHIP_LEAF);
    verify_ownership(small(), 0, &old_pk, &proof).expect("ownership verifies");
    assert!(verify_ownership(small(), 0, &next_pk, &proof).is_err());
    let auth = old
        .authorise_handover(small(), 1, &next_pk, 640)
        .expect("leaf 1");
    assert_eq!(auth.leaf, leaf_map::HANDOVER_LEAF);
    verify_handover(small(), 0, &old_pk, small(), 1, &next_pk, 640, &auth).expect("handover");
    assert!(verify_handover(small(), 0, &old_pk, small(), 1, &next_pk, 641, &auth).is_err());
}

#[test]
fn era_key_round_trips_through_its_stored_parts() {
    let key = EraKey::generate(small(), &[0x77; N], 2);
    let back = EraKey::from_parts(
        small(),
        2,
        key.public_key(),
        &key.tree_bytes(),
        crate::SeedChain::from_bytes(&key.chain().to_bytes()).expect("chain"),
    )
    .expect("parts match");
    assert_eq!(back.public_key(), key.public_key());
    let other = EraKey::generate(small(), &[0x78; N], 2);
    assert!(EraKey::from_parts(
        small(),
        2,
        other.public_key(),
        &key.tree_bytes(),
        crate::SeedChain::from_bytes(&key.chain().to_bytes()).expect("chain"),
    )
    .is_err());
}

/// The verification cost the design record reports: about 546 Keccak
/// permutations at height 24. Measured here at height 5 and lifted by the
/// 19 extra path levels (one permutation each).
#[test]
fn verification_cost_matches_the_design_record() {
    let mut s = signer(0);
    let pk = s.key().public_key();
    let mut total = 0u64;
    let samples = 24u32;
    for leaf in 4..4 + samples {
        let msg = [leaf as u8; N];
        let sig = s.sign(leaf, b"ctx", &msg).expect("signs");
        total += verify_counting(small(), &pk, 0, leaf, b"ctx", &msg, &sig).expect("verifies");
    }
    let mean_h24 = total / u64::from(samples) + (24 - 5);
    assert!((450..=650).contains(&mean_h24), "mean {mean_h24}");
}

/// Frozen output: a change to any building block changes this digest.
#[test]
fn kat_signature_digest_is_frozen() {
    let mut s = signer(0);
    let sig = s.sign(4, b"BDLM/LDF_VOTE/V1", &[0u8; N]).expect("signs");
    let mut out = [0u8; N];
    shake256_into(&[&sig.to_bytes()], &mut out);
    let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, KAT_DIGEST);
}

/// Re-frozen 2026-12-06 for the BPQS-2 -> BUDL rename: the only input that
/// moved is the domain tags (`BDLM_BPQS2_*` -> `BDLM_BUDL_*`); with the old
/// tags restored the previous digest `7196be82...e5e2a7` reproduces.
const KAT_DIGEST: &str = "b5471b4e11de5232a10314dd8fb4f6fdd80751d8a469e0b6ee229c48c539fbac";

/// The account default profile at full size: 4 096 leaves, first and last
/// mapped leaves. Run in release by the crate's CI job.
#[test]
#[ignore = "full tree keygen; run in release"]
fn account_profile_h12_full_keygen() {
    let key = EraKey::generate(Profile::H12, &[0x99; N], 0);
    let pk = key.public_key();
    let mut s = Signer::open(key, MemoryStore::default(), None).expect("fresh");
    for counter in [0u64, 2_045] {
        let leaf = leaf_map::account_device(Profile::H12, counter, 0, 1).expect("in era");
        let sig = s.sign(leaf, b"BDLM/TX/V9", &[3u8; N]).expect("signs");
        assert_eq!(sig.to_bytes().len(), 2_568);
        verify(Profile::H12, &pk, 0, leaf, b"BDLM/TX/V9", &[3u8; N], &sig).expect("verifies");
    }
}
