use bud_proof::chips::sha256::{
    pad_sha256_blocks, prove_bitcoin_double_sha256_headers, prove_bound_sha256_compressions,
    sha256_compress, verify_bitcoin_double_sha256_headers, verify_bound_sha256_compressions,
    Sha256ChipError, SHA256_IV,
};
use sha2::{Digest, Sha256};

fn words_to_bytes(words: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, w) in words.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
    }
    out
}

fn hex_to_array<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), N * 2);
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
            .unwrap_or_else(|e| panic!("invalid hex: {e}"));
    }
    out
}

/// Real Bitcoin Mainnet Block #0 (Genesis, 2009-01-03) 80-byte wire header.
const BITCOIN_GENESIS_HEADER_HEX: &str = concat!(
    "01000000",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a",
    "29ab5f49",
    "ffff001d",
    "1dac2b7c"
);

/// Raw `SHA256(SHA256(genesis_header))` (reverse of display hash `000000000019d668...`).
const BITCOIN_GENESIS_SHA256D_RAW_HEX: &str =
    "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000";

/// Real Bitcoin Mainnet Block #100,000 80-byte wire header.
const BITCOIN_BLOCK_100000_HEADER_HEX: &str = concat!(
    "01000000",
    "50120119172a610421a6c3011dd330d9df07b63616c2cc1f1cd0020000000000",
    "6657a9252aacd5c0b2940996ecff952228c3067cc38d4885efb5a4ac4247e9f3",
    "37221b4d",
    "4c86041b",
    "0f2b5710"
);

/// Raw `SHA256(SHA256(block_100000_header))` (reverse of display hash
/// `000000000003ba27aa200b1cecaad478d2b00432346c3f1f3986da1afd33e506`).
const BITCOIN_BLOCK_100000_SHA256D_RAW_HEX: &str =
    "06e533fd1ada86391f3f6c343204b0d278d4aaec1c0b20aa27ba030000000000";

#[test]
fn nist_fips_180_4_vectors_match_oracle_and_stark_proof() {
    // FIPS 180-4 empty message "", "abc", and 448-bit two-block message
    // "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".
    let vectors: &[(&[u8], &str)] = &[
        (
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
    ];

    let mut compressions = Vec::new();
    for &(msg, expected_hex) in vectors {
        let blocks = pad_sha256_blocks(msg);
        assert!(!blocks.is_empty(), "padded SHA-256 message has >=1 block");
        let mut state = SHA256_IV;
        for blk in blocks {
            let next = sha256_compress(state, blk);
            compressions.push((state, blk));
            state = next;
        }
        let digest = words_to_bytes(&state);
        assert_eq!(digest, hex_to_array::<32>(expected_hex));
        let ref_digest: [u8; 32] = Sha256::digest(msg).into();
        assert_eq!(digest, ref_digest);
    }

    let (proof, claims) = prove_bound_sha256_compressions(&compressions)
        .unwrap_or_else(|e| panic!("STARK prove failed: {e:?}"));
    verify_bound_sha256_compressions(&claims, &proof)
        .unwrap_or_else(|e| panic!("STARK verify failed: {e:?}"));

    // Forgery 1: mutating a single bit in output_state must fail verification.
    let mut forged_out = claims.clone();
    forged_out[1].output_state[0] ^= 1;
    assert!(verify_bound_sha256_compressions(&forged_out, &proof).is_err());

    // Forgery 2: mutating a single bit in block_words must fail verification.
    let mut forged_blk = claims.clone();
    forged_blk[0].block_words[0] ^= 0x8000_0000;
    assert!(verify_bound_sha256_compressions(&forged_blk, &proof).is_err());

    // Forgery 3: mutating input_state (chaining link) must fail verification.
    let mut forged_in = claims.clone();
    forged_in[2].input_state[7] = forged_in[2].input_state[7].wrapping_add(1);
    assert!(verify_bound_sha256_compressions(&forged_in, &proof).is_err());
}

#[test]
fn bitcoin_genesis_and_block_100000_double_sha256_prove_and_refuse_forgeries() {
    let genesis = hex_to_array::<80>(BITCOIN_GENESIS_HEADER_HEX);
    let blk_100k = hex_to_array::<80>(BITCOIN_BLOCK_100000_HEADER_HEX);
    let headers = [genesis, blk_100k];

    let (proof, digests) = prove_bitcoin_double_sha256_headers(&headers)
        .unwrap_or_else(|e| panic!("Bitcoin SHA256d STARK prove failed: {e:?}"));
    assert_eq!(digests.len(), 2);
    assert_eq!(
        digests[0],
        hex_to_array::<32>(BITCOIN_GENESIS_SHA256D_RAW_HEX)
    );
    assert_eq!(
        digests[1],
        hex_to_array::<32>(BITCOIN_BLOCK_100000_SHA256D_RAW_HEX)
    );

    verify_bitcoin_double_sha256_headers(&headers, &digests, &proof)
        .unwrap_or_else(|e| panic!("Bitcoin SHA256d STARK verify failed: {e:?}"));

    // Rejection 1: tampered nonce byte in Bitcoin header.
    let mut bad_headers = headers;
    bad_headers[0][79] ^= 0x01;
    assert!(verify_bitcoin_double_sha256_headers(&bad_headers, &digests, &proof).is_err());

    // Rejection 2: tampered claimed block hash.
    let mut bad_digests = digests.clone();
    bad_digests[1][0] ^= 0x01;
    assert!(verify_bitcoin_double_sha256_headers(&headers, &bad_digests, &proof).is_err());

    // Rejection 3: spliced / unlinked midstate witness between compression 0 and 1.
    let mut bad_midstate_proof = proof.clone();
    bad_midstate_proof.header_midstates[0][0] ^= 0x0000_0001;
    assert!(verify_bitcoin_double_sha256_headers(&headers, &digests, &bad_midstate_proof).is_err());

    // Rejection 4: spliced first-pass digest witness between compression 1 and 2.
    let mut bad_first_pass = proof.clone();
    bad_first_pass.first_pass_digests[1][3] ^= 0x0001_0000;
    assert!(verify_bitcoin_double_sha256_headers(&headers, &digests, &bad_first_pass).is_err());

    // Rejection 5: empty batch fails closed.
    assert_eq!(
        prove_bitcoin_double_sha256_headers(&[]).err(),
        Some(Sha256ChipError::Empty)
    );
}
