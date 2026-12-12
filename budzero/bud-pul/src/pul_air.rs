//! PulAir: the statement and the batch layout of the PUL stamp.
//!
//! A stamp claims, for a batch of transactions, that each `(txid,
//! from_address, suite_id)` carries a valid signature of its suite. This
//! module fixes what is proven and how a batch is laid out for the chips:
//!
//! * [`PulStatement`] and its canonical encoding (length-prefixed fields);
//! * [`absorb_states`]: the Keccak-f inputs of the sponge over the encoded
//!   batch (rate 136 bytes, pad10*1 with the Keccak domain byte), which the
//!   Keccak chip proves;
//! * [`prove_batch`] / [`verify_batch`]: the chip proof of those
//!   permutations together with the statements it was made for.
//!
//! What this does not yet do, and so what no claim may rest on: the chip AIR
//! exposes no public inputs, so nothing inside the proof binds the sponge
//! inputs to the statements, and the ML-DSA verification is not part of the
//! trace. Because a chip proof of one batch of permutations therefore verifies
//! beside *any* statement list, [`verify_batch`] refuses every batch instead
//! of accepting one it cannot bind - a verifier that says yes to whatever it is
//! handed is worse than one that says nothing. Both gaps are the remaining
//! work, and the refusal is lifted with the binding.
//! WIRING: library - the AIR-shape helpers here are the proof-side surface the chip benches and tests drive; no node path calls them.

use crate::keccak_chip::{prove_keccak_f, verify_keccak_f, KeccakChipError, MAX_PERMUTATIONS};
use bud_proof::plonky3_prover::ChipProof;

/// The Keccak-256 rate in bytes.
/// exposed for: the proof/VM crate's test-and-tooling surface - production readers land with the prover wiring.
pub const RATE_BYTES: usize = 136;

/// The domain separator that opens every encoded stamp batch, so a batch
/// sponge can never be read as the sponge of some other Keccak input.
const STAMP_BATCH_DOMAIN: &[u8; 19] = b"BDLM_STAMP_BATCH_V1";

/// The bytes one encoded statement takes.
const ENCODED_STATEMENT_BYTES: usize = 3 * 8 + 32 + 32 + 2;

/// The most statements whose sponge still fits the chip's permutation cap.
const MAX_BATCH_STATEMENTS: usize =
    (MAX_PERMUTATIONS * RATE_BYTES - (STAMP_BATCH_DOMAIN.len() + 8 + 1)) / ENCODED_STATEMENT_BYTES;

/// One proven transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
/// exposed for: the proof/VM crate's test-and-tooling surface - production readers land with the prover wiring.
pub struct PulStatement {
    pub txid: [u8; 32],
    pub from_address: [u8; 32],
    pub suite_id: u16,
}

impl PulStatement {
    /// The canonical encoding: each field preceded by its little-endian u64
    /// length.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENCODED_STATEMENT_BYTES);
        for field in [
            &self.txid[..],
            &self.from_address[..],
            &self.suite_id.to_be_bytes()[..],
        ] {
            out.extend_from_slice(&(field.len() as u64).to_le_bytes());
            out.extend_from_slice(field);
        }
        out
    }

    fn is_non_zero(&self) -> bool {
        self.txid != [0u8; 32] && self.from_address != [0u8; 32]
    }
}

/// The encoded batch: the domain separator, the statement count, then every
/// statement.
#[must_use]
/// exposed for: the proof/VM crate's test-and-tooling surface - production readers land with the prover wiring.
pub fn encode_batch(statements: &[PulStatement]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        STAMP_BATCH_DOMAIN.len() + 8 + statements.len().saturating_mul(ENCODED_STATEMENT_BYTES),
    );
    out.extend_from_slice(STAMP_BATCH_DOMAIN);
    out.extend_from_slice(&(statements.len() as u64).to_le_bytes());
    for statement in statements {
        out.extend_from_slice(&statement.encode());
    }
    out
}

/// The Keccak-f input state of every absorption of the sponge over `bytes`.
#[must_use]
/// exposed for: the proof/VM crate's test-and-tooling surface - production readers land with the prover wiring.
pub fn absorb_states(bytes: &[u8]) -> Vec<[u64; 25]> {
    let mut padded = bytes.to_vec();
    padded.push(0x01);
    while !padded.len().is_multiple_of(RATE_BYTES) {
        padded.push(0);
    }
    if let Some(last) = padded.last_mut() {
        *last |= 0x80;
    }
    let mut state = [0u64; 25];
    let mut inputs = Vec::with_capacity(padded.len() / RATE_BYTES);
    for block in padded.chunks(RATE_BYTES) {
        for (i, lane) in block.chunks(8).enumerate() {
            let mut word = [0u8; 8];
            word.copy_from_slice(lane);
            state[i] ^= u64::from_le_bytes(word);
        }
        inputs.push(state);
        let mut next = state;
        keccak_f(&mut next);
        state = next;
    }
    inputs
}

/// Keccak-f[1600], the reference permutation (FIPS 202).
fn keccak_f(a: &mut [u64; 25]) {
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808A,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808B,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008A,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000A,
        0x0000_0000_8000_808B,
        0x8000_0000_0000_008B,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800A,
        0x8000_0000_8000_000A,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];
    const ROT: [u32; 25] = [
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56,
        14,
    ];
    for rc in RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                a[x + 5 * y] ^= d;
            }
        }
        let mut b = [0u64; 25];
        for x in 0..5 {
            for y in 0..5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = a[x + 5 * y].rotate_left(ROT[x + 5 * y]);
            }
        }
        for x in 0..5 {
            for y in 0..5 {
                a[x + 5 * y] = b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }
        a[0] ^= rc;
    }
}

/// A batch proof: the statements and the chip proof over their sponge.
/// exposed for: the proof/VM crate's test-and-tooling surface - production readers land with the prover wiring.
pub struct PulBatchProof {
    pub statements: Vec<PulStatement>,
    pub keccak: ChipProof,
}

/// A batch must hold at least one statement, no more than the chip can absorb,
/// and no statement with an all-zero txid or sender.
fn check_batch_bounds(statements: &[PulStatement]) -> Result<(), KeccakChipError> {
    if statements.is_empty() {
        return Err(KeccakChipError::Empty);
    }
    if statements.len() > MAX_BATCH_STATEMENTS {
        return Err(KeccakChipError::TooMany(statements.len()));
    }
    if !statements.iter().all(PulStatement::is_non_zero) {
        return Err(KeccakChipError::Rejected(
            "stamp statement txid and sender address must be non-zero".into(),
        ));
    }
    Ok(())
}

/// Prove the sponge of a batch with the Keccak chip.
///
/// # Errors
///
/// An empty batch or a chip refusal.
/// exposed for: the proof/VM crate's test-and-tooling surface - production readers land with the prover wiring.
pub fn prove_batch(statements: Vec<PulStatement>) -> Result<PulBatchProof, KeccakChipError> {
    check_batch_bounds(&statements)?;
    let inputs = absorb_states(&encode_batch(&statements));
    let keccak = prove_keccak_f(&inputs)?;
    Ok(PulBatchProof { statements, keccak })
}

/// Verify a batch proof.
///
/// # Errors
///
/// An empty batch, a chip proof that does not verify, or - always, until the
/// statement binding exists - the unbound-proof refusal.
///
/// # Why it refuses
///
/// The chip AIR exposes no public inputs and the trace is the whole proof, so
/// the verification says only "some batch of permutations was run". It does not
/// say which, and nothing in it is tied to `proof.statements`: a valid chip
/// proof produced for unrelated inputs, or replayed from an earlier batch,
/// verifies beside any statement list. The previous version verified the chip
/// proof and returned `Ok`, which certified statements that were never proven -
/// on a stamp-verification path that is exactly a forged PUL stamp. Fail-closed
/// until the AIR binds the sponge inputs of the batch.
/// exposed for: the proof/VM crate's test-and-tooling surface - production readers land with the prover wiring.
pub fn verify_batch(proof: &PulBatchProof) -> Result<(), KeccakChipError> {
    check_batch_bounds(&proof.statements)?;
    verify_keccak_f(&proof.keccak)?;
    Err(KeccakChipError::UnboundProof)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reference_permutation_matches_tiny_keccak() {
        let mut ours = [7u64; 25];
        let mut theirs = ours;
        keccak_f(&mut ours);
        tiny_keccak::keccakf(&mut theirs);
        assert_eq!(ours, theirs);
    }

    fn statement(seed: u8) -> PulStatement {
        PulStatement {
            txid: [seed; 32],
            from_address: [seed.wrapping_add(1); 32],
            suite_id: u16::from(seed),
        }
    }

    /// The prover produces the chip proof of the batch's sponge; the verifier
    /// refuses it, because nothing binds that proof to these statements.
    ///
    /// The previous test asserted `verify_batch(&proof).is_ok()` and so locked
    /// the gap in: it is the only reason nothing caught a verifier that accepted
    /// arbitrary statement lists.
    #[test]
    fn a_batch_proves_but_the_unbound_proof_is_refused() {
        let statement = statement(1);
        assert_eq!(
            absorb_states(&encode_batch(std::slice::from_ref(&statement))).len(),
            1
        );
        let proof = prove_batch(vec![statement]).expect("proves");
        assert_eq!(verify_batch(&proof), Err(KeccakChipError::UnboundProof));
        assert!(prove_batch(Vec::new()).is_err());
    }

    /// A chip proof is not a statement: the same proof verifies beside any
    /// statement list, and it is refused beside every one of them.
    #[test]
    fn a_proof_from_another_batch_does_not_verify_these_statements() {
        let honest = prove_batch(vec![statement(1)]).expect("proves");
        let replayed = PulBatchProof {
            statements: vec![statement(9)],
            keccak: honest.keccak.clone(),
        };
        assert_eq!(verify_batch(&replayed), Err(KeccakChipError::UnboundProof));

        let honest_again = PulBatchProof {
            statements: vec![statement(1)],
            keccak: honest.keccak,
        };
        assert_eq!(
            verify_batch(&honest_again),
            Err(KeccakChipError::UnboundProof),
            "the honest batch is refused too: the refusal is not a statement check"
        );
    }

    /// A zero txid or sender, an over-long batch and an empty batch are all
    /// refused before any proving, and the encoding opens with the domain tag.
    #[test]
    fn a_stamp_batch_refuses_zero_statements_and_oversize() {
        let mut zero_txid = statement(1);
        zero_txid.txid = [0u8; 32];
        assert!(matches!(
            prove_batch(vec![zero_txid]),
            Err(KeccakChipError::Rejected(_))
        ));
        let mut zero_sender = statement(1);
        zero_sender.from_address = [0u8; 32];
        assert!(matches!(
            prove_batch(vec![zero_sender]),
            Err(KeccakChipError::Rejected(_))
        ));
        let too_many = vec![statement(1); MAX_BATCH_STATEMENTS + 1];
        assert_eq!(
            check_batch_bounds(&too_many),
            Err(KeccakChipError::TooMany(MAX_BATCH_STATEMENTS + 1))
        );
        assert_eq!(check_batch_bounds(&[]), Err(KeccakChipError::Empty));
        assert!(encode_batch(&[statement(1)]).starts_with(STAMP_BATCH_DOMAIN));
        let fits =
            (STAMP_BATCH_DOMAIN.len() + 8 + 1 + MAX_BATCH_STATEMENTS * ENCODED_STATEMENT_BYTES)
                .div_ceil(RATE_BYTES);
        assert!(fits <= MAX_PERMUTATIONS);
    }
}
