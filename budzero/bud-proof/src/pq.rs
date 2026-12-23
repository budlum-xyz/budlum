//! VM execution proofs under the post-quantum profile.
//!
//! The statement and the AIR are those of an open proof
//! ([`crate::plonky3_prover::Plonky3Adapter`]); what changes is what the proof
//! is worth against a quantum attacker. The parameters are the `PQ_PROFILE_*`
//! constants: the challenge field is the degree 5 extension, every commitment
//! and the transcript use Keccak with 512 bits of output and 1024 bits of
//! capacity, and the FRI queries run at rate 1/16. `stark-soundness` reads
//! the same constants and reports at least 128 bits in the quantum reading.
//!
//! A proof is several times larger and slower to make than an open one, so it
//! is for proofs that are kept: the ones of a universal light proof and of an
//! archive.

use bud_vm::Step;
use p3_challenger::{HashChallenger, SerializingChallenger64};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_goldilocks::Goldilocks;
use p3_keccak::KeccakF;
use p3_matrix::Matrix;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{
    CompressionFunctionFromHasher, CryptographicHasher, PaddingFreeSponge, SerializingHasher,
};
use p3_util::log2_strict_usize;
use tiny_keccak::{Hasher, Keccak};

use crate::adapter::{
    ExecutionPublicInputs, ProofEnvelope, ProverError, VerifyError, PROOF_FORMAT_VERSION,
};
use crate::bud_stark::{
    prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed, Proof, StarkConfig,
};
use crate::plonky3_air::BudAir;
use crate::plonky3_prover::{
    aux_trace_generator, checked_trace_rows, to_public_values, trace_matrix_class, Plonky3Adapter,
    PQ_PROFILE_COMMIT_POW_BITS, PQ_PROFILE_EXT_DEGREE, PQ_PROFILE_LOG_BLOWUP,
    PQ_PROFILE_LOG_FINAL_POLY_LEN, PQ_PROFILE_MAX_LOG_ARITY, PQ_PROFILE_MERKLE_HASH_BITS,
    PQ_PROFILE_NUM_QUERIES, PQ_PROFILE_QUERY_POW_BITS, PROOF_CLASS_TAG_PQ,
};

/// Backend label of a proof under the profile.
/// exposed for: a reader that tells a profile proof from the other classes.
pub const BACKEND_PQ: &str = "Plonky3-Keccak512-Goldilocks5";
/// Name of the FRI parameters of the profile.
/// exposed for: a reader that tells a profile proof from the other classes.
pub const PQ_FRI_PARAMS_ID: &str = "fri-blowup16-q122-pow16-pq";
/// Largest accepted proof. The one-step proof is 1,523,630 bytes; each doubling
/// of the trace adds one Merkle level per query and commitment.
/// exposed for: a transport that bounds what it buffers.
pub const MAX_PQ_PROOF_BYTES: usize = 8 << 20;

/// 64-bit words of a digest.
const DIGEST_WORDS: usize = 8;
/// Words one permutation absorbs: 25 less a capacity of 1024 bits.
const RATE_WORDS: usize = 9;
const _: () = {
    assert!(DIGEST_WORDS * 64 == PQ_PROFILE_MERKLE_HASH_BITS as usize);
    assert!((25 - RATE_WORDS) * 64 == 2 * PQ_PROFILE_MERKLE_HASH_BITS as usize);
    assert!(PQ_PROFILE_EXT_DEGREE == 5);
};

type EF = BinomialExtensionField<Goldilocks, 5>;
type WordHash = PaddingFreeSponge<KeccakF, 25, RATE_WORDS, DIGEST_WORDS>;
type LeafHash = SerializingHasher<WordHash>;
type Compress = CompressionFunctionFromHasher<WordHash, 2, DIGEST_WORDS>;
type Mmcs = MerkleTreeMmcs<Goldilocks, u64, LeafHash, Compress, 2, DIGEST_WORDS>;
type FriMmcs = ExtensionMmcs<Goldilocks, EF, Mmcs>;
type Pcs = TwoAdicFriPcs<Goldilocks, Radix2DitParallel<Goldilocks>, Mmcs, FriMmcs>;
type Challenger = SerializingChallenger64<Goldilocks, HashChallenger<u8, TranscriptHash, 64>>;
type PqConfig = StarkConfig<Pcs, EF, Challenger>;

/// Keccak-512 over bytes, for the transcript.
#[derive(Clone, Copy, Debug)]
struct TranscriptHash;

impl CryptographicHasher<u8, [u8; 64]> for TranscriptHash {
    fn hash_iter<I: IntoIterator<Item = u8>>(&self, input: I) -> [u8; 64] {
        let bytes: Vec<u8> = input.into_iter().collect();
        self.hash_iter_slices([bytes.as_slice()])
    }

    fn hash_iter_slices<'a, I: IntoIterator<Item = &'a [u8]>>(&self, input: I) -> [u8; 64] {
        let mut hasher = Keccak::v512();
        for part in input {
            hasher.update(part);
        }
        let mut digest = [0u8; 64];
        hasher.finalize(&mut digest);
        digest
    }
}

fn pq_config() -> PqConfig {
    let words = WordHash::new(KeccakF {});
    let mmcs = Mmcs::new(LeafHash::new(words), Compress::new(words), 0);
    let fri = FriParameters {
        log_blowup: PQ_PROFILE_LOG_BLOWUP as usize,
        max_log_arity: PQ_PROFILE_MAX_LOG_ARITY as usize,
        log_final_poly_len: PQ_PROFILE_LOG_FINAL_POLY_LEN as usize,
        num_queries: PQ_PROFILE_NUM_QUERIES as usize,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: PQ_PROFILE_COMMIT_POW_BITS as usize,
        query_proof_of_work_bits: PQ_PROFILE_QUERY_POW_BITS as usize,
        mmcs: FriMmcs::new(mmcs.clone()),
    };
    let security = vec![
        fri.log_blowup as u64,
        fri.max_log_arity as u64,
        fri.log_final_poly_len as u64,
        fri.num_queries as u64,
        fri.batch_proof_of_work_bits as u64,
        fri.commit_proof_of_work_bits as u64,
        fri.query_proof_of_work_bits as u64,
        PROOF_CLASS_TAG_PQ,
    ];
    let pcs = Pcs::new(Radix2DitParallel::default(), mmcs, fri);
    let challenger = Challenger::new(HashChallenger::new(Vec::new(), TranscriptHash));
    PqConfig::new_with_security(pcs, challenger, security)
}

/// Prove one execution under the profile. The proof is open: it hides
/// nothing.
///
/// # Errors
///
/// As [`crate::adapter::ProverAdapter::prove`].
pub fn prove_pq(
    trace: &[Step],
    public_inputs: &ExecutionPublicInputs,
    program: &[u64],
) -> Result<ProofEnvelope, ProverError> {
    Plonky3Adapter::check_terminal_step(trace, public_inputs)?;
    checked_trace_rows(trace.len())?;
    let (matrix, num_steps) = trace_matrix_class(trace, program, public_inputs, None, false)?;
    let config = pq_config();
    let air = BudAir {
        hiding: false,
        num_steps,
        program: program.to_vec(),
    };
    let degree_bits = log2_strict_usize(matrix.height());
    let (preprocessed, _) = setup_preprocessed(&config, &air, degree_bits).ok_or_else(|| {
        ProverError::TraceGenerationError("BudAir preprocessed ROM rejected program".to_string())
    })?;
    let proof = prove_with_preprocessed(
        &config,
        &air,
        matrix.clone(),
        Some(aux_trace_generator(matrix, num_steps, program.to_vec())),
        &to_public_values(public_inputs),
        Some(&preprocessed),
    );
    Ok(ProofEnvelope {
        proof_format_version: PROOF_FORMAT_VERSION,
        backend: BACKEND_PQ.to_string(),
        p3_version: crate::adapter::P3_VERSION.to_string(),
        fri_params_id: PQ_FRI_PARAMS_ID.to_string(),
        public_inputs_hash: public_inputs.hash(),
        proof_bytes: postcard::to_allocvec(&proof)
            .map_err(|e| ProverError::SerializationError(e.to_string()))?,
        degree_bits: degree_bits as u32,
    })
}

/// Verify a proof under the profile. Applies every rule the open class
/// applies to a statement.
///
/// # Errors
///
/// The envelope is of another class, the statement breaks a rule, or the
/// proof does not verify.
pub fn verify_pq(
    envelope: &ProofEnvelope,
    expected_inputs: &ExecutionPublicInputs,
    program: &[u64],
    activation: bud_isa::MainnetActivation,
) -> Result<(), VerifyError> {
    let refuse = |what: &str| Err(VerifyError::InvalidEnvelope(what.to_string()));
    if envelope.proof_bytes.len() > MAX_PQ_PROOF_BYTES {
        return refuse("proof bytes exceed the cap of the profile");
    }
    expected_inputs.validate_shape()?;
    if envelope.proof_format_version != PROOF_FORMAT_VERSION
        || envelope.backend != BACKEND_PQ
        || envelope.p3_version != crate::adapter::P3_VERSION
        || envelope.fri_params_id != PQ_FRI_PARAMS_ID
    {
        return refuse("not a proof of the post-quantum profile");
    }
    if envelope.public_inputs_hash != expected_inputs.hash() {
        return Err(VerifyError::PublicInputsMismatch);
    }
    let rows = Plonky3Adapter::statement_rows(expected_inputs, program, activation, false)?;
    let degree_bits = log2_strict_usize(rows);
    if envelope.degree_bits != degree_bits as u32 {
        return refuse("degree_bits disagrees with the statement");
    }
    let (proof, trailing): (Proof<PqConfig>, &[u8]) =
        postcard::take_from_bytes(&envelope.proof_bytes)
            .map_err(|e| VerifyError::DeserializationError(e.to_string()))?;
    if !trailing.is_empty() {
        return Err(VerifyError::DeserializationError(
            "trailing bytes after the proof".to_string(),
        ));
    }
    let config = pq_config();
    let air = BudAir {
        hiding: false,
        num_steps: usize::try_from(expected_inputs.trace_len)
            .map_err(|_| VerifyError::PublicInputsMismatch)?,
        program: program.to_vec(),
    };
    let Some((_, key)) = setup_preprocessed(&config, &air, degree_bits) else {
        return refuse("BudAir preprocessed ROM rejected program");
    };
    verify_with_preprocessed(
        &config,
        &air,
        &proof,
        &to_public_values(expected_inputs),
        Some(&key),
    )
    .map_err(|_| VerifyError::InvalidProof)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapter::ProverAdapter;
    use crate::recursion::tests::execution;
    use bud_isa::MainnetActivation;

    #[test]
    fn a_proof_under_the_profile_verifies_and_binds_its_statement() {
        let activation = MainnetActivation::default();
        let (program, vm, inputs) = execution(11, 22);
        let started = std::time::Instant::now();
        let proof = prove_pq(&vm.trace, &inputs, &program).expect("proves");
        println!(
            "profile proof: {} bytes, {:?}",
            proof.proof_bytes.len(),
            started.elapsed()
        );
        verify_pq(&proof, &inputs, &program, activation).expect("verifies");

        // Another statement behind a matching hash.
        let mut other = inputs.clone();
        other.gas_used += 1;
        let mut relabelled = proof.clone();
        relabelled.public_inputs_hash = other.hash();
        assert!(matches!(
            verify_pq(&relabelled, &other, &program, activation),
            Err(VerifyError::InvalidProof)
        ));
        let mut longer = proof.clone();
        longer.proof_bytes.push(0);
        assert!(verify_pq(&longer, &inputs, &program, activation).is_err());

        // Neither class accepts the other's proof, whatever its labels say.
        let open = Plonky3Adapter::prove(&vm.trace, &inputs, &program).expect("open");
        assert!(verify_pq(&open, &inputs, &program, activation).is_err());
        let mut posing = open.clone();
        posing.backend = BACKEND_PQ.to_string();
        posing.fri_params_id = PQ_FRI_PARAMS_ID.to_string();
        assert!(verify_pq(&posing, &inputs, &program, activation).is_err());
        assert!(Plonky3Adapter::verify(&proof, &inputs, &program).is_err());
    }

    #[test]
    fn the_transcript_hash_is_keccak_512() {
        // The Keccak team's vector for the empty string.
        let digest = TranscriptHash.hash_iter(core::iter::empty::<u8>());
        assert_eq!(digest[..4], [0x0e, 0xab, 0x42, 0xde]);
        let parts: [&[u8]; 2] = [b"ab", b"c"];
        assert_eq!(
            TranscriptHash.hash_iter_slices(parts),
            TranscriptHash.hash_iter(*b"abc")
        );
    }
}
