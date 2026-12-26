use bud_vm::Step;
use serde::{Deserialize, Serialize};
use tiny_keccak::{Hasher, Keccak};

/// The current proof format version.
///
/// Every `ProofEnvelope` carries it; the verifier rejects anything else
/// (older bytes are not migrated, newer bytes are not understood). Bump this
/// constant together with any change to the serialized proof shape,
/// transcript, public inputs, or envelope fields - never edit the literals
/// scattered across the codebase, or a bump is silently half-applied.
///
/// Version 2: the challenge field is the cubic extension of Goldilocks and the
/// FRI query count is 76. Version 1 proofs (quadratic extension, 100 queries) gave less
/// than 128 bits provable and are refused.
///
/// Version 3: the statement changed. `trace_len` is counted, a fault is a
/// proven row, `memory_words` is a public input, the event digest and the
/// initial-image root are Poseidon chains, and the trace carries a fourth
/// LogUp column. A version 2 proof is a proof of a weaker statement and is
/// refused.
pub const PROOF_FORMAT_VERSION: u32 = 3;

/// The Plonky3 release the proof system is built on, as the envelope labels it.
pub const P3_VERSION: &str = "0.8.0";

/// The FRI parameter set, as the envelope labels it: blowup 8, 76 queries,
/// 16 bits of grinding on the commit and on the query phase.
pub const FRI_PARAMS_ID: &str = "fri-blowup8-q76-pow16";

/// A proof larger than this is refused before it is deserialized or hashed:
/// the allocation cap that closes the parse-time side of a bloated-proof DoS
/// (the storage side is the slashing-evidence byte bounds, B1).
pub const MAX_ENVELOPE_PROOF_BYTES: usize = 10 * 1024 * 1024;

/// Envelope metadata strings are bounded so a crafted envelope cannot make a
/// verifier allocate without limit at parse time.
const MAX_ENVELOPE_STRING_LEN: usize = 256;

/// The serialized-envelope cap: any file or wire blob beyond this is refused
/// before parsing, so parse-time allocation is bounded by construction.
const MAX_ENVELOPE_SERIALIZED_LEN: usize =
    MAX_ENVELOPE_PROOF_BYTES + MAX_ENVELOPE_STRING_LEN * 4 + 4096;

/// A program or trace longer than this cannot carry a verifiable canonical
/// proof and is refused before hashing or degree computation. Generous on
/// purpose: the canonical programs are a few dozen steps; this only cuts off
/// sizes that could overflow the `3 * trace_len + 1` degree derivation.
pub const MAX_TRACE_LEN: usize = 1 << 20;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ExecutionPublicInputs {
    pub chain_id: u64,
    pub program_hash: [u8; 32],
    pub initial_state_root: [u8; 32],
    pub final_state_root: [u8; 32],
    pub sender: u64,
    pub nonce: u64,
    pub block_height: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub exit_code: u64,
    pub trace_len: u64,
    /// Event digest: a four-lane Poseidon chain over the events in execution
    /// order (`bud_vm::event_chain_step`), packed as four little-endian
    /// 64-bit lanes. The AIR runs the chain on every `Log` and `Syscall` 6
    /// row and binds its last value to `public_inputs[40..48]`.
    ///
    /// Build this field with [`event_digest_from_events`] or take it from
    /// `ExecutionReceipt::event_digest`.
    pub event_digest: [u8; 32],
    /// Post-execution storage-write digest, bound by the AIR at
    /// `public_inputs[48..56]` (HIGH CWE-345, 2026-08-17). The VM
    /// computes this from every `SWrite` (slot, value) pair; the proof now
    /// commits to it, so a storage-mutating program cannot verify while its
    /// actual state transition is unbound.
    pub state_writes_digest: [u8; 32],
    /// Size of the VM memory in whole 8-byte words (`Vm::memory_words`).
    ///
    /// Part of the statement: the AIR accepts a memory access only inside
    /// `8 * memory_words` bytes and proves an out-of-bounds fault against the
    /// same bound. A consumer pins this to the memory size its programs run
    /// with; a prover that picks a larger memory proves a different machine.
    pub memory_words: u64,
    /// The 32-byte sender as four field elements: what `Syscall` 10 to 13
    /// return (`Vm::syscall_sender_words`), bound by the AIR at
    /// `public_inputs[58..66]`. A program that reads them is proven against
    /// these words; one that does not proves nothing about them.
    pub sender_words: [u64; 4],
}

/// The event digest of a receipt's event list: a four-lane Poseidon chain
/// with one link per emitting instruction. See
/// [`bud_vm::event_digest_from_events`] for the grouping rule;
/// `ExecutionReceipt::event_digest` is the same value computed by the VM.
pub fn event_digest_from_events(events: &[u64]) -> [u8; 32] {
    bud_vm::event_digest_from_events(events)
}

/// Commitment to the memory words of the initial image a program reads, on
/// their own.
///
/// A Poseidon chain over `(key, value)` for each seeded word the trace reads
/// before anything writes it, in ascending key order: the memory entries of
/// [`initial_state_root_of`] chained from zero, without the registers. A
/// consumer that only pins what a guest read from memory (model weights, for
/// one) compares this; the proof itself binds `initial_state_root`.
///
/// **It commits to what was read, not to the whole image.** Bytes the host
/// wrote and the program never touched cannot influence the execution. What
/// it binds is every value the program consumed.
pub fn memory_image_commitment_of_reads(reads: &[(u64, u64)]) -> [u8; 32] {
    bud_vm::initial_image_root(None, &[], reads)
}

/// The register companion to [`memory_image_commitment_of_reads`]: the chain
/// over the starting registers a trace read, on their own.
///
/// Convenience: exposed for consumers that pin the register image apart from
/// the memory image.
pub fn register_image_commitment_of_reads(reads: &[(u64, u64)]) -> [u8; 32] {
    bud_vm::initial_image_root(None, reads, &[])
}

/// `initial_state_root` of the starting image a trace read.
///
/// One Poseidon chain, four lanes wide, over the registers and then the
/// memory words, each in ascending key order (the order
/// `initial_register_reads` and `initial_memory_reads` return). The AIR runs
/// the same chain and links every entry to the row where the execution first
/// reads it, so the root is a collision-resistant commitment to the image:
/// two different images do not share a root. A program that seeds nothing has
/// the all-zero root.
pub fn initial_state_root_of(
    memory_reads: &[(u64, u64)],
    register_reads: &[(u64, u64)],
) -> [u8; 32] {
    bud_vm::initial_image_root(None, register_reads, memory_reads)
}

/// [`initial_state_root_of`] with a salt absorbed first.
///
/// The unsalted root of a small image can be searched: one private word has
/// as many candidate roots as it has candidate values. Two random field
/// elements in front make the root hide the image. Prove with
/// `Plonky3Adapter::prove_salted` and the same salt.
pub fn initial_state_root_salted(
    salt: [u64; 2],
    memory_reads: &[(u64, u64)],
    register_reads: &[(u64, u64)],
) -> [u8; 32] {
    bud_vm::initial_image_root(Some(salt), register_reads, memory_reads)
}

/// Convenience: number of 64-bit little-endian words carrying a 256-bit Budlum sender.
pub const SENDER_WORDS: usize = 4;

/// Convenience: split a 32-byte Budlum address into four 64-bit little-endian words.
#[must_use]
pub fn encode_sender_words(address: &[u8; 32]) -> [u64; SENDER_WORDS] {
    let mut words = [0u64; SENDER_WORDS];
    let mut idx = 0usize;
    while idx < SENDER_WORDS {
        let off = idx * 8;
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&address[off..off + 8]);
        words[idx] = u64::from_le_bytes(buf);
        idx += 1;
    }
    words
}

/// Convenience: reconstruct a 32-byte Budlum address from four 64-bit little-endian words.
#[must_use]
pub fn decode_sender_words(words: &[u64; SENDER_WORDS]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut idx = 0usize;
    while idx < SENDER_WORDS {
        let off = idx * 8;
        out[off..off + 8].copy_from_slice(&words[idx].to_le_bytes());
        idx += 1;
    }
    out
}

impl ExecutionPublicInputs {
    /// Every field in a fixed order. The destructuring makes a new field that
    /// is left out here a compile error.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let Self {
            chain_id,
            program_hash,
            initial_state_root,
            final_state_root,
            sender,
            nonce,
            block_height,
            gas_limit,
            gas_used,
            exit_code,
            trace_len,
            event_digest,
            state_writes_digest,
            memory_words,
            sender_words,
        } = self;
        let mut bytes = Vec::with_capacity(264);
        bytes.extend_from_slice(&chain_id.to_le_bytes());
        bytes.extend_from_slice(program_hash);
        bytes.extend_from_slice(initial_state_root);
        bytes.extend_from_slice(final_state_root);
        bytes.extend_from_slice(&sender.to_le_bytes());
        bytes.extend_from_slice(&nonce.to_le_bytes());
        bytes.extend_from_slice(&block_height.to_le_bytes());
        bytes.extend_from_slice(&gas_limit.to_le_bytes());
        bytes.extend_from_slice(&gas_used.to_le_bytes());
        bytes.extend_from_slice(&exit_code.to_le_bytes());
        bytes.extend_from_slice(&trace_len.to_le_bytes());
        bytes.extend_from_slice(event_digest);
        bytes.extend_from_slice(state_writes_digest);
        bytes.extend_from_slice(&memory_words.to_le_bytes());
        for word in sender_words {
            bytes.extend_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    pub fn hash(&self) -> [u8; 32] {
        let bytes = self.to_canonical_bytes();
        let mut hasher = Keccak::v256();
        hasher.update(&bytes);
        let mut res = [0u8; 32];
        hasher.finalize(&mut res);
        res
    }

    /// Reject a public-input shape that a verifier must not act on: non-canonical
    /// Goldilocks scalars, a zero or oversized `trace_len`, or
    /// `gas_used` above `gas_limit`.
    pub fn validate_shape(&self) -> Result<(), VerifyError> {
        for &scalar in &[
            self.chain_id,
            self.sender,
            self.nonce,
            self.block_height,
            self.gas_limit,
            self.gas_used,
            self.exit_code,
            self.trace_len,
        ] {
            if scalar >= crate::bud_stark::GOLDILOCKS_MODULUS {
                return Err(VerifyError::PublicInputsMismatch);
            }
        }
        if self.trace_len == 0 || self.trace_len as usize > MAX_TRACE_LEN {
            return Err(VerifyError::InvalidEnvelope(format!(
                "trace_len {} outside 1..={MAX_TRACE_LEN}",
                self.trace_len
            )));
        }
        // `gas_used` is bound inside the proof; `gas_limit` is what the verifier
        // holds the execution to. A claim whose limit is below the gas it used is
        // not a statement about any execution.
        if self.gas_used > self.gas_limit {
            return Err(VerifyError::InvalidEnvelope(format!(
                "gas_used {} exceeds gas_limit {}",
                self.gas_used, self.gas_limit
            )));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ProofEnvelope {
    pub proof_format_version: u32,
    pub backend: String,
    pub p3_version: String,
    pub fri_params_id: String,
    pub public_inputs_hash: [u8; 32],
    pub proof_bytes: Vec<u8>,
    pub degree_bits: u32,
}

impl ProofEnvelope {
    /// Reject an envelope whose fields could make a verifier allocate or
    /// compute beyond reason: oversized proof bytes, oversized metadata
    /// strings, or a nonsense `degree_bits`.
    pub fn validate_shape(&self) -> Result<(), VerifyError> {
        if self.proof_bytes.len() > MAX_ENVELOPE_PROOF_BYTES {
            return Err(VerifyError::InvalidEnvelope(format!(
                "proof bytes {} exceed the {MAX_ENVELOPE_PROOF_BYTES} cap",
                self.proof_bytes.len()
            )));
        }
        for (name, value) in [
            ("backend", self.backend.as_str()),
            ("p3_version", self.p3_version.as_str()),
            ("fri_params_id", self.fri_params_id.as_str()),
        ] {
            if value.len() > MAX_ENVELOPE_STRING_LEN {
                return Err(VerifyError::InvalidEnvelope(format!(
                    "{name} length {} exceeds the {MAX_ENVELOPE_STRING_LEN} cap",
                    value.len()
                )));
            }
            // The relay report signs these as NUL-terminated ASCII. A NUL
            // or any other control character inside one would let two
            // distinct metadata tuples share one payload and one signature.
            if !value.bytes().all(|b| b.is_ascii() && !b.is_ascii_control()) {
                return Err(VerifyError::InvalidEnvelope(format!(
                    "{name} contains a byte outside printable ASCII"
                )));
            }
        }
        let max_deg: u32 = 26;
        if self.degree_bits > max_deg {
            return Err(VerifyError::InvalidEnvelope(format!(
                "degree_bits {} exceeds the {max_deg} cap",
                self.degree_bits
            )));
        }
        Ok(())
    }

    /// Decode a serialized envelope with the parse-time bound applied before
    /// any allocation: the input length is checked against
    /// [`MAX_ENVELOPE_SERIALIZED_LEN`] first, then the parsed shape is
    /// re-checked by [`Self::validate_shape`].
    pub fn from_json_bounded(input: &str) -> Result<Self, VerifyError> {
        if input.len() > MAX_ENVELOPE_SERIALIZED_LEN {
            return Err(VerifyError::InvalidEnvelope(format!(
                "serialized envelope of {} bytes exceeds the {MAX_ENVELOPE_SERIALIZED_LEN} cap",
                input.len()
            )));
        }
        let envelope: Self =
            serde_json::from_str(input).map_err(|e| VerifyError::InvalidEnvelope(e.to_string()))?;
        envelope.validate_shape()?;
        Ok(envelope)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ProverError {
    TraceGenerationError(String),
    ProverInternalError(String),
    SerializationError(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum VerifyError {
    DeserializationError(String),
    InvalidEnvelope(String),
    PublicInputsMismatch,
    /// The proof's program hash is not part of the canonical program set
    /// (see `canonical_set`). Raised by `verify_canonical_program`; the
    /// ordinary `verify` path still accepts any well-formed program.
    NonCanonicalProgram([u8; 32]),
    InvalidProof,
}

pub trait ProverAdapter {
    fn prove(
        trace: &[Step],
        public_inputs: &ExecutionPublicInputs,
        program: &[u64],
    ) -> Result<ProofEnvelope, ProverError>;

    fn verify(
        envelope: &ProofEnvelope,
        expected_inputs: &ExecutionPublicInputs,
        program: &[u64],
    ) -> Result<(), VerifyError>;
}

#[cfg(test)]
mod envelope_bounds_tests {
    use super::*;

    fn valid_envelope() -> ProofEnvelope {
        ProofEnvelope {
            proof_format_version: PROOF_FORMAT_VERSION,
            backend: "Plonky3-Keccak-Goldilocks".to_string(),
            p3_version: "0.8.0".to_string(),
            fri_params_id: "fri-blowup8-q76-pow16".to_string(),
            public_inputs_hash: [0u8; 32],
            proof_bytes: vec![0u8; 64],
            degree_bits: 16,
        }
    }

    #[test]
    fn valid_envelope_passes_shape() {
        assert!(valid_envelope().validate_shape().is_ok());
    }

    #[test]
    fn oversized_proof_bytes_are_rejected() {
        let mut env = valid_envelope();
        env.proof_bytes = vec![0u8; MAX_ENVELOPE_PROOF_BYTES + 1];
        assert!(matches!(
            env.validate_shape(),
            Err(VerifyError::InvalidEnvelope(_))
        ));
    }

    #[test]
    fn oversized_metadata_strings_are_rejected() {
        let mut env = valid_envelope();
        env.backend = "x".repeat(MAX_ENVELOPE_STRING_LEN + 1);
        assert!(matches!(
            env.validate_shape(),
            Err(VerifyError::InvalidEnvelope(_))
        ));
    }

    /// `backend = "a\0b", p3_version = ""` and `backend = "a", p3_version
    /// = "b"` would sign to the same NUL-delimited payload; the shape check
    /// refuses the first before any report is signed.
    #[test]
    fn metadata_with_control_or_non_ascii_bytes_is_rejected() {
        for bad in [
            "a\0b",
            "tab\there",
            "plonky3\n",
            "Plonky3-Keccak-Goldilocks\u{e9}",
        ] {
            let mut env = valid_envelope();
            env.fri_params_id = bad.to_string();
            assert!(
                matches!(env.validate_shape(), Err(VerifyError::InvalidEnvelope(_))),
                "{bad:?} must be refused"
            );
        }
    }

    #[test]
    fn nonsense_degree_bits_are_rejected() {
        let mut env = valid_envelope();
        env.degree_bits = 65;
        assert!(matches!(
            env.validate_shape(),
            Err(VerifyError::InvalidEnvelope(_))
        ));
    }

    #[test]
    fn bounded_json_decode_roundtrips_and_rejects_oversize() {
        let env = valid_envelope();
        let json = serde_json::to_string(&env).expect("serialize");
        let decoded = ProofEnvelope::from_json_bounded(&json).expect("bounded decode");
        assert_eq!(decoded.proof_bytes, env.proof_bytes);
        assert_eq!(decoded.backend, env.backend);

        // An input larger than the serialized cap is refused before parsing.
        let oversized = format!(
            "{{\"pad\":\"{}\"}}",
            "a".repeat(MAX_ENVELOPE_SERIALIZED_LEN)
        );
        assert!(matches!(
            ProofEnvelope::from_json_bounded(&oversized),
            Err(VerifyError::InvalidEnvelope(_))
        ));
    }

    #[test]
    fn oversized_trace_len_is_rejected() {
        let mut pi = ExecutionPublicInputs {
            chain_id: 1,
            program_hash: [0u8; 32],
            initial_state_root: [0u8; 32],
            final_state_root: [0u8; 32],
            sender: 0,
            nonce: 0,
            block_height: 0,
            sender_words: [0; 4],
            memory_words: 1 << 29,
            gas_limit: 1_000_000,
            gas_used: 0,
            exit_code: 0,
            trace_len: 12,
            event_digest: [0u8; 32],
            state_writes_digest: [0u8; 32],
        };
        assert!(pi.validate_shape().is_ok());
        pi.trace_len = (MAX_TRACE_LEN as u64) + 1;
        assert!(matches!(
            pi.validate_shape(),
            Err(VerifyError::InvalidEnvelope(_))
        ));
    }

    #[test]
    fn non_canonical_scalars_and_degree_bits_above_verifier_cap_rejected() {
        let p = crate::bud_stark::GOLDILOCKS_MODULUS;
        let base = ExecutionPublicInputs {
            chain_id: 1,
            program_hash: [0u8; 32],
            initial_state_root: [0u8; 32],
            final_state_root: [0u8; 32],
            sender: 42,
            nonce: 1,
            block_height: 100,
            sender_words: [0; 4],
            memory_words: 1 << 29,
            gas_limit: 1_000_000,
            gas_used: 10,
            exit_code: 0,
            trace_len: 16,
            event_digest: [0u8; 32],
            state_writes_digest: [0u8; 32],
        };
        assert!(base.validate_shape().is_ok());

        let mut bad_sender = base.clone();
        bad_sender.sender = p;
        assert_eq!(
            bad_sender.validate_shape(),
            Err(VerifyError::PublicInputsMismatch)
        );

        let mut bad_gas = base.clone();
        bad_gas.gas_used = 10 + p;
        assert_eq!(
            bad_gas.validate_shape(),
            Err(VerifyError::PublicInputsMismatch)
        );

        let mut zero_trace = base;
        zero_trace.trace_len = 0;
        assert!(matches!(
            zero_trace.validate_shape(),
            Err(VerifyError::InvalidEnvelope(_))
        ));

        let mut env = valid_envelope();
        env.degree_bits = (crate::bud_stark::MAX_VERIFIER_DEGREE_BITS as u32) + 1;
        assert!(matches!(
            env.validate_shape(),
            Err(VerifyError::InvalidEnvelope(_))
        ));
    }

    #[test]
    fn budzero_sender_is_four_words() {
        assert_eq!(SENDER_WORDS, 4);
        let mut addr_a = [0u8; 32];
        addr_a[0..8].copy_from_slice(&0xCAFE_BABE_DEAD_BEEFu64.to_le_bytes());
        addr_a[8] = 1;
        let mut addr_b = addr_a;
        addr_b[31] = 0xFF;

        let words_a = encode_sender_words(&addr_a);
        let words_b = encode_sender_words(&addr_b);
        assert_eq!(words_a[0], words_b[0]);
        assert_ne!(words_a, words_b);
        assert_eq!(decode_sender_words(&words_a), addr_a);
        assert_eq!(decode_sender_words(&words_b), addr_b);
    }
}

#[cfg(test)]
mod event_digest_tests {
    use super::*;

    /// Every field reaches the hash. `sender_words` did not, so two
    /// submissions that differ only there had one identity.
    #[test]
    fn the_hash_covers_every_field() {
        let base = ExecutionPublicInputs {
            chain_id: 1,
            program_hash: [0; 32],
            initial_state_root: [0; 32],
            final_state_root: [0; 32],
            sender: 0,
            nonce: 0,
            block_height: 0,
            gas_limit: 0,
            gas_used: 0,
            exit_code: 0,
            trace_len: 0,
            event_digest: [0; 32],
            state_writes_digest: [0; 32],
            memory_words: 0,
            sender_words: [0; 4],
        };
        let changes: [fn(&mut ExecutionPublicInputs); 18] = [
            |i| i.chain_id = 9,
            |i| i.program_hash[31] = 9,
            |i| i.initial_state_root[31] = 9,
            |i| i.final_state_root[31] = 9,
            |i| i.sender = 9,
            |i| i.nonce = 9,
            |i| i.block_height = 9,
            |i| i.gas_limit = 9,
            |i| i.gas_used = 9,
            |i| i.exit_code = 9,
            |i| i.trace_len = 9,
            |i| i.event_digest[31] = 9,
            |i| i.state_writes_digest[31] = 9,
            |i| i.memory_words = 9,
            |i| i.sender_words[0] = 9,
            |i| i.sender_words[1] = 9,
            |i| i.sender_words[2] = 9,
            |i| i.sender_words[3] = 9,
        ];
        let mut hashes = std::collections::BTreeSet::from([base.hash()]);
        for change in changes {
            let mut inputs = base.clone();
            change(&mut inputs);
            assert!(hashes.insert(inputs.hash()));
        }
    }

    #[test]
    fn empty_event_list_is_the_zero_chain() {
        assert_eq!(event_digest_from_events(&[]), [0u8; 32]);
    }

    /// The digest is a chain, not a sum: the two lists the additive
    /// accumulator could not tell apart have different digests, and so do a
    /// list and its reordering.
    #[test]
    fn lists_with_the_same_sum_have_different_digests() {
        assert_ne!(
            event_digest_from_events(&[7, 993]),
            event_digest_from_events(&[500, 500])
        );
        assert_ne!(
            event_digest_from_events(&[1, 2]),
            event_digest_from_events(&[2, 1])
        );
        assert_ne!(
            event_digest_from_events(&[3]),
            event_digest_from_events(&[3, 0])
        );
    }

    /// One link per emitting instruction: a single event is one permutation
    /// with count one, the marker and its operand are one permutation with
    /// count two.
    #[test]
    fn digest_follows_the_chain_step() {
        let single = bud_vm::event_chain_step([0; 4], 7, 0, 1);
        assert_eq!(
            event_digest_from_events(&[7]),
            bud_vm::chain_lanes_to_bytes(single)
        );
        let pair = bud_vm::event_chain_step(single, bud_vm::AI_REQUEST_EVENT_MARKER, 9, 2);
        assert_eq!(
            event_digest_from_events(&[7, bud_vm::AI_REQUEST_EVENT_MARKER, 9]),
            bud_vm::chain_lanes_to_bytes(pair)
        );
        // a trailing marker has no operand to pair with
        let alone = bud_vm::event_chain_step([0; 4], bud_vm::AI_REQUEST_EVENT_MARKER, 0, 1);
        assert_eq!(
            event_digest_from_events(&[bud_vm::AI_REQUEST_EVENT_MARKER]),
            bud_vm::chain_lanes_to_bytes(alone)
        );
    }

    /// Every lane is a canonical field element, so the public input can equal
    /// the trace columns.
    #[test]
    fn digest_lanes_are_canonical() {
        let d = event_digest_from_events(&[u64::MAX % bud_vm::GOLDILOCKS_P, 1, 2]);
        for lane in d.chunks_exact(8) {
            let mut word = [0u8; 8];
            word.copy_from_slice(lane);
            assert!(u64::from_le_bytes(word) < bud_vm::GOLDILOCKS_P);
        }
    }
}
