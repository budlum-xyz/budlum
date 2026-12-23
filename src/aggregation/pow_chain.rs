//! Proof of a Bitcoin header chain.
//!
//! The program of this module checks a run of consecutive headers inside
//! `BudAir`: every header names the double SHA-256 of the one before it, and
//! its own double SHA-256 meets the target of the retarget period the program
//! is compiled for. It publishes the statement of a domain state transition
//! ([`super::domain_finality::domain_transition_claim`]), so a domain follows
//! a proof-of-work chain by proof when it lists the program hash in
//! `zk_program_allowlist`; the door
//! ([`super::domain_finality::ClaimedDomainFinalityAdapter`]) is the one every
//! registered program goes through.
//!
//! The state root of such a domain is the hash of its last header, the
//! transaction root is the Merkle root in that header, and the event root is
//! zero: the chain has no events.
//!
//! # What the proof does not say
//!
//! * That the headers are on the heaviest chain. The proof gives the work of
//!   an extension; the domain keeps the first valid one it accepts, so an
//!   operator submits headers that are already buried.
//! * That the timestamps follow the median-time rule, and that `bits` is the
//!   difficulty the retarget rule yields. A program is compiled for one value
//!   of `bits`; a new period needs a new program on the allowlist, which is
//!   the operator's registration, not the prover's choice.
//!
//! WIRING: library - the relayer of a domain runs it. The node reads only what they produce:
//! the object enters a frame like every `Claim::Prog`, and
//! `SettlementRegistries::claimed_domain_finality` finalizes the commitment.

use bud_vm::Vm;

use super::domain_finality::{
    commitment_shape_refusal, domain_transition_input_hash, domain_transition_output_hash,
    emit_wide_hash, push_cell_range, split_u64_limbs, LimbSource, TAG_DOMAIN_TRANSITION_IN,
    TAG_DOMAIN_TRANSITION_OUT, U32_MASK,
};
use super::programs::agg_merge::program_hash_of;
use super::programs::asm::{Asm, Program, Reg, R};
use super::programs::prog_claim::{
    prove_vm_program, write_cell, ProgClaimError, StarkProofObject, DIGEST_LIMBS, DIGEST_LIMBS_U32,
};
use super::programs::sha256::{Sha256, BLOCK_WORDS, STATE_WORDS};
use crate::cross_domain::external::bitcoin_spv::{sha256d, target_from_bits};
use crate::domain::types::{ConsensusDomain, DomainCommitment, DomainId, Hash32};

/// Bytes of a header.
pub const HEADER_BYTES: usize = 80;
/// 32-bit words of a header.
const HEADER_WORDS: u64 = 20;
/// Words of a header where the parent hash, the Merkle root, the time and
/// the target start.
const PARENT_AT: u64 = 1;
const MERKLE_ROOT_AT: u64 = 9;
const TIME_AT: u64 = 17;
const BITS_AT: u64 = 18;
/// Most headers of one proof: the trace of a third would not fit the
/// largest one the prover accepts.
pub const MAX_POW_HEADERS: u64 = 2;

/// Memory of the program.
#[derive(Debug, Clone, Copy)]
struct Cells {
    prev_height: u64,
    headers: u64,
}

/// The program of one domain, retarget period and number of headers.
#[derive(Debug, Clone)]
pub struct PowChainProgram {
    /// The bytecode.
    pub program: Program,
    /// The hash a domain lists in `zk_program_allowlist`.
    pub program_hash: Hash32,
    domain_id: DomainId,
    domain_chain_id: u64,
    bits: u32,
    headers: u64,
    cells: Cells,
}

/// `out` is the 32-bit `x` with its bytes reversed. The temporaries
/// are clobbered.
fn swap_bytes(asm: &mut Asm, out: Reg, x: Reg, [t0, t1, t2]: [Reg; 3]) {
    // Byte `i` counts `2^(8 i)` and moves to `2^(24 - 8 i)`. The two high
    // bytes move down: a division, exact because the lower bytes are masked
    // off.
    asm.li(out, 0);
    for (mask, factor, down) in [
        (0xFFu64, 1u64 << 24, false),
        (0xFF00, 1 << 8, false),
        (0xFF_0000, 1 << 8, true),
        (0xFF00_0000, 1 << 24, true),
    ] {
        asm.li(t0, mask);
        asm.and(t0, x, t0);
        asm.li(t1, factor);
        if down {
            asm.div(t2, t0, t1);
        } else {
            asm.mul(t2, t0, t1);
        }
        asm.add(out, out, t2);
    }
}

/// Compile the program for `headers` headers of difficulty `bits`.
///
/// # Errors
///
/// `bits` is not a target, the number of headers is zero or too large, or the
/// program does not assemble.
///
/// exposed for: the relayer of a proof-of-work domain.
pub fn compile_pow_chain(
    domain_id: DomainId,
    domain_chain_id: u64,
    bits: u32,
    headers: u64,
) -> Result<PowChainProgram, ProgClaimError> {
    if headers == 0 || headers > MAX_POW_HEADERS {
        return Err(ProgClaimError::InvalidInput("number of headers"));
    }
    let target = target_from_bits(bits)
        .map_err(|_| ProgClaimError::InvalidInput("bits is not a Bitcoin target"))?;

    let mut asm = Asm::new();
    let sha = Sha256::new(&mut asm);
    let digest_cells = DIGEST_LIMBS as u64;
    let prev_height = asm.alloc(2);
    let header_cells = asm.alloc(HEADER_WORDS * headers);
    // The hash of the last header hashed, in the limbs of a digest.
    let tip = asm.alloc(digest_cells);
    let start = asm.alloc(digest_cells);
    let parent = asm.alloc(digest_cells);
    let merkle_root = asm.alloc(digest_cells);
    let new_height = asm.alloc(2);
    let time = asm.alloc(2);
    let temporaries = [R[4], R[5], R[6]];

    asm.region("range_check");
    asm.li(R[2], U32_MASK);
    for cell in prev_height..header_cells + HEADER_WORDS * headers {
        asm.load_abs(R[1], cell);
        asm.and(R[3], R[1], R[2]);
        asm.eq(R[3], R[3], R[1]);
        asm.assert(R[3]);
    }
    sha.emit_init(&mut asm);

    // Where the chain starts is what the first header names.
    asm.region("start");
    for limb in 0..digest_cells {
        asm.load_abs(R[1], header_cells + PARENT_AT + limb);
        swap_bytes(&mut asm, R[2], R[1], temporaries);
        asm.store_abs(start + limb, R[2]);
        asm.store_abs(tip + limb, R[2]);
    }

    for index in 0..headers {
        let header = header_cells + index * HEADER_WORDS;
        asm.region("link");
        for limb in 0..digest_cells {
            asm.load_abs(R[1], header + PARENT_AT + limb);
            swap_bytes(&mut asm, R[2], R[1], temporaries);
            asm.store_abs(parent + limb, R[2]);
            asm.load_abs(R[1], tip + limb);
            asm.eq(R[1], R[1], R[2]);
            asm.assert(R[1]);
        }
        asm.load_abs(R[1], header + BITS_AT);
        asm.li(R[2], u64::from(bits.swap_bytes()));
        asm.eq(R[1], R[1], R[2]);
        asm.assert(R[1]);

        asm.region("hash");
        let copy = |asm: &mut Asm, from: u64, words: u64| {
            for word in 0..words {
                asm.load_abs(R[1], from + word);
                asm.store_abs(sha.block() + word, R[1]);
            }
        };
        sha.emit_start(&mut asm);
        copy(&mut asm, header, BLOCK_WORDS);
        sha.compress(&mut asm);
        copy(&mut asm, header + BLOCK_WORDS, HEADER_WORDS - BLOCK_WORDS);
        sha.emit_padding(&mut asm, HEADER_WORDS - BLOCK_WORDS, HEADER_WORDS);
        sha.compress(&mut asm);
        copy(&mut asm, sha.state(), STATE_WORDS);
        sha.emit_padding(&mut asm, STATE_WORDS, STATE_WORDS);
        sha.emit_start(&mut asm);
        sha.compress(&mut asm);

        // The hash is a little-endian number, so its lowest limb comes
        // first: `R[7]` says whether the limbs read so far are at most those
        // of the target.
        asm.region("work");
        asm.li(R[7], 1);
        for (limb, word) in (0..digest_cells).zip(target.as_chunks::<4>().0.iter().rev()) {
            asm.load_abs(R[1], sha.state() + limb);
            swap_bytes(&mut asm, R[2], R[1], temporaries);
            asm.store_abs(tip + limb, R[2]);
            asm.li(R[1], u64::from(u32::from_be_bytes(*word)));
            asm.eq(R[3], R[2], R[1]);
            asm.mul(R[7], R[7], R[3]);
            asm.lt(R[3], R[2], R[1]);
            asm.add(R[7], R[7], R[3]);
        }
        asm.assert(R[7]);
    }

    asm.region("commitment");
    let last = header_cells + (headers - 1) * HEADER_WORDS;
    for limb in 0..digest_cells {
        asm.load_abs(R[1], last + MERKLE_ROOT_AT + limb);
        swap_bytes(&mut asm, R[2], R[1], temporaries);
        asm.store_abs(merkle_root + limb, R[2]);
    }
    // Both halves of the height and of the time in milliseconds.
    asm.li(R[8], U32_MASK);
    asm.li(R[9], 1 << 32);
    let split = |asm: &mut Asm, to: u64| {
        asm.and(R[3], R[1], R[8]);
        asm.store_abs(to, R[3]);
        asm.sub(R[1], R[1], R[3]);
        asm.div(R[1], R[1], R[9]);
    };
    asm.load_abs(R[1], prev_height);
    asm.li(R[2], headers);
    asm.add(R[1], R[1], R[2]);
    split(&mut asm, new_height);
    asm.load_abs(R[2], prev_height + 1);
    asm.add(R[1], R[1], R[2]);
    asm.store_abs(new_height + 1, R[1]);
    asm.lte(R[1], R[1], R[8]);
    asm.assert(R[1]);
    asm.load_abs(R[2], last + TIME_AT);
    swap_bytes(&mut asm, R[1], R[2], temporaries);
    asm.li(R[2], 1_000);
    asm.mul(R[1], R[1], R[2]);
    split(&mut asm, time);
    asm.store_abs(time + 1, R[1]);

    let [chain_low, chain_high] = split_u64_limbs(domain_chain_id);
    let subject = [
        LimbSource::Const(u64::from(domain_id)),
        LimbSource::Const(chain_low),
        LimbSource::Const(chain_high),
    ];
    let mut input = Vec::from(subject);
    push_cell_range(&mut input, prev_height, 2);
    push_cell_range(&mut input, start, DIGEST_LIMBS);
    emit_wide_hash(&mut asm, TAG_DOMAIN_TRANSITION_IN, &input);
    asm.hash_squeeze_limbs(R[10], R[2], R[12], R[11], |asm, slot, limb| {
        asm.swrite(slot, limb);
    });
    let mut output = Vec::from(subject);
    push_cell_range(&mut output, new_height, 2);
    push_cell_range(&mut output, parent, DIGEST_LIMBS);
    // The block hash, and the same value as the state root.
    push_cell_range(&mut output, tip, DIGEST_LIMBS);
    push_cell_range(&mut output, tip, DIGEST_LIMBS);
    push_cell_range(&mut output, merkle_root, DIGEST_LIMBS);
    output.extend([LimbSource::Const(0); DIGEST_LIMBS]);
    push_cell_range(&mut output, time, 2);
    output.extend([LimbSource::Const(0); 2]);
    emit_wide_hash(&mut asm, TAG_DOMAIN_TRANSITION_OUT, &output);
    asm.hash_squeeze_limbs(R[10], R[2], R[12], R[11], |asm, slot, limb| {
        asm.swrite(DIGEST_LIMBS_U32 + slot, limb);
    });
    asm.halt();
    sha.emit_subroutines(&mut asm);

    let program = asm.finish()?;
    let program_hash = program_hash_of(&program.code);
    Ok(PowChainProgram {
        program,
        program_hash,
        domain_id,
        domain_chain_id,
        bits,
        headers,
        cells: Cells {
            prev_height,
            headers: header_cells,
        },
    })
}

/// Write the fields of `commitment` that the headers decide: height, block
/// and parent hash, state, transaction and event root, and time.
///
/// # Errors
///
/// There is no header or the height overflows.
///
/// exposed for: the relayer of a proof-of-work domain.
pub fn describe_tip(
    commitment: &mut DomainCommitment,
    prev_height: u64,
    headers: &[[u8; HEADER_BYTES]],
) -> Result<(), ProgClaimError> {
    let invalid = ProgClaimError::InvalidInput;
    let last = headers.last().ok_or(invalid("no header"))?;
    let digest = |at: usize| -> Option<Hash32> { last.get(at..at + 32)?.try_into().ok() };
    let time = last.get(68..72).and_then(|b| b.try_into().ok());
    let (Some(parent), Some(root), Some(time)) = (digest(4), digest(36), time) else {
        return Err(invalid("header"));
    };
    commitment.domain_height = prev_height
        .checked_add(headers.len() as u64)
        .ok_or(invalid("height overflow"))?;
    commitment.domain_block_hash = sha256d(last);
    commitment.state_root = commitment.domain_block_hash;
    commitment.parent_domain_block_hash = parent;
    commitment.tx_root = root;
    commitment.event_root = [0u8; 32];
    commitment.timestamp_ms = u128::from(u32::from_le_bytes(time)) * 1_000;
    Ok(())
}

/// The machine with the headers in its memory.
fn witness(compiled: &PowChainProgram, prev_height: u64, headers: &[[u8; HEADER_BYTES]]) -> Vm {
    let mut vm = Vm::new(1 << 18);
    for (cell, limb) in (compiled.cells.prev_height..).zip(split_u64_limbs(prev_height)) {
        write_cell(&mut vm, cell, limb);
    }
    let words = headers.iter().flat_map(|header| header.as_chunks::<4>().0);
    for (cell, word) in (compiled.cells.headers..).zip(words) {
        write_cell(&mut vm, cell, u64::from(u32::from_be_bytes(*word)));
    }
    vm
}

/// Prove that `headers` extend the chain of `domain` from the block its tip
/// names, and that `commitment` describes the last of them.
///
/// # Errors
///
/// The program is of another domain or length, the commitment is not the one
/// the headers yield, or a header breaks a rule: the run then stops on an
/// assertion and nothing is proven.
///
/// exposed for: the relayer of a proof-of-work domain.
pub fn prove_pow_chain(
    compiled: &PowChainProgram,
    domain: &ConsensusDomain,
    prev_height: u64,
    prev_state_root: &Hash32,
    headers: &[[u8; HEADER_BYTES]],
    commitment: &DomainCommitment,
    claim_domain: DomainId,
) -> Result<StarkProofObject, ProgClaimError> {
    let invalid = |what| Err(ProgClaimError::InvalidInput(what));
    if compiled.domain_id != domain.id
        || commitment.domain_id != domain.id
        || compiled.domain_chain_id != domain.domain_chain_id
    {
        return invalid("the program is of another domain");
    }
    if let Some(reason) = commitment_shape_refusal(domain, commitment) {
        return invalid(reason);
    }
    if headers.len() as u64 != compiled.headers {
        return invalid("the program is for another number of headers");
    }
    let mut vm = witness(compiled, prev_height, headers);
    prove_vm_program(
        &compiled.program.code,
        &mut vm,
        domain_transition_input_hash(domain, prev_height, prev_state_root),
        domain_transition_output_hash(domain, commitment),
        claim_domain,
    )
}

impl PowChainProgram {
    /// The compact target the program demands of every header.
    #[must_use]
    pub const fn bits(&self) -> u32 {
        self.bits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aggregation::domain_finality::{
        domain_transition_claim, ClaimedDomainFinalityAdapter,
    };
    use crate::aggregation::programs::prog_claim::{execute_vm_program, verify_vm_proof};
    use crate::domain::types::{ConsensusKind, DomainStatus};

    /// Difficulty of the first retarget period of Bitcoin.
    const GENESIS_BITS: u32 = 0x1d00_ffff;
    /// Headers of the Bitcoin blocks 1 and 2.
    const HEADERS: [&str; 2] = [
        "010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e61bc6649ffff001d01e36299",
        "010000004860eb18bf1b1620e37e9490fc8a427514416fd75159ab86688e9a8300000000d5fdcc541e25de1c7a5addedf24858b8bb665c9f36ef744ee42c316022c90f9bb0bc6649ffff001d08d2bd61",
    ];
    const HUB: DomainId = 45_262;

    fn headers(count: usize) -> Vec<[u8; HEADER_BYTES]> {
        HEADERS[..count]
            .iter()
            .map(|hex| hex::decode(hex).unwrap().try_into().unwrap())
            .collect()
    }

    fn start_of(headers: &[[u8; HEADER_BYTES]]) -> Hash32 {
        headers[0][4..36].try_into().unwrap()
    }

    fn domain(program: &PowChainProgram, headers: &[[u8; HEADER_BYTES]]) -> ConsensusDomain {
        let mut domain = crate::domain::plugin::default_domain(
            91,
            ConsensusKind::Zk,
            8_332,
            "agg-claimed-program-finality",
            1,
        );
        domain.status = DomainStatus::Active;
        domain.genesis_state_root = start_of(headers);
        domain.zk_program_allowlist = vec![program.program_hash];
        domain
    }

    fn commitment(
        domain: &ConsensusDomain,
        prev_height: u64,
        headers: &[[u8; HEADER_BYTES]],
    ) -> DomainCommitment {
        let mut commitment = DomainCommitment {
            domain_id: domain.id,
            domain_height: 0,
            domain_block_hash: [0; 32],
            parent_domain_block_hash: [0; 32],
            state_root: [0; 32],
            tx_root: [0; 32],
            event_root: [0; 32],
            finality_proof_hash: [1; 32],
            consensus_kind: domain.kind.clone(),
            validator_set_hash: domain.validator_set_hash,
            timestamp_ms: 0,
            sequence: 1,
            producer: None,
            state_updates: std::collections::BTreeMap::new(),
            hub_echo: None,
            echo_opening: None,
            delivered: Vec::new(),
        };
        describe_tip(&mut commitment, prev_height, headers).expect("headers");
        commitment
    }

    /// Run the program on `headers` against the statement of `commitment`.
    fn run(
        program: &PowChainProgram,
        domain: &ConsensusDomain,
        prev: (u64, Hash32),
        headers: &[[u8; HEADER_BYTES]],
        commitment: &DomainCommitment,
    ) -> Result<usize, ProgClaimError> {
        let mut vm = witness(program, prev.0, headers);
        execute_vm_program(
            &program.program.code,
            &mut vm,
            domain_transition_input_hash(domain, prev.0, &prev.1),
            domain_transition_output_hash(domain, commitment),
            HUB,
        )?;
        Ok(vm.trace.len())
    }

    #[test]
    fn the_program_follows_real_headers() {
        for (count, prev_height) in [(1, 0), (2, 0), (2, u64::from(u32::MAX))] {
            let headers = headers(count);
            let program = compile_pow_chain(91, 8_332, GENESIS_BITS, count as u64).unwrap();
            let domain = domain(&program, &headers);
            let tip = commitment(&domain, prev_height, &headers);
            assert_eq!(tip.domain_height, prev_height + count as u64);
            let prev = (prev_height, start_of(&headers));
            let steps = run(&program, &domain, prev, &headers, &tip).expect("a valid chain");
            println!("pow chain: {count} header(s), {steps} steps");
        }
    }

    #[test]
    fn the_longest_run_fits_the_prover() {
        let program = compile_pow_chain(91, 8_332, GENESIS_BITS, MAX_POW_HEADERS).unwrap();
        let steps = |count: usize| {
            let headers = headers(count);
            let program = compile_pow_chain(91, 8_332, GENESIS_BITS, count as u64).unwrap();
            let domain = domain(&program, &headers);
            let tip = commitment(&domain, 0, &headers);
            run(&program, &domain, (0, start_of(&headers)), &headers, &tip).unwrap()
        };
        let (one, two) = (steps(1), steps(2));
        // Every header costs the same.
        let longest = one + (usize::try_from(program.headers).unwrap() - 1) * (two - one);
        let rows = |steps| bud_proof::plonky3_prover::bud_air_rows(steps).unwrap();
        let limit = bud_proof::plonky3_prover::MAX_PROVER_WITNESS_ROWS;
        assert!(rows(longest) <= limit);
        assert!(rows(longest + two - one) > limit, "a third would fit");
        assert!(compile_pow_chain(91, 8_332, GENESIS_BITS, MAX_POW_HEADERS + 1).is_err());
        assert!(compile_pow_chain(91, 8_332, GENESIS_BITS, 0).is_err());
        assert!(compile_pow_chain(91, 8_332, 0, 1).is_err());
    }

    #[test]
    fn a_broken_header_chain_has_no_run() {
        let good = headers(2);
        let program = compile_pow_chain(91, 8_332, GENESIS_BITS, 2).unwrap();
        let domain = domain(&program, &good);
        let start = (0, start_of(&good));
        let attempt = |program: &PowChainProgram, headers: &[[u8; HEADER_BYTES]]| {
            let tip = commitment(&domain, 0, headers);
            run(program, &domain, start, headers, &tip)
        };
        attempt(&program, &good).expect("the chain itself runs");

        // Without the work: another nonce in the last header.
        let mut idle = good.clone();
        idle[1][76] ^= 1;
        assert!(matches!(
            attempt(&program, &idle),
            Err(ProgClaimError::AssertionFailed)
        ));
        // Without the link: the first header again.
        let unlinked = vec![good[0], good[0]];
        assert!(matches!(
            attempt(&program, &unlinked),
            Err(ProgClaimError::AssertionFailed)
        ));
        // Another difficulty than the program's.
        let harder = compile_pow_chain(91, 8_332, 0x1c00_ffff, 2).unwrap();
        assert!(matches!(
            attempt(&harder, &good),
            Err(ProgClaimError::AssertionFailed)
        ));

        // The headers are fine and the statement is not theirs.
        let honest = commitment(&domain, 0, &good);
        let mut moved = honest.clone();
        moved.state_root[0] ^= 1;
        let mut higher = honest.clone();
        higher.domain_height += 1;
        let mut later = honest.clone();
        later.timestamp_ms += 1;
        let mut eventful = honest.clone();
        eventful.event_root[0] = 1;
        for wrong in [moved, higher, later, eventful] {
            assert!(run(&program, &domain, start, &good, &wrong).is_err());
        }
        assert!(run(&program, &domain, (0, [7; 32]), &good, &honest).is_err());
    }

    /// From a Bitcoin header to a finalized domain commitment.
    #[test]
    fn a_proven_header_finalizes_its_domain() {
        use crate::aggregation::backend::{AggBackend, TickCtx};
        use crate::aggregation::object::derive_claim;
        use crate::aggregation::pool::PoolItem;
        use crate::aggregation::stark::{StarkBackend, STARK_PARAMETER_SET};
        use crate::domain::finality_adapter::{FinalityProof, FinalityStatus};

        let headers = headers(1);
        let program = compile_pow_chain(91, 8_332, GENESIS_BITS, 1).unwrap();
        let domain = domain(&program, &headers);
        let start = start_of(&headers);
        let tip = commitment(&domain, 0, &headers);
        let started = std::time::Instant::now();
        let object = prove_pow_chain(&program, &domain, 0, &start, &headers, &tip, HUB)
            .expect("the header proves");
        println!(
            "pow chain: one header proven in {:?}, {} bytes",
            started.elapsed(),
            object.proof_envelope.proof_bytes.len()
        );
        let claim = domain_transition_claim(program.program_hash, &domain, 0, &start, &tip);
        assert_eq!(verify_vm_proof(HUB, &object), Ok(claim.clone()));

        let registry = crate::crypto::scheme::SchemeStatusRegistry::genesis();
        let params = crate::aggregation::params::AggParams::default();
        let backend = StarkBackend::new(
            registry.clone(),
            crate::aggregation::frame::FrameLimits::from(&params),
            STARK_PARAMETER_SET,
        );
        let envelope = object.to_envelope(HUB, [0xEE; 32]).expect("envelope");
        assert_eq!(derive_claim(&registry, &envelope).unwrap(), claim);
        let frame = backend
            .prove_tick(
                &TickCtx::from_seed(
                    HUB,
                    &zeroize::Zeroizing::new([0xB2; 32]),
                    budlum_budl::lms::LmsHeight::H5,
                ),
                &[PoolItem {
                    envelope,
                    claim: claim.clone(),
                }],
            )
            .expect("tick");
        let mut accounts = crate::core::account::AccountState::new();
        let floor = accounts.validator_stake_floor(u64::from(HUB));
        for segment in &frame.segments {
            accounts.add_validator_with_floor(segment.aggregator, floor, floor);
        }
        let mut adapter = ClaimedDomainFinalityAdapter::new(HUB);
        assert_eq!(
            adapter.admit_verified_frame(&accounts, &backend, &frame),
            Ok(1)
        );

        let proof = FinalityProof::AggregatedProg {
            program_hash: program.program_hash,
            prev_height: 0,
            prev_state_root: start,
            claim_digest: claim.digest(HUB),
        };
        let verdict = |domain: &ConsensusDomain, tip: &DomainCommitment| {
            use crate::domain::finality_adapter::DomainFinalityAdapter;
            adapter.verify_finality(domain, tip, &proof).unwrap()
        };
        assert_eq!(verdict(&domain, &tip), FinalityStatus::Finalized);
        let mut other = tip.clone();
        other.tx_root[0] ^= 1;
        assert!(matches!(
            verdict(&domain, &other),
            FinalityStatus::Rejected(_)
        ));
        // The domain decides which circuit speaks for it.
        let mut unregistered = domain.clone();
        unregistered.zk_program_allowlist = vec![[9; 32]];
        assert!(matches!(
            verdict(&unregistered, &tip),
            FinalityStatus::Rejected(_)
        ));
    }
}
