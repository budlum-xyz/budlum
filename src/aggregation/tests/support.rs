//! A signer for the flow tests: a real ML-DSA-87 wallet key.

use crate::aggregation::envelope::{Envelope, ObjectKind};
use crate::core::address::Address;
use crate::crypto::primitives::WalletKeyPair;
use crate::crypto::scheme::SchemeId;
use crate::domain::types::{DomainId, Hash32};

/// An account with a key.
pub struct Signer {
    keypair: WalletKeyPair,
}

impl Signer {
    pub fn new(seed: u8) -> Self {
        Self {
            keypair: WalletKeyPair::from_seed(&[seed; 32]),
        }
    }

    pub fn address(&self) -> Address {
        self.keypair.address()
    }

    /// The envelope of this account's signature over a transaction: the
    /// public key, then the signature a V5 transaction carries.
    pub fn envelope(&self, domain: DomainId, tx_hash: Hash32) -> Envelope {
        let mut payload = self.keypair.public_key_bytes().to_vec();
        payload.extend_from_slice(&self.keypair.sign(crate::crypto::ctx::TX_V5, &tx_hash));
        Envelope {
            kind: ObjectKind::Signature,
            scheme: SchemeId::ML_DSA_87,
            payload,
            tx_hash,
            domain,
        }
    }

    /// A second valid signature of the same transaction, with other bytes:
    /// wallet signing is randomized.
    pub fn envelope_again(&self, domain: DomainId, tx_hash: Hash32) -> Envelope {
        self.envelope(domain, tx_hash)
    }
}

/// A program account for the tests: the guest checks one private word
/// against a constant baked into the code and publishes
/// `(message hash, AUTH_OK)`. It stands in for a real authorization
/// program, which the tests do not need; it guards nothing.
pub struct GateProgram {
    pub code: Vec<u64>,
    pub program_hash: Hash32,
    msg_cell: u64,
    witness_cell: u64,
    memory_cells: u64,
}

impl GateProgram {
    pub fn compile(gate: u64) -> Self {
        use crate::aggregation::hash::auth_ok;
        use crate::aggregation::programs::agg_merge::program_hash_of;
        use crate::aggregation::programs::asm::{Asm, R};
        use crate::aggregation::programs::prog_claim::{
            emit_swrite_digest_cells, DIGEST_LIMBS, DIGEST_LIMBS_U32,
        };

        let mut a = Asm::new();
        let msg_cell = a.alloc(DIGEST_LIMBS as u64);
        let witness_cell = a.alloc(1);
        a.load_abs(R[2], witness_cell);
        a.li(R[3], gate);
        a.eq(R[4], R[2], R[3]);
        a.assert(R[4]);
        emit_swrite_digest_cells(&mut a, msg_cell, 0);
        for (i, chunk) in (0u32..).zip(auth_ok().as_chunks::<4>().0) {
            a.li(R[1], u64::from(u32::from_le_bytes(*chunk)));
            a.swrite(DIGEST_LIMBS_U32 + i, R[1]);
        }
        a.halt();
        let program = a.finish().expect("gate program assembles");
        Self {
            program_hash: program_hash_of(&program.code),
            memory_cells: program.memory_cells,
            code: program.code,
            msg_cell,
            witness_cell,
        }
    }

    /// Proves the program over `msg_hash` with `witness` as the private word.
    pub fn prove(
        &self,
        witness: u64,
        msg_hash: Hash32,
        domain: DomainId,
    ) -> Result<
        crate::aggregation::programs::prog_claim::StarkProofObject,
        crate::aggregation::programs::prog_claim::ProgClaimError,
    > {
        use crate::aggregation::hash::auth_ok;
        use crate::aggregation::programs::prog_claim::{
            prove_vm_program, write_cell, write_digest_cells,
        };

        let mem_bytes = usize::try_from(self.memory_cells)
            .unwrap_or(0)
            .saturating_add(16)
            .saturating_mul(8);
        let mut vm = bud_vm::Vm::new(mem_bytes.max(4096));
        write_digest_cells(&mut vm, self.msg_cell, &msg_hash);
        write_cell(&mut vm, self.witness_cell, witness);
        prove_vm_program(&self.code, &mut vm, msg_hash, auth_ok(), domain)
    }
}
