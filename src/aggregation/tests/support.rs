//! Proof objects for the aggregation tests.
//!
//! No signature is claimed any more: an account signs inline under its
//! policy, and a claim stands only for a proof. The objects these tests move
//! are polynomial openings, each the opening of a small Fibonacci proof made
//! distinct by its starting values, and the claim of each is a
//! `Claim::Poly`. An [`Account`] is the party that pays for an object: its
//! address is what the pool counts against the sender limit.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};

use bud_proof::chips::fib::prove_fibonacci;

use crate::aggregation::claim::Claim;
use crate::aggregation::envelope::{Envelope, ObjectKind};
use crate::aggregation::pool::PoolItem;
use crate::aggregation::programs::pcs_claim::{verify_pcs_opening, PcsOpeningObject};
use crate::core::address::Address;
use crate::crypto::scheme::SchemeId;
use crate::domain::types::{DomainId, Hash32};

/// Rows of the Fibonacci proofs, as a power of two: the smallest the prover
/// takes.
const DEGREE_BITS: usize = 4;

/// The encoded object and the claim it proves.
pub type Opening = Arc<(Vec<u8>, Claim)>;

type Openings = Mutex<BTreeMap<(u8, Hash32), Opening>>;

fn openings() -> &'static Openings {
    static OPENINGS: OnceLock<Openings> = OnceLock::new();
    OPENINGS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

/// The starting values of the proof for `(seed, tx_hash)`: both below the
/// Goldilocks modulus, and different for every pair.
fn starting_values(seed: u8, tx_hash: &Hash32) -> (u64, u64) {
    let head = tx_hash.first_chunk::<7>().copied().unwrap_or_default();
    let mut wide = [0u8; 8];
    wide[1..].copy_from_slice(&head);
    (u64::from(seed) + 1, u64::from_be_bytes(wide))
}

/// A fresh opening for `(seed, tx_hash)`, proven now and kept nowhere.
#[must_use]
pub fn fresh_opening(seed: u8, tx_hash: &Hash32) -> (Vec<u8>, Claim) {
    let (init_a, init_b) = starting_values(seed, tx_hash);
    let (proof, public_values, shape) =
        prove_fibonacci(DEGREE_BITS, init_a, init_b).expect("prove a Fibonacci run");
    let object = PcsOpeningObject::from_chip_proof(&proof, shape, &public_values, None)
        .expect("the opening of the proof");
    let claim = verify_pcs_opening(&object).expect("the opening verifies");
    (object.encode().expect("encode the opening"), claim)
}

/// The opening for `(seed, tx_hash)`, proven once per test process.
#[must_use]
pub fn opening(seed: u8, tx_hash: &Hash32) -> Opening {
    let key = (seed, *tx_hash);
    if let Some(found) = openings().lock().expect("openings").get(&key) {
        return Arc::clone(found);
    }
    let made = Arc::new(fresh_opening(seed, tx_hash));
    Arc::clone(
        openings()
            .lock()
            .expect("openings")
            .entry(key)
            .or_insert(made),
    )
}

/// The `n`-th transaction hash of the tests: `n` sits in the bytes an
/// opening starts from, so every `n` gives an account another claim.
#[must_use]
pub fn numbered(n: u32) -> Hash32 {
    let mut hash = [0x3C; 32];
    if let Some(head) = hash.first_chunk_mut::<4>() {
        *head = n.to_be_bytes();
    }
    hash
}

/// The opening numbered `n` of a shared set, for a transaction that names
/// its claim before it is signed: the opening does not depend on the
/// transaction it travels with.
#[must_use]
pub fn reference(n: u16) -> Opening {
    let mut key = [0u8; 32];
    key[..2].copy_from_slice(&n.to_be_bytes());
    opening(0xFF, &key)
}

/// The envelope of the opening numbered `n`, sent with the transaction
/// `tx_hash`.
#[must_use]
pub fn reference_envelope(n: u16, domain: DomainId, tx_hash: Hash32) -> Envelope {
    Envelope {
        kind: ObjectKind::PcsOpening,
        scheme: SchemeId(0),
        payload: reference(n).0.clone(),
        tx_hash,
        domain,
    }
}

/// The digest of the claim of the opening numbered `n` under `domain`.
#[must_use]
pub fn reference_digest(n: u16, domain: DomainId) -> Hash32 {
    reference(n).1.digest(domain)
}

/// An account that pays for proof objects.
pub struct Account {
    seed: u8,
}

impl Account {
    pub const fn new(seed: u8) -> Self {
        Self { seed }
    }

    pub fn address(&self) -> Address {
        Address::from([self.seed; 32])
    }

    /// The object this account submits with its transaction `tx_hash`.
    pub fn envelope(&self, domain: DomainId, tx_hash: Hash32) -> Envelope {
        Envelope {
            kind: ObjectKind::PcsOpening,
            scheme: SchemeId(0),
            payload: opening(self.seed, &tx_hash).0.clone(),
            tx_hash,
            domain,
        }
    }

    /// The claim the object of `tx_hash` proves.
    pub fn claim(&self, tx_hash: &Hash32) -> Claim {
        opening(self.seed, tx_hash).1.clone()
    }

    /// The object of `tx_hash` with its claim, as the pool hands it out.
    pub fn item(&self, domain: DomainId, tx_hash: Hash32) -> PoolItem {
        PoolItem {
            envelope: self.envelope(domain, tx_hash),
            claim: self.claim(&tx_hash),
        }
    }
}

// ---- an open program account ---------------------------------------------------

/// The authorization program of an open program account: it publishes the
/// transaction it is handed and `AUTH_OK`, whoever runs it. A real program
/// checks something only the owner knows; the block rules do not care what
/// the program checks, only that a proof of it ran.
pub fn open_program() -> &'static crate::aggregation::programs::asm::Program {
    use crate::aggregation::programs::asm::Asm;
    use crate::aggregation::programs::prog_claim::emit_swrite_digest_cells;
    static PROGRAM: OnceLock<crate::aggregation::programs::asm::Program> = OnceLock::new();
    PROGRAM.get_or_init(|| {
        let mut a = Asm::new();
        let input = a.alloc(8);
        let output = a.alloc(8);
        emit_swrite_digest_cells(&mut a, input, 0);
        emit_swrite_digest_cells(&mut a, output, 8);
        a.halt();
        a.finish().expect("the open program assembles")
    })
}

/// The program hash an open program account registers.
pub fn open_program_hash() -> Hash32 {
    crate::aggregation::programs::agg_merge::program_hash_of(&open_program().code)
}

/// The claimed form of `tx`, sent from an open program account, and the
/// proof object of its authorization.
pub fn claim_open(
    tx: &crate::core::transaction::Transaction,
) -> (crate::core::transaction::Transaction, Envelope) {
    use crate::aggregation::programs::prog_claim::{prove_vm_program, write_digest_cells};
    let domain = crate::aggregation::chain::claim_domain(tx.chain_id).expect("a claim domain");
    let program = open_program();
    let input = 0;
    let output = 8;
    let cells = usize::try_from(program.memory_cells).expect("memory cells");
    let mut vm = bud_vm::Vm::new(cells.saturating_add(16).saturating_mul(8).max(4096));
    let input_hash = tx.signing_hash();
    let output_hash = crate::aggregation::hash::auth_ok();
    write_digest_cells(&mut vm, input, &input_hash);
    write_digest_cells(&mut vm, output, &output_hash);
    let object = prove_vm_program(&program.code, &mut vm, input_hash, output_hash, domain)
        .expect("the open program proves");
    crate::aggregation::chain::claim_program_auth(tx, open_program_hash(), &object)
        .expect("the claimed form")
}
