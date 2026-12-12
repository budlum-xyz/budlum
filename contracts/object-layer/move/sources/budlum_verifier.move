/// Budlum finality on a Move home chain: closed.
///
/// The pull profiles Budlum serves are `evm-ldf` and `wasm-ldf`, and both
/// verify the same rule: two thirds of lane A signed the checkpoint with a
/// BLS12-381 aggregate (public keys in G2, signatures in G1) and two thirds
/// of the work-lane committee signed its subject with LMS over SHA-256.
/// No Move profile is defined, so this verifier checks neither lane and
/// therefore trusts none: every proof is refused, no height is ever final,
/// and the settlement endpoint beside it stays undeployable. It keeps the
/// four-query `IBudlumFinality` surface so the endpoint compiles against the
/// shape a future profile will fill. There is no committee key, no
/// Ed25519 path, no admin, no upgrade path and no pause switch.
module budlum::budlum_verifier {
    use aptos_std::table::{Self, Table};
    use std::vector;

    /// FinalityMode discriminants matching Solidity `FinalityMode`.
    const MODE_NONE: u8 = 0;

    /// ProofFormat discriminant: none is accepted.
    const PROOF_FORMAT_NONE: u8 = 0;

    /// Every proof is refused: no Move pull profile exists.
    const E_CLOSED: u64 = 1;

    struct CheckpointRecord has store, drop, copy {
        state_root: vector<u8>,
        header_hash: vector<u8>,
        mode: u8,
    }

    struct Checkpoints has key {
        records: Table<u64, CheckpointRecord>,
        latest_final_height: u64,
    }

    fun init_module(publisher: &signer) {
        move_to(publisher, Checkpoints {
            records: table::new(),
            latest_final_height: 0,
        });
    }

    /// Submitting a checkpoint always aborts: the verifier is closed.
    public entry fun submit(_proof: vector<u8>) {
        abort E_CLOSED
    }

    /// `IBudlumFinality::acceptedProofFormat()`: `0 = None`.
    #[view]
    public fun accepted_proof_format(): u8 {
        PROOF_FORMAT_NONE
    }

    /// `IBudlumFinality::heightFinal(height)`.
    #[view]
    public fun height_final(height: u64): bool acquires Checkpoints {
        let c = borrow_global<Checkpoints>(@budlum);
        if (!table::contains(&c.records, height)) {
            return false
        };
        table::borrow(&c.records, height).mode != MODE_NONE
    }

    /// `IBudlumFinality::rootAtHeight(height)`.
    #[view]
    public fun root_at_height(height: u64): vector<u8> acquires Checkpoints {
        let c = borrow_global<Checkpoints>(@budlum);
        if (table::contains(&c.records, height)) {
            table::borrow(&c.records, height).state_root
        } else {
            vector::empty()
        }
    }

    /// The Budlum global header hash at `height`, or empty if not final.
    #[view]
    public fun header_at(height: u64): vector<u8> acquires Checkpoints {
        let c = borrow_global<Checkpoints>(@budlum);
        if (table::contains(&c.records, height)) {
            table::borrow(&c.records, height).header_hash
        } else {
            vector::empty()
        }
    }

    /// `IBudlumFinality::latestFinalHeight()`.
    #[view]
    public fun latest_final_height(): u64 acquires Checkpoints {
        borrow_global<Checkpoints>(@budlum).latest_final_height
    }

    /// `IBudlumFinality::finalityModeAtHeight(height)`.
    #[view]
    public fun finality_mode_at_height(height: u64): u8 acquires Checkpoints {
        let c = borrow_global<Checkpoints>(@budlum);
        if (table::contains(&c.records, height)) {
            table::borrow(&c.records, height).mode
        } else {
            MODE_NONE
        }
    }

    #[test_only]
    public fun closed_code(): u64 { E_CLOSED }
}
