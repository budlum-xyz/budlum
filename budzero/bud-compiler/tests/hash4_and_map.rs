//! The `hash4(...)` intrinsic and the 256-bit `Map` entry (directive T2, T4).
//!
//! A `Map` slot used to be one lane of the 64-bit `Poseidon` opcode over the
//! base slot and the key, so two keys an attacker controls could be ground
//! into one slot for about 2^32 hashes, and a transfer that reads both and
//! writes both then created balance. Each entry now carries its full 256-bit
//! digest next to its value, and an access to a block that holds another
//! key's digest fails.

use bud_compiler::{compile, MAP_BLOCK_INDEX_MASK, MAP_ENTRY_TAG, MIN_VM_MEMORY_BYTES};
use bud_isa::IsaProfile;
use bud_vm::{hash4, Vm, VmError};

fn build(src: &str) -> Vec<u64> {
    match compile(src, IsaProfile::Production) {
        Ok(b) => b,
        Err(e) => panic!("compiles: {e:?}"),
    }
}

/// The block of `map[key]` for the map at storage index `base`.
fn entry_block(base: u64, key: u64) -> (u64, [u64; 4]) {
    let d = hash4(MAP_ENTRY_TAG, &[base, key]);
    ((d[0] & MAP_BLOCK_INDEX_MASK) * 8, d)
}

#[test]
fn hash4_intrinsic_is_the_machine_hash() {
    let code = build(
        r#"
        contract H {
            pub fn main() {
                let d = hash4(7, 1, 2, 3);
                emit Out(d.l0, d.l1, d.l2, d.l3);
                let e = hash4(9);
                emit Out(e.l0, e.l1, e.l2, e.l3);
            }
        }
    "#,
    );
    let mut vm = Vm::new(MIN_VM_MEMORY_BYTES);
    if let Err(e) = vm.run(&code) {
        panic!("runs: {e:?}");
    }
    let mut want = hash4(7, &[1, 2, 3]).to_vec();
    want.extend_from_slice(&hash4(9, &[]));
    assert_eq!(vm.events, want);
}

#[test]
fn hash4_refuses_bad_arity_and_a_shadowing_function() {
    assert!(compile(
        "contract H { pub fn main() { let d = hash4(); } }",
        IsaProfile::Production
    )
    .is_err());
    assert!(compile(
        "contract H { pub fn main() { let d = hash4(1, 1, 2, 3, 4, 5, 6, 7, 8, 9); } }",
        IsaProfile::Production
    )
    .is_err());
    assert!(compile(
        "contract H { fn hash4(a: u64) -> u64 { return a; } pub fn main() { } }",
        IsaProfile::Production
    )
    .is_err());
    assert!(compile(
        "contract H { struct Digest4 { a: u64 } pub fn main() { } }",
        IsaProfile::Production
    )
    .is_err());
}

const BANK: &str = r#"
    contract Bank {
        storage {
            balances: Map<u64,u64>,
        }
        pub fn main() {
            balances[5] = 100;
            balances[6] = 7;
            emit Out(balances[5], balances[6], balances[9]);
        }
    }
"#;

#[test]
fn map_entries_carry_their_256_bit_digest() {
    let code = build(BANK);
    let mut vm = Vm::new(MIN_VM_MEMORY_BYTES);
    if let Err(e) = vm.run(&code) {
        panic!("runs: {e:?}");
    }
    assert_eq!(vm.events, vec![100, 7, 0]);
    for (key, value) in [(5u64, 100u64), (6, 7)] {
        let (slot, d) = entry_block(0, key);
        assert_eq!(vm.storage.get(&slot), Some(&value));
        for (i, lane) in d.iter().enumerate() {
            assert_eq!(vm.storage.get(&(slot + 1 + i as u64)), Some(lane));
        }
    }
}

/// A block held by another key is refused on read and on write.
///
/// Planting a foreign digest in key 5's block is what a 60-bit block index
/// collision between two keys looks like: the second key finds the first
/// one's digest. Before the change the two keys simply shared the slot.
#[test]
fn map_entry_held_by_another_key_is_refused() {
    let (slot, d) = entry_block(0, 5);
    let code = build(
        r#"
        contract Bank {
            storage { balances: Map<u64,u64>, }
            pub fn main() { emit Out(balances[5]); }
        }
    "#,
    );
    let mut vm = Vm::new(MIN_VM_MEMORY_BYTES);
    vm.storage.insert(slot, 1_000);
    for i in 0..4u64 {
        vm.storage.insert(slot + 1 + i, d[i as usize] ^ 1);
    }
    assert!(matches!(vm.run(&code), Err(VmError::AssertionFailed)));

    let write = build(
        r#"
        contract Bank {
            storage { balances: Map<u64,u64>, }
            pub fn main() { balances[5] = 1; }
        }
    "#,
    );
    let mut vm = Vm::new(MIN_VM_MEMORY_BYTES);
    vm.storage.insert(slot, 1_000);
    vm.storage.insert(slot + 1, d[0]);
    vm.storage.insert(slot + 2, d[1]);
    vm.storage.insert(slot + 3, d[2]);
    vm.storage.insert(slot + 4, d[3] ^ 1);
    assert!(matches!(vm.run(&write), Err(VmError::AssertionFailed)));
    assert_eq!(vm.storage.get(&slot), Some(&1_000));
}

/// The emitted code does not use the 64-bit `Poseidon` opcode for a slot.
#[test]
fn map_access_does_not_use_the_64_bit_poseidon_opcode() {
    let code = build(BANK);
    let poseidon = bud_isa::Opcode::Poseidon as u64;
    for word in code {
        assert_ne!(word & 0xFF, poseidon, "a Map access still emits Poseidon");
    }
}
