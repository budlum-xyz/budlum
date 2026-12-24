//! A register, a witness word and a storage slot hold one field element. A
//! value that is not one word must not pass as one.

use bud_compiler::{compile, MIN_VM_MEMORY_BYTES};
use bud_isa::IsaProfile;
use bud_vm::Vm;

fn refused(body: &str, why: &str) {
    let source = format!("contract C {{ struct P {{ x: u64, }} {body} }}");
    let err = compile(&source, IsaProfile::Production)
        .err()
        .unwrap_or_else(|| panic!("must be refused ({why}): {source}"));
    assert!(err.to_string().contains(why), "{source}: {err}");
}

#[test]
fn a_bool_witness_is_zero_or_one() {
    // Two flags that must both be set: 0 and 2 also add up to 2.
    let source = "contract C { witness { a: bool, b: bool, }
        pub fn main() { let on = 1 == 1; constrain(witness::a + witness::b == on + on); } }";
    let bytecode = compile(source, IsaProfile::Production).expect("compiles");
    let run = |words: [u64; 2]| {
        let mut vm = Vm::new(MIN_VM_MEMORY_BYTES);
        vm.set_witness_words(&words).expect("witness words");
        vm.run_receipt(&bytecode).success
    };
    assert!(run([1, 1]));
    assert!(!run([1, 0]));
    assert!(!run([0, 2]), "a bool of 2 stands for two set flags");
    assert!(!run([2, 0]));
}

#[test]
fn a_program_without_bool_witnesses_is_unchanged() {
    let source = "contract C { witness { a: u64, } pub fn main() { constrain(witness::a == 7); } }";
    let bytecode = compile(source, IsaProfile::Production).expect("compiles");
    // Heap pointer, call to main, halt: nothing in front of `main`.
    let call = bud_isa::Instruction::decode_any(bytecode[1]).expect("decodes");
    assert_eq!(call.opcode, bud_isa::Opcode::Call);
}

#[test]
fn a_struct_is_not_stored_or_logged_as_its_address() {
    refused(
        "storage { m: Map<u64,P>, } pub fn main() { m[1] = P { x: 1 }; }",
        "does not fit one storage word",
    );
    refused(
        "storage { m: Map<P,u64>, } pub fn main() { m[P { x: 1 }] = 1; }",
        "does not fit one storage word",
    );
    refused(
        "storage { p: P, } pub fn main() { }",
        "does not fit one storage word",
    );
    refused(
        "pub fn main() { let p = P { x: 1 }; emit E(p); }",
        "one word per argument",
    );
}

#[test]
fn a_32_byte_identity_is_not_read_from_one_word() {
    for ty in ["Address", "Hash32"] {
        refused(
            &format!("witness {{ who: {ty}, }} pub fn main() {{ }}"),
            "four u64 words",
        );
        refused(
            &format!("storage {{ who: {ty}, }} pub fn main() {{ }}"),
            "does not fit one storage word",
        );
        refused(
            &format!("storage {{ m: Map<{ty},u64>, }} pub fn main() {{ }}"),
            "does not fit one storage word",
        );
    }
}

#[test]
fn structs_are_not_compared_by_address() {
    for op in ["==", "!="] {
        refused(
            &format!("pub fn main() {{ constrain(hash4(1, 2) {op} hash4(1, 2)); }}"),
            "cannot be compared",
        );
    }
}

#[test]
fn a_range_bound_and_a_binding_need_a_value() {
    refused("pub fn main() { for i in 0..P { x: 1 } { } }", "");
    refused(
        "pub fn main() { let p = P { x: 3 }; for i in 0..p { } }",
        "must be u64",
    );
    refused("pub fn main() { for i in (1 == 1)..3 { } }", "must be u64");
    refused(
        "fn nothing() { } pub fn main() { let x = nothing(); }",
        "returns no value",
    );
}
