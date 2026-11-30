// The certificate-absence arm of the single finality decision point.
//
// These are integration tests, not unit tests, on purpose: the library test
// binary needs more memory than a 2 GB cabinet has (the compiler is killed by
// the cgroup OOM killer while codegenning `--test`), so a unit test in
// `src/settlement/finality_gate.rs` cannot be shown green here. Integration
// targets link the library and cost a fraction of the memory, so the same
// claim is proven by a binary that actually runs.
//
// What is claimed: absence of a finality statement is a refusal. Before the fix
// the gate read "no certificate" - and "a certificate that never names this
// domain" - as "nothing refuted" and returned `Ok(())`.

use budlum_core::domain::plugin::default_domain;
use budlum_core::domain::types::ConsensusKind;
use budlum_core::settlement::finality_gate::{
    enforce_domain_not_refuted, ValueGate, ValueGateRefusal,
};
use budlum_core::settlement::registries::SettlementRegistries;

/// No consensus domain is registered, so the checkpoint certificate cannot be
/// built. Before the fix this was `Ok(())`: value moved with no finality
/// statement at all.
#[test]
fn no_certificate_at_all_is_a_refusal() {
    let regs = SettlementRegistries::new();
    assert!(regs.universal_finality_certificate(10).is_none());
    assert_eq!(
        enforce_domain_not_refuted(&regs, 10, ValueGate::BridgeMint, 0),
        Err(ValueGateRefusal::CertificateUnavailable)
    );
}

/// A certificate exists but does not name the domain. Unknown ids name no row
/// (and are refused earlier in the value paths); this is the shape that reaches
/// the gate from a caller that skipped the registration check. Absence of a row
/// is not evidence of finality.
#[test]
fn a_domain_the_certificate_never_names_is_refused() {
    let mut regs = SettlementRegistries::new();
    let dom = default_domain(3, ConsensusKind::PoS, 3, "pos", 0);
    regs.domains.register(dom).expect("register domain 3");
    let cert = regs
        .universal_finality_certificate(10)
        .expect("one registered domain composes a certificate");
    assert!(cert.prove_domain(3).is_some());

    let refusal = enforce_domain_not_refuted(&regs, 10, ValueGate::BridgeMint, 4)
        .expect_err("a domain the certificate does not name must be refused");
    assert_eq!(refusal, ValueGateRefusal::DomainMissing { domain_id: 4 });
    assert!(
        refusal.to_string().contains('4'),
        "the refusal names the domain: {refusal}"
    );
}

/// The positive arm: a domain that does compose is still read by its verdict,
/// so the fix narrows nothing. A pending row stays pending.
#[test]
fn a_composed_certificate_still_reads_its_rows() {
    use budlum_core::settlement::universal_finality::FinalityPendingReason;

    let mut regs = SettlementRegistries::new();
    let mut dom = default_domain(5, ConsensusKind::PoS, 5, "pos", 0);
    dom.last_committed_height = 3;
    dom.last_committed_hash = [0x55; 32];
    regs.domains.register(dom).expect("register domain 5");

    // Height 3 claimed, no commitment at it: the row is Pending(EvidenceMissing)
    // and the gate refuses it exactly as before the change.
    let refusal = enforce_domain_not_refuted(&regs, 10, ValueGate::BridgeUnlock, 5)
        .expect_err("a claimed tip with no evidence stays refused");
    assert_eq!(
        refusal,
        ValueGateRefusal::DomainPending {
            domain_id: 5,
            reason: FinalityPendingReason::EvidenceMissing,
        }
    );
}
