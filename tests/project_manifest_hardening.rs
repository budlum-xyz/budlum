//! Regression tests for `ProjectManifest` duplicate/unbounded fixture refusals.

use budlum_core::project_manifest::{ProjectManifest, ProofFixture, ProofFixtureStatus};

#[test]
fn project_manifest_refuses_duplicate_proof_fixture_names() {
    let mut manifest = ProjectManifest::local_standard("demo-app", [0xAB; 32]);
    manifest.proof_fixtures.push(ProofFixture {
        name: String::from("zkvm-smoke"), // duplicate of the default fixture!
        proof_hash: [0x99; 32],
        input_commitment: [0x88; 32],
        result_root: [0x77; 32],
        status: ProofFixtureStatus::Pending,
    });
    assert!(
        manifest.validate().is_err(),
        "duplicate proof_fixture names in ProjectManifest must be refused"
    );
}
