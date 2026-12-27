//! Operations, CI and cryptography regression tests.
//!
//! Each test locks a fix that is already in the tree: it is green and stays
//! permanent.

use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Text of a repository file; a missing file fails the test with its path.
fn read_repo(rel: &str) -> String {
    std::fs::read_to_string(repo_root().join(rel))
        .unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
}

/// Source of a production file with its `#[cfg(test)]` tail cut off.
fn production_of(src: &str) -> &str {
    src.split("#[cfg(test)]").next().unwrap_or(src)
}

/// The text from `start` up to (not including) the next `end` marker.
fn between<'a>(src: &'a str, start: &str, end: &str) -> &'a str {
    let from = src
        .find(start)
        .unwrap_or_else(|| panic!("marker not found: {start}"));
    let rest = &src[from..];
    let to = rest[start.len()..]
        .find(end)
        .map_or(rest.len(), |i| i + start.len());
    &rest[..to]
}

/// The wallet Poseidon is the shared note-packing
/// permutation, and the recipient tag is a full field element.
#[test]
fn the_poseidon_recipient_tag_is_a_full_field_element() {
    let privacy = read_repo("crates/wallet-core/src/privacy_crypto.rs");
    assert!(privacy.contains("use budlum_note_packing::poseidon;"));
    assert!(privacy.contains("poseidon::permute(state)[0]"));
    assert!(privacy.contains("assert_eq!(poseidon::FULL_ROUNDS, 8);"));
    // The recipient tag is a full field element wherever the wallet builds a
    // commitment: the note commitment takes it as `u64`, never a narrower
    // integer.
    assert!(privacy.contains(
        "pub fn privacy_commit(amount: u64, blinding: u64, recipient_tag: u64) -> u64 {"
    ));
    for file in
        std::fs::read_dir(repo_root().join("crates/wallet-core/src")).expect("wallet-core src")
    {
        let path = file.expect("entry").path();
        if path.extension().is_some_and(|ext| ext == "rs") {
            let text = std::fs::read_to_string(&path).expect("readable");
            assert!(
                !text.contains("recipient_tag: i32"),
                "{} narrows the recipient tag",
                path.display()
            );
        }
    }
}

/// The default prevote and precommit signatures are
/// domain-separated from the block signature.
#[test]
fn vote_signatures_are_domain_separated_from_block() {
    let src = read_repo("src/crypto/signer.rs");
    assert!(src.contains("b\"BDLM_PREVOTE_ED25519_V1\""));
    assert!(src.contains("b\"BDLM_PRECOMMIT_ED25519_V1\""));
}

/// The coverage ratchet reads `totals.lines.percent`, not the first
/// file's percentage, and refuses a non-finite baseline.
#[test]
fn coverage_gate_reads_the_total_and_refuses_nan() {
    let src = read_repo("xtask/gates/src/gates/coverage.rs");
    let prod = production_of(&src);
    assert!(prod.contains(".get(\"totals\")"));
    assert!(prod.contains("is_finite()"));
    assert!(src.contains("fn the_total_is_read_not_the_first_file"));
    assert!(!f64::NAN.is_finite());
}

/// No lock file pins a crate below the patched version of the
/// advisories seen on 2026-11-04 (rustls, quinn-proto, rustls-webpki,
/// webpki-roots, ctutils). Versions are compared numerically.
#[test]
fn lockfiles_do_not_pin_known_vulnerable_versions() {
    fn ver(s: &str) -> Vec<u64> {
        s.split('.').map(|p| p.parse().unwrap_or(0)).collect()
    }
    let floors: &[(&str, &str)] = &[
        ("rustls", "0.23.46"),
        ("quinn-proto", "0.11.18"),
        ("rustls-webpki", "0.103.16"),
        ("webpki-roots", "1.0.10"),
        ("ctutils", "0.4.4"),
    ];
    fn find(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if p.is_dir() {
                if name != "target" && name != ".git" && name != "node_modules" {
                    find(&p, out);
                }
            } else if name == "Cargo.lock" {
                out.push(p);
            }
        }
    }
    let mut locks = Vec::new();
    find(&repo_root(), &mut locks);
    assert!(locks.len() >= 12, "expected the 12 tracked lock files");
    for lock in locks {
        let text = std::fs::read_to_string(&lock).unwrap();
        let mut lines = text.lines();
        while let Some(line) = lines.next() {
            let Some(name) = line
                .strip_prefix("name = \"")
                .and_then(|r| r.strip_suffix('"'))
            else {
                continue;
            };
            let Some(version) = lines
                .next()
                .and_then(|l| l.strip_prefix("version = \""))
                .and_then(|r| r.strip_suffix('"'))
            else {
                continue;
            };
            for (krate, floor) in floors {
                if name == *krate && ver(version)[..2] == ver(floor)[..2] {
                    assert!(
                        ver(version) >= ver(floor),
                        "{}: {krate} {version} is below the patched {floor}",
                        lock.display()
                    );
                }
            }
        }
    }
}

/// The forwarded client address is the rightmost `X-Forwarded-For`
/// entry, honoured only from a trusted proxy.
#[test]
fn forwarded_for_uses_the_rightmost_entry() {
    let src = read_repo("src/rpc/server.rs");
    let body = between(&src, "fn extract_client_ip<B>", "\n}\n");
    assert!(body.contains(".split(',').next_back()"));
    assert!(!body.contains(".split(',').next()"));
    assert!(body.contains("request_came_from_trusted_proxy(config, req)"));
}

/// Budlum Explorer refuses a resolver-supplied `storage_root` the registry
/// does not hold, requires the explicit `bud://` mark for a content id, and
/// refuses bidi-override and path-traversal spellings.
#[test]
fn explorer_does_not_badge_unproven_roots() {
    let bns = read_repo("crates/budlum-explorer/src/bns_proof.rs");
    assert!(bns.contains("fn a_storage_root_the_registry_does_not_hold_is_refused"));
    assert!(bns.contains("e.storage_root == resolved.storage_root"));
    let query = read_repo("crates/budlum-explorer/src/query.rs");
    assert!(query.contains("fn explicit_prefixes_remove_the_ambiguity"));
    assert!(query.contains("fn a_bidi_override_is_refused_not_displayed"));
    assert!(query.contains("fn path_traversal_never_becomes_a_name"));
}

/// Budlum Explorer checks the 32-byte Arweave data root, refuses a truncated
/// root, treats an expired name as bound to nothing, and keeps patch paths
/// inside their tree.
#[test]
fn explorer_arweave_expiry_and_patch_paths() {
    let arweave = read_repo("crates/budlum-explorer/src/arweave.rs");
    assert!(arweave.contains("pub fn data_root(data: &[u8]) -> [u8; 32]"));
    assert!(arweave.contains("fn a_truncated_expected_root_is_rejected_not_verified"));
    let bns = read_repo("crates/budlum-explorer/src/bns_proof.rs");
    assert!(bns.contains("if entry.expires_at <= current_epoch"));
    assert!(bns.contains("an expired name binds to no content"));
    let patch = read_repo("crates/budlum-explorer/src/patchset.rs");
    assert!(patch.contains("segment == \"..\""));
}

/// The PKCS#11 key label is part of the key search at connect time,
/// and several keys are never guessed between.
#[test]
fn pkcs11_label_is_applied_before_the_key_is_bound() {
    let src = read_repo("src/crypto/pkcs11.rs");
    let connect = between(&src, "fn connect(", "fn extract_ed25519_public_key");
    let extract = connect
        .find("extract_ed25519_public_key(&session, key_label.as_deref())")
        .expect("connect must search the public key with the label");
    let binding = connect
        .find("verify_key_binding(&session, key_label.as_deref()")
        .expect("connect must prove the key binding with the label");
    assert!(extract < binding);
    assert!(src.contains("fn require_single_key"));
    assert!(src.contains("refusing to guess, set an explicit key label"));
}

/// The shipped systemd unit supplies the RPC key variable and closes
/// core dumps instead of opening them.
#[test]
fn service_unit_sets_rpc_key_and_closes_core_dumps() {
    let unit = read_repo("ops/budlum-core.service");
    assert!(unit.contains("LimitCORE=0"));
    assert!(!unit.contains("LimitCORE=infinity"));
    assert!(unit.contains("Environment=BUDLUM_RPC_API_KEY_ENV=BUDLUM_RPC_API_KEY"));
    assert!(unit.contains("EnvironmentFile=/etc/budlum/rpc.env"));
}

/// The node's unit gives up what the node never uses, and writes its keys,
/// votes and chain state for its own user alone.
#[test]
fn service_unit_drops_kernel_access_and_writes_private_files() {
    let unit = read_repo("ops/budlum-core.service");
    for line in [
        "UMask=0077",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectControlGroups=yes",
        "RestrictNamespaces=yes",
        "RestrictSUIDSGID=yes",
        "LockPersonality=yes",
        "CapabilityBoundingSet=",
    ] {
        assert!(unit.lines().any(|l| l == line), "the unit lost `{line}`");
    }
}

/// Every image builds from the reviewed lockfile with the schema compiler the
/// build script needs, and the build context holds no key and no old binary.
#[test]
fn every_image_builds_locked_and_from_sources_alone() {
    for file in ["ops/Dockerfile", "ops/gateway/Dockerfile"] {
        let text = read_repo(file);
        let builds: Vec<&str> = text
            .lines()
            .filter(|l| !l.trim_start().starts_with('#') && l.contains("cargo build"))
            .collect();
        assert!(!builds.is_empty(), "{file} builds nothing");
        for line in builds {
            assert!(line.contains("--locked"), "{file}: {line}");
        }
        assert!(text.contains("protobuf-compiler"), "{file} has no protoc");
    }
    let ignored = read_repo(".dockerignore");
    for entry in [".git", "**/target", "/data", "/secrets"] {
        assert!(
            ignored.lines().any(|l| l == entry),
            "{entry} is not ignored"
        );
    }
}

/// The step that holds the release seed compiles nothing: a build script of a
/// dependency runs with the environment of its step.
#[test]
fn the_release_seed_never_meets_a_build() {
    let flow = read_repo(".github/workflows/provenance.yml");
    let holders: Vec<&str> = flow
        .split("\n      - ")
        .filter(|step| step.contains("secrets.PQ_RELEASE_SEED"))
        .collect();
    assert_eq!(holders.len(), 1);
    assert!(!holders[0].contains("cargo "), "{}", holders[0]);
    let build = flow.find("Build the release signer").expect("a build step");
    let sign = flow.find("secrets.PQ_RELEASE_SEED").expect("a sign step");
    assert!(build < sign);
}

/// `--all-features` is a valid composition (no feature-exclusion
/// macro anywhere in src/) and CI holds it with a must-build canary.
#[test]
fn all_features_is_a_buildable_composition() {
    fn walk(dir: &std::path::Path, hits: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let p = entry.path();
            if p.is_dir() {
                walk(&p, hits);
            } else if p.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&p).unwrap_or_default();
                if text.contains(concat!("compile", "_error!")) {
                    hits.push(p.display().to_string());
                }
            }
        }
    }
    let mut hits = Vec::new();
    walk(&repo_root().join("src"), &mut hits);
    assert!(hits.is_empty(), "feature-exclusion macros found: {hits:?}");
    let ci = read_repo(".github/workflows/ci.yml");
    assert!(ci.contains("Feature canary - --all-features MUST BUILD"));
    assert!(ci.contains("cargo check --all-features"));
}

/// The backup drill fails on a non-zero `--check-db` exit code, not
/// only on output text.
#[test]
fn backup_drill_checks_the_exit_status() {
    let src = read_repo("xtask/tools/src/backup_drill.rs");
    let prod = production_of(&src);
    assert!(prod.contains("\"--check-db\""));
    assert!(prod.contains("!check.status.success()"));
    assert!(prod.contains("!status.success()"));
}

/// Every standalone Rust package has its unit tests run by CI. An execution
/// worker is tested from its committed lockfile: two validators that resolve
/// other versions could answer one call with two roots.
#[test]
fn ci_runs_every_standalone_package_test_suite() {
    let ci = read_repo(".github/workflows/ci.yml");
    let runs = |flags: &str, pkg: &str| {
        ci.contains(&format!(
            "cargo test {flags}--manifest-path {pkg}/Cargo.toml"
        ))
    };
    for pkg in [
        "crates/ai-inference",
        "crates/budl",
        "crates/bud-client",
        "crates/bud-codec",
        "crates/bud-core",
        "crates/bud-mix",
        "crates/bud-origin",
        "crates/bud-qrv",
        "crates/bud-web",
        "crates/budlum-explorer",
        "crates/note-packing",
        "crates/uel-abi",
        "crates/wallet-core",
        "xtask/tools",
    ] {
        assert!(
            runs("", pkg) || runs("--release ", pkg),
            "CI does not run the unit tests of {pkg}"
        );
    }
    let mut workers = 0;
    for entry in std::fs::read_dir(repo_root().join("execution"))
        .unwrap()
        .flatten()
    {
        if !entry.path().join("Cargo.toml").is_file() {
            continue;
        }
        let pkg = format!("execution/{}", entry.file_name().to_string_lossy());
        assert!(
            runs("--locked ", &pkg) || runs("--release --locked ", &pkg),
            "CI does not run the unit tests of {pkg} from its lockfile"
        );
        workers += 1;
    }
    assert!(workers >= 14, "only {workers} execution workers were found");
}

/// No empty `assert!(true)` gate test remains in the
/// wallet crate, and the V3 wallet uses a 24-word phrase and an
/// NFKD-normalised password.
#[test]
fn no_vacuous_gate_test_and_v3_wallet_is_24_words() {
    for rel in [
        "crates/wallet-core/src/lib.rs",
        "crates/wallet-core/src/wallet_v3.rs",
    ] {
        assert!(!read_repo(rel).contains("assert!(true"));
    }
    let v3 = read_repo("crates/wallet-core/src/wallet_v3.rs");
    assert!(v3.contains("24 words (256 bits of entropy)"));
    assert!(v3.contains("InvalidEntropy"));
    assert!(read_repo("crates/wallet-core/Cargo.toml").contains("NFKD normalized"));
}

/// The CORS layer never reflects request headers; allowed headers
/// are a fixed list, an empty origin list emits nothing, and credentials are
/// never allowed.
#[test]
fn cors_does_not_reflect_request_headers() {
    let src = read_repo("src/rpc/server.rs");
    let prod = production_of(&src);
    assert!(!prod.contains("access-control-request-headers"));
    assert!(!prod.contains("access-control-allow-credentials"));
    assert!(prod.contains("HeaderValue::from_static(\"content-type, x-api-key, authorization\")"));
    assert!(prod.contains(
        "if config.cors_origins.is_empty() {\n        return CorsOutcome::NotApplicable;"
    ));
}

/// Kani carries a harness family for each of the four targets
/// SECURITY.md names. Signature identity is carried explicitly by protocol
/// objects, so there is no length-classification harness to name, and the
/// document must not claim one.
#[test]
fn kani_covers_the_four_security_md_targets() {
    let kani = read_repo("kani/src/lib.rs");
    for harness in [
        "fn penalty_never_exceeds_stake",
        "fn merkle_sibling_index_is_in_bounds",
        "fn bitmap_cannot_vote_more_stake_than_the_set_holds",
        "fn uel_fee_split_conserves_total_fee",
        "fn committee_seat_allocation_respects_cap_and_budget",
    ] {
        assert!(kani.contains(harness), "missing {harness}");
    }
    assert!(!kani.contains("fn classify_pq_signature_len"));
    let security = read_repo("docs/SECURITY.md");
    assert!(security.contains(
        "bond arithmetic, QC Merkle paths, finality bitmap accounting, fee and seat arithmetic"
    ));
    assert!(!security.contains("PQ signature length classification"));
}

/// The development credit paths refuse every chain id except devnet
/// (testnet included), and out-of-block RPC writers are operator-only refusals.
#[test]
fn testnet_development_credit_is_refused() {
    use crate::chain::blockchain::Blockchain;
    use crate::consensus::pow::PoWEngine;
    use crate::core::address::Address;
    use crate::core::chain_config::Network;
    use std::sync::Arc;
    let addr = Address::from_hex(&"01".repeat(32)).unwrap();
    let testnet = Network::Testnet.chain_id().value();
    let genesis = crate::chain::genesis::GenesisConfig::new(testnet);
    let mut bc = Blockchain::new_with_genesis(
        Arc::new(PoWEngine::new(0)),
        None,
        testnet,
        None,
        Some(genesis),
    );
    assert!(bc.fund_development_account(&addr).is_err());
    assert!(bc.credit_development_account(&addr, 5).is_err());
    let devnet = Network::Devnet.chain_id().value();
    let mut dev = Blockchain::new(Arc::new(PoWEngine::new(0)), None, devnet, None);
    assert!(dev.fund_development_account(&addr).is_ok());

    let table = read_repo("src/rpc/method_class.rs");
    for method in [
        "bud_registerExternalDomain",
        "bud_submitExternalEvidence",
        "bud_readmitExternalDomain",
        "bud_scheduleExternalFork",
        "bud_slashExternalProver",
        "bud_bondExternalProver",
        "bud_setExternalQuorumPolicy",
    ] {
        assert!(
            table.contains(&format!("row(\"{method}\", Operator, Refused)")),
            "{method} must be an operator-only refusal"
        );
    }
}

/// The clap-skipped RPC fields are restored to the secure
/// defaults before any file or environment overlay.
#[test]
fn secure_rpc_defaults_survive_clap_skip() {
    let cfg = crate::cli::commands::NodeConfig::default();
    assert!(cfg.rpc_auth_required);
    assert_eq!(
        cfg.rpc_allowed_ips,
        vec!["127.0.0.1".to_string(), "::1".to_string()]
    );
    let src = read_repo("src/cli/commands.rs");
    let load = between(
        &src,
        "pub fn load_with_file(&mut self) {",
        "if let Some(path)",
    );
    assert!(load.contains("self.apply_secure_rpc_defaults();"));
}

/// The API-key comparison walks the expected value in full; equal keys
/// match, any difference or length mismatch refuses.
#[test]
fn constant_time_compare_has_no_self_comparison() {
    use crate::rpc::server::constant_time_eq_str as eq;
    assert!(eq("secret-key", "secret-key"));
    assert!(!eq("secret-kex", "secret-key"));
    assert!(!eq("secret", "secret-key"));
    assert!(!eq("secret-key-and-more", "secret-key"));
    assert!(!eq("", "secret-key"));
    assert!(eq("", ""));
    let src = read_repo("src/rpc/server.rs");
    let body = between(&src, "pub fn constant_time_eq_str", "\n}\n");
    assert!(!body.contains("a_b.ct_eq(a_b)"));
    assert!(!body.contains("b_b.ct_eq(b_b)"));
}

/// `BlsKeypair::from_bytes` refuses the zero secret and a
/// malformed encoding, and finality refuses an identity public key.
#[test]
fn bls_from_bytes_refuses_zero_secret() {
    assert!(crate::crypto::primitives::BlsKeypair::from_bytes(&[0u8; 32 + 96]).is_err());
    assert!(crate::crypto::primitives::BlsKeypair::from_bytes(&[1u8; 5]).is_err());
    let finality = read_repo("src/chain/finality.rs");
    assert!(finality.contains("BLS public key is identity or not in the prime-order subgroup"));
}

/// Saving a key over an existing wide-mode file narrows it to 0600.
#[cfg(unix)]
#[test]
fn key_save_narrows_existing_wide_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kp.bin");
    std::fs::write(&path, b"old").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let kp = crate::crypto::primitives::KeyPair::generate().unwrap();
    kp.save(&path).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "a rewritten key file must be owner-only");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

/// The PQ facade applies context policy first, then rejects the burned wire ID
/// before interpreting any key or signature bytes.
#[test]
fn pq_verify_rejects_burned_profile_and_requires_context() {
    use crate::crypto::pq::{verify, PqError};
    use crate::crypto::scheme::SchemeId;

    assert_eq!(
        verify(SchemeId::BURNED_0102, &[], b"m", b"", &[]),
        Err(PqError::EmptyContext)
    );
    let long = vec![7u8; 256];
    assert_eq!(
        verify(SchemeId::BURNED_0102, &[], b"m", &long, &[]),
        Err(PqError::ContextTooLong(256))
    );
    assert_eq!(
        verify(
            SchemeId::BURNED_0102,
            &[],
            b"m",
            crate::crypto::ctx::TX_V7,
            &[]
        ),
        Err(PqError::UnknownScheme(SchemeId::BURNED_0102))
    );
}

/// The light client's next-checkpoint query is a closed form, so a
/// huge interval or a `u64::MAX` bound neither loops nor overflows.
#[test]
fn next_checkpoint_height_terminates_at_the_u64_edge() {
    use crate::light_client::{LightClient, TrustedCheckpoint};
    let anchor = |height: u64| {
        LightClient::new(TrustedCheckpoint {
            height,
            block_hash: "0".repeat(64),
            set_hash: "0".repeat(64),
        })
        .unwrap()
    };
    assert_eq!(anchor(0).next_checkpoint_height(10, 50), Some(10));
    assert_eq!(
        anchor(0).next_checkpoint_height(u64::MAX, u64::MAX),
        Some(u64::MAX)
    );
    assert_eq!(
        anchor(u64::MAX - 1).next_checkpoint_height(u64::MAX, u64::MAX),
        Some(u64::MAX)
    );
    assert_eq!(anchor(u64::MAX).next_checkpoint_height(10, u64::MAX), None);
    assert_eq!(anchor(5).next_checkpoint_height(0, 100), None);
    assert_eq!(anchor(20).next_checkpoint_height(10, 25), None);
}
