//! Locks the resolved versions of dependencies that used to carry advisories.
//!
//! Three advisories were carried for weeks as "unreachable" exceptions:
//!
//!   * GHSA-vxx9-2994-q338 - yamux remote panic (CVSS 8.7)
//!   * GHSA-3v94-mw7p-v465 / RUSTSEC-2026-0118 - hickory NSEC3 validation loop
//!   * GHSA-q2qq-hmj6-3wpp - hickory O(n²) message encoding
//!
//! Each exception rested on a fact a routine dependency change could silently
//! flip (the muxer picking the patched backend, DNSSEC not being compiled in,
//! the node never serving DNS). None of that is needed any more: libp2p 0.56
//! pinned the vulnerable versions, and pinning the 0.57.0 tree moves the graph
//! to yamux 0.14.0 and hickory 0.26.1, so vulnerabilities are **fixed** rather
//! than argued away.
//!
//! RUSTSEC-2026-0253 (lru `pop()` use-after-free) went the same way. It was
//! waived while rqrr required a vulnerable lru; rqrr 0.11 selects lru 0.18.4,
//! past the 0.18.2 fix, so the waiver was retired instead of renewed.
//!
//! These tests now guard the fix instead of the excuse. They fail if the graph
//! slides back to a vulnerable version, and they fail if the scanner ignore
//! lists grow the old entries back.

#[cfg(test)]
mod tests {
    /// All three lockfiles. They are separate workspaces that resolve
    /// independently, and Dependabot reports each one separately, three
    /// advisories times three lockfiles is where the nine alerts came from.
    /// Fixing only the root would leave six of them open.
    const LOCKFILES: [(&str, &str); 4] = [
        ("Cargo.lock", include_str!("../../Cargo.lock")),
        (
            "budzero/Cargo.lock",
            include_str!("../../budzero/Cargo.lock"),
        ),
        ("fuzz/Cargo.lock", include_str!("../../fuzz/Cargo.lock")),
        (
            "mobile/garden-ffi/Cargo.lock",
            include_str!("../../mobile/garden-ffi/Cargo.lock"),
        ),
    ];

    const WALLET_CORE_LOCK: (&str, &str) = (
        "crates/wallet-core/Cargo.lock",
        include_str!("../../crates/wallet-core/Cargo.lock"),
    );

    /// Versions of `crate_name` recorded in one lockfile.
    fn locked_versions_in(lock: &str, crate_name: &str) -> Vec<String> {
        let needle = format!("name = \"{crate_name}\"\n");
        lock.match_indices(&needle)
            .filter_map(|(at, _)| {
                let rest = &lock[at + needle.len()..];
                let line = rest.lines().next()?;
                line.strip_prefix("version = \"")
                    .and_then(|v| v.strip_suffix('"'))
                    .map(str::to_owned)
            })
            .collect()
    }

    /// Compare dotted numeric versions without pulling in a semver crate.
    fn version_at_least(have: &str, want: &str) -> bool {
        let parse = |v: &str| -> Vec<u64> {
            v.split(['-', '+'])
                .next()
                .unwrap_or(v)
                .split('.')
                .map(|p| p.parse::<u64>().unwrap_or(0))
                .collect()
        };
        let (a, b) = (parse(have), parse(want));
        for i in 0..a.len().max(b.len()) {
            let (x, y) = (
                a.get(i).copied().unwrap_or(0),
                b.get(i).copied().unwrap_or(0),
            );
            if x != y {
                return x > y;
            }
        }
        true
    }

    /// GHSA-vxx9-2994-q338: a remote peer could panic the node through yamux.
    ///
    /// libp2p-yamux 0.47 linked yamux 0.12.1 *and* 0.13.10 and chose between
    /// them at construction time, so the vulnerable crate was in the graph no
    /// matter what the call site did. libp2p-yamux 0.48 drops the 0.12 path
    /// entirely and moves to 0.14.
    #[test]
    fn yamux_is_patched_and_single_version() {
        for (name, lock) in LOCKFILES {
            let versions = locked_versions_in(lock, "yamux");
            assert!(!versions.is_empty(), "{name}: yamux must be in the graph");
            assert_eq!(
                versions.len(),
                1,
                "{name}: yamux resolves to {versions:?}; libp2p-yamux 0.47 \
                 linked two versions at once and one of them (0.12.x) is \
                 vulnerable to GHSA-vxx9-2994-q338"
            );
            assert!(
                version_at_least(&versions[0], "0.13.10"),
                "{name}: yamux {} is below the patched 0.13.10 \
                 (GHSA-vxx9-2994-q338)",
                versions[0]
            );
        }
    }

    /// GHSA-3v94-mw7p-v465 has no patched 0.25.x release, and
    /// GHSA-q2qq-hmj6-3wpp is fixed in 0.26.1. Both are closed by moving the
    /// whole hickory family to 0.26.1.
    #[test]
    fn hickory_is_patched() {
        for (name, lock) in LOCKFILES {
            for crate_name in ["hickory-proto", "hickory-resolver"] {
                let versions = locked_versions_in(lock, crate_name);
                assert!(
                    !versions.is_empty(),
                    "{name}: {crate_name} must be in the graph \
                     (libp2p `dns` feature)"
                );
                for v in &versions {
                    assert!(
                        version_at_least(v, "0.26.1"),
                        "{name}: {crate_name} {v} is below the patched 0.26.1 \
                         (GHSA-3v94-mw7p-v465 has no 0.25.x fix, \
                         GHSA-q2qq-hmj6-3wpp is fixed in 0.26.1)"
                    );
                }
            }
        }
    }

    /// RUSTSEC-2026-0620 is carried as an exception on the curve25519 AVX-512
    /// backend, and the exception is only honest while the backend stays off.
    ///
    /// The advisory is not fixed by a version this tree can reach: it affects
    /// `curve25519-dalek` 4.1.3 and 5.0.0 - both are in the graph, 4.1.3 through
    /// libp2p's identity tree and 5.0.0 pinned directly - and the crate's own
    /// workaround table says the backend must not be selected. So the gate is
    /// that nothing selects it: no `--cfg curve25519_dalek_backend="avx512"`,
    /// no `unstable_avx512`, and no `-C target-cpu=native` (which is how a
    /// build turns `+avx512ifma,+avx512vl` on without anybody asking).
    ///
    /// `cargo-deny` cannot see this: it reads the lockfile, and the lockfile
    /// names no backend. This reads the build configuration instead.
    #[test]
    fn curve25519_avx512_backend_is_never_selected() {
        let sources: [(&str, &str); 5] = [
            ("Cargo.toml", include_str!("../../Cargo.toml")),
            (
                "budzero/Cargo.toml",
                include_str!("../../budzero/Cargo.toml"),
            ),
            ("fuzz/Cargo.toml", include_str!("../../fuzz/Cargo.toml")),
            (
                "mobile/garden-ffi/Cargo.toml",
                include_str!("../../mobile/garden-ffi/Cargo.toml"),
            ),
            (
                "crates/wallet-core/Cargo.toml",
                include_str!("../../crates/wallet-core/Cargo.toml"),
            ),
        ];
        for (name, text) in sources {
            for forbidden in [
                "curve25519_dalek_backend=\"avx512\"",
                "curve25519_dalek_backend = \"avx512\"",
                "unstable_avx512",
            ] {
                assert!(
                    !text.contains(forbidden),
                    "{name} selects the AVX-512 backend ({forbidden}); RUSTSEC-2026-0620 \
                     is only unreachable while no build selects it - use `simd` instead"
                );
            }
            // `target-cpu=native` is the diffable form of the same decision: on
            // an AVX-512 host it turns the vulnerable code path on by accident.
            if let Some(at) = text.find("target-cpu=native") {
                let line_start = text[..at].rfind('\n').map_or(0, |i| i + 1);
                let line = &text[line_start..text[at..].find('\n').map_or(text.len(), |i| at + i)];
                assert!(
                    line.trim_start().starts_with('#'),
                    "{name} builds with `-C target-cpu=native`; on an AVX-512 host that \
                     selects the backend RUSTSEC-2026-0620 is about"
                );
            }
        }
        // And the two versions the advisory names are the ones actually locked,
        // so this test keeps reading the right advisory if a floor moves.
        for (name, lock) in LOCKFILES
            .into_iter()
            .chain(std::iter::once(WALLET_CORE_LOCK))
        {
            for v in locked_versions_in(lock, "curve25519-dalek") {
                assert!(
                    v.starts_with("4.1.3") || v.starts_with("5.1"),
                    "{name}: curve25519-dalek {v} appeared; RUSTSEC-2026-0620 lists \
                     4.1.3 and 5.0.0 as affected and 5.1.0 as patched, so a new version \
                     means re-reading the advisory before trusting the backend-only \
                     argument for the schnorrkel line"
                );
            }
        }
    }

    /// Every manifest that depends on libp2p must use the published crates.io
    /// `0.57.1+` line (no git pins anywhere) and lock `libp2p-gossipsub >= 0.50.1`
    /// plus `quinn-udp >= 0.5.16`.
    #[test]
    fn every_libp2p_dependency_is_published_and_patched() {
        for (name, manifest) in [
            ("Cargo.toml", include_str!("../../Cargo.toml")),
            (
                "budzero/bud-node/Cargo.toml",
                include_str!("../../budzero/bud-node/Cargo.toml"),
            ),
            ("fuzz/Cargo.toml", include_str!("../../fuzz/Cargo.toml")),
        ] {
            let dep = manifest
                .lines()
                .find(|l| l.trim_start().starts_with("libp2p = "))
                .unwrap_or_else(|| panic!("{name}: no libp2p dependency line"));
            assert!(
                !dep.contains("git =") && !dep.contains("branch =") && !dep.contains("tag ="),
                "{name}: libp2p must come from crates.io rather than a git source, got: {dep}"
            );
            assert!(
                dep.contains("0.57.1"),
                "{name}: libp2p must require at least 0.57.1, got: {dep}"
            );
        }

        for (name, lock) in LOCKFILES {
            let libp2p_versions = locked_versions_in(lock, "libp2p");
            assert!(
                !libp2p_versions.is_empty()
                    && libp2p_versions
                        .iter()
                        .all(|v| version_at_least(v, "0.57.1")),
                "{name}: expected libp2p >= 0.57.1, got {libp2p_versions:?}"
            );
            let quinn_udp_versions = locked_versions_in(lock, "quinn-udp");
            assert!(
                quinn_udp_versions
                    .iter()
                    .all(|v| version_at_least(v, "0.5.16")),
                "{name}: quinn-udp must be >= 0.5.16 (RUSTSEC-2026-0538), got {quinn_udp_versions:?}"
            );
            let gossipsub_versions = locked_versions_in(lock, "libp2p-gossipsub");
            assert!(
                gossipsub_versions
                    .iter()
                    .all(|v| version_at_least(v, "0.50.1")),
                "{name}: libp2p-gossipsub must be >= 0.50.1 (RUSTSEC-2026-0534), got {gossipsub_versions:?}"
            );
        }
    }

    /// The version floors above are `all` checks, and `all` over nothing is
    /// true. So the crates they are about must be in the graphs they are
    /// checked in: a floor on a crate that is not there says nothing, and
    /// would go on saying nothing if the crate came back under another name
    /// or the lockfile parser stopped finding it.
    #[test]
    fn patched_network_crates_are_in_the_graphs_their_floors_are_checked_in() {
        for (name, crate_name) in [
            ("Cargo.lock", "libp2p"),
            ("Cargo.lock", "quinn-udp"),
            ("Cargo.lock", "libp2p-gossipsub"),
            ("budzero/Cargo.lock", "libp2p"),
            ("budzero/Cargo.lock", "quinn-udp"),
            ("fuzz/Cargo.lock", "libp2p"),
            ("fuzz/Cargo.lock", "quinn-udp"),
            ("fuzz/Cargo.lock", "libp2p-gossipsub"),
            ("mobile/garden-ffi/Cargo.lock", "libp2p"),
            ("mobile/garden-ffi/Cargo.lock", "quinn-udp"),
            ("mobile/garden-ffi/Cargo.lock", "libp2p-gossipsub"),
        ] {
            let lock = LOCKFILES
                .iter()
                .find(|(lock_name, _)| *lock_name == name)
                .map_or_else(
                    || panic!("{name} is not one of the lockfiles under test"),
                    |(_, lock)| *lock,
                );
            assert!(
                !locked_versions_in(lock, crate_name).is_empty(),
                "{name}: {crate_name} is not in the graph, so its version floor checks nothing"
            );
        }
        // No lockfile under test builds a git source: the floors read versions,
        // and a version says what was built only for a registry package.
        for (name, lock) in LOCKFILES {
            assert!(
                !lock.contains("source = \"git+"),
                "{name} builds a git source; its version field does not say what was built"
            );
            assert!(
                lock.contains("source = \"registry+"),
                "{name} names no registry source; the lockfile under test is empty"
            );
        }
    }

    /// No `[patch.crates-io]` may remain. It is what broke cargo-semver-checks,
    /// and all dependencies must resolve cleanly from crates.io.
    #[test]
    fn no_patch_table_shadows_dependencies() {
        for (name, manifest) in [
            ("Cargo.toml", include_str!("../../Cargo.toml")),
            (
                "budzero/Cargo.toml",
                include_str!("../../budzero/Cargo.toml"),
            ),
            ("fuzz/Cargo.toml", include_str!("../../fuzz/Cargo.toml")),
            (
                "mobile/garden-ffi/Cargo.toml",
                include_str!("../../mobile/garden-ffi/Cargo.toml"),
            ),
            (
                "crates/wallet-core/Cargo.toml",
                include_str!("../../crates/wallet-core/Cargo.toml"),
            ),
        ] {
            for line in manifest.lines() {
                let code = line.split('#').next().unwrap_or("").trim();
                assert_ne!(
                    code, "[patch.crates-io]",
                    "{name} still carries a patch table"
                );
            }
        }
    }

    /// cargo-deny denies unknown git sources and permits zero git exceptions.
    #[test]
    fn git_source_policy_stays_closed() {
        for (name, deny) in [
            (
                ".quality/deny.toml",
                include_str!("../../.quality/deny.toml"),
            ),
            (
                ".quality/deny-fuzz.toml",
                include_str!("../../.quality/deny-fuzz.toml"),
            ),
            ("budzero/deny.toml", include_str!("../../budzero/deny.toml")),
        ] {
            assert!(
                deny.contains("unknown-git = \"deny\""),
                "{name}: cargo-deny must keep denying unknown git sources"
            );
            assert!(
                deny.contains("allow-git = []"),
                "{name}: allow-git must remain empty (zero git dependencies)"
            );
        }
    }

    /// The patched advisories must not reappear in any scanner's ignore list.
    ///
    /// This is the canary for the whole change: they are patched, so ignoring
    /// them would silence a vulnerability that is already fixed, and would
    /// hide a regression if the graph ever slid back.
    #[test]
    fn patched_advisories_are_not_ignored_anywhere() {
        let configs: [(&str, &str); 6] = [
            (
                ".quality/deny.toml",
                include_str!("../../.quality/deny.toml"),
            ),
            ("osv-scanner.toml", include_str!("../../osv-scanner.toml")),
            // BudZero, fuzz and garden-ffi are separate workspaces with their
            // own lockfiles and their own osv config beside them. BudZero's
            // used to carry the yamux and hickory records, and the fuzz tree
            // had no config at all; both were outside this test, so the drift
            // was invisible until 2026-10-25. garden-ffi had no config either;
            // its config was added 2026-11-30 for the RUSTSEC-2026-0620
            // record it actually carries (the AVX-512 PackageOverride, not an
            // [[IgnoredVulns]] id - those deliberately are not mirrored).
            (
                "budzero/osv-scanner.toml",
                include_str!("../../budzero/osv-scanner.toml"),
            ),
            (
                "fuzz/osv-scanner.toml",
                include_str!("../../fuzz/osv-scanner.toml"),
            ),
            (
                "mobile/garden-ffi/osv-scanner.toml",
                include_str!("../../mobile/garden-ffi/osv-scanner.toml"),
            ),
            (
                ".quality/grype.yaml",
                include_str!("../../.quality/grype.yaml"),
            ),
        ];

        // Only lines that actually suppress an advisory count; the files explain
        // the history in comments and that has to stay allowed.
        for (name, body) in configs {
            for line in body.lines() {
                let code = line.split('#').next().unwrap_or("").trim();
                if code.is_empty() {
                    continue;
                }
                for advisory in [
                    "GHSA-vxx9-2994-q338",
                    "CVE-2026-32314",
                    "GHSA-3v94-mw7p-v465",
                    "GHSA-q2qq-hmj6-3wpp",
                    "RUSTSEC-2026-0118",
                    "RUSTSEC-2026-0119",
                    "RUSTSEC-2026-0253",
                ] {
                    assert!(
                        !code.contains(advisory),
                        "{name} suppresses {advisory}, but it is patched \
                         (yamux 0.14 / hickory 0.26.1 / lru 0.18.2). Remove the \
                         entry - an ignore rule over a fixed finding hides the \
                         regression if the graph slides back.\nline: {code}"
                    );
                }
                // A package override silences every advisory for its name and
                // version, so a row for lru would also hide the next record
                // filed against a release that is already past its fix.
                assert!(
                    code != "name = \"lru\"",
                    "{name} carries a package override for lru, which is past \
                     its fix; it would silence every later advisory too"
                );
            }
        }
    }

    /// RUSTSEC-2026-0253 (lru `pop()` use-after-free) is fixed in lru 0.18.2.
    ///
    /// rqrr 0.11 selects lru 0.18, so the graph is past the fix and the dated
    /// `[[PackageOverrides]]` waiver that used to cover it is gone. That waiver
    /// was enforced here against the wall clock, which turned this suite red on
    /// its expiry date without any change to the code, and a package override
    /// silences every advisory for its name and version, not only this one. The
    /// scanner lapses overrides by itself; this guards the fix, and
    /// `patched_advisories_are_not_ignored_anywhere` keeps the waiver gone.
    #[test]
    fn lru_is_past_the_pop_use_after_free_fix() {
        let mut seen = 0;
        for (name, lock) in LOCKFILES {
            for version in locked_versions_in(lock, "lru") {
                assert!(
                    version_at_least(&version, "0.18.2"),
                    "{name}: lru {version} is below 0.18.2, the first release \
                     without the use-after-free in LruCache::pop \
                     (RUSTSEC-2026-0253)"
                );
                seen += 1;
            }
        }
        assert!(
            seen > 0,
            "lru is in none of the locks any more: delete this test and the \
             lru lines in patched_advisories_are_not_ignored_anywhere"
        );
    }

    /// The version comparison above is the load-bearing part of these locks,
    /// so it gets its own canary.
    #[test]
    fn version_comparison_is_not_lexicographic() {
        assert!(version_at_least("0.13.10", "0.13.9"), "10 > 9 numerically");
        assert!(version_at_least("0.26.1", "0.26.1"), "equal passes");
        assert!(!version_at_least("0.25.2", "0.26.1"));
        assert!(!version_at_least("0.12.1", "0.13.10"));
        assert!(version_at_least("0.14.0", "0.13.10"));
    }

    /// The gossipsub PRUNE-backoff advisories must stay closed.
    ///
    /// Two disclosures, same handler, three months apart:
    ///
    /// * `CVE-2026-33040` / `GHSA-gc42-3jg7-rxr2` - a `PRUNE` carrying a
    ///   near-maximum backoff overflowed on *insertion*. Fixed in 0.49.3.
    /// * `CVE-2026-34219` / `GHSA-xqmp-fxgv-xvq5` - the same value survived
    ///   insertion and overflowed later, in the *heartbeat*, on
    ///   `backoff_time + slack`. Fixed in 0.49.4.
    ///
    /// Either one is a remote unauthenticated panic: any peer that can open a
    /// gossipsub session takes the node down with a single control message and
    /// replays it after every restart. Rust turns the overflow into a panic
    /// rather than memory corruption, so the class is denial of service, but
    /// for a validator, "the process is dead" is the whole impact.
    ///
    /// A version assertion alone is not enough here. `libp2p-gossipsub` comes
    /// from a git revision, not crates.io, so the `0.50.0` in the lockfile is
    /// whatever that tree happened to call itself, it is not evidence that
    /// either patch is in it. This asserts the version *and* names both
    /// advisories so a future pin bump has to be checked against them rather
    /// than trusted for having a larger number.
    #[test]
    fn gossipsub_prune_backoff_advisories_stay_closed() {
        let lock = include_str!("../../Cargo.lock");
        let versions = locked_versions_in(lock, "libp2p-gossipsub");
        assert!(
            !versions.is_empty(),
            "libp2p-gossipsub must be in the graph; gossipsub is how blocks propagate"
        );
        for version in &versions {
            assert!(
                version_at_least(version, "0.49.4"),
                "libp2p-gossipsub {version} predates the PRUNE backoff fixes \
                     (CVE-2026-33040 insertion overflow, fixed 0.49.3; \
                     CVE-2026-34219 heartbeat overflow, fixed 0.49.4). Any peer \
                     can panic this node with one control message."
            );
        }

        // Lockfile check replaces the temporary git pin check: every workspace
        // resolving libp2p-gossipsub must resolve >= 0.50.1 from crates.io,
        // which carries both bounded remote PRUNE backoff and checked heartbeat
        // arithmetic (CVE-2026-33040, CVE-2026-34219, and RUSTSEC-2026-0534).
        for (name, lock) in LOCKFILES {
            for version in locked_versions_in(lock, "libp2p-gossipsub") {
                assert!(
                    version_at_least(&version, "0.50.1"),
                    "{name}: libp2p-gossipsub {version} must be >= 0.50.1 (RUSTSEC-2026-0534)"
                );
            }
        }
    }

    /// Inner signature digests must not become load-bearing while they omit
    /// `chain_id`.
    ///
    /// `AiInferenceResult::calculate_signing_hash` and
    /// `SaleAuthorization::signing_hash` both build a digest a party would
    /// sign, and neither commits to `chain_id`. `AiInferenceRequest::calculate_id`
    /// does not either, so an identical request on testnet and mainnet derives
    /// the same `request_id` and a signature over the AI digest would verify
    /// on both networks.
    ///
    /// Harmless today for one reason: neither digest is verified anywhere.
    /// Both reach consensus inside a `Transaction`, and
    /// `Transaction::signing_hash` does commit to `chain_id` - the envelope
    /// carries the domain separation the payload lacks.
    ///
    /// That is the EIP-155 lesson in miniature: a signature is only bound to
    /// the network its preimage names. This fails if either digest gains a
    /// verification call site, so whoever wires one has to add `chain_id` to
    /// the preimage in the same change.
    #[test]
    fn unverified_signing_digests_stay_unverified_while_they_omit_chain_id() {
        // The transaction envelope really does bind the chain, the property
        // the two payload digests are relying on.
        let tx_src = include_str!("../core/transaction.rs");
        let at = tx_src
            .find("pub fn signing_hash")
            .expect("Transaction::signing_hash must exist");
        let body = &tx_src[at..(at + 1200).min(tx_src.len())];
        assert!(
            body.contains("chain_id"),
            "Transaction::signing_hash stopped committing to chain_id - the \
                 payload digests were relying on the envelope for domain separation"
        );

        // And the payload digests are still not verified against anything.
        for (module, digest, src) in [
            (
                "ai/types.rs",
                "calculate_signing_hash",
                include_str!("../ai/types.rs"),
            ),
            (
                "pollen/data_rights.rs",
                "signing_hash",
                include_str!("../pollen/data_rights.rs"),
            ),
        ] {
            let definition = format!("fn {digest}");
            let calls = src.matches(&format!("{digest}(")).count();
            let definitions = src.matches(&definition).count();
            assert!(
                definitions > 0,
                "{module}: {digest} disappeared; re-read this test"
            );
            // Definition plus its own `#[cfg(test)]` uses only. A production
            // call site would push this past the allowance.
            assert!(
                calls <= definitions + 3,
                "{module}: {digest} now has {calls} references against \
                     {definitions} definitions - if it is being verified, add \
                     chain_id to its preimage first, then drop this assertion"
            );
        }
    }
    /// A waiver is only honest while the thing it waives is still in the graph.
    ///
    /// `osv-scanner.toml` (and the two per-workspace copies beside the other
    /// lockfiles) has to be read as a set: an ignore entry whose advisory can
    /// never fire, because the crate left every lockfile, is dead policy. OSV
    /// reports such an entry as `has unused ignores` and exits non-zero, so the
    /// scan is red for a reason unrelated to a vulnerability. Conversely, a
    /// waiver that disappears while the crate is still locked silently turns
    /// the scan green over a real finding.
    ///
    /// The rule: an `[[IgnoredVulns]]` id must still match at least one package
    /// in at least one lockfile. The advisory-to-crate mapping is the part this
    /// test cannot see (it lives in the advisory database, not in the repo), so
    /// the pairs are spelled out and grow with each waiver; that file is the
    /// second place a waiver has to be edited, which is the point.
    #[test]
    fn waiver_must_name_a_crate_that_is_still_locked() {
        // advisory id -> the crate the entry exists for. Update both the toml
        // and this table when a waiver is added or retired.
        const WAIVERS: [(&str, &str); 6] = [
            ("RUSTSEC-2025-0141", "bincode"),
            ("RUSTSEC-2025-0057", "fxhash"),
            ("RUSTSEC-2024-0384", "instant"),
            ("RUSTSEC-2024-0436", "paste"),
            ("RUSTSEC-2026-0173", "proc-macro-error2"),
            ("RUSTSEC-2026-0374", "basic-toml"),
        ];
        let locks: [(&str, &str); 19] = [
            ("Cargo.lock", include_str!("../../Cargo.lock")),
            (
                "budzero/Cargo.lock",
                include_str!("../../budzero/Cargo.lock"),
            ),
            (
                "crates/ai-inference/Cargo.lock",
                include_str!("../../crates/ai-inference/Cargo.lock"),
            ),
            (
                "crates/bpqs/Cargo.lock",
                include_str!("../../crates/bpqs/Cargo.lock"),
            ),
            (
                "crates/bud-codec/Cargo.lock",
                include_str!("../../crates/bud-codec/Cargo.lock"),
            ),
            (
                "crates/budlum-explorer/Cargo.lock",
                include_str!("../../crates/budlum-explorer/Cargo.lock"),
            ),
            (
                "crates/budlum-types/Cargo.lock",
                include_str!("../../crates/budlum-types/Cargo.lock"),
            ),
            (
                "crates/note-packing/Cargo.lock",
                include_str!("../../crates/note-packing/Cargo.lock"),
            ),
            (
                "crates/uel-abi/Cargo.lock",
                include_str!("../../crates/uel-abi/Cargo.lock"),
            ),
            (
                "crates/wallet-core/Cargo.lock",
                include_str!("../../crates/wallet-core/Cargo.lock"),
            ),
            ("fuzz/Cargo.lock", include_str!("../../fuzz/Cargo.lock")),
            ("kani/Cargo.lock", include_str!("../../kani/Cargo.lock")),
            (
                "mobile/core/Cargo.lock",
                include_str!("../../mobile/core/Cargo.lock"),
            ),
            (
                "mobile/garden-ffi/Cargo.lock",
                include_str!("../../mobile/garden-ffi/Cargo.lock"),
            ),
            (
                "mobile/ffi/Cargo.lock",
                include_str!("../../mobile/ffi/Cargo.lock"),
            ),
            (
                "mobile/tools/log-analyzer/Cargo.lock",
                include_str!("../../mobile/tools/log-analyzer/Cargo.lock"),
            ),
            (
                "xtask/gates/Cargo.lock",
                include_str!("../../xtask/gates/Cargo.lock"),
            ),
            (
                "xtask/release/Cargo.lock",
                include_str!("../../xtask/release/Cargo.lock"),
            ),
            (
                "xtask/tools/Cargo.lock",
                include_str!("../../xtask/tools/Cargo.lock"),
            ),
        ];
        for (advisory, crate_name) in WAIVERS {
            let mut seen_in: Vec<&str> = Vec::new();
            for (lock_name, lock) in locks {
                if !locked_versions_in(lock, crate_name).is_empty() {
                    seen_in.push(lock_name);
                }
            }
            assert!(
                !seen_in.is_empty(),
                "{advisory} is still ignored in osv-scanner.toml but {crate_name} is \
                 in no lockfile: OSV reports the entry as an unused ignore and the \
                 gate is red for a reason that is not a vulnerability. Delete the \
                 waiver (and its row here)."
            );
        }
    }

    /// The other direction of the lock above: every `[[IgnoredVulns]]` id in any
    /// of the four `osv-scanner.toml` files (root, budzero, fuzz, garden-ffi)
    /// must appear in the table of
    /// `waiver_must_name_a_crate_that_is_still_locked`. A waiver added to a toml
    /// but forgotten there would otherwise pass unread while OSV still honours it
    /// at scan time. `[[PackageOverrides]]` rows are deliberately not covered:
    /// those are name+version pinned and OSV lapses them on their own
    /// `effectiveUntil`.
    #[test]
    fn every_ignored_advisory_in_the_three_tomls_has_a_waiver_row() {
        const TOMLS: [(&str, &str); 4] = [
            ("osv-scanner.toml", include_str!("../../osv-scanner.toml")),
            (
                "budzero/osv-scanner.toml",
                include_str!("../../budzero/osv-scanner.toml"),
            ),
            (
                "fuzz/osv-scanner.toml",
                include_str!("../../fuzz/osv-scanner.toml"),
            ),
            (
                "mobile/garden-ffi/osv-scanner.toml",
                include_str!("../../mobile/garden-ffi/osv-scanner.toml"),
            ),
        ];
        const KNOWN: [&str; 6] = [
            "RUSTSEC-2025-0141",
            "RUSTSEC-2025-0057",
            "RUSTSEC-2024-0384",
            "RUSTSEC-2024-0436",
            "RUSTSEC-2026-0173",
            "RUSTSEC-2026-0374",
        ];
        let mut ignored: Vec<String> = Vec::new();
        for (_, toml) in TOMLS {
            for line in toml.lines() {
                let Some(rest) = line.trim().strip_prefix("id = \"RUSTSEC-") else {
                    continue;
                };
                let Some(tail) = rest.strip_suffix('"') else {
                    continue;
                };
                let id = format!("RUSTSEC-{tail}");
                if !ignored.contains(&id) {
                    ignored.push(id);
                }
            }
        }
        assert!(
            !ignored.is_empty(),
            "no IgnoredVulns id parsed from the three tomls"
        );
        for id in &ignored {
            assert!(
                KNOWN.contains(&id.as_str()),
                "{id} is ignored in an osv-scanner.toml but has no row in \
                 waiver_must_name_a_crate_that_is_still_locked: add the crate it \
                 exists for, or delete the waiver"
            );
        }
    }

    #[test]
    fn mobile_garden_ffi_and_wallet_core_lockfiles_are_guarded() {
        assert!(
            LOCKFILES
                .iter()
                .any(|(name, _)| *name == "mobile/garden-ffi/Cargo.lock"),
            "mobile/garden-ffi/Cargo.lock carries libp2p and curve25519-dalek and must stay in LOCKFILES"
        );
        let wallet_dalek = locked_versions_in(WALLET_CORE_LOCK.1, "curve25519-dalek");
        assert!(
            !wallet_dalek.is_empty()
                && wallet_dalek.iter().all(|v| version_at_least(v, "5.1.0")),
            "crates/wallet-core/Cargo.lock must lock curve25519-dalek >= 5.1.0, got {wallet_dalek:?}"
        );
        assert!(
            !WALLET_CORE_LOCK.1.contains("source = \"git+"),
            "crates/wallet-core/Cargo.lock must not carry git dependencies"
        );
    }
}
