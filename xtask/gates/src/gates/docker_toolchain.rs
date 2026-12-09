//! The Docker image must build with the pinned compiler.
//!
//! Ported from `scripts/check-docker-toolchain-matches-pin.sh`. Six claims
//! are checked, one per canary:
//!   1. the `FROM rust:<tag>` version equals the `rust-toolchain.toml` channel;
//!   2. the FROM line carries a `@sha256:...` digest (a floating tag is not a pin);
//!   3. every workflow `toolchain:` agrees with the pin;
//!   4. the Dockerfile copies `rust-toolchain.toml` into the build context;
//!   5. the builder stage runs `rustc --version` to prove the pin in-image;
//!   6. the files exist at all (no vacuous pass);
//!   7. a nested workspace's own `rust-toolchain.toml` (`budzero/`) pins the
//!      same channel as the root file, so the root stays the single source.

use std::path::Path;

/// Nested workspaces that carry their own toolchain file for standalone builds.
const NESTED_TOOLCHAIN_FILES: &[&str] = &["budzero/rust-toolchain.toml"];

/// `channel = "1.97.1"` -> `1.97.1`.
fn pinned_channel(root: &Path) -> Result<String, String> {
    channel_of(&root.join("rust-toolchain.toml"))
}

/// The `channel` of one toolchain file.
fn channel_of(f: &Path) -> Result<String, String> {
    if !f.is_file() {
        return Err(format!("no rust-toolchain.toml at {}", f.display()));
    }
    let text = std::fs::read_to_string(f).map_err(|e| e.to_string())?;
    text.lines()
        .find_map(|l| {
            let t = l.trim_start();
            let rest = t.strip_prefix("channel")?;
            let rest = rest.trim_start().strip_prefix('=')?.trim_start();
            let v = rest.trim().trim_matches('"');
            if v.is_empty() {
                None
            } else {
                Some(v.to_string())
            }
        })
        .ok_or_else(|| format!("could not parse channel from {}", f.display()))
}

/// `FROM rust:1.97.1-bookworm@sha256:...` -> `1.97.1`.
fn dockerfile_tag_version(root: &Path) -> Result<String, String> {
    let f = root.join("ops/Dockerfile");
    if !f.is_file() {
        return Err(format!("no Dockerfile at {}", f.display()));
    }
    let text = std::fs::read_to_string(&f).map_err(|e| e.to_string())?;
    text.lines()
        .find_map(|l| {
            let t = l.trim_start();
            let rest = t.strip_prefix("FROM")?.trim_start();
            let rest = rest.strip_prefix("rust:")?;
            let ver: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if ver.is_empty() {
                None
            } else {
                Some(ver)
            }
        })
        .ok_or_else(|| "could not parse a rust:VERSION tag from the Dockerfile FROM line - gate would be vacuous".to_string())
}

/// Does the workflow carry the divergence marker as a comment line that is
/// followed by a written reason?
///
/// The marker in a `run:` body or a string does not count, and a bare marker
/// with no reason line after it does not either.
fn has_divergence_marker(text: &str) -> bool {
    let lines: Vec<&str> = text.lines().collect();
    lines.iter().enumerate().any(|(i, l)| {
        let t = l.trim_start();
        if !(t.starts_with('#') && t.contains("DELIBERATE-TOOLCHAIN-DIVERGENCE")) {
            return false;
        }
        // The next non-blank comment line must say why, in at least a sentence.
        lines[i + 1..]
            .iter()
            .map(|n| n.trim())
            .find(|n| !n.is_empty() && *n != "#")
            .is_some_and(|n| n.starts_with('#') && n.trim_start_matches('#').trim().len() >= 20)
    })
}

fn workflow_versions(root: &Path) -> Result<Vec<String>, String> {
    let d = root.join(".github/workflows");
    if !d.is_dir() {
        return Err(format!("no workflow directory at {}", d.display()));
    }
    let mut out: Vec<String> = Vec::new();
    let rd = std::fs::read_dir(&d).map_err(|e| e.to_string())?;
    for e in rd.filter_map(Result::ok) {
        let p = e.path();
        let ext = p.extension().and_then(|x| x.to_str()).unwrap_or("");
        if ext != "yml" && ext != "yaml" {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        // A job may deliberately want another compiler, but it must do so **with a
        // written justification**. The `DELIBERATE-TOOLCHAIN-DIVERGENCE` marker is
        // looked for; when it is present the versions in that file are not checked against the pin.
        //
        // Today the only legitimate example is `diverse-double-compiling.yml`: the whole
        // point of the job is to build the same source with a second compiler, so
        // matching the pin would make the job pointless (see).
        //
        // The marker does not open a door, it demands a declaration: the divergence is
        // stands with a stated reason and cannot come about by accident.
        if has_divergence_marker(&text) {
            continue;
        }
        for line in text.lines() {
            let t = line.trim_start();
            if let Some(rest) = t.strip_prefix("toolchain:") {
                let v: String = rest
                    .trim()
                    .trim_matches('"')
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '.')
                    .collect();
                if !v.is_empty() && !out.contains(&v) {
                    out.push(v);
                }
                // A floating channel moves under the pin, so it counts as a
                // different toolchain unless the file declares the divergence.
                let word = rest
                    .split('#')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .trim_matches('"')
                    .to_string();
                if matches!(word.as_str(), "stable" | "beta" | "nightly") && !out.contains(&word) {
                    out.push(word);
                }
            }
        }
    }
    Ok(out)
}

/// # Errors
///
/// Returns a finding when any of the six pin claims is violated.
pub fn run(root: &Path) -> Result<String, String> {
    let pinned = pinned_channel(root)?;
    for nested in NESTED_TOOLCHAIN_FILES {
        let path = root.join(nested);
        if path.exists() {
            let channel = channel_of(&path)?;
            if channel != pinned {
                return Err(format!(
                    "{nested} pins {channel} but rust-toolchain.toml pins {pinned}; \
                     the root file is the single source and the nested copy must equal it"
                ));
            }
        }
    }
    let tag = dockerfile_tag_version(root)?;
    if tag != pinned {
        return Err(format!(
            "Dockerfile builds on rust:{tag} but rust-toolchain.toml pins {pinned}.\n  \
             A release binary built by a different compiler is not bit-identical to the one\n  \
             CI produces, which is exactly the claim the determinism workflow makes.\n  \
             Update the FROM line *and* its digest together - the digest overrides the tag,\n  \
             so changing only the tag changes nothing."
        ));
    }
    let df = std::fs::read_to_string(root.join("ops/Dockerfile")).map_err(|e| e.to_string())?;
    let has_digest = df.lines().any(|l| {
        l.trim_start().starts_with("FROM rust:")
            && l.split("@sha256:").nth(1).is_some_and(|h| {
                let hex: String = h.chars().take(64).collect();
                hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit())
            })
    });
    if !has_digest {
        return Err(String::from(
            "the builder FROM line has no @sha256 digest - the base image can move under us",
        ));
    }
    for v in workflow_versions(root)? {
        if v != pinned {
            return Err(format!(
                "workflows request toolchain {v} but rust-toolchain.toml pins {pinned}"
            ));
        }
    }
    if !df
        .lines()
        .any(|l| l.contains("COPY") && l.contains("rust-toolchain.toml"))
    {
        return Err(String::from(
            "the Dockerfile never copies rust-toolchain.toml into the build context,\n  \
             so the pin does not apply inside the image and the base image's own compiler is used",
        ));
    }
    if !df.lines().any(|l| l.contains("rustc --version")) {
        return Err(String::from(
            "the builder stage never checks 'rustc --version' against the pin;\n  \
             a base image that moves would be caught by nothing",
        ));
    }
    Ok(format!(
        "Docker toolchain gate OK: Dockerfile, rust-toolchain.toml and every workflow all pin {pinned}; digest present; pin copied and verified in-image."
    ))
}

/// Build a fixture tree with the given FROM line, COPY line, rustc check and
/// workflow toolchain.
fn build_fixture(
    dir: &Path,
    from: &str,
    copyline: &str,
    rustccheck: &str,
    wf: &str,
) -> Result<(), String> {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir.join(".github/workflows")).map_err(|e| e.to_string())?;
    std::fs::write(
        dir.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.97.1\"\n",
    )
    .map_err(|e| e.to_string())?;
    let mut docker = format!("FROM {from} AS builder\n{copyline}\n");
    if !rustccheck.is_empty() {
        docker.push_str(rustccheck);
        docker.push('\n');
    }
    docker.push_str("RUN cargo build --release --locked\n");
    std::fs::create_dir_all(dir.join("ops")).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("ops/Dockerfile"), docker).map_err(|e| e.to_string())?;
    std::fs::write(
        dir.join(".github/workflows/ci.yml"),
        format!("jobs:\n  a:\n    steps:\n      - uses: dtolnay/rust-toolchain@abc\n        with:\n          toolchain: \"{wf}\"\n"),
    )
    .map_err(|e| e.to_string())
}

/// # Errors
///
/// Returns the first canary that misbehaves. The canaries mirror the shell
/// gate's seven one for one.
pub fn self_test() -> Result<String, String> {
    let tmp = crate::gates::rust_literals::exclusive_scratch_dir("budlum-gates-docker")?;

    let good_from = "rust:1.97.1-bookworm@sha256:0000000000000000000000000000000000000000000000000000000000000000";
    let good_copy = "COPY Cargo.toml rust-toolchain.toml ./";
    let good_check = "RUN rustc --version";

    // Drift: the builder image must disagree with the pin in
    // `rust-toolchain.toml`, which `build_fixture` always writes as 1.97.1.
    //
    // This canary was silently disarmed once. When the toolchain moved to
    // 1.97.1 the image in this fixture was bumped along with every other
    // occurrence, so the fixture came to agree with the pin - there was no
    // drift left to detect, the gate correctly passed, and the canary reported
    // its own fixture as a gate failure. The image here must therefore NOT
    // track the real toolchain: it is deliberately a different version, and
    // bumping it is what breaks the canary.
    let drift = tmp.join("drift");
    build_fixture(&drift, "rust:1.88.0-bookworm@sha256:0000000000000000000000000000000000000000000000000000000000000000", good_copy, good_check, "1.97.1")?;
    if run(&drift).is_ok() {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(String::from(
            "canary: a 1.88.0 build image was accepted against a 1.97.1 pin",
        ));
    }

    let nodigest = tmp.join("nodigest");
    build_fixture(
        &nodigest,
        "rust:1.97.1-bookworm",
        good_copy,
        good_check,
        "1.97.1",
    )?;
    if run(&nodigest).is_ok() {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(String::from("canary: a FROM without a digest was accepted"));
    }

    let wf = tmp.join("wf");
    build_fixture(&wf, good_from, good_copy, good_check, "1.90.0")?;
    if run(&wf).is_ok() {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(String::from(
            "canary: a differing workflow toolchain was accepted",
        ));
    }

    let floating = tmp.join("floating");
    build_fixture(&floating, good_from, good_copy, good_check, "stable")?;
    if run(&floating).is_ok() {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(String::from(
            "canary: a floating stable channel was accepted against the pin",
        ));
    }

    let nocopy = tmp.join("nocopy");
    build_fixture(
        &nocopy,
        good_from,
        "COPY Cargo.toml ./",
        good_check,
        "1.97.1",
    )?;
    if run(&nocopy).is_ok() {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(String::from(
            "canary: a Dockerfile that does not copy rust-toolchain.toml was accepted",
        ));
    }

    let nocheck = tmp.join("nocheck");
    build_fixture(&nocheck, good_from, good_copy, "", "1.97.1")?;
    if run(&nocheck).is_ok() {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(String::from(
            "canary: a builder with no rustc --version was accepted",
        ));
    }

    let empty = tmp.join("empty");
    let _ = std::fs::create_dir_all(empty.join(".github/workflows"));
    std::fs::write(
        empty.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.97.1\"\n",
    )
    .map_err(|e| e.to_string())?;
    if run(&empty).is_ok() {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(String::from(
            "canary: a tree with no Dockerfile was accepted",
        ));
    }

    let nested = tmp.join("nested");
    build_fixture(&nested, good_from, good_copy, good_check, "1.97.1")?;
    std::fs::create_dir_all(nested.join("budzero")).map_err(|e| e.to_string())?;
    std::fs::write(
        nested.join("budzero/rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.88.0\"\n",
    )
    .map_err(|e| e.to_string())?;
    if run(&nested).is_ok() {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(String::from(
            "canary: a nested toolchain file that disagrees with the root was accepted",
        ));
    }

    let good = tmp.join("good");
    build_fixture(&good, good_from, good_copy, good_check, "1.97.1")?;
    if run(&good).is_err() {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(String::from("canary: a consistent tree was refused"));
    }

    let _ = std::fs::remove_dir_all(&tmp);
    Ok(String::from(
        "docker toolchain gate self-test OK: version drift, a missing digest, a divergent workflow, an uncopied pin, a missing in-image check, a missing Dockerfile and a nested toolchain file that disagrees with the root are all rejected; a consistent tree passes.",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_channel_and_tag() {
        let dir = crate::gates::rust_literals::exclusive_scratch_dir("budlum-docker-t").unwrap();
        std::fs::write(
            dir.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.97.1\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("ops")).unwrap();
        std::fs::write(dir.join("ops/Dockerfile"), "FROM rust:1.97.1-bookworm@sha256:0000000000000000000000000000000000000000000000000000000000000000 AS builder\n").unwrap();
        assert_eq!(pinned_channel(&dir).unwrap(), "1.97.1");
        assert_eq!(dockerfile_tag_version(&dir).unwrap(), "1.97.1");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod marker_tests {
    use super::*;

    #[test]
    fn marker_needs_a_comment_line_and_a_reason() {
        let ok = "# DELIBERATE-TOOLCHAIN-DIVERGENCE\n#\n# This job builds with a second compiler on purpose.\n";
        assert!(has_divergence_marker(ok));
        assert!(!has_divergence_marker(
            "# DELIBERATE-TOOLCHAIN-DIVERGENCE\nname: x\n"
        ));
        assert!(!has_divergence_marker(
            "run: echo DELIBERATE-TOOLCHAIN-DIVERGENCE\n# a long enough reason line here\n"
        ));
    }
}
