//! Mainnet validator key / HSM admission policy (Hardening H4).
//!
//! Pure checks - no process exit - so CI can lock the fail-closed surface.
//! Runtime CLI (`NodeConfig::validate_strict_rules`) and `main` map these
//! violations to hard process termination.

/// Known software PKCS#11 tokens, including the PKCS#11 3.2 CI token.
fn is_software_token(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.contains("softhsm") || lower.contains("kryoptic")
}

/// SHA3-256 digests of the PKCS#11 module files a mainnet release sanctions
/// for custody.
///
/// A file-name denylist cannot establish hardware custody. `p11-kit-proxy.so`
/// is a dispatcher that hands the token to whatever module the operator
/// registers, a software token copied to a neutral file name keeps its keys in
/// software, and a bare soname is resolved by the dynamic loader after this
/// check has run. What a release *can* pin is bytes: the module file it built,
/// reviewed and tested against.
///
/// Empty means nothing is sanctioned. Mainnet then refuses to start a validator
/// or an anchor keystore until a release fills this in, which is the
/// fail-closed direction: an unpinned module is an unknown module, not a
/// probably-hardware one.
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
pub const SANCTIONED_MODULE_DIGESTS: &[[u8; 32]] = &[];

/// Whether `digest` is one of the module digests the release sanctions.
///
/// Split from `is_sanctioned_module_path` so the membership rule can be
/// tested without a module file on disk.
#[must_use]
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
pub fn module_digest_is_sanctioned(digest: &[u8; 32], sanctioned: &[[u8; 32]]) -> bool {
    sanctioned.iter().any(|pinned| pinned == digest)
}

/// SHA3-256 of the file `path` resolves to, following symlinks, or `None` when
/// the file cannot be read.
///
/// The digest is taken over the *resolved* file so a symlink, a copy or a
/// renamed module is judged by its bytes and not by its name.
#[must_use]
/// exposed for: the crypto/key registry's public labels and shapes - production readers land with the anchor-ceremony and key-config doors (wiring pending).
pub fn module_digest(path: &str) -> Option<[u8; 32]> {
    use sha3::Digest;
    let resolved = std::fs::canonicalize(path).ok()?;
    let bytes = std::fs::read(resolved).ok()?;
    let hash = sha3::Sha3_256::digest(&bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hash);
    Some(out)
}

/// Whether the PKCS#11 module at `path` is a module the release sanctions.
///
/// This is the custody gate on the mainnet validator and anchor key paths. It
/// answers `false` for anything the release has not pinned, including every
/// module while [`SANCTIONED_MODULE_DIGESTS`] is empty.
#[must_use]
fn is_sanctioned_module_path(path: &str) -> bool {
    module_digest(path)
        .is_some_and(|digest| module_digest_is_sanctioned(&digest, SANCTIONED_MODULE_DIGESTS))
}

/// This type is exposed for the tests in `src/tests/hardening_h4_locks.rs`, `src/tests/protocol_guardrails.rs` and for library users through the re-export in `src/crypto/mod.rs`.
///
/// Why a mainnet validator configuration is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainnetKeyPolicyViolation {
    /// `signer.backend` is not `pkcs11` (includes missing, `local`, `hsm_mock`).
    NonPkcs11Backend,
    /// Explicit mock HSM backend attempted on mainnet.
    HsmMockBackend,
    /// A software HSM (`SoftHSM`) was named on mainnet.
    ///
    /// Distinct from `NonPkcs11Backend` because `SoftHSM` *is* a PKCS#11
    /// provider: it speaks the same interface a hardware token does, and the
    /// CLI canonicalises `softhsm` to `pkcs11` before this check ever runs. So
    /// the string never reaches the policy, and a testnet profile promoted to
    /// mainnet by changing one `network =` line keeps its software keys.
    SoftwareHsmBackend,
    /// Disk-backed `ValidatorKeys` path configured.
    DiskValidatorKeys,
    /// PKCS#11 module path empty.
    MissingPkcs11ModulePath,
    /// The PKCS#11 module is not one the release sanctions.
    ///
    /// Distinct from `SoftwareHsmBackend`: that one is a name match against a
    /// known software token, while this one says the module's bytes are not in
    /// the release's pin table at all - which covers every evasion of the name
    /// test (a dispatcher, a renamed copy, an unpinned vendor build).
    UnsignedPkcs11Module,
    /// PKCS#11 PIN env var name empty.
    MissingPkcs11PinEnv,
    /// Named PIN environment variable missing or empty.
    EmptyPkcs11Pin,
}

impl std::fmt::Display for MainnetKeyPolicyViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NonPkcs11Backend => {
                write!(f, "mainnet validators require signer.backend = 'pkcs11'")
            }
            Self::HsmMockBackend => {
                write!(f, "hsm_mock is forbidden for mainnet validators")
            }
            Self::SoftwareHsmBackend => write!(
                f,
                "software PKCS#11 tokens (softhsm/kryoptic) are forbidden on mainnet; signing keys must be held by hardware"
            ),
            Self::DiskValidatorKeys => write!(
                f,
                "mainnet validators must not load ValidatorKeys from disk"
            ),
            Self::MissingPkcs11ModulePath => {
                write!(f, "mainnet validators require pkcs11 module_path")
            }
            Self::UnsignedPkcs11Module => write!(
                f,
                "mainnet validators require a PKCS#11 module from the release's pinned table; \
                 an unpinned module (a proxy, a renamed copy or an unvouched vendor build) is \
                 refused"
            ),
            Self::MissingPkcs11PinEnv => {
                write!(f, "mainnet validators require pkcs11 token_pin_env")
            }
            Self::EmptyPkcs11Pin => {
                write!(f, "pkcs11 PIN environment variable is missing or empty")
            }
        }
    }
}

/// Inputs for mainnet validator key-path admission (no I/O except optional pin lookup).
#[derive(Debug, Clone)]
pub struct MainnetValidatorKeyConfig<'a> {
    pub signer_backend: Option<&'a str>,
    /// The backend exactly as the operator wrote it, before the CLI's
    /// `canonical_signer_backend` folds `softhsm` into `pkcs11`.
    ///
    /// Without this the policy cannot tell the two apart: by the time it runs,
    /// a `SoftHSM` configuration is indistinguishable from a hardware one. Leave
    /// as `None` when there is no separate raw value to report.
    pub raw_signer_backend: Option<&'a str>,
    pub validator_key_file: Option<&'a str>,
    pub pkcs11_module_path: Option<&'a str>,
    pub pkcs11_token_pin_env: Option<&'a str>,
    /// When `Some`, the env var is looked up; `None` skips live env check (unit tests).
    pub resolve_pin_env: bool,
}

/// Fail-closed admission for **mainnet + role=validator**.
///
/// Callers that are not mainnet validators must not invoke this.
///
/// # Errors
///
/// Returns the first [`MainnetKeyPolicyViolation`] the configuration trips:
/// a software or mock backend, a non-PKCS#11 backend, a disk-backed key file,
/// a missing module path or PIN environment variable, or an empty PIN.
pub fn check_mainnet_validator_key_policy(
    cfg: &MainnetValidatorKeyConfig<'_>,
) -> Result<(), MainnetKeyPolicyViolation> {
    let backend = cfg.signer_backend.unwrap_or("");
    // Check the operator's own spelling first, then the canonical form. The
    // canonicaliser maps `softhsm` onto `pkcs11`, which is right for wiring up
    // a signer and wrong for deciding whether the key is in hardware.
    // When no raw value was recorded - the operator passed `--signer-backend`
    // directly, so nothing canonicalised it - the canonical field still holds
    // their spelling and the loop below checks it either way.
    let raw = cfg.raw_signer_backend.unwrap_or(backend);
    for candidate in [raw, backend] {
        if candidate.eq_ignore_ascii_case("hsm_mock") || candidate.eq_ignore_ascii_case("mock") {
            return Err(MainnetKeyPolicyViolation::HsmMockBackend);
        }
        if is_software_token(candidate) {
            return Err(MainnetKeyPolicyViolation::SoftwareHsmBackend);
        }
    }
    if backend != "pkcs11" {
        return Err(MainnetKeyPolicyViolation::NonPkcs11Backend);
    }
    if cfg.validator_key_file.is_some_and(|s| !s.is_empty()) {
        return Err(MainnetKeyPolicyViolation::DiskValidatorKeys);
    }
    let module = cfg.pkcs11_module_path.unwrap_or("");
    if module.is_empty() {
        return Err(MainnetKeyPolicyViolation::MissingPkcs11ModulePath);
    }
    // The module's configured and resolved names must both reject software
    // tokens: a neutral symlink must not hide libsofthsm or libkryoptic.
    // The loader handles a nonexistent path itself.
    let resolved = std::fs::canonicalize(module).ok();
    if is_software_token(module)
        || resolved
            .as_deref()
            .and_then(std::path::Path::to_str)
            .is_some_and(is_software_token)
    {
        return Err(MainnetKeyPolicyViolation::SoftwareHsmBackend);
    }
    let pin_env = cfg.pkcs11_token_pin_env.unwrap_or("");
    if pin_env.is_empty() {
        return Err(MainnetKeyPolicyViolation::MissingPkcs11PinEnv);
    }
    if cfg.resolve_pin_env {
        match std::env::var(pin_env) {
            Ok(pin) if !pin.is_empty() => {}
            _ => return Err(MainnetKeyPolicyViolation::EmptyPkcs11Pin),
        }
    }
    // Bytes, not names: the release pins the module it tested. A denylist can
    // only name the software tokens somebody thought of.
    if !is_sanctioned_module_path(module) {
        return Err(MainnetKeyPolicyViolation::UnsignedPkcs11Module);
    }
    Ok(())
}

/// The role a key plays on a mainnet genesis, for [`check_mainnet_scheme`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainnetKeyRole {
    /// Lane A primary key: BUDL-2 L5 W8.
    LaneAPrimary,
    /// Lane A spare key: LMS W8 (the other hash family).
    LaneASpare,
    /// Lane B primary key: LMS W8.
    LaneBPrimary,
    /// Lane B spare key: BUDL-2 L5 W8.
    LaneBSpare,
    /// A device key of an account policy.
    Device,
    /// The root key of an account policy, a release or a service key.
    Root,
}

/// Why a scheme is refused for a role on mainnet.
///
/// exposed for: the error of the mainnet scheme check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MainnetSchemeViolation {
    /// The 16-leaf test row, or another row no network genesis carries.
    TestRow(crate::crypto::scheme::SchemeId),
    /// The scheme does not fill this role.
    WrongRole(crate::crypto::scheme::SchemeId, MainnetKeyRole),
    /// The registry does not let a new key register under the scheme.
    NotActive(crate::crypto::scheme::SchemeId),
}

impl std::fmt::Display for MainnetSchemeViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TestRow(id) => {
                write!(f, "scheme 0x{:04x} is a test row; mainnet refuses it", id.0)
            }
            Self::WrongRole(id, role) => {
                write!(f, "scheme 0x{:04x} does not fill the {role:?} role", id.0)
            }
            Self::NotActive(id) => write!(f, "scheme 0x{:04x} is not active", id.0),
        }
    }
}

impl std::error::Error for MainnetSchemeViolation {}

/// Whether a mainnet genesis may register a key of scheme `id` in `role`.
///
/// The two lanes stand on two hash families: lane A's primary is BUDL-2 and
/// its spare is LMS, lane B the other way round. A device key is a BUDL-2
/// device row (or the LMS device spare once the canary opened it). The test
/// row never reaches mainnet, and a reserved or retired row never registers.
///
/// # Errors
///
/// The first [`MainnetSchemeViolation`].
pub fn check_mainnet_scheme(
    registry: &crate::crypto::scheme::SchemeStatusRegistry,
    role: MainnetKeyRole,
    id: crate::crypto::scheme::SchemeId,
) -> Result<(), MainnetSchemeViolation> {
    use crate::crypto::scheme::SchemeId;
    if id == SchemeId::BUDL2_TEST {
        return Err(MainnetSchemeViolation::TestRow(id));
    }
    let fits = match role {
        MainnetKeyRole::LaneAPrimary | MainnetKeyRole::LaneBSpare => {
            matches!(id, SchemeId::BUDL2_L5_W8 | SchemeId::BUDL2_L5)
        }
        MainnetKeyRole::LaneBPrimary | MainnetKeyRole::LaneASpare => {
            matches!(id, SchemeId::LMS_SHA256_W8 | SchemeId::LMS_SHA256)
        }
        MainnetKeyRole::Device => matches!(
            id,
            SchemeId::BUDL2_L3_DEVICE_W8
                | SchemeId::BUDL2_L5_DEVICE_W8
                | SchemeId::BUDL2_L5_DEVICE
                | SchemeId::LMS_SHA256_W8_DEVICE
        ),
        MainnetKeyRole::Root => {
            matches!(id, SchemeId::SLH_DSA_SHAKE_256S | SchemeId::SLH_DSA_LIMITED)
        }
    };
    if !fits {
        return Err(MainnetSchemeViolation::WrongRole(id, role));
    }
    if !registry.scheme_signs(id) {
        return Err(MainnetSchemeViolation::NotActive(id));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> MainnetValidatorKeyConfig<'static> {
        MainnetValidatorKeyConfig {
            signer_backend: Some("pkcs11"),
            raw_signer_backend: Some("pkcs11"),
            validator_key_file: None,
            // A hardware module path. The fixture used to name
            // libsofthsm2.so, which made the "accepts a full pkcs11 config"
            // test assert that a software token is acceptable on mainnet.
            pkcs11_module_path: Some("/opt/nfast/toolkits/pkcs11/libcknfast.so"),
            pkcs11_token_pin_env: Some("BUD_HSM_PIN"),
            resolve_pin_env: false,
        }
    }

    /// The fixture path is a hardware module by name, and a full, otherwise
    /// valid PKCS#11 configuration now stops at the pin table: no release
    /// sanctions it, so nothing is admitted. Before the digest gate this test
    /// asserted `is_ok()` and that assertion was the hole.
    #[test]
    fn refuses_a_module_no_release_pins() {
        assert_eq!(
            check_mainnet_validator_key_policy(&base()),
            Err(MainnetKeyPolicyViolation::UnsignedPkcs11Module)
        );
    }

    #[test]
    fn the_pin_table_is_a_membership_rule_over_digests() {
        let pinned = [[0x11u8; 32], [0x22u8; 32]];
        assert!(module_digest_is_sanctioned(&[0x11u8; 32], &pinned));
        assert!(!module_digest_is_sanctioned(&[0x33u8; 32], &pinned));
        // Nothing pinned means nothing admitted, including on an empty table.
        assert!(!module_digest_is_sanctioned(&[0u8; 32], &[]));
        assert!(!is_sanctioned_module_path("/nonexistent/libpkcs11.so"));
    }

    #[test]
    fn rejects_missing_backend() {
        let mut c = base();
        c.signer_backend = None;
        assert_eq!(
            check_mainnet_validator_key_policy(&c),
            Err(MainnetKeyPolicyViolation::NonPkcs11Backend)
        );
    }

    #[test]
    fn rejects_local_backend() {
        let mut c = base();
        c.signer_backend = Some("local");
        assert_eq!(
            check_mainnet_validator_key_policy(&c),
            Err(MainnetKeyPolicyViolation::NonPkcs11Backend)
        );
    }

    #[test]
    fn rejects_hsm_mock_backend() {
        let mut c = base();
        c.signer_backend = Some("hsm_mock");
        assert_eq!(
            check_mainnet_validator_key_policy(&c),
            Err(MainnetKeyPolicyViolation::HsmMockBackend)
        );
    }

    #[test]
    fn rejects_disk_validator_keys() {
        let mut c = base();
        c.validator_key_file = Some("/var/lib/budlum/validator.keys");
        assert_eq!(
            check_mainnet_validator_key_policy(&c),
            Err(MainnetKeyPolicyViolation::DiskValidatorKeys)
        );
    }

    #[test]
    fn rejects_empty_module_path() {
        let mut c = base();
        c.pkcs11_module_path = Some("");
        assert_eq!(
            check_mainnet_validator_key_policy(&c),
            Err(MainnetKeyPolicyViolation::MissingPkcs11ModulePath)
        );
    }

    #[test]
    fn rejects_empty_pin_env_name() {
        let mut c = base();
        c.pkcs11_token_pin_env = Some("");
        assert_eq!(
            check_mainnet_validator_key_policy(&c),
            Err(MainnetKeyPolicyViolation::MissingPkcs11PinEnv)
        );
    }

    #[test]
    fn rejects_softhsm_in_module_path() {
        let mut c = base();
        c.pkcs11_module_path = Some("/usr/lib/softhsm/libsofthsm2.so");
        assert_eq!(
            check_mainnet_validator_key_policy(&c),
            Err(MainnetKeyPolicyViolation::SoftwareHsmBackend)
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_softhsm_behind_neutral_symlink() {
        // A symlink with a neutral name must not hide a software
        // token, so the resolved path is checked too.
        let dir = std::env::temp_dir().join(format!("bud_softhsm_link_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let real = dir.join("libsofthsm2.so");
        std::fs::write(&real, b"fake").unwrap();
        let link = dir.join("neutral-name.so");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let path_str = link.to_str().unwrap().to_string();
        let cfg = MainnetValidatorKeyConfig {
            signer_backend: Some("pkcs11"),
            raw_signer_backend: Some("pkcs11"),
            validator_key_file: None,
            pkcs11_module_path: Some(path_str.as_str()),
            pkcs11_token_pin_env: Some("BUD_HSM_PIN"),
            resolve_pin_env: false,
        };
        let outcome = check_mainnet_validator_key_policy(&cfg);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(outcome, Err(MainnetKeyPolicyViolation::SoftwareHsmBackend));
    }

    #[test]
    fn rejects_missing_pin_when_resolve_enabled() {
        let mut c = base();
        c.pkcs11_token_pin_env = Some("BUD_HSM_PIN_DOES_NOT_EXIST_XYZ");
        c.resolve_pin_env = true;
        assert_eq!(
            check_mainnet_validator_key_policy(&c),
            Err(MainnetKeyPolicyViolation::EmptyPkcs11Pin)
        );
    }

    #[test]
    fn rejects_softhsm_backend_in_any_case() {
        for spelling in ["softhsm", "SoftHSM", "SOFTHSM"] {
            let mut c = base();
            c.signer_backend = Some("pkcs11");
            c.raw_signer_backend = Some(spelling);
            assert_eq!(
                check_mainnet_validator_key_policy(&c),
                Err(MainnetKeyPolicyViolation::SoftwareHsmBackend),
                "{spelling}"
            );
        }
        let mut c = base();
        c.signer_backend = Some("softhsm");
        c.raw_signer_backend = None;
        assert_eq!(
            check_mainnet_validator_key_policy(&c),
            Err(MainnetKeyPolicyViolation::SoftwareHsmBackend)
        );
    }

    #[test]
    fn rejects_mock_alias_in_any_case() {
        for spelling in ["mock", "Mock", "MOCK"] {
            let mut c = base();
            c.signer_backend = Some(spelling);
            c.raw_signer_backend = None;
            assert_eq!(
                check_mainnet_validator_key_policy(&c),
                Err(MainnetKeyPolicyViolation::HsmMockBackend),
                "{spelling}"
            );
        }
    }

    #[test]
    fn rejects_softhsm_module_path_in_any_case() {
        for module in [
            "/usr/lib/softhsm/libsofthsm2.so",
            "/usr/lib/SoftHSM/LIBSOFTHSM2.SO",
        ] {
            let mut c = base();
            c.pkcs11_module_path = Some(module);
            assert_eq!(
                check_mainnet_validator_key_policy(&c),
                Err(MainnetKeyPolicyViolation::SoftwareHsmBackend),
                "{module}"
            );
        }
    }

    #[test]
    fn refuses_kryoptic_software_token_under_pkcs11() {
        for backend in ["kryoptic", "KRYOPTIC"] {
            let mut c = base();
            c.raw_signer_backend = Some(backend);
            assert_eq!(
                check_mainnet_validator_key_policy(&c),
                Err(MainnetKeyPolicyViolation::SoftwareHsmBackend)
            );
        }
        for module in ["/usr/lib/libkryoptic_pkcs11.so", "/usr/lib/KRYOPTIC.so"] {
            let mut c = base();
            c.pkcs11_module_path = Some(module);
            assert_eq!(
                check_mainnet_validator_key_policy(&c),
                Err(MainnetKeyPolicyViolation::SoftwareHsmBackend)
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn refuses_kryoptic_hidden_behind_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("libkryoptic.so");
        std::fs::write(&real, b"not an actual token").unwrap();
        let link = dir.path().join("neutral.so");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let link = link.to_str().unwrap();
        let mut c = base();
        c.pkcs11_module_path = Some(link);
        assert_eq!(
            check_mainnet_validator_key_policy(&c),
            Err(MainnetKeyPolicyViolation::SoftwareHsmBackend)
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_a_symlink_that_hides_softhsm() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("libsofthsm2.so");
        std::fs::write(&real, b"x").unwrap();
        let link = dir.path().join("libvendor.so");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let link_str = link.to_str().unwrap().to_string();
        let mut c: MainnetValidatorKeyConfig<'_> = base();
        c.pkcs11_module_path = Some(&link_str);
        assert_eq!(
            check_mainnet_validator_key_policy(&c),
            Err(MainnetKeyPolicyViolation::SoftwareHsmBackend)
        );
    }

    #[test]
    fn mainnet_schemes_follow_the_directive_roles() {
        use crate::crypto::scheme::{SchemeId, SchemeStatusRegistry};
        let reg = SchemeStatusRegistry::genesis();
        for (role, id) in [
            (MainnetKeyRole::LaneAPrimary, SchemeId::BUDL2_L5_W8),
            (MainnetKeyRole::LaneBSpare, SchemeId::BUDL2_L5_W8),
            (MainnetKeyRole::LaneBPrimary, SchemeId::LMS_SHA256_W8),
            (MainnetKeyRole::LaneASpare, SchemeId::LMS_SHA256_W8),
            (MainnetKeyRole::Device, SchemeId::BUDL2_L3_DEVICE_W8),
            (MainnetKeyRole::Device, SchemeId::BUDL2_L5_DEVICE_W8),
            (MainnetKeyRole::Root, SchemeId::SLH_DSA_SHAKE_256S),
        ] {
            assert_eq!(check_mainnet_scheme(&reg, role, id), Ok(()), "{role:?}");
        }
        assert_eq!(
            check_mainnet_scheme(&reg, MainnetKeyRole::LaneAPrimary, SchemeId::BUDL2_TEST),
            Err(MainnetSchemeViolation::TestRow(SchemeId::BUDL2_TEST))
        );
        // Lane A never stands on LMS alone, lane B never on BUDL-2 alone.
        assert!(
            check_mainnet_scheme(&reg, MainnetKeyRole::LaneAPrimary, SchemeId::LMS_SHA256_W8)
                .is_err()
        );
        assert!(
            check_mainnet_scheme(&reg, MainnetKeyRole::LaneBPrimary, SchemeId::BUDL2_L5_W8)
                .is_err()
        );
        // Reserved W16 and W4 rows do not register until a decision opens them.
        assert_eq!(
            check_mainnet_scheme(&reg, MainnetKeyRole::LaneAPrimary, SchemeId::BUDL2_L5),
            Err(MainnetSchemeViolation::NotActive(SchemeId::BUDL2_L5))
        );
        assert_eq!(
            check_mainnet_scheme(&reg, MainnetKeyRole::Device, SchemeId::LMS_SHA256_W8_DEVICE),
            Err(MainnetSchemeViolation::NotActive(
                SchemeId::LMS_SHA256_W8_DEVICE
            ))
        );
    }
}
