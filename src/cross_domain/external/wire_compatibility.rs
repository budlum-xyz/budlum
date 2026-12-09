//! Whether an adapter family verifies a real network's own bytes.
//!
//! Every adapter carries one of two classes. A **network** adapter checks the
//! bytes the external network itself produced, with that network's signature
//! scheme, digest and serialization. A **family model** checks a payload
//! shaped like the family's consensus rule, built from Budlum's own encoding;
//! it cannot verify a byte the real network signed, so its verdict is a model
//! of the family and never the network's finality.
//!
//! The network class is earned, not declared. It requires at least
//! [`MIN_NETWORK_VECTORS`] real mainnet vectors under
//! `tests/vectors/external/<family>/`, with a README naming how each was
//! captured so a reader can reproduce it from an independent source, and the
//! test below holds every network-class family to that. Every other family
//! is a family model, and the external-domain RPC labels it so.
//!
//! WIRING: the external-domain RPC in `src/rpc/server.rs` reads
//! `wire_compatibility(spec).label()` for every registered adapter; the vector
//! constants are read by the network-class test below.

use crate::cross_domain::external::AdapterSpec;

/// The directory holding each network-class family's vectors.
pub const VECTOR_ROOT: &str = "tests/vectors/external";

/// The fewest real mainnet vectors a network-class family carries.
pub const MIN_NETWORK_VECTORS: usize = 3;

/// The two wire-compatibility classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireCompatibility {
    /// Verifies the external network's own bytes; proved by real vectors in
    /// `tests/vectors/external/<family>/`.
    Network {
        /// The vector directory under [`VECTOR_ROOT`].
        family: &'static str,
        /// The suffix every counted vector file name ends with.
        vector_suffix: &'static str,
    },
    /// Verifies a Budlum-shaped model of the family's rule.
    FamilyModel,
}

impl WireCompatibility {
    /// The label documents and the RPC show.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Network { .. } => "network",
            Self::FamilyModel => "family model",
        }
    }
}

/// The class of the adapter `spec` builds. No wildcard arm: a new family
/// states its class.
#[must_use]
pub const fn wire_compatibility(spec: &AdapterSpec) -> WireCompatibility {
    match spec {
        AdapterSpec::EthereumSync { .. } => WireCompatibility::Network {
            family: "ethereum",
            vector_suffix: "-finality-update.ssz",
        },
        AdapterSpec::TendermintCommit { .. } => WireCompatibility::Network {
            family: "tendermint",
            vector_suffix: "-commit.json",
        },
        AdapterSpec::ZkVm { .. }
        | AdapterSpec::BitcoinSpv { .. }
        | AdapterSpec::BitcoinSpvTimestamped { .. }
        | AdapterSpec::DataAvailability { .. }
        | AdapterSpec::HotStuffQc { .. }
        | AdapterSpec::DagCertificate { .. }
        | AdapterSpec::CasperFfg { .. }
        | AdapterSpec::MysticetiDag { .. }
        | AdapterSpec::BitVmCovenant { .. }
        | AdapterSpec::BabylonEots { .. }
        | AdapterSpec::NipopowSuperblock { .. }
        | AdapterSpec::Ghostdag { .. }
        | AdapterSpec::HoneyBadgerBft { .. }
        | AdapterSpec::SolanaTowerBft { .. }
        | AdapterSpec::PoSpaceVdf { .. }
        | AdapterSpec::AptosJolteonBft { .. }
        | AdapterSpec::NearDoomslugBft { .. }
        | AdapterSpec::ChainKeyNiDkg { .. }
        | AdapterSpec::HeterogeneousMultiProver { .. }
        | AdapterSpec::StarkValidityRollup { .. } => WireCompatibility::FamilyModel,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One spec per `AdapterSpec` variant, every pin left empty.
    fn every_family() -> Vec<AdapterSpec> {
        let network = || String::from("n");
        vec![
            AdapterSpec::EthereumSync {
                network: network(),
                committee: None,
            },
            AdapterSpec::ZkVm {
                network: network(),
                program_hash: None,
                chain_id: None,
            },
            AdapterSpec::BitcoinSpv {
                network: network(),
                anchor: None,
            },
            AdapterSpec::TendermintCommit {
                network: network(),
                chain_id: String::new(),
                validator_set_hash: None,
            },
            AdapterSpec::DataAvailability {
                network: network(),
                committee: None,
            },
            AdapterSpec::HotStuffQc {
                network: network(),
                committee: None,
            },
            AdapterSpec::DagCertificate {
                network: network(),
                committee: None,
            },
            AdapterSpec::CasperFfg {
                network: network(),
                committee: None,
            },
            AdapterSpec::MysticetiDag {
                network: network(),
                committee: None,
            },
            AdapterSpec::BitVmCovenant {
                network: network(),
                anchor: None,
            },
            AdapterSpec::BabylonEots {
                network: network(),
                pinned: None,
            },
            AdapterSpec::NipopowSuperblock {
                network: network(),
                genesis: None,
            },
            AdapterSpec::Ghostdag {
                network: network(),
                anchor: None,
            },
            AdapterSpec::HoneyBadgerBft {
                network: network(),
                committee: None,
            },
            AdapterSpec::SolanaTowerBft {
                network: network(),
                pinned: None,
            },
            AdapterSpec::PoSpaceVdf {
                network: network(),
                pinned: None,
            },
            AdapterSpec::AptosJolteonBft {
                network: network(),
                pinned: None,
            },
            AdapterSpec::NearDoomslugBft {
                network: network(),
                pinned: None,
            },
            AdapterSpec::ChainKeyNiDkg {
                network: network(),
                pinned: None,
            },
            AdapterSpec::HeterogeneousMultiProver {
                network: network(),
                pinned: None,
            },
            AdapterSpec::StarkValidityRollup {
                network: network(),
                pinned: None,
            },
            AdapterSpec::BitcoinSpvTimestamped {
                network: network(),
                anchor: None,
                timestamps: None,
            },
        ]
    }

    #[test]
    fn every_network_class_family_carries_three_real_vectors_and_their_provenance() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(VECTOR_ROOT);
        let mut network_families = 0usize;
        for spec in every_family() {
            let WireCompatibility::Network {
                family,
                vector_suffix,
            } = wire_compatibility(&spec)
            else {
                continue;
            };
            network_families += 1;
            let dir = root.join(family);
            let vectors = std::fs::read_dir(&dir)
                .unwrap_or_else(|e| panic!("{family}: {} is unreadable: {e}", dir.display()))
                .filter_map(Result::ok)
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_str()
                        .is_some_and(|name| name.ends_with(vector_suffix))
                })
                .count();
            assert!(
                vectors >= MIN_NETWORK_VECTORS,
                "{family}: {vectors} real vector(s), the network class needs {MIN_NETWORK_VECTORS}"
            );
            let readme = std::fs::read_to_string(dir.join("README.md"))
                .unwrap_or_else(|e| panic!("{family}: the vectors carry no README: {e}"));
            assert!(
                readme.to_lowercase().contains("captured") || readme.contains("Sources"),
                "{family}: the README must say where the vectors came from"
            );
        }
        assert_eq!(
            network_families, 2,
            "ethereum and tendermint earn the class"
        );
    }

    /// The adapter guide's class table names every family under the class
    /// `wire_compatibility` gives it, so the documented label cannot drift
    /// from the code.
    #[test]
    fn the_adapter_guide_labels_every_family_with_its_class() {
        const GUIDE: &str = include_str!("../../../docs/DOMAIN_ADAPTER_GUIDE.md");
        let row = |label: &str| -> &str {
            GUIDE
                .lines()
                .find(|line| line.starts_with(&format!("| {label} |")))
                .unwrap_or_else(|| panic!("the adapter guide has no `{label}` class row"))
        };
        let network_row = row("network");
        let model_row = row("family model");
        for spec in every_family() {
            let debug = format!("{spec:?}");
            let name = debug
                .split(|c: char| !c.is_ascii_alphanumeric())
                .next()
                .unwrap_or_default();
            let cell = format!("`{name}`");
            let (own, other) = match wire_compatibility(&spec) {
                WireCompatibility::Network { .. } => (network_row, model_row),
                WireCompatibility::FamilyModel => (model_row, network_row),
            };
            assert!(
                own.contains(&cell),
                "{name} is missing from its class row of the adapter guide"
            );
            assert!(
                !other.contains(&cell),
                "{name} is listed under the wrong class in the adapter guide"
            );
        }
    }

    #[test]
    fn a_family_model_is_labelled_so() {
        let spec = AdapterSpec::HotStuffQc {
            network: String::from("n"),
            committee: None,
        };
        assert_eq!(wire_compatibility(&spec).label(), "family model");
        assert_eq!(
            wire_compatibility(&AdapterSpec::EthereumSync {
                network: String::from("n"),
                committee: None,
            })
            .label(),
            "network"
        );
    }
}
