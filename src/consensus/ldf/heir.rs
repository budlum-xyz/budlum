//! The heir and the protocol cutoffs a genesis names.
//!
//! The heir is the external ledger whose anchors order the checkpoints of a
//! silent lane (`BUDLUM.md`, "Finality"). It is never an
//! authority (guardrail 7): its anchors count missed checkpoints, so the
//! leak is witnessed (guardrail 12), and in one-lane mode a canonical anchor
//! is the second healthy leg (guardrail 2). A domain is an heir only when
//! the genesis seeds it as an echo domain, it is an Ethereum ledger (a light
//! client can prove that no earlier anchor exists; Bitcoin cannot) and it is
//! listed in `heir_order`. Mainnet names `[1]` with a ledger on Ethereum
//! (chain id 1), testnet `[1]` with one on Ethereum Sepolia. The id is the wire
//! contract's id of Ethereum; the hub's own `PoW` echo domain sits under the
//! same number and says nothing about the heir. The heir's state roots come
//! from the light client that starts at the genesis's [`HeirCheckpoint`]
//! (`super::heir_client`).
//!
//! The protocol cutoffs are the heights at which Ed25519 is deprecated and
//! disabled by `TransitionSource::ProtocolCutoff`: on a public network no
//! later than the first block on 2031-01-01 and 2036-01-01 (UTC). A curve
//! canary that fires earlier wins.
//!
//! Both are genesis data: the genesis declares them per chain, every node
//! that builds the same genesis reads the same values.

use std::collections::BTreeMap;
use std::sync::{OnceLock, PoisonError, RwLock};

use serde::{Deserialize, Serialize};

use super::heir_client::HeirCheckpoint;
use crate::core::chain_config::Network;

/// Ethereum mainnet's chain id: the mainnet heir's ledger.
pub(super) const ETHEREUM_MAINNET_CHAIN_ID: u64 = 1;
/// Ethereum Sepolia's chain id: the testnet heir's ledger.
///
/// exposed for: the ceremony fixtures and `src/tests/heir_succession.rs`.
pub const ETHEREUM_SEPOLIA_CHAIN_ID: u64 = 11_155_111;

/// 2031-01-01T00:00:00Z: Ed25519 is deprecated no later than this.
const ED25519_DEPRECATED_UNIX_SECS: u64 = 1_924_992_000;
/// 2036-01-01T00:00:00Z: Ed25519 is disabled no later than this.
const ED25519_DISABLED_UNIX_SECS: u64 = 2_082_758_400;

/// The heir a genesis names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeirConfig {
    /// The echo domains that may inherit, in order: the first that is live
    /// is the heir.
    pub heir_order: Vec<u32>,
    /// The address of the anchor log contract on the heir's ledger, hex (20
    /// bytes).
    pub ledger_address: String,
    /// The chain id of the heir's ledger (`1` on mainnet).
    pub heir_chain_id: u64,
    /// Where the light client of the heir's beacon chain starts. A public
    /// network names one; without it no heir root is ever read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<HeirCheckpoint>,
}

impl HeirConfig {
    /// The template of `network`: the order and the ledger's chain id, with
    /// the contract address and the light client's committee left for the ceremony.
    #[must_use]
    pub fn template(network: Network) -> Option<Self> {
        let heir_chain_id = match network {
            Network::Mainnet => ETHEREUM_MAINNET_CHAIN_ID,
            Network::Testnet => ETHEREUM_SEPOLIA_CHAIN_ID,
            Network::Devnet => return None,
        };
        Some(Self {
            heir_order: vec![1],
            ledger_address: String::new(),
            heir_chain_id,
            checkpoint: HeirCheckpoint::template(heir_chain_id),
        })
    }

    /// The anchor log contract's address.
    ///
    /// # Errors
    ///
    /// Not 20 bytes of hex, or the zero address.
    pub fn ledger(&self) -> Result<[u8; 20], String> {
        let raw = hex::decode(self.ledger_address.trim().trim_start_matches("0x"))
            .map_err(|_| "the heir ledger address is not hex".to_string())?;
        let address: [u8; 20] = raw
            .try_into()
            .map_err(|_| "the heir ledger address is not 20 bytes".to_string())?;
        if address == [0; 20] {
            return Err("the heir ledger address is the zero address".into());
        }
        Ok(address)
    }

    /// Whether the heir can stand on `network`.
    ///
    /// # Errors
    ///
    /// An empty or repeated order, a domain the genesis does not seed or
    /// that is no Ethereum ledger, a missing contract address, or a ledger
    /// chain id that is not the network's.
    pub fn validate(&self, network: Network) -> Result<(), String> {
        use crate::core::transaction::ExternalChain;
        if self.heir_order.is_empty() {
            return Err("heir_order names no domain".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        for &domain in &self.heir_order {
            if !seen.insert(domain) {
                return Err(format!("heir_order names domain {domain} twice"));
            }
            if !crate::settlement::hub_echo::is_genesis_echo_domain(domain) {
                return Err(format!(
                    "heir domain {domain} is not an echo domain the genesis seeds"
                ));
            }
            if ExternalChain::from_domain_id(domain) != Some(ExternalChain::Ethereum) {
                return Err(format!(
                    "heir domain {domain} cannot prove that no earlier anchor exists"
                ));
            }
        }
        self.ledger()?;
        let chain_ok = match network {
            Network::Mainnet => self.heir_chain_id == ETHEREUM_MAINNET_CHAIN_ID,
            Network::Testnet => {
                self.heir_chain_id != 0 && self.heir_chain_id != ETHEREUM_MAINNET_CHAIN_ID
            }
            Network::Devnet => self.heir_chain_id != 0,
        };
        if !chain_ok {
            return Err(format!(
                "heir chain id {} is not a {network} heir ledger",
                self.heir_chain_id
            ));
        }
        match &self.checkpoint {
            Some(checkpoint) => checkpoint.pin().map(|_| ()),
            None if network == Network::Devnet => Ok(()),
            None => Err("the heir names no light client checkpoint".into()),
        }
    }
}

/// The heights at which Ed25519 steps down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolCutoffs {
    /// The first block at which Ed25519 is `Deprecated`.
    pub ed25519_deprecated_height: u64,
    /// The first block at which Ed25519 is `Disabled`.
    pub ed25519_disabled_height: u64,
}

impl ProtocolCutoffs {
    /// The last heights allowed for a chain that starts at
    /// `genesis_ms` with `slot_secs` slots: the block at each date.
    #[must_use]
    pub fn latest(genesis_ms: u128, slot_secs: u64) -> Self {
        let height_at = |unix_secs: u64| {
            let since = u128::from(unix_secs)
                .saturating_mul(1_000)
                .saturating_sub(genesis_ms);
            let slot_ms = u128::from(slot_secs.max(1)).saturating_mul(1_000);
            u64::try_from(since / slot_ms).unwrap_or(u64::MAX).max(1)
        };
        Self {
            ed25519_deprecated_height: height_at(ED25519_DEPRECATED_UNIX_SECS),
            ed25519_disabled_height: height_at(ED25519_DISABLED_UNIX_SECS)
                .max(height_at(ED25519_DEPRECATED_UNIX_SECS).saturating_add(1)),
        }
    }

    /// Whether the cutoffs stand for a chain that starts at `genesis_ms`
    /// with `slot_secs` slots.
    ///
    /// # Errors
    ///
    /// A cutoff at the genesis, a disable that does not follow the
    /// deprecation, or a cutoff later than the last date allowed.
    pub fn validate(&self, genesis_ms: u128, slot_secs: u64) -> Result<(), String> {
        if self.ed25519_deprecated_height == 0 {
            return Err("Ed25519 cannot be deprecated at the genesis".into());
        }
        if self.ed25519_disabled_height <= self.ed25519_deprecated_height {
            return Err(format!(
                "the Ed25519 disable height {} does not follow the deprecation height {}",
                self.ed25519_disabled_height, self.ed25519_deprecated_height
            ));
        }
        let latest = Self::latest(genesis_ms, slot_secs);
        if self.ed25519_deprecated_height > latest.ed25519_deprecated_height
            || self.ed25519_disabled_height > latest.ed25519_disabled_height
        {
            return Err(format!(
                "the Ed25519 cutoffs ({}, {}) are later than 2031-01-01 and 2036-01-01 (heights {} and {})",
                self.ed25519_deprecated_height,
                self.ed25519_disabled_height,
                latest.ed25519_deprecated_height,
                latest.ed25519_disabled_height
            ));
        }
        Ok(())
    }

    /// Step Ed25519 down in `registry` once `height` reaches a cutoff. A
    /// step already taken, by this rule or by a canary, is left as it is.
    pub fn apply(&self, registry: &mut crate::crypto::scheme::SchemeStatusRegistry, height: u64) {
        use crate::crypto::scheme::{SchemeId, SchemeStatus, TransitionSource};
        let step = |registry: &mut crate::crypto::scheme::SchemeStatusRegistry,
                    to: SchemeStatus| {
            let _ =
                registry.transition_scheme(SchemeId::ED25519, to, TransitionSource::ProtocolCutoff);
        };
        if height >= self.ed25519_deprecated_height
            && registry.scheme_status(SchemeId::ED25519) == Some(SchemeStatus::Active)
        {
            step(registry, SchemeStatus::Deprecated);
        }
        if height >= self.ed25519_disabled_height
            && registry.scheme_status(SchemeId::ED25519) == Some(SchemeStatus::Deprecated)
        {
            step(registry, SchemeStatus::Disabled);
        }
    }
}

#[derive(Default)]
struct Declared {
    heir: BTreeMap<u64, HeirConfig>,
    cutoffs: BTreeMap<u64, ProtocolCutoffs>,
}

fn declared() -> &'static RwLock<Declared> {
    static DECLARED: OnceLock<RwLock<Declared>> = OnceLock::new();
    DECLARED.get_or_init(|| RwLock::new(Declared::default()))
}

fn declare_into<T: PartialEq + Clone>(
    map: &mut BTreeMap<u64, T>,
    chain_id: u64,
    value: &T,
    what: &str,
) -> Result<(), String> {
    match map.get(&chain_id) {
        Some(existing) if existing != value => {
            Err(format!("chain {chain_id} already declared another {what}"))
        }
        _ => {
            map.insert(chain_id, value.clone());
            Ok(())
        }
    }
}

/// Declare the heir the genesis of `chain_id` names.
///
/// # Errors
///
/// The chain already declared another heir.
pub fn declare_heir(chain_id: u64, heir: &HeirConfig) -> Result<(), String> {
    let mut sets = declared().write().unwrap_or_else(PoisonError::into_inner);
    declare_into(&mut sets.heir, chain_id, heir, "heir")
}

/// The heir the genesis of `chain_id` declared on this node.
#[must_use]
pub fn heir_for_chain(chain_id: u64) -> Option<HeirConfig> {
    declared()
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .heir
        .get(&chain_id)
        .cloned()
}

/// Declare the cutoffs the genesis of `chain_id` names.
///
/// # Errors
///
/// The chain already declared other cutoffs.
pub fn declare_cutoffs(chain_id: u64, cutoffs: &ProtocolCutoffs) -> Result<(), String> {
    let mut sets = declared().write().unwrap_or_else(PoisonError::into_inner);
    declare_into(
        &mut sets.cutoffs,
        chain_id,
        cutoffs,
        "set of protocol cutoffs",
    )
}

/// The cutoffs the genesis of `chain_id` declared on this node.
#[must_use]
fn cutoffs_for_chain(chain_id: u64) -> Option<ProtocolCutoffs> {
    declared()
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .cutoffs
        .get(&chain_id)
        .copied()
}

/// Apply the declared cutoffs of `chain_id` to `state` at the block at
/// `height`, before its transactions run.
pub fn apply_protocol_cutoffs(
    state: &mut crate::core::account::AccountState,
    chain_id: u64,
    height: u64,
) {
    if let Some(cutoffs) = cutoffs_for_chain(chain_id) {
        cutoffs.apply(&mut state.scheme_registry, height);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::scheme::{SchemeId, SchemeStatus, SchemeStatusRegistry};

    fn checkpoint(network: Network) -> HeirCheckpoint {
        HeirCheckpoint {
            period: 1_300,
            sync_committee_root: format!("0x{}", "cd".repeat(32)),
            ..HeirConfig::template(network)
                .and_then(|heir| heir.checkpoint)
                .unwrap()
        }
    }

    fn heir(network: Network) -> HeirConfig {
        HeirConfig {
            ledger_address: format!("0x{}", "ab".repeat(20)),
            checkpoint: Some(checkpoint(network)),
            ..HeirConfig::template(network).unwrap()
        }
    }

    #[test]
    fn the_template_heir_stands_with_a_ledger_address() {
        for network in [Network::Mainnet, Network::Testnet] {
            assert_eq!(heir(network).validate(network), Ok(()));
            assert!(HeirConfig::template(network)
                .unwrap()
                .validate(network)
                .is_err());
        }
        assert_eq!(heir(Network::Mainnet).heir_order, vec![1]);
        assert!(HeirConfig::template(Network::Devnet).is_none());
    }

    #[test]
    fn an_heir_that_cannot_prove_absence_is_refused() {
        let base = heir(Network::Mainnet);
        let refusals = [
            HeirConfig {
                heir_order: vec![],
                ..base.clone()
            },
            // Bitcoin stays an echo; it cannot inherit.
            HeirConfig {
                heir_order: vec![3],
                ..base.clone()
            },
            // A domain the genesis does not seed.
            HeirConfig {
                heir_order: vec![99],
                ..base.clone()
            },
            HeirConfig {
                heir_order: vec![1, 1],
                ..base.clone()
            },
            HeirConfig {
                ledger_address: "0x".to_string() + &"00".repeat(20),
                ..base.clone()
            },
            HeirConfig {
                ledger_address: "0x1234".into(),
                ..base.clone()
            },
            // No light client, or one that starts from no committee.
            HeirConfig {
                checkpoint: None,
                ..base.clone()
            },
            HeirConfig {
                checkpoint: HeirCheckpoint::template(ETHEREUM_MAINNET_CHAIN_ID),
                ..base.clone()
            },
            // Mainnet's heir is Ethereum mainnet.
            HeirConfig {
                heir_chain_id: ETHEREUM_SEPOLIA_CHAIN_ID,
                ..base.clone()
            },
        ];
        for refused in refusals {
            assert!(refused.validate(Network::Mainnet).is_err(), "{refused:?}");
        }
        // Testnet's heir is never Ethereum mainnet.
        let testnet = HeirConfig {
            heir_chain_id: ETHEREUM_MAINNET_CHAIN_ID,
            ..heir(Network::Testnet)
        };
        assert!(testnet.validate(Network::Testnet).is_err());
    }

    #[test]
    fn cutoffs_follow_the_dates() {
        // Testnet's template genesis, 3 s slots.
        let genesis_ms = 1_735_689_600_000;
        let latest = ProtocolCutoffs::latest(genesis_ms, 3);
        assert_eq!(
            latest.ed25519_deprecated_height,
            (ED25519_DEPRECATED_UNIX_SECS - 1_735_689_600) / 3
        );
        assert_eq!(latest.validate(genesis_ms, 3), Ok(()));
        let earlier = ProtocolCutoffs {
            ed25519_deprecated_height: 10,
            ed25519_disabled_height: 20,
        };
        assert_eq!(earlier.validate(genesis_ms, 3), Ok(()));
        for refused in [
            ProtocolCutoffs {
                ed25519_deprecated_height: 0,
                ..earlier
            },
            ProtocolCutoffs {
                ed25519_disabled_height: 10,
                ..earlier
            },
            ProtocolCutoffs {
                ed25519_deprecated_height: latest.ed25519_deprecated_height + 1,
                ..latest
            },
            ProtocolCutoffs {
                ed25519_disabled_height: latest.ed25519_disabled_height + 1,
                ..latest
            },
        ] {
            assert!(refused.validate(genesis_ms, 3).is_err(), "{refused:?}");
        }
    }

    #[test]
    fn ed25519_steps_down_at_its_cutoffs() {
        let cutoffs = ProtocolCutoffs {
            ed25519_deprecated_height: 10,
            ed25519_disabled_height: 20,
        };
        let mut registry = SchemeStatusRegistry::genesis();
        cutoffs.apply(&mut registry, 9);
        assert_eq!(
            registry.scheme_status(SchemeId::ED25519),
            Some(SchemeStatus::Active)
        );
        cutoffs.apply(&mut registry, 10);
        assert_eq!(
            registry.scheme_status(SchemeId::ED25519),
            Some(SchemeStatus::Deprecated)
        );
        // No new Ed25519 key, and the registered ones go on signing.
        assert!(!registry.scheme_signs(SchemeId::ED25519));
        assert!(registry.scheme_verifies(SchemeId::ED25519));
        cutoffs.apply(&mut registry, 20);
        assert_eq!(
            registry.scheme_status(SchemeId::ED25519),
            Some(SchemeStatus::Disabled)
        );
        // A late replay of an earlier height changes nothing.
        cutoffs.apply(&mut registry, 15);
        assert_eq!(
            registry.scheme_status(SchemeId::ED25519),
            Some(SchemeStatus::Disabled)
        );
        // A chain that starts past both cutoffs takes both steps at once.
        let mut late = SchemeStatusRegistry::genesis();
        cutoffs.apply(&mut late, 25);
        assert!(!late.scheme_verifies(SchemeId::ED25519));
    }

    #[test]
    fn a_chain_declares_one_heir_and_one_set_of_cutoffs() {
        let chain = 7_770_101;
        let h = heir(Network::Testnet);
        assert_eq!(declare_heir(chain, &h), Ok(()));
        assert_eq!(declare_heir(chain, &h), Ok(()));
        assert!(declare_heir(chain, &heir(Network::Mainnet)).is_err());
        assert_eq!(heir_for_chain(chain), Some(h));
        let c = ProtocolCutoffs {
            ed25519_deprecated_height: 10,
            ed25519_disabled_height: 20,
        };
        assert_eq!(declare_cutoffs(chain, &c), Ok(()));
        assert!(declare_cutoffs(
            chain,
            &ProtocolCutoffs {
                ed25519_disabled_height: 30,
                ..c
            }
        )
        .is_err());
        assert_eq!(cutoffs_for_chain(chain), Some(c));
        assert_eq!(cutoffs_for_chain(chain + 1), None);
    }
}
