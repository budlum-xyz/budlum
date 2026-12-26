//! The key tree of a circle: RFC 9420 with the X-Wing key exchange.
//!
//! Every change of the members opens a new epoch, and an epoch gives three
//! keys: the root of its volume keys, the root of its tags and the key of its
//! calls. A device that was taken out has none of the next epoch's.
//!
//! A device draws a signing key of its own for every circle, so two circles
//! of one person share nothing.

use bud_core::sealed_volume::Hash;
use openmls::prelude::tls_codec::{DeserializeBytes, Serialize as _};
use openmls::prelude::{
    BasicCredential, Capabilities, Ciphersuite, CredentialWithKey, GroupId, KeyPackage,
    KeyPackageIn, LeafNodeIndex, LeafNodeParameters, MlsGroup, MlsGroupCreateConfig,
    MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn, ProcessedMessageContent, ProtocolVersion,
    StagedWelcome, PURE_PLAINTEXT_WIRE_FORMAT_POLICY,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::Provider;
use openmls_traits::crypto::OpenMlsCrypto as _;
use openmls_traits::signatures::Signer as _;
use openmls_traits::types::SignatureScheme;
use openmls_traits::OpenMlsProvider;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// The one suite of a circle: `0x004D`.
const SUITE: Ciphersuite = Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519;
/// The most devices a circle has.
pub const MAX_DEVICES: usize = 1_024;

const ARCHIVE: &str = "budlum/circle/archive/v1";
const NAME: &str = "budlum/circle/name/v1";
const CALL: &str = "budlum/circle/call/v1";

/// Why the tree refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TreeError {
    /// The library refused a message, a key package or a state.
    #[error("the key tree refused: {0}")]
    Refused(String),
    /// The circle is full.
    #[error("a circle has at most {MAX_DEVICES} devices")]
    Full,
    /// A device of this number is in the circle, or was invited twice.
    #[error("the circle has a device of this number")]
    Known,
    /// No such device.
    #[error("the circle has no such device")]
    Unknown,
    /// The device cannot take itself out: another one does.
    #[error("another device takes this one out")]
    Itself,
}

fn refused(e: impl core::fmt::Display) -> TreeError {
    TreeError::Refused(e.to_string())
}

/// The keys of one epoch.
pub struct EpochSecrets {
    /// The epoch.
    pub epoch: u64,
    /// The root of its volume keys.
    pub archive: Zeroizing<Hash>,
    /// The root of its tags.
    pub name: Zeroizing<Hash>,
    /// The key of its calls.
    pub call: Zeroizing<Hash>,
}

/// What a device keeps of the tree. It is a secret as a whole.
#[derive(Serialize, Deserialize)]
struct Kept {
    circle: Option<Hash>,
    signer: SignatureKeyPair,
    values: Vec<(Vec<u8>, Vec<u8>)>,
}

fn keep(
    provider: &Provider,
    signer: &SignatureKeyPair,
    circle: Option<Hash>,
) -> Result<Zeroizing<Vec<u8>>, TreeError> {
    #[derive(Serialize)]
    struct Keeping<'a> {
        circle: Option<Hash>,
        signer: &'a SignatureKeyPair,
        values: Vec<(&'a Vec<u8>, &'a Vec<u8>)>,
    }
    let values = provider.storage().values.read().map_err(refused)?;
    let kept = Keeping {
        circle,
        signer,
        values: values.iter().collect(),
    };
    serde_json::to_vec(&kept)
        .map(Zeroizing::new)
        .map_err(refused)
}

fn wake(bytes: &[u8]) -> Result<(Provider, Kept), TreeError> {
    let mut kept: Kept = serde_json::from_slice(bytes).map_err(refused)?;
    let provider = Provider::new().map_err(refused)?;
    provider
        .storage()
        .values
        .write()
        .map_err(refused)?
        .extend(core::mem::take(&mut kept.values));
    Ok((provider, kept))
}

fn capabilities() -> Capabilities {
    Capabilities::new(None, Some(&[SUITE]), None, None, None)
}

fn credential(device: u32, signer: &SignatureKeyPair) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new(device.to_be_bytes().to_vec()).into(),
        signature_key: signer.to_public_vec().into(),
    }
}

fn number_of(identity: &[u8]) -> Option<u32> {
    identity.try_into().ok().map(u32::from_be_bytes)
}

/// A device that waits to be let in.
pub struct Joiner {
    provider: Provider,
    signer: SignatureKeyPair,
    /// The number it will have.
    pub device: u32,
    /// What the inviting device needs.
    pub key_package: Vec<u8>,
}

/// What a joiner keeps until it is let in.
#[derive(Serialize, Deserialize)]
struct Waiting {
    device: u32,
    key_package: Vec<u8>,
    tree: Vec<u8>,
}

impl Joiner {
    /// A device with fresh keys.
    ///
    /// # Errors
    ///
    /// [`TreeError::Refused`] when the device gives no randomness.
    pub fn new() -> Result<Self, TreeError> {
        let provider = Provider::new().map_err(refused)?;
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519).map_err(refused)?;
        let device = rand::random::<u32>().max(1);
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(capabilities())
            .build(SUITE, &provider, &signer, credential(device, &signer))
            .map_err(refused)?;
        let key_package = bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(refused)?;
        Ok(Self {
            provider,
            signer,
            device,
            key_package,
        })
    }

    /// What it keeps while it waits: a secret.
    ///
    /// # Errors
    ///
    /// [`TreeError::Refused`].
    pub fn save(&self) -> Result<Zeroizing<Vec<u8>>, TreeError> {
        let waiting = Waiting {
            device: self.device,
            key_package: self.key_package.clone(),
            tree: keep(&self.provider, &self.signer, None)?.to_vec(),
        };
        serde_json::to_vec(&waiting)
            .map(Zeroizing::new)
            .map_err(refused)
    }

    /// The joiner [`Self::save`] kept.
    ///
    /// # Errors
    ///
    /// [`TreeError::Refused`] for other bytes.
    pub fn load(bytes: &[u8]) -> Result<Self, TreeError> {
        let waiting: Waiting = serde_json::from_slice(bytes).map_err(refused)?;
        let tree = Zeroizing::new(waiting.tree);
        let (provider, kept) = wake(&tree)?;
        Ok(Self {
            provider,
            signer: kept.signer,
            device: waiting.device,
            key_package: waiting.key_package,
        })
    }

    /// Enters the circle the welcome is for.
    ///
    /// # Errors
    ///
    /// [`TreeError::Refused`] for a welcome that is not for this device.
    pub fn enter(self, welcome: &[u8]) -> Result<Tree, TreeError> {
        let (message, _) = MlsMessageIn::tls_deserialize_bytes(welcome).map_err(refused)?;
        let MlsMessageBodyIn::Welcome(welcome) = message.extract() else {
            return Err(refused("not a welcome"));
        };
        // A member that has not renewed its keys since it joined still
        // stands behind a key package whose time is over.
        let group = StagedWelcome::build_from_welcome(&self.provider, &join_config(), welcome)
            .map_err(refused)?
            .skip_lifetime_validation()
            .build()
            .map_err(refused)?
            .into_group(&self.provider)
            .map_err(refused)?;
        if group.ciphersuite() != SUITE {
            return Err(refused("another suite"));
        }
        let circle = Hash::try_from(group.group_id().as_slice())
            .map_err(|_| refused("not the name of a circle"))?;
        Ok(Tree {
            provider: self.provider,
            signer: self.signer,
            group,
            circle,
        })
    }
}

fn join_config() -> MlsGroupJoinConfig {
    // The message goes sealed in a volume, so it is not sealed twice, and a
    // device that stopped half way recognizes its own.
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .use_ratchet_tree_extension(true)
        .max_past_epochs(0)
        .build()
}

/// What a device wants to change.
#[derive(Debug, Clone, Default)]
pub struct Change {
    /// The key packages of devices to let in.
    pub add: Vec<Vec<u8>>,
    /// The devices to take out.
    pub remove: Vec<u32>,
}

/// A change that is not in the circle yet.
pub struct Proposed {
    /// The record of the change, for the volume that closes the epoch.
    pub commit: Vec<u8>,
    /// What lets the new devices in.
    pub welcome: Option<Vec<u8>>,
}

/// What a record of the members did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// A new epoch is open.
    Epoch(u64),
    /// This device was taken out.
    Out,
}

/// A device's side of the tree.
pub struct Tree {
    provider: Provider,
    signer: SignatureKeyPair,
    group: MlsGroup,
    circle: Hash,
}

impl Tree {
    /// A new circle with this device alone, and the device's number.
    ///
    /// # Errors
    ///
    /// [`TreeError::Refused`] when the device gives no randomness.
    pub fn found() -> Result<(Self, u32), TreeError> {
        let provider = Provider::new().map_err(refused)?;
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519).map_err(refused)?;
        let device = rand::random::<u32>().max(1);
        let circle: Hash = rand::random();
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(SUITE)
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .max_past_epochs(0)
            .capabilities(capabilities())
            .build();
        let group = MlsGroup::new_with_group_id(
            &provider,
            &signer,
            &config,
            GroupId::from_slice(&circle),
            credential(device, &signer),
        )
        .map_err(refused)?;
        let tree = Self {
            provider,
            signer,
            group,
            circle,
        };
        Ok((tree, device))
    }

    /// The circle's name. It never leaves the circle.
    #[must_use]
    pub const fn circle(&self) -> &Hash {
        &self.circle
    }

    /// What the device keeps: a secret.
    ///
    /// # Errors
    ///
    /// [`TreeError::Refused`].
    pub fn save(&self) -> Result<Zeroizing<Vec<u8>>, TreeError> {
        keep(&self.provider, &self.signer, Some(self.circle))
    }

    /// The tree [`Self::save`] kept.
    ///
    /// # Errors
    ///
    /// [`TreeError::Refused`] for other bytes.
    pub fn load(bytes: &[u8]) -> Result<Self, TreeError> {
        let (provider, kept) = wake(bytes)?;
        let circle = kept.circle.ok_or_else(|| refused("not a circle"))?;
        let group = MlsGroup::load(provider.storage(), &GroupId::from_slice(&circle))
            .map_err(refused)?
            .ok_or_else(|| refused("the state holds no circle"))?;
        Ok(Self {
            provider,
            signer: kept.signer,
            group,
            circle,
        })
    }

    /// The epoch it is in.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.group.epoch().as_u64()
    }

    /// Whether this device is still in the circle.
    ///
    /// Convenience: `fuzz/fuzz_targets/bud_circle_commit_apply.rs` asks it.
    #[must_use]
    pub fn is_in(&self) -> bool {
        self.group.is_active()
    }

    /// The devices, by number.
    #[must_use]
    pub fn devices(&self) -> Vec<u32> {
        let mut all: Vec<u32> = self.members().map(|(device, _)| device).collect();
        all.sort_unstable();
        all
    }

    fn members(&self) -> impl Iterator<Item = (u32, LeafNodeIndex)> + '_ {
        self.group
            .members()
            .filter_map(|m| Some((number_of(m.credential.serialized_content())?, m.index)))
    }

    /// The public signing key of every device: it is drawn for this circle
    /// alone.
    ///
    /// Convenience: `crates/bud-circle/tests/circle.rs` reads it.
    #[must_use]
    pub fn signing_keys(&self) -> Vec<Vec<u8>> {
        self.group.members().map(|m| m.signature_key).collect()
    }

    /// The signing key of every device, by its number.
    #[must_use]
    pub fn signers(&self) -> std::collections::BTreeMap<u32, Vec<u8>> {
        self.group
            .members()
            .filter_map(|m| {
                Some((
                    number_of(m.credential.serialized_content())?,
                    m.signature_key,
                ))
            })
            .collect()
    }

    /// This device's signature: 64 bytes.
    ///
    /// # Errors
    ///
    /// [`TreeError::Refused`].
    pub fn sign(&self, digest: &Hash) -> Result<Vec<u8>, TreeError> {
        self.signer
            .sign(digest)
            .map_err(|e| TreeError::Refused(format!("{e:?}")))
    }

    /// Whether `key` signed `digest`.
    #[must_use]
    pub fn is_signed(&self, key: &[u8], digest: &Hash, signature: &[u8]) -> bool {
        self.provider
            .crypto()
            .verify_signature(SignatureScheme::ED25519, digest, key, signature)
            .is_ok()
    }

    /// The keys of the epoch it is in.
    ///
    /// # Errors
    ///
    /// [`TreeError::Refused`] after this device was taken out.
    pub fn secrets(&self) -> Result<EpochSecrets, TreeError> {
        let one = |label: &str| -> Result<Zeroizing<Hash>, TreeError> {
            let secret = Zeroizing::new(
                self.group
                    .export_secret(self.provider.crypto(), label, &self.circle, 32)
                    .map_err(refused)?,
            );
            let mut out = Zeroizing::new([0; 32]);
            if secret.len() != out.len() {
                return Err(refused("a key of another length"));
            }
            out.copy_from_slice(&secret);
            Ok(out)
        };
        Ok(EpochSecrets {
            epoch: self.epoch(),
            archive: one(ARCHIVE)?,
            name: one(NAME)?,
            call: one(CALL)?,
        })
    }

    /// Writes the record of a change. It holds once the circle's shelf took
    /// it: then [`Self::settle`], else [`Self::withdraw`]. Every change
    /// renews this device's own key as well.
    ///
    /// # Errors
    ///
    /// [`TreeError`] says why the change cannot be.
    pub fn propose(&mut self, change: &Change) -> Result<Proposed, TreeError> {
        let mut known: Vec<(u32, LeafNodeIndex)> = self.members().collect();
        let own = self.group.own_leaf_index();
        let mut removed = Vec::with_capacity(change.remove.len());
        for device in &change.remove {
            let at = known
                .iter()
                .position(|(d, _)| d == device)
                .ok_or(TreeError::Unknown)?;
            let (_, leaf) = known.swap_remove(at);
            if leaf == own {
                return Err(TreeError::Itself);
            }
            removed.push(leaf);
        }
        let mut added = Vec::with_capacity(change.add.len());
        let mut numbers: Vec<u32> = known.iter().map(|(d, _)| *d).collect();
        for package in &change.add {
            let (package, rest) = KeyPackageIn::tls_deserialize_bytes(package).map_err(refused)?;
            if !rest.is_empty() {
                return Err(refused("bytes after a key package"));
            }
            let package = package
                .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                .map_err(refused)?;
            let device = number_of(package.leaf_node().credential().serialized_content())
                .ok_or_else(|| refused("a device without a number"))?;
            if package.ciphersuite() != SUITE {
                return Err(refused("another suite"));
            }
            if numbers.contains(&device) {
                return Err(TreeError::Known);
            }
            numbers.push(device);
            added.push(package);
        }
        if numbers.len() > MAX_DEVICES {
            return Err(TreeError::Full);
        }
        let bundle = self
            .group
            .commit_builder()
            .consume_proposal_store(false)
            .force_self_update(true)
            .leaf_node_parameters(LeafNodeParameters::default())
            .propose_adds(added)
            .propose_removals(removed)
            .load_psks(self.provider.storage())
            .map_err(refused)?
            .build(
                self.provider.rand(),
                self.provider.crypto(),
                &self.signer,
                |_| true,
            )
            .map_err(refused)?
            .stage_commit(&self.provider)
            .map_err(refused)?;
        let commit = bundle.commit().to_bytes().map_err(refused)?;
        let welcome = bundle
            .to_welcome_msg()
            .map(|m| m.to_bytes().map_err(refused))
            .transpose()?;
        Ok(Proposed { commit, welcome })
    }

    /// The change this device proposed is in the circle.
    ///
    /// # Errors
    ///
    /// [`TreeError::Refused`] when nothing is proposed.
    pub fn settle(&mut self) -> Result<u64, TreeError> {
        self.group
            .merge_pending_commit(&self.provider)
            .map_err(refused)?;
        Ok(self.epoch())
    }

    /// Another change was first: this one is dropped.
    ///
    /// # Errors
    ///
    /// [`TreeError::Refused`].
    pub fn withdraw(&mut self) -> Result<(), TreeError> {
        self.group
            .clear_pending_commit(self.provider.storage())
            .map_err(refused)
    }

    /// Takes in a record another device wrote for the epoch this one is in,
    /// or this device's own when it stopped before it settled.
    ///
    /// # Errors
    ///
    /// [`TreeError::Refused`] for a record of another epoch or circle, or
    /// one no member signed.
    pub fn apply(&mut self, commit: &[u8]) -> Result<Applied, TreeError> {
        let (message, rest) = MlsMessageIn::tls_deserialize_bytes(commit).map_err(refused)?;
        if !rest.is_empty() {
            return Err(refused("bytes after a record"));
        }
        let message = message.try_into_protocol_message().map_err(refused)?;
        let processed = self
            .group
            .process_message(&self.provider, message)
            .map_err(refused)?;
        match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                let out = staged.self_removed();
                let after = self
                    .members()
                    .count()
                    .saturating_add(staged.add_proposals().count())
                    .saturating_sub(staged.remove_proposals().count());
                if after > MAX_DEVICES {
                    return Err(TreeError::Full);
                }
                self.withdraw()?;
                self.group
                    .merge_staged_commit(&self.provider, *staged)
                    .map_err(refused)?;
                Ok(if out {
                    Applied::Out
                } else {
                    Applied::Epoch(self.epoch())
                })
            }
            ProcessedMessageContent::OwnPendingCommit => self.settle().map(Applied::Epoch),
            _ => Err(refused("not a record of the members")),
        }
    }
}
