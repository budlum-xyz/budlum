use crate::core::address::Address;
use crate::core::chunk_map::ChunkMap;
use crate::core::hash::hash_fields_bytes;
use crate::core::money::Bud;
use crate::core::shared::Shared;
use crate::cross_domain::event_tree::{DomainEvent, DomainEventKind};
use crate::cross_domain::message::{
    CrossDomainMessage, CrossDomainMessageParams, MessageId, MessageKind,
};
use crate::cross_domain::nonce::ReplayNonceStore;
use crate::domain::types::{DomainId, Hash32};
use serde::{Deserialize, Serialize};

// Fix (2026-07-18): `AssetId` used to be an alias for `Hash32` (= [u8;32]),
// which serde_json CANNOT serialise as an object key (the R3 anti-pattern; it
// blows up the moment bridge_state reaches the snapshot or RPC path). It is now
// a String-serde struct following the `Address` pattern in
// `src/core/address.rs`, and `AsRef<[u8]>` keeps the existing
// `hash_fields_bytes` calls working.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AssetId(#[serde(with = "asset_id_serde")] pub [u8; 32]);

/// Most assets the bridge registers. Each row is hashed into the bridge root.
const MAX_BRIDGE_ASSETS: usize = 65_536;

/// Most of them one domain registers. A row never leaves, and the operator of
/// one domain chooses the ids, so without a share of its own every other
/// domain could be left without a row.
const MAX_BRIDGE_ASSETS_PER_DOMAIN: usize = 1_024;

/// Most live transfer rows. Settled rows are pruned after their retention
/// window, so this bounds a burst of locks, not the bridge's lifetime.
const MAX_BRIDGE_TRANSFERS: usize = 262_144;

impl AssetId {
    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn from_hex(s: &str) -> Result<Self, String> {
        let s = s.strip_prefix("0x").unwrap_or(s);
        if s == "0" {
            return Ok(Self([0u8; 32]));
        }
        let bytes = hex::decode(s).map_err(|e| e.to_string())?;
        if bytes.len() != 32 {
            return Err(format!(
                "Invalid asset id length: expected 32, got {}",
                bytes.len()
            ));
        }
        let mut id = [0u8; 32];
        id.copy_from_slice(&bytes);
        Ok(Self(id))
    }
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
    #[must_use]
    pub const fn zero() -> Self {
        Self([0u8; 32])
    }
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derive a public-registration id in `domain`'s namespace.
    ///
    /// The first four bytes carry the domain id in little-endian form; the
    /// remaining 28 bytes commit to the domain-local asset name. This keeps
    /// the stored id at 32 bytes while making collisions across domains
    /// impossible by construction.
    ///
    /// Convenience: public bridge asset namespace constructor for external and
    /// CLI callers building domain-namespaced asset ids.
    #[must_use]
    pub fn for_domain(domain: DomainId, local_asset: &[u8]) -> Self {
        let local = hash_fields_bytes(&[
            b"BDLM_BRIDGE_ASSET_LOCAL_V1",
            &domain.to_le_bytes(),
            local_asset,
        ]);
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&domain.to_le_bytes());
        id[4..].copy_from_slice(&local[..28]);
        Self(id)
    }

    /// Whether this id belongs to `domain` under the public-registration
    /// namespace rule.
    #[must_use]
    pub fn is_namespaced_for(&self, domain: DomainId) -> bool {
        self.0[..4] == domain.to_le_bytes()
    }

    /// Domain encoded by a namespaced id. Legacy ids are still readable in
    /// existing state; this accessor does not claim they were registered by
    /// the public door.
    #[must_use]
    pub fn namespace_domain(&self) -> DomainId {
        let mut bytes = [0u8; 4];
        bytes.copy_from_slice(&self.0[..4]);
        DomainId::from_le_bytes(bytes)
    }
}

impl Default for AssetId {
    fn default() -> Self {
        Self::zero()
    }
}

impl std::fmt::Display for AssetId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_hex())
    }
}

impl std::fmt::Debug for AssetId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AssetId({})", self.to_hex())
    }
}

impl From<[u8; 32]> for AssetId {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8]> for AssetId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Hex-string serde helper matching the `Address` encoding for JSON-safe keys.
mod asset_id_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(val: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(val))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        let bytes =
            hex::decode(s.strip_prefix("0x").unwrap_or(&s)).map_err(serde::de::Error::custom)?;
        if bytes.len() != 32 {
            return Err(serde::de::Error::custom(format!(
                "Invalid asset id length: expected 32, got {}",
                bytes.len()
            )));
        }
        let mut id = [0u8; 32];
        id.copy_from_slice(&bytes);
        Ok(id)
    }
}

/// Where the units of a transfer are.
///
/// exposed for `bud_getBridgeTransfer`, whose row carries it as
/// [`BridgeTransfer::status`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum BridgeStatus {
    Active { domain: DomainId },
    Locked { domain: DomainId },
    Minted { domain: DomainId },
    Burned { domain: DomainId },
    Unlocked { domain: DomainId },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BridgeTransfer {
    pub message_id: MessageId,
    pub asset_id: AssetId,
    pub source_domain: DomainId,
    pub target_domain: DomainId,
    pub owner: Address,
    pub recipient: Address,
    /// The locked amount, carried as [`Bud`]: the u64 quantity a balance
    /// can hold, in the type that cannot be reached from a wider value
    /// without a refusal or from a raw integer without a named boundary.
    /// A u128 here left the "fits a balance" invariant entirely to callers
    /// and every settle path had to narrow it back with a cast that nobody
    /// re-audited. The type carries the invariant.
    pub amount: Bud,
    pub status: BridgeStatus,
    pub source_event_hash: Hash32,
    /// (security audit) height at which this lock expires.
    /// `BridgeState::sweep_expired_locks_with_fee` returns
    /// `Locked` transfers to `Active` once `current_height >= expiry_height`,
    /// Preventing permanent `DoS` via a forgotten/abandoned lock.
    #[serde(default)]
    pub expiry_height: u64,
    /// The Ethereum destination the burn declared, folded into the burn
    /// payload. Both burn doors take only the zero address: no contract pays
    /// a burn out on Ethereum, so every burn is released on the hub.
    #[serde(default)]
    pub recipient_eth: Option<[u8; 20]>,
    /// Units actually debited from `recipient` when the transfer burned.
    /// Refunded verbatim if the burn expires unrelayed so a governance change
    /// to relayer fee or minimum fee floor cannot mint or destroy units.
    #[serde(default)]
    pub burned_amount: u64,
    /// Height at which the burn message was delivered - `unlock` paid the
    /// owner - or `None` while it has not been delivered.
    ///
    /// Delivery and the expiry refund pay the same bridged amount to two
    /// different parties: `unlock` credits `owner`, the sweep credits
    /// `recipient`. Only one of them may ever happen, and the row used to
    /// record nothing that told them apart: the sweep decided from `status`
    /// alone, so any delivery path that paid the owner without reaching the
    /// status flip (a new entry point, a relayer error tolerated somewhere)
    /// would leave a `Burned` row behind and the expiry would pay the amount a
    /// second time. The signal is written by the only delivery path there is
    /// and read by the only refund path there is.
    #[serde(default)]
    pub delivered_height: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeError(pub String);

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Bridge error: {}", self.0)
    }
}

impl std::error::Error for BridgeError {}

/// The leaf of one transfer row in [`BridgeState::root`].
fn transfer_leaf(transfer: &BridgeTransfer) -> Hash32 {
    let recipient_eth = match &transfer.recipient_eth {
        Some(destination) => {
            let mut tagged = Vec::with_capacity(21);
            tagged.push(1);
            tagged.extend_from_slice(destination);
            tagged
        }
        None => vec![0u8],
    };
    hash_fields_bytes(&[
        b"BDLM_BRIDGE_TRANSFER_V1",
        &transfer.message_id,
        transfer.asset_id.as_ref(),
        &transfer.source_domain.to_le_bytes(),
        &transfer.target_domain.to_le_bytes(),
        &transfer.owner.0,
        &transfer.recipient.0,
        &transfer.amount.get().to_le_bytes(),
        &status_bytes(&transfer.status),
        &transfer.source_event_hash,
        &transfer.expiry_height.to_le_bytes(),
        &transfer.burned_amount.to_le_bytes(),
        recipient_eth.as_slice(),
        // Delivery is the one fact that decides whether the expiry sweep may
        // refund the row, so it is committed: a node that delivered and a
        // node that did not must not agree on the bridge root while
        // disagreeing about who is owed the money.
        &transfer.delivered_height.unwrap_or(u64::MAX).to_le_bytes(),
        // The position of a retired field no transfer ever wrote. It stays,
        // so the leaf of an unchanged transfer does not move.
        &u64::MAX.to_le_bytes(),
    ])
}

/// Message ids by the hub height something happens to them at.
type HeightQueue = ChunkMap<u64, Shared<Vec<MessageId>>>;

/// Put `message_id` at the end of the ids of `height`.
fn enqueue(queue: &mut HeightQueue, height: u64, message_id: MessageId) {
    queue
        .get_or_insert_with(&height, Shared::default)
        .push(message_id);
}

/// Take the ids of every height up to and with `last` out of `queue`, in
/// order.
fn take_due(queue: &mut HeightQueue, last: u64) -> Vec<(u64, Shared<Vec<MessageId>>)> {
    let heights = queue.keys().copied().take_while(|height| *height <= last);
    let heights: Vec<u64> = heights.collect();
    let due = heights.into_iter().map(|height| {
        let ids = queue.remove(&height).unwrap_or_default();
        (height, ids)
    });
    due.collect()
}

/// One leaf per height of `queue`, under `domain`. What is kept with the ids
/// is the hash of the ids alone; the height joins it here.
fn queue_leaves(queue: &HeightQueue, domain: &[u8]) -> Vec<Hash32> {
    queue.par_map(|height, held| {
        let ids =
            held.root_of(|ids| hash_fields_bytes(&[b"BDLM_BRIDGE_QUEUE_IDS_V1", &ids.concat()]));
        hash_fields_bytes(&[domain, &height.to_le_bytes(), &ids])
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BridgeState {
    /// The home domain of each registered asset, `Active` for as long as the
    /// asset is registered. What is under way stands in `transfers`, one row
    /// per lock, so an asset has as many transfers at once as it has users:
    /// when this row followed the last transfer instead, a lock of one unit
    /// closed the asset to everybody else, for good once it was minted and
    /// never burned.
    asset_locations: ChunkMap<AssetId, BridgeStatus>,
    #[serde(with = "crate::core::map_keys::chunked")]
    transfers: ChunkMap<MessageId, Shared<BridgeTransfer>>,
    /// Expiry queue: `expiry_height` -> `[message_id]`
    /// Fix O(N) sweep `DoS` by indexing by height.
    expiry_queue: ChunkMap<u64, Shared<Vec<MessageId>>>,
    pub replay: Shared<ReplayNonceStore>,
    /// Adaptive escrow ceiling and permissionless contradiction slashing guard.
    #[serde(default)]
    pub economic_guard: super::economic_guard::BridgeEconomicGuard,
    /// Deterministic Consensus Sentry circuit breaker whose audit root commits
    /// into [`Self::root`] whenever watched domains or alerts are present.
    #[serde(default)]
    pub consensus_sentry: super::external::sentry::ConsensusSentry,
    /// Settled queue: the height a transfer reached a terminal status
    /// (`Unlocked`, or `Active` after its lock expired) -> `[message_id]`.
    /// `sweep_expired_locks` drops those rows `SETTLED_RETENTION_BLOCKS`
    /// later. Without it `transfers` only ever grew: every row stayed for
    /// the life of the chain, and with it the per-block cost of `root()`,
    /// which hashes every row into the state root.
    ///
    /// Part of the committed state. `drop_settled_rows` removes a transfer
    /// row, and with it a leaf of [`Self::root`], at a height this queue
    /// decides; two nodes with the same rows and different queues would
    /// therefore compute different bridge roots later, so the queue is
    /// hashed into the root as well and a persisted row without it is not
    /// loaded. The readers that filled it with an empty map on load
    /// (`LegacyBridgeStateV1`, `LegacyBridgeStateV2`) are gone for that
    /// reason: no network has launched, so there is no old row to be loyal
    /// to, and a node that pruned on a different schedule than its peers
    /// would have split from them at the first retention cutoff.
    settled_queue: ChunkMap<u64, Shared<Vec<MessageId>>>,
}

/// Blocks a settled transfer row stays readable after it reached a terminal
/// status, before `sweep_expired_locks` drops it.
///
/// Terminal means nothing can move it again: `unlock` is the last step of the
/// lock/mint/burn/unlock chain, and an expired lock's units are back with
/// their owner. The row is kept for a while so a block explorer or a relayer's
/// audit can still read the receipt of a recent settlement; ten times the
/// replay store's finality depth is long past any reorg the consensus
/// tolerates. Rows in `Locked`, `Minted` or `Burned` are never dropped: they
/// are inventory, not history.
pub(crate) const SETTLED_RETENTION_BLOCKS: u64 =
    10 * crate::cross_domain::nonce::FINALITY_PRUNE_DEPTH;

/// Longest burn expiry a burner may declare, in hub blocks past the hub height
/// the burn lands at.
///
/// The expiry was entirely the burner's to choose: any height above the burn
/// height was accepted, so a caller could pick one no sweep in the chain's
/// lifetime would reach, or one so far ahead that the row outlives every
/// retention rule the bridge has. The window belongs to the protocol - a burn
/// message is a refund claim on the bridge, not a lease the burner sets - and
/// this bounds it. The burn doors measure it, because only they know the hub
/// height: the domain height of the burn counts another chain's blocks.
pub(crate) const MAX_BURN_EXPIRY_BLOCKS: u64 = 100_000;

/// Split an inbound bridge amount into the recipient's share and the relayer's.
///
/// # Why this exists
///
/// The rate was written out three times in `blockchain.rs` as
/// `amount.saturating_mul(1) / 100`, once per mint/unlock path. Three copies of
/// an economic constant drift: change one and the other two keep the old price
/// without saying so.
///
/// # Why there is a floor
///
/// Integer division rounds down, so a pure percentage charges nothing below
/// `100 / rate` units. At the 1% the call sites used, every transfer of 99 base
/// units or less was relayed for free:
///
/// ```text
/// amount  1 -> fee 0
/// amount 50 -> fee 0
/// amount 99 -> fee 0
/// amount 100 -> fee 1
/// ```
///
/// The relayer still pays external gas for each of those messages, so an
/// attacker splitting a large bridge into 99-unit pieces moves value across for
/// nothing and bills the relayers for it. The floor makes every relayed message
/// cost something.
///
/// # Errors
///
/// Returns `Err` when the amount cannot cover `min_fee`. Relaying at a loss and
/// crediting a negative balance are both worse than refusing, and the caller
/// surfaces the refusal instead of silently moving zero.
fn split_bridge_fee_u128(
    amount: u128,
    fee_ppm: u64,
    min_fee: u64,
) -> Result<(u128, u128), BridgeError> {
    let min_fee = u128::from(min_fee);
    if amount <= min_fee {
        return Err(BridgeError(format!(
            "bridge amount {amount} does not cover the minimum relayer fee {min_fee}"
        )));
    }
    let proportional = amount.saturating_mul(u128::from(fee_ppm)) / 1_000_000u128;
    let fee = proportional.max(min_fee);
    // `amount > min_fee` and `fee_ppm < 100%` (enforced by
    // `RegistryParams::validate`) together keep this below `amount`.
    let recipient = amount.saturating_sub(fee);
    Ok((recipient, fee))
}

/// The bridge fee split on money, for every path that moves balances.
///
/// The amount arrives as [`Bud`] and both legs leave as [`Bud`]: the u64
/// quantity a balance can hold, in the type a wider value cannot reach
/// without a refusal. A transfer carrying a u128 amount could only be
/// settled by refusing most of its range at the edges or by narrowing it
/// back where nobody re-checked; the money type carries the invariant, the
/// fee never exceeds the amount, and no bridge path narrows anything with
/// a cast. The symmetric-defence invariant (both mint and unlock paths
/// share identical bounds) holds unconditionally here: there is no
/// ceiling left to check.
///
/// # Errors
///
/// Returns `Err` under the same rule as the u128 core above: when the
/// amount cannot cover `min_fee`.
pub fn split_bridge_fee(
    amount: Bud,
    fee_ppm: u64,
    min_fee: u64,
) -> Result<(Bud, Bud), BridgeError> {
    let (recipient, fee) = split_bridge_fee_u128(u128::from(amount.get()), fee_ppm, min_fee)?;
    // Both legs are bounded by the amount on every accepted input, so
    // these conversions cannot fail; they are written as refusals rather
    // than casts so that stays true by reading the code, not by trusting
    // an invariant stated somewhere else.
    let recipient = Bud::try_from(recipient)
        .map_err(|_| BridgeError("bridge recipient amount exceeds u64".into()))?;
    let fee = Bud::try_from(fee).map_err(|_| BridgeError("bridge fee exceeds u64".into()))?;
    Ok((recipient, fee))
}

/// Refuse a relayed burn whose lock was opened in a different domain.
///
/// A burn message says "the tokens were destroyed on the target chain, release
/// the lock here". Two domains have to agree for that to be true: the domain
/// the lock was opened *from*, and the domain the burn message names as its
/// target. If they differ, the message is talking about a different transfer
/// than the one about to be unlocked.
///
/// # Why this is a function and not two comparisons
///
/// It was two comparisons - one of them missing. Two production paths unlock a
/// bridge transfer: `Blockchain::submit_relay_proof` and the executor's
/// external-result handler. They perform the same six steps (unlock, fetch
/// transfer, split the fee, two overflow refusals, credit), the second was
/// written by copying the first, and its own comment says so. But this check
/// was in the first and not the second, so which check applied depended on
/// which entry point the message arrived through - and an attacker picks the
/// entry point.
///
/// A check that lives in one caller is not a rule, it is a habit. Callers may
/// be added; a rule with one home cannot be forgotten by the next one.
///
/// # Errors
///
/// Returns `Err` when the transfer's source domain is not the burn message's
/// target domain.
pub fn check_burn_matches_lock_domain(
    lock_source_domain: DomainId,
    burn_target_domain: DomainId,
) -> Result<(), BridgeError> {
    if lock_source_domain != burn_target_domain {
        return Err(BridgeError(format!(
            "relayed burn targets domain {burn_target_domain} but the lock was opened from domain {lock_source_domain}"
        )));
    }
    Ok(())
}

impl BridgeState {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// How many transfer rows this state holds, terminal or not.
    #[must_use]
    pub fn transfer_count(&self) -> usize {
        self.transfers.len()
    }

    /// Returns `true` when at least one registered bridge asset is namespaced
    /// to `domain_id`. Used to derive `DomainCapability::UniversalPayment`
    /// directly from live chain state.
    #[must_use]
    pub(crate) fn has_asset_for_domain(&self, domain_id: DomainId) -> bool {
        self.asset_locations
            .keys()
            .any(|asset| asset.is_namespaced_for(domain_id))
    }

    /// Every domain an asset or a transfer of this bridge names: the namespace
    /// of an asset, the domain an asset stands in, and both ends of a
    /// transfer.
    ///
    /// One pass over both tables, so a caller that asks about many domains
    /// pays for the tables once.
    #[must_use]
    pub(crate) fn named_domains(&self) -> std::collections::BTreeSet<DomainId> {
        let mut named = std::collections::BTreeSet::new();
        for (asset, status) in self.asset_locations.iter() {
            let (BridgeStatus::Active { domain }
            | BridgeStatus::Locked { domain }
            | BridgeStatus::Minted { domain }
            | BridgeStatus::Burned { domain }
            | BridgeStatus::Unlocked { domain }) = status;
            named.insert(asset.namespace_domain());
            named.insert(*domain);
        }
        for transfer in self.transfers.values() {
            named.insert(transfer.source_domain);
            named.insert(transfer.target_domain);
        }
        named
    }

    /// Record that `message_id` reached a terminal status at `height`, so
    /// the sweep can drop its row after [`SETTLED_RETENTION_BLOCKS`].
    fn mark_settled(&mut self, message_id: MessageId, height: u64) {
        enqueue(&mut self.settled_queue, height, message_id);
    }

    /// WIRING: called by the door of the same name in
    /// `src/cross_domain/bridge_tx.rs`; public for `fuzz/fuzz_targets/relayer_escrow.rs`.
    pub fn register_asset(
        &mut self,
        asset_id: AssetId,
        domain: DomainId,
    ) -> Result<(), BridgeError> {
        if asset_id.0 == [0u8; 32] {
            return Err(BridgeError("The zero asset id names no asset".into()));
        }
        if self.asset_locations.contains_key(&asset_id) {
            return Err(BridgeError("Asset is already registered".into()));
        }
        if self.asset_locations.len() >= MAX_BRIDGE_ASSETS {
            return Err(BridgeError(format!(
                "The bridge holds its maximum of {MAX_BRIDGE_ASSETS} assets"
            )));
        }
        let home = BridgeStatus::Active { domain };
        let registered = self.asset_locations.values().filter(|h| **h == home);
        if registered.count() >= MAX_BRIDGE_ASSETS_PER_DOMAIN {
            return Err(BridgeError(format!(
                "Domain {domain} holds its maximum of {MAX_BRIDGE_ASSETS_PER_DOMAIN} bridge assets"
            )));
        }
        self.asset_locations.insert(asset_id, home);
        Ok(())
    }

    /// The least amount a new lock must carry: nothing while the table has
    /// plenty of room. A minted row stays until its units come back, so dust
    /// locks would otherwise close the bridge for good.
    pub(crate) fn lock_floor(&self) -> u64 {
        crate::tokenomics::pool_deposit::crowding_floor(self.transfers.len(), MAX_BRIDGE_TRANSFERS)
            .max(self.replay.channel_floor())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = ": lock's arguments ARE the transfer's parameter set (route, indices, parties, amount, expiry) - a struct would mirror them one-for-one"
    )]
    pub fn lock(
        &mut self,
        source_domain: DomainId,
        target_domain: DomainId,
        source_height: u64,
        event_index: u32,
        asset_id: AssetId,
        owner: Address,
        recipient: Address,
        amount: u64,
        expiry_height: u64,
    ) -> Result<(BridgeTransfer, DomainEvent), BridgeError> {
        // Every lock has a real expiry. Zero meant
        // "never expires" - a row that can neither be swept nor outlived,
        // and a relayer could order a later lock first and leave the
        // earlier one waiting on a deadline it does not have. The
        // production path already forced this; the state machine owns it
        // now, so no caller can skip it. The expiry is a hub height and
        // `source_height` counts the source domain's blocks, so the two are
        // never compared: the lock door measures the expiry from the hub's
        // own height.
        if expiry_height == 0 {
            return Err(BridgeError(
                "Bridge lock expiry must be set (zero never expires)".into(),
            ));
        }
        if source_domain == target_domain {
            return Err(BridgeError(
                "A bridge lock moves value between two different domains".into(),
            ));
        }
        if amount == 0 {
            return Err(BridgeError("A bridge lock of zero moves nothing".into()));
        }
        if self.transfers.len() >= MAX_BRIDGE_TRANSFERS {
            return Err(BridgeError(format!(
                "The bridge holds its maximum of {MAX_BRIDGE_TRANSFERS} live transfers"
            )));
        }
        self.require_home_domain(asset_id, source_domain)?;
        let nonce = self.replay.next_nonce(source_domain, target_domain, owner);
        let payload_hash = bridge_payload_hash(asset_id, amount);
        let message = CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain,
            target_domain,
            source_height,
            event_index,
            nonce,
            sender: owner,
            recipient,
            payload_hash,
            kind: MessageKind::BridgeLock,
            expiry_height,
        });
        let event = DomainEvent {
            domain_id: source_domain,
            domain_height: source_height,
            event_index,
            kind: DomainEventKind::BridgeLocked,
            emitter: owner,
            message: Some(message.clone()),
            payload_hash,
        };
        let transfer = BridgeTransfer {
            message_id: message.message_id,
            asset_id,
            source_domain,
            target_domain,
            owner,
            recipient,
            amount: Bud::new(amount),
            status: BridgeStatus::Locked {
                domain: source_domain,
            },
            source_event_hash: event.leaf_hash(),
            expiry_height,
            recipient_eth: None,
            burned_amount: 0,
            delivered_height: None,
        };

        self.transfers
            .insert(transfer.message_id, transfer.clone().into());
        if expiry_height > 0 {
            enqueue(&mut self.expiry_queue, expiry_height, transfer.message_id);
        }
        Ok((transfer, event))
    }

    /// Mint a locked transfer on the target domain after relay verification.
    ///
    /// `current_height` is the Budlum chain height at which this mint is
    /// applied. It is threaded to the replay store so that
    /// [`ReplayNonceStore::mark_processed_at`] records *when* the per-sender
    /// high-water mark was advanced; the height is committed in the replay
    /// root, so a node that mints the same message at a different height
    /// carries a different root. The mark goes in the expiry sweep, once every
    /// message it stands before has expired.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn mint(
        &mut self,
        message: &CrossDomainMessage,
        current_height: u64,
    ) -> Result<(), BridgeError> {
        self.mint_inner(message, current_height, None)
    }

    /// Mint on the target domain while enforcing the source domain's ceiling
    /// directly from the [`crate::consensus::universal_finality::GlobalFinalityCertificate`].
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] when the message is invalid/expired, replayed,
    /// or refused by [`crate::cross_domain::economic_guard::BridgeEconomicGuard`].
    pub fn mint_with_certificate(
        &mut self,
        message: &CrossDomainMessage,
        current_height: u64,
        certificate: &crate::consensus::universal_finality::GlobalFinalityCertificate,
    ) -> Result<(), BridgeError> {
        self.mint_inner(message, current_height, Some(certificate))
    }

    fn mint_inner(
        &mut self,
        message: &CrossDomainMessage,
        current_height: u64,
        certificate: Option<&crate::consensus::universal_finality::GlobalFinalityCertificate>,
    ) -> Result<(), BridgeError> {
        if !message.verify_id() {
            return Err(BridgeError("Invalid cross-domain message id".into()));
        }
        // Half-open live window `[created_height, expiry_height)`: once
        // `current_height >= expiry_height`, the expiry sweep owns the row.
        if message.expiry_height > 0 && current_height >= message.expiry_height {
            return Err(BridgeError(format!(
                "cross-domain message expired (expiry={}, current={})",
                message.expiry_height, current_height
            )));
        }
        let transfer = self
            .transfers
            .get(&message.message_id)
            .ok_or_else(|| BridgeError("Unknown bridge transfer".into()))?;
        if message.target_domain != transfer.target_domain {
            return Err(BridgeError(
                "Mint target domain does not match locked transfer".into(),
            ));
        }
        if message.sender != transfer.owner {
            return Err(BridgeError(
                "Mint sender does not match locked transfer owner".into(),
            ));
        }
        if message.recipient != transfer.recipient {
            return Err(BridgeError(
                "Mint recipient does not match locked transfer recipient".into(),
            ));
        }
        // Verify payload_hash binds to the
        // Stored transfer's asset_id and amount. Without this check, a
        // Relayer could substitute a message with a different payload_hash
        // Claiming a different amount - fund inflation vector.
        let expected_payload = bridge_payload_hash(transfer.asset_id, transfer.amount.get());
        if message.payload_hash != expected_payload {
            // Internal audit reference for this refusal: B2. The id stays
            // here in the comment; the string a client reads says what went
            // wrong, not which internal review found it.
            return Err(BridgeError(format!(
                "payload_hash mismatch - message claims {:?}, transfer binds {:?}",
                message.payload_hash, expected_payload
            )));
        }
        if self.replay.is_processed(
            message.source_domain,
            message.target_domain,
            &message.sender,
            message.nonce,
        ) {
            return Err(BridgeError(
                "Cross-domain message was already processed".into(),
            ));
        }
        if transfer.status
            != (BridgeStatus::Locked {
                domain: message.source_domain,
            })
        {
            return Err(BridgeError(
                "Transfer is not locked on source domain".into(),
            ));
        }
        let mint_flow_atoms = u128::from(transfer.amount.get());
        self.economic_guard
            .ensure_domain_not_frozen(message.target_domain)
            .map_err(|e| BridgeError(e.to_string()))?;
        if let Some(cert) = certificate {
            self.economic_guard
                .check_and_record_flow_with_certificate(
                    message.source_domain,
                    mint_flow_atoms,
                    current_height,
                    cert,
                )
                .map_err(|e| BridgeError(e.to_string()))?;
        } else {
            self.economic_guard
                .check_and_record_flow(message.source_domain, mint_flow_atoms, current_height)
                .map_err(|e| BridgeError(e.to_string()))?;
        }
        self.replay
            .mark_processed_at(
                message.source_domain,
                message.target_domain,
                &message.sender,
                message.nonce,
                current_height,
            )
            .map_err(BridgeError)?;

        let transfer = self
            .transfers
            .get_mut(&message.message_id)
            .ok_or_else(|| BridgeError("Unknown bridge transfer".into()))?;

        transfer.status = BridgeStatus::Minted {
            domain: message.target_domain,
        };
        Ok(())
    }

    #[must_use]
    pub fn get_transfer(&self, message_id: &MessageId) -> Option<&BridgeTransfer> {
        self.transfer(message_id)
    }

    /// Sum of amounts on transfers still in [`BridgeStatus::Locked`].
    ///
    /// Minted, burned and unlocked transfers are inventory that has already
    /// moved; only the locked set is capital currently trapped in the bridge.
    /// Saturates at `u128::MAX` rather than overflowing a scrape.
    #[must_use]
    pub fn locked_amount_total(&self) -> u128 {
        let mut total = 0u128;
        for transfer in self.transfers.values() {
            if matches!(transfer.status, BridgeStatus::Locked { .. }) {
                total = total.saturating_add(u128::from(transfer.amount.get()));
            }
        }
        total
    }

    /// Every unit the bridge holds: what a lock took from its owner until the
    /// mint pays it out, and what a burn took from its holder until the
    /// unlock or the expiry pays it back. They are in no balance and still
    /// belong to someone, so the committed supply counts them. Saturates
    /// upward like the rest of that count.
    #[must_use]
    pub(crate) fn held_units(&self) -> u128 {
        self.transfers.values().fold(0u128, |held, transfer| {
            held.saturating_add(u128::from(match transfer.status {
                BridgeStatus::Locked { .. } => transfer.amount.get(),
                BridgeStatus::Burned { .. } => transfer.burned_amount,
                BridgeStatus::Active { .. }
                | BridgeStatus::Minted { .. }
                | BridgeStatus::Unlocked { .. } => 0,
            }))
        })
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn burn(
        &mut self,
        message_id: MessageId,
        domain: DomainId,
        recipient_eth: [u8; 20],
    ) -> Result<(), BridgeError> {
        self.burn_with_event(message_id, domain, 0, 0, 0, recipient_eth)
            .map(|_| ())
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn burn_with_event(
        &mut self,
        message_id: MessageId,
        domain: DomainId,
        domain_height: u64,
        event_index: u32,
        expiry_height: u64,
        recipient_eth: [u8; 20],
    ) -> Result<DomainEvent, BridgeError> {
        let transfer = self
            .transfers
            .get(&message_id)
            .ok_or_else(|| BridgeError("Unknown bridge transfer".into()))?;
        if transfer.status != (BridgeStatus::Minted { domain }) {
            return Err(BridgeError("Transfer is not minted on burn domain".into()));
        }
        let asset_id = transfer.asset_id;
        let amount = transfer.amount.get();
        let source_domain = transfer.source_domain;
        let owner = transfer.owner;
        let recipient = transfer.recipient;

        let nonce = self.replay.next_nonce(domain, source_domain, recipient);
        // The burn payload commits the Ethereum
        // destination the burner declares here.
        let payload_hash = bridge_burn_payload_hash(asset_id, amount, &recipient_eth);
        let message = CrossDomainMessage::new_correlated(
            CrossDomainMessageParams {
                source_domain: domain,
                target_domain: source_domain,
                source_height: domain_height,
                event_index,
                nonce,
                sender: recipient,
                recipient: owner,
                payload_hash,
                kind: MessageKind::BridgeBurn,
                expiry_height,
            },
            message_id,
        );
        let event = DomainEvent {
            domain_id: domain,
            domain_height,
            event_index,
            kind: DomainEventKind::BridgeBurned,
            emitter: recipient,
            message: Some(message),
            payload_hash,
        };

        let transfer = self
            .transfers
            .get_mut(&message_id)
            .ok_or_else(|| BridgeError("Unknown bridge transfer".into()))?;
        transfer.status = BridgeStatus::Burned { domain };
        transfer.recipient_eth = Some(recipient_eth);
        transfer.burned_amount = transfer.amount.get();
        // The lock expiry no longer matters once the transfer is minted. The
        // field now holds the burn message expiry, so the sweep knows when an
        // unrelayed burn must return to Minted.
        transfer.expiry_height = expiry_height;
        if expiry_height > 0 {
            enqueue(&mut self.expiry_queue, expiry_height, message_id);
        }
        Ok(event)
    }

    /// Record the exact units debited at burn time so an expiry sweep refunds
    /// the recorded debit without re-deriving from live relayer fee params.
    /// WIRING: called by `apply_burn_to_state` (the `BridgeBurn` transaction
    /// body) and by the burn tests that assert the debit is recorded once.
    pub fn record_burn_debit(&mut self, message_id: &MessageId, burned: Bud) {
        if let Some(transfer) = self.transfers.get_mut(message_id) {
            transfer.burned_amount = burned.get();
        }
    }

    /// Release a burned transfer's units on its source domain.
    ///
    /// `settled_height` is the block this unlock lands in; the row becomes
    /// history at that height and is dropped by the sweep
    /// `SETTLED_RETENTION_BLOCKS` later.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn unlock(
        &mut self,
        message_id: MessageId,
        source_domain: DomainId,
        settled_height: u64,
    ) -> Result<(), BridgeError> {
        self.unlock_inner(message_id, source_domain, settled_height, None)
    }

    /// Unlock on the origin domain while enforcing the source domain's ceiling
    /// directly from the [`crate::consensus::universal_finality::GlobalFinalityCertificate`].
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] when the transfer is unknown, not burned, or
    /// refused by [`crate::cross_domain::economic_guard::BridgeEconomicGuard`].
    pub fn unlock_with_certificate(
        &mut self,
        message_id: MessageId,
        source_domain: DomainId,
        settled_height: u64,
        certificate: &crate::consensus::universal_finality::GlobalFinalityCertificate,
    ) -> Result<(), BridgeError> {
        self.unlock_inner(message_id, source_domain, settled_height, Some(certificate))
    }

    fn unlock_inner(
        &mut self,
        message_id: MessageId,
        source_domain: DomainId,
        settled_height: u64,
        certificate: Option<&crate::consensus::universal_finality::GlobalFinalityCertificate>,
    ) -> Result<(), BridgeError> {
        let transfer = self
            .transfers
            .get_mut(&message_id)
            .ok_or_else(|| BridgeError("Unknown bridge transfer".into()))?;
        if transfer.status
            != (BridgeStatus::Burned {
                domain: transfer.target_domain,
            })
        {
            return Err(BridgeError(
                "Transfer is not burned on target domain".into(),
            ));
        }
        // Half-open live window `[burn_height, expiry_height)`:
        // `sweep_expired_locks_with_fee` refunds a burn once
        // `current_height >= expiry_height`, so a delivery at or after that
        // height is refused before any mutation.
        if transfer.expiry_height > 0 && settled_height >= transfer.expiry_height {
            return Err(BridgeError(format!(
                "burn message expired before delivery (expiry={}, delivery height={}); \
                 the expiry refund owns this transfer now",
                transfer.expiry_height, settled_height
            )));
        }
        // The cross_domain unlock message arrives from the burn domain,
        // which is `transfer.target_domain`. The earlier code checked
        // `transfer.source_domain != source_domain`; in production
        // `executor.rs` passes `msg.source_domain` (the burn domain, so
        // target_domain), which gave a 1 != 2 mismatch and refused every
        // unlock. The correct check is that the incoming domain equals the burn
        // domain.
        if transfer.target_domain != source_domain {
            return Err(BridgeError(
                "Unlock must originate from the burn (target) domain".into(),
            ));
        }
        // The units are released on the domain the lock was made on. Enforce
        // the adaptive economic ceiling and admin-keyless contradiction
        // freeze before mutating any field.
        let original_source = transfer.source_domain;
        let unlock_flow_atoms = u128::from(transfer.amount.get());
        self.economic_guard
            .ensure_domain_not_frozen(original_source)
            .map_err(|e| BridgeError(e.to_string()))?;
        if let Some(cert) = certificate {
            self.economic_guard
                .check_and_record_flow_with_certificate(
                    source_domain,
                    unlock_flow_atoms,
                    settled_height,
                    cert,
                )
                .map_err(|e| BridgeError(e.to_string()))?;
        } else {
            self.economic_guard
                .check_and_record_flow(source_domain, unlock_flow_atoms, settled_height)
                .map_err(|e| BridgeError(e.to_string()))?;
        }
        let transfer = self
            .transfers
            .get_mut(&message_id)
            .ok_or_else(|| BridgeError("Unknown bridge transfer".into()))?;
        transfer.status = BridgeStatus::Unlocked {
            domain: original_source,
        };
        // The burn was delivered: `owner` is paid by the caller. Recording the
        // height is what stops the expiry sweep from paying `recipient` for the
        // same units, even if a later edit moves this row back to `Burned`.
        transfer.delivered_height = Some(settled_height);
        self.mark_settled(message_id, settled_height);
        Ok(())
    }

    #[must_use]
    pub fn root(&self) -> Hash32 {
        // The root used to hash only asset_locations, leaving the transfers
        // (owner, recipient, amount, status) out of scope. The transfer
        // metadata now goes into the digest as well.
        let mut leaves: Vec<Hash32> = self
            .asset_locations
            .iter()
            .map(|(asset_id, status)| {
                let status = status_bytes(status);
                hash_fields_bytes(&[b"BDLM_BRIDGE_ASSET_LEAF_V1", asset_id.as_ref(), &status])
            })
            .collect();
        // The leaf of a row is kept with the row, so a block hashes only the
        // rows it touched however many there are.
        leaves.extend(
            self.transfers
                .par_map(|_, held| held.root_of(transfer_leaf)),
        );
        // The settled queue decides when a transfer leaf above disappears,
        // so it is part of what the root commits to: two nodes with equal
        // rows and unequal queues would agree now and disagree at the
        // retention cutoff.
        leaves.extend(queue_leaves(&self.settled_queue, b"BDLM_BRIDGE_SETTLED_V2"));
        // The expiry queue decides the height at which `sweep_expired_locks`
        // turns a `Locked` row back to `Active`, so it is committed for the
        // same reason: a loaded state whose queue lost or gained an entry
        // has the same rows as its peers and a different root at expiry.
        leaves.extend(queue_leaves(&self.expiry_queue, b"BDLM_BRIDGE_EXPIRY_V2"));
        // Which messages were taken in, and the number the next one gets. The
        // global header carries this root as well, but a node that starts from
        // a snapshot compares state roots: without this leaf a file could
        // forget a processed message, and the node would take it in again.
        if !self.replay.is_empty() {
            leaves.push(hash_fields_bytes(&[
                b"BDLM_BRIDGE_REPLAY_V1",
                &self.replay_root(),
            ]));
        }
        if !self.economic_guard.is_empty() {
            leaves.push(hash_fields_bytes(&[
                b"BDLM_ECON_GUARD_ROOT_V1",
                &self.economic_guard.root(),
            ]));
        }
        if !self.consensus_sentry.is_empty() {
            leaves.push(hash_fields_bytes(&[
                super::external::sentry::DOMAIN_SENTRY_AUDIT_ROOT,
                &self.consensus_sentry.state_root(),
            ]));
        }
        crate::settlement::commitment_tree::merkle_root(&leaves)
    }

    /// Whether every transfer is filed under its own message id, which the
    /// root takes from the row, and the sentry's alerts are what their ids say.
    pub(crate) fn rows_agree(&self) -> bool {
        self.transfers.iter().all(|(id, row)| row.message_id == *id)
            && self.consensus_sentry.alerts_agree()
    }

    #[must_use]
    pub fn replay_root(&self) -> Hash32 {
        self.replay.root_of(ReplayNonceStore::root)
    }

    #[must_use]
    pub fn source_event_hash(&self, message_id: &MessageId) -> Option<Hash32> {
        self.transfers
            .get(message_id)
            .map(|transfer| transfer.source_event_hash)
    }

    #[must_use]
    pub fn transfer(&self, message_id: &MessageId) -> Option<&BridgeTransfer> {
        self.transfers.get(message_id).map(|transfer| &**transfer)
    }

    /// Verify every binding field of a `BridgeBurn` message against its stored
    /// lock transfer before any unlock path moves funds.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] when the message kind, id, correlation id,
    /// domains, sender, recipient, payload commitment, or replay nonce fails.
    pub(crate) fn verify_burn_message_matches_transfer(
        &self,
        transfer_id: &MessageId,
        message: &CrossDomainMessage,
    ) -> Result<&BridgeTransfer, BridgeError> {
        if message.kind != MessageKind::BridgeBurn {
            return Err(BridgeError("Message is not a bridge burn message".into()));
        }
        if !message.verify_id() {
            return Err(BridgeError("Bridge burn message id is invalid".into()));
        }
        if message.correlation_id.as_ref() != Some(transfer_id) {
            return Err(BridgeError(
                "Bridge burn message correlation_id does not match transfer".into(),
            ));
        }
        let transfer = self
            .transfer(transfer_id)
            .ok_or_else(|| BridgeError("Unknown bridge transfer".into()))?;
        if transfer.target_domain != message.source_domain {
            return Err(BridgeError("Bridge burn source domain mismatch".into()));
        }
        if transfer.source_domain != message.target_domain {
            return Err(BridgeError("Bridge burn target domain mismatch".into()));
        }
        if transfer.recipient != message.sender {
            return Err(BridgeError("Bridge burn sender mismatch".into()));
        }
        if transfer.owner != message.recipient {
            return Err(BridgeError("Bridge burn recipient mismatch".into()));
        }
        let expected_payload_hash = match transfer.recipient_eth {
            Some(recipient_eth) => {
                bridge_burn_payload_hash(transfer.asset_id, transfer.amount.get(), &recipient_eth)
            }
            None => bridge_payload_hash(transfer.asset_id, transfer.amount.get()),
        };
        if message.payload_hash != expected_payload_hash {
            return Err(BridgeError(
                "Bridge burn payload does not match transfer".into(),
            ));
        }
        if self.replay.is_processed(
            message.source_domain,
            message.target_domain,
            &message.sender,
            message.nonce,
        ) {
            return Err(BridgeError(
                "Bridge burn message nonce was already processed".into(),
            ));
        }
        Ok(transfer)
    }

    /// Whether the burn's message is live, and
    /// [`Self::record_burn_message_processed`] would take its nonce. Asked
    /// before the units are released, so the record that follows the release
    /// cannot refuse.
    ///
    /// The message carries its own expiry. The expiry of the row is that of
    /// the last burn: the units of a burn that lapsed went back to the holder,
    /// and its event would release those of the burn made after it, whose own
    /// event nobody has proven.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if the message expired or the replay store
    /// would refuse the nonce.
    pub(crate) fn check_burn_message_processable(
        &self,
        message: &CrossDomainMessage,
        settled_height: u64,
    ) -> Result<(), BridgeError> {
        if message.expiry_height > 0 && settled_height >= message.expiry_height {
            return Err(BridgeError(format!(
                "burn message expired before delivery (expiry={}, delivery height={settled_height})",
                message.expiry_height
            )));
        }
        self.replay
            .check_processed_at(
                message.source_domain,
                message.target_domain,
                &message.sender,
                message.nonce,
                settled_height,
            )
            .map_err(BridgeError)
    }

    /// Record a delivered `BridgeBurn` message nonce in the replay store.
    ///
    /// # Errors
    ///
    /// Returns [`BridgeError`] if the replay store refuses the nonce entry.
    pub(crate) fn record_burn_message_processed(
        &mut self,
        message: &CrossDomainMessage,
        settled_height: u64,
    ) -> Result<(), BridgeError> {
        self.replay
            .mark_returned_at(
                message.source_domain,
                message.target_domain,
                &message.sender,
                message.nonce,
                settled_height,
            )
            .map_err(BridgeError)
    }

    /// Undo the last `lock` of `message_id`: removes the
    /// row and its sweep entry. The replay nonce is left
    /// advanced on purpose - a skipped nonce is harmless, an un-consumed one
    /// would allow an id collision; a caller that undoes the lock in the same
    /// step takes the nonce back itself (`ReplayNonceStore::take_back`).
    /// Replaces "clone the whole `BridgeState`
    /// and restore it" as the rollback of a refused registration.
    pub(crate) fn unwind_lock(&mut self, message_id: &MessageId) {
        if let Some(transfer) = self.transfers.remove(message_id) {
            if transfer.expiry_height > 0 {
                if let Some(bucket) = self.expiry_queue.get_mut(&transfer.expiry_height) {
                    bucket.retain(|id| id != message_id);
                    if bucket.is_empty() {
                        self.expiry_queue.remove(&transfer.expiry_height);
                    }
                }
            }
        }
    }

    /// Undo the last `burn` of `message_id`: restores the
    /// pre-burn status and the lock expiry the burn
    /// overwrote, drops the burn's sweep entry and clears the declared
    /// Ethereum destination, so the root is the one from before the burn.
    /// Same rollback contract as [`Self::unwind_lock`] - the balance debit,
    /// if any, belongs to the caller's ledger and is untouched here, and the
    /// replay nonce stays advanced.
    fn unwind_burn(
        &mut self,
        message_id: &MessageId,
        previous_status: BridgeStatus,
        previous_expiry_height: u64,
    ) {
        if let Some(transfer) = self.transfers.get_mut(message_id) {
            let burn_expiry = transfer.expiry_height;
            transfer.recipient_eth = None;
            transfer.burned_amount = 0;
            transfer.status = previous_status;
            transfer.expiry_height = previous_expiry_height;
            if burn_expiry > 0 {
                if let Some(bucket) = self.expiry_queue.get_mut(&burn_expiry) {
                    // One entry only: the lock's own entry may sit in the
                    // same bucket and is not the burn's to remove.
                    if let Some(at) = bucket.iter().rposition(|id| id == message_id) {
                        bucket.remove(at);
                    }
                    if bucket.is_empty() {
                        self.expiry_queue.remove(&burn_expiry);
                    }
                }
            }
        }
    }

    /// Sweep all `Locked` and `Burned` transfers whose `expiry_height` has been
    /// reached at `current_height`, so an abandoned transfer never keeps the
    /// units it took, and return the released `(address, amount)` refunds.
    /// Expired `Locked` rows refund gross `t.amount` to `t.owner`, while expired
    /// `Burned` rows revert to `Minted` and refund the exact net-of-fee burned
    /// units to `t.recipient`. A row is released once.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn sweep_expired_locks_with_fee(
        &mut self,
        current_height: u64,
        fee_ppm: u64,
        min_fee: u64,
    ) -> Result<Vec<(Address, Bud)>, BridgeError> {
        let mut released = Vec::new();

        // The expiry queue names the rows; the table is not walked.
        for (h, mids) in take_due(&mut self.expiry_queue, current_height) {
            for mid in mids.iter().copied() {
                if let Some(t) = self.transfers.get_mut(&mid) {
                    match t.status.clone() {
                        // Only release if it's still Locked (might have been minted/burned already)
                        BridgeStatus::Locked { domain } => {
                            t.status = BridgeStatus::Active { domain };
                            released.push((t.owner, t.amount));
                            self.mark_settled(mid, current_height);
                        }
                        // A burn whose message expired unrelayed goes back to
                        // Minted so the holder can burn again, returning the
                        // exact units recorded when the burn took them rather
                        // than re-deriving from live fee parameters.
                        // `expiry_height == 0` means "no expiry", so stale lock
                        // buckets never cancel a zero-expiry burn.
                        //
                        // The delivery signal is the guard that keeps the
                        // refund from being a second payout: a burn whose
                        // message reached the source domain has already paid
                        // `owner` through `unlock`, and refunding `recipient`
                        // here would pay the same bridged units twice.
                        BridgeStatus::Burned { domain }
                            if t.expiry_height > 0
                                && t.expiry_height <= h
                                && t.delivered_height.is_none() =>
                        {
                            let _ = (fee_ppm, min_fee);
                            let returned = Bud::new(t.burned_amount);
                            t.status = BridgeStatus::Minted { domain };
                            t.expiry_height = 0;
                            t.recipient_eth = None;
                            t.burned_amount = 0;
                            released.push((t.recipient, returned));
                        }
                        _ => {}
                    }
                }
            }
        }
        self.drop_settled_rows(current_height);
        // The longest a lock or a burn message lives, and a reorg on top.
        ReplayNonceStore::drop_outlived(
            &mut self.replay,
            current_height,
            MAX_BURN_EXPIRY_BLOCKS
                .max(super::bridge_tx::MAX_BRIDGE_LOCK_EXPIRY_BLOCKS)
                .saturating_add(crate::cross_domain::nonce::FINALITY_PRUNE_DEPTH),
        );
        Ok(released)
    }

    /// Drop the rows of transfers that settled `SETTLED_RETENTION_BLOCKS`
    /// or more blocks ago. Runs inside the block-apply sweep, so every node
    /// drops the same rows at the same height and the bridge root stays
    /// consensus-equal.
    fn drop_settled_rows(&mut self, current_height: u64) {
        let cutoff = current_height.saturating_sub(SETTLED_RETENTION_BLOCKS);
        for (_, mids) in take_due(&mut self.settled_queue, cutoff) {
            for mid in mids.iter() {
                // Only a terminal row is dropped. A row re-listed here
                // that somehow moved again stays; the queue is a hint,
                // the status is the fact.
                let terminal = self.transfers.get(mid).is_some_and(|t| {
                    matches!(
                        t.status,
                        BridgeStatus::Unlocked { .. } | BridgeStatus::Active { .. }
                    )
                });
                if terminal {
                    self.transfers.remove(mid);
                }
            }
        }
    }

    /// An asset is locked on the domain it is registered for and nowhere else.
    fn require_home_domain(&self, asset_id: AssetId, domain: DomainId) -> Result<(), BridgeError> {
        let home = self
            .asset_locations
            .get(&asset_id)
            .ok_or_else(|| BridgeError("Unknown asset".into()))?;
        if home != &(BridgeStatus::Active { domain }) {
            return Err(BridgeError(
                "Asset is not registered for the source domain".into(),
            ));
        }
        Ok(())
    }
}

/// Canonical payload commitment for a bridge lock message.
#[must_use]
fn bridge_payload_hash(asset_id: AssetId, amount: u64) -> Hash32 {
    hash_fields_bytes(&[
        b"BDLM_BRIDGE_PAYLOAD_V1",
        asset_id.as_ref(),
        &amount.to_le_bytes(),
    ])
}

/// The burn's payload hash: like
/// [`bridge_payload_hash`] but folding the Ethereum destination, so the
/// burn commits where the unlock on the other side must land.
#[must_use]
fn bridge_burn_payload_hash(asset_id: AssetId, amount: u64, recipient_eth: &[u8; 20]) -> Hash32 {
    hash_fields_bytes(&[
        b"BDLM_BRIDGE_BURN_PAYLOAD_V1",
        asset_id.as_ref(),
        &amount.to_le_bytes(),
        recipient_eth,
    ])
}

fn status_bytes(status: &BridgeStatus) -> Vec<u8> {
    match status {
        BridgeStatus::Active { domain } => status_with_domain(b"active", *domain),
        BridgeStatus::Locked { domain } => status_with_domain(b"locked", *domain),
        BridgeStatus::Minted { domain } => status_with_domain(b"minted", *domain),
        BridgeStatus::Burned { domain } => status_with_domain(b"burned", *domain),
        BridgeStatus::Unlocked { domain } => status_with_domain(b"unlocked", *domain),
    }
}

fn status_with_domain(tag: &[u8], domain: DomainId) -> Vec<u8> {
    let mut out = tag.to_vec();
    out.extend_from_slice(&domain.to_le_bytes());
    out
}

#[cfg(test)]
impl BridgeState {
    /// [`Self::sweep_expired_locks_with_fee`] without a fee.
    pub(crate) fn sweep_expired_locks(&mut self, current_height: u64) -> Vec<(Address, Bud)> {
        self.sweep_expired_locks_with_fee(current_height, 0, 0)
            .expect("no fee, no refusal")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The operator of one domain cannot take the rows of the others.
    #[test]
    fn one_domain_registers_no_more_than_its_share_of_the_assets() {
        let mut bridge = BridgeState::new();
        for n in 0..MAX_BRIDGE_ASSETS_PER_DOMAIN {
            let id = AssetId(hash_fields_bytes(&[&n.to_le_bytes()]));
            bridge.register_asset(id, 1).unwrap();
        }
        let next = AssetId(hash_fields_bytes(&[b"next"]));
        let refused = bridge.register_asset(next, 1).unwrap_err();
        assert!(refused.to_string().contains("its maximum"), "{refused}");
        bridge.register_asset(next, 2).unwrap();
    }

    /// The zero asset is no asset; a lock moves a non-zero amount between
    /// two different domains, and a refused lock changes nothing.
    #[test]
    fn bridge_refuses_the_zero_asset_a_same_domain_lock_and_a_zero_lock() {
        let mut bridge = BridgeState::new();
        assert!(bridge.register_asset(AssetId([0u8; 32]), 1).is_err());
        let asset = AssetId(hash_fields_bytes(&[b"bounded"]));
        bridge.register_asset(asset, 1).unwrap();
        let owner = Address::from([1u8; 32]);
        let recipient = Address::from([2u8; 32]);
        let root = bridge.root();
        assert!(bridge
            .lock(1, 1, 10, 0, asset, owner, recipient, 100, 1000)
            .is_err());
        assert!(bridge
            .lock(1, 2, 10, 0, asset, owner, recipient, 0, 1000)
            .is_err());
        assert_eq!(bridge.root(), root);
        bridge
            .lock(1, 2, 10, 0, asset, owner, recipient, 1, 1000)
            .unwrap();
    }

    #[test]
    fn bridge_prevents_replay_mint() {
        let mut bridge = BridgeState::new();
        let asset = AssetId(hash_fields_bytes(&[b"asset"]));
        let owner = Address::zero();
        let recipient = Address::zero();
        bridge.register_asset(asset, 1).unwrap();

        let (_transfer, event) = bridge
            .lock(1, 2, 10, 0, asset, owner, recipient, 100, 1000)
            .unwrap();
        let message = event.message.unwrap();

        bridge.mint(&message, 0).unwrap();
        assert!(bridge.mint(&message, 0).is_err());
    }

    #[test]
    fn bridge_rejects_a_foreign_lock_and_out_of_order_transitions() {
        let mut bridge = BridgeState::new();
        let asset = AssetId(hash_fields_bytes(&[b"asset"]));
        let owner = Address::from([1u8; 32]);
        let recipient = Address::from([2u8; 32]);
        bridge.register_asset(asset, 1).unwrap();

        let (transfer, event) = bridge
            .lock(1, 2, 10, 0, asset, owner, recipient, 100, 1000)
            .unwrap();

        // The asset is locked on its home domain only.
        assert!(bridge
            .lock(2, 1, 11, 0, asset, owner, recipient, 100, 1000)
            .is_err());
        assert!(bridge.burn(transfer.message_id, 2, [9u8; 20]).is_err());
        assert!(bridge.unlock(transfer.message_id, 1, 0).is_err());

        let message = event.message.unwrap();
        bridge.mint(&message, 0).unwrap();
        assert!(bridge.unlock(transfer.message_id, 1, 0).is_err());
        bridge.burn(transfer.message_id, 2, [9u8; 20]).unwrap();
        // Regression: unlock must originate from the burn domain (target=2),
        // NOT the original lock source (1). Old code checked source_domain, so
        // Production (msg.source_domain = burn domain = 2) was always rejected.
        assert!(bridge.unlock(transfer.message_id, 9, 0).is_err());
        assert!(bridge.unlock(transfer.message_id, 1, 0).is_err()); // source domain != burn domain
        bridge.unlock(transfer.message_id, 2, 0).unwrap(); // burn domain -> succeeds
    }

    /// An asset has as many transfers under way as it has users. Its row used
    /// to follow the last transfer, so a lock of one unit refused every other
    /// holder until it was over, and for good once it was minted and kept.
    #[test]
    fn one_holders_transfer_does_not_close_the_asset_to_the_others() {
        let mut bridge = BridgeState::new();
        let asset = AssetId(hash_fields_bytes(&[b"shared"]));
        let (first, second) = (Address::from([1u8; 32]), Address::from([2u8; 32]));
        bridge.register_asset(asset, 1).unwrap();

        let (kept, event) = bridge
            .lock(1, 2, 10, 0, asset, first, first, 1, 1_000)
            .unwrap();
        let (moved, second_event) = bridge
            .lock(1, 3, 10, 1, asset, second, second, 500, 1_000)
            .expect("the first lock holds its own units, not the asset");
        assert_ne!(kept.message_id, moved.message_id);

        // The first transfer is minted and never burned; the second runs its
        // whole course beside it, and the asset stays open afterwards.
        bridge.mint(&event.message.unwrap(), 20).unwrap();
        bridge.mint(&second_event.message.unwrap(), 20).unwrap();
        bridge
            .burn_with_event(moved.message_id, 3, 30, 0, 900, [0; 20])
            .unwrap();
        assert!(bridge.unlock(kept.message_id, 2, 40).is_err());
        bridge.unlock(moved.message_id, 3, 40).unwrap();
        assert_eq!(
            bridge.get_transfer(&kept.message_id).unwrap().status,
            BridgeStatus::Minted { domain: 2 }
        );
        let (third, _) = bridge
            .lock(1, 2, 50, 0, asset, second, first, 7, 1_000)
            .expect("the asset is still at home on domain 1");
        // An expired lock gives back its own units and no other row moves.
        assert_eq!(
            bridge.sweep_expired_locks(1_000),
            vec![(second, Bud::new(7))]
        );
        assert_eq!(
            bridge.get_transfer(&third.message_id).unwrap().status,
            BridgeStatus::Active { domain: 1 }
        );
    }

    fn settled_round(bridge: &mut BridgeState, asset_seed: u8, unlock_height: u64) -> MessageId {
        let asset = AssetId(hash_fields_bytes(&[&[asset_seed]]));
        let owner = Address::from([1u8; 32]);
        let recipient = Address::from([2u8; 32]);
        bridge.register_asset(asset, 1).unwrap();
        let (transfer, event) = bridge
            .lock(1, 2, 10, 0, asset, owner, recipient, 100, u64::MAX)
            .unwrap();
        let message = event.message.unwrap();
        bridge.mint(&message, 0).unwrap();
        bridge.burn(transfer.message_id, 2, [9u8; 20]).unwrap();
        bridge
            .unlock(transfer.message_id, 2, unlock_height)
            .unwrap();
        transfer.message_id
    }

    /// A row that finished its lock/mint/burn/unlock chain is history, and
    /// history leaves the table after the retention window.
    ///
    /// `transfers` had no removal path at all: every row ever created stayed
    /// for the life of the chain, and `root()` hashed all of them on every
    /// block. The row is kept for `SETTLED_RETENTION_BLOCKS` so a recent
    /// settlement can still be read, then the block-apply sweep drops it.
    #[test]
    fn an_unlocked_transfer_leaves_the_table_after_the_retention_window() {
        let mut bridge = BridgeState::new();
        let id = settled_round(&mut bridge, 1, 500);
        assert_eq!(bridge.transfer_count(), 1);

        bridge.sweep_expired_locks(500 + SETTLED_RETENTION_BLOCKS - 1);
        assert!(
            bridge.get_transfer(&id).is_some(),
            "a settled row is readable for the whole retention window"
        );
        bridge.sweep_expired_locks(500 + SETTLED_RETENTION_BLOCKS);
        assert!(
            bridge.get_transfer(&id).is_none(),
            "a settled row is dropped once the window has passed"
        );
        assert_eq!(bridge.transfer_count(), 0);
        assert!(
            bridge.unlock(id, 2, 1).is_err(),
            "a dropped row cannot be moved again"
        );
    }

    /// An expired lock the sweep returned to `Active` is history too.
    #[test]
    fn an_expired_lock_leaves_the_table_after_the_retention_window() {
        let mut bridge = BridgeState::new();
        let asset = AssetId(hash_fields_bytes(&[b"expiring"]));
        let owner = Address::from([1u8; 32]);
        bridge.register_asset(asset, 1).unwrap();
        let (transfer, _) = bridge
            .lock(1, 2, 10, 0, asset, owner, owner, 100, 300)
            .unwrap();
        let released = bridge.sweep_expired_locks(300);
        assert_eq!(released, vec![(owner, Bud::new(100))]);
        assert!(bridge.get_transfer(&transfer.message_id).is_some());
        bridge.sweep_expired_locks(300 + SETTLED_RETENTION_BLOCKS);
        assert!(bridge.get_transfer(&transfer.message_id).is_none());
    }

    /// Inventory is never dropped: a transfer still locked, minted or burned
    /// is money in flight, however old it is.
    #[test]
    fn transfers_still_in_flight_are_never_dropped() {
        let far = u64::MAX / 2;
        let owner = Address::from([1u8; 32]);
        let mut bridge = BridgeState::new();

        let locked = AssetId(hash_fields_bytes(&[b"locked"]));
        bridge.register_asset(locked, 1).unwrap();
        let (t_locked, _) = bridge
            .lock(1, 2, 10, 0, locked, owner, owner, 1, u64::MAX)
            .unwrap();

        let minted = AssetId(hash_fields_bytes(&[b"minted"]));
        bridge.register_asset(minted, 1).unwrap();
        let (t_minted, e) = bridge
            .lock(1, 2, 11, 0, minted, owner, owner, 1, u64::MAX)
            .unwrap();
        bridge.mint(&e.message.unwrap(), 0).unwrap();

        let burned = AssetId(hash_fields_bytes(&[b"burned"]));
        bridge.register_asset(burned, 1).unwrap();
        let (t_burned, e) = bridge
            .lock(1, 2, 12, 0, burned, owner, owner, 1, u64::MAX)
            .unwrap();
        bridge.mint(&e.message.unwrap(), 0).unwrap();
        bridge.burn(t_burned.message_id, 2, [9u8; 20]).unwrap();

        bridge.sweep_expired_locks(far);
        for (what, id) in [
            ("locked", t_locked.message_id),
            ("minted", t_minted.message_id),
            ("burned", t_burned.message_id),
        ] {
            assert!(
                bridge.get_transfer(&id).is_some(),
                "a {what} transfer must survive the sweep"
            );
        }
        assert_eq!(bridge.transfer_count(), 3);
    }

    /// Dropping a row moves the root, so the drop has to happen at the same
    /// height on every node. It runs in the block-apply sweep, keyed on the
    /// height the row settled at; two states that settle and sweep at the
    /// same heights agree, and a state that has not swept yet does not.
    #[test]
    fn dropping_settled_rows_is_deterministic_and_visible_in_the_root() {
        let mut a = BridgeState::new();
        let mut b = BridgeState::new();
        settled_round(&mut a, 3, 500);
        settled_round(&mut b, 3, 500);
        assert_eq!(a.root(), b.root());
        let before = a.root();

        a.sweep_expired_locks(500 + SETTLED_RETENTION_BLOCKS);
        assert_ne!(
            a.root(),
            before,
            "dropping the row must move the bridge root"
        );
        assert_ne!(
            a.root(),
            b.root(),
            "a node that has not swept yet disagrees"
        );
        b.sweep_expired_locks(500 + SETTLED_RETENTION_BLOCKS);
        assert_eq!(
            a.root(),
            b.root(),
            "the same sweep at the same height agrees"
        );
        assert_eq!(a.transfer_count(), 0);
    }

    /// The retention window is long past what the replay store treats as
    /// final, so a settled row can never be dropped while its message could
    /// still be reorganised. The bound is checked at compile time; the
    /// test pins the concrete number so a change to either constant is a
    /// visible diff here as well.
    #[test]
    fn settled_retention_exceeds_the_replay_finality_depth() {
        const {
            assert!(
                SETTLED_RETENTION_BLOCKS >= 10 * crate::cross_domain::nonce::FINALITY_PRUNE_DEPTH
            );
        }
        assert_eq!(SETTLED_RETENTION_BLOCKS, 10_000);
    }

    /// A persisted row without the settled queue is refused, and the queue
    /// is part of the committed root.
    ///
    /// The row used to load through a fallback shape that left the queue
    /// empty. The queue decides the height at which `drop_settled_rows`
    /// removes a transfer leaf from `root()`, so a node that loaded such a
    /// row kept rows its peers dropped and split from them at the first
    /// retention cutoff. Now the shorter bincode row does not decode, the
    /// JSON form without the field does not either, and two states with the
    /// same rows and different queues have different roots today.
    #[test]
    fn a_state_without_the_settled_queue_is_refused_and_the_queue_is_committed() {
        let mut bridge = BridgeState::new();
        let id = settled_round(&mut bridge, 4, 500);
        assert!(bridge.get_transfer(&id).is_some());

        let empty = BridgeState::new();
        let mut value = serde_json::to_value(&empty).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .remove("settled_queue")
            .expect("the field must be present to be removed");
        assert!(
            serde_json::from_value::<BridgeState>(value).is_err(),
            "a JSON state without the queue must not load with an empty one"
        );

        // The older bincode row is exactly the current row minus its
        // trailing map: bincode is positional and an empty `BTreeMap` is a
        // zero `u64` length, so strip those eight bytes from a state whose
        // queue is empty and the result is what the older build wrote.
        let mut forgot_the_queue = bridge.clone();
        forgot_the_queue.settled_queue = HeightQueue::default();
        let current = bincode::serialize(&forgot_the_queue).unwrap();
        let empty_map = 0u64.to_le_bytes();
        assert!(current.ends_with(&empty_map));
        let older = &current[..current.len() - empty_map.len()];
        assert!(
            bincode::deserialize::<BridgeState>(older).is_err(),
            "the shorter bincode row must be refused"
        );

        // Same rows, different queue: different root, today, not at the cutoff.
        assert_eq!(forgot_the_queue.transfers, bridge.transfers);
        assert_ne!(forgot_the_queue.root(), bridge.root());
        // The full round trip keeps the queue and the root.
        let bytes = bincode::serialize(&bridge).unwrap();
        let back: BridgeState = bincode::deserialize(&bytes).unwrap();
        assert_eq!(back.root(), bridge.root());
        assert!(!back.settled_queue.is_empty());
    }

    /// The expiry queue is part of the committed root.
    ///
    /// It decides the height at which a `Locked` row becomes `Active`
    /// again. Two states with the same rows and different queues agreed on
    /// the root until that height and disagreed from it on; the queue is
    /// hashed with its own tag so the disagreement is visible at once.
    /// The leaves kept with the rows are those of the rows as they stand, and
    /// a copy of the state shares every row nobody wrote.
    #[test]
    fn a_block_hashes_and_copies_only_the_transfers_it_touches() {
        let (mut bridge, asset) = (BridgeState::new(), AssetId([1; 32]));
        bridge.register_asset(asset, 1).unwrap();
        let lock = |bridge: &mut BridgeState, n: u64| {
            let mut owner = [0u8; 32];
            owner[..8].copy_from_slice(&n.to_le_bytes());
            let (owner, expiry) = (Address(owner), 100 + n % 7);
            let (transfer, event) = bridge
                .lock(1, 2, 5, 0, asset, owner, owner, 1 + n, expiry)
                .unwrap();
            (transfer.message_id, event.message.unwrap())
        };
        // A state read back has none of the leaves this one kept.
        let same_root = |bridge: &BridgeState| {
            let bytes = bincode::serialize(bridge).unwrap();
            let read: BridgeState = bincode::deserialize(&bytes).unwrap();
            assert_eq!(bridge.root(), read.root());
            bridge.root()
        };
        let sent: Vec<_> = (0..5_000).map(|n| lock(&mut bridge, n)).collect();
        let mut roots = std::collections::BTreeSet::from([same_root(&bridge)]);

        let before = bridge.clone();
        let (id, message) = &sent[1_234];
        bridge.mint(message, 10).unwrap();
        assert!(roots.insert(same_root(&bridge)));
        assert_eq!(before.transfers.chunks_apart(&bridge.transfers), 1);
        assert_eq!(before.expiry_queue.chunks_apart(&bridge.expiry_queue), 0);
        bridge.burn_with_event(*id, 2, 6, 0, 103, [7; 20]).unwrap();
        assert!(roots.insert(same_root(&bridge)));
        bridge.unlock(*id, 2, 50).unwrap();
        assert!(roots.insert(same_root(&bridge)));

        // What an empty pass finds nothing in, it leaves shared.
        let before = bridge.clone();
        assert!(bridge
            .sweep_expired_locks_with_fee(99, 0, 0)
            .unwrap()
            .is_empty());
        assert_eq!(before.transfers.chunks_apart(&bridge.transfers), 0);
        assert_eq!(before.replay.processed_chunks_apart(&bridge.replay), 0);
        let refunds = bridge.sweep_expired_locks_with_fee(103, 0, 0).unwrap();
        let due = (0..5_000u64).filter(|n| *n != 1_234 && n % 7 <= 3);
        assert_eq!(refunds.len(), due.count());
        assert!(roots.insert(same_root(&bridge)));
    }

    #[test]
    fn expiry_queue_is_committed_in_the_root() {
        let mut bridge = BridgeState::new();
        let asset = AssetId(hash_fields_bytes(&[b"expiry-asset"]));
        let owner = Address::from([0x31u8; 32]);
        bridge.register_asset(asset, 1).unwrap();
        bridge
            .lock(1, 2, 20, 0, asset, owner, owner, 5, 300)
            .unwrap();

        let mut forgot_the_queue = bridge.clone();
        forgot_the_queue.expiry_queue = HeightQueue::default();
        assert_eq!(forgot_the_queue.transfers, bridge.transfers);
        assert_ne!(
            forgot_the_queue.root(),
            bridge.root(),
            "same rows, different expiry queue: the roots must differ now"
        );

        let mut moved = bridge.clone();
        let entries = moved.expiry_queue.remove(&300).unwrap();
        moved.expiry_queue.insert(301, entries);
        assert_ne!(
            moved.root(),
            bridge.root(),
            "the height an entry expires at is part of the commitment"
        );
    }

    /// Regression: mutating transfer amount without going through state
    /// Transitions must change `root` (transfer metadata is in digest).
    #[test]
    fn forged_transfer_amount_changes_bridge_root() {
        let mut bridge = BridgeState::new();
        let asset = AssetId(hash_fields_bytes(&[b"v24-asset"]));
        let owner = Address::from([0x11u8; 32]);
        let recipient = Address::from([0x22u8; 32]);
        bridge.register_asset(asset, 1).unwrap();
        let (transfer, _event) = bridge
            .lock(1, 2, 10, 0, asset, owner, recipient, 100, 1000)
            .unwrap();
        let root_before = bridge.root();
        // Forge: change amount in-place (simulates corrupted snapshot/memory).
        if let Some(t) = bridge.transfers.get_mut(&transfer.message_id) {
            t.amount = Bud::new(t.amount.get().saturating_add(999));
        }
        let root_after = bridge.root();
        assert_ne!(
            root_before, root_after,
            "Forged transfer amount must change bridge root"
        );
    }
}

/// The consensus half of a bridge burn: what block execution does.
///
/// `Blockchain::burn_bridge_transfer_with_event` used to run this against the
/// live state from the RPC handler. The debit and `bridge_state` are both in
/// the state root, so a node that served the call sealed blocks its peers
/// rejected; the transaction type `BridgeBurn` reaches the same body through
/// the executor instead, and this is that body.
///
/// The relay request is part of the same step: the relayer's queue is in the
/// state root, and a domain's block carries what the queue names.
///
/// # Errors
///
/// The caller is not the holder of the minted units ([`BridgeBurnParams`] has
/// no authority of its own), the transfer's own refusals (unknown id, not
/// minted here, bad expiry, the burner not holding what was minted) and the
/// registry's registration refusal, which leaves the burn unapplied because
/// the registration runs before the debit.
///
/// `burner` is the account asking to burn, and it must be the row's
/// `recipient` - the account the mint credited. The burn destroys *that
/// account's* units and picks the external payout address for them, so the
/// right to do it is the holder's signature and nobody else's: a door that let
/// any funded account name a holder's `message_id` could empty the holder's
/// minted balance and route the value to an address of its own choosing. That
/// is why this body takes the burner as an argument instead of trusting the
/// payload, and why the transaction door passes the signer.
pub fn apply_burn_to_state(
    state: &mut crate::core::account::AccountState,
    burn: &BridgeBurnParams,
    burner: Address,
) -> Result<DomainEvent, String> {
    let current_height = state.current_block_height;
    // `ensure_burn_event` below refuses a burn without an expiry. One that is
    // given must still be live and inside the protocol window.
    if burn.expiry_height != 0 && burn.expiry_height <= current_height {
        return Err(format!(
            "Bridge burn expiry must be above current block height (current {current_height}, expiry {})",
            burn.expiry_height
        ));
    }
    if burn.expiry_height > current_height.saturating_add(MAX_BURN_EXPIRY_BLOCKS) {
        return Err(format!(
            "Bridge burn expiry exceeds the protocol window (current height {current_height}, expiry {}, max window {MAX_BURN_EXPIRY_BLOCKS} blocks)",
            burn.expiry_height
        ));
    }
    // The rules of `BridgeTx::BurnWithEvent`, the quantum alarm's stop
    // included, so a holder gains nothing by picking the other type.
    crate::cross_domain::bridge_tx::ensure_burn_domain_open(state, burn.domain)?;
    crate::cross_domain::bridge_tx::ensure_burn_event(state, burn)?;
    let transfer = state
        .bridge_state
        .get_transfer(&burn.message_id)
        .cloned()
        .ok_or_else(|| "Unknown bridge transfer".to_string())?;
    if burner != transfer.recipient {
        return Err(format!(
            "Bridge burn refused: {} does not hold the minted units of this transfer (the holder is {})",
            burner.to_hex(),
            transfer.recipient.to_hex()
        ));
    }
    crate::cross_domain::bridge_tx::ensure_classical_bridge_not_stopped(
        state,
        transfer.source_domain,
    )?;
    let params = *state.registry.params();
    let (held, _relayer_fee) = split_bridge_fee(
        transfer.amount,
        params.bridge_relayer_fee_ppm,
        params.bridge_relayer_min_fee,
    )
    .map_err(|e| e.to_string())?;
    let amount = held.get();
    let burner_balance = state.spendable_balance(&burner);
    if burner_balance < amount {
        return Err(format!(
            "Insufficient spendable balance for bridge burn: burner has {burner_balance}, needed {amount}"
        ));
    }
    let event = burn_and_register(state, burn, |state, message| {
        crate::cross_domain::message::register_cross_domain_on_state(state, &message)
    })?;
    let burner_account = state.get_or_create(&burner);
    burner_account.balance = burner_account.balance.saturating_sub(amount);
    state.mark_dirty(&burner);
    state.bridge_state.record_burn_debit(&burn.message_id, held);
    if let Some(message) = &event.message {
        crate::cross_domain::bridge_tx::enqueue_bridge_relay(
            state,
            &event,
            message,
            current_height,
        );
    }
    Ok(event)
}

/// Burn the transfer's row and hand its message to `register`: both happen or
/// neither does. A refusal undoes the burn field by field; copying the whole
/// bridge first made every burn pay for every transfer the bridge holds.
///
/// # Errors
///
/// The bridge state's refusal, or `register`'s.
pub(crate) fn burn_and_register(
    state: &mut crate::core::account::AccountState,
    burn: &BridgeBurnParams,
    register: impl FnOnce(
        &mut crate::core::account::AccountState,
        CrossDomainMessage,
    ) -> Result<(), String>,
) -> Result<DomainEvent, String> {
    let before = state
        .bridge_state
        .get_transfer(&burn.message_id)
        .map(|transfer| (transfer.status.clone(), transfer.expiry_height))
        .ok_or_else(|| "Unknown bridge transfer".to_string())?;
    let event = state
        .bridge_state
        .burn_with_event(
            burn.message_id,
            burn.domain,
            burn.domain_height,
            burn.event_index,
            burn.expiry_height,
            burn.recipient_eth,
        )
        .map_err(|e| e.to_string())?;
    if let Some(message) = event.message.clone() {
        let channel = (
            message.source_domain,
            message.target_domain,
            message.sender,
            message.nonce,
        );
        if let Err(refusal) = register(state, message) {
            let (status, expiry_height) = before;
            state
                .bridge_state
                .unwind_burn(&burn.message_id, status, expiry_height);
            state.bridge_state.replay.take_back(channel);
            return Err(refusal);
        }
    }
    Ok(event)
}

/// Everything a `BridgeBurn` transaction carries.
///
/// A struct rather than seven arguments: the fields are one row's worth of
/// coordinates and the executor passes them straight through.
#[derive(Debug, Clone, Copy)]
pub struct BridgeBurnParams {
    pub message_id: MessageId,
    pub domain: DomainId,
    pub domain_height: u64,
    pub event_index: u32,
    pub expiry_height: u64,
    pub recipient_eth: [u8; 20],
}

#[cfg(test)]
mod bridge_fee_split {
    use super::{
        check_burn_matches_lock_domain, hash_fields_bytes, split_bridge_fee, split_bridge_fee_u128,
        Address, AssetId, BridgeState, BridgeStatus, Bud,
    };

    const PPM_1_PCT: u64 = 10_000;

    /// The regression: a percentage alone charges nothing on small transfers.
    ///
    /// Measured against the arithmetic the three call sites used
    /// (`amount * 1 / 100`):
    ///
    ///     amount  1 -> fee 0
    ///     amount 50 -> fee 0
    ///     amount 99 -> fee 0
    ///
    /// Every one of those is a relayed message with real external gas behind
    /// it, paid for by nobody.
    #[test]
    fn small_transfers_are_no_longer_free() {
        for amount in [11u128, 50, 99, 100] {
            // The hardcoded expression this replaced, written out so the
            // Comparison below is against what the chain really charged.
            // `* 1` is the identity the old call sites carried; clippy is
            // Right that it does nothing, which is the point.
            let old_fee = amount / 100;
            let (recipient, fee) =
                split_bridge_fee_u128(amount, PPM_1_PCT, 10).expect("covers floor");
            assert!(fee > 0, "amount {amount} relayed for free");
            assert!(
                fee >= old_fee,
                "amount {amount}: new fee {fee} below the old {old_fee}"
            );
            assert_eq!(recipient + fee, amount, "value must be conserved");
        }
    }

    /// Splitting a transfer must not make it cheaper than sending it whole.
    ///
    /// This is the attack the floor exists to stop, stated as a property.
    #[test]
    fn splitting_a_transfer_never_reduces_total_fees() {
        let whole = 10_000u128;
        let (_, single_fee) = split_bridge_fee_u128(whole, PPM_1_PCT, 10).expect("covers floor");

        for pieces in [2u128, 10, 100] {
            let piece = whole / pieces;
            let (_, piece_fee) = split_bridge_fee_u128(piece, PPM_1_PCT, 10).expect("covers floor");
            let total = piece_fee * pieces;
            assert!(
                total >= single_fee,
                "splitting into {pieces} pieces costs {total}, less than {single_fee} whole"
            );
        }
    }

    /// Above the floor the proportional rate is what applies, unchanged.
    ///
    /// Without this the fix could be a floor that swallows every transfer.
    #[test]
    fn large_transfers_still_pay_the_percentage() {
        let (recipient, fee) =
            split_bridge_fee_u128(1_000_000, PPM_1_PCT, 10).expect("covers floor");
        assert_eq!(fee, 10_000, "1% of 1_000_000");
        assert_eq!(recipient, 990_000);
    }

    /// An amount that cannot cover the floor is refused, not relayed at a loss.
    #[test]
    fn an_amount_below_the_floor_is_refused() {
        assert!(
            split_bridge_fee_u128(10, PPM_1_PCT, 10).is_err(),
            "equal to floor"
        );
        assert!(
            split_bridge_fee_u128(1, PPM_1_PCT, 10).is_err(),
            "below floor"
        );
        assert!(
            split_bridge_fee_u128(11, PPM_1_PCT, 10).is_ok(),
            "just above floor"
        );
    }

    /// The u64 split is total on the whole u64 range: no narrowing, no
    /// refusal at the top, value conserved. The u128 core stays for the
    /// arithmetic; the balance-moving paths take this one.
    #[test]
    fn the_u64_split_covers_the_whole_range() {
        for amount in [11u64, 1_000, u64::MAX - 1, u64::MAX] {
            let (recipient, fee) =
                split_bridge_fee(Bud::new(amount), PPM_1_PCT, 10).expect("covers floor");
            assert_eq!(
                u128::from(recipient.get()) + u128::from(fee.get()),
                u128::from(amount),
                "amount {amount} must conserve value"
            );
        }
    }

    /// The recipient is never credited more than arrived, and never nothing.
    #[test]
    fn value_is_conserved_and_the_recipient_is_never_zeroed() {
        for amount in [11u128, 100, 12_345, u128::from(u64::MAX)] {
            let (recipient, fee) =
                split_bridge_fee_u128(amount, PPM_1_PCT, 10).expect("covers floor");
            assert_eq!(recipient + fee, amount);
            assert!(recipient > 0, "amount {amount} left the recipient nothing");
        }
    }
    #[test]
    fn a_relayed_burn_from_the_wrong_domain_is_refused() {
        // The lock was opened from domain 1; the burn message claims to
        // target domain 9. It is describing some other transfer.
        assert!(check_burn_matches_lock_domain(1, 9).is_err());
        assert!(check_burn_matches_lock_domain(1, 1).is_ok());
    }

    #[test]
    fn the_only_unlock_path_calls_the_shared_domain_rule() {
        // The rule used to live in `submit_relay_proof` and not in the
        // executor's external-result handler, so which check applied depended
        // on which entry point a message arrived through - and an attacker
        // picks the entry point. The executor no longer has such an entry
        // point: a relayer result refuses every bridge value effect, and the
        // bridge transaction is the one door that unlocks. This test reads
        // the sources rather than the behaviour, because the defect was
        // structural: the logic was correct wherever it existed, and absent
        // where it did not.
        let door = include_str!("bridge_tx.rs");
        assert!(
            door.contains("check_burn_matches_lock_domain"),
            "bridge_tx.rs unlocks a bridge transfer without calling the shared domain rule"
        );
        // And nobody has re-inlined the old comparison.
        assert!(
            !door.contains("Relayed burn target domain does not match lock source"),
            "the inline check came back; one rule, one home"
        );
        let executor = include_str!("../execution/executor.rs");
        assert!(
            executor.contains("relayer_bridge_effect_requires_domain_event"),
            "a relayer result must refuse bridge value effects"
        );
        for second_door in [".unlock(", ".mint(msg", "try_mint_balance"] {
            assert!(
                !executor.contains(second_door),
                "executor.rs moves bridge value again through `{second_door}`"
            );
        }
    }

    /// A burn whose message expires unrelayed must not strand the row.
    #[test]
    fn an_unrelayed_burn_returns_to_minted_after_its_expiry() {
        let mut bridge = BridgeState::new();
        let asset = AssetId(hash_fields_bytes(&[b"burn-expiry"]));
        let owner = Address::from([1u8; 32]);
        let recipient = Address::from([2u8; 32]);
        bridge.register_asset(asset, 1).unwrap();
        let (transfer, event) = bridge
            .lock(1, 2, 10, 0, asset, owner, recipient, 100, 50)
            .unwrap();
        let id = transfer.message_id;
        bridge.mint(&event.message.unwrap(), 0).unwrap();
        bridge
            .burn_with_event(id, 2, 20, 0, 200, [0u8; 20])
            .unwrap();
        bridge.record_burn_debit(&id, Bud::new(100));

        // The lock expiry (50) passes while the burn is still live.
        assert!(bridge.sweep_expired_locks(60).is_empty());
        assert_eq!(
            bridge.transfer(&id).unwrap().status,
            BridgeStatus::Burned { domain: 2 }
        );
        // The burn expiry passes: back to Minted, burned units returned to recipient, burn possible again.
        assert_eq!(
            bridge.sweep_expired_locks(200),
            vec![(recipient, Bud::new(100))]
        );
        assert_eq!(
            bridge.transfer(&id).unwrap().status,
            BridgeStatus::Minted { domain: 2 }
        );
        bridge
            .burn_with_event(id, 2, 201, 0, 400, [0u8; 20])
            .unwrap();
        bridge.record_burn_debit(&id, Bud::new(97));
        // Even if governance later raises relayer min_fee above `transfer.amount`,
        // the expiry sweep never fails block application and returns exact recorded `burned_amount`.
        assert_eq!(
            bridge
                .sweep_expired_locks_with_fee(400, 999_999, 10_000)
                .unwrap(),
            vec![(recipient, Bud::new(97))]
        );
    }

    /// A burn that was delivered must never also be refunded.
    ///
    /// Delivery (`unlock`) pays `owner`; the expiry refund pays `recipient`.
    /// Both are the same bridged amount, so a row that reached both paths pays
    /// it out twice - the burner keeps the destination payout and gets the
    /// burned units back. The row now records the delivery, and the sweep
    /// refuses a delivered burn for the whole of its retention window, not
    /// only while the status happens to say `Unlocked`.
    #[test]
    fn a_delivered_burn_is_never_refunded_by_the_expiry_sweep() {
        let mut bridge = BridgeState::new();
        let asset = AssetId(hash_fields_bytes(&[b"delivered-burn"]));
        let owner = Address::from([1u8; 32]);
        let recipient = Address::from([2u8; 32]);
        bridge.register_asset(asset, 1).unwrap();
        let (transfer, event) = bridge
            .lock(1, 2, 10, 0, asset, owner, recipient, 100, 50)
            .unwrap();
        let id = transfer.message_id;
        bridge.mint(&event.message.unwrap(), 0).unwrap();
        bridge
            .burn_with_event(id, 2, 20, 0, 200, [0u8; 20])
            .unwrap();
        bridge.record_burn_debit(&id, Bud::new(100));

        // The relayer delivers: the owner is paid on the source domain.
        bridge.unlock(id, 2, 120).unwrap();
        assert_eq!(
            bridge.transfer(&id).unwrap().delivered_height,
            Some(120),
            "delivery must be recorded on the row"
        );

        // The expiry passes. Nothing is refunded: the amount already left.
        assert!(
            bridge.sweep_expired_locks(200).is_empty(),
            "a delivered burn must not be refunded as well"
        );
        assert_eq!(
            bridge.transfer(&id).unwrap().status,
            BridgeStatus::Unlocked { domain: 1 }
        );
    }

    /// Delivery and the refund cannot both reach a burn, in either order.
    ///
    /// The sweep refunds at `expiry_height`; a delivery that would land after
    /// the same height is refused, so the refund is the last word and the
    /// owner is not paid a second time through a late message.
    #[test]
    fn a_burn_cannot_be_delivered_after_its_expiry() {
        let mut bridge = BridgeState::new();
        let asset = AssetId(hash_fields_bytes(&[b"late-delivery"]));
        let owner = Address::from([1u8; 32]);
        let recipient = Address::from([2u8; 32]);
        bridge.register_asset(asset, 1).unwrap();
        let (transfer, event) = bridge
            .lock(1, 2, 10, 0, asset, owner, recipient, 100, 50)
            .unwrap();
        let id = transfer.message_id;
        bridge.mint(&event.message.unwrap(), 0).unwrap();
        bridge
            .burn_with_event(id, 2, 20, 0, 200, [0u8; 20])
            .unwrap();
        bridge.record_burn_debit(&id, Bud::new(100));

        let error = bridge
            .unlock(id, 2, 201)
            .expect_err("a message past its expiry must not unlock");
        assert!(
            error.0.contains("expired before delivery"),
            "the refusal must name the expiry, got: {error:?}"
        );
        // The refund owns the transfer, and it is the only payout.
        assert_eq!(
            bridge.sweep_expired_locks(201),
            vec![(recipient, Bud::new(100))]
        );
        assert!(bridge.transfer(&id).unwrap().delivered_height.is_none());
    }

    /// The state machine refuses a lock with no expiry, and never compares the
    /// expiry, a hub height, with the height of the source domain.
    #[test]
    fn lock_requires_a_real_expiry() {
        let mut bridge = BridgeState::new();
        let a = AssetId(hash_fields_bytes(&[b"EXPIRY"]));
        let owner = Address::from([1u8; 32]);
        let recipient = Address::from([2u8; 32]);
        bridge.register_asset(a, 1).unwrap();
        let zero = bridge.lock(1, 2, 100, 0, a, owner, recipient, 10, 0);
        assert!(zero.is_err());
        assert!(
            zero.unwrap_err().to_string().contains("expiry must be set"),
            "zero expiry must be refused"
        );
        bridge
            .lock(1, 2, 900_000, 0, a, owner, recipient, 10, 50)
            .expect("a domain of any height");
    }

    /// The burn commits the Ethereum destination and
    /// nothing can claim a different one.
    #[test]
    fn burn_commits_the_ethereum_destination() {
        let mut bridge = BridgeState::new();
        let a = AssetId(hash_fields_bytes(&[b"DEST"]));
        let owner = Address::from([1u8; 32]);
        let recipient = Address::from([2u8; 32]);
        bridge.register_asset(a, 1).unwrap();
        let (transfer, event) = bridge
            .lock(1, 2, 100, 0, a, owner, recipient, 10, 500)
            .unwrap();
        let id = transfer.message_id;
        bridge.mint(&event.message.unwrap(), 101).unwrap();
        bridge
            .burn_with_event(id, 2, 200, 0, 500, [9u8; 20])
            .unwrap();
        assert_eq!(
            bridge.get_transfer(&id).unwrap().recipient_eth,
            Some([9u8; 20])
        );
    }

    /// A message minted after its expiry is refused,
    /// and the refusal is at the strict boundary.
    #[test]
    fn neg_mint_after_expiry_rejected() {
        let mut bridge = BridgeState::new();
        let a = AssetId(hash_fields_bytes(&[b"MINT-EXP"]));
        let owner = Address::from([1u8; 32]);
        let recipient = Address::from([2u8; 32]);
        bridge.register_asset(a, 1).unwrap();
        let (_, event) = bridge
            .lock(1, 2, 10, 0, a, owner, recipient, 100, 50)
            .unwrap();
        let message = event.message.unwrap();
        // Half-open live window: expiry_height - 1 is the last live block.
        assert!(bridge.mint(&message, 49).is_ok());
        // A fresh transfer arriving at or past expiry_height is refused so it
        // never races the expiry refund sweep.
        let mut bridge2 = BridgeState::new();
        bridge2.register_asset(a, 1).unwrap();
        let (transfer2, event2) = bridge2
            .lock(1, 2, 10, 0, a, owner, recipient, 100, 50)
            .unwrap();
        let message2 = event2.message.unwrap();
        let err = bridge2.mint(&message2, 50).unwrap_err();
        assert!(err.to_string().contains("expired"), "got: {err}");
        assert_eq!(
            bridge2.get_transfer(&transfer2.message_id).unwrap().status,
            BridgeStatus::Locked { domain: 1 }
        );
    }

    /// Out-of-order nonces are refused by the replay
    /// high-water - the later message cannot settle first and lock the
    /// earlier one out silently.
    #[test]
    fn neg_out_of_order_nonce_rejected() {
        let mut bridge = BridgeState::new();
        let a = AssetId(hash_fields_bytes(&[b"NONCE-OOO"]));
        let owner = Address::from([1u8; 32]);
        let recipient = Address::from([2u8; 32]);
        bridge.register_asset(a, 1).unwrap();
        let (t0, e0) = bridge
            .lock(1, 2, 10, 0, a, owner, recipient, 10, 500)
            .unwrap();
        let (t1, e1) = bridge
            .lock(1, 2, 11, 1, a, owner, recipient, 10, 500)
            .unwrap();
        let m0 = e0.message.unwrap();
        let m1 = e1.message.unwrap();
        assert!(m0.nonce < m1.nonce);
        // The later message settles first...
        bridge.mint(&m1, 12).unwrap();
        // ...and the earlier one is then refused.
        let err = bridge.mint(&m0, 13).unwrap_err();
        assert!(err.to_string().contains("already processed"), "got: {err}");
        assert_eq!(
            bridge.get_transfer(&t0.message_id).unwrap().status,
            BridgeStatus::Locked { domain: 1 }
        );
        assert_eq!(
            bridge.get_transfer(&t1.message_id).unwrap().status,
            BridgeStatus::Minted { domain: 2 }
        );
    }

    /// The full cycle conserves the amount - one lock
    /// becomes one mint becomes one burn becomes one unlock, and never two
    /// live rows of the same value.
    #[test]
    fn full_cycle_conserves_the_amount() {
        let mut bridge = BridgeState::new();
        let a = AssetId(hash_fields_bytes(&[b"CONSERVE"]));
        let owner = Address::from([1u8; 32]);
        let recipient = Address::from([2u8; 32]);
        bridge.register_asset(a, 1).unwrap();
        let (transfer, event) = bridge
            .lock(1, 2, 10, 0, a, owner, recipient, 100, 500)
            .unwrap();
        let id = transfer.message_id;
        let message = event.message.unwrap();
        bridge.mint(&message, 12).unwrap();
        let burn_event = bridge
            .burn_with_event(id, 2, 20, 0, 500, [9u8; 20])
            .unwrap();
        let burn_msg = burn_event.message.unwrap();
        // The unlock originates from the burn domain (2), not the lock source.
        bridge
            .unlock(id, 2, 30)
            .expect("unlock after verified burn");
        // The single row holds the whole amount through every status.
        assert_eq!(bridge.get_transfer(&id).unwrap().amount.get(), 100);
        assert!(matches!(
            bridge.get_transfer(&id).unwrap().status,
            BridgeStatus::Unlocked { .. }
        ));
        // The burn message is correlated to the SAME transfer - nothing
        // minted a second row under a new id.
        assert_eq!(burn_msg.correlation_id, Some(id));
        assert!(bridge.get_transfer(&burn_msg.message_id).is_none());
    }

    #[test]
    fn bridge_root_commits_recipient_eth_destination() {
        let mut bridge_a = BridgeState::new();
        let a = AssetId(hash_fields_bytes(&[b"DEST_ROOT"]));
        let owner = Address::from([1u8; 32]);
        let recipient = Address::from([2u8; 32]);
        bridge_a.register_asset(a, 1).unwrap();
        let (transfer, event) = bridge_a
            .lock(1, 2, 10, 0, a, owner, recipient, 100, 500)
            .unwrap();
        let id = transfer.message_id;
        let message = event.message.unwrap();
        bridge_a.mint(&message, 12).unwrap();
        let mut bridge_b = bridge_a.clone();
        bridge_a
            .burn_with_event(id, 2, 20, 0, 500, [0x11; 20])
            .unwrap();
        bridge_b
            .burn_with_event(id, 2, 20, 0, 500, [0x22; 20])
            .unwrap();
        assert_ne!(bridge_a.root(), bridge_b.root());
    }

    #[test]
    fn unwind_lock_removes_empty_expiry_bucket() {
        let mut bridge = BridgeState::new();
        let asset = AssetId(hash_fields_bytes(&[b"unwind-lock-bucket-cleanup"]));
        let owner = Address::from([3u8; 32]);
        let recipient = Address::from([4u8; 32]);
        bridge.register_asset(asset, 1).unwrap();
        let (transfer, _) = bridge
            .lock(1, 2, 10, 0, asset, owner, recipient, 100, 99)
            .unwrap();
        assert!(bridge.expiry_queue.contains_key(&99));
        bridge.unwind_lock(&transfer.message_id);
        assert!(!bridge.expiry_queue.contains_key(&99));
    }

    #[test]
    fn mint_and_unlock_refuse_exact_expiry_height_boundary() {
        let mut bridge = BridgeState::new();
        let asset_a = AssetId(hash_fields_bytes(&[b"exact-expiry-mint"]));
        let asset_b = AssetId(hash_fields_bytes(&[b"exact-expiry-unlock"]));
        let owner = Address::from([0x31; 32]);
        let recipient = Address::from([0x32; 32]);
        bridge.register_asset(asset_a, 1).unwrap();
        bridge.register_asset(asset_b, 1).unwrap();

        let (_, lock_ev_a) = bridge
            .lock(1, 2, 10, 0, asset_a, owner, recipient, 200, 50)
            .unwrap();
        let lock_msg_a = lock_ev_a.message.unwrap();
        let mint_err = bridge
            .mint(&lock_msg_a, 50)
            .expect_err("mint at current_height == expiry_height must be refused");
        assert!(mint_err.0.contains("expired"), "got: {mint_err:?}");

        let (transfer_b, lock_ev_b) = bridge
            .lock(1, 2, 10, 1, asset_b, owner, recipient, 200, 50)
            .unwrap();
        bridge.mint(&lock_ev_b.message.unwrap(), 49).unwrap();
        bridge
            .burn_with_event(transfer_b.message_id, 2, 50, 0, 120, [0xCD; 20])
            .unwrap();
        bridge.record_burn_debit(&transfer_b.message_id, Bud::new(190));
        let unlock_err = bridge
            .unlock(transfer_b.message_id, 2, 120)
            .expect_err("unlock at settled_height == expiry_height must be refused");
        assert!(unlock_err.0.contains("expired"), "got: {unlock_err:?}");
    }

    #[test]
    fn apply_burn_refuses_unbounded_caller_horizon_and_marks_dirty() {
        let mut state = crate::core::account::AccountState::new();
        state.current_block_height = 100;
        let owner = Address::from([0x41; 32]);
        let recipient = Address::from([0x42; 32]);
        let asset = AssetId(hash_fields_bytes(&[b"apply-burn-horizon-dirty"]));
        state.bridge_state.register_asset(asset, 1).unwrap();
        let (transfer, lock_ev) = state
            .bridge_state
            .lock(1, 2, 10, 0, asset, owner, recipient, 1_000, 500)
            .unwrap();
        state
            .bridge_state
            .mint(&lock_ev.message.unwrap(), 20)
            .unwrap();
        state.add_balance(&recipient, 2_000);
        let row =
            crate::domain::default_domain(2, crate::domain::ConsensusKind::PoS, 1338, "pos", 0);
        state.settlement.domains.register(row).unwrap();
        state.clear_dirty();

        let immortal = super::BridgeBurnParams {
            message_id: transfer.message_id,
            domain: 2,
            domain_height: u64::MAX - 10,
            event_index: 0,
            expiry_height: u64::MAX - 5,
            recipient_eth: [0; 20],
        };
        let err = super::apply_burn_to_state(&mut state, &immortal, recipient)
            .expect_err("caller-picked domain_height near u64::MAX must not create immortal burn");
        assert!(err.contains("expiry"), "got: {err}");
        assert_eq!(state.dirty_account_count(), 0);

        let valid = super::BridgeBurnParams {
            domain_height: 100,
            expiry_height: 500,
            ..immortal
        };
        super::apply_burn_to_state(&mut state, &valid, recipient).expect("bounded burn succeeds");
        assert!(
            state.dirty_account_count() >= 1,
            "apply_burn_to_state must mark the debited burner account dirty"
        );
    }
}
