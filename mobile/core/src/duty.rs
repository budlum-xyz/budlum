//! Duty engine: the production path of the mobile core.

use crate::custody::{custody_proofs_digest, Audit, CustodyProof, CustodyProofBatch};
use crate::error::CoreError;
use crate::handover::{fetch_from_holders, fetch_verified_from_holders, Holder, ShareSource};
use crate::policy::Policy;
use crate::presence::{network_hint_ipv4, PresenceSignal, ResumeValidator, ValidatorClass};
use crate::quota::{below_floor, QUOTA_MIN_BYTES};
use crate::relay::{RelayOffer, RelayPool};
use crate::store::{AssignedShare, ShareId, ShareStore};

/// Testnet chain id.
pub const TESTNET_CHAIN_ID: u64 = 45_261;

/// The most objects one acknowledgement batch names; the chain refuses more.
pub const MAX_ACK_BATCH: usize = 1_024;

/// Fold every acknowledgement in `duties` into strictly ascending batches of
/// at most [`MAX_ACK_BATCH`] objects, one duty transaction each, placed where
/// the first acknowledgement stood. Other duties keep their order.
#[must_use]
pub fn batch_acks(duties: Vec<DutyTx>) -> Vec<DutyTx> {
    let mut objects = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(duties.len());
    let mut at = None;
    for duty in duties {
        match duty {
            DutyTx::CustodyAck { object, .. } => {
                objects.insert(object);
                at.get_or_insert(out.len());
            }
            DutyTx::CustodyAckBatch { objects: batch } => {
                objects.extend(batch);
                at.get_or_insert(out.len());
            }
            other => out.push(other),
        }
    }
    let Some(at) = at else {
        return out;
    };
    let objects: Vec<[u8; 32]> = objects.into_iter().collect();
    let batches: Vec<DutyTx> = objects
        .chunks(MAX_ACK_BATCH)
        .map(|chunk| DutyTx::CustodyAckBatch {
            objects: chunk.to_vec(),
        })
        .collect();
    out.splice(at..at, batches);
    out
}

/// A duty-lane transaction this core wants the host to submit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DutyTx {
    /// Confirm the signer's shares of an object.
    CustodyAck {
        /// Object key.
        object: [u8; 32],
        /// Local share id that was accepted.
        share: ShareId,
    },
    /// Confirm many held objects in one duty transaction: keys strictly
    /// ascending, at most [`MAX_ACK_BATCH`].
    CustodyAckBatch {
        /// Object keys, strictly ascending.
        objects: Vec<[u8; 32]>,
    },
    /// Custody rule 2: confirm every share placed with the signer in one
    /// epoch, but those of `except`.
    CustodyAckEpoch {
        /// The placement epoch.
        epoch: u64,
        /// Objects the phone did not receive, strictly ascending.
        except: Vec<[u8; 32]>,
    },
    /// Answer open audits.
    CustodyProofBatch(CustodyProofBatch),
    /// Custody rule 2: answer open audits. The proofs go in the
    /// transaction's witness and the body carries their digest.
    CustodyAnswers {
        /// The `(object, segment)` of each answer, strictly ascending.
        answers: Vec<([u8; 32], u64)>,
        /// [`custody_proofs_digest`] of `proofs`.
        proofs_digest: [u8; 32],
        /// One proof an answer, in its order.
        proofs: Vec<CustodyProof>,
    },
    /// Presence for one window.
    Presence(PresenceSignal),
    /// Restore a suspended validator one epoch later.
    Resume(ResumeValidator),
    /// Drop shares and lower the quota. Not a penalty.
    ReleaseShares {
        /// Released shares.
        shares: Vec<ShareId>,
    },
}

/// Last audit this core answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastAudit {
    /// No audit yet.
    None,
    /// Proof verified against the stored root.
    Passed,
    /// The core had no matching share.
    Missed,
}

/// Connection state the status panel shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Connection {
    /// No relay bound.
    Down,
    /// Bound to this relay.
    Relay(RelayOffer),
}

/// Snapshot for the persistent notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreStatus {
    /// Whether the duty loop is running.
    pub running: bool,
    /// Bytes currently stored.
    pub stored_bytes: u64,
    /// Current quota.
    pub quota_bytes: u64,
    /// Last audit result.
    pub last_audit: LastAudit,
    /// Connection.
    pub connection: Connection,
}

/// The mobile validator core.
#[derive(Debug)]
pub struct MobileCore {
    policy: Policy,
    store: ShareStore,
    relays: RelayPool,
    available_bytes: u64,
    running: bool,
    last_audit: LastAudit,
    owner: [u8; 32],
    class: ValidatorClass,
    chain_id: u64,
    pending: Vec<DutyTx>,
}

impl MobileCore {
    /// A stopped core with the default policy and the given owner and relays.
    #[must_use]
    pub fn new(
        owner: [u8; 32],
        class: ValidatorClass,
        relays: Vec<RelayOffer>,
        available_bytes: u64,
    ) -> Self {
        let mut policy = Policy::default();
        if let Some(cap) = class.max_custody_quota_bytes() {
            policy.quota_bytes = policy.quota_bytes.min(cap).max(QUOTA_MIN_BYTES);
        }
        Self {
            policy,
            store: ShareStore::new(),
            relays: RelayPool::new(relays),
            available_bytes,
            running: false,
            last_audit: LastAudit::None,
            owner,
            class,
            chain_id: TESTNET_CHAIN_ID,
            pending: Vec::new(),
        }
    }

    /// Start the duty loop.
    pub fn start(&mut self) {
        self.running = true;
    }

    /// Stop the duty loop. Shares stay on disk until [`Self::leave`].
    pub fn stop(&mut self) {
        self.running = false;
    }

    /// Panel snapshot.
    #[must_use]
    pub fn status(&self) -> CoreStatus {
        CoreStatus {
            running: self.running,
            stored_bytes: self.store.stored_bytes(),
            quota_bytes: self.policy.quota_bytes,
            last_audit: self.last_audit,
            connection: self
                .relays
                .current()
                .cloned()
                .map_or(Connection::Down, Connection::Relay),
        }
    }

    /// Replace the policy. Thermal pause cannot be cleared.
    ///
    /// # Errors
    ///
    /// [`CoreError`] when the quota is out of range, or above the class cap
    /// (8 GiB for an opportunistic validator).
    pub fn set_policy(&mut self, policy: Policy) -> Result<(), CoreError> {
        if !policy.thermal_pause {
            return Err(CoreError::new(
                "mobile_thermal_pause_locked",
                "the thermal pause cannot be disabled",
            ));
        }
        if matches!(
            policy.network,
            crate::policy::NetworkPolicy::Metered { daily_cap_mb: 0 }
        ) {
            return Err(CoreError::new(
                "mobile_metered_cap_zero",
                "a metered network policy requires a non-zero daily cap",
            ));
        }
        let cap = self.class.max_custody_quota_bytes();
        if cap.is_some_and(|cap| policy.quota_bytes > cap) {
            return Err(CoreError::new(
                "mobile_quota_above_class_cap",
                "an opportunistic validator's quota is at most 8 GiB",
            ));
        }
        let mut next = Policy::default();
        next.set_quota(policy.quota_bytes)?;
        next.network = policy.network;
        next.power = policy.power;
        next.serve_symbols = policy.serve_symbols;
        let released = self.release_until_quota(next.quota_bytes);
        self.policy = next;
        if !released.is_empty() {
            self.pending
                .push(DutyTx::ReleaseShares { shares: released });
        }
        Ok(())
    }

    /// Accept an assigned share and return the `CustodyAck` duty.
    ///
    /// # Errors
    ///
    /// [`CoreError`] when the quota would be exceeded, the floor is already
    /// breached and leave is required, or the leaf does not match.
    pub fn accept_share(&mut self, assigned: AssignedShare) -> Result<DutyTx, CoreError> {
        if let Some(tx) = self.release_for_floor() {
            self.pending.push(tx);
        }
        if below_floor(self.available_bytes) {
            return Err(CoreError::new(
                "mobile_free_space_floor",
                "free space is below 2 GB; the core released shares and will not accept more",
            ));
        }
        let incoming =
            crate::store::share_retained_bytes(assigned.symbol.len(), assigned.placed.len());
        if self
            .available_bytes
            .checked_sub(incoming)
            .is_none_or(below_floor)
        {
            return Err(CoreError::new(
                "mobile_free_space_floor",
                "accepting this share would reduce free space below 2 GB",
            ));
        }
        let record = self.store.accept(assigned, self.policy.quota_bytes)?;
        self.available_bytes = self.available_bytes.saturating_sub(incoming);
        Ok(DutyTx::CustodyAck {
            object: record.object,
            share: record.id,
        })
    }

    /// Answer an audit for `object`. Segment and position are scoped to an
    /// object, so the host must supply the object associated with the audit.
    /// The proof is checked against the stored symbol root before it leaves
    /// the core; that self-check does not authenticate the root.
    ///
    /// # Errors
    ///
    /// [`CoreError`] when the share is missing or the proof does not verify.
    pub fn answer_audit(&mut self, object: [u8; 32], audit: Audit) -> Result<DutyTx, CoreError> {
        match self.store.answer(&object, &audit) {
            Ok(proof) => {
                if let Some(share) = self.store.matching_audit(&object, &audit) {
                    proof.verify(&audit, &share.proof_context()).map_err(|_| {
                        CoreError::new(
                            "mobile_audit_self_check",
                            "a proof this core built did not verify",
                        )
                    })?;
                }
                self.last_audit = LastAudit::Passed;
                Ok(DutyTx::CustodyProofBatch(CustodyProofBatch {
                    proofs: vec![(object, proof)],
                }))
            }
            Err(err) => {
                self.last_audit = LastAudit::Missed;
                Err(err)
            }
        }
    }

    /// The one acknowledgement of `epoch`: `placed` are the objects the chain
    /// placed with this phone in it, and those it holds nothing of are
    /// excepted.
    ///
    /// # Errors
    ///
    /// [`CoreError`] when more than [`MAX_ACK_BATCH`] objects are missing.
    pub fn acknowledge_epoch(&self, epoch: u64, placed: &[[u8; 32]]) -> Result<DutyTx, CoreError> {
        let missing: std::collections::BTreeSet<[u8; 32]> = placed
            .iter()
            .filter(|object| !self.store.holds(object))
            .copied()
            .collect();
        if missing.len() > MAX_ACK_BATCH {
            return Err(CoreError::new(
                "mobile_ack_too_many_missing",
                "an epoch acknowledgement excepts at most 1024 objects",
            ));
        }
        Ok(DutyTx::CustodyAckEpoch {
            epoch,
            except: missing.into_iter().collect(),
        })
    }

    /// Answer open audits under custody rule 2 with one transaction, each
    /// proof checked against the stored root first. An audit this phone has
    /// no share for is left out and shows as missed.
    ///
    /// # Errors
    ///
    /// [`CoreError`] when nothing can be answered or a proof fails its check.
    pub fn answer_audits(&mut self, audits: &[([u8; 32], Audit)]) -> Result<DutyTx, CoreError> {
        let mut by_answer = std::collections::BTreeMap::new();
        let mut missed = false;
        for (object, audit) in audits {
            let Some(share) = self.store.matching_audit(object, audit) else {
                missed = true;
                continue;
            };
            let context = share.proof_context();
            let proof = self.store.answer(object, audit)?;
            proof.verify(audit, &context).map_err(|_| {
                CoreError::new(
                    "mobile_audit_self_check",
                    "a proof this core built did not verify",
                )
            })?;
            by_answer.insert((*object, audit.segment), proof);
        }
        self.last_audit = if missed {
            LastAudit::Missed
        } else {
            LastAudit::Passed
        };
        if by_answer.is_empty() {
            return Err(CoreError::new(
                "mobile_audit_unknown_share",
                "no stored share matches these audits",
            ));
        }
        let (answers, proofs): (Vec<_>, Vec<_>) = by_answer.into_iter().unzip();
        Ok(DutyTx::CustodyAnswers {
            answers,
            proofs_digest: custody_proofs_digest(&proofs),
            proofs,
        })
    }

    /// Presence signal for `window`, signed by `sign`.
    pub fn presence_signal<F>(&self, window: u64, ipv4: [u8; 4], sign: F) -> DutyTx
    where
        F: FnOnce(&[u8; 32]) -> Vec<u8>,
    {
        let signal = PresenceSignal::sign(
            self.owner.into(),
            self.chain_id,
            window,
            self.class,
            network_hint_ipv4(ipv4),
            sign,
        );
        DutyTx::Presence(signal)
    }

    /// `ResumeValidator` for this owner.
    #[must_use]
    pub fn resume(&self) -> DutyTx {
        DutyTx::Resume(ResumeValidator { owner: self.owner })
    }

    /// Leave: release every share and stop. Not a penalty.
    pub fn leave(&mut self) -> DutyTx {
        let mut shares = Vec::new();
        while let Some(id) = self.store.largest_id() {
            if let Some(n) = self.store.release(id) {
                self.available_bytes = self.available_bytes.saturating_add(n);
                shares.push(id);
            } else {
                break;
            }
        }
        self.running = false;
        DutyTx::ReleaseShares { shares }
    }

    /// Switch relay after a drop.
    pub fn on_relay_drop(&mut self) -> Option<RelayOffer> {
        self.relays.on_drop().cloned()
    }

    /// Fetch a symbol, failing over after two seconds of silence.
    ///
    /// # Errors
    ///
    /// [`CoreError`] when every holder is silent.
    pub fn fetch_symbol<S: ShareSource>(
        &self,
        holders: &[Holder],
        source: &S,
    ) -> Result<Vec<u8>, CoreError> {
        fetch_from_holders(holders, source)
    }

    /// Fetch a symbol verified against its committed Merkle leaf and length,
    /// failing over across silent, corrupted, or zero-truncated holders.
    ///
    /// # Errors
    ///
    /// [`CoreError`] when the expected length is invalid, all holders are
    /// silent, or no responding holder matches `expected_leaf` and `expected_len`.
    pub fn fetch_verified_symbol<S: ShareSource>(
        &self,
        holders: &[Holder],
        expected_leaf: &[u8; 32],
        expected_len: usize,
        source: &S,
    ) -> Result<Vec<u8>, CoreError> {
        fetch_verified_from_holders(holders, expected_leaf, expected_len, source)
    }

    // Drop the largest shares first so a quota reduction is immediately
    // reflected in the store. The caller queues the corresponding duty.
    fn release_until_quota(&mut self, quota: u64) -> Vec<ShareId> {
        let mut released = Vec::new();
        while self.store.stored_bytes() > quota {
            let Some(id) = self.store.largest_id() else {
                break;
            };
            let Some(size) = self.store.release(id) else {
                break;
            };
            self.available_bytes = self.available_bytes.saturating_add(size);
            released.push(id);
        }
        released
    }

    /// Release largest shares until free space is at least 2 GB, and lower
    /// the quota to the bytes that remain, subject to the 1 GiB minimum.
    /// Returns the duty if anything was released.
    pub fn release_for_floor(&mut self) -> Option<DutyTx> {
        if !below_floor(self.available_bytes) {
            return None;
        }
        let mut released = Vec::new();
        while below_floor(self.available_bytes) {
            let Some(id) = self.store.largest_id() else {
                break;
            };
            match self.store.release(id) {
                Some(n) => {
                    self.available_bytes = self.available_bytes.saturating_add(n);
                    released.push(id);
                }
                None => break,
            }
        }
        self.policy.quota_bytes = self
            .store
            .stored_bytes()
            .min(self.policy.quota_bytes)
            .max(QUOTA_MIN_BYTES);
        if released.is_empty() {
            None
        } else {
            Some(DutyTx::ReleaseShares { shares: released })
        }
    }

    /// Duties produced as a side effect (floor releases) since the last drain.
    /// The host submits them on the duty lane.
    pub fn drain_duties(&mut self) -> Vec<DutyTx> {
        core::mem::take(&mut self.pending)
    }

    /// Update host-measured free space and queue any required floor releases.
    pub fn set_available_bytes(&mut self, available_bytes: u64) {
        self.available_bytes = available_bytes;
        if let Some(tx) = self.release_for_floor() {
            self.pending.push(tx);
        }
    }

    /// Current free space as the core sees it.
    #[must_use]
    pub fn available_bytes(&self) -> u64 {
        self.available_bytes
    }

    /// Current policy.
    #[must_use]
    pub fn policy(&self) -> Policy {
        self.policy
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custody::symbol_leaf;
    use crate::quota::FREE_SPACE_FLOOR_BYTES;

    #[test]
    fn acknowledgements_leave_the_phone_as_one_ascending_batch() {
        let ack = |b: u8| DutyTx::CustodyAck {
            object: [b; 32],
            share: ShareId(0),
        };
        let release = DutyTx::ReleaseShares { shares: Vec::new() };
        let folded = batch_acks(vec![ack(9), release.clone(), ack(3), ack(9)]);
        assert_eq!(
            folded,
            vec![
                DutyTx::CustodyAckBatch {
                    objects: vec![[3; 32], [9; 32]]
                },
                release
            ]
        );
        let many: Vec<DutyTx> = (0..=u16::try_from(MAX_ACK_BATCH).unwrap_or(u16::MAX))
            .map(|i| {
                let mut object = [0u8; 32];
                object[..2].copy_from_slice(&i.to_be_bytes());
                DutyTx::CustodyAck {
                    object,
                    share: ShareId(0),
                }
            })
            .collect();
        let folded = batch_acks(many);
        assert_eq!(folded.len(), 2, "one past the cap makes a second batch");
        assert!(folded.iter().all(|duty| matches!(
            duty,
            DutyTx::CustodyAckBatch { objects }
                if objects.len() <= MAX_ACK_BATCH && objects.windows(2).all(|w| w[0] < w[1])
        )));
    }

    fn assignment(object: u8, size: usize) -> AssignedShare {
        let symbol = vec![object; size];
        AssignedShare {
            segment_path: Vec::new(),
            object: [object; 32],
            segment: 0,
            esi: 0,
            position: 0,
            placed: vec![(0, symbol_leaf(&symbol))],
            symbol,
        }
    }

    #[test]
    fn quota_reduction_releases_largest_shares_and_restores_space() {
        let mut core = MobileCore::new(
            [0; 32],
            ValidatorClass::Mobile,
            Vec::new(),
            FREE_SPACE_FLOOR_BYTES + 1_000,
        );
        core.accept_share(assignment(1, 100)).expect("first");
        let DutyTx::CustodyAck { share: largest, .. } =
            core.accept_share(assignment(2, 200)).expect("second")
        else {
            panic!("expected an acknowledgement");
        };
        let first_size = crate::store::share_retained_bytes(100, 1);
        let second_size = crate::store::share_retained_bytes(200, 1);
        assert_eq!(core.status().stored_bytes, first_size + second_size);
        let released = core.release_until_quota(first_size);
        assert_eq!(released, vec![largest]);
        assert_eq!(core.status().stored_bytes, first_size);
        assert_eq!(
            core.available_bytes(),
            FREE_SPACE_FLOOR_BYTES + 1_000 - first_size
        );
        assert!(core.release_until_quota(first_size).is_empty());
    }

    #[test]
    fn a_phone_acknowledges_an_epoch_and_excepts_what_it_lacks() {
        let mut core = MobileCore::new(
            [0; 32],
            ValidatorClass::Mobile,
            Vec::new(),
            FREE_SPACE_FLOOR_BYTES + 10_000,
        );
        core.accept_share(assignment(2, 100)).expect("held");
        assert_eq!(
            core.acknowledge_epoch(7, &[[9; 32], [2; 32], [1; 32]]),
            Ok(DutyTx::CustodyAckEpoch {
                epoch: 7,
                except: vec![[1; 32], [9; 32]],
            })
        );
    }

    #[test]
    fn a_phone_answers_its_audits_in_one_transaction_and_orders_them() {
        let mut core = MobileCore::new(
            [0; 32],
            ValidatorClass::Mobile,
            Vec::new(),
            FREE_SPACE_FLOOR_BYTES + 10_000,
        );
        let mut second = assignment(2, 200);
        second.segment_path = vec![Some([5; 32]), None];
        core.accept_share(second).expect("held");
        core.accept_share(assignment(1, 100)).expect("held");
        let audit = |sub_block| Audit {
            segment: 0,
            position: 0,
            sub_block,
        };
        let asked = [
            ([2; 32], audit(1)),
            ([1; 32], audit(0)),
            ([3; 32], audit(0)),
        ];
        let Ok(DutyTx::CustodyAnswers {
            answers,
            proofs_digest,
            proofs,
        }) = core.answer_audits(&asked)
        else {
            panic!("the held shares answer");
        };
        assert_eq!(answers, vec![([1; 32], 0), ([2; 32], 0)]);
        assert_eq!(proofs[1].segment_path, vec![Some([5; 32]), None]);
        assert_eq!(proofs_digest, custody_proofs_digest(&proofs));
        assert_eq!(core.status().last_audit, LastAudit::Missed);
        assert!(core.answer_audits(&asked[2..]).is_err());
    }

    /// The node pins the same bytes in `src/tests/bud_proof_witness.rs`.
    #[test]
    fn the_proof_digest_is_the_nodes() {
        let proof = CustodyProof {
            segment: 1,
            esi: 2,
            position: 3,
            sub_block: 4,
            bytes: [5; crate::custody::SUB_BLOCK],
            symbol_path: vec![Some([6; 32]), None],
            root_path: vec![Some([7; 32])],
            segment_root: [8; 32],
            segment_path: vec![None],
        };
        assert_eq!(
            hex::encode(custody_proofs_digest(&[proof])),
            "6abc97fef4cabd1cd25366fd5c6aea1839f465955ef4f9b81bd63bbbbfc29d01"
        );
    }
}
