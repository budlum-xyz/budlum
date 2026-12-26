//! Succession proofs for clients that run no node.
//!
//! In one-lane mode a checkpoint is final at grade `succession`: one lane's
//! two-thirds half certificate, anchored in the heir's ledger. A client that
//! runs no node accepts it only with the canonical proof:
//!
//! 1. the heir ledger's `count` and `acc` open against a root of the heir the
//!    client trusts (an EVM account and storage proof; the fake proof only on
//!    a development chain);
//! 2. the entries the proof carries continue the client's cursor without a
//!    gap: replayed from the cursor, they give exactly that `count` and
//!    `acc`, so a skipped or reordered entry is refused;
//! 3. the anchor entries among them add up to two thirds of the lane's live
//!    weight over the checkpoint, before those of any other checkpoint on the
//!    same parent do;
//! 4. the checkpoint extends the client's last certificate and binds the lane
//!    sets the client holds, over the floor of live members.
//!
//! A half certificate without its ledger proof is never a succession: the
//! same signatures, outside the ledger, are no finality at all.
//!
//! What the client does not check is that the other lane was dead: the melt,
//! the alive marks and the heir's clock are the hub's to count. An accepted
//! succession says that two thirds of one lane signed the checkpoint and that
//! the heir orders it first, no more; a captured lane can show that for a
//! checkpoint the hub never finalized. Its grade is `succession` for that
//! reason, and a client that holds value waits for the return.
//!
//! The return to two lanes (`verify_return`) is the same anchor proof over
//! a run of full certificates the client verified itself: at least
//! `return_checkpoints` in a row, the anchor on the last of them, and the
//! dead lane counting its floor of live members again.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::consensus::ldf::certificate::CheckpointSubject;
use crate::consensus::ldf::heir::HeirConfig;
use crate::consensus::ldf::lanes::LaneSet;
use crate::consensus::ldf::params::LdfParams;
use crate::consensus::ldf::sig::Lane;
use crate::consensus::ldf::succession::{
    anchor_part, heir_acc, verify_heir_log, AnchorRules, GatheringAnchors, HeirCursor, HeirSync,
};
use crate::consensus::universal_finality::co_finality::FinalityGrade;

/// What the client holds before it reads a succession proof.
#[derive(Debug, Clone)]
pub struct SuccessionTrust<'a> {
    /// The hub chain.
    pub chain_id: u64,
    /// The heir the hub's genesis names.
    pub heir: &'a HeirConfig,
    /// A finalized state root of the heir chain the client trusts (from its
    /// own light client of that chain); `None` admits only the dev proof.
    pub heir_root: Option<[u8; 32]>,
    /// The ledger position the client has replayed.
    pub cursor: HeirCursor,
    /// Lane A's set.
    pub lane_a: &'a LaneSet,
    /// Lane B's set.
    pub lane_b: &'a LaneSet,
    /// The lane schemes the registry disabled (the standby keys sign).
    pub dead_schemes: &'a BTreeSet<u16>,
    /// The digest of the last certificate the client accepted.
    pub prev_certificate: [u8; 32],
    /// Its height.
    pub tip_height: u64,
}

/// A succession as a node exports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuccessionProof {
    /// The checkpoint the surviving lane anchored.
    pub subject: CheckpointSubject,
    /// That lane.
    pub lane: Lane,
    /// The ledger entries that anchor it, with their proof.
    pub sync: HeirSync,
}

/// A succession the client accepted.
///
/// exposed for: what the succession check returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSuccession {
    /// The checkpoint height.
    pub height: u64,
    /// The half certificate's digest: the next `prev_certificate`.
    pub digest: [u8; 32],
    /// The lane that signed.
    pub lane: Lane,
    /// The anchor's ledger position: the count after its last part.
    pub sequence: u64,
    /// The grade: always [`FinalityGrade::Succession`].
    pub grade: FinalityGrade,
    /// The client's cursor after the anchor. What the ledger holds past it is
    /// the next proof's.
    pub cursor: HeirCursor,
}

/// Verify a succession proof against what the client holds.
///
/// # Errors
///
/// The first rule the proof breaks, named.
pub fn verify_succession(
    trust: &SuccessionTrust<'_>,
    proof: &SuccessionProof,
) -> Result<VerifiedSuccession, String> {
    let SuccessionProof {
        subject,
        lane,
        sync,
    } = proof;
    // 2. No gap: the entries continue the cursor exactly.
    sync.follow(&trust.cursor).map_err(|e| e.to_string())?;
    // 1. The ledger itself, against the heir root the client trusts.
    verify_heir_log(sync, trust.heir, trust.heir_root, trust.chain_id)
        .map_err(|e| format!("the heir ledger proof: {e:?}"))?;
    // 4. What the anchor extends and who may sign it.
    let rules = AnchorRules {
        chain_id: trust.chain_id,
        tip: (trust.tip_height, trust.prev_certificate),
        lane_a: trust.lane_a,
        lane_b: trust.lane_b,
        dead_schemes: trust.dead_schemes,
    };
    rules.live(subject, *lane).map_err(str::to_string)?;
    // 3. The first anchor of the lane the ledger completes, counted as the
    // hub counts it: the signatures of each entry add up over their subject.
    let mut gathering = GatheringAnchors::default();
    let mut cursor = trust.cursor.clone();
    for entry in &sync.entries {
        cursor = HeirCursor {
            count: cursor.count.saturating_add(1),
            acc: heir_acc(&cursor.acc, entry),
        };
        let Some(part) = anchor_part(entry).filter(|part| part.lane == *lane) else {
            continue;
        };
        // An entry the hub would void is void here.
        let Ok(Some(half)) = gathering.add(part, &rules, |_, _| true) else {
            continue;
        };
        if half.subject != *subject {
            return Err("the ledger anchors another checkpoint on the same parent first".into());
        }
        return Ok(VerifiedSuccession {
            height: subject.height,
            digest: half.digest(),
            lane: *lane,
            sequence: cursor.count,
            grade: FinalityGrade::Succession,
            cursor,
        });
    }
    Err("the checkpoint is not anchored in the ledger entries with two thirds of its lane".into())
}

/// A return the client accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReturn {
    /// The anchor that closes the run.
    pub anchor: VerifiedSuccession,
    /// The first checkpoint of the joint run.
    pub from: u64,
    /// The last.
    pub to: u64,
}

/// Verify the return to two lanes: `joint` is the run of full certificates
/// (height, digest) the client verified itself since the death, in order,
/// and `proof` the surviving lane's anchor on the last of them.
///
/// # Errors
///
/// The first rule the return breaks, named.
pub fn verify_return(
    trust: &SuccessionTrust<'_>,
    joint: &[(u64, [u8; 32])],
    proof: &SuccessionProof,
) -> Result<VerifiedReturn, String> {
    let params = LdfParams::for_chain(trust.chain_id);
    let step = params.checkpoint_blocks.max(1);
    let (Some(first), Some(last)) = (joint.first(), joint.last()) else {
        return Err("a return needs a joint run of full certificates".into());
    };
    if (joint.len() as u64) < params.return_checkpoints {
        return Err(format!(
            "the joint run holds {} full certificates, the return needs {}",
            joint.len(),
            params.return_checkpoints
        ));
    }
    if joint
        .windows(2)
        .any(|pair| pair[1].0 != pair[0].0.saturating_add(step))
    {
        return Err("the joint run skips a checkpoint".into());
    }
    let anchored = SuccessionTrust {
        prev_certificate: last.1,
        tip_height: last.0,
        ..trust.clone()
    };
    let anchor = verify_succession(&anchored, proof)?;
    let dead = match anchor.lane.other() {
        Lane::A => trust.lane_a,
        Lane::B => trust.lane_b,
    };
    let dead_live = dead
        .live_view(anchor.height, trust.dead_schemes)
        .members
        .values()
        .filter(|m| m.weight > 0)
        .count();
    crate::core::constitution::guard::check_lane_counted(
        dead_live,
        LdfParams::min_live_lane_members(trust.chain_id),
    )
    .map_err(|e| format!("the returning lane: {e:?}"))?;
    Ok(VerifiedReturn {
        anchor: VerifiedSuccession {
            grade: FinalityGrade::Dual,
            ..anchor
        },
        from: first.0,
        to: last.0,
    })
}
