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
//! 3. the half certificate's anchor parts sit among those entries, in order;
//! 4. the half certificate extends the client's last certificate, binds the
//!    lane sets the client holds and carries two thirds of its lane's live
//!    weight over the floor of live members.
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

use crate::consensus::ldf::heir::HeirConfig;
use crate::consensus::ldf::lanes::LaneSet;
use crate::consensus::ldf::params::LdfParams;
use crate::consensus::ldf::sig::Lane;
use crate::consensus::ldf::succession::{
    heir_acc, verify_heir_log, HalfCertificate, HeirCursor, HeirSync,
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
    /// The one-lane half certificate.
    pub half: HalfCertificate,
    /// The part size its anchor was written with.
    pub part_bytes: u32,
    /// The heir ledger's proof and every entry after the client's cursor.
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
    /// The client's cursor after the proof's entries.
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
    let sync = &proof.sync;
    // 2. No gap: the entries continue the cursor exactly.
    let added = sync
        .count
        .checked_sub(trust.cursor.count)
        .ok_or("the ledger proof is behind the client's cursor")?;
    if usize::try_from(added).ok() != Some(sync.entries.len()) {
        return Err(format!(
            "the proof carries {} entries for {added} ledger positions: an entry is skipped",
            sync.entries.len()
        ));
    }
    let acc = sync
        .entries
        .iter()
        .fold(trust.cursor.acc, |acc, entry| heir_acc(&acc, entry));
    if acc != sync.acc {
        return Err("the entries do not replay to the ledger's digest".into());
    }
    // 1. The ledger itself, against the heir root the client trusts.
    verify_heir_log(sync, trust.heir, trust.heir_root, trust.chain_id)
        .map_err(|e| format!("the heir ledger proof: {e:?}"))?;
    // 3. The anchor's parts, in order, among the entries.
    let half = &proof.half;
    let parts = half.entries(
        trust.chain_id,
        usize::try_from(proof.part_bytes).unwrap_or(usize::MAX),
    )?;
    let first = sync
        .entries
        .windows(parts.len().max(1))
        .position(|window| window == parts.as_slice())
        .ok_or("the half certificate is not anchored in the ledger entries")?;
    let sequence = trust
        .cursor
        .count
        .saturating_add((first + parts.len()) as u64);
    // 4. The half certificate itself.
    let subject = &half.subject;
    let params = LdfParams::for_chain(trust.chain_id);
    let floor = LdfParams::min_live_lane_members(trust.chain_id);
    if subject.chain_id != trust.chain_id || subject.policy_id != params.finality_policy_id {
        return Err("the half certificate names another chain or policy".into());
    }
    if subject.prev_certificate != trust.prev_certificate || subject.height <= trust.tip_height {
        return Err("the half certificate does not extend the client's last certificate".into());
    }
    if subject.lane_set_roots.lane_a != trust.lane_a.root()
        || subject.lane_set_roots.lane_b != trust.lane_b.root()
    {
        return Err("the half certificate binds other lane sets".into());
    }
    let set = match half.lane {
        Lane::A => trust.lane_a,
        Lane::B => trust.lane_b,
    };
    let live = set.live_view(subject.height, trust.dead_schemes);
    let live_members = live.members.values().filter(|m| m.weight > 0).count();
    crate::core::constitution::guard::check_lane_counted(live_members, floor)
        .map_err(|e| format!("the signing lane: {e:?}"))?;
    crate::consensus::ldf::certificate::verify_lane(
        half.lane,
        &live,
        subject.height,
        &subject.message(half.lane),
        &half.signatures,
        LaneSet::reaches_two_thirds,
    )
    .map_err(|e| format!("the half certificate: {e:?}"))?;
    Ok(VerifiedSuccession {
        height: subject.height,
        digest: half.digest(),
        lane: half.lane,
        sequence,
        grade: FinalityGrade::Succession,
        cursor: HeirCursor {
            count: sync.count,
            acc: sync.acc,
        },
    })
}

/// A return the client accepted.
///
/// exposed for: what the return check returns.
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
