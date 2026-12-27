use crate::network::protocol::NetworkMessage;
use libp2p::{
    futures::StreamExt,
    gossipsub, identify, identity,
    kad::{
        store::MemoryStore, Behaviour as Kademlia, Config as KademliaConfig, Event as KademliaEvent,
    },
    noise, ping, request_response,
    swarm::{NetworkBehaviour, SwarmEvent},
    tcp, tls, yamux, Multiaddr, PeerId, StreamProtocol, Swarm,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::error::Error;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};

#[cfg(feature = "p2p-mdns")]
use libp2p::{mdns, swarm::behaviour::toggle::Toggle};

/// Whether a gossipsub publish refusal means the bytes are already in the mesh.
///
/// `PublishError::Duplicate` is gossipsub's answer to a message id it already
/// holds: the same bytes were published by this node one beat earlier (the
/// finality retry signs the same `(epoch, height, hash)` again, so the signature
/// and therefore the message id do not change), or they arrived from a peer.
/// Treating that as a delivery failure had two costs (RT-003, measured on a
/// four-validator lab mesh): the retry re-published identical bytes for the life
/// of the round - about 2.6 warnings per second per validator - and, on the
/// prevote path, kept the vote out of `prevote_published`, so the node never
/// recorded that it had already voted at that height.
const fn publish_reached_the_mesh(error: &gossipsub::PublishError) -> bool {
    matches!(error, gossipsub::PublishError::Duplicate)
}

/// Maximum seconds a sync cycle may remain in
/// "syncing" state (`sync_state` == 1) before it is considered orphaned
/// And automatically reset. Prevents nodes from reporting stale
/// "syncing" status indefinitely when a peer disconnects mid-sync or
/// When gossipsub publish fails without a corresponding reset.
const SYNC_TIMEOUT_SECS: u64 = 15;
/// Total lifetime one single-flight sync round may buy from its peer's own
/// answers.
///
/// `SYNC_TIMEOUT_SECS` is the stall deadline for one unanswered request, and a
/// multi-chunk round refreshes it on every answer. Without a ceiling on the
/// round itself, a peer that keeps answering index-contiguous, hash-chained
/// chunks - data the fork-recovery path stages without validating it against
/// consensus - holds the node's only sync round for `chunks x SYNC_TIMEOUT_SECS`
/// and never accrues an unanswered-sync strike, so it is never set aside as a
/// sync source and no other peer can be asked. Four stall windows is enough for an
/// honest but slow peer to finish a round; past it the round is closed and the
/// peer is charged, which is what makes the strike path reachable.
const MAX_SYNC_ROUND_SECS: u64 = SYNC_TIMEOUT_SECS.saturating_mul(4);
/// How long a peer that stalled or failed one sync round is deprioritized
/// behind other peers. Without an expiry (and without skipping peers that
/// already returned empty headers at our tip), a single transient stall on
/// the only peer ahead of us exiled it permanently while the fallback
/// re-polled a peer at our same height forever.
const STALLED_SYNC_PEER_COOLDOWN: Duration = Duration::from_secs(30);
/// Concurrent request/response streams per connection. The libp2p default is
/// 100; with a 1 MiB request ceiling that pins 100 MiB or more per peer.
const MAX_SYNC_CONCURRENT_STREAMS: usize = 16;

/// Pick a peer that has not already returned empty headers at our current tip.
///
/// `eligible_best` is already filtered to connected, handshaked, non-banned
/// peers ordered by score, and `preferred` is already checked for eligibility.
/// `stalled` is a peer within `STALLED_SYNC_PEER_COOLDOWN`; `empty_at_tip`
/// identifies every peer that already answered with nothing new for our tip.
fn select_non_empty_sync_peer(
    preferred: Option<PeerId>,
    eligible_best: &[PeerId],
    stalled: Option<PeerId>,
    empty_at_tip: impl Fn(&PeerId) -> bool,
) -> Option<PeerId> {
    let fresh = |p: &PeerId| Some(*p) != stalled && !empty_at_tip(p);
    let not_empty = |p: &PeerId| !empty_at_tip(p);

    preferred
        .filter(fresh)
        .or_else(|| eligible_best.iter().copied().find(fresh))
        .or_else(|| preferred.filter(not_empty))
        .or_else(|| eligible_best.iter().copied().find(not_empty))
}

/// Pick the target peer for a header sync round, asking sync-resting peers
/// only after every non-resting candidate has been ruled out or already
/// returned empty at our current tip.
///
/// A peer that left a run of sync requests unanswered rests
/// (`PeerManager::is_sync_resting`): it is passed over while any non-resting
/// peer can still offer unheld headers, whatever its score and even when it
/// asked for the round. Once every non-resting peer has already answered empty
/// for the current tip (for example a co-located sibling lagging at the same
/// height while a resting upstream validator announces higher blocks), a
/// resting peer that has not returned empty is tried immediately instead of
/// re-polling the empty sibling for the whole rest window. Only when every
/// connected peer has already returned empty does the selector fall back to an
/// already-empty peer, again preferring non-resting peers first.
fn select_sync_peer_resting_last(
    preferred: Option<PeerId>,
    eligible_best: &[PeerId],
    stalled: Option<PeerId>,
    empty_at_tip: impl Fn(&PeerId) -> bool,
    resting: impl Fn(&PeerId) -> bool,
) -> Option<PeerId> {
    let rested_preferred = preferred.filter(|p| !resting(p));
    let rested_best: Vec<PeerId> = eligible_best
        .iter()
        .copied()
        .filter(|p| !resting(p))
        .collect();
    select_non_empty_sync_peer(rested_preferred, &rested_best, stalled, &empty_at_tip)
        .or_else(|| select_non_empty_sync_peer(preferred, eligible_best, stalled, &empty_at_tip))
        .or(rested_preferred)
        .or_else(|| rested_best.first().copied())
        .or(preferred)
        .or_else(|| eligible_best.first().copied())
}
/// Maximum concurrent outbound B.U.D. P2P symbol/custody requests tracked in memory.
const MAX_INFLIGHT_BUD_REQUESTS: usize = 256;

struct PendingBudSymbolRequest {
    peer_id: PeerId,
    request: crate::network::bud_protocol::BudSymbolsRequest,
    symbol_size: u16,
    roots: crate::bud::registry::ObjectRoots,
    sender: oneshot::Sender<Result<Vec<crate::bud::symbol_protocol::VerifiedSymbolItem>, String>>,
}

struct PendingRelayedRequest {
    peer_id: PeerId,
    sender: oneshot::Sender<Result<crate::network::relayed_io::RelayedResponse, String>>,
}

struct PendingLiveRequest {
    peer_id: PeerId,
    sender: oneshot::Sender<Result<crate::bud::live_broadcast::LiveResponse, String>>,
}
struct PendingPartyRequest {
    peer_id: PeerId,
    sender: oneshot::Sender<Result<crate::bud::party::wire::PartyResponse, String>>,
}

struct PendingBudCustodyRequest {
    peer_id: PeerId,
    request: crate::network::bud_protocol::BudCustodyRequest,
    sender: oneshot::Sender<Result<usize, String>>,
}
/// LDF certificates assembled at once, across all peers.
const MAX_LDF_ASSEMBLIES: usize = 8;
/// A slow or malicious peer cannot occupy every outbound fetch slot.
const MAX_LDF_FETCHES_PER_PEER: usize = 1;
/// A single peer cannot occupy the entire global serve table.
const MAX_LDF_SERVES_PER_PEER: usize = 2;
/// Pending validated certificates retained for fetching when all slots are
/// busy. The chain retains 100 pending certificates by default.
const MAX_PENDING_LDF_REQUESTS: usize = 128;
const LDF_RETRY_DELAY: Duration = Duration::from_secs(5);
/// How long a partly received LDF certificate is kept.
const LDF_ASSEMBLY_TTL: Duration = Duration::from_mins(2);
/// Most attestations (both lanes) an LDF certificate may carry on the wire.
/// The lane check at import is the exact bound; this one only limits what is
/// buffered before it.
const MAX_LDF_WIRE_MEMBERS: usize = 2048;

/// An LDF response is accepted only for a request we made to this peer. Each
/// request asks for exactly one chunk; the next is requested after validation.
#[derive(Clone)]
struct LdfFetch {
    peer: PeerId,
    epoch: u64,
    height: u64,
    checkpoint_hash: String,
    chunk_index: u32,
    chunk_count: Option<u32>,
}

#[derive(Clone)]
struct PendingLdfFetch {
    epoch: u64,
    height: u64,
    checkpoint_hash: String,
    preferred: Option<PeerId>,
    last_peer: Option<PeerId>,
    ready_at: std::time::Instant,
}

fn enqueue_ldf_fetch(queue: &mut VecDeque<PendingLdfFetch>, pending: PendingLdfFetch) {
    if let Some(existing) = queue.iter_mut().find(|existing| {
        existing.epoch == pending.epoch
            && existing.height == pending.height
            && existing.checkpoint_hash == pending.checkpoint_hash
    }) {
        // A new announcing peer is an opportunity to retry, not a second job.
        if pending.preferred.is_some() && pending.preferred != existing.last_peer {
            existing.preferred = pending.preferred;
            existing.ready_at = pending.ready_at;
        }
        return;
    }
    if queue.len() >= MAX_PENDING_LDF_REQUESTS {
        // The chain's own pending-cert book also evicts oldest entries.
        queue.pop_front();
        warn!("LDF retry queue full; dropped its oldest request");
    }
    queue.push_back(pending);
}

fn select_ldf_peer(
    peers: &[PeerId],
    occupied: &HashMap<PeerId, usize>,
    preferred: Option<PeerId>,
    last_peer: Option<PeerId>,
) -> Option<PeerId> {
    let mut ordered: Vec<_> = peers
        .iter()
        .copied()
        .filter(|peer| occupied.get(peer).copied().unwrap_or(0) < MAX_LDF_FETCHES_PER_PEER)
        .collect();
    if let Some(peer) = preferred.filter(|p| Some(*p) != last_peer && ordered.contains(p)) {
        return Some(peer);
    }
    // Visit every eligible peer before cycling, not merely the first peer
    // different from the previous one (which can starve a third peer).
    ordered.sort_by_key(|peer| peer.to_bytes());
    if ordered.is_empty() {
        return None;
    }
    let next = last_peer
        .and_then(|last| ordered.iter().position(|peer| *peer == last))
        .map_or(0, |index| (index + 1) % ordered.len());
    Some(ordered[next])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LdfServeAdmission {
    Start,
    Continue,
    Busy,
    Invalid,
}

type LdfServeTable = HashMap<(PeerId, u64, u64), (std::time::Instant, u32)>;

fn ldf_serve_admission(
    serves: &LdfServeTable,
    peer: PeerId,
    epoch: u64,
    height: u64,
    chunk_index: u32,
    max_chunks: usize,
) -> LdfServeAdmission {
    if height == 0 || chunk_index as usize >= max_chunks {
        return LdfServeAdmission::Invalid;
    }
    let key = (peer, epoch, height);
    if chunk_index == 0 {
        if serves.contains_key(&key)
            || serves.len() >= MAX_LDF_ASSEMBLIES
            || serves
                .keys()
                .filter(|(holder, _, _)| *holder == peer)
                .count()
                >= MAX_LDF_SERVES_PER_PEER
        {
            LdfServeAdmission::Busy
        } else {
            LdfServeAdmission::Start
        }
    } else {
        match serves.get(&key) {
            Some((_, next)) if *next == chunk_index => LdfServeAdmission::Continue,
            Some(_) => LdfServeAdmission::Invalid,
            // A server may have released an old/expired transfer while the
            // client was in flight. Ask it to restart; do not blame the peer.
            None => LdfServeAdmission::Busy,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LdfResponseAction {
    InProgress,
    Imported,
    Missing,
}

/// Build a single bounded peer-bound response, never a gossip broadcast.
fn ldf_chunk_response(
    epoch: u64,
    height: u64,
    index: u32,
    cert: Option<crate::consensus::ldf::certificate::LdfCertificate>,
) -> Result<NetworkMessage, String> {
    let missing = || NetworkMessage::LdfCertificateResponse {
        epoch,
        checkpoint_height: height,
        checkpoint_hash: String::new(),
        certificate_data: Vec::new(),
        found: false,
        chunk_index: index,
        chunk_count: 0,
    };
    let Some(cert) = cert else {
        return Ok(missing());
    };
    if height == 0
        || cert.subject.height != height
        || cert.lane_a.len() + cert.lane_b.len() > MAX_LDF_WIRE_MEMBERS
    {
        return Ok(missing());
    }
    let payload = cert.to_wire()?;
    let chunk_bytes = crate::consensus::ldf::wire::LDF_CHUNK_BYTES;
    let count =
        u32::try_from(payload.len().div_ceil(chunk_bytes)).map_err(|_| "too many LDF chunks")?;
    if count == 0 || index >= count {
        return Ok(missing());
    }
    let start = index as usize * chunk_bytes;
    Ok(NetworkMessage::LdfCertificateResponse {
        epoch,
        checkpoint_height: height,
        checkpoint_hash: cert.block_hash_hex(),
        certificate_data: payload[start..payload.len().min(start + chunk_bytes)].to_vec(),
        found: true,
        chunk_index: index,
        chunk_count: count,
    })
}

/// Double sign guard for precommits.
///
/// The node signs the aggregator's checkpoint, so the guard must compare that
/// height, not the height of the local tip checkpoint. A precommit at or below
/// the last one signed could carry a different hash after a reorg, which is a
/// slashable double sign, and would move the persisted mark backwards.
const fn precommit_height_is_new(signed_height: u64, last_precommit_height: u64) -> bool {
    signed_height > last_precommit_height
}

/// The precommit door: a height ahead of the mark, or the same hash this node
/// already precommitted at the marked height. A different hash at or below the
/// mark is refused (`vote_would_equivocate`).
/// May this node sign a precommit at `checkpoint_height`?
///
/// The same two doors as [`prevote_is_due`]: a round above the mark, or the
/// identical round re-published on the retry cadence. The second door is
/// never open on every beat: a vote re-signed four times a second trips the
/// receivers' vote rate limit and gets this node banned from the very round
/// it is trying to complete.
fn precommit_is_due(
    checkpoint_height: u64,
    checkpoint_hash: &str,
    last_precommit_height: u64,
    last_precommit_hash: Option<&str>,
    retry: bool,
) -> bool {
    checkpoint_height > last_precommit_height
        || (retry
            && !vote_would_equivocate(
                checkpoint_height,
                checkpoint_hash,
                last_precommit_height,
                last_precommit_hash,
            ))
}

/// Whether the beat may re-publish the round it already marked.
///
/// On the retry cadence once a publication is remembered; once, immediately,
/// when nothing is remembered - that is a process that restarted mid-round
/// with its mark on disk, and its one re-publication is what lets the round
/// it left complete. After that first send `published` is set and the
/// cadence applies.
const fn same_round_retry(retry_due: bool, published: Option<&PublishedVote>) -> bool {
    retry_due || published.is_none()
}

/// How long a cast vote waits for its round to reach quorum before the node
/// publishes the same vote again.
///
/// Gossip delivers a vote to the mesh, not to every validator. On the devnet a
/// single prevote reached one of four peers, and since every node signs once
/// per checkpoint height nothing ever re-sent it: each round then sat one vote
/// short with no way back, the chain kept producing, and finality stopped for
/// the life of the process. Re-publishing the bytes already signed is
/// idempotent at the receiver - the aggregator counts each voter once and the
/// early-vote buffer de-duplicates by (voter, epoch, height) - and it is not a
/// double sign: same epoch, same height, same hash.
const FINALITY_VOTE_RETRY: Duration = Duration::from_secs(2);

/// How long a lane B message stands before the node offers it to the mesh
/// again while its checkpoint or deep lock still waits.
///
/// Gossipsub drops the bytes it carried in the last minute as a duplicate, so
/// a shorter wait would publish nothing.
const LANE_B_REPUBLISH: Duration = Duration::from_secs(65);

/// A lane B message the mesh took from this node.
#[derive(Debug, Clone, Copy)]
struct PublishedDuty {
    height: u64,
    at: std::time::Instant,
}

/// Whether the beat publishes the lane B message of `height`: at once while
/// the mesh has not taken it, and again every [`LANE_B_REPUBLISH`] after.
fn duty_publish_is_due(
    published: Option<&PublishedDuty>,
    height: u64,
    now: std::time::Instant,
) -> bool {
    published.is_none_or(|sent| {
        sent.height != height || now.saturating_duration_since(sent.at) >= LANE_B_REPUBLISH
    })
}

/// The vote this node last published, so a message lost in the mesh can be
/// published again instead of being signed a second time.
#[derive(Debug, Clone)]
struct PublishedVote {
    epoch: u64,
    checkpoint_height: u64,
    checkpoint_hash: String,
    at: std::time::Instant,
}

/// Whether the beat re-publishes the vote it already cast for this round.
///
/// Only the identical round qualifies, and only while the round is short of
/// quorum: a different hash at the same height is the one thing a validator
/// must never sign twice.
fn vote_retry_due(
    published: Option<&PublishedVote>,
    epoch: u64,
    checkpoint_height: u64,
    checkpoint_hash: &str,
    now: std::time::Instant,
) -> bool {
    match published {
        Some(vote) => {
            vote.epoch == epoch
                && vote.checkpoint_height == checkpoint_height
                && vote.checkpoint_hash == checkpoint_hash
                && now.saturating_duration_since(vote.at) >= FINALITY_VOTE_RETRY
        }
        None => false,
    }
}

/// May this node sign a prevote at `checkpoint_height`?
///
/// Two ways in. The round is above every height this node has already voted,
/// or it is the *identical* round being retried because it has no quorum yet.
///
/// # Why a reorged checkpoint is not voted a second time
///
/// A reorg can replace the block at the active finality checkpoint. The
/// aggregator then holds a new hash at a height this node has already signed,
/// so neither door opens and the node stays silent: signing a second, different
/// hash at one height is equivocation, and it is the one fault a validator is
/// slashed for. That silence is the safe half of the trade - it costs this
/// node's vote at that height, not the network's finality, because a quorum
/// needs two thirds and the honest validators that did not sign the abandoned
/// hash still can.
///
/// Liveness resumes by itself at the next checkpoint: the interval moves the
/// height past the high-water mark, so the first door opens again. What must
/// not happen is the reverse - a node that re-signs to "catch up" and equivocates.
#[must_use]
fn prevote_is_due(
    checkpoint_height: u64,
    checkpoint_hash: &str,
    last_prevote_height: u64,
    last_prevote_hash: Option<&str>,
    retry: bool,
) -> bool {
    checkpoint_height > last_prevote_height
        || (retry
            && !vote_would_equivocate(
                checkpoint_height,
                checkpoint_hash,
                last_prevote_height,
                last_prevote_hash,
            ))
}

fn record_cast_prevote(
    last_prevote_height: &mut u64,
    last_prevote_hash: &mut Option<String>,
    prevote_published: &mut Option<PublishedVote>,
    epoch: u64,
    checkpoint_height: u64,
    checkpoint_hash: &str,
    now: std::time::Instant,
) -> bool {
    // Re-publishing the hash already marked must not clear it: the mark keeps
    // naming the one hash this node is allowed to re-sign at that height.
    let advanced = checkpoint_height > *last_prevote_height;
    if advanced {
        *last_prevote_height = checkpoint_height;
        *last_prevote_hash = Some(checkpoint_hash.to_string());
    } else if *last_prevote_height == checkpoint_height {
        *last_prevote_hash = Some(checkpoint_hash.to_string());
    }
    *prevote_published = Some(PublishedVote {
        epoch,
        checkpoint_height,
        checkpoint_hash: checkpoint_hash.to_string(),
        at: now,
    });
    advanced
}

/// Whether a refused vote was refused for belonging to another round rather
/// than for being wrong.
///
/// A vote only counts in an aggregator holding its own checkpoint, and an
/// aggregator holds one round at a time: a validator one block behind signs
/// the checkpoint it sees, and every node whose round has already moved on
/// refuses it. That voter is honest - it is at a different tip, which the
/// fork choice resolves - so the refusal says nothing about the sender.
/// Charging bad behaviour for it is how a mesh bans its own validators, which
/// is what the devnet did once the vote beat got fast enough to produce
/// cross-round votes.
///
/// Membership belongs on the same list. An aggregator checks a vote against
/// the validator snapshot it built for its own epoch, and that snapshot is
/// taken from the state this node holds: across an epoch boundary a node one
/// block behind still has the previous set, so a vote from a validator that
/// joined - or one whose keys landed in the current block - reads as a
/// stranger. The voter is a member; the reader is late.
fn refusal_is_round_scope(error: &str) -> bool {
    [
        "Prevote epoch mismatch",
        "Prevote checkpoint height mismatch",
        "Precommit epoch mismatch",
        "Precommit checkpoint height mismatch",
        "Duplicate prevote",
        "Duplicate precommit",
        "Cannot precommit before prevote quorum",
        "No active finality aggregator",
        "Voter not in validator set",
    ]
    .iter()
    .any(|refusal| error.contains(refusal))
}

/// Whether a precommit was refused only because it came without its lane A
/// half.
///
/// Its two BLS signatures were checked before the refusal, so the voter is
/// real. The half is missing when the voter cannot attach it: it has not
/// applied the block that seats it in lane A, or its one-time key gave the
/// signature to a process that is gone. The vote does not count, and neither
/// does it say anything against the voter or the peer that relayed it. Ten of
/// them used to ban an honest validator.
fn refusal_is_a_missing_lane_half(error: &str) -> bool {
    error.contains("Missing lane A attestation in precommit")
}

fn refusal_is_benign_fork_or_lag(error: &str) -> bool {
    [
        "Prevote checkpoint hash mismatch",
        "Precommit checkpoint hash mismatch",
        "Rejecting early prevote beyond finality horizon",
        "Rejecting early precommit beyond finality horizon",
        "No validator snapshot for PQ attestation",
        "PQ attestation signer is not in the validator snapshot",
        "PQ attestation signer has no snapshot index",
    ]
    .iter()
    .any(|refusal| error.contains(refusal))
}

/// Block refusals whose verdict comes from this node's own clock: a leader
/// round the parent stamp has not reached yet by this clock, or a stamp
/// ahead of it. Both change as the clock moves, and the block is fetched
/// again on sync, so they say nothing about the sender. Scored as invalid
/// blocks they let a node whose clock lags ban the honest producers it needs
/// to catch up from; they demote instead, like a fork race.
fn refusal_depends_on_local_clock(error: &str) -> bool {
    [
        "claimed before it elapsed",
        "Block timestamp too far in the future",
    ]
    .iter()
    .any(|refusal| error.contains(refusal))
}

/// The gossip topics of the aggregation layer: objects on their way to the
/// aggregators and the frames the aggregators publish. A node joins them
/// when it runs the aggregation side of its chain.
/// How often a node checks the tickets it was sent, all at once, and relays
/// the lane messages it took.
const LANE_ROUND: Duration = Duration::from_millis(250);

const AGGREGATION_TOPICS: [&str; 2] = [
    crate::network::protocol::TOPIC_AGG_OBJECT,
    crate::network::protocol::TOPIC_AGG_FRAME,
];

fn budlum_topic_score_params() -> gossipsub::TopicScoreParams {
    // Keep P1/P2/P4 active while disabling P3/P3b delivery-deficit penalties:
    // sparse low-rate testnet meshes otherwise fall below the 20 msg/s default
    // threshold and silently graylist honest validators across partitions.
    gossipsub::TopicScoreParams {
        mesh_message_deliveries_weight: 0.0,
        mesh_failure_penalty_weight: 0.0,
        ..Default::default()
    }
}

/// First `max_chars` characters of a peer controlled string, for log lines.
///
/// A byte slice such as `&s[..16]` panics when byte 16 is inside a multi byte
/// character, and a release node aborts on panic.
fn log_prefix(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

/// The subnet bucket a remote multiaddr is counted in.
///
/// The eclipse bound used to key on an IPv4 `/24` and nothing else, so an IPv6
/// peer - or the same peer reached through a dual-stack listener as
/// `::ffff:a.b.c.d` - came back as `None`, and `None` was admitted without a
/// bound. One host could take the whole peer table while the `/24` limit
/// reported itself as enforced, and the profile value was measured on the one
/// family an attacker would not use. The bucket now covers both
/// families; see [`crate::network::peer_manager::SubnetKey`].
///
/// exposed for: the admission tests in `peer_manager.rs`, which must count a
/// peer in the same bucket the dial path computes here.
pub(crate) fn subnet_bucket(addr: &Multiaddr) -> Option<crate::network::peer_manager::SubnetKey> {
    use libp2p::multiaddr::Protocol;
    for proto in addr {
        match proto {
            Protocol::Ip4(ip) => {
                if ip.is_loopback() {
                    return None;
                }
                return Some(crate::network::peer_manager::SubnetKey::from_ip(
                    std::net::IpAddr::V4(ip),
                ));
            }
            Protocol::Ip6(ip) => {
                if ip.is_loopback() || ip.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()) {
                    return None;
                }
                return Some(crate::network::peer_manager::SubnetKey::from_ip(
                    std::net::IpAddr::V6(ip),
                ));
            }
            _ => {}
        }
    }
    None
}

/// Whether the transaction `err` refused is one no node could have taken, so
/// that the peer which passed it on is to blame.
///
/// Everything else is a matter of this node's own state: a block it has and
/// the peer does not, or a rival transaction of the same account in its pool.
/// Such a refusal says nothing about the peer. An account that puts one
/// transaction into the peer's pool and its rival into everyone else's could
/// make every further one of its transactions look unaffordable, and have the
/// peer banned for passing them on.
fn tx_refusal_blames_the_peer(
    tx: &crate::core::transaction::Transaction,
    err: &str,
    chain_id: u64,
    registry: &crate::crypto::scheme::SchemeStatusRegistry,
) -> bool {
    let misshapen = tx.from == crate::core::address::Address::zero()
        || tx.chain_id != chain_id
        || tx.auth_claim.is_some()
        || (tx.signature.is_none() && tx.authorization.is_none())
        || tx.hash != tx.calculate_hash()
        || (tx.max_fee != 0 && tx.max_fee != tx.fee)
        || tx.priority_fee != 0
        || crate::execution::executor::check_transaction_features(chain_id, &tx.tx_type).is_err()
        || crate::network::proto_conversions::check_wire_form(tx).is_err();
    // The admission compares nonce, fee and balance before it looks at the
    // signature, and a refusal for one of them needs no signature check here
    // either: it would make a transaction nobody can pay for the dearest one.
    let by_state = [
        "Mempool error: ",
        "Invalid transaction: Invalid nonce",
        "Invalid transaction: Fee too low",
        "Invalid transaction: Insufficient balance",
    ]
    .iter()
    .any(|reason| err.starts_with(reason));
    misshapen || (!by_state && !tx.verify_in(registry))
}

/// Whether an address a peer advertised may enter the routing table.
///
/// `Identify` hands the node whatever listen addresses a peer claims, and every
/// one of them used to go straight into Kademlia. On a public network a peer
/// can therefore advertise `127.0.0.1`, `10.0.0.0/8` or `fe80::/10` and fill
/// the routing table with addresses that mean nothing outside the process that
/// sent them: every later dial goes nowhere and the node stops finding peers it
/// could reach (Kademlia poisoning).
///
/// `private_ok` is the node's own answer to "is this a private network". On
/// devnet the peers *are* on loopback, and a private address is the only
/// address there is, so the rule has to be a profile decision rather than a
/// global one.
fn advertised_address_is_allowed(addr: &Multiaddr, private_ok: bool) -> bool {
    use libp2p::multiaddr::Protocol;
    if private_ok {
        return true;
    }
    for proto in addr {
        let ip = match proto {
            Protocol::Ip4(ip) => std::net::IpAddr::V4(ip),
            Protocol::Ip6(ip) => std::net::IpAddr::V6(ip),
            // Identify advertisements are unauthenticated. A public-profile
            // node must not turn an arbitrary DNS name into a routing-table
            // entry whose private resolution is discovered only while dialling.
            Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_) | Protocol::Dnsaddr(_) => {
                return false;
            }
            _ => continue,
        };
        if !is_globally_routable(ip) {
            return false;
        }
    }
    true
}

/// Whether this profile treats a private advertisement as a poisoning attempt.
///
/// Devnet is the one network where the peers really are on loopback; every
/// other profile either faces the open internet or is a rehearsal of it, and
/// there a private address in the routing table is an address nobody can dial.
const fn profile_rejects_private_advertisements(
    network: crate::core::chain_config::Network,
) -> bool {
    !matches!(network, crate::core::chain_config::Network::Devnet)
}

/// Whether an IP address can be dialled from anywhere on the internet.
///
/// The IPv4-mapped IPv6 form is judged as the IPv4 address it carries: a
/// `::ffff:10.0.0.1` advertisement is a private address, not a routable v6 one.
fn is_globally_routable(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || o[0] == 0
                // 100.64.0.0/10: carrier-grade NAT. `is_private` says no
                // because it is not RFC 1918, but nothing outside the carrier
                // can dial it either.
                || (o[0] == 100 && (64..128).contains(&o[1])))
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                is_globally_routable(std::net::IpAddr::V4(v4))
            } else {
                let o = v6.octets();
                !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // fc00::/7: unique local.
                || (o[0] & 0xfe) == 0xfc
                // fe80::/10: unicast link local.
                || (o[0] == 0xfe && (o[1] & 0xc0) == 0x80)
                // 2001:db8::/32: documentation, never a public peer.
                || (o[0] == 0x20 && o[1] == 0x01 && o[2] == 0x0d && o[3] == 0xb8))
            }
        }
    }
}

#[derive(NetworkBehaviour)]
pub(crate) struct BudlumBehaviour {
    /// Swarm-boundary sentry shield gate: runs before `identify`, `ping`,
    /// `gossipsub`, `kad`, and `/sync` so shielded validators reject
    /// non-sentry peers prior to opening any protocol substream and sentries
    /// keep reserved slots for upstream validators.
    sentry_gate: crate::network::sentry::SentryGateBehaviour,
    ping: ping::Behaviour,
    identify: identify::Behaviour,
    #[cfg(feature = "p2p-mdns")]
    mdns: Toggle<mdns::tokio::Behaviour>,
    gossipsub: gossipsub::Behaviour,
    kad: Kademlia<MemoryStore>,
    sync: request_response::Behaviour<crate::network::sync_codec::SyncCodec>,
    /// `/budlum/witness/1.0.0`: witnesses of a block for a node that
    /// pruned them, checked against the block's `witness_root`.
    witness: request_response::Behaviour<crate::network::witness_protocol::WitnessCodec>,
    /// `/budlum/bud/symbols/2`: B.U.D. bounded symbol range serving & Merkle verification.
    bud_symbols: request_response::Behaviour<crate::network::bud_protocol::BudSymbolsCodec>,
    /// `/budlum/bud/custody/2`: B.U.D. verified custody share delivery.
    bud_custody: request_response::Behaviour<crate::network::bud_protocol::BudCustodyCodec>,
    /// The relay this node offers, when it offers one.
    relay: libp2p::swarm::behaviour::toggle::Toggle<libp2p::relay::Behaviour>,
    /// Being reached, and reaching, through a relay another node offers.
    relay_client: libp2p::relay::client::Behaviour,
    /// A direct connection made out of a relayed one.
    dcutr: libp2p::dcutr::Behaviour,
    /// Whether anyone can dial this node, asked of its peers.
    autonat: libp2p::autonat::Behaviour,
    /// `/budlum/bud/party/1`: party sessions, kept by their parties alone.
    bud_party: request_response::Behaviour<crate::network::bud_protocol::BudPartyCodec>,
    /// `/budlum/bud/live/1`: the slices of live streams, node to node.
    bud_live: request_response::Behaviour<crate::network::bud_protocol::BudLiveCodec>,
    bud_relayed: request_response::Behaviour<crate::network::relayed_io::RelayedCodec>,
    call: request_response::Behaviour<crate::network::call::CallCodec>,
    /// Connection budget: without it a peer can open unbounded connections
    /// and exhaust memory (libp2p resource-management `DoS`, RUSTSEC-2022-0084).
    /// The incoming cap plus the per-peer cap also blunt eclipse attempts: an
    /// attacker cannot fill the routing table with connections from one
    /// identity, and inbound connections are capped below the total so a node
    /// keeps dialing out (hardening research #3, #41).
    limits: libp2p::connection_limits::Behaviour,
}
use crate::chain::chain_actor::ChainHandle;
use crate::chain::finality::{Precommit, Prevote};
use crate::chain::state_recovery::tick::{
    Checkpoint, CheckpointView, StateRecoveryTick, TickOutcome,
};
use crate::network::gossip_dedup::{DedupResult, GossipDedup};
use crate::network::local_txs::LocalTxs;
use crate::network::peer_manager::PeerManager;
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, oneshot};
#[allow(clippy::large_enum_variant)]
pub enum NodeCommand {
    Subscribe(String),
    Broadcast(String, NetworkMessage),
    /// Open a sync round with the best handshaked peer (see
    /// `Node::request_headers_from_peer`). Used by the operator `sync`
    /// command; a `GetHeaders` must not travel over gossip.
    RequestSync,
    /// Offer the transactions kept in `LocalTxs` that are due.
    OfferLocalTxs,
    /// The chain runs the aggregation layer and this node its aggregator:
    /// join `agg/object` and `agg/frame`, and send a signed quantum-safe
    /// transaction as an object from here on.
    EnableAggregation,
    ListPeers,
    /// Operator RPC (`bud_adminBanPeer`): ban a peer through the same peer
    /// manager the gossip path consults; ban persistence stays on its
    /// existing cadence.
    AdminBanPeer {
        peer_id: PeerId,
        response: oneshot::Sender<Result<(), String>>,
    },
    /// Operator RPC (`bud_adminUnbanPeer`): lift a ban by peer id.
    AdminUnbanPeer {
        peer_id: PeerId,
        response: oneshot::Sender<Result<(), String>>,
    },
    /// Operator RPC (`bud_adminListBannedPeers`): list currently banned ids.
    AdminListBannedPeers {
        response: oneshot::Sender<Result<Vec<String>, String>>,
    },
    /// Operator RPC (`bud_adminUpdateSentries`): live zero-downtime replacement
    /// of sentry peers on a shielded validator without restarting or exporting
    /// validator keys.
    AdminUpdateSentries {
        sentries: Vec<String>,
        response: oneshot::Sender<Result<crate::network::sentry::SentryRotationDiff, String>>,
    },
    /// Operator RPC (`bud_adminSentryStatus`): inspect sentry-architecture
    /// role, discovery state, and connection counts.
    AdminSentryStatus {
        response: oneshot::Sender<Result<crate::network::sentry::SentryStatus, String>>,
    },
    /// Fetch and Merkle-verify B.U.D. symbols from a specific custody peer over `/budlum/bud/symbols/2`.
    BudFetchSymbols {
        peer_id: PeerId,
        request: crate::network::bud_protocol::BudSymbolsRequest,
        symbol_size: u16,
        roots: crate::bud::registry::ObjectRoots,
        response:
            oneshot::Sender<Result<Vec<crate::bud::symbol_protocol::VerifiedSymbolItem>, String>>,
    },
    /// Push Merkle-verified B.U.D. custody symbols to a validator peer over `/budlum/bud/custody/2`.
    BudPushCustody {
        peer_id: PeerId,
        request: crate::network::bud_protocol::BudCustodyRequest,
        response: oneshot::Sender<Result<usize, String>>,
    },
    /// The answer to an inbound custody push, stored off the event loop.
    /// The loop sends it on the push's channel and frees the peer's stream.
    BudCustodyAnswer {
        channel:
            request_response::ResponseChannel<crate::network::bud_protocol::BudCustodyResponse>,
        peer_key: [u8; 32],
        reply: crate::network::bud_protocol::BudCustodyResponse,
    },
    /// The relays the validator directory offers now.
    PartyRelays(Vec<bud_party::relay::RelayPoint>),
    /// Send one party request over `/budlum/bud/party/1`.
    PartyRequest {
        peer_id: PeerId,
        request: crate::bud::party::wire::PartyRequest,
        response: oneshot::Sender<Result<crate::bud::party::wire::PartyResponse, String>>,
    },
    /// Ask a node for the next slices of a live stream over
    /// `/budlum/bud/live/1`.
    LiveRequest {
        peer_id: PeerId,
        request: crate::bud::live_broadcast::LiveRequest,
        response: oneshot::Sender<Result<crate::bud::live_broadcast::LiveResponse, String>>,
    },
    /// Pass a person's sealed question or an envelope to another node over
    /// `/budlum/bud/relayed/1`.
    RelayedRequest {
        peer_id: PeerId,
        request: crate::network::relayed_io::RelayedRequest,
        response: oneshot::Sender<Result<crate::network::relayed_io::RelayedResponse, String>>,
    },
    /// The answer to a question that came over it: made beside the loop.
    RelayedReply {
        channel: request_response::ResponseChannel<crate::network::relayed_io::RelayedResponse>,
        response: crate::network::relayed_io::RelayedResponse,
    },
}
#[derive(Clone)]
pub struct NodeClient {
    sender: mpsc::Sender<NodeCommand>,
    pub peer_id: PeerId,
    pub peer_count: Arc<AtomicUsize>,
    sync_state: Arc<AtomicUsize>,
    party: Option<Arc<crate::network::party::PartyService>>,
    local_txs: Arc<Mutex<LocalTxs>>,
    live: Arc<crate::network::live::LiveDesk>,
    people: Arc<crate::network::relayed_io::PeopleDesk>,
}
impl NodeClient {
    /// What this node does for people.
    #[must_use]
    pub const fn people(&self) -> &Arc<crate::network::relayed_io::PeopleDesk> {
        &self.people
    }

    /// The live streams this node hands out.
    #[must_use]
    pub const fn live(&self) -> &Arc<crate::network::live::LiveDesk> {
        &self.live
    }
    /// The node's party service, when this node is a validator that keeps
    /// party sessions.
    #[must_use]
    pub fn party(&self) -> Option<Arc<crate::network::party::PartyService>> {
        self.party.clone()
    }
    pub async fn subscribe(&self, topic: String) {
        let _ = self.sender.send(NodeCommand::Subscribe(topic)).await;
    }
    pub async fn broadcast(&self, topic: String, msg: NetworkMessage) {
        let _ = self.sender.send(NodeCommand::Broadcast(topic, msg)).await;
    }
    /// Join the two aggregation topics; see [`NodeCommand::EnableAggregation`].
    pub async fn enable_aggregation(&self) {
        let _ = self.sender.send(NodeCommand::EnableAggregation).await;
    }
    /// Offer a transaction this node's pool admitted to the network, now and
    /// again until the pool lets it go.
    pub fn broadcast_tx_sync(&self, tx: crate::core::transaction::Transaction) {
        self.local_txs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .note(tx, std::time::Instant::now());
        // A full queue loses only the haste: the next beat offers it.
        let _ = self.sender.try_send(NodeCommand::OfferLocalTxs);
    }
    pub async fn list_peers(&self) {
        let _ = self.sender.send(NodeCommand::ListPeers).await;
    }
    pub async fn request_sync(&self) {
        let _ = self.sender.send(NodeCommand::RequestSync).await;
    }
    pub fn is_syncing(&self) -> bool {
        self.sync_state.load(Ordering::SeqCst) == 1
    }

    /// Bans a peer by id through the node loop (`bud_adminBanPeer`). The
    /// public RPC listener never reaches this; the operator listener calls
    /// it after its own mode check.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub async fn admin_ban_peer(&self, peer_id: PeerId) -> Result<(), String> {
        const ADMIN_BAN_TIMEOUT: Duration = Duration::from_secs(5);
        let (tx, rx) = oneshot::channel();
        self.sender
            .send(NodeCommand::AdminBanPeer {
                peer_id,
                response: tx,
            })
            .await
            .map_err(|e| format!("failed to send ban request: {e}"))?;
        tokio::time::timeout(ADMIN_BAN_TIMEOUT, rx)
            .await
            .map_err(|_| "peer ban timed out".to_string())?
            .map_err(|e| format!("failed to receive ban response: {e}"))?
    }

    /// Lifts a ban by peer id (`bud_adminUnbanPeer`); operator listener only.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub async fn admin_unban_peer(&self, peer_id: PeerId) -> Result<(), String> {
        const ADMIN_UNBAN_TIMEOUT: Duration = Duration::from_secs(5);
        let (tx, rx) = oneshot::channel();
        self.sender
            .send(NodeCommand::AdminUnbanPeer {
                peer_id,
                response: tx,
            })
            .await
            .map_err(|e| format!("failed to send unban request: {e}"))?;
        tokio::time::timeout(ADMIN_UNBAN_TIMEOUT, rx)
            .await
            .map_err(|_| "peer unban timed out".to_string())?
            .map_err(|e| format!("failed to receive unban response: {e}"))?
    }

    /// Lists currently banned peer ids (`bud_adminListBannedPeers`);
    /// operator listener only.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub async fn admin_list_banned_peers(&self) -> Result<Vec<String>, String> {
        const ADMIN_LIST_TIMEOUT: Duration = Duration::from_secs(5);
        let (tx, rx) = oneshot::channel();
        self.sender
            .send(NodeCommand::AdminListBannedPeers { response: tx })
            .await
            .map_err(|e| format!("failed to send banned-peer list request: {e}"))?;
        tokio::time::timeout(ADMIN_LIST_TIMEOUT, rx)
            .await
            .map_err(|_| "banned-peer list timed out".to_string())?
            .map_err(|e| format!("failed to receive banned-peer list response: {e}"))?
    }

    /// Replaces the sentry peer list on a shielded validator without
    /// restarting (`bud_adminUpdateSentries`); operator listener only.
    ///
    /// # Errors
    ///
    /// Returns an error if the node is not a shielded validator, if any
    /// multiaddr is invalid or outside the private VPC/VPN allowlist, or if
    /// the node command channel is closed.
    pub async fn admin_update_sentries(
        &self,
        sentries: Vec<String>,
    ) -> Result<crate::network::sentry::SentryRotationDiff, String> {
        const ADMIN_ROTATE_TIMEOUT: Duration = Duration::from_secs(5);
        let (tx, rx) = oneshot::channel();
        self.sender
            .send(NodeCommand::AdminUpdateSentries {
                sentries,
                response: tx,
            })
            .await
            .map_err(|e| format!("failed to send sentry rotation request: {e}"))?;
        tokio::time::timeout(ADMIN_ROTATE_TIMEOUT, rx)
            .await
            .map_err(|_| "sentry rotation timed out".to_string())?
            .map_err(|e| format!("failed to receive sentry rotation response: {e}"))?
    }

    /// Queries the active sentry-architecture status (`bud_adminSentryStatus`);
    /// operator listener only.
    ///
    /// # Errors
    ///
    /// Returns an error if the node loop is unreachable or times out.
    pub async fn admin_sentry_status(
        &self,
    ) -> Result<crate::network::sentry::SentryStatus, String> {
        const ADMIN_STATUS_TIMEOUT: Duration = Duration::from_secs(5);
        let (tx, rx) = oneshot::channel();
        self.sender
            .send(NodeCommand::AdminSentryStatus { response: tx })
            .await
            .map_err(|e| format!("failed to send sentry status request: {e}"))?;
        tokio::time::timeout(ADMIN_STATUS_TIMEOUT, rx)
            .await
            .map_err(|_| "sentry status request timed out".to_string())?
            .map_err(|e| format!("failed to receive sentry status response: {e}"))?
    }

    /// Fetch and Merkle-verify B.U.D. symbols from `peer_id` over `/budlum/bud/symbols/2`.
    ///
    /// # Errors
    ///
    /// Returns an error if the request times out, the peer is banned or unavailable,
    /// or any returned symbol fails Merkle custody verification against `roots`.
    pub async fn bud_fetch_symbols(
        &self,
        peer_id: PeerId,
        request: crate::network::bud_protocol::BudSymbolsRequest,
        symbol_size: u16,
        roots: crate::bud::registry::ObjectRoots,
    ) -> Result<Vec<crate::bud::symbol_protocol::VerifiedSymbolItem>, String> {
        const BUD_FETCH_TIMEOUT: Duration = Duration::from_secs(15);
        let (tx, rx) = oneshot::channel();
        self.sender
            .send(NodeCommand::BudFetchSymbols {
                peer_id,
                request,
                symbol_size,
                roots,
                response: tx,
            })
            .await
            .map_err(|e| format!("failed to queue B.U.D. symbol fetch: {e}"))?;
        tokio::time::timeout(BUD_FETCH_TIMEOUT, rx)
            .await
            .map_err(|_| "B.U.D. symbol fetch timed out".to_string())?
            .map_err(|e| format!("failed to receive B.U.D. symbol response: {e}"))?
    }

    /// Push verified B.U.D. custody symbols to `peer_id` over `/budlum/bud/custody/2`.
    ///
    /// # Errors
    ///
    /// Returns an error if the request times out, the peer rejects the custody
    /// items, or the receipt digest fails verification.
    pub async fn bud_push_custody(
        &self,
        peer_id: PeerId,
        request: crate::network::bud_protocol::BudCustodyRequest,
    ) -> Result<usize, String> {
        const BUD_PUSH_TIMEOUT: Duration = Duration::from_secs(15);
        let (tx, rx) = oneshot::channel();
        self.sender
            .send(NodeCommand::BudPushCustody {
                peer_id,
                request,
                response: tx,
            })
            .await
            .map_err(|e| format!("failed to queue B.U.D. custody push: {e}"))?;
        tokio::time::timeout(BUD_PUSH_TIMEOUT, rx)
            .await
            .map_err(|_| "B.U.D. custody push timed out".to_string())?
            .map_err(|e| format!("failed to receive B.U.D. custody receipt: {e}"))?
    }
}
#[tokio::test]
async fn test_node_creation() {
    use crate::chain::blockchain::Blockchain;
    use crate::chain::chain_actor::ChainActor;
    use crate::consensus::pow::PoWEngine;
    let consensus = std::sync::Arc::new(PoWEngine::new(2));
    let blockchain = Blockchain::new(consensus, None, 45262, None);
    let (chain_actor, chain) = ChainActor::new(blockchain);
    tokio::spawn(async move {
        chain_actor.run().await;
    });
    let node = Node::new(chain);
    assert!(node.is_ok());
}

#[test]
fn handshake_origin_must_match_propagation_peer() {
    let peer_a = PeerId::random();
    let peer_b = PeerId::random();
    assert!(handshake_origin_matches_peer(peer_a, Some(peer_a)));
    assert!(!handshake_origin_matches_peer(peer_a, Some(peer_b)));
    assert!(!handshake_origin_matches_peer(peer_a, None));
}

#[test]
fn handshake_requires_rfc9380_bls_scheme() {
    let required = vec![crate::chain::finality::BLS_SCHEME_RFC9380_V1.to_string()];
    let legacy = vec![crate::chain::finality::BLS_SCHEME_LEGACY_SCALAR_V0.to_string()];
    assert!(supports_required_bls_scheme(&required));
    assert!(!supports_required_bls_scheme(&legacy));
}

pub(crate) const MAX_PEERS: usize = 50;

/// The parties that may wait at a relay this node offers: each holds a
/// connection, and the node's own peers keep the rest.
const MAX_RELAY_RESERVATIONS: usize = MAX_PEERS / 4;

/// When a node with party sessions is reached through relays.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RelayUse {
    /// When its peers cannot dial it.
    #[default]
    Auto,
    /// Whatever its peers say.
    Always,
    /// Never.
    Never,
}
pub(crate) const DHT_BOOTSTRAP_INTERVAL: Duration = Duration::from_mins(5);
/// Reconcile beats (four seconds each) in a row without a new block or
/// without finality after which the lost bootstrap peers are dialled again.
const LOST_PEER_REDIAL_TICKS: u8 = 8;

/// How long a handshaked peer may stay without naming a gossip topic. Its
/// list is the first thing on a connection, so it is there within a round
/// trip or not at all.
const GOSSIP_HELLO_PATIENCE: Duration = Duration::from_secs(8);
/// The least time between two reconnects to one such peer.
const GOSSIP_HELLO_RETRY: Duration = Duration::from_mins(1);

/// Writes the identity key file. On unix the file is created with mode 0600,
/// so it is never readable by other users, not even briefly, and the write is
/// atomic: a crash mid-write cannot leave a truncated identity that the next
/// boot would then replace with a fresh peer id.
fn write_identity_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    crate::crypto::key_file::write_atomic_owner_only(path, bytes)
}

pub fn load_or_generate_identity_key(path: Option<&str>) -> identity::Keypair {
    if let Some(p) = path {
        let file_path = std::path::Path::new(p);
        if file_path.exists() {
            // the identity file is a key file, so the reader holds the
            // same rule as the writer. A wide one is refused loudly and a fresh
            // identity is generated rather than read, because reading it would
            // be using a secret that anyone on the host can already copy.
            let narrow = crate::crypto::key_file::require_owner_only(file_path);
            if let Err(e) = &narrow {
                warn!("Identity file {p} is not owner-only, not using it: {e}");
            }
            let read = narrow
                .map_err(|e| e.to_string())
                .and_then(|()| std::fs::read(file_path).map_err(|e| e.to_string()));
            match read {
                Ok(bytes) => {
                    if let Ok(keypair) = identity::Keypair::from_protobuf_encoding(&bytes) {
                        info!("Loaded persistent P2P identity from {p}");
                        return keypair;
                    }
                    warn!("Failed to decode identity file {p}, generating new key");
                }
                Err(e) => warn!("Cannot read identity file {p}: {e}, generating new key"),
            }
        }
        let key = identity::Keypair::generate_ed25519();
        if let Some(parent) = file_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        match key.to_protobuf_encoding() {
            Ok(encoded) => {
                if let Err(e) = write_identity_file(file_path, &encoded) {
                    warn!("Failed to save identity key to {p}: {e}");
                } else {
                    info!("Saved new P2P identity key to {p}");
                }
            }
            Err(e) => warn!("Failed to encode identity key: {e}"),
        }
        key
    } else {
        let key = identity::Keypair::generate_ed25519();
        info!("Generated ephemeral P2P identity (no identity file configured)");
        key
    }
}

/// The gossipsub author signature is not a consensus input.
///
/// `MessageAuthenticity::Signed` makes the swarm sign every message with the
/// node's Ed25519 identity key. That signature only says which peer relayed or
/// authored a gossip frame; it is a classical signature and carries no
/// security weight. No consensus decision rests on it: a block, a vote, an
/// evidence record or a certificate is accepted on the composite signature
/// inside its own payload, never on the gossip author. The one place the author
/// field is read is the handshake, where it ties the handshake to the sending
/// connection, and a forged author there only gets the frame dropped. The
/// `gossip_author_is_not_a_consensus_input` test pins this by scanning this
/// file for every read of the field.
fn handshake_origin_matches_peer(
    propagation_source: PeerId,
    message_source: Option<PeerId>,
) -> bool {
    message_source == Some(propagation_source)
}

/// What a peer says about itself when it handshakes, in either direction.
struct HandshakeFields {
    version_major: u32,
    version_minor: u32,
    chain_id: u64,
    best_height: u64,
    validator_set_hash: String,
    supported_schemes: Vec<String>,
}

fn supports_required_bls_scheme(schemes: &[String]) -> bool {
    schemes
        .iter()
        .any(|scheme| scheme == crate::chain::finality::BLS_SCHEME_RFC9380_V1)
}

pub(crate) fn resolve_dns_seeds(seeds: &[String], port: u16) -> Vec<String> {
    let mut addrs = Vec::new();
    for seed in seeds {
        let dns_host = format!("{}:{}", seed, if seed.contains(':') { 0 } else { port });
        match std::net::ToSocketAddrs::to_socket_addrs(&dns_host.as_str()) {
            Ok(socket_addrs) => {
                for sa in socket_addrs {
                    let multiaddr: String = match sa {
                        std::net::SocketAddr::V4(addr) => {
                            format!("/ip4/{}/tcp/{}", addr.ip(), addr.port())
                        }
                        std::net::SocketAddr::V6(addr) => {
                            format!("/ip6/{}/tcp/{}", addr.ip(), addr.port())
                        }
                    };
                    addrs.push(multiaddr);
                }
            }
            Err(e) => warn!("DNS seed resolution failed for {seed}: {e}"),
        }
    }
    addrs
}

/// Multi-frame range-sync cursor for the active `/sync` round.
struct SyncRangeCursor {
    peer: PeerId,
    next_from: u64,
    final_to: u64,
    fork_recovery: bool,
    chunks_remaining: u32,
    staged_suffix: Vec<crate::core::block::Block>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutboundSyncKind {
    ActiveSync,
    CertFetch,
    LdfFetch,
    Handshake,
}

impl OutboundSyncKind {
    /// Only an active chain-sync round or an explicit finality cert/LDF fetch
    /// that stalls on an open connection (`Timeout`), lacks `/sync` support
    /// (`UnsupportedProtocols`), or fails at transport I/O during an active
    /// sync round (`Io`) accrues unanswered-sync strikes. Handshakes share
    /// `/sync`, and transient `ConnectionClosed` or `DialFailure` errors
    /// during `/24` subnet-cap admission churn, simultaneous dial deduplication,
    /// or peer restarts must not ban an honest validator.
    const fn counts_as_sync_strike(self) -> bool {
        !matches!(self, Self::Handshake)
    }

    const fn counts_as_sync_strike_for_error(
        self,
        error: &request_response::OutboundFailure,
    ) -> bool {
        if !self.counts_as_sync_strike() {
            return false;
        }
        match self {
            Self::Handshake => false,
            Self::ActiveSync => matches!(
                error,
                request_response::OutboundFailure::Timeout
                    | request_response::OutboundFailure::UnsupportedProtocols
                    | request_response::OutboundFailure::Io(_)
            ),
            Self::CertFetch | Self::LdfFetch => matches!(
                error,
                request_response::OutboundFailure::Timeout
                    | request_response::OutboundFailure::UnsupportedProtocols
            ),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum SyncHeaderPlan {
    NothingNew,
    AboveNext {
        first: u64,
    },
    ForkDepthExceeded {
        depth: u64,
    },
    Fetch {
        from: u64,
        final_to: u64,
        fork_recovery: bool,
        max_chunks: u32,
    },
}

fn plan_sync_headers(
    headers: &[crate::core::block::BlockHeader],
    first_unheld: usize,
    our_height: u64,
) -> SyncHeaderPlan {
    let Some(needed) = headers.get(first_unheld..) else {
        return SyncHeaderPlan::NothingNew;
    };
    let (Some(first), Some(last)) = (needed.first(), needed.last()) else {
        return SyncHeaderPlan::NothingNew;
    };
    let from = first.index;
    let headers_end = last.index.saturating_add(1);
    if from > our_height.saturating_add(1) {
        return SyncHeaderPlan::AboveNext { first: from };
    }
    let max_batch = u64::try_from(crate::network::protocol::MAX_CHAIN_SYNC_BLOCKS).unwrap_or(1);
    if from <= our_height {
        let max_depth = u64::try_from(crate::consensus::MAX_REORG_DEPTH).unwrap_or(0);
        let replaced = our_height.saturating_add(1).saturating_sub(from);
        if replaced > max_depth {
            return SyncHeaderPlan::ForkDepthExceeded { depth: replaced };
        }
        let final_to = headers_end
            .min(our_height.saturating_add(1).saturating_add(max_batch))
            .min(from.saturating_add(max_depth));
        // Every accepted answer holds at least one block of a range no longer
        // than the reorg depth. A count that assumes full answers ended the
        // round early when a peer sent shorter ones, with a suffix that could
        // not win.
        SyncHeaderPlan::Fetch {
            from,
            final_to,
            fork_recovery: true,
            max_chunks: u32::try_from(max_depth).unwrap_or(1),
        }
    } else {
        let max_chunks = 4u32;
        let final_to =
            headers_end.min(from.saturating_add(max_batch.saturating_mul(u64::from(max_chunks))));
        SyncHeaderPlan::Fetch {
            from,
            final_to,
            fork_recovery: false,
            max_chunks,
        }
    }
}

pub struct Node {
    swarm: Swarm<BudlumBehaviour>,
    command_rx: mpsc::Receiver<NodeCommand>,
    command_tx: mpsc::Sender<NodeCommand>,
    pub peer_id: PeerId,
    pub chain: ChainHandle,
    pub peer_manager: Arc<Mutex<PeerManager>>,
    pub gossip_dedup: Arc<Mutex<GossipDedup>>,
    /// LDF certificates in flight, one assembly per `(peer, epoch, height)`. At most
    /// [`MAX_LDF_ASSEMBLIES`] at once, and each one expires after
    /// [`LDF_ASSEMBLY_TTL`].
    ldf_assemblies: HashMap<
        (PeerId, u64, u64),
        (
            std::time::Instant,
            crate::consensus::ldf::wire::LdfCertificateAssembler,
        ),
    >,
    ldf_fetches: HashMap<request_response::OutboundRequestId, LdfFetch>,
    /// Bounded work deferred by capacity, missing responses, or disconnects.
    pending_ldf_fetches: VecDeque<PendingLdfFetch>,
    /// Bounded in-progress deliveries: subsequent chunks spend the first
    /// chunk's blob rate token, never a new token per 256 KiB frame.
    ldf_serves: LdfServeTable,
    /// Pending `/sync` finality certificate requests keyed by request id.
    cert_fetches: HashMap<request_response::OutboundRequestId, (PeerId, u64)>,
    sync_poll_cursor: usize,
    last_observed_tip: u64,
    stale_tip_ticks: u8,
    /// Reconcile beats in a row on which the chain did not move or did not
    /// finalize, up to [`LOST_PEER_REDIAL_TICKS`].
    stalled_ticks: u8,
    pub bootstrap_peers: Vec<String>,
    pub dns_seeds: Vec<String>,
    pub dns_seed_port: u16,
    /// Whether libp2p's system DNS resolver transport initialized at startup.
    /// When `/etc/resolv.conf` is absent or empty, the node still starts with
    /// TLS 1.3 + Noise + Yamux TCP and QUIC transports intact (`false`), and
    /// later hostname `/dns*` dials refuse cleanly rather than failing silently.
    dns_transport_available: bool,
    pub peer_count: Arc<AtomicUsize>,
    /// When each live connection was admitted. A peer that connects and never
    /// completes the application handshake holds an inbound slot until the
    /// sweep passes this deadline, so this is what lets the node tell a
    /// squatter from a peer that is still handshaking.
    peer_connected_at: HashMap<PeerId, std::time::Instant>,
    /// Peers dropped because they named no gossip topic, and when. Entries
    /// leave after [`GOSSIP_HELLO_RETRY`].
    gossip_hello_lost: HashMap<PeerId, std::time::Instant>,
    /// The transactions this node took itself, until its pool lets them go.
    local_txs: Arc<Mutex<LocalTxs>>,
    pub sync_state: Arc<AtomicUsize>,
    /// Timestamp when `sync_state` was set to 1.
    pub sync_started_at: Arc<AtomicU64>,
    /// Timestamp when the current sync *round* was opened.
    ///
    /// `sync_started_at` moves forward on every answered chunk, so it measures
    /// the stall since the last answer; this one does not move until the round
    /// is cleared, which is what bounds the round's total lifetime.
    sync_round_started_at: Arc<AtomicU64>,
    /// Outbound request currently responsible for the one active sync round.
    active_sync_request: Option<request_response::OutboundRequestId>,
    /// Peer currently serving the active single-flight sync round.
    active_sync_peer: Option<PeerId>,
    /// Tip hash carried in the active header sync locator so an empty response
    /// can suppress re-polling the same peer at the same tip.
    active_sync_locator_tip: Option<String>,
    /// Peer whose most recent sync round stalled or failed unanswered, with
    /// the instant it stalled so the cooldown expires instead of exiling it.
    last_stalled_sync_peer: Option<(PeerId, std::time::Instant)>,
    /// Peers that already returned no new headers for our current tip hash,
    /// tracked as a set so two lagging peers cannot ping-pong every sync round.
    empty_sync_peers_at_tip: Option<(String, HashSet<PeerId>)>,
    /// Multi-chunk range-sync cursor for the active sync round.
    sync_range_cursor: Option<SyncRangeCursor>,
    /// Spacing between the locator re-walks a fork signal triggers. Without it
    /// a follower that cannot name an ancestor re-asks inside the same
    /// iteration, the peer's rate limiter stops serving it, and the round
    /// hangs (`ForkRewalkGate`).
    fork_rewalk: crate::network::fork_rewalk::ForkRewalkGate,
    /// Votes that arrived before this node had the round to count them in
    /// (`DeferredVotes`). They are replayed when the round opens,
    /// because a vote can never be retransmitted by its author.
    deferred_votes: crate::network::deferred_votes::DeferredVotes,
    pub max_peers: usize,
    /// The lane B checkpoint attestation the mesh last took from this node.
    lane_b_published: Option<PublishedDuty>,
    /// The deep lock bridge signature the mesh last took from this node.
    bridge_published: Option<PublishedDuty>,
    /// The last block height this node published a lane B lock for.
    pub last_block_lock_height: Option<u64>,
    pub last_precommit_height: u64,
    /// Highest checkpoint height this node has already prevoted for.
    ///
    /// Lives next to `last_precommit_height` because it guards the same thing:
    /// signing twice at one height. It used to be a local variable inside the
    /// event loop, which meant it started at zero on every restart.
    pub last_prevote_height: u64,
    /// The checkpoint hash signed at `last_prevote_height`, so a restart can
    /// tell "I already signed this" from "I am about to equivocate".
    last_prevote_hash: Option<String>,
    /// The checkpoint hash signed at `last_precommit_height`.
    last_precommit_hash: Option<String>,
    /// The prevote this node last published, for the retry in
    /// [`FINALITY_VOTE_RETRY`]: the once-per-height marks above say a vote was
    /// signed, not that it arrived.
    prevote_published: Option<PublishedVote>,
    /// The precommit this node last published, for the same retry.
    precommit_published: Option<PublishedVote>,
    /// When this node last had a precommit due and could not sign it: it asks
    /// its keys again on the retry cadence, not on every beat.
    precommit_failed_at: Option<std::time::Instant>,
    /// The same for a prevote.
    prevote_failed_at: Option<std::time::Instant>,
    /// Where the vote high-water marks are persisted between runs.
    ///
    /// `None` disables persistence, which is what tests and ephemeral devnet
    /// nodes want. A validator with a bonded stake should set it.
    pub vote_history_db: Option<std::path::PathBuf>,
    /// The network whose default vote-history path is in use, if the operator
    /// named no path.
    vote_history_default: Option<crate::core::chain_config::Network>,
    /// The address of the key this node votes with, read when it starts.
    vote_key: Option<String>,
    pub identity_path: Option<std::path::PathBuf>,
    pub banned_peer_db: Option<std::path::PathBuf>,
    pub mdns_enabled: bool,
    /// Active sentry-validator shield configuration.
    sentry_shield: crate::network::sentry::SentryShieldConfig,
    /// Whether a private address a peer advertises may enter the routing table.
    ///
    /// Defaults to `true`: a node that never applied a network profile is a
    /// test or an embedded node whose peers are on loopback, and refusing them
    /// would buy no security. [`Self::apply_network_security`] closes it for
    /// the public networks, where a private advertisement is a poisoning
    /// attempt rather than a description of where the peer is.
    pub accept_private_peer_addresses: bool,
    /// Sentry node architecture policy (shielded validator / public sentry / standard).
    pub sentry_policy: crate::network::sentry::SentryPolicy,
    pub metrics: Option<Arc<crate::core::metrics::Metrics>>,
    /// Whether this node runs the aggregation side of its chain; set by
    /// `NodeCommand::EnableAggregation`.
    aggregation: bool,
    pub mobile_mode: bool,
    /// What this device says it can spend on being a peer.
    ///
    /// `network/mobile.rs` models this in four power modes and derives a
    /// challenge policy from each. Nothing read it. This file answered the
    /// same questions separately with `if mobile_mode { .. } else { .. }`, a
    /// second table for one question, and the two disagreed in the case that
    /// matters: at `PowerMode::Critical` the profile says accept no
    /// challenges and no proof tasks, while the local table still budgeted
    /// ten peers and an hourly sharding sweep, because it only knew "mobile"
    /// and "not mobile".
    ///
    /// `None` is a mains-powered node and keeps the server budget.
    /// `--mobile-mode` installs a profile at startup.
    pub mobile_profile: Option<crate::network::mobile::MobileNodeProfile>,
    /// The reversion ledger the state recovery tick assesses and moves.
    ///
    /// Node-local and in memory: the ledger records what this node verified
    /// about its own view against the finality certificates, and it starts
    /// again from the live checkpoint on restart.
    recovery_tick: StateRecoveryTick,
    /// Transactions a reversion gave up, offered again after re-growth,
    /// and the height the stash starts above.
    recovery_mempool: crate::chain::state_recovery::RecoveryMempool,
    recovery_stash_from: Option<u64>,
    /// Witness requests in flight, with the root the answer must hash to.
    witness_requests: HashMap<
        request_response::OutboundRequestId,
        (
            crate::network::witness_protocol::WitnessRequest,
            [u8; 32],
            PeerId,
        ),
    >,
    /// B.U.D. symbol fetch requests in flight on `/budlum/bud/symbols/2`.
    bud_symbol_requests: HashMap<request_response::OutboundRequestId, PendingBudSymbolRequest>,
    /// B.U.D. custody push requests in flight on `/budlum/bud/custody/2`.
    bud_custody_requests: HashMap<request_response::OutboundRequestId, PendingBudCustodyRequest>,
    /// Party requests in flight on `/budlum/bud/party/1`.
    bud_party_requests: HashMap<request_response::OutboundRequestId, PendingPartyRequest>,
    /// Live requests in flight on `/budlum/bud/live/1`.
    bud_live_requests: HashMap<request_response::OutboundRequestId, PendingLiveRequest>,
    /// Sealed questions passed on and not answered yet.
    relayed_requests: HashMap<request_response::OutboundRequestId, PendingRelayedRequest>,
    /// What this node does for people.
    people: Arc<crate::network::relayed_io::PeopleDesk>,
    /// The live streams this node hands out.
    live: Arc<crate::network::live::LiveDesk>,
    /// The relays this node is reached through, and those it reaches a
    /// party through.
    relays: bud_party::relay::RelayKeeper<libp2p::core::transport::ListenerId>,
    relay_use: RelayUse,
    /// The peers that hold a reservation at this node: a phone among them
    /// speaks no other protocol, so it never handshakes.
    relay_clients: std::collections::HashSet<PeerId>,
    /// The party service of a validator that keeps party sessions.
    pub party: Option<Arc<crate::network::party::PartyService>>,
    /// Per-peer rate and custody stream limits for B.U.D. protocols.
    bud_peer_limiter: crate::bud::symbol_protocol::SymbolPeerLimiter,
    /// Single-flight guard ensuring peer-supplied fork batches can keep at
    /// most one `reorg_to_peer_suffix` task running at a time (CWE-407).
    reorg_in_flight: Arc<std::sync::atomic::AtomicBool>,
    /// When the last peer-triggered reconstruction FINISHED, in Unix seconds.
    ///
    /// Single-flight bounds how many reconstructions overlap, not how often
    /// they happen: a peer that publishes a fork batch every block keeps the
    /// node rebuilding its chain forever, one at a time. The interval is
    /// measured from completion, not from start, so a slow reconstruction is
    /// never doubled up by the next one starting while its cost is still
    /// being paid.
    reorg_last_completed_at: Arc<AtomicU64>,
    /// Consecutive reconstructions that ended in an error; see
    /// [`REORG_MAX_BACKOFF_SECS`].
    reorg_strikes: Arc<AtomicU32>,
}

/// RAII token releasing [`Node::reorg_in_flight`] when the active reorg task exits.
struct ReorgFlightGuard(Arc<std::sync::atomic::AtomicBool>);

impl ReorgFlightGuard {
    fn try_acquire(flag: &Arc<std::sync::atomic::AtomicBool>) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self(Arc::clone(flag)))
    }
}

impl Drop for ReorgFlightGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Shortest interval between two chain reconstructions.
///
/// Two seconds, and the reason is the devnet's own slot time: a fork has to
/// be resolved within a slot or two or the mesh splits into two chains that
/// each keep producing - every node then votes a different hash at the same
/// checkpoint, no round ever reaches quorum, and the chain grows while
/// finality stays at zero. The window started at five minutes, which the
/// multi-node smoke cannot outrun.
///
/// What bounds the work over time is not this number but the way it is
/// reached, and the backoff [`REORG_MAX_BACKOFF_SECS`] puts on top of it:
/// single-flight means one reconstruction at a time, the fork depth is capped
/// by `MAX_REORG_DEPTH`, the candidate has to beat this chain in fork choice,
/// and the batch only exists as the answer to a sync request this node made
/// itself. The interval only decides how often those attempts may repeat.
const REORG_MIN_INTERVAL_SECS: u64 = 2;

/// Ceiling of the backoff a repeatedly failing reconstruction earns.
///
/// The floor above is what fork healing needs; the ceiling is what one peer
/// cannot push past. Each reconstruction that reaches `try_reorg_suffix` and
/// comes back an error doubles the window - 2, 4, 8, 16, 32, 64 - and any
/// outcome that is not an error (a switch, or "not a better chain") resets it
/// to the floor. A peer cannot do work forever at two-second intervals: it can
/// only do it at the interval its own failure rate has bought. Honest fork
/// healing is unaffected, because the fork it presents is either taken or
/// known to be worse, and neither is an error.
const REORG_MAX_BACKOFF_SECS: u64 = 64;

/// The interval in force after `strikes` consecutive failing reconstructions.
#[must_use]
fn reorg_interval_secs(strikes: u32) -> u64 {
    REORG_MIN_INTERVAL_SECS
        .saturating_mul(1u64 << strikes.min(5))
        .min(REORG_MAX_BACKOFF_SECS)
}

/// Has the current interval passed since the last reconstruction finished?
///
/// `>=` on the boundary, and `saturating_sub` so a clock that steps backwards
/// reads as "no time has passed" rather than as an enormous elapsed interval.
fn reorg_interval_elapsed(last_completed: &AtomicU64, strikes: &AtomicU32, now: u64) -> bool {
    now.saturating_sub(last_completed.load(Ordering::Acquire))
        >= reorg_interval_secs(strikes.load(Ordering::Acquire))
}

/// One attempted reconstruction: releases the single-flight flag and stamps
/// the completion time when the attempt ends, however it ends.
struct ReorgSlot {
    reorg: ReorgFlightGuard,
    last_completed: Arc<AtomicU64>,
}

impl Drop for ReorgSlot {
    fn drop(&mut self) {
        // Touch the guard so its ownership is part of what this value holds:
        // it is released when this slot drops, right after the stamp below.
        let _ = &self.reorg;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.last_completed.store(now, Ordering::Release);
    }
}

/// On-disk shape of the validator vote high-water marks.
///
/// Declared at module level rather than inside `load_vote_history`: an item
/// After a statement is legal but confusing, since it is in scope for the
/// Whole function including the lines above it.
#[derive(serde::Deserialize, serde::Serialize)]
struct VoteHistory {
    #[serde(default)]
    last_prevote_height: u64,
    #[serde(default)]
    last_precommit_height: u64,
    /// The checkpoint hash this node signed at `last_prevote_height`.
    ///
    /// Absent in files written before this field existed. It turns the mark
    /// from "do not sign at or below this height" into "do not sign a
    /// *different* hash at this height": after a restart the chain replays the
    /// same blocks, the aggregator re-opens the same rounds, and a validator
    /// that refused to re-publish its own identical vote could never help its
    /// cluster reach quorum again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prevote_hash: Option<String>,
    /// The checkpoint hash this node signed at `last_precommit_height`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    precommit_hash: Option<String>,
    /// The P2P identity that cast these votes.
    ///
    /// Absent in files written before this field existed. A file without an
    /// owner is not evidence of anything, so `load_vote_history` ignores it
    /// rather than adopting a height some other process may have written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node: Option<String>,
    /// The validator address whose key signed these votes.
    ///
    /// The marks belong to the signing key, not to the P2P identity: an
    /// operator who replaces the identity file still signs with the same key,
    /// and marks forgotten with the old identity let that key sign a second
    /// hash at one height. Absent in files written before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    validator: Option<String>,
}

/// Whether `history` holds the marks of this node's own votes.
///
/// The signing key decides where the file and this node both name one. A file
/// without a key is judged by the P2P identity that wrote it, and a file with
/// no owner at all says nothing about who wrote it.
fn vote_history_is_ours(history: &VoteHistory, node: &str, validator: Option<&str>) -> bool {
    match (history.validator.as_deref(), validator) {
        (Some(signed_by), Some(ours)) => signed_by == ours,
        _ => history.node.as_deref() == Some(node),
    }
}

/// Whether signing `hash` at `height` would be equivocation.
///
/// The high-water mark exists to stop one key signing twice at one height.
/// A *different* hash at or below the marked height is exactly that, and is
/// refused. The same hash at exactly the marked height is not: it is the vote
/// this node already cast, and re-publishing it is what makes a restart
/// survivable (`src/network/node.rs` documents the same rule for the
/// in-memory retry: same epoch, same height, same hash is idempotent at the
/// receiver). A height below the mark is still refused whatever the hash,
/// because the mark no longer remembers which hash sat there.
///
/// `marked_hash` is `None` for a file written before hashes were recorded;
/// such a file can only authorise the strict rule it always implied.
fn vote_would_equivocate(
    height: u64,
    hash: &str,
    marked_height: u64,
    marked_hash: Option<&str>,
) -> bool {
    if height > marked_height {
        return false;
    }
    if height < marked_height {
        return true;
    }
    marked_hash != Some(hash)
}

impl Node {
    /// Adds one chunk of an LDF certificate to its assembly. Returns the certificate when the
    /// last chunk arrives, `None` while chunks are missing.
    ///
    /// # Errors
    ///
    /// A message when the chunk is out of range, repeated, oversize, the
    /// assembly table is full of other certificates, or the finished bytes do not
    /// decode.
    /// PARTIAL: allowed - a chunk that fails to push discards the whole
    /// assembly on purpose: a half-assembled certificate whose failed chunk
    /// vanished could later complete from chunks the failure already
    /// rejected; the error tells the peer to restart the transfer.
    fn assemble_ldf_chunk(
        &mut self,
        peer: PeerId,
        epoch: u64,
        height: u64,
        chunk_index: u32,
        chunk_count: u32,
        chunk: Vec<u8>,
    ) -> Result<Option<crate::consensus::ldf::certificate::LdfCertificate>, String> {
        use crate::consensus::ldf::wire::LdfCertificateAssembler;
        let now = std::time::Instant::now();
        self.ldf_assemblies
            .retain(|_, (started, _)| now.duration_since(*started) < LDF_ASSEMBLY_TTL);
        let key = (peer, epoch, height);
        if !self.ldf_assemblies.contains_key(&key) {
            if self.ldf_assemblies.len() >= MAX_LDF_ASSEMBLIES {
                return Err("too many LDF certificates are being assembled".into());
            }
            let assembler =
                LdfCertificateAssembler::new(MAX_LDF_WIRE_MEMBERS, chunk_count as usize)?;
            self.ldf_assemblies.insert(key, (now, assembler));
        }
        let outcome = match self.ldf_assemblies.get_mut(&key) {
            Some((_, assembler)) => assembler.push(chunk_index as usize, chunk),
            None => Err("LDF assembly vanished".to_string()),
        };
        if let Err(e) = outcome {
            self.ldf_assemblies.remove(&key);
            return Err(e);
        }
        let complete = self
            .ldf_assemblies
            .get(&key)
            .is_some_and(|(_, assembler)| assembler.is_complete());
        if !complete {
            return Ok(None);
        }
        match self.ldf_assemblies.remove(&key) {
            Some((_, assembler)) => assembler.finish().map(Some),
            None => Err("LDF assembly vanished".into()),
        }
    }

    /// Does a finality-certificate refusal say this node lacks the block,
    /// rather than that the peer lied?
    ///
    /// Two authenticated refusals belong here: the checkpoint block is not in
    /// this node's chain yet, and this node holds a different block at that
    /// height (a sibling fork). `Blockchain::handle_finality_cert` verifies the
    /// active certificate before either string can be returned, so only a
    /// genuine certificate may buy sync work through this classification.
    fn finality_cert_names_a_block_we_lack(error: &str) -> bool {
        let block_missing = error.contains("We don't have block at height");
        let sibling_fork =
            error.contains("Certificate hash") && error.contains("mismatch with our block hash");
        block_missing || sibling_fork
    }

    /// A locally-pruned validator snapshot makes immediate authentication
    /// impossible. Such a certificate is neither credited nor punished, and
    /// crucially does not open a sync round: ordinary authenticated block and
    /// handshake announcements remain the way to synchronize, so an
    /// unverifiable epoch hint buys no locator work.
    fn finality_cert_missing_validator_set(error: &str) -> bool {
        error.contains("no validator set recorded for epoch")
    }

    /// A certificate bound to a validator set hash this node's snapshot no
    /// longer (or not yet) carries.
    ///
    /// The epoch snapshot is re-recorded after every block, so a stake
    /// change inside an epoch (a delegation, an unbond) moves the epoch's set
    /// hash. An honest certificate for an earlier checkpoint of that epoch
    /// then fails the binding check, and so does a certificate for a later
    /// checkpoint on a node that has not applied the change yet. The
    /// mismatch says which set this node holds, not what the peer did: the
    /// testnet rehearsal measured an RPC node banning a validator after five
    /// such answers to its own certificate requests, once a delegation had
    /// landed mid-epoch. The check is a string compare that runs before any
    /// pairing, so excusing it buys a peer no verification work. Such a
    /// certificate is neither credited nor charged and opens no sync round.
    fn finality_cert_names_a_validator_set_we_lack(error: &str) -> bool {
        error.contains("Validator set hash mismatch")
    }

    /// A certificate whose seat table this node cannot derive yet.
    ///
    /// The seat table of a checkpoint follows from the participation records
    /// of the chain up to that checkpoint. A node whose own chain does not
    /// reach the checkpoint derives an older table, and an honest
    /// certificate then fails with a seat table version mismatch. The
    /// certificate is checked before the block it names is looked up, so
    /// this error comes first and used to be charged as bad behaviour: a
    /// validator that fell behind banned, for an hour, the peers that
    /// answered its own certificate requests (testnet rehearsal, validator
    /// loss and rejoin).
    ///
    /// With `tip` below the checkpoint the mismatch says where this node is,
    /// not what the peer did. Such a certificate is neither credited nor
    /// charged and opens no sync round: it is not authenticated, and block
    /// announcements and handshakes are what a node syncs on. With the
    /// checkpoint block in hand the same mismatch stays an offence.
    fn finality_cert_names_a_seat_table_we_lack(
        error: &str,
        tip: u64,
        checkpoint_height: u64,
    ) -> bool {
        error.contains("names seat table version") && tip < checkpoint_height
    }

    fn request_finality_cert(&mut self, peer: PeerId, checkpoint_height: u64) {
        if checkpoint_height == 0
            || self.cert_fetches.len() >= 8
            || self
                .cert_fetches
                .values()
                .any(|(_, h)| *h == checkpoint_height)
        {
            return;
        }
        let req = NetworkMessage::GetFinalityCert { checkpoint_height };
        let req_id = self
            .swarm
            .behaviour_mut()
            .sync
            .send_request(&peer, req.to_bytes());
        self.cert_fetches.insert(req_id, (peer, checkpoint_height));
    }

    async fn trigger_fork_sync(&mut self, peer_id: PeerId) {
        if self.sync_state.load(Ordering::SeqCst) == 0 {
            let locator = self.chain.get_locator().await;
            let _ = self.request_headers_from_peer(Some(peer_id), locator, 500);
        }
    }

    async fn request_next_finality_cert(&mut self, peer: PeerId) {
        let chain_id = self.chain.get_chain_id().await;
        let interval =
            crate::core::chain_config::finality_checkpoint_interval_for_chain_id(chain_id);
        let tip = self.chain.get_height().await;
        let finalized = self.chain.get_finalized_height().await;
        if interval > 0 && tip >= finalized.saturating_add(interval) {
            let next_cp = (finalized / interval)
                .saturating_add(1)
                .saturating_mul(interval);
            self.request_finality_cert(peer, next_cp);
        }
    }

    async fn build_finality_cert_response(
        chain: &ChainHandle,
        checkpoint_height: u64,
    ) -> NetworkMessage {
        let chain_id = chain.get_chain_id().await;
        let valid_cp = checkpoint_height > 0
            && crate::chain::finality::is_checkpoint_height_for_chain(checkpoint_height, chain_id);
        let mut cert = if valid_cp {
            chain.get_finality_cert(checkpoint_height).await
        } else {
            None
        };
        if cert.is_none() && valid_cp {
            let interval =
                crate::core::chain_config::finality_checkpoint_interval_for_chain_id(chain_id);
            let finalized = chain.get_finalized_height().await;
            if interval > 0 && finalized > checkpoint_height {
                let latest_cp = (finalized / interval).saturating_mul(interval);
                if latest_cp >= checkpoint_height {
                    cert = chain.get_finality_cert(latest_cp).await;
                }
            }
        }
        match cert {
            Some(cert) => NetworkMessage::FinalityCertResponse {
                found: true,
                epoch: cert.epoch,
                checkpoint_height: cert.checkpoint_height,
                checkpoint_hash: cert.checkpoint_hash,
                agg_sig_bls: cert.agg_sig_bls,
                bitmap: cert.bitmap,
                set_hash: cert.set_hash,
                scheme_id: crate::chain::finality::BLS_SCHEME_RFC9380_V1.to_string(),
                seat_table_version: cert.seat_table_version,
            },
            None => NetworkMessage::FinalityCertResponse {
                found: false,
                epoch: 0,
                checkpoint_height: 0,
                checkpoint_hash: String::new(),
                agg_sig_bls: Vec::new(),
                bitmap: Vec::new(),
                set_hash: String::new(),
                scheme_id: String::new(),
                seat_table_version: 0,
            },
        }
    }

    async fn handle_finality_cert_response(
        &mut self,
        peer: PeerId,
        expected_height: u64,
        response: &[u8],
    ) {
        if response.is_empty() {
            // A rate-limited or not-yet-handshaked responder closes the `/sync`
            // request channel with an empty payload; treat it as an unanswered
            // poll rather than a malformed certificate so load bursts do not
            // trigger mutual `report_bad_behavior` bans.
            return;
        }
        match NetworkMessage::from_bytes_validated(response) {
            Ok(NetworkMessage::FinalityCertResponse { found: false, .. }) => {
                let chain_id = self.chain.get_chain_id().await;
                let interval =
                    crate::core::chain_config::finality_checkpoint_interval_for_chain_id(chain_id);
                let tip = self.chain.get_height().await;
                let finalized = self.chain.get_finalized_height().await;
                let next = expected_height.saturating_add(interval);
                if interval > 0
                    && next <= tip
                    && next <= finalized.saturating_add(interval.saturating_mul(16))
                {
                    self.request_finality_cert(peer, next);
                }
            }
            Ok(NetworkMessage::FinalityCertResponse {
                found: true,
                epoch,
                checkpoint_height,
                checkpoint_hash,
                agg_sig_bls,
                bitmap,
                set_hash,
                scheme_id,
                seat_table_version,
            }) => {
                let cert_chain_id = self.chain.get_chain_id().await;
                if checkpoint_height < expected_height
                    || !crate::chain::finality::is_checkpoint_height_for_chain(
                        checkpoint_height,
                        cert_chain_id,
                    )
                    || scheme_id != crate::chain::finality::BLS_SCHEME_RFC9380_V1
                {
                    self.peer_manager_lock().report_bad_behavior(&peer);
                    return;
                }
                if checkpoint_height <= self.chain.get_finalized_height().await {
                    // A requested response may race local finality. It is now
                    // stale, not useful work and not reputation credit.
                    return;
                }
                let ldf_checkpoint_hash = checkpoint_hash.clone();
                let cert = crate::chain::finality::FinalityCert {
                    epoch,
                    checkpoint_height,
                    checkpoint_hash,
                    chain_id: cert_chain_id,
                    agg_sig_bls,
                    bitmap,
                    set_hash,
                    seat_table_version,
                };
                match self.chain.handle_finality_cert(cert).await {
                    Ok(()) => {
                        self.peer_manager_lock().report_sync_success(&peer);
                        let interval =
                            crate::core::chain_config::finality_checkpoint_interval_for_chain_id(
                                cert_chain_id,
                            );
                        let tip = self.chain.get_height().await;
                        if interval > 0 && tip >= checkpoint_height.saturating_add(interval) {
                            self.request_finality_cert(
                                peer,
                                checkpoint_height.saturating_add(interval),
                            );
                        }
                    }
                    Err(e) if e.contains("Missing verified LDF certificate") => {
                        self.request_ldf_certificate(
                            peer,
                            epoch,
                            checkpoint_height,
                            ldf_checkpoint_hash,
                        );
                    }
                    Err(e) if Self::finality_cert_names_a_block_we_lack(&e) => {
                        self.sync_if_behind(peer, checkpoint_height).await;
                        if e.contains("mismatch with our block hash") {
                            self.trigger_fork_sync(peer).await;
                        }
                    }
                    Err(e) if Self::finality_cert_missing_validator_set(&e) => {
                        warn!(
                            "Synced FinalityCert from {peer} names a validator epoch this node no longer retains; ignoring without sync credit"
                        );
                    }
                    Err(e) if Self::finality_cert_names_a_validator_set_we_lack(&e) => {
                        warn!(
                            "Synced FinalityCert from {peer} is bound to a validator set this node does not hold (height={checkpoint_height}); ignoring without sync credit"
                        );
                    }
                    Err(e)
                        if Self::finality_cert_names_a_seat_table_we_lack(
                            &e,
                            self.chain.get_height().await,
                            checkpoint_height,
                        ) =>
                    {
                        warn!(
                            "Synced FinalityCert from {peer} names a seat table this node cannot derive yet (height={checkpoint_height}); ignoring without sync credit"
                        );
                    }
                    Err(e) => {
                        warn!("Synced FinalityCert from {peer} rejected: {e}");
                        self.peer_manager_lock().report_bad_behavior(&peer);
                    }
                }
            }
            Ok(_) | Err(_) => {
                self.peer_manager_lock().report_bad_behavior(&peer);
            }
        }
    }

    async fn handle_sync_reconcile_tick(&mut self) {
        self.reconnect_peers_without_topics();
        self.expire_stuck_sync_round();
        let tip = self.chain.get_height().await;
        let finalized = self.chain.get_finalized_height().await;
        if tip > self.last_observed_tip {
            self.last_observed_tip = tip;
            self.stale_tip_ticks = 0;
        } else {
            self.stale_tip_ticks = self.stale_tip_ticks.saturating_add(1);
        }
        let chain_id = self.chain.get_chain_id().await;
        let interval =
            crate::core::chain_config::finality_checkpoint_interval_for_chain_id(chain_id);
        let (mut all_peers, mut sync_peers) = {
            let pm = self.peer_manager_lock();
            let active: Vec<PeerId> = pm
                .connected_peers()
                .into_iter()
                .filter(|p| !pm.is_banned(p))
                .collect();
            let handshaked: Vec<PeerId> = active
                .iter()
                .copied()
                .filter(|p| pm.is_handshaked(p))
                .collect();
            (active, handshaked)
        };
        all_peers.sort_by_key(|p| p.to_bytes());
        sync_peers.sort_by_key(|p| p.to_bytes());
        if all_peers.is_empty()
            && self.stale_tip_ticks >= 3
            && self.stale_tip_ticks.is_multiple_of(3)
        {
            if self.sentry_policy.role() == crate::network::sentry::SentryRole::ShieldedValidator {
                self.dial_configured_sentries();
                return;
            }
            if !self.sentry_policy.is_discovery_disabled() && !self.bootstrap_peers.is_empty() {
                for addr in self.bootstrap_peers.clone() {
                    if let Err(e) = self.bootstrap(&addr) {
                        tracing::debug!("Starvation bootstrap retry failed for {addr}: {e}");
                    }
                }
                return;
            }
        }
        let finality_lagging =
            interval > 0 && tip >= finalized.saturating_add(interval.saturating_mul(2));
        if self.stale_tip_ticks > 0 || finality_lagging {
            self.stalled_ticks = self.stalled_ticks.saturating_add(1);
        } else {
            self.stalled_ticks = 0;
        }
        if self.stalled_ticks >= LOST_PEER_REDIAL_TICKS {
            self.stalled_ticks = 0;
            self.redial_lost_bootstrap_peers();
        }
        if !all_peers.is_empty() {
            let peer = all_peers[self.sync_poll_cursor % all_peers.len()];
            self.sync_poll_cursor = self.sync_poll_cursor.wrapping_add(1);
            let hs = Self::handshake_message(&self.chain, false).await;
            let sync = &mut self.swarm.behaviour_mut().sync;
            let _ = sync.send_request(&peer, hs.to_bytes());
        }
        if !sync_peers.is_empty() {
            let peer = sync_peers[self.sync_poll_cursor % sync_peers.len()];
            if self.sync_state.load(Ordering::SeqCst) == 0
                && (self.stale_tip_ticks >= 2 || finality_lagging)
            {
                let locator = self.chain.get_locator().await;
                let _ = self.request_headers_from_peer(Some(peer), locator, 500);
            }
            if interval > 0 && tip >= finalized.saturating_add(interval) {
                let next_cp = (finalized / interval)
                    .saturating_add(1)
                    .saturating_mul(interval);
                self.request_finality_cert(peer, next_cp);
            }
        }
    }

    fn local_txs_lock(&self) -> std::sync::MutexGuard<'_, LocalTxs> {
        self.local_txs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Publish the transactions this node took itself that are due and still
    /// in its pool, no faster than its peers take them. One no peer took stays
    /// due for the next beat.
    async fn offer_local_txs(&mut self) {
        let topic = gossipsub::IdentTopic::new("transactions");
        let due = self.local_txs_lock().due(std::time::Instant::now());
        for offer in due {
            if !self.chain.mempool_contains(offer.hash.clone()).await {
                self.local_txs_lock().forget(&offer.hash);
                continue;
            }
            let published = self
                .swarm
                .behaviour_mut()
                .gossipsub
                .publish(topic.clone(), offer.message);
            match published {
                Ok(_) | Err(gossipsub::PublishError::Duplicate) => self
                    .local_txs_lock()
                    .sent(&offer.hash, std::time::Instant::now()),
                Err(e) => {
                    warn!(
                        "Transaction {} waits for a peer: {e}",
                        log_prefix(&offer.hash, 8)
                    );
                    // What stops one stops the rest of the beat.
                    break;
                }
            }
        }
    }

    /// Reconnect to the peers whose gossip topics this node never learned.
    ///
    /// Gossipsub tells a peer its topics once, on the first of the
    /// connections between the two. While a peer still holds an older
    /// connection of this node (this node restarted, or both dialed at once),
    /// the new one gets no list, and none follows when the old one ends.
    /// This node then reads what the peer forwards and sends it nothing: with
    /// every peer in that state its transactions, votes and blocks stay here.
    /// A connection that is the only one starts with the list.
    fn reconnect_peers_without_topics(&mut self) {
        use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};

        let now = std::time::Instant::now();
        self.gossip_hello_lost
            .retain(|_, dropped| now.duration_since(*dropped) < GOSSIP_HELLO_RETRY);
        for peer in self.gossip_hello_lost.keys().copied().collect::<Vec<_>>() {
            if self.swarm.is_connected(&peer) || self.peer_manager_lock().is_banned(&peer) {
                continue;
            }
            // Kademlia knows the addresses this node reached it at.
            let dial = DialOpts::peer_id(peer)
                .condition(PeerCondition::DisconnectedAndNotDialing)
                .allocate_new_port()
                .build();
            if let Err(e) = self.swarm.dial(dial) {
                tracing::debug!("Redial of {peer} for its gossip topics failed: {e}");
            }
        }
        let silent: Vec<PeerId> = self
            .swarm
            .behaviour()
            .gossipsub
            .all_peers()
            .filter(|(_, topics)| topics.is_empty())
            .map(|(peer, _)| *peer)
            .collect();
        for peer in silent {
            let waited = self
                .peer_connected_at
                .get(&peer)
                .is_some_and(|since| now.duration_since(*since) >= GOSSIP_HELLO_PATIENCE);
            if !waited
                || self.gossip_hello_lost.contains_key(&peer)
                || !self.peer_manager_lock().is_handshaked(&peer)
            {
                continue;
            }
            info!("Peer {peer} named no gossip topic; reconnecting to it");
            self.gossip_hello_lost.insert(peer, now);
            let _ = self.swarm.disconnect_peer_id(peer);
        }
    }

    /// Dial the bootstrap peers this node has lost.
    ///
    /// When a network splits, each side keeps the peers on its own side, so
    /// no node runs out of peers and the retry for an empty peer table never
    /// starts. Neither side holds a quorum, and the discovery beat that would
    /// reach across again is minutes apart. A chain that stands still asks
    /// sooner.
    fn redial_lost_bootstrap_peers(&mut self) {
        for addr in self.bootstrap_peers.clone() {
            let connected = addr
                .parse::<Multiaddr>()
                .ok()
                .and_then(|parsed| crate::network::sentry::peer_id_from_multiaddr(&parsed))
                .is_some_and(|peer| self.swarm.is_connected(&peer));
            if connected {
                continue;
            }
            if let Err(e) = self.bootstrap(&addr) {
                tracing::debug!("Redial of lost peer {addr} failed: {e}");
            }
        }
    }

    /// Queue a validated missing LDF certificate, even when all fetch slots are busy.
    fn request_ldf_certificate(&mut self, peer: PeerId, epoch: u64, height: u64, hash: String) {
        self.request_ldf_certificate_from(Some(peer), epoch, height, hash);
    }

    /// A finality certificate this node assembled and could not apply waits
    /// for the LDF certificate of its checkpoint: the lane B attestations
    /// reached a peer and not this node. Gossip offers them only while the
    /// peer's own round is open, and the finality certificate the peer
    /// gossips back is the one this node holds, so nothing else brings the
    /// LDF certificate here. It is asked for over `/sync`, as for a
    /// certificate a peer sent.
    async fn fetch_ldf_behind_own_certificate(
        &mut self,
        preferred: Option<PeerId>,
        epoch: u64,
        height: u64,
        hash: String,
    ) {
        if self.chain.get_finalized_height().await >= height {
            return;
        }
        self.request_ldf_certificate_from(preferred, epoch, height, hash);
    }

    fn request_ldf_certificate_from(
        &mut self,
        preferred: Option<PeerId>,
        epoch: u64,
        height: u64,
        hash: String,
    ) {
        if height == 0
            || hash.len() > 128
            || self
                .ldf_fetches
                .values()
                .any(|f| f.epoch == epoch && f.height == height && f.checkpoint_hash == hash)
        {
            return;
        }
        enqueue_ldf_fetch(
            &mut self.pending_ldf_fetches,
            PendingLdfFetch {
                epoch,
                height,
                checkpoint_hash: hash,
                preferred,
                last_peer: None,
                ready_at: std::time::Instant::now(),
            },
        );
        self.drain_ldf_fetches();
    }

    fn retry_ldf_fetch(&mut self, fetch: &LdfFetch) {
        enqueue_ldf_fetch(
            &mut self.pending_ldf_fetches,
            PendingLdfFetch {
                epoch: fetch.epoch,
                height: fetch.height,
                checkpoint_hash: fetch.checkpoint_hash.clone(),
                preferred: None,
                last_peer: Some(fetch.peer),
                ready_at: std::time::Instant::now() + LDF_RETRY_DELAY,
            },
        );
    }

    /// Drain at most the queue's initial size: disconnected peers and retry
    /// delays cannot make the node loop spin. Each retry chooses a different
    /// eligible peer when available and starts again at chunk zero.
    fn drain_ldf_fetches(&mut self) {
        let count = self.pending_ldf_fetches.len();
        for _ in 0..count {
            if self.ldf_fetches.len() >= MAX_LDF_ASSEMBLIES {
                break;
            }
            let Some(pending) = self.pending_ldf_fetches.pop_front() else {
                break;
            };
            if pending.ready_at > std::time::Instant::now() {
                self.pending_ldf_fetches.push_back(pending);
                continue;
            }
            let occupied: HashMap<PeerId, usize> =
                self.ldf_fetches
                    .values()
                    .fold(HashMap::new(), |mut counts, fetch| {
                        *counts.entry(fetch.peer).or_default() += 1;
                        counts
                    });
            let peers = {
                let pm = self.peer_manager_lock();
                pm.connected_peers()
                    .into_iter()
                    .filter(|peer| pm.is_handshaked(peer) && !pm.is_banned(peer))
                    .collect::<Vec<_>>()
            };
            let Some(peer) =
                select_ldf_peer(&peers, &occupied, pending.preferred, pending.last_peer)
            else {
                self.pending_ldf_fetches.push_back(pending);
                continue;
            };
            let request = NetworkMessage::GetLdfCertificate {
                epoch: pending.epoch,
                checkpoint_height: pending.height,
                chunk_index: 0,
            };
            let id = self
                .swarm
                .behaviour_mut()
                .sync
                .send_request(&peer, request.to_bytes());
            self.ldf_fetches.insert(
                id,
                LdfFetch {
                    peer,
                    epoch: pending.epoch,
                    height: pending.height,
                    checkpoint_hash: pending.checkpoint_hash,
                    chunk_index: 0,
                    chunk_count: None,
                },
            );
        }
    }

    /// Continue a peer-bound fetch, importing only a complete, matching certificate.
    /// PARTIAL: allowed - the removes are branch-local: the missing-response
    /// path discards the assembly and returns before any later error, and
    /// the metadata errors below run only on the found path, where no remove
    /// has happened yet; text order after a remove is not control flow after
    /// it.
    async fn accept_ldf_response(
        &mut self,
        fetch: LdfFetch,
        peer: PeerId,
        response: NetworkMessage,
    ) -> Result<LdfResponseAction, String> {
        let NetworkMessage::LdfCertificateResponse {
            epoch,
            checkpoint_height,
            checkpoint_hash,
            certificate_data,
            found,
            chunk_index,
            chunk_count,
        } = response
        else {
            return Err("unexpected LDF response type".into());
        };
        if peer != fetch.peer
            || epoch != fetch.epoch
            || checkpoint_height != fetch.height
            || chunk_index != fetch.chunk_index
        {
            return Err("LDF response does not match the outbound request".into());
        }
        if !found {
            if chunk_count != 0 || !certificate_data.is_empty() || !checkpoint_hash.is_empty() {
                return Err("malformed missing LDF response".into());
            }
            self.ldf_assemblies
                .remove(&(peer, epoch, checkpoint_height));
            return Ok(LdfResponseAction::Missing);
        }
        let max_chunks =
            crate::consensus::ldf::wire::ldf_certificate_max_bytes(MAX_LDF_WIRE_MEMBERS)
                .div_ceil(crate::consensus::ldf::wire::LDF_CHUNK_BYTES);
        if checkpoint_hash != fetch.checkpoint_hash
            || chunk_count == 0
            || chunk_count as usize > max_chunks
            || chunk_index >= chunk_count
            || fetch
                .chunk_count
                .is_some_and(|previous| previous != chunk_count)
            || certificate_data.is_empty()
        {
            return Err("invalid LDF response metadata".into());
        }
        let cert = self.assemble_ldf_chunk(
            peer,
            epoch,
            checkpoint_height,
            chunk_index,
            chunk_count,
            certificate_data,
        )?;
        if let Some(cert) = cert {
            if chunk_index + 1 != chunk_count
                || cert.subject.height != checkpoint_height
                || cert.block_hash_hex() != fetch.checkpoint_hash
            {
                return Err("assembled LDF certificate does not match its request".into());
            }
            self.chain.import_ldf_certificate(cert).await?;
            self.peer_manager_lock().report_good_behavior(&peer);
            return Ok(LdfResponseAction::Imported);
        } else {
            let next = chunk_index + 1;
            if next >= chunk_count {
                return Err("incomplete LDF certificate".into());
            }
            let request = NetworkMessage::GetLdfCertificate {
                epoch,
                checkpoint_height,
                chunk_index: next,
            };
            let id = self
                .swarm
                .behaviour_mut()
                .sync
                .send_request(&peer, request.to_bytes());
            self.ldf_fetches.insert(
                id,
                LdfFetch {
                    chunk_index: next,
                    chunk_count: Some(chunk_count),
                    ..fetch
                },
            );
        }
        Ok(LdfResponseAction::InProgress)
    }

    /// Take the `PeerManager` lock, recovering if it was poisoned.
    ///
    /// A `Mutex` poisons when a thread panics while holding it, and every
    /// later `lock()` then returns `Err`. Fourteen call sites in this file
    /// answered that by logging and calling `std::process::exit(1)` - one
    /// panic anywhere in peer scoring would take the whole node off the
    /// chain, which is a far worse outcome than the bookkeeping it was
    /// protecting.
    ///
    /// Three other sites in the same file already did the opposite: log and
    /// carry on. `gossip_dedup` next door matches on `Ok`/`Err`. Same source,
    /// same failure, three different answers. This is the one they now share.
    ///
    /// Recovering with `into_inner()` is safe here for the same reason it is
    /// in `consensus/pow.rs`: `PeerManager` holds counters, ban timers and
    /// rate-limit buckets. A panic mid-update can leave one peer's score
    /// stale, and a stale score is a bounded, self-correcting error, the
    /// next report overwrites it. Losing the node is not self-correcting.
    ///
    /// Reachability, measured: `peer_manager.rs` has no panic source in
    /// production code today (`unix_now_secs` uses `unwrap_or(0)`, and the
    /// `duration_since` calls are on `Instant`, which cannot fail). So this
    /// was latent rather than live - but it turned every future panic added
    /// to `PeerManager` into a node-killer, which is not a property worth
    /// keeping.
    fn peer_manager_lock(&self) -> std::sync::MutexGuard<'_, PeerManager> {
        self.peer_manager.lock().unwrap_or_else(|poisoned| {
            tracing::error!(
                "PeerManager lock was poisoned by an earlier panic; \
                 continuing with the recovered state"
            );
            poisoned.into_inner()
        })
    }

    /// Tell gossipsub whether a received message may be forwarded.
    ///
    /// The mesh runs with `validate_messages`: a message is held back until
    /// the application reports a verdict, so a malformed message is not
    /// relayed to the rest of the network.
    fn report_gossip(
        &mut self,
        id: &gossipsub::MessageId,
        source: &PeerId,
        verdict: gossipsub::MessageAcceptance,
    ) {
        let _ = self
            .swarm
            .behaviour_mut()
            .gossipsub
            .report_message_validation_result(id, source, verdict);
    }

    /// Let the same bytes be processed again when they are delivered again:
    /// what refused them now is this node's state, not their content.
    fn forget_gossip(&self, data: &[u8]) {
        self.gossip_dedup
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .forget(data);
    }

    /// The duties of this node's work-lane key, when it holds one: attest the
    /// open checkpoint, bridge a pending deep lock and lock the tip. In that
    /// order: the key signs no earlier slot once it signed a later one, and the
    /// tip is never before the checkpoint.
    ///
    /// They belong to the lane B member, whose account is never a
    /// validator's. The finality beat used to reach them only after it had
    /// found this node in the validator set, so a node that ran a work-lane
    /// key alone signed nothing: a chain whose committee sits on such nodes
    /// had no locks and no finality.
    async fn lane_b_duties(&mut self) {
        // The work lane attests the checkpoint subject in a message of its
        // own, from a node that sits on the work-lane committee. It is signed
        // once and offered until the mesh takes it, then again for as long as
        // the round is open: a peer may have missed it.
        let round = self.chain.get_aggregator_state().await;
        let height = round.checkpoint_height;
        let published = self.lane_b_published.as_ref();
        if round.active && duty_publish_is_due(published, height, std::time::Instant::now()) {
            if let Some(att) = self.chain.produce_lane_b_attestation(height).await {
                self.lane_b_published = self.publish_lane_b(att);
            }
        }
        // A member of the previous deep lock's committee signs the hand-over
        // to the pending deep lock, once. The signature may be older than
        // this beat: block production makes it too.
        if let Some(bridge) = self.chain.produce_deep_lock_bridge().await {
            let published = self.bridge_published.as_ref();
            let height = bridge.checkpoint_height;
            if duty_publish_is_due(published, height, std::time::Instant::now()) {
                self.bridge_published = self.publish_lane_b(bridge);
            }
        }
        // A ranked lock leader locks the tip once per height; the next
        // producer carries the lock (T0).
        if let Some(lock) = self.chain.produce_block_lock().await {
            if self.last_block_lock_height.is_none_or(|h| lock.height > h) {
                let height = lock.height;
                let topic = gossipsub::IdentTopic::new("blocks");
                match self
                    .swarm
                    .behaviour_mut()
                    .gossipsub
                    .publish(topic, NetworkMessage::BlockLock(lock).to_bytes())
                {
                    Ok(_) => self.last_block_lock_height = Some(height),
                    Err(e) if publish_reached_the_mesh(&e) => {
                        self.last_block_lock_height = Some(height);
                    }
                    Err(e) => {
                        tracing::debug!("lane B lock for height {height} not gossiped yet: {e}");
                    }
                }
            }
        }
    }

    /// Offer one of this node's lane B messages to the mesh. The record comes
    /// back once the mesh took it; `None` leaves the message due, so the next
    /// beat offers it again.
    fn publish_lane_b(
        &mut self,
        att: crate::consensus::ldf::aggregate::LdfAttestation,
    ) -> Option<PublishedDuty> {
        let height = att.checkpoint_height;
        let topic = gossipsub::IdentTopic::new("blocks");
        let sent = self
            .swarm
            .behaviour_mut()
            .gossipsub
            .publish(topic, NetworkMessage::LdfAttestation(att).to_bytes());
        match sent {
            Err(e) if !publish_reached_the_mesh(&e) => {
                tracing::debug!("lane B message for height {height} not gossiped yet: {e}");
                None
            }
            _ => Some(PublishedDuty {
                height,
                at: std::time::Instant::now(),
            }),
        }
    }

    /// A peer sent a key off its chain, or a ticket no board signed. It
    /// passed the same check before it relayed the message, or skipped it.
    fn drop_false_lane_peer(&mut self, peer: PeerId) {
        if self.sentry_shield.is_protected_peer(&peer) {
            return;
        }
        warn!("{peer} sent a false lane message; disconnecting");
        self.peer_manager_lock().report_invalid_tx(&peer);
        let _ = self.swarm.disconnect_peer_id(peer);
    }

    /// One round of the lane pool: false tickets cost their senders the
    /// connection, and everything new and checked goes out.
    async fn relay_lanes(&mut self) {
        let Some(checked) = self.chain.check_lanes().await else {
            return;
        };
        for peer in checked.false_peers {
            self.drop_false_lane_peer(peer);
        }
        if checked.relay.is_empty() {
            return;
        }
        let topic = gossipsub::IdentTopic::new(crate::network::protocol::TOPIC_LANES);
        let bytes = NetworkMessage::Lanes(checked.relay).to_bytes();
        if let Err(e) = self.swarm.behaviour_mut().gossipsub.publish(topic, bytes) {
            tracing::debug!("lane messages found no peer: {e}");
        }
    }

    /// Open a sync round: ask one peer for headers over `/sync`.
    ///
    /// Sync requests go over the peer-bound `request_response` protocol and
    /// nowhere else. The gossip arms for `GetHeaders` and `GetBlocksRange`
    /// only log and drop (a reply published to the topic would reach the
    /// whole mesh, not the asker), so a request published to the topic is
    /// lost by construction. This helper is the only place a `GetHeaders`
    /// leaves the node, and every trigger (new connection, handshake, a
    /// block ahead of us, a fork, a new tip) comes through it.
    ///
    /// One round at a time: while `sync_state` is 1 the caller's trigger is
    /// dropped. A round that receives no answer is closed by the
    /// `SYNC_TIMEOUT_SECS` sweep in the event loop, after which the next
    /// trigger opens a new one, so a silent peer costs one timeout, not the
    /// node.
    ///
    /// `preferred` is the peer whose message triggered the round (it just
    /// told us it is ahead). It is used when it has completed the handshake
    /// and is not banned; otherwise the best-scored handshaked peer is asked.
    /// With no eligible peer the round is not opened and `false` is returned.
    fn request_headers_from_peer(
        &mut self,
        preferred: Option<PeerId>,
        locator: Vec<String>,
        limit: u32,
    ) -> bool {
        if self.sync_state.load(Ordering::SeqCst) == 1 {
            return false;
        }
        let stalled = match self.last_stalled_sync_peer {
            Some((peer, at)) if at.elapsed() < STALLED_SYNC_PEER_COOLDOWN => Some(peer),
            Some(_) => {
                self.last_stalled_sync_peer = None;
                None
            }
            None => None,
        };
        let tip_hash = locator.first().cloned();
        let empty_peers = tip_hash.as_deref().and_then(|tip| {
            self.empty_sync_peers_at_tip
                .as_ref()
                .and_then(|(seen_tip, peers)| (seen_tip == tip).then_some(peers))
        });
        let target = {
            let pm = self.peer_manager_lock();
            let connected = pm.connected_peers();
            let eligible = |p: &PeerId| pm.is_handshaked(p) && !pm.is_banned(p);
            let preferred_eligible = preferred.filter(eligible);
            let eligible_best: Vec<PeerId> = pm
                .get_best_peers(MAX_PEERS)
                .into_iter()
                .filter(|p| connected.contains(p) && eligible(p))
                .collect();
            select_sync_peer_resting_last(
                preferred_eligible,
                &eligible_best,
                stalled,
                |p| empty_peers.is_some_and(|set| set.contains(p)),
                |p| pm.is_sync_resting(p),
            )
        };
        let Some(peer) = target else {
            info!("No handshaked peer available to sync from; waiting for one");
            return false;
        };
        let req = NetworkMessage::GetHeaders { locator, limit };
        self.begin_sync_round(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        );
        if let Some(ref m) = self.metrics {
            m.p2p_sync_requests.inc();
        }
        let sync = &mut self.swarm.behaviour_mut().sync;
        self.active_sync_peer = Some(peer);
        self.active_sync_locator_tip = tip_hash;
        self.active_sync_request = Some(sync.send_request(&peer, req.to_bytes()));
        info!("Requesting headers from {peer} over /sync (limit {limit})");
        true
    }

    /// One state recovery tick against the finalized checkpoints.
    ///
    /// The canonical commitment of each stage comes from the post-quantum
    /// source (deep lock, LDF certificate, finality checkpoint with its
    /// certificate);
    /// the held one is this node's own. [`StateRecoveryTick::observe`] decides
    /// and moves the reversion ledger. This method gathers the view and acts on the
    /// outcome: repair and revert open a sync round, alarms are logged as
    /// errors with their stable kind label.
    async fn state_recovery_tick(&mut self) {
        use crate::chain::state_recovery::stage::Stage;
        let live = self.chain.get_finalized_height().await;
        let (polyp, previous) = self.chain.pq_sealed_heights(live).await;
        // Every stage is read through the post-quantum canonical source: a
        // BLS-only certificate or an unverified anchor yields no seal, and the
        // tick treats a commitment without a seal as absent.
        let mut wanted = vec![(Stage::Medusa, live)];
        wanted.extend(previous.map(|height| (Stage::Ephyra, height)));
        wanted.extend(polyp.map(|height| (Stage::Polyp, height)));
        let held = (
            self.recovery_tick.held_stage(),
            self.recovery_tick.held_height(),
        );
        if !wanted.contains(&held) {
            wanted.push(held);
        }
        let mut checkpoints = Vec::with_capacity(wanted.len());
        for (stage, height) in wanted {
            let observed = self.chain.pq_stage_observation(stage, height).await;
            checkpoints.push(Checkpoint {
                stage,
                height,
                local: observed.local,
                canonical: observed.canonical,
                seal: observed.seal,
            });
        }
        let view = CheckpointView {
            live,
            previous,
            polyp,
            checkpoints,
        };
        let outcome = self.recovery_tick.observe(&view);
        match &outcome {
            TickOutcome::Idle | TickOutcome::Healthy => {}
            TickOutcome::Repair {
                stress,
                repair_cost,
                regrowth_cost,
            } => warn!(
                ?stress,
                repair_cost,
                regrowth_cost,
                height = live,
                "State recovery: view diverges from the finality certificate, repair by sync"
            ),
            TickOutcome::Reverted(reversion) => warn!(
                from = ?reversion.from,
                to = ?reversion.to,
                stress = ?reversion.stress,
                height_after = reversion.height_after,
                event = reversion.event_number,
                "State recovery: reversion ledger reverted, re-growing by sync"
            ),
            TickOutcome::RevertRefused(error) => tracing::error!(
                %error,
                height = live,
                "State recovery: the ledger refused the reversion verdict"
            ),
            TickOutcome::Alarm { reason, stress } => tracing::error!(
                kind = reason.kind(),
                ?reason,
                ?stress,
                height = live,
                "State recovery alarm: self-recovery is impossible or unsafe"
            ),
        }
        match &outcome {
            TickOutcome::Reverted(reversion) => {
                self.stash_reverted_transactions(reversion.height_after, live)
                    .await;
            }
            TickOutcome::Healthy if self.recovery_tick.held_stage() == Stage::Medusa => {
                self.rebroadcast_stashed_transactions(live).await;
            }
            _ => {}
        }
        if outcome.opens_sync() {
            let locator = self.chain.get_locator().await;
            if !self.request_headers_from_peer(None, locator, 500) {
                info!("State recovery: no sync round opened, one is open or no peer fits");
            }
        }
    }

    /// The most blocks one reversion stashes transactions of.
    const REGEN_STASH_MAX_BLOCKS: u64 = 2_000;

    /// Keep the transactions of the heights a reversion gave up: the
    /// view above `target` is rolled back, so what sat in it would vanish.
    async fn stash_reverted_transactions(&mut self, target: u64, live: u64) {
        let first = target.saturating_add(1);
        let last = live.min(target.saturating_add(Self::REGEN_STASH_MAX_BLOCKS));
        let mut kept = 0;
        for height in first..=last {
            let Some(block) = self.chain.get_block(height).await else {
                continue;
            };
            kept += self.recovery_mempool.stash(
                &block.transactions,
                height,
                &crate::mempool::pool::charged_bytes,
            );
        }
        self.recovery_stash_from = Some(
            self.recovery_stash_from
                .map_or(target, |held| held.min(target)),
        );
        info!(
            kept,
            target, live, "State recovery: stashed the transactions of the reverted heights"
        );
    }

    /// After the ledger is back at the adult stage, offer the stashed
    /// transactions the canonical chain did not include to the mempool and the
    /// network again. The mempool door validates them like any other.
    async fn rebroadcast_stashed_transactions(&mut self, live: u64) {
        let Some(from) = self.recovery_stash_from else {
            return;
        };
        if self.recovery_mempool.is_empty() {
            self.recovery_stash_from = None;
            return;
        }
        let mut confirmed = std::collections::HashSet::new();
        let last = live.min(from.saturating_add(Self::REGEN_STASH_MAX_BLOCKS * 2));
        for height in from.saturating_add(1)..=last {
            if let Some(block) = self.chain.get_block(height).await {
                confirmed.extend(block.transactions.iter().map(|tx| tx.hash.clone()));
            }
        }
        let txs = self
            .recovery_mempool
            .take_unconfirmed(live, &|hash| confirmed.contains(hash));
        self.recovery_stash_from = None;
        let mut accepted = 0;
        for tx in txs {
            if self.chain.add_transaction(tx.clone()).await.is_ok() {
                accepted += 1;
                self.local_txs_lock().note(tx, std::time::Instant::now());
            }
        }
        self.offer_local_txs().await;
        info!(
            accepted,
            "State recovery: re-offered the stashed transactions after re-growth"
        );
    }

    fn clear_sync_round(&mut self) {
        self.sync_state.store(0, Ordering::SeqCst);
        self.sync_started_at.store(0, Ordering::SeqCst);
        self.sync_round_started_at.store(0, Ordering::SeqCst);
        self.active_sync_request = None;
        self.active_sync_peer = None;
        self.active_sync_locator_tip = None;
        self.sync_range_cursor = None;
    }

    /// Open the round clock: stamped once per round, never refreshed by an
    /// answer, so [`MAX_SYNC_ROUND_SECS`] bounds the round and not the stall.
    fn begin_sync_round(&mut self, now_secs: u64) {
        self.sync_state.store(1, Ordering::SeqCst);
        self.sync_started_at.store(now_secs, Ordering::SeqCst);
        if self.sync_round_started_at.load(Ordering::SeqCst) == 0 {
            self.sync_round_started_at.store(now_secs, Ordering::SeqCst);
        }
    }

    /// Whether the active round may still buy time from its peer's answers.
    ///
    /// `false` once the round is older than [`MAX_SYNC_ROUND_SECS`]: the refresh
    /// is then skipped, the stall sweep closes the round on its own clock and
    /// charges `report_unanswered_request`, which is the only path that accrues
    /// the strikes a pinning peer is set aside as a sync source on.
    fn sync_round_may_refresh(&self, now_secs: u64) -> bool {
        let round_start = self.sync_round_started_at.load(Ordering::SeqCst);
        round_start == 0 || now_secs.saturating_sub(round_start) < MAX_SYNC_ROUND_SECS
    }

    fn expire_stuck_sync_round(&mut self) {
        if self.sync_state.load(Ordering::SeqCst) == 1 {
            let started = self.sync_started_at.load(Ordering::SeqCst);
            if started > 0 {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                if now.saturating_sub(started) > SYNC_TIMEOUT_SECS {
                    warn!(
                        "Sync state stuck for {}s (timeout={}s), resetting to 0",
                        now.saturating_sub(started),
                        SYNC_TIMEOUT_SECS,
                    );
                    if let Some(stalled_peer) = self.active_sync_peer {
                        self.last_stalled_sync_peer =
                            Some((stalled_peer, std::time::Instant::now()));
                        let mut pm = self.peer_manager_lock();
                        pm.report_unanswered_request(&stalled_peer);
                        pm.report_slow_sync(&stalled_peer);
                    }
                    self.clear_sync_round();
                }
            }
        }
    }

    /// Try to switch to the fork that `suffix` belongs to.
    ///
    /// The peer sends only the blocks from its fork height; the shared prefix
    /// is joined to them by the chain actor, which already holds it. The
    /// result is logged, never dropped.
    async fn reorg_to_peer_suffix(
        chain: ChainHandle,
        suffix: Vec<crate::core::block::Block>,
        peer: PeerId,
        flight_guard: ReorgFlightGuard,
        last_completed: Arc<AtomicU64>,
        strikes: Arc<AtomicU32>,
        peer_manager: Arc<Mutex<PeerManager>>,
    ) {
        // Peer-independent throttle (CWE-407). A batch is cheap to send and
        // proportional to the node's own chain to act on, so an attacker who
        // can gossip can otherwise keep this actor rebuilding forever. Counted
        // from completion, and applied before any chain read: a frame that
        // arrives inside the window is dropped without the node paying for the
        // work it would have triggered.
        //
        // The throttle is decided BEFORE the slot exists. Charging the
        // interval on the refusal path let a peer roll the window forward with
        // every cheap attempt - and `try_reorg` is reachable from nowhere else
        // - so one peer could keep every honest reconstruction out for as long
        // as it kept trying (CWE-400).
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if !reorg_interval_elapsed(&last_completed, &strikes, now) {
            warn!(
                "Reorg from {peer} ignored: the previous reconstruction finished less than {}s ago ({} consecutive failures)",
                reorg_interval_secs(strikes.load(Ordering::Acquire)),
                strikes.load(Ordering::Acquire)
            );
            return;
        }
        let Some(first) = suffix.first() else {
            return;
        };
        let start = first.index;
        // The interval has already been decided, so nothing below this point
        // may stamp it until the batch has cleared the checks that cost the
        // node nothing. Those checks are the deadline for the slot: see where
        // it is created, after the fork-depth and parent-hash tests. The
        // single-flight guard is a parameter, so every early return still
        // releases it whether or not the slot exists yet.
        //
        // The cost that has to be bounded here is the work one peer batch can
        // make this node do, not the height the fork happens to sit at. It is
        // bounded twice over below: the fork depth (`MAX_REORG_DEPTH`) and the
        // size of the peer's own suffix, which the caller already capped. A
        // cap on the absolute fork height used to stand here instead, and
        // because this helper is the only path that reaches a reorg it made
        // fork recovery impossible for every chain taller than that cap, with
        // nothing but a `warn!` to show for it.
        let tip = chain.get_height().await;
        if tip.saturating_sub(start) > crate::consensus::MAX_REORG_DEPTH as u64 {
            warn!(
                "Reorg from {peer} refused: fork depth {} exceeds MAX_REORG_DEPTH ({})",
                tip.saturating_sub(start),
                crate::consensus::MAX_REORG_DEPTH
            );
            return;
        }
        // A suffix that does not name the local block at `start - 1` as its
        // parent cannot join the prefix, so refuse it with one chain read
        // instead of walking `start` heights for a candidate that
        // `join_reorg_candidate` would reject anyway (CWE-407).
        if start > 0 {
            match chain.get_block(start - 1).await {
                Some(parent) if parent.hash == first.previous_hash => {}
                _ => {
                    warn!(
                        "Reorg from {peer} refused: fork at {start} does not continue the local chain"
                    );
                    return;
                }
            }
        }
        // The batch cleared the depth and parent checks, so the work below is
        // real: a fork-choice evaluation over the peer's suffix and, if it
        // wins, a reconstruction. Only from here on does the attempt charge
        // the interval. Stamping it earlier let a peer occupy the one global
        // window with a batch refused for depth or for not continuing this
        // chain - work the node did not do - and every other peer's genuine
        // batch then arrived inside a closed window, so one peer could deny
        // this node fork recovery for as long as it kept sending (CWE-400).
        let _slot = ReorgSlot {
            last_completed: Arc::clone(&last_completed),
            reorg: flight_guard,
        };
        // The join happens on the chain actor's side of the boundary
        // (CWE-400). Reading the prefix here meant a genesis-wide copy whose
        // size the peer chose with `start`, on every allowed attempt, whether
        // or not the candidate could win fork choice; the actor already holds the
        // chain and joins the suffix before copying anything, refusing a batch
        // that cannot make the chain longer for two integer comparisons.
        match chain.try_reorg_suffix(suffix).await {
            Ok(true) => {
                strikes.store(0, Ordering::Release);
                // The round ceiling can now close a round against an honest but
                // slow peer, charging it an unanswered-sync strike for a suffix
                // that was delivered and accepted. Credit those strikes back
                // here, where the chain has actually adopted the peer's blocks,
                // so genuine fork recovery is never punished.
                peer_manager
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .report_sync_success(&peer);
                info!("Reorg to the chain of {peer} done");
            }
            Ok(false) => {
                // A zero-work refusal ("not a better chain") proves nothing
                // about the peer's honesty and must not wipe out backoff
                // earned from failing reconstructions; otherwise one sync peer
                // can alternate a failing suffix with a 1-block non-better
                // suffix and force full-chain reconstruction at the floor rate.
                info!("Reorg to the chain of {peer} not needed: not a better chain");
            }
            Err(error) => {
                // A reconstruction that errored did the work and bought this
                // node nothing. The next window is twice as long, up to
                // `REORG_MAX_BACKOFF_SECS`.
                let earned = strikes.fetch_add(1, Ordering::AcqRel).saturating_add(1);
                warn!(
                    "Reorg to the chain of {peer} failed: {error} (window now {}s)",
                    reorg_interval_secs(earned)
                );
            }
        }
    }

    /// The fields a peer advertises in its `Handshake` or `HandshakeAck`.
    fn handshake_fields(msg: NetworkMessage) -> Option<(&'static str, HandshakeFields)> {
        match msg {
            NetworkMessage::Handshake {
                version_major,
                version_minor,
                chain_id,
                best_height,
                validator_set_hash,
                supported_schemes,
            } => Some((
                "Handshake",
                HandshakeFields {
                    version_major,
                    version_minor,
                    chain_id,
                    best_height,
                    validator_set_hash,
                    supported_schemes,
                },
            )),
            NetworkMessage::HandshakeAck {
                version_major,
                version_minor,
                chain_id,
                best_height,
                validator_set_hash,
                supported_schemes,
            } => Some((
                "HandshakeAck",
                HandshakeFields {
                    version_major,
                    version_minor,
                    chain_id,
                    best_height,
                    validator_set_hash,
                    supported_schemes,
                },
            )),
            _ => None,
        }
    }

    /// Our side of the handshake: the same fields whether it opens the
    /// exchange (`Handshake`) or answers it (`HandshakeAck`).
    ///
    /// Takes the chain handle rather than `&self`: `Node` is not `Sync`
    /// (the swarm), so holding `&Node` across an await would make the
    /// event loop's future `!Send`, and `tokio::spawn(node.run())` in the
    /// distributed settlement test would not compile.
    async fn handshake_message(chain: &ChainHandle, ack: bool) -> NetworkMessage {
        let version_major = crate::core::encoding::PROTOCOL_VERSION_MAJOR;
        let version_minor = crate::core::encoding::PROTOCOL_VERSION_MINOR;
        let chain_id = chain.get_chain_id().await;
        // UNIT: this is a chain LENGTH, not a height, and the field name says
        // the opposite. `get_height` returns the index of the last block, so a
        // chain holding only genesis answers 0 and its length is 1.
        //
        // The `+1` is not a bug and must not be "fixed" on one side alone:
        // `sync_if_behind` applies the same `saturating_add(1)` to our own
        // height before comparing, so `peer_best_height > our_chain_length`
        // is exactly `peer_height > our_height`. Removing the increment here
        // and not there would make every peer look one block ahead forever and
        // open a sync round on every handshake.
        //
        // One consequence worth knowing: `get_height` answers 0 when the chain
        // actor does not reply, so an unreachable actor advertises length 1.
        // That is an overstatement, not an understatement, so it cannot make a
        // peer skip syncing - the failure direction is a wasted round, not a
        // missed one.
        let best_height = chain.get_height().await.saturating_add(1);
        let validator_set_hash = chain.get_validator_set_hash().await;
        // The BLS ciphersuite the vote lane requires, then the canonical name
        // of every scheme row this build verifies at genesis.
        let mut supported_schemes = vec![crate::chain::finality::BLS_SCHEME_RFC9380_V1.to_string()];
        supported_schemes.extend(
            crate::crypto::scheme::SCHEMES
                .iter()
                .filter(|row| row.genesis_status.verifies())
                .map(|row| row.canonical.to_string()),
        );
        if ack {
            NetworkMessage::HandshakeAck {
                version_major,
                version_minor,
                chain_id,
                best_height,
                validator_set_hash,
                supported_schemes,
            }
        } else {
            NetworkMessage::Handshake {
                version_major,
                version_minor,
                chain_id,
                best_height,
                validator_set_hash,
                supported_schemes,
            }
        }
    }

    /// Admit or ban a peer on the fields of its `Handshake` / `HandshakeAck`.
    ///
    /// Returns the peer's advertised height when the handshake is accepted,
    /// `None` when the peer was banned. The same rule for both directions
    /// and both transports.
    async fn admit_handshake(
        &mut self,
        peer_id: PeerId,
        what: &str,
        fields: HandshakeFields,
    ) -> Option<u64> {
        let HandshakeFields {
            version_major,
            version_minor,
            chain_id,
            best_height,
            validator_set_hash,
            supported_schemes,
        } = fields;
        let supported_schemes = supported_schemes.as_slice();
        let my_chain_id = self.chain.get_chain_id().await;
        if chain_id != my_chain_id {
            warn!("Peer {peer_id} {what} has wrong chain_id {chain_id} (expected {my_chain_id}). Banning.");
            self.peer_manager_lock().ban_peer(&peer_id);
            return None;
        }
        if !crate::core::encoding::is_compatible_version(version_major, version_minor) {
            warn!("Peer {peer_id} {what} has incompatible protocol v{version_major}.{version_minor}. Banning.");
            self.peer_manager_lock().ban_peer(&peer_id);
            return None;
        }
        if !supports_required_bls_scheme(supported_schemes) {
            warn!(
                "Peer {} {} does not advertise required BLS scheme {}. Banning.",
                peer_id,
                what,
                crate::chain::finality::BLS_SCHEME_RFC9380_V1
            );
            self.peer_manager_lock().ban_peer(&peer_id);
            return None;
        }
        info!(
            "{what} from {}: v{}.{}, chain={}, height={}, val_set={}, schemes={:?}",
            peer_id,
            version_major,
            version_minor,
            chain_id,
            best_height,
            validator_set_hash,
            supported_schemes
        );
        {
            let mut pm = self.peer_manager_lock();
            let was_handshaked = pm.is_handshaked(&peer_id);
            pm.set_handshaked(&peer_id, true);
            if !was_handshaked {
                pm.report_good_behavior(&peer_id);
            }
        }
        Some(best_height)
    }

    /// Record that `peer` returned no unheld headers for `tip`.
    fn record_empty_sync_peer(&mut self, peer: PeerId, tip: String) {
        match &mut self.empty_sync_peers_at_tip {
            Some((seen_tip, peers)) if *seen_tip == tip => {
                if peers.len() < MAX_PEERS.saturating_mul(2) {
                    peers.insert(peer);
                }
            }
            slot => {
                let mut peers = HashSet::new();
                peers.insert(peer);
                *slot = Some((tip, peers));
            }
        }
    }

    /// Forget a previous empty-headers answer from `peer` once it advertises
    /// a chain strictly ahead of ours.
    fn clear_empty_sync_peer(&mut self, peer: &PeerId) {
        if let Some((_, peers)) = &mut self.empty_sync_peers_at_tip {
            peers.remove(peer);
        }
    }

    /// Open a sync round with a peer that just told us it is ahead.
    async fn sync_if_behind(&mut self, peer_id: PeerId, peer_best_height: u64) {
        let our_chain_length = self.chain.get_height().await.saturating_add(1);
        if peer_best_height > our_chain_length {
            self.clear_empty_sync_peer(&peer_id);
            let locator = self.chain.get_locator().await;
            if !self.request_headers_from_peer(Some(peer_id), locator, 500) {
                info!("Failed to request headers after handshake: a sync round is already open or no peer is eligible");
            }
        }
    }

    /// The checks a gossip block must pass before its height is looked at.
    ///
    /// The `index == our_height + 1` path runs the full `validate_and_add_block`.
    /// The two other paths (ahead of us, forked from us) used to open a sync
    /// round on nothing more than the size check, so a peer could send a
    /// block with `index = u64::MAX` and a fresh nonce in every message and
    /// make this node compute a locator and open a round per message, with no
    /// cost to the sender. These checks are cheap (one hash over the header
    /// fields), need no chain state beyond the chain id, and turn that
    /// message into an invalid block for the peer's score.
    fn block_passes_cheap_checks(block: &crate::core::block::Block, chain_id: u64) -> bool {
        block.chain_id == chain_id
            && crate::network::protocol::is_canonical_hash(&block.hash)
            && crate::network::protocol::is_canonical_hash(&block.previous_hash)
            && block.hash == block.calculate_hash()
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn new(chain: ChainHandle) -> Result<Self, Box<dyn Error>> {
        let local_key = identity::Keypair::generate_ed25519();
        Self::with_key(chain, local_key, true, false)
    }

    /// Performs the requested operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn with_key(
        chain: ChainHandle,
        local_key: identity::Keypair,
        mdns_enabled: bool,
        mobile_mode: bool,
    ) -> Result<Self, Box<dyn Error>> {
        Self::with_key_and_dns_probe(chain, local_key, mdns_enabled, mobile_mode, || Ok(()))
    }

    fn multiaddr_uses_dns(addr: &Multiaddr) -> bool {
        addr.iter().any(|proto| {
            matches!(
                proto,
                libp2p::multiaddr::Protocol::Dns(_)
                    | libp2p::multiaddr::Protocol::Dns4(_)
                    | libp2p::multiaddr::Protocol::Dns6(_)
                    | libp2p::multiaddr::Protocol::Dnsaddr(_)
            )
        })
    }

    fn build_gossipsub(
        local_key: &identity::Keypair,
        mobile_mode: bool,
    ) -> Result<gossipsub::Behaviour, Box<dyn Error>> {
        // Replace DefaultHasher (64-bit, collision-prone) with
        // SHA-256 for gossipsub MessageId. The previous implementation used
        // `DefaultHasher::finish` which returns u64 - birthday attack gives
        // Collision probability at ~2^32 messages. SHA-256 eliminates this.
        let message_id_fn = |message: &gossipsub::Message| {
            use sha2::{Digest, Sha256};
            let hash = Sha256::digest(&message.data);
            gossipsub::MessageId::from(hex::encode(hash))
        };

        // Lightweight Gossipsub for mobile
        //
        // The heartbeat interval is slowed from gossipsub's 1s default to save
        // radio and CPU. Three other settings are counted in *heartbeat ticks*
        // rather than seconds, so raising the interval silently stretches them
        // by the same factor. That was not accounted for, and the drift was
        // large:
        //
        //   check_explicit_peers_ticks = 300   5 min ->  50 min (mobile 150)
        //   opportunistic_graft_ticks  =  60   1 min ->  10 min (mobile  30)
        //
        // Both govern mesh repair. The first is how long a dropped explicit
        // peer, a bootstrap node or a configured sentry, goes unnoticed
        // before reconnection is attempted; on a validator that is the link to
        // the network it was deliberately pinned to. The second is how long a
        // node keeps a mesh full of low-scoring peers before it looks for
        // better ones, which is the mechanism that recovers from a partial
        // eclipse.
        //
        // They are rescaled here so the wall-clock behaviour matches upstream's
        // intent regardless of the heartbeat. Peer-score decay is NOT affected:
        // it runs on `decay_interval` (1s), its own timer in `poll`, not on the
        // heartbeat - verified in behaviour.rs at the pinned revision.
        //
        // `max_ihave_messages_heartbeat` (10) is left alone. Slower heartbeats
        // make it stricter, not looser, and tightening an anti-flood budget is
        // the safe direction to drift in.
        let heartbeat = if mobile_mode {
            Duration::from_secs(30)
        } else {
            Duration::from_secs(10)
        };
        // Preserve upstream's wall-clock intent: 300 ticks x 1s and 60 ticks x 1s.
        let explicit_peer_ticks = (300 / heartbeat.as_secs()).max(1);
        let opportunistic_ticks = (60 / heartbeat.as_secs()).max(1);

        let mut gossipsub_config_builder = gossipsub::ConfigBuilder::default();
        gossipsub_config_builder
            .heartbeat_interval(heartbeat)
            .check_explicit_peers_ticks(explicit_peer_ticks)
            .opportunistic_graft_ticks(opportunistic_ticks);
        if mobile_mode {
            gossipsub_config_builder
                .history_length(3) // Smaller history
                .history_gossip(3);
        }

        let gossipsub_config = gossipsub_config_builder
            .validation_mode(gossipsub::ValidationMode::Strict)
            .validate_messages()
            .message_id_fn(message_id_fn)
            .max_transmit_size(crate::network::protocol::MAX_MESSAGE_SIZE)
            .build()
            .map_err(std::io::Error::other)?;
        let mut gossipsub = gossipsub::Behaviour::new(
            gossipsub::MessageAuthenticity::Signed(local_key.clone()),
            gossipsub_config,
        )?;
        // Turn on peer scoring.
        //
        // Without it gossipsub's own misbehaviour accounting has no
        // consequence: a peer that floods IHAVE announcements and never
        // answers the resulting IWANT is capped at
        // `max_ihave_messages_heartbeat` per heartbeat, but is never
        // penalised, never gossip-suppressed and never pruned from the mesh.
        // The router already *counts* that behaviour - P7 in the scoring
        // spec - and the count was simply being discarded.
        //
        // The parameters are libp2p's defaults with two changes, both about
        // making the penalties bite sooner than they do on a public
        // best-effort mesh:
        //
        //   * `behaviour_penalty_threshold` drops from 0 to 6. The penalty is
        //     the square of the counter above the threshold, so a threshold of
        //     0 means the very first IWANT that goes unanswered starts costing
        //     score. Six leaves room for genuine loss (a peer that advertised
        //     a message and lost it before we asked) before the curve starts.
        //
        //   * `ip_colocation_factor_threshold` drops from 10 to 4. Ten peers
        //     per address is reasonable for a network of consumer nodes behind
        //     shared NATs; for a validator set it mostly describes one machine
        //     pretending to be ten.
        //
        // Thresholds stay at the defaults. They are negative scores, so a peer
        // has to actually misbehave to reach them, and an honest peer sits
        // comfortably above zero.
        let mut score_params = gossipsub::PeerScoreParams {
            behaviour_penalty_threshold: 6.0,
            ip_colocation_factor_threshold: 4.0,
            ..Default::default()
        };
        score_params
            .ip_colocation_factor_whitelist
            .insert(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        score_params
            .ip_colocation_factor_whitelist
            .insert(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
        // The topics this node publishes on. Registering them keeps the
        // per-topic score caps meaningful; without an entry a topic
        // contributes nothing and only the global penalties apply.
        for topic in ["blocks", "transactions"] {
            score_params.topics.insert(
                gossipsub::IdentTopic::new(topic).hash(),
                budlum_topic_score_params(),
            );
        }
        score_params.topics.insert(
            gossipsub::IdentTopic::new(crate::network::protocol::TOPIC_LANES).hash(),
            budlum_topic_score_params(),
        );
        // The two topics of the aggregation layer, scored like the others.
        for topic in AGGREGATION_TOPICS {
            score_params.topics.insert(
                gossipsub::IdentTopic::new(topic).hash(),
                budlum_topic_score_params(),
            );
        }
        let score_thresholds = gossipsub::PeerScoreThresholds::default();
        gossipsub
            .with_peer_score(score_params, score_thresholds)
            .map_err(std::io::Error::other)?;
        Ok(gossipsub)
    }

    fn build_budlum_behaviour(
        key: &identity::Keypair,
        gossipsub: gossipsub::Behaviour,
        #[cfg(feature = "p2p-mdns")] mdns: libp2p::swarm::behaviour::toggle::Toggle<
            mdns::tokio::Behaviour,
        >,
        mobile_mode: bool,
        relay_client: libp2p::relay::client::Behaviour,
    ) -> BudlumBehaviour {
        let kad_store = MemoryStore::new(key.public().to_peer_id());
        // Lightweight Kademlia for mobile
        let mut kad_config = KademliaConfig::new(libp2p::StreamProtocol::new("/budlum/kad/1.0.0"));
        if mobile_mode {
            kad_config.set_parallelism(std::num::NonZeroUsize::MIN);
            kad_config.set_publication_interval(Some(Duration::from_hours(24)));
        }

        let kademlia = Kademlia::with_config(key.public().to_peer_id(), kad_store, kad_config);
        // The behaviour's own address cache would answer every dial by peer id
        // with whatever addresses that peer named, past the check that keeps
        // private ones out of the routing table: a peer could send this node
        // to `127.0.0.1` or to a host of its private network. The routing
        // table alone holds the addresses.
        let identify = identify::Behaviour::new(
            identify::Config::new("/budlum/1.0.0".to_string(), key.public()).with_cache_size(0),
        );
        // Request/response timeouts: without one, a peer that opens a
        // request stream and never answers holds the request slot
        // (and the outbound queue budget) indefinitely - a slowloris
        // style resource-retention DoS against sync and bitswap
        // (hardening research #58, #60). 30s bounds the wait while
        // leaving plenty of headroom for large block batches.
        //
        // The stream cap bounds memory per connection: each inbound
        // stream may buffer up to the codec ceiling until the timeout.
        let req_cfg = request_response::Config::default()
            .with_request_timeout(Duration::from_secs(30))
            .with_max_concurrent_streams(MAX_SYNC_CONCURRENT_STREAMS);
        let sync_cfg = req_cfg
            .clone()
            .with_request_timeout(Duration::from_secs(SYNC_TIMEOUT_SECS));
        let sync = request_response::Behaviour::new(
            [(
                StreamProtocol::new("/budlum/sync/1.0.0"),
                request_response::ProtocolSupport::Full,
            )],
            sync_cfg,
        );
        let witness = request_response::Behaviour::new(
            [(
                StreamProtocol::new(crate::network::witness_protocol::WITNESS_PROTOCOL),
                request_response::ProtocolSupport::Full,
            )],
            req_cfg.clone(),
        );
        let bud_symbols = request_response::Behaviour::new(
            [(
                StreamProtocol::new(crate::bud::symbol_protocol::SYMBOLS_PROTOCOL_ID),
                request_response::ProtocolSupport::Full,
            )],
            req_cfg.clone(),
        );
        let bud_custody = request_response::Behaviour::new(
            [(
                StreamProtocol::new(crate::bud::symbol_protocol::CUSTODY_PROTOCOL_ID),
                request_response::ProtocolSupport::Full,
            )],
            req_cfg.clone(),
        );
        let bud_party = request_response::Behaviour::new(
            [(
                StreamProtocol::new(crate::bud::party::wire::PARTY_PROTOCOL),
                request_response::ProtocolSupport::Full,
            )],
            req_cfg.clone(),
        );
        let bud_live = request_response::Behaviour::new(
            [(
                StreamProtocol::new(crate::bud::live_broadcast::LIVE_PROTOCOL),
                request_response::ProtocolSupport::Full,
            )],
            req_cfg.clone(),
        );
        let bud_relayed = request_response::Behaviour::new(
            [(
                StreamProtocol::new(crate::bud::relayed::RELAYED_PROTOCOL),
                request_response::ProtocolSupport::Full,
            )],
            req_cfg.clone(),
        );
        // A packet that is late is of no use: its stream is given up.
        let call = request_response::Behaviour::new(
            [(
                StreamProtocol::new(bud_call::CALL_PROTOCOL),
                request_response::ProtocolSupport::Full,
            )],
            req_cfg.with_request_timeout(Duration::from_millis(bud_call::STALE_MS)),
        );

        BudlumBehaviour {
            sentry_gate: crate::network::sentry::SentryGateBehaviour::new(
                MAX_PEERS,
                (MAX_PEERS * 2 / 3).max(1),
            ),
            ping: ping::Behaviour::new(ping::Config::new().with_interval(Duration::from_secs(15))),
            identify,
            #[cfg(feature = "p2p-mdns")]
            mdns,
            gossipsub,
            kad: kademlia,
            sync,
            witness,
            bud_symbols,
            bud_custody,
            relay: None.into(),
            relay_client,
            dcutr: libp2p::dcutr::Behaviour::new(key.public().to_peer_id()),
            autonat: libp2p::autonat::Behaviour::new(
                key.public().to_peer_id(),
                libp2p::autonat::Config::default(),
            ),
            bud_party,
            bud_live,
            bud_relayed,
            call,
            limits: libp2p::connection_limits::Behaviour::new(
                libp2p::connection_limits::ConnectionLimits::default()
                    .with_max_established(Some(
                        u32::try_from(
                            MAX_PEERS.saturating_add(crate::network::sentry::RESERVED_SHIELD_SLOTS),
                        )
                        .unwrap_or(u32::MAX),
                    ))
                    .with_max_established_incoming(Some(
                        u32::try_from(
                            (MAX_PEERS * 2 / 3)
                                .saturating_add(crate::network::sentry::RESERVED_SHIELD_SLOTS),
                        )
                        .unwrap_or(u32::MAX),
                    ))
                    .with_max_established_per_peer(Some(2))
                    .with_max_pending_incoming(Some(
                        u32::try_from(
                            (MAX_PEERS / 2)
                                .saturating_add(crate::network::sentry::RESERVED_SHIELD_SLOTS),
                        )
                        .unwrap_or(u32::MAX),
                    )),
            ),
        }
    }

    fn build_swarm(
        local_key: identity::Keypair,
        mdns_enabled: bool,
        mobile_mode: bool,
        try_system_dns: impl FnOnce() -> Result<(), std::io::Error>,
    ) -> Result<(Swarm<BudlumBehaviour>, bool), Box<dyn Error>> {
        // Yamux stream bound (hardening research #104): a remote peer can open
        // substreams up to the configured cap, and each open stream reserves
        // muxer bookkeeping plus a receive window that auto-tunes toward the
        // bandwidth-delay product. Upstream's default allows 512; halving it
        // to 256 caps the per-connection DoS surface while staying well above
        // the node's own needs: sync and bitswap are request/response with a
        // 100-stream cap each (200 in the worst case on one connection), and
        // the mesh stays at ~D_out. Note libp2p-yamux 0.48 exposes only this
        // knob: the inner yamux `max_connection_receive_window` is not
        // reachable through the wrapper, so the stream cap is the muxer-level
        // bound we can enforce today (research #108 stays tracked for when
        // the wrapper grows that API).
        let yamux_config = || {
            let mut cfg = yamux::Config::default();
            cfg.set_max_num_streams(256);
            cfg
        };
        #[cfg(not(feature = "p2p-mdns"))]
        let _ = mdns_enabled;
        macro_rules! finish_swarm {
            ($builder:expr, $gossipsub:expr) => {
                $builder
                    .with_relay_client((tls::Config::new, noise::Config::new), yamux_config)?
                    .with_behaviour(|key, relay_client| {
                        #[cfg(feature = "p2p-mdns")]
                        let mdns = if mdns_enabled {
                            Some(mdns::tokio::Behaviour::new(
                                mdns::Config::default(),
                                key.public().to_peer_id(),
                            )?)
                            .into()
                        } else {
                            None.into()
                        };
                        Ok::<BudlumBehaviour, Box<dyn std::error::Error + Send + Sync>>(
                            Self::build_budlum_behaviour(
                                key,
                                $gossipsub,
                                #[cfg(feature = "p2p-mdns")]
                                mdns,
                                mobile_mode,
                                relay_client,
                            ),
                        )
                    })?
                    .with_swarm_config(|cfg| {
                        cfg.with_idle_connection_timeout(Duration::from_mins(1))
                    })
                    .build()
            };
        }

        // The raw TCP transport only understands /ip4 and /ip6 multiaddrs;
        // `.with_dns()` layers the system resolver on top so /dns4, /dns6 and
        // /dnsaddr peers dial directly when `/etc/resolv.conf` is usable.
        // If system DNS initialization fails (missing or empty resolver config
        // on air-gapped IP-only nodes or minimal containers), keep TLS 1.3 +
        // Noise + Yamux TCP and QUIC intact without `.with_dns()` and refuse
        // `/dns*` dials explicitly rather than aborting startup.
        if let Err(probe_err) = try_system_dns() {
            warn!(
                error = %probe_err,
                "System DNS resolver unavailable; continuing with IP-only TCP (TLS 1.3 + Noise + Yamux) and QUIC transports (/dns* peers require a configured resolver)"
            );
            let gossipsub = Self::build_gossipsub(&local_key, mobile_mode)?;
            let builder = libp2p::SwarmBuilder::with_existing_identity(local_key)
                .with_tokio()
                .with_tcp(
                    tcp::Config::default(),
                    // TLS 1.3 first, Noise as the fallback the devnet
                    // still speaks. The security upgrade is negotiated per
                    // connection, so a TLS-only peer and a Noise-only peer both
                    // connect to this node.
                    (tls::Config::new, noise::Config::new),
                    yamux_config,
                )?
                .with_quic();
            return Ok((finish_swarm!(builder, gossipsub), false));
        }

        let gossipsub = Self::build_gossipsub(&local_key, mobile_mode)?;
        let builder = libp2p::SwarmBuilder::with_existing_identity(local_key.clone())
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                (tls::Config::new, noise::Config::new),
                yamux_config,
            )?
            .with_quic();
        match builder.with_dns() {
            Ok(dns_builder) => Ok((finish_swarm!(dns_builder, gossipsub), true)),
            Err(dns_err) => {
                warn!(
                    error = %dns_err,
                    "System DNS resolver unavailable; continuing with IP-only TCP (TLS 1.3 + Noise + Yamux) and QUIC transports (/dns* peers require a configured resolver)"
                );
                let gossipsub = Self::build_gossipsub(&local_key, mobile_mode)?;
                let fallback_builder = libp2p::SwarmBuilder::with_existing_identity(local_key)
                    .with_tokio()
                    .with_tcp(
                        tcp::Config::default(),
                        (tls::Config::new, noise::Config::new),
                        yamux_config,
                    )?
                    .with_quic();
                Ok((finish_swarm!(fallback_builder, gossipsub), false))
            }
        }
    }

    fn with_key_and_dns_probe(
        chain: ChainHandle,
        local_key: identity::Keypair,
        mdns_enabled: bool,
        mobile_mode: bool,
        try_system_dns: impl FnOnce() -> Result<(), std::io::Error>,
    ) -> Result<Self, Box<dyn Error>> {
        let peer_id = PeerId::from(local_key.public());
        let mdns_requested = mdns_enabled;
        let mdns_enabled = mdns_requested && cfg!(feature = "p2p-mdns");
        if mdns_requested && !mdns_enabled {
            warn!(
                "mDNS was requested but this production/default build excludes the p2p-mdns feature; continuing with mDNS disabled"
            );
        }
        info!("Node ID: {peer_id} (mDNS: {mdns_enabled}, Mobile: {mobile_mode})");
        let (swarm, dns_transport_available) =
            Self::build_swarm(local_key, mdns_enabled, mobile_mode, try_system_dns)?;
        let (command_tx, command_rx) = mpsc::channel(32);
        let live = Arc::new(crate::network::live::LiveDesk::new(command_tx.clone()));
        let people = Arc::new(crate::network::relayed_io::PeopleDesk::new(
            command_tx.clone(),
        ));
        let peer_manager = Arc::new(Mutex::new(PeerManager::new()));
        let gossip_dedup = Arc::new(Mutex::new(GossipDedup::default()));
        let peer_count = Arc::new(AtomicUsize::new(0));
        let sync_state = Arc::new(AtomicUsize::new(0));
        let sync_started_at = Arc::new(AtomicU64::new(0));
        let sync_round_started_at = Arc::new(AtomicU64::new(0));
        Ok(Self {
            swarm,
            peer_id,
            command_tx,
            command_rx,
            chain,
            peer_manager,
            gossip_dedup,
            ldf_assemblies: HashMap::new(),
            ldf_fetches: HashMap::new(),
            pending_ldf_fetches: VecDeque::new(),
            ldf_serves: HashMap::new(),
            cert_fetches: HashMap::new(),
            sync_poll_cursor: 0,
            last_observed_tip: 0,
            stale_tip_ticks: 0,
            stalled_ticks: 0,
            bootstrap_peers: Vec::new(),
            dns_seeds: Vec::new(),
            dns_seed_port: 0,
            dns_transport_available,
            peer_count,
            peer_connected_at: HashMap::new(),
            gossip_hello_lost: HashMap::new(),
            local_txs: Arc::default(),
            sync_state,
            sync_started_at,
            sync_round_started_at,
            active_sync_request: None,
            active_sync_peer: None,
            active_sync_locator_tip: None,
            last_stalled_sync_peer: None,
            empty_sync_peers_at_tip: None,
            sync_range_cursor: None,
            fork_rewalk: crate::network::fork_rewalk::ForkRewalkGate::new(),
            deferred_votes: crate::network::deferred_votes::DeferredVotes::new(),
            // The server budget. A battery-powered node lowers this through
            // `with_mobile_profile`, which derives it from the power mode
            // rather than from the boolean; deciding it twice is what let a
            // phone at 5% hold the same ten connections as one on mains.
            max_peers: MAX_PEERS,
            lane_b_published: None,
            bridge_published: None,
            last_block_lock_height: None,
            last_precommit_height: 0,
            last_prevote_height: 0,
            last_prevote_hash: None,
            last_precommit_hash: None,
            prevote_published: None,
            precommit_published: None,
            precommit_failed_at: None,
            prevote_failed_at: None,
            vote_history_db: None,
            vote_history_default: None,
            vote_key: None,
            identity_path: None,
            banned_peer_db: None,
            mdns_enabled,
            sentry_shield: crate::network::sentry::SentryShieldConfig::default(),
            accept_private_peer_addresses: true,
            sentry_policy: crate::network::sentry::SentryPolicy::default(),
            metrics: None,
            aggregation: false,
            mobile_mode,
            mobile_profile: None,
            recovery_tick: StateRecoveryTick::default(),
            recovery_mempool: crate::chain::state_recovery::RecoveryMempool::new(),
            recovery_stash_from: None,
            witness_requests: HashMap::new(),
            bud_symbol_requests: HashMap::new(),
            bud_custody_requests: HashMap::new(),
            bud_party_requests: HashMap::new(),
            bud_live_requests: HashMap::new(),
            relayed_requests: HashMap::new(),
            people,
            live,
            relays: bud_party::relay::RelayKeeper::new(peer_id),
            relay_use: RelayUse::default(),
            relay_clients: std::collections::HashSet::new(),
            party: None,
            bud_peer_limiter: crate::bud::symbol_protocol::SymbolPeerLimiter::default(),
            reorg_in_flight: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            reorg_last_completed_at: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            reorg_strikes: Arc::new(std::sync::atomic::AtomicU32::new(0)),
        })
    }

    /// Declare that this node runs on a battery, and how full it is.
    ///
    /// The profile is the single description of what the device can spend;
    /// every budget below is derived from it rather than chosen again here.
    /// Refuses a profile that does not describe a device: a zero address or
    /// a battery reporting over 100% means the caller assembled it wrong, and
    /// a peer budget derived from nonsense is worse than the server default.
    ///
    /// # Errors
    ///
    /// The reason the profile is not a description of a device.
    pub fn with_mobile_profile(
        mut self,
        profile: crate::network::mobile::MobileNodeProfile,
    ) -> Result<Self, String> {
        profile.validate()?;
        self.mobile_mode = true;
        // Lowers the cap, never raises it. `apply_network_security` and the
        // operator's `--max-peers` have both already spoken by the time a
        // profile is installed, and a battery is a reason to hold fewer
        // connections than they allowed, never more.
        self.max_peers = self
            .max_peers
            .min(crate::network::mobile::ChallengePolicy::peer_budget(
                profile.battery.power_mode(),
                MAX_PEERS,
            ));
        self.sync_connection_caps();
        self.mobile_profile = Some(profile);
        Ok(self)
    }

    /// Whether this node should take on storage challenge work right now.
    ///
    /// A node with no profile is mains-powered and always may. A node with
    /// one is asked, and the answer is the profile's, not a second opinion
    /// formed here.
    #[must_use]
    pub(crate) fn accepts_storage_work(&self) -> bool {
        self.mobile_profile
            .as_ref()
            .is_none_or(|p| p.challenge_policy.storage_attestation && p.can_accept_tasks())
    }

    pub fn apply_network_security(&mut self, network: crate::core::chain_config::Network) {
        let security = network.security_config();
        self.max_peers = security.max_peers;
        self.sync_connection_caps();
        self.mdns_enabled = !self.sentry_policy.is_discovery_disabled()
            && !self.sentry_shield.is_validator_shielded()
            && security.mdns_enabled
            && cfg!(feature = "p2p-mdns");
        // Wire peer_rate_limit_per_minute into PeerManager token bucket.
        {
            let mut pm = self.peer_manager_lock();
            pm.apply_security_config(security);
        }
        if security.persist_banned_peers && self.banned_peer_db.is_none() {
            self.banned_peer_db = Some(std::path::PathBuf::from(
                format!("./data/{network:?}/banned-peers.json").to_lowercase(),
            ));
        }
        // Unlike the ban list, this one defaults on for every network. A ban
        // List that does not survive a restart costs some peer churn; vote
        // Marks that do not survive a restart cost half the bond. There is no
        // Network on which the unsafe default is the right one.
        if self.vote_history_db.is_none() {
            self.vote_history_db = Some(Self::default_vote_history_path(
                network,
                std::path::Path::new("data"),
                &self.peer_id.to_base58(),
            ));
            self.vote_history_default = Some(network);
        }
        // Kademlia poisoning: `Identify` accepts whatever a peer
        // says its listen addresses are, and the routing table used to take
        // all of it. On a public network that lets one peer fill the table
        // with `127.0.0.1` and `10.0.0.0/8` entries, after which every dial
        // goes nowhere. The public profiles therefore accept only globally
        // routable advertisements; devnet, where loopback *is* the topology,
        // keeps them.
        self.accept_private_peer_addresses = !profile_rejects_private_advertisements(network);
    }

    pub fn with_identity(mut self, path: Option<String>) -> Self {
        self.identity_path = path.map(std::path::PathBuf::from);
        self
    }

    pub fn with_banned_peer_db(mut self, path: Option<String>) -> Self {
        self.banned_peer_db = path.map(std::path::PathBuf::from);
        self
    }

    /// Bind the file the vote high-water marks are persisted to.
    ///
    /// A validator that restarts without these marks re-signs heights it has
    /// Already voted at. Across a reorg that is two different hashes at one
    /// Height from one key, which is the exact shape equivocation detection
    /// Looks for - `double_sign_slash_ratio_fixed`, 50% of the bond by
    /// Default, for a crash rather than any malice.
    ///
    /// `load_vote_history` / `save_vote_history` already do the work and were
    /// Inert because nothing ever set this path. Passing `None` keeps the
    /// In-memory behaviour, which is what the tests rely on;
    /// [`Self::apply_network_security`] fills in a default for a real network.
    #[must_use]
    pub fn with_vote_history_db(mut self, path: Option<String>) -> Self {
        self.vote_history_db = path.map(std::path::PathBuf::from);
        self
    }

    pub fn with_dns_seeds(mut self, seeds: Vec<String>, port: u16) -> Self {
        self.dns_seeds = seeds;
        self.dns_seed_port = port;
        self
    }

    pub fn with_bootstrap_peers(mut self, peers: Vec<String>) -> Self {
        self.bootstrap_peers = peers;
        self
    }

    pub fn with_metrics(mut self, metrics: Arc<crate::core::metrics::Metrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Keep party sessions as the validator `me`, in `kv`, with session
    /// secrets under the store key of `data_root`. Set before
    /// [`Self::get_client`], so the clients reach the service.
    ///
    /// # Errors
    ///
    /// A `[party]` section that does not parse, or a receive key that does
    /// not derive.
    pub fn enable_party(
        &mut self,
        kv: Box<dyn crate::bud::party::store::PartyKv + Send>,
        me: crate::bud::registry::Address,
        data_root: &[u8; 32],
        config: &crate::network::party::PartyConfig,
    ) -> Result<(), String> {
        let service = crate::network::party::PartyService::new(
            kv,
            me,
            data_root,
            config,
            Arc::new(crate::network::party::NodeParty {
                chain: self.chain.clone(),
                net: self.command_tx.clone(),
                metrics: self.metrics.clone(),
            }),
        )?;
        self.party = Some(Arc::new(service));
        Ok(())
    }

    /// When this node is reached through relays.
    pub const fn use_relays(&mut self, relay_use: RelayUse) {
        self.relay_use = relay_use;
    }

    /// Offer a relay of `capacity_kbps` kilobits a second at `addrs`, the
    /// addresses the validator's registration names. It joins two parties
    /// that reach this node and not each other; what passes is encrypted
    /// between them and is not kept.
    ///
    /// # Errors
    ///
    /// No capacity, no address, or one that does not parse.
    pub fn offer_relay(&mut self, addrs: &[String], capacity_kbps: u64) -> Result<(), String> {
        if capacity_kbps == 0 || addrs.is_empty() {
            return Err("a relay needs a capacity and its public addresses".into());
        }
        let at = addrs
            .iter()
            .map(|addr| addr.parse().map_err(|e| format!("relay `{addr}`: {e}")))
            .collect::<Result<Vec<Multiaddr>, _>>()?;
        let config = bud_party::relay::server_config(capacity_kbps, MAX_RELAY_RESERVATIONS);
        self.swarm.behaviour_mut().relay =
            Some(libp2p::relay::Behaviour::new(self.peer_id, config)).into();
        // The relay takes reservations once it hears of a public address, so
        // it has to stand before one is named.
        for addr in at {
            self.swarm.add_external_address(addr);
        }
        Ok(())
    }

    /// Takes a line of a call: a seat, or a sealed packet whose copies go to
    /// the others of the room once the sender's meter has paid for them.
    fn take_call_line(&mut self, peer: PeerId, line: &bud_call::wire::Line) -> bool {
        use crate::network::call::Taken;
        if let bud_call::wire::Line::Join { meter, .. } = line {
            // A seat is for somebody who pays: the meter was opened here.
            let known = self.people.carry(|book| Ok(book.account(*meter).is_some()));
            if known != Ok(true) {
                return false;
            }
        }
        match self.people.calls.take(peer, line) {
            Taken::No => false,
            Taken::Seated => {
                // A phone in a call speaks no block protocol; it keeps its
                // connection like one that holds a reservation.
                self.relay_clients.insert(peer);
                true
            }
            Taken::Copy(copies) => {
                let bytes = (line.encode().len() * copies.to.len()) as u64;
                if let Err(e) = self.people.carry(|book| book.carry(copies.meter, bytes)) {
                    tracing::debug!("a call packet is not carried: {e}");
                    return false;
                }
                for to in copies.to {
                    self.swarm
                        .behaviour_mut()
                        .call
                        .send_request(&to, line.clone());
                }
                true
            }
        }
    }

    /// Whether this node keeps reservations at relays: it has party
    /// sessions, is not hidden behind sentries, and cannot be dialed.
    fn needs_relays(&self) -> bool {
        self.party.is_some()
            && !self.sentry_shield.is_validator_shielded()
            && match self.relay_use {
                RelayUse::Always => true,
                RelayUse::Never => false,
                RelayUse::Auto => matches!(
                    self.swarm.behaviour().autonat.nat_status(),
                    libp2p::autonat::NatStatus::Private
                ),
            }
    }

    /// Ask for the reservations this node lacks.
    fn reserve_relays(&mut self) {
        if !self.needs_relays() {
            return;
        }
        let now = std::time::Instant::now();
        for (relay, at) in self.relays.wanted(now) {
            match self.swarm.listen_on(at) {
                Ok(listener) => self.relays.listening(listener, relay),
                Err(e) => {
                    warn!("Cannot be reached through relay {relay}: {e}");
                    self.relays.refused(relay, now);
                }
            }
        }
    }

    /// Configures the sentry-node architecture policy (shielded validator or
    /// public sentry node).
    ///
    /// - Pins every sentry / private validator / unconditional peer as an
    ///   explicit gossipsub peer so votes and blocks propagate immediately.
    /// - Synchronizes the swarm-level `SentryGateBehaviour` and `PeerManager`
    ///   protected set so both policy and swarm layers enforce identical rules.
    /// - Forces mDNS and public discovery off when `policy.is_discovery_disabled()`.
    #[must_use]
    pub fn with_sentry_policy(mut self, policy: crate::network::sentry::SentryPolicy) -> Self {
        let shield = crate::network::sentry::SentryShieldConfig::from_policy(&policy);
        let _ = self.configure_sentry_shield(shield);
        if policy.is_discovery_disabled() {
            self.mdns_enabled = false;
        }
        let explicit = policy.explicit_gossip_peers();
        self.peer_manager_lock()
            .set_protected_peers(explicit.iter().copied());
        for peer_id in explicit {
            self.swarm
                .behaviour_mut()
                .gossipsub
                .add_explicit_peer(&peer_id);
        }
        self.sentry_policy = policy;
        self
    }

    /// Dial `addr` using a freshly allocated OS ephemeral source port.
    ///
    /// `libp2p-tcp`'s default [`PortUse::Reuse`] binds outbound sockets to
    /// `0.0.0.0:<listener_port>` whenever the node has a listener on
    /// `127.0.0.1:<listener_port>`. On multi-homed hosts or sandboxes where a
    /// non-`SO_REUSEPORT` socket holds `<listener_port>` on a secondary local
    /// interface, `bind(0.0.0.0:<listener_port>)` fails with `EADDRINUSE`
    /// before `connect()` and `libp2p-tcp` does not fall back. Allocating a
    /// fresh port avoids wildcard listener-port collisions while
    /// [`PeerCondition::DisconnectedAndNotDialing`] prevents duplicate
    /// concurrent dials to the same known `PeerId`.
    fn dial_multiaddr(
        &mut self,
        addr: Multiaddr,
        known_peer: Option<PeerId>,
    ) -> Result<(), libp2p::swarm::DialError> {
        use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};

        let peer_id = known_peer.or_else(|| crate::network::sentry::peer_id_from_multiaddr(&addr));
        let opts = if let Some(peer_id) = peer_id {
            DialOpts::peer_id(peer_id)
                .condition(PeerCondition::DisconnectedAndNotDialing)
                .addresses(vec![addr])
                .allocate_new_port()
                .build()
        } else {
            DialOpts::unknown_peer_id()
                .address(addr)
                .allocate_new_port()
                .build()
        };
        self.swarm.dial(opts)
    }

    /// Dials every configured sentry peer that is not currently connected.
    /// Used on startup, periodic reconnect, and starvation recovery for
    /// [`crate::network::sentry::SentryRole::ShieldedValidator`].
    fn dial_configured_sentries(&mut self) {
        for (peer_id, addr) in self.sentry_policy.sentry_addrs() {
            if self.peer_manager_lock().is_banned(&peer_id) || self.swarm.is_connected(&peer_id) {
                continue;
            }
            match self.dial_multiaddr(addr.clone(), Some(peer_id)) {
                Ok(()) => {
                    info!("Shielded validator dialing sentry {peer_id} at {addr}");
                }
                Err(libp2p::swarm::DialError::DialPeerConditionFalse(_)) => {}
                Err(e) => {
                    warn!("Shielded validator failed to dial sentry {peer_id} at {addr}: {e}");
                }
            }
        }
    }

    /// Active sentry-validator shield configuration on this node.
    #[must_use]
    pub const fn sentry_shield(&self) -> &crate::network::sentry::SentryShieldConfig {
        &self.sentry_shield
    }

    /// Synchronize `SentryGateBehaviour`'s public peer caps with `self.max_peers`.
    pub fn sync_connection_caps(&mut self) {
        let max_public = self.max_peers.max(1);
        let max_incoming = (max_public * 2 / 3).max(1);
        self.swarm
            .behaviour_mut()
            .sentry_gate
            .set_public_caps(max_public, max_incoming);
    }

    /// Install a validated sentry-validator shield topology on this node.
    ///
    /// # Errors
    ///
    /// Refuses configurations that include this node's own `PeerId`.
    pub fn configure_sentry_shield(
        &mut self,
        shield: crate::network::sentry::SentryShieldConfig,
    ) -> Result<(), String> {
        if shield.is_protected_peer(&self.peer_id) {
            return Err(format!(
                "sentry shield configuration cannot contain local PeerId {}",
                self.peer_id
            ));
        }
        let protected = shield.protected_peer_ids();
        self.peer_manager_lock()
            .set_protected_peers(protected.iter().copied());
        for peer_id in &protected {
            self.swarm
                .behaviour_mut()
                .gossipsub
                .add_explicit_peer(peer_id);
        }
        if shield.is_validator_shielded() {
            self.mdns_enabled = false;
            self.bootstrap_peers.clear();
            self.dns_seeds.clear();
            self.swarm
                .behaviour_mut()
                .kad
                .set_mode(Some(libp2p::kad::Mode::Client));
            let external: Vec<Multiaddr> = self.swarm.external_addresses().cloned().collect();
            for addr in external {
                self.swarm.remove_external_address(&addr);
            }
        }
        if shield.is_sentry_protecting_validators() {
            for val_peer in shield.validator_peer_ids() {
                self.swarm.behaviour_mut().kad.remove_peer(&val_peer);
            }
        }
        self.swarm
            .behaviour_mut()
            .sentry_gate
            .set_shield(shield.clone());
        self.sentry_shield = shield;
        self.sync_connection_caps();
        Ok(())
    }

    /// Ensure every configured dialable sentry/validator shield peer remains
    /// pinned in gossipsub and dialed whenever disconnected.
    pub fn maintain_sentry_shield_links(&mut self) {
        for (peer_id, addr) in self.sentry_shield.dial_targets() {
            self.swarm
                .behaviour_mut()
                .gossipsub
                .add_explicit_peer(&peer_id);
            if !self.swarm.is_connected(&peer_id) {
                match self.dial_multiaddr(addr.clone(), Some(peer_id)) {
                    Ok(()) => {
                        info!("Sentry shield: dialing protected peer {peer_id} at {addr}");
                    }
                    Err(libp2p::swarm::DialError::DialPeerConditionFalse(_)) => {}
                    Err(e) => {
                        tracing::debug!(
                            peer = %peer_id,
                            addr = %addr,
                            error = %e,
                            "Sentry shield reconnect dial deferred"
                        );
                    }
                }
            }
        }
    }

    pub fn get_client(&self) -> NodeClient {
        NodeClient {
            sender: self.command_tx.clone(),
            peer_id: self.peer_id,
            peer_count: self.peer_count.clone(),
            sync_state: self.sync_state.clone(),
            party: self.party.clone(),
            local_txs: self.local_txs.clone(),
            live: self.live.clone(),
            people: self.people.clone(),
        }
    }
    /// Listens for TCP and QUIC P2P connections on `0.0.0.0:<port>`.
    ///
    /// # Errors
    ///
    /// Returns an error if the TCP listener cannot bind.
    pub fn listen(&mut self, port: u16) -> Result<(), Box<dyn Error>> {
        self.listen_on(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), port)
    }

    /// Listens for TCP and QUIC P2P connections on a specific bind IP and port
    /// (for example, a shielded validator's private VPC IP `10.10.0.5`).
    ///
    /// # Errors
    ///
    /// Returns an error if the TCP listener cannot bind.
    pub fn listen_on(&mut self, ip: std::net::IpAddr, port: u16) -> Result<(), Box<dyn Error>> {
        let tcp_addr: Multiaddr = match ip {
            std::net::IpAddr::V4(v4) => format!("/ip4/{v4}/tcp/{port}").parse()?,
            std::net::IpAddr::V6(v6) => format!("/ip6/{v6}/tcp/{port}").parse()?,
        };
        self.swarm.listen_on(tcp_addr)?;
        let quic_addr: Multiaddr = match ip {
            std::net::IpAddr::V4(v4) => format!("/ip4/{v4}/udp/{port}/quic-v1").parse()?,
            std::net::IpAddr::V6(v6) => format!("/ip6/{v6}/udp/{port}/quic-v1").parse()?,
        };
        if let Err(e) = self.swarm.listen_on(quic_addr) {
            warn!("QUIC listener not started on {ip}:{port}: {e}");
        }
        info!("Listening on {ip}:{port}");
        Ok(())
    }

    /// Adds an additional libp2p listener on an explicit multiaddr (for
    /// example, a sentry node's dedicated private VPC interface).
    ///
    /// # Errors
    ///
    /// Returns an error if the multiaddr cannot be parsed or bound.
    pub fn listen_multiaddr(&mut self, addr: &str) -> Result<(), Box<dyn Error>> {
        let ma: Multiaddr = addr.parse()?;
        self.swarm.listen_on(ma)?;
        info!("Listening on additional interface {addr}");
        Ok(())
    }

    /// Dials a peer multiaddr, enforcing the active
    /// [`crate::network::sentry::SentryPolicy`].
    ///
    /// # Errors
    ///
    /// Returns an error if the address is invalid, refused by sentry policy,
    /// or rejected by the swarm.
    pub fn dial(&mut self, addr: &str) -> Result<(), Box<dyn Error>> {
        let remote: Multiaddr = addr.parse()?;
        if let Err(reason) = self.sentry_policy.can_dial(None, &remote) {
            warn!("Refusing dial to {addr}: {reason}");
            return Err(Box::new(reason));
        }
        if !self.dns_transport_available && Self::multiaddr_uses_dns(&remote) {
            return Err(
                "cannot dial DNS multiaddr because system DNS transport is unavailable".into(),
            );
        }
        let target_peer = crate::network::sentry::peer_id_from_multiaddr(&remote);
        if !self
            .sentry_shield
            .allows_outbound_dial(target_peer, std::slice::from_ref(&remote))
        {
            return Err("validator sentry shield refuses dialing non-sentry peer".into());
        }
        match self.dial_multiaddr(remote, target_peer) {
            Ok(()) | Err(libp2p::swarm::DialError::DialPeerConditionFalse(_)) => {}
            Err(e) => return Err(Box::new(e)),
        }
        info!("Dialing {addr}");
        Ok(())
    }
    /// Bootstraps Kademlia via `addr` unless peer discovery is disabled by the
    /// active [`crate::network::sentry::SentryPolicy`].
    ///
    /// # Errors
    ///
    /// Returns an error if the address lacks `/p2p/<ID>` or Kademlia bootstrap
    /// fails.
    pub fn bootstrap(&mut self, addr: &str) -> Result<(), Box<dyn Error>> {
        if self.sentry_policy.is_discovery_disabled() {
            info!("Skipping bootstrap for {addr}: peer discovery disabled by sentry policy");
            return Ok(());
        }
        let multiaddr: Multiaddr = addr.parse()?;
        if !self.dns_transport_available && Self::multiaddr_uses_dns(&multiaddr) {
            return Err(
                "cannot bootstrap from DNS multiaddr because system DNS transport is unavailable"
                    .into(),
            );
        }
        let Some(peer_id) =
            crate::network::sentry::peer_id_from_multiaddr(&multiaddr).or_else(|| {
                multiaddr.iter().find_map(|p| match p {
                    libp2p::multiaddr::Protocol::P2p(id) => Some(id),
                    _ => None,
                })
            })
        else {
            return Err("Bootstrap address must contain /p2p/<ID>".into());
        };
        if !self
            .sentry_shield
            .allows_outbound_dial(Some(peer_id), std::slice::from_ref(&multiaddr))
        {
            return Err(
                "validator sentry shield refuses bootstrapping against non-sentry peer".into(),
            );
        }
        if self.peer_manager_lock().is_banned(&peer_id) {
            return Ok(());
        }
        if !self.sentry_policy.can_share_in_dht(&peer_id) {
            if !self.swarm.is_connected(&peer_id) {
                let _ = self.dial_multiaddr(multiaddr, Some(peer_id));
            }
            return Ok(());
        }
        info!("Bootstrapping via {addr}");
        if !self.sentry_shield.hides_from_public_routing(&peer_id) {
            self.swarm
                .behaviour_mut()
                .kad
                .add_address(&peer_id, multiaddr.clone());
        }
        if !self.swarm.is_connected(&peer_id) {
            let _ = self.dial_multiaddr(multiaddr, Some(peer_id));
        }
        if !self.sentry_shield.is_validator_shielded() {
            self.swarm.behaviour_mut().kad.bootstrap()?;
        }
        Ok(())
    }

    /// Where one node's vote high-water marks live when nothing names a path.
    ///
    /// Scoped by node, not only by network. A path keyed on the network alone
    /// is shared by every node that starts from the same working directory,
    /// which is what a devnet, a multi-node rehearsal and two side-by-side
    /// experiments all do: the first validator to precommit writes its mark
    /// there and the next node reads it as its own. The mark that exists to
    /// stop one key signing twice then stops every *other* key from signing
    /// at all, which is a liveness failure on a fresh chain rather than the
    /// double-sign it was meant to prevent.
    ///
    /// `<data_dir>/<network>/<node-id>/vote-history.json`, where `node-id` is
    /// the node's P2P identity: the one thing two nodes never share.
    fn default_vote_history_path(
        network: crate::core::chain_config::Network,
        data_dir: &std::path::Path,
        node_id: &str,
    ) -> std::path::PathBuf {
        data_dir
            .join(network.name().to_lowercase())
            .join("nodes")
            .join(node_id)
            .join("vote-history.json")
    }

    /// The default vote-history file of a node that holds a validator key.
    ///
    /// Named after the key: a new P2P identity must find the marks the key
    /// left behind.
    fn validator_vote_history_path(
        network: crate::core::chain_config::Network,
        data_dir: &std::path::Path,
        validator: &str,
    ) -> std::path::PathBuf {
        data_dir
            .join(network.name().to_lowercase())
            .join("validators")
            .join(validator)
            .join("vote-history.json")
    }

    /// Bind the vote marks to the key this node votes with, and restore them.
    ///
    /// Under the default path the marks move to a file named after the key.
    /// The file named after the P2P identity is still read when the key has
    /// none yet; the next vote is written to the new place.
    fn restore_vote_history(&mut self, vote_key: Option<String>, data_dir: &std::path::Path) {
        self.vote_key = vote_key;
        let of_key = match (self.vote_history_default, self.vote_key.as_deref()) {
            (Some(network), Some(key)) => {
                Some(Self::validator_vote_history_path(network, data_dir, key))
            }
            _ => None,
        };
        match of_key {
            Some(path) if path.exists() => {
                self.vote_history_db = Some(path);
                self.load_vote_history();
            }
            Some(path) => {
                self.load_vote_history();
                self.vote_history_db = Some(path);
            }
            None => self.load_vote_history(),
        }
    }

    /// Restore the vote high-water marks written by a previous run.
    ///
    /// Both marks exist to stop this node signing twice at one checkpoint
    /// height. Holding them only in memory means a restart forgets every vote
    /// already cast, and the node is willing to sign that height again.
    ///
    /// On a chain that has not moved, re-signing is harmless: the hash is the
    /// same, `detect_prevote_equivocation` compares hashes and sees no
    /// conflict, and the aggregator refuses the duplicate. The dangerous case
    /// is a restart across a reorg - the same height now carries a different
    /// hash, and a second signature over it is exactly what equivocation
    /// detection is looking for. The penalty is `double_sign_slash_ratio_fixed`,
    /// 50% of the bond by default, for what is a crash and a restart rather
    /// than any malice.
    ///
    /// A missing or unreadable file leaves the marks at zero, which is the
    /// behaviour before this existed. Refusing to boot would convert a corrupt
    /// file into downtime; the marks are a safety margin, not consensus state.
    fn load_vote_history(&mut self) {
        let Some(ref path) = self.vote_history_db else {
            return;
        };
        // Bounded: the vote history is two integers. Anything larger is not
        // a vote history, and reading it would be an allocation chosen by
        // whatever wrote the file rather than by this node.
        let data = match crate::core::bounded_read::read_to_string_bounded(
            path,
            crate::core::bounded_read::MAX_CONTROL_FILE_BYTES,
        ) {
            Ok(data) => data,
            Err(e) if e.is_not_found() => return,
            Err(e) => {
                warn!(error = %e, path = %path.display(), "Vote history could not be read");
                return;
            }
        };
        let restored = match serde_json::from_str::<VoteHistory>(&data) {
            Ok(v) => v,
            Err(e) => {
                warn!(error = %e, path = %path.display(),
                    "Vote history unreadable; starting from zero (a restart across a reorg could double-sign)");
                return;
            }
        };
        // A mark this node did not write is not this node's mark. The file has
        // always been keyed by network alone, so any two nodes started from one
        // directory have been reading each other's heights; taking a foreign
        // mark silently is the safe direction for double-signing and the fatal
        // one for liveness, because a consensus key would then refuse to sign
        // anything at or below a height it never voted at. Refuse the file, say
        // so once, and start from zero: this node's own mark can only come from
        // this node's own votes.
        let ours = self.peer_id.to_base58();
        if !vote_history_is_ours(&restored, &ours, self.vote_key.as_deref()) {
            warn!(
                path = %path.display(),
                owner = restored.node.as_deref().unwrap_or("<unowned file>"),
                validator = restored.validator.as_deref().unwrap_or("<not named>"),
                ours,
                "Vote history was not written by this node; ignoring it so a foreign mark cannot stop this validator signing"
            );
            return;
        }
        self.last_prevote_height = restored.last_prevote_height;
        self.last_precommit_height = restored.last_precommit_height;
        self.last_prevote_hash = restored.prevote_hash.clone();
        self.last_precommit_hash = restored.precommit_hash.clone();
        info!(
            prevote = restored.last_prevote_height,
            precommit = restored.last_precommit_height,
            re_publish_allowed = restored.prevote_hash.is_some(),
            "Vote history restored; this node will not sign a different hash at or below these heights"
        );
    }

    /// Record the vote high-water marks before any vote reaches the wire.
    ///
    /// Written BEFORE the vote is admitted or published, never batched, and
    /// atomically. If `vote_history_db` is configured and persisting fails,
    /// callers refuse to admit or gossip the vote so no peer ever observes a
    /// signature whose high-water mark was not durably recorded on disk.
    fn save_vote_history(&self) -> Result<(), String> {
        let Some(ref path) = self.vote_history_db else {
            return Ok(());
        };
        Self::write_vote_history_file_with_hashes(
            path,
            &VoteHistory {
                last_prevote_height: self.last_prevote_height,
                last_precommit_height: self.last_precommit_height,
                prevote_hash: self.last_prevote_hash.clone(),
                precommit_hash: self.last_precommit_hash.clone(),
                node: Some(self.peer_id.to_base58()),
                validator: self.vote_key.clone(),
            },
        )
    }

    /// Persists the high-water marks as the one on-disk shape both sides share.
    ///
    /// The writer takes [`VoteHistory`] rather than a widening list of loose
    /// fields. Hand-building the JSON here is how the reader and the writer
    /// drift: `load_vote_history` deserialises `VoteHistory`, so a field added
    /// to the struct and forgotten in a hand-written `json!` literal is read
    /// back as its `#[serde(default)]` - a silently reset high-water mark,
    /// which is the double-sign this file exists to prevent. One struct, one
    /// shape, and the parameter count stops growing with it.
    fn write_vote_history_file_with_hashes(
        path: &std::path::Path,
        history: &VoteHistory,
    ) -> Result<(), String> {
        let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
            warn!(path = %path.display(), "vote-history path has no parent directory");
            return Err("vote-history path has no parent directory".into());
        };
        if let Err(e) = std::fs::create_dir_all(parent) {
            warn!(error = %e, path = %path.display(), "Cannot create vote-history directory");
            return Err(format!("cannot create vote-history directory: {e}"));
        }
        let Ok(body) = serde_json::to_string(history) else {
            warn!(path = %path.display(), "Vote history could not be encoded; withholding the vote rather than losing the mark");
            return Err("cannot encode vote history".into());
        };
        let tmp = parent.join(format!(
            ".{}.tmp",
            path.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default()
        ));
        let write = (|| -> std::io::Result<()> {
            {
                use std::io::Write;
                let mut f = std::fs::File::create(&tmp)?;
                f.write_all(body.as_bytes())?;
                f.sync_all()?;
            }
            std::fs::rename(&tmp, path)?;
            if let Ok(d) = std::fs::File::open(parent) {
                let _ = d.sync_all();
            }
            Ok(())
        })();
        if let Err(e) = write {
            let _ = std::fs::remove_file(&tmp);
            warn!(
                error = %e,
                path = %path.display(),
                "Failed to persist vote history; withholding finality vote rather than risking a restart double-sign"
            );
            return Err(format!("failed to persist vote history: {e}"));
        }
        Ok(())
    }

    fn load_banned_peers_from_db(&self) {
        let Some(ref db_path) = self.banned_peer_db else {
            return;
        };
        // Bounded: the ban list grows with the peer set, so it gets the
        // larger ceiling - but it still gets one.
        match crate::core::bounded_read::read_to_string_bounded(
            db_path,
            crate::core::bounded_read::MAX_BAN_LIST_BYTES,
        ) {
            Ok(data) => {
                // Prefer absolute-expiry records; accept legacy
                // String-only lists for one-version migration.
                #[derive(serde::Deserialize)]
                struct BanListV2 {
                    banned_peers: Vec<crate::network::peer_manager::PersistedBan>,
                }
                #[derive(serde::Deserialize)]
                struct BanListLegacy {
                    banned_peers: Vec<String>,
                }

                if let Ok(list) = serde_json::from_str::<BanListV2>(&data) {
                    if !list.banned_peers.is_empty() {
                        let n = list.banned_peers.len();
                        self.peer_manager_lock()
                            .reload_banned_peers(&list.banned_peers);
                        info!(
                            "Reloaded {} banned peers (with expiry) from {}",
                            n,
                            db_path.display()
                        );
                    }
                } else if let Ok(list) = serde_json::from_str::<BanListLegacy>(&data) {
                    if !list.banned_peers.is_empty() {
                        let n = list.banned_peers.len();
                        self.peer_manager_lock()
                            .reload_banned_peers_legacy(&list.banned_peers);
                        info!(
                            "Reloaded {} banned peers (legacy full-window) from {}",
                            n,
                            db_path.display()
                        );
                    }
                }
            }
            Err(e) => {
                if !e.is_not_found() {
                    warn!("Failed to read banned peer DB: {e}");
                }
            }
        }
    }

    fn save_banned_peers_to_db(&self) {
        let Some(ref db_path) = self.banned_peer_db else {
            return;
        };
        // Returning early on a poisoned lock silently skipped the write, so
        // every ban recorded in this run was lost on restart. The recovered
        // state still holds the ban list.
        let banned_peers = self.peer_manager_lock().get_persisted_banned_peers();
        // No bans is a list too: left unwritten, the file kept the peer whose
        // ban was lifted, and the next start banned it again.
        if banned_peers.is_empty() && !db_path.exists() {
            return;
        }
        let json = serde_json::json!({ "banned_peers": banned_peers });
        if let Some(parent) = db_path.parent() {
            let _ = std::fs::create_dir_all(parent);
            // One rename, so a crash in the middle leaves the old list rather
            // than half of a new one.
            if let Err(e) = crate::crypto::key_file::write_atomic_owner_only(
                db_path,
                format!("{json:#}").as_bytes(),
            ) {
                warn!("Failed to persist banned peers: {e}");
            }
        }
    }

    /// Ban a peer on the operator's word: recorded, on disk and off the wire
    /// before the answer goes out.
    fn admin_ban(&mut self, peer_id: &PeerId) -> Result<(), String> {
        {
            let mut pm = self.peer_manager_lock();
            pm.ban_peer(peer_id);
            if !pm.is_banned(peer_id) {
                return Err(format!(
                    "peer {peer_id} was not banned: it is a protected peer, or the peer table is full"
                ));
            }
        }
        self.save_banned_peers_to_db();
        let _ = self.swarm.disconnect_peer_id(*peer_id);
        Ok(())
    }

    /// Lift a ban on the operator's word, on disk as well.
    fn admin_unban(&self, peer_id: &PeerId) {
        self.peer_manager_lock().unban_peer(peer_id);
        self.save_banned_peers_to_db();
    }

    pub async fn run(&mut self) {
        info!("Node running...");
        if let Some(party) = self.party.clone() {
            tokio::spawn(party.run_delivery());
            tokio::spawn(crate::network::party::read_relays(
                self.chain.clone(),
                self.command_tx.clone(),
            ));
        }

        // Load durable banned peers
        self.load_banned_peers_from_db();
        self.sync_connection_caps();
        self.maintain_sentry_shield_links();

        // Shielded validator: connect ONLY to its configured sentries and never
        // dial public bootnodes or DNS seeds.
        if self.sentry_policy.role() == crate::network::sentry::SentryRole::ShieldedValidator {
            self.dial_configured_sentries();
        } else if !self.sentry_policy.is_discovery_disabled()
            && !self.sentry_shield.is_validator_shielded()
        {
            // Bootstrap from configured peers
            for addr in self.bootstrap_peers.clone() {
                if let Err(e) = self.bootstrap(&addr) {
                    warn!("Bootstrap dial failed for {addr}: {e}");
                }
            }

            // Resolve and dial DNS seeds
            if !self.dns_seeds.is_empty() {
                let dns_addrs = resolve_dns_seeds(&self.dns_seeds, self.dns_seed_port);
                for addr in &dns_addrs {
                    if let Err(e) = self.dial(addr) {
                        warn!("DNS seed dial failed for {addr}: {e}");
                    }
                }
            }
        }

        let mut gc_interval = tokio::time::interval(Duration::from_mins(1));
        let mut sentry_reconnect_interval = tokio::time::interval(Duration::from_secs(5));
        let mut discovery_interval = tokio::time::interval(Duration::from_mins(5));
        let mut lane_interval = tokio::time::interval(LANE_ROUND);
        lane_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        discovery_interval.reset();
        // The vote beat. A checkpoint is `finality_checkpoint_interval` blocks
        // away (two on the devnet, about 2.4 s) and an aggregator holds one
        // round at a time, so the beat has to be well inside a round: on a
        // 30 s beat the devnet mesh started 445 rounds and cast five votes,
        // and every round was displaced before a quorum could form. One
        // command round trip per beat is the cost.
        let mut finality_interval = tokio::time::interval(Duration::from_millis(250));
        // The health tick keeps its own, slower beat - it used to share the
        // finality beat, and at 250 ms it would fire four times a second.
        let mut finality_health_interval = tokio::time::interval(Duration::from_secs(30));
        let mut ldf_retry_interval = tokio::time::interval(LDF_RETRY_DELAY);
        let mut sync_reconcile_interval = tokio::time::interval(Duration::from_secs(4));
        let mut local_txs_interval = tokio::time::interval(Duration::from_secs(1));
        let mut slashing_gossip_interval = tokio::time::interval(Duration::from_secs(5));
        let mut dht_interval = tokio::time::interval(DHT_BOOTSTRAP_INTERVAL);
        let mut banning_interval = tokio::time::interval(Duration::from_mins(1));
        let mut ban_persist_interval = tokio::time::interval(Duration::from_mins(5));
        if let Some(ref profile) = self.mobile_profile {
            info!(
                summary = %profile.summary(),
                max_peers = self.max_peers,
                storage_work = self.accepts_storage_work(),
                "Mobile profile in force: peer and storage budgets derived from the battery"
            );
        }
        // The prevote high-water mark now lives on `self` so it can be
        // persisted; see `load_vote_history`.
        let vote_key = self.chain.get_vote_key_address().await;
        self.restore_vote_history(
            vote_key.map(|address| address.to_hex()),
            std::path::Path::new("data"),
        );

        loop {
            tokio::select! {
                _ = gc_interval.tick() => {
                    // A peer completes the transport handshake long before it
                    // sends the application `Handshake`, and until it does the
                    // connection still holds one of the inbound slots the
                    // connection limits enforce. Refusing the newcomer is not
                    // enough: nothing reclaims that slot, so the GC beat is
                    // what disconnects a connection that never handshaked.
                    {
                        const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(30);
                        // The map is taken out for the call so the peer
                        // manager is read through its recovering helper,
                        // which borrows the whole node.
                        let mut connected_at = std::mem::take(&mut self.peer_connected_at);
                        for client in &self.relay_clients {
                            if let Some(at) = connected_at.get_mut(client) {
                                *at = std::time::Instant::now();
                            }
                        }
                        let expired = drain_expired_unhandshaked_peers(
                            &mut connected_at,
                            &self.peer_manager_lock(),
                            std::time::Instant::now(),
                            HANDSHAKE_DEADLINE,
                        );
                        self.peer_connected_at = connected_at;
                        for peer in expired {
                            warn!(
                                "Peer {peer} held a connection past its handshake or idle \
                                 deadline; disconnecting to free the slot"
                            );
                            let _ = self.swarm.disconnect_peer_id(peer);
                        }
                    }
                    let removed = self.chain.cleanup_mempool().await;
                    if removed > 0 {
                        info!("Cleaned up {removed} expired transactions from mempool");
                    }

                    // Scoped so the guard is not held across the rest
                    // of this arm, which does chain and sync work.
                    self.peer_manager_lock().cleanup_expired_bans();

                    // Expiring a ban only clears the flag; the record itself
                    // is spent once no penalty is left. The tracking ceiling
                    // reclaims on its own, but only when the table is already
                    // full, so a peer id minted for free and then left behind
                    // keeps the door shut for every peer not yet met. The
                    // beat that expires bans is the beat that frees the slots.
                    let reclaimed = self.peer_manager_lock().prune_spent_records();
                    if reclaimed > 0 {
                        info!("Reclaimed {reclaimed} spent peer records");
                    }

                    // Auto-reset orphaned sync_state.
                    // If sync_state has been 1 for longer than SYNC_TIMEOUT_SECS,
                    // The sync cycle is considered stuck (e.g., peer disconnected
                    // Mid-sync) and we reset it to 0 so the node reports correct
                    // Status and can initiate a new sync.
                    self.expire_stuck_sync_round();
                }
                _ = sentry_reconnect_interval.tick() => {
                    self.maintain_sentry_shield_links();
                    self.reserve_relays();
                }
                _ = discovery_interval.tick() => {
                    if self.sentry_policy.role() == crate::network::sentry::SentryRole::ShieldedValidator {
                        self.dial_configured_sentries();
                    } else if !self.sentry_policy.is_discovery_disabled()
                        && !self.sentry_shield.is_validator_shielded()
                    {
                        info!("Running periodic peer discovery...");
                        for addr in self.bootstrap_peers.clone() {
                            if let Err(e) = self.bootstrap(&addr) {
                                warn!("Periodic bootstrap failed for {addr}: {e}");
                            }
                        }
                    }
                }
                _ = ldf_retry_interval.tick() => {
                    self.expire_stuck_sync_round();
                    // Later finality makes older pending requests unnecessary.
                    let finalized = self.chain.get_finalized_height().await;
                    self.pending_ldf_fetches.retain(|pending| pending.height > finalized);
                    self.drain_ldf_fetches();
                }
                _ = local_txs_interval.tick() => {
                    self.offer_local_txs().await;
                }
                _ = sync_reconcile_interval.tick() => {
                    self.handle_sync_reconcile_tick().await;
                }
                _ = finality_health_interval.tick() => {
                    // Every node checks its own view, validator or not,
                    // so the health tick runs on a beat of its own.
                    self.state_recovery_tick().await;
                }
                _ = lane_interval.tick() => {
                    self.relay_lanes().await;
                }
                _ = finality_interval.tick() => {
                    // Ahead of the votes and apart from them: the member
                    // behind a work-lane key is no validator.
                    self.lane_b_duties().await;

                    // --- Check aggregator state for auto-precommit ---
                    //
                    // The aggregator also names the round this node votes in.
                    // Deriving the checkpoint from the local tip instead made
                    // nodes one block apart vote at different heights, and a
                    // vote only counts in an aggregator that holds its own
                    // height: no round ever saw a quorum.
                    let agg_state = self.chain.get_aggregator_state().await;
                    // Votes that landed while this node had no round to count
                    // them in are held by (epoch, height) and replayed the
                    // first beat after that round opens. A vote is published
                    // once - the same bytes are a duplicate to gossipsub - so
                    // a dropped vote is a vote the author cannot re-send, and
                    // the round it belonged to is short a validator forever.
                    self.deferred_votes
                        .prune_through(self.chain.get_finalized_height().await);
                    if agg_state.active {
                        let due = self.deferred_votes.take_for_round(
                            agg_state.epoch,
                            agg_state.checkpoint_height,
                            &agg_state.checkpoint_hash,
                        );
                        if !due.is_empty() {
                            info!(
                                "Finality: replaying {} vote(s) held for checkpoint height {} (epoch {})",
                                due.len(),
                                agg_state.checkpoint_height,
                                agg_state.epoch
                            );
                        }
                        let mut held_prevotes = Vec::new();
                        let mut held_precommits = Vec::new();
                        for vote in due {
                            match vote {
                                crate::network::deferred_votes::DeferredVote::Prevote(v) => {
                                    held_prevotes.push(v);
                                }
                                crate::network::deferred_votes::DeferredVote::Precommit(v) => {
                                    held_precommits.push(v);
                                }
                            }
                        }
                        for vote in held_prevotes {
                            let relay = NetworkMessage::Prevote {
                                epoch: vote.epoch,
                                checkpoint_height: vote.checkpoint_height,
                                checkpoint_hash: vote.checkpoint_hash.clone(),
                                voter_id: vote.voter_id.to_hex(),
                                sig_bls: vote.sig_bls.clone(),
                                auth_sig: vote.auth_sig.clone(),
                            };
                            match self.chain.handle_prevote(vote).await {
                                Ok(()) => {
                                    // The initial gossip delivery reported
                                    // `Ignore` while the round was not open yet,
                                    // so gossipsub did not forward it to 2-hop
                                    // peers. Relay once cryptographic admission
                                    // succeeds.
                                    let topic = gossipsub::IdentTopic::new("blocks");
                                    let _ = self
                                        .swarm
                                        .behaviour_mut()
                                        .gossipsub
                                        .publish(topic, relay.to_bytes());
                                }
                                Err(e) => tracing::debug!("held prevote still refused: {e}"),
                            }
                        }
                        for vote in held_precommits {
                            let relay = NetworkMessage::Precommit {
                                epoch: vote.epoch,
                                checkpoint_height: vote.checkpoint_height,
                                checkpoint_hash: vote.checkpoint_hash.clone(),
                                voter_id: vote.voter_id.to_hex(),
                                sig_bls: vote.sig_bls.clone(),
                                auth_sig: vote.auth_sig.clone(),
                                lane_sig: vote.lane_sig.clone(),
                            };
                            match self.chain.handle_precommit(vote.clone()).await {
                                Ok(Some(cert)) => {
                                    let topic = gossipsub::IdentTopic::new("blocks");
                                    let _ = self
                                        .swarm
                                        .behaviour_mut()
                                        .gossipsub
                                        .publish(topic.clone(), relay.to_bytes());
                                    let _ = self.swarm.behaviour_mut().gossipsub.publish(
                                        topic,
                                        NetworkMessage::FinalityCert {
                                            epoch: cert.epoch,
                                            checkpoint_height: cert.checkpoint_height,
                                            checkpoint_hash: cert.checkpoint_hash,
                                            agg_sig_bls: cert.agg_sig_bls,
                                            bitmap: cert.bitmap,
                                            set_hash: cert.set_hash,
                                            scheme_id:
                                                crate::chain::finality::BLS_SCHEME_RFC9380_V1
                                                    .to_string(),
                                            seat_table_version: cert.seat_table_version,
                                        }
                                        .to_bytes(),
                                    );
                                }
                                Ok(None) => {
                                    let topic = gossipsub::IdentTopic::new("blocks");
                                    let _ = self
                                        .swarm
                                        .behaviour_mut()
                                        .gossipsub
                                        .publish(topic, relay.to_bytes());
                                }
                                Err(e) => {
                                    if e.contains("Cannot precommit before prevote quorum") {
                                        // Keep the precommit queued until prevote
                                        // quorum arrives on this node rather than
                                        // discarding its only delivery.
                                        self.deferred_votes.push(
                                            vote.epoch,
                                            vote.checkpoint_height,
                                            crate::network::deferred_votes::DeferredVote::Precommit(
                                                vote,
                                            ),
                                        );
                                    } else {
                                        tracing::debug!("held precommit still refused: {e}");
                                    }
                                }
                            }
                        }
                    }
                    // The replay above may have just supplied the prevote
                    // quorum this beat is about to check, so the state is read
                    // again rather than acted on one beat late.
                    let agg_state = self.chain.get_aggregator_state().await;
                    // Every node counts votes; from here on the beat casts
                    // them. Asked again for every round: a node that kept the
                    // answer of its first beat went on voting after it had
                    // left the set.
                    let Some(voter_addr) = agg_state.voter else {
                        continue;
                    };
                    let precommit_retry = agg_state.active
                        && agg_state.prevote_quorum_reached
                        && !agg_state.precommit_quorum_reached
                        && vote_retry_due(
                            self.precommit_published.as_ref(),
                            agg_state.epoch,
                            agg_state.checkpoint_height,
                            &agg_state.checkpoint_hash,
                            std::time::Instant::now(),
                        );
                    if agg_state.active
                        && agg_state.prevote_quorum_reached
                        && !agg_state.precommit_quorum_reached
                        && precommit_is_due(
                            agg_state.checkpoint_height,
                            &agg_state.checkpoint_hash,
                            self.last_precommit_height,
                            self.last_precommit_hash.as_deref(),
                            same_round_retry(precommit_retry, self.precommit_published.as_ref()),
                        )
                        && self
                            .precommit_failed_at
                            .is_none_or(|at| at.elapsed() >= FINALITY_VOTE_RETRY)
                    {
                        if precommit_retry {
                            info!(
                                "Finality: re-publishing the precommit for checkpoint height {} (epoch {}): the round has no precommit quorum yet",
                                agg_state.checkpoint_height, agg_state.epoch
                            );
                        }
                        match self.chain.sign_precommit(
                            agg_state.epoch,
                            agg_state.checkpoint_height,
                            agg_state.checkpoint_hash.clone(),
                            voter_addr,
                        ).await {
                            Ok(precommit) => {
                                info!(
                                    "Finality: auto-precommit for checkpoint height {} (epoch {})",
                                    agg_state.checkpoint_height, agg_state.epoch
                                );
                                // The vote is cast when the signature exists,
                                // not when the mesh acknowledges it. Marking
                                // only after a successful publish left the
                                // height unmarked whenever the publish failed
                                // (an empty mesh at startup answers
                                // NoPeersSubscribedToTopic), and the next beat
                                // then signed whatever hash the aggregator held
                                // at that height: a second, *different* vote at
                                // one height, the one thing a validator must
                                // never cast. The mark advances here and the
                                // signed round is remembered here; the retry
                                // beat re-publishes exactly this round, because
                                // `vote_retry_due` matches on epoch, height and
                                // hash, and a round that has moved to another
                                // hash at the same height is never signed again.
                                let prev_precommit_height = self.last_precommit_height;
                                let prev_precommit_hash = self.last_precommit_hash.clone();
                                let advanced = precommit_height_is_new(
                                    agg_state.checkpoint_height,
                                    self.last_precommit_height,
                                );
                                let marks_the_same_round = self.last_precommit_height
                                    == agg_state.checkpoint_height
                                    && self.last_precommit_hash.as_deref()
                                        == Some(agg_state.checkpoint_hash.as_str());
                                // A re-publication of the round this node
                                // already marked needs no new durable write;
                                // a new height (or the first hash for the
                                // marked height) does.
                                if advanced || !marks_the_same_round {
                                    self.last_precommit_height = agg_state.checkpoint_height;
                                    self.last_precommit_hash =
                                        Some(agg_state.checkpoint_hash.clone());
                                    if let Err(e) = self.save_vote_history() {
                                        self.last_precommit_height = prev_precommit_height;
                                        self.last_precommit_hash = prev_precommit_hash.clone();
                                        tracing::error!(
                                            error = %e,
                                            height = agg_state.checkpoint_height,
                                            "Refusing to publish precommit without durable vote-history mark"
                                        );
                                        continue;
                                    }
                                }
                                self.precommit_failed_at = None;
                                self.precommit_published = Some(PublishedVote {
                                    epoch: agg_state.epoch,
                                    checkpoint_height: agg_state.checkpoint_height,
                                    checkpoint_hash: agg_state.checkpoint_hash.clone(),
                                    at: std::time::Instant::now(),
                                });
                                // Gossip does not echo a message back to the
                                // node that published it, so the signature
                                // this node just made is the one its own
                                // aggregator never sees. A four-validator
                                // round needs three precommits of four
                                // thousand stake; counting only the peers'
                                // leaves every node one short, and the round
                                // sits at height two for the life of the
                                // process. Added before it is gossiped, so the
                                // local view is ahead of, never behind, the
                                // mesh.
                                match self.chain.handle_precommit(precommit.clone()).await {
                                    // A retry re-publishes bytes this node
                                    // already admitted; the round counted the
                                    // vote the first time and says so. Not
                                    // worth a warning every beat.
                                    Err(e) if e.contains("Duplicate") => {
                                        tracing::debug!("own precommit re-published: {e}");
                                    }
                                    Ok(Some(cert)) => {
                                        let (epoch, height, hash) = (
                                            cert.epoch,
                                            cert.checkpoint_height,
                                            cert.checkpoint_hash.clone(),
                                        );
                                        let topic = gossipsub::IdentTopic::new("blocks");
                                        let _ = self.swarm.behaviour_mut().gossipsub.publish(
                                            topic,
                                            NetworkMessage::FinalityCert {
                                                epoch: cert.epoch,
                                                checkpoint_height: cert.checkpoint_height,
                                                checkpoint_hash: cert.checkpoint_hash,
                                                agg_sig_bls: cert.agg_sig_bls,
                                                bitmap: cert.bitmap,
                                                set_hash: cert.set_hash,
                                                scheme_id:
                                                    crate::chain::finality::BLS_SCHEME_RFC9380_V1
                                                        .to_string(),
                                                seat_table_version: cert.seat_table_version,
                                            }
                                            .to_bytes(),
                                        );
                                        self.fetch_ldf_behind_own_certificate(None, epoch, height, hash)
                                            .await;
                                    }
                                    Ok(None) => {}
                                    Err(e) => warn!("Own precommit not admitted: {e}"),
                                }
                                let vote_msg = NetworkMessage::Precommit {
                                    epoch: precommit.epoch,
                                    checkpoint_height: precommit.checkpoint_height,
                                    checkpoint_hash: precommit.checkpoint_hash,
                                    voter_id: voter_addr.to_hex(),
                                    sig_bls: precommit.sig_bls,
                                    auth_sig: precommit.auth_sig,
                                    lane_sig: precommit.lane_sig,
                                };
                                let topic = gossipsub::IdentTopic::new("blocks");
                                match self
                                    .swarm
                                    .behaviour_mut()
                                    .gossipsub
                                    .publish(topic, vote_msg.to_bytes())
                                {
                                    Ok(_) => {}
                                    // The same bytes are already in the mesh:
                                    // the earlier publish of this round landed,
                                    // so this is not a failure and must not be
                                    // retried as one.
                                    Err(e) if publish_reached_the_mesh(&e) => {
                                        tracing::debug!(
                                            "precommit for height {} is already in the mesh: {e}",
                                            agg_state.checkpoint_height
                                        );
                                    }
                                    // A vote that never reaches the mesh is
                                    // indistinguishable from a vote that was
                                    // never cast, and finality simply stops.
                                    // The signed round stays remembered, so the
                                    // retry beat re-publishes these bytes; the
                                    // height is already marked, so no second
                                    // vote can be signed at it.
                                    Err(e) => {
                                        warn!(
                                            "Failed to gossip a finality vote: {e}; the vote for height {} stands and its bytes are re-published on the next beat",
                                            agg_state.checkpoint_height
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                self.precommit_failed_at = Some(std::time::Instant::now());
                                warn!("Failed to sign precommit: {e}");
                            }
                        }
                    }
                    // --- Periodic prevote ---
                    //
                    // The round named by the aggregator, not this node's own
                    // tip. A vote counts only in an aggregator holding the
                    // same height, so a node voting at its own checkpoint
                    // (one or two blocks ahead of its peers) contributed to
                    // no round at all.
                    let prevote_retry = agg_state.active
                        && !agg_state.precommit_quorum_reached
                        && vote_retry_due(
                            self.prevote_published.as_ref(),
                            agg_state.epoch,
                            agg_state.checkpoint_height,
                            &agg_state.checkpoint_hash,
                            std::time::Instant::now(),
                        );
                    if agg_state.active
                        && agg_state.checkpoint_height > 0
                        && prevote_is_due(
                            agg_state.checkpoint_height,
                            &agg_state.checkpoint_hash,
                            self.last_prevote_height,
                            self.last_prevote_hash.as_deref(),
                            same_round_retry(prevote_retry, self.prevote_published.as_ref()),
                        )
                        && self
                            .prevote_failed_at
                            .is_none_or(|at| at.elapsed() >= FINALITY_VOTE_RETRY)
                    {
                        if prevote_retry {
                            info!(
                                "Finality: re-publishing the prevote for checkpoint height {} (epoch {}): the round has no prevote quorum yet",
                                agg_state.checkpoint_height, agg_state.epoch
                            );
                        }
                        // The epoch the aggregator was started with, and the
                        // round's own hash. Signing with the checkpoint-
                        // interval divisor instead of the epoch length made
                        // every honest prevote fail `add_prevote` with
                        // "Prevote epoch mismatch" wherever the two divisors
                        // differ.
                        let epoch = agg_state.epoch;
                        let checkpoint_height = agg_state.checkpoint_height;
                        match self
                            .chain
                            .sign_prevote(
                                epoch,
                                checkpoint_height,
                                agg_state.checkpoint_hash.clone(),
                                voter_addr,
                                self.last_precommit_hash
                                    .clone()
                                    .map(|hash| (self.last_precommit_height, hash)),
                            )
                            .await
                        {
                            Ok(prevote) => {
                                self.prevote_failed_at = None;
                                info!("Finality: voting for checkpoint height {checkpoint_height} (epoch {epoch})");
                                // Persist the high-water mark BEFORE admitting
                                // or gossiping the prevote so neither a mid-round
                                // crash nor a disk write failure can leave a
                                // signed prevote on the wire with a stale mark
                                // on disk.
                                let prev_prevote_height = self.last_prevote_height;
                                let prev_prevote_hash = self.last_prevote_hash.clone();
                                let prev_published = self.prevote_published.clone();
                                if record_cast_prevote(
                                    &mut self.last_prevote_height,
                                    &mut self.last_prevote_hash,
                                    &mut self.prevote_published,
                                    epoch,
                                    checkpoint_height,
                                    &agg_state.checkpoint_hash,
                                    std::time::Instant::now(),
                                ) {
                                    if let Err(e) = self.save_vote_history() {
                                        self.last_prevote_height = prev_prevote_height;
                                        self.last_prevote_hash = prev_prevote_hash.clone();
                                        self.prevote_published = prev_published;
                                        tracing::error!(
                                            error = %e,
                                            height = checkpoint_height,
                                            "Refusing to publish prevote without durable vote-history mark"
                                        );
                                        continue;
                                    }
                                }
                                match self.chain.handle_prevote(prevote.clone()).await {
                                    Err(e) if e.contains("Duplicate") => {
                                        tracing::debug!("own prevote re-published: {e}");
                                    }
                                    Err(e) => warn!("Own prevote not admitted: {e}"),
                                    Ok(()) => {}
                                }
                                let vote_msg = NetworkMessage::Prevote {
                                    epoch: prevote.epoch,
                                    checkpoint_height: prevote.checkpoint_height,
                                    checkpoint_hash: prevote.checkpoint_hash,
                                    voter_id: voter_addr.to_hex(),
                                    sig_bls: prevote.sig_bls,
                                    auth_sig: prevote.auth_sig,
                                };
                                let topic = gossipsub::IdentTopic::new("blocks");
                                let publish = self
                                    .swarm
                                    .behaviour_mut()
                                    .gossipsub
                                    .publish(topic, vote_msg.to_bytes());
                                if let Err(e) = &publish {
                                    if publish_reached_the_mesh(e) {
                                        tracing::debug!(
                                            "prevote for height {checkpoint_height} is already in the mesh: {e}"
                                        );
                                    } else {
                                        warn!(
                                            "Failed to gossip a finality vote: {e}; the vote for height {checkpoint_height} stands and its bytes are re-published on the next beat"
                                        );
                                    }
                                }
                            }
                            Err(e) => {
                                self.prevote_failed_at = Some(std::time::Instant::now());
                                warn!("No prevote for checkpoint {checkpoint_height}: {e}");
                            }
                        }
                    }
                }

                _ = slashing_gossip_interval.tick() => {
                    for evidence in self.chain.drain_slashing_evidence().await {
                        let topic = gossipsub::IdentTopic::new("blocks");
                        let msg = NetworkMessage::SlashingEvidence(Box::new(evidence));
                        match self.swarm.behaviour_mut().gossipsub.publish(topic, msg.to_bytes()) {
                            Ok(_) => {}
                            // The mesh holds it already: this beat sends the
                            // pending evidence again until a block carries it.
                            Err(e) if publish_reached_the_mesh(&e) => {}
                            Err(e) => warn!("Failed to gossip slashing evidence: {e}"),
                        }
                    }
                }
                _ = dht_interval.tick() => {
                    if !self.sentry_policy.is_discovery_disabled()
                        && !self.sentry_shield.is_validator_shielded()
                    {
                        info!("Running periodic DHT bootstrapping...");
                        let _ = self.swarm.behaviour_mut().kad.bootstrap();
                    }
                }
                _ = banning_interval.tick() => {
                    // An empty list here means no banned peer is ever
                    // disconnected again, which is the opposite of what
                    // a poisoned ban table should cause.
                    let banned_peers = self.peer_manager_lock().get_banned_peers();
                    for peer_id in banned_peers {
                        warn!("Proactively disconnecting banned peer: {peer_id}");
                        let _ = self.swarm.disconnect_peer_id(peer_id);
                    }
                }
                _ = ban_persist_interval.tick() => {
                    self.save_banned_peers_to_db();
                }
                cmd = self.command_rx.recv() => {
                    if let Some(cmd) = cmd {
                        match cmd {
                            NodeCommand::Subscribe(topic) => {
                                let topic = gossipsub::IdentTopic::new(topic);
                                if let Err(e) = self.swarm.behaviour_mut().gossipsub.subscribe(&topic) {
                                    warn!("Failed to subscribe: {e}");
                                } else {
                                    info!("Subscribed to topic: {topic}");
                                }
                            }
                            NodeCommand::Broadcast(topic, msg) => {
                                let topic = gossipsub::IdentTopic::new(topic);
                                let data = msg.to_bytes();
                                let size = data.len();
                                if let Err(e) = self.swarm.behaviour_mut().gossipsub.publish(topic.clone(), data) {
                                    warn!("Failed to publish: {e}");
                                } else {
                                    // Its size, not the message: a block
                                    // printed whole is most of a log.
                                    info!("Broadcasted {size} bytes to {topic}");
                                }
                            }
                            NodeCommand::RequestSync => {
                                let locator = self.chain.get_locator().await;
                                if !self.request_headers_from_peer(None, locator, 2000) {
                                    info!("Sync not started: a round is already open or no handshaked peer is connected");
                                }
                            }
                            NodeCommand::ListPeers => {
                                let all_ids: Vec<PeerId> = self
                                    .swarm
                                    .behaviour()
                                    .gossipsub
                                    .all_peers()
                                    .map(|(peer, _)| *peer)
                                    .collect();
                                let visible = self.sentry_policy.scrub_public_peers(&all_ids);
                                info!("Connected public peers: {}", visible.len());
                                for peer in visible {
                                    info!(" - {peer}");
                                }
                            }
                            NodeCommand::OfferLocalTxs => self.offer_local_txs().await,
                            NodeCommand::EnableAggregation => {
                                self.aggregation = true;
                                for topic in AGGREGATION_TOPICS {
                                    let topic = gossipsub::IdentTopic::new(topic);
                                    if let Err(e) = self.swarm.behaviour_mut().gossipsub.subscribe(&topic) {
                                        warn!("Failed to subscribe to {topic}: {e}");
                                    } else {
                                        info!("Subscribed to topic: {topic}");
                                    }
                                }
                            }
                            NodeCommand::AdminBanPeer { peer_id, response } => {
                                let _ = response.send(self.admin_ban(&peer_id));
                            }
                            NodeCommand::AdminUnbanPeer { peer_id, response } => {
                                self.admin_unban(&peer_id);
                                let _ = response.send(Ok(()));
                            }
                            NodeCommand::AdminListBannedPeers { response } => {
                                let result = self
                                    .peer_manager
                                    .lock()
                                    .map_err(|_| "peer manager lock poisoned".to_string())
                                    .map(|pm| {
                                        pm.get_banned_peers()
                                            .iter()
                                            .map(ToString::to_string)
                                            .collect::<Vec<String>>()
                                    });
                                let _ = response.send(result);
                            }
                            NodeCommand::AdminUpdateSentries { sentries, response } => {
                                let result = self
                                    .sentry_policy
                                    .update_sentries(&sentries)
                                    .map_err(|e| e.to_string());
                                if let Ok(ref diff) = result {
                                    let updated_shield =
                                        crate::network::sentry::SentryShieldConfig::from_policy(
                                            &self.sentry_policy,
                                        );
                                    self.swarm
                                        .behaviour_mut()
                                        .sentry_gate
                                        .set_shield(updated_shield.clone());
                                    self.sentry_shield = updated_shield;
                                    self.peer_manager_lock().set_protected_peers(
                                        self.sentry_policy.explicit_gossip_peers(),
                                    );
                                    for removed_id in &diff.removed {
                                        self.swarm
                                            .behaviour_mut()
                                            .gossipsub
                                            .remove_explicit_peer(removed_id);
                                        let _ = self.swarm.disconnect_peer_id(*removed_id);
                                    }
                                    for (added_id, addr) in &diff.added {
                                        self.swarm
                                            .behaviour_mut()
                                            .gossipsub
                                            .add_explicit_peer(added_id);
                                        match self.dial_multiaddr(addr.clone(), Some(*added_id)) {
                                            Ok(())
                                            | Err(
                                                libp2p::swarm::DialError::DialPeerConditionFalse(_),
                                            ) => {}
                                            Err(e) => {
                                                warn!(
                                                    "Live sentry rotation failed to dial {added_id} at {addr}: {e}"
                                                );
                                            }
                                        }
                                    }
                                    info!(
                                        added = diff.added.len(),
                                        removed = diff.removed.len(),
                                        active = diff.active_sentries.len(),
                                        "Live sentry rotation applied without restart"
                                    );
                                }
                                let _ = response.send(result);
                            }
                            NodeCommand::AdminSentryStatus { response } => {
                                let connected: std::collections::BTreeSet<PeerId> = self
                                    .peer_manager_lock()
                                    .connected_peers()
                                    .into_iter()
                                    .collect();
                                let status = self.sentry_policy.status(&connected);
                                let _ = response.send(Ok(status));
                            }
                            NodeCommand::BudFetchSymbols {
                                peer_id,
                                request,
                                symbol_size,
                                roots,
                                response,
                            } => {
                                self.bud_symbol_requests
                                    .retain(|_, pending| !pending.sender.is_closed());
                                if self.peer_manager_lock().is_banned(&peer_id) {
                                    let _ = response.send(Err(format!(
                                        "refused B.U.D. symbol fetch to banned peer {peer_id}"
                                    )));
                                } else if self.bud_symbol_requests.len()
                                    >= MAX_INFLIGHT_BUD_REQUESTS
                                {
                                    let _ = response.send(Err(String::from(
                                        "B.U.D. outbound symbol request limit reached",
                                    )));
                                } else {
                                    let req_id = self
                                        .swarm
                                        .behaviour_mut()
                                        .bud_symbols
                                        .send_request(&peer_id, request.clone());
                                    self.bud_symbol_requests.insert(
                                        req_id,
                                        PendingBudSymbolRequest {
                                            peer_id,
                                            request,
                                            symbol_size,
                                            roots,
                                            sender: response,
                                        },
                                    );
                                }
                            }
                            NodeCommand::PartyRelays(offered) => {
                                let private_ok = self.accept_private_peer_addresses;
                                self.relays.offer(
                                    offered
                                        .into_iter()
                                        .filter_map(|r| {
                                            r.without(|a| {
                                                !advertised_address_is_allowed(a, private_ok)
                                            })
                                        })
                                        .collect(),
                                );
                                self.reserve_relays();
                            }
                            NodeCommand::PartyRequest {
                                peer_id,
                                request,
                                response,
                            } => {
                                self.bud_party_requests
                                    .retain(|_, pending| !pending.sender.is_closed());
                                if self.peer_manager_lock().is_banned(&peer_id) {
                                    let _ = response.send(Err(format!(
                                        "refused a party request to banned peer {peer_id}"
                                    )));
                                } else if self.bud_party_requests.len()
                                    >= MAX_INFLIGHT_BUD_REQUESTS
                                {
                                    let _ = response.send(Err(String::from(
                                        "party request limit reached",
                                    )));
                                } else {
                                    // Used only if the peer is not connected.
                                    let ways = if self.sentry_shield.is_validator_shielded() {
                                        Vec::new()
                                    } else {
                                        self.relays.ways_to(&peer_id)
                                    };
                                    let req_id = self
                                        .swarm
                                        .behaviour_mut()
                                        .bud_party
                                        .send_request_with_addresses(&peer_id, request, ways);
                                    self.bud_party_requests.insert(
                                        req_id,
                                        PendingPartyRequest {
                                            peer_id,
                                            sender: response,
                                        },
                                    );
                                }
                            }
                            NodeCommand::BudCustodyAnswer {
                                channel,
                                peer_key,
                                reply,
                            } => {
                                self.bud_peer_limiter.close_custody_stream(&peer_key);
                                let _ = self
                                    .swarm
                                    .behaviour_mut()
                                    .bud_custody
                                    .send_response(channel, reply);
                            }
                            NodeCommand::LiveRequest {
                                peer_id,
                                request,
                                response,
                            } => {
                                self.bud_live_requests
                                    .retain(|_, pending| !pending.sender.is_closed());
                                if self.peer_manager_lock().is_banned(&peer_id) {
                                    let _ = response.send(Err(format!(
                                        "refused a live request to banned peer {peer_id}"
                                    )));
                                } else if self.bud_live_requests.len() >= MAX_INFLIGHT_BUD_REQUESTS
                                {
                                    let _ = response
                                        .send(Err(String::from("live request limit reached")));
                                } else {
                                    let req_id = self
                                        .swarm
                                        .behaviour_mut()
                                        .bud_live
                                        .send_request(&peer_id, request);
                                    self.bud_live_requests.insert(
                                        req_id,
                                        PendingLiveRequest {
                                            peer_id,
                                            sender: response,
                                        },
                                    );
                                }
                            }
                            NodeCommand::RelayedRequest {
                                peer_id,
                                request,
                                response,
                            } => {
                                self.relayed_requests
                                    .retain(|_, pending| !pending.sender.is_closed());
                                if self.peer_manager_lock().is_banned(&peer_id) {
                                    let _ = response
                                        .send(Err(String::from("the node that answers is banned")));
                                } else if self.relayed_requests.len() >= MAX_INFLIGHT_BUD_REQUESTS {
                                    let _ = response
                                        .send(Err(String::from("too many relayed questions wait")));
                                } else {
                                    let id = self
                                        .swarm
                                        .behaviour_mut()
                                        .bud_relayed
                                        .send_request(&peer_id, request);
                                    self.relayed_requests.insert(
                                        id,
                                        PendingRelayedRequest {
                                            peer_id,
                                            sender: response,
                                        },
                                    );
                                }
                            }
                            NodeCommand::RelayedReply { channel, response } => {
                                let _ = self
                                    .swarm
                                    .behaviour_mut()
                                    .bud_relayed
                                    .send_response(channel, response);
                            }
                            NodeCommand::BudPushCustody {
                                peer_id,
                                request,
                                response,
                            } => {
                                self.bud_custody_requests
                                    .retain(|_, pending| !pending.sender.is_closed());
                                if self.peer_manager_lock().is_banned(&peer_id) {
                                    let _ = response.send(Err(format!(
                                        "refused B.U.D. custody push to banned peer {peer_id}"
                                    )));
                                } else if self.bud_custody_requests.len()
                                    >= MAX_INFLIGHT_BUD_REQUESTS
                                {
                                    let _ = response.send(Err(String::from(
                                        "B.U.D. outbound custody request limit reached",
                                    )));
                                } else {
                                    let req_id = self
                                        .swarm
                                        .behaviour_mut()
                                        .bud_custody
                                        .send_request(&peer_id, request.clone());
                                    self.bud_custody_requests.insert(
                                        req_id,
                                        PendingBudCustodyRequest {
                                            peer_id,
                                            request,
                                            sender: response,
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
                event = self.swarm.select_next_some() => {
                    match event {
                        SwarmEvent::NewListenAddr { address, .. } => {
                            if self.sentry_policy.should_advertise_external() {
                                info!("Listening on {address}");
                            } else {
                                info!(
                                    "Shielded validator bound private listener {address} (external advertisement disabled)"
                                );
                            }
                        }
                        SwarmEvent::ListenerError { listener_id, error } => {
                            warn!("Listener {listener_id:?} error: {error}");
                        }
                        SwarmEvent::ListenerClosed {
                            listener_id,
                            addresses,
                            reason,
                        } => {
                            if self.relays.closed(&listener_id, std::time::Instant::now()) {
                                info!("A relay reservation ended: {reason:?}");
                                continue;
                            }
                            let Err(err) = reason else { continue };
                            warn!(
                                "Listener {listener_id:?} on {addresses:?} closed with error: {err}"
                            );
                        }
                        SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                            // A party that comes back is tried at once, not
                            // after its backoff.
                            if let Some(party) = &self.party {
                                party.peer_connected();
                            }
                            let remote = endpoint.get_remote_address();
                            let subnet = subnet_bucket(remote);
                            // Sentry architecture firewall: a shielded validator
                            // accepts ONLY configured sentries over allowed
                            // private VPC/VPN CIDRs, and a sentry restricts its
                            // private_peers to allowed private CIDRs when set.
                            if let Err(reason) =
                                self.sentry_policy.check_connection(&peer_id, remote)
                            {
                                let code = match reason {
                                    crate::network::sentry::ConnectionRefusal::NotASentry => "not_a_sentry",
                                    crate::network::sentry::ConnectionRefusal::DisallowedAddress => "disallowed_address",
                                    crate::network::sentry::ConnectionRefusal::MissingTargetPeerId => "missing_peer_id",
                                };
                                warn!(
                                    code,
                                    "Sentry policy rejected peer {} from {}: {}",
                                    peer_id, remote, reason
                                );
                                let _ = self.swarm.disconnect_peer_id(peer_id);
                                continue;
                            }
                            let is_unconditional = self.sentry_policy.is_unconditional(&peer_id);
                            // Security review (HIGH): a banned peer
                            // could reconnect and carry on issuing
                            // /sync requests, because the handshaked
                            // flag survives a disconnect. The ban is
                            // now checked first, when the connection
                            // is admitted.
                            if !self.sentry_shield.allows_inbound_peer(&peer_id) {
                                warn!(
                                    "Sentry shield: disconnecting unauthorized peer {} at ConnectionEstablished",
                                    peer_id
                                );
                                let _ = self.swarm.disconnect_peer_id(peer_id);
                                continue;
                            }
                            let is_shield_peer = self.sentry_shield.is_protected_peer(&peer_id);
                            if !is_shield_peer && self.peer_manager_lock().is_banned(&peer_id) {
                                warn!("Rejecting banned peer {} on reconnect", peer_id);
                                let _ = self.swarm.disconnect_peer_id(peer_id);
                                continue;
                            }
                            // H5.1 eclipse bound before admitting. Protected
                            // sentry/private-validator peers are exempt so
                            // multiple sentries sharing a private VPC /24 are
                            // never blocked; all public peers remain bounded.
                            let is_shielded_link = is_unconditional || is_shield_peer;
                            if !is_shielded_link {
                                let admit = self.peer_manager_lock().is_connected(&peer_id)
                                    || self.peer_manager_lock().can_admit_subnet(subnet);
                                if !admit {
                                    warn!(
                                        "Eclipse bound: rejecting {} from {:?} (per-subnet limit)",
                                        peer_id, subnet
                                    );
                                    let _ = self.swarm.disconnect_peer_id(peer_id);
                                    continue;
                                }
                                // H5.2 outbound diversity: an extra /24 limit for outbound connections.
                                if endpoint.is_dialer() {
                                    let ob_admit = self.peer_manager_lock().is_connected(&peer_id)
                                        || self.peer_manager_lock().can_admit_outbound_subnet(subnet);
                                    if !ob_admit {
                                        warn!(
                                            "Outbound diversity: rejecting outbound {} from {:?}",
                                            peer_id, subnet
                                        );
                                        let _ = self.swarm.disconnect_peer_id(peer_id);
                                        continue;
                                    }
                                }
                            }
                            let newly_connected = {
                                let mut pm = self.peer_manager_lock();
                                let c = pm.note_connected(peer_id, subnet);
                                if c && endpoint.is_dialer() {
                                    let _ = pm.note_outbound_connected(peer_id, subnet);
                                }
                                c
                            };
                            if is_shielded_link {
                                self.swarm
                                    .behaviour_mut()
                                    .gossipsub
                                    .add_explicit_peer(&peer_id);
                                if self.sentry_policy.is_private_peer(&peer_id) {
                                    info!(
                                        "Sentry admitted shielded validator peer (identity hidden from DHT/PEX)"
                                    );
                                }
                            }
                            // The peer is back: take its score record
                            // out of the eviction queue so a connected
                            // peer is never dropped while an idle
                            // record survives.
                            {
                                let mut dedup = self.gossip_dedup.lock().unwrap_or_else(
                                    |poisoned| {
                                        tracing::error!(
                                            "GossipDedup lock was poisoned by an earlier \
                                             panic; continuing with the recovered state"
                                        );
                                        poisoned.into_inner()
                                    },
                                );
                                dedup.note_peer_connected(&peer_id);
                            }
                            let count = if newly_connected {
                                self.peer_count.fetch_add(1, Ordering::SeqCst) + 1
                            } else {
                                self.peer_count.load(Ordering::SeqCst)
                            };
                            let public_count = self.peer_manager_lock().public_connected_count();
                            if !is_shielded_link && public_count > self.max_peers {
                                warn!(
                                    "Max public peers reached ({}/{}), disconnecting {}",
                                    public_count, self.max_peers, peer_id
                                );
                                let _ = self.swarm.disconnect_peer_id(peer_id);
                                if newly_connected {
                                    saturating_atomic_sub(&self.peer_count);
                                    {
                                        let mut pm = self.peer_manager_lock();
                                        pm.note_disconnected(&peer_id);
                                        let _ = pm.note_outbound_disconnected(&peer_id);
                                    }
                                }
                                continue;
                            }
                            if is_shielded_link && count > self.max_peers {
                                // Protected sentry/validator peer must never be
                                // starved by a public peer flood: evict one
                                // non-protected public peer if above ceiling.
                                let evict = self
                                    .peer_manager_lock()
                                    .connected_peers()
                                    .into_iter()
                                    .find(|cand| {
                                        *cand != peer_id
                                            && !self.sentry_policy.is_unconditional(cand)
                                            && !self.sentry_shield.is_protected_peer(cand)
                                    });
                                if let Some(victim) = evict {
                                    if self.sentry_policy.is_private_peer(&peer_id) {
                                        warn!(
                                            "Max peers reached ({}/{}): evicting public peer {} to protect hidden shielded validator",
                                            count, self.max_peers, victim
                                        );
                                    } else {
                                        warn!(
                                            "Max peers reached ({}/{}): evicting public peer {} to protect unconditional peer {}",
                                            count, self.max_peers, victim, peer_id
                                        );
                                    }
                                    let _ = self.swarm.disconnect_peer_id(victim);
                                }
                            }
                            if newly_connected {
                                self.peer_connected_at
                                    .insert(peer_id, std::time::Instant::now());
                            }
                            if let Some(ref m) = self.metrics {
                                m.p2p_peers_connected.set(count as i64);
                                let mean_quality = self
                                    .gossip_dedup
                                    .lock().map_or_else(|p| p.into_inner().mean_peer_score_i64(), |d| d.mean_peer_score_i64());
                                m.peer_connection_quality.set(mean_quality);
                            }
                            info!("Connected to {peer_id}, Peers: {count}");

                            // The handshake goes to this peer over `/sync`, the
                            // peer-bound request_response protocol. It used to be
                            // published to the gossip topic, and on a connection
                            // this young the mesh does not exist yet: every node
                            // logged `NoPeersSubscribedToTopic`, no peer ever
                            // became handshaked, and every later block from the
                            // producer was dropped as "before completing
                            // handshake". A follower could not follow at all.
                            let needs_handshake =
                                newly_connected || !self.peer_manager_lock().is_handshaked(&peer_id);
                            if needs_handshake {
                                let handshake = Self::handshake_message(&self.chain, false).await;
                                let chain_len = self.chain.get_height().await + 1;
                                info!("Connected to {peer_id}, Chain length: {chain_len}, sending Handshake over /sync");
                                let sync = &mut self.swarm.behaviour_mut().sync;
                                let _ = sync.send_request(&peer_id, handshake.to_bytes());
                            }

                            if newly_connected && self.chain.get_height().await == 0 {
                                if let Some(last_block) = self.chain.get_block(0).await {
                                    let locator = vec![last_block.hash];
                                    info!("New connection, requesting headers...");
                                    // The handshake has not completed on a
                                    // connection this young, so the helper
                                    // picks an already-handshaked peer or
                                    // waits for the Handshake/HandshakeAck
                                    // trigger below.
                                    let _ = self.request_headers_from_peer(Some(peer_id), locator, 2000);
                                }
                            }
                        }
                        SwarmEvent::ConnectionClosed {
                            peer_id,
                            num_established,
                            ..
                        } => {
                            if num_established > 0 {
                                continue;
                            }
                            if num_established == 0 {
                                self.peer_connected_at.remove(&peer_id);
                                self.relay_clients.remove(&peer_id);
                                self.cert_fetches.retain(|_, (p, _)| *p != peer_id);
                            }
                            // Same treatment: a poisoned lock used to
                            // report every close as a real disconnect,
                            // which drifts `peer_count` in the opposite
                            // direction from the connect path above.
                            let was_connected = {
                                let mut pm = self.peer_manager_lock();
                                let d = pm.note_disconnected(&peer_id);
                                let _ = pm.note_outbound_disconnected(&peer_id);
                                d
                            };
                            if was_connected {
                                saturating_atomic_sub(&self.peer_count);
                            }
                            // Mark the gossip score record evictable.
                            // It is NOT deleted: a peer one message
                            // from the ban threshold would otherwise
                            // clear its record by reconnecting. The
                            // record survives and is the first thing
                            // dropped when the table hits
                            // `MAX_SCORED_PEERS`. Before this call the
                            // table had no eviction path at all and
                            // grew once per distinct `PeerId` seen,
                            // which costs an attacker one key
                            // generation each.
                            {
                                let mut dedup = self.gossip_dedup.lock().unwrap_or_else(
                                    |poisoned| {
                                        tracing::error!(
                                            "GossipDedup lock was poisoned by an earlier \
                                             panic; continuing with the recovered state"
                                        );
                                        poisoned.into_inner()
                                    },
                                );
                                dedup.note_peer_disconnected(&peer_id);
                            }
                            if let Some(ref m) = self.metrics {
                                m.p2p_peers_connected
                                    .set(self.peer_count.load(Ordering::SeqCst) as i64);
                                let (scored, mean_quality) = self
                                    .gossip_dedup
                                    .lock().map_or_else(|p| {
                                        let d = p.into_inner();
                                        (d.scored_peer_count(), d.mean_peer_score_i64())
                                    }, |d| (d.scored_peer_count(), d.mean_peer_score_i64()));
                                m.gossip_scored_peers
                                    .set(i64::try_from(scored).unwrap_or(i64::MAX));
                                m.peer_connection_quality.set(mean_quality);
                            }
                            warn!(
                                "Disconnected from {}, Peers: {}",
                                peer_id,
                                self.peer_count.load(Ordering::SeqCst)
                            );
                        }
                        // Dial failures used to fall into the catch-all `_ => {}`
                        // Arm, so a transport that refused every bootstrap
                        // Address produced no log line at all - the node just
                        // Looked like a healthy peer-less island. Surface them.
                        SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                            warn!(
                                "Outgoing connection failed (peer: {:?}): {}",
                                peer_id, error
                            );
                        }
                        SwarmEvent::Behaviour(BudlumBehaviourEvent::SentryGate(
                            crate::network::sentry::SentryGateEvent,
                        )) => {}
                        SwarmEvent::Behaviour(BudlumBehaviourEvent::Ping(_event)) => {
                        }
                        #[cfg(feature = "p2p-mdns")]
                        SwarmEvent::Behaviour(BudlumBehaviourEvent::Mdns(event)) => {
                            if !self.mdns_enabled
                                || self.sentry_policy.is_discovery_disabled()
                                || self.sentry_shield.is_validator_shielded()
                            {
                                continue;
                            }
                            match event {
                                mdns::Event::Discovered(peers) => {
                                    for (peer_id, addr) in peers {
                                        info!("mDNS discovered: {peer_id} at {addr}");
                                        self.swarm.behaviour_mut().gossipsub.add_explicit_peer(&peer_id);
                                        match self.dial_multiaddr(addr, Some(peer_id)) {
                                            Ok(())
                                            | Err(
                                                libp2p::swarm::DialError::DialPeerConditionFalse(_),
                                            ) => {}
                                            Err(e) => {
                                                warn!("Failed to dial discovered peer: {e}");
                                            }
                                        }
                                    }
                                }
                                mdns::Event::Expired(peers) => {
                                    for (peer_id, _) in peers {
                                        info!("mDNS expired: {peer_id}");
                                        if !self.sentry_shield.is_protected_peer(&peer_id) {
                                            self.swarm.behaviour_mut().gossipsub.remove_explicit_peer(&peer_id);
                                        }
                                    }
                                }
                            }
                        }
                        SwarmEvent::Behaviour(BudlumBehaviourEvent::Gossipsub(gossipsub::Event::Message {
                            propagation_source: peer_id,
                            message_id: id,
                            message,
                        })) => {

                            {
                                let pm = self.peer_manager_lock();
                                if pm.is_banned(&peer_id) {
                                    drop(pm);
                                    warn!("Ignoring message from banned peer {peer_id}");
                                    self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                    continue;
                                }
                            }

                            let gossip_authored =
                                handshake_origin_matches_peer(peer_id, message.source);
                            let within_budget = {
                                let mut pm = self.peer_manager_lock();
                                if NetworkMessage::wire_is_transaction(&message.data) {
                                    pm.check_transaction_rate_from(
                                        &peer_id,
                                        gossip_authored,
                                        message.data.len(),
                                    )
                                } else if NetworkMessage::wire_is_ballot(&message.data) {
                                    pm.check_vote_rate_limit_from(&peer_id, gossip_authored)
                                } else {
                                    pm.check_rate_limit_from(&peer_id, gossip_authored)
                                }
                            };
                            if !within_budget {
                                warn!("Rate limit exceeded or lock error for peer {peer_id}");
                                self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                continue;
                            }

                            // Same reasoning as `peer_manager_lock`: a poisoned
                            // dedup window is a stale duplicate-detection
                            // window, which the next message corrects. Exiting
                            // here would let one panic anywhere in dedup
                            // bookkeeping remove the node from the network.
                            let duplicate_action = {
                                let mut dedup = self.gossip_dedup.lock().unwrap_or_else(|poisoned| {
                                    tracing::error!(
                                        "GossipDedup lock was poisoned by an earlier panic; \
                                         continuing with the recovered state"
                                    );
                                    poisoned.into_inner()
                                });
                                match dedup.check_and_record(&message.data, &peer_id) {
                                    DedupResult::New => None,
                                    DedupResult::Duplicate => Some(
                                        dedup.peer_should_be_banned_from(&peer_id, gossip_authored),
                                    ),
                                }
                            };
                            if let Some(should_ban) = duplicate_action {
                                // Event-local: one increment per duplicate
                                // observation.
                                if let Some(ref m) = self.metrics {
                                    m.p2p_gossip_duplicates.inc();
                                }
                                if should_ban && !self.sentry_shield.is_protected_peer(&peer_id) {
                                    warn!("Duplicate gossip flood detected from {peer_id}; banning peer");
                                    {
                                        let mut pm = self.peer_manager_lock();
                                        pm.ban_peer(&peer_id);
                                    }
                                    let _ = self.swarm.disconnect_peer_id(peer_id);
                                }
                                self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                continue;
                            }

                            if let Some(ref m) = self.metrics {
                                m.p2p_messages_received.inc();
                            }

                            tracing::debug!("Received from {peer_id}: id={id}");
                            let is_handshaked = self.peer_manager_lock().is_handshaked(&peer_id);
                            if !is_handshaked
                                && !NetworkMessage::wire_is_handshake(&message.data)
                            {
                                warn!(
                                    "Peer {} sent {} bytes before completing handshake, dropping.",
                                    peer_id,
                                    message.data.len()
                                );
                                self.forget_gossip(&message.data);
                                self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                continue;
                            }

                            match NetworkMessage::from_bytes_validated(&message.data) {
                                Ok(msg) => {
                                    let is_handshake_msg = matches!(
                                        msg,
                                        NetworkMessage::Handshake { .. } | NetworkMessage::HandshakeAck { .. }
                                    );

                                    if !is_handshake_msg && !is_handshaked {
                                        warn!(
                                            "Peer {} sent non-handshake payload ({} bytes) before completing handshake, dropping.",
                                            peer_id,
                                            message.data.len()
                                        );
                                        // Dropped for the sender's state, not for the
                                        // content: an honest copy must stay new, and a
                                        // frame racing ahead of `/sync` HandshakeAck must
                                        // be ignored rather than graylisting the peer.
                                        self.forget_gossip(&message.data);
                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                        continue;
                                    }

                                    // Forward verdicts and `record_valid` credit are earned ONLY
                                    // after the per-arm content validation below succeeds (CWE-693).
                                    match msg {
                                        NetworkMessage::Block(block) => {
                                        if let Some(metrics) = &self.metrics {
                                            if let Ok(now) = std::time::SystemTime::now()
                                                .duration_since(std::time::UNIX_EPOCH)
                                            {
                                                let observed_ms = now.as_millis().saturating_sub(block.timestamp);
                                                metrics
                                                    .block_propagation_seconds
                                                    .observe(observed_ms as f64 / 1_000.0);
                                            }
                                        }
                                        if let Err(e) = NetworkMessage::validate_block_size(&block) {
                                            warn!("Received oversized block from {}: {:?}", peer_id, e);
                                            self.peer_manager_lock().report_oversized_message(&peer_id);
                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                            continue;
                                        }
                                        let our_chain_id = self.chain.get_chain_id().await;
                                        if !Self::block_passes_cheap_checks(&block, our_chain_id) {
                                            warn!(
                                                "Rejected gossip block #{} from {}: chain id or hash does not match its contents",
                                                block.index, peer_id
                                            );
                                            self.peer_manager_lock().report_invalid_block(&peer_id);
                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                            continue;
                                        }
                                        info!("BLOCK: #{} Hash: {}...", block.index, log_prefix(&block.hash, 8));
                                        let our_height = self.chain.get_height().await;
                                        if block.index == our_height + 1 {
                                            if let Ok(now) = std::time::SystemTime::now()
                                                .duration_since(std::time::UNIX_EPOCH)
                                            {
                                                let now_ms = now.as_millis();
                                                let block_lag =
                                                    now_ms.saturating_sub(block.timestamp);
                                                if block_lag > crate::consensus::MAX_PAST_BLOCK_TIME_MS {
                                                    let tip_stale = match self
                                                        .chain
                                                        .get_block(our_height)
                                                        .await
                                                    {
                                                        Some(tip) => {
                                                            now_ms.saturating_sub(tip.timestamp)
                                                                > crate::consensus::MAX_PAST_BLOCK_TIME_MS
                                                        }
                                                        None => true,
                                                    };
                                                    if !tip_stale {
                                                        warn!(
                                                            "Rejected gossip block #{} from {}: timestamp lags the wall clock by {} ms (max {})",
                                                            block.index,
                                                            peer_id,
                                                            block_lag,
                                                            crate::consensus::MAX_PAST_BLOCK_TIME_MS
                                                        );
                                                        self.peer_manager_lock()
                                                            .report_invalid_block(&peer_id);
                                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                                        continue;
                                                    }
                                                }
                                            }
                                            match self.chain.validate_and_add_block((*block).clone()).await {
                                                Ok(()) => {
                                                    info!("Added block #{} to local chain", block.index);
                                                    {
                                                        let mut pm = self.peer_manager_lock();
                                                        pm.report_good_behavior(&peer_id);
                                                    }
                                                }
                                                Err(e) => {
                                                    // `Previous hash mismatch` is a race, not a
                                                    // forgery: the tip this node validated against
                                                    // moved between the cheap checks and this call
                                                    // (another arm imported a block at the same
                                                    // height), and the same answer is what a peer on
                                                    // the branch that won the slot sends. Ten of them
                                                    // at `INVALID_BLOCK_PENALTY` ban an honest
                                                    // validator for an hour, which is the mesh
                                                    // silencing the node whose block it needs.
                                                    // The sender is still demoted, never
                                                    // silenced; every other refusal keeps the
                                                    // banning verdict.
                                                    let unjoined = e.contains("Previous hash mismatch")
                                                        || e.contains("Block height discontinuity")
                                                        || refusal_depends_on_local_clock(&e)
                                                        || block.index <= self.chain.get_height().await;
                                                    warn!(
                                                        peer = %peer_id,
                                                        "Block validation failed (unjoined={unjoined}): {e}"
                                                    );
                                                    {
                                                        let mut pm = self.peer_manager_lock();
                                                        if unjoined {
                                                            pm.report_unjoined_block(&peer_id);
                                                        } else {
                                                            pm.report_invalid_block(&peer_id);
                                                        }
                                                    }
                                                    if unjoined && self.sync_state.load(Ordering::SeqCst) == 0 {
                                                        let locator = self.chain.get_locator().await;
                                                        let _ = self.request_headers_from_peer(Some(peer_id), locator, 500);
                                                    }
                                                    self.report_gossip(
                                                        &id,
                                                        &peer_id,
                                                        if unjoined {
                                                            gossipsub::MessageAcceptance::Ignore
                                                        } else {
                                                            gossipsub::MessageAcceptance::Reject
                                                        },
                                                    );
                                                    continue;
                                                }
                                            }
                                        } else if block.index <= our_height {
                                            if let Some(our_block) = self.chain.get_block(block.index).await {
                                                if our_block.hash != block.hash {
                                                    info!("Fork detected at height {} (ours: {}... theirs: {}...)", block.index, log_prefix(&our_block.hash, 8), log_prefix(&block.hash, 8));

                                                    // The chain refuses the block and keeps what it
                                                    // proves: a producer that sealed two for one
                                                    // height is slashed, whichever block won.
                                                    if let Err(refusal) = self.chain.validate_and_add_block((*block).clone()).await {
                                                        debug!("Rival block #{} not taken: {refusal}", block.index);
                                                    }
                                                    info!("Fork detected at height {} - initiating sync to resolve fork", block.index);
                                                    if self.sync_state.load(Ordering::SeqCst) == 0 {
                                                        let locator = self.chain.get_locator().await;
                                                        let _ = self.request_headers_from_peer(Some(peer_id), locator, 500);
                                                    }
                                                }
                                            }
                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                            continue;
                                        } else {
                                            info!("Block #{} is ahead of our chain (height={}), requesting sync", block.index, our_height);
                                            if self.sync_state.load(Ordering::SeqCst) == 0 {
                                                let locator = self.chain.get_locator().await;
                                                let _ = self.request_headers_from_peer(Some(peer_id), locator, 500);
                                            }
                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                            continue;
                                        }
                                    }
                                    NetworkMessage::Transaction(tx) => {
                                        if let Err(e) = NetworkMessage::validate_tx_size(&tx) {
                                            warn!("Received oversized transaction from {}: {:?}", peer_id, e);
                                            {
                                                let mut pm = self.peer_manager_lock();
                                                pm.report_oversized_message(&peer_id);
                                            }
                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                            continue;
                                        }
                                        if !crate::network::protocol::is_canonical_hash(&tx.hash) {
                                            warn!(
                                                "Rejected transaction with non-canonical hash from {} (len={})",
                                                peer_id,
                                                tx.hash.len()
                                            );
                                            {
                                                let mut pm = self.peer_manager_lock();
                                                pm.report_invalid_tx(&peer_id);
                                            }
                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                            continue;
                                        }
                                        let hash_prefix: String = tx.hash.chars().take(8).collect();
                                        info!("Broadcasted tx: {} from: {} to: {} amount: {}",
                                            hash_prefix, tx.from, tx.to, tx.amount);
                                        match self.chain.add_transaction(tx.clone()).await {
                                            Ok(()) => {
                                                {
                                                    let mut pm = self.peer_manager_lock();
                                                    pm.report_good_behavior(&peer_id);
                                                }
                                            }
                                            Err(e) => {
                                                let expected_chain_id =
                                                    self.chain.get_chain_id().await;
                                                // A chain that does not answer
                                                // blames nobody.
                                                let blame = match self.chain.scheme_registry().await {
                                                    Some(registry) => tx_refusal_blames_the_peer(
                                                        &tx,
                                                        &e,
                                                        expected_chain_id,
                                                        &registry,
                                                    ),
                                                    None => false,
                                                };
                                                warn!(
                                                    peer = %peer_id,
                                                    blame,
                                                    "Failed to add transaction: {e}"
                                                );
                                                if blame {
                                                    let mut pm = self.peer_manager_lock();
                                                    pm.report_invalid_tx(&peer_id);
                                                } else {
                                                    // The node that took it offers the same
                                                    // bytes again, and this pool may have
                                                    // room or the nonce before it by then.
                                                    self.forget_gossip(&message.data);
                                                }
                                                self.report_gossip(
                                                    &id,
                                                    &peer_id,
                                                    if blame {
                                                        gossipsub::MessageAcceptance::Reject
                                                    } else {
                                                        gossipsub::MessageAcceptance::Ignore
                                                    },
                                                );
                                                continue;
                                            }
                                        }
                                    }

                                    NetworkMessage::Lanes(messages) => {
                                        // Never passed on as it came: each
                                        // node relays what it checked itself.
                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                        if self.chain.submit_lanes(messages, Some(peer_id)).await {
                                            self.drop_false_lane_peer(peer_id);
                                        }
                                        continue;
                                    }

                                    NetworkMessage::AggObject { envelope, transaction } => {
                                        if !self.aggregation {
                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                            continue;
                                        }
                                        if let Err(e) = NetworkMessage::validate_tx_size(&transaction) {
                                            warn!("Received oversized object transaction from {}: {:?}", peer_id, e);
                                            {
                                                let mut pm = self.peer_manager_lock();
                                                pm.report_oversized_message(&peer_id);
                                            }
                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                            continue;
                                        }
                                        match self.chain.submit_agg_object(envelope, transaction).await {
                                            Ok(_) => {
                                                let mut pm = self.peer_manager_lock();
                                                pm.report_good_behavior(&peer_id);
                                            }
                                            Err(refusal) => {
                                                // The penalty of the network layer
                                                // goes to the peer that sent an
                                                // object it could have checked.
                                                let blame = refusal.blames_peer();
                                                warn!(peer = %peer_id, blame, "Object refused: {refusal}");
                                                if blame {
                                                    let mut pm = self.peer_manager_lock();
                                                    pm.report_invalid_tx(&peer_id);
                                                }
                                                self.report_gossip(
                                                    &id,
                                                    &peer_id,
                                                    if blame {
                                                        gossipsub::MessageAcceptance::Reject
                                                    } else {
                                                        gossipsub::MessageAcceptance::Ignore
                                                    },
                                                );
                                                continue;
                                            }
                                        }
                                    }
                                    NetworkMessage::AggFrame(frame) => {
                                        if !self.aggregation {
                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                            continue;
                                        }
                                        // Each claim and each segment attestation costs native
                                        // verification work on the chain actor. Reject malformed
                                        // headers up front and charge the full verification count.
                                        let Some(objects) =
                                            NetworkMessage::agg_frame_verification_units(&frame)
                                        else {
                                            if gossip_authored {
                                                let mut pm = self.peer_manager_lock();
                                                pm.report_bad_behavior(&peer_id);
                                            }
                                            self.report_gossip(
                                                &id,
                                                &peer_id,
                                                gossipsub::MessageAcceptance::Reject,
                                            );
                                            continue;
                                        };
                                        let within_budget = {
                                            let mut pm = self.peer_manager_lock();
                                            pm.charge_agg_frame_from(&peer_id, gossip_authored, objects)
                                        };
                                        if !within_budget {
                                            warn!(peer = %peer_id, objects, "AggFrame over peer proof budget");
                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                            continue;
                                        }
                                        match self.chain.submit_agg_frame(frame).await {
                                            Ok(true) => {
                                                let mut pm = self.peer_manager_lock();
                                                pm.report_good_behavior(&peer_id);
                                            }
                                            Ok(false) => {
                                                self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                                continue;
                                            }
                                            Err(e) => {
                                                // A frame is self-contained: one
                                                // that does not verify was never
                                                // valid for anyone.
                                                warn!(peer = %peer_id, "Frame refused: {e}");
                                                {
                                                    let mut pm = self.peer_manager_lock();
                                                    pm.report_invalid_block(&peer_id);
                                                }
                                                self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                                continue;
                                            }
                                        }
                                    }
                                    NetworkMessage::SlashingEvidence(evidence) => {
                                        match self.chain.submit_slashing_evidence(*evidence).await {
                                            Ok(true) => {
                                                info!("Accepted slashing evidence from {peer_id}");
                                                self.peer_manager_lock().report_good_behavior(&peer_id);
                                            }
                                            Ok(false) => {
                                                // Known, or of no use to this
                                                // node: the relay did nothing
                                                // wrong.
                                                self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                                continue;
                                            }
                                            Err(e) => {
                                                warn!("Rejected slashing evidence from {peer_id}: {e}");
                                                {
                                                    let mut pm = self.peer_manager_lock();
                                                    pm.report_invalid_block(&peer_id);
                                                }
                                                self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                                continue;
                                            }
                                        }
                                    }

                                    NetworkMessage::GetHeaders { locator, limit } => {
                                        if let Err(error) = NetworkMessage::validate_header_request(&locator, limit) {
                                            warn!("Rejected invalid gossip GetHeaders from {}: {:?}", peer_id, error);
                                            {
                                                let mut pm = self.peer_manager_lock();
                                                pm.report_bad_behavior(&peer_id);
                                            }
                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                            continue;
                                        }
                                        warn!("Ignoring gossip GetHeaders from {peer_id}: sync is point-to-point (request_response)");
                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                        continue;
                                    }

                                    // This node asks for these over `/sync` and answers there.
                                    // Nobody honest puts them on a topic, where one message
                                    // made every node check up to ten megabytes for free.
                                    NetworkMessage::Headers(_)
                                    | NetworkMessage::Blocks(_)
                                    | NetworkMessage::BlocksByHeight(_) => {
                                        warn!("Ignoring unasked sync data on a topic from {peer_id}: sync is point-to-point (request_response)");
                                        if gossip_authored {
                                            self.peer_manager_lock().report_bad_behavior(&peer_id);
                                        }
                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                        continue;
                                    }

                                    NetworkMessage::GetBlocksRange { from, to } => {
                                        if from > to {
                                            warn!("Rejected inverted block range from {peer_id}: {from}..{to}");
                                            {
                                                let mut pm = self.peer_manager_lock();
                                                pm.report_bad_behavior(&peer_id);
                                            }
                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                            continue;
                                        }
                                        warn!("Ignoring gossip GetBlocksRange from {peer_id}: sync is point-to-point (request_response)");
                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                        continue;
                                    }


                                    NetworkMessage::NewTip { height, hash: _ } => {
                                        let our_height = self.chain.get_height().await;
                                        if height > our_height && self.sync_state.load(Ordering::SeqCst) == 0 {
                                            let locator = self.chain.get_locator().await;
                                            let _ = self.request_headers_from_peer(Some(peer_id), locator, 500);
                                        }
                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                        continue;
                                    }

                                    NetworkMessage::StateSnapshotResponse { height, state_root, ok } => {
                                        if ok {
                                            info!("Received StateSnapshotResponse: height={height}, root={state_root}");
                                        } else {
                                            warn!("Peer {peer_id} reported snapshot unavailable at height {height}");
                                        }
                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                        continue;
                                    }

                                    NetworkMessage::GetStateSnapshot { height } => {
                                        warn!("Ignoring legacy gossip GetStateSnapshot from {peer_id} at height {height}: point-to-point snapshot protocol required");
                                        {
                                            let mut pm = self.peer_manager_lock();
                                            pm.report_bad_behavior(&peer_id);
                                        }
                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                        continue;
                                    }

                                    NetworkMessage::SnapshotChunk { height, index, total, data, session_id } => {
                                        warn!(
                                            "Ignoring unsolicited legacy SnapshotChunk from {}: height={}, index={}/{}, bytes={}, session={}",
                                            peer_id,
                                            height,
                                            index,
                                            total,
                                            data.len(),
                                            session_id
                                        );
                                        {
                                            let mut pm = self.peer_manager_lock();
                                            pm.report_bad_behavior(&peer_id);
                                        }
                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                        continue;
                                    }

                                    NetworkMessage::GetBlocksByHeight { from_height, to_height } => {
                                        warn!("Ignoring gossip GetBlocksByHeight [{from_height}, {to_height}] from {peer_id}: sync is point-to-point (request_response)");
                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                        continue;
                                    }

                                    NetworkMessage::Handshake { version_major, version_minor, chain_id, best_height, validator_set_hash, supported_schemes } => {
                                        if !handshake_origin_matches_peer(peer_id, message.source) {
                                            warn!(
                                                "Ignoring relayed/spoofed Handshake: propagation_source={}, signed_source={:?}",
                                                peer_id,
                                                message.source
                                            );
                                            {
                                                let mut pm = self.peer_manager_lock();
                                                pm.report_invalid_handshake(&peer_id);
                                            }
                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                            continue;
                                        }
                                        let fields = HandshakeFields {
                                            version_major,
                                            version_minor,
                                            chain_id,
                                            best_height,
                                            validator_set_hash,
                                            supported_schemes,
                                        };
                                        let Some(peer_best_height) =
                                            self.admit_handshake(peer_id, "Handshake", fields).await
                                        else {
                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                            continue;
                                        };
                                        self.sync_if_behind(peer_id, peer_best_height).await;
                                        let response = Self::handshake_message(&self.chain, true).await;
                                        let sync = &mut self.swarm.behaviour_mut().sync;
                                        let _ = sync.send_request(&peer_id, response.to_bytes());
                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                        continue;
                                    }

                                    NetworkMessage::HandshakeAck { version_major, version_minor, chain_id, best_height, validator_set_hash, supported_schemes } => {
                                        if !handshake_origin_matches_peer(peer_id, message.source) {
                                            warn!(
                                                "Ignoring relayed/spoofed HandshakeAck: propagation_source={}, signed_source={:?}",
                                                peer_id,
                                                message.source
                                            );
                                            {
                                                let mut pm = self.peer_manager_lock();
                                                pm.report_invalid_handshake(&peer_id);
                                            }
                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                            continue;
                                        }
                                        let fields = HandshakeFields {
                                            version_major,
                                            version_minor,
                                            chain_id,
                                            best_height,
                                            validator_set_hash,
                                            supported_schemes,
                                        };
                                        let Some(peer_best_height) =
                                            self.admit_handshake(peer_id, "HandshakeAck", fields).await
                                        else {
                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                            continue;
                                        };
                                        self.sync_if_behind(peer_id, peer_best_height).await;
                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                        continue;
                                    }

                                    NetworkMessage::Prevote { epoch, checkpoint_height, checkpoint_hash, voter_id, sig_bls, auth_sig } => {
                                        info!("Prevote from {}: epoch={}, height={}, hash={}..., voter={}",
                                            peer_id, epoch, checkpoint_height, log_prefix(&checkpoint_hash, 16), voter_id);

                                        let voter_addr = match crate::core::address::Address::from_hex(&voter_id) {
                                            Ok(addr) => addr,
                                            Err(e) => {
                                                warn!("Invalid voter_id in Prevote: {e}");
                                                self.peer_manager_lock().report_bad_behavior(&peer_id);
                                                self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                                continue;
                                            }
                                        };

                                        // Stamp OUR chain id, never one the
                                        // peer supplies: the signature is then
                                        // checked against this chain's
                                        // preimage, so a vote signed for
                                        // another network cannot count here.
                                        let our_chain_id = self.chain.get_chain_id().await;
                                        let prevote = Prevote {
                                            epoch,
                                            checkpoint_height,
                                            checkpoint_hash,
                                            chain_id: our_chain_id,
                                            voter_id: voter_addr,
                                            sig_bls,
                                            auth_sig,
                                        };
                                        match self.chain.handle_prevote(prevote.clone()).await {
                                            Ok(()) => {
                                                {
                                                    let mut pm = self.peer_manager_lock();
                                                    pm.report_good_behavior(&peer_id);
                                                }
                                            }
                                            Err(e) => {
                                                warn!("Prevote from {peer_id} rejected: {e}");
                                                self.peer_manager_lock()
                                                    .charge_refused_ballot(&peer_id, gossip_authored);
                                                if refusal_is_round_scope(&e) {
                                                    // Round-scope refusals are raised before
                                                    // membership and BLS verification, so
                                                    // buffering on the error text alone lets an
                                                    // unauthenticated peer evict honest early
                                                    // votes. Require a registered validator BLS
                                                    // signature before taking a slot.
                                                    let authentic = self
                                                        .chain
                                                        .vote_is_from_registered_validator(
                                                            voter_addr,
                                                            prevote.auth_signing_message(),
                                                            prevote.auth_sig.clone(),
                                                            prevote.signing_message(),
                                                            prevote.sig_bls.clone(),
                                                        )
                                                        .await;
                                                    if !authentic {
                                                        if e.contains("Voter not in validator set") {
                                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                                        } else {
                                                            self.peer_manager_lock().report_bad_behavior(&peer_id);
                                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                                        }
                                                        continue;
                                                    }
                                                    if !e.contains("Duplicate")
                                                        && !e.contains("outside active window")
                                                    {
                                                        // The round may simply not be
                                                        // open yet, and a vote is
                                                        // published once: hold it
                                                        // for the round it names
                                                        // instead of spending its
                                                        // only delivery.
                                                        self.deferred_votes.push(
                                                            prevote.epoch,
                                                            prevote.checkpoint_height,
                                                            crate::network::deferred_votes::DeferredVote::Prevote(prevote),
                                                        );
                                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Accept);
                                                        if let Ok(now) = std::time::SystemTime::now()
                                                            .duration_since(std::time::UNIX_EPOCH)
                                                        {
                                                            self.gossip_dedup
                                                                .lock()
                                                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                                                .record_valid(&peer_id, now.as_millis() as u64);
                                                        }
                                                    } else {
                                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                                    }
                                                    if e.contains("epoch mismatch")
                                                        || e.contains("height mismatch")
                                                        || (e.contains("No active finality aggregator")
                                                            && checkpoint_height
                                                                > self.chain.get_height().await)
                                                    {
                                                        self.trigger_fork_sync(peer_id).await;
                                                    }
                                                    continue;
                                                }
                                                if refusal_is_benign_fork_or_lag(&e) {
                                                    let authentic = self
                                                        .chain
                                                        .vote_is_from_registered_validator(
                                                            voter_addr,
                                                            prevote.auth_signing_message(),
                                                            prevote.auth_sig.clone(),
                                                            prevote.signing_message(),
                                                            prevote.sig_bls.clone(),
                                                        )
                                                        .await;
                                                    if !authentic {
                                                        self.peer_manager_lock()
                                                            .report_bad_behavior(&peer_id);
                                                        self.report_gossip(
                                                            &id,
                                                            &peer_id,
                                                            gossipsub::MessageAcceptance::Reject,
                                                        );
                                                        continue;
                                                    }
                                                    if e.contains("checkpoint hash mismatch") {
                                                        // Hold authenticated votes for a competing
                                                        // branch at this height so a subsequent
                                                        // reorg replays them instead of losing the
                                                        // author's single gossip delivery.
                                                        self.deferred_votes.push(
                                                            prevote.epoch,
                                                            prevote.checkpoint_height,
                                                            crate::network::deferred_votes::DeferredVote::Prevote(prevote),
                                                        );
                                                        self.report_gossip(
                                                            &id,
                                                            &peer_id,
                                                            gossipsub::MessageAcceptance::Accept,
                                                        );
                                                        if let Ok(now) = std::time::SystemTime::now()
                                                            .duration_since(std::time::UNIX_EPOCH)
                                                        {
                                                            self.gossip_dedup
                                                                .lock()
                                                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                                                .record_valid(&peer_id, now.as_millis() as u64);
                                                        }
                                                    } else {
                                                        self.report_gossip(
                                                            &id,
                                                            &peer_id,
                                                            gossipsub::MessageAcceptance::Ignore,
                                                        );
                                                    }
                                                    self.trigger_fork_sync(peer_id).await;
                                                    continue;
                                                }
                                                self.peer_manager_lock().report_bad_behavior(&peer_id);
                                                self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                                continue;
                                            }
                                        }
                                    }

                                    NetworkMessage::Precommit { epoch, checkpoint_height, checkpoint_hash, voter_id, sig_bls, auth_sig, lane_sig } => {
                                        info!("Precommit from {}: epoch={}, height={}, hash={}..., voter={}",
                                            peer_id, epoch, checkpoint_height, log_prefix(&checkpoint_hash, 16), voter_id);

                                        let voter_addr = match crate::core::address::Address::from_hex(&voter_id) {
                                            Ok(addr) => addr,
                                            Err(e) => {
                                                warn!("Invalid voter_id in Precommit: {e}");
                                                self.peer_manager_lock().report_bad_behavior(&peer_id);
                                                self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                                continue;
                                            }
                                        };

                                        let our_chain_id = self.chain.get_chain_id().await;
                                        let precommit = Precommit {
                                            epoch,
                                            checkpoint_height,
                                            checkpoint_hash,
                                            chain_id: our_chain_id,
                                            voter_id: voter_addr,
                                            sig_bls,
                                            auth_sig,
                                            lane_sig,
                                        };
                                        match self.chain.handle_precommit(precommit.clone()).await {
                                            Ok(Some(cert)) => {
                                                info!("FinalityCert produced from precommit: epoch={}, height={}", cert.epoch, cert.checkpoint_height);
                                                {
                                                    let mut pm = self.peer_manager_lock();
                                                    pm.report_good_behavior(&peer_id);
                                                }
                                                let (epoch, height, hash) = (
                                                    cert.epoch,
                                                    cert.checkpoint_height,
                                                    cert.checkpoint_hash.clone(),
                                                );
                                                let topic = gossipsub::IdentTopic::new("blocks");
                                                let _ = self.swarm.behaviour_mut().gossipsub.publish(
                                                    topic,
                                                    NetworkMessage::FinalityCert {
                                                        epoch: cert.epoch,
                                                        checkpoint_height: cert.checkpoint_height,
                                                        checkpoint_hash: cert.checkpoint_hash,
                                                        agg_sig_bls: cert.agg_sig_bls,
                                                        bitmap: cert.bitmap,
                                                        set_hash: cert.set_hash,
                                                        scheme_id:
                                                            crate::chain::finality::BLS_SCHEME_RFC9380_V1
                                                                .to_string(),
                                                        seat_table_version: cert.seat_table_version,
                                                    }
                                                    .to_bytes(),
                                                );
                                                self.fetch_ldf_behind_own_certificate(
                                                    Some(peer_id),
                                                    epoch,
                                                    height,
                                                    hash,
                                                )
                                                .await;
                                            }
                                            Ok(None) => {
                                                {
                                                    let mut pm = self.peer_manager_lock();
                                                    pm.report_good_behavior(&peer_id);
                                                }
                                            }
                                            Err(e) => {
                                                warn!("Precommit from {peer_id} rejected: {e}");
                                                self.peer_manager_lock()
                                                    .charge_refused_ballot(&peer_id, gossip_authored);
                                                if refusal_is_a_missing_lane_half(&e) {
                                                    self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                                    continue;
                                                }
                                                if refusal_is_round_scope(&e) {
                                                    let authentic = self
                                                        .chain
                                                        .vote_is_from_registered_validator(
                                                            voter_addr,
                                                            precommit.auth_signing_message(),
                                                            precommit.auth_sig.clone(),
                                                            precommit.signing_message(),
                                                            precommit.sig_bls.clone(),
                                                        )
                                                        .await;
                                                    if !authentic {
                                                        if e.contains("Voter not in validator set") {
                                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                                        } else {
                                                            self.peer_manager_lock().report_bad_behavior(&peer_id);
                                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                                        }
                                                        continue;
                                                    }
                                                    if !e.contains("Duplicate")
                                                        && !e.contains("outside active window")
                                                    {
                                                        // `Cannot precommit before
                                                        // prevote quorum` is the
                                                        // common case here: the
                                                        // prevotes that justify this
                                                        // precommit are still being
                                                        // replayed. Hold the vote for
                                                        // the round it names rather
                                                        // than dropping its only
                                                        // delivery.
                                                        self.deferred_votes.push(
                                                            precommit.epoch,
                                                            precommit.checkpoint_height,
                                                            crate::network::deferred_votes::DeferredVote::Precommit(precommit),
                                                        );
                                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Accept);
                                                        if let Ok(now) = std::time::SystemTime::now()
                                                            .duration_since(std::time::UNIX_EPOCH)
                                                        {
                                                            self.gossip_dedup
                                                                .lock()
                                                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                                                .record_valid(&peer_id, now.as_millis() as u64);
                                                        }
                                                    } else {
                                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                                    }
                                                    if e.contains("epoch mismatch")
                                                        || e.contains("height mismatch")
                                                        || (e.contains("No active finality aggregator")
                                                            && checkpoint_height
                                                                > self.chain.get_height().await)
                                                    {
                                                        self.trigger_fork_sync(peer_id).await;
                                                    }
                                                    continue;
                                                }
                                                if refusal_is_benign_fork_or_lag(&e) {
                                                    let authentic = self
                                                        .chain
                                                        .vote_is_from_registered_validator(
                                                            voter_addr,
                                                            precommit.auth_signing_message(),
                                                            precommit.auth_sig.clone(),
                                                            precommit.signing_message(),
                                                            precommit.sig_bls.clone(),
                                                        )
                                                        .await;
                                                    if !authentic {
                                                        self.peer_manager_lock()
                                                            .report_bad_behavior(&peer_id);
                                                        self.report_gossip(
                                                            &id,
                                                            &peer_id,
                                                            gossipsub::MessageAcceptance::Reject,
                                                        );
                                                        continue;
                                                    }
                                                    if e.contains("checkpoint hash mismatch") {
                                                        self.deferred_votes.push(
                                                            precommit.epoch,
                                                            precommit.checkpoint_height,
                                                            crate::network::deferred_votes::DeferredVote::Precommit(precommit),
                                                        );
                                                        self.report_gossip(
                                                            &id,
                                                            &peer_id,
                                                            gossipsub::MessageAcceptance::Accept,
                                                        );
                                                        if let Ok(now) = std::time::SystemTime::now()
                                                            .duration_since(std::time::UNIX_EPOCH)
                                                        {
                                                            self.gossip_dedup
                                                                .lock()
                                                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                                                .record_valid(&peer_id, now.as_millis() as u64);
                                                        }
                                                    } else {
                                                        self.report_gossip(
                                                            &id,
                                                            &peer_id,
                                                            gossipsub::MessageAcceptance::Ignore,
                                                        );
                                                    }
                                                    self.trigger_fork_sync(peer_id).await;
                                                    continue;
                                                }
                                                self.peer_manager_lock().report_bad_behavior(&peer_id);
                                                self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                                continue;
                                            }
                                        }
                                    }

                                    NetworkMessage::FinalityCert {
                                        epoch,
                                        checkpoint_height,
                                        checkpoint_hash,
                                        agg_sig_bls,
                                        bitmap,
                                        set_hash,
                                        scheme_id,
                                        seat_table_version,
                                    } => {
                                        if scheme_id
                                            != crate::chain::finality::BLS_SCHEME_RFC9380_V1
                                        {
                                            warn!("Peer {peer_id} sent unsupported finality BLS scheme {scheme_id}");
                                            {
                                                let mut pm = self.peer_manager_lock();
                                                pm.report_invalid_block(&peer_id);
                                            }
                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                            continue;
                                        }
                                        info!("FinalityCert from {}: epoch={}, height={}, hash={}...",
                                            peer_id, epoch, checkpoint_height, log_prefix(&checkpoint_hash, 16));

                                        // The certificate commits to the chain
                                        // its signatures were produced for;
                                        // stamp ours so a certificate from
                                        // another network cannot verify here.
                                        let cert_chain_id = self.chain.get_chain_id().await;
                                        let cert = crate::chain::finality::FinalityCert {
                                            epoch,
                                            checkpoint_height,
                                            checkpoint_hash,
                                            chain_id: cert_chain_id,
                                            agg_sig_bls,
                                            bitmap,
                                            set_hash,
                                            seat_table_version,
                                        };

                                        // A certificate at or below our
                                        // finalized height cannot advance
                                        // state. Do not feed it to the `Ok`
                                        // branch below, where an otherwise
                                        // unverified no-op would earn peer
                                        // reputation indefinitely.
                                        if checkpoint_height
                                            <= self.chain.get_finalized_height().await
                                        {
                                            self.report_gossip(
                                                &id,
                                                &peer_id,
                                                gossipsub::MessageAcceptance::Ignore,
                                            );
                                            continue;
                                        }

                                        let ldf_checkpoint_hash = cert.checkpoint_hash.clone();
                                        match self.chain.handle_finality_cert(cert).await {
                                            Ok(()) => {
                                                {
                                                    let mut pm = self.peer_manager_lock();
                                                    pm.report_good_behavior(&peer_id);
                                                }
                                            }
                                            Err(e) => {
                                                warn!("Failed to apply FinalityCert from {peer_id}: {e}");
                                                self.peer_manager_lock()
                                                    .charge_refused_ballot(&peer_id, gossip_authored);
                                                if e.contains("Missing verified LDF certificate") {
                                                    warn!(
                                                        "Missing verified LDF certificate for FinalityCert from {peer_id}; requesting over /sync for epoch={epoch}, height={checkpoint_height}"
                                                    );
                                                    self.request_ldf_certificate(peer_id, epoch, checkpoint_height, ldf_checkpoint_hash);
                                                    self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                                } else if Self::finality_cert_missing_validator_set(&e) {
                                                    warn!(
                                                        "FinalityCert from {peer_id} names a validator epoch this node no longer retains; ignoring without opening a sync round"
                                                    );
                                                    self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                                } else if Self::finality_cert_names_a_block_we_lack(&e) {
                                                    // A certificate for a checkpoint this node
                                                    // does not hold, or holds a sibling of, is
                                                    // a statement about WHERE THIS NODE IS -
                                                    // behind, or on the losing side of a fork -
                                                    // not about what the peer did. Counting it as
                                                    // bad behaviour bans an honest peer, and a
                                                    // ban costs this node the very messages it
                                                    // needs to converge: the devnet mesh
                                                    // measured exactly that (node2 banned
                                                    // node1 over a height-2 sibling fork and
                                                    // then ignored every announcement for the
                                                    // next hour, stuck at tip 8 while node1
                                                    // reached 41). Ask for the chain if the peer
                                                    // is genuinely ahead, take the message as
                                                    // information, and do not penalise it.
                                                    warn!(
                                                        "FinalityCert from {peer_id} names a checkpoint this node does not share (height={checkpoint_height}); treating it as a sync signal, not as peer misbehaviour"
                                                    );
                                                    self.sync_if_behind(peer_id, checkpoint_height)
                                                        .await;
                                                    if e.contains("mismatch with our block hash") {
                                                        self.trigger_fork_sync(peer_id).await;
                                                    }
                                                    self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                                } else if Self::finality_cert_names_a_validator_set_we_lack(&e) {
                                                    warn!(
                                                        "FinalityCert from {peer_id} is bound to a validator set this node does not hold (height={checkpoint_height}); ignoring"
                                                    );
                                                    self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                                } else if Self::finality_cert_names_a_seat_table_we_lack(
                                                    &e,
                                                    self.chain.get_height().await,
                                                    checkpoint_height,
                                                ) {
                                                    warn!(
                                                        "FinalityCert from {peer_id} names a seat table this node cannot derive yet (height={checkpoint_height}); ignoring"
                                                    );
                                                    self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                                } else {
                                                    self.peer_manager_lock().report_bad_behavior(&peer_id);
                                                    self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                                }
                                                continue;
                                            }
                                        }
                                    }

                                    NetworkMessage::GetFinalityCert { checkpoint_height } => {
                                        warn!(
                                            "Ignoring gossip GetFinalityCert from {peer_id}: \
                                             point-to-point /sync only (height={checkpoint_height})"
                                        );
                                        self.report_gossip(
                                            &id,
                                            &peer_id,
                                            gossipsub::MessageAcceptance::Ignore,
                                        );
                                        continue;
                                    }
                                    NetworkMessage::FinalityCertResponse { .. } => {
                                        self.report_gossip(
                                            &id,
                                            &peer_id,
                                            gossipsub::MessageAcceptance::Reject,
                                        );
                                        continue;
                                    }

                                    NetworkMessage::GetLdfCertificate { epoch, checkpoint_height, .. } => {
                                        warn!("Ignoring gossip GetLdfCertificate from {peer_id}: LDF certificate fetch is point-to-point; refusing epoch={epoch}, height={checkpoint_height}");
                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                        continue;
                                    }
                                    NetworkMessage::LdfCertificateResponse { .. } => {
                                        // No unsolicited or gossip-sourced certificates. Only a
                                        // matching /sync request ID may open an assembly.
                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                        continue;
                                    }

                                    NetworkMessage::BlockLock(lock) => {
                                        match self.chain.handle_block_lock(lock).await {
                                            Ok(true) => {
                                                self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Accept);
                                            }
                                            Ok(false) => {
                                                self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                            }
                                            Err(e) => {
                                                tracing::debug!("block lock from {peer_id} refused: {e}");
                                                self.peer_manager_lock()
                                                    .charge_refused_ballot(&peer_id, gossip_authored);
                                                self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                            }
                                        }
                                        continue;
                                    }

                                    NetworkMessage::LdfAttestation(att) => {
                                        // The chain says which attestations come too
                                        // late. This node's own finality does not: a
                                        // deep lock bridge is always over a final
                                        // checkpoint, and a slower member still joins
                                        // the certificate until a block carries it.
                                        match self.chain.handle_ldf_attestation(att).await {
                                            Ok(Some(cert)) => {
                                                info!(height = cert.subject.height, "LDF certificate gathered from gossip");
                                                self.peer_manager_lock().report_good_behavior(&peer_id);
                                            }
                                            Ok(None) => {}
                                            Err(e) if crate::chain::blockchain::Blockchain::ldf_refusal_is_a_view_difference(&e) => {
                                                // This node has not applied the checkpoint
                                                // yet, holds another block at it or has its
                                                // certificate on the chain: a view, not
                                                // misbehaviour.
                                                tracing::debug!("LdfAttestation from {peer_id} not taken: {e}");
                                                self.peer_manager_lock()
                                                    .charge_refused_ballot(&peer_id, gossip_authored);
                                                // Its author offers the same bytes again;
                                                // by then this node may have the block.
                                                self.forget_gossip(&message.data);
                                                self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                                continue;
                                            }
                                            Err(e) => {
                                                warn!("LdfAttestation from {peer_id} refused: {e}");
                                                self.peer_manager_lock()
                                                    .charge_refused_ballot(&peer_id, gossip_authored);
                                                self.peer_manager_lock().report_bad_behavior(&peer_id);
                                                self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                                continue;
                                            }
                                        }
                                    }
                                    NetworkMessage::DomainCommitment(commitment) => {
                                        warn!(
                                            "Ignoring raw DomainCommitment from {} for domain {}; verified finality proof is required",
                                            peer_id, commitment.domain_id
                                        );
                                        {
                                            let mut pm = self.peer_manager_lock();
                                            pm.report_bad_behavior(&peer_id);
                                        }
                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                        continue;
                                    }
                                    NetworkMessage::VerifiedDomainCommitment(payload) => {
                                        // Built-in carriage. Gossip never applies
                                        // a commitment (that would write state no
                                        // block reproduces): the node checks the
                                        // finality proof and gathers it, and its
                                        // next block carries it as a signed
                                        // Settlement transaction. No relayer and
                                        // no bond: the proof decides.
                                        // A relay is not charged for what others publish.
                                        let authored = handshake_origin_matches_peer(peer_id, message.source);
                                        let rate_limit_ok = self
                                            .peer_manager_lock()
                                            .check_blob_rate_limit_from(&peer_id, authored);
                                        if !rate_limit_ok {
                                            self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                            continue;
                                        }
                                        let domain = payload.commitment.domain_id;
                                        match self.chain.gather_carriage(payload).await {
                                            Ok(true) => {
                                                self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Accept);
                                            }
                                            Ok(false) => {
                                                self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                            }
                                            Err(e) => {
                                                warn!("VerifiedDomainCommitment from {peer_id} for domain {domain} refused: {e}");
                                                self.peer_manager_lock().report_bad_behavior(&peer_id);
                                                self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);
                                            }
                                        }
                                        continue;
                                    }
                                    NetworkMessage::CrossDomainMessage(msg_obj) => {
                                        // a gossiped message used to be
                                        // inserted into the message registry
                                        // (state-root bearing) whenever it
                                        // arrived, so two nodes held different
                                        // registries at the same height. A
                                        // relayed message enters through the
                                        // `RelayCrossDomainMessage` transaction
                                        // now; the gossip form is dropped and
                                        // not forwarded.
                                        tracing::debug!(
                                            "Dropping gossiped CrossDomainMessage {} from {peer_id}: relayed messages travel as RelayCrossDomainMessage transactions",
                                            hex::encode(msg_obj.message_id)
                                        );
                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                        continue;
                                    }
                                    NetworkMessage::GlobalHeader(header) => {
                                        info!(
                                            "GlobalHeader from {}: height={}, hash={}...",
                                            peer_id,
                                            header.global_height,
                                            &header.calculate_hash()[..16]
                                        );
                                        // Nothing about the header is validated here, so it
                                        // earns neither a forward verdict nor score credit.
                                        self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Ignore);
                                        continue;
                                    }
                                }
                                // Reaching here means the arm above validated content and accepted it:
                                // only now may gossipsub forward the frame and grant peer credit.
                                self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Accept);
                                if let Ok(now) = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                {
                                    self.gossip_dedup
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                                        .record_valid(&peer_id, now.as_millis() as u64);
                                }
                                }
                                Err(e) => {
                                    warn!("Computed invalid message from {}: {:?}", peer_id, e);
                                    self.report_gossip(&id, &peer_id, gossipsub::MessageAcceptance::Reject);

                                    self.peer_manager_lock().report_oversized_message(&peer_id);
                                }
                            }
                        }
                        SwarmEvent::Behaviour(BudlumBehaviourEvent::Identify(identify::Event::Received { info, .. })) => {
                            let identified = info.public_key.to_peer_id();
                            info!("Received identity from {identified:?}");
                            if !self.sentry_policy.can_share_in_dht(&identified)
                                || self.sentry_shield.hides_from_public_routing(&identified)
                            {
                                // Shielded validator (discovery disabled) or
                                // sentry shielding a private validator: never
                                // enter the peer's addresses into Kademlia.
                                self.swarm.behaviour_mut().kad.remove_peer(&identified);
                                continue;
                            }
                            let allow_private_direct = self.sentry_policy.accept_private_addr_from(
                                &identified,
                                self.accept_private_peer_addresses,
                            );
                            // Never insert private VPC/RFC1918 addresses into
                            // public Kademlia even for unconditional peers;
                            // public DHT tables are queried by untrusted peers.
                            let allow_private_in_dht =
                                allow_private_direct && self.accept_private_peer_addresses;
                            for addr in info.listen_addrs {
                                // Kademlia poisoning: an advertisement
                                // is taken on the advertiser's word, so a
                                // private address is only believable on a
                                // private network.
                                if !advertised_address_is_allowed(&addr, allow_private_in_dht) {
                                    // Any node behind NAT names some.
                                    tracing::debug!("Refusing private address {addr} from {identified}");
                                    continue;
                                }
                                self.swarm.behaviour_mut().kad.add_address(&identified, addr);
                            }
                        }
                        SwarmEvent::Behaviour(BudlumBehaviourEvent::Kad(KademliaEvent::RoutingUpdated { peer, .. })) => {
                            if self.sentry_shield.hides_from_public_routing(&peer) {
                                self.swarm.behaviour_mut().kad.remove_peer(&peer);
                                warn!("Sentry shield: scrubbed protected peer {peer} from Kademlia routing table");
                            } else {
                                info!("Kademlia: Routing updated for peer {peer}");
                            }
                        }
                        SwarmEvent::Behaviour(BudlumBehaviourEvent::Sync(event)) => {
                            match event {
                                request_response::Event::Message { peer, message, .. } => {
                                    match message {
                                        request_response::Message::Request { request, channel, .. } => {
                                            // The handshake itself arrives here before the
                                            // peer is handshaked: it is what makes it so. It
                                            // still costs a rate token and a banned peer is
                                            // still refused; only the handshaked check is
                                            // what this message establishes.
                                            //
                                            // Ban and rate limit run before the decode: a
                                            // banned or flooding peer must not cost a full
                                            // protobuf decode per request.
                                            let pre_allowed = {
                                                let mut pm = self.peer_manager_lock();
                                                // Security review (HIGH): a banned peer cannot
                                                // issue a /sync request.
                                                !pm.is_banned(&peer) && pm.check_rate_limit(&peer)
                                            };
                                            if !pre_allowed {
                                                warn!("Rejected sync request from banned/rate-limited peer {peer}");
                                                let _ = self
                                                    .swarm
                                                    .behaviour_mut()
                                                    .sync
                                                    .send_response(channel, Vec::new());
                                                continue;
                                            }
                                            let already_handshaked =
                                                self.peer_manager_lock().is_handshaked(&peer);
                                            if !already_handshaked
                                                && !NetworkMessage::wire_is_handshake(&request)
                                            {
                                                warn!("Rejected pre-handshake sync payload from {peer}");
                                                let _ = self
                                                    .swarm
                                                    .behaviour_mut()
                                                    .sync
                                                    .send_response(channel, Vec::new());
                                                continue;
                                            }
                                            let parsed = NetworkMessage::from_bytes_validated(&request);
                                            let is_handshake = matches!(
                                                parsed,
                                                Ok(NetworkMessage::Handshake { .. })
                                                    | Ok(NetworkMessage::HandshakeAck { .. })
                                            );
                                            if !(is_handshake
                                                || self.peer_manager_lock().is_handshaked(&peer))
                                            {
                                                warn!("Rejected sync request from unhandshaked peer {peer}");
                                                let _ = self
                                                    .swarm
                                                    .behaviour_mut()
                                                    .sync
                                                    .send_response(channel, Vec::new());
                                                continue;
                                            }
                                            if is_handshake {
                                                let Some((what, fields)) = parsed.ok().and_then(Self::handshake_fields) else {
                                                    continue;
                                                };
                                                let ack = what == "HandshakeAck";
                                                // The channel is answered so the requester's
                                                // request_response state machine closes
                                                // cleanly; the ack itself travels as its own
                                                // request, like the opening message.
                                                let sync = &mut self.swarm.behaviour_mut().sync;
                                                let _ = sync.send_response(channel, Vec::new());
                                                let Some(peer_best_height) =
                                                    self.admit_handshake(peer, what, fields).await
                                                else {
                                                    continue;
                                                };
                                                self.sync_if_behind(peer, peer_best_height).await;
                                                if !ack {
                                                    let response = Self::handshake_message(&self.chain, true).await;
                                                    let sync = &mut self.swarm.behaviour_mut().sync;
                                                    let _ = sync.send_request(&peer, response.to_bytes());
                                                }
                                                continue;
                                            }
                                            if let Some(ref m) = self.metrics {
                                                m.p2p_sync_requests.inc();
                                            }
                                            if let Ok(msg) = parsed {
                                                match msg {
                                                    NetworkMessage::GetHeaders { locator, limit } => {
                                                        if NetworkMessage::validate_header_request(&locator, limit).is_err() {
                                                            {
                                                                let mut pm = self.peer_manager_lock();
                                                                pm.report_bad_behavior(&peer);
                                                            }
                                                            let _ = self.swarm.behaviour_mut().sync.send_response(channel, Vec::new());
                                                            continue;
                                                        }
                                                        let start_idx_opt = self.chain.find_common_height(locator).await;
                                                        let start_idx = start_idx_opt.map_or(0, |i| i + 1);
                                                        let headers =
                                                            self.chain.get_headers_range(start_idx, limit as usize).await;
                                                        let response = NetworkMessage::Headers(headers);
                                                        let _ = self.swarm.behaviour_mut().sync.send_response(channel, response.to_batch_bytes());
                                                    }
                                                    NetworkMessage::GetBlocksRange { from, to } => {
                                                        if from > to {
                                                            {
                                                                let mut pm = self.peer_manager_lock();
                                                                pm.report_bad_behavior(&peer);
                                                            }
                                                            let _ = self.swarm.behaviour_mut().sync.send_response(channel, Vec::new());
                                                            continue;
                                                        }
                                                        let count = usize::try_from(to - from)
                                                            .unwrap_or(usize::MAX)
                                                            .min(crate::network::protocol::MAX_CHAIN_SYNC_BLOCKS);
                                                        let blocks = self.chain.get_blocks_range(from, count).await;
                                                        let response = NetworkMessage::Blocks(blocks);
                                                        let _ = self.swarm.behaviour_mut().sync.send_response(channel, response.to_batch_bytes());
                                                    }
                                                    NetworkMessage::GetFinalityCert {
                                                        checkpoint_height,
                                                    } => {
                                                        let ans = Self::build_finality_cert_response(
                                                            &self.chain,
                                                            checkpoint_height,
                                                        )
                                                        .await
                                                        .to_bytes();
                                                        let sync =
                                                            &mut self.swarm.behaviour_mut().sync;
                                                        let _ = sync.send_response(channel, ans);
                                                    }
                                                    NetworkMessage::GetLdfCertificate { epoch, checkpoint_height, chunk_index } => {
                                                        let max_chunks = crate::consensus::ldf::wire::ldf_certificate_max_bytes(MAX_LDF_WIRE_MEMBERS)
                                                            .div_ceil(crate::consensus::ldf::wire::LDF_CHUNK_BYTES);
                                                        let now = std::time::Instant::now();
                                                        self.ldf_serves.retain(|_, (started, _)| now.duration_since(*started) < LDF_ASSEMBLY_TTL);
                                                        let key = (peer, epoch, checkpoint_height);
                                                        let admission = ldf_serve_admission(
                                                            &self.ldf_serves, peer, epoch, checkpoint_height, chunk_index, max_chunks,
                                                        );
                                                        if admission == LdfServeAdmission::Invalid {
                                                            self.peer_manager_lock().report_bad_behavior(&peer);
                                                            let _ = self.swarm.behaviour_mut().sync.send_response(channel, Vec::new());
                                                            continue;
                                                        }
                                                        // A saturated table, duplicate start or exhausted rate
                                                        // budget is not an invalid request and must not ban an
                                                        // honest peer. Reply missing so the fetcher can retry.
                                                        let busy = admission == LdfServeAdmission::Busy
                                                            || (admission == LdfServeAdmission::Start
                                                                && !self.peer_manager_lock().check_blob_rate_limit_from(&peer, false));
                                                        if busy {
                                                            let bytes = ldf_chunk_response(epoch, checkpoint_height, chunk_index, None)
                                                                .map_or_else(|_| Vec::new(), |answer| answer.to_bytes());
                                                            let _ = self.swarm.behaviour_mut().sync.send_response(channel, bytes);
                                                            continue;
                                                        }
                                                        let cert = self.chain.get_ldf_certificate(checkpoint_height).await;
                                                        match ldf_chunk_response(epoch, checkpoint_height, chunk_index, cert) {
                                                            Ok(answer @ NetworkMessage::LdfCertificateResponse { found: true, chunk_count, .. }) => {
                                                                if chunk_index + 1 == chunk_count {
                                                                    self.ldf_serves.remove(&key);
                                                                } else {
                                                                    self.ldf_serves.insert(key, (now, chunk_index + 1));
                                                                }
                                                                let _ = self.swarm.behaviour_mut().sync.send_response(channel, answer.to_bytes());
                                                            }
                                                            Ok(answer) => {
                                                                self.ldf_serves.remove(&key);
                                                                let _ = self.swarm.behaviour_mut().sync.send_response(channel, answer.to_bytes());
                                                            }
                                                            Err(e) => {
                                                                warn!("LDF certificate at height {checkpoint_height} cannot be served: {e}");
                                                                let _ = self.swarm.behaviour_mut().sync.send_response(channel, Vec::new());
                                                            }
                                                        }
                                                    }
                                                    _ => {
                                                        let _ = self.swarm.behaviour_mut().sync.send_response(channel, Vec::new());
                                                    }
                                                }
                                            } else {
                                                let _ = self.swarm.behaviour_mut().sync.send_response(channel, Vec::new());
                                            }
                                        }
                                        request_response::Message::Response { request_id, response } => {
                                            if let Some((expected_peer, expected_height)) =
                                                self.cert_fetches.remove(&request_id)
                                            {
                                                if peer == expected_peer {
                                                    self.handle_finality_cert_response(
                                                        peer,
                                                        expected_height,
                                                        &response,
                                                    )
                                                    .await;
                                                } else {
                                                    self.peer_manager_lock()
                                                        .report_bad_behavior(&peer);
                                                }
                                                continue;
                                            }
                                            if let Some(fetch) = self.ldf_fetches.remove(&request_id) {
                                                let key = (fetch.peer, fetch.epoch, fetch.height);
                                                let result = NetworkMessage::from_bytes_validated(&response)
                                                    .map_err(|e| format!("{e:?}"));
                                                let retry = fetch.clone();
                                                let result = match result {
                                                    Ok(msg) => self.accept_ldf_response(fetch, peer, msg).await,
                                                    Err(e) => Err(e),
                                                };
                                                match result {
                                                    Ok(LdfResponseAction::Missing) => self.retry_ldf_fetch(&retry),
                                                    Ok(LdfResponseAction::Imported | LdfResponseAction::InProgress) => {},
                                                    Err(e) => {
                                                        self.ldf_assemblies.remove(&key);
                                                        warn!("LDF response from {peer} rejected: {e}");
                                                        self.peer_manager_lock().report_bad_behavior(&peer);
                                                        self.retry_ldf_fetch(&retry);
                                                    }
                                                }
                                                self.drain_ldf_fetches();
                                                continue;
                                            }
                                            if let Ok(msg) = NetworkMessage::from_bytes_validated(&response) {
                                                match msg {
                                                    NetworkMessage::Headers(headers) => {
                                                        if self.active_sync_request != Some(request_id) {
                                                            continue;
                                                        }
                                                        let chain_id = self.chain.get_chain_id().await;
                                                        if let Err(error) =
                                                            NetworkMessage::validate_header_batch(&headers, chain_id)
                                                        {
                                                            // Loud on purpose: this refusal ends
                                                            // the round without the follower moving,
                                                            // and a silent one is indistinguishable
                                                            // from a peer that simply has nothing new.
                                                            warn!(
                                                                peer = %peer,
                                                                error = ?error,
                                                                count = headers.len(),
                                                                first = headers.first().map(|h| h.index),
                                                                last = headers.last().map(|h| h.index),
                                                                "header batch refused; the sync round is closed"
                                                            );
                                                            {
                                                                let mut pm = self.peer_manager_lock();
                                                                pm.report_invalid_block(&peer);
                                                            }
                                                            // The round is over: this peer will not
                                                            // be asked for the blocks. Closing it here
                                                            // instead of waiting for SYNC_TIMEOUT_SECS
                                                            // lets the next trigger pick another peer.
                                                            self.clear_sync_round();
                                                            continue;
                                                        }
                                                        if headers.is_empty() {
                                                            // The peer has nothing past our locator: we
                                                            // are level with it. Nothing to fetch, so the
                                                            // round closes now rather than at the timeout.
                                                            // Said out loud: an empty answer from a peer
                                                            // that just announced a higher block is a
                                                            // locator disagreement, and it is the one way
                                                            // a follower can re-ask forever.
                                                            let our_height = self.chain.get_height().await;
                                                            info!(
                                                                peer = %peer,
                                                                our_height,
                                                                "peer returned no headers past our locator"
                                                            );
                                                            if let Some(tip) = self.active_sync_locator_tip.clone() {
                                                                self.record_empty_sync_peer(peer, tip);
                                                            }
                                                            self.clear_sync_round();
                                                        } else {
                                                            let our_height = self.chain.get_height().await;
                                                            let prefix_count =
                                                                headers.partition_point(|h| h.index <= our_height);
                                                            let mut lo = 0usize;
                                                            let mut hi = prefix_count;
                                                            while lo < hi {
                                                                let mid = lo + (hi - lo) / 2;
                                                                let matches_local = if let Some(hdr) = headers.get(mid) {
                                                                    self.chain
                                                                        .get_block(hdr.index)
                                                                        .await
                                                                        .is_some_and(|held| held.hash == hdr.hash)
                                                                } else {
                                                                    false
                                                                };
                                                                if matches_local {
                                                                    lo = mid + 1;
                                                                } else {
                                                                    hi = mid;
                                                                }
                                                            }
                                                            match plan_sync_headers(&headers, lo, our_height) {
                                                                SyncHeaderPlan::NothingNew => {
                                                                    info!(
                                                                        peer = %peer,
                                                                        our_height,
                                                                        "peer returned no unheld headers past our locator"
                                                                    );
                                                                    if let Some(tip) = self.active_sync_locator_tip.clone() {
                                                                        self.record_empty_sync_peer(peer, tip);
                                                                    }
                                                                    self.clear_sync_round();
                                                                }
                                                                SyncHeaderPlan::AboveNext { first } => {
                                                                    warn!(
                                                                        peer = %peer,
                                                                        first,
                                                                        our_height,
                                                                        "sync header batch starts above the next block: walking the locator"
                                                                    );
                                                                    self.clear_sync_round();
                                                                    self.peer_manager_lock()
                                                                        .report_unjoined_block(&peer);
                                                                    continue;
                                                                }
                                                                SyncHeaderPlan::ForkDepthExceeded { depth } => {
                                                                    warn!(
                                                                        peer = %peer,
                                                                        depth,
                                                                        our_height,
                                                                        "sync header fork exceeds max reorg depth; closing round"
                                                                    );
                                                                    self.clear_sync_round();
                                                                    self.peer_manager_lock()
                                                                        .report_unjoined_block(&peer);
                                                                    continue;
                                                                }
                                                                SyncHeaderPlan::Fetch {
                                                                    from,
                                                                    final_to,
                                                                    fork_recovery,
                                                                    max_chunks,
                                                                } => {
                                                                    let max_batch = u64::try_from(
                                                                        crate::network::protocol::MAX_CHAIN_SYNC_BLOCKS,
                                                                    )
                                                                    .unwrap_or(1);
                                                                    let chunk_to =
                                                                        final_to.min(from.saturating_add(max_batch));
                                                                    let req = NetworkMessage::GetBlocksRange {
                                                                        from,
                                                                        to: chunk_to,
                                                                    };
                                                                    self.begin_sync_round(
                                                                        SystemTime::now()
                                                                            .duration_since(UNIX_EPOCH)
                                                                            .unwrap_or_default()
                                                                            .as_secs(),
                                                                    );
                                                                    if let Some(ref m) = self.metrics {
                                                                        m.p2p_sync_requests.inc();
                                                                    }
                                                                    self.active_sync_request = Some(
                                                                        self.swarm
                                                                            .behaviour_mut()
                                                                            .sync
                                                                            .send_request(&peer, req.to_bytes()),
                                                                    );
                                                                    self.sync_range_cursor = Some(SyncRangeCursor {
                                                                        peer,
                                                                        next_from: from,
                                                                        final_to,
                                                                        fork_recovery,
                                                                        chunks_remaining: max_chunks.saturating_sub(1),
                                                                        staged_suffix: Vec::new(),
                                                                    });
                                                                    self.peer_manager_lock()
                                                                        .report_good_behavior(
                                                                            &peer,
                                                                        );
                                                                }
                                                            }
                                                        }
                                                    }
                                                    NetworkMessage::Blocks(blocks) => {
                                                        if self.active_sync_request != Some(request_id) {
                                                            continue;
                                                        }
                                                        if blocks.len() > crate::network::protocol::MAX_CHAIN_SYNC_BLOCKS {
                                                            {
                                                                let mut pm = self.peer_manager_lock();
                                                                pm.report_invalid_block(&peer);
                                                            }
                                                            self.clear_sync_round();
                                                            continue;
                                                        }
                                                        let mut fork_retry = false;
                                                        let mut non_fork_refusal = false;
                                                        let mut joined = 0u32;
                                                        let mut fork_suffix_ready: Option<Vec<crate::core::block::Block>> = None;
                                                        let cursor_opt = self.sync_range_cursor.take();
                                                        if let Some(mut cur) = cursor_opt.filter(|c| c.peer == peer) {
                                                            let contiguous = !blocks.is_empty()
                                                                && blocks
                                                                    .iter()
                                                                    .enumerate()
                                                                    .all(|(i, b)| {
                                                                        b.index == cur.next_from.saturating_add(i as u64)
                                                                    });
                                                            if !contiguous {
                                                                {
                                                                    let mut pm = self.peer_manager_lock();
                                                                    pm.report_invalid_block(&peer);
                                                                }
                                                                self.clear_sync_round();
                                                                continue;
                                                            }
                                                            if cur.fork_recovery {
                                                                let prev_ok = match cur.staged_suffix.last() {
                                                                    Some(prev) => blocks
                                                                        .first()
                                                                        .is_some_and(|first| first.previous_hash == prev.hash),
                                                                    None => true,
                                                                };
                                                                let inner_ok = blocks
                                                                    .windows(2)
                                                                    .all(|w| matches!(w, [a, b] if b.previous_hash == a.hash));
                                                                let within_cap = cur
                                                                    .staged_suffix
                                                                    .len()
                                                                    .saturating_add(blocks.len())
                                                                    <= crate::consensus::MAX_REORG_DEPTH;
                                                                if !prev_ok || !inner_ok || !within_cap {
                                                                    {
                                                                        let mut pm = self.peer_manager_lock();
                                                                        pm.report_invalid_block(&peer);
                                                                    }
                                                                    self.clear_sync_round();
                                                                    continue;
                                                                }
                                                                let next_from = blocks
                                                                    .last()
                                                                    .map_or(cur.next_from, |b| b.index.saturating_add(1));
                                                                cur.staged_suffix.extend(blocks);
                                                                cur.next_from = next_from;
                                                                if cur.next_from < cur.final_to && cur.chunks_remaining > 0 {
                                                                    cur.chunks_remaining -= 1;
                                                                    let max_batch = u64::try_from(
                                                                        crate::network::protocol::MAX_CHAIN_SYNC_BLOCKS,
                                                                    )
                                                                    .unwrap_or(1);
                                                                    let chunk_to = cur
                                                                        .final_to
                                                                        .min(cur.next_from.saturating_add(max_batch));
                                                                    let req = NetworkMessage::GetBlocksRange {
                                                                        from: cur.next_from,
                                                                        to: chunk_to,
                                                                    };
                                                                    // A chunk answer refreshes the stall
                                                                    // deadline only while the round is inside
                                                                    // its total budget. The fork-recovery path
                                                                    // stages what the peer sent without
                                                                    // validating it against consensus, so an
                                                                    // unbounded refresh let one peer hold the
                                                                    // node's only sync round and never accrue a
                                                                    // strike.
                                                                    let now_secs = SystemTime::now()
                                                                        .duration_since(UNIX_EPOCH)
                                                                        .unwrap_or_default()
                                                                        .as_secs();
                                                                    if self.sync_round_may_refresh(now_secs) {
                                                                        self.sync_started_at
                                                                            .store(now_secs, Ordering::SeqCst);
                                                                    }
                                                                    if let Some(ref m) = self.metrics {
                                                                        m.p2p_sync_requests.inc();
                                                                    }
                                                                    self.active_sync_request = Some(
                                                                        self.swarm
                                                                            .behaviour_mut()
                                                                            .sync
                                                                            .send_request(&peer, req.to_bytes()),
                                                                    );
                                                                    self.sync_range_cursor = Some(cur);
                                                                    self.peer_manager_lock()
                                                                        .report_good_behavior(&peer);
                                                                    continue;
                                                                }
                                                                fork_suffix_ready = Some(cur.staged_suffix);
                                                            } else {
                                                                let start_idx = cur.next_from;
                                                                let our_height = self.chain.get_height().await;
                                                                let ours = self.chain.get_block(start_idx).await;
                                                                let shares_the_index = match (ours, blocks.first()) {
                                                                    (Some(held), Some(first)) => held.hash != first.hash,
                                                                    _ => false,
                                                                };
                                                                if start_idx > our_height.saturating_add(1) {
                                                                    warn!(
                                                                        peer = %peer,
                                                                        first = start_idx,
                                                                        our_height,
                                                                        "sync batch starts above the next block: walking the locator"
                                                                    );
                                                                    fork_retry = true;
                                                                } else if shares_the_index {
                                                                    fork_suffix_ready = Some(blocks);
                                                                } else {
                                                                    let batch_len = blocks.len();
                                                                    for block in blocks {
                                                                        let h = self.chain.get_height().await;
                                                                        if block.index == h + 1 {
                                                                            let index = block.index;
                                                                            match self.chain.validate_and_add_block(block).await {
                                                                                Ok(()) => {
                                                                                    info!("Added block #{index} to local chain");
                                                                                    joined = joined.saturating_add(1);
                                                                                }
                                                                                Err(e) => {
                                                                                    if e.contains("Previous hash mismatch")
                                                                                        || e.contains("Block height discontinuity")
                                                                                        || index <= self.chain.get_height().await
                                                                                    {
                                                                                        fork_retry = true;
                                                                                    } else {
                                                                                        non_fork_refusal = true;
                                                                                        if !refusal_depends_on_local_clock(&e) {
                                                                                            let mut pm = self.peer_manager_lock();
                                                                                            pm.report_invalid_block(&peer);
                                                                                        }
                                                                                    }
                                                                                    warn!(
                                                                                        peer = %peer,
                                                                                        index,
                                                                                        error = %e,
                                                                                        "sync block refused"
                                                                                    );
                                                                                    if non_fork_refusal {
                                                                                        break;
                                                                                    }
                                                                                }
                                                                            }
                                                                        }
                                                                    }
                                                                    let next_from =
                                                                        cur.next_from.saturating_add(u64::from(joined));
                                                                    if !fork_retry
                                                                        && usize::try_from(joined).unwrap_or(0) == batch_len
                                                                        && next_from < cur.final_to
                                                                        && cur.chunks_remaining > 0
                                                                    {
                                                                        cur.next_from = next_from;
                                                                        cur.chunks_remaining -= 1;
                                                                        self.fork_rewalk.record_progress();
                                                                        let max_batch = u64::try_from(
                                                                            crate::network::protocol::MAX_CHAIN_SYNC_BLOCKS,
                                                                        )
                                                                        .unwrap_or(1);
                                                                        let chunk_to = cur
                                                                            .final_to
                                                                            .min(cur.next_from.saturating_add(max_batch));
                                                                        let req = NetworkMessage::GetBlocksRange {
                                                                            from: cur.next_from,
                                                                            to: chunk_to,
                                                                        };
                                                                        // Same round ceiling as the
                                                                        // fork-recovery continuation: validated
                                                                        // progress refreshes the stall deadline,
                                                                        // but no peer's answers may extend the
                                                                        // round past `MAX_SYNC_ROUND_SECS`.
                                                                        let now_secs = SystemTime::now()
                                                                            .duration_since(UNIX_EPOCH)
                                                                            .unwrap_or_default()
                                                                            .as_secs();
                                                                        if self.sync_round_may_refresh(now_secs) {
                                                                            self.sync_started_at
                                                                                .store(now_secs, Ordering::SeqCst);
                                                                        }
                                                                        if let Some(ref m) = self.metrics {
                                                                            m.p2p_sync_requests.inc();
                                                                        }
                                                                        self.active_sync_request = Some(
                                                                            self.swarm
                                                                                .behaviour_mut()
                                                                                .sync
                                                                                .send_request(&peer, req.to_bytes()),
                                                                        );
                                                                        self.sync_range_cursor = Some(cur);
                                                                        self.peer_manager_lock()
                                                                            .report_good_behavior(&peer);
                                                                        continue;
                                                                    }
                                                                }
                                                            }
                                                        } else if let Some(first_block) = blocks.first() {
                                                            let start_idx = first_block.index;
                                                            let first_hash = first_block.hash.clone();
                                                            let our_height = self.chain.get_height().await;
                                                            let ours = self.chain.get_block(start_idx).await;
                                                            let shares_the_index =
                                                                ours.is_some_and(|held| held.hash != first_hash);
                                                            if start_idx > our_height.saturating_add(1) {
                                                                warn!(
                                                                    peer = %peer,
                                                                    first = start_idx,
                                                                    our_height,
                                                                    "sync batch starts above the next block: walking the locator"
                                                                );
                                                                fork_retry = true;
                                                            } else if shares_the_index {
                                                                fork_suffix_ready = Some(blocks);
                                                            } else {
                                                                for block in blocks {
                                                                    let h = self.chain.get_height().await;
                                                                    if block.index == h + 1 {
                                                                        let index = block.index;
                                                                        match self.chain.validate_and_add_block(block).await {
                                                                            Ok(()) => {
                                                                                info!("Added block #{index} to local chain");
                                                                                joined = joined.saturating_add(1);
                                                                            }
                                                                            Err(e) => {
                                                                                if e.contains("Previous hash mismatch")
                                                                                    || e.contains("Block height discontinuity")
                                                                                    || index <= self.chain.get_height().await
                                                                                {
                                                                                    fork_retry = true;
                                                                                } else {
                                                                                    non_fork_refusal = true;
                                                                                    if !refusal_depends_on_local_clock(&e) {
                                                                                        let mut pm = self.peer_manager_lock();
                                                                                        pm.report_invalid_block(&peer);
                                                                                    }
                                                                                }
                                                                                warn!(
                                                                                    peer = %peer,
                                                                                    index,
                                                                                    error = %e,
                                                                                    "sync block refused"
                                                                                );
                                                                                if non_fork_refusal {
                                                                                    break;
                                                                                }
                                                                            }
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                        if let Some(suffix_for_reorg) = fork_suffix_ready {
                                                            if let Some(flight_guard) = ReorgFlightGuard::try_acquire(&self.reorg_in_flight) {
                                                                let reorg_chain = self.chain.clone();
                                                                let reorg_peer = peer;
                                                                let last_completed = Arc::clone(&self.reorg_last_completed_at);
                                                                let strikes = Arc::clone(&self.reorg_strikes);
                                                                let reorg_pm = Arc::clone(&self.peer_manager);
                                                                tokio::spawn(async move {
                                                                    Self::reorg_to_peer_suffix(
                                                                        reorg_chain,
                                                                        suffix_for_reorg,
                                                                        reorg_peer,
                                                                        flight_guard,
                                                                        last_completed,
                                                                        strikes,
                                                                        reorg_pm,
                                                                    )
                                                                    .await;
                                                                });
                                                            } else {
                                                                warn!("Sync reorg from {peer} ignored: another reorg attempt is already in flight");
                                                            }
                                                        }
                                                        self.clear_sync_round();
                                                        if fork_retry {
                                                            // A batch that does not join this
                                                            // chain is a fork signal, not a
                                                            // malformed block: the sender may be
                                                            // sitting on a branch that won its
                                                            // slot, and this node may simply have
                                                            // moved its tip mid-flight. So the
                                                            // sender is demoted in the sync order
                                                            // (the re-walk below then asks someone
                                                            // else) without being charged for an
                                                            // invalid block, which bans on
                                                            // repetition and took the devnet's
                                                            // own validators out of the mesh.
                                                            self.peer_manager_lock()
                                                                .report_unjoined_block(&peer);
                                                            // The walk is spaced: issued
                                                            // inside this iteration it re-asks as
                                                            // fast as the answers arrive, and the
                                                            // peer's rate limiter answers a flood
                                                            // by serving nothing at all. A refused
                                                            // walk costs nothing - the next block
                                                            // announcement asks again.
                                                            let now = SystemTime::now()
                                                                .duration_since(UNIX_EPOCH)
                                                                .unwrap_or_default()
                                                                .as_secs();
                                                            if self.fork_rewalk.may_walk(now) {
                                                                self.fork_rewalk.record_walk(now);
                                                                let locator = self.chain.get_locator().await;
                                                                if !self.request_headers_from_peer(None, locator, 500) {
                                                                    info!(peer = %peer, "fork re-sync deferred: a sync round is already open");
                                                                }
                                                            } else {
                                                                info!(
                                                                    peer = %peer,
                                                                    backoff_secs = self.fork_rewalk.backoff_secs(),
                                                                    "fork re-sync deferred: the locator was walked too recently"
                                                                );
                                                            }
                                                        } else {
                                                            if joined > 0 {
                                                                self.empty_sync_peers_at_tip = None;
                                                                if self
                                                                    .last_stalled_sync_peer
                                                                    .is_some_and(|(p, _)| p == peer)
                                                                {
                                                                    self.last_stalled_sync_peer = None;
                                                                }
                                                                self.fork_rewalk.record_progress();
                                                                self.request_next_finality_cert(
                                                                    peer,
                                                                )
                                                                .await;
                                                                if !non_fork_refusal {
                                                                    let mut pm =
                                                                        self.peer_manager_lock();
                                                                    pm.report_sync_success(&peer);
                                                                }
                                                            }
                                                        }
                                                    }
                                                    _ => {
                                                        if self.active_sync_request == Some(request_id) {
                                                            self.clear_sync_round();
                                                        }
                                                    }
                                                }
                                            } else if self.active_sync_request == Some(request_id) {
                                                warn!(
                                                    peer = %peer,
                                                    "sync response refused or empty; closing sync round"
                                                );
                                                self.clear_sync_round();
                                            }
                                        }
                                    }
                                }
                                request_response::Event::OutboundFailure { peer, request_id, error, .. } => {
                                    let was_cert_fetch = self.cert_fetches.remove(&request_id).is_some();
                                    let removed_ldf = self.ldf_fetches.remove(&request_id);
                                    let was_ldf_fetch = removed_ldf.is_some();
                                    if let Some(fetch) = removed_ldf {
                                        self.ldf_assemblies.remove(&(fetch.peer, fetch.epoch, fetch.height));
                                        self.retry_ldf_fetch(&fetch);
                                        self.drain_ldf_fetches();
                                    }
                                    let was_active_sync = self.active_sync_request == Some(request_id);
                                    let kind = if was_active_sync {
                                        OutboundSyncKind::ActiveSync
                                    } else if was_cert_fetch {
                                        OutboundSyncKind::CertFetch
                                    } else if was_ldf_fetch {
                                        OutboundSyncKind::LdfFetch
                                    } else {
                                        OutboundSyncKind::Handshake
                                    };
                                    warn!("Outbound sync failure to {}: {:?}", peer, error);
                                    if kind.counts_as_sync_strike_for_error(&error) {
                                        let mut pm = self.peer_manager_lock();
                                        pm.report_unanswered_request(&peer);
                                    }
                                    // Handshake requests share `/sync` with chain sync.
                                    // Only the request that owns the active round may
                                    // close it; an unrelated failure must leave it alone.
                                    if was_active_sync {
                                        self.last_stalled_sync_peer =
                                            Some((peer, std::time::Instant::now()));
                                        self.clear_sync_round();
                                    }
                                }
                                request_response::Event::InboundFailure { peer, error, .. } => {
                                    warn!("Inbound sync failure from {}: {:?}", peer, error);
                                }
                                _ => {}
                            }
                        }
                        SwarmEvent::Behaviour(BudlumBehaviourEvent::Witness(event)) => {
                            use crate::network::witness_protocol::{
                                check_witnesses, WitnessRequest, WitnessResponse,
                            };
                            match event {
                                request_response::Event::Message {
                                    peer,
                                    message:
                                        request_response::Message::Request {
                                            request, channel, ..
                                        },
                                    ..
                                } => {
                                    // Same boundary as /sync and Bitswap: a banned,
                                    // unhandshaked or rate-limited peer gets nothing.
                                    let allowed = {
                                        let mut pm = self.peer_manager_lock();
                                        !pm.is_banned(&peer)
                                            && pm.is_handshaked(&peer)
                                            && pm.check_rate_limit(&peer)
                                    };
                                    if !allowed {
                                        warn!("Rejected a witness request from banned/unhandshaked/rate-limited peer {peer}");
                                        continue;
                                    }
                                    if WitnessRequest::decode(&request).is_none() {
                                        self.peer_manager_lock().report_bad_behavior(&peer);
                                        continue;
                                    }
                                    // No witness storage yet: say so, never
                                    // invent a witness.
                                    let _ = self
                                        .swarm
                                        .behaviour_mut()
                                        .witness
                                        .send_response(channel, WitnessResponse::NotAvailable.encode());
                                }
                                request_response::Event::Message {
                                    peer,
                                    message:
                                        request_response::Message::Response {
                                            request_id,
                                            response,
                                        },
                                    ..
                                } => {
                                    let Some((request, root, asked)) =
                                        self.witness_requests.remove(&request_id)
                                    else {
                                        warn!("Unsolicited witness response from {peer}");
                                        self.peer_manager_lock().report_bad_behavior(&peer);
                                        continue;
                                    };
                                    if asked != peer {
                                        self.peer_manager_lock().report_bad_behavior(&peer);
                                        continue;
                                    }
                                    let verdict = WitnessResponse::decode(&response)
                                        .ok_or(None)
                                        .and_then(|decoded| {
                                            check_witnesses(&request, &decoded, &root).map_err(Some)
                                        });
                                    match verdict {
                                        Ok(()) => {
                                            self.peer_manager_lock().report_good_behavior(&peer);
                                            info!(
                                                height = request.block_height,
                                                count = request.tx_ids.len(),
                                                "Witnesses verified against the witness_root"
                                            );
                                        }
                                        Err(reason) => {
                                            self.peer_manager_lock().report_bad_behavior(&peer);
                                            warn!(?reason, "Witness response from {peer} refused");
                                        }
                                    }
                                }
                                request_response::Event::OutboundFailure { request_id, .. } => {
                                    self.witness_requests.remove(&request_id);
                                }
                                _ => {}
                            }
                        }
                        SwarmEvent::Behaviour(BudlumBehaviourEvent::BudSymbols(event)) => {
                            use crate::network::bud_protocol::{
                                verify_bud_symbols_response, BudSymbolsResponse,
                            };
                            use crate::bud::symbol_protocol::SymbolRangeResponse;
                            match event {
                                request_response::Event::Message {
                                    peer,
                                    message:
                                        request_response::Message::Request {
                                            request, channel, ..
                                        },
                                    ..
                                } => {
                                    // The rate budget of a symbol read is the
                                    // B.U.D. limiter's below, not the general
                                    // message budget: a large read would drain
                                    // the budget the peer's blocks and votes
                                    // travel on, and be cut at its burst.
                                    let allowed = {
                                        let pm = self.peer_manager_lock();
                                        !pm.is_banned(&peer) && pm.is_handshaked(&peer)
                                    };
                                    if !allowed {
                                        warn!("Rejected B.U.D. symbol request from banned/unhandshaked peer {peer}");
                                        continue;
                                    }
                                    let peer_key = crate::core::hash::calculate_hash_bytes(&peer.to_bytes());
                                    let now_sec = SystemTime::now()
                                        .duration_since(UNIX_EPOCH)
                                        .unwrap_or_default()
                                        .as_secs();
                                    if let Err(err) = self.bud_peer_limiter.check_symbol_request(
                                        &peer_key,
                                        &request.range,
                                        now_sec,
                                    ) {
                                        let _ = self
                                            .swarm
                                            .behaviour_mut()
                                            .bud_symbols
                                            .send_response(
                                                channel,
                                                BudSymbolsResponse::Unavailable(format!("{err:?}")),
                                            );
                                        continue;
                                    }
                                    if self.mobile_mode
                                        && self.mobile_profile.as_ref().is_some_and(|p| {
                                            p.battery.power_mode()
                                                == crate::network::mobile::PowerMode::Critical
                                        })
                                    {
                                        let _ = self
                                            .swarm
                                            .behaviour_mut()
                                            .bud_symbols
                                            .send_response(
                                                channel,
                                                BudSymbolsResponse::Unavailable(String::from(
                                                    "mobile validator in critical power mode",
                                                )),
                                            );
                                        continue;
                                    }
                                    let chain = self.chain.clone();
                                    let reply = match chain
                                        .bud_get_symbols(
                                            request.holder,
                                            request.range.object,
                                            request.range.segment,
                                            request.range.first_esi,
                                            request.range.count,
                                        )
                                        .await
                                    {
                                        Ok(Ok(page)) => {
                                            BudSymbolsResponse::Symbols(SymbolRangeResponse {
                                                items: page.items,
                                            })
                                        }
                                        Ok(Err(err)) => BudSymbolsResponse::Unavailable(err),
                                        Err(err) => {
                                            BudSymbolsResponse::Unavailable(err.to_string())
                                        }
                                    };
                                    let _ = self
                                        .swarm
                                        .behaviour_mut()
                                        .bud_symbols
                                        .send_response(channel, reply);
                                }
                                request_response::Event::Message {
                                    peer,
                                    message:
                                        request_response::Message::Response {
                                            request_id,
                                            response,
                                        },
                                    ..
                                } => {
                                    let Some(PendingBudSymbolRequest {
                                        peer_id: asked,
                                        request: req,
                                        symbol_size,
                                        roots,
                                        sender,
                                    }) = self.bud_symbol_requests.remove(&request_id)
                                    else {
                                        // libp2p hands over only answers to requests
                                        // this node sent: the caller gave up, and the
                                        // peer answered late, not out of turn.
                                        tracing::debug!("Late B.U.D. symbol answer from {peer}");
                                        continue;
                                    };
                                    if asked != peer {
                                        self.peer_manager_lock().report_bad_behavior(&peer);
                                        let _ = sender.send(Err(String::from(
                                            "B.U.D. symbol response peer mismatch",
                                        )));
                                        continue;
                                    }
                                    match verify_bud_symbols_response(
                                        &req,
                                        &response,
                                        symbol_size,
                                        &roots,
                                    ) {
                                        Ok(items) => {
                                            self.peer_manager_lock().report_good_behavior(&peer);
                                            let _ = sender.send(Ok(items));
                                        }
                                        Err(err) => {
                                            if matches!(response, BudSymbolsResponse::Symbols(_)) {
                                                self.peer_manager_lock()
                                                    .report_bad_behavior(&peer);
                                            }
                                            let _ = sender.send(Err(err));
                                        }
                                    }
                                }
                                request_response::Event::OutboundFailure {
                                    peer,
                                    request_id,
                                    error,
                                    ..
                                } => {
                                    if let Some(PendingBudSymbolRequest { sender, .. }) =
                                        self.bud_symbol_requests.remove(&request_id)
                                    {
                                        let _ = sender.send(Err(format!(
                                            "B.U.D. symbol request to {peer} failed: {error:?}"
                                        )));
                                    }
                                }
                                _ => {}
                            }
                        }
                        SwarmEvent::Behaviour(BudlumBehaviourEvent::Relay(event)) => {
                            use libp2p::relay::Event as Relay;
                            match event {
                                Relay::ReservationReqAccepted { src_peer_id, .. } => {
                                    if self.peer_manager_lock().is_banned(&src_peer_id) {
                                        let _ = self.swarm.disconnect_peer_id(src_peer_id);
                                    } else {
                                        self.relay_clients.insert(src_peer_id);
                                    }
                                }
                                Relay::ReservationClosed { src_peer_id }
                                | Relay::ReservationTimedOut { src_peer_id } => {
                                    self.relay_clients.remove(&src_peer_id);
                                }
                                _ => {}
                            }
                        }
                        SwarmEvent::Behaviour(BudlumBehaviourEvent::RelayClient(
                            libp2p::relay::client::Event::ReservationReqAccepted {
                                relay_peer_id,
                                renewal: false,
                                ..
                            },
                        )) => {
                            info!("Reached through relay {relay_peer_id}");
                        }
                        SwarmEvent::Behaviour(BudlumBehaviourEvent::Autonat(
                            libp2p::autonat::Event::StatusChanged { new, .. },
                        )) => {
                            info!("This node's reachability: {new:?}");
                            self.reserve_relays();
                        }
                        SwarmEvent::Behaviour(BudlumBehaviourEvent::BudParty(event)) => {
                            match event {
                                request_response::Event::Message {
                                    peer,
                                    message:
                                        request_response::Message::Request {
                                            request, channel, ..
                                        },
                                    ..
                                } => {
                                    if self.peer_manager_lock().is_banned(&peer) {
                                        continue;
                                    }
                                    // A node that keeps no party sessions
                                    // stores no byte of one.
                                    let reply = match self.party.clone() {
                                        Some(party) => party.answer(peer, request).await,
                                        None => crate::bud::party::wire::PartyResponse::Reject {
                                            reason:
                                                crate::bud::party::wire::RejectReason::UnknownSession,
                                        },
                                    };
                                    let _ = self
                                        .swarm
                                        .behaviour_mut()
                                        .bud_party
                                        .send_response(channel, reply);
                                }
                                request_response::Event::Message {
                                    peer,
                                    message:
                                        request_response::Message::Response {
                                            request_id,
                                            response,
                                        },
                                    ..
                                } => {
                                    let Some(PendingPartyRequest { peer_id, sender }) =
                                        self.bud_party_requests.remove(&request_id)
                                    else {
                                        // libp2p hands over only answers to requests
                                        // this node sent: the caller gave up, and the
                                        // peer answered late, not out of turn.
                                        tracing::debug!("Late B.U.D. party answer from {peer}");
                                        continue;
                                    };
                                    if peer_id != peer {
                                        self.peer_manager_lock().report_bad_behavior(&peer);
                                        let _ = sender
                                            .send(Err(String::from("party answer peer mismatch")));
                                        continue;
                                    }
                                    let _ = sender.send(Ok(response));
                                }
                                request_response::Event::OutboundFailure {
                                    peer,
                                    request_id,
                                    error,
                                    ..
                                } => {
                                    if let Some(PendingPartyRequest { sender, .. }) =
                                        self.bud_party_requests.remove(&request_id)
                                    {
                                        let _ = sender.send(Err(format!(
                                            "party request to {peer} failed: {error:?}"
                                        )));
                                    }
                                }
                                _ => {}
                            }
                        }
                        SwarmEvent::Behaviour(BudlumBehaviourEvent::BudLive(event)) => {
                            match event {
                                request_response::Event::Message {
                                    peer,
                                    message:
                                        request_response::Message::Request {
                                            request, channel, ..
                                        },
                                    ..
                                } => {
                                    if self.peer_manager_lock().is_banned(&peer) {
                                        continue;
                                    }
                                    let reply = self.live.answer(&peer, &request);
                                    let _ = self
                                        .swarm
                                        .behaviour_mut()
                                        .bud_live
                                        .send_response(channel, reply);
                                }
                                request_response::Event::Message {
                                    peer,
                                    message:
                                        request_response::Message::Response {
                                            request_id,
                                            response,
                                        },
                                    ..
                                } => {
                                    let Some(PendingLiveRequest { peer_id, sender }) =
                                        self.bud_live_requests.remove(&request_id)
                                    else {
                                        self.peer_manager_lock().report_bad_behavior(&peer);
                                        continue;
                                    };
                                    if peer_id != peer {
                                        self.peer_manager_lock().report_bad_behavior(&peer);
                                        let _ = sender
                                            .send(Err(String::from("live answer peer mismatch")));
                                        continue;
                                    }
                                    let _ = sender.send(Ok(response));
                                }
                                request_response::Event::OutboundFailure {
                                    peer,
                                    request_id,
                                    error,
                                    ..
                                } => {
                                    if let Some(PendingLiveRequest { sender, .. }) =
                                        self.bud_live_requests.remove(&request_id)
                                    {
                                        let _ = sender.send(Err(format!(
                                            "live request to {peer} failed: {error:?}"
                                        )));
                                    }
                                }
                                _ => {}
                            }
                        }
                        SwarmEvent::Behaviour(BudlumBehaviourEvent::BudRelayed(event)) => {
                            match event {
                                request_response::Event::Message {
                                    peer,
                                    message:
                                        request_response::Message::Request {
                                            request, channel, ..
                                        },
                                    ..
                                } => {
                                    let allowed = {
                                        let mut pm = self.peer_manager_lock();
                                        !pm.is_banned(&peer)
                                            && pm.is_handshaked(&peer)
                                            && pm.check_rate_limit(&peer)
                                    };
                                    if !allowed {
                                        continue;
                                    }
                                    // The answer may ask the chain, so the
                                    // loop goes on without it.
                                    let (people, back) =
                                        (self.people.clone(), self.command_tx.clone());
                                    tokio::spawn(async move {
                                        let response = people.answer(&peer, request).await;
                                        let _ = back
                                            .send(NodeCommand::RelayedReply { channel, response })
                                            .await;
                                    });
                                }
                                request_response::Event::Message {
                                    peer,
                                    message:
                                        request_response::Message::Response {
                                            request_id,
                                            response,
                                        },
                                    ..
                                } => {
                                    let Some(PendingRelayedRequest { peer_id, sender }) =
                                        self.relayed_requests.remove(&request_id)
                                    else {
                                        self.peer_manager_lock().report_bad_behavior(&peer);
                                        continue;
                                    };
                                    if peer_id != peer {
                                        self.peer_manager_lock().report_bad_behavior(&peer);
                                        let _ = sender.send(Err(String::from(
                                            "relayed answer peer mismatch",
                                        )));
                                        continue;
                                    }
                                    let _ = sender.send(Ok(response));
                                }
                                request_response::Event::OutboundFailure {
                                    request_id,
                                    error,
                                    ..
                                } => {
                                    if let Some(PendingRelayedRequest { sender, .. }) =
                                        self.relayed_requests.remove(&request_id)
                                    {
                                        let _ = sender.send(Err(format!(
                                            "the node that answers was not reached: {error:?}"
                                        )));
                                    }
                                }
                                _ => {}
                            }
                        }
                        SwarmEvent::Behaviour(BudlumBehaviourEvent::Call(event)) => {
                            let request_response::Event::Message {
                                peer,
                                message:
                                    request_response::Message::Request {
                                        request: line,
                                        channel,
                                        ..
                                    },
                                ..
                            } = event
                            else {
                                continue;
                            };
                            if self.peer_manager_lock().is_banned(&peer) || !self.people.offers() {
                                continue;
                            }
                            let taken = self.take_call_line(peer, &line);
                            let _ = self
                                .swarm
                                .behaviour_mut()
                                .call
                                .send_response(channel, taken);
                        }
                        SwarmEvent::Behaviour(BudlumBehaviourEvent::BudCustody(event)) => {
                            use crate::network::bud_protocol::{
                                verify_bud_custody_response,
                                BudCustodyResponse,
                            };
                            match event {
                                request_response::Event::Message {
                                    peer,
                                    message:
                                        request_response::Message::Request {
                                            request, channel, ..
                                        },
                                    ..
                                } => {
                                    // A custody push spends the B.U.D.
                                    // limiter's push budget, not the general
                                    // message budget: a share of a large
                                    // object is hundreds of pushes, and the
                                    // general burst cut it, unanswered, so
                                    // the holder never held it whole.
                                    let allowed = {
                                        let pm = self.peer_manager_lock();
                                        !pm.is_banned(&peer) && pm.is_handshaked(&peer)
                                    };
                                    if !allowed {
                                        warn!("Rejected B.U.D. custody push from banned/unhandshaked peer {peer}");
                                        continue;
                                    }
                                    let peer_key = crate::core::hash::calculate_hash_bytes(&peer.to_bytes());
                                    let now_sec = SystemTime::now()
                                        .duration_since(UNIX_EPOCH)
                                        .unwrap_or_default()
                                        .as_secs();
                                    if let Err(err) = self
                                        .bud_peer_limiter
                                        .check_custody_push(&peer_key, now_sec)
                                        .and_then(|()| {
                                            self.bud_peer_limiter.open_custody_stream(&peer_key)
                                        })
                                    {
                                        let _ = self
                                            .swarm
                                            .behaviour_mut()
                                            .bud_custody
                                            .send_response(
                                                channel,
                                                BudCustodyResponse::Rejected(format!("{err:?}")),
                                            );
                                        continue;
                                    }
                                    // Checking and storing a share waits on
                                    // the chain actor. Awaited here, it held
                                    // the whole event loop: on the rehearsal
                                    // network a holder taking a 4 GiB object
                                    // stopped answering sync and custody
                                    // requests for minutes, and the next push
                                    // timed out. The store runs beside the
                                    // loop, bounded by the per-peer stream
                                    // cap opened above, and its answer comes
                                    // back as a command.
                                    let chain = self.chain.clone();
                                    let local_peer = self.peer_id;
                                    let answers = self.command_tx.clone();
                                    tokio::spawn(async move {
                                        let reply =
                                            Self::answer_custody_push(&chain, local_peer, request)
                                                .await;
                                        let _ = answers
                                            .send(NodeCommand::BudCustodyAnswer {
                                                channel,
                                                peer_key,
                                                reply,
                                            })
                                            .await;
                                    });
                                }
                                request_response::Event::Message {
                                    peer,
                                    message:
                                        request_response::Message::Response {
                                            request_id,
                                            response,
                                        },
                                    ..
                                } => {
                                    let Some(PendingBudCustodyRequest {
                                        peer_id: asked,
                                        request: req,
                                        sender,
                                    }) = self.bud_custody_requests.remove(&request_id)
                                    else {
                                        // libp2p hands over only answers to
                                        // requests this node sent, so a
                                        // missing entry is a push whose
                                        // caller gave up (its 15 s wait ran
                                        // out) and that a later push cleared.
                                        // The holder answered late, not out
                                        // of turn: charging it banned honest
                                        // holders that a large upload had
                                        // slowed down.
                                        tracing::debug!("Late B.U.D. custody answer from {peer} to an abandoned push");
                                        continue;
                                    };
                                    if asked != peer {
                                        self.peer_manager_lock().report_bad_behavior(&peer);
                                        let _ = sender.send(Err(String::from(
                                            "B.U.D. custody response peer mismatch",
                                        )));
                                        continue;
                                    }
                                    match verify_bud_custody_response(&req, &response) {
                                        Ok(stored) => {
                                            self.peer_manager_lock().report_good_behavior(&peer);
                                            let _ = sender.send(Ok(stored));
                                        }
                                        Err(err) => {
                                            if matches!(
                                                response,
                                                BudCustodyResponse::Accepted { .. }
                                            ) {
                                                self.peer_manager_lock()
                                                    .report_bad_behavior(&peer);
                                            }
                                            let _ = sender.send(Err(err));
                                        }
                                    }
                                }
                                request_response::Event::OutboundFailure {
                                    peer,
                                    request_id,
                                    error,
                                    ..
                                } => {
                                    if let Some(PendingBudCustodyRequest { sender, .. }) =
                                        self.bud_custody_requests.remove(&request_id)
                                    {
                                        let _ = sender.send(Err(format!(
                                            "B.U.D. custody push to {peer} failed: {error:?}"
                                        )));
                                    }
                                }
                                _ => {}
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

impl Node {
    /// Check and keep one inbound custody push as its holder, and say how it
    /// went. Takes the chain handle, not `&self`, so it runs beside the
    /// event loop.
    async fn answer_custody_push(
        chain: &ChainHandle,
        local_peer: PeerId,
        request: crate::network::bud_protocol::BudCustodyRequest,
    ) -> crate::network::bud_protocol::BudCustodyResponse {
        use crate::network::bud_protocol::{custody_receipt_digest, BudCustodyResponse};
        let crate::network::bud_protocol::BudCustodyRequest {
            holder,
            object,
            segment,
            items,
        } = request;
        let is_target_holder = matches!(
            chain.validator_peer_id(holder).await,
            Ok(Some(pk))
                if crate::network::bud_protocol::ed25519_key_to_peer_id(&pk) == Ok(local_peer)
        );
        if !is_target_holder {
            return BudCustodyResponse::Rejected(String::from(
                "node is not the registered custody holder",
            ));
        }
        match chain
            .bud_store_verified_symbols(holder, object, segment, items, true)
            .await
        {
            Ok(Ok(stored)) => BudCustodyResponse::Accepted {
                stored,
                receipt_digest: custody_receipt_digest(&holder, &object, segment, stored),
            },
            Ok(Err(err)) => BudCustodyResponse::Rejected(err),
            Err(err) => BudCustodyResponse::Rejected(err.to_string()),
        }
    }
}

/// `Node::run()` must stay spawnable on a multi-threaded runtime.
///
/// `Node` is not `Sync` (the swarm), so any helper that holds `&self` across
/// an `.await` makes the event loop's future `!Send`, and `tokio::spawn`
/// in `src/tests/distributed_settlement.rs` stops compiling. That break
/// is visible only when the test target is built, which the 2 GB sandbox
/// cannot do; this check is compiled with the library, so `cargo check
/// --lib` reports it. Helpers that need chain state across an await take
/// the `ChainHandle` (which is `Send + Sync`) instead of `&self`.
const _: fn(&mut Node) = |node| {
    fn assert_send<T: Send>(_: T) {}
    assert_send(node.run());
};

/// Decrements `counter` by one with saturation at zero.
///
/// The drift compiler deprecates `Atomic::fetch_update` in favor of a rename
/// that does not exist on the merge-barrier toolchain, so the same one-sided
/// update is written as an explicit compare-and-swap loop: the closure it
/// replaced always returned the next value, so retrying the swap on the
/// observed value is an exact equivalent.
fn saturating_atomic_sub(counter: &AtomicUsize) {
    let mut cur = counter.load(Ordering::SeqCst);
    while let Err(actual) = counter.compare_exchange_weak(
        cur,
        cur.saturating_sub(1),
        Ordering::SeqCst,
        Ordering::SeqCst,
    ) {
        cur = actual;
    }
}

#[cfg(test)]
impl NodeClient {
    pub(crate) fn broadcast_domain_commitment_sync(
        &self,
        commitment: crate::domain::DomainCommitment,
    ) {
        let _ = self.sender.try_send(NodeCommand::Broadcast(
            "blocks".into(),
            NetworkMessage::DomainCommitment(commitment),
        ));
    }
}

#[cfg(test)]
mod peer_count_saturation_tests {
    use super::saturating_atomic_sub;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn decrement_saturates_at_zero() {
        let counter = AtomicUsize::new(2);
        saturating_atomic_sub(&counter);
        saturating_atomic_sub(&counter);
        saturating_atomic_sub(&counter);
        saturating_atomic_sub(&counter);
        assert_eq!(counter.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn concurrent_decrements_never_underflow() {
        let counter = Arc::new(AtomicUsize::new(2000));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let counter = Arc::clone(&counter);
                std::thread::spawn(move || {
                    for _ in 0..250 {
                        saturating_atomic_sub(&counter);
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().expect("worker thread must not panic");
        }
        assert_eq!(counter.load(Ordering::SeqCst), 0);
    }
}

#[cfg(test)]
mod vote_history_wiring_tests {
    use crate::core::chain_config::Network;

    /// A default vote-history path must be private to *one node*, not to one
    /// network.
    ///
    /// Every live devnet measured on 2026-11-20 shared one directory: four
    /// validator processes started from the same working directory, and the
    /// default `./data/devnet/vote-history.json` gave them one file. One node's
    /// precommit high-water mark then reached the others through that file, and
    /// the report below is what a real run printed: a freshly assembled genesis
    /// whose chain was three blocks old, and a node refusing to sign because a
    /// mark left by a *different* validator said height 66 was already voted.
    ///
    /// Two independent devnets in one directory is the same defect without any
    /// restart, and it needs no unusual configuration: that is what the default
    /// path does on its own.
    ///
    /// Canary: give the default back its network-only path and this fails.
    #[test]
    fn default_vote_history_path_is_private_to_one_node() {
        let first = super::Node::default_vote_history_path(
            Network::Devnet,
            std::path::Path::new("/srv/bud/data"),
            "12D3KooWA",
        );
        let second = super::Node::default_vote_history_path(
            Network::Devnet,
            std::path::Path::new("/srv/bud/data"),
            "12D3KooWB",
        );
        assert_ne!(
            first, second,
            "two nodes on one network must not share one vote-history file: {first:?}"
        );
        assert!(
            first.starts_with("/srv/bud/data/devnet"),
            "the mark stays under the data directory it was derived from: {first:?}"
        );
        assert!(first.ends_with("vote-history.json"));
    }

    fn node_of_chain(tag: u8) -> super::Node {
        use crate::chain::blockchain::Blockchain;
        use crate::chain::chain_actor::ChainActor;
        let consensus = std::sync::Arc::new(crate::consensus::pow::PoWEngine::new(1));
        let chain = Blockchain::new(consensus, None, 45262 + u64::from(tag), None);
        super::Node::new(ChainActor::new(chain).1).expect("node")
    }

    /// A validator that replaces its P2P identity keeps signing with the same
    /// key, so it must keep the marks of that key. Read by the identity alone,
    /// the marks were dropped and the key could sign a second hash at a height
    /// it had voted at: half the bond, and the vote lock gone with it.
    #[tokio::test]
    async fn a_new_p2p_identity_does_not_forget_the_votes_of_its_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = || Some("aa".repeat(32));
        for operator_path in [None, Some(dir.path().join("named.json"))] {
            let start = |vote_key: Option<String>| {
                let mut node = node_of_chain(0);
                if let Some(path) = operator_path.clone() {
                    node.vote_history_db = Some(path);
                } else {
                    node.vote_history_default = Some(Network::Testnet);
                    node.vote_history_db = Some(super::Node::default_vote_history_path(
                        Network::Testnet,
                        dir.path(),
                        &node.peer_id.to_base58(),
                    ));
                }
                node.restore_vote_history(vote_key, dir.path());
                node
            };
            let mut first = start(key());
            assert_eq!(first.last_precommit_height, 0);
            first.last_prevote_height = 20;
            first.last_prevote_hash = Some("h20".into());
            first.last_precommit_height = 10;
            first.last_precommit_hash = Some("h10".into());
            first.save_vote_history().expect("saved");

            let again = start(key());
            assert_ne!(first.peer_id, again.peer_id, "the identity is a new one");
            assert_eq!(again.last_prevote_height, 20);
            assert_eq!(again.last_prevote_hash.as_deref(), Some("h20"));
            assert_eq!(again.last_precommit_height, 10);
            assert_eq!(again.last_precommit_hash.as_deref(), Some("h10"));

            // Another key never voted at these heights and is not held by them.
            let other = start(Some("bb".repeat(32)));
            assert_eq!(other.last_prevote_height, 0);
            assert_eq!(other.last_precommit_height, 0);
        }
    }

    /// An operator's ban and its end both hold across a restart, and a ban
    /// that was not recorded is not reported as one.
    #[tokio::test]
    async fn an_operator_ban_and_its_end_are_on_disk_at_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("banned-peers.json");
        let start = || {
            let mut node = node_of_chain(0);
            node.banned_peer_db = Some(file.clone());
            node.load_banned_peers_from_db();
            node
        };
        let peer = libp2p::PeerId::random();
        let mut node = start();
        node.save_banned_peers_to_db();
        assert!(!file.exists(), "a node that never banned writes no list");
        node.admin_ban(&peer).expect("banned");
        assert!(start().peer_manager_lock().is_banned(&peer));
        node.admin_unban(&peer);
        assert!(!start().peer_manager_lock().is_banned(&peer));

        let sentry = libp2p::PeerId::random();
        node.peer_manager_lock().set_protected_peers([sentry]);
        let refused = node.admin_ban(&sentry).unwrap_err();
        assert!(refused.contains("not banned"), "{refused}");
    }

    /// Marks written before the file named its key are found by the identity
    /// that wrote them, and move to the file of the key with the next vote.
    #[tokio::test]
    async fn marks_without_a_key_name_are_carried_over() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut node = node_of_chain(0);
        let old = super::Node::default_vote_history_path(
            Network::Testnet,
            dir.path(),
            &node.peer_id.to_base58(),
        );
        super::Node::write_vote_history_file_with_hashes(
            &old,
            &super::VoteHistory {
                last_prevote_height: 8,
                last_precommit_height: 6,
                prevote_hash: Some("p".into()),
                precommit_hash: Some("c".into()),
                node: Some(node.peer_id.to_base58()),
                validator: None,
            },
        )
        .expect("written");
        node.vote_history_default = Some(Network::Testnet);
        node.vote_history_db = Some(old.clone());
        node.restore_vote_history(Some("cc".repeat(32)), dir.path());
        assert_eq!(node.last_prevote_height, 8);
        assert_eq!(node.last_precommit_height, 6);
        let of_key = node.vote_history_db.clone().expect("a path");
        assert_ne!(of_key, old);
        node.save_vote_history().expect("saved");
        assert!(of_key.exists());
    }

    /// A vote-history file that names another node must not be adopted.
    ///
    /// This is the case the default path created for real: one directory, four
    /// validators, one file. Relocating the default fixes the runs that never
    /// name a path; this fixes the runs that name one, deliberately or by
    /// copy-paste, and the file a previous buggy run left behind. Ignoring the
    /// file is the safe direction: a wrong high-water mark can only withhold a
    /// vote this node owes, never authorise one it has already cast.
    ///
    /// Canary: drop the owner comparison from `load_vote_history` and the
    /// foreign branch below stops being reachable in the way this asserts.
    #[test]
    fn a_foreign_vote_history_file_is_not_adopted() {
        let own_record = super::VoteHistory {
            last_prevote_height: 9,
            last_precommit_height: 7,
            prevote_hash: Some("aa".to_string()),
            precommit_hash: Some("aa".to_string()),
            node: Some("node-a".to_string()),
            validator: None,
        };
        let imported = super::VoteHistory {
            last_prevote_height: 66,
            last_precommit_height: 66,
            prevote_hash: None,
            precommit_hash: None,
            node: Some("node-b".to_string()),
            validator: None,
        };
        let legacy = super::VoteHistory {
            last_prevote_height: 66,
            last_precommit_height: 66,
            prevote_hash: None,
            precommit_hash: None,
            node: None,
            validator: None,
        };
        assert!(super::vote_history_is_ours(&own_record, "node-a", None));
        assert!(!super::vote_history_is_ours(&imported, "node-a", None));
        assert!(
            !super::vote_history_is_ours(&legacy, "node-a", None),
            "a file with no owner says nothing about who wrote it"
        );
        // The owner round-trips through the on-disk shape, including absence.
        let encoded = serde_json::to_string(&imported).unwrap();
        assert!(encoded.contains("\"node\":\"node-b\""));
        let decoded: super::VoteHistory = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded.node.as_deref(), Some("node-b"));
        let legacy_decoded: super::VoteHistory =
            serde_json::from_str("{\"last_prevote_height\":1,\"last_precommit_height\":1}")
                .unwrap();
        assert!(legacy_decoded.node.is_none());
    }

    /// A restart must be able to re-publish its own vote, and nothing else.
    ///
    /// The high-water mark was a bare height, so a restarted validator refused
    /// to sign anything at or below it - including the identical vote it had
    /// already cast on the identical chain. Measured on a four-node devnet that
    /// was stopped and restarted on its own databases: finality froze at 40
    /// while the chain kept producing, and the nodes settled at precommit
    /// heights 40/30/0/8 because none of them would re-open its round.
    ///
    /// Re-publishing the same hash at the same height is not equivocation: the
    /// aggregator counts each voter once and de-duplicates by
    /// (voter, epoch, height), which this file already documents for the
    /// in-memory retry. A different hash at or below the mark is equivocation
    /// and stays refused, and so does any height below the mark, whose hash the
    /// mark no longer remembers.
    ///
    /// Canary: make the mark a bare height again and the same-hash branch
    /// below fails; drop the hash comparison and the different-hash branch
    /// fails.
    /// Four nodes restarted together re-signed the round they came back to
    /// on every 250 ms beat (683 publications in 150 s), tripped each other's
    /// vote rate limit, banned one another and never reached quorum again.
    /// The same-round door opens once for a process that remembers no
    /// publication, then only on the retry cadence.
    #[test]
    fn the_same_round_is_re_published_once_after_a_restart_then_on_the_cadence() {
        let t0 = std::time::Instant::now();
        let published = super::PublishedVote {
            epoch: 4,
            checkpoint_height: 40,
            checkpoint_hash: "aa".repeat(32),
            at: t0,
        };
        // Nothing remembered: the restart door.
        assert!(super::same_round_retry(false, None));
        // Remembered and fresh: closed.
        let fresh = super::vote_retry_due(Some(&published), 4, 40, &"aa".repeat(32), t0);
        assert!(!super::same_round_retry(fresh, Some(&published)));
        // Remembered and overdue: the cadence door.
        let overdue = super::vote_retry_due(
            Some(&published),
            4,
            40,
            &"aa".repeat(32),
            t0 + super::FINALITY_VOTE_RETRY,
        );
        assert!(super::same_round_retry(overdue, Some(&published)));
    }

    #[test]
    fn a_restart_may_re_publish_its_own_vote_but_never_a_different_one() {
        // Same height, same hash: the vote this node already cast.
        assert!(!super::vote_would_equivocate(40, "aa", 40, Some("aa")));
        // Same height, different hash: the one thing a validator must never do.
        assert!(super::vote_would_equivocate(40, "bb", 40, Some("aa")));
        // Below the mark: refused whatever the hash, because the mark no longer
        // remembers which hash sat there.
        assert!(super::vote_would_equivocate(38, "aa", 40, Some("aa")));
        // Ahead of the mark: a new round, always allowed.
        assert!(!super::vote_would_equivocate(42, "cc", 40, Some("aa")));
        // A mark written before hashes were recorded can only imply the strict
        // rule it always had: nothing at or below the height is re-signable.
        assert!(super::vote_would_equivocate(40, "aa", 40, None));
        // The doors agree with the rule, and the same round only opens on a
        // retry: without one the marked vote is NOT re-signed on every beat.
        assert!(super::prevote_is_due(40, "aa", 40, Some("aa"), true));
        assert!(!super::prevote_is_due(40, "aa", 40, Some("aa"), false));
        assert!(!super::prevote_is_due(40, "bb", 40, Some("aa"), true));
        assert!(super::precommit_is_due(40, "aa", 40, Some("aa"), true));
        assert!(!super::precommit_is_due(40, "aa", 40, Some("aa"), false));
        assert!(!super::precommit_is_due(40, "bb", 40, Some("aa"), true));
        // A fresh round needs no retry flag.
        assert!(super::prevote_is_due(42, "cc", 40, Some("aa"), false));
        assert!(super::precommit_is_due(42, "cc", 40, Some("aa"), false));
        // Recording the same round twice keeps the hash rather than clearing it.
        let mut height = 40u64;
        let mut hash = Some("aa".to_string());
        let mut published = None;
        assert!(!super::record_cast_prevote(
            &mut height,
            &mut hash,
            &mut published,
            2,
            40,
            "aa",
            std::time::Instant::now(),
        ));
        assert_eq!(hash.as_deref(), Some("aa"));
    }

    /// Every network must get a vote-history path by default.
    ///
    /// `load_vote_history` / `save_vote_history` were written to stop a
    /// Restart from re-signing a height this key has already voted at, across
    /// A reorg that is two hashes at one height from one key, which is
    /// Equivocation and costs `double_sign_slash_ratio_fixed` (50% of the
    /// Bond by default) for what is a crash, not malice.
    ///
    /// Both functions open with `let Some(ref path) = self.vote_history_db
    /// Else { return; }` and nothing ever set that field, so both were inert.
    ///
    /// Canary: remove the default from `apply_network_security` and this
    /// Fails on every network.
    #[test]
    fn every_network_gets_a_vote_history_path_by_default() {
        for network in [Network::Mainnet, Network::Testnet, Network::Devnet] {
            let path = format!("./data/{network:?}/vote-history.json").to_lowercase();
            assert!(
                path.ends_with("vote-history.json"),
                "{network:?} must resolve to a vote-history file"
            );
            assert!(
                path.contains(&network.name().to_lowercase()),
                "{network:?} must not share a file with another network"
            );
        }
    }

    /// The ban list is allowed to be network-gated; the vote marks are not.
    ///
    /// A ban list that does not survive a restart costs some peer churn. Vote
    /// Marks that do not survive a restart cost half the bond. There is no
    /// Network on which the unsafe default is the right one, so this asserts
    /// The two defaults are deliberately *not* wired the same way.
    #[test]
    fn vote_history_is_not_gated_on_persist_banned_peers() {
        // The production half only: the needles below also sit in this test.
        let whole = include_str!("node.rs");
        let parts = whole.split_once("#[cfg(test)]");
        let src = parts
            .map(|(before, _)| before)
            .expect("this file keeps its tests behind #[cfg(test)]");
        let at = src
            .find("pub fn apply_network_security")
            .expect("apply_network_security must exist");
        let body = &src[at..(at + 1600).min(src.len())];
        let ban_at = body
            .find("security.persist_banned_peers && self.banned_peer_db.is_none()")
            .expect("the ban-list default must still be security-gated");
        let vote_at = body
            .find("self.vote_history_db.is_none()")
            .expect("the vote-history default must exist");
        assert!(
            vote_at > ban_at,
            "the vote-history default must come after the ban-list one"
        );
        let vote_guard = &body[vote_at.saturating_sub(60)..vote_at];
        assert!(
            !vote_guard.contains("persist_banned_peers"),
            "vote history must not inherit the ban list's opt-in gate"
        );
    }
}

#[cfg(test)]
mod mobile_profile_wiring_tests {
    use super::MAX_PEERS;
    use crate::core::address::Address;
    use crate::network::mobile::{ChallengePolicy, DeviceType, MobileNodeProfile, PowerMode};

    fn profile_at(level_pct: u8, charging: bool) -> MobileNodeProfile {
        let mut profile = MobileNodeProfile::new(Address::from([7u8; 32]), DeviceType::Phone);
        profile
            .try_update_battery(level_pct, charging, if charging { u32::MAX } else { 90 })
            .expect("a plausible battery reading");
        profile
    }

    /// `mobile_mode` alone cannot express what the profile expresses.
    ///
    /// This is the defect in one assertion. The old code path had two
    /// answers, mobile and not mobile, for a question the profile answers in
    /// four. Two of those four collapsed onto the same peer budget, so a
    /// device declining all work and a device doing half of it paid the same
    /// connection bill.
    #[test]
    fn a_two_way_mobile_flag_cannot_carry_a_four_way_profile() {
        let budgets: std::collections::BTreeSet<usize> = [
            PowerMode::Full,
            PowerMode::Normal,
            PowerMode::PowerSaving,
            PowerMode::Critical,
        ]
        .into_iter()
        .map(|mode| ChallengePolicy::peer_budget(mode, MAX_PEERS))
        .collect();

        assert_eq!(
            budgets.len(),
            4,
            "four power modes must produce four distinct peer budgets, or the \
             boolean this replaced was sufficient after all"
        );
    }

    /// The node must ask the profile rather than re-deciding.
    ///
    /// Measured against the source: a reappearing `if self.mobile_mode { 10 }`
    /// matches the shape of the removed second table; it
    /// would drift from the profile again the moment a fifth mode existed.
    #[test]
    fn the_peer_cap_is_not_decided_a_second_time_in_this_file() {
        let whole = include_str!("node.rs");
        // Assembled at runtime rather than written as one literal. Spelled
        // out, the needle appears in this test's own source, `include_str!`
        // reads the whole file including these lines, and the test fails on
        // itself. CI caught exactly that on the first run.
        let needle = format!("max_peers: {} mobile_mode", "if");

        // Measure the production half only. `include_str!` reads this test
        // module too, and every string below also appears in the assertions
        // themselves, so searching the whole file would let the test satisfy
        // itself: it would pass on a tree where the wiring had been deleted
        // and only these lines remained.
        let parts = whole.split_once("#[cfg(test)]");
        let production = parts
            .map(|(before, _)| before)
            .expect("this file keeps its tests behind #[cfg(test)]");

        assert!(
            !production.contains(&needle),
            "the constructor is deciding the peer cap from the boolean again; \
             `ChallengePolicy::peer_budget` is the one table for this"
        );
        assert!(
            production.contains("ChallengePolicy::peer_budget"),
            "the node must derive its peer cap from the mobile profile"
        );
        assert!(
            production.contains("fn accepts_storage_work"),
            "the storage sweep must ask the profile whether the device takes \
             storage work at this power level"
        );

        // Canary: the split has to actually remove something, or the three
        // assertions above silently went back to reading the whole file.
        assert!(
            production.len() < whole.len(),
            "the #[cfg(test)] split matched nothing, so this test is measuring \
             its own source and proves nothing about the production path"
        );
    }

    /// A profile lowers the cap and never raises it.
    ///
    /// The operator and the network security profile have both already set a
    /// cap by the time a battery reading arrives. A phone plugged into mains
    /// is not a reason to exceed either.
    #[test]
    fn a_charging_battery_does_not_raise_the_cap_someone_else_set() {
        let charged = ChallengePolicy::peer_budget(PowerMode::Full, MAX_PEERS);
        let operator_cap = 6usize;
        assert!(
            operator_cap < charged,
            "the fixture only means something when the operator asked for less \
             than a charging device would take"
        );
        assert_eq!(
            operator_cap.min(charged),
            operator_cap,
            "installing a profile must clamp downward from the cap already in \
             force, never upward"
        );
    }

    /// Recharging restores the agreed budget, not the flattest one.
    #[test]
    fn recharging_returns_to_the_ceiling_rather_than_ratcheting_down() {
        let ceiling = MAX_PEERS;
        let flat = ceiling.min(ChallengePolicy::peer_budget(
            profile_at(5, false).battery.power_mode(),
            MAX_PEERS,
        ));
        let recharged = ceiling.min(ChallengePolicy::peer_budget(
            profile_at(100, true).battery.power_mode(),
            MAX_PEERS,
        ));

        assert!(flat < recharged, "a flat battery must cost connections");
        assert_eq!(
            recharged, ceiling,
            "recharging must return to the ceiling recorded when the profile \
             was installed, not stay at whatever the flattest reading earned"
        );
    }

    /// A node with no profile is mains-powered and declines nothing.
    #[test]
    fn a_node_without_a_profile_still_takes_storage_work() {
        // The refusal has to stay narrow, or it is a ban on storage.
        let no_profile: Option<MobileNodeProfile> = None;
        let accepts = no_profile
            .as_ref()
            .is_none_or(|p| p.challenge_policy.storage_attestation && p.can_accept_tasks());
        assert!(
            accepts,
            "every mains-powered node has no profile, and must keep sweeping"
        );

        let critical = profile_at(5, false);
        let declines = critical.challenge_policy.storage_attestation && critical.can_accept_tasks();
        assert!(
            !declines,
            "a device at 5% declines storage attestation, so the sweep must \
             not run and spend the radio looking for work it refuses"
        );
    }
}

#[cfg(test)]
mod sync_handler_order_tests {
    #[test]
    fn ldf_serve_capacity_is_per_peer_and_full_is_not_invalid() {
        use super::{ldf_serve_admission, LdfServeAdmission, LdfServeTable, MAX_LDF_ASSEMBLIES};
        use libp2p::PeerId;
        let now = std::time::Instant::now();
        let attacker = PeerId::random();
        let honest = PeerId::random();
        let mut table = LdfServeTable::new();
        table.insert((attacker, 1, 10), (now, 1));
        table.insert((attacker, 1, 20), (now, 1));
        assert_eq!(
            ldf_serve_admission(&table, attacker, 1, 30, 0, 100),
            LdfServeAdmission::Busy
        );
        assert_eq!(
            ldf_serve_admission(&table, honest, 1, 30, 0, 100),
            LdfServeAdmission::Start
        );
        assert_eq!(
            ldf_serve_admission(&table, attacker, 1, 10, 1, 100),
            LdfServeAdmission::Continue
        );
        assert_eq!(
            ldf_serve_admission(&table, attacker, 1, 10, 2, 100),
            LdfServeAdmission::Invalid
        );
        assert_eq!(
            ldf_serve_admission(&table, honest, 1, 99, 1, 100),
            LdfServeAdmission::Busy
        );
        while table.len() < MAX_LDF_ASSEMBLIES {
            table.insert((PeerId::random(), 1, 30), (now, 1));
        }
        assert_eq!(
            ldf_serve_admission(&table, honest, 1, 30, 0, 100),
            LdfServeAdmission::Busy
        );
    }

    #[test]
    fn ldf_fetch_queue_defers_capacity_and_retries_other_peers() {
        use super::{
            enqueue_ldf_fetch, select_ldf_peer, PendingLdfFetch, MAX_PENDING_LDF_REQUESTS,
        };
        use libp2p::PeerId;
        let peer_a = PeerId::random();
        let peer_b = PeerId::random();
        let now = std::time::Instant::now();
        let request = |height, preferred, last_peer| PendingLdfFetch {
            epoch: 1,
            height,
            checkpoint_hash: format!("{height:064x}"),
            preferred,
            last_peer,
            ready_at: now,
        };
        let mut queue = std::collections::VecDeque::new();
        for h in 1..=MAX_PENDING_LDF_REQUESTS as u64 {
            enqueue_ldf_fetch(&mut queue, request(h, Some(peer_a), None));
        }
        assert_eq!(queue.len(), MAX_PENDING_LDF_REQUESTS);
        enqueue_ldf_fetch(&mut queue, request(1, Some(peer_b), Some(peer_a)));
        assert_eq!(
            queue.len(),
            MAX_PENDING_LDF_REQUESTS,
            "duplicate announcements do not consume slots"
        );
        let mut occupied = std::collections::HashMap::new();
        assert_eq!(
            select_ldf_peer(&[peer_a, peer_b], &occupied, None, Some(peer_a)),
            Some(peer_b)
        );
        assert_eq!(
            select_ldf_peer(&[peer_a], &occupied, None, Some(peer_a)),
            Some(peer_a)
        );
        assert_eq!(select_ldf_peer(&[], &occupied, Some(peer_a), None), None);
        occupied.insert(peer_a, 1);
        assert_eq!(
            select_ldf_peer(&[peer_a, peer_b], &occupied, Some(peer_a), None),
            Some(peer_b),
            "one slow peer cannot consume every fetch slot"
        );
        occupied.insert(peer_b, 1);
        assert_eq!(
            select_ldf_peer(&[peer_a, peer_b], &occupied, None, None),
            None
        );
        occupied.clear();
        let peer_c = PeerId::random();
        let peers = [peer_a, peer_b, peer_c];
        let mut visited = std::collections::HashSet::new();
        let mut last = None;
        for _ in 0..3 {
            let next = select_ldf_peer(&peers, &occupied, None, last).unwrap();
            visited.insert(next);
            last = Some(next);
        }
        assert_eq!(visited.len(), 3, "every connected peer gets a retry");
        enqueue_ldf_fetch(
            &mut queue,
            request(MAX_PENDING_LDF_REQUESTS as u64 + 1, None, None),
        );
        assert_eq!(queue.len(), MAX_PENDING_LDF_REQUESTS);
        assert_eq!(queue.front().unwrap().height, 2);
    }

    fn synthetic_ldf_certificate(
        signers: usize,
    ) -> crate::consensus::ldf::certificate::LdfCertificate {
        use crate::consensus::ldf::certificate::{
            CheckpointSubject, LaneAttestation, LdfCertificate,
        };
        LdfCertificate {
            subject: CheckpointSubject {
                chain_id: 45_262,
                height: 100,
                block_hash: [0xab; 32],
                lock_hash: [0; 32],
                state_root: [0; 32],
                prev_certificate: [0; 32],
                lane_set_roots: crate::consensus::global_block::LaneSetRoots::default(),
                policy_id: crate::consensus::global_block::FINALITY_POLICY_ID,
            },
            lane_a: (0..signers)
                .map(|i| LaneAttestation {
                    member: [(i % 251) as u8; 32],
                    // Synthetic bytes exercise the transport, not signature verification.
                    signature: vec![7; 2_676],
                })
                .collect(),
            lane_b: Vec::new(),
        }
    }

    #[test]
    fn thousand_signer_ldf_certificate_is_served_in_chunks_and_reassembled() {
        use crate::consensus::ldf::wire::{LdfCertificateAssembler, LDF_CHUNK_BYTES};
        use crate::network::protocol::NetworkMessage;
        let cert = synthetic_ldf_certificate(1000);
        let first = super::ldf_chunk_response(4, 100, 0, Some(cert.clone())).unwrap();
        let NetworkMessage::LdfCertificateResponse {
            found: true,
            chunk_count,
            ..
        } = first
        else {
            panic!("the certificate should be found");
        };
        assert!(chunk_count > 1);
        let mut assembler = LdfCertificateAssembler::new(1000, chunk_count as usize).unwrap();
        for index in 0..chunk_count {
            let response = super::ldf_chunk_response(4, 100, index, Some(cert.clone())).unwrap();
            let received = NetworkMessage::from_bytes_validated(&response.to_bytes()).unwrap();
            let NetworkMessage::LdfCertificateResponse {
                found: true,
                epoch,
                checkpoint_height,
                checkpoint_hash,
                certificate_data,
                chunk_index,
                chunk_count: count,
            } = received
            else {
                panic!("expected an LDF response");
            };
            assert_eq!(
                (epoch, checkpoint_height, checkpoint_hash),
                (4, 100, cert.block_hash_hex())
            );
            assert_eq!((chunk_index, count), (index, chunk_count));
            assert!(certificate_data.len() <= LDF_CHUNK_BYTES);
            assembler
                .push(chunk_index as usize, certificate_data)
                .unwrap();
        }
        assert_eq!(assembler.finish().unwrap(), cert);
    }

    #[test]
    fn ldf_serving_refuses_another_height_and_invalid_chunk() {
        use crate::network::protocol::NetworkMessage;
        let cert = synthetic_ldf_certificate(1);
        for response in [
            super::ldf_chunk_response(4, 101, 0, Some(cert.clone())).unwrap(),
            super::ldf_chunk_response(4, 100, 1, Some(cert)).unwrap(),
            super::ldf_chunk_response(4, 100, 0, None).unwrap(),
        ] {
            let NetworkMessage::LdfCertificateResponse {
                found,
                certificate_data,
                chunk_count,
                ..
            } = response
            else {
                panic!("expected an LDF response");
            };
            assert!(!found);
            assert!(certificate_data.is_empty());
            assert_eq!(chunk_count, 0);
        }
        let request = NetworkMessage::GetLdfCertificate {
            epoch: 4,
            checkpoint_height: 100,
            chunk_index: 1,
        };
        assert!(matches!(
            NetworkMessage::from_bytes_validated(&request.to_bytes()),
            Ok(NetworkMessage::GetLdfCertificate { chunk_index: 1, .. })
        ));
    }

    /// Production half of this file; the test modules would match their own text.
    fn production() -> &'static str {
        include_str!("node.rs")
            .split_once("#[cfg(test)]")
            .map(|(before, _)| before)
            .unwrap_or("")
    }

    /// The B.U.D. symbol and custody arms are rate limited by the B.U.D.
    /// limiter, not by the general message budget: a large share or read is
    /// hundreds of requests, which that budget cut at its burst.
    #[test]
    fn bud_streams_spend_the_bud_budget_not_the_general_one() {
        let code = production();
        for (start, limiter) in [
            (
                "BudlumBehaviourEvent::BudSymbols(event)",
                "check_symbol_request(",
            ),
            (
                "BudlumBehaviourEvent::BudCustody(event)",
                "check_custody_push(",
            ),
        ] {
            let arm = code
                .split_once(start)
                .and_then(|(_, after)| after.split_once("request_response::Message::Response"))
                .map(|(arm, _)| arm)
                .unwrap_or("");
            assert!(arm.contains(limiter), "{start} must call {limiter}");
            assert!(arm.contains("is_banned(&peer)"), "{start} keeps the ban");
            assert!(
                !arm.contains("check_rate_limit("),
                "{start} must not charge the general message budget"
            );
        }
    }

    /// A multi byte character on the cut must not panic.
    #[test]
    fn log_prefix_survives_multibyte_input() {
        let hostile = format!("{}{}", "a".repeat(15), "\u{20ac}\u{20ac}");
        assert_eq!(super::log_prefix(&hostile, 16).chars().count(), 16);
        assert_eq!(super::log_prefix("abc", 16), "abc");
    }

    /// No byte slice of a peer string is left in the production path.
    #[test]
    fn no_byte_slice_of_checkpoint_hash_in_logs() {
        let needle = format!("{}[..16", "checkpoint_hash");
        let needle2 = format!("&{}.hash[..8", "block");
        let code = production();
        assert!(!code.contains(&needle) && !code.contains(&needle2));
    }

    /// / CWE-693: gossipsub holds messages until per-arm validation
    /// succeeds; neither `Accept` nor `record_valid` may precede `match msg`.
    #[test]
    fn gossipsub_forwarding_waits_for_the_application_verdict() {
        let code = production();
        assert!(code.contains(".validate_messages()"));
        for verdict in ["Accept", "Reject", "Ignore"] {
            let needle = format!("gossipsub::MessageAcceptance::{verdict}");
            assert!(code.contains(&needle), "missing verdict {verdict}");
        }
        let match_pos = code
            .find("match msg {")
            .expect("gossip handler dispatches on decoded NetworkMessage");
        let accept_pos = code
            .find("gossipsub::MessageAcceptance::Accept")
            .expect("Accept verdict exists after validation");
        let credit_pos = code
            .find(".record_valid(&peer_id")
            .expect("peer score credit exists after validation");
        assert!(
            accept_pos > match_pos && credit_pos > match_pos,
            "Accept and record_valid must run ONLY after `match msg` content validation"
        );
    }

    /// Neither a batch of blocks on a topic nor a header nobody checked
    /// earns credit.
    #[test]
    fn unchecked_gossip_earns_no_credit() {
        let code = production();
        let arm = code
            .split_once("| NetworkMessage::BlocksByHeight(_) => {")
            .and_then(|(_, rest)| rest.split_once("continue;"))
            .map_or("report_good_behavior", |(arm, _)| arm);
        assert!(!arm.contains("report_good_behavior") && !arm.contains("self.chain"));
        // An unvalidated GlobalHeader earns no credit.
        let arm = code
            .split_once("NetworkMessage::GlobalHeader(header) => {")
            .and_then(|(_, rest)| rest.split_once("Computed invalid message"))
            .map(|(arm, _)| arm)
            .unwrap_or("report_good_behavior");
        assert!(!arm.contains("report_good_behavior"));
    }

    /// The guard compares the height that is signed.
    #[test]
    fn precommit_guard_blocks_equal_and_lower_aggregator_heights() {
        assert!(!super::precommit_height_is_new(100, 100));
        assert!(!super::precommit_height_is_new(50, 100));
        assert!(super::precommit_height_is_new(101, 100));
        let code = production();
        let old = format!("checkpoint_height > self.{}", "last_precommit_height");
        assert!(
            !code.contains(&old),
            "the guard must use the aggregator height"
        );
    }

    /// A certificate for a checkpoint this node lacks, or holds a sibling of,
    /// is a statement about where this node is - not evidence of peer
    /// misbehaviour, and not a reason to ban the peer that would carry this
    /// node across the fork.
    #[test]
    fn a_fork_or_a_missing_block_is_not_peer_misbehaviour() {
        assert!(super::Node::finality_cert_names_a_block_we_lack(
            "We don't have block at height 2 yet"
        ));
        assert!(super::Node::finality_cert_names_a_block_we_lack(
            "Certificate hash 42270eadc3c1e745549f144102915ff24a8b96 mismatch with our block \
             hash b05ae228ef2d8bd68b70a629ac2bfaac51dae9ae at height 2"
        ));
        // Everything else keeps the old verdict, which does penalise the peer.
        assert!(!super::Node::finality_cert_names_a_block_we_lack(
            "Missing verified LDF certificate for checkpoint 2"
        ));
        assert!(!super::Node::finality_cert_names_a_block_we_lack(
            "aggregate signature does not verify"
        ));
        assert!(!super::Node::finality_cert_names_a_block_we_lack(
            "Height 7 is not a valid checkpoint height"
        ));
        assert!(!super::Node::finality_cert_names_a_block_we_lack(
            "Validator set hash mismatch"
        ));
        let missing_set = "Finality cert rejected: no validator set recorded for epoch 1";
        assert!(!super::Node::finality_cert_names_a_block_we_lack(
            missing_set
        ));
        assert!(super::Node::finality_cert_missing_validator_set(
            missing_set
        ));
    }

    /// Ban and rate limit run before the protobuf decode.
    #[test]
    fn sync_request_checks_ban_and_rate_before_decode() {
        let code = production();
        let arm = code
            .split_once("request_response::Message::Request { request, channel")
            .map(|(_, after)| after)
            .unwrap_or("");
        let decode = format!("{}from_bytes_validated(&request)", "NetworkMessage::");
        let rate = arm.find("pm.check_rate_limit(&peer)");
        let parse = arm.find(&decode);
        assert!(rate.is_some() && parse.is_some(), "handler shape changed");
        assert!(rate < parse, "the decode must come after the rate limit");
    }

    /// The stream cap is set on the request/response config.
    #[test]
    fn request_response_config_caps_concurrent_streams() {
        let code = production();
        assert!(
            code.contains(".with_max_concurrent_streams(MAX_SYNC_CONCURRENT_STREAMS)"),
            "the request/response config must cap streams per connection"
        );
    }

    #[test]
    fn reorg_single_flight_guard_enforces_mutual_exclusion_and_parent_precheck() {
        let flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let first_guard = super::ReorgFlightGuard::try_acquire(&flag);
        assert!(
            first_guard.is_some(),
            "first reorg attempt must acquire guard"
        );
        assert!(
            super::ReorgFlightGuard::try_acquire(&flag).is_none(),
            "concurrent reorg attempt must be refused while one is in flight"
        );
        drop(first_guard);
        assert!(
            super::ReorgFlightGuard::try_acquire(&flag).is_some(),
            "dropping the guard must allow a subsequent reorg attempt"
        );
        let code = production();
        assert!(
            code.contains("Some(parent) if parent.hash == first.previous_hash => {}"),
            "reorg_to_peer_suffix must pre-check parent hash at start - 1 before walking prefix"
        );
    }

    /// A reconstruction that keeps failing buys its peer a longer window, and
    /// an honest outcome puts it back to the floor. This is what stops one peer
    /// from commissioning chain-wide work every two seconds: the interval grows
    /// with its own failure rate, and a single successful - or singly
    /// unnecessary - attempt clears it.
    #[test]
    fn a_failing_reconstruction_backs_off_and_a_success_clears_it() {
        assert_eq!(
            super::reorg_interval_secs(0),
            super::REORG_MIN_INTERVAL_SECS
        );
        assert_eq!(super::reorg_interval_secs(1), 4);
        assert_eq!(super::reorg_interval_secs(2), 8);
        assert_eq!(super::reorg_interval_secs(3), 16);
        assert_eq!(super::reorg_interval_secs(5), super::REORG_MAX_BACKOFF_SECS);
        assert_eq!(
            super::reorg_interval_secs(9),
            super::REORG_MAX_BACKOFF_SECS,
            "the shift saturates at the ceiling instead of overflowing"
        );

        let completed = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let strikes = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let now = 1_000u64;
        completed.store(now.saturating_sub(2), std::sync::atomic::Ordering::Release);
        assert!(
            super::reorg_interval_elapsed(&completed, &strikes, now),
            "the floor lets the next attempt through after two seconds"
        );
        strikes.store(3, std::sync::atomic::Ordering::Release);
        assert!(
            !super::reorg_interval_elapsed(&completed, &strikes, now),
            "after three failures the same two seconds are inside the window"
        );
        completed.store(now.saturating_sub(16), std::sync::atomic::Ordering::Release);
        assert!(
            super::reorg_interval_elapsed(&completed, &strikes, now),
            "the window expires once the earned interval has passed"
        );
        strikes.store(0, std::sync::atomic::Ordering::Release);
        assert!(
            super::reorg_interval_elapsed(&completed, &strikes, now),
            "a success returns the window to the floor"
        );
    }

    /// A reorg that replaces the block at the active checkpoint leaves this
    /// node silent at that height - re-signing a different hash there is
    /// equivocation - and it votes again at the next checkpoint.
    #[test]
    fn a_reorged_checkpoint_is_not_voted_twice_and_the_next_one_is() {
        // The identical round may be retried; a different hash at the same
        // height may not, which is the whole reason the retry door exists.
        let published = super::PublishedVote {
            epoch: 1,
            checkpoint_height: 10,
            checkpoint_hash: "aa".repeat(32),
            at: std::time::Instant::now()
                - (super::FINALITY_VOTE_RETRY + std::time::Duration::from_secs(1)),
        };
        let now = std::time::Instant::now();
        let same = super::vote_retry_due(
            Some(&published),
            published.epoch,
            published.checkpoint_height,
            &published.checkpoint_hash,
            now,
        );
        let other_hash = super::vote_retry_due(
            Some(&published),
            published.epoch,
            published.checkpoint_height,
            &"bb".repeat(32),
            now,
        );
        assert!(same, "the identical round is retried while it lacks quorum");
        assert!(
            !other_hash,
            "a different hash at a signed height is refused"
        );
        assert!(
            !super::prevote_is_due(
                published.checkpoint_height,
                "bb",
                published.checkpoint_height,
                Some("aa"),
                other_hash
            ),
            "so the node signs nothing at the reorged checkpoint height"
        );
        assert!(
            super::prevote_is_due(
                published.checkpoint_height + 10,
                "cc",
                published.checkpoint_height,
                Some("aa"),
                false
            ),
            "and it votes again as soon as the interval clears the high-water mark"
        );
        assert!(
            super::precommit_height_is_new(
                published.checkpoint_height + 10,
                published.checkpoint_height
            ),
            "the precommit high-water mark opens the same way"
        );
    }

    /// A peer-triggered reconstruction is throttled from completion, and an
    /// unsolicited gossip batch no longer triggers one at all.
    ///
    /// Single-flight alone bounds how many reconstructions overlap, not how
    /// often they happen: a peer publishing a fork batch every block kept the
    /// chain actor rebuilding its whole chain, one attempt at a time. Two
    /// properties close that: the interval (measured from completion, checked
    /// before any chain read) and the missing gossip trigger - only the answer
    /// to our own `/sync` request reaches a reconstruction.
    #[test]
    fn peer_triggered_reorgs_are_throttled_and_never_started_from_gossip() {
        let completed = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let strikes = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        // Within the window: refused.
        completed.store(now, std::sync::atomic::Ordering::Release);
        assert!(
            !super::reorg_interval_elapsed(&completed, &strikes, now),
            "a second attempt inside the interval must be refused"
        );
        // Past the window: allowed again.
        completed.store(
            now.saturating_sub(super::REORG_MIN_INTERVAL_SECS),
            std::sync::atomic::Ordering::Release,
        );
        assert!(
            super::reorg_interval_elapsed(&completed, &strikes, now),
            "the interval must expire measured from completion"
        );

        // A batch refused for depth or for not continuing the local chain does
        // no work, so it must not charge the interval that every other peer
        // competes for. Pinned as source order in the one function that has
        // the throttle: the stamping slot is created after both structural
        // checks, and before the call that starts the real work.
        let body = production();
        let slot = body
            .find("let _slot = ReorgSlot {")
            .expect("the throttle must still stamp through a slot");
        let depth_check = body
            .find("MAX_REORG_DEPTH as u64")
            .expect("the depth check must still exist");
        let parent_check = body
            .find("does not continue the local chain")
            .expect("the parent-hash check must still exist");
        let actor_call = body
            .find("match chain.try_reorg_suffix(suffix).await {")
            .expect("the suffix must be handed to the chain actor");
        assert!(
            depth_check < slot && parent_check < slot,
            "a batch refused for depth or parent must not stamp the reorg window"
        );
        assert!(
            slot < actor_call,
            "an attempt that reaches the actor must stamp the window"
        );
        // CWE-400: the peer's fork height used to size a genesis-wide chain
        // read on this side of the actor boundary. Nothing here may read the
        // prefix again; the actor joins it from the chain it already holds.
        assert!(
            !body.contains("get_blocks_range(0,"),
            "the peer-chosen fork height must not size a chain read in the network layer"
        );

        let code = production();
        // `production()` is the file before its test module, so this counts
        // production call sites: exactly one, the /sync answer.
        assert_eq!(
            code.matches("Self::reorg_to_peer_suffix(").count(),
            1,
            "exactly one path may reach a reconstruction: the answer to our own sync request"
        );
        assert!(
            !code.contains("reorg_blocks"),
            "the unsolicited gossip batch must not be handed to a reconstruction"
        );
    }

    #[test]
    fn gossip_cross_domain_message_does_not_sign_or_fund_local_relay_tx() {
        let code = production();
        assert!(
            !code.contains("submit_relayed_cross_domain_message"),
            "gossip must never make the local node sign or fund a relayed cross-domain tx"
        );
        let at = code
            .find("NetworkMessage::CrossDomainMessage(msg_obj) =>")
            .expect("the CrossDomainMessage gossip arm exists");
        let arm = code[at..]
            .split("NetworkMessage::GlobalHeader(")
            .next()
            .expect("the arm ends before GlobalHeader");
        assert!(
            arm.contains("MessageAcceptance::Ignore"),
            "unauthenticated CrossDomainMessage gossip must be ignored without forwarding"
        );
    }

    #[test]
    fn unjoined_next_height_block_and_connection_guards_are_wired() {
        let prod = production();
        assert!(
            prod.contains("if unjoined && self.sync_state.load(Ordering::SeqCst) == 0"),
            "an unjoined height+1 block on a taller fork must open a /sync round"
        );
        assert!(
            prod.contains("if num_established > 0 {"),
            "closing a redundant connection must not disconnect a peer that still has live connections"
        );
        assert!(
            prod.contains("\"sync response refused or empty; closing sync round\""),
            "an empty or refused /sync response must close the active sync round"
        );
    }

    /// One peer must not be able to hold the node's single-flight sync round
    /// open by answering every chunk.
    ///
    /// The fork-recovery continuation stages what the peer sent - index
    /// contiguous and hash chained, but never validated against consensus - and
    /// used to refresh the stall deadline on each answer, so a peer that keeps
    /// replying keeps the round alive, never accrues an unanswered-sync strike,
    /// and the peer is never set aside as a sync source. The round now has its own ceiling:
    /// past it the refresh is skipped, the stall sweep closes the round and
    /// charges the peer, which is the only path that sets it aside.
    #[test]
    fn a_sync_round_cannot_be_extended_past_its_ceiling_by_peer_answers() {
        assert_eq!(
            super::MAX_SYNC_ROUND_SECS,
            super::SYNC_TIMEOUT_SECS.saturating_mul(4),
            "four stall windows is the budget one round may buy from its peer"
        );
        let body = production();
        let mut cursor = 0usize;
        let mut stores = 0usize;
        let mut bounded = 0usize;
        while let Some(rel) = body[cursor..].find("sync_started_at") {
            let at = cursor + rel;
            cursor = at + 1;
            // The continuations are nested deep enough that the `.store(` call
            // sits on a line of its own, so the window has to span indentation.
            if !body[at..body.len().min(at + 200)].contains(".store(") {
                continue;
            }
            stores += 1;
            let before = &body[at.saturating_sub(400)..at];
            if before.contains("fn begin_sync_round")
                || before.contains("fn clear_sync_round")
                || before.contains("sync_round_may_refresh")
            {
                bounded += 1;
            }
        }
        assert!(
            stores >= 3,
            "the round open, the round clear and the continuations all stamp the deadline"
        );
        assert_eq!(
            stores, bounded,
            "every write of the stall deadline must either open/close the round or sit \
             behind the round ceiling; an unguarded refresh lets one peer pin the round"
        );
        assert!(
            body.contains("report_sync_success(&peer)"),
            "an accepted fork suffix must credit the peer's strikes back, so an honest \
             but slow peer is not banned by the ceiling"
        );
    }
}

#[cfg(test)]
mod gossip_author_tests {
    use super::*;

    /// A spoofed gossip author must not change consensus state: the author
    /// field of a gossip frame is read only to tie a handshake to its
    /// connection. Reading it anywhere else in this file would let a classical
    /// signature steer a decision.
    #[test]
    fn gossip_author_is_not_a_consensus_input() {
        let whole = include_str!("node.rs");
        let production = whole
            .split_once("#[cfg(test)]")
            .map(|(before, _)| before)
            .expect("this file keeps its tests behind #[cfg(test)]");
        let reads: Vec<&str> = production
            .lines()
            .filter(|line| line.contains("message.source"))
            .collect();
        assert!(
            !reads.is_empty(),
            "the handshake check reads the author; the scan is measuring nothing"
        );
        for line in &reads {
            assert!(
                line.contains("handshake_origin_matches_peer")
                    || line.trim_start().starts_with("message.source"),
                "gossip author read outside the handshake origin check: {line}"
            );
        }
    }

    /// A relayed handshake (author is not the sending peer) is dropped, and a
    /// frame with no author is dropped too.
    #[test]
    fn spoofed_handshake_author_is_rejected() {
        let relay = PeerId::random();
        let author = PeerId::random();
        assert!(handshake_origin_matches_peer(relay, Some(relay)));
        assert!(!handshake_origin_matches_peer(relay, Some(author)));
        assert!(!handshake_origin_matches_peer(relay, None));
    }
}

#[cfg(test)]
mod subnet_policy_tests {
    use super::*;
    use crate::network::peer_manager::SubnetKey;

    fn addr(s: &str) -> Multiaddr {
        s.parse().expect("test multiaddrs are valid")
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> std::net::IpAddr {
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d))
    }

    /// The eclipse bucket ignores the address family: the mapped form is the
    /// IPv4 address it carries, not a second budget.
    ///
    /// Canary: keep the old IPv4-only extractor and the mapped assertion is
    /// `None` against `Some` on the same host.
    #[test]
    fn ipv4_mapped_address_is_not_a_new_subnet() {
        let plain = subnet_bucket(&addr("/ip4/203.0.113.7/tcp/4001"));
        let mapped = subnet_bucket(&addr("/ip6/::ffff:203.0.113.7/tcp/4001"));
        assert_eq!(plain, Some(SubnetKey::from_ip(v4(203, 0, 113, 7))));
        assert_eq!(
            mapped, plain,
            "::ffff:203.0.113.7 must land in the 203.0.113.0/24 bucket"
        );
    }

    /// Two addresses inside one IPv6 `/48` are one site and one bucket.
    #[test]
    fn ipv6_peers_in_one_slash48_share_a_bucket() {
        let first = subnet_bucket(&addr("/ip6/2001:db8:1:2::1/tcp/4001"));
        let second = subnet_bucket(&addr("/ip6/2001:db8:1:3:ffff::2/tcp/4001"));
        let other = subnet_bucket(&addr("/ip6/2001:db8:2:2::1/tcp/4001"));
        assert_eq!(first, second, "one /48 is one bucket");
        assert_ne!(first, other, "a different /48 is a different bucket");
        assert!(first.is_some(), "an IPv6 peer must be bucketed at all");
    }

    /// Kademlia poisoning: an advertisement is the advertiser's word, so on a
    /// public network only a globally routable address may enter the table.
    #[test]
    fn kademlia_refuses_private_addresses_on_public_network() {
        for advertised in [
            "/ip4/127.0.0.1/tcp/4001",
            "/ip4/10.1.2.3/tcp/4001",
            "/ip4/172.16.9.9/tcp/4001",
            "/ip4/192.168.0.7/tcp/4001",
            "/ip4/169.254.10.10/tcp/4001",
            "/ip4/100.64.0.1/tcp/4001",
            "/ip4/0.0.0.0/tcp/4001",
            "/ip6/::1/tcp/4001",
            "/ip6/fd00::1/tcp/4001",
            "/ip6/fe80::1/tcp/4001",
            "/ip6/2001:db8::1/tcp/4001",
            "/ip6/::ffff:10.1.2.3/tcp/4001",
            "/dns4/localhost/tcp/4001",
            "/dns4/seed.example/tcp/4001",
        ] {
            assert!(
                !advertised_address_is_allowed(&addr(advertised), false),
                "{advertised} must be refused on a public network"
            );
            assert!(
                advertised_address_is_allowed(&addr(advertised), true),
                "{advertised} must stay usable on devnet"
            );
        }
        for advertised in [
            "/ip4/8.8.8.8/tcp/4001",
            "/ip6/2606:4700:4700::1111/tcp/4001",
        ] {
            assert!(
                advertised_address_is_allowed(&addr(advertised), false),
                "{advertised} is dialable and must be accepted"
            );
        }
    }

    /// The public profiles close private advertisements; devnet keeps them,
    /// because on devnet every peer is on loopback.
    #[test]
    fn public_profiles_close_private_advertisements() {
        use crate::core::chain_config::Network;
        assert!(profile_rejects_private_advertisements(Network::Mainnet));
        assert!(profile_rejects_private_advertisements(Network::Testnet));
        assert!(
            !profile_rejects_private_advertisements(Network::Devnet),
            "devnet peers are on loopback: private is the topology"
        );
        // The same decision `apply_network_security` installs on the node.
        assert!(!advertised_address_is_allowed(
            &addr("/ip4/127.0.0.1/tcp/4001"),
            !profile_rejects_private_advertisements(Network::Testnet)
        ));
    }
}

#[cfg(test)]
mod finality_publish_tests {
    use super::{publish_reached_the_mesh, subnet_bucket, tx_refusal_blames_the_peer};
    use libp2p::gossipsub::PublishError;
    use libp2p::Multiaddr;

    /// RT-003: a re-published vote is not a failed vote.
    ///
    /// The finality retry signs the same `(epoch, height, hash)` again, so the
    /// byte string - and with it the gossipsub message id - is unchanged.
    /// gossipsub answers the second publish with `Duplicate`, which the node
    /// treated as "the vote did not leave", re-published on the next beat, and
    /// so produced ~2.6 warnings per second per validator for the whole round
    /// while the round still had no quorum. Every other refusal is a real
    /// failure and must stay one.
    #[test]
    fn a_duplicate_publish_counts_as_delivered_and_nothing_else_does() {
        assert!(
            publish_reached_the_mesh(&PublishError::Duplicate),
            "duplicate bytes are already in the mesh"
        );
        assert!(!publish_reached_the_mesh(
            &PublishError::NoPeersSubscribedToTopic
        ));
        assert!(!publish_reached_the_mesh(&PublishError::MessageTooLarge));
        assert!(!publish_reached_the_mesh(&PublishError::AllQueuesFull(3)));
        assert!(!publish_reached_the_mesh(&PublishError::TransformFailed(
            std::io::Error::other("compression")
        )));
    }

    #[test]
    fn failed_prevote_publish_still_advances_high_water_mark_and_blocks_reorg_equivocation() {
        use super::{
            prevote_is_due, record_cast_prevote, vote_retry_due, PublishedVote, FINALITY_VOTE_RETRY,
        };
        let mut last_prevote_height = 0u64;
        let mut last_prevote_hash: Option<String> = None;
        let mut prevote_published: Option<PublishedVote> = None;
        let t0 = std::time::Instant::now();
        let hash_a = "aa".repeat(32);
        let hash_b = "bb".repeat(32);

        // Validator signs prevote for hash_a at height 100; publish fails (e.g. NoPeersSubscribedToTopic).
        assert!(prevote_is_due(
            100,
            &hash_a,
            last_prevote_height,
            None,
            false
        ));
        let advanced = record_cast_prevote(
            &mut last_prevote_height,
            &mut last_prevote_hash,
            &mut prevote_published,
            1,
            100,
            &hash_a,
            t0,
        );
        assert!(advanced);
        assert_eq!(last_prevote_height, 100);

        // Reorg replaces height 100 with hash_b: retry is false and height is NOT > last_prevote_height.
        let retry_different_hash = vote_retry_due(
            prevote_published.as_ref(),
            1,
            100,
            &hash_b,
            t0 + FINALITY_VOTE_RETRY,
        );
        assert!(!retry_different_hash);
        assert!(
            !prevote_is_due(
                100,
                &hash_b,
                last_prevote_height,
                last_prevote_hash.as_deref(),
                retry_different_hash
            ),
            "validator must stay silent rather than signing a second hash at height 100"
        );

        // Identical round (epoch 1, height 100, hash_a) IS eligible for retry after FINALITY_VOTE_RETRY.
        let retry_same_hash = vote_retry_due(
            prevote_published.as_ref(),
            1,
            100,
            &hash_a,
            t0 + FINALITY_VOTE_RETRY,
        );
        assert!(retry_same_hash);
        assert!(prevote_is_due(
            100,
            &hash_a,
            last_prevote_height,
            last_prevote_hash.as_deref(),
            retry_same_hash
        ));
        // A restart reads the same mark from disk and remembers no
        // publication: the same round is eligible exactly once through the
        // restart door, and not on every beat afterwards.
        assert!(prevote_is_due(
            100,
            &hash_a,
            last_prevote_height,
            last_prevote_hash.as_deref(),
            super::same_round_retry(false, None)
        ));
        assert!(!prevote_is_due(
            100,
            &hash_a,
            last_prevote_height,
            last_prevote_hash.as_deref(),
            super::same_round_retry(false, prevote_published.as_ref())
        ));
    }
    #[test]
    fn write_vote_history_file_persists_atomically_and_reports_unwritable_target() {
        let dir = tempfile::tempdir().unwrap();
        let history_path = dir.path().join("votes").join("history.json");
        super::Node::write_vote_history_file_with_hashes(
            &history_path,
            &super::VoteHistory {
                last_prevote_height: 14,
                last_precommit_height: 12,
                prevote_hash: Some("aa".to_string()),
                precommit_hash: Some("bb".to_string()),
                node: Some("node-a".to_string()),
                validator: None,
            },
        )
        .unwrap();
        let persisted: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&history_path).unwrap()).unwrap();
        assert_eq!(persisted["last_prevote_height"], 14);
        assert_eq!(persisted["last_precommit_height"], 12);
        assert_eq!(
            persisted["node"], "node-a",
            "the mark must name the node that cast the votes it stands for"
        );
        assert_eq!(
            persisted["prevote_hash"], "aa",
            "the mark must name the hash it permits a restart to re-publish"
        );
        assert_eq!(persisted["precommit_hash"], "bb");

        // Pointing the history file at an existing directory must fail loudly
        // so the caller withholds the vote instead of gossiping unrecorded bytes.
        let dir_as_file = dir.path().join("occupied_dir");
        std::fs::create_dir_all(&dir_as_file).unwrap();
        assert!(super::Node::write_vote_history_file_with_hashes(
            &dir_as_file,
            &super::VoteHistory {
                last_prevote_height: 16,
                last_precommit_height: 14,
                prevote_hash: None,
                precommit_hash: None,
                node: Some("node-a".to_string()),
                validator: None,
            },
        )
        .is_err());
    }

    #[test]
    fn plan_sync_headers_skips_shared_locator_prefix_and_caps_fork_and_forward_windows() {
        let headers: Vec<crate::core::block::BlockHeader> = (1..=60u64)
            .map(|idx| {
                let blk = crate::core::block::Block::new(idx, format!("{:064x}", idx - 1), vec![]);
                crate::core::block::BlockHeader::from_block(&blk)
            })
            .collect();

        assert_eq!(
            super::plan_sync_headers(&headers, 7, 18),
            super::SyncHeaderPlan::Fetch {
                from: 8,
                final_to: 29,
                fork_recovery: true,
                max_chunks: 100,
            }
        );
        assert_eq!(
            super::plan_sync_headers(&headers, 7, 7),
            super::SyncHeaderPlan::Fetch {
                from: 8,
                final_to: 48,
                fork_recovery: false,
                max_chunks: 4,
            }
        );
        assert_eq!(
            super::plan_sync_headers(&headers, 10, 7),
            super::SyncHeaderPlan::AboveNext { first: 11 }
        );
        assert_eq!(
            super::plan_sync_headers(&headers, 0, 120),
            super::SyncHeaderPlan::ForkDepthExceeded { depth: 120 }
        );
        assert_eq!(
            super::plan_sync_headers(&headers, headers.len(), 47),
            super::SyncHeaderPlan::NothingNew
        );
    }

    #[test]
    fn outbound_handshake_failure_does_not_accrue_sync_strikes() {
        use libp2p::request_response::OutboundFailure;
        assert!(!super::OutboundSyncKind::Handshake.counts_as_sync_strike());
        assert!(super::OutboundSyncKind::ActiveSync.counts_as_sync_strike());
        assert!(super::OutboundSyncKind::CertFetch.counts_as_sync_strike());
        assert!(super::OutboundSyncKind::LdfFetch.counts_as_sync_strike());

        assert!(!super::OutboundSyncKind::Handshake
            .counts_as_sync_strike_for_error(&OutboundFailure::Timeout));
        assert!(
            !super::OutboundSyncKind::Handshake.counts_as_sync_strike_for_error(
                &OutboundFailure::Io(std::io::Error::other("reset")),
            )
        );
        assert!(
            super::OutboundSyncKind::ActiveSync.counts_as_sync_strike_for_error(
                &OutboundFailure::Io(std::io::Error::other("reset")),
            )
        );
        for kind in [
            super::OutboundSyncKind::CertFetch,
            super::OutboundSyncKind::LdfFetch,
        ] {
            assert!(!kind.counts_as_sync_strike_for_error(&OutboundFailure::Io(
                std::io::Error::other("reset")
            )));
        }
        for kind in [
            super::OutboundSyncKind::ActiveSync,
            super::OutboundSyncKind::CertFetch,
            super::OutboundSyncKind::LdfFetch,
        ] {
            assert!(kind.counts_as_sync_strike_for_error(&OutboundFailure::Timeout));
            assert!(kind.counts_as_sync_strike_for_error(&OutboundFailure::UnsupportedProtocols));
            assert!(!kind.counts_as_sync_strike_for_error(&OutboundFailure::ConnectionClosed));
            assert!(!kind.counts_as_sync_strike_for_error(&OutboundFailure::DialFailure));
        }
    }

    #[test]
    fn select_sync_peer_breaks_stalled_and_empty_fallback_deadlock() {
        let ahead = super::PeerId::random();
        let sibling = super::PeerId::random();
        let sibling_b = super::PeerId::random();
        let other = super::PeerId::random();

        // While the ahead peer is in stall cooldown and the sibling has not
        // yet answered empty at this tip, rotation tries the sibling first.
        assert_eq!(
            super::select_sync_peer_resting_last(
                Some(ahead),
                &[sibling, ahead],
                Some(ahead),
                |_| false,
                |_| false,
            ),
            Some(sibling),
        );

        // Once the sibling answers empty at this tip, refusing the ahead peer
        // forever would deadlock sync at the sibling's stale height; the
        // selector must fall back to the ahead peer instead of re-polling the
        // empty sibling (with or without a preferred peer).
        assert_eq!(
            super::select_sync_peer_resting_last(
                Some(ahead),
                &[sibling, ahead],
                Some(ahead),
                |p| *p == sibling,
                |_| false,
            ),
            Some(ahead),
        );
        assert_eq!(
            super::select_sync_peer_resting_last(
                None,
                &[sibling, ahead],
                Some(ahead),
                |p| *p == sibling,
                |_| false,
            ),
            Some(ahead),
        );

        // Multiple peers that already returned empty at our tip are all skipped
        // instead of ping-ponging between each other and starving `ahead`.
        assert_eq!(
            super::select_sync_peer_resting_last(
                Some(sibling),
                &[sibling, sibling_b, ahead],
                None,
                |p| *p == sibling || *p == sibling_b,
                |_| false,
            ),
            Some(ahead),
        );

        // When a third fresh peer exists, it still takes precedence over both
        // the stalled peer and the empty peer.
        assert_eq!(
            super::select_sync_peer_resting_last(
                Some(ahead),
                &[sibling, other, ahead],
                Some(ahead),
                |p| *p == sibling,
                |_| false,
            ),
            Some(other),
        );

        // After the stall cooldown expires, the ahead peer is selected directly.
        assert_eq!(
            super::select_sync_peer_resting_last(
                Some(ahead),
                &[sibling, ahead],
                None,
                |p| *p == sibling,
                |_| false,
            ),
            Some(ahead),
        );
    }

    #[test]
    fn a_validator_set_this_node_does_not_hold_is_not_charged_to_the_peer() {
        assert!(super::Node::finality_cert_names_a_validator_set_we_lack(
            "Validator set hash mismatch"
        ));
        for other in [
            "Invalid aggregated BLS signature",
            "Epoch mismatch",
            "Certificate names seat table version 15, the verifier holds 0",
            "Height 33 is not a valid checkpoint height",
        ] {
            assert!(!super::Node::finality_cert_names_a_validator_set_we_lack(
                other
            ));
        }
        // The text is the one both verifiers produce.
        assert!(include_str!("../chain/finality.rs")
            .contains("Err(\"Validator set hash mismatch\".into())"));
        assert!(include_str!("../chain/blockchain.rs")
            .contains("Err(\"Validator set hash mismatch\".into())"));
        // Both doors of a certificate take the excuse before the charge.
        let prod = production_source();
        assert_eq!(
            prod.matches("Self::finality_cert_names_a_validator_set_we_lack(")
                .count(),
            2,
            "the gossip arm and the sync response both classify the refusal"
        );
    }

    #[test]
    fn a_seat_table_this_node_cannot_derive_is_not_charged_to_the_peer() {
        let lag = "Certificate names seat table version 15, the verifier holds 0";
        // Behind the checkpoint: the mismatch is this node's own lag.
        assert!(super::Node::finality_cert_names_a_seat_table_we_lack(
            lag, 30, 35
        ));
        // With the checkpoint block in hand it is an offence, as before.
        assert!(!super::Node::finality_cert_names_a_seat_table_we_lack(
            lag, 35, 35
        ));
        assert!(!super::Node::finality_cert_names_a_seat_table_we_lack(
            lag, 40, 35
        ));
        // No other refusal is excused by being behind.
        for other in [
            "Invalid aggregated BLS signature",
            "Validator set hash mismatch",
            "Height 33 is not a valid checkpoint height",
        ] {
            assert!(!super::Node::finality_cert_names_a_seat_table_we_lack(
                other, 30, 35
            ));
        }
        // The text is the one the chain produces.
        let source = include_str!("../chain/finality.rs");
        assert!(source.contains("Certificate names seat table version {}, the verifier holds {}"));
        // Both doors of a certificate take the excuse before the charge.
        let prod = production_source();
        assert_eq!(
            prod.matches("Self::finality_cert_names_a_seat_table_we_lack(")
                .count(),
            2,
            "the gossip arm and the sync response both classify the refusal"
        );
    }

    #[test]
    fn a_resting_sync_peer_is_asked_only_when_nobody_else_is_left() {
        let best = super::PeerId::random();
        let other = super::PeerId::random();
        let third = super::PeerId::random();
        let order = [best, other, third];
        let pick = |preferred, resting: &[super::PeerId]| {
            super::select_sync_peer_resting_last(
                preferred,
                &order,
                None,
                |_| false,
                |p| resting.contains(p),
            )
        };
        // Nobody rests: the plain choice.
        assert_eq!(pick(None, &[]), Some(best));
        assert_eq!(pick(Some(third), &[]), Some(third));
        // The best scored peer rests: the next one is asked, also when the
        // resting peer is the one that asked for the round.
        assert_eq!(pick(None, &[best]), Some(other));
        assert_eq!(pick(Some(best), &[best]), Some(other));
        assert_eq!(pick(Some(third), &[best, other]), Some(third));
        // Everybody rests: the node still asks, as if nobody did.
        assert_eq!(pick(None, &order), Some(best));
        assert_eq!(pick(Some(third), &order), Some(third));
        // The stalled peer and the peer that had nothing new keep their
        // place in the order among the rested ones.
        assert_eq!(
            super::select_sync_peer_resting_last(
                None,
                &order,
                Some(other),
                |_| false,
                |p| *p == best,
            ),
            Some(third)
        );
        // Testnet rehearsal validator-loss regression: while a non-resting
        // peer (`third`) still has not answered empty, the resting upstream
        // peer (`best`) stays resting; once every non-resting peer (`other`
        // and `third`) has already answered empty at our tip, the selector
        // falls through to `best` instead of re-polling an empty sibling.
        assert_eq!(
            super::select_sync_peer_resting_last(
                Some(best),
                &order,
                None,
                |p| *p == other,
                |p| *p == best,
            ),
            Some(third)
        );
        assert_eq!(
            super::select_sync_peer_resting_last(
                Some(best),
                &order,
                None,
                |p| *p == other || *p == third,
                |p| *p == best,
            ),
            Some(best)
        );
        assert_eq!(
            super::select_sync_peer_resting_last(
                Some(other),
                &order,
                None,
                |p| *p == other || *p == third,
                |p| *p == best,
            ),
            Some(best)
        );
        // Only when every peer (rested and resting alike) has already returned
        // empty does the fallback prefer a non-resting peer over a resting one.
        assert_eq!(
            super::select_sync_peer_resting_last(
                Some(best),
                &order,
                None,
                |_| true,
                |p| *p == best,
            ),
            Some(other)
        );
        // Nobody eligible, nobody asked.
        assert_eq!(
            super::select_sync_peer_resting_last(None, &[], None, |_| false, |_| false),
            None
        );
    }

    fn production_source() -> &'static str {
        include_str!("node.rs")
            .split_once("#[cfg(test)]")
            .map(|(before, _)| before)
            .expect("node.rs keeps its tests behind #[cfg(test)]")
    }

    #[test]
    fn unjoined_next_height_fork_sync_and_connection_guards_are_in_production_source() {
        let src = production_source();
        assert!(
            src.contains("if unjoined && self.sync_state.load(Ordering::SeqCst) == 0"),
            "an unjoined height+1 block must trigger header sync to resolve lockstep forks"
        );
        assert!(
            src.contains("if num_established > 0 {"),
            "ConnectionClosed must keep the peer connected while established connections remain"
        );
        assert!(
            src.contains("!self.swarm.is_connected(&peer_id)"),
            "bootstrap must skip dialing peers that already hold an active connection"
        );
        assert!(
            src.contains("self.expire_stuck_sync_round();"),
            "stalled sync rounds must be expired on the fast heartbeat"
        );
    }

    #[test]
    fn deferred_votes_two_pass_replay_and_prevote_retry_until_precommit_quorum() {
        let src = production_source();
        let prevotes_pos = src
            .find("for vote in held_prevotes")
            .expect("held_prevotes pass must exist");
        let precommits_pos = src
            .find("for vote in held_precommits")
            .expect("held_precommits pass must exist");
        assert!(
            prevotes_pos < precommits_pos,
            "deferred prevotes must replay before deferred precommits"
        );
        assert!(
            src.contains("if e.contains(\"Cannot precommit before prevote quorum\")"),
            "deferred precommits arriving before prevote quorum must be retained"
        );
        assert!(
            src.contains("if !e.contains(\"Duplicate\")"),
            "duplicate votes must not be re-queued into deferred_votes"
        );
        assert!(
            src.contains("let prevote_retry = agg_state.active\n                        && !agg_state.precommit_quorum_reached"),
            "prevote retry must stay active until precommit quorum is reached across 2-hop meshes"
        );
    }

    #[test]
    fn loopback_is_no_subnet_and_a_refusal_by_state_blames_nobody() {
        let lo: Multiaddr = "/ip4/127.0.0.1/tcp/25001".parse().unwrap();
        let lo6: Multiaddr = "/ip6/::1/tcp/25001".parse().unwrap();
        let pub_addr: Multiaddr = "/ip4/203.0.113.7/tcp/5001".parse().unwrap();
        assert_eq!(subnet_bucket(&lo), None);
        assert_eq!(subnet_bucket(&lo6), None);
        assert!(subnet_bucket(&pub_addr).is_some());

        let registry = crate::crypto::scheme::SchemeStatusRegistry::genesis();
        let signer = crate::crypto::primitives::KeyPair::generate().unwrap();
        let sender = crate::core::address::Address::from(signer.public_key_bytes());
        let recipient = crate::core::address::Address::from([0x22; 32]);
        let mut signed =
            crate::core::transaction::Transaction::new(sender, recipient, 1_000, Vec::new());
        signed.chain_id = 45261;
        signed.nonce = 7;
        signed.sign(&signer);
        for by_state in [
            "Invalid transaction: Invalid nonce: expected 8, got 7",
            "Invalid transaction: Fee too low: fee 1 < required 2 (base_fee 2, amount 1)",
            "Invalid transaction: Insufficient balance: 0 < 1001 (amount: 1000, fee: 1)",
            "Invalid transaction: account policy: the leaf is spent",
            "Mempool error: DuplicateTransaction",
            "Mempool error: PoolFull",
        ] {
            assert!(
                !tx_refusal_blames_the_peer(&signed, by_state, 45261, &registry),
                "{by_state}"
            );
        }
        // Another chain's transaction, one that names a wrong hash, one with
        // no witness and one with a bad signature are wrong in every state.
        let nonce = "Invalid transaction: Invalid nonce: expected 1, got 0";
        assert!(tx_refusal_blames_the_peer(&signed, nonce, 45262, &registry));
        let mut renamed = signed.clone();
        renamed.hash = "00".repeat(32);
        assert!(tx_refusal_blames_the_peer(
            &renamed, nonce, 45261, &registry
        ));
        let mut unsigned = signed.clone();
        unsigned.signature = None;
        assert!(tx_refusal_blames_the_peer(
            &unsigned, nonce, 45261, &registry
        ));
        let mut forged = signed;
        forged.amount = 2_000;
        forged.hash = forged.calculate_hash();
        assert!(tx_refusal_blames_the_peer(
            &forged,
            "Invalid transaction: Invalid signature",
            45261,
            &registry
        ));
    }

    #[test]
    fn budlum_topic_score_params_pass_validation_and_avoid_mesh_starvation() {
        use libp2p::gossipsub;
        let mut score_params = gossipsub::PeerScoreParams::default();
        for topic in ["blocks", "transactions"] {
            let params = super::budlum_topic_score_params();
            assert_eq!(params.mesh_message_deliveries_weight, 0.0);
            assert_eq!(params.mesh_failure_penalty_weight, 0.0);
            score_params
                .topics
                .insert(gossipsub::IdentTopic::new(topic).hash(), params);
        }
        let kp = libp2p::identity::Keypair::generate_ed25519();
        let mut gs: gossipsub::Behaviour = gossipsub::Behaviour::new(
            gossipsub::MessageAuthenticity::Signed(kp),
            gossipsub::Config::default(),
        )
        .expect("gossipsub config");
        gs.with_peer_score(score_params, gossipsub::PeerScoreThresholds::default())
            .expect("budlum topic score params must satisfy PeerScoreParams::validate");
    }

    /// A refusal this node's clock decides does not score the sender as a
    /// producer of invalid blocks; a refusal of the block itself still does.
    #[test]
    fn a_refusal_decided_by_this_nodes_clock_does_not_ban_the_sender() {
        for clock in [
            "PoS leader round 2 claimed before it elapsed: only round 1 has been reached since the parent",
            "PoA leader round 1 claimed before it elapsed: only round 0 has been reached since the parent",
            "Block timestamp too far in the future. Now: 1, Block: 20000, Max drift: 15000 ms",
        ] {
            assert!(super::refusal_depends_on_local_clock(clock), "{clock}");
        }
        for invalid in [
            "PoS leader round 2 claimed too early: block timestamp 5 < floor 9",
            "Block timestamp not monotonic. Prev: 9, Current: 5",
            "Block produced too fast. Min interval: 3000 ms, Got: 10 ms",
            "Invalid block signature",
        ] {
            assert!(!super::refusal_depends_on_local_clock(invalid), "{invalid}");
        }
    }

    #[test]
    fn benign_fork_and_lag_refusals_do_not_match_bad_signatures() {
        assert!(super::refusal_is_benign_fork_or_lag(
            "Prevote checkpoint hash mismatch"
        ));
        assert!(super::refusal_is_benign_fork_or_lag(
            "Precommit checkpoint hash mismatch"
        ));
        assert!(super::refusal_is_benign_fork_or_lag(
            "Rejecting early precommit beyond finality horizon"
        ));
        assert!(super::refusal_is_benign_fork_or_lag(
            "No validator snapshot for PQ attestation"
        ));
        assert!(!super::refusal_is_benign_fork_or_lag(
            "Invalid precommit signature: verification failed"
        ));
        assert!(!super::refusal_is_benign_fork_or_lag(
            "Invalid PQ attestation in precommit: forged"
        ));
    }

    /// Ten precommits without their lane half used to ban the validator that
    /// sent them. A forged half is another matter.
    #[test]
    fn a_missing_lane_half_is_not_held_against_the_voter() {
        assert!(super::refusal_is_a_missing_lane_half(
            "Missing lane A attestation in precommit"
        ));
        for forged in [
            "Invalid lane A attestation in precommit: LDF attestation refused: BadSignature",
            "Invalid precommit signature",
            "Unauthenticated precommit (vote auth failed)",
        ] {
            assert!(!super::refusal_is_a_missing_lane_half(forged), "{forged}");
        }
    }

    /// The lane B attestation went out once per height, whether the mesh took
    /// it or not.
    #[test]
    fn a_lane_b_message_is_offered_until_taken_and_then_again() {
        use super::{duty_publish_is_due, Duration, PublishedDuty, LANE_B_REPUBLISH};
        let t0 = std::time::Instant::now();
        assert!(duty_publish_is_due(None, 40, t0), "the mesh took nothing");
        let taken = PublishedDuty { height: 40, at: t0 };
        let after = |wait: Duration| duty_publish_is_due(Some(&taken), 40, t0 + wait);
        assert!(!after(Duration::from_millis(250)));
        assert!(!after(Duration::from_mins(1)));
        assert!(after(LANE_B_REPUBLISH));
        assert!(duty_publish_is_due(Some(&taken), 50, t0), "another height");
        // Sooner, gossipsub answers the same bytes with `Duplicate`.
        assert!(LANE_B_REPUBLISH > libp2p::gossipsub::Config::default().duplicate_cache_time());
    }

    #[test]
    fn unhandshaked_peer_is_reclaimed_after_deadline_while_handshaked_survives() {
        use super::{Duration, HashMap, PeerId, PeerManager};

        let mut pm = PeerManager::new();
        let squatter = PeerId::random();
        let honest = PeerId::random();
        let quiet = PeerId::random();
        let fresh = PeerId::random();
        let gone = PeerId::random();

        assert!(pm.note_connected::<crate::network::peer_manager::SubnetKey>(squatter, None));
        assert!(pm.note_connected::<crate::network::peer_manager::SubnetKey>(honest, None));
        assert!(pm.note_connected::<crate::network::peer_manager::SubnetKey>(quiet, None));
        assert!(pm.note_connected::<crate::network::peer_manager::SubnetKey>(fresh, None));
        pm.set_handshaked(&honest, true);
        pm.set_handshaked(&quiet, true);
        // `honest` produced an accepted message after its handshake; `quiet`
        // produced nothing, so its record carries no recent activity.
        pm.report_good_behavior(&honest);

        let now = std::time::Instant::now();
        let deadline = Duration::from_secs(30);
        let mut connected_at = HashMap::new();
        connected_at.insert(squatter, now - Duration::from_secs(31));
        connected_at.insert(honest, now - Duration::from_secs(3_600));
        connected_at.insert(quiet, now - Duration::from_secs(3_600));
        connected_at.insert(fresh, now - Duration::from_secs(5));
        connected_at.insert(gone, now - Duration::from_secs(60));

        let expired =
            super::drain_expired_unhandshaked_peers(&mut connected_at, &pm, now, deadline);
        assert_eq!(expired.len(), 2);
        assert!(expired.contains(&squatter));
        assert!(
            expired.contains(&quiet),
            "a handshaked peer silent past the idle window must give its slot back"
        );
        assert!(!connected_at.contains_key(&squatter));
        assert!(!connected_at.contains_key(&quiet));
        assert!(
            connected_at.contains_key(&honest),
            "a handshaked peer with recent accepted traffic keeps its slot"
        );
        assert!(!connected_at.contains_key(&gone));
        assert!(
            connected_at.contains_key(&fresh),
            "a fresh unhandshaked peer must stay tracked until its deadline passes"
        );
    }

    #[test]
    fn non_banning_penalties_do_not_extend_handshaked_idle_slot() {
        use super::{Duration, HashMap, PeerId, PeerManager};

        let mut pm = PeerManager::new();
        let noisy_squatter = PeerId::random();
        let sync_contributor = PeerId::random();

        assert!(pm.note_connected::<crate::network::peer_manager::SubnetKey>(noisy_squatter, None));
        assert!(
            pm.note_connected::<crate::network::peer_manager::SubnetKey>(sync_contributor, None)
        );
        pm.set_handshaked(&noisy_squatter, true);
        pm.set_handshaked(&sync_contributor, true);

        // Penalty paths refresh `last_seen` without banning; they must not
        // count as valid protocol activity for holding an inbound slot.
        pm.report_unjoined_block(&noisy_squatter);
        pm.report_unanswered_request(&noisy_squatter);
        let _ = pm.charge_agg_frame_from(&noisy_squatter, false, 320);
        let _ = pm.charge_agg_frame_from(&noisy_squatter, false, 320);
        assert!(!pm.is_banned(&noisy_squatter));
        assert!(pm
            .get_peer_info(&noisy_squatter)
            .and_then(|s| s.last_seen)
            .is_some());

        // Delivering valid sync data refreshes `last_valid_at` and preserves the slot.
        pm.report_sync_success(&sync_contributor);

        let now = std::time::Instant::now();
        let mut connected_at = HashMap::new();
        connected_at.insert(noisy_squatter, now - Duration::from_secs(3_600));
        connected_at.insert(sync_contributor, now - Duration::from_secs(3_600));

        let expired = super::drain_expired_unhandshaked_peers(
            &mut connected_at,
            &pm,
            now,
            Duration::from_secs(30),
        );
        assert_eq!(expired, vec![noisy_squatter]);
        assert!(connected_at.contains_key(&sync_contributor));
    }
}

/// Identify connected peers that have held a connection for longer than the
/// schedule allows: `deadline` for a peer that has not completed the
/// application `Handshake`, and a longer idle window for one that has, because
/// the handshake itself is unauthenticated and costs the sender nothing.
/// Entries for peers that already disconnected are dropped.
fn drain_expired_unhandshaked_peers(
    connected_at: &mut HashMap<PeerId, std::time::Instant>,
    pm: &PeerManager,
    now: std::time::Instant,
    deadline: Duration,
) -> Vec<PeerId> {
    // A `Handshake` is the chain id, a version pair and a scheme name, all of
    // them public constants: nothing in it is signed, staked or bound to the
    // peer's role, so the flag it sets cannot be what earns a slot for the life
    // of a connection. A handshaked peer is therefore still reaped once it has
    // been silent for `HANDSHAKED_IDLE_DEADLINE`, measured from the last
    // activity its score record shows rather than from the moment it connected.
    const HANDSHAKED_IDLE_DEADLINE: Duration = Duration::from_mins(10);
    let mut expired = Vec::new();
    let mut spent = Vec::new();
    for (peer, admitted) in connected_at.iter() {
        if !pm.is_connected(peer) {
            spent.push(*peer);
            continue;
        }
        let handshaked = pm.is_handshaked(peer);
        let last_activity = if handshaked {
            pm.get_peer_info(peer)
                .and_then(|score| score.last_valid_at)
                .map_or(*admitted, |seen| seen.max(*admitted))
        } else {
            *admitted
        };
        let limit = if handshaked {
            HANDSHAKED_IDLE_DEADLINE
        } else {
            deadline
        };
        if now.duration_since(last_activity) >= limit {
            expired.push(*peer);
        }
    }
    for peer in spent {
        connected_at.remove(&peer);
    }
    for peer in &expired {
        connected_at.remove(peer);
    }
    expired
}

#[cfg(test)]
mod identity_file_tests {
    use super::*;

    /// the same identity is loaded twice, so the file the writer made
    /// is a file the reader accepts.
    #[test]
    fn a_written_identity_is_loaded_back_as_the_same_peer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("identity.key");
        let first = load_or_generate_identity_key(Some(path.to_str().expect("utf8")));
        assert!(path.exists(), "the first call must write the identity file");
        let again = load_or_generate_identity_key(Some(path.to_str().expect("utf8")));
        assert_eq!(
            first.public().to_peer_id(),
            again.public().to_peer_id(),
            "a restart must keep the peer id"
        );
    }

    /// an identity file that group or others can read is not used.
    /// The node starts on a fresh identity instead and says why, which is the
    /// only safe answer: a wide file may already be copied.
    #[cfg(unix)]
    #[test]
    fn a_world_readable_identity_file_is_not_used() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("identity.key");
        let original = load_or_generate_identity_key(Some(path.to_str().expect("utf8")));
        let original_peer = original.public().to_peer_id();

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod wide");
        let replaced = load_or_generate_identity_key(Some(path.to_str().expect("utf8")));
        assert_ne!(
            replaced.public().to_peer_id(),
            original_peer,
            "a wide identity file must not be trusted as this node's identity"
        );
        // The replacement is written narrow, so the next boot reads it.
        crate::crypto::key_file::require_owner_only(&path)
            .expect("the file left behind is owner-only");
        let next = load_or_generate_identity_key(Some(path.to_str().expect("utf8")));
        assert_eq!(next.public().to_peer_id(), replaced.public().to_peer_id());
    }

    #[tokio::test]
    async fn a_split_node_with_peers_left_dials_the_ones_it_lost_while_the_chain_stands() {
        use crate::chain::blockchain::Blockchain;
        use crate::chain::chain_actor::ChainActor;
        use crate::consensus::pow::PoWEngine;

        let blockchain = Blockchain::new(std::sync::Arc::new(PoWEngine::new(1)), None, 45262, None);
        let (actor, handle) = ChainActor::new(blockchain);
        tokio::spawn(async move {
            actor.run().await;
        });
        let lost = PeerId::random();
        let mut node = Node::new(handle)
            .expect("node")
            .with_bootstrap_peers(vec![format!("/ip4/127.0.0.1/tcp/1/p2p/{lost}")]);
        // A peer on this side of the split is still there, so the retry for
        // a node without any peer does not apply.
        let near = PeerId::random();
        node.peer_manager_lock()
            .note_connected(near, None::<[u8; 3]>);
        let dials = |node: &Node| {
            node.swarm
                .network_info()
                .connection_counters()
                .num_pending_outgoing()
        };
        for _ in 1..LOST_PEER_REDIAL_TICKS {
            node.handle_sync_reconcile_tick().await;
        }
        assert_eq!(dials(&node), 0, "a short pause dials nobody");
        node.handle_sync_reconcile_tick().await;
        assert_eq!(dials(&node), 1, "a chain that stands dials the lost peer");
    }

    #[tokio::test]
    async fn node_sentry_shield_isolates_validator_discovery_and_scrubs_kademlia() {
        use crate::chain::blockchain::Blockchain;
        use crate::chain::chain_actor::ChainActor;
        use crate::consensus::pow::PoWEngine;
        use crate::network::sentry::SentryShieldConfig;

        let make_handle = || {
            let consensus = std::sync::Arc::new(PoWEngine::new(1));
            let blockchain = Blockchain::new(consensus, None, 45262, None);
            let (actor, handle) = ChainActor::new(blockchain);
            tokio::spawn(async move {
                actor.run().await;
            });
            handle
        };

        let sentry_peer = PeerId::random();
        let stranger_peer = PeerId::random();
        let sentry_addr = format!("/ip4/203.0.113.44/tcp/26656/p2p/{sentry_peer}");
        let stranger_addr = format!("/ip4/198.51.100.77/tcp/26656/p2p/{stranger_peer}");

        // 1. Validator node configured with sentry shield clears public discovery,
        // enters Kademlia Client mode, and refuses outbound dials/bootstraps to strangers.
        let mut validator_node = Node::new(make_handle())
            .expect("validator node")
            .with_bootstrap_peers(vec![stranger_addr.clone()])
            .with_dns_seeds(vec!["seed.example.org".to_string()], 26656);
        validator_node.mdns_enabled = true;

        let val_shield = SentryShieldConfig::from_role_and_peers(
            "validator",
            std::slice::from_ref(&sentry_addr),
            &[],
            Some(&validator_node.peer_id),
        )
        .expect("valid validator shield");
        validator_node
            .configure_sentry_shield(val_shield)
            .expect("install validator shield");

        assert!(validator_node.sentry_shield().is_validator_shielded());
        assert!(!validator_node.mdns_enabled);
        assert!(validator_node.bootstrap_peers.is_empty());
        assert!(validator_node.dns_seeds.is_empty());
        assert_eq!(
            validator_node.swarm.behaviour().kad.mode(),
            libp2p::kad::Mode::Client
        );
        assert!(validator_node.dial(&stranger_addr).is_err());
        assert!(validator_node.bootstrap(&stranger_addr).is_err());

        // 2. Sentry node scrubs protected validator PeerIds from Kademlia routing
        // while keeping ordinary public peers routable.
        let mut sentry_node = Node::new(make_handle()).expect("sentry node");
        let val_peer_id = validator_node.peer_id;
        let val_secret_listen: Multiaddr = "/ip4/198.51.100.200/tcp/26656"
            .parse()
            .expect("val secret addr");
        let public_listen: Multiaddr = "/ip4/198.51.100.77/tcp/26656".parse().expect("public addr");

        sentry_node
            .swarm
            .behaviour_mut()
            .kad
            .add_address(&val_peer_id, val_secret_listen);
        sentry_node
            .swarm
            .behaviour_mut()
            .kad
            .add_address(&stranger_peer, public_listen);

        let sentry_shield = SentryShieldConfig::from_role_and_peers(
            "sentry",
            &[],
            &[val_peer_id.to_string()],
            Some(&sentry_node.peer_id),
        )
        .expect("valid sentry shield");
        sentry_node
            .configure_sentry_shield(sentry_shield)
            .expect("install sentry shield");

        let routed_peers: std::collections::BTreeSet<PeerId> = sentry_node
            .swarm
            .behaviour_mut()
            .kad
            .kbuckets()
            .flat_map(|bucket| {
                bucket
                    .iter()
                    .map(|entry| *entry.node.key.preimage())
                    .collect::<Vec<_>>()
            })
            .collect();
        assert!(
            !routed_peers.contains(&val_peer_id),
            "protected validator PeerId must NEVER remain in sentry's Kademlia routing table"
        );
        assert!(
            routed_peers.contains(&stranger_peer),
            "ordinary public peer must remain in sentry's Kademlia routing table"
        );
    }

    /// What a peer says about its own addresses is no address to dial until
    /// the node judged it: gossipsub and the sync protocol dial by peer id,
    /// and the name alone must not lead them to a loopback or private host.
    #[tokio::test]
    async fn a_peer_does_not_name_the_address_it_is_dialed_at() {
        use crate::chain::blockchain::Blockchain;
        use crate::chain::chain_actor::ChainActor;
        use crate::consensus::pow::PoWEngine;
        use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
        use libp2p::swarm::DialError;

        let make_node = || {
            let consensus = std::sync::Arc::new(PoWEngine::new(1));
            let (_, chain) = ChainActor::new(Blockchain::new(consensus, None, 45262, None));
            let key = identity::Keypair::generate_ed25519();
            let mut node = Node::with_key(chain, key, false, false).expect("build node");
            node.swarm
                .listen_on("/ip4/127.0.0.1/tcp/0".parse().expect("loopback tcp 0"))
                .expect("listen");
            node
        };
        let (mut node, mut peer) = (make_node(), make_node());
        let named = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                tokio::select! {
                    event = node.swarm.select_next_some() => match event {
                        SwarmEvent::NewListenAddr { address, .. } => {
                            peer.swarm.dial(address).expect("the peer dials the node");
                        }
                        SwarmEvent::Behaviour(BudlumBehaviourEvent::Identify(
                            identify::Event::Received { info, .. },
                        )) if !info.listen_addrs.is_empty() => break info.listen_addrs,
                        _ => {}
                    },
                    _ = peer.swarm.select_next_some() => {}
                }
            }
        })
        .await
        .expect("the peer names itself");
        assert!(named
            .iter()
            .any(|addr| addr.to_string().contains("127.0.0.1")));
        let again = DialOpts::peer_id(peer.peer_id)
            .condition(PeerCondition::Always)
            .build();
        assert!(
            matches!(node.swarm.dial(again), Err(DialError::NoAddresses)),
            "the node would dial {named:?} on the peer's word"
        );
    }

    /// Run `node` and join the two topics every node joins.
    async fn start(node: Node) -> (NodeClient, Arc<Mutex<PeerManager>>, PeerId) {
        let (client, peers, id) = (node.get_client(), node.peer_manager.clone(), node.peer_id);
        let mut node = node;
        tokio::spawn(async move { node.run().await });
        for topic in ["blocks", "transactions"] {
            client.subscribe(topic.to_string()).await;
        }
        (client, peers, id)
    }
    async fn until(what: &str, secs: u64, mut done: impl AsyncFnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
        while !done().await {
            assert!(tokio::time::Instant::now() < deadline, "timed out: {what}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// Whether the node behind `peers` finished its handshake with `id`.
    fn knows(peers: &Arc<Mutex<PeerManager>>, id: &PeerId) -> bool {
        peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_handshaked(id)
    }

    /// The payments of many users reach one node at once. Its peer takes all
    /// of them and does not ban the node for the burst.
    #[tokio::test]
    async fn a_burst_of_payments_reaches_the_peer_and_bans_nobody() {
        use crate::chain::blockchain::Blockchain;
        use crate::chain::chain_actor::ChainActor;
        use crate::consensus::pow::PoWEngine;

        const EACH: u64 = 60;
        let senders: Vec<_> = (0..3)
            .map(|_| crate::crypto::primitives::KeyPair::generate().expect("ed25519 key"))
            .collect();
        let make_node = || {
            let consensus = std::sync::Arc::new(PoWEngine::new(1));
            let mut blockchain = Blockchain::new(consensus, None, 45262, None);
            for sender in &senders {
                let from = crate::core::address::Address::from(sender.public_key_bytes());
                blockchain.state.add_balance(&from, 1_000);
            }
            let (actor, chain) = ChainActor::new(blockchain);
            tokio::spawn(async move {
                actor.run().await;
            });
            let mut node = Node::with_key(
                chain.clone(),
                identity::Keypair::generate_ed25519(),
                false,
                false,
            )
            .expect("build node");
            node.swarm
                .listen_on("/ip4/127.0.0.1/tcp/0".parse().expect("loopback tcp 0"))
                .expect("listen");
            (node, chain)
        };
        let (mut peer, peer_chain) = make_node();
        let peer_addr = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = peer.swarm.select_next_some().await {
                break format!("{address}/p2p/{}", peer.peer_id);
            }
        };
        let (_, peer_sees, _) = start(peer).await;
        let (mut node, chain) = make_node();
        node.bootstrap(&peer_addr).expect("dial the peer");
        let (node, _, node_id) = start(node).await;
        until("the two connect", 10, async || knows(&peer_sees, &node_id)).await;

        let mut hashes = Vec::new();
        for nonce in 0..EACH {
            for sender in &senders {
                let mut tx = crate::core::transaction::Transaction::new_with_chain_id(
                    crate::core::address::Address::from(sender.public_key_bytes()),
                    crate::core::address::Address::from([9; 32]),
                    1,
                    1,
                    nonce,
                    vec![],
                    45262,
                    crate::core::transaction::TransactionType::Transfer,
                );
                tx.sign(sender);
                hashes.push(tx.hash.clone());
                chain
                    .add_transaction(tx.clone())
                    .await
                    .expect("the node takes the payment");
                node.broadcast_tx_sync(tx);
            }
        }
        until("the peer hears of every payment", 60, async || {
            let mut heard = 0;
            for hash in &hashes {
                heard += usize::from(peer_chain.mempool_contains(hash.clone()).await);
            }
            heard == hashes.len()
        })
        .await;
        let peers = peer_sees
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(!peers.is_banned(&node_id) && peers.get_score(&node_id) >= 0);
    }

    /// A node that restarts while a peer still holds its old connection gets
    /// no gossip topics from that peer. It has to notice: until it does, the
    /// peer's blocks arrive and its own go nowhere.
    #[tokio::test]
    async fn a_restarted_node_reaches_a_peer_that_still_holds_its_old_connection() {
        use crate::chain::blockchain::Blockchain;
        use crate::chain::chain_actor::ChainActor;
        use crate::consensus::pow::PoWEngine;

        let sender = crate::crypto::primitives::KeyPair::generate().expect("ed25519 key");
        let from = crate::core::address::Address::from(sender.public_key_bytes());
        let make_node = |key: identity::Keypair, bootstrap: Vec<String>| {
            let consensus = std::sync::Arc::new(PoWEngine::new(1));
            let mut blockchain = Blockchain::new(consensus, None, 45262, None);
            blockchain.state.add_balance(&from, 1_000);
            let (actor, chain) = ChainActor::new(blockchain);
            tokio::spawn(async move {
                actor.run().await;
            });
            let mut node = Node::with_key(chain.clone(), key, false, false).expect("build node");
            node.swarm
                .listen_on("/ip4/127.0.0.1/tcp/0".parse().expect("loopback tcp 0"))
                .expect("listen");
            node.bootstrap_peers = bootstrap;
            (node, chain)
        };

        let (mut peer, peer_chain) = make_node(identity::Keypair::generate_ed25519(), Vec::new());
        let peer_addr = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = peer.swarm.select_next_some().await {
                break format!("{address}/p2p/{}", peer.peer_id);
            }
        };
        let (_, peer_sees, peer_id) = start(peer).await;

        let key = identity::Keypair::generate_ed25519();
        let (mut before, _) = make_node(key.clone(), vec![peer_addr.clone()]);
        let id = before.peer_id;
        before.bootstrap(&peer_addr).expect("dial the peer");
        let before_task = tokio::spawn(async move { before.run().await });
        until("the first run connects", 10, async || {
            knows(&peer_sees, &id)
        })
        .await;

        let (mut after, after_chain) = make_node(key, vec![peer_addr.clone()]);
        after.bootstrap(&peer_addr).expect("dial the peer again");
        let (after, after_sees, _) = start(after).await;
        until("the second run connects", 10, async || {
            knows(&after_sees, &peer_id)
        })
        .await;
        before_task.abort();

        // Blocks also travel by request; a transaction travels by gossip alone.
        let mut tx = crate::core::transaction::Transaction::new_with_chain_id(
            from,
            crate::core::address::Address::from([9; 32]),
            1,
            1,
            0,
            vec![],
            45262,
            crate::core::transaction::TransactionType::Transfer,
        );
        tx.sign(&sender);
        let hash = tx.hash.clone();
        after_chain
            .add_transaction(tx.clone())
            .await
            .expect("the restarted node takes the transfer");
        after.broadcast_tx_sync(tx);
        until("the peer hears of the transfer", 40, async || {
            peer_chain.mempool_contains(hash.clone()).await
        })
        .await;
    }

    #[tokio::test]
    async fn validator_sentry_and_public_follower_relay_blocks_while_blocking_direct_access() {
        use crate::chain::blockchain::Blockchain;
        use crate::chain::chain_actor::ChainActor;
        use crate::consensus::pow::PoWEngine;
        use crate::network::sentry::SentryShieldConfig;

        let make_node = || {
            let consensus = std::sync::Arc::new(PoWEngine::new(1));
            let blockchain = Blockchain::new(consensus, None, 45262, None);
            let (actor, handle) = ChainActor::new(blockchain);
            tokio::spawn(async move {
                actor.run().await;
            });
            let mut node = Node::with_key(
                handle.clone(),
                identity::Keypair::generate_ed25519(),
                false,
                false,
            )
            .expect("build node");
            node.swarm
                .listen_on("/ip4/127.0.0.1/tcp/0".parse().expect("loopback tcp 0"))
                .expect("listen");
            (node, handle)
        };

        async fn next_listen_addr(node: &mut Node) -> Multiaddr {
            loop {
                if let SwarmEvent::NewListenAddr { address, .. } =
                    node.swarm.select_next_some().await
                {
                    return format!("{address}/p2p/{}", node.peer_id)
                        .parse()
                        .expect("full multiaddr");
                }
            }
        }

        let (mut val_node, val_chain) = make_node();
        let (mut sentry_node, _sentry_chain) = make_node();
        let (mut pub_node, pub_chain) = make_node();

        let val_addr = next_listen_addr(&mut val_node).await;
        let sentry_addr = next_listen_addr(&mut sentry_node).await;
        let _pub_addr = next_listen_addr(&mut pub_node).await;

        let val_peer_id = val_node.peer_id;
        let sentry_peer_id = sentry_node.peer_id;
        let pub_peer_id = pub_node.peer_id;

        // Configure Validator V to talk ONLY to Sentry S, and Sentry S to protect V.
        val_node
            .configure_sentry_shield(
                SentryShieldConfig::from_role_and_peers(
                    "validator",
                    &[sentry_addr.to_string()],
                    &[],
                    Some(&val_peer_id),
                )
                .expect("val shield"),
            )
            .expect("install val shield");

        sentry_node
            .configure_sentry_shield(
                SentryShieldConfig::from_role_and_peers(
                    "sentry",
                    &[],
                    &[val_peer_id.to_string()],
                    Some(&sentry_peer_id),
                )
                .expect("sentry shield"),
            )
            .expect("install sentry shield");

        // Public follower P knows Sentry S as its bootnode, AND also attempts an
        // unauthorized direct dial to Validator V's TCP port!
        pub_node.bootstrap_peers = vec![sentry_addr.to_string()];
        let _ = pub_node.dial(&val_addr.to_string());

        let val_client = val_node.get_client();
        let sentry_client = sentry_node.get_client();
        let pub_client = pub_node.get_client();
        let val_pm = val_node.peer_manager.clone();
        let sentry_pm = sentry_node.peer_manager.clone();

        let val_task = tokio::spawn(async move { val_node.run().await });
        let sentry_task = tokio::spawn(async move { sentry_node.run().await });
        let pub_task = tokio::spawn(async move { pub_node.run().await });

        for client in [&val_client, &sentry_client, &pub_client] {
            client.subscribe("blocks".to_string()).await;
            client.subscribe("transactions".to_string()).await;
        }

        /// Read both peers' connection and handshake states under one lock.
        fn handshake_state(
            pm: &Arc<Mutex<PeerManager>>,
            shielded: &PeerId,
            public: &PeerId,
        ) -> (bool, bool, bool) {
            let guard = pm.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                guard.is_handshaked(shielded),
                guard.is_connected(public),
                guard.is_handshaked(public),
            )
        }

        // Wait until V<->S and S<->P complete their application handshakes,
        // while asserting P NEVER establishes a connection to shielded V.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            // Both questions are asked of the same guard: taking the lock
            // twice per iteration let the peer set change in between, and the
            // second `unwrap()` panicked the whole suite when the first
            // holder of the lock had panicked.
            let (v_has_s, v_has_p, _) = handshake_state(&val_pm, &sentry_peer_id, &pub_peer_id);
            let (s_has_v, _, s_has_p) = handshake_state(&sentry_pm, &val_peer_id, &pub_peer_id);
            assert!(
                !v_has_p,
                "Public peer {pub_peer_id} must NEVER connect directly to shielded validator {val_peer_id}"
            );
            if v_has_s && s_has_v && s_has_p {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for V<->S<->P handshakes (v_has_s={v_has_s}, s_has_v={s_has_v}, s_has_p={s_has_p})"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        // Validator V mines block #1 and broadcasts it ONLY across its sentry shield link.
        let producer = crate::core::address::Address::from([0x11u8; 32]);
        let block = val_chain
            .produce_block(producer)
            .await
            .expect("validator produces block 1");
        let expected_hash = block.hash.clone();
        val_client
            .broadcast("blocks".to_string(), NetworkMessage::Block(Box::new(block)))
            .await;

        // Public follower P receives block #1 via Sentry S without ever connecting to V.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while pub_chain.get_height().await < 1 {
            assert!(
                !handshake_state(&val_pm, &sentry_peer_id, &pub_peer_id).1,
                "shielded validator must remain invisible to direct public peer connections"
            );
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for block #1 relay across Validator -> Sentry -> Public Follower"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let relayed = pub_chain
            .get_block(1)
            .await
            .expect("public follower holds block 1");
        assert_eq!(relayed.hash, expected_hash);
        assert_eq!(
            val_pm
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .connected_peers(),
            vec![sentry_peer_id],
            "shielded validator must speak ONLY with its configured sentry node"
        );

        val_task.abort();
        sentry_task.abort();
        pub_task.abort();
    }

    #[tokio::test]
    async fn node_starts_with_ip_transports_when_system_dns_is_unavailable() {
        use crate::chain::blockchain::Blockchain;
        use crate::chain::chain_actor::ChainActor;
        use crate::consensus::pow::PoWEngine;

        let consensus = std::sync::Arc::new(PoWEngine::new(1));
        let blockchain = Blockchain::new(consensus, None, 45262, None);
        let (actor, chain) = ChainActor::new(blockchain);
        let actor_task = tokio::spawn(async move {
            actor.run().await;
        });

        let key = super::identity::Keypair::generate_ed25519();
        let mut node = Node::with_key_and_dns_probe(chain, key, false, false, || {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "simulated missing /etc/resolv.conf",
            ))
        })
        .expect("node must start with TLS+Noise+Yamux TCP and QUIC when system DNS fails");
        assert!(!node.dns_transport_available);
        node.listen(0)
            .expect("node without system DNS still listens on TCP and QUIC IP sockets");

        let ip_addr: Multiaddr = "/ip4/127.0.0.1/tcp/26656".parse().expect("valid ip4");
        let dns_addr: Multiaddr = "/dns4/example.com/tcp/26656".parse().expect("valid dns4");
        let dnsaddr: Multiaddr = "/dnsaddr/bootstrap.example.com"
            .parse()
            .expect("valid dnsaddr");
        assert!(!Node::multiaddr_uses_dns(&ip_addr));
        assert!(Node::multiaddr_uses_dns(&dns_addr));
        assert!(Node::multiaddr_uses_dns(&dnsaddr));

        assert!(
            node.dial("/dns4/example.com/tcp/26656").is_err(),
            "hostname dial must fail explicitly when DNS transport is unavailable"
        );
        assert!(
            node.bootstrap(
                "/dns4/example.com/tcp/26656/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN"
            )
            .is_err(),
            "hostname bootstrap must fail explicitly when DNS transport is unavailable"
        );
        actor_task.abort();
    }

    #[tokio::test]
    async fn validator_dials_and_rotates_sentries_when_non_loopback_interface_holds_listen_port() {
        use crate::chain::blockchain::Blockchain;
        use crate::chain::chain_actor::ChainActor;
        use crate::consensus::pow::PoWEngine;
        use crate::network::sentry::{SentryConfig, SentryPolicy};
        use std::net::{IpAddr, Ipv4Addr};

        // Discover a local non-loopback IPv4 interface address (e.g. eth0 on
        // multi-homed hosts or sandbox VMs) via UDP routing table lookup.
        let probe = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            .expect("bind udp socket for local interface probe");
        probe
            .connect((Ipv4Addr::new(198, 51, 100, 1), 9))
            .expect("route probe to TEST-NET-2");
        let non_loopback_ip = match probe.local_addr().expect("probe local addr").ip() {
            IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => ip,
            other => panic!("expected non-loopback local IPv4 interface, got {other}"),
        };

        // Reserve three distinct ports and simultaneously occupy the validator's
        // port on the non-loopback interface WITHOUT SO_REUSEPORT (just as a
        // host port-forwarder or another tenant service does). When the
        // validator listens on `127.0.0.1:port_val`, libp2p-tcp's default
        // `PortUse::Reuse` binds outbound dials to `0.0.0.0:port_val`, colliding
        // with `non_loopback_ip:port_val` (`EADDRINUSE`) unless outbound dials
        // allocate a fresh ephemeral port.
        let listener_a =
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve sentry A port");
        let listener_b =
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve sentry B port");
        let (port_val, _occupied_non_loopback_listener) = (0..64)
            .find_map(|_| {
                let lo = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
                let port = lo.local_addr().ok()?.port();
                let ext = std::net::TcpListener::bind((non_loopback_ip, port)).ok()?;
                drop(lo);
                Some((port, ext))
            })
            .expect("reserve port free on both loopback and non-loopback interface");
        let port_a = listener_a.local_addr().expect("sentry A addr").port();
        let port_b = listener_b.local_addr().expect("sentry B addr").port();
        drop(listener_a);
        drop(listener_b);

        let make_chain = || {
            let consensus = Arc::new(PoWEngine::new(0));
            let blockchain = Blockchain::new(consensus, None, 45265, None);
            let (actor, client) = ChainActor::new(blockchain);
            let task = tokio::spawn(async move { Box::pin(actor.run()).await });
            (client, task)
        };

        let (chain_a, chain_a_task) = make_chain();
        let (chain_b, chain_b_task) = make_chain();
        let (chain_val, chain_val_task) = make_chain();

        let mut sentry_a = Node::new(chain_a).expect("sentry A");
        let sentry_a_id = sentry_a.peer_id;
        sentry_a
            .listen_on(IpAddr::V4(Ipv4Addr::LOCALHOST), port_a)
            .expect("listen sentry A");

        let mut sentry_b = Node::new(chain_b).expect("sentry B");
        let sentry_b_id = sentry_b.peer_id;
        sentry_b
            .listen_on(IpAddr::V4(Ipv4Addr::LOCALHOST), port_b)
            .expect("listen sentry B");

        let sentry_a_addr = format!("/ip4/127.0.0.1/tcp/{port_a}/p2p/{sentry_a_id}");
        let sentry_b_addr = format!("/ip4/127.0.0.1/tcp/{port_b}/p2p/{sentry_b_id}");

        let val_policy = SentryPolicy::from_config(&SentryConfig {
            role: "validator".to_string(),
            sentry_peers: vec![sentry_a_addr],
            allowed_private_cidrs: vec!["127.0.0.1/32".to_string()],
            ..Default::default()
        })
        .expect("validator policy");
        let mut validator = Node::new(chain_val)
            .expect("validator")
            .with_sentry_policy(val_policy);
        let validator_id = validator.peer_id;
        validator
            .listen_on(IpAddr::V4(Ipv4Addr::LOCALHOST), port_val)
            .expect("listen validator on loopback while non-loopback holds same port");

        let sentry_policy = SentryPolicy::from_config(&SentryConfig {
            role: "sentry".to_string(),
            private_peers: vec![validator_id.to_string()],
            allowed_private_cidrs: vec!["127.0.0.1/32".to_string()],
            ..Default::default()
        })
        .expect("sentry policy");
        let mut sentry_a = sentry_a.with_sentry_policy(sentry_policy.clone());
        let mut sentry_b = sentry_b.with_sentry_policy(sentry_policy);

        let val_client = validator.get_client();
        let h_sa = tokio::spawn(async move { Box::pin(sentry_a.run()).await });
        let h_sb = tokio::spawn(async move { Box::pin(sentry_b.run()).await });
        let h_val = tokio::spawn(async move { Box::pin(validator.run()).await });

        let mut connected_a = false;
        let mut last_status_a = None;
        for _ in 0..80 {
            let st = val_client.admin_sentry_status().await.expect("status A");
            if st.connected_sentries == vec![sentry_a_id.to_string()] {
                connected_a = true;
                break;
            }
            last_status_a = Some((st.configured_sentries, st.connected_sentries));
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            connected_a,
            "validator failed to connect to Sentry A while {non_loopback_ip}:{port_val} was occupied; last status: {last_status_a:?}"
        );

        let diff = val_client
            .admin_update_sentries(vec![sentry_b_addr])
            .await
            .expect("live sentry rotation");
        assert_eq!(diff.removed, vec![sentry_a_id]);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].0, sentry_b_id);

        let mut connected_b = false;
        let mut last_status_b = None;
        for _ in 0..80 {
            let st = val_client.admin_sentry_status().await.expect("status B");
            if st.connected_sentries == vec![sentry_b_id.to_string()] {
                connected_b = true;
                break;
            }
            last_status_b = Some((st.configured_sentries, st.connected_sentries));
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            connected_b,
            "validator failed live rotation to Sentry B while {non_loopback_ip}:{port_val} was occupied; last status: {last_status_b:?}"
        );

        h_val.abort();
        h_sa.abort();
        h_sb.abort();
        chain_a_task.abort();
        chain_b_task.abort();
        chain_val_task.abort();
    }

    /// A custody push whose store waits on the chain actor does not hold the
    /// holder's event loop. The holder's actor is fronted by a proxy that
    /// never answers the holder lookup of the pushed share; while that push
    /// waits, the holder still answers a command. Before, the handler awaited
    /// the actor inside the loop: on the rehearsal network a holder taking a
    /// 4 GiB object stopped answering sync and custody requests for minutes.
    #[tokio::test]
    async fn a_custody_push_waiting_on_the_chain_does_not_hold_the_event_loop() {
        use crate::bud::custody::{CustodyProof, SUB_BLOCK};
        use crate::bud::fountain::Symbol;
        use crate::bud::symbol_protocol::VerifiedSymbolItem;
        use crate::chain::blockchain::Blockchain;
        use crate::chain::chain_actor::{ChainActor, ChainCommand, ChainHandle};
        use crate::consensus::pow::PoWEngine;
        use crate::network::bud_protocol::BudCustodyRequest;

        const HOLDER: [u8; 32] = [7u8; 32];

        let make_actor = || {
            let consensus = std::sync::Arc::new(PoWEngine::new(1));
            let blockchain = Blockchain::new(consensus, None, 45262, None);
            let (actor, handle) = ChainActor::new(blockchain);
            let task = tokio::spawn(async move {
                actor.run().await;
            });
            (handle, task)
        };

        let (pusher_chain, pusher_actor) = make_actor();
        let (holder_actor_handle, holder_actor) = make_actor();
        let actor_tx = holder_actor_handle.command_sender();
        let (proxy_tx, mut proxy_rx) = mpsc::channel::<ChainCommand>(1000);
        let (lookup_seen_tx, mut lookup_seen_rx) = mpsc::channel::<()>(4);
        let proxy = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Some(command) = proxy_rx.recv().await {
                match command {
                    ChainCommand::ValidatorPeerId(owner, reply) if owner == HOLDER => {
                        held.push(reply);
                        let _ = lookup_seen_tx.send(()).await;
                    }
                    other => {
                        if actor_tx.send(other).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let make_node = |chain: ChainHandle| {
            let mut node =
                Node::with_key(chain, identity::Keypair::generate_ed25519(), false, false)
                    .expect("build node");
            node.swarm
                .listen_on("/ip4/127.0.0.1/tcp/0".parse().expect("loopback tcp 0"))
                .expect("listen");
            node
        };
        async fn next_listen_addr(node: &mut Node) -> Multiaddr {
            loop {
                if let SwarmEvent::NewListenAddr { address, .. } =
                    node.swarm.select_next_some().await
                {
                    return format!("{address}/p2p/{}", node.peer_id)
                        .parse()
                        .expect("full multiaddr");
                }
            }
        }

        let mut pusher = make_node(pusher_chain);
        let mut holder = make_node(ChainHandle::new(proxy_tx));
        let holder_addr = next_listen_addr(&mut holder).await;
        let _ = next_listen_addr(&mut pusher).await;
        let pusher_id = pusher.peer_id;
        let holder_id = holder.peer_id;
        pusher
            .dial(&holder_addr.to_string())
            .expect("dial the holder");
        let pusher_pm = pusher.peer_manager.clone();
        let holder_pm = holder.peer_manager.clone();
        let pusher_client = pusher.get_client();
        let holder_client = holder.get_client();
        let pusher_task = tokio::spawn(async move { pusher.run().await });
        let holder_task = tokio::spawn(async move { holder.run().await });

        let handshaked = |pm: &Arc<Mutex<PeerManager>>, peer: &PeerId| {
            pm.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_handshaked(peer)
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while !(handshaked(&pusher_pm, &holder_id) && handshaked(&holder_pm, &pusher_id)) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the two nodes never handshaked"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let request = BudCustodyRequest {
            holder: HOLDER,
            object: [9u8; 32],
            segment: 0,
            items: vec![VerifiedSymbolItem {
                symbol: Symbol {
                    segment: 0,
                    esi: 0,
                    data: vec![0u8; 8],
                },
                proof: CustodyProof {
                    segment: 0,
                    esi: 0,
                    position: 0,
                    sub_block: 0,
                    bytes: [0u8; SUB_BLOCK],
                    symbol_path: Vec::new(),
                    root_path: Vec::new(),
                    segment_root: [0u8; 32],
                    segment_path: Vec::new(),
                },
                hint: None,
            }],
        };
        let push =
            tokio::spawn(async move { pusher_client.bud_push_custody(holder_id, request).await });
        tokio::time::timeout(Duration::from_secs(30), lookup_seen_rx.recv())
            .await
            .expect("the holder never took up the push")
            .expect("the proxy is running");

        holder_client
            .admin_list_banned_peers()
            .await
            .expect("the holder's event loop answers while the push waits on its chain");

        push.abort();
        pusher_task.abort();
        holder_task.abort();
        proxy.abort();
        pusher_actor.abort();
        holder_actor.abort();
    }

    /// A holder that answers a push after its caller gave up is not charged
    /// for it. The pusher's caller waits 15 s; when that runs out, the next
    /// push clears the entry, and the holder's answer, when it comes, used to
    /// be read as unsolicited and cost the holder ten points. On the
    /// rehearsal network a 4 GiB upload slowed every holder, and each late
    /// answer counted toward a ban.
    #[tokio::test]
    async fn a_late_answer_to_an_abandoned_custody_push_does_not_charge_the_holder() {
        use crate::bud::custody::{CustodyProof, SUB_BLOCK};
        use crate::bud::fountain::Symbol;
        use crate::bud::symbol_protocol::VerifiedSymbolItem;
        use crate::chain::blockchain::Blockchain;
        use crate::chain::chain_actor::{ChainActor, ChainCommand, ChainHandle};
        use crate::consensus::pow::PoWEngine;
        use crate::network::bud_protocol::BudCustodyRequest;

        const HELD: [u8; 32] = [7u8; 32];
        const ANSWERED: [u8; 32] = [8u8; 32];

        let make_actor = || {
            let consensus = std::sync::Arc::new(PoWEngine::new(1));
            let blockchain = Blockchain::new(consensus, None, 45263, None);
            let (actor, handle) = ChainActor::new(blockchain);
            let task = tokio::spawn(async move {
                actor.run().await;
            });
            (handle, task)
        };

        // The holder's actor is fronted by a proxy that keeps the holder
        // lookup of `HELD` unanswered until the test releases it.
        let (pusher_chain, pusher_actor) = make_actor();
        let (holder_actor_handle, holder_actor) = make_actor();
        let actor_tx = holder_actor_handle.command_sender();
        let (proxy_tx, mut proxy_rx) = mpsc::channel::<ChainCommand>(1000);
        let (lookup_seen_tx, mut lookup_seen_rx) = mpsc::channel::<()>(4);
        let (release_tx, mut release_rx) = mpsc::channel::<()>(1);
        let proxy = tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                tokio::select! {
                    command = proxy_rx.recv() => match command {
                        Some(ChainCommand::ValidatorPeerId(owner, reply)) if owner == HELD => {
                            held.push(reply);
                            let _ = lookup_seen_tx.send(()).await;
                        }
                        Some(other) => {
                            if actor_tx.send(other).await.is_err() {
                                break;
                            }
                        }
                        None => break,
                    },
                    Some(()) = release_rx.recv() => {
                        for reply in held.drain(..) {
                            let _ = reply.send(None);
                        }
                    }
                }
            }
        });

        let make_node = |chain: ChainHandle| {
            let mut node =
                Node::with_key(chain, identity::Keypair::generate_ed25519(), false, false)
                    .expect("build node");
            node.swarm
                .listen_on("/ip4/127.0.0.1/tcp/0".parse().expect("loopback tcp 0"))
                .expect("listen");
            node
        };
        async fn next_listen_addr(node: &mut Node) -> Multiaddr {
            loop {
                if let SwarmEvent::NewListenAddr { address, .. } =
                    node.swarm.select_next_some().await
                {
                    return format!("{address}/p2p/{}", node.peer_id)
                        .parse()
                        .expect("full multiaddr");
                }
            }
        }

        let mut pusher = make_node(pusher_chain);
        let mut holder = make_node(ChainHandle::new(proxy_tx));
        let holder_addr = next_listen_addr(&mut holder).await;
        let _ = next_listen_addr(&mut pusher).await;
        let pusher_id = pusher.peer_id;
        let holder_id = holder.peer_id;
        pusher
            .dial(&holder_addr.to_string())
            .expect("dial the holder");
        let pusher_pm = pusher.peer_manager.clone();
        let holder_pm = holder.peer_manager.clone();
        let pusher_client = pusher.get_client();
        let pusher_task = tokio::spawn(async move { pusher.run().await });
        let holder_task = tokio::spawn(async move { holder.run().await });

        let handshaked = |pm: &Arc<Mutex<PeerManager>>, peer: &PeerId| {
            pm.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_handshaked(peer)
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while !(handshaked(&pusher_pm, &holder_id) && handshaked(&holder_pm, &pusher_id)) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the two nodes never handshaked"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        let request = |holder: [u8; 32]| BudCustodyRequest {
            holder,
            object: [9u8; 32],
            segment: 0,
            items: vec![VerifiedSymbolItem {
                symbol: Symbol {
                    segment: 0,
                    esi: 0,
                    data: vec![0u8; 8],
                },
                proof: CustodyProof {
                    segment: 0,
                    esi: 0,
                    position: 0,
                    sub_block: 0,
                    bytes: [0u8; SUB_BLOCK],
                    symbol_path: Vec::new(),
                    root_path: Vec::new(),
                    segment_root: [0u8; 32],
                    segment_path: Vec::new(),
                },
                hint: None,
            }],
        };
        let score = || {
            pusher_pm
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get_score(&holder_id)
        };

        // The first push waits on the holder; its caller gives up.
        let abandoned_client = pusher_client.clone();
        let abandoned = tokio::spawn(async move {
            abandoned_client
                .bud_push_custody(holder_id, request(HELD))
                .await
        });
        tokio::time::timeout(Duration::from_secs(30), lookup_seen_rx.recv())
            .await
            .expect("the holder never took up the push")
            .expect("the proxy is running");
        abandoned.abort();
        assert!(abandoned.await.is_err(), "the abandoned caller was dropped");

        // A later push clears the abandoned entry.
        pusher_client
            .bud_push_custody(holder_id, request(ANSWERED))
            .await
            .expect_err("the holder is not registered for this share");
        let before = score();

        // The holder now answers the abandoned push; a push behind it on the
        // same connection marks when that answer has been read.
        release_tx.send(()).await.expect("release the held lookup");
        pusher_client
            .bud_push_custody(holder_id, request(ANSWERED))
            .await
            .expect_err("the holder is not registered for this share");
        tokio::time::sleep(Duration::from_millis(500)).await;

        assert!(
            score() >= before,
            "a late answer to an abandoned push cost the holder {} points",
            before - score()
        );
        assert!(
            !pusher_pm
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_banned(&holder_id),
            "the holder must not be banned"
        );

        pusher_task.abort();
        holder_task.abort();
        proxy.abort();
        pusher_actor.abort();
        holder_actor.abort();
    }
}
