//! What a node keeps to answer clients that run no node.
//!
//! A client that verified a checkpoint knows one state root. Everything it
//! reads after that must be proven against that root, so the node has to
//! prove a checkpoint's state, not the tip's: the tip is certified by nobody
//! yet, and by the time it is the state has moved on. This module holds, for
//! the last `CHECKPOINT_VIEWS` checkpoints, the opening of the state root,
//! the module roots under it and a view of the `.bud` names, and for as long
//! as the certificates are kept the lane sets that signed them and the set
//! changes the epochs committed.
//!
//! It is node-local proof material. Nothing here is consensus state, no
//! block rule reads it, and a client checks every byte it is given.

use std::collections::BTreeMap;

use budlum_types::module_proof::ModuleProof;

use crate::bns::registry::{BnsRegistry, NameJournal, NamesView};
use crate::bns::types::BnsStateProof;
use crate::consensus::ldf::lanes::LaneSet;
use crate::core::account::AccountState;
use crate::core::module_tree::ModuleTree;

/// Checkpoints whose state a node proves modules and names against. At the
/// testnet interval of five three-second blocks this is eight minutes, longer
/// than a client that asked for the newest certified checkpoint needs to read
/// what it wants from it.
const CHECKPOINT_VIEWS: usize = 32;

/// Lane sets and set changes held in memory. A node with a store keeps the
/// older ones there.
const LANE_ROWS: usize = 64;

/// The state of one checkpoint, as far as it is proven to clients.
#[derive(Debug, Clone)]
struct CheckpointView {
    epoch: u64,
    accounts_root: [u8; 32],
    global_header_summary: [u8; 32],
    modules: ModuleTree,
    names: NamesView,
    /// The names written between the view before this one and this one, as
    /// they were then.
    written: NameJournal,
}

/// The next lane sets the last checkpoint block of an epoch committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LaneRotation {
    /// The next lane A set root.
    pub lane_a_root: [u8; 32],
    /// The next committee set root.
    pub lane_b_root: [u8; 32],
    /// The root of the next committee seat table.
    pub seats_root: [u8; 32],
}

/// The proof material a node holds for clients.
#[derive(Debug, Clone, Default)]
pub struct ClientProofs {
    views: BTreeMap<u64, CheckpointView>,
    /// Lane sets by root, with the last checkpoint that used each.
    lane_sets: BTreeMap<[u8; 32], (u64, LaneSet)>,
    rotations: BTreeMap<u64, LaneRotation>,
}

impl ClientProofs {
    /// Forget every checkpoint view: the state they were taken from is no
    /// longer this chain's. The lane sets stay, a certificate names its own
    /// by root.
    pub fn clear_views(&mut self) {
        self.views.clear();
    }

    /// Hold the state at the end of checkpoint block `height`. Returns the
    /// state root body it opens, which the caller compares with the block.
    pub fn record_view(&mut self, height: u64, state: &mut AccountState) -> [u8; 32] {
        let accounts_root = state.accounts_root();
        let modules = state.module_tree();
        let body = AccountState::body_from_roots(&accounts_root, &modules.root());
        let (names, written) = state.bns_registry.take_view();
        // A block at or below a held view replaced it: what the views above
        // say belongs to the abandoned branch.
        self.views.split_off(&height);
        self.views.insert(
            height,
            CheckpointView {
                epoch: state.epoch_index,
                accounts_root,
                global_header_summary: state.global_header_summary,
                modules,
                names,
                written,
            },
        );
        while self.views.len() > CHECKPOINT_VIEWS {
            self.views.pop_first();
        }
        body
    }

    /// The checkpoints held, newest first.
    pub fn heights(&self) -> impl Iterator<Item = u64> + '_ {
        self.views.keys().rev().copied()
    }

    /// The root of module `tag` at checkpoint `height`, proven against that
    /// block's state root.
    #[must_use]
    pub fn module_proof(&self, height: u64, tag: &str) -> Option<ModuleProof> {
        let view = self.views.get(&height)?;
        let module_root = view.modules.get(tag.as_bytes())?;
        let path = view.modules.prove(tag.as_bytes())?;
        Some(ModuleProof {
            height,
            tag: tag.to_string(),
            module_root,
            index: path.index,
            leaf_count: path.leaf_count,
            siblings: path.siblings,
            accounts_root: view.accounts_root,
            global_header_summary: view.global_header_summary,
        })
    }

    /// The proof of `name` against the registry root at checkpoint `height`.
    /// `registry` is the registry of the chain's state, which holds the
    /// records that have not changed since.
    #[must_use]
    pub fn name_proof(
        &self,
        height: u64,
        name: &str,
        registry: &BnsRegistry,
    ) -> Option<BnsStateProof> {
        let view = self.views.get(&height)?;
        let later = self
            .views
            .range(height.checked_add(1)?..)
            .map(|(_, view)| &view.written);
        registry.prove_name_in(&view.names, later, name, view.epoch)
    }

    /// Hold `set`, which certified the checkpoint at `height`. Returns
    /// whether it was not held yet.
    pub fn record_lane_set(&mut self, height: u64, set: &LaneSet) -> bool {
        let root = set.root();
        if let Some(held) = self.lane_sets.get_mut(&root) {
            held.0 = height;
            return false;
        }
        self.lane_sets.insert(root, (height, set.clone()));
        while self.lane_sets.len() > LANE_ROWS {
            let oldest = self
                .lane_sets
                .iter()
                .min_by_key(|(_, (used, _))| *used)
                .map(|(root, _)| *root);
            let Some(oldest) = oldest else { break };
            self.lane_sets.remove(&oldest);
        }
        true
    }

    /// The held lane set with this root.
    #[must_use]
    pub fn lane_set(&self, root: &[u8; 32]) -> Option<&LaneSet> {
        self.lane_sets.get(root).map(|(_, set)| set)
    }

    /// Hold the rotation the block at `height` committed.
    pub fn record_rotation(&mut self, height: u64, rotation: LaneRotation) {
        self.rotations.insert(height, rotation);
        while self.rotations.len() > LANE_ROWS {
            self.rotations.pop_first();
        }
    }

    /// The rotation the block at `height` committed, when held.
    #[must_use]
    pub fn rotation(&self, height: u64) -> Option<LaneRotation> {
        self.rotations.get(&height).copied()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::core::address::Address;

    fn owner(byte: u8) -> Address {
        Address::from([byte; 32])
    }

    fn write(state: &mut AccountState, name: &str, byte: u8) {
        state
            .bns_registry
            .force_record_for_tests(name, owner(byte), 1_000);
    }

    /// A name written after a checkpoint is still proven at the checkpoint
    /// with the record it had there, however often it was written since, and
    /// every proof verifies against the root the module proof opens.
    #[test]
    fn a_name_is_proven_at_a_checkpoint_after_it_was_written_again() {
        let mut state = AccountState::new();
        let mut proofs = ClientProofs::default();
        write(&mut state, "alpha.bud", 1);
        proofs.record_view(5, &mut state);
        write(&mut state, "alpha.bud", 2);
        write(&mut state, "beta.bud", 3);
        proofs.record_view(10, &mut state);
        write(&mut state, "alpha.bud", 4);

        let proven = |height: u64, name: &str| {
            let proof = proofs
                .name_proof(height, name, &state.bns_registry)
                .expect("the view holds the name");
            let module = proofs
                .module_proof(height, "bns_v1")
                .expect("the view holds the module");
            assert_eq!(proof.bns_root, module.module_root);
            BnsRegistry::verify_state_proof(&proof, &module.module_root, 0)
                .expect("the proof verifies against the module root");
            proof.entry.map(|entry| entry.owner)
        };
        assert_eq!(proven(5, "alpha.bud"), Some(owner(1)));
        assert_eq!(proven(5, "beta.bud"), None);
        assert_eq!(proven(10, "alpha.bud"), Some(owner(2)));
        assert_eq!(proven(10, "beta.bud"), Some(owner(3)));
        assert!(proofs
            .name_proof(15, "alpha.bud", &state.bns_registry)
            .is_none());
    }

    /// The module proof opens the state root the block commits, and the
    /// client's verifier reads the same root the node proved.
    #[test]
    fn a_module_proof_opens_the_state_root_of_its_checkpoint() {
        let mut state = AccountState::new();
        write(&mut state, "alpha.bud", 1);
        state.global_header_summary = [7; 32];
        let mut proofs = ClientProofs::default();
        let body = proofs.record_view(5, &mut state);
        let state_root = AccountState::root_from_opening(&body, &state.global_header_summary);
        assert_eq!(hex::encode(state_root), state.calculate_state_root());
        for tag in state.module_tree().keys() {
            let tag = std::str::from_utf8(tag).expect("a module tag is text");
            let proof = proofs.module_proof(5, tag).expect("every module is proven");
            assert_eq!(
                proof.verified_root(tag, 5, &state_root),
                state.module_tree().get(tag.as_bytes())
            );
        }
        assert!(proofs.module_proof(5, "no_such_module_v1").is_none());
    }

    /// Only the newest views are held, and a block that replaces a held
    /// height drops the views of the abandoned branch above it.
    #[test]
    fn the_views_are_bounded_and_follow_a_reorg() {
        let mut state = AccountState::new();
        let mut proofs = ClientProofs::default();
        for i in 1..=(CHECKPOINT_VIEWS as u64 + 3) {
            proofs.record_view(i * 5, &mut state);
        }
        assert_eq!(proofs.heights().count(), CHECKPOINT_VIEWS);
        assert_eq!(proofs.heights().last(), Some(20));
        proofs.record_view(40, &mut state);
        assert_eq!(proofs.heights().next(), Some(40));
        proofs.clear_views();
        assert_eq!(proofs.heights().next(), None);
    }

    /// A lane set still in use stays, however many came and went.
    #[test]
    fn a_lane_set_in_use_is_not_dropped_for_newer_ones() {
        let lanes = crate::consensus::ldf::certificate::tests::lanes(2);
        let mut proofs = ClientProofs::default();
        for height in 1..200u64 {
            let mut set = lanes.a.clone();
            if let Some(member) = set.members.values_mut().next() {
                member.weight = u128::from(height) + 1_000;
            }
            assert!(proofs.record_lane_set(height, &set));
            proofs.record_lane_set(height, &lanes.b);
        }
        assert_eq!(proofs.lane_sets.len(), LANE_ROWS);
        assert_eq!(proofs.lane_set(&lanes.b.root()), Some(&lanes.b));
    }
    use crate::chain::blockchain::Blockchain;
    use crate::consensus::ldf::certificate::tests::{
        certify, lanes_in_era, lanes_with_window, subject, Lanes,
    };
    use crate::core::block::Block;
    use budlum_types::ldf::{
        advance, follow_checkpoint, follow_deep_lock, verify_ldf_checkpoint, LdfCheckpointProof,
        LdfVerifyError,
    };

    const DEV: u64 = 45_262;

    /// A devnet chain of 19 blocks whose block 8, the last checkpoint of the
    /// first epoch, commits the lane sets of `next`. The checkpoints in `old`
    /// are certified by `first`, the ones in `new` by `next`. Block 18, the
    /// last checkpoint of the second epoch, commits the sets of `next` again.
    pub(crate) fn chain_over_an_epoch(
        first: &mut Lanes,
        next: &mut Lanes,
        old: &[u64],
        new: &[u64],
    ) -> Blockchain {
        let engine = std::sync::Arc::new(crate::consensus::pow::PoWEngine::new(0));
        let mut chain = Blockchain::new(engine, None, DEV, None);
        let rotation = LaneRotation {
            lane_a_root: next.a.root(),
            lane_b_root: next.b.root(),
            seats_root: [0x5E; 32],
        };
        for height in 1..20u64 {
            let previous = chain.last_block().hash.clone();
            let mut block = Block::new(height, previous, Vec::new());
            block.chain_id = DEV;
            if matches!(height, 8 | 18) {
                block.next_lane_set_root = Some(budlum_types::export::next_lane_set_root(
                    &rotation.lane_a_root,
                    &rotation.lane_b_root,
                    &rotation.seats_root,
                ));
            }
            block.hash = block.calculate_hash();
            chain.chain.push(block);
        }
        chain.client_proofs.record_rotation(8, rotation);
        chain.client_proofs.record_rotation(18, rotation);
        let mut sign = |lanes: &mut Lanes, heights: &[u64]| {
            for height in heights {
                chain.client_proofs.record_lane_set(*height, &lanes.a);
                chain.client_proofs.record_lane_set(*height, &lanes.b);
                let block = &chain.chain[usize::try_from(*height).unwrap()];
                let mut signed = subject(lanes, *height, 0);
                signed.chain_id = DEV;
                signed.block_hash = hex::decode(&block.hash).unwrap().try_into().unwrap();
                let certificate = certify(lanes, signed, 3, 3);
                chain.verified_ldf_certificates.insert(*height, certificate);
            }
        };
        sign(first, old);
        sign(next, new);
        let ldf = &mut chain.state.settlement.ldf;
        ldf.rotate_lanes(next.a.clone(), next.b.clone(), Vec::new());
        ldf.final_height = old.iter().chain(new).copied().max().unwrap_or(0);
        chain
    }

    /// The lane sets of the first two epochs of [`DEV`]: the keys of the second
    /// sign the heights 8 to 23.
    pub(crate) fn two_lane_sets() -> (Lanes, Lanes) {
        (lanes_with_window(3, 2), lanes_in_era(4, 3, 8))
    }

    /// The trust a node serves is the genesis sets, not the ones in force,
    /// and a client that starts from it reaches the checkpoints of the next
    /// epoch by following the rotation, and only so.
    #[test]
    fn a_client_reaches_the_next_epoch_through_the_rotation() {
        let (mut first, mut next) = two_lane_sets();
        let chain = chain_over_an_epoch(&mut first, &mut next, &[2, 8, 10], &[12]);
        let trust = chain.ldf_trust();
        assert_eq!(trust.lane_a_root, first.a.root());
        let newest = chain.ldf_checkpoint_proof(Some(12)).unwrap();
        assert_eq!(
            verify_ldf_checkpoint(&trust, &newest),
            Err(LdfVerifyError::SetsNotTrusted)
        );

        let handover = chain.ldf_rotation_proof(0).unwrap().expect("a rotation");
        assert_eq!(handover.certificate.subject.height, 8);
        let (trust, _) = follow_checkpoint(&trust, &handover).unwrap();
        assert_eq!(trust.verified_height, 8);
        assert!(chain.ldf_rotation_proof(8).unwrap().is_none());

        // The old sets certify until the new ones do, and never again.
        let between = chain.ldf_checkpoint_proof(Some(10)).unwrap();
        assert!(between.rotation.is_some());
        let (waiting, _) = follow_checkpoint(&trust, &between).unwrap();
        let (reached, verified) = follow_checkpoint(&waiting, &newest).unwrap();
        assert_eq!(verified.height, 12);
        assert_eq!(reached.next_sets, None);
        assert_eq!(reached.current_sets.unwrap().lane_a_root, next.a.root());
        let mut late = subject(&first, 14, 1);
        late.chain_id = DEV;
        let late = certify(&mut first, late, 2, 2);
        let late =
            crate::light_client::ldf_proof::checkpoint_proof(&late, &first.a, &first.b, None);
        assert!(verify_ldf_checkpoint(&trust, &late).is_ok());
        assert_eq!(
            verify_ldf_checkpoint(&reached, &late),
            Err(LdfVerifyError::SetsNotTrusted)
        );
        // An older checkpoint verifies and takes nothing back.
        let (same, _) = follow_checkpoint(&reached, &handover).unwrap();
        assert_eq!(same, reached);
    }

    /// The checkpoint that commits the next sets can miss its certificate.
    /// The first one certified after it leads back to it by its headers, and
    /// a proof with a header left out or another set named is refused.
    #[test]
    fn a_rotation_whose_checkpoint_was_missed_is_reached_through_the_headers() {
        let (mut first, mut next) = two_lane_sets();
        let chain = chain_over_an_epoch(&mut first, &mut next, &[2, 10], &[12]);
        let trust = chain.ldf_trust();
        let handover = chain.ldf_rotation_proof(2).unwrap().expect("a rotation");
        assert_eq!(handover.certificate.subject.height, 10);
        let rotation = handover.rotation.clone().unwrap();
        assert_eq!(rotation.links.len(), 2);

        let bent = |bend: &dyn Fn(&mut budlum_types::ldf::LdfRotationWire)| {
            let mut rotation = rotation.clone();
            bend(&mut rotation);
            let proof = LdfCheckpointProof {
                rotation: Some(rotation),
                ..handover.clone()
            };
            follow_checkpoint(&trust, &proof).map(|(trust, _)| trust.verified_height)
        };
        let refused = Err(LdfVerifyError::BadRotation);
        assert_eq!(bent(&|_| ()), Ok(10));
        assert_eq!(bent(&|r| drop(r.links.pop())), refused);
        assert_eq!(bent(&|r| r.links.clear()), refused);
        assert_eq!(bent(&|r| r.next_lane_a_root[0] ^= 1), refused);
        assert_eq!(bent(&|r| r.seats_root[0] ^= 1), refused);

        let (trust, _) = follow_checkpoint(&trust, &handover).unwrap();
        let newest = chain.ldf_checkpoint_proof(Some(12)).unwrap();
        assert!(follow_checkpoint(&trust, &newest).is_ok());
    }

    /// The headers of a chain lead back as far as anyone likes, to the block
    /// that committed the sets of an epoch long gone too. A proof that walks
    /// past a newer commitment is refused: its members have left, and could
    /// certify another chain with nothing to lose.
    #[test]
    fn a_rotation_never_leads_past_a_newer_commitment() {
        let (mut first, mut next) = two_lane_sets();
        let chain = chain_over_an_epoch(&mut first, &mut next, &[2, 8], &[12, 18]);
        let handover = chain.ldf_rotation_proof(2).unwrap().expect("a rotation");
        let (trust, _) = follow_checkpoint(&chain.ldf_trust(), &handover).unwrap();
        let walk_from = |height: usize| {
            let old = chain.client_proofs.rotation(8).unwrap();
            crate::light_client::ldf_proof::rotation_wire(&chain.chain[8..=height], &old)
        };
        let proof = |height: u64, rotation| LdfCheckpointProof {
            rotation,
            ..chain.ldf_checkpoint_proof(Some(height)).unwrap()
        };
        let (at_twelve, _) = follow_checkpoint(&trust, &proof(12, walk_from(12))).unwrap();
        assert_eq!(at_twelve.next_sets.unwrap().lane_a_root, next.a.root());
        assert_eq!(
            follow_checkpoint(&trust, &proof(18, walk_from(18))).map(|_| ()),
            Err(LdfVerifyError::BadRotation)
        );
    }

    /// A client whose anchor is a deep lock learns the sets the chain had
    /// committed by then, whether it is handed the trust or follows the lock.
    #[test]
    fn a_deep_lock_ahead_of_the_client_brings_the_rotation_with_it() {
        let (mut first, mut next) = two_lane_sets();
        let chain = chain_over_an_epoch(&mut first, &mut next, &[2, 10], &[12]);
        let mut trust = chain.ldf_trust();
        trust.deep_lock_interval = 10;
        let mut proof = chain.ldf_checkpoint_proof(Some(10)).unwrap();
        proof.deep_lock = Some(budlum_types::ldf::DeepLockWire {
            previous: None,
            bridge: Vec::new(),
        });
        let anchored = follow_deep_lock(&trust, &proof).unwrap();
        assert_eq!((anchored.height, anchored.verified_height), (10, 10));
        let newest = chain.ldf_checkpoint_proof(Some(12)).unwrap();
        assert!(follow_checkpoint(&anchored, &newest).is_ok());

        proof.rotation = None;
        let anchored = follow_deep_lock(&trust, &proof).unwrap();
        assert!(follow_checkpoint(&anchored, &newest).is_err());
    }
    /// Drive a follower with this node's own answers, as a client would over
    /// RPC, and return the calls it made.
    fn walk(chain: &Blockchain, follower: &mut budlum_types::follow::LdfFollower) -> Vec<u64> {
        let mut asked = Vec::new();
        while let Some(ask) = follower.request() {
            asked.push(ask.height);
            assert!(asked.len() < 20, "the walk does not end: {asked:?}");
            let proof = if ask.method == "bud_getLdfRotationProof" {
                chain.ldf_rotation_proof(ask.height).unwrap()
            } else {
                chain.ldf_checkpoint_proof(Some(ask.height)).ok()
            };
            follower.answer(proof.as_ref()).unwrap();
        }
        asked
    }

    /// A client asks for the checkpoint it wants, for the hand-over when its
    /// sets are old, and for nothing but the checkpoint once it is up to date.
    #[test]
    fn a_follower_walks_to_the_checkpoint_and_is_up_to_date_after_it() {
        use budlum_types::follow::LdfFollower;
        let (mut first, mut next) = two_lane_sets();
        let chain = chain_over_an_epoch(&mut first, &mut next, &[2, 10], &[12]);
        let mut follower = LdfFollower::new(chain.ldf_trust(), 12);
        assert_eq!(walk(&chain, &mut follower), vec![12, 0]);
        assert_eq!(follower.verified().unwrap().height, 12);
        let mut again = LdfFollower::new(follower.trust().clone(), 12);
        assert_eq!(walk(&chain, &mut again), vec![12]);
        assert_eq!(again.trust(), follower.trust());
    }

    /// A node without the hand-over leaves the client where it was, with the
    /// checkpoint unverified.
    #[test]
    fn a_follower_stops_where_a_node_serves_nothing_that_leads_on() {
        use budlum_types::follow::LdfFollower;
        let (mut first, mut next) = two_lane_sets();
        let chain = chain_over_an_epoch(&mut first, &mut next, &[2, 10], &[12]);
        let trust = chain.ldf_trust();
        let mut follower = LdfFollower::new(trust.clone(), 12);
        let newest = chain.ldf_checkpoint_proof(Some(12)).unwrap();
        follower.answer(Some(&newest)).unwrap();
        assert_eq!(follower.answer(None), Err(LdfVerifyError::Unreachable));
        assert_eq!(follower.request(), None);
        assert!(follower.verified().is_none());
        assert_eq!(*follower.trust(), trust);
        // Another checkpoint than the one asked for is no answer.
        let mut other = LdfFollower::new(trust, 10);
        assert_eq!(
            other.answer(Some(&newest)),
            Err(LdfVerifyError::Unreachable)
        );
    }

    /// A client that follows the epochs takes the deep locks it passes as its
    /// anchor, so a later absence is bridged one deep lock at a time.
    #[test]
    fn a_follower_anchors_at_a_deep_lock_it_reached_and_bridges_to_the_next() {
        use crate::consensus::ldf::certificate::LaneAttestation;
        use crate::consensus::ldf::deep_lock::DeepLock;
        use budlum_types::follow::LdfFollower;
        use budlum_types::follow::LdfTaken;
        let mut lanes = lanes_with_window(3, 2);
        let params = crate::consensus::ldf::params::LdfParams {
            deep_lock_interval: 4,
            ..crate::consensus::ldf::params::LdfParams::for_chain(1)
        };
        let trust = crate::light_client::ldf_proof::trust_at(
            1,
            &params,
            0,
            (&lanes.a, &lanes.b),
            None,
            &std::collections::BTreeSet::new(),
        );
        let signed = subject(&lanes, 4, 1);
        let first = DeepLock {
            certificate: certify(&mut lanes, signed, 2, 2),
            previous: Some([0xAB; 32]),
            bridge: Vec::new(),
        };
        let first_proof = crate::light_client::ldf_proof::checkpoint_proof(
            &first.certificate,
            &lanes.a,
            &lanes.b,
            Some(&first),
        );
        // One proof alone leads a client without a walk just as far: the lock
        // names one before it that this client never saw, so no bridge does.
        assert_eq!(
            follow_deep_lock(&trust, &first_proof),
            Err(LdfVerifyError::BrokenChain)
        );
        let (alone, verified) = advance(&trust, &first_proof).unwrap();
        assert_eq!(verified.height, 4);
        assert_eq!(advance(&alone, &first_proof).unwrap().0, alone);
        let mut forged = first_proof.clone();
        forged.certificate.lane_a[0].signature[40] ^= 1;
        assert!(advance(&trust, &forged).is_err());

        let mut follower = LdfFollower::new(trust, 4);
        follower.answer(Some(&first_proof)).unwrap();
        assert_eq!(follower.taken(), LdfTaken::Checkpoint);
        assert_eq!(follower.request().unwrap().height, 4);
        // A deep lock that does not verify is passed over, and says so.
        let mut forged = first_proof.clone();
        forged.certificate.lane_a[0].signature[40] ^= 1;
        let mut without = follower.clone();
        without.answer(Some(&forged)).unwrap();
        assert_eq!(without.taken(), LdfTaken::Nothing);
        assert_eq!((without.request(), without.trust().height), (None, 0));
        follower.answer(Some(&first_proof)).unwrap();
        assert_eq!(follower.taken(), LdfTaken::Anchor);
        assert_eq!(follower.request(), None);
        let anchored = follower.trust().clone();
        assert_eq!(anchored, alone);
        assert_eq!(anchored.height, 4);
        assert_eq!(anchored.deep_lock, Some(first.digest()));

        // The lanes changed since: only the bridge leads on.
        let mut later = lanes_with_window(4, 2);
        let signed = subject(&later, 8, 2);
        let message = DeepLock::bridge_message(&first.digest(), &signed.digest());
        let bridge = lanes
            .sb
            .iter_mut()
            .take(2)
            .map(|(member, signer)| LaneAttestation {
                member: *member,
                signature: signer.sign(9, &message).unwrap(),
            })
            .collect();
        let second = DeepLock {
            certificate: certify(&mut later, signed, 3, 3),
            previous: Some(first.digest()),
            bridge,
        };
        let second_proof = crate::light_client::ldf_proof::checkpoint_proof(
            &second.certificate,
            &later.a,
            &later.b,
            Some(&second),
        );
        let mut follower = LdfFollower::new(anchored, 8);
        follower.answer(Some(&second_proof)).unwrap();
        assert_eq!(follower.request().unwrap().height, 8);
        let mut forged = second_proof.clone();
        forged.deep_lock.as_mut().unwrap().bridge[0].signature[40] ^= 1;
        let mut without = follower.clone();
        without.answer(Some(&forged)).unwrap();
        assert_eq!(without.taken(), LdfTaken::Nothing);
        follower.answer(Some(&second_proof)).unwrap();
        assert_eq!(follower.taken(), LdfTaken::DeepLock);
        // What the walk took is what it checked, and leads the same way.
        let kept = |taken: LdfTaken| taken.of(second_proof.clone());
        assert_eq!(kept(LdfTaken::Nothing), None);
        assert_eq!(kept(LdfTaken::DeepLock), Some(second_proof.clone()));
        assert_eq!(kept(LdfTaken::Checkpoint).unwrap().deep_lock, None);
        let anchor = kept(LdfTaken::Anchor).unwrap().deep_lock.unwrap();
        assert_eq!(anchor.previous, Some(first.digest()));
        assert!(anchor.bridge.is_empty());
        assert_eq!(follower.verified().unwrap().height, 8);
        assert_eq!(follower.trust().deep_lock, Some(second.digest()));
        assert_eq!(advance(&alone, &second_proof).unwrap().0, *follower.trust());
        // Neither a bridge nor sets the client admits: the missing link is why.
        let mut unbridged = second_proof;
        unbridged.deep_lock.as_mut().unwrap().bridge.clear();
        assert_eq!(
            advance(&alone, &unbridged).map(|_| ()),
            Err(LdfVerifyError::BrokenChain)
        );
    }
}
