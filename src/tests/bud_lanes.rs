//! Lanes on the chain: what a block carries of them, in which order, what is
//! left once the words are pruned, and what a node does with a false one.

use crate::bud::lane::hour::{first_height, hour_of};
use crate::bud::lane::pool::{Admission, LanePool};
use crate::bud::lane::{
    block_leaf, chain_name, hour_name, hours_name, owner_id, pad, under, Act, Chain, Hash,
    LaneError, LaneRoots, LaneSection, Message, Owner, Piece, Place, Proof, Receipt, Refusal, Tree,
    LEAF_CALL_SECOND, MESSAGES,
};
use crate::bud::params::BudParams;
use crate::bud::registry::BudRegistry;
use crate::bud::ticket::{
    blind, blind_factor, prove_possession, sign_blinded, ticket_point, ticket_public,
    ticket_secret, unblind, Shown, Ticket, TICKET_QUORUM,
};
use crate::consensus::ldf::sig::Lane;
use crate::core::account::AccountState;
use crate::core::hash::hash_fields_bytes;
use crate::execution::lanes::{apply_section, build_section, LaneOffer};
use std::collections::BTreeMap;

pub(super) const CHAIN: u64 = 45262;
/// The epoch the fixtures start in.
pub(super) const EPOCH: u64 = 3;

pub(super) fn name(what: &str, n: u64) -> Hash {
    hash_fields_bytes(&[what.as_bytes(), &n.to_le_bytes()])
}

/// Validators that sit on ticket boards, and what they keep to themselves.
pub(super) struct Board {
    secrets: BTreeMap<[u8; 32], [u8; 32]>,
    bought: u64,
}

impl Board {
    /// Begins `epoch` and publishes the keys of every board that lacks them.
    pub(super) fn step(&self, r: &mut BudRegistry, epoch: u64) {
        r.begin_epoch(epoch, name("seed", epoch), name("audit", epoch), {
            BudRegistry::full_directory(40)
        });
        let now = r.season_at(epoch);
        for season in [now, now + 1] {
            let Some(board) = r.season(season).map(|s| s.board.clone()) else {
                continue;
            };
            for member in board {
                let (mut keys, mut proofs) = (Vec::new(), Vec::new());
                for class in Ticket::ALL {
                    let secret = ticket_secret(&self.secrets[&member], season, class.class());
                    keys.extend_from_slice(&ticket_public(&secret).to_compressed());
                    let proof = prove_possession(CHAIN, season, class.class(), &secret);
                    proofs.extend_from_slice(&proof);
                }
                // Published before is refused, and that is all.
                let _ = r.register_ticket_keys((CHAIN, epoch), &member, season, keys, &proofs);
            }
        }
    }

    /// `buyer` asks for one ticket for each of `names`. Returns the
    /// purchase and what it cost.
    pub(super) fn ask(
        &mut self,
        r: &mut BudRegistry,
        buyer: [u8; 32],
        class: Ticket,
        names: &[Hash],
    ) -> (Hash, u64) {
        let season = r.season_at(r.epoch());
        let blinded = names
            .iter()
            .flat_map(|n| {
                let point = ticket_point(CHAIN, season, class.class(), n);
                blind(&point, &blind_factor(n))
            })
            .collect();
        self.bought += 1;
        r.buy_tickets(
            (buyer, self.bought),
            (season, class.class()),
            blinded,
            r.epoch(),
        )
        .expect("the board is keyed")
    }

    /// `members` members answer `purchase`.
    pub(super) fn answer(&self, r: &mut BudRegistry, purchase: &Hash, members: usize) {
        let p = r.purchase(purchase).expect("asked").clone();
        let board = r.season(p.season).expect("runs").board.clone();
        for member in board.into_iter().take(members) {
            let secret = ticket_secret(&self.secrets[&member], p.season, p.class.class());
            let signed = p
                .blinded
                .as_chunks::<48>()
                .0
                .iter()
                .flat_map(|b| sign_blinded(&secret, b).unwrap())
                .collect();
            r.answer_tickets(&member, vec![(*purchase, signed)])
                .expect("a true answer");
        }
    }

    /// The tickets of an answered purchase, by the names they were asked for.
    pub(super) fn open(r: &BudRegistry, purchase: &Hash, names: &[Hash]) -> Vec<Shown> {
        let p = r.purchase(purchase).expect("answered");
        names
            .iter()
            .enumerate()
            .map(|(at, n)| {
                let answers: Vec<(u8, [u8; 48])> = p
                    .answers
                    .iter()
                    .map(|(place, a)| (*place, a.as_chunks::<48>().0[at]))
                    .collect();
                let signed = unblind(&answers, &blind_factor(n)).unwrap();
                Shown {
                    season: p.season,
                    class: p.class.class(),
                    names: *n,
                    members: signed.members,
                    signature: signed.signature,
                }
            })
            .collect()
    }

    /// Buys, answers and opens in one go.
    pub(super) fn sell(
        &mut self,
        r: &mut BudRegistry,
        class: Ticket,
        names: &[Hash],
    ) -> Vec<Shown> {
        let (id, _) = self.ask(r, [0xB0; 32], class, names);
        self.answer(r, &id, TICKET_QUORUM as usize);
        Self::open(r, &id, names)
    }
}

/// A state with a keyed board, on a new chain's parameters.
pub(super) fn network() -> (AccountState, Board) {
    let mut bud = BudRegistry::with_full_custodians(40);
    bud.set_params(BudParams::NEW_CHAIN);
    let mut secrets = BTreeMap::new();
    for n in 0..9u8 {
        let member = [0xA0 + n; 32];
        let lane = if n % 2 == 0 { Lane::A } else { Lane::B };
        bud.register_board_key(
            member,
            Some(lane),
            vec![n; crate::crypto::hpke::HPKE_PUBLIC_KEY_LEN],
        )
        .unwrap();
        secrets.insert(member, name("board", u64::from(n)));
    }
    let board = Board { secrets, bought: 0 };
    board.step(&mut bud, EPOCH);
    let mut state = AccountState::new();
    state.epoch_index = EPOCH;
    state.bud = bud.into();
    (state, board)
}

/// The block at `height`; everything three blocks below it is final.
pub(super) fn place(height: u64) -> Place {
    Place {
        chain_id: CHAIN,
        height,
        parent: name("block", height - 1),
        final_height: height.saturating_sub(3),
    }
}

/// An owner's side of a chain of keys.
pub(super) fn keys(class: Ticket, n: u64, len: u16) -> (Chain, Hash) {
    let mut nonce = [0; 16];
    nonce[..8].copy_from_slice(&n.to_le_bytes());
    let chain = Chain::new(
        chain_name(CHAIN, class.purpose(), &nonce),
        &name("owner", n),
        len,
    );
    let id = owner_id(&chain.name, &chain.key(0).unwrap());
    (chain, id)
}

/// The message that opens `chain`, whose first word is `first`.
pub(super) fn opening(n: u64, chain: &Chain, shown: &Shown, first: &[u8]) -> Message {
    let mut nonce = [0; 16];
    nonce[..8].copy_from_slice(&n.to_le_bytes());
    Message::Open {
        class: shown.class,
        season: shown.season,
        nonce,
        anchor: chain.key(0).unwrap(),
        digest: chain.digest(0, first).unwrap(),
        members: shown.members,
        ticket: shown.signature,
    }
}

pub(super) fn word(owner: u64, chain: &Chain, at: u16, said: &[u8]) -> Message {
    Message::Word {
        owner,
        at,
        key: chain.key(at).unwrap(),
        digest: chain.digest(at, said).unwrap(),
    }
}

pub(super) fn act(owner: u64, chain: &Chain, at: u16, act: Act) -> Message {
    Message::Act {
        owner,
        at,
        key: chain.key(at).unwrap(),
        act,
    }
}

/// Builds the block at `height` out of what is given, checks that every
/// other node comes to the same, and goes on from there.
pub(super) fn block(
    state: &mut AccountState,
    height: u64,
    body: Vec<Message>,
    words: Vec<Message>,
) -> (LaneSection, LaneRoots) {
    let offer = LaneOffer {
        body,
        words,
        room: 500_000,
    };
    let mut other = state.clone();
    let (section, roots) = build_section(state, &offer, &place(height)).unwrap();
    let again = apply_section(&mut other, &section, &roots, &place(height)).unwrap();
    assert_eq!(again, roots);
    assert_eq!(other.lanes, state.lanes);
    assert_eq!(other.bud.state_root(), state.bud.state_root());
    (section, roots)
}

/// Seats `count` lanes without tickets: what a block does with words does
/// not ask how their lanes were opened.
pub(super) fn lanes(state: &mut AccountState, count: u64, len: u16) -> Vec<Chain> {
    (0..count)
        .map(|n| {
            let (chain, id) = keys(Ticket::Lane, n, len);
            let first = chain.digest(0, b"first").unwrap();
            let anchor = chain.key(0).unwrap();
            let owner = Owner::open(Ticket::Lane, chain.name, anchor, first, 1, 0);
            assert_eq!(state.lanes.open(id, owner), n);
            chain
        })
        .collect()
}

#[test]
fn a_block_carries_thirteen_thousand_words() {
    let (mut state, _) = network();
    let chains = lanes(&mut state, 13_334, 2);
    let words: Vec<Message> = (0..)
        .zip(&chains)
        .map(|(n, c)| word(n, c, 1, b"an hour"))
        .collect();
    // One more word than fits is offered, and waits for the next block.
    let (section, roots) = block(&mut state, 9, Vec::new(), words.clone());
    assert_eq!(section.words.as_ref().map(Vec::len), Some(13_333));
    assert_eq!(state.lanes.said(0), 2);
    let mut full = section.clone();
    full.words = Some(words);
    assert!(matches!(full.check_shape(), Err(LaneError::Section(_))));
    // It travels in one piece, and what comes back is the same.
    let back = LaneSection::from_wire(&section.to_wire()).unwrap();
    assert_eq!(back, section);
    assert!(back.matches(&roots));
}

#[test]
fn an_act_runs_before_a_word_with_the_same_key() {
    let (mut state, mut board) = network();
    let (chain, id) = keys(Ticket::Carry4G, 5, 66);
    let shown = board.sell(&mut state.bud, Ticket::Carry4G, &[id])[0];
    let bind = Act::Bind([7; 32]);
    let open = opening(5, &chain, &shown, &bind.encode());
    block(&mut state, 5, vec![open], Vec::new());
    let (number, _) = state.lanes.seats().next().unwrap();

    // A stranger saw key 1 on its way and says a word with it.
    let said = word(number, &chain, 1, b"a stranger");
    let true_act = act(number, &chain, 1, bind);
    // Not final yet: the act waits, whoever sends it.
    let mut early = state.clone();
    let (section, _) = block(&mut early, 6, vec![true_act], Vec::new());
    assert!(section.body.is_empty());
    let mut both = state.clone();
    let (section, roots) = block(&mut both, 9, vec![true_act], vec![said]);
    assert_eq!(section.body, [true_act]);
    assert!(section.words_are_empty(), "the act took the key");
    assert_eq!(
        both.lanes.seat(number).unwrap().owner.relay,
        Some([7; 32]),
        "the meter is bound"
    );
    // A block that lists both is refused whole.
    let false_one = LaneSection::new(vec![true_act], vec![said]);
    assert!(apply_section(&mut state, &false_one, &roots, &place(9)).is_err());
}

#[test]
fn a_pruned_node_replays_without_the_words() {
    let (mut state, mut board) = network();
    let chains = lanes(&mut state, 20, 9);
    let (chain, id) = keys(Ticket::Lane, 500, 4);
    let shown = board.sell(&mut state.bud, Ticket::Lane, &[id])[0];
    let start = state.clone();
    let mut blocks = Vec::new();
    for height in 5..=9u64 {
        let at = u16::try_from(height - 4).unwrap();
        let words = (0..)
            .zip(&chains)
            .skip(usize::from(at))
            .map(|(n, c)| word(n, c, at.min(3), b"said"))
            .collect();
        let body = if height == 6 {
            vec![opening(500, &chain, &shown, b"first")]
        } else {
            Vec::new()
        };
        let (section, roots) = block(&mut state, height, body, words);
        blocks.push((height, section, roots, state.lanes.clone()));
    }
    // Blocks 5 to 8 lost their words; the last of them kept the owners.
    let mut late = start.clone();
    for (height, section, roots, owners) in &blocks {
        let section = match height {
            5..8 => section.pruned(None),
            8 => section.pruned(Some(owners.clone())),
            _ => section.clone(),
        };
        assert!(section.matches(roots));
        let again = apply_section(&mut late, &section, roots, &place(*height)).unwrap();
        assert_eq!(again, *roots, "at {height}");
        assert_eq!(late.lanes.is_stale(), *height < 8);
    }
    assert_eq!(late.lanes, state.lanes);
    assert_eq!(late.bud.state_root(), state.bud.state_root());

    // Owners the header does not name are refused.
    let (height, section, roots, _) = &blocks[0];
    let wrong = section.pruned(Some(start.lanes.clone()));
    let mut again = start;
    assert!(apply_section(&mut again, &wrong, roots, &place(*height)).is_err());
}

#[test]
fn a_false_key_costs_the_sender_its_connection() {
    let (mut state, mut board) = network();
    let chains = lanes(&mut state, 3, 9);
    let mut pool = LanePool::default();
    let (liar, honest) = (libp2p::PeerId::random(), libp2p::PeerId::random());
    let good = word(0, &chains[0], 1, b"said");
    let Message::Word {
        owner, at, digest, ..
    } = good
    else {
        unreachable!()
    };
    let key = [9; 32];
    let bad = Message::Word {
        owner,
        at,
        key,
        digest,
    };
    let here = place(9);
    let answer = pool.submit(&state, &bad, &here, Some(liar));
    assert_eq!(answer, Admission::Refused(Refusal::Key.into()));
    assert!(answer.is_false());
    // The true word still gets in, once.
    assert_eq!(
        pool.submit(&state, &good, &here, Some(honest)),
        Admission::Kept
    );
    assert_eq!(
        pool.submit(&state, &good, &here, Some(honest)),
        Admission::Known
    );
    // An owner that is not here yet is no lie.
    let ahead = word(99, &chains[0], 1, b"said");
    assert!(!pool.submit(&state, &ahead, &here, Some(honest)).is_false());

    // A ticket is checked with others; only the sender of the false one goes.
    let (one, one_id) = keys(Ticket::Lane, 70, 3);
    let (two, two_id) = keys(Ticket::Lane, 71, 3);
    let sold = board.sell(&mut state.bud, Ticket::Lane, &[one_id, two_id]);
    let true_open = opening(70, &one, &sold[0], b"first");
    // The ticket of another owner under a name of one's own.
    let false_open = opening(71, &two, &sold[0], b"first");
    for (m, from) in [(&true_open, honest), (&false_open, liar)] {
        assert_eq!(pool.submit(&state, m, &here, Some(from)), Admission::Waits);
    }
    let checked = pool.check(&state, &here);
    assert_eq!(checked.false_peers.into_iter().collect::<Vec<_>>(), [liar]);
    // Only what was checked is relayed.
    assert_eq!(checked.relay, [good, true_open]);
    assert!(pool.check(&state, &here).relay.is_empty());
}

/// The same between two nodes on the wire.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_drops_the_peer_that_sent_a_false_key() {
    use crate::chain::blockchain::Blockchain;
    use crate::chain::chain_actor::ChainActor;
    use crate::consensus::pow::PoWEngine;
    use crate::network::node::Node;
    use crate::network::protocol::{NetworkMessage, TOPIC_LANES};
    use std::sync::Arc;
    use std::time::Duration;

    let (state, chains) = {
        let (mut state, _) = network();
        let chains = lanes(&mut state, 2, 9);
        (state, chains)
    };
    let start = |bootstrap: Vec<String>| {
        let mut blockchain =
            Blockchain::new_with_genesis(Arc::new(PoWEngine::new(0)), None, CHAIN, None, None);
        blockchain.state = state.clone();
        let (actor, chain) = ChainActor::new(blockchain);
        let mut node = Node::new(chain.clone()).unwrap();
        node.bootstrap_peers = bootstrap;
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .unwrap()
            .port();
        node.listen(port).unwrap();
        let (client, peers) = (node.get_client(), node.peer_manager.clone());
        let at = format!("/ip4/127.0.0.1/tcp/{port}/p2p/{}", node.peer_id);
        let tasks = [
            tokio::spawn(async move { actor.run().await }),
            tokio::spawn(async move { node.run().await }),
        ];
        (client, peers, chain, at, tasks)
    };
    let (receiver, peers, chain, at, one) = start(vec![]);
    let (sender, _, _, _, two) = start(vec![at]);
    for client in [&receiver, &sender] {
        client.subscribe(TOPIC_LANES.to_string()).await;
    }
    let beat = Duration::from_millis(100);
    let connected = || {
        peers
            .lock()
            .unwrap()
            .connected_peers()
            .contains(&sender.peer_id)
    };

    // A true word arrives and its sender stays.
    let good = word(0, &chains[0], 1, b"said");
    let ask = serde_json::json!({ "messages": [hex::encode(good.encode())] });
    let mut together = 0;
    for _ in 0..300 {
        let said = NetworkMessage::Lanes(vec![good]);
        sender.broadcast(TOPIC_LANES.to_string(), said).await;
        tokio::time::sleep(beat).await;
        together += u32::from(connected());
        if together == 30 {
            break;
        }
    }
    // Asked once: only the wire can have put it there.
    let became = chain.lane_rpc("bud_laneSubmit", ask).await.unwrap();
    assert!(became.to_string().contains("known"), "{became}");
    assert!(connected());

    // Blocks nobody asked for cost their sender standing, not the connection.
    let before = peers.lock().unwrap().get_score(&sender.peer_id);
    let tip = chain.get_block(0).await.unwrap();
    let said = NetworkMessage::Blocks(vec![tip]);
    sender.broadcast(TOPIC_LANES.to_string(), said).await;
    let mut after = before;
    for _ in 0..100 {
        tokio::time::sleep(beat).await;
        after = peers.lock().unwrap().get_score(&sender.peer_id);
        if after < before {
            break;
        }
    }
    assert!(after < before && connected());

    let Message::Word { owner, digest, .. } = word(1, &chains[1], 1, b"said") else {
        unreachable!()
    };
    let false_word = Message::Word {
        owner,
        at: 1,
        key: [9; 32],
        digest,
    };
    let mut dropped = false;
    for n in 0..3_000 {
        if n % 100 == 0 {
            let said = NetworkMessage::Lanes(vec![false_word]);
            sender.broadcast(TOPIC_LANES.to_string(), said).await;
        }
        tokio::time::sleep(beat / 10).await;
        dropped = !connected();
        if dropped {
            break;
        }
    }
    assert!(dropped, "a false key costs its sender the connection");
    assert!(peers.lock().unwrap().get_score(&sender.peer_id) < 0);
    for task in one.into_iter().chain(two) {
        task.abort();
    }
}

#[test]
fn a_receipt_outlives_the_pruned_block() {
    let (mut state, _) = network();
    let chains = lanes(&mut state, 40, 4);
    let slot = crate::core::chain_config::slot_ms_for_chain_id(CHAIN);
    let first = first_height(1, slot);
    // A call: one piece a second, under the device's own secret.
    let secret = name("secret", 1);
    let piece = |second: u64| Piece {
        kind: LEAF_CALL_SECOND,
        stream: [4; 16],
        place: second,
        bytes: 9_250,
        digest: name("second", second),
    };
    let mut pieces: Vec<Hash> = (0..90).map(|s| piece(s).leaf()).collect();
    pad(&mut pieces, &secret);
    let said = Tree::of(&pieces).root(&under(&secret));

    let words: Vec<Message> = (0..)
        .zip(&chains)
        .map(|(n, c)| word(n, c, 1, if n == 7 { &said } else { b"other" }))
        .collect();
    let (height, spoken) = (first + 2, words[7]);
    let mut leaves = Vec::new();
    let (mut section, mut last) = (None, [0; 32]);
    for at in first..first + 6 {
        let words = if at == height {
            words.clone()
        } else {
            Vec::new()
        };
        let (s, roots) = block(&mut state, at, Vec::new(), words);
        leaves.push(block_leaf(at, &name("block", at), &roots.lane_root));
        last = roots.lane_root;
        if at == height {
            section = Some(s);
        }
    }
    // The first block of the next hour closes this one. It names the block
    // before it, and the heights between are skipped here.
    let next = first_height(2, slot);
    leaves.pop();
    leaves.push(block_leaf(first + 5, &name("block", next - 1), &last));
    block(&mut state, next, Vec::new(), Vec::new());
    assert_eq!(hour_of(next, slot), 2);

    // The device asks for the network's half once.
    let section = section.unwrap();
    let at = section
        .words
        .iter()
        .flatten()
        .position(|w| *w == spoken)
        .unwrap();
    let (_, in_block) = section.proof(at as u64).unwrap();
    let receipt = Receipt {
        piece: piece(42),
        under: under(&secret),
        in_device: Proof::of(&pieces, 42).unwrap(),
        in_lane: None,
        word: spoken,
        mark: chains[7].mark(1, &said).unwrap(),
        in_block,
        height,
        block: name("block", height),
        in_hour: Proof::of(&leaves, 2).unwrap(),
        in_network: state.lanes.hours.proof(1).unwrap(),
    };
    assert_eq!(receipt.verify(CHAIN, &state.lanes.hours.root(CHAIN)), Ok(1));

    // Days later nobody has the words any more. The kept receipt is carried
    // to the newest root by the hours alone.
    let kept = Receipt::decode(&receipt.encode()).unwrap();
    assert!(section.pruned(None).proof(0).is_none());
    let far = first_height(200, slot);
    block(&mut state, far, Vec::new(), Vec::new());
    let root = state.lanes.hours.root(CHAIN);
    assert!(kept.verify(CHAIN, &root).is_err(), "an old way, a new root");
    let carried = Receipt {
        in_network: state.lanes.hours.proof(1).unwrap(),
        ..kept
    };
    assert_eq!(carried.verify(CHAIN, &root), Ok(1));
}

#[test]
fn a_light_client_checks_one_certificate_for_a_year() {
    // A year of hours under the root of one header. The client holds one
    // certified header; each receipt adds seventeen hashes at the most and no
    // signature.
    let hours: Vec<Hash> = (0..8_760).map(|n| name("hour", n)).collect();
    let root = Tree::of(&hours).root(&hours_name(CHAIN));
    for hour in [0u64, 1, 4_379, 8_759] {
        let blocks = [name("a", hour), name("b", hour)];
        let mut year = hours.clone();
        let n = u32::try_from(hour).unwrap();
        year[n as usize] = Tree::of(&blocks).root(&hour_name(CHAIN, n));
        let newest = Tree::of(&year).root(&hours_name(CHAIN));
        let proof = Proof::of(&year, hour).unwrap();
        assert!(proof.hashes.len() <= 17, "{}", proof.hashes.len());
        assert_eq!(
            proof.root(&hours_name(CHAIN), &year[n as usize]).unwrap(),
            newest
        );
        assert_ne!(newest, root);
    }
    // The header names the root, so its hash does; what the certificate
    // signs is that hash.
    let mut block = crate::core::block::Block::new(1, "00".repeat(32), Vec::new());
    block.lanes = Some(LaneRoots {
        lane_root: Tree::default().root(&MESSAGES),
        body_root: Tree::default().root(&MESSAGES),
        hours_root: root,
        state_root: [1; 32],
    });
    let hash = block.calculate_hash();
    let header = crate::core::block::BlockHeader::from_block(&block);
    assert_eq!(header.calculate_hash(), hash);
    let mut other = header;
    if let Some(lanes) = &mut other.lanes {
        lanes.hours_root[0] ^= 1;
    }
    assert_ne!(other.calculate_hash(), hash);
}
