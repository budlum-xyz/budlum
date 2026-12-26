//! The aggregation layer over the real network: four aggregators and one
//! producer, each a chain actor and a libp2p node on localhost. Each
//! transaction signs inline under its account policy and refers to the
//! claim of a polynomial opening; it is handed to an aggregator with that
//! object, travels with it on `agg/object`, the object is proven, the frame
//! travels on `agg/frame`, and the producer carries the transactions in
//! blocks that every node accepts.
//!
//! The backend is the native one, whose proof is the objects themselves: a
//! block holds what 262144 proof bytes hold. The block of a thousand claims
//! needs the STARK backend.

#[cfg(test)]
mod aggregation_network_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::time::sleep;

    use budlum_budl::lms::LmsHeight;
    use zeroize::Zeroizing;

    use crate::aggregation::agg_key::AggregatorKey;
    use crate::aggregation::chain::claim_domain;
    use crate::aggregation::fees::claim_fee;
    use crate::aggregation::params::{AggMode, AggParams};
    use crate::aggregation::tests::support::{reference, reference_digest, reference_envelope};
    use crate::chain::blockchain::Blockchain;
    use crate::chain::chain_actor::{ChainActor, ChainHandle};
    use crate::chain::genesis::GenesisConfig;
    use crate::consensus::pow::PoWEngine;
    use crate::core::address::Address;
    use crate::core::transaction::Transaction;
    use crate::crypto::auth_policy::DeviceRow;
    use crate::crypto::key_derivation::{PolicyAccount, RootSecret};
    use crate::network::node::{Node, NodeClient};
    use crate::network::protocol::{NetworkMessage, TOPIC_AGG_FRAME, TOPIC_AGG_OBJECT};

    const CHAIN: u64 = 45262;
    const FEE: u64 = 100_000;
    const AMOUNT: u64 = 10;
    const AGGREGATORS: usize = 4;
    /// One transaction per aggregator: a frame over two claims was merged
    /// from the work of two aggregators.
    const PER_AGGREGATOR: usize = 1;

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .expect("bind an ephemeral port")
            .local_addr()
            .expect("local address")
            .port()
    }

    fn recipient() -> Address {
        Address::from([0x44; 32])
    }

    /// The policy account of `seed`, with a test device: the devnet is no
    /// public network.
    fn policy_account(seed: u8) -> PolicyAccount {
        RootSecret::derive(&[seed; 32], "")
            .expect("root")
            .policy_account(0, 0, 0, &[0; 32], DeviceRow::TestFast, 0)
            .expect("policy account")
    }

    struct Peer {
        client: NodeClient,
        chain: ChainHandle,
        address: Address,
        port: u16,
        peer_id: String,
        tasks: [tokio::task::JoinHandle<()>; 2],
    }

    impl Peer {
        /// A node of the chain `genesis` that runs its aggregation side with
        /// the key grown from `seed` (whose address is `address`) and dials
        /// `bootstrap`.
        async fn start(genesis: GenesisConfig, seed: [u8; 32], bootstrap: Vec<String>) -> Self {
            let key = AggregatorKey::new(&Zeroizing::new(seed), LmsHeight::H5);
            let address = key.address();
            let blockchain = Blockchain::new_with_genesis(
                Arc::new(PoWEngine::new(0)),
                None,
                CHAIN,
                None,
                Some(genesis),
            );
            let (actor, chain) = ChainActor::new(blockchain);
            let actor_task = tokio::spawn(async move {
                actor.run().await;
            });
            assert!(
                chain.enable_aggregator(key).await.is_some(),
                "the layer is on"
            );
            let mut node = Node::new(chain.clone()).expect("node");
            node.bootstrap_peers = bootstrap;
            let port = free_port();
            // Loopback, which is the only address the peers dial. Listening
            // on every interface also starts libp2p's netlink interface
            // watcher, whose fd tokio registers from a worker thread while the
            // driver turns on another; ThreadSanitizer cannot see the epoll
            // ordering between them and reported 25 races in tokio's
            // `RegistrationSet::allocate` (security-hardening run 48925745548),
            // none in this crate.
            node.listen_on(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port)
                .expect("listen on loopback");
            let client = node.get_client();
            let peer_id = node.peer_id.to_string();
            let node_task = tokio::spawn(async move {
                node.run().await;
            });
            client.subscribe("blocks".to_string()).await;
            client.subscribe("transactions".to_string()).await;
            client.enable_aggregation().await;
            sleep(Duration::from_millis(500)).await;
            Self {
                client,
                chain,
                address,
                port,
                peer_id,
                tasks: [actor_task, node_task],
            }
        }

        fn multiaddr(&self) -> String {
            format!("/ip4/127.0.0.1/tcp/{}/p2p/{}", self.port, self.peer_id)
        }

        /// One tick of the aggregator, published the way the node does it.
        async fn tick(&self) {
            for frame in self.chain.aggregation_tick().await {
                self.client
                    .broadcast(TOPIC_AGG_FRAME.to_string(), NetworkMessage::AggFrame(frame))
                    .await;
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn four_aggregators_and_a_producer_carry_claimed_transactions_over_gossip() {
        let mut accounts: Vec<PolicyAccount> = (0..AGGREGATORS * PER_AGGREGATOR)
            .map(|n| policy_account(u8::try_from(n + 1).expect("small")))
            .collect();
        let mut genesis = GenesisConfig::new(CHAIN);
        for account in &accounts {
            genesis = genesis.with_allocation(Address::from(account.address), 10_000_000);
        }
        let params = AggParams {
            mode: AggMode::On,
            ..AggParams::default()
        };
        genesis.aggregation = Some(params);
        // Two objects fit one frame: a frame can carry the work of two
        // aggregators.
        let per_object = reference(0).0.len() + 64;
        assert!((params.max_proof_bytes - 12) / (per_object + 4) >= 2);

        let producer = Peer::start(genesis.clone(), [0xB7; 32], Vec::new()).await;
        let mut aggregators = Vec::new();
        for n in 0..AGGREGATORS {
            let seed = [0xA0 + u8::try_from(n).expect("small"); 32];
            let peer = Peer::start(genesis.clone(), seed, vec![producer.multiaddr()]).await;
            aggregators.push(peer);
        }
        // Handshakes and the gossip meshes of the two topics.
        sleep(Duration::from_secs(6)).await;

        // Every aggregator is handed its transactions with their objects:
        // into the chain, then to the network on `agg/object`.
        let domain = claim_domain(CHAIN).expect("a claim domain");
        for (n, account) in accounts.iter_mut().enumerate() {
            let number = u16::try_from(n).expect("small");
            let mut tx = Transaction::new_with_fee(
                Address::from(account.address),
                recipient(),
                AMOUNT,
                FEE,
                0,
                vec![],
            );
            tx.chain_id = CHAIN;
            tx.claim_refs = vec![reference_digest(number, domain)];
            tx.sign_v10(&mut account.signer, 0, tx.nonce == 0, &[0u8; 32])
                .expect("policy signature");
            let envelope = reference_envelope(number, domain, tx.signing_hash()).encode();
            let peer = &aggregators[n % AGGREGATORS];
            assert_eq!(
                peer.chain
                    .submit_agg_object(envelope.clone(), tx.clone())
                    .await,
                Ok(true)
            );
            peer.client
                .broadcast(
                    TOPIC_AGG_OBJECT.to_string(),
                    NetworkMessage::AggObject {
                        envelope,
                        transaction: tx,
                    },
                )
                .await;
        }

        // Rounds: the aggregators tick and publish, the producer builds a
        // block and every node takes it.
        let total = accounts.len();
        let mut carried = 0usize;
        let mut segments_seen = std::collections::BTreeSet::new();
        let mut largest = 0usize;
        let deadline = std::time::Instant::now() + Duration::from_secs(120);
        while carried < total && std::time::Instant::now() < deadline {
            sleep(Duration::from_millis(1500)).await;
            for peer in &aggregators {
                peer.tick().await;
            }
            sleep(Duration::from_millis(1500)).await;
            let Some(block) = producer.chain.produce_block(producer.address).await else {
                continue;
            };
            if let Some(frame) = block.claim_frame.as_ref() {
                assert_eq!(frame.claims.len(), block.transactions.len());
                for tx in &block.transactions {
                    // Each transaction signs inline and refers to one claim.
                    assert!(tx.auth_claim.is_none());
                    assert_eq!(tx.claim_refs.len(), 1);
                }
                carried += frame.claims.len();
                largest = largest.max(frame.claims.len());
                segments_seen.extend(frame.segments.iter().map(|segment| segment.aggregator));
            }
            for peer in &aggregators {
                if let Err(error) = peer.chain.validate_and_add_block(block.clone()).await {
                    // The node may have pulled the block over `/sync`
                    // before it was handed over here.
                    let held = peer.chain.get_block(block.index).await;
                    assert_eq!(
                        held.map(|held| held.hash),
                        Some(block.hash.clone()),
                        "a node refused the block: {error}"
                    );
                }
            }
        }

        assert_eq!(
            carried, total,
            "every transaction reached a block through the two topics"
        );
        // The producer never ticked: it got every transaction from
        // `agg/object` and every frame from `agg/frame`, and each segment it
        // carried belongs to one of the aggregators. Which of them proved an
        // object first is a race, so the shares are not fixed.
        let known: std::collections::BTreeSet<Address> =
            aggregators.iter().map(|peer| peer.address).collect();
        assert!(!segments_seen.is_empty() && segments_seen.is_subset(&known));
        // A frame over more objects than one aggregator was handed: objects
        // or frames of the others reached the one that built it.
        assert!(
            largest > PER_AGGREGATOR,
            "largest block frame: {largest} claims"
        );

        // Every node ends on the same tip: same block, same state root.
        let height = producer.chain.get_height().await;
        let tip = producer
            .chain
            .get_block(height)
            .await
            .map(|block| (block.hash, block.state_root));
        assert!(tip.is_some());
        let mut paid = 0u64;
        for peer in &aggregators {
            assert_eq!(peer.chain.get_height().await, height);
            let theirs = peer
                .chain
                .get_block(height)
                .await
                .map(|block| (block.hash, block.state_root));
            assert_eq!(theirs, tip);
            paid += producer.chain.get_balance(&peer.address).await;
        }
        // Every claim paid the aggregator share once, to whoever proved it.
        let claims = u64::try_from(total).expect("small");
        let fee = claim_fee(&params, &reference(0).1);
        assert_eq!(paid, claims * (fee / 2));
        let sent = claims * AMOUNT;
        assert_eq!(producer.chain.get_balance(&recipient()).await, sent);

        for peer in aggregators.into_iter().chain([producer]) {
            for task in peer.tasks {
                task.abort();
            }
        }
    }
}
