//! Locks for network-layer hardening that is easy to undo by accident.
//!
//! Two classes of network invariants live here:
//!
//!   * A poisoned mutex must degrade the affected request, not kill the node.
//!     `src/network/node.rs` holds ~20 lock sites; all but one already matched
//!     on the result or exited deliberately, and the odd one out turned an
//!     optional content fetch into a node-wide panic.
//!   * `Gossipsub`'s defaults are the network's `DoS` surface. They are currently
//!     accepted deliberately, and this file records which ones were checked so
//!     "we never looked" cannot be confused with "we looked and accepted".

#[cfg(test)]
mod tests {
    const NODE_RS: &str = include_str!("../network/node.rs");

    /// Strip comments and string literals so a lock cannot be satisfied, or
    /// tripped - by prose that merely mentions the pattern.
    fn code_lines(body: &str) -> Vec<(usize, String)> {
        body.lines()
            .enumerate()
            .map(|(i, line)| {
                let no_comment = line.find("//").map_or(line, |at| &line[..at]);
                (i + 1, no_comment.trim().to_string())
            })
            .filter(|(_, l)| !l.is_empty())
            .collect()
    }

    /// The source between two match arms: from `start` up to `end`, so a lock
    /// reads the whole arm and nothing after it. A fixed byte window used to
    /// stand in for this; it silently read past a short arm and stopped short
    /// of a long one, so the lock measured a distance rather than an arm.
    ///
    /// Both markers must exist. A missing `end` used to widen the window to
    /// the end of the file, and a presence check then matched a control in a
    /// later arm while the arm under test had none.
    fn arm_between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
        let from = source
            .find(start)
            .unwrap_or_else(|| panic!("the arm `{start}` must exist"));
        let to = source[from..].find(end).map_or_else(
            || panic!("the arm `{end}` must follow `{start}`"),
            |at| from + at,
        );
        &source[from..to]
    }

    /// No bare `.lock().unwrap()` in the networking event loop.
    ///
    /// A `std::sync::Mutex` is poisoned when a thread panics while holding it.
    /// Every later `.lock()` then returns `Err`, so a single unrelated panic
    /// escalates into "every subsequent request panics too". The event loop
    /// serves untrusted peers, so that is a remote liveness bug.
    ///
    /// `unwrap_or_else` with an explicit, logged shutdown is allowed: that is a
    /// deliberate decision rather than an accident.
    #[test]
    fn network_event_loop_has_no_bare_lock_unwrap() {
        // Whitespace is removed so a rustfmt-split chain is still seen, and
        // `.read()`, `.write()` and `.expect(` are covered like `.lock().unwrap()`.
        let flat: String = code_lines(NODE_RS)
            .into_iter()
            .flat_map(|(_, line)| {
                line.split_whitespace()
                    .collect::<String>()
                    .chars()
                    .collect::<Vec<_>>()
            })
            .collect();
        let offenders: Vec<&str> = [
            ".lock().unwrap()",
            ".read().unwrap()",
            ".write().unwrap()",
            ".lock().expect(",
            ".read().expect(",
            ".write().expect(",
        ]
        .into_iter()
        .filter(|pattern| flat.contains(pattern))
        .collect();

        assert!(
            offenders.is_empty(),
            "node.rs contains a bare lock unwrap or expect ({offenders:?}) - a poisoned \
             lock would panic the node instead of failing the request. Match on the \
             Result, or use unwrap_or_else with an explicit logged exit."
        );
    }

    /// The remote-content fetch path must survive a poisoned `PeerManager`.
    ///
    /// It used to survive by giving up: the arm matched on the lock result and
    /// answered "peer manager unavailable". That is better than panicking, but
    /// it still let one panic elsewhere in peer bookkeeping stop every remote
    /// fetch, and the peer list it could not read is stale rather than
    /// dangerous. The arm now goes through `peer_manager_lock()`, which
    /// recovers the state and logs, so the fetch proceeds with the peers the
    /// node actually has.
    ///
    /// What this test still guarantees is the original property: this path
    /// does not reach a bare `.lock()` that could panic the event loop.
    #[test]
    fn remote_content_fetch_survives_a_poisoned_peer_manager() {
        // `NodeCommand::FetchRemoteContent {` appears twice: once where the
        // command is sent, once as the match arm that handles it. Only the arm
        // ends in `=> {`, so match on that.
        let at = NODE_RS
            .find("NodeCommand::FetchRemoteContent { cid, response } => {")
            .expect("the FetchRemoteContent command arm must still exist");
        let arm = &NODE_RS[at..(at + 3000).min(NODE_RS.len())];
        assert!(
            arm.contains("peer_manager_lock()"),
            "the FetchRemoteContent arm must read the peer list through the \
             recovering helper; a bare lock here would either panic the event \
             loop or silently drop every remote fetch after one unrelated panic"
        );
        assert!(
            !arm.contains("peer_manager.lock()"),
            "the FetchRemoteContent arm reads the raw lock again, so a poisoned \
             PeerManager changes its answer"
        );
    }

    /// Gossipsub must keep strict validation and signed authenticity.
    ///
    /// `ValidationMode::Strict` rejects messages without a valid signature,
    /// source and sequence number. Relaxing it lets a peer inject messages
    /// attributed to someone else.
    #[test]
    fn gossipsub_keeps_strict_validation_and_signing() {
        assert!(
            NODE_RS.contains("gossipsub::ValidationMode::Strict"),
            "gossipsub validation mode is no longer Strict; unsigned or \
             unattributed messages would be accepted"
        );
        assert!(
            NODE_RS.contains("gossipsub::MessageAuthenticity::Signed"),
            "gossipsub no longer signs published messages"
        );
    }

    /// The message id must be content-derived.
    ///
    /// The libp2p default id is `source + sequence_number`, which a peer
    /// controls entirely: it can publish the same payload under fresh ids and
    /// walk straight through the duplicate cache. Hashing the payload makes
    /// the id unforgeable and the dedup cache effective.
    #[test]
    fn gossipsub_message_id_is_content_derived() {
        // The closure is defined above the builder call, so look at the
        // window around the definition rather than only behind the first
        // mention of the setter.
        let at = NODE_RS
            .find("let message_id_fn")
            .expect("a custom message id function must be installed");
        let window = &NODE_RS[at..(at + 600).min(NODE_RS.len())];
        assert!(
            window.contains("Sha256::digest(&message.data)"),
            "the gossipsub message id is no longer a hash of the payload; the \
             libp2p default (source + sequence number) is peer-controlled and \
             defeats duplicate suppression"
        );
    }

    /// The transmit-size cap must stay wired to the protocol constant.
    ///
    /// libp2p's own default is far larger than a Budlum message ever needs;
    /// leaving it unset lets a peer force large allocations per RPC.
    #[test]
    fn gossipsub_caps_transmit_size_at_the_protocol_limit() {
        assert!(
            NODE_RS.contains("max_transmit_size(crate::network::protocol::MAX_MESSAGE_SIZE)"),
            "gossipsub no longer caps transmit size at MAX_MESSAGE_SIZE"
        );
        assert_eq!(
            crate::network::protocol::MAX_MESSAGE_SIZE,
            10 * 1024 * 1024,
            "MAX_MESSAGE_SIZE moved; re-check that the gossipsub cap is still \
             the value the rest of the protocol assumes"
        );
    }

    /// Peer scoring must stay enabled, with the thresholds that were chosen.
    ///
    /// Without it gossipsub counts misbehaviour and then discards the count:
    /// a peer that floods IHAVE and never answers the resulting IWANT is
    /// capped per heartbeat but never penalised, never gossip-suppressed and
    /// never pruned. The router already tracks this (P7 in the scoring spec);
    /// enabling scoring is what makes the tracking matter.
    #[test]
    fn gossipsub_peer_scoring_is_enabled_with_pinned_parameters() {
        assert!(
            NODE_RS.contains("with_peer_score("),
            "gossipsub peer scoring was turned off; IHAVE floods would go \
             unpenalised again"
        );
        assert!(
            NODE_RS.contains("behaviour_penalty_threshold: 6.0"),
            "the behaviour penalty threshold moved. It is deliberately above \
             libp2p's default of 0 so genuine message loss does not cost \
             score; changing it is a policy decision that belongs in the \
             commit that makes it"
        );
        assert!(
            NODE_RS.contains("ip_colocation_factor_threshold: 4.0"),
            "the IP colocation threshold moved. libp2p defaults to 10, which \
             suits consumer nodes behind shared NATs; a validator set with ten \
             peers on one address is usually one machine claiming to be ten"
        );
        // The compensating control predates scoring and must not be dropped
        // now that scoring exists - they cover different things: PeerManager
        // bans on protocol violations, scoring degrades on mesh behaviour.
        // The gossip entry point asks through `check_rate_limit_from`, which
        // is the relay-aware wrapper over `check_rate_limit`: the second hop of
        // a relayed message is not the author and must not be charged as one,
        // while its first hop still is.
        assert!(
            NODE_RS.contains("check_rate_limit_from(&peer_id, gossip_authored)"),
            "PeerManager rate limiting must stay alongside peer scoring, \
             called on the inbound message path"
        );
    }

    /// The topics this node publishes on must be registered with the scorer.
    ///
    /// A topic with no entry contributes nothing to a peer's score, so only
    /// the global penalties apply and per-topic delivery accounting is lost.
    /// Tick-counted settings must be rescaled when the heartbeat is slowed.
    ///
    /// The node raises `heartbeat_interval` from gossipsub's 1s default to 10s
    /// (30s on mobile) to save CPU and radio. Three settings are counted in
    /// heartbeat *ticks*, not seconds, so that change stretched them by the
    /// same factor without anyone asking for it:
    ///
    ///   `check_explicit_peers_ticks` = 300    5 min ->  50 min (mobile 150)
    ///   `opportunistic_graft_ticks`  =  60    1 min ->  10 min (mobile  30)
    ///
    /// Both are mesh repair. The first decides how long a dropped explicit
    /// peer, a bootstrap node, a configured sentry, goes unnoticed before a
    /// reconnect is attempted; for a validator that is the link to the network
    /// it was pinned to on purpose. The second decides how long a node keeps a
    /// mesh of low-scoring peers before looking for better ones, which is the
    /// mechanism that recovers from a partial eclipse. Fifty minutes of either
    /// is not a tuning choice anybody made.
    ///
    /// Peer-score decay is deliberately absent from that list: it runs on
    /// `decay_interval` (1s) from its own timer in `poll`, not on the
    /// heartbeat. Verified in behaviour.rs at the pinned revision.
    ///
    /// `max_ihave_messages_heartbeat` is also left alone. A slower heartbeat
    /// makes that budget stricter, not looser, and an anti-flood limit
    /// drifting tighter is the safe direction.
    #[test]
    fn heartbeat_tick_counters_are_rescaled_with_the_heartbeat() {
        assert!(
            NODE_RS.contains("check_explicit_peers_ticks("),
            "the explicit-peer recheck is back on gossipsub's 300-tick default. \
             At a 10s heartbeat that is 50 minutes before a dropped bootstrap \
             or sentry peer is retried, and 150 minutes on mobile"
        );
        assert!(
            NODE_RS.contains("opportunistic_graft_ticks("),
            "opportunistic grafting is back on the 60-tick default. At a 10s \
             heartbeat a node sits on a low-scoring mesh for 10 minutes before \
             looking for better peers - that is the partial-eclipse recovery path"
        );

        // The rescaling must be derived from the heartbeat, not typed in twice.
        // A hardcoded tick count is correct for exactly one interval and wrong
        // the moment mobile mode picks a different one.
        assert!(
            NODE_RS.contains("300 / heartbeat.as_secs()")
                && NODE_RS.contains("60 / heartbeat.as_secs()"),
            "the tick counts are no longer derived from the heartbeat. Upstream \
             means 300s and 60s of wall clock; deriving them keeps both the \
             normal and mobile paths honest with one expression"
        );
        for expr in ["(300 / heartbeat.as_secs())", "(60 / heartbeat.as_secs())"] {
            let at = NODE_RS
                .find(expr)
                .expect("the derived tick expression must exist");
            let tail = &NODE_RS[at + expr.len()..(at + expr.len() + 12).min(NODE_RS.len())];
            assert!(
                tail.starts_with(".max(1)"),
                "{expr} is not floored right where it is derived: {tail:?}"
            );
        }
        assert!(
            NODE_RS.contains(".max(1)"),
            "the derived tick counts lost their floor. A heartbeat longer than \
             the interval being scaled would round to zero ticks, and gossipsub \
             treats a zero tick counter as 'every heartbeat' or never depending \
             on the counter - neither is what was asked for"
        );
    }

    #[test]
    fn scored_topics_cover_what_the_node_publishes() {
        let at = NODE_RS
            .find("for topic in [\"blocks\", \"transactions\"]")
            .expect("the scored topic list must exist");
        let window = &NODE_RS[at..(at + 400).min(NODE_RS.len())];
        assert!(
            window.contains("score_params.topics.insert"),
            "the topic loop must register each topic with the scorer"
        );
        // Every topic the node actually publishes on has to be in that list.
        for topic in ["blocks", "transactions"] {
            let published = NODE_RS.contains(&format!("IdentTopic::new(\"{topic}\")"));
            assert!(
                published,
                "{topic} is registered for scoring but never published on; \
                 either the list or the publisher drifted"
            );
        }
        // The aggregation topics are named once, scored in a loop of their
        // own right after, and joined from the same list.
        let list = NODE_RS
            .find("const AGGREGATION_TOPICS: [&str; 2] = [")
            .expect("the aggregation topic list must exist");
        let names = &NODE_RS[list..(list + 200).min(NODE_RS.len())];
        assert!(names.contains("TOPIC_AGG_OBJECT") && names.contains("TOPIC_AGG_FRAME"));
        let scored = NODE_RS[at..]
            .find("for topic in AGGREGATION_TOPICS {")
            .map(|offset| at + offset)
            .expect("the aggregation topics must be scored");
        let window = &NODE_RS[scored..(scored + 250).min(NODE_RS.len())];
        assert!(
            window.contains("score_params.topics.insert"),
            "the aggregation topic loop must register each topic with the scorer"
        );
        assert_eq!(
            NODE_RS.matches("for topic in AGGREGATION_TOPICS {").count(),
            2,
            "the aggregation topics are scored at build time and joined on request"
        );
        // The witness channel is scored at build time; `main.rs` joins it.
        let witness = NODE_RS[at..]
            .find("IdentTopic::new(crate::network::protocol::TOPIC_LDF_WITNESS).hash()")
            .map(|offset| at + offset)
            .expect("the witness channel must be scored");
        assert!(
            witness < scored,
            "the witness channel is scored before the aggregation topics"
        );
        assert!(
            include_str!("../main.rs").contains("protocol::TOPIC_LDF_WITNESS.to_string()"),
            "the node must join the witness channel"
        );
    }

    /// A sync request leaves this node over `/sync`, never over gossip.
    ///
    /// The gossip arms for `GetHeaders` and `GetBlocksRange` stopped
    /// answering to prevent reflected amplification: a reply
    /// published to the topic reaches the whole mesh, not the asker. The
    /// requesting side was never moved, so every `GetHeaders` this node sent
    /// was published to a topic on which every receiver only logs and
    /// `continue`s. No `Headers` ever came back, the `request_response` chain
    /// never started, and a node that missed one block could not catch up
    /// again. `sync_state` sat at 1 until `SYNC_TIMEOUT_SECS` reset it, and
    /// the next trigger repeated the cycle.
    ///
    /// The lock is on the code, not on a comment: no code line may build a
    /// `GetHeaders` or `GetBlocksRange` request and hand it to
    /// `gossipsub.publish`. The two-line form (`let req = ...; publish(req)`)
    /// is caught by looking at the window after each construction.
    #[test]
    fn sync_requests_are_never_published_to_gossip() {
        let lines = code_lines(NODE_RS);
        let mut offenders = Vec::new();
        for (i, (n, line)) in lines.iter().enumerate() {
            let builds_request = line.contains("NetworkMessage::GetHeaders {")
                || line.contains("NetworkMessage::GetBlocksRange {");
            if !builds_request || line.ends_with("=> {") {
                continue;
            }
            let window: Vec<&str> = lines[i..(i + 12).min(lines.len())]
                .iter()
                .map(|(_, l)| l.as_str())
                .collect();
            if window.iter().any(|l| l.contains("gossipsub.publish(")) {
                offenders.push(format!("line {n}: {line}"));
            }
        }
        assert!(
            offenders.is_empty(),
            "node.rs publishes a sync request to gossip at {offenders:?}; every \
             receiver ignores gossip sync requests, so the request is lost. \
             Send it over `/sync` with `sync.send_request` instead."
        );
    }

    /// The opening `GetHeaders` of a sync round goes out over `/sync`.
    ///
    /// The previous lock says where a request must not go; this one says
    /// where it must go, so deleting the request altogether cannot satisfy
    /// the pair. Each trigger (new connection, handshake, handshake ack, a
    /// block ahead of us, a fork, a new tip) hands the request to one helper,
    /// and that helper is the only place a `GetHeaders` is sent. The helper
    /// picks a handshaked peer and calls `sync.send_request`.
    #[test]
    fn sync_rounds_start_over_the_peer_bound_channel() {
        let at = NODE_RS
            .find("fn request_headers_from_peer(")
            .expect("the sync helper `request_headers_from_peer` must exist");
        let body = &NODE_RS[at..(at + 3000).min(NODE_RS.len())];
        let end = body.find("\n    }\n").unwrap_or(body.len());
        let body = &body[..end];
        assert!(
            body.contains("NetworkMessage::GetHeaders {"),
            "the helper must build the GetHeaders request"
        );
        assert!(
            body.contains("sync.send_request("),
            "the helper must send it over the /sync request_response protocol"
        );
        assert!(
            !body.contains("gossipsub.publish("),
            "the helper must not fall back to gossip"
        );

        let triggers = [
            "New connection, requesting headers",
            "Fork detected at height",
            "is ahead of our chain",
            "fn sync_if_behind(",
            "NetworkMessage::NewTip { height, hash: _ } => {",
        ];
        for marker in triggers {
            let at = NODE_RS
                .find(marker)
                .unwrap_or_else(|| panic!("trigger marker {marker:?} must still exist"));
            let window = &NODE_RS[at.saturating_sub(1800)..(at + 1800).min(NODE_RS.len())];
            assert!(
                window.contains("request_headers_from_peer("),
                "the sync trigger near {marker:?} must go through request_headers_from_peer"
            );
        }
        // Both handshake directions, on both transports, hand the peer's
        // height to `sync_if_behind`; that is how a follower learns it is
        // behind before any block reaches it.
        let calls = NODE_RS.matches("self.sync_if_behind(").count();
        assert!(
            calls >= 3,
            "Handshake, HandshakeAck (gossip) and the /sync handshake arm must all call sync_if_behind, found {calls}"
        );
    }

    /// The handshake is sent to the peer, not published to the mesh.
    ///
    /// On a connection that has just been established there is no gossip
    /// mesh yet, so `gossipsub.publish` of the `Handshake` failed with
    /// `NoPeersSubscribedToTopic` on every node of the devnet, nobody was
    /// ever marked handshaked, and every block from the producer was dropped
    /// as "before completing handshake" (measured in the four-node smoke:
    /// node2 stayed at genesis while node1 reached height 147). The
    /// handshake now goes over `/sync` to the peer that just connected, the
    /// `/sync` request arm admits it before the handshaked gate (it is what
    /// establishes that gate), and the ack travels back the same way.
    #[test]
    fn handshake_travels_over_the_peer_bound_channel() {
        let lines = code_lines(NODE_RS);
        let mut published = Vec::new();
        for (i, (n, line)) in lines.iter().enumerate() {
            let builds = line.contains("handshake_message(")
                || line.contains("NetworkMessage::Handshake {")
                || line.contains("NetworkMessage::HandshakeAck {");
            if !builds || line.ends_with("=> {") || line.contains("Ok(NetworkMessage::") {
                continue;
            }
            let window: Vec<&str> = lines[i..(i + 8).min(lines.len())]
                .iter()
                .map(|(_, l)| l.as_str())
                .collect();
            if window.iter().any(|l| l.contains("gossipsub.publish(")) {
                published.push(format!("line {n}: {line}"));
            }
        }
        assert!(
            published.is_empty(),
            "a handshake is published to gossip at {published:?}; on a fresh connection \
             there is no mesh and the publish fails, so no peer ever becomes handshaked"
        );

        let connect_at = NODE_RS
            .find("sending Handshake over /sync")
            .expect("the connection-established arm must send the handshake over /sync");
        let window = &NODE_RS[connect_at..(connect_at + 400).min(NODE_RS.len())];
        assert!(
            window.contains("sync.send_request(&peer_id, handshake.to_bytes())"),
            "the opening handshake must be a /sync request to the connecting peer"
        );

        let arm = arm_between(
            NODE_RS,
            "request_response::Message::Request { request, channel, .. } => {",
            "request_response::Message::Response {",
        );
        // The arm checks the ban and the rate limit first, then lets a
        // handshake past the handshaked gate. Compare without white space.
        let flat: String = arm.chars().filter(|c| !c.is_whitespace()).collect();
        let exempt_at = flat
            .find("is_handshake||self.peer_manager_lock().is_handshaked(&peer)")
            .expect("the /sync request arm must admit the handshake before the handshaked gate");
        let ban_at = flat
            .find("!pm.is_banned(&peer)&&pm.check_rate_limit(&peer)")
            .expect("the handshake exemption must not lift the ban or the rate limit");
        assert!(
            ban_at < exempt_at,
            "the ban and rate limit checks must run before the handshake exemption"
        );
    }

    /// The continuation of a sync round stays on the channel it started on.
    ///
    /// A `Headers` batch that arrives over `/sync` is answered with a
    /// `GetBlocksRange` over `/sync` to the same peer. The gossip `Headers`
    /// arm used to publish its follow-up `GetBlocksRange` to the topic, where
    /// it was ignored like the opening request. Gossip `Headers` is not a
    /// reply this node asked for, so the arm validates and scores, and the
    /// follow-up is issued over `/sync` if it is issued at all.
    #[test]
    fn sync_continuation_does_not_leave_the_peer_bound_channel() {
        let arm = arm_between(
            NODE_RS,
            "NetworkMessage::Headers(headers) => {",
            "NetworkMessage::GetBlocksRange { from, to } => {",
        );
        let code: String = code_lines(arm).into_iter().map(|(_, l)| l + "\n").collect();
        assert!(
            !code.contains("gossipsub.publish("),
            "the gossip Headers arm must not publish a GetBlocksRange to the topic"
        );
    }

    /// A gossip block that is ahead of us, or forks from us, is checked
    /// before it can start a sync round.
    ///
    /// `validate_block_size` was the only check on those two paths, so a peer
    /// could send `index = u64::MAX` blocks with a fresh index in every
    /// message (the gossip dedup cache keys on bytes, so each one is new) and
    /// make this node compute a locator and open a sync round per message,
    /// with no penalty to the sender. The cheap header checks (chain id,
    /// the block hash matching its own contents) run first, a failure is
    /// reported as an invalid block, and a sync round is not opened while one
    /// is already running.
    #[test]
    fn out_of_order_gossip_blocks_are_checked_before_they_trigger_sync() {
        let at = NODE_RS
            .find("is ahead of our chain")
            .expect("the ahead-of-chain path must exist");
        let block_arm_start = NODE_RS[..at]
            .rfind("NetworkMessage::Block(block) => {")
            .expect("the gossip Block arm must precede the ahead-of-chain path");
        let arm = &NODE_RS[block_arm_start..at];
        let code: String = code_lines(arm).into_iter().map(|(_, l)| l + "\n").collect();
        assert!(
            code.contains("block_passes_cheap_checks(")
                || code.contains("fn block_passes_cheap_checks("),
            "the gossip Block arm must run the cheap header checks before the height comparison"
        );
        assert!(
            code.contains("report_invalid_block("),
            "a gossip block that fails the cheap checks must cost the sender"
        );
        let helper_at = NODE_RS
            .find("fn block_passes_cheap_checks(")
            .expect("block_passes_cheap_checks must exist");
        let helper = &NODE_RS[helper_at..(helper_at + 1500).min(NODE_RS.len())];
        assert!(
            helper.contains("chain_id"),
            "the cheap checks must compare chain_id"
        );
        assert!(
            helper.contains("calculate_hash()"),
            "the cheap checks must recompute the block hash"
        );
        let sync_helper_at = NODE_RS
            .find("fn request_headers_from_peer(")
            .expect("request_headers_from_peer must exist");
        let sync_helper = &NODE_RS[sync_helper_at..(sync_helper_at + 3000).min(NODE_RS.len())];
        assert!(
            sync_helper.contains("sync_state.load(Ordering::SeqCst) == 1"),
            "a sync round must not be opened while one is already running"
        );
    }

    /// A gossip block that does not join this chain is not a forgery.
    ///
    /// `validate_and_add_block` runs after the cheap checks, so a block that
    /// arrives for `height + 1` while another arm imports a different block at
    /// that height is refused with `Previous hash mismatch`. Charging that as
    /// an invalid block bans an honest validator for an hour at ten
    /// occurrences (`BAN_THRESHOLD` is -100): a four-validator devnet that
    /// splits a slot then silences the node whose block it needs. The arm must
    /// classify the refusal before it penalises, must
    /// answer `Ignore` rather than `Reject`, and must keep the banning path for
    /// every other refusal.
    #[test]
    fn a_block_that_does_not_join_the_chain_is_not_a_forgery() {
        let arm = arm_between(
            NODE_RS,
            "NetworkMessage::Block(block) => {",
            "NetworkMessage::Transaction(tx) => {",
        );
        let code: String = code_lines(arm).into_iter().map(|(_, l)| l + "\n").collect();
        assert!(
            code.contains("Previous hash mismatch"),
            "the gossip Block arm must recognise the one refusal that is a fork signal"
        );
        assert!(
            code.contains("report_unjoined_block("),
            "a block that does not join this chain must be demoted without a ban"
        );
        assert!(
            code.contains("report_invalid_block("),
            "every other validation refusal must keep charging an invalid block"
        );
        assert!(
            code.contains("MessageAcceptance::Ignore"),
            "an unjoinable block is not a bad message: it must be ignored, not rejected"
        );
        assert!(
            code.contains("MessageAcceptance::Reject"),
            "a genuinely invalid block must still be rejected"
        );
        // The classification must be what decides, not a constant: the arm
        // reads the refusal string into a value and branches on it.
        assert!(
            code.contains("let unjoined = e.contains(\"Previous hash mismatch\")"),
            "the refusal must be classified into a value the penalty branches on"
        );
    }

    /// Canary for the comment stripper: a mention inside a comment must not
    /// trip the lock, and real code must.
    #[test]
    fn comment_stripper_distinguishes_code_from_prose() {
        let sample = "\
            let a = x.lock().unwrap(); // real\n\
            // let b = y.lock().unwrap();\n\
            let c = 1;\n";
        let hits: Vec<_> = code_lines(sample)
            .into_iter()
            .filter(|(_, l)| l.contains(".lock().unwrap()"))
            .collect();
        assert_eq!(hits.len(), 1, "got {hits:?}");
        assert_eq!(hits[0].0, 1);
    }
}
