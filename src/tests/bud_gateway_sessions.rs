//! Upload sessions of any length through a gateway: the spool, the tickets
//! that pay for it, and the delivery from disk.

use super::bud_volumes::{chain, payer_ticket_keys, run, Payer, GATEWAY};
use crate::bud::client::shares_from_answer;
use crate::bud::content_id::ContentId;
use crate::bud::delivery::Push;
use crate::bud::fees::split_storage_fee;
use crate::bud::gateway_spool::GatewaySettings;
use crate::bud::placement::Durability;
use crate::bud::registry::{BudQuery, ObjectKey, TicketClaim};
use crate::bud::rpc::{BudRpcService, BudRpcView};
use crate::bud::symbol_protocol::BudSymbolStore;
use crate::bud::tx::BudTx;
use crate::bud::upload::MAX_BUFFERED_UPLOAD_BYTES;
use crate::bud::view::MemorySymbolNetwork;
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::transaction::DEFAULT_CHAIN_ID;
use serde_json::{json, Value};

const NOW: u64 = 1_000_000;

/// Bytes no codec shrinks.
fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out.truncate(len);
    out
}

struct Node {
    state: AccountState,
    uploader: Payer,
    ticket: [u8; 32],
    service: BudRpcService,
    dir: tempfile::TempDir,
}

impl Node {
    fn new() -> Self {
        Self::with_room(u64::MAX)
    }

    fn with_room(spool_max_bytes: u64) -> Self {
        let (state, uploader, ticket) = chain();
        let dir = tempfile::tempdir().unwrap();
        let mut node = Self {
            state,
            uploader,
            ticket,
            service: BudRpcService::default(),
            dir,
        };
        node.start(spool_max_bytes);
        node
    }

    /// The service of a node that starts now over what the disk holds.
    fn start(&mut self, spool_max_bytes: u64) {
        self.service = BudRpcService::default();
        self.service.set_gateway(GatewaySettings {
            spool_dir: Some(self.dir.path().to_path_buf()),
            spool_max_bytes,
            ..GatewaySettings::default()
        });
        self.volume_round();
    }

    /// One round of the gateway's own worker, which redeems tickets.
    fn volume_round(&mut self) -> Option<BudTx> {
        let network = MemorySymbolNetwork::default();
        self.service
            .volume_work(&self.state, GATEWAY, (None, true), &network, NOW)
            .send
    }

    fn call(&mut self, method: &str, params: &Value) -> Result<Value, String> {
        let view = BudRpcView {
            registry: &self.state.bud,
            nfts: None,
            epoch: self.state.epoch_index,
            accounts: Some((&self.state, DEFAULT_CHAIN_ID)),
        };
        let network = MemorySymbolNetwork::default();
        self.service.handle_in(method, params, view, &network, NOW)
    }

    fn open(&mut self, len: usize, ticket: bool) -> Result<Value, String> {
        let account = hex::encode(self.uploader.address.as_bytes());
        let ticket = ticket.then(|| hex::encode(self.ticket));
        self.call(
            "bud_storageUploadOpen",
            &json!({
                "account": account,
                "declared_len": len,
                "lifetime_epochs": 100,
                "ticket": ticket,
            }),
        )
    }

    fn append(
        &mut self,
        session: u64,
        offset: usize,
        chunk: &[u8],
        total: usize,
    ) -> Result<u64, String> {
        let digest =
            TicketClaim::Bytes(total as u64).digest(DEFAULT_CHAIN_ID, &self.ticket, &GATEWAY);
        let (keys, signature) = payer_ticket_keys(&self.uploader, &digest);
        self.call(
            "bud_storageUploadAppend",
            &json!({
                "session_id": session,
                "offset": offset,
                "chunk_hex": hex::encode(chunk),
                "signed_total": total,
                "keys_hex": hex::encode(keys),
                "signature_hex": hex::encode(signature),
            }),
        )
        .map(|v| v["received_len"].as_u64().unwrap())
    }

    /// Send all of `content` on a new session and code it.
    fn upload(&mut self, content: &[u8]) -> Value {
        let session = self.open(content.len(), true).unwrap()["session_id"]
            .as_u64()
            .unwrap();
        let mut at = 0;
        for chunk in content.chunks(1 << 20) {
            at += chunk.len();
            self.append(session, at - chunk.len(), chunk, at).unwrap();
        }
        let asked = json!({ "session_id": session });
        let answer = self.call("bud_storageUploadFinish", &asked).unwrap();
        assert_eq!(answer["status"], "coding");
        self.spool_round();
        self.call("bud_storageUploadStatus", &asked).unwrap()
    }

    /// Code the next session and hand it back.
    fn spool_round(&mut self) {
        let epoch = self.state.epoch_index;
        let job = self
            .service
            .spool_work(&self.state.bud, epoch, (None, true), NOW)
            .expect("a session to code");
        self.service
            .spool_work(&self.state.bud, epoch, (Some(job.run()), true), NOW);
    }

    fn pushes(&mut self) -> Vec<Push> {
        let (mut pushes, segments) = self.service.take_deliveries(&self.state.bud, true, NOW);
        for job in segments {
            pushes.extend(job.run().unwrap());
        }
        pushes
    }

    /// Deliver until nothing is due; what each holder took is checked as a
    /// holder checks it.
    fn deliver(&mut self) -> usize {
        let mut store = BudSymbolStore::default();
        let mut sent = 0;
        loop {
            let pushes = self.pushes();
            if pushes.is_empty() {
                return sent;
            }
            for push in pushes {
                let taken = store
                    .insert_verified(
                        &self.state.bud,
                        &push.holder,
                        &push.object,
                        push.segment,
                        &push.items,
                    )
                    .unwrap();
                sent += taken.len();
                self.service.report_delivery(&push, Ok(taken.len()), NOW);
            }
        }
    }

    fn register(&mut self, record: &Value) -> ObjectKey {
        let record: crate::bud::pipeline::ObjectRecord =
            serde_json::from_value(record.clone()).unwrap();
        let key = record.commitment;
        run(
            &mut self.state,
            self.uploader.address,
            BudTx::RegisterObject {
                record,
                lifetime_epochs: 100,
                gateway: Some(GATEWAY),
                max_fee: None,
                ticket: Some(self.ticket),
            },
        )
        .unwrap();
        let due = self.state.bud.object(&key).unwrap().custody.due_epoch;
        self.state.step_bud_epoch(due);
        key
    }

    fn files(&self) -> usize {
        std::fs::read_dir(self.dir.path()).unwrap().count()
    }
}

#[test]
fn a_session_above_the_free_allowance_needs_a_ticket() {
    let mut node = Node::new();
    let free = usize::try_from(MAX_BUFFERED_UPLOAD_BYTES).unwrap();
    assert!(node.open(free, false).is_ok());
    let refused = node.open(free + 1, false).unwrap_err();
    assert!(refused.contains("TicketNeeded"), "{refused}");
    let session = node.open(free + 1, true).unwrap()["session_id"]
        .as_u64()
        .unwrap();
    // The signature covers every byte before it is kept.
    let chunk = noise(4_096);
    assert!(node.append(session, 0, &chunk, 4_095).is_err());
    assert!(node
        .call(
            "bud_storageUploadAppend",
            &json!({ "session_id": session, "chunk_hex": hex::encode(&chunk) }),
        )
        .is_err());
    assert_eq!(node.append(session, 0, &chunk, 4_096), Ok(4_096));
}

#[test]
fn an_interrupted_gateway_upload_resumes_at_its_byte() {
    let mut node = Node::new();
    let content = noise(3 << 20);
    let session = node.open(content.len(), true).unwrap()["session_id"]
        .as_u64()
        .unwrap();
    let half = 1 << 20;
    node.append(session, 0, &content[..half], half).unwrap();
    // The answer was lost: the chunk is sent again, whole, and then one that
    // overlaps it.
    assert_eq!(
        node.append(session, 0, &content[..half], half),
        Ok(half as u64)
    );
    let status = node
        .call("bud_storageUploadStatus", &json!({ "session_id": session }))
        .unwrap();
    assert_eq!(status["received_len"], half);
    assert_eq!(status["status"], "open");
    let past = node.append(session, half + 1, &content[half + 1..], content.len());
    assert!(past.unwrap_err().contains("Gap"));
    let total = content.len();
    assert_eq!(
        node.append(session, half - 10, &content[half - 10..], total),
        Ok(total as u64)
    );
    node.call("bud_storageUploadFinish", &json!({ "session_id": session }))
        .unwrap();
    node.spool_round();
    let status = node
        .call("bud_storageUploadStatus", &json!({ "session_id": session }))
        .unwrap();
    assert_eq!(status["status"], "coded");
    assert_eq!(
        status["objects"][0]["content_digest"],
        hex::encode(ContentId::public(&content).digest)
    );
}

#[test]
fn a_spooled_upload_reaches_its_holders_and_survives_a_restart() {
    let mut node = Node::new();
    let status = node.upload(&noise(3 << 20));
    let objects = status["objects"].as_array().unwrap();
    assert_eq!(objects.len(), 1);
    assert!(node.pushes().is_empty(), "nothing before the registration");
    let key = node.register(&objects[0]["record"]);
    // The node stops before anything is sent, and starts again.
    node.start(u64::MAX);
    let sent = node.deliver();
    let placed: u32 = shares_from_answer(0, &node.state.bud.query_json(&BudQuery::Segment(key, 0)))
        .iter()
        .map(|s| s.symbols)
        .sum();
    assert_eq!(sent, placed as usize);
    let status = node
        .call(
            "bud_storageUploadStatus",
            &json!({ "object": hex::encode(key) }),
        )
        .unwrap();
    assert_eq!(status["delivery"], "delivered");
    // What nobody needs any more leaves the disk.
    let epoch = node.state.epoch_index;
    node.service
        .spool_work(&node.state.bud, epoch, (None, true), NOW + 120);
    assert_eq!(node.files(), 0);
}

#[test]
fn a_spooled_content_longer_than_one_object_becomes_parts_and_a_map() {
    let mut node = Node::new();
    let mut params = *node.state.bud.params();
    params.limits.max_object_bytes = 3 << 20;
    node.state.bud.set_params(params);
    let content = noise(5 << 20);
    let status = node.upload(&content);
    let objects = status["objects"].as_array().unwrap().clone();
    assert_eq!(objects.len(), 4, "three parts of 2 MiB at most and a map");
    for (part, bytes) in objects.iter().zip(content.chunks(2 << 20)) {
        assert_eq!(part["level"], 0);
        assert_eq!(
            part["content_digest"],
            hex::encode(ContentId::public(bytes).digest)
        );
    }
    let map = &objects[3];
    assert_eq!(map["level"], 1);
    assert_eq!(map["parts"], json!([0, 1, 2]));
    assert_eq!(
        map["content_digest"],
        hex::encode(ContentId::public(&content).digest)
    );
}

#[test]
fn an_object_that_changed_on_disk_is_never_delivered() {
    let mut node = Node::new();
    let status = node.upload(&noise(3 << 20));
    node.register(&status["objects"][0]["record"]);
    let file = std::fs::read_dir(node.dir.path())
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with("content-"))
        .unwrap()
        .path();
    let mut bytes = std::fs::read(&file).unwrap();
    bytes[1_000_000] ^= 1;
    std::fs::write(&file, bytes).unwrap();
    let (_, segments) = node.service.take_deliveries(&node.state.bud, true, NOW);
    assert!(!segments.is_empty());
    assert!(segments.iter().any(|job| job.run().is_err()));
}

#[test]
fn a_full_spool_delays_and_does_not_refuse() {
    let mut node = Node::with_room(4 << 20);
    let first = node.open(3 << 20, true).unwrap();
    assert_eq!(first["status"], "open");
    let second = node.open(3 << 20, true).unwrap();
    assert_eq!(second["status"], "wait");
    assert!(second["retry_after_secs"].as_u64().unwrap() > 0);
    // What can never fit is refused at once.
    assert!(node.open(5 << 20, true).is_err());
}

#[test]
fn no_account_is_refused_for_how_much_it_uploaded_today() {
    let mut node = Node::new();
    let content = noise(3 << 20);
    for day_part in 0..6u8 {
        let mut mine = content.clone();
        mine[0] = day_part;
        let opened = node.open(mine.len(), true).unwrap();
        assert_eq!(opened["status"], "open", "upload {day_part}");
        let session = opened["session_id"].as_u64().unwrap();
        // The total runs over every session on the ticket.
        let before = usize::from(day_part) * mine.len();
        node.append(session, 0, &mine, before + mine.len()).unwrap();
        node.call("bud_storageUploadFinish", &json!({ "session_id": session }))
            .unwrap();
        node.spool_round();
    }
}

#[test]
fn an_abandoned_session_pays_the_gateway_for_the_bytes_it_signed() {
    let mut node = Node::new();
    let content = noise(3 << 20);
    let session = node.open(content.len(), true).unwrap()["session_id"]
        .as_u64()
        .unwrap();
    let sent = 2 << 20;
    node.append(session, 0, &content[..sent], sent).unwrap();
    assert!(node.volume_round().is_none(), "the session is open");
    // The uploader never comes back: the session lapses, then the ticket is
    // redeemed with the last total it signed.
    let idle = node.state.bud.params().epochs_for(3_600) + 1;
    node.state.epoch_index += idle;
    let epoch = node.state.epoch_index;
    let lapse = node.state.bud.params().limits.upload_session_secs + 1;
    node.service
        .spool_work(&node.state.bud, epoch, (None, true), NOW + lapse);
    assert_eq!(node.files(), 0, "the content is gone");
    let close = node.volume_round().expect("a redemption");
    let BudTx::CloseUploadTicket { claim, .. } = &close else {
        panic!("{close:?}");
    };
    assert_eq!(*claim, TicketClaim::Bytes(sent as u64));
    let ticket = *node.state.bud.ticket(&node.ticket).unwrap();
    let plan = node
        .state
        .bud
        .storage_plan(
            sent as u64,
            ticket.terms.lifetime_epochs,
            epoch,
            None,
            Durability::Kale,
        )
        .unwrap();
    let share = split_storage_fee(plan.standalone.fee_atoms).gateway_share;
    assert!(share > 0);
    let gateway = Address::from(GATEWAY);
    let (theirs, mine) = (
        node.state.get_balance(&gateway),
        node.state.get_balance(&node.uploader.address),
    );
    run(&mut node.state, gateway, close).unwrap();
    assert_eq!(node.state.get_balance(&gateway), theirs - 1 + share);
    assert_eq!(
        node.state.get_balance(&node.uploader.address),
        mine + ticket.left - share
    );
}

#[test]
fn a_ticket_returns_what_it_did_not_spend() {
    let mut node = Node::new();
    let status = node.upload(&noise(3 << 20));
    node.register(&status["objects"][0]["record"]);
    let spent = *node.state.bud.ticket(&node.ticket).unwrap();
    assert!(spent.left < spent.terms.max_fee, "the ticket paid the fee");
    node.deliver();
    node.state.epoch_index += node.state.bud.params().epochs_for(6 * 3_600) + 1;
    let epoch = node.state.epoch_index;
    let lapse = node.state.bud.params().limits.upload_session_secs + 1;
    node.service
        .spool_work(&node.state.bud, epoch, (None, true), NOW + lapse);
    let close = node.volume_round().expect("a redemption");
    let gateway = Address::from(GATEWAY);
    let (theirs, mine) = (
        node.state.get_balance(&gateway),
        node.state.get_balance(&node.uploader.address),
    );
    run(&mut node.state, gateway, close).unwrap();
    // The registration paid the gateway its share already.
    assert_eq!(node.state.get_balance(&gateway), theirs - 1);
    assert_eq!(
        node.state.get_balance(&node.uploader.address),
        mine + spent.left
    );
}
