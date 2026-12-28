//! The doors people knock at: lanes and tickets, a relay's meters, its
//! mailbox and its shared lane, questions sealed to a validator, and the
//! gateway's reads of volumes, pointers and names. Each is called once with a
//! request it answers and once with one it refuses.

use super::bud_film::plain;
use super::bud_lanes::{block, keys, lanes, name, network, opening, word, CHAIN, EPOCH};
use super::bud_tickets::{meter, opened};
use super::bud_volumes::{body, build, chain as ticketed, payer_ticket_keys, registered, GATEWAY};
use crate::bud::film::film_name;
use crate::bud::lane::hour::first_height;
use crate::bud::lane::{Act, Hash};
use crate::bud::params::BudParams;
use crate::bud::registry::{BudRegistry, Registered, TicketClaim};
use crate::bud::relayed::ask;
use crate::bud::rpc::{BudRpcService, BudRpcView};
use crate::bud::ticket::{Ticket, TICKET_QUORUM};
use crate::bud::view::MemorySymbolNetwork;
use crate::chain::blockchain::Blockchain;
use crate::chain::chain_actor::ChainHandle;
use crate::core::account::AccountState;
use crate::core::transaction::DEFAULT_CHAIN_ID;
use crate::crypto::hpke::HpkeKeyPair;
use crate::network::party::tests::{actor_of, addr, blockchain_of, up_on, SharedKv, Up};
use crate::network::party::PartyConfig;
use crate::network::shared_lane::relay_duty;
use crate::rpc::api::BudlumApiServer;
use crate::rpc::server::{RpcMode, RpcSecurityConfig, RpcServer};
use serde_json::{json, Value};

fn server(chain: &ChainHandle, node: &Up) -> RpcServer {
    RpcServer::with_security_and_mode(
        chain.clone(),
        node.client.clone(),
        RpcSecurityConfig::operator_default(),
        RpcMode::Operator,
    )
}

/// The chain of validators 1 and 2, with the lanes and the storage of `state`.
fn over(state: &AccountState) -> Blockchain {
    let mut bc = blockchain_of(&[1, 2], None);
    bc.state.bud = state.bud.clone();
    bc.state.lanes = state.lanes.clone();
    bc.state.epoch_index = EPOCH;
    bc
}

fn node(i: u8, chain: ChainHandle, dial: &[&str]) -> Up {
    let kv = SharedKv::default();
    up_on(i, chain, &kv, &PartyConfig::default(), dial)
}

#[tokio::test]
async fn the_lane_and_ticket_doors_answer_and_refuse() {
    let (mut state, mut board) = network();
    let next = name("next", 1);
    let moves = Act::Move(next);
    let (number, chain, mover) = opened(&mut state, &mut board, (Ticket::S, 20, 9), &moves, 5);
    let say = super::bud_lanes::act(number, &chain, 1, moves);
    block(&mut state, 9, vec![say], Vec::new());
    let (purchase, _) = board.ask(&mut state.bud, [3; 32], Ticket::Lane, &[name("lane", 1)]);

    // An hour with three blocks, one of which carries a word, and the first
    // block of the next one.
    let slot = crate::core::chain_config::slot_ms_for_chain_id(CHAIN);
    let (first, after) = (first_height(1, slot), first_height(2, slot));
    let lane = lanes_after(&mut state);
    let spoken = word(lane.0, &lane.1, 1, b"the root of an hour");
    let mut bc = blockchain_of(&[1, 2], None);
    let empty = bc.chain[0].clone();
    bc.chain
        .resize(usize::try_from(first).unwrap(), empty.clone());
    for (at, words) in [
        (first, vec![]),
        (first + 1, vec![spoken]),
        (first + 2, vec![]),
    ] {
        let (section, roots) = block(&mut state, at, Vec::new(), words);
        // The next block names this one, and the heights between are skipped.
        let named = if at == first + 2 { after - 1 } else { at };
        let mut b = empty.clone();
        b.index = at;
        b.hash = hex::encode(name("block", named));
        (b.lane_section, b.lanes) = (Some(section), Some(roots));
        bc.chain.push(b);
    }
    block(&mut state, after, Vec::new(), Vec::new());
    let sold = board.sell(&mut state.bud, Ticket::Lane, &[keys(Ticket::Lane, 9, 9).1])[0];
    let opens = opening(9, &keys(Ticket::Lane, 9, 9).0, &sold, b"first");
    bc.state.bud = state.bud.clone();
    bc.state.lanes = state.lanes.clone();
    bc.state.epoch_index = EPOCH;

    let chain = actor_of(bc);
    let here = node(1, chain.clone(), &[]);
    let door = server(&chain, &here);

    let hour = door.lane_hour(json!({ "hour": 1 })).await.unwrap();
    assert_eq!(hour["root"], hex::encode(state.lanes.hours.closed()[1]));
    assert!(door.lane_hour(json!({ "hour": 2 })).await.is_err());

    let leaf = hex::encode(spoken.leaf());
    let said = json!({ "height": first + 1, "leaf": leaf });
    let receipt = door.lane_receipt(said).await.unwrap();
    assert_eq!(receipt["message_height"], first + 1);
    assert!(receipt["in_block"].is_string() && receipt["in_hour"].is_string());
    let unsaid = json!({ "height": first, "leaf": leaf });
    assert!(door.lane_receipt(unsaid).await.is_err());

    let messages = json!({ "messages": [hex::encode(opens.encode())] });
    let became = door.lane_submit(messages.clone()).await.unwrap();
    assert_eq!(became, json!([{ "status": "checking" }]));
    let again = door.lane_submit(messages).await.unwrap();
    assert_eq!(again, json!([{ "status": "known" }]));
    let odd = json!({ "messages": ["00"] });
    assert!(door.lane_submit(odd).await.is_err());

    let asked = json!({ "purchase": hex::encode(purchase) });
    let row = door.ticket_purchase(asked).await.unwrap();
    assert_eq!(
        (&row["count"], &row["answered"]),
        (&json!(1), &json!(false))
    );
    assert!(door.ticket_purchase(json!({})).await.is_err());

    let owner = json!({ "owner": hex::encode(mover) });
    let to = door.sealed_move(owner).await.unwrap();
    assert_eq!(to, hex::encode(next));
    let nobody = json!({ "owner": "zz" });
    assert!(door.sealed_move(nobody).await.is_err());
}

/// Seats one lane after the owners that are there.
fn lanes_after(state: &mut AccountState) -> (u64, crate::bud::lane::Chain) {
    let mut fresh = AccountState::new();
    let chain = lanes(&mut fresh, 1, 4).remove(0);
    let seat = fresh.lanes.seat(0).unwrap().clone();
    (state.lanes.open(seat.id, seat.owner), chain)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_relay_doors_answer_and_refuse() {
    let dir = tempfile::tempdir().unwrap();
    let (mut state, mut board) = network();
    let (number, keys_of, _, _) = meter(&mut state, &mut board, 1, addr(1));
    let a = node(1, actor_of(over(&state)), &[]);
    let b = node(2, actor_of(over(&state)), &[&a.multiaddr]);
    let door = server(&a.chain, &a);

    // Validator 1 relays for pay, validator 2 answers sealed questions.
    let people = a.client.people();
    let at = |file: &str| dir.path().join(file);
    people
        .offer(CHAIN, addr(1), &at("lane"), &at("carry"))
        .await
        .unwrap();
    let own = HpkeKeyPair::generate();
    people
        .serve(addr(1), own, &at("mail-1"), Some(a.chain.clone()))
        .unwrap();
    let theirs = HpkeKeyPair::generate();
    let public = theirs.public_key().to_vec();
    let answers = b.client.people();
    answers
        .serve(addr(2), theirs, &at("mail-2"), Some(b.chain.clone()))
        .unwrap();
    answers.answer_with(server(&b.chain, &b).answerer());

    let meter = json!({ "owner": number });
    let opened = door.meter_open(meter).await.unwrap();
    assert_eq!(opened, json!({ "bound": true, "carried": 0, "paid": 0 }));
    assert!(door.meter_open(json!({ "owner": 99 })).await.is_err());
    let key = hex::encode(keys_of.key(2).unwrap());
    let step = json!({ "owner": number, "at": 2, "key": key });
    let paid = door.meter_pay(step).await.unwrap();
    assert!(paid["paid"].as_u64().unwrap() > 0);
    let unknown = json!({ "owner": 99, "at": 2, "key": key });
    assert!(door.meter_pay(unknown).await.is_err());

    // A question passes through 1 and is opened by 2 alone.
    let (sealed, asking) = ask(&public, "bud_ticketSeason", &json!({})).unwrap();
    let question = json!({
        "server": hex::encode(addr(2)),
        "sealed": hex::encode(&sealed),
        "meter": number,
    });
    for _ in 0..300 {
        if door.relayed(question.clone()).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let answer = door.relayed(question.clone()).await.unwrap();
    let bytes = hex::decode(answer["sealed"].as_str().unwrap()).unwrap();
    assert_eq!(asking.read(&bytes).unwrap()["epoch"], EPOCH);
    let mut to_itself = question;
    to_itself["server"] = json!(hex::encode(addr(1)));
    assert!(door.relayed(to_itself).await.is_err());

    // An envelope goes to both validators.
    let size = crate::bud::mailbox::ENVELOPE_SIZES[0];
    let mail =
        json!({ "tag": hex::encode([5; 32]), "envelope": "07".repeat(size), "meter": number });
    let kept = door.mailbox_put(mail.clone()).await.unwrap();
    assert_eq!(kept, json!({ "kept": 2 }));
    let mut unpaid = mail;
    unpaid["meter"] = json!(99);
    assert!(door.mailbox_put(unpaid).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_buys_a_lane_and_takes_the_hours_of_devices() {
    let dir = tempfile::tempdir().unwrap();
    let (mut state, board) = network();
    let slot = crate::core::chain_config::slot_ms_for_chain_id(CHAIN);
    block(&mut state, first_height(1, slot), Vec::new(), Vec::new());
    let before = actor_of(over(&state));
    let a = node(1, before.clone(), &[]);
    let people = a.client.people();
    let (lane, carry) = (dir.path().join("lane"), dir.path().join("carry"));
    people.offer(CHAIN, addr(1), &lane, &carry).await.unwrap();

    let root = hex::encode([4; 32]);
    let ended = json!({ "hour": 0, "root": root });
    let door = server(&before, &a);
    assert!(
        door.shared_lane_give(ended.clone()).await.is_err(),
        "no lane"
    );

    // Its duty asks for a ticket; the board answers; the duty takes it in.
    let (season, class, points) = relay_duty(&before, people).await.expect("a purchase");
    assert_eq!(class, Ticket::Lane.class());
    let bought: Hash = {
        let r = &mut state.bud;
        let (id, _) = r
            .buy_tickets((addr(1), 1), (season, class), points, EPOCH)
            .unwrap();
        board.answer(r, &id, TICKET_QUORUM as usize);
        id
    };
    people.lane().await.as_mut().unwrap().bought(bought, 0);
    let after = actor_of(over(&state));
    assert!(relay_duty(&after, people).await.is_none());

    let door = server(&after, &a);
    let taken = door.shared_lane_give(ended.clone()).await.unwrap();
    assert_eq!(taken, json!({ "taken": true }));
    // It has a place once the hour is said on the lane.
    let place = door.shared_lane_place(ended).await.unwrap();
    assert!(place.is_null());
    let odd = json!({ "hour": 0, "root": "zz" });
    assert!(door.shared_lane_place(odd).await.is_err());
}

#[test]
fn the_pointer_and_name_doors_answer_and_refuse() {
    const OWNER: [u8; 32] = [6; 32];
    let mut r = BudRegistry::with_full_custodians(40);
    r.set_params(BudParams::NEW_CHAIN);
    let content = body(1, 5_000);
    let record = plain(&content).record;
    let Ok(Registered::New(key)) = r.register_placed(OWNER, record, 0, 1_000) else {
        panic!("the object registers");
    };
    r.ack_all(&key);
    r.confirm_for_tests(&key);
    let tag = [8; 32];
    r.set_pointer(tag, OWNER, &key, None, r.epoch()).unwrap();
    let network = MemorySymbolNetwork::default();
    let mut service = BudRpcService::default();
    let mut call = |method: &str, params: &Value| service.handle(method, params, &r, &network, 100);

    let (hex_key, zz) = (hex::encode(key), json!({ "owner": "zz", "tag": "zz" }));
    let asked = json!({ "owner": hex::encode(OWNER), "tag": hex::encode(tag) });
    let got = call("bud_storageGetPointer", &asked).unwrap();
    assert_eq!(
        (&got["object"], &got["serial"]),
        (&json!(hex_key), &json!(0))
    );
    assert!(call("bud_storageGetPointer", &zz).is_err());
    let since = call("bud_storageSince", &asked).unwrap();
    assert_eq!(since["values"], json!([hex_key]));
    assert!(call("bud_storageSince", &zz).is_err());

    let named = json!({ "name": hex::encode(film_name(&content)) });
    let found = call("bud_storageFindRoot", &named).unwrap();
    assert_eq!(found["objects"], json!([hex_key]));
    assert!(call("bud_storageFindRoot", &json!({ "name": "00" })).is_err());

    let traces = json!({ "object": hex_key, "traces": ["00112233445566aa"] });
    let taken = call("bud_storageOfferTraces", &traces).unwrap();
    assert_eq!(taken["taken"], true);
    let gone = json!({ "object": "00".repeat(32), "traces": [] });
    assert!(call("bud_storageOfferTraces", &gone).is_err());
}

#[test]
fn the_volume_doors_answer_and_refuse() {
    let (mut state, p, id) = ticketed();
    let mut network = MemorySymbolNetwork::default();
    let mut service = BudRpcService::default();
    service.volume_work(&state, GATEWAY, (None, true), &network, 100);

    let ticket = json!({ "ticket": hex::encode(id), "len": 300, "lifetime_epochs": 100 });
    let now = state.clone();
    let at =
        |state: &'_ AccountState, service: &mut BudRpcService, network: &_, m: &str, p: &Value| {
            let view = BudRpcView {
                registry: &state.bud,
                nfts: None,
                epoch: state.epoch_index,
                accounts: Some((state, DEFAULT_CHAIN_ID)),
            };
            service.handle_in(m, p, view, network, 100)
        };
    let row = at(
        &now,
        &mut service,
        &network,
        "bud_storageGetTicket",
        &ticket,
    )
    .unwrap();
    let price = row["price"].as_u64().unwrap();
    assert_eq!(row["next_total"], price);
    let odd = json!({ "ticket": "zz" });
    assert!(at(&now, &mut service, &network, "bud_storageGetTicket", &odd).is_err());

    let content = body(1, 300);
    let digest = TicketClaim::Members(price).digest(DEFAULT_CHAIN_ID, &id, &GATEWAY);
    let (keys, signature) = payer_ticket_keys(&p, &digest);
    let offer = json!({
        "ticket": hex::encode(id),
        "content_hex": hex::encode(&content),
        "lifetime_epochs": 100,
        "signed_total": price,
        "keys_hex": hex::encode(keys),
        "signature_hex": hex::encode(signature),
    });
    let taken = at(&now, &mut service, &network, "bud_storagePutMember", &offer).unwrap();
    assert_eq!(taken["signed_total"], price);
    // The same total pays once.
    assert!(at(&now, &mut service, &network, "bud_storagePutMember", &offer).is_err());

    // The epoch ends and the volume closes: the member has a place.
    state.epoch_index += 1;
    let work = service.volume_work(&state, GATEWAY, (None, true), &network, 100);
    let done = work.job.expect("a volume to code").run();
    service.volume_work(&state, GATEWAY, (Some(done), true), &network, 100);
    let asked = json!({ "content_id": taken["content_digest"] });
    let found = at(
        &state,
        &mut service,
        &network,
        "bud_storageFindMember",
        &asked,
    )
    .unwrap();
    assert_eq!(
        (&found["index"], &found["status"]),
        (&json!(0), &json!("registering"))
    );
    let odd = json!({ "content_id": "zz" });
    assert!(at(
        &state,
        &mut service,
        &network,
        "bud_storageFindMember",
        &odd
    )
    .is_err());

    // A member of a volume whose holders have it.
    let built = build(20, 200, None);
    let (key, up) = registered(&mut state.bud, &built, GATEWAY);
    network.push_object(&state.bud, &key, &up.segments, &up.segment_roots);
    let member = json!({ "volume": hex::encode(key), "index": 5 });
    let read = at(
        &state,
        &mut service,
        &network,
        "bud_storageGetMember",
        &member,
    )
    .unwrap();
    assert!(read["member"].is_object());
    let past = json!({ "volume": hex::encode(key), "index": 20 });
    assert!(at(
        &state,
        &mut service,
        &network,
        "bud_storageGetMember",
        &past
    )
    .is_err());
}
