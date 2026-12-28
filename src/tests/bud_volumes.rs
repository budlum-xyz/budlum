//! Shared volumes end to end: the chain's registration, deletion, NFTs,
//! compaction and tickets, and the gateway desk that fills them.

use crate::bud::fees::custody_endowment_account;
use crate::bud::limits::BudLimits;
use crate::bud::params::BudParams;
use crate::bud::pipeline::{prepare_volume, PreparedUpload, SpacePlan};
use crate::bud::placement::Durability;
use crate::bud::registry::{
    ticket_id, BudRegistry, NftId, ObjectKey, Registered, RegistryError, TicketClaim, TicketTerms,
};
use crate::bud::tx::BudTx;
use crate::bud::view::MemorySymbolNetwork;
use crate::bud::volume::{
    BuiltVolume, MemberProof, OpenVolume, VolumeBuilder, ZstdBlocks, OBJECT_HEADER_ROOM,
};
use crate::bud::volume_desk::{member_price, MemberOffer, MemberReadError, VolumeDesk, VolumeJob};
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::transaction::{Transaction, TransactionType, DEFAULT_CHAIN_ID};
use crate::crypto::auth_policy::DeviceRow;
use crate::crypto::key_derivation::RootSecret;
use crate::execution::executor::Executor;
use crate::wallet::PolicyKey;

pub const GATEWAY: [u8; 32] = [7; 32];
const CLASS: Durability = Durability::Kale;

fn owner(n: u32) -> [u8; 32] {
    let mut a = [0x31; 32];
    a[..4].copy_from_slice(&n.to_le_bytes());
    a
}

pub(super) fn body(n: u32, len: usize) -> Vec<u8> {
    format!("{{\"post\":{n},\"text\":\"a short post, number {n}\"}}")
        .into_bytes()
        .into_iter()
        .cycle()
        .take(len)
        .collect()
}

pub(super) fn build(members: u32, len: usize, own: Option<[u8; 32]>) -> BuiltVolume {
    let by = own.unwrap_or(GATEWAY);
    let mut b = VolumeBuilder::new(
        by,
        own.is_some(),
        &BudLimits::default(),
        Box::new(ZstdBlocks),
    );
    for n in 0..members {
        b.push(own.unwrap_or_else(|| owner(n % 50)), false, &body(n, len))
            .unwrap();
    }
    b.finish().unwrap()
}

fn registry() -> BudRegistry {
    let mut r = BudRegistry::with_full_custodians(4);
    r.set_params(BudParams::NEW_CHAIN);
    r
}

fn code(r: &BudRegistry, built: &BuiltVolume) -> PreparedUpload {
    let plan = SpacePlan::of(
        &crate::bud::limits::Profile::P0,
        r.params(),
        r.epoch(),
        CLASS,
    )
    .unwrap();
    prepare_volume(&built.content, plan).unwrap()
}

/// `built` registered by the gateway and placed, every holder acknowledged.
pub(super) fn registered(
    r: &mut BudRegistry,
    built: &BuiltVolume,
    by: [u8; 32],
) -> (ObjectKey, PreparedUpload) {
    let up = code(r, built);
    let key = match r
        .register_volume(by, up.record.clone(), built.set, r.epoch(), 100)
        .unwrap()
    {
        Registered::New(key) => key,
        other => panic!("{other:?}"),
    };
    r.ack_all(&key);
    (key, up)
}

fn proof(built: &BuiltVolume, index: u32) -> MemberProof {
    OpenVolume::open(&built.content, &ZstdBlocks)
        .unwrap()
        .proof(index)
        .unwrap()
}

#[test]
fn a_volume_registers_ten_thousand_members_with_one_record() {
    let built = build(10_000, 90, None);
    let mut r = registry();
    let (key, _) = registered(&mut r, &built, GATEWAY);
    assert_eq!(r.volume(&key).unwrap().set.count, 10_000);
    assert_eq!(r.volume(&key).unwrap().live_members(), 10_000);
    // An untouched volume keeps no bit at all, and at most one a member.
    assert!(r.volume(&key).unwrap().gone.bytes().is_empty());
    let last = proof(&built, 9_999);
    r.delete_member(&key, &last.row.owner, &last).unwrap();
    assert_eq!(r.volume(&key).unwrap().gone.bytes().len(), 1_250);
}

#[test]
fn a_deleted_member_burns_one_bit_and_is_no_longer_served() {
    let built = build(20, 200, None);
    let mut r = registry();
    let (key, up) = registered(&mut r, &built, GATEWAY);
    let mut network = MemorySymbolNetwork::default();
    network.push_object(&r, &key, &up.segments, &up.segment_roots);
    let mut desk = VolumeDesk::default();
    assert!(desk.member(&r, &key, 5, &network).is_ok());

    let p = proof(&built, 5);
    let before = r.state_root();
    assert_eq!(
        r.delete_member(&key, &owner(6), &p),
        Err(RegistryError::NotAuthorized)
    );
    let mut forged = p.clone();
    forged.row.owner = owner(6);
    assert_eq!(
        r.delete_member(&key, &owner(6), &forged),
        Err(RegistryError::BadProof)
    );
    assert_eq!(r.state_root(), before, "a refused deletion changes nothing");

    r.delete_member(&key, &owner(5), &p).unwrap();
    assert_ne!(r.state_root(), before);
    assert_eq!(r.volume(&key).unwrap().gone.count(), 1);
    assert!(desk.member(&r, &key, 5, &network).is_err());
    assert!(desk.member(&r, &key, 6, &network).is_ok());
    assert_eq!(
        r.delete_member(&key, &owner(5), &p),
        Err(RegistryError::Tombstoned)
    );
}

#[test]
fn a_member_is_read_from_the_source_symbols_that_cover_it() {
    let built = build(4_000, 900, None);
    let mut r = registry();
    let (key, up) = registered(&mut r, &built, GATEWAY);
    let mut network = MemorySymbolNetwork::default();
    network.push_object(&r, &key, &up.segments, &up.segment_roots);
    let set = r.volume(&key).unwrap().set;
    let mut desk = VolumeDesk::default();
    let whole: Vec<_> = up.segments[0].clone();
    for index in [0u32, 72, 73, 2_000, 3_999] {
        let answer = desk.member(&r, &key, index, &network).unwrap();
        // At most two blocks of 64 KiB, not the segment.
        let esis = answer.source_esis().unwrap();
        assert!(esis.len() <= 2 * 65_536 / 2_911 + 2, "{esis:?}");
        assert_eq!(answer.read_carried(&set).unwrap(), body(index, 900));
        // The symbols are the object's own: what the desk carries is what a
        // holder of source symbols sends.
        let read = answer
            .read(&set, |esi| {
                whole.iter().find(|s| s.esi == esi).map(|s| s.data.clone())
            })
            .unwrap();
        assert_eq!(read, body(index, 900));
        // A false symbol never reads as the member.
        let mut forged = answer.clone();
        for (_, s) in &mut forged.symbols {
            for b in s.iter_mut() {
                *b ^= 0x55;
            }
        }
        assert!(forged.read_carried(&set).is_err());
        let mut elsewhere = answer.clone();
        elsewhere.member.content[0] ^= 1;
        assert_eq!(
            elsewhere.read_carried(&set),
            Err(MemberReadError::NotAMember)
        );
    }
}

#[test]
fn a_member_reads_back_when_its_source_holders_are_gone() {
    let built = build(500, 900, None);
    let mut r = registry();
    let (key, up) = registered(&mut r, &built, GATEWAY);
    let mut network = MemorySymbolNetwork::default();
    network.push_object(&r, &key, &up.segments, &up.segment_roots);
    // Whoever holds the first symbols vanishes.
    let first = r
        .object_view(&key)
        .unwrap()
        .live_shares(0)
        .into_iter()
        .find(|s| s.share.first_esi == 0)
        .unwrap()
        .share
        .validator;
    network.store_holder_share(first, key, 0, Vec::new());
    let set = r.volume(&key).unwrap().set;
    let answer = VolumeDesk::default()
        .member(&r, &key, 250, &network)
        .unwrap();
    assert_eq!(answer.read_carried(&set).unwrap(), body(250, 900));
    // The same rebuilt by a reader from the whole object.
    let (record, symbols) =
        crate::bud::view::collect_symbols_full_then_mobile(&r, &key, &network, u64::MAX).unwrap();
    let object = crate::bud::pipeline::decode_object(&record, symbols).unwrap();
    assert_eq!(
        answer.read_from_object(&set, &object).unwrap(),
        body(250, 900)
    );
}

#[test]
fn a_volume_pays_at_least_its_member_floor() {
    let mut r = registry();
    let mut params = *r.params();
    params.fees.volume_member_min_fee = 1_000_000;
    r.set_params(params);
    let built = build(300, 20, None);
    let up = code(&r, &built);
    let fee = r.volume_fee(&up.record, built.set.count, 0, 100).unwrap();
    assert_eq!(fee, 300 * 1_000_000);
    params.fees.volume_member_min_fee = 1;
    r.set_params(params);
    let placed = r.volume_fee(&up.record, built.set.count, 0, 100).unwrap();
    assert!(placed < fee && placed >= 300);
}

#[test]
fn a_hundred_byte_object_costs_its_bytes_and_row_times_the_class_in_a_full_volume() {
    let r = registry();
    let end = r.volume_end(0, 100).unwrap();
    let full = r.params().limits.volume_bytes;
    let whole = r.full_volume_fee(CLASS, end).unwrap();
    let price = member_price(&r, CLASS, 100, 0, 100).unwrap();
    let part = (u128::from(whole) * 140).div_ceil(u128::from(full)) as u64;
    assert_eq!(price, part.max(r.params().fees.volume_member_min_fee));
    // Placed on its own the same object pays at least the storage floor.
    assert!(price < r.params().fees.min_fee);
    // A full volume's members pay for it together.
    let members = full / 140;
    assert!(members * price + price >= whole);
}

#[test]
fn a_lone_member_pays_for_the_volume_it_fills_alone() {
    // One member of the longest length pays its part, never the floor; the
    // volume it is alone in costs what its bytes cost.
    let r = registry();
    let built = build(1, 1_048_576, None);
    let up = code(&r, &built);
    let fee = r.volume_fee(&up.record, 1, 0, 100).unwrap();
    let end = r.volume_end(0, 100).unwrap();
    let object_len = up.record.object_len;
    assert_eq!(
        fee,
        r.planned_volume_fee((object_len, 1), CLASS, 0, 100)
            .unwrap()
    );
    assert!(fee <= r.full_volume_fee(CLASS, end).unwrap());
    assert!(object_len <= built.content.len() as u64 + OBJECT_HEADER_ROOM);
}

#[test]
fn an_owner_never_registers_another_owners_member_as_sealed() {
    // A sealed row in a shared volume cannot be acted on: the chain refuses
    // the member when it is shown.
    let me = [3u8; 32];
    let mut b = VolumeBuilder::new(me, true, &BudLimits::default(), Box::new(ZstdBlocks));
    b.push(me, true, b"sealed bytes").unwrap();
    let built = b.finish().unwrap();
    let mut shared = built.clone();
    shared.set.own = false;
    shared.set.root = OpenVolume::open(&built.content, &ZstdBlocks)
        .unwrap()
        .set(false)
        .root;
    let mut r = registry();
    let (key, _) = registered(&mut r, &shared, me);
    let p = proof(&shared, 0);
    assert!(matches!(
        r.check_member(&key, &p),
        Err(RegistryError::BadRecord(_))
    ));
}

#[test]
fn a_half_empty_volume_compacts_and_keeps_every_content_digest() {
    let me = [3u8; 32];
    let built = build(3_000, 300, Some(me));
    let mut r = registry();
    let (old, _) = registered(&mut r, &built, me);
    let open = OpenVolume::open(&built.content, &ZstdBlocks).unwrap();
    let nft: NftId = [0x77; 32];
    let bound = open.proof(2_999).unwrap();
    r.bind_member_nft(nft, me, Some(me), &old, &bound).unwrap();
    let copy = |r: &BudRegistry| {
        let gone = r.volume(&old).unwrap().gone.clone();
        let mut b = VolumeBuilder::new(me, true, &BudLimits::default(), Box::new(ZstdBlocks));
        open.compact_into(|i| gone.has(i), &mut b).unwrap();
        b.finish().unwrap()
    };
    for i in 0..1_400 {
        r.delete_member(&old, &me, &open.proof(i).unwrap()).unwrap();
    }
    let early = copy(&r);
    let up = code(&r, &early);
    assert!(
        r.compact_volume(
            me,
            &old,
            up.record,
            early.set,
            &open.leaves()[..1_024],
            r.epoch()
        )
        .is_err(),
        "more than half is live"
    );
    for i in 1_400..1_600 {
        r.delete_member(&old, &me, &open.proof(i).unwrap()).unwrap();
    }
    let next = copy(&r);
    let up = code(&r, &next);
    let epoch = r.epoch();
    let new = up.record.commitment;
    r.compact_volume(
        me,
        &old,
        up.record,
        next.set,
        &open.leaves()[..1_024],
        epoch,
    )
    .unwrap();
    for chunk in open.leaves()[1_024..].chunks(1_024) {
        r.continue_compaction(&me, &old, chunk).unwrap();
    }
    r.ack_all(&new);
    let directory = r.directory().clone();
    for e in r.epoch() + 1..r.epoch() + 4 {
        r.begin_epoch(e, [e as u8; 32], [e as u8; 32], directory.clone());
    }
    assert!(r.volume(&old).is_none(), "the old volume is gone");
    let moved = OpenVolume::open(&next.content, &ZstdBlocks).unwrap();
    for i in 1_600..3_000u32 {
        let at = i - 1_600;
        assert_eq!(moved.digests[at as usize], open.digests[i as usize]);
        assert!(r.check_member(&new, &moved.proof(at).unwrap()).is_ok());
    }
    // The NFT follows its content.
    let b = r.nft_member(&nft).unwrap();
    assert_eq!((b.volume, b.index, b.content), (new, 1_399, bound.content));
}

#[test]
fn an_nft_bound_member_is_found_again_after_compaction() {
    // The desk finds a member by its content once it opened the volume.
    let built = build(40, 300, None);
    let mut r = registry();
    let (key, up) = registered(&mut r, &built, GATEWAY);
    let mut network = MemorySymbolNetwork::default();
    network.push_object(&r, &key, &up.segments, &up.segment_roots);
    let mut desk = VolumeDesk::default();
    let p = proof(&built, 9);
    assert_eq!(desk.find(&p.content), None);
    desk.member(&r, &key, 0, &network).unwrap();
    assert_eq!(desk.find(&p.content), Some((key, 9)));
}

// ---- tickets, through the executor ----

pub struct Payer {
    key: PolicyKey,
    pub address: Address,
}

fn payer() -> Payer {
    let account = RootSecret::derive(&[0x42; 32], "")
        .unwrap()
        .policy_account(0, 0, 0, &[0; 32], DeviceRow::TestFast, 0)
        .unwrap();
    let key = PolicyKey::new(account, 0, None);
    let address = key.address();
    Payer { key, address }
}

pub fn run(state: &mut AccountState, from: Address, tx: BudTx) -> Result<(), String> {
    let nonce = state.get_nonce(&from);
    let tx = Transaction::new_with_chain_id(
        from,
        Address::zero(),
        0,
        1,
        nonce,
        Vec::new(),
        DEFAULT_CHAIN_ID,
        TransactionType::Bud(Box::new(tx)),
    );
    Executor::apply_transaction_checked(state, &tx).map_err(|e| e.code().to_string())
}

/// The payer's keys and signature over a ticket claim's digest.
pub fn payer_ticket_keys(p: &Payer, digest: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let said = p
        .key
        .sign_statement(
            crate::crypto::ctx::UPLOAD_TICKET_V1,
            DEFAULT_CHAIN_ID,
            digest,
            true,
        )
        .unwrap();
    (said.public_key, said.signature)
}

pub fn chain() -> (AccountState, Payer, [u8; 32]) {
    let mut state = AccountState::new();
    state.bud.set_params(BudParams::NEW_CHAIN);
    let payer = payer();
    state.add_balance(&payer.address, 10_000_000);
    state.add_balance(&Address::from(GATEWAY), 10_000_000);
    for id in 10..14u8 {
        state.add_validator(Address::from([id; 32]), 50_000);
    }
    state.install_bud_directory();
    let terms = TicketTerms {
        max_bytes: 1 << 30,
        lifetime_epochs: 1_000,
        class: CLASS,
        gateway: GATEWAY,
        max_fee: 500_000,
    };
    run(
        &mut state,
        payer.address,
        BudTx::OpenUploadTicket { terms, nonce: 0 },
    )
    .unwrap();
    let id = ticket_id(payer.address.as_bytes(), 0);
    assert_eq!(state.bud.ticket(&id).unwrap().left, 500_000);
    (state, payer, id)
}

fn close(p: &Payer, id: [u8; 32], signed: u64, claimed: u64) -> BudTx {
    let digest = TicketClaim::Members(signed).digest(DEFAULT_CHAIN_ID, &id, &GATEWAY);
    let (keys, signature) = payer_ticket_keys(p, &digest);
    BudTx::CloseUploadTicket {
        ticket: id,
        claim: TicketClaim::Members(claimed),
        keys,
        signature,
    }
}

#[test]
fn a_gateway_redeems_a_ticket_with_the_last_signed_total() {
    let (mut state, p, id) = chain();
    let gateway = Address::from(GATEWAY);
    let (before, mine) = (state.get_balance(&gateway), state.get_balance(&p.address));
    run(&mut state, gateway, close(&p, id, 120_000, 120_000)).unwrap();
    assert_eq!(state.get_balance(&gateway), before - 1 + 120_000);
    assert_eq!(state.get_balance(&p.address), mine + 380_000);
    assert!(state.bud.ticket(&id).is_none());
    assert!(
        run(&mut state, gateway, close(&p, id, 120_000, 120_000)).is_err(),
        "once"
    );
}

#[test]
fn a_gateway_cannot_redeem_more_than_the_uploader_signed() {
    let (mut state, p, id) = chain();
    let gateway = Address::from(GATEWAY);
    assert!(run(&mut state, gateway, close(&p, id, 120_000, 120_001)).is_err());
    assert!(run(&mut state, gateway, close(&p, id, 500_001, 500_001)).is_err());
    // Nobody but the gateway collects.
    let other = Address::from([10; 32]);
    state.add_balance(&other, 1_000);
    assert!(run(&mut state, other, close(&p, id, 1, 1)).is_err());
    assert_eq!(state.bud.ticket(&id).unwrap().left, 500_000);
}

#[test]
fn a_ticket_that_runs_out_gives_everything_back() {
    let (mut state, p, id) = chain();
    let mine = state.get_balance(&p.address);
    let ends = state.bud.ticket(&id).unwrap().ends;
    state.step_bud_epoch(ends + 1);
    assert!(state.bud.ticket(&id).is_none());
    assert_eq!(state.get_balance(&p.address), mine + 500_000);
}

#[test]
fn small_object_volumes_fill_register_and_are_paid_through_the_desk() {
    let (mut state, p, id) = chain();
    let gateway = Address::from(GATEWAY);
    let network = MemorySymbolNetwork::default();
    let mut desk = VolumeDesk::default();
    let offer = |total: u64, content: &[u8]| {
        let digest = TicketClaim::Members(total).digest(DEFAULT_CHAIN_ID, &id, &GATEWAY);
        let (keys, signature) = payer_ticket_keys(&p, &digest);
        (total, keys, signature, content.to_vec())
    };
    let put = |desk: &mut VolumeDesk,
               state: &AccountState,
               (total, keys, signature, content): (u64, Vec<u8>, Vec<u8>, Vec<u8>)| {
        desk.put(
            state,
            DEFAULT_CHAIN_ID,
            MemberOffer {
                ticket: id,
                owner: *p.address.as_bytes(),
                content: &content,
                lifetime_epochs: 100,
                total,
                keys,
                signature,
            },
        )
    };
    let content = body(1, 300);
    // Before its worker ran the node has no gateway account.
    assert!(put(&mut desk, &state, offer(100, &content)).is_err());
    let idle = desk.work(&state, GATEWAY, (None, true), &network, |_| {});
    assert!(idle.job.is_none() && idle.send.is_none());

    let price = member_price(&state.bud, CLASS, 300, state.epoch_index, 100).unwrap();
    assert!(
        put(&mut desk, &state, offer(price - 1, &content)).is_err(),
        "a total that does not cover the member"
    );
    let taken = put(&mut desk, &state, offer(price, &content)).unwrap();
    assert_eq!((taken.price, taken.total), (price, price));
    assert!(
        put(&mut desk, &state, offer(price, &body(2, 300))).is_err(),
        "the same total twice"
    );
    put(&mut desk, &state, offer(2 * price, &body(2, 300))).unwrap();

    // The epoch ends: the volume closes, is coded and registered.
    state.epoch_index += 1;
    let job = desk
        .work(&state, GATEWAY, (None, true), &network, |_| {})
        .job
        .expect("a volume to code");
    assert!(matches!(job, VolumeJob::Code { .. }));
    let mut delivered = None;
    let round = desk.work(&state, GATEWAY, (Some(job.run()), true), &network, |up| {
        delivered = Some(up);
    });
    let up = delivered.expect("handed to delivery");
    let endowment = state.get_balance(&custody_endowment_account());
    run(&mut state, gateway, round.send.expect("a registration")).unwrap();
    assert!(state.get_balance(&custody_endowment_account()) > endowment);
    let key = up.record.commitment;
    assert_eq!(state.bud.volume(&key).unwrap().set.count, 2);
    assert_eq!(desk.find(&taken.content), Some((key, 0)));

    // Nobody uses the ticket any more: it is redeemed with the last total.
    state.epoch_index += state.bud.params().epochs_for(3_600) + 1;
    let send = desk
        .work(&state, GATEWAY, (None, true), &network, |_| {})
        .send
        .expect("a redemption");
    let before = state.get_balance(&gateway);
    run(&mut state, gateway, send).unwrap();
    assert_eq!(state.get_balance(&gateway), before - 1 + 2 * price);
    assert!(state.bud.ticket(&id).is_none());
}
