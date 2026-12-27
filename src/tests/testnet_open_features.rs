//! Launch verdicts for the features open on testnet from the first day.
//!
//! Each verdict shows that the testnet chain id admits the feature. The
//! acceptance tests the feature had to pass before it opened are its launch
//! gates; `.quality/testnet-feature-matrix.toml` lists them with its row, and
//! the launch-matrix gate requires each of them to be a test that exists.

use std::collections::BTreeMap;

use crate::bud::tx::BudTx;
use crate::consensus::ldf::echo::{check_echo, EchoAttestation, EchoContext, EchoDomain};
use crate::consensus::ldf::lock::LaneFlags;
use crate::consensus::ldf::params::LdfParams;
use crate::consensus::universal_finality::{FinalityFamily, FinalityGuarantee};
use crate::core::account::AccountState;
use crate::core::address::Address;
use crate::core::chain_config::Network;
use crate::core::transaction::{Transaction, TransactionType};
use crate::execution::executor::check_transaction_features;

fn testnet() -> u64 {
    Network::Testnet.chain_id().value()
}

/// Every transaction of `doors` passes the testnet launch boundary.
fn admitted(doors: Vec<BudTx>) {
    for tx in doors {
        let kind = TransactionType::Bud(Box::new(tx));
        if let Err(error) = check_transaction_features(testnet(), &kind) {
            panic!("testnet refused {kind:?}: {}", error.code());
        }
    }
}

#[test]
fn locked_block_ldf_is_open_on_testnet() {
    let params = LdfParams::for_chain(testnet());
    assert_eq!(
        params,
        LdfParams {
            epoch_slots: params.epoch_slots,
            checkpoint_blocks: params.checkpoint_blocks,
            ..LdfParams::testnet()
        }
    );
    assert_eq!(params.max_lock_ranks, 3);
    assert_eq!(params.provisional_min_round, 2);
    // Every testnet checkpoint height carries the checkpoint flag the
    // certificate rule reads.
    let checkpoint = params.checkpoint_blocks;
    assert!(params.is_checkpoint(checkpoint));
    assert!(LaneFlags::positional(checkpoint, testnet()).has(LaneFlags::CHECKPOINT));
    assert!(!LaneFlags::positional(checkpoint + 1, testnet()).has(LaneFlags::CHECKPOINT));
}

#[test]
fn echo_grade_is_open_on_testnet() {
    let params = LdfParams::for_chain(testnet());
    let lane_a: BTreeMap<[u8; 32], u128> = [([1; 32], 10)].into_iter().collect();
    let lane_b: BTreeMap<[u8; 32], u128> = [([2; 32], 10)].into_iter().collect();
    let domain = EchoDomain {
        domain_id: 3,
        family: FinalityFamily::StakeQuorum,
        adapter: "bft-quorum-commit".into(),
        signers: [([10; 32], 5), ([11; 32], 5)].into_iter().collect(),
        shares_hub_engine: false,
    };
    let attestation = EchoAttestation {
        checkpoint: 100,
        checkpoint_hash: [6; 32],
        certificate_digest: [7; 32],
        domain_id: 3,
        family: FinalityFamily::StakeQuorum,
        domain_height: 40,
        commitment_digest: [5; 32],
        domain_finality_digest: [8; 32],
        confirmations: 0,
        guarantee: FinalityGuarantee::settlement_hub(),
    };
    let ctx = EchoContext {
        lane_a: &lane_a,
        lane_b: &lane_b,
        counted: &[],
        current_checkpoint: 100,
        recorded_certificate: Some([7; 32]),
        params: &params,
    };
    assert_eq!(check_echo(&attestation, &domain, &ctx), Ok(()));
}

#[test]
fn bud_core_is_open_on_testnet() {
    admitted(vec![
        BudTx::CustodyAck { object: [1; 32] },
        BudTx::CustodyAckBatch {
            objects: vec![[1; 32], [2; 32]],
        },
        BudTx::RenewObject {
            object: [1; 32],
            extra_epochs: 10,
            max_fee: None,
        },
        BudTx::ReleaseShares {
            object: [1; 32],
            segment: None,
            lower_quota_bytes: 0,
        },
        BudTx::DeleteObject { object: [1; 32] },
    ]);
}

#[test]
fn direct_grants_is_open_on_testnet() {
    admitted(vec![
        BudTx::RevokeViewGrant {
            grant_tag: [2; 32],
            revoke_secret: [3; 32],
        },
        BudTx::SocialDelete {
            nft: [4; 32],
            grant_shreds: Vec::new(),
        },
    ]);
}

#[test]
fn custody_duty_worker_is_open_on_testnet() {
    let batch = BudTx::CustodyAckBatch {
        objects: vec![[1; 32], [2; 32]],
    };
    let kind = TransactionType::Bud(Box::new(batch));
    let tx = Transaction::new_with_chain_id(
        Address::zero(),
        Address::zero(),
        0,
        0,
        0,
        Vec::new(),
        testnet(),
        kind.clone(),
    );
    assert!(crate::mempool::duty_lane::is_duty(&tx));
    if let Err(error) = check_transaction_features(testnet(), &kind) {
        panic!(
            "testnet refused the acknowledgement batch: {}",
            error.code()
        );
    }
}

#[test]
fn object_handover_is_open_on_testnet() {
    use crate::bud::params::{BudParams, RetireMode};
    assert_eq!(
        BudParams::TESTNET.reference.retire_mode,
        RetireMode::Handover
    );
    admitted(vec![
        BudTx::BindNft {
            nft: [1; 32],
            object: [2; 32],
        },
        BudTx::BurnReference { nft: [1; 32] },
        BudTx::DeleteObject { object: [2; 32] },
    ]);
}

#[test]
fn reference_map_is_open_on_testnet() {
    use crate::bud::bof1::codec_is_open_on_testnet;
    use crate::bud::limits::{BudLimits, Profile};
    use crate::bud::params::BudParams;
    use crate::bud::pipeline::{committed_symbols, prepare_public_upload};
    use crate::bud::registry::{BudRegistry, Registered};
    assert!(codec_is_open_on_testnet(bud_codec::map::REFERENCE_MAP));
    let profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 128,
        fps: 10,
        k_max: 16,
    };
    let space = committed_symbols(&profile, &BudParams::default()).unwrap();
    let record = |content: &[u8]| {
        prepare_public_upload(content, &profile, &BudLimits::default(), space)
            .unwrap()
            .record
    };
    let mut registry = BudRegistry::with_full_custodians(4);
    let Ok(Registered::New(base)) =
        registry.register_placed([1; 32], record(b"a base a map copies from"), 0, 100)
    else {
        panic!("the base registers");
    };
    let bases = vec![base];
    let mut map = record(b"the map over that base");
    map.codec = bud_codec::map::REFERENCE_MAP;
    map.content_id.len = 4_096;
    // A map names its bases in its own field only: the sketch a public
    // upload computes for its content does not belong on it.
    map.reference = Default::default();
    map.reference.map = crate::bud::reference::MapRef::of(&bases);
    let tx = BudTx::RegisterMap {
        record: map.clone(),
        bases: bases.clone(),
        parts: Vec::new(),
        lifetime_epochs: 50,
        gateway: None,
        max_fee: None,
        ticket: None,
    };
    admitted(vec![tx]);
    let epoch = registry.epoch();
    let registered = registry.register_map([2; 32], map, &bases, &[], epoch, 50);
    assert!(
        matches!(registered, Ok(Registered::New(_))),
        "{registered:?}"
    );
    assert!(registry.map_edges_agree());
}

#[test]
fn text_qr_single_frame_is_open_on_testnet() {
    use crate::bud::single_frame::{base45_decode, base45_encode, fits_single_frame};
    let bytes = b"bud text v2".to_vec();
    assert_eq!(base45_decode(&base45_encode(&bytes)).unwrap(), bytes);
    assert!(fits_single_frame(64));
}

#[test]
fn carriage_fact_ledger_is_open_on_testnet() {
    use crate::settlement::binding_proof::{apply_attachments, ProofAttachment};
    let carrier = Address::from([0x11; 32]);
    let mut state = AccountState::new();
    state.add_balance(&carrier, 1_000);
    let mut tx = Transaction::new_with_chain_id(
        carrier,
        Address::zero(),
        0,
        1,
        0,
        Vec::new(),
        testnet(),
        TransactionType::Transfer,
    );
    tx.proofs = vec![ProofAttachment::Fact([9; 32])];
    assert!(check_transaction_features(testnet(), &tx.tx_type).is_ok());
    // The fact ledger answers: an unknown fact is refused for itself, not
    // for the network.
    let error = apply_attachments(&mut state, &tx).unwrap_err();
    assert!(!error.contains("testnet"), "{error}");
}

#[test]
fn key_release_board_is_open_on_testnet() {
    admitted(vec![
        BudTx::RegisterBoardKey {
            kem_public: vec![5; 8],
            lane: None,
        },
        BudTx::ConsumeGrant {
            grant_tag: [6; 32],
            ephemeral_public: vec![7; 8],
            fee_atoms: 1,
            height: 1,
        },
        BudTx::ReportRelease { grant_tag: [6; 32] },
    ]);
}

/// A seat on the board ends with the stake behind it: a member gone from both
/// lanes would hold shares with nothing at risk, or never release them.
#[test]
fn a_board_seat_ends_with_the_stake_behind_it() {
    use crate::consensus::ldf::sig::Lane;
    let members: [Address; 4] = [0x21, 0x22, 0x23, 0x24].map(|n| Address([n; 32]));
    let mut state = AccountState::new();
    for member in &members {
        state.add_balance(member, 1_000);
        state.add_validator(*member, 50_000);
        let seat = BudTx::RegisterBoardKey {
            kem_public: vec![5; crate::crypto::hpke::HPKE_PUBLIC_KEY_LEN],
            lane: None,
        };
        let tx = Transaction::new_with_chain_id(
            *member,
            Address::zero(),
            0,
            1,
            0,
            Vec::new(),
            testnet(),
            TransactionType::Bud(Box::new(seat)),
        );
        crate::execution::executor::Executor::apply_transaction(&mut state, &tx).unwrap();
    }
    let [stays, jailed, left, moves] = members;
    state.validators.get_mut(&jailed).unwrap().jailed = true;
    state.validators.get_mut(&jailed).unwrap().jail_until = 1_000;
    state.validators.remove(&left);
    let lms = budlum_budl::lms::LmsHeight::H5;
    let member = crate::consensus::ldf::lanes::WorkMember {
        bond: 9,
        key: crate::consensus::ldf::sig::LaneSigner::lms(lms, moves.0, [7; 16]).key(),
        hcle_commitment: [0; 32],
        last_leaf: None,
        recent_leaves: Vec::new(),
        work_credit: 0,
        joined_epoch: 0,
        standby: None,
    };
    state.settlement.work_lane.members.insert(moves.0, member);
    state.step_bud_epoch(1);
    let lane = |member: &Address| state.bud.board_key(&member.0).map(|key| key.lane);
    assert_eq!(lane(&stays), Some(Lane::A));
    assert_eq!(lane(&jailed), None);
    assert_eq!(lane(&left), None);
    assert_eq!(lane(&moves), Some(Lane::B));
}

#[test]
fn polen_is_open_on_testnet() {
    admitted(vec![
        BudTx::ListForSale {
            nft: [1; 32],
            object: [2; 32],
            price_atoms: 10,
            key_digest: [3; 32],
            receive_key: vec![4; 8],
            board_grant: None,
            bond_atoms: 10,
            preview: None,
        },
        BudTx::BuySale {
            listing: [5; 32],
            encapsulated: vec![6; 8],
        },
        BudTx::AnswerSale {
            sale: [7; 32],
            masked_key: [8; 32],
        },
        BudTx::DisputeSale {
            sale: [7; 32],
            seed: [9; 32],
        },
        BudTx::CloseSale { sale: [7; 32] },
        BudTx::Delist { listing: [5; 32] },
    ]);
}

#[test]
fn wallet_catalog_is_open_on_testnet() {
    admitted(vec![BudTx::SetCatalog {
        tag: [1; 32],
        object: [2; 32],
    }]);
}

#[test]
fn pointers_is_open_on_testnet() {
    let params = crate::bud::params::BudParams::NEW_CHAIN;
    assert!(params.pointer_1_at(0) && !crate::bud::params::BudParams::TESTNET.pointer_1_at(9));
    admitted(vec![BudTx::SetPointer {
        tag: [1; 32],
        object: [2; 32],
        prev: Some([3; 32]),
    }]);
}

#[test]
fn reference_fabric_is_open_on_testnet() {
    admitted(vec![
        BudTx::BurnReference { nft: [1; 32] },
        BudTx::CompleteRetire {
            object: [2; 32],
            evidence: Vec::new(),
        },
    ]);
}

#[test]
fn embedded_link_is_open_on_testnet() {
    use crate::bud::embed::{embed_mark, read_mark, EmbeddedLink, MARK_OPEN, MIN_MARK_SIDE};
    const { assert!(MARK_OPEN, "previews carry the mark on testnet") };
    let link = EmbeddedLink::for_object(&[0x5a; 32]);
    let (w, h) = (640, 480);
    assert!(w.min(h) >= MIN_MARK_SIDE);
    // A preview with light, edges and grain, as a photograph has.
    let mut luma: Vec<u8> = (0..w * h)
        .map(|i| {
            let (x, y) = (i % w, i / w);
            let light = 60 + (x * 120) / w + (y * 50) / h;
            let edge = if (x / 64 + y / 48) % 2 == 0 { 20 } else { 0 };
            let grain = usize::from(
                crate::core::hash::hash_fields_bytes(&[b"grain", &i.to_le_bytes()])[0] % 9,
            );
            u8::try_from((light + edge + grain).min(255)).unwrap()
        })
        .collect();
    embed_mark(&mut luma, w, h, &link).unwrap();
    assert_eq!(read_mark(&luma, w, h).unwrap(), link);
}

#[test]
fn pull_profiles_is_open_on_testnet() {
    use crate::light_client::export_profile::ExportProfile;
    assert!(ExportProfile::parse("evm-ldf").is_some());
    assert!(ExportProfile::parse("wasm-ldf").is_some());
}

#[test]
fn gateway_upload_is_open_on_testnet() {
    use crate::bud::registry::BudRegistry;
    use crate::bud::rpc::{BudRpcService, BUD_RPC_METHODS};
    use crate::bud::view::MemorySymbolNetwork;
    use serde_json::json;
    for method in [
        "bud_storageUploadOpen",
        "bud_storageUploadAppend",
        "bud_storageUploadFinish",
        "bud_storageUploadStatus",
    ] {
        assert!(BUD_RPC_METHODS.contains(&method), "{method} is served");
    }
    // A session codes the object; the owner signs its registration naming
    // the gateway, which testnet admits; the shares then wait for it.
    let registry = BudRegistry::with_full_custodians(4);
    let network = MemorySymbolNetwork::default();
    let mut service = BudRpcService::default();
    let content = b"uploaded through a gateway".repeat(8);
    let open = service
        .handle(
            "bud_storageUploadOpen",
            &json!({ "account": hex::encode([2u8; 32]), "declared_len": content.len() }),
            &registry,
            &network,
            100,
        )
        .unwrap();
    assert_eq!(
        open["max_upload_bytes"],
        crate::bud::upload::MAX_BUFFERED_UPLOAD_BYTES
    );
    let sid = open["session_id"].clone();
    service
        .handle(
            "bud_storageUploadAppend",
            &json!({ "session_id": sid, "chunk_hex": hex::encode(&content) }),
            &registry,
            &network,
            101,
        )
        .unwrap();
    let done = service
        .handle(
            "bud_storageUploadFinish",
            &json!({ "session_id": sid }),
            &registry,
            &network,
            102,
        )
        .unwrap();
    assert_eq!(done["delivery"], "pending");
    let record: crate::bud::pipeline::ObjectRecord =
        serde_json::from_value(done["record"].clone()).unwrap();
    admitted(vec![BudTx::RegisterObject {
        record,
        lifetime_epochs: 100,
        gateway: Some([7; 32]),
        max_fee: None,
        ticket: None,
    }]);
}

#[test]
fn qr_video_is_open_on_testnet() {
    use crate::bud::film::FilmHead;
    use crate::bud::rpc::BUD_RPC_METHODS;
    assert!(BUD_RPC_METHODS.contains(&"bud_storageFindRoot"));
    assert!(BUD_RPC_METHODS.contains(&"bud_storageFindBase"));
    assert!(BUD_RPC_METHODS.contains(&"bud_storageOfferTraces"));
    let params = crate::bud::params::BudParams::NEW_CHAIN;
    assert!(params.qrv_rule_1_at(0), "testnet is born with QR videos");
    // The codec register never picks one: only the machine writes it.
    let text = b"a page of text, and the same page of text again. ".repeat(200);
    assert_ne!(bud_codec::select(&text).codec, bud_codec::QRV);
    let mut record = crate::bud::pipeline::prepare_public_upload(
        b"a film",
        &crate::bud::limits::Profile::P0,
        &crate::bud::limits::BudLimits::TESTNET,
        4_900,
    )
    .unwrap()
    .record;
    record.codec = bud_codec::QRV;
    admitted(vec![BudTx::RegisterFilm {
        record,
        sources: Vec::new(),
        head: FilmHead {
            symbol: Vec::new(),
            symbol_path: Vec::new(),
            segment_root: [0; 32],
            segment_path: Vec::new(),
        },
        lifetime_epochs: 100,
        max_fee: None,
    }]);
}

#[test]
fn collections_is_open_on_testnet() {
    // A collection is members of volumes that name what they lean on inside
    // the volume, so the doors are those of volumes and videos.
    use crate::bud::collection::Kept;
    let params = crate::bud::params::BudParams::NEW_CHAIN;
    assert!(params.custody_rule_2_at(0) && params.qrv_rule_1_at(0));
    let kept = Kept {
        content: "aa".repeat(32),
        stored: "bb".repeat(32),
        sources: vec!["cc".repeat(32)],
    };
    let told = serde_json::to_string(&kept).unwrap();
    assert_eq!(serde_json::from_str::<Kept>(&told).unwrap(), kept);
}

#[test]
fn self_shrinking_network_is_open_on_testnet() {
    let params = crate::bud::params::BudParams::NEW_CHAIN;
    assert_eq!(params.reencode.split_ppm.iter().sum::<u32>(), 1_000_000);
    assert!(params.qrv_rule_1_at(0));
    let (old, new) = ([1; 32], [2; 32]);
    admitted(vec![
        BudTx::ReencodeObject {
            old,
            new,
            max_bond: 1,
        },
        BudTx::VoteReencode {
            old,
            new,
            accept: true,
        },
        BudTx::ChallengeReencode {
            old,
            max_deposit: 1,
        },
    ]);
}

/// A sealed object leaves for a smaller one of its owner, and comes back
/// within the probation.
#[test]
fn sealed_difference_is_open_on_testnet() {
    let params = crate::bud::params::BudParams::NEW_CHAIN;
    assert!(params.reencode.probation_epochs > 0);
    let (old, new) = ([1; 32], [2; 32]);
    admitted(vec![
        BudTx::ReencodeSealed { old, new },
        BudTx::RollbackReencode { old },
    ]);
}

#[test]
fn small_object_volumes_is_open_on_testnet() {
    use crate::bud::limits::BudLimits;
    use crate::bud::placement::Durability;
    use crate::bud::registry::{TicketClaim, TicketTerms};
    use crate::bud::rpc::BUD_RPC_METHODS;
    use crate::bud::volume::{OpenVolume, VolumeBuilder, ZstdBlocks};
    for method in [
        "bud_storageGetTicket",
        "bud_storagePutMember",
        "bud_storageGetMember",
        "bud_storageFindMember",
    ] {
        assert!(BUD_RPC_METHODS.contains(&method), "{method} is served");
    }
    let params = crate::bud::params::BudParams::NEW_CHAIN;
    assert!(
        params.custody_rule_2_at(0),
        "volumes open with custody rule 2, and the testnet is born with it"
    );
    let me = [5u8; 32];
    let mut builder = VolumeBuilder::new(me, true, &BudLimits::TESTNET, Box::new(ZstdBlocks));
    builder.push(me, false, b"a small post").unwrap();
    let built = builder.finish().unwrap();
    let plan = crate::bud::pipeline::SpacePlan::of(
        &crate::bud::limits::Profile::P0,
        &params,
        0,
        Durability::Kale,
    )
    .unwrap();
    let record = crate::bud::pipeline::prepare_volume(&built.content, plan)
        .unwrap()
        .record;
    let volume = record.commitment;
    let member = OpenVolume::open(&built.content, &ZstdBlocks)
        .unwrap()
        .proof(0)
        .unwrap();
    admitted(vec![
        BudTx::OpenUploadTicket {
            terms: TicketTerms {
                max_bytes: 1 << 20,
                lifetime_epochs: 100,
                class: Durability::Kale,
                gateway: [7; 32],
                max_fee: 1_000,
            },
            nonce: 0,
        },
        BudTx::RegisterVolume {
            record,
            members: built.set,
            lifetime_epochs: 100,
            gateway: None,
            max_fee: None,
        },
        BudTx::DeleteMember { volume, member },
        BudTx::CloseUploadTicket {
            ticket: [1; 32],
            claim: TicketClaim::Members(1),
            keys: vec![1],
            signature: vec![1],
        },
    ]);
}

#[test]
fn site_publishing_is_open_on_testnet() {
    use crate::bud::content_id::ContentId;
    use crate::bud::content_ref::ContentRef;
    use crate::rpc::method_class::METHOD_CLASSES;
    use crate::web_gateway::manifest::{Route, SiteManifest};
    // A site is public objects and a manifest; the name points at the
    // manifest with `BnsSetContent`, which testnet admits.
    let page = b"<h1>site</h1>";
    let id = ContentId::public(page);
    let mut commitment = id.digest;
    commitment[0] ^= 1;
    let page_ref = ContentRef::new(id, commitment, None).unwrap();
    let mut routes = BTreeMap::new();
    routes.insert(
        "/index.html".to_owned(),
        Route {
            content: page_ref,
            mime: "text/html".to_owned(),
        },
    );
    let bytes = serde_json::to_vec(&SiteManifest {
        index: "/index.html".to_owned(),
        routes,
        csp: None,
    })
    .unwrap();
    let manifest = SiteManifest::from_json_bytes(&bytes).unwrap();
    assert_eq!(manifest.resolve("/").unwrap().content, page_ref);
    check_transaction_features(testnet(), &TransactionType::BnsSetContent)
        .unwrap_or_else(|e| panic!("testnet refused BnsSetContent: {}", e.code()));
    // The bundle a browser checks a site against is served by every node.
    assert!(METHOD_CLASSES
        .iter()
        .any(|row| row.name == "bud_bnsGetAppBundle"));
}

#[test]
fn optical_layouts_is_open_on_testnet() {
    use crate::bud::assemble::FrameAssembler;
    use crate::bud::bof1::Object;
    use crate::bud::frame::frames_for_object_bytes;
    use crate::bud::limits::Profile;
    use crate::bud::qr::layout::{picture_frames, render_png, OpticalLayout, RasterKind};
    use crate::bud::segment::commit_object;
    // A file path: three planes of one dense picture carry three frames,
    // read back by direct sampling and rebuilt into the object.
    let bytes = Object::raw_public(&b"optical layouts".repeat(300))
        .encode()
        .unwrap();
    let commitment = commit_object(&bytes, &Profile::P0).unwrap();
    let frames = frames_for_object_bytes(&bytes, &Profile::P0, 1).unwrap();
    let layout = OpticalLayout {
        planes: 3,
        tiles_x: 1,
        tiles_y: 1,
        module_px: 1,
        qr_version: 40,
    };
    let mut asm = FrameAssembler::new(
        Profile::P0,
        Some(bytes.len() as u64),
        1 << 30,
        std::io::Cursor::new(Vec::new()),
    )
    .unwrap();
    for group in frames.chunks(layout.symbols()) {
        let wires: Vec<Vec<u8>> = group.iter().map(|f| f.encode_wire()).collect();
        let png = render_png(&layout, RasterKind::Dense, &wires).unwrap();
        let mut meter = crate::bud::meter::Meter::for_object(1 << 24);
        for frame in picture_frames(&png, &mut meter).unwrap() {
            asm.push(frame).unwrap();
        }
    }
    let (out, len) = asm.finish(&commitment, &Profile::P0).unwrap();
    assert_eq!(len, bytes.len() as u64);
    assert_eq!(out.into_inner(), bytes);
}

#[test]
fn outer_code_is_open_on_testnet() {
    use crate::bud::limits::Profile;
    use crate::bud::outer::{Layout, MAX_PARITY};
    use crate::bud::placement::Durability;
    let params = crate::bud::params::BudParams::NEW_CHAIN;
    assert!(params.custody_rule_2_at(0));
    let plan =
        crate::bud::pipeline::SpacePlan::of(&Profile::P0, &params, 0, Durability::Kale).unwrap();
    let up = crate::bud::pipeline::prepare_public_upload(
        b"outer code",
        &Profile::P0,
        &crate::bud::limits::BudLimits::TESTNET,
        plan,
    )
    .unwrap();
    let doors = (1..=MAX_PARITY)
        .map(|parity| {
            assert!(Layout::new(up.record.object_len, &Profile::P0, parity).is_some());
            BudTx::RegisterOuter {
                record: up.record.clone(),
                outer_of: up.record.commitment,
                parity,
                max_fee: Some(1),
            }
        })
        .collect();
    admitted(doors);
}
