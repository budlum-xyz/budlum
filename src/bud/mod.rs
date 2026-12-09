//! B.U.D. (Broad Universal Database): the single content storage system.
//!
//! The pipeline is content -> payload (A0, the shortest complete
//! representation) -> BOF-1 object (A1) -> segments -> RFC 6330 symbols (A2).
//! The same symbols are the payloads of the optical QR frames and the custody
//! shares that validators hold. No validator holds a whole object.
//!
//! | Module | Content |
//! |---|---|
//! | `content_id` | `ContentId`: SHA-256 and length for public content, keyed HMAC-SHA-256 and length for sealed content |
//! | `limits` | Profiles (P0) and the genesis limits |
//! | `meter` | The parser and decoder budget |
//! | `varint` | Bounded LEB128 |
//! | `bof1` | The BOF-1 object: canonical binary header and payload |
//! | `segment` | Segmentation, segment digests and the object commitment |
//! | `placement` | Stake-weighted rendezvous placement, diversity caps, the placement table |
//! | `registry` | Chain state: objects, dedup, references, deletion, shares, audits, object replacement |
//! | `tx` | `BudTx` and its one apply door |
//! | `custody` | Sub-block tree, symbol root, the audit draw and custody proofs |
//! | `fees` | Physical-byte storage fees, Custody Endowment, 95/5 split and epoch custody rewards |
//! | `repair` | Segment repair scheduling and Instant Duty Handover |
//! | `pipeline` | Upload (content to record and symbols) and view (symbols to checked content) |
//! | `fountain` | RFC 6330 per-segment encoder and decoder, and the streaming encoder |
//! | `live` | Live stream T-Expansion: time segments, the `prev_object` chain, the ratioless send order |
//! | `live_broadcast` | Post-launch live gateway and bounded-subscriber RFC 6330 broadcast driver |
//! | `compression_context` | Shared dictionaries: a class dictionary trained from a public corpus, coded against with codec 12 |
//! | `private_dedup` | Post-launch threshold-OPRF private cross-owner deduplication |
//! | `upload` | Rate-limited chunked upload sessions, streamed content identity and segment-coded finishes |
//!
//! The commitment is fixed-size (32 bytes). The object is not fixed-size: it
//! is the header plus the payload, and it is at most the header larger than
//! the content (or Padme bucket ceiling plus salt and AEAD tag when sealed).
//!
//! Object replacement keeps the canonical attested transaction encoding. The
//! registry moves references at proposal, retains old shares until every new
//! share is acknowledged, and then keeps the old commitment as a redirect.

pub mod access_tiering;
pub mod app_bundle;
pub mod bof1;
pub mod client;
pub mod compression_context;
pub mod content_gateway;
pub mod content_id;
pub mod content_ref;
pub mod custody;
pub mod dedup_index;
pub mod delete;
pub mod embed;
pub mod fees;
pub mod fountain;
pub mod frame;
pub mod grants;
pub mod holdings;
pub mod key_release;
pub mod keys;
pub mod limits;
pub mod lineage;
pub mod live;
pub mod live_broadcast;
pub mod maintenance;
pub mod meter;
pub mod params;
pub mod pipeline;
pub mod placement;
pub mod private_dedup;
pub mod qr;
pub mod reference;
pub mod registry;
pub mod repair;
pub mod replace;
pub mod rpc;
pub mod s3_face;
pub mod seal;
pub mod segment;
pub mod single_frame;
pub mod stream;
pub mod symbol_protocol;
pub mod text;
pub mod two_path;
pub mod tx;
pub mod upload;
pub mod varint;
pub mod video;
pub mod view;
pub mod visibility;
pub mod volume;
pub mod wallet_data;

pub use access_tiering::{
    AccessTier, AccessTierTracker, TierTransition, COLD_DWELL_FOR_ARCHIVE_SECS, COLD_MAX_ACCESSES,
    COLD_WINDOW_SECS, HOT_MIN_ACCESSES, HOT_WINDOW_SECS,
};
pub use bof1::{Bof1Error, Flags, Header, Object};
pub use content_gateway::{BudContentGateway, GatewaySymbolBundle};
pub use content_id::{ContentId, ContentIdKind, ContentKey};
pub use content_ref::{ContentRef, ContentRefError};
pub use custody::{prove_symbol_root_path, verify_symbol_root_path};
pub use delete::{
    check_same_owner_dependency, requires_rehydration_before_transfer, DeletionSet, GrantShredAuth,
    ShredOutcome,
};
pub use fees::{
    custody_endowment_account, distribute_object_endowment_epoch, renewal_fee_epochs,
    replace_object_refund, same_owner_sealed_dedup_fee, shared_public_reference_fee_epochs,
    split_storage_fee, storage_fee_for_days, storage_fee_for_epochs, EpochCustodySettlement,
    FeeError, FeeParams, FeeRecord, FeeSplit, ObjectEndowment, ShareRewardInput,
};
pub use fountain::verify::{
    verify_object_bytes, verify_object_segments, verify_proven, verify_segment, CandidateSegment,
    ObjectCheckError, VerifiedSegment,
};
pub use fountain::{
    encode_stream, FountainError, SegmentDecoder, SegmentEncoder, Symbol, SymbolKind,
    VerifiedSymbol,
};
pub use frame::{
    frames_for_object_bytes, BudFrame, FrameWireError, BUD_FRAME_HEADER_LEN, BUD_FRAME_MAGIC,
};
pub use grants::{
    build_grant, capsule_commitment, check_capsule, compute_grant_tag, link_receive_key,
    revoke_lock, BoardShare, Capsule, GrantBudError, GrantPolicy, GrantRow, GrantTerms,
    GRANT_ROW_BYTES,
};
pub use keys::{
    content_key_from_random, derive_grant_revoke_secret, derive_object_content_key,
    open_key_package, seal_key_package, ClientSealedDedupIndex, KeyPkgBudError,
    KEYPKG_PLAINTEXT_LEN,
};
pub use limits::{BudLimits, OpticalProfile, Profile, ProfileId};
pub use live::{
    verify_chain, LiveActivation, LiveContext, LiveError, LiveFrame, LiveSegment, LiveStream,
    RatiolessPlan, StreamEnd, ViewerTicket, ACTIVATION, LIVE_SEGMENT_MS, MAX_JOIN_LATENCY_MS,
};
pub use live_broadcast::{
    BroadcastDriver, BroadcastError, LiveGateway, LiveGatewayRefusal, MAX_LIVE_PENDING_SYMBOLS,
    MAX_LIVE_SUBSCRIBERS,
};
pub use maintenance::{prioritize_shrink_repairs, BudStorageMetrics, SegmentRisk};
pub use meter::{Meter, MeterError};
pub use params::{
    AuditTimes, BudParams, PlacementParams, RepairParams, RetentionParams, BUD_GOVERNANCE_KEYS,
};
pub use pipeline::{
    decode_object, prepare_public_upload, prepare_public_upload_two_path, prepare_sealed_upload,
    prepare_volume_upload, verify_object_symbols, verify_volume_symbols, view_public,
    view_public_optical, view_sealed, view_volume_bytes, view_volume_member, ObjectRecord,
    PipelineError, PreparedUpload, PreparedVolume, SmallObject, VolumeRecord,
};
pub use placement::{
    base_bound, fault_base, place_segment, rank, renewal_holder, repair_space, Class, Directory,
    Holder, PlacementError, Rule, SegmentPlacement, Share,
};
pub use qr::{
    frame_to_matrix, frame_to_png, png_to_frame, render_optical_seconds, render_p1_optical_seconds,
    BudQrError, OpticalSecond,
};
pub use repair::{
    assign_repairer, bad_repair_slash_amount, build_segment_repair, repair_task_key,
    should_audit_repair_batch, verify_renewal_symbol, verify_repaired_symbol, RenewalPackage,
    RepairError, BAD_REPAIR_SLASH_BPS, REPAIR_AUDIT_PPM, REPAIR_HANDOVER_BLOCKS,
};
pub use replace::{
    admit_object_replacement, select_codec_with_fast_probe, PendingReplacementBarrier,
    ReplaceAttestation, ReplaceError, VerifiedCodecCandidate, FAST_PROBE_MIN_SAVINGS_BPS,
    MIN_REPLACE_ATTESTATIONS,
};
pub use rpc::{BudRpcService, BudRpcView, BUD_LOCAL_METHODS, BUD_RPC_METHODS};
pub use seal::{
    open_sealed_chunk, open_sealed_object, open_sealed_object_with_profile,
    owner_consent_public_key, padme_padded_len, seal_object, seal_object_with_profile,
    seal_proof_witness, sealed_chunk, sealed_chunk_count, sealed_content_id, sealed_key_commitment,
    sealed_owner_commitment, sealed_plaintext_root, CipherProfile, ConsentProof, ObjectVisibility,
    SealBudError, SealedObjectManifest, MIN_SEALED_BUCKET_BYTES, SEAL_AUTH_TAG_LEN, SEAL_CHUNK_LEN,
    SEAL_MANIFEST_VERSION, SEAL_NONCE_PREFIX_LEN, SEAL_SALT_LEN,
};
pub use segment::{object_commitment, segment_digest, ObjectCommitment, Segmentation};
pub use symbol_protocol::{
    build_symbol_range_response, build_symbol_range_response_with_path, verify_item,
    verify_item_against_entry, verify_item_symbol, verify_symbol_range_response, BudSymbolStore,
    CustodyPushMessage, LinkMetering, MobileServePolicy, SymbolPeerLimiter, SymbolProtocolError,
    SymbolRangeRequest, SymbolRangeResponse, VerifiedSymbolItem, CUSTODY_PROTOCOL_ID,
    MAX_CUSTODY_STREAMS_PER_PEER, MAX_STREAMS_PER_SHARE, MAX_SYMBOLS_PER_REQUEST,
    MAX_SYMBOL_REQUESTS_PER_SEC, SYMBOLS_PROTOCOL_ID,
};
pub use two_path::{
    decode_logical_path, decode_optical_path, extract_object_from_frames,
    extract_object_from_optical_seconds, verify_upload_two_path_and_round_trip, TwoPathError,
    VerifiedOpticalObject,
};
pub use upload::{
    admit_testnet_flags, deterministic_pixel_sample_indices, max_two_segment_memory_bytes,
    FinishedUploadSession, UploadError, UploadSessionManager, CLOSED_FLAG_BIT3,
    FULL_PIXEL_VERIFY_CEILING_BYTES, MAX_CONCURRENT_SESSIONS_PER_IP,
    MAX_DAILY_UPLOAD_BYTES_PER_ACCOUNT, MAX_GATEWAY_SESSIONS, MAX_OPEN_SESSIONS_PER_ACCOUNT,
    MAX_UPLOAD_SESSION_BYTES, UPLOAD_PROTOCOL_ID, UPLOAD_SESSION_TTL_SECS,
};
pub use video::{
    chain_segment_video_digests, fold_frame_digests, video_commitment, video_commitment_from_frames,
};
pub use view::{
    collect_symbols_full_then_mobile, fallback_decode_public, view_from_network,
    MemorySymbolNetwork, NetworkSymbolSource, PaidViewReceipt, ViewBudError,
    MIN_PAID_VIEW_FEE_ATOMS,
};
pub use volume::{
    proof_for, root_of, verify_member, volume_id_of, AggregationVolume, Freed, PathStep, Removal,
    Visibility, VolumeError, VolumeMember, DEFAULT_VOLUME_BYTES, MAX_MEMBERS, MAX_PATH,
    RECODE_DEADLINE_SECS, VOLUME_TAG,
};
