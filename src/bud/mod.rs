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
//! | `live` | One-to-many live stream segments and their send order; built for tests only, as one-to-many streams are closed on this chain |
//! | `live_broadcast` | Live gateway and bounded-subscriber broadcast driver; built for tests only, for the same reason |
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

/// Define an item that is private to its module in a production build and
/// public in the test build, for an item that production code reaches only
/// from inside its own module while tests elsewhere in the crate inspect it.
macro_rules! test_visible {
    ($(#[$meta:meta])* $kw:ident $($rest:tt)*) => {
        $(#[$meta])*
        #[cfg(not(test))]
        $kw $($rest)*
        $(#[$meta])*
        #[cfg(test)]
        pub $kw $($rest)*
    };
}

pub mod access_tiering;
pub mod app_bundle;
pub mod assemble;
pub mod bof1;
pub mod client;
pub mod composite;
pub mod compression_context;
pub mod content_gateway;
pub mod content_id;
pub mod content_ref;
pub mod custody;
pub mod dedup_index;
pub mod delete;
pub mod delivery;
pub mod duty;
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
#[cfg(test)]
pub mod live;
#[cfg(test)]
pub mod live_broadcast;
pub mod maintenance;
pub mod meter;
pub mod params;
pub mod party;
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

pub use access_tiering::AccessTierTracker;
pub use bof1::{Bof1Error, Flags, Header, Object};
pub use content_gateway::BudContentGateway;
pub use content_id::{ContentId, ContentIdKind, ContentKey};
pub use content_ref::{ContentRef, ContentRefError};
pub use custody::{prove_symbol_root_path, verify_symbol_root_path};
pub use delete::{check_same_owner_dependency, DeletionSet, GrantShredAuth, ShredOutcome};
pub use fees::{
    custody_endowment_account, distribute_object_endowment_epoch, renewal_fee_epochs,
    shared_public_reference_fee_epochs, split_storage_fee, storage_fee_for_epochs, FeeError,
    FeeParams, FeeRecord, ObjectEndowment, ShareRewardInput,
};
pub use fountain::verify::{
    verify_object_bytes, verify_object_segments, verify_segment, CandidateSegment, ObjectCheckError,
};
pub use fountain::{
    FountainError, SegmentDecoder, SegmentEncoder, Symbol, SymbolKind, VerifiedSymbol,
};
pub use frame::{frames_for_object_bytes, BudFrame, FrameWireError, BUD_FRAME_HEADER_LEN};
pub use grants::{
    build_grant, capsule_commitment, check_capsule, compute_grant_tag, revoke_lock, BoardShare,
    Capsule, GrantBudError, GrantPolicy, GrantRow, GrantTerms,
};
pub use keys::{
    derive_grant_revoke_secret, open_key_package, seal_key_package, KEYPKG_PLAINTEXT_LEN,
};
pub use limits::{BudLimits, OpticalProfile, Profile, ProfileId};
pub use maintenance::{prioritize_shrink_repairs, BudStorageMetrics, SegmentRisk};
pub use meter::{Meter, MeterError};
pub use params::{BudParams, PlacementParams, BUD_GOVERNANCE_KEYS};
pub use pipeline::{
    decode_object, prepare_public_upload_two_path, prepare_sealed_upload, verify_object_symbols,
    view_public, view_public_optical, view_sealed, ObjectRecord, PipelineError, PreparedUpload,
};
pub use placement::{
    fault_base, place_segment, rank, renewal_holder, repair_space, Class, Directory, Holder,
    PlacementError, Rule, SegmentPlacement, Share,
};
pub use qr::{png_to_frame, render_optical_seconds, BudQrError, OpticalSecond};
pub use repair::{
    assign_repairer, bad_repair_slash_amount, verify_repaired_symbol, RepairError,
    REPAIR_HANDOVER_BLOCKS,
};
pub use replace::{admit_object_replacement, ReplaceAttestation, ReplaceError};
pub use rpc::{BudRpcService, BudRpcView, BUD_LOCAL_METHODS, BUD_RPC_METHODS};
pub use seal::{
    open_sealed_chunk, open_sealed_object, padme_padded_len, seal_object, ConsentProof,
    SealBudError, SealedObjectManifest, MIN_SEALED_BUCKET_BYTES, SEAL_AUTH_TAG_LEN, SEAL_CHUNK_LEN,
    SEAL_SALT_LEN,
};
pub use segment::{object_commitment, segment_digest, ObjectCommitment, Segmentation};
pub use symbol_protocol::{
    build_symbol_range_response_with_path, verify_item, verify_item_against_entry,
    verify_symbol_range_response, BudSymbolStore, LinkMetering, SymbolPeerLimiter,
    SymbolProtocolError, SymbolRangeRequest, SymbolRangeResponse, VerifiedSymbolItem,
    CUSTODY_PROTOCOL_ID, MAX_SYMBOLS_PER_REQUEST, SYMBOLS_PROTOCOL_ID,
};
pub use two_path::{
    extract_object_from_optical_seconds, verify_upload_two_path_and_round_trip, TwoPathError,
};
pub use upload::{FinishedUploadSession, UploadError, UploadSessionManager};
pub use video::{video_commitment, video_commitment_from_frames};
pub use view::{
    collect_symbols_full_then_mobile, fallback_decode_public, NetworkSymbolSource, PaidViewReceipt,
    ViewBudError, MIN_PAID_VIEW_FEE_ATOMS,
};
pub use volume::{
    proof_for, root_of, AggregationVolume, PathStep, Visibility, VolumeError, VolumeMember,
    DEFAULT_VOLUME_BYTES,
};
