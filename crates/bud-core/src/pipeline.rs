//! The upload and view paths over the B.U.D. parts.
//!
//! Upload: content -> BOF-1 object -> segments -> RFC 6330 symbols over the
//! whole committed space of each segment (`E_max`, see
//! [`committed_symbols`]) -> one root per segment -> one segments root ->
//! [`ObjectRecord`]. The record is what the chain keeps, and its size does
//! not grow with the object: the content id, the object length, the object
//! commitment, the profile and the segments root. The symbols of the first
//! placement go to the custody shares with their segment roots and paths; the
//! rest of the space is hashed for the root and left for repairs.
//!
//! View: symbols from any holders -> each segment decoded from any `k`
//! independent symbols -> object bytes checked against the commitment ->
//! BOF-1 parsed -> content checked against the content id. Content is shown
//! only when every check passes.
//!
//! The codec register sits between content and payload: the upload path
//! selects the codec and stores its payload, the view path decodes it back.
//! Nothing after the object changes with the codec.

use super::bof1::{Bof1Error, CodecId, Flags, Object};
use super::content_id::ContentId;
use super::custody::{prove_segment_root, segments_root, symbol_leaves, symbol_root, PathStep};
use super::fountain::verify::{self, VerifiedSymbol};
use super::fountain::{FountainError, SegmentDecoder, SegmentEncoder, Symbol};
use super::limits::{BudLimits, LimitError, Profile};
use super::meter::Meter;
use super::placement::{segment_space, Durability, RULE_1, RULE_2};
use super::segment::{commit_object, SegmentHint, Segmentation, Spaces};

/// What the chain records for one object.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ObjectRecord {
    /// The content id.
    pub content_id: ContentId,
    /// The object length in bytes.
    pub object_len: u64,
    /// The object commitment.
    pub commitment: [u8; 32],
    /// The profile the object is coded with.
    pub profile: Profile,
    /// The A0 codec the object payload carries.
    pub codec: CodecId,
    /// Symbols committed per segment (`E_max`): the first placement takes
    /// the start of the space, repairs take fresh symbols from the rest.
    pub symbols_per_segment: u32,
    /// The Merkle root over every segment root.
    pub segments_root: [u8; 32],
    /// The base the object is a delta against, its sketch and its
    /// `no_base` flag ([`super::reference`]).
    #[serde(default)]
    pub reference: super::reference::ReferenceFields,
    /// How many holders of a segment may vanish: the uploader's choice,
    /// fixed at registration. Read by placement rule 2.
    #[serde(default)]
    pub class: Durability,
    /// The placement rule that reads the record. The chain refuses a record
    /// coded for another rule than the one open when it registers.
    #[serde(default = "first_rule")]
    pub placement_rule: u8,
    /// Symbols the last segment commits; zero when it commits what the
    /// others do. It is on the record, not derived by the reader, because
    /// the numbers it follows from are governed and the record's roots are
    /// not.
    #[serde(default)]
    pub tail_symbols: u32,
}

const fn first_rule() -> u8 {
    RULE_1
}

impl ObjectRecord {
    /// The committed symbols of the full segments and of the last one.
    #[must_use]
    pub const fn spaces(&self) -> Spaces {
        Spaces {
            full: self.symbols_per_segment,
            tail: if self.tail_symbols == 0 {
                self.symbols_per_segment
            } else {
                self.tail_symbols
            },
        }
    }

    /// The committed symbols of `segment`: the one place a reader asks.
    #[must_use]
    pub fn space_of(&self, segment: u64) -> u32 {
        let count = Segmentation::new(self.object_len, &self.profile).map_or(0, |s| s.count());
        self.spaces().at(segment, count)
    }

    /// What a digest or a signature over the record adds for its class,
    /// rule and last space: nothing for a rule-1 record, which hashes as it
    /// did before the fields existed.
    #[must_use]
    pub fn placement_fields(&self) -> Option<Vec<u8>> {
        if self.placement_rule == RULE_1 && self.class == Durability::Kale && self.tail_symbols == 0
        {
            return None;
        }
        let mut out = b"placement".to_vec();
        out.push(self.placement_rule);
        out.push(self.class.tag());
        out.extend_from_slice(&self.tail_symbols.to_le_bytes());
        Some(out)
    }
}

/// How an upload commits symbols: one space for every segment (rule 1), or a
/// space for each segment's own `k` and the uploader's class (rule 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SpacePlan {
    /// The placement rule the record is coded for.
    pub rule: u8,
    /// The class the uploader picks.
    pub class: Durability,
    /// The space of a full segment.
    pub full: u32,
    /// The space of the last segment.
    pub tail: TailSpace,
    /// Whether public content carries its name
    /// ([`super::reference::ReferenceFields::name`]).
    pub named: bool,
}

/// What the last segment of a [`SpacePlan`] commits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TailSpace {
    /// What the others commit (rule 1).
    Full,
    /// What its own `k` gives on a chain with these numbers (rule 2).
    Of(super::params::PlacementParams),
    /// What a record already names, for a segment below `k_max`: the plan
    /// that codes a stored object again.
    Named {
        /// Source symbols of a full segment.
        k_max: u32,
        /// The record's last space.
        symbols: u32,
    },
}

impl From<u32> for SpacePlan {
    fn from(full: u32) -> Self {
        Self {
            rule: RULE_1,
            class: Durability::Kale,
            full,
            tail: TailSpace::Full,
            named: false,
        }
    }
}

impl From<&ObjectRecord> for SpacePlan {
    /// The plan `record` was coded with: coding the same object by it gives
    /// the same roots.
    fn from(record: &ObjectRecord) -> Self {
        Self {
            rule: record.placement_rule,
            class: record.class,
            full: record.symbols_per_segment,
            tail: if record.tail_symbols == 0 {
                TailSpace::Full
            } else {
                TailSpace::Named {
                    k_max: record.profile.k_max,
                    symbols: record.tail_symbols,
                }
            },
            named: record.reference.name.is_some(),
        }
    }
}

impl SpacePlan {
    /// The plan of a chain with `params` at `epoch` for objects under
    /// `profile`: `class` counts once custody rule 2 is open.
    ///
    /// # Errors
    ///
    /// [`PipelineError::TooManySymbols`] when a full segment's space is
    /// above the protocol ceiling.
    pub fn of(
        profile: &Profile,
        params: &super::params::BudParams,
        epoch: u64,
        class: Durability,
    ) -> Result<Self, PipelineError> {
        if !params.custody_rule_2_at(epoch) {
            return committed_symbols(profile, params).map(|full| Self {
                named: params.qrv_rule_1_at(epoch),
                ..Self::from(full)
            });
        }
        Ok(Self {
            rule: RULE_2,
            class,
            full: under_ceiling(segment_space(profile.k_max, class, &params.placement))?,
            tail: TailSpace::Of(params.placement),
            named: params.qrv_rule_1_at(epoch),
        })
    }

    /// The symbols a segment of `k` source symbols commits.
    ///
    /// # Errors
    ///
    /// [`PipelineError::TooFewSymbols`] below `k + 2` and
    /// [`PipelineError::TooManySymbols`] above the protocol ceiling.
    pub fn space(&self, k: u32) -> Result<u32, PipelineError> {
        let space = match &self.tail {
            TailSpace::Of(p) => under_ceiling(segment_space(k, self.class, p))?,
            TailSpace::Named { k_max, symbols } if k < *k_max => *symbols,
            TailSpace::Named { .. } | TailSpace::Full => self.full,
        };
        if space < k.saturating_add(2) {
            return Err(PipelineError::TooFewSymbols { want: space, k });
        }
        if space > MAX_SYMBOLS_PER_SEGMENT {
            return Err(PipelineError::TooManySymbols {
                want: space,
                max: MAX_SYMBOLS_PER_SEGMENT,
            });
        }
        Ok(space)
    }

    /// The record's `tail_symbols` for an object whose last segment has `k`
    /// source symbols.
    ///
    /// # Errors
    ///
    /// As [`Self::space`].
    pub fn tail(&self, k: u32) -> Result<u32, PipelineError> {
        match self.tail {
            TailSpace::Full => Ok(0),
            TailSpace::Of(_) | TailSpace::Named { .. } => self.space(k),
        }
    }
}

fn under_ceiling(space: u64) -> Result<u32, PipelineError> {
    u32::try_from(space)
        .ok()
        .filter(|s| *s <= MAX_SYMBOLS_PER_SEGMENT)
        .ok_or(PipelineError::TooManySymbols {
            want: u32::try_from(space).unwrap_or(u32::MAX),
            max: MAX_SYMBOLS_PER_SEGMENT,
        })
}

/// The committed symbols of one segment, their leaves folded to the
/// segment's root.
pub fn code_committed(
    enc: &SegmentEncoder,
    plan: &SpacePlan,
) -> Result<(Vec<Symbol>, [u8; 32]), PipelineError> {
    let k = enc.k();
    let space = plan.space(k)?;
    let mut symbols = enc.source_symbols();
    symbols.extend(enc.repair_symbols(0, space - k)?);
    let root = symbol_root(&symbol_leaves(&symbols));
    Ok((symbols, root))
}

/// An upload ready for placement: the record and every coded symbol, by
/// segment.
#[derive(Debug, Clone)]
pub struct PreparedUpload {
    /// The record.
    pub record: ObjectRecord,
    /// Symbols of each segment, in ESI order, over the whole committed
    /// space.
    pub segments: Vec<Vec<Symbol>>,
    /// The root of every segment, in segment order. Holders receive theirs
    /// with their share; the chain keeps only their root.
    pub segment_roots: Vec<[u8; 32]>,
}

impl PreparedUpload {
    /// The path from the root of `segment` to the record's segments root.
    #[must_use]
    pub fn segment_path(&self, segment: u64) -> Option<Vec<PathStep>> {
        prove_segment_root(&self.segment_roots, usize::try_from(segment).ok()?)
    }

    /// The digest hint of every segment, in segment order.
    #[must_use]
    pub fn segment_hints(&self) -> Vec<SegmentHint> {
        segment_hints(&self.record, &self.segments)
    }
}

/// The digest hint of every segment of a coded object, from its source
/// symbols. Empty when `segments` are not the segments of `record`.
#[must_use]
pub fn segment_hints(record: &ObjectRecord, segments: &[Vec<Symbol>]) -> Vec<SegmentHint> {
    let digests = (0u64..)
        .zip(segments)
        .map(|(index, symbols)| {
            let seg = Segmentation::new(record.object_len, &record.profile)?;
            let len = usize::try_from(seg.len(index)?).ok()?;
            let k = usize::try_from(seg.source_symbols(index)?).ok()?.max(1);
            let mut bytes: Vec<u8> = Vec::with_capacity(len);
            for symbol in symbols.get(..k)? {
                bytes.extend_from_slice(&symbol.data);
            }
            bytes.truncate(len);
            Some(super::segment::segment_digest(index, &bytes))
        })
        .collect::<Option<Vec<[u8; 32]>>>()
        .filter(|d| super::segment::object_commitment(d) == record.commitment)
        .unwrap_or_default();
    (0..digests.len() as u64)
        .filter_map(|i| SegmentHint::of(&digests, i))
        .collect()
}

/// The symbols a segment of `profile` commits under the default parameters.
#[cfg(any(test, feature = "testing"))]
pub fn test_space(profile: &Profile) -> u32 {
    // Zero for a profile past the protocol's ceiling, which no test uses.
    committed_symbols(profile, &super::params::BudParams::default()).unwrap_or(0)
}

/// The symbols an uploader commits per segment on a chain with `params`:
/// the repair space of the largest segment of `profile`.
///
/// # Errors
///
/// [`PipelineError::TooManySymbols`] when the space is above the protocol
/// ceiling.
///
/// Convenience: `benches/bud_measure.rs` cuts shares with it.
pub fn committed_symbols(
    profile: &Profile,
    params: &super::params::BudParams,
) -> Result<u32, PipelineError> {
    let space = super::placement::repair_space(
        profile.k_max,
        params.repair.space_multiplier,
        params.placement.max_full_holders,
    );
    under_ceiling(space)
}

/// One ceiling for `symbols_per_segment` across registration, the
/// constructors, and every read path. The read side materializes
/// `symbols_per_segment` symbols before any root check, so an unbounded
/// record is an allocation bomb, not a storage choice.
pub const MAX_SYMBOLS_PER_SEGMENT: u32 = 16_384;

/// Why an upload or a view failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipelineError {
    /// A limit refused the content.
    Limit(LimitError),
    /// Coding failed.
    Fountain(FountainError),
    /// The object did not parse or match.
    Object(Bof1Error),
    /// The placement asks for fewer symbols than a segment needs.
    TooFewSymbols { want: u32, k: u32 },
    /// The placement asks for more symbols than the protocol ceiling.
    TooManySymbols { want: u32, max: u32 },
    /// Some segment did not decode from the symbols given.
    SegmentMissing(u64),
    /// The symbols given do not verify against the record's roots.
    Unverified,
    /// The decoded object does not match the commitment.
    CommitmentMismatch,
    /// The decoded content does not match the content id.
    ContentMismatch,
    /// Two-path optical extraction or verification failed.
    TwoPath(super::two_path::TwoPathError),
    /// Sealed object encryption/decryption or Padme framing failed.
    Seal(super::seal::SealBudError),
    /// The object does not fit this platform.
    TooLarge,
    /// The object is a QR video: the machine of `bud-qrv` plays it.
    NeedsMachine,
    /// A QR video does not fit its content or its record.
    Film(super::film::FilmError),
    /// A volume refused a member or a view.
    Volume(super::volume::VolumeError),
}

impl From<super::volume::VolumeError> for PipelineError {
    fn from(e: super::volume::VolumeError) -> Self {
        Self::Volume(e)
    }
}

impl From<super::seal::SealBudError> for PipelineError {
    fn from(e: super::seal::SealBudError) -> Self {
        Self::Seal(e)
    }
}

impl From<super::two_path::TwoPathError> for PipelineError {
    fn from(e: super::two_path::TwoPathError) -> Self {
        Self::TwoPath(e)
    }
}

impl From<super::film::FilmError> for PipelineError {
    fn from(e: super::film::FilmError) -> Self {
        Self::Film(e)
    }
}

impl From<FountainError> for PipelineError {
    fn from(e: FountainError) -> Self {
        Self::Fountain(e)
    }
}

impl From<Bof1Error> for PipelineError {
    fn from(e: Bof1Error) -> Self {
        Self::Object(e)
    }
}

/// Prepare public content for upload. `symbols_per_segment` is the
/// placement row's total; it must cover `k + 2` of the largest segment.
///
/// # Errors
///
/// [`PipelineError`] for a refused length, a too-small placement or a coding
/// error.
pub fn prepare_public_upload(
    content: &[u8],
    profile: &Profile,
    limits: &BudLimits,
    symbols_per_segment: impl Into<SpacePlan>,
) -> Result<PreparedUpload, PipelineError> {
    limits
        .admit_object(content.len() as u64)
        .map_err(PipelineError::Limit)?;
    // The codec register picks the shortest verified representation; the
    // object carries the codec and its payload, and nothing after the
    // object changes with the codec.
    prepare_public_upload_selected(
        content,
        bud_codec::select(content),
        profile,
        symbols_per_segment,
    )
}

/// Prepare public content with the codec already selected: selection
/// runs once per upload, however many paths check the object.
fn prepare_public_upload_selected(
    content: &[u8],
    selected: bud_codec::Selected,
    profile: &Profile,
    symbols_per_segment: impl Into<SpacePlan>,
) -> Result<PreparedUpload, PipelineError> {
    let object = Object::public_coded(selected.codec, selected.payload, content)?;
    // Public content carries its sketch, so a later near copy finds it as
    // a base, and the name a QR video that leans on it calls it by.
    let plan: SpacePlan = symbols_per_segment.into();
    let reference = super::reference::ReferenceFields {
        sketch: super::reference::sketch(content),
        name: plan.named.then(|| super::film::film_name(content)),
        ..super::reference::ReferenceFields::default()
    };
    code_public_object(
        &object,
        ContentId::public(content),
        profile,
        plan,
        reference,
    )
}

/// Prepare public content as one slice of a live stream: the object carries
/// the live flag and names the slice before it, `prev`.
///
/// # Errors
///
/// As [`prepare_public_upload`].
pub fn prepare_live_upload(
    content: &[u8],
    prev: [u8; 32],
    limits: &BudLimits,
    plan: SpacePlan,
) -> Result<PreparedUpload, PipelineError> {
    limits
        .admit_object(content.len() as u64)
        .map_err(PipelineError::Limit)?;
    let selected = bud_codec::select(content);
    let mut object = Object::public_coded(selected.codec, selected.payload, content)?;
    let flags = object.header.flags.bits() | Flags::LIVE;
    object.header.flags = Flags::from_byte(flags)?;
    object.header.prev_object = Some(prev);
    let reference = super::reference::ReferenceFields {
        name: plan.named.then(|| super::film::film_name(content)),
        ..super::reference::ReferenceFields::default()
    };
    code_public_object(
        &object,
        ContentId::public(content),
        &Profile::P0,
        plan,
        reference,
    )
}

/// Prepare public content as a derivative of a base: the object carries
/// only `content` coded against `base_content` and the record names the
/// base by `base_key`. The shorter of the version delta (codec 11) and, when
/// the base is a shared dictionary, the dictionary coding (codec 12) is
/// kept. `None` when neither pays: the content is too long for a base codec,
/// or the coding is not under half of the content stored alone
/// ([`super::reference::delta_pays`]).
///
/// # Errors
///
/// [`PipelineError`] for a refused length, a too-small placement or a coding
/// error.
pub fn prepare_derived_upload(
    content: &[u8],
    (base_content, base_key): (&[u8], [u8; 32]),
    profile: &Profile,
    limits: &BudLimits,
    symbols_per_segment: impl Into<SpacePlan>,
) -> Result<Option<PreparedUpload>, PipelineError> {
    let len = u64::try_from(content.len()).map_err(|_| PipelineError::TooLarge)?;
    limits.admit_object(len).map_err(PipelineError::Limit)?;
    if len > bud_codec::MAX_BLOCK_BYTES || base_content.is_empty() {
        return Ok(None);
    }
    let mut codecs = vec![bud_codec::codecs::VERSION_DELTA];
    if bud_codec::codecs::is_shared_dictionary(base_content) {
        codecs.push(bud_codec::codecs::SHARED_DICTIONARY);
    }
    let Some((codec, payload)) = codecs
        .into_iter()
        .filter_map(|codec| {
            bud_codec::encode_with_base(codec, content, base_content)
                .ok()
                .map(|payload| (codec, payload))
        })
        .min_by_key(|(_, payload)| payload.len())
    else {
        return Ok(None);
    };
    let standalone = bud_codec::select(content).payload.len();
    let (delta_len, alone_len) = (
        u64::try_from(payload.len()).map_err(|_| PipelineError::TooLarge)?,
        u64::try_from(standalone).map_err(|_| PipelineError::TooLarge)?,
    );
    if !super::reference::delta_pays(delta_len, alone_len) {
        return Ok(None);
    }
    let object = Object::public_derived(codec, payload, content, base_content)?;
    let reference = super::reference::ReferenceFields {
        base: Some(base_key),
        ..super::reference::ReferenceFields::default()
    };
    code_public_object(
        &object,
        ContentId::public(content),
        profile,
        symbols_per_segment.into(),
        reference,
    )
    .map(Some)
}

/// Code a volume's content for upload: a raw public object that stands
/// alone. Its blocks are coded already.
///
/// # Errors
///
/// As `prepare_public_upload` for the coding.
pub fn prepare_volume(content: &[u8], plan: SpacePlan) -> Result<PreparedUpload, PipelineError> {
    code_public_object(
        &Object::raw(content),
        ContentId::public(content),
        &Profile::P0,
        plan,
        super::reference::ReferenceFields::default(),
    )
}

/// Code a public object's bytes into segments and symbols, and build its
/// record.
fn code_public_object(
    object: &Object,
    content_id: ContentId,
    profile: &Profile,
    plan: SpacePlan,
    reference: super::reference::ReferenceFields,
) -> Result<PreparedUpload, PipelineError> {
    let codec = object.header.codec;
    let bytes = object.encode()?;
    let seg = Segmentation::new(bytes.len() as u64, profile)
        .ok_or(PipelineError::Fountain(FountainError::InvalidProfile))?;
    let commitment = commit_object(&bytes, profile).ok_or(PipelineError::TooLarge)?;
    let mut segments = Vec::new();
    let mut segment_roots = Vec::new();
    let mut tail_symbols = 0;
    for index in 0..seg.count() {
        let start = usize::try_from(seg.offset(index).ok_or(PipelineError::TooLarge)?)
            .map_err(|_| PipelineError::TooLarge)?;
        let len = usize::try_from(seg.len(index).ok_or(PipelineError::TooLarge)?)
            .map_err(|_| PipelineError::TooLarge)?;
        let end = start.checked_add(len).ok_or(PipelineError::TooLarge)?;
        let slice = bytes.get(start..end).ok_or(PipelineError::TooLarge)?;
        let enc = SegmentEncoder::new(index, slice, profile)?;
        tail_symbols = plan.tail(enc.k())?;
        let (symbols, root) = code_committed(&enc, &plan)?;
        segment_roots.push(root);
        segments.push(symbols);
    }
    Ok(PreparedUpload {
        record: ObjectRecord {
            content_id,
            object_len: bytes.len() as u64,
            commitment,
            profile: *profile,
            codec,
            symbols_per_segment: plan.full,
            segments_root: segments_root(&segment_roots),
            reference,
            class: plan.class,
            placement_rule: plan.rule,
            tail_symbols,
        },
        segments,
        segment_roots,
    })
}

/// Code a public reference map (codec 28) for upload: `payload` is the map,
/// `content_id` the content it rebuilds, `bases` the object keys its record
/// binds, strictly ascending.
///
/// # Errors
///
/// [`PipelineError::ContentMismatch`] for a payload that is no map, a
/// sealed id or a base list the record cannot bind, and as
/// `prepare_public_upload` for the coding.
pub fn prepare_public_map(
    payload: Vec<u8>,
    content_id: ContentId,
    bases: &[[u8; 32]],
    profile: &Profile,
    symbols_per_segment: impl Into<SpacePlan>,
) -> Result<PreparedUpload, PipelineError> {
    let map = super::reference::MapRef::of(bases).ok_or(PipelineError::ContentMismatch)?;
    let object =
        Object::public_map(payload, content_id).map_err(|_| PipelineError::ContentMismatch)?;
    code_public_object(
        &object,
        content_id,
        profile,
        symbols_per_segment.into(),
        super::reference::ReferenceFields {
            map: Some(map),
            ..Default::default()
        },
    )
}

/// Seal a reference map under `key` and `salt` and code it for upload: the
/// sealed object's plaintext is the map (codec 0), its record binds `bases`.
///
/// # Errors
///
/// As [`prepare_sealed_upload`], and [`PipelineError::ContentMismatch`] for a
/// base list the record cannot bind.
pub fn prepare_sealed_map(
    payload: &[u8],
    key: &super::content_id::ContentKey,
    salt: [u8; super::seal::SEAL_SALT_LEN],
    bases: &[[u8; 32]],
    limits: &BudLimits,
    symbols_per_segment: impl Into<SpacePlan>,
) -> Result<PreparedUpload, PipelineError> {
    let map = super::reference::MapRef::of(bases).ok_or(PipelineError::ContentMismatch)?;
    let mut prepared = prepare_sealed_upload(
        payload,
        key,
        salt,
        &Profile::P0,
        limits,
        symbols_per_segment,
    )?;
    prepared.record.reference.map = Some(map);
    Ok(prepared)
}

/// Check symbols collected for `record` before any decoder sees them: every
/// segment is recovered from its candidates, its committed symbol space is
/// coded again, and the segments pass only when their symbol roots fold to
/// the record's segments root. Returns the candidates equal to what the
/// recovered bytes code at their ESI, one per ESI; a forged candidate is
/// never among them.
///
/// # Errors
///
/// [`PipelineError::TooManySymbols`] for an overstated record,
/// [`PipelineError::SegmentMissing`] for a segment whose candidates do not
/// recover it, and [`PipelineError::Unverified`] when the recovered segments
/// do not fold to the record's segments root.
pub fn verify_object_symbols<I>(
    record: &ObjectRecord,
    symbols: I,
) -> Result<Vec<VerifiedSymbol>, PipelineError>
where
    I: IntoIterator<Item = Symbol>,
{
    if record.spaces().widest() > MAX_SYMBOLS_PER_SEGMENT {
        return Err(PipelineError::TooManySymbols {
            want: record.spaces().widest(),
            max: MAX_SYMBOLS_PER_SEGMENT,
        });
    }
    let seg = Segmentation::new(record.object_len, &record.profile)
        .ok_or(PipelineError::Fountain(FountainError::InvalidProfile))?;
    let seg_count = seg.count();
    let per_segment = usize::try_from(
        record
            .spaces()
            .widest()
            .saturating_add(super::fountain::MAX_EXTRA_SYMBOLS),
    )
    .map_err(|_| PipelineError::TooLarge)?;
    let mut by_segment: std::collections::BTreeMap<u64, Vec<Symbol>> =
        std::collections::BTreeMap::new();
    for s in symbols {
        if s.segment >= seg_count {
            continue;
        }
        let list = by_segment.entry(s.segment).or_default();
        if list.len() < per_segment {
            list.push(s);
        }
    }
    let segments = verify::verify_object_segments(
        &record.segments_root,
        record.object_len,
        &record.profile,
        record.spaces(),
        &by_segment,
    )
    .map_err(|e| match e {
        verify::ObjectCheckError::Layout => PipelineError::Fountain(FountainError::InvalidProfile),
        verify::ObjectCheckError::Unrecovered(index) => PipelineError::SegmentMissing(index),
        verify::ObjectCheckError::RootMismatch => PipelineError::Unverified,
    })?;
    let mut out = Vec::new();
    for segment in &segments {
        if let Some(list) = by_segment.get(&segment.segment()) {
            out.extend(segment.confirm(list));
        }
    }
    Ok(out)
}

/// Rebuild the object bytes of `record` from verified symbols and check them
/// against its commitment. Symbols may arrive in any order, from any holders,
/// with duplicates; a symbol of a segment the record does not have is
/// skipped, and a decoder that refuses a symbol stops the view.
///
/// # Errors
///
/// [`PipelineError`] when the record is overstated, a decoder refuses a
/// symbol, a segment does not decode, or the bytes are not the committed
/// object.
pub fn decode_object<I>(record: &ObjectRecord, symbols: I) -> Result<Vec<u8>, PipelineError>
where
    I: IntoIterator<Item = VerifiedSymbol>,
{
    // The record is submitter-chosen data and both budgets below scale with
    // `symbols_per_segment`. Refuse an overstated record at the entry, before
    // any allocation, so a caller can never read the outcome as a missing
    // segment.
    if record.spaces().widest() > MAX_SYMBOLS_PER_SEGMENT {
        return Err(PipelineError::TooManySymbols {
            want: record.spaces().widest(),
            max: MAX_SYMBOLS_PER_SEGMENT,
        });
    }
    let seg = Segmentation::new(record.object_len, &record.profile)
        .ok_or(PipelineError::Fountain(FountainError::InvalidProfile))?;
    let seg_count = seg.count();
    let _ = usize::try_from(seg_count).map_err(|_| PipelineError::TooLarge)?;
    let mut decoders: std::collections::BTreeMap<u64, SegmentDecoder> =
        std::collections::BTreeMap::new();
    let mut seen_esis: std::collections::BTreeSet<(u64, u32)> = std::collections::BTreeSet::new();
    let step_budget = u64::from(
        record
            .spaces()
            .widest()
            .saturating_add(super::fountain::MAX_EXTRA_SYMBOLS),
    )
    .saturating_mul(seg_count);
    let byte_budget = step_budget
        .saturating_mul(u64::from(record.profile.symbol_size))
        .max(record.object_len.saturating_mul(4).saturating_add(1 << 20));
    let mut meter = Meter::new(byte_budget, step_budget);
    for s in symbols {
        let (segment, esi) = (s.segment(), s.esi());
        // Two verified symbols at one ESI carry the same bytes: the check
        // above the decoder already ran, so dropping the second loses nothing.
        if segment >= seg_count || !seen_esis.insert((segment, esi)) {
            continue;
        }
        if let std::collections::btree_map::Entry::Vacant(e) = decoders.entry(segment) {
            let len = seg.len(segment).ok_or(PipelineError::TooLarge)?;
            e.insert(SegmentDecoder::new(segment, len, &record.profile)?);
        }
        let Some(dec) = decoders.get_mut(&segment) else {
            continue;
        };
        if dec.is_done() {
            continue;
        }
        dec.push(s, &mut meter)?;
    }
    let cap = usize::try_from(record.object_len).map_err(|_| PipelineError::TooLarge)?;
    let mut object = Vec::with_capacity(cap.min(1 << 20));
    for index in 0..seg_count {
        let dec = decoders
            .remove(&index)
            .ok_or(PipelineError::SegmentMissing(index))?;
        let bytes = dec
            .into_bytes()
            .ok_or(PipelineError::SegmentMissing(index))?;
        object.extend_from_slice(&bytes);
    }
    if commit_object(&object, &record.profile) != Some(record.commitment) {
        return Err(PipelineError::CommitmentMismatch);
    }
    Ok(object)
}

/// Rebuild and check public content from verified symbols
/// ([`verify_object_symbols`] checks collected ones).
///
/// # Errors
///
/// [`PipelineError`] when a segment does not decode, or the object or the
/// content does not match the record.
pub fn view_public<I>(record: &ObjectRecord, symbols: I) -> Result<Vec<u8>, PipelineError>
where
    I: IntoIterator<Item = VerifiedSymbol>,
{
    if record.content_id.kind != super::content_id::ContentIdKind::Public {
        return Err(PipelineError::ContentMismatch);
    }
    let object = decode_object(record, symbols)?;
    let mut parse_meter = Meter::for_object(record.object_len);
    let parsed = Object::decode(&object, &mut parse_meter)?;
    if parsed.header.codec != record.codec
        || parsed.header.content_digest != record.content_id.digest
        || parsed.header.content_len != record.content_id.len
    {
        return Err(PipelineError::ContentMismatch);
    }
    let content = parsed
        .public_content()
        .map_err(|_| PipelineError::ContentMismatch)?;
    if !record.content_id.matches_public(&content) {
        return Err(PipelineError::ContentMismatch);
    }
    Ok(content)
}

/// Rebuild a public derivative from verified symbols and its base's
/// content: the object decodes, names the base, and its delta rebuilds the
/// content the record names.
///
/// # Errors
///
/// [`PipelineError`] when a segment does not decode, or the object, the
/// base or the content does not match the record.
pub fn view_derived<I>(
    record: &ObjectRecord,
    symbols: I,
    base_content: &[u8],
) -> Result<Vec<u8>, PipelineError>
where
    I: IntoIterator<Item = VerifiedSymbol>,
{
    let mut at = base_content;
    view_derived_at(
        record,
        symbols,
        &mut at,
        ContentId::public(base_content).digest,
    )
}

/// [`view_derived`] against a base read by position, whose content digest
/// the caller verified to be `base_digest` (a viewed base checks its record's
/// content id): a base of any length, with only the copied ranges read.
///
/// # Errors
///
/// As [`view_derived`].
pub fn view_derived_at<I>(
    record: &ObjectRecord,
    symbols: I,
    base: &mut dyn bud_codec::BaseAt,
    base_digest: [u8; 32],
) -> Result<Vec<u8>, PipelineError>
where
    I: IntoIterator<Item = VerifiedSymbol>,
{
    let object = decode_object(record, symbols)?;
    derived_content_at(record, &object, base, base_digest)
}

/// The content of a derivative whose object bytes are `object`.
///
/// It is rebuilt against a base read by position whose content digest the
/// caller verified to be `base_digest`. The bytes are held to the record's
/// commitment first: they may come off a screen or a file.
///
/// # Errors
///
/// [`PipelineError::CommitmentMismatch`] for bytes that are another object,
/// and as [`view_derived`].
pub fn view_derived_object_at(
    record: &ObjectRecord,
    object: &[u8],
    base: &mut dyn bud_codec::BaseAt,
    base_digest: [u8; 32],
) -> Result<Vec<u8>, PipelineError> {
    if commit_object(object, &record.profile) != Some(record.commitment) {
        return Err(PipelineError::CommitmentMismatch);
    }
    derived_content_at(record, object, base, base_digest)
}

fn derived_content_at(
    record: &ObjectRecord,
    object: &[u8],
    base: &mut dyn bud_codec::BaseAt,
    base_digest: [u8; 32],
) -> Result<Vec<u8>, PipelineError> {
    let mut parse_meter = Meter::for_object(record.object_len);
    let parsed = Object::decode(object, &mut parse_meter)?;
    if parsed.header.codec != record.codec
        || parsed.header.content_digest != record.content_id.digest
        || parsed.header.content_len != record.content_id.len
    {
        return Err(PipelineError::ContentMismatch);
    }
    let content = parsed
        .public_content_with_base_at(base, base_digest)
        .map_err(|_| PipelineError::ContentMismatch)?;
    if !record.content_id.matches_public(&content) {
        return Err(PipelineError::ContentMismatch);
    }
    Ok(content)
}

/// Prepare public content through the full optical two-path and
/// round-trip gates (Y10, Y11, Y12), ensuring the registered `ObjectRecord`
/// comes from the QR-extracted object bytes.
///
/// # Errors
///
/// Returns [`PipelineError`] if limits, coding, or two-path verification fails.
#[cfg(any(test, feature = "testing"))]
pub fn prepare_public_upload_two_path(
    content: &[u8],
    profile: &Profile,
    limits: &BudLimits,
    symbols_per_segment: impl Into<SpacePlan>,
) -> Result<(PreparedUpload, [u8; 32]), PipelineError> {
    limits
        .admit_object(content.len() as u64)
        .map_err(PipelineError::Limit)?;
    let selected = bud_codec::select(content);
    let candidate = Object::public_coded(selected.codec, selected.payload.clone(), content)?;
    let verified = super::two_path::verify_upload_two_path_and_round_trip(&candidate, profile, 2)?;
    let up = prepare_public_upload_selected(content, selected, profile, symbols_per_segment)?;
    if commit_object(&verified.object.encode()?, profile) != Some(up.record.commitment) {
        return Err(PipelineError::CommitmentMismatch);
    }
    Ok((up, verified.video_commitment))
}

/// G5 optical view path verified against the full on-chain
/// [`ObjectRecord`] (`object_len`, `commitment`, `codec`, and `content_id`).
///
/// # Errors
///
/// Returns [`PipelineError`] if pixel QR decoding, record commitment/codec
/// binding, or `content_id` verification fails.
#[cfg(any(test, feature = "testing"))]
pub fn view_public_optical(
    record: &ObjectRecord,
    seconds: &[super::qr::OpticalSecond],
) -> Result<Vec<u8>, PipelineError> {
    if record.content_id.kind != super::content_id::ContentIdKind::Public {
        return Err(PipelineError::ContentMismatch);
    }
    let mut meter = Meter::for_object(record.object_len.saturating_mul(8).saturating_add(1 << 20));
    let obj = super::two_path::extract_object_from_optical_seconds(
        seconds,
        &record.commitment,
        &record.profile,
        &mut meter,
    )?;
    let obj_bytes = obj.encode()?;
    if u64::try_from(obj_bytes.len()) != Ok(record.object_len)
        || commit_object(&obj_bytes, &record.profile) != Some(record.commitment)
    {
        return Err(PipelineError::CommitmentMismatch);
    }
    if obj.header.codec != record.codec
        || obj.header.content_digest != record.content_id.digest
        || obj.header.content_len != record.content_id.len
    {
        return Err(PipelineError::ContentMismatch);
    }
    let content = obj
        .public_content()
        .map_err(|_| PipelineError::ContentMismatch)?;
    if !record.content_id.matches_public(&content) {
        return Err(PipelineError::ContentMismatch);
    }
    Ok(content)
}

/// Generate a fresh 32-byte sealing salt from the OS CSPRNG.
#[must_use]
pub fn fresh_sealed_salt() -> [u8; super::seal::SEAL_SALT_LEN] {
    let mut salt = [0u8; super::seal::SEAL_SALT_LEN];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut salt);
    salt
}

/// Prepare sealed content (`Flags::SEALED`, Padme-padded
/// chunked `XChaCha20Poly1305`, `content_len = 0`, `codec = CODEC_RAW`) using
/// a fresh 32-byte salt drawn from the OS CSPRNG.
///
/// # Errors
///
/// [`PipelineError`] for a refused length, sealing failure, or coding error.
#[cfg(any(test, feature = "testing"))]
pub fn prepare_sealed_upload_csprng(
    content: &[u8],
    content_key: &super::content_id::ContentKey,
    profile: &Profile,
    limits: &BudLimits,
    symbols_per_segment: impl Into<SpacePlan>,
) -> Result<PreparedUpload, PipelineError> {
    prepare_sealed_upload(
        content,
        content_key,
        fresh_sealed_salt(),
        profile,
        limits,
        symbols_per_segment,
    )
}

/// Prepare sealed content (`Flags::SEALED`, Padme-padded chunked
/// `XChaCha20Poly1305`, `content_len = 0`, `codec = CODEC_RAW`) for upload.
///
/// The 32-byte `salt` must be fresh random bytes: every key, nonce prefix and
/// sealed content id of the object derives from `(content_key, salt)`, and
/// 256 random bits make a repeat negligible without any ledger of past salts.
/// An all-zero salt is refused as not random. Prefer
/// `prepare_sealed_upload_csprng` or [`fresh_sealed_salt`].
///
/// # Errors
///
/// [`PipelineError`] for a refused length, a zero salt, sealing failure, or
/// coding error.
pub fn prepare_sealed_upload(
    content: &[u8],
    content_key: &super::content_id::ContentKey,
    salt: [u8; super::seal::SEAL_SALT_LEN],
    profile: &Profile,
    limits: &BudLimits,
    symbols_per_segment: impl Into<SpacePlan>,
) -> Result<PreparedUpload, PipelineError> {
    limits
        .admit_object(content.len() as u64)
        .map_err(PipelineError::Limit)?;
    if salt == [0u8; super::seal::SEAL_SALT_LEN] {
        return Err(PipelineError::Seal(
            super::seal::SealBudError::EncryptFailed,
        ));
    }
    let object = super::seal::seal_object(content, content_key, salt)?;
    prepare_sealed_object(&object, profile, symbols_per_segment)
}

/// Code an already sealed BOF-1 object for upload: its record, symbols and
/// segment roots. [`prepare_sealed_upload`] seals and calls this; a wallet
/// catalog sets its `prev_object` link between the two.
///
/// # Errors
///
/// [`PipelineError`] for an object that is not sealed or a coding error.
pub fn prepare_sealed_object(
    object: &Object,
    profile: &Profile,
    symbols_per_segment: impl Into<SpacePlan>,
) -> Result<PreparedUpload, PipelineError> {
    if !object.header.is_sealed() {
        return Err(PipelineError::ContentMismatch);
    }
    let content_id = ContentId {
        kind: super::content_id::ContentIdKind::Sealed,
        digest: object.header.content_digest,
        len: 0,
    };
    let plan: SpacePlan = symbols_per_segment.into();
    let codec = object.header.codec;
    let bytes = object.encode()?;
    let seg = Segmentation::new(bytes.len() as u64, profile)
        .ok_or(PipelineError::Fountain(FountainError::InvalidProfile))?;
    let commitment = commit_object(&bytes, profile).ok_or(PipelineError::TooLarge)?;
    let mut segments = Vec::new();
    let mut segment_roots = Vec::new();
    let mut tail_symbols = 0;
    for index in 0..seg.count() {
        let start = usize::try_from(seg.offset(index).ok_or(PipelineError::TooLarge)?)
            .map_err(|_| PipelineError::TooLarge)?;
        let len = usize::try_from(seg.len(index).ok_or(PipelineError::TooLarge)?)
            .map_err(|_| PipelineError::TooLarge)?;
        let end = start.checked_add(len).ok_or(PipelineError::TooLarge)?;
        let slice = bytes.get(start..end).ok_or(PipelineError::TooLarge)?;
        let enc = SegmentEncoder::new(index, slice, profile)?;
        tail_symbols = plan.tail(enc.k())?;
        let (symbols, root) = code_committed(&enc, &plan)?;
        segment_roots.push(root);
        segments.push(symbols);
    }
    Ok(PreparedUpload {
        record: ObjectRecord {
            content_id,
            object_len: bytes.len() as u64,
            commitment,
            profile: *profile,
            codec,
            symbols_per_segment: plan.full,
            segments_root: segments_root(&segment_roots),
            reference: Default::default(),
            class: plan.class,
            placement_rule: plan.rule,
            tail_symbols,
        },
        segments,
        segment_roots,
    })
}

/// Rebuild and decrypt sealed content from symbols using an authorized
/// `ContentKey` (obtained by the owner or via an active HPKE X-Wing view grant).
///
/// # Errors
///
/// [`PipelineError`] when segments fail to decode, the commitment mismatches,
/// or AEAD / keyed `ContentId` verification fails.
pub fn view_sealed<I>(
    record: &ObjectRecord,
    content_key: &super::content_id::ContentKey,
    symbols: I,
) -> Result<Vec<u8>, PipelineError>
where
    I: IntoIterator<Item = VerifiedSymbol>,
{
    let object = decode_object(record, symbols)?;
    let mut parse_meter = Meter::for_object(record.object_len);
    let parsed = Object::decode(&object, &mut parse_meter)?;
    if parsed.header.codec != record.codec
        || record.content_id.kind != super::content_id::ContentIdKind::Sealed
        || parsed.header.content_digest != record.content_id.digest
    {
        return Err(PipelineError::ContentMismatch);
    }
    let plaintext = super::seal::open_sealed_object(
        &parsed,
        content_key,
        &mut Meter::for_object(record.object_len.saturating_mul(8).saturating_add(1 << 20)),
    )?;
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Check collected symbols against the record before a viewer sees them.
    fn checked<I: IntoIterator<Item = Symbol>>(
        record: &ObjectRecord,
        symbols: I,
    ) -> Vec<VerifiedSymbol> {
        verify_object_symbols(record, symbols).unwrap()
    }

    const SMALL: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 128,
        fps: 10,
        k_max: 16,
    };

    /// Bytes no codec shortens (a linear congruential stream), so the object
    /// keeps the length these tests count segments and symbols by.
    fn content(n: usize) -> Vec<u8> {
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        (0..n)
            .map(|_| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                state.to_be_bytes()[0]
            })
            .collect()
    }

    fn testnet(class: Durability) -> SpacePlan {
        let params = super::super::params::BudParams::NEW_CHAIN;
        SpacePlan::of(&Profile::P0, &params, 0, class).unwrap()
    }

    #[test]
    fn a_one_symbol_object_commits_forty_five_symbols() {
        let up = prepare_public_upload(
            b"one symbol",
            &Profile::P0,
            &BudLimits::default(),
            testnet(Durability::Kale),
        )
        .unwrap();
        assert_eq!(up.record.space_of(0), 45);
        assert_eq!(up.segments[0].len(), 45);
    }

    #[test]
    fn the_tail_space_is_derived_from_its_own_k() {
        let params = super::super::params::BudParams::NEW_CHAIN;
        for class in Durability::ALL {
            let plan = SpacePlan::of(&SMALL, &params, 0, class).unwrap();
            // Two full segments and a tail of five symbols.
            let len = 128 * 16 * 2 + 128 * 5 - bof1_overhead();
            let up =
                prepare_public_upload(&content(len), &SMALL, &BudLimits::default(), plan).unwrap();
            let k = |s: usize| up.record.object_len.div_ceil(128) as usize - 16 * s;
            assert_eq!(up.segments.len(), 3);
            assert_eq!(
                up.segments[2].len(),
                plan.space(k(2) as u32).unwrap() as usize
            );
            assert_eq!(up.segments[2].len(), up.record.space_of(2) as usize);
            assert!(up.record.space_of(2) < up.record.space_of(0));
            assert_eq!(up.record.symbols_per_segment, up.record.space_of(0));
        }
    }

    /// Bytes the object format adds to content nothing shortens.
    fn bof1_overhead() -> usize {
        let len = 128 * 16 * 2 + 128 * 5;
        let up = prepare_public_upload(&content(len), &SMALL, &BudLimits::default(), 40).unwrap();
        up.record.object_len as usize - len
    }

    #[test]
    fn every_reader_asks_the_record_for_a_segments_space() {
        // The record answers for every segment and the roots a reader is
        // handed answer the same.
        let up = prepare_public_upload(
            &content(128 * 16 + 300),
            &SMALL,
            &BudLimits::default(),
            SpacePlan::of(
                &SMALL,
                &super::super::params::BudParams::NEW_CHAIN,
                0,
                Durability::Kale,
            )
            .unwrap(),
        )
        .unwrap();
        let roots = super::super::roots::ObjectRoots::of_record(&up.record);
        for (i, symbols) in (0u64..).zip(&up.segments) {
            assert_eq!(up.record.space_of(i) as usize, symbols.len());
            assert_eq!(roots.space_of(i), up.record.space_of(i));
        }
        // No module that reads a stored segment takes the full segment's
        // number for it.
        for (name, text) in [
            ("stream", include_str!("stream.rs")),
            ("client", include_str!("client.rs")),
            ("repair", include_str!("repair.rs")),
            ("custody", include_str!("custody.rs")),
            ("verify", include_str!("fountain/verify.rs")),
        ] {
            let code = text.split("#[cfg(test)]\nmod ").next().unwrap();
            assert!(
                !code.contains("record.symbols_per_segment"),
                "{name} reads the full segment's space"
            );
        }
    }

    #[test]
    fn leaves_hashed_in_parallel_fold_to_the_same_root() {
        let up = prepare_public_upload(&content(5_000), &SMALL, &BudLimits::default(), 60).unwrap();
        for (symbols, root) in up.segments.iter().zip(&up.segment_roots) {
            let serial: Vec<(u32, [u8; 32])> = symbols
                .iter()
                .map(|s| (s.esi, super::super::custody::symbol_leaf(&s.data)))
                .collect();
            assert_eq!(symbol_leaves(symbols), serial);
            assert_eq!(symbol_root(&serial), *root);
        }
    }

    #[test]
    fn upload_then_view_with_loss_across_segments() {
        let data = content(128 * 16 * 2 + 999);
        let up = prepare_public_upload(&data, &SMALL, &BudLimits::default(), 24).unwrap();
        assert_eq!(up.segments.len(), 3);
        assert_eq!(up.segment_roots.len(), 3);
        // Lose a third of every segment's symbols.
        let kept = up
            .segments
            .iter()
            .flat_map(|s| s.iter().filter(|x| x.esi % 3 != 0).cloned())
            .collect::<Vec<_>>();
        assert_eq!(
            view_public(&up.record, checked(&up.record, kept)).unwrap(),
            data
        );
    }

    #[test]
    fn view_refuses_tampered_and_missing_symbols() {
        let data = content(3000);
        let up = prepare_public_upload(&data, &SMALL, &BudLimits::default(), 20).unwrap();
        // Too few symbols for segment 1.
        let few = up
            .segments
            .iter()
            .flat_map(|s| {
                s.iter()
                    .take(if s[0].segment == 1 { 3 } else { 20 })
                    .cloned()
            })
            .collect::<Vec<_>>();
        assert_eq!(
            verify_object_symbols(&up.record, few),
            Err(PipelineError::SegmentMissing(1))
        );

        // A flipped bit in a source symbol decodes to bytes whose symbol
        // space does not fold to the record: nothing reaches a decoder.
        let mut bad = up.segments.concat();
        bad[0].data[0] ^= 1;
        assert_eq!(
            verify_object_symbols(&up.record, bad.clone()),
            Err(PipelineError::Unverified)
        );
        // Without the forged symbol in front, the true ones verify and the
        // forged one is never among them.
        let forged = bad.remove(0);
        bad.push(forged.clone());
        let verified = checked(&up.record, bad);
        assert!(verified.iter().all(|v| *v.symbol() != forged));
        assert_eq!(view_public(&up.record, verified).unwrap(), data);

        // A record with another content id refuses correct bytes.
        let mut wrong = up.record.clone();
        wrong.content_id = ContentId::public(b"other");
        wrong.commitment = up.record.commitment;
        assert_eq!(
            view_public(&wrong, checked(&wrong, up.segments.concat())),
            Err(PipelineError::ContentMismatch)
        );
    }

    #[test]
    fn upload_refuses_limits_and_thin_placements() {
        let limits = BudLimits {
            max_object_bytes: 10,
            ..Default::default()
        };
        assert!(matches!(
            prepare_public_upload(&content(11), &SMALL, &limits, 20),
            Err(PipelineError::Limit(_))
        ));
        assert!(matches!(
            prepare_public_upload(&content(3000), &SMALL, &BudLimits::default(), 17),
            Err(PipelineError::TooFewSymbols { .. })
        ));
        // One ceiling for every path: a placement row above the protocol
        // maximum is an allocation bomb on the read side and is refused at
        // the constructor already.
        assert!(matches!(
            prepare_public_upload(
                &content(3000),
                &SMALL,
                &BudLimits::default(),
                MAX_SYMBOLS_PER_SEGMENT + 1
            ),
            Err(PipelineError::TooManySymbols { .. })
        ));
    }

    #[test]
    fn empty_content_round_trips() {
        let up = prepare_public_upload(b"", &SMALL, &BudLimits::default(), 4).unwrap();
        assert_eq!(
            view_public(&up.record, checked(&up.record, up.segments.concat())).unwrap(),
            b""
        );
    }

    #[test]
    fn view_public_and_sealed_survive_duplicates_and_post_repair_esis_across_segments() {
        use super::super::content_id::ContentKey;
        use super::super::seal::SEAL_SALT_LEN;

        let data: Vec<u8> = (0u64..92)
            .flat_map(|i| crate::hash::hash_fields_bytes(&[b"SEG_DUP", &i.to_le_bytes()]))
            .collect();
        let pub_up = prepare_public_upload(&data, &SMALL, &BudLimits::default(), 20).unwrap();
        assert!(pub_up.segments.len() >= 2);
        // Flood segment 0 with 3x duplicates, keep `k - 2` initial symbols for segment 1,
        // and append higher repair ESIs beyond initial `symbols_per_segment` (post-RecordRepair).
        let mut syms = Vec::new();
        for _ in 0..3 {
            syms.extend(pub_up.segments[0].iter().cloned());
        }
        let seg_layout = Segmentation::new(pub_up.record.object_len, &SMALL).unwrap();
        let seg1_len = seg_layout.len(1).unwrap();
        let seg1_start = usize::try_from(seg_layout.offset(1).unwrap()).unwrap();
        let pub_obj =
            Object::public_coded(pub_up.record.codec, bud_codec::select(&data).payload, &data)
                .unwrap()
                .encode()
                .unwrap();
        let enc1 = SegmentEncoder::new(
            1,
            &pub_obj[seg1_start..seg1_start + usize::try_from(seg1_len).unwrap()],
            &SMALL,
        )
        .unwrap();
        assert!(enc1.k() >= 4);
        let repair1 = enc1.repair_symbols(20 - enc1.k(), 6).unwrap();
        syms.extend(
            pub_up.segments[1][..usize::try_from(enc1.k() - 2).unwrap()]
                .iter()
                .cloned(),
        );
        syms.extend(repair1);
        assert_eq!(
            view_public(&pub_up.record, checked(&pub_up.record, syms)).unwrap(),
            data
        );

        // Sealed multi-segment payload must likewise survive duplicates across segments.
        let key = ContentKey([0x92u8; 32]);
        let sealed_up = prepare_sealed_upload(
            &data,
            &key,
            [0x13u8; SEAL_SALT_LEN],
            &SMALL,
            &BudLimits::default(),
            20,
        )
        .unwrap();
        assert!(sealed_up.segments.len() >= 2);
        let mut sealed_syms = Vec::new();
        for _ in 0..3 {
            sealed_syms.extend(sealed_up.segments[0].iter().cloned());
        }
        sealed_syms.extend(sealed_up.segments[1].iter().cloned());
        assert_eq!(
            view_sealed(
                &sealed_up.record,
                &key,
                checked(&sealed_up.record, sealed_syms)
            )
            .unwrap(),
            data
        );
    }
    #[test]
    fn a_near_copy_is_stored_as_a_delta_under_one_percent_and_views_back() {
        let base: Vec<u8> = (0u64..8192)
            .flat_map(|i| crate::hash::hash_fields_bytes(&[b"NEAR_COPY", &i.to_le_bytes()]))
            .collect();
        let mut edited = base.clone();
        for b in edited.iter_mut().skip(100_000).take(16) {
            *b ^= 0x5A;
        }
        let profile = Profile::P0;
        let sps = committed_symbols(&profile, &super::super::params::BudParams::default()).unwrap();
        let base_up = prepare_public_upload(&base, &profile, &BudLimits::default(), sps).unwrap();
        let base_key = base_up.record.commitment;
        let derived = prepare_derived_upload(
            &edited,
            (&base, base_key),
            &profile,
            &BudLimits::default(),
            sps,
        )
        .unwrap()
        .expect("a near copy pays as a delta");
        assert_eq!(derived.record.codec, bud_codec::codecs::VERSION_DELTA);
        assert_eq!(derived.record.reference.base, Some(base_key));
        assert!(derived.record.reference.sketch.is_none());
        assert_eq!(derived.record.content_id, ContentId::public(&edited));
        let content_len = u64::try_from(edited.len()).unwrap();
        assert!(
            derived.record.object_len.saturating_mul(100) < content_len,
            "a delta of {} bytes for {} bytes of content",
            derived.record.object_len,
            content_len
        );
        let symbols = || checked(&derived.record, derived.segments.concat());
        assert_eq!(
            view_derived(&derived.record, symbols(), &base).unwrap(),
            edited
        );
        // Another base never yields the content.
        assert!(view_derived(&derived.record, symbols(), &edited).is_err());
        // The base carries a sketch its near copy shares; a stranger pays
        // no delta.
        let near = super::super::reference::sketch(&edited).unwrap();
        assert!(base_up.record.reference.sketch.unwrap().shared(&near) > 0);
        let stranger = content(base.len());
        assert!(prepare_derived_upload(
            &stranger,
            (&base, base_key),
            &profile,
            &BudLimits::default(),
            sps
        )
        .unwrap()
        .is_none());
    }

    /// A shared dictionary is a public object like any other; a small post
    /// of its kind codes against it (codec 12) as a derivative and views
    /// back through the base path. Plain content is no dictionary, so a
    /// near copy still takes the version delta.
    #[test]
    fn a_post_codes_against_a_published_shared_dictionary_and_views_back() {
        let topics = ["rain", "sun", "code", "music"];
        let samples: Vec<Vec<u8>> = (0..400u32)
            .map(|i| {
                format!(
                    "{{\"schema\":\"budlum.social.post.v1\",\"kind\":\"post\",\"id\":{i},\"author\":\"user{}\",\"visibility\":\"public\",\"lang\":\"en\",\"text\":\"note number {} about {}\"}}",
                    i % 17,
                    i * 7,
                    topics[(i % 4) as usize]
                )
                .into_bytes()
            })
            .collect();
        let refs: Vec<&[u8]> = samples.iter().map(Vec::as_slice).collect();
        let dictionary = bud_codec::codecs::train_shared_dictionary(&refs, 4096).unwrap();
        let profile = Profile::P0;
        let sps = committed_symbols(&profile, &super::super::params::BudParams::default()).unwrap();
        let dict_up =
            prepare_public_upload(&dictionary, &profile, &BudLimits::default(), sps).unwrap();
        let dict_key = dict_up.record.commitment;

        let post = br#"{"schema":"budlum.social.post.v1","kind":"post","id":9001,"author":"user8","visibility":"public","lang":"en","text":"note number 63007 about sun"}"#;
        let derived = prepare_derived_upload(
            post,
            (&dictionary, dict_key),
            &profile,
            &BudLimits::default(),
            sps,
        )
        .unwrap()
        .expect("a post of the dictionary's kind pays against it");
        assert_eq!(derived.record.codec, bud_codec::codecs::SHARED_DICTIONARY);
        assert_eq!(derived.record.reference.base, Some(dict_key));
        let symbols = || checked(&derived.record, derived.segments.concat());
        assert_eq!(
            view_derived(&derived.record, symbols(), &dictionary).unwrap(),
            post
        );
        // Another dictionary never yields the post.
        let other = bud_codec::codecs::train_shared_dictionary(&refs[..200], 2048).unwrap();
        assert!(view_derived(&derived.record, symbols(), &other).is_err());
    }

    #[test]
    fn bud_sealed_needs_grant() {
        let owner_key = super::super::keys::derive_object_content_key(&[0x55; 32], 1);
        let wrong_key = super::super::keys::derive_object_content_key(&[0x55; 32], 2);
        let secret = b"sealed B.U.D. payload requiring active grant key";
        let up =
            prepare_sealed_upload_csprng(secret, &owner_key, &SMALL, &BudLimits::default(), 10)
                .unwrap();
        // Public view refuses sealed content; wrong key fails AEAD / keyed ContentId.
        assert!(view_public(&up.record, checked(&up.record, up.segments.concat())).is_err());
        assert!(view_sealed(
            &up.record,
            &wrong_key,
            checked(&up.record, up.segments.concat())
        )
        .is_err());
        // Authorized grant / owner key recovers exact plaintext.
        assert_eq!(
            view_sealed(
                &up.record,
                &owner_key,
                checked(&up.record, up.segments.concat())
            )
            .unwrap(),
            secret
        );

        // Consecutive CSPRNG-sealed uploads under the same ContentKey produce
        // distinct commitments and ciphertexts without nonce reuse.
        let up_second =
            prepare_sealed_upload_csprng(secret, &owner_key, &SMALL, &BudLimits::default(), 10)
                .unwrap();
        assert_ne!(up.record.commitment, up_second.record.commitment);
        assert_eq!(
            view_sealed(
                &up_second.record,
                &owner_key,
                checked(&up_second.record, up_second.segments.concat())
            )
            .unwrap(),
            secret
        );

        // A zero salt is refused as not random. Nothing remembers past salts:
        // uniqueness comes from 256 random bits, so the same salt under the
        // same key is the caller's mistake, not a ledger lookup.
        assert!(matches!(
            prepare_sealed_upload(
                secret,
                &owner_key,
                [0u8; super::super::seal::SEAL_SALT_LEN],
                &SMALL,
                &BudLimits::default(),
                10,
            ),
            Err(PipelineError::Seal(
                super::super::seal::SealBudError::EncryptFailed
            ))
        ));
        assert_ne!(fresh_sealed_salt(), fresh_sealed_salt());
        // The same file sealed twice from fresh salts shares no record field
        // that names it.
        let again =
            prepare_sealed_upload_csprng(secret, &owner_key, &SMALL, &BudLimits::default(), 10)
                .unwrap();
        assert_ne!(up.record.content_id.digest, again.record.content_id.digest);
        assert_ne!(up.record.commitment, again.record.commitment);
        assert_ne!(up.record.segments_root, again.record.segments_root);
    }

    #[test]
    fn view_public_optical_rejects_spoofed_commitment_or_codec() {
        let payload = b"canonical optical verification content".repeat(6);
        let (up, _) =
            prepare_public_upload_two_path(&payload, &SMALL, &BudLimits::default(), 16).unwrap();
        let selected = bud_codec::select(&payload);
        let obj = Object::public_coded(selected.codec, selected.payload, &payload).unwrap();
        let seconds = super::super::qr::render_optical_seconds(&obj, &SMALL, 2).unwrap();

        assert_eq!(view_public_optical(&up.record, &seconds).unwrap(), payload);

        // The optical path reads frames against the record's commitment, so
        // a spoofed commitment is refused while the frames are read.
        let mut bad_commit = up.record.clone();
        bad_commit.commitment[0] ^= 0xFF;
        assert_eq!(
            view_public_optical(&bad_commit, &seconds),
            Err(PipelineError::TwoPath(
                super::super::two_path::TwoPathError::CommitmentMismatch
            ))
        );

        let mut bad_len = up.record.clone();
        bad_len.object_len = bad_len.object_len.saturating_add(1);
        assert_eq!(
            view_public_optical(&bad_len, &seconds),
            Err(PipelineError::CommitmentMismatch)
        );

        let mut bad_codec = up.record;
        bad_codec.codec = bad_codec.codec.wrapping_add(1);
        assert_eq!(
            view_public_optical(&bad_codec, &seconds),
            Err(PipelineError::ContentMismatch)
        );
    }
}
