//! Consent-bound document fill: the half of a credential that gets *used*.
//!
//! `bud identity present` fills and signs on the subject's machine,
//! `bud_identityVerifyPresentation` checks on the receiving side.
//!
//! The registry (see [`crate::registry::identity`]) answers "what did this
//! subject commit to". This module answers the question a wallet actually
//! faces: a document names slots ("`legal_name`", "`birth_date`"), the holder's
//! wallet holds the salts and preimages, and disclosure happens - or does not
//! happen - through here. Three rules shape everything below, and each one
//! refuses rather than warns:
//!
//! 1. **The screen is the data.** A template's slots are extracted before any
//!    value is looked at, so "which fields will open" is a list the requester
//!    sees and the subject signs over - not a promise in prose. An unfilled
//!    slot, or a disclosure for a slot nobody asked for, fails the fill; there
//!    is no partial document that "looks complete".
//! 2. **Values bind to the requester.** The receipt carries the requester and
//!    the document digest, and [`check_receipt_at`] refuses a receipt presented
//!    to anyone else or for any other document. This is the on-chain half of
//!    "the opened value lands in the requester's wallet, only": a node cannot
//!    unshow what a wallet displayed, but it can make a re-purposed
//!    presentation verify as nothing.
//! 3. **Receipts keep no plaintext.** An entry stores the value's digest, the
//!    salt and the sibling path - enough to re-verify the commitment against
//!    the credential root forever. It still confirms a guess: whoever holds
//!    the salt can try every birth date, so a receipt is kept as private as
//!    the document it belongs to.
//!
//! Substitution is single-pass and positional. A disclosed value carrying `{{`
//! is refused at the door rather than scanned again, because a fill that
//! re-reads what it just wrote is how "name: {{ssn}}" turns into a disclosure
//! the consent screen never showed.

use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use crate::registry::identity::{
    disclosure_proof, field_commitment, verify_disclosure, CredentialCommitment, DisclosureProof,
    IdentityRegistry, StatementCheck, SubjectConsent,
};
use serde::{Deserialize, Serialize};

/// The digest a field's value enters the commitment as. Public because the
/// wallet and the verifier must compute the same 32 bytes from the same text
/// without having to agree on anything else.
#[must_use]
pub fn value_digest_of(value: &str) -> [u8; 32] {
    hash_fields_bytes(&[b"bud-vc-v1-value", value.as_bytes()])
}

/// One slot's disclosure: the credential it comes from, the field inside that
/// credential, and the preimage material the path opens against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotDisclosure {
    pub slot: String,
    pub credential_id: [u8; 32],
    pub field: String,
    pub value: String,
    pub salt: [u8; 32],
}

impl SlotDisclosure {
    /// The commitment this disclosure claims to open - computed, never
    /// stored, so there is no field to lie through.
    ///
    /// WIRING: exposed for the wallet/verifier side of the identity door
    /// named in the module header, which recomputes the claimed commitment
    /// from the disclosed preimage before checking it against a
    /// credential; in-tree that check is still pinned by this module's
    /// tests.
    #[must_use]
    pub fn recompute_commitment(&self, schema: &str) -> [u8; 32] {
        field_commitment(
            schema,
            &self.field,
            &self.salt,
            &value_digest_of(&self.value),
        )
    }
}

/// Why a fill or a receipt was refused. This type is exposed for the callers
/// of [`build_presentation`] and [`check_receipt_at`], who print it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FillError {
    /// `{{` with no closing `}}`, or a closing marker with no opener.
    MalformedTemplate(String),
    /// A `{{}}` slot with no name inside.
    EmptySlot,
    /// A slot name repeated in the template. One disclosure cannot fill two
    /// places under one question, and two identical questions is a template
    /// bug the consent screen would render twice.
    DuplicateSlot { slot: String },
    /// The template asks for a slot no disclosure answers.
    MissingSlot { slot: String },
    /// A disclosure names a slot the template never asked for.
    UnknownSlot { slot: String },
    /// A disclosed value carries template grammar. Refusing it is the only
    /// answer that keeps the single-pass guarantee true.
    ValueCarriesBraces { slot: String },
    /// The credential behind a disclosure is unknown, revoked, expired at this
    /// epoch, or its subject is not who this fill is for.
    CredentialNotValid { slot: String, reason: String },
    /// The disclosed preimage does not open a field of that credential under
    /// that name. Wrong salt, wrong value, wrong credential and tampered path
    /// all get one answer, because the verifier cannot tell which failure an
    /// attacker meant and the refusal is the same either way.
    DisclosureMismatch { slot: String },
    /// The receipt was presented to a different requester than it was made
    /// for. The whole point of the binding; never a warning.
    WrongRequester,
    /// The receipt does not cover this document.
    WrongDocument,
    /// The document is longer than a verifier reads.
    DocumentTooLong { max: usize },
    /// The receipt opens more fields than a verifier will check. Each entry
    /// costs hashing work, and the receipt comes from outside.
    TooManyEntries { max: usize },
    /// The receipt carries no subject signature. An
    /// unsigned receipt can be rewritten - requester, document and epoch
    /// alike - and still verify, which is what this variant refuses.
    UnsignedReceipt,
    /// The signature does not open over [`PresentationReceipt::digest`].
    BadReceiptSignature,
    /// The signature is valid but the signer does not speak for the
    /// receipt's subject now.
    WrongSigner,
}

impl std::fmt::Display for FillError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MalformedTemplate(at) => write!(f, "template braces are unbalanced near `{at}`"),
            Self::EmptySlot => write!(f, "a slot was named nothing"),
            Self::DuplicateSlot { slot } => {
                write!(f, "slot `{slot}` appears twice in the template")
            }
            Self::MissingSlot { slot } if slot.is_empty() => {
                f.write_str("presentation receipt opens no credential fields")
            }
            Self::MissingSlot { slot } => {
                write!(f, "no disclosure fills the template's slot `{slot}`")
            }
            Self::UnknownSlot { slot } => write!(
                f,
                "a disclosure names `{slot}`, which the template never asked for"
            ),
            Self::ValueCarriesBraces { slot } => write!(
                f,
                "the value for `{slot}` carries template grammar; refusing to re-scan it"
            ),
            Self::CredentialNotValid { slot, reason } => {
                write!(f, "credential behind `{slot}` is not usable: {reason}")
            }
            Self::DisclosureMismatch { slot } => {
                write!(
                    f,
                    "the disclosure for `{slot}` does not open a committed field"
                )
            }
            Self::WrongRequester => write!(f, "this receipt was made for a different requester"),
            Self::WrongDocument => write!(f, "this receipt was made for a different document"),
            Self::DocumentTooLong { max } => {
                write!(f, "the filled document is longer than {max} bytes")
            }
            Self::TooManyEntries { max } => {
                write!(f, "this receipt opens more than {max} fields")
            }
            Self::UnsignedReceipt => {
                f.write_str("presentation receipt is not signed by its subject")
            }
            Self::BadReceiptSignature => {
                f.write_str("presentation receipt signature does not verify")
            }
            Self::WrongSigner => {
                f.write_str("presentation receipt signer does not speak for the subject")
            }
        }
    }
}

impl std::error::Error for FillError {}

/// One piece of a template: literal text to copy, or a named slot to fill.
enum Piece<'a> {
    Text(&'a str),
    Slot(&'a str),
}

/// The single read of a template. Both the slot list and the fill are built
/// from this, which is the point: two parsers that have to agree eventually
/// disagree, and the disagreement is a consent screen showing one document
/// while another one gets filled.
///
/// The cursor moves by whole characters. A byte-wise walk parks the cursor
/// inside a multi-byte character, `str::get` answers `None` there, and the
/// refusal reads as "malformed template" - which is what this file did until
/// it was rewritten, so every template containing a non-ASCII character was
/// rejected. In a product whose users write Turkish, "İsim: {{ad}}" is not an
/// edge case; it is the ordinary case.
fn pieces(template: &str) -> Result<Vec<Piece<'_>>, FillError> {
    let mut out = Vec::new();
    let mut rest = template;
    while !rest.is_empty() {
        if let Some(after_open) = rest.strip_prefix("{{") {
            let close = after_open
                .find("}}")
                .ok_or_else(|| FillError::MalformedTemplate(take_preview(rest)))?;
            let raw = after_open
                .get(..close)
                .ok_or_else(|| FillError::MalformedTemplate(take_preview(rest)))?;
            if raw.trim().is_empty() {
                return Err(FillError::EmptySlot);
            }
            // A brace inside the name would make the slot's own spelling
            // ambiguous against the grammar, so the name is refused rather
            // than interpreted.
            if raw.contains('{') || raw.contains('}') {
                return Err(FillError::MalformedTemplate(raw.to_string()));
            }
            out.push(Piece::Slot(raw));
            // `close` came from `find("}}")` on this same slice, so
            // `close + 2` is on a char boundary and in bounds - but the
            // indexing gate refuses raw slicing at runtime, and `get`
            // preserves the fail-closed refusal if the walk above changes.
            rest = after_open
                .get(close + 2..)
                .ok_or_else(|| FillError::MalformedTemplate(take_preview(rest)))?;
        } else if rest.starts_with("}}") {
            return Err(FillError::MalformedTemplate("stray `}}`".to_string()));
        } else {
            // Copy the literal run up to the next marker. Slicing at a `find`
            // offset is always on a boundary - both needles are ASCII - and
            // when no marker is in sight the whole remainder is literal. The
            // `stop == 0` arm cannot be reached (both markers are handled
            // above); it is here so that if it ever is, the walk still makes
            // progress instead of spinning.
            let stop = rest
                .find("{{")
                .unwrap_or(rest.len())
                .min(rest.find("}}").unwrap_or(rest.len()));
            let take = if stop == 0 {
                rest.chars().next().map_or(0, char::len_utf8)
            } else {
                stop
            };
            // `take` is either a `find` offset or one whole char's width, so
            // the split is on a boundary - but the indexing gate refuses raw
            // slicing at runtime, and `split_at_checked` keeps the refusal
            // fail-closed if the arithmetic above ever changes.
            let (text, tail) = rest
                .split_at_checked(take)
                .ok_or_else(|| FillError::MalformedTemplate(take_preview(rest)))?;
            out.push(Piece::Text(text));
            rest = tail;
        }
    }
    Ok(out)
}

/// The first few characters of a bad region, for an error message that can
/// point at the template without echoing all of it.
fn take_preview(rest: &str) -> String {
    rest.chars().take(8).collect()
}

/// The slots a template will fill, in document order, duplicates refused.
///
/// This is the list a consent screen shows, and the reason it is extracted
/// before any value is looked at is that the answer must not depend on the
/// secrets.
///
/// # Errors
///
/// [`FillError::MalformedTemplate`], [`FillError::EmptySlot`],
/// [`FillError::DuplicateSlot`].
pub fn template_slots(template: &str) -> Result<Vec<String>, FillError> {
    let mut slots = Vec::new();
    for piece in pieces(template)? {
        if let Piece::Slot(name) = piece {
            let slot = name.to_string();
            if slots.contains(&slot) {
                return Err(FillError::DuplicateSlot { slot });
            }
            slots.push(slot);
        }
    }
    Ok(slots)
}

/// The single-pass fill: literal runs are copied, `{{slot}}` is replaced by
/// the disclosed value, and nothing already written is ever read again.
///
/// # Errors
///
/// Every [`FillError`] refusal that concerns the template's shape or the
/// slot/value pairing.
fn fill_template(template: &str, disclosures: &[SlotDisclosure]) -> Result<String, FillError> {
    let parsed = pieces(template)?;

    let mut asked: Vec<&str> = Vec::new();
    for piece in &parsed {
        if let Piece::Slot(name) = piece {
            if asked.contains(name) {
                return Err(FillError::DuplicateSlot {
                    slot: (*name).to_string(),
                });
            }
            asked.push(name);
        }
    }

    for slot in &asked {
        if !disclosures.iter().any(|d| d.slot == *slot) {
            return Err(FillError::MissingSlot {
                slot: (*slot).to_string(),
            });
        }
    }
    for disclosure in disclosures {
        if !asked.contains(&disclosure.slot.as_str()) {
            return Err(FillError::UnknownSlot {
                slot: disclosure.slot.clone(),
            });
        }
        if disclosure.slot.is_empty()
            || disclosure.slot.contains('{')
            || disclosure.slot.contains('}')
        {
            return Err(FillError::MalformedTemplate(format!(
                "disclosure slot `{}`",
                disclosure.slot
            )));
        }
        if disclosure.value.contains("{{") || disclosure.value.contains("}}") {
            return Err(FillError::ValueCarriesBraces {
                slot: disclosure.slot.clone(),
            });
        }
    }
    // Two disclosures for one slot: the template asked once, so whichever
    // answer the fill picked would be arbitrary.
    let mut seen: Vec<&str> = Vec::with_capacity(disclosures.len());
    for disclosure in disclosures {
        if seen.contains(&disclosure.slot.as_str()) {
            return Err(FillError::DuplicateSlot {
                slot: disclosure.slot.clone(),
            });
        }
        seen.push(&disclosure.slot);
    }

    let mut out = String::with_capacity(template.len());
    for piece in parsed {
        match piece {
            Piece::Text(literal) => out.push_str(literal),
            Piece::Slot(slot) => {
                let Some(disclosure) = disclosures.iter().find(|d| d.slot == slot) else {
                    // Unreachable after the pairing checks above; refused
                    // rather than panicked, because a template must never be
                    // able to take the node down.
                    return Err(FillError::MissingSlot {
                        slot: slot.to_string(),
                    });
                };
                out.push_str(&disclosure.value);
            }
        }
    }
    Ok(out)
}

/// What a completed presentation leaves behind. No plaintext, but with its
/// salts it confirms a guess: it belongs to its reader alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresentationReceipt {
    pub requester: Address,
    pub subject: Address,
    pub document_digest: [u8; 32],
    pub epoch: u64,
    pub entries: Vec<ReceiptEntry>,
    /// The subject's word on it: an account that speaks for the subject now,
    /// and its policy signature over [`Self::digest`]. Requester, document
    /// and epoch are inside the signed bytes, so none of the three can be
    /// rewritten afterwards.
    #[serde(default)]
    pub said: Option<SubjectConsent>,
}

/// One opened field inside a receipt. This type is exposed for the readers of
/// a receipt, who list its fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptEntry {
    pub slot: String,
    pub credential_id: [u8; 32],
    pub field: String,
    pub salt: [u8; 32],
    pub value_digest: [u8; 32],
    pub proof: DisclosureProof,
}

impl PresentationReceipt {
    /// The digest a receiving party verifies the presentation against: the
    /// binding itself, folded over every field the receipt opens.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        let mut acc = hash_fields_bytes(&[
            b"bud-vc-presentation-v2",
            self.requester.as_bytes(),
            self.subject.as_bytes(),
            &self.document_digest,
            &self.epoch.to_le_bytes(),
            &(self.entries.len() as u64).to_le_bytes(),
        ]);
        for entry in &self.entries {
            let mut proof_acc = hash_fields_bytes(&[
                b"bud-vc-presentation-proof",
                &(entry.proof.leaf_index as u64).to_le_bytes(),
                &(entry.proof.leaf_count as u64).to_le_bytes(),
                &(entry.proof.siblings.len() as u64).to_le_bytes(),
            ]);
            for sib in &entry.proof.siblings {
                proof_acc = hash_fields_bytes(&[&proof_acc, sib]);
            }
            acc = hash_fields_bytes(&[
                &acc,
                entry.slot.as_bytes(),
                &entry.credential_id,
                entry.field.as_bytes(),
                &entry.salt,
                &entry.value_digest,
                &proof_acc,
            ]);
        }
        acc
    }

    /// Check that the subject said this receipt: an account that is a live
    /// method of the subject's document in epoch `now` signed
    /// [`Self::digest`] on this chain. An unsigned receipt, somebody else's
    /// word and a rewritten receipt all end here, before any check trusts the
    /// values the signature covers.
    ///
    /// The account is checked by its policy in state, as a consent is
    /// ([`crate::registry::identity::authorize_issue_consent_in`]): a key the
    /// guardians replaced presents nothing any more. Unlike a consent it
    /// stands when the account goes on to sign transactions.
    ///
    /// # Errors
    ///
    /// [`FillError::UnsignedReceipt`], [`FillError::BadReceiptSignature`] or
    /// [`FillError::WrongSigner`].
    fn verify_binding(
        &self,
        check: StatementCheck<'_>,
        registry: &IdentityRegistry,
        now: u64,
    ) -> Result<(), FillError> {
        let said = self.said.as_ref().ok_or(FillError::UnsignedReceipt)?;
        if !registry.speaks_for(&self.subject, &said.account, now) {
            return Err(FillError::WrongSigner);
        }
        check
            .verify_standing(
                &said.account,
                &said.public_key,
                &said.signature,
                &self.digest(),
            )
            .map_err(|_| FillError::BadReceiptSignature)
    }
}

/// Fill `template` with `disclosures` and return the filled document with its
/// receipt, which the subject still has to sign ([`PresentationReceipt::said`]).
///
/// One function on purpose: a fill that skipped verification is exactly the
/// failure mode this module exists to prevent, because the moment the values
/// became usable is the moment the signatures stopped being checked.
///
/// `credential` names a credential of the chain by its id, or says why it
/// cannot be used now. The paths are computed from what it answers; what the
/// subject supplies is the preimage, salt and value, and the recomputation
/// below is where a lie about either of those lands.
///
/// # Errors
///
/// Any [`FillError`]: an unusable credential behind any slot, a mismatched
/// disclosure, or a template that does not pair with the disclosures.
pub fn build_presentation(
    credential: impl Fn(&[u8; 32]) -> Result<CredentialCommitment, String>,
    requester: &Address,
    subject: &Address,
    template: &str,
    disclosures: &[SlotDisclosure],
    epoch: u64,
) -> Result<(String, PresentationReceipt), FillError> {
    let filled = fill_template(template, disclosures)?;
    if disclosures.is_empty() {
        return Err(empty_receipt_error());
    }
    let mut entries = Vec::with_capacity(disclosures.len());
    for disclosure in disclosures {
        let not_valid = |reason: String| FillError::CredentialNotValid {
            slot: disclosure.slot.clone(),
            reason,
        };
        let mismatch = || FillError::DisclosureMismatch {
            slot: disclosure.slot.clone(),
        };
        let credential = credential(&disclosure.credential_id).map_err(not_valid)?;
        if &credential.subject != subject {
            return Err(not_valid("its subject is someone else".to_string()));
        }
        let index = credential
            .fields
            .iter()
            .position(|f| f.name == disclosure.field)
            .ok_or_else(mismatch)?;
        let proof = credential_proof(&credential, index).ok_or_else(mismatch)?;
        let value_digest = value_digest_of(&disclosure.value);
        let opens = verify_disclosure(
            &credential.root(),
            &credential.schema,
            &disclosure.field,
            &disclosure.salt,
            &value_digest,
            &proof,
        );
        if !opens {
            return Err(mismatch());
        }
        entries.push(ReceiptEntry {
            slot: disclosure.slot.clone(),
            credential_id: disclosure.credential_id,
            field: disclosure.field.clone(),
            salt: disclosure.salt,
            value_digest,
            proof,
        });
    }
    // The receiving side finds every opened value in the document again; what
    // it would refuse is refused here.
    if filled.len() > MAX_RECEIPT_DOCUMENT_BYTES {
        return Err(FillError::DocumentTooLong {
            max: MAX_RECEIPT_DOCUMENT_BYTES,
        });
    }
    let unread = UnreadDocument::new(filled, &entries);
    unread.read()?;
    let filled = unread.document;
    let receipt = PresentationReceipt {
        requester: *requester,
        subject: *subject,
        document_digest: document_digest_of(&filled),
        epoch,
        entries,
        said: None,
    };
    Ok((filled, receipt))
}

/// The wallet-side helper: the proof for one field of a credential. It lives
/// here so the node and a wallet compute paths identically - a disagreement
/// between these two lines is a fork in every verification downstream.
fn credential_proof(
    credential: &crate::registry::identity::CredentialCommitment,
    field_index: usize,
) -> Option<DisclosureProof> {
    disclosure_proof(&credential.field_leaves(), field_index)
}

/// The most entries `check_receipt` will verify in one receipt.
const MAX_RECEIPT_ENTRIES: usize = 256;
/// Upper bound on document bytes certified by a single presentation receipt so
/// disclosed-value support verification stays strictly bounded.
const MAX_RECEIPT_DOCUMENT_BYTES: usize = 4_096;
/// Upper bound on a single disclosed credential field value rendered inside a
/// verified document.
const MAX_DISCLOSED_VALUE_BYTES: usize = 256;

/// Reuse the existing `MissingSlot` error shape to reject a receipt with no
/// credential disclosures without adding a public `FillError` variant (the
/// enum is exhaustively matchable by downstream callers). An empty slot name
/// is unconstructible through the template parser and is reserved for this
/// receipt-level refusal.
fn empty_receipt_error() -> FillError {
    FillError::MissingSlot {
        slot: String::new(),
    }
}

/// Confirm that every disclosed `value_digest` in `entries` matches its own
/// distinct, non-overlapping, non-empty UTF-8 substring (up to
/// [`MAX_DISCLOSED_VALUE_BYTES`]) of `document`.
///
/// Tracking exact multiplicity and non-overlapping `[start, end)` intervals
/// prevents both fabricating unsupported claims and recycling a single rendered
/// occurrence (or overlapping substring such as `"aa"` inside `"aaa"`) to back
/// multiple slots claiming the same value.
fn first_unsupported_entry_slot(document: &str, entries: &[ShownValue]) -> Option<String> {
    let mut needed: std::collections::BTreeMap<[u8; 32], usize> = std::collections::BTreeMap::new();
    for entry in entries {
        let count = needed.entry(entry.value_digest).or_insert(0);
        *count = count.saturating_add(1);
    }
    if needed.is_empty() {
        return None;
    }
    let mut last_end: std::collections::BTreeMap<[u8; 32], usize> =
        std::collections::BTreeMap::new();
    let boundaries: Vec<usize> = document
        .char_indices()
        .map(|(idx, _)| idx)
        .chain(std::iter::once(document.len()))
        .collect();
    'outer: for (start_pos, &start) in boundaries.iter().enumerate() {
        for &end in boundaries.iter().skip(start_pos + 1) {
            let span_len = end.saturating_sub(start);
            if span_len > MAX_DISCLOSED_VALUE_BYTES {
                break;
            }
            if let Some(slice) = document.get(start..end) {
                let digest = value_digest_of(slice);
                if let Some(rem) = needed.get_mut(&digest) {
                    let prev_end = last_end.get(&digest).copied().unwrap_or(0);
                    if start >= prev_end {
                        last_end.insert(digest, end);
                        *rem = rem.saturating_sub(1);
                        if *rem == 0 {
                            needed.remove(&digest);
                            if needed.is_empty() {
                                break 'outer;
                            }
                        }
                    }
                }
            }
        }
    }
    let mut satisfied: std::collections::BTreeMap<[u8; 32], usize> =
        std::collections::BTreeMap::new();
    for entry in entries {
        let total_for_digest = entries
            .iter()
            .filter(|e| e.value_digest == entry.value_digest)
            .count();
        let missing = needed.get(&entry.value_digest).copied().unwrap_or(0);
        let ok_count = total_for_digest.saturating_sub(missing);
        let seen = satisfied.entry(entry.value_digest).or_insert(0);
        if *seen >= ok_count {
            return Some(entry.slot.clone());
        }
        *seen = seen.saturating_add(1);
    }
    None
}

/// What one entry of a receipt says the document shows.
struct ShownValue {
    slot: String,
    value_digest: [u8; 32],
}

/// A receipt whose signature, credentials and openings hold, and whose
/// document has not been read yet: the presentation is good once
/// [`Self::read`] says so.
///
/// The reading hashes every short substring of the document, up to about a
/// million, and needs nothing of the chain. It is a step of its own so that
/// the thread that builds blocks does not do it.
///
/// exposed for `bud_identityVerifyPresentation`, which receives it from
/// `check_receipt_at` without naming it.
#[must_use = "the presentation holds only once the document is read"]
pub struct UnreadDocument {
    document: String,
    shown: Vec<ShownValue>,
}

impl UnreadDocument {
    fn new(document: String, entries: &[ReceiptEntry]) -> Self {
        let shown = entries
            .iter()
            .map(|entry| ShownValue {
                slot: entry.slot.clone(),
                value_digest: entry.value_digest,
            })
            .collect();
        Self { document, shown }
    }

    /// Whether the document shows every value the receipt opened.
    ///
    /// # Errors
    ///
    /// [`FillError::DisclosureMismatch`] with the first slot it does not show.
    pub fn read(&self) -> Result<(), FillError> {
        match first_unsupported_entry_slot(&self.document, &self.shown) {
            Some(slot) => Err(FillError::DisclosureMismatch { slot }),
            None => Ok(()),
        }
    }
}

/// Re-verify a receipt the way the receiving side must: said by the subject,
/// bound to this requester and this document, and - through the registry -
/// backed by credentials that are valid at the receipt's epoch and at
/// `current_epoch`. Whether the document shows the opened values is left to
/// the answer's [`UnreadDocument::read`]. A credential
/// revoked since then turns yesterday's presentation unverifiable today; that
/// is the point, not a limitation.
///
/// # Errors
///
/// [`FillError::MissingSlot`], [`FillError::TooManyEntries`],
/// [`FillError::DocumentTooLong`], [`FillError::UnsignedReceipt`],
/// [`FillError::WrongSigner`], [`FillError::BadReceiptSignature`],
/// [`FillError::WrongRequester`], [`FillError::WrongDocument`],
/// [`FillError::DisclosureMismatch`], or [`FillError::CredentialNotValid`]
/// when `receipt.epoch > current_epoch` or a backing credential is no longer
/// live at `current_epoch`.
pub fn check_receipt_at(
    check: StatementCheck<'_>,
    registry: &IdentityRegistry,
    receipt: &PresentationReceipt,
    requester: &Address,
    document: String,
    current_epoch: u64,
) -> Result<UnreadDocument, FillError> {
    if receipt.entries.is_empty() {
        return Err(empty_receipt_error());
    }
    if receipt.entries.len() > MAX_RECEIPT_ENTRIES {
        return Err(FillError::TooManyEntries {
            max: MAX_RECEIPT_ENTRIES,
        });
    }
    if document.len() > MAX_RECEIPT_DOCUMENT_BYTES {
        return Err(FillError::DocumentTooLong {
            max: MAX_RECEIPT_DOCUMENT_BYTES,
        });
    }
    // The subject's signature first. Every value read
    // below - requester, document digest, epoch - is inside the signed
    // digest; a receipt whose signature does not hold gets to assert
    // nothing.
    receipt.verify_binding(check, registry, current_epoch)?;
    if &receipt.requester != requester {
        return Err(FillError::WrongRequester);
    }
    // Through `document_digest_of`, never a second copy of the tag: two
    // spellings of one domain tag is a verifier that silently stops matching
    // the day either one is edited.
    if document_digest_of(&document) != receipt.document_digest {
        return Err(FillError::WrongDocument);
    }
    if receipt.epoch > current_epoch {
        let slot = receipt
            .entries
            .first()
            .map_or_else(String::new, |entry| entry.slot.clone());
        return Err(FillError::CredentialNotValid {
            slot,
            reason: format!(
                "receipt epoch {} is ahead of current epoch {current_epoch}",
                receipt.epoch
            ),
        });
    }
    let mut seen_slots = std::collections::BTreeSet::new();
    for entry in &receipt.entries {
        if !seen_slots.insert(entry.slot.as_str()) {
            return Err(FillError::DuplicateSlot {
                slot: entry.slot.clone(),
            });
        }
        let credential = registry.credential(&entry.credential_id).ok_or_else(|| {
            FillError::CredentialNotValid {
                slot: entry.slot.clone(),
                reason: "gone from the registry".to_string(),
            }
        })?;
        // The receipt speaks for its SUBJECT. A field opened from another
        // subject's credential is not evidence about the signer, and the
        // receipt does not expose the credential subject, so a relying party
        // cannot check this itself without resolving every credential: the
        // door has to be the one that refuses it. The prover-side builder
        // above already refuses to produce such an entry, so an honest receipt
        // is unaffected and a hand-built one dies here.
        if credential.subject != receipt.subject {
            return Err(FillError::CredentialNotValid {
                slot: entry.slot.clone(),
                reason: "its subject is someone else".to_string(),
            });
        }
        for epoch in [receipt.epoch, current_epoch] {
            registry
                .is_credential_valid(&entry.credential_id, epoch)
                .map_err(|e| FillError::CredentialNotValid {
                    slot: entry.slot.clone(),
                    reason: e.to_string(),
                })?;
        }
        let opens = verify_disclosure(
            &credential.root(),
            &credential.schema,
            &entry.field,
            &entry.salt,
            &entry.value_digest,
            &entry.proof,
        );
        if !opens {
            return Err(FillError::DisclosureMismatch {
                slot: entry.slot.clone(),
            });
        }
    }
    Ok(UnreadDocument::new(document, &receipt.entries))
}

/// The digest of a document's *filled* text.
fn document_digest_of(filled: &str) -> [u8; 32] {
    hash_fields_bytes(&[b"bud-vc-document-digest-v1", filled.as_bytes()])
}

/// What the tests of this module and of its RPC door share.
#[cfg(test)]
pub mod test_support {
    use super::*;
    use crate::crypto::key_derivation::{PolicyAccount, RootSecret};
    use crate::domain::ConsensusKind;
    use crate::registry::identity::{IdentityOp, IdentityRecord, MethodKind, VerificationMethod};

    /// The chain the tests of this module speak on.
    pub const CHAIN: u64 = 45_262;

    /// A wallet account that owns a DID.
    pub struct Holder {
        account: PolicyAccount,
        next_leaf: u32,
    }

    impl Holder {
        pub fn new(seed: u8) -> Self {
            let row = crate::crypto::auth_policy::DeviceRow::TestFast;
            let account = RootSecret::derive(&[seed; 32], "")
                .and_then(|root| root.policy_account(0, 0, 0, &[0; 32], row, 0))
                .expect("a policy account");
            Self {
                account,
                next_leaf: 0,
            }
        }

        pub fn address(&self) -> Address {
            Address::from(self.account.address)
        }

        /// The holder signs `receipt` for the chain `chain_id`.
        pub fn say(&mut self, receipt: &mut PresentationReceipt, chain_id: u64) {
            let address = self.account.address;
            let witness = self
                .account
                .signer
                .sign_full(
                    crate::crypto::ctx::IDENTITY_V2,
                    chain_id,
                    &address,
                    &receipt.digest(),
                    self.next_leaf,
                    true,
                    &[0; 32],
                )
                .expect("a free leaf");
            self.next_leaf += 1;
            receipt.said = Some(SubjectConsent {
                account: Address::from(address),
                public_key: self.account.signer.keys().encode(),
                signature: witness,
            });
        }
    }

    /// The digest a receipt holds of `document`.
    pub fn digest_of(document: &str) -> [u8; 32] {
        document_digest_of(document)
    }

    /// The document `template` becomes with `disclosures`.
    pub fn filled(template: &str, disclosures: &[SlotDisclosure]) -> Result<String, FillError> {
        fill_template(template, disclosures)
    }

    /// Register the DID of `subject` with its own account as the method and
    /// `guardians` who recover it together.
    pub fn register(
        registry: &mut IdentityRegistry,
        subject: Address,
        guardians: &[Address],
        epoch: u64,
    ) {
        let method = VerificationMethod::new(*subject.as_bytes(), MethodKind::AccountPolicy);
        let record =
            IdentityRecord::new(subject, vec![method], guardians.to_vec(), guardians.len())
                .expect("a record");
        registry
            .apply(&ConsensusKind::PoA, IdentityOp::Register { record }, epoch)
            .expect("registers");
    }

    /// [`build_presentation`] over the credentials of `registry`.
    pub fn presentation(
        registry: &IdentityRegistry,
        requester: &Address,
        subject: &Address,
        template: &str,
        disclosures: &[SlotDisclosure],
        epoch: u64,
    ) -> Result<(String, PresentationReceipt), FillError> {
        let find = |id: &[u8; 32]| {
            registry
                .is_credential_valid(id, epoch)
                .map_err(|e| e.to_string())?;
            registry
                .credential(id)
                .cloned()
                .ok_or_else(|| "unknown to the registry".to_string())
        };
        build_presentation(find, requester, subject, template, disclosures, epoch)
    }

    /// [`check_receipt_at`] and [`UnreadDocument::read`] at genesis scheme statuses, with no account
    /// opened, on [`CHAIN`].
    pub fn check(
        registry: &IdentityRegistry,
        receipt: &PresentationReceipt,
        requester: &Address,
        document: &str,
        now: u64,
    ) -> Result<(), FillError> {
        let schemes = crate::crypto::scheme::SchemeStatusRegistry::genesis();
        let policies = crate::account_abstraction::auth_policy::AuthPolicyRegistry::default();
        let check = StatementCheck {
            schemes: &schemes,
            policies: &policies,
            chain_id: CHAIN,
        };
        check_receipt_at(
            check,
            registry,
            receipt,
            requester,
            document.to_owned(),
            now,
        )?
        .read()
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{check, presentation, register, Holder, CHAIN};
    use super::*;

    #[test]
    fn slots_are_the_screen_and_they_are_exact() {
        let slots = template_slots("Id: {{legal_name}}, born {{birth_date}}.").unwrap();
        assert_eq!(
            slots,
            vec!["legal_name".to_string(), "birth_date".to_string()]
        );
        assert!(matches!(
            template_slots("{{a}} {{a}}"),
            Err(FillError::DuplicateSlot { .. })
        ));
        assert!(matches!(
            template_slots("{{a"),
            Err(FillError::MalformedTemplate(_))
        ));
        assert!(matches!(
            template_slots("a}}"),
            Err(FillError::MalformedTemplate(_))
        ));
        assert!(matches!(template_slots("{{ }}"), Err(FillError::EmptySlot)));
    }

    /// A receipt with an unbounded entry list is refused before
    /// any entry is hashed.
    #[test]
    fn receipt_with_too_many_entries_is_refused() {
        let registry = IdentityRegistry::new();
        let requester = Address([1u8; 32]);
        let entry = ReceiptEntry {
            slot: "s".to_string(),
            credential_id: [0u8; 32],
            field: "f".to_string(),
            salt: [0u8; 32],
            value_digest: [0u8; 32],
            proof: disclosure_proof(&[[0u8; 32]], 0).unwrap(),
        };
        let receipt = PresentationReceipt {
            requester,
            subject: requester,
            document_digest: document_digest_of("doc"),
            epoch: 1,
            entries: vec![entry; MAX_RECEIPT_ENTRIES + 1],
            said: None,
        };
        assert_eq!(
            check(&registry, &receipt, &requester, "doc", 1),
            Err(FillError::TooManyEntries {
                max: MAX_RECEIPT_ENTRIES
            })
        );
    }

    #[test]
    fn a_signed_empty_receipt_is_not_a_credential_presentation() {
        let mut holder = Holder::new(31);
        let subject = holder.address();
        let mut registry = IdentityRegistry::new();
        register(&mut registry, subject, &[], 5);
        let requester = Address([7u8; 32]);
        let document = "No identity fields";
        let mut receipt = PresentationReceipt {
            requester,
            subject,
            document_digest: document_digest_of(document),
            epoch: 5,
            entries: Vec::new(),
            said: None,
        };
        holder.say(&mut receipt, CHAIN);
        let check_error = check(&registry, &receipt, &requester, document, 5)
            .expect_err("an empty signed receipt must not count as credential evidence");
        assert!(matches!(
            &check_error,
            FillError::MissingSlot { slot } if slot.is_empty()
        ));
        assert_eq!(
            check_error.to_string(),
            "presentation receipt opens no credential fields"
        );

        let build_error = presentation(&registry, &requester, &subject, document, &[], 5)
            .expect_err("the builder must not create a receipt the verifier refuses");
        assert!(matches!(
            &build_error,
            FillError::MissingSlot { slot } if slot.is_empty()
        ));
    }

    #[test]
    fn the_fill_pairs_slots_exactly() {
        let d = |slot: &str, value: &str| SlotDisclosure {
            slot: slot.to_string(),
            credential_id: [1; 32],
            field: slot.to_string(),
            value: value.to_string(),
            salt: [2; 32],
        };
        let err = fill_template("A {{one}} B {{two}}", &[d("one", "1")]).unwrap_err();
        assert!(
            matches!(err, FillError::MissingSlot { ref slot } if slot == "two"),
            "{err}"
        );
        let err = fill_template("A {{one}}", &[d("one", "1"), d("extra", "x")]).unwrap_err();
        assert!(
            matches!(err, FillError::UnknownSlot { ref slot } if slot == "extra"),
            "{err}"
        );
        let err = fill_template("A {{one}}", &[d("one", "sneaky {{two}}")]).unwrap_err();
        assert!(matches!(err, FillError::ValueCarriesBraces { .. }), "{err}");
        let filled = fill_template("A {{one}} B {{two}}", &[d("two", "2"), d("one", "1")]).unwrap();
        assert_eq!(filled, "A 1 B 2", "disclosure order is not document order");
    }

    #[test]
    fn a_presentation_is_built_checked_and_unmade_by_revocation() {
        use crate::registry::identity::{
            credential_id, field_commitment, CredentialCommitment, FieldCommitment, IdentityOp,
        };
        use crate::registry::IdentityRegistry;
        let mut holder = Holder::new(9);
        let subject = holder.address();
        let issuer = Address([9u8; 32]);
        let requester = Address([7u8; 32]);
        let salt = [3u8; 32];
        let value = "Elif Ayaz";

        let mut registry = IdentityRegistry::new();
        register(&mut registry, subject, &[], 50);
        register(&mut registry, issuer, &[], 50);
        let credential = CredentialCommitment {
            issuer,
            subject,
            schema: "kycc-lite-v1".to_string(),
            fields: vec![FieldCommitment {
                name: "legal_name".to_string(),
                commitment: field_commitment(
                    "kycc-lite-v1",
                    "legal_name",
                    &salt,
                    &value_digest_of(value),
                ),
            }],
            issued_at: 100,
            expires_at: Some(1_000),
        };
        let cid = credential_id(&credential);
        registry
            .apply(
                &crate::domain::ConsensusKind::PoA,
                IdentityOp::Issue {
                    credential: credential.clone(),
                },
                100,
            )
            .unwrap();

        let disclosure = SlotDisclosure {
            slot: "legal_name".to_string(),
            credential_id: cid,
            field: "legal_name".to_string(),
            value: value.to_string(),
            salt,
        };
        let template = "Customer: {{legal_name}}.";
        let (filled, receipt) = presentation(
            &registry,
            &requester,
            &subject,
            template,
            std::slice::from_ref(&disclosure),
            200,
        )
        .unwrap();
        assert_eq!(filled, "Customer: Elif Ayaz.");
        // An unsigned receipt is refused first; the signed one
        // passes, and the signature covers requester, document and epoch.
        let answer = |receipt: &PresentationReceipt, requester: &Address, document: &str| {
            check(&registry, receipt, requester, document, 200)
        };
        assert_eq!(
            answer(&receipt, &requester, &filled),
            Err(FillError::UnsignedReceipt)
        );
        let mut receipt = receipt;
        // Said for another chain, it says nothing here.
        holder.say(&mut receipt, CHAIN + 1);
        assert_eq!(
            answer(&receipt, &requester, &filled),
            Err(FillError::BadReceiptSignature)
        );
        holder.say(&mut receipt, CHAIN);
        answer(&receipt, &requester, &filled).unwrap();
        // Rewrite the signed copy: requester, document and epoch are inside
        // the digest, so every rewrite breaks the signature first.
        let mut tampered = receipt.clone();
        tampered.epoch = 199;
        assert_eq!(
            answer(&tampered, &requester, &filled),
            Err(FillError::BadReceiptSignature)
        );
        let mut tampered = receipt.clone();
        tampered.requester = Address([8u8; 32]);
        assert_eq!(
            answer(&tampered, &Address([8u8; 32]), &filled),
            Err(FillError::BadReceiptSignature)
        );
        // Another account's word, however well signed, is not the subject's.
        let mut stranger = receipt.clone();
        Holder::new(10).say(&mut stranger, CHAIN);
        assert_eq!(
            answer(&stranger, &requester, &filled),
            Err(FillError::WrongSigner)
        );
        // A different reader of the same document gets nothing: the receipt
        // is bound to whom it was made for, exactly as promised.
        assert_eq!(
            answer(&receipt, &Address([8u8; 32]), &filled),
            Err(FillError::WrongRequester)
        );
        assert_eq!(
            answer(&receipt, &requester, "Customer: someone else."),
            Err(FillError::WrongDocument)
        );
        // A wrong preimage never reaches the fill at all.
        let mut lying = disclosure;
        lying.value = "Impostor".to_string();
        assert!(matches!(
            presentation(&registry, &requester, &subject, template, &[lying], 200),
            Err(FillError::DisclosureMismatch { .. })
        ));
        // Revocation unmakes yesterday's presentation: the receipt stands,
        // and it verifies as nothing.
        registry
            .apply(
                &crate::domain::ConsensusKind::PoA,
                IdentityOp::Revoke { credential },
                250,
            )
            .unwrap();
        assert!(matches!(
            check(&registry, &receipt, &requester, &filled, 250),
            Err(FillError::CredentialNotValid { .. })
        ));
    }

    /// A receipt used to verify while it opened fields of *another* subject's
    /// credential: the per-entry loop checked that each commitment existed in
    /// some live credential, never that the credential belonged to the receipt
    /// subject. The builder already refuses to produce such an entry, so the
    /// verifier has to refuse it too - the receipt does not expose the
    /// credential subject, and a relying party cannot resolve it itself.
    #[test]
    fn a_receipt_cannot_open_fields_from_another_subjects_credential() {
        use crate::registry::identity::{
            credential_id, field_commitment, CredentialCommitment, FieldCommitment, IdentityOp,
        };
        use crate::registry::IdentityRegistry;
        let victim = Holder::new(11).address();
        let mut holder = Holder::new(12);
        let attacker = holder.address();
        let issuer = Address([9u8; 32]);
        let requester = Address([7u8; 32]);
        let salt = [5u8; 32];
        let value = "Elif Ayaz";

        let mut registry = IdentityRegistry::new();
        for subject in [victim, attacker, issuer] {
            register(&mut registry, subject, &[], 50);
        }
        let credential = CredentialCommitment {
            issuer,
            subject: victim,
            schema: "kycc-lite-v1".to_string(),
            fields: vec![FieldCommitment {
                name: "legal_name".to_string(),
                commitment: field_commitment(
                    "kycc-lite-v1",
                    "legal_name",
                    &salt,
                    &value_digest_of(value),
                ),
            }],
            issued_at: 100,
            expires_at: Some(1_000),
        };
        let cid = credential_id(&credential);
        registry
            .apply(
                &crate::domain::ConsensusKind::PoA,
                IdentityOp::Issue {
                    credential: credential.clone(),
                },
                100,
            )
            .unwrap();
        let proof = credential_proof(&credential, 0).unwrap();
        let filled = "Customer: Elif Ayaz.";
        // Hand-built the way an attacker would: the attacker's own key signs a
        // receipt whose entries point at the victim's credential.
        let mut receipt = PresentationReceipt {
            requester,
            subject: attacker,
            document_digest: document_digest_of(filled),
            epoch: 200,
            entries: vec![ReceiptEntry {
                slot: "legal_name".to_string(),
                credential_id: cid,
                field: "legal_name".to_string(),
                salt,
                value_digest: value_digest_of(value),
                proof,
            }],
            said: None,
        };
        holder.say(&mut receipt, CHAIN);
        assert!(matches!(
            check(&registry, &receipt, &requester, filled, 200),
            Err(FillError::CredentialNotValid { .. })
        ));
    }

    #[test]
    fn a_value_with_the_opener_is_never_written_then_read() {
        // The injection this module was named for: even a value whose braces
        // are "balanced" mid-string is refused, because single-pass only
        // holds if nothing re-enters the scanner.
        let d = SlotDisclosure {
            slot: "name".to_string(),
            credential_id: [0; 32],
            field: "name".to_string(),
            value: "x{{y".to_string(),
            salt: [0; 32],
        };
        assert!(matches!(
            fill_template("{{name}}", &[d]),
            Err(FillError::ValueCarriesBraces { .. })
        ));
    }

    #[test]
    fn check_receipt_refuses_document_unbacked_by_opened_value() {
        use crate::registry::{
            credential_id, field_commitment, CredentialCommitment, FieldCommitment, IdentityOp,
        };
        let mut registry = IdentityRegistry::new();
        let mut holder = Holder::new(51);
        let subject = holder.address();
        let issuer = Address([52u8; 32]);
        let requester = Address([53u8; 32]);
        let poa = crate::domain::ConsensusKind::PoA;
        register(&mut registry, subject, &[], 0);
        register(&mut registry, issuer, &[], 0);
        let salt = [0x33u8; 32];
        let credential = CredentialCommitment {
            issuer,
            subject,
            schema: "kyc".to_string(),
            fields: vec![FieldCommitment {
                name: "age".to_string(),
                commitment: field_commitment("kyc", "age", &salt, &value_digest_of("forty-two")),
            }],
            issued_at: 0,
            expires_at: Some(10),
        };
        let cid = credential_id(&credential);
        registry
            .apply(&poa, IdentityOp::Issue { credential }, 0)
            .unwrap();
        let (honest_doc, mut honest_receipt) = presentation(
            &registry,
            &requester,
            &subject,
            "age: {{age}}",
            &[SlotDisclosure {
                slot: "age".to_string(),
                credential_id: cid,
                field: "age".to_string(),
                value: "forty-two".to_string(),
                salt,
            }],
            5,
        )
        .unwrap();
        holder.say(&mut honest_receipt, CHAIN);
        check(&registry, &honest_receipt, &requester, &honest_doc, 9).unwrap();
        // Expired at live epoch 10 even though receipt.epoch == 5 was valid then.
        assert!(matches!(
            check(&registry, &honest_receipt, &requester, &honest_doc, 10),
            Err(FillError::CredentialNotValid { .. })
        ));
        // Future-stamped relative to live epoch 4.
        assert!(matches!(
            check(&registry, &honest_receipt, &requester, &honest_doc, 4),
            Err(FillError::CredentialNotValid { .. })
        ));

        // Subject signs an untrue document while attaching a valid opening of "forty-two".
        let false_doc = "age: ninety-nine";
        let mut forged = PresentationReceipt {
            requester,
            subject,
            document_digest: document_digest_of(false_doc),
            epoch: 5,
            entries: honest_receipt.entries.clone(),
            said: None,
        };
        holder.say(&mut forged, CHAIN);
        assert!(matches!(
            check(&registry, &forged, &requester, false_doc, 5),
            Err(FillError::DisclosureMismatch { ref slot }) if slot == "age"
        ));
    }

    #[test]
    fn duplicate_disclosed_values_require_distinct_non_overlapping_document_occurrences() {
        use crate::registry::{
            credential_id, field_commitment, CredentialCommitment, FieldCommitment, IdentityOp,
        };
        let mut registry = IdentityRegistry::new();
        let mut holder = Holder::new(61);
        let subject = holder.address();
        let issuer = Address([62u8; 32]);
        let requester = Address([63u8; 32]);
        let poa = crate::domain::ConsensusKind::PoA;
        register(&mut registry, subject, &[], 0);
        register(&mut registry, issuer, &[], 0);
        let salt1 = [0x11u8; 32];
        let salt2 = [0x22u8; 32];
        let credential = CredentialCommitment {
            issuer,
            subject,
            schema: "kyc".to_string(),
            fields: vec![
                FieldCommitment {
                    name: "adult".to_string(),
                    commitment: field_commitment("kyc", "adult", &salt1, &value_digest_of("aa")),
                },
                FieldCommitment {
                    name: "resident".to_string(),
                    commitment: field_commitment("kyc", "resident", &salt2, &value_digest_of("aa")),
                },
            ],
            issued_at: 0,
            expires_at: Some(20),
        };
        let cid = credential_id(&credential);
        registry
            .apply(&poa, IdentityOp::Issue { credential }, 0)
            .unwrap();
        let (two_doc, mut valid_receipt) = presentation(
            &registry,
            &requester,
            &subject,
            "adult: {{adult}}, resident: {{resident}}",
            &[
                SlotDisclosure {
                    slot: "adult".to_string(),
                    credential_id: cid,
                    field: "adult".to_string(),
                    value: "aa".to_string(),
                    salt: salt1,
                },
                SlotDisclosure {
                    slot: "resident".to_string(),
                    credential_id: cid,
                    field: "resident".to_string(),
                    value: "aa".to_string(),
                    salt: salt2,
                },
            ],
            5,
        )
        .unwrap();
        let entries = valid_receipt.entries.clone();
        holder.say(&mut valid_receipt, CHAIN);
        // Two genuinely disjoint occurrences of "aa" succeed cleanly.
        check(&registry, &valid_receipt, &requester, &two_doc, 5).unwrap();

        // Only one occurrence of "aa" (paired with a false claim on "resident") fails.
        let single_doc = "adult: aa, resident: no";
        let mut single_receipt = PresentationReceipt {
            requester,
            subject,
            document_digest: document_digest_of(single_doc),
            epoch: 5,
            entries: entries.clone(),
            said: None,
        };
        holder.say(&mut single_receipt, CHAIN);
        assert!(matches!(
            check(&registry, &single_receipt, &requester, single_doc, 5),
            Err(FillError::DisclosureMismatch { ref slot }) if slot == "resident"
        ));

        // Overlapping "aa" inside "aaa" counts as only one occurrence, not two.
        let overlap_doc = "code: aaa";
        let mut overlap_receipt = PresentationReceipt {
            requester,
            subject,
            document_digest: document_digest_of(overlap_doc),
            epoch: 5,
            entries,
            said: None,
        };
        holder.say(&mut overlap_receipt, CHAIN);
        assert!(matches!(
            check(&registry, &overlap_receipt, &requester, overlap_doc, 5),
            Err(FillError::DisclosureMismatch { ref slot }) if slot == "resident"
        ));
    }
}
