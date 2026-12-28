//! `BudTx`: the transactions of B.U.D. and their one apply door.
//!
//! Every variant names who must sign it; [`apply`] receives the verified
//! signer from the transaction envelope and refuses a variant signed by
//! anyone else. Apply is all-or-nothing: a refused transaction leaves the
//! registry state root unchanged.

use super::content_id::ContentId;
use super::custody::CustodyProof;
use super::delete::{GrantShredAuth, ShredOutcome};
use super::grants::GrantRow;
use super::lane::VolumeRecord;
use super::pipeline::ObjectRecord;
use super::registry::{
    Address, BudRegistry, LineageEvidence, NftId, ObjectKey, Registered, RegistryError,
    TicketClaim, TicketPayout, TicketTerms,
};
use super::sealed_volume::Class as SealedClass;
use super::ticket::Price;
use super::volume::{MemberProof, MemberSet};

/// The `BudTx` transactions.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum BudTx {
    /// Register an object. Signed by the uploader. The transaction carries
    /// no holder list: the placement is drawn by rule from the seed of epoch
    /// `e + seed_lag_epochs` and the custody directory of that epoch.
    RegisterObject {
        /// The object record.
        record: ObjectRecord,
        /// Paid lifetime in epochs.
        lifetime_epochs: u64,
        /// The gateway that served the upload, as its receipt names it: the
        /// fee's gateway share is paid to it. None: the share stays in the
        /// Custody Endowment.
        #[serde(default)]
        gateway: Option<Address>,
        /// The most the signer pays for storage, in atoms: the price is
        /// read when the block runs, and a higher one refuses the
        /// transaction. None: whatever the chain's price is.
        #[serde(default)]
        max_fee: Option<u64>,
        /// The upload ticket that pays instead of the signer, who opened it
        /// at this gateway.
        #[serde(default)]
        ticket: Option<[u8; 32]>,
    },
    /// Confirm the signer's shares of an object. Signed by the holder.
    CustodyAck {
        /// The object.
        object: ObjectKey,
    },
    /// Answer open audits. Signed by the holder.
    CustodyProofBatch {
        /// `(object, proof)` pairs.
        proofs: Vec<(ObjectKey, CustodyProof)>,
    },
    /// A lost holder that still keeps its shares answers the reclaim
    /// challenges of the current epoch seed and becomes healthy again; the
    /// renewals that replace it and are not acknowledged yet are dropped.
    /// Signed by the holder.
    ReclaimShare {
        /// The object.
        object: ObjectKey,
        /// One proof per reclaim challenge, in challenge order.
        proofs: Vec<CustodyProof>,
    },
    /// Bind an NFT to an object. Signed by the NFT holder.
    BindNft {
        /// The NFT.
        nft: NftId,
        /// The object.
        object: ObjectKey,
    },
    /// Burn an NFT's reference. Signed by the NFT holder.
    BurnReference {
        /// The NFT.
        nft: NftId,
    },
    /// Delete an object. Signed by the object's owner. An object others
    /// stand on is handed over to one of them instead, drawn from a later
    /// epoch's seed; one with only the owner's own dependents is refused.
    DeleteObject {
        /// The object.
        object: ObjectKey,
    },
    /// Extend the paid lifetime. Anyone may sign.
    RenewObject {
        /// The object.
        object: ObjectKey,
        /// Extra epochs.
        extra_epochs: u64,
        /// The most the signer pays for storage, in atoms: the price is
        /// read when the block runs, and a higher one refuses the
        /// transaction. None: whatever the chain's price is.
        #[serde(default)]
        max_fee: Option<u64>,
    },
    /// Refuse future shares of a content id. Signed by the validator.
    DeclineContent {
        /// The content.
        content: ContentId,
    },
    /// Issue an unlinkable view grant for a sealed object (`IssueViewGrant`).
    IssueViewGrant {
        /// NFT reference whose holder authorizes the view grant.
        nft: NftId,
        /// Per-grant random nonce binding `row.grant_tag` to `nft`.
        grant_nonce: [u8; 32],
        /// The 112-byte grant row the state keeps.
        row: GrantRow,
        /// The capsule bytes the row commits to. Checked against the row and
        /// carried in the block; the state keeps only their commitment.
        capsule: Vec<u8>,
    },
    /// Revoke a view grant by revealing its lock's preimage (`RevokeViewGrant`).
    RevokeViewGrant {
        /// Unlinkable grant tag.
        grant_tag: [u8; 32],
        /// The preimage of the row's `revoke_lock`.
        revoke_secret: [u8; 32],
    },
    /// Atomically shred listed grants and burn an NFT reference (`SocialDelete`).
    SocialDelete {
        /// NFT reference to burn.
        nft: NftId,
        /// Revocation secrets of the live grants to shred with it.
        grant_shreds: Vec<GrantShredAuth>,
    },
    /// Voluntarily release shares and lower declared custody quota without penalty (`ReleaseShares`).
    ReleaseShares {
        /// Object holding the share(s) to release.
        object: ObjectKey,
        /// Specific segment index, or `None` for all segments of `object`.
        segment: Option<u64>,
        /// Bytes by which to lower the holder's declared custody quota.
        lower_quota_bytes: u64,
    },
    /// Atomically replace an object with a new codec representation verified to
    /// decode to the identical `ContentId` (`ReplaceObject`).
    ReplaceObject {
        /// Existing object commitment being replaced.
        old_object: ObjectKey,
        /// New object record carrying the identical `ContentId`. Its
        /// placement is drawn by rule like any registration.
        new_record: ObjectRecord,
        /// Independent Full-validator attestations (`>= 3`).
        attestations: Vec<super::replace::ReplaceAttestation>,
        /// Proposer stake subject to 1% slash on `ContentId` mismatch.
        proposer_stake: u64,
    },
    /// Take public content down. It is applied only by the governance
    /// executor, after a two-lane vote passed with LDF finality
    /// ([`apply_governance`]); a signed submission is refused. Its content id
    /// is refused at registration from then on, whoever uploads it.
    Takedown {
        /// The public content.
        content: ContentId,
    },
    /// Move a bound NFT to another live object: the chain step of a
    /// publish, a reseal or a rebind. Signed by the NFT's owner. The NFT's
    /// lineage gains the link in the same transaction.
    MoveNft {
        /// The NFT.
        nft: NftId,
        /// The object it names from now on.
        object: ObjectKey,
        /// For a reseal: the commitment of the sealed metadata block.
        sealed_meta: Option<[u8; 32]>,
    },
    /// Point the signer's wallet catalog at its latest catalog object.
    /// Signed by the owner of the object; the first setter of a tag owns it.
    SetCatalog {
        /// The catalog tag the wallet derives from its data root.
        tag: [u8; 32],
        /// The latest catalog object, a sealed object the signer owns.
        object: ObjectKey,
    },
    /// Move the signer's pointer `tag` to `object`, a live object the signer
    /// owns, from `prev`, the value it has: a value that does not name the
    /// one before it is refused.
    SetPointer {
        /// The pointer's name within the account.
        tag: [u8; 32],
        /// The new value.
        object: ObjectKey,
        /// The value it follows; none for a pointer's first.
        prev: Option<ObjectKey>,
    },
    /// Seat a Key Release Board receive key. The executor sets `lane` from
    /// the validator sets, never from the signer.
    RegisterBoardKey {
        /// The member's X-Wing receive key.
        kem_public: Vec<u8>,
        /// The member's lane, filled by the executor.
        lane: Option<crate::consensus::ldf::sig::Lane>,
    },
    /// Claim a board grant with an ephemeral receive key and escrow the
    /// release fee. The executor sets `height` to the including block's.
    ConsumeGrant {
        /// The grant claimed.
        grant_tag: [u8; 32],
        /// The requester's ephemeral X-Wing receive key.
        ephemeral_public: Vec<u8>,
        /// The fee escrowed for the members that release.
        fee_atoms: u64,
        /// The including block's height, filled by the executor.
        height: u64,
    },
    /// A board member reports its release and takes its part of the fee;
    /// after the grant ends, the payer takes back the rest.
    ReportRelease {
        /// The consumed grant.
        grant_tag: [u8; 32],
    },
    /// Pay on-chain for a G8 validator fallback decode receipt (`bud_storageGetContent`).
    PayFallbackView {
        /// Target public object commitment.
        object: ObjectKey,
        /// Unique receipt id matching the off-chain `PaidViewReceipt`.
        receipt_id: [u8; 32],
        /// Paid fee in BUD base units (`>= MIN_PAID_VIEW_FEE_ATOMS`).
        amount_atoms: u64,
    },
    /// Finish a base's retirement once every dependent stands on the
    /// successor: the moved NFTs' lineages are checked, the base's shares
    /// released, and its burning NFT deleted. Signed by anyone (the worker);
    /// the evidence, not the signer, decides. Appended last: the wire
    /// encodes the variant index.
    CompleteRetire {
        /// The retiring base.
        object: ObjectKey,
        /// One lineage per moved NFT.
        evidence: Vec<LineageEvidence>,
    },
    /// List a sealed object for sale on Polen
    /// ([`crate::data_market::sale`]); the bond goes to the sale escrow.
    ListForSale {
        /// The NFT the seller holds for the object.
        nft: NftId,
        /// The sealed object.
        object: ObjectKey,
        /// The price, in atoms.
        price_atoms: u64,
        /// The digest of the sale key.
        key_digest: [u8; 32],
        /// The seller's X-Wing receive key for an online listing; empty for
        /// a board listing.
        receive_key: Vec<u8>,
        /// A board listing's escrowed grant tag and the nonce proving it.
        board_grant: Option<([u8; 32], [u8; 32])>,
        /// The bond, in atoms.
        bond_atoms: u64,
        /// An open preview object.
        preview: Option<ObjectKey>,
    },
    /// Buy a listing: the price goes to the sale escrow.
    BuySale {
        /// The listing.
        listing: [u8; 32],
        /// The encapsulated key of the sale's shared secret (empty for a
        /// board listing).
        encapsulated: Vec<u8>,
    },
    /// The seller posts the sale key under the sale's mask.
    AnswerSale {
        /// The sale.
        sale: [u8; 32],
        /// The masked sale key.
        masked_key: [u8; 32],
    },
    /// The buyer disputes a posted key by revealing the encapsulation seed.
    DisputeSale {
        /// The sale.
        sale: [u8; 32],
        /// The seed of the sale's encapsulation.
        seed: [u8; 32],
    },
    /// Settle a sale whose window passed. Signed by anyone.
    CloseSale {
        /// The sale.
        sale: [u8; 32],
    },
    /// Close a listing with no sale in flight; the bond returns.
    Delist {
        /// The listing.
        listing: [u8; 32],
    },
    /// Confirm the signer's shares of up to
    /// [`super::registry::MAX_ACK_BATCH`] objects at once, keys strictly
    /// ascending. All or nothing: an entry that confirms no share refuses
    /// the whole batch. Signed by the holder.
    CustodyAckBatch {
        /// The objects, strictly ascending.
        objects: Vec<ObjectKey>,
    },
    /// Register a reference map: an object (codec 28 public, codec 0
    /// sealed) that copies byte ranges of up to
    /// [`bud_codec::map::MAX_MAP_BASES`] bases. Its record's map field binds
    /// `bases`; `parts` names, as places in `bases`, the signer's own bases
    /// that are parts of this map and go when it goes. Signed by the
    /// uploader, who pays its storage, the extension of its bases to its
    /// end and, on a public map, the reference share.
    RegisterMap {
        /// The map's object record.
        record: ObjectRecord,
        /// The bases, strictly ascending.
        bases: Vec<ObjectKey>,
        /// The parts, as places in `bases`, strictly ascending.
        parts: Vec<u16>,
        /// Paid lifetime in epochs.
        lifetime_epochs: u64,
        /// The gateway that served the upload, as its receipt names it.
        gateway: Option<Address>,
        /// The most the signer pays for storage, in atoms: the price is
        /// read when the block runs, and a higher one refuses the
        /// transaction. None: whatever the chain's price is.
        #[serde(default)]
        max_fee: Option<u64>,
        /// The upload ticket that pays instead of the signer, who opened it
        /// at this gateway.
        #[serde(default)]
        ticket: Option<[u8; 32]>,
    },
    /// Register a QR video (codec 29): a public content as its differences
    /// from what `sources` hold. The record binds the sources, `head` shows
    /// the object's first symbol, and the names in its cover must be those
    /// of the sources. Signed by the uploader, who pays the storage, the
    /// sources' life up to the video's end and their share of its fee.
    RegisterFilm {
        /// The video's object record.
        record: ObjectRecord,
        /// The public objects it leans on, strictly ascending; none for a
        /// video that stands alone.
        sources: Vec<ObjectKey>,
        /// The first symbol with its paths to the record.
        head: super::film::FilmHead,
        /// Paid lifetime in epochs.
        lifetime_epochs: u64,
        /// The most the signer pays for storage, in atoms.
        max_fee: Option<u64>,
    },
    /// Register the parity object of the signer's object `outer_of`
    /// ([`super::outer`]): its class, owner and end are the data object's,
    /// it is renewed and removed with it, and no other transaction names
    /// it. The signer pays its placed bytes to that end.
    RegisterOuter {
        /// The parity object's record.
        record: ObjectRecord,
        /// The data object.
        outer_of: ObjectKey,
        /// Parity segments of each group: 1, 2 or 3.
        parity: u8,
        /// The most the signer pays for storage, in atoms.
        #[serde(default)]
        max_fee: Option<u64>,
    },
    /// Record the heads a party session's parties agreed on. Signed by one
    /// of the parties, who pays the minimum fee for every started year of
    /// `lifetime_epochs` and confirms it; every other party confirms with
    /// its own [`BudTx::ConfirmPartyRecord`]. Every party must be in the
    /// validator directory.
    RegisterPartyRecord {
        /// The session.
        session_id: [u8; 32],
        /// The parties, sorted and distinct, the signer among them.
        parties: Vec<Address>,
        /// One head a party, in party order.
        heads: Vec<crate::bud::party::chain::PartyHead>,
        /// Paid lifetime in epochs.
        lifetime_epochs: u64,
    },
    /// Confirm a party record. Signed by a party that has not confirmed it.
    ConfirmPartyRecord {
        /// The record key.
        record: [u8; 32],
    },
    /// Bind an NFT the signer owns to a record every party confirmed: one
    /// NFT a party. A bound NFT does not transfer. Signed by the party.
    BindPartyNft {
        /// The NFT.
        nft: NftId,
        /// The record key.
        record: [u8; 32],
    },
    /// Take the signer's NFT off the party record it is bound to.
    UnbindPartyNft {
        /// The NFT.
        nft: NftId,
    },
    /// Extend a party record at the registration rate. Signed by a party.
    RenewPartyRecord {
        /// The record key.
        record: [u8; 32],
        /// Epochs added to its end.
        extra_epochs: u64,
    },
    /// Leave a party record: the signer's confirmation and NFT binding go,
    /// and a record no party confirms any more is deleted.
    LeavePartyRecord {
        /// The record key.
        record: [u8; 32],
    },
    /// Custody rule 2: the signer has every share `epoch` placed on it, but
    /// for those of the objects in `except`. Sent again with a shorter list
    /// once more arrived. Signed by the holder.
    CustodyAckEpoch {
        /// The epoch that placed the shares.
        epoch: u64,
        /// The objects it does not have whole, strictly ascending, at most
        /// [`super::registry::MAX_ACK_EXCEPTIONS`].
        except: Vec<ObjectKey>,
    },
    /// Custody rule 2: answer open audits. The proofs travel in the
    /// transaction's witness, one for each answer and in its order. Signed
    /// by the holder.
    CustodyAnswers {
        /// The `(object, segment)` of each audit, strictly ascending.
        answers: Vec<(ObjectKey, u64)>,
        /// [`crate::core::transaction::custody_proofs_digest`] of the
        /// proofs.
        proofs_digest: [u8; 32],
    },
    /// Custody rule 2: a holder lost in every object proves the shares this
    /// epoch's seed drew and comes back. The proofs travel in the witness.
    /// Signed by the holder.
    ReclaimHolder {
        /// The digest of the proofs, in challenge order.
        proofs_digest: [u8; 32],
    },
    /// Custody rule 2: have every holder of a segment audited with the next
    /// epoch's seed, for `audit.request_fee` a holder. Signed by anyone.
    RequestAudit {
        /// The object.
        object: ObjectKey,
        /// The segment.
        segment: u64,
        /// The most the signer pays, in atoms.
        max_fee: u64,
    },
    /// Register a volume: a public object that carries many small ones. The
    /// chain keeps its member root, count and bytes; rows and signatures
    /// stay off it. Signed and paid by who closes the volume: a gateway,
    /// which collects from its uploaders by ticket, or a wallet.
    RegisterVolume {
        /// The volume's object record.
        record: ObjectRecord,
        /// Its members, all together.
        members: MemberSet,
        /// Paid lifetime in epochs; it is rounded up to the end of its
        /// thirty-day bucket.
        lifetime_epochs: u64,
        /// The gateway that served the upload, as its receipt names it.
        gateway: Option<Address>,
        /// The most the signer pays for storage, in atoms.
        max_fee: Option<u64>,
    },
    /// Delete one member: its bit burns and it is served no more. Signed by
    /// the owner its row names, or by the holder of the NFT bound to it.
    DeleteMember {
        /// The volume.
        volume: ObjectKey,
        /// The member and its path to the volume's root.
        member: MemberProof,
    },
    /// Mint an NFT over a member and bind it. Signed by the member's owner.
    MintMemberNft {
        /// The volume.
        volume: ObjectKey,
        /// The member and its path to the volume's root.
        member: MemberProof,
        /// `NftMeta`, as an `NftMint` carries it.
        meta: Vec<u8>,
    },
    /// Bind an NFT to a member that holds the content the NFT names. Signed
    /// by the NFT's owner, who is the member's owner as well.
    BindMemberNft {
        /// The NFT.
        nft: NftId,
        /// The volume.
        volume: ObjectKey,
        /// The member and its path to the volume's root.
        member: MemberProof,
    },
    /// Move the live members of a volume to a new one once less than half
    /// of its bytes are live. Signed and paid by the volume's owner; what
    /// the old volume did not spend comes back when it goes.
    CompactVolume {
        /// The volume.
        old: ObjectKey,
        /// The new volume's object record.
        record: ObjectRecord,
        /// The new volume's members, all together.
        members: MemberSet,
        /// The first leaves of the old volume, in table order.
        leaves: Vec<[u8; 32]>,
        /// The most the signer pays for storage, in atoms.
        max_fee: Option<u64>,
    },
    /// Show the next leaves of a volume being compacted. Signed by its
    /// owner.
    ContinueCompaction {
        /// The old volume.
        old: ObjectKey,
        /// The next leaves, in table order.
        leaves: Vec<[u8; 32]>,
    },
    /// Open an upload ticket: its atoms are locked for one gateway.
    OpenUploadTicket {
        /// Its terms.
        terms: TicketTerms,
        /// The signer's nonce, filled by the executor: the ticket's id
        /// binds it.
        nonce: u64,
    },
    /// Close a ticket with the last total its uploader signed; the rest
    /// goes back. Signed by the gateway.
    CloseUploadTicket {
        /// The ticket.
        ticket: [u8; 32],
        /// The total.
        claim: TicketClaim,
        /// The uploader's account policy keys.
        keys: Vec<u8>,
        /// The uploader's signature over [`TicketClaim::digest`].
        signature: Vec<u8>,
    },
    /// Propose `new`, a shorter QR video of the same public content the
    /// signer registered, for `old`. Locks a bond. Signed by anyone.
    ReencodeObject {
        /// The object that stands.
        old: ObjectKey,
        /// The shorter one.
        new: ObjectKey,
        /// The most the signer locks, in atoms.
        max_bond: u64,
    },
    /// A committee member opened `new` and says whether it is the content of
    /// `old`. Signed by the member.
    VoteReencode {
        /// The object that stands.
        old: ObjectKey,
        /// The shorter one the member opened.
        new: ObjectKey,
        /// Whether the content came back.
        accept: bool,
    },
    /// Say that the object accepted for `old` does not open: a second
    /// committee looks. Locks half the bond. Signed by anyone.
    ChallengeReencode {
        /// The object that stands.
        old: ObjectKey,
        /// The most the signer locks, in atoms.
        max_deposit: u64,
    },
    /// The owner wrote a sealed object again: `new` stands for `old`, which
    /// is kept for a probation. Signed by the owner of both.
    ReencodeSealed {
        /// The sealed object.
        old: ObjectKey,
        /// The sealed object that stands for it.
        new: ObjectKey,
    },
    /// Take a `ReencodeSealed` back: `old` stands again. Signed by its owner.
    RollbackReencode {
        /// The sealed object that was written again.
        old: ObjectKey,
    },
    /// Publish the keys a ticket board member signs a season with, one a
    /// class. Signed by the member.
    RegisterTicketKeys {
        /// The season.
        season: u16,
        /// Eight keys of 96 bytes, in the order of the classes.
        keys: Vec<u8>,
        /// Eight proofs of 48 bytes that the member holds their secrets.
        proofs: Vec<u8>,
    },
    /// Say what carrying and keeping should cost from the next season on.
    /// Signed by a validator.
    VoteTicketPrice {
        /// The prices.
        price: Price,
        /// The signer's stake, filled by the executor.
        stake: u64,
        /// The stake of every validator, filled by the executor.
        electorate: u64,
    },
    /// Buy tickets nobody can read: a board signs these points and sees
    /// whom none of them names. Signed by the buyer.
    BuyTickets {
        /// The running season.
        season: u16,
        /// The class.
        class: u8,
        /// One to 64 points of 48 bytes.
        blinded: Vec<u8>,
        /// The most the signer pays, in atoms.
        #[serde(default)]
        max_fee: Option<u64>,
        /// The signer's nonce, filled by the executor: the purchase's id
        /// binds it.
        nonce: u64,
    },
    /// Sign purchases. Signed by a member of their season's board.
    AnswerTickets {
        /// Each purchase with one signature of 48 bytes a point, in their
        /// order. One that was settled meanwhile is passed over.
        answers: Vec<([u8; 32], Vec<u8>)>,
    },
    /// Record a sealed volume for 90 days, paid by the signer: its NFT is
    /// minted to the signer and bound, and its catalog tag is written, all
    /// in this one step. The class gives every other field of the record,
    /// so none of them can tell one volume from another. A volume paid with
    /// a blind ticket needs no transaction.
    RegisterSealedVolume {
        /// The class.
        class: SealedClass,
        /// What the class does not give.
        record: VolumeRecord,
        /// The most the signer pays, in atoms.
        #[serde(default)]
        max_fee: Option<u64>,
    },
    /// Hand a sealed NFT on: 32 bytes that name neither it nor who has it
    /// now. An account does this once. Signed by who has it.
    MoveSealedNft {
        /// The digest of the next state.
        next: [u8; 32],
    },
    /// Take a sealed NFT out onto the chain, with the birth epoch of the
    /// volume it was born in. Signed by who has it.
    IssueSealedNft {
        /// The NFT of the volume it was born in.
        volume_nft: u64,
        /// The sealed NFT's id.
        item: [u8; 32],
        /// Its birth proof.
        proof: Vec<u8>,
        /// Every owner it had with the blind of its state, the first first.
        moves: Vec<([u8; 32], [u8; 16])>,
        /// A live object of the signer the new NFT names.
        object: ObjectKey,
    },
}

/// What an applied transaction did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// Registration outcome.
    Registered(Registered),
    /// Shares confirmed.
    Acked(usize),
    /// Proofs accepted.
    Proved(usize),
    /// A lost holder reclaimed this many shares.
    Reclaimed(usize),
    /// NFT bound; it paid nothing.
    Bound,
    /// A delete or a burn began a handover; the fee it paid into the
    /// object's endowment.
    HandedOver(u64),
    /// Reference burned; `true` when the object was deleted.
    Burned(bool),
    /// Object deleted by its owner.
    Deleted,
    /// New expiry epoch.
    Renewed(u64),
    /// Decline recorded.
    Declined,
    /// Unlinkable view grant recorded.
    GrantIssued,
    /// View grant revoked; its capsule is no longer served.
    GrantRevoked,
    /// Social delete shredded grants and burned the NFT reference.
    SociallyDeleted(ShredOutcome),
    /// Shares voluntarily released for reassignment without penalty.
    Released(usize),
    /// Object atomically replaced with a new commitment for the same `ContentId`.
    Replaced(ObjectKey),
    /// On-chain paid fallback view receipt recorded.
    PaidFallbackView,
    /// The wallet catalog pointer moved.
    CatalogSet,
    /// A pointer moved.
    PointerSet,
    /// The NFT moved; the object it named before.
    NftMoved(ObjectKey),
    /// A board key was seated.
    BoardKeySeated,
    /// A board grant was consumed; the fee to escrow.
    GrantConsumed(u64),
    /// A release report paid this many atoms from the grant's escrow.
    ReleaseReported(u64),
    /// A retirement completed; the burning NFT it deleted and its holder.
    RetireCompleted(Option<(NftId, Address)>),
    /// A Polen sale step; the atoms it moves through the sale escrow.
    SaleMoved(crate::data_market::sale::SaleFlow),
    /// A party record was registered or renewed; the fee it paid.
    PartyPaid(u64),
    /// A party record was confirmed or left, or a party NFT bound or
    /// unbound.
    PartyMoved,
    /// Public content taken down: objects deleted now, objects kept for
    /// their dependents until those are gone.
    TakenDown {
        /// Objects deleted now.
        deleted: usize,
        /// Objects retiring.
        retiring: usize,
    },
    /// NFT bound to another account's public object; the share it paid
    /// into that object's endowment.
    BoundPaying(u64),
    /// An epoch's first shares were acknowledged: the number of objects.
    EpochAcked(usize),
    /// A segment's audit was asked for; the fee it pays into the Custody
    /// Endowment.
    AuditRequested(u64),
    /// A member was deleted or an NFT bound to one, or leaves were shown.
    MemberMoved,
    /// A ticket was opened: its id and the atoms it locks.
    TicketOpened([u8; 32], u64),
    /// A re-encoding was proposed or challenged: the atoms it locks.
    ReencodeLocked(u64),
    /// A committee member's vote was counted.
    ReencodeVoted,
    /// A sealed object was written again, or that was taken back.
    SealedReencoded,
    /// A ticket was closed; what it pays.
    TicketClosed(TicketPayout),
    /// A board member published its keys or answered a purchase, or a
    /// validator voted on the price.
    TicketStep,
    /// Blind tickets were paid for: the purchase and its price.
    TicketsBought([u8; 32], u64),
    /// A sealed volume was recorded, and what it paid.
    SealedVolumeStored(ObjectKey, u64),
    /// A sealed NFT was moved or issued.
    SealedMoved,
}

impl BudTx {
    /// The gateway this transaction of `signer` pays its share of the fee:
    /// the one that served the upload, unless that is the signer itself.
    #[must_use]
    pub(crate) fn paid_gateway(&self, signer: &Address) -> Option<Address> {
        match self {
            Self::RegisterObject { gateway, .. }
            | Self::RegisterMap { gateway, .. }
            | Self::RegisterVolume { gateway, .. } => {
                gateway.filter(|g| *g != [0u8; 32] && g != signer)
            }
            _ => None,
        }
    }
}

/// Apply a transaction governance decided: a passed two-lane vote with LDF
/// finality. Only [`BudTx::Takedown`] runs here.
///
/// # Errors
///
/// [`RegistryError::BadRecord`] for sealed content or a transaction that is
/// not a governance action.
pub fn apply_governance(
    registry: &mut BudRegistry,
    tx: &BudTx,
    epoch: u64,
) -> Result<Applied, RegistryError> {
    match tx {
        BudTx::Takedown { content } => {
            if content.kind != super::content_id::ContentIdKind::Public {
                return Err(RegistryError::BadRecord(
                    "only public content is taken down",
                ));
            }
            let (deleted, retiring) = registry.takedown(&content.digest, epoch);
            Ok(Applied::TakenDown {
                deleted: deleted.len(),
                retiring: retiring.len(),
            })
        }
        _ => Err(RegistryError::BadRecord("not a governance action")),
    }
}

/// Apply one transaction signed by `signer` at `epoch`.
///
/// # Errors
///
/// The [`RegistryError`] of the refused step; the registry is unchanged.
pub fn apply(
    registry: &mut BudRegistry,
    signer: Address,
    tx: BudTx,
    epoch: u64,
) -> Result<Applied, RegistryError> {
    apply_with_validators_and_nft_owner(
        registry,
        signer,
        tx,
        (crate::core::transaction::DEFAULT_CHAIN_ID, epoch),
        &std::collections::BTreeMap::new(),
        None,
        &crate::crypto::scheme::SchemeStatusRegistry::refusing_all(),
    )
}

/// Apply a transaction whose custody proofs travel in its witness. `None`
/// for `proofs` replays a block whose witness was pruned after finality: the
/// validators that finalized it checked the proofs, and the state root
/// checks the replay. `None` back: `tx` takes no such witness.
///
/// # Errors
///
/// The [`RegistryError`] of the refused step; the registry is unchanged.
pub fn apply_with_witness(
    registry: &mut BudRegistry,
    signer: &Address,
    tx: &BudTx,
    proofs: Option<&[CustodyProof]>,
    epoch: u64,
) -> Option<Result<Applied, RegistryError>> {
    match tx {
        BudTx::CustodyAnswers { answers, .. } => Some(
            registry
                .answer_audits(signer, answers, proofs, epoch)
                .map(Applied::Proved),
        ),
        BudTx::ReclaimHolder { .. } => Some(
            registry
                .reclaim_holder(signer, proofs)
                .map(Applied::Reclaimed),
        ),
        _ => None,
    }
}

/// Apply one transaction signed by `signer` at `epoch` on `chain_id`,
/// supplying the active consensus disabled signature profile validator key directory and, for
/// `BindNft`, the chain-verified owner of the referenced NFT id.
///
/// `ReplaceObject` attestations are verified against the digest for
/// `chain_id`: a quorum signed for one network is refused on any
/// other network that shares the same validators and object keys. Callers
/// without access to `AccountState::nft_registry` pass `None`, so `BindNft`
/// fails closed instead of recording an unverified caller-chosen id.
///
/// # Errors
///
/// The [`RegistryError`] of the refused step; the registry is unchanged.
pub(crate) fn apply_with_validators_and_nft_owner(
    registry: &mut BudRegistry,
    signer: Address,
    tx: BudTx,
    (chain_id, epoch): (u64, u64),
    validator_keys: &std::collections::BTreeMap<Address, Vec<u8>>,
    verified_nft_owner: Option<Address>,
    schemes: &crate::crypto::scheme::SchemeStatusRegistry,
) -> Result<Applied, RegistryError> {
    registry.begin_fees(tx.paid_gateway(&signer).is_some());
    apply_split(
        registry,
        signer,
        tx,
        (chain_id, epoch),
        validator_keys,
        verified_nft_owner,
        schemes,
    )
}

fn apply_split(
    registry: &mut BudRegistry,
    signer: Address,
    tx: BudTx,
    (chain_id, epoch): (u64, u64),
    validator_keys: &std::collections::BTreeMap<Address, Vec<u8>>,
    verified_nft_owner: Option<Address>,
    schemes: &crate::crypto::scheme::SchemeStatusRegistry,
) -> Result<Applied, RegistryError> {
    match tx {
        BudTx::RegisterObject {
            record,
            lifetime_epochs,
            ..
        } => registry
            .register_object(signer, record, epoch, lifetime_epochs)
            .map(Applied::Registered),
        // An acknowledgement that acknowledges nothing - from an account that
        // holds no share, or one already acknowledged - is refused, so it
        // pays no fee for an empty write.
        BudTx::CustodyAck { object } => match registry.ack(&object, &signer)? {
            0 => Err(RegistryError::NotAuthorized),
            n => Ok(Applied::Acked(n)),
        },
        BudTx::CustodyProofBatch { proofs } => registry
            .submit_proofs(&signer, &proofs, epoch)
            .map(Applied::Proved),
        BudTx::ReclaimShare { object, proofs } => registry
            .reclaim(&signer, &object, &proofs)
            .map(Applied::Reclaimed),
        BudTx::CustodyAckEpoch { epoch, except } => registry
            .ack_epoch(&signer, epoch, except)
            .map(Applied::EpochAcked),
        // Their proofs are in the witness: the executor hands them over
        // through [`apply_with_witness`].
        BudTx::CustodyAnswers { .. } | BudTx::ReclaimHolder { .. } => Err(RegistryError::BadProof),
        BudTx::RequestAudit {
            object,
            segment,
            max_fee,
        } => {
            let fee = registry.request_fee(&object, segment)?;
            if fee > max_fee {
                return Err(RegistryError::BadRecord(
                    "the audit costs more than the signed bound",
                ));
            }
            registry.request_audit(&object, segment)?;
            Ok(Applied::AuditRequested(fee))
        }
        BudTx::BindNft { nft, object } => {
            // A reference to another account's public object pays its
            // share into that object's endowment.
            let fee = registry.reference_fee(&signer, &object, epoch)?;
            registry.bind_nft(nft, signer, verified_nft_owner, &object)?;
            registry.deposit_fee(&object, fee);
            Ok(if fee == 0 {
                Applied::Bound
            } else {
                Applied::BoundPaying(fee)
            })
        }
        BudTx::BurnReference { nft } => {
            let key = registry.nft_object(&nft);
            let fee = key.map_or(0, |k| registry.handover_fee(&k, &signer, Some(&nft)));
            let deleted = registry.burn_reference(&nft, &signer, epoch)?;
            match key {
                Some(k) if fee > 0 => {
                    registry.deposit_fee(&k, fee);
                    Ok(Applied::HandedOver(fee))
                }
                _ => Ok(Applied::Burned(deleted)),
            }
        }
        BudTx::DeleteObject { object } => {
            let fee = registry.handover_fee(&object, &signer, None);
            registry.delete_object(&object, &signer, epoch)?;
            if fee > 0 {
                registry.deposit_fee(&object, fee);
                Ok(Applied::HandedOver(fee))
            } else {
                Ok(Applied::Deleted)
            }
        }
        BudTx::RenewObject {
            object,
            extra_epochs,
            ..
        } => registry.renew(&object, extra_epochs).map(Applied::Renewed),
        BudTx::DeclineContent { content } => registry
            .decline(signer, &content, epoch)
            .map(|()| Applied::Declined),
        // A takedown is a governance decision, never a signed transaction.
        BudTx::Takedown { .. } => Err(RegistryError::NotAuthorized),
        BudTx::IssueViewGrant {
            nft,
            grant_nonce,
            row,
            capsule,
        } => registry
            .issue_view_grant(&nft, &grant_nonce, &signer, (row, &capsule), epoch)
            .map(|()| Applied::GrantIssued),
        BudTx::RevokeViewGrant {
            grant_tag,
            revoke_secret,
        } => registry
            .revoke_view_grant(&grant_tag, &revoke_secret)
            .map(|()| Applied::GrantRevoked),
        BudTx::SocialDelete { nft, grant_shreds } => registry
            .social_delete(&nft, &signer, &grant_shreds, epoch)
            .map(Applied::SociallyDeleted),
        BudTx::ReleaseShares {
            object,
            segment,
            lower_quota_bytes,
        } => registry
            .release_shares(&signer, &object, segment, lower_quota_bytes, epoch)
            .map(Applied::Released),
        BudTx::ReplaceObject {
            old_object,
            new_record,
            attestations,
            proposer_stake,
        } => registry
            .replace_object(
                (signer, proposer_stake),
                &old_object,
                new_record,
                &attestations,
                (chain_id, epoch, validator_keys, schemes),
            )
            .map(Applied::Replaced),
        BudTx::PayFallbackView {
            object,
            receipt_id,
            amount_atoms,
        } => registry
            .record_paid_view(signer, object, receipt_id, amount_atoms, epoch)
            .map(|()| Applied::PaidFallbackView),
        BudTx::MoveNft { nft, object, .. } => registry
            .move_nft(nft, signer, verified_nft_owner, &object)
            .map(Applied::NftMoved),
        BudTx::SetCatalog { tag, object } => registry
            .set_catalog(tag, signer, &object, epoch)
            .map(|()| Applied::CatalogSet),
        BudTx::SetPointer { tag, object, prev } => registry
            .set_pointer(tag, signer, &object, prev, epoch)
            .map(|()| Applied::PointerSet),
        BudTx::RegisterBoardKey { kem_public, lane } => registry
            .register_board_key(signer, lane, kem_public)
            .map(|()| Applied::BoardKeySeated),
        BudTx::ConsumeGrant {
            grant_tag,
            ephemeral_public,
            fee_atoms,
            height,
        } => registry
            .consume_grant(
                signer,
                &grant_tag,
                ephemeral_public,
                (fee_atoms, height, epoch),
            )
            .map(|()| Applied::GrantConsumed(fee_atoms)),
        BudTx::ReportRelease { grant_tag } => registry
            .report_release(&signer, &grant_tag, epoch)
            .map(Applied::ReleaseReported),
        BudTx::CompleteRetire { object, evidence } => registry
            .complete_retire(&object, &evidence, epoch)
            .map(Applied::RetireCompleted),
        BudTx::ListForSale {
            nft,
            object,
            price_atoms,
            key_digest,
            receive_key,
            board_grant,
            bond_atoms,
            preview,
        } => {
            use crate::data_market::sale::{ListingTerms, SaleMode};
            let (mode, nonce) = match board_grant {
                Some((grant_tag, nonce)) if receive_key.is_empty() => {
                    (SaleMode::Board { grant_tag }, Some(nonce))
                }
                None => (SaleMode::Online { receive_key }, None),
                Some(_) => {
                    return Err(RegistryError::BadRecord(
                        "a listing is online or through the board, not both",
                    ))
                }
            };
            let terms = ListingTerms {
                object,
                price_atoms,
                key_digest,
                mode,
                bond_atoms,
                preview,
            };
            registry
                .list_for_sale(&signer, &nft, terms, nonce, epoch)
                .map(|(_, flow)| Applied::SaleMoved(flow))
        }
        BudTx::BuySale {
            listing,
            encapsulated,
        } => registry
            .buy_sale(&signer, &listing, encapsulated, epoch)
            .map(|(_, flow)| Applied::SaleMoved(flow)),
        BudTx::AnswerSale { sale, masked_key } => registry
            .answer_sale(&signer, &sale, masked_key, epoch)
            .map(|()| Applied::SaleMoved(crate::data_market::sale::SaleFlow::default())),
        BudTx::DisputeSale { sale, seed } => registry
            .dispute_sale(&signer, &sale, &seed, epoch)
            .map(Applied::SaleMoved),
        BudTx::CloseSale { sale } => registry.close_sale(&sale, epoch).map(Applied::SaleMoved),
        BudTx::Delist { listing } => registry
            .delist_sale(&signer, &listing)
            .map(Applied::SaleMoved),
        BudTx::CustodyAckBatch { objects } => {
            registry.ack_batch(&objects, &signer).map(Applied::Acked)
        }
        BudTx::RegisterMap {
            record,
            bases,
            parts,
            lifetime_epochs,
            ..
        } => registry
            .register_map(signer, record, &bases, &parts, epoch, lifetime_epochs)
            .map(Applied::Registered),
        BudTx::RegisterFilm {
            record,
            sources,
            head,
            lifetime_epochs,
            ..
        } => registry
            .register_film(signer, record, &sources, &head, epoch, lifetime_epochs)
            .map(Applied::Registered),
        BudTx::RegisterOuter {
            record,
            outer_of,
            parity,
            ..
        } => registry
            .register_outer(signer, &outer_of, parity, record, epoch)
            .map(Applied::Registered),
        BudTx::RegisterPartyRecord {
            session_id,
            parties,
            heads,
            lifetime_epochs,
        } => {
            let validators: std::collections::BTreeSet<Address> =
                validator_keys.keys().copied().collect();
            let claim = super::registry::PartyClaim {
                session_id: &session_id,
                parties: &parties,
                heads: &heads,
                lifetime_epochs,
            };
            registry
                .register_party_record(signer, &claim, &validators, epoch)
                .map(Applied::PartyPaid)
        }
        BudTx::ConfirmPartyRecord { record } => registry
            .confirm_party_record(&signer, &record, epoch)
            .map(|()| Applied::PartyMoved),
        BudTx::BindPartyNft { nft, record } => registry
            .bind_party_nft(signer, verified_nft_owner, nft, &record)
            .map(|()| Applied::PartyMoved),
        BudTx::UnbindPartyNft { nft } => registry
            .unbind_party_nft(&signer, &nft)
            .map(|()| Applied::PartyMoved),
        BudTx::RenewPartyRecord {
            record,
            extra_epochs,
        } => registry
            .renew_party_record(&signer, &record, extra_epochs)
            .map(Applied::PartyPaid),
        BudTx::LeavePartyRecord { record } => registry
            .leave_party_record(&signer, &record)
            .map(|()| Applied::PartyMoved),
        BudTx::RegisterVolume {
            record,
            members,
            lifetime_epochs,
            ..
        } => registry
            .register_volume(signer, record, members, epoch, lifetime_epochs)
            .map(Applied::Registered),
        BudTx::DeleteMember { volume, member } => registry
            .delete_member(&volume, &signer, &member)
            .map(|()| Applied::MemberMoved),
        BudTx::BindMemberNft {
            nft,
            volume,
            member,
        } => registry
            .bind_member_nft(nft, signer, verified_nft_owner, &volume, &member)
            .map(|()| Applied::MemberMoved),
        // The NFT is minted first, so the executor runs it as a bind.
        BudTx::MintMemberNft { .. } => Err(RegistryError::NotAuthorized),
        BudTx::CompactVolume {
            old,
            record,
            members,
            leaves,
            ..
        } => registry
            .compact_volume(signer, &old, record, members, &leaves, epoch)
            .map(Applied::Registered),
        BudTx::ContinueCompaction { old, leaves } => registry
            .continue_compaction(&signer, &old, &leaves)
            .map(|()| Applied::MemberMoved),
        BudTx::OpenUploadTicket { terms, nonce } => registry
            .open_ticket(signer, nonce, terms, epoch)
            .map(|id| Applied::TicketOpened(id, terms.max_fee)),
        BudTx::CloseUploadTicket { ticket, claim, .. } => registry
            .close_ticket(&signer, &ticket, claim)
            .map(Applied::TicketClosed),
        BudTx::ReencodeObject { old, new, max_bond } => {
            if registry.reencode_quote(&signer, &old, &new)?.bond > max_bond {
                return Err(RegistryError::Reencode(
                    "the bond is above the signed bound",
                ));
            }
            registry
                .reencode_object(signer, &old, &new)
                .map(Applied::ReencodeLocked)
        }
        BudTx::VoteReencode { old, new, accept } => registry
            .vote_reencode(&signer, &old, &new, accept)
            .map(|()| Applied::ReencodeVoted),
        BudTx::ChallengeReencode { old, max_deposit } => {
            if registry.challenge_deposit(&old)? > max_deposit {
                return Err(RegistryError::Reencode(
                    "the deposit is above the signed bound",
                ));
            }
            registry
                .challenge_reencode(signer, &old)
                .map(Applied::ReencodeLocked)
        }
        BudTx::ReencodeSealed { old, new } => registry
            .reencode_sealed(&signer, &old, &new)
            .map(|()| Applied::SealedReencoded),
        BudTx::RollbackReencode { old } => registry
            .rollback_reencode(&signer, &old)
            .map(|()| Applied::SealedReencoded),
        BudTx::RegisterTicketKeys {
            season,
            keys,
            proofs,
        } => registry
            .register_ticket_keys((chain_id, epoch), &signer, season, keys, &proofs)
            .map(|()| Applied::TicketStep),
        BudTx::VoteTicketPrice {
            price,
            stake,
            electorate,
        } => registry
            .vote_ticket_price(signer, price, (stake, electorate), epoch)
            .map(|()| Applied::TicketStep),
        BudTx::BuyTickets {
            season,
            class,
            blinded,
            nonce,
            ..
        } => registry
            .buy_tickets((signer, nonce), (season, class), blinded, epoch)
            .map(|(id, atoms)| Applied::TicketsBought(id, atoms)),
        BudTx::AnswerTickets { answers } => registry
            .answer_tickets(&signer, answers)
            .map(|()| Applied::TicketStep),
        BudTx::RegisterSealedVolume { class, record, .. } => registry
            .register_sealed_volume(signer, class, &record, epoch)
            .map(|(key, fee)| Applied::SealedVolumeStored(key, fee)),
        BudTx::MoveSealedNft { next } => registry
            .move_sealed_nft(signer, next, epoch)
            .map(|()| Applied::SealedMoved),
        // The executor checks the history against the NFT registry and marks
        // the owner itself.
        BudTx::IssueSealedNft { .. } => Err(RegistryError::NotAuthorized),
    }
}

#[cfg(test)]
mod tests {
    use super::super::limits::{BudLimits, Profile};
    use super::super::pipeline::prepare_public_upload;
    use super::*;

    const P: Profile = Profile {
        id: 0,
        qr_version: 40,
        symbol_size: 128,
        fps: 10,
        k_max: 16,
    };

    fn register_tx() -> (BudTx, ObjectKey) {
        let space = super::super::pipeline::committed_symbols(
            &P,
            &super::super::params::BudParams::default(),
        )
        .unwrap();
        let up = prepare_public_upload(b"via the door", &P, &BudLimits::default(), space).unwrap();
        let key = up.record.commitment;
        (
            BudTx::RegisterObject {
                record: up.record,
                lifetime_epochs: 50,
                gateway: None,
                max_fee: None,
                ticket: None,
            },
            key,
        )
    }

    #[test]
    fn the_door_applies_the_object_lifecycle() {
        let mut r = BudRegistry::with_full_custodians(4);
        let (tx, key) = register_tx();
        assert_eq!(
            apply(&mut r, [1; 32], tx, 0),
            Ok(Applied::Registered(Registered::New(key)))
        );
        r.place_pending(0);
        // Four Full custodians, f = 1: every one holds a share.
        for h in 0..4u8 {
            assert_eq!(
                apply(&mut r, [10 + h; 32], BudTx::CustodyAck { object: key }, 3),
                Ok(Applied::Acked(1))
            );
        }
        let empty_keys = std::collections::BTreeMap::new();
        // Direct `apply` carries no verified NFT owner and must fail closed.
        assert_eq!(
            apply(
                &mut r,
                [2; 32],
                BudTx::BindNft {
                    nft: [7; 32],
                    object: key
                },
                1
            ),
            Err(RegistryError::NotAuthorized)
        );
        // A binding to another account's public object pays its share.
        let share = r.reference_fee(&[2; 32], &key, 1).unwrap();
        assert!(share > 0);
        assert_eq!(
            apply_with_validators_and_nft_owner(
                &mut r,
                [2; 32],
                BudTx::BindNft {
                    nft: [7; 32],
                    object: key
                },
                (crate::core::transaction::DEFAULT_CHAIN_ID, 1),
                &empty_keys,
                Some([2; 32]),
                &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
            ),
            Ok(Applied::BoundPaying(share))
        );
        assert_eq!(
            apply(
                &mut r,
                [9; 32],
                BudTx::RenewObject {
                    object: key,
                    extra_epochs: 5,
                    max_fee: None,
                },
                2
            ),
            Ok(Applied::Renewed(55))
        );
        // Only the NFT holder burns.
        let before = r.state_root();
        assert_eq!(
            apply(&mut r, [3; 32], BudTx::BurnReference { nft: [7; 32] }, 3),
            Err(RegistryError::NotAuthorized)
        );
        assert_eq!(r.state_root(), before, "a refusal writes nothing");
        assert_eq!(
            apply_with_validators_and_nft_owner(
                &mut r,
                [1; 32],
                BudTx::BindNft {
                    nft: [8; 32],
                    object: key
                },
                (crate::core::transaction::DEFAULT_CHAIN_ID, 3),
                &empty_keys,
                Some([1; 32]),
                &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
            ),
            Ok(Applied::Bound)
        );
        // A holder burns its own reference; the owner's object stays.
        assert_eq!(
            apply(&mut r, [2; 32], BudTx::BurnReference { nft: [7; 32] }, 3),
            Ok(Applied::Burned(false))
        );
        assert!(r.object(&key).is_some());
        // The owner burning the last reference deletes the object.
        assert_eq!(
            apply(&mut r, [1; 32], BudTx::BurnReference { nft: [8; 32] }, 3),
            Ok(Applied::Burned(true))
        );
        assert_eq!(r.tombstone(&key), Some(3));
    }

    #[test]
    fn the_door_deletes_an_object_by_its_owner_only() {
        let mut r = BudRegistry::with_full_custodians(4);
        let (tx, key) = register_tx();
        assert_eq!(
            apply(&mut r, [1; 32], tx, 0),
            Ok(Applied::Registered(Registered::New(key)))
        );
        // A third party cannot delete the owner's object.
        assert_eq!(
            apply(&mut r, [2; 32], BudTx::DeleteObject { object: key }, 1),
            Err(RegistryError::NotAuthorized)
        );
        assert!(r.object(&key).is_some());
        // The owner deletes it outright.
        assert_eq!(
            apply(&mut r, [1; 32], BudTx::DeleteObject { object: key }, 2),
            Ok(Applied::Deleted)
        );
        assert!(r.object(&key).is_none());
        // Deletion is final.
        assert_eq!(
            apply(&mut r, [1; 32], BudTx::DeleteObject { object: key }, 3),
            Err(RegistryError::UnknownObject)
        );
    }

    #[test]
    fn transactions_round_trip_through_the_wire_codec() {
        use super::super::custody::{prove, symbol_leaf};
        let (tx, key) = register_tx();
        let leaves = vec![(0u32, symbol_leaf(&[1u8; 100]))];
        let proof = prove(0, &leaves, 0, &[1u8; 100], 1).unwrap();
        for t in [
            tx,
            BudTx::CustodyProofBatch {
                proofs: vec![(key, proof)],
            },
        ] {
            let bytes = bincode::serialize(&t).unwrap();
            let back: BudTx = bincode::deserialize(&bytes).unwrap();
            assert_eq!(back, t);
            let json = serde_json::to_string(&t).unwrap();
            assert_eq!(serde_json::from_str::<BudTx>(&json).unwrap(), t);
        }
    }

    #[test]
    fn registration_waits_for_four_full_custodians() {
        let mut r = BudRegistry::with_full_custodians(3);
        let (tx, _) = register_tx();
        let before = r.state_root();
        assert_eq!(
            apply(&mut r, [1; 32], tx, 0),
            Err(RegistryError::NotEnoughHolders { full: 3, needed: 4 })
        );
        assert_eq!(r.state_root(), before);
    }

    #[test]
    fn only_a_lost_holder_reclaims() {
        let mut r = BudRegistry::with_full_custodians(4);
        let (tx, key) = register_tx();
        apply(&mut r, [1; 32], tx, 0).unwrap();
        r.place_pending(0);
        r.ack_all(&key);
        assert!(matches!(
            apply(
                &mut r,
                [10; 32],
                BudTx::ReclaimShare {
                    object: key,
                    proofs: Vec::new()
                },
                4
            ),
            Err(RegistryError::BadRepair(_))
        ));
    }

    #[test]
    fn bind_nft_requires_live_socialfi_nft_ownership() {
        let mut nfts = crate::socialfi::NftRegistry::new();
        let alice = crate::core::address::Address([0x11; 32]);
        let bob = crate::core::address::Address([0x22; 32]);
        let minted_id = nfts
            .mint(
                alice,
                crate::socialfi::NftMint::public(
                    [0xAA; 32],
                    crate::bud::ContentId::from_public_digest([0xAA; 32], 0),
                    None,
                ),
                1,
            )
            .unwrap();
        let derived = crate::socialfi::derive_bud_nft_id(minted_id);
        let unminted = crate::socialfi::derive_bud_nft_id(999);

        assert!(nfts.signer_owns_bud_nft_id(&alice, &derived));
        assert!(!nfts.signer_owns_bud_nft_id(&bob, &derived));
        assert!(!nfts.signer_owns_bud_nft_id(&alice, &unminted));

        let mut r = BudRegistry::with_full_custodians(4);
        let (tx, key) = register_tx();
        apply(&mut r, alice.0, tx, 0).unwrap();

        let keys = std::collections::BTreeMap::new();
        let bob_owner = nfts.signer_owns_bud_nft_id(&bob, &derived).then_some(bob.0);
        assert_eq!(
            apply_with_validators_and_nft_owner(
                &mut r,
                bob.0,
                BudTx::BindNft {
                    nft: derived,
                    object: key,
                },
                (crate::core::transaction::DEFAULT_CHAIN_ID, 1),
                &keys,
                bob_owner,
                &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
            ),
            Err(RegistryError::NotAuthorized)
        );
        let unminted_owner = nfts
            .signer_owns_bud_nft_id(&alice, &unminted)
            .then_some(alice.0);
        assert_eq!(
            apply_with_validators_and_nft_owner(
                &mut r,
                alice.0,
                BudTx::BindNft {
                    nft: unminted,
                    object: key,
                },
                (crate::core::transaction::DEFAULT_CHAIN_ID, 1),
                &keys,
                unminted_owner,
                &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
            ),
            Err(RegistryError::NotAuthorized)
        );
        let alice_owner = nfts
            .signer_owns_bud_nft_id(&alice, &derived)
            .then_some(alice.0);
        assert_eq!(
            apply_with_validators_and_nft_owner(
                &mut r,
                alice.0,
                BudTx::BindNft {
                    nft: derived,
                    object: key,
                },
                (crate::core::transaction::DEFAULT_CHAIN_ID, 1),
                &keys,
                alice_owner,
                &crate::crypto::scheme::SchemeStatusRegistry::genesis(),
            ),
            Ok(Applied::Bound)
        );
    }
}
