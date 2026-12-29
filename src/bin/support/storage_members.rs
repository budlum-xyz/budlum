//! `bud storage volume`: small objects that share one placed segment.
//!
//! Two ways lead into a volume. `put` hands a small open file to a gateway:
//! the wallet prepays the gateway with an upload ticket and signs a running
//! total for each file, so no transaction and no signature reaches the chain
//! per file. `batch` packs many of the wallet's own files into a volume the
//! wallet registers itself; there members may be sealed, and are unless
//! `--public` is given.
//!
//! A batch's first member is its manifest: the names and media types of the
//! others, sealed when they are. The catalog lists the volume, whose path is
//! the path of every member's content key, so the same words read the batch
//! back on another machine.

use super::{
    check_lifetime, parse_class, parse_key, unix_now, write_private, BudTx, CatalogEntry,
    CatalogOp, ContentKey, Durability, EntryVisibility, Lifetime, LifetimeArgs, Meter, Object,
    ObjectKey, Session, V5Signer, Value,
};
use budlum_core::bud::collection::Kept;
use budlum_core::bud::content_id::ContentId;
use budlum_core::bud::fees::fee_bound;
use budlum_core::bud::pipeline::prepare_volume;
use budlum_core::bud::registry::{ticket_id, TicketClaim, TicketTerms};
use budlum_core::bud::seal::{open_sealed_object, seal_object};
use budlum_core::bud::volume::{
    verify_member, MemberProof, MemberSet, OpenVolume, VolumeBuilder, ZstdBlocks,
};
use budlum_core::bud::volume_desk::MemberAnswer;
use budlum_core::socialfi::NftMeta;
use serde_json::json;
use std::path::{Path, PathBuf};

/// The media type the catalog lists a batch under.
pub(super) const BATCH_KIND: &str = "application/x-bud-volume";

/// `bud storage volume` subcommands.
#[derive(clap::Subcommand)]
pub(crate) enum VolumeAction {
    /// Prepay a gateway: lock atoms it may collect with the totals this
    /// wallet signs. What it does not collect comes back.
    Ticket {
        #[command(flatten)]
        signer: V5Signer,
        /// The gateway's address (`bud_storageGetTicket` names it later).
        #[arg(long, required = true)]
        gateway: String,
        /// Atoms locked.
        #[arg(long, required = true)]
        max_fee: u64,
        /// The most bytes the gateway takes on it.
        #[arg(long, default_value_t = 1 << 30)]
        max_bytes: u64,
        /// How many holders may vanish: kale, denge or yalin.
        #[arg(long, value_parser = parse_class, default_value = "kale")]
        class: Durability,
        /// The longest lifetime of what is stored on it.
        #[command(flatten)]
        lifetime: LifetimeArgs,
    },
    /// Hand small open files to the gateway of a ticket. Anyone reads them.
    Put {
        #[command(flatten)]
        signer: V5Signer,
        /// The ticket.
        #[arg(long, required = true)]
        ticket: String,
        #[command(flatten)]
        lifetime: LifetimeArgs,
        /// The most atoms one file may cost.
        #[arg(long)]
        max_price: Option<u64>,
        /// The files, each at most a mebibyte.
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Pack this wallet's own files into volumes it registers itself.
    Batch {
        #[command(flatten)]
        signer: V5Signer,
        /// The name the catalog lists the batch under.
        #[arg(long, required = true)]
        name: String,
        /// Pack the files in the open: anyone reads them.
        #[arg(long)]
        public: bool,
        /// How many holders may vanish: kale, denge or yalin.
        #[arg(long, value_parser = parse_class, default_value = "kale")]
        class: Durability,
        #[command(flatten)]
        lifetime: LifetimeArgs,
        /// Seconds to wait for the placement and the transactions.
        #[arg(long, default_value_t = 1800)]
        wait_secs: u64,
        /// The files, each at most a mebibyte (sealed: a little less).
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// List the members of a batch.
    Ls {
        #[command(flatten)]
        signer: V5Signer,
        /// The batch: catalog name or commitment.
        target: String,
    },
    /// Read one member into a file.
    Get {
        #[command(flatten)]
        signer: V5Signer,
        #[command(flatten)]
        member: MemberArgs,
        /// Where to write the bytes.
        #[arg(long, required = true)]
        out: PathBuf,
    },
    /// Delete one member: it is served no more.
    Delete {
        #[command(flatten)]
        signer: V5Signer,
        #[command(flatten)]
        member: MemberArgs,
    },
    /// Mint an NFT over one member.
    Mint {
        #[command(flatten)]
        signer: V5Signer,
        #[command(flatten)]
        member: MemberArgs,
    },
}

/// How a command names a member.
///
/// Convenience: the arguments of a member, which `src/bin/bud.rs` takes
/// through `storage_members`.
#[derive(clap::Args)]
pub struct MemberArgs {
    /// The content digest `put` printed.
    #[arg(long, conflicts_with_all = ["volume", "index", "file"], required_unless_present = "volume")]
    content: Option<String>,
    /// The volume: catalog name or commitment.
    #[arg(long)]
    volume: Option<String>,
    /// The member's place in the volume.
    #[arg(long, requires = "volume", conflicts_with = "file")]
    index: Option<u32>,
    /// The member's name in the batch's manifest.
    #[arg(long, requires = "volume")]
    file: Option<String>,
}

/// One line of a batch's manifest; the member after it in the table.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct Listed {
    pub(super) name: String,
    pub(super) len: u64,
    /// How a collection stores it; a batch stores the content itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) kept: Option<Kept>,
}

/// A member as a command reached it.
pub(super) struct Reached {
    pub(super) volume: ObjectKey,
    pub(super) proof: MemberProof,
    /// The bytes it stores: the content, or a sealed object.
    stored: Vec<u8>,
    /// The batch's content key, when the wallet's catalog names it.
    key: Option<ContentKey>,
}

/// Run a `bud storage volume` command.
pub(super) fn run(rpc_url: &str, action: &VolumeAction) -> Result<(), String> {
    match action {
        VolumeAction::Ticket {
            signer,
            gateway,
            max_fee,
            max_bytes,
            class,
            lifetime,
        } => {
            let mut s = Session::open(rpc_url, signer, 0)?;
            s.class = *class;
            let lifetime = lifetime.resolve(unix_now())?;
            open_ticket(&mut s, parse_key(gateway)?, *max_fee, *max_bytes, lifetime)
        }
        VolumeAction::Put {
            signer,
            ticket,
            lifetime,
            max_price,
            files,
        } => {
            let s = Session::open(rpc_url, signer, 0)?;
            let epochs = s.plan(1, lifetime.resolve(unix_now())?)?.lifetime_epochs;
            let ticket = parse_key(ticket)?;
            for file in files {
                put(&s, &ticket, file, epochs, *max_price)?;
            }
            Ok(())
        }
        VolumeAction::Batch {
            signer,
            name,
            public,
            class,
            lifetime,
            wait_secs,
            files,
        } => {
            let mut s = Session::open(rpc_url, signer, *wait_secs)?;
            s.class = *class;
            batch(&mut s, name, files, *public, lifetime.resolve(unix_now())?)
        }
        VolumeAction::Ls { signer, target } => {
            let s = Session::open(rpc_url, signer, 0)?;
            let batch = Batch::open(&s, target)?;
            for (i, listed) in (1u32..).zip(batch.manifest()?) {
                println!("{i}\t{}\t{}", listed.len, listed.name);
            }
            Ok(())
        }
        VolumeAction::Get {
            signer,
            member,
            out,
        } => {
            let s = Session::open(rpc_url, signer, 0)?;
            let content = reach(&s, member)?.played(&s)?;
            write_private(out, &content)?;
            println!("{} bytes to {}", content.len(), out.display());
            Ok(())
        }
        VolumeAction::Delete { signer, member } => {
            let mut s = Session::open(rpc_url, signer, 0)?;
            let m = reach(&s, member)?;
            super::collection::free_dependents(&mut s, &m)?;
            let hash = s.send_bud(BudTx::DeleteMember {
                volume: m.volume,
                member: m.proof.clone(),
            })?;
            s.wait_included(&[hash])?;
            println!(
                "deleted member {} of {}",
                m.proof.index,
                hex::encode(m.volume)
            );
            Ok(())
        }
        VolumeAction::Mint { signer, member } => {
            let mut s = Session::open(rpc_url, signer, 0)?;
            mint(&mut s, member)
        }
    }
}

fn open_ticket(
    s: &mut Session,
    gateway: [u8; 32],
    max_fee: u64,
    max_bytes: u64,
    lifetime: Lifetime,
) -> Result<(), String> {
    let terms = TicketTerms {
        max_bytes,
        lifetime_epochs: s.plan(1, lifetime)?.lifetime_epochs,
        class: s.class,
        gateway,
        max_fee,
    };
    let nonce = s.nonce()?;
    let owner = s.key.address().0;
    // The executor fills the nonce in; naming it here keeps what is signed
    // and what is run the same.
    let hash = s.send_bud(BudTx::OpenUploadTicket { terms, nonce })?;
    s.wait_included(&[hash])?;
    println!("ticket: {}", hex::encode(ticket_id(&owner, nonce)));
    Ok(())
}

/// Hand one file to the ticket's gateway.
fn put(
    s: &Session,
    ticket: &[u8; 32],
    file: &Path,
    lifetime_epochs: u64,
    max_price: Option<u64>,
) -> Result<(), String> {
    let content = read_small(file)?;
    let ticket_hex = hex::encode(ticket);
    let answer = s.call(
        "bud_storageGetTicket",
        json!({
            "ticket": ticket_hex,
            "len": content.len(),
            "lifetime_epochs": lifetime_epochs,
        }),
    )?;
    if answer.is_null() {
        return Err("no such ticket: it was closed, or never opened".into());
    }
    let number = |field: &str| {
        answer
            .get(field)
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("bud_storageGetTicket answered no `{field}`"))
    };
    let gateway = parse_key(
        answer
            .get("gateway")
            .and_then(Value::as_str)
            .ok_or("bud_storageGetTicket answered no `gateway`")?,
    )?;
    let (price, total, left) = (
        number("price")?,
        number("next_total")?,
        number("atoms_left")?,
    );
    if let Some(max) = max_price.filter(|max| price > *max) {
        return Err(format!(
            "{}: the gateway asks {price} atoms, more than --max-price {max}",
            file.display()
        ));
    }
    // The gateway names the total, this wallet remembers its own: a total
    // that grew by more than the price is not signed.
    let kept = s.state_dir.join(format!("ticket-{ticket_hex}"));
    let mine: u64 = std::fs::read_to_string(&kept)
        .ok()
        .and_then(|t| t.trim().parse().ok())
        .unwrap_or(0);
    if total > mine.saturating_add(price) {
        return Err(format!(
            "the gateway claims a total of {total} atoms and this wallet signed {mine}: not signed"
        ));
    }
    if total > left {
        return Err(format!(
            "the ticket holds {left} atoms and {total} are due: open another"
        ));
    }
    write_private(&kept, total.to_string().as_bytes())?;
    let chain_id = super::super::node_chain_id(&s.rpc)?;
    let digest = TicketClaim::Members(total).digest(chain_id, ticket, &gateway);
    // The account's policy is open: it sent the transaction the ticket is.
    let (keys, signature) = s.key.sign_ticket(chain_id, &digest, false)?;
    let taken = s.call(
        "bud_storagePutMember",
        json!({
            "ticket": ticket_hex,
            "content_hex": hex::encode(&content),
            "lifetime_epochs": lifetime_epochs,
            "signed_total": total,
            "keys_hex": hex::encode(keys),
            "signature_hex": hex::encode(signature),
        }),
    )?;
    let digest = hex::encode(ContentId::public(&content).digest);
    if taken.get("content_digest").and_then(Value::as_str) != Some(digest.as_str()) {
        return Err(format!("{}: the gateway took other bytes", file.display()));
    }
    println!("{digest}\t{price}\t{}", file.display());
    Ok(())
}

fn read_small(file: &Path) -> Result<Vec<u8>, String> {
    let max = budlum_core::bud::volume::DEFAULT_MEMBER_MAX_BYTES;
    let len = std::fs::metadata(file)
        .map_err(|e| format!("cannot read {}: {e}", file.display()))?
        .len();
    if len == 0 || len > max {
        return Err(format!(
            "{} is {len} bytes; a volume member has 1 to {max} (`bud storage put` takes the rest)",
            file.display()
        ));
    }
    std::fs::read(file).map_err(|e| format!("cannot read {}: {e}", file.display()))
}

fn batch(
    s: &mut Session,
    name: &str,
    files: &[PathBuf],
    public: bool,
    lifetime: Lifetime,
) -> Result<(), String> {
    let mut contents = Vec::with_capacity(files.len().saturating_add(1));
    let mut listed = Vec::with_capacity(files.len());
    for file in files {
        let content = read_small(file)?;
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| format!("{} has no file name", file.display()))?;
        if listed.iter().any(|l: &Listed| l.name == name) {
            return Err(format!("two files are named {name}"));
        }
        listed.push(Listed {
            name,
            len: content.len() as u64,
            kept: None,
        });
        contents.push(content);
    }
    pack(s, name, &listed, contents, public, lifetime).map(drop)
}

/// Register one volume of `contents`, its manifest before them, list it as
/// `name` and hand its shares out.
pub(super) fn pack(
    s: &mut Session,
    name: &str,
    listed: &[Listed],
    mut contents: Vec<Vec<u8>>,
    public: bool,
    lifetime: Lifetime,
) -> Result<ObjectKey, String> {
    contents.insert(0, serde_json::to_vec(listed).map_err(|e| e.to_string())?);
    let (mut cat, head) = s.load_catalog()?;
    if cat.view().entries.values().any(|e| e.name == name) {
        return Err(format!("the wallet already lists `{name}`"));
    }
    let index = cat.next_index(s.device);
    let key = s.root.content_key(s.device, index);
    let owner = s.key.address().0;
    let limits = *s.limits()?;
    let mut builder = VolumeBuilder::new(owner, true, &limits, Box::new(ZstdBlocks));
    for (i, content) in contents.iter().enumerate() {
        let stored = if public {
            content.clone()
        } else {
            // One key for the batch: the salt derives from the content, so
            // two members share a keystream only when they are the same.
            let salt = s.root.seal_salt(s.device, index, content);
            seal_object(content, &key, salt)
                .map_err(|e| format!("sealing: {e:?}"))?
                .encode()
                .map_err(|e| format!("sealing: {e:?}"))?
        };
        builder.push(owner, !public, &stored).map_err(|e| {
            match i.checked_sub(1).and_then(|i| listed.get(i)) {
                Some(l) => format!("{}: {e:?}; put the rest in another batch", l.name),
                None => format!("the manifest: {e:?}"),
            }
        })?;
    }
    let built = builder.finish().map_err(|e| format!("{e:?}"))?;
    let object_len = built
        .content
        .len()
        .saturating_add(usize::try_from(budlum_core::bud::volume::OBJECT_HEADER_ROOM).unwrap_or(0));
    let (plan, fee) = s.plan_volume(object_len as u64, built.set.count, lifetime)?;
    check_lifetime(&plan)?;
    let prepared = prepare_volume(&built.content, plan.space).map_err(|e| format!("{e:?}"))?;
    let object = prepared.record.commitment;
    println!(
        "{} {} files as {}, fee {fee} atoms",
        if public { "packing" } else { "sealing" },
        listed.len(),
        hex::encode(object),
    );
    super::composite_put::covers(fee, s.spendable()?)?;
    let hash = s.send_bud(BudTx::RegisterVolume {
        record: prepared.record.clone(),
        members: built.set,
        lifetime_epochs: plan.lifetime_epochs,
        gateway: None,
        max_fee: Some(fee_bound(fee)),
    })?;
    s.wait_included(&[hash])?;
    cat.append(
        s.device,
        CatalogOp::Add(CatalogEntry {
            device: s.device,
            index,
            object,
            name: name.to_owned(),
            kind: BATCH_KIND.to_owned(),
            visibility: EntryVisibility::Public,
            len: built.content.len() as u64,
            nft: None,
        }),
    )
    .map_err(|e| e.to_string())?;
    let mut pending = Vec::new();
    let catalog = s.commit_catalog(&cat, head, &mut pending)?;
    s.wait_included(&pending)?;
    s.deliver(&prepared, &object)?;
    s.finish_catalog(&catalog, head)?;
    println!("volume: {}", hex::encode(object));
    Ok(object)
}

/// A whole volume, read back and held to the chain.
pub(super) struct Batch {
    pub(super) object: ObjectKey,
    volume: OpenVolume,
    key: Option<ContentKey>,
}

impl Batch {
    pub(super) fn open(s: &Session, target: &str) -> Result<Self, String> {
        let view = s.load_catalog()?.0.view();
        let t = super::resolve(&view, target)?;
        let (set, owner) = s.member_set(&t.object)?;
        let content = s.open_with(&t.object, None)?;
        let volume = OpenVolume::open_checked(&content, &set, &owner, &ZstdBlocks)
            .map_err(|e| format!("{e:?}"))?;
        Ok(Self {
            object: t.object,
            volume,
            key: t.entry.map(|e| s.root.content_key(e.device, e.index)),
        })
    }

    pub(super) fn reached(&self, index: u32) -> Result<Reached, String> {
        let (proof, stored) = self
            .volume
            .proof(index)
            .zip(self.volume.member(index))
            .ok_or_else(|| format!("the volume has no member {index}"))?;
        Ok(Reached {
            volume: self.object,
            proof,
            stored: stored.to_vec(),
            key: self.key.as_ref().map(|k| ContentKey(k.0)),
        })
    }

    pub(super) fn manifest(&self) -> Result<Vec<Listed>, String> {
        let bytes = self.reached(0)?.content()?;
        serde_json::from_slice(&bytes).map_err(|_| {
            String::from("the volume carries no manifest: name its members with --index")
        })
    }
}

impl Reached {
    /// Whether the volume keeps it sealed.
    pub(super) fn is_sealed(&self) -> bool {
        self.proof.row.is_sealed()
    }

    /// The bytes the volume keeps of the member, opened when it is sealed.
    pub(super) fn content(&self) -> Result<Vec<u8>, String> {
        if !self.proof.row.is_sealed() {
            return Ok(self.stored.clone());
        }
        let key = self
            .key
            .as_ref()
            .ok_or("the member is sealed and this wallet's catalog does not list its volume")?;
        let mut meter = Meter::for_object((self.stored.len() as u64).saturating_mul(8) + (1 << 20));
        let object =
            Object::decode(&self.stored, &mut meter).map_err(|e| format!("the member: {e:?}"))?;
        open_sealed_object(&object, key, &mut meter).map_err(|e| format!("the member: {e:?}"))
    }
}

impl Reached {
    /// The member's content: a member of a collection that is stored as a QR
    /// video is played with what it leans on.
    fn played(&self, s: &Session) -> Result<Vec<u8>, String> {
        let stored = self.content()?;
        if stored.starts_with(&budlum_core::bud::film::MAGIC) {
            super::collection::played(s, self, stored)
        } else {
            Ok(stored)
        }
    }
}

/// Find the member `args` names and hold it to the root the chain keeps.
fn reach(s: &Session, args: &MemberArgs) -> Result<Reached, String> {
    if let Some(target) = &args.volume {
        if let Some(name) = &args.file {
            let batch = Batch::open(s, target)?;
            let at = batch
                .manifest()?
                .iter()
                .position(|l| l.name == *name)
                .and_then(|i| u32::try_from(i.saturating_add(1)).ok())
                .ok_or_else(|| format!("the batch has no `{name}`"))?;
            return batch.reached(at);
        }
        let index = args.index.ok_or("name the member: --index or --file")?;
        return Batch::open(s, target)?.reached(index);
    }
    let digest = parse_key(args.content.as_deref().unwrap_or_default())?;
    let answer = s.call(
        "bud_storageFindMember",
        json!({ "content_id": hex::encode(digest) }),
    )?;
    if answer.is_null() {
        return Err("this node does not know the content: ask the gateway that took it".into());
    }
    if answer.get("status").and_then(Value::as_str) == Some("registering") {
        return Err("the volume is being registered: try again in a few minutes".into());
    }
    let answer: MemberAnswer =
        serde_json::from_value(answer).map_err(|e| format!("bud_storageFindMember: {e}"))?;
    if answer.member.content != digest {
        return Err("the node answered another member".into());
    }
    let (set, owner) = s.member_set(&answer.volume)?;
    if !verify_member(&set, &answer.member) {
        return Err("the node's member is not in the volume the chain keeps".into());
    }
    let stored = match answer.read_carried(&set) {
        Ok(content) => content,
        // The symbols that cover it are gone or false: the whole segment
        // comes back from any others.
        Err(_) => {
            let content = s.open_with(&answer.volume, None)?;
            OpenVolume::open_checked(&content, &set, &owner, &ZstdBlocks)
                .map_err(|e| format!("{e:?}"))?
                .member(answer.member.index)
                .ok_or("the volume has no such member")?
                .to_vec()
        }
    };
    Ok(Reached {
        volume: answer.volume,
        proof: answer.member,
        stored,
        key: None,
    })
}

fn mint(s: &mut Session, args: &MemberArgs) -> Result<(), String> {
    // The NFT may leave the wallet: what it holds opens with nothing else.
    let m = reach(s, args)?;
    let m = super::collection::whole(s, m)?;
    let meta = if m.proof.row.is_sealed() {
        NftMeta::Sealed {
            meta_commitment: s
                .root
                .nft_meta_commitment(&m.volume, &hex::encode(m.proof.content)),
        }
    } else {
        NftMeta::Public {
            author_name: None,
            tags: Vec::new(),
        }
    };
    let before = s.nfts_over(&m.volume)?;
    let hash = s.send_bud(BudTx::MintMemberNft {
        volume: m.volume,
        member: m.proof.clone(),
        meta: bincode::serialize(&meta).map_err(|e| e.to_string())?,
    })?;
    s.wait_included(&[hash])?;
    let id = s
        .nfts_over(&m.volume)?
        .into_iter()
        .find(|id| !before.contains(id))
        .ok_or("the mint left no NFT over the member")?;
    println!(
        "minted NFT {id} over member {} of {}",
        m.proof.index,
        hex::encode(m.volume)
    );
    Ok(())
}

impl Session {
    /// What the chain keeps of a volume's members, and the volume's owner.
    fn member_set(&self, volume: &ObjectKey) -> Result<(MemberSet, [u8; 32]), String> {
        let answer = self.call(
            "bud_storageGetObject",
            json!({ "object": hex::encode(volume) }),
        )?;
        let set = answer
            .get("members")
            .filter(|m| !m.is_null())
            .cloned()
            .ok_or_else(|| format!("{} is no live volume", hex::encode(volume)))?;
        let owner = answer
            .get("owner")
            .and_then(Value::as_str)
            .ok_or("the volume names no owner")?;
        Ok((
            serde_json::from_value(set).map_err(|e| format!("the volume's members: {e}"))?,
            parse_key(owner)?,
        ))
    }

    /// The plan of a volume of `object_len` bytes and `members`, and its fee
    /// to the end of its thirty-day bucket.
    fn plan_volume(
        &self,
        object_len: u64,
        members: u32,
        lifetime: Lifetime,
    ) -> Result<(super::Plan, u64), String> {
        let (plan, fee, _) = self.plan_volume_to(object_len, members, lifetime)?;
        Ok((plan, fee))
    }

    /// [`Self::plan_volume`] and the epoch the volume ends in.
    pub(super) fn plan_volume_to(
        &self,
        object_len: u64,
        members: u32,
        lifetime: Lifetime,
    ) -> Result<(super::Plan, u64, u64), String> {
        let (field, value) = lifetime.request_field();
        let mut request = json!({
            "object_len": object_len,
            "members": members,
            "class": self.class.name(),
        });
        if let Some(map) = request.as_object_mut() {
            map.insert(field.to_string(), json!(value));
        }
        let answer = self.call("bud_storagePlan", request)?;
        let fee = answer
            .get("volume_fee_atoms")
            .and_then(Value::as_u64)
            .ok_or("bud_storagePlan answered no `volume_fee_atoms`")?;
        let (plan, limits) = super::parse_plan(&answer)?;
        let _ = self.limits.set(limits);
        let ends = answer
            .get("volume_ends_epoch")
            .and_then(Value::as_u64)
            .ok_or("bud_storagePlan answered no `volume_ends_epoch`")?;
        Ok((plan, fee, ends))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_manifest_reads_back() {
        let listed = vec![Listed {
            name: "a b.txt".into(),
            len: 7,
            kept: None,
        }];
        let bytes = serde_json::to_vec(&listed).unwrap();
        assert_eq!(
            serde_json::from_slice::<Vec<Listed>>(&bytes).unwrap(),
            listed
        );
    }

    #[test]
    fn a_file_no_volume_takes_is_refused_by_name() {
        let dir = std::env::temp_dir().join(format!("bud-members-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let empty = dir.join("empty");
        std::fs::write(&empty, b"").unwrap();
        assert!(read_small(&empty).unwrap_err().contains("empty"));
        let small = dir.join("small");
        std::fs::write(&small, b"x").unwrap();
        assert_eq!(read_small(&small).unwrap(), b"x");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
