//! `bud bridge`: the bridge writes and what they need read first.
//!
//! A lock and a burn run on the hub and name the domain block that will carry
//! their event. The domain's producer puts the event into that block; after
//! the hub took the block, `mint`, `unlock` and `relay` prove the event from
//! the hub's own answers, so all three take a message id and nothing else.
//!
//! WIRING: the argument types are fields of the commands `bud.rs` parses.

use budlum_core::consensus::ldf::params::LdfParams;
use budlum_core::core::address::Address;
use budlum_core::core::transaction::TransactionType;
use budlum_core::cross_domain::bridge_tx::{BridgeTx, BurnRequest, LockRequest, ProvenBridgeEvent};
use budlum_core::cross_domain::hub_events::EventList;
use budlum_core::cross_domain::{AssetId, DomainEventKind};
use budlum_core::domain::{ConsensusDomain, ConsensusKind};
use budlum_core::settlement::domains::CommitmentAttestation;
use serde_json::{json, Value};

use super::door_signer::{DoorSigner, OpenDoor};
use super::{
    fetch_domain, hex32, hex_bytes, local_asset_bytes, node_chain_id, parse_address, parse_rpc_u64,
    print_rpc_read, rpc_call,
};

/// How many blocks of a quorum domain a transfer's event is placed ahead of
/// the committed tip: the transaction has to be in a certified checkpoint
/// before the producer builds the block.
const QUORUM_LEAD: u64 = 4;

/// The same past the headers a work domain's miner already holds: its blocks
/// are mined, event root and all, long before the hub takes them.
const WORK_LEAD: u64 = 12;

/// How long a lock waits for its mint, and a burn for its unlock, unless told
/// otherwise: two hours of three-second blocks.
const DEFAULT_LIFE_BLOCKS: u64 = 2_400;

/// Which block of the domain carries the event.
#[derive(clap::Args, Clone, Debug)]
pub(super) struct EventPlace {
    /// The height of the domain block that carries the event; else a block
    /// its producer has not built yet.
    #[arg(long)]
    domain_height: Option<u64>,
    /// The event's index in that block; else the first free one.
    #[arg(long)]
    event_index: Option<u32>,
}

#[derive(clap::Subcommand, Debug, Clone)]
pub(super) enum BridgeAction {
    /// Escrow your own bond behind a domain's installed ceiling
    /// (`BridgeTx::PostProverBond`). A standing bond of yours is only topped
    /// up; a live bond of another prover is not displaced.
    PostBond {
        #[command(flatten)]
        signer: DoorSigner,
        /// The domain whose ceiling the bond backs.
        #[arg(long, required = true)]
        domain: u32,
        /// Bond to escrow, in whole BUD.
        #[arg(long, required = true)]
        bond_bud: u64,
    },
    /// Pin the Ed25519 key your state statements for a domain are signed
    /// with (`BridgeTx::PinProver`). Only the prover whose bond is live may
    /// pin, and a pin is written once per bond.
    PinProver {
        #[command(flatten)]
        signer: DoorSigner,
        /// The domain whose prover key is pinned.
        #[arg(long, required = true)]
        domain: u32,
        /// The prover's Ed25519 public key (32 bytes, hex).
        #[arg(long, required = true)]
        prover_ed25519_pubkey: String,
    },
    /// Report that a domain's pinned prover signed two different state roots
    /// for one height (`BridgeTx::ReportDoubleRoot`). Anyone may send it; the
    /// finder's share of the slashed bond goes to the sender.
    ReportDoubleRoot {
        #[command(flatten)]
        signer: DoorSigner,
        /// The domain whose prover contradicted itself.
        #[arg(long, required = true)]
        domain: u32,
        /// The domain height both roots were signed for.
        #[arg(long, required = true)]
        domain_height: u64,
        /// First signed state root (32 bytes, hex).
        #[arg(long, required = true)]
        state_root_a: String,
        /// Ed25519 signature over the first statement (64 bytes, hex).
        #[arg(long, required = true)]
        ed25519_sig_a: String,
        /// Second signed state root (32 bytes, hex).
        #[arg(long, required = true)]
        state_root_b: String,
        /// Ed25519 signature over the second statement (64 bytes, hex).
        #[arg(long, required = true)]
        ed25519_sig_b: String,
    },
    /// Register an asset of a domain you operate (`BridgeTx::RegisterAsset`)
    /// and print its bridge id.
    RegisterAsset {
        #[command(flatten)]
        signer: DoorSigner,
        /// The asset's home domain.
        #[arg(long, required = true)]
        domain: u32,
        /// The asset on that domain: hex bytes or a CAIP-19 reference, as
        /// `bud bridge-asset-id` takes it.
        #[arg(long, required = true)]
        local_asset: String,
    },
    /// Lock an amount for a transfer to another domain (`BridgeTx::Lock`).
    /// The units return to you when nobody minted them by the expiry.
    Lock {
        #[command(flatten)]
        signer: DoorSigner,
        /// The domain the units leave; its block carries the lock.
        #[arg(long, required = true)]
        from_domain: u32,
        /// The domain the units are minted on.
        #[arg(long, required = true)]
        to_domain: u32,
        /// The registered bridge asset id (32 bytes, hex).
        #[arg(long, required = true)]
        asset: String,
        /// Who receives the minted units (0x hex).
        #[arg(long, required = true)]
        recipient: String,
        /// Amount in base units.
        #[arg(long, required = true)]
        amount: u64,
        /// Hub blocks until the transfer expires.
        #[arg(long, default_value_t = DEFAULT_LIFE_BLOCKS)]
        expires_in: u64,
        #[command(flatten)]
        place: EventPlace,
    },
    /// Burn the units you received for a transfer, so the locked ones are
    /// released (`BridgeTx::BurnWithEvent`).
    Burn {
        #[command(flatten)]
        signer: DoorSigner,
        /// The transfer: the message id its lock printed.
        #[arg(long, required = true)]
        transfer: String,
        /// The Ethereum address that collects the burned units on the other
        /// side of an Ethereum bridge (20 bytes, hex).
        #[arg(long)]
        recipient_eth: Option<String>,
        /// Hub blocks until the burn expires and the units return to you. 0
        /// makes the burn final, which only a burn with `--recipient-eth` may
        /// be: the units are then that address's claim and nobody else's.
        #[arg(long, default_value_t = DEFAULT_LIFE_BLOCKS)]
        expires_in: u64,
        #[command(flatten)]
        place: EventPlace,
    },
    /// Mint a locked transfer to its recipient (`BridgeTx::Mint`). Anyone may
    /// send it; the relayer fee goes to the sender.
    Mint(ProveArgs),
    /// Release the locked units of a burned transfer (`BridgeTx::Unlock`).
    /// Takes the message id the burn printed.
    Unlock(ProveArgs),
    /// Show the hub that a domain block carries a pending event
    /// (`BridgeTx::RelayProof`), which takes it off the relayers' list.
    Relay(ProveArgs),
    /// The transfer of a lock: its owner, amount, status and expiry
    /// (`bud_getBridgeTransfer`).
    Transfer {
        /// The message id the lock printed.
        #[arg(long, required = true)]
        id: String,
    },
    /// The events the hub recorded for one block of a domain
    /// (`bud_getDomainEvents`).
    Events {
        #[arg(long, required = true)]
        domain: u32,
        #[arg(long, required = true)]
        height: u64,
    },
    /// The installed ceiling of a domain, its prover bond and its use in the
    /// running window (`bud_getBridgeGuard`).
    Guard {
        #[arg(long, required = true)]
        domain: u32,
    },
}

#[derive(clap::Args, Clone, Debug)]
pub(super) struct ProveArgs {
    #[command(flatten)]
    signer: DoorSigner,
    /// The message id the lock or the burn printed.
    #[arg(long, required = true)]
    message: String,
}

/// `bud bridge ...`.
pub(super) fn run(rpc_url: &str, action: &BridgeAction) -> Result<(), String> {
    match action {
        BridgeAction::PostBond {
            signer,
            domain,
            bond_bud,
        } => send(rpc_url, signer, post_bond(*domain, *bond_bud)?),
        BridgeAction::PinProver {
            signer,
            domain,
            prover_ed25519_pubkey,
        } => {
            let write = BridgeTx::PinProver {
                domain: *domain,
                prover_ed25519_pubkey: hex32(prover_ed25519_pubkey, "prover_ed25519_pubkey")?,
            };
            send(rpc_url, signer, write)
        }
        BridgeAction::ReportDoubleRoot {
            signer,
            domain,
            domain_height,
            state_root_a,
            ed25519_sig_a,
            state_root_b,
            ed25519_sig_b,
        } => {
            let write = BridgeTx::ReportDoubleRoot {
                domain: *domain,
                domain_height: *domain_height,
                state_root_a: hex32(state_root_a, "state_root_a")?,
                ed25519_sig_a: signature(ed25519_sig_a, "ed25519_sig_a")?,
                state_root_b: hex32(state_root_b, "state_root_b")?,
                ed25519_sig_b: signature(ed25519_sig_b, "ed25519_sig_b")?,
            };
            send(rpc_url, signer, write)
        }
        BridgeAction::RegisterAsset {
            signer,
            domain,
            local_asset,
        } => {
            let asset_id = AssetId::for_domain(*domain, &local_asset_bytes(local_asset)?);
            println!("bridge asset id: 0x{}", asset_id.to_hex());
            let domain = *domain;
            send(
                rpc_url,
                signer,
                BridgeTx::RegisterAsset { asset_id, domain },
            )
        }
        BridgeAction::Lock {
            signer,
            from_domain,
            to_domain,
            asset,
            recipient,
            amount,
            expires_in,
            place,
        } => {
            let asset_id = AssetId(hex32(asset, "--asset")?);
            let recipient = parse_address(recipient)?;
            let door = signer.open()?;
            let at = event_place(rpc_url, *from_domain, place)?;
            let lock = LockRequest {
                source_domain: *from_domain,
                target_domain: *to_domain,
                source_height: at.height,
                event_index: at.index,
                asset_id,
                recipient,
                amount: *amount,
                expiry_height: expiry(rpc_url, *expires_in)?,
            };
            send_event(rpc_url, &door, BridgeTx::Lock(lock), &at)
        }
        BridgeAction::Burn {
            signer,
            transfer,
            recipient_eth,
            expires_in,
            place,
        } => {
            let message_id = hex32(transfer, "--transfer")?;
            let recipient_eth = match recipient_eth {
                Some(text) => hex_bytes(text, "--recipient-eth")?
                    .try_into()
                    .map_err(|_| "--recipient-eth must be 20 bytes of hex")?,
                None if *expires_in == 0 => {
                    return Err(
                        "a burn without --recipient-eth is released on the hub and needs \
                                an expiry: --expires-in 0 would leave the units with nobody if \
                                its event is never proven"
                            .into(),
                    )
                }
                None => [0; 20],
            };
            let door = signer.open()?;
            let row = rpc_call(rpc_url, "bud_getBridgeTransfer", json!([transfer]))?;
            let domain = u32_field(&row, "targetDomain")
                .map_err(|_| "the hub knows no such transfer: --transfer takes the lock's id")?;
            let at = event_place(rpc_url, domain, place)?;
            let burn = BurnRequest {
                message_id,
                domain,
                domain_height: at.height,
                event_index: at.index,
                expiry_height: match expires_in {
                    0 => 0,
                    blocks => expiry(rpc_url, *blocks)?,
                },
                recipient_eth,
            };
            send_event(rpc_url, &door, BridgeTx::BurnWithEvent(burn), &at)
        }
        BridgeAction::Mint(args) => {
            let proven = prove(rpc_url, &args.message, &[DomainEventKind::BridgeLocked])?;
            send(rpc_url, &args.signer, BridgeTx::Mint(Box::new(proven)))
        }
        BridgeAction::Unlock(args) => {
            let proven = prove(rpc_url, &args.message, &[DomainEventKind::BridgeBurned])?;
            send(rpc_url, &args.signer, BridgeTx::Unlock(Box::new(proven)))
        }
        BridgeAction::Relay(args) => {
            let kinds = [DomainEventKind::BridgeLocked, DomainEventKind::BridgeBurned];
            let proven = prove(rpc_url, &args.message, &kinds)?;
            let write = BridgeTx::RelayProof {
                message_id: hex32(&args.message, "--message")?,
                source_domain: proven.domain,
                proof: proven.proof,
            };
            send(rpc_url, &args.signer, write)
        }
        BridgeAction::Transfer { id } => {
            print_rpc_read(rpc_url, "bud_getBridgeTransfer", json!([id]))
        }
        BridgeAction::Events { domain, height } => {
            print_rpc_read(rpc_url, "bud_getDomainEvents", json!([domain, height]))
        }
        BridgeAction::Guard { domain } => {
            print_rpc_read(rpc_url, "bud_getBridgeGuard", json!([domain]))
        }
    }
}

/// Open the signer and send one bridge write: it carries no amount, the write
/// is the payload.
fn send(rpc_url: &str, signer: &DoorSigner, write: BridgeTx) -> Result<(), String> {
    signer
        .open()?
        .send(rpc_url, TransactionType::Bridge(write))
        .map(|_| ())
}

fn post_bond(domain: u32, bond_bud: u64) -> Result<BridgeTx, String> {
    if bond_bud == 0 {
        return Err("a zero bond backs nothing".into());
    }
    Ok(BridgeTx::PostProverBond {
        domain,
        bond_atoms: bond_bud
            .checked_mul(budlum_core::tokenomics::BUD_UNIT)
            .ok_or("the bond overflows the base unit")?,
    })
}

fn signature(text: &str, what: &str) -> Result<Vec<u8>, String> {
    let bytes = hex_bytes(text, what)?;
    if bytes.len() == 64 {
        Ok(bytes)
    } else {
        Err(format!("{what} must be 64 bytes of hex"))
    }
}

fn u32_field(value: &Value, field: &str) -> Result<u32, String> {
    value
        .get(field)
        .and_then(Value::as_u64)
        .and_then(|number| u32::try_from(number).ok())
        .ok_or_else(|| format!("the node's answer has no {field}"))
}

/// The hub height `blocks` from now.
fn expiry(rpc_url: &str, blocks: u64) -> Result<u64, String> {
    let latest = rpc_call(rpc_url, "bud_blockNumber", json!([]))?;
    parse_rpc_u64(&latest, "bud_blockNumber")?
        .checked_add(blocks)
        .ok_or_else(|| "the expiry is out of range".into())
}

/// The block and the index an event goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Place {
    domain: u32,
    height: u64,
    index: u32,
}

/// Where the event of a new transfer on `domain` goes.
fn event_place(rpc_url: &str, domain: u32, asked: &EventPlace) -> Result<Place, String> {
    let (record, _) = fetch_domain(rpc_url, domain)?;
    let height = event_height(&record, node_chain_id(rpc_url)?, asked.domain_height)?;
    let index = match asked.event_index {
        Some(index) => index,
        None => recorded(rpc_url, domain, height)?
            .free_index()
            .ok_or("every event index of the block is taken")?,
    };
    Ok(Place {
        domain,
        height,
        index,
    })
}

/// The block of `record` a new event goes to: `asked`, or one its producer
/// has not built yet.
///
/// The hub would take a transfer on a domain whose finality proves no event,
/// or in a block it already holds; the units would then be stuck until the
/// expiry, so both are refused here.
fn event_height(
    record: &ConsensusDomain,
    hub_chain_id: u64,
    asked: Option<u64>,
) -> Result<u64, String> {
    if !CommitmentAttestation::for_domain(record).event_root {
        return Err(format!(
            "the finality of domain {} ({:?}, {}) proves no event of its blocks, so nothing \
             could be collected on the other side",
            record.id, record.kind, record.finality_adapter
        ));
    }
    let tip = record.last_committed_height;
    if let Some(height) = asked {
        return if height > tip {
            Ok(height)
        } else {
            Err(format!(
                "domain {} finalized block {height} already; name one after {tip}",
                record.id
            ))
        };
    }
    let lead = if record.kind == ConsensusKind::PoW {
        let echo_depth = LdfParams::for_chain(hub_chain_id)
            .work_echo_min_conf
            .saturating_add(1);
        record
            .min_confirmations
            .max(echo_depth)
            .saturating_add(WORK_LEAD)
    } else {
        QUORUM_LEAD
    };
    tip.checked_add(lead)
        .ok_or_else(|| format!("domain {} is at the end of its heights", record.id))
}

fn recorded(rpc_url: &str, domain: u32, height: u64) -> Result<EventList, String> {
    EventList::from_json(&rpc_call(
        rpc_url,
        "bud_getDomainEvents",
        json!([domain, height]),
    )?)
}

/// Send a lock or a burn and print the id of the message it recorded, which
/// the hub computes when the block takes it.
fn send_event(rpc_url: &str, door: &OpenDoor, write: BridgeTx, at: &Place) -> Result<(), String> {
    let hash = door.send(rpc_url, TransactionType::Bridge(write))?;
    println!(
        "event {} in block {} of domain {}",
        at.index, at.height, at.domain
    );
    super::door_signer::wait_for_receipt(rpc_url, &hash)?;
    let id = message_at(
        &recorded(rpc_url, at.domain, at.height)?,
        &door.address(),
        at,
    )?;
    println!("message id: 0x{}", hex::encode(id));
    Ok(())
}

fn message_at(events: &EventList, sender: &Address, at: &Place) -> Result<[u8; 32], String> {
    events
        .at_index(sender, at.index)
        .and_then(|event| event.message.as_ref())
        .map(|message| message.message_id)
        .ok_or_else(|| {
            format!(
                "the hub holds no event {} of block {} on domain {} from this account",
                at.index, at.height, at.domain
            )
        })
}

/// The proof that a finalized domain block carries `message`.
fn prove(
    rpc_url: &str,
    message: &str,
    kinds: &[DomainEventKind],
) -> Result<ProvenBridgeEvent, String> {
    let id = hex32(message, "--message")?;
    let (domain, height) = locate(rpc_url, message)?;
    let events = recorded(rpc_url, domain, height)?;
    let committed = rpc_call(
        rpc_url,
        "bud_getDomainCommitment",
        json!([domain, height]),
    )
    .map_err(|e| {
        format!("the hub holds no block {height} of domain {domain} yet, which carries the event: {e}")
    })?;
    proven_event(&id, domain, height, &events, &committed, kinds)
}

/// The domain block that carries `message`: from the registry, or from the
/// relayers' list once the registry dropped the message.
fn locate(rpc_url: &str, message: &str) -> Result<(u32, u64), String> {
    let row = rpc_call(rpc_url, "bud_getCrossDomainMessage", json!([message]))?;
    if !row.is_null() {
        let height = row
            .get("sourceHeight")
            .and_then(Value::as_u64)
            .ok_or("the node's answer has no sourceHeight")?;
        return Ok((u32_field(&row, "sourceDomain")?, height));
    }
    let status = rpc_call(rpc_url, "bud_getRelayerStatus", json!([message]))?;
    let event = status
        .pointer("/pending/source_event")
        .ok_or("the hub knows no such message")?;
    let height = event
        .get("domain_height")
        .and_then(Value::as_u64)
        .ok_or("the node's answer has no domain_height")?;
    Ok((u32_field(event, "domain_id")?, height))
}

fn proven_event(
    id: &[u8; 32],
    domain: u32,
    height: u64,
    events: &EventList,
    committed: &Value,
    kinds: &[DomainEventKind],
) -> Result<ProvenBridgeEvent, String> {
    let field = |name: &str| {
        committed
            .pointer(&format!("/commitment/{name}"))
            .and_then(Value::as_str)
            .ok_or_else(|| format!("the node's commitment has no {name}"))
    };
    let (event, proof) = events.prove(id, &hex32(field("eventRoot")?, "eventRoot")?)?;
    if !kinds.contains(&event.kind) {
        return Err(match event.kind {
            DomainEventKind::BridgeLocked => {
                "this message is a lock: `mint` takes it; `unlock` takes the id its burn printed"
                    .into()
            }
            _ => "this message is a burn: `unlock` takes it".into(),
        });
    }
    let sequence = field("sequence")?;
    Ok(ProvenBridgeEvent {
        domain,
        height,
        sequence: u64::from_str_radix(sequence.trim_start_matches("0x"), 16)
            .map_err(|e| format!("the node's commitment sequence: {e}"))?,
        expected_block_hash: hex32(field("domainBlockHash")?, "domainBlockHash")?,
        event,
        proof,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use budlum_core::cross_domain::hub_events::{events_root, RecordedEvent};
    use budlum_core::cross_domain::message::{
        CrossDomainMessage, CrossDomainMessageParams, MessageKind,
    };
    use budlum_core::cross_domain::DomainEvent;
    use budlum_core::domain::default_domain;

    const HUB: u64 = 45_261;

    fn recorded_event(index: u32, kind: MessageKind) -> DomainEvent {
        let sender = Address::from([7; 32]);
        let message = CrossDomainMessage::new(CrossDomainMessageParams {
            source_domain: 4,
            target_domain: 1,
            source_height: 9,
            event_index: index,
            nonce: 0,
            sender,
            recipient: Address::from([8; 32]),
            payload_hash: [9; 32],
            kind: kind.clone(),
            expiry_height: 500,
        });
        DomainEvent {
            domain_id: 4,
            domain_height: 9,
            event_index: index,
            kind: if kind == MessageKind::BridgeLock {
                DomainEventKind::BridgeLocked
            } else {
                DomainEventKind::BridgeBurned
            },
            emitter: sender,
            message: Some(message),
            payload_hash: [9; 32],
        }
    }

    /// Keys and roots are 32-byte hex, signatures 64-byte hex, the bond whole
    /// BUD.
    #[test]
    fn bridge_doors_build_their_write_and_refuse_malformed_fields() {
        assert_eq!(
            post_bond(3, 2).expect("a bond"),
            BridgeTx::PostProverBond {
                domain: 3,
                bond_atoms: 2 * budlum_core::tokenomics::BUD_UNIT
            }
        );
        assert!(post_bond(3, 0).is_err());
        assert!(post_bond(3, u64::MAX).is_err());
        assert!(signature(&"dd".repeat(64), "sig").is_ok());
        assert!(signature(&"dd".repeat(63), "sig").is_err());
    }

    /// The event goes to a block nobody built yet, on a domain whose finality
    /// proves events.
    #[test]
    fn an_event_goes_to_a_block_its_producer_has_not_built() {
        let mut poa = default_domain(4, ConsensusKind::PoA, HUB, "poa-authority-quorum", 1);
        poa.last_committed_height = 20;
        assert_eq!(event_height(&poa, HUB, None).expect("a height"), 24);
        assert_eq!(event_height(&poa, HUB, Some(21)).expect("a height"), 21);
        assert!(event_height(&poa, HUB, Some(20)).is_err());

        let mut work = default_domain(1, ConsensusKind::PoW, HUB, "pow-header-chain-v1", 6);
        work.last_committed_height = 20;
        let depth = LdfParams::for_chain(HUB).work_echo_min_conf + 1;
        assert!(event_height(&work, HUB, None).expect("a height") > 20 + depth.max(6));

        let bft = default_domain(3, ConsensusKind::Bft, HUB, "bft-quorum-commit", 1);
        assert!(event_height(&bft, HUB, None)
            .expect_err("a BFT certificate binds the block hash alone")
            .contains("proves no event"));
    }

    /// `mint` and `unlock` prove what the committed block carries and name
    /// the other command when the id is of the other kind.
    #[test]
    fn a_proof_comes_from_the_hubs_answers_and_the_kind_decides_the_door() {
        let lock = recorded_event(0, MessageKind::BridgeLock);
        let burn = recorded_event(1, MessageKind::BridgeBurn);
        let events: EventList = serde_json::from_value(
            serde_json::to_value([&lock, &burn].map(|event| RecordedEvent {
                recorded_at: Some(5),
                event: event.clone(),
            }))
            .expect("json"),
        )
        .expect("a list");
        let root = events_root(&[lock.clone(), burn.clone()]);
        let committed = json!({ "commitment": {
            "eventRoot": format!("0x{}", hex::encode(root)),
            "sequence": "0x1f",
            "domainBlockHash": format!("0x{}", "ab".repeat(32)),
        }});
        let id = |event: &DomainEvent| event.message.as_ref().expect("a message").message_id;
        let locked = [DomainEventKind::BridgeLocked];
        let proven = proven_event(&id(&lock), 4, 9, &events, &committed, &locked).expect("a proof");
        assert_eq!(proven.sequence, 31);
        assert_eq!(proven.expected_block_hash, [0xab; 32]);
        assert_eq!(proven.event, lock);
        let refused = proven_event(&id(&burn), 4, 9, &events, &committed, &locked)
            .expect_err("a burn is not minted");
        assert!(refused.contains("unlock"), "{refused}");

        let other = json!({ "commitment": {
            "eventRoot": format!("0x{}", "00".repeat(32)),
            "sequence": "0x0",
            "domainBlockHash": format!("0x{}", "ab".repeat(32)),
        }});
        assert!(proven_event(&id(&lock), 4, 9, &events, &other, &locked).is_err());

        let at = Place {
            domain: 4,
            height: 9,
            index: 1,
        };
        assert_eq!(
            message_at(&events, &burn.emitter, &at).expect("the burn"),
            id(&burn)
        );
        assert!(message_at(&events, &Address::from([1; 32]), &at).is_err());
    }
}
