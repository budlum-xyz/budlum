//! What a device asks a node about lanes: its owner's place, the network
//! half of a receipt, an hour's way to the newest root, and the boards that
//! sell tickets.

use super::hour::{first_height, hour_of};
use super::pool::{Admission, BATCH};
use super::{block_leaf, hour_name, Hash, Message, Proof, Tree};
use crate::bud::ticket::Ticket;
use crate::chain::blockchain::Blockchain;
use crate::core::chain_config::slot_ms_for_chain_id;
use serde_json::{json, Value};

/// The methods this module answers.
///
/// Convenience: the methods `tests/end_to_end/src/lib.rs` hands to `answer`.
pub const LANE_METHODS: &[&str] = &[
    "bud_laneSubmit",
    "bud_laneOwner",
    "bud_laneReceipt",
    "bud_laneHour",
    "bud_ticketSeason",
    "bud_ticketPurchase",
    "bud_sealedMove",
];

fn hash_of(params: &Value, name: &str) -> Result<Hash, String> {
    let text = params.get(name).and_then(Value::as_str).unwrap_or_default();
    let mut out = [0; 32];
    hex::decode_to_slice(text, &mut out).map_err(|_| format!("`{name}` is not 32 bytes of hex"))?;
    Ok(out)
}

fn number(params: &Value, name: &str) -> Result<u64, String> {
    params
        .get(name)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing `{name}`"))
}

/// Answers `method`.
///
/// # Errors
///
/// What is wrong with the request, in words.
pub fn answer(chain: &mut Blockchain, method: &str, params: &Value) -> Result<Value, String> {
    match method {
        "bud_laneSubmit" => submit(chain, params),
        "bud_laneOwner" => owner(chain, params),
        "bud_laneReceipt" => receipt(chain, params),
        "bud_laneHour" => {
            let hour = u32::try_from(number(params, "hour")?).map_err(|_| "no such hour")?;
            hour_answer(chain, hour)
        }
        "bud_ticketSeason" => season(chain, params),
        "bud_ticketPurchase" => purchase(chain, params),
        "bud_sealedMove" => {
            let owner = hash_of(params, "owner")?;
            Ok(json!(chain.state.bud.sealed_move(&owner).map(hex::encode)))
        }
        _ => Err(format!("no such method: {method}")),
    }
}

/// `{"messages": [hex]}`: what became of each.
fn submit(chain: &mut Blockchain, params: &Value) -> Result<Value, String> {
    let list = params
        .get("messages")
        .and_then(Value::as_array)
        .filter(|l| !l.is_empty() && l.len() <= BATCH)
        .ok_or_else(|| format!("`messages` is a list of 1 to {BATCH}"))?;
    let messages = list
        .iter()
        .map(|m| {
            let bytes = hex::decode(m.as_str().unwrap_or_default()).map_err(|e| e.to_string())?;
            Message::decode(&bytes).map_err(|e| e.to_string())
        })
        .collect::<Result<Vec<_>, String>>()?;
    let became: Vec<Value> = chain
        .submit_lane_messages(&messages, None)
        .into_iter()
        .map(|a| match a {
            Admission::Kept => json!({ "status": "kept" }),
            Admission::Known => json!({ "status": "known" }),
            Admission::Waits => json!({ "status": "checking" }),
            Admission::Refused(e) => json!({ "status": "refused", "error": e.to_string() }),
        })
        .collect();
    Ok(json!(became))
}

/// `{"owner"}` its number, or `{"id"}` the name its ticket was written to.
fn owner(chain: &Blockchain, params: &Value) -> Result<Value, String> {
    let lanes = &chain.state.lanes;
    let number = if params.get("id").is_some() {
        lanes.number(&hash_of(params, "id")?)
    } else {
        Some(number(params, "owner")?)
    };
    let Some((number, seat)) = number.and_then(|n| Some((n, lanes.seat(n)?))) else {
        return Ok(Value::Null);
    };
    let (o, row) = (&seat.owner, chain.state.bud.opened(&seat.id));
    Ok(json!({
        "owner": number,
        "id": hex::encode(seat.id),
        "class": o.ticket.class(),
        "at": o.authority.at,
        "key": hex::encode(o.authority.key),
        "word": o.authority.word.map(|(digest, height)| json!({
            "digest": hex::encode(digest),
            "height": height,
        })),
        "opened_hour": o.opened,
        "ends_hour": seat.ends(),
        "words_this_hour": lanes.said(number),
        "hour": lanes.hours.hour(),
        "periods": o.periods,
        "closed": o.closed,
        "object": row.and_then(|r| r.object).map(hex::encode),
        "relay": o.relay.map(hex::encode),
        "paid_steps": row.map(|r| r.steps),
        "height": chain.chain.len().saturating_sub(1),
        "epoch": chain.state.epoch_index,
        "final_height": chain.state.settlement.ldf.final_height,
    }))
}

fn proof_json(proof: &Proof) -> Value {
    json!(hex::encode(proof.encode()))
}

/// The newest closed root and the way from `hour` to it.
fn hour_answer(chain: &Blockchain, hour: u32) -> Result<Value, String> {
    let hours = &chain.state.lanes.hours;
    let proof = hours.proof(hour).ok_or("the hour has not closed")?;
    let tip = chain.chain.last().ok_or("no block")?;
    Ok(json!({
        "hour": hour,
        "root": hours.closed().get(hour as usize).map(hex::encode),
        "in_network": proof_json(&proof),
        "hours_root": hex::encode(hours.root(chain.chain_id)),
        "height": tip.index,
        "block": tip.hash,
    }))
}

/// `{"height", "leaf"}`: the way from a message to the network's hours. A
/// node that gave up the words of the block cannot show it any more; the
/// device asks once, when the hour closes, and keeps the answer.
fn receipt(chain: &Blockchain, params: &Value) -> Result<Value, String> {
    let (height, leaf) = (number(params, "height")?, hash_of(params, "leaf")?);
    let block = usize::try_from(height)
        .ok()
        .and_then(|at| chain.chain.get(at))
        .ok_or("no such block")?;
    let section = block
        .lane_section
        .as_ref()
        .ok_or("the block has no lanes")?;
    let words = section
        .words
        .as_ref()
        .ok_or("this node gave up the words of the block")?;
    let leaves: Vec<Hash> = section
        .body
        .iter()
        .chain(words)
        .map(Message::leaf)
        .collect();
    let place = leaves
        .iter()
        .position(|l| *l == leaf)
        .ok_or("the block does not carry the message")?;
    let in_block = Proof::of(&leaves, place as u64).ok_or("no proof")?;
    let slot = slot_ms_for_chain_id(chain.chain_id);
    let hour = hour_of(height, slot);
    let mut answer = hour_answer(chain, hour)?;
    let (mut blocks, mut at) = (Vec::new(), None);
    let to = first_height(hour.saturating_add(1), slot);
    for number in first_height(hour, slot)..to {
        let Some(b) = usize::try_from(number)
            .ok()
            .and_then(|n| chain.chain.get(n))
        else {
            break;
        };
        let Some(lanes) = &b.lanes else { continue };
        let mut hash = [0; 32];
        hex::decode_to_slice(&b.hash, &mut hash).map_err(|e| e.to_string())?;
        if number == height {
            at = Some(blocks.len() as u64);
        }
        blocks.push(block_leaf(number, &hash, &lanes.lane_root));
    }
    let in_hour = at
        .and_then(|at| Proof::of(&blocks, at))
        .ok_or("no such block in its hour")?;
    let root = Tree::of(&blocks).root(&hour_name(chain.chain_id, hour));
    if chain.state.lanes.hours.closed().get(hour as usize) != Some(&root) {
        return Err("this node lacks blocks of the hour".into());
    }
    if let Some(fields) = answer.as_object_mut() {
        fields.insert("message_height".into(), json!(height));
        fields.insert("message_block".into(), json!(block.hash));
        fields.insert("in_block".into(), proof_json(&in_block));
        fields.insert("in_hour".into(), proof_json(&in_hour));
    }
    Ok(answer)
}

/// `{}` or `{"season"}`: the prices, the board with its keys, and the clock a
/// device needs before it says a word.
fn season(chain: &Blockchain, params: &Value) -> Result<Value, String> {
    let registry = &chain.state.bud;
    let now = registry.season_at(chain.state.epoch_index);
    let asked = params
        .get("season")
        .and_then(Value::as_u64)
        .map_or(Ok(now), |s| u16::try_from(s).map_err(|_| "no such season"))?;
    let Some(s) = registry.season(asked) else {
        return Ok(Value::Null);
    };
    let price = registry.ticket_price();
    let classes: Vec<Value> = Ticket::ALL
        .into_iter()
        .map(|class| {
            let counted = s.counted.get(class.place());
            json!({
                "class": class.class(),
                "bytes": class.bytes(),
                "price_atoms": registry.ticket_quote(class, 1).ok(),
                "sold": counted.map(|c| c.sold),
                "spent": counted.map(|c| c.spent),
            })
        })
        .collect();
    Ok(json!({
        "season": asked,
        "now": now,
        "hour": chain.state.lanes.hours.hour(),
        "epoch": chain.state.epoch_index,
        "height": chain.chain.len().saturating_sub(1),
        "final_height": chain.state.settlement.ldf.final_height,
        "carry_tb": price.carry_tb,
        "keep_tb_month": price.keep_tb_month,
        "classes": classes,
        "board": s.board.iter().map(hex::encode).collect::<Vec<_>>(),
        "keys": s.keys.iter().map(|(at, keys)| json!({
            "member": at,
            "keys": hex::encode(keys),
        })).collect::<Vec<_>>(),
    }))
}

/// `{"purchase"}`: the answers so far.
fn purchase(chain: &Blockchain, params: &Value) -> Result<Value, String> {
    let id = hash_of(params, "purchase")?;
    Ok(chain.state.bud.purchase(&id).map_or(Value::Null, |p| {
        json!({
            "buyer": hex::encode(p.buyer),
            "season": p.season,
            "class": p.class.class(),
            "count": p.count(),
            "atoms": p.atoms,
            "answered": p.answered(),
            "answers": p.answers.iter().map(|(member, signed)| json!({
                "member": member,
                "signed": hex::encode(signed),
            })).collect::<Vec<_>>(),
        })
    }))
}
