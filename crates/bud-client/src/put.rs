//! Upload: code on the device, register through the wallet, hand each
//! holder its share.

use crate::host::PARALLEL;
use crate::host::{call, call_all, object_answer, Call, Host, Progress, Registration, Stage};
use crate::Error;
use bud_core::client::{shares_from_answer, space_from_plan, Cutter, Share};
use bud_core::content_id::ContentKey;
use bud_core::custody::prove_segment_root;
use bud_core::fees::fee_bound;
use bud_core::ids::ObjectKey;
use bud_core::limits::{BudLimits, Profile};
use bud_core::pipeline::{fresh_sealed_salt, ObjectRecord, PipelineError};
use bud_core::placement::Durability;
use bud_core::seal::SEAL_SALT_LEN;
use bud_core::stream::{Reopen, Scratch, StreamUpload};
use serde_json::{json, Value};

/// The wait between two looks at a placement that is not drawn.
const PLACEMENT_POLL_MS: u32 = 2_000;

/// How a sealed upload is sealed.
#[derive(Clone)]
pub struct Seal {
    /// The content key. The caller keeps it: nothing else opens the object.
    pub key: ContentKey,
    /// The salt of an upload that is run again; a fresh one when `None`.
    pub salt: Option<[u8; SEAL_SALT_LEN]>,
}

/// What [`put`] is asked for.
#[derive(Clone)]
pub struct PutOptions {
    /// The durability class.
    pub class: Durability,
    /// The lifetime in days, rounded up to whole epochs by the chain.
    pub days: u64,
    /// Sealed under this key; public when `None`.
    pub seal: Option<Seal>,
    /// The object is registered already: only hand out its shares.
    pub registered: bool,
    /// How long to wait for the placement, in seconds.
    pub placement_wait_secs: u64,
}

impl Default for PutOptions {
    fn default() -> Self {
        Self {
            class: Durability::default(),
            days: 365,
            seal: None,
            registered: false,
            placement_wait_secs: 3_600,
        }
    }
}

/// An uploaded object.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Stored {
    /// The object's commitment, in hex.
    pub object: String,
    /// Its record.
    pub record: ObjectRecord,
    /// The salt it was sealed with, in hex.
    pub salt: Option<String>,
    /// The paid lifetime.
    pub lifetime_epochs: u64,
    /// The price, in atoms.
    pub fee_atoms: u64,
    /// Batches a holder did not take. Repair makes them again; so does a
    /// [`put`] with [`PutOptions::registered`].
    pub undelivered: u64,
}

struct Plan {
    limits: BudLimits,
    space: bud_core::pipeline::SpacePlan,
    lifetime_epochs: u64,
    fee_atoms: u64,
}

async fn plan<H: Host>(host: &H, len: u64, options: &PutOptions) -> Result<Plan, Error> {
    let answer = call(
        host,
        "bud_storagePlan",
        json!({
            "object_len": len.max(1),
            "lifetime_days": options.days,
            "class": options.class.name(),
        }),
    )
    .await?;
    let number = |at: &str| {
        answer
            .pointer(at)
            .and_then(Value::as_u64)
            .ok_or_else(|| Error::Host(format!("the plan names no `{at}`")))
    };
    let limits: BudLimits =
        serde_json::from_value(answer.get("limits").cloned().unwrap_or(Value::Null))
            .map_err(|_| Error::Host("the plan names no `limits`".to_owned()))?;
    if len > limits.max_object_bytes {
        return Err(Error::TooLong {
            len,
            max: limits.max_object_bytes,
        });
    }
    if !options.registered && answer.get("registrable").and_then(Value::as_bool) != Some(true) {
        return Err(Error::TooFewHolders {
            have: number("/full_holders")?,
            need: number("/needed_holders")?,
        });
    }
    Ok(Plan {
        limits,
        space: space_from_plan(&answer)?,
        lifetime_epochs: number("/lifetime_epochs")?,
        fee_atoms: number("/standalone/fee_atoms")?,
    })
}

/// Upload `source`: code it with its payload in `scratch`, have the host's
/// wallet register the record and deliver every share.
///
/// Coding is deterministic, so a [`PutOptions::registered`] run with the
/// same source (and salt) delivers an upload that was cut off.
///
/// # Errors
///
/// [`Error`]: the host's refusal, content the chain does not take, or a
/// source that changed while it was read.
pub async fn put<H: Host, S: Scratch + ?Sized>(
    host: &H,
    source: &dyn Reopen,
    options: &PutOptions,
    scratch: &S,
) -> Result<Stored, Error> {
    let first = plan(host, source.content_len(), options).await?;
    let (upload, salt) = match &options.seal {
        Some(seal) => {
            let salt = seal.salt.unwrap_or_else(fresh_sealed_salt);
            let upload = StreamUpload::sealed(
                source,
                &seal.key,
                salt,
                &Profile::P0,
                &first.limits,
                first.space,
                scratch,
            )?;
            (upload, Some(salt))
        }
        None => (
            StreamUpload::public(source, &Profile::P0, &first.limits, first.space, scratch)?,
            None,
        ),
    };
    let roots = {
        let mut pass = upload.pass()?;
        let total = pass.count();
        let mut roots = Vec::new();
        while let Some((_, _, root)) = pass.next_segment()? {
            roots.push(root);
            host.progress(Progress {
                stage: Stage::Coding,
                done: roots.len() as u64,
                total,
            });
            // A page draws between two segments.
            host.wait(0).await;
        }
        pass.finish()?;
        roots
    };
    let record = upload.record_of(&roots)?;
    let object = record.commitment;
    // The price is of the coded object, whose length is known only now.
    let priced = plan(host, record.object_len, options).await?;
    if priced.space != first.space {
        return Err(Error::Host(
            "the chain's placement changed while the content was coded: run it again".to_owned(),
        ));
    }
    if !options.registered {
        host.progress(Progress {
            stage: Stage::Registering,
            done: 0,
            total: 1,
        });
        host.register(Registration {
            object: hex::encode(object),
            record: record.clone(),
            lifetime_epochs: priced.lifetime_epochs,
            fee_atoms: priced.fee_atoms,
            max_fee_atoms: fee_bound(priced.fee_atoms),
        })
        .await
        .map_err(Error::Host)?;
    }
    let answer = object_answer(host, &object).await?;
    if answer.get("status").and_then(Value::as_str) != Some("live") {
        return Err(Error::Host(format!(
            "{} is not on the chain",
            hex::encode(object)
        )));
    }
    let undelivered = deliver(host, &upload, &object, &roots, options).await?;
    Ok(Stored {
        object: hex::encode(object),
        record,
        salt: salt.map(hex::encode),
        lifetime_epochs: priced.lifetime_epochs,
        fee_atoms: priced.fee_atoms,
        undelivered,
    })
}

/// The shares of `segment`, once its placement is drawn.
async fn placement<H: Host>(
    host: &H,
    object: &ObjectKey,
    segment: u64,
    waits: &mut u64,
) -> Result<Vec<Share>, Error> {
    loop {
        let answer = call(
            host,
            "bud_storageGetPlacement",
            json!({ "object": hex::encode(object), "segment": segment }),
        )
        .await?;
        let shares = shares_from_answer(segment, &answer);
        if !shares.is_empty() {
            return Ok(shares);
        }
        *waits = waits
            .checked_sub(1)
            .ok_or_else(|| Error::NotPlaced(hex::encode(object)))?;
        host.progress(Progress {
            stage: Stage::Placing,
            done: 0,
            total: 1,
        });
        host.wait(PLACEMENT_POLL_MS).await;
    }
}

/// Code every segment again and send its shares. How many batches no holder
/// took.
async fn deliver<H: Host>(
    host: &H,
    upload: &StreamUpload<'_>,
    object: &ObjectKey,
    roots: &[[u8; 32]],
    options: &PutOptions,
) -> Result<u64, Error> {
    let mut waits = options.placement_wait_secs * 1_000 / u64::from(PLACEMENT_POLL_MS);
    let mut undelivered = 0u64;
    let mut pass = upload.pass()?;
    let total = pass.count();
    while let Some((segment, symbols, root)) = pass.next_segment()? {
        let place = usize::try_from(segment).map_err(|_| PipelineError::TooLarge)?;
        let path = (roots.get(place) == Some(&root))
            .then(|| prove_segment_root(roots, place))
            .flatten()
            .ok_or(PipelineError::CommitmentMismatch)?;
        let hint = upload.segment_hint(segment);
        let shares = placement(host, object, segment, &mut waits).await?;
        let cutter = Cutter::new(object, &symbols, &path, hint.as_ref());
        for share in &shares {
            for some in cutter.cut(share)?.chunks(PARALLEL) {
                let calls = some
                    .iter()
                    .map(|items| {
                        Ok(Call {
                            method: "bud_storagePutSymbols",
                            params: json!({
                                "holder": hex::encode(share.holder),
                                "object": hex::encode(object),
                                "segment": segment,
                                "items": serde_json::to_value(items)
                                    .map_err(|e| Error::Content(e.to_string()))?,
                            }),
                        })
                    })
                    .collect::<Result<Vec<Call>, Error>>()?;
                undelivered += call_all(host, calls)
                    .await
                    .iter()
                    .filter(|answer| {
                        answer
                            .as_ref()
                            .map_or(true, |a| a.get("relay_error").is_some_and(|e| !e.is_null()))
                    })
                    .count() as u64;
            }
        }
        host.progress(Progress {
            stage: Stage::Sending,
            done: segment + 1,
            total,
        });
    }
    if pass.finish()? != *object {
        return Err(PipelineError::CommitmentMismatch.into());
    }
    Ok(undelivered)
}
