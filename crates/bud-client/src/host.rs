//! What the client asks of the device it runs on.

use bud_core::ids::ObjectKey;
use bud_core::pipeline::ObjectRecord;
use serde_json::Value;
use std::future::Future;

/// Calls the client hands a host at once: what is in flight together, and
/// so what is in memory as JSON together.
pub(crate) const PARALLEL: usize = 6;

/// One call of the node's API: the method and its one parameter object.
#[derive(Debug, Clone)]
pub struct Call {
    /// A `bud_storage*` method.
    pub method: &'static str,
    /// Its parameter object.
    pub params: Value,
}

/// A record for the wallet to sign and send in a `RegisterObject`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Registration {
    /// The object's commitment, in hex.
    pub object: String,
    /// The record.
    pub record: ObjectRecord,
    /// The paid lifetime.
    pub lifetime_epochs: u64,
    /// The price at this moment, in atoms.
    pub fee_atoms: u64,
    /// The most to name as `max_fee`, in atoms.
    pub max_fee_atoms: u64,
}

/// What a step works at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// The content is coded and its commitment computed.
    Coding,
    /// The wallet signs and the chain includes.
    Registering,
    /// The placement is drawn from a later epoch's seed.
    Placing,
    /// Shares go to their holders.
    Sending,
    /// Segments are fetched and checked.
    Reading,
}

impl Stage {
    /// Its name, as it is serialized.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Coding => "coding",
            Self::Registering => "registering",
            Self::Placing => "placing",
            Self::Sending => "sending",
            Self::Reading => "reading",
        }
    }
}

/// How far a step is, in segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct Progress {
    /// The stage.
    pub stage: Stage,
    /// Segments done.
    pub done: u64,
    /// Segments in all.
    pub total: u64,
}

/// The device: requests, the wallet, a clock and a progress bar.
pub trait Host {
    /// Answer every call, in their order. Calls given together may run at
    /// the same time.
    fn call_all(&self, calls: Vec<Call>) -> impl Future<Output = Vec<Result<Value, String>>>;

    /// Sign and send `registration`, and return once a block holds it.
    fn register(&self, registration: Registration) -> impl Future<Output = Result<(), String>>;

    /// Wait this long.
    fn wait(&self, millis: u32) -> impl Future<Output = ()>;

    /// Show how far the work is.
    fn progress(&self, progress: Progress) {
        let _ = progress;
    }
}

/// Times one call is sent again after the node refused it for its rate.
const RATE_LIMIT_RETRIES: u32 = 20;
/// The wait before it.
const RATE_LIMIT_WAIT_MS: u32 = 250;

/// [`Host::call_all`] with calls the node refused for their rate sent again.
pub(crate) async fn call_all<H: Host>(host: &H, calls: Vec<Call>) -> Vec<Result<Value, String>> {
    let mut answers = host.call_all(calls.clone()).await;
    answers.resize_with(calls.len(), || Err("the host did not answer".to_owned()));
    for _ in 0..RATE_LIMIT_RETRIES {
        let late: Vec<usize> = answers
            .iter()
            .enumerate()
            .filter(|(_, a)| matches!(a, Err(e) if bud_core::client::is_rate_limited(e)))
            .map(|(i, _)| i)
            .collect();
        if late.is_empty() {
            break;
        }
        host.wait(RATE_LIMIT_WAIT_MS).await;
        let again = late.iter().filter_map(|i| calls.get(*i).cloned()).collect();
        for (i, answer) in late.into_iter().zip(host.call_all(again).await) {
            if let Some(slot) = answers.get_mut(i) {
                *slot = answer;
            }
        }
    }
    answers
}

/// One call.
pub(crate) async fn call<H: Host>(
    host: &H,
    method: &'static str,
    params: Value,
) -> Result<Value, crate::Error> {
    call_all(host, vec![Call { method, params }])
        .await
        .pop()
        .unwrap_or_else(|| Err("the host did not answer".to_owned()))
        .map_err(crate::Error::Host)
}

/// The `bud_storageGetObject` answer for `object`.
pub(crate) async fn object_answer<H: Host>(
    host: &H,
    object: &ObjectKey,
) -> Result<Value, crate::Error> {
    call(
        host,
        "bud_storageGetObject",
        serde_json::json!({ "object": hex::encode(object) }),
    )
    .await
}
