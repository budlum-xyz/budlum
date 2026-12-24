//! Event hooks: signed event notifications pushed to a backend.
//!
//! A backend that reacts to the chain should not have to poll it. A node
//! started with `BUDLUM_EVENT_HOOK_URL` posts every notification of one feed
//! (`newHeads` or `finalizedHeads`, the same objects `bud_subscribe` sends)
//! to that URL. Each delivery carries a `Budlum-Signature` header:
//!
//! ```text
//! Budlum-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<body>")>
//! ```
//!
//! The secret is shared between the node operator and the backend and is
//! read from the owner-only file `BUDLUM_EVENT_HOOK_SECRET_FILE` names; the
//! backend checks the header with [`verify`] before acting, and refuses a
//! timestamp outside its tolerance so a captured delivery cannot be replayed
//! later. The hook only tells the backend what this node saw: a backend that
//! moves value on a notification still checks the finality object it carries
//! (the LDF certificate digest and grade) the way a light client does.

use crate::chain::chain_actor::ChainHandle;
use crate::rpc::subscriptions::Feed;
use std::time::Duration;

/// The URL a node posts its event notifications to.
const EVENT_HOOK_URL_ENV: &str = "BUDLUM_EVENT_HOOK_URL";
/// The owner-only file holding the shared signing secret on its first line.
const EVENT_HOOK_SECRET_FILE_ENV: &str = "BUDLUM_EVENT_HOOK_SECRET_FILE";
/// The feed the hook follows: `finalizedHeads` (the default) or `newHeads`.
const EVENT_HOOK_FEED_ENV: &str = "BUDLUM_EVENT_HOOK_FEED";
/// The header a delivery's signature travels in.
const SIGNATURE_HEADER: &str = "Budlum-Signature";

/// The shortest secret a hook accepts.
const MIN_SECRET_LEN: usize = 16;
/// How often the hook looks for new blocks.
const POLL: Duration = Duration::from_secs(1);
/// The most blocks one poll delivers.
const MAX_BLOCKS_PER_TICK: u64 = 64;
/// Attempts per delivery before the hook moves on (the next delivery still
/// carries every later block, so a down backend loses only what it missed).
const DELIVERY_ATTEMPTS: u32 = 3;

/// A configured hook.
#[derive(Clone)]
pub struct EventHook {
    url: String,
    secret: zeroize::Zeroizing<Vec<u8>>,
    feed: Feed,
}

impl std::fmt::Debug for EventHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventHook")
            .field("url", &self.url)
            .field("feed", &self.feed)
            .finish_non_exhaustive()
    }
}

impl EventHook {
    /// A hook posting `feed` to `url`, signed with `secret`.
    ///
    /// # Errors
    ///
    /// A URL that is not `http(s)://`, or a secret shorter than 16 bytes.
    pub fn new(url: &str, secret: &[u8], feed: Feed) -> Result<Self, String> {
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(format!("the event hook URL {url} is not http(s)"));
        }
        if secret.len() < MIN_SECRET_LEN {
            return Err(format!(
                "the event hook secret must have at least {MIN_SECRET_LEN} bytes"
            ));
        }
        if !matches!(feed, Feed::NewHeads | Feed::FinalizedHeads) {
            return Err(String::from(
                "an event hook follows newHeads or finalizedHeads",
            ));
        }
        Ok(Self {
            url: url.to_string(),
            secret: zeroize::Zeroizing::new(secret.to_vec()),
            feed,
        })
    }

    /// The hook the environment configures, `None` when no URL is set.
    ///
    /// # Errors
    ///
    /// A URL with no secret file, an unreadable or group-readable secret
    /// file, or a bad feed name.
    pub fn from_env() -> Result<Option<Self>, String> {
        let Some(url) = std::env::var(EVENT_HOOK_URL_ENV)
            .ok()
            .filter(|u| !u.is_empty())
        else {
            return Ok(None);
        };
        let path = std::env::var(EVENT_HOOK_SECRET_FILE_ENV).map_err(|_| {
            format!("{EVENT_HOOK_URL_ENV} is set but {EVENT_HOOK_SECRET_FILE_ENV} is not")
        })?;
        let path = std::path::Path::new(&path);
        crate::crypto::key_file::require_owner_only(path).map_err(|e| e.to_string())?;
        let text = zeroize::Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?,
        );
        let secret = text.lines().next().unwrap_or_default().trim().as_bytes();
        let feed_name =
            std::env::var(EVENT_HOOK_FEED_ENV).unwrap_or_else(|_| "finalizedHeads".into());
        let feed = Feed::parse(&feed_name, None)?;
        Self::new(&url, secret, feed).map(Some)
    }

    /// Follow the chain and deliver this hook's notifications for as long as
    /// the node runs.
    pub async fn run(
        self,
        chain: ChainHandle,
        to_json: fn(crate::core::block::Block) -> serde_json::Value,
    ) {
        let client = match http_client() {
            Ok(client) => client,
            Err(e) => {
                tracing::warn!("event hook disabled: {e}");
                return;
            }
        };
        let finalized = self.feed == Feed::FinalizedHeads;
        let tip = |chain: &ChainHandle| {
            let chain = chain.clone();
            async move {
                if finalized {
                    chain.get_finalized_height().await
                } else {
                    chain.get_height().await
                }
            }
        };
        let mut last = tip(&chain).await;
        let mut tick = tokio::time::interval(POLL);
        loop {
            tick.tick().await;
            let now_tip = tip(&chain).await;
            if now_tip <= last {
                continue;
            }
            let from = last
                .saturating_add(1)
                .max(now_tip.saturating_sub(MAX_BLOCKS_PER_TICK - 1));
            for height in from..=now_tip {
                let Some(block) = chain.get_block(height).await else {
                    break;
                };
                let mut item = to_json(block);
                if finalized {
                    let status = chain.get_finality_status(height).await;
                    if let serde_json::Value::Object(fields) = &mut item {
                        fields.insert("finality".to_string(), status);
                    }
                }
                let body = serde_json::json!({
                    "feed": if finalized { "finalizedHeads" } else { "newHeads" },
                    "height": height,
                    "block": item,
                })
                .to_string();
                self.deliver(&client, &body).await;
                last = height;
            }
        }
    }

    async fn deliver(&self, client: &reqwest::Client, body: &str) {
        for attempt in 1..=DELIVERY_ATTEMPTS {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let result = client
                .post(&self.url)
                .header("content-type", "application/json")
                .header(SIGNATURE_HEADER, signature_header(&self.secret, now, body))
                .body(body.to_string())
                .send()
                .await;
            match result {
                Ok(response) if response.status().is_success() => return,
                Ok(response) => {
                    tracing::warn!(
                        "event hook delivery {attempt}/{DELIVERY_ATTEMPTS} refused: {}",
                        response.status()
                    );
                }
                Err(e) => {
                    tracing::warn!("event hook delivery {attempt}/{DELIVERY_ATTEMPTS} failed: {e}");
                }
            }
            tokio::time::sleep(Duration::from_millis(
                500u64.saturating_mul(u64::from(attempt)),
            ))
            .await;
        }
    }
}

/// The client of the deliveries. It follows no redirect: a delivery belongs to
/// the URL the operator set, and an answer from there must not make the node
/// send a request to a service of its own network. A redirect is a refusal,
/// as every other answer that is no success.
fn http_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

/// The HMAC-SHA256 of `"<timestamp>.<body>"` under `secret`.
fn mac(secret: &[u8], timestamp: u64, body: &str) -> [u8; 32] {
    crate::crypto::hmac::hmac_sha256(
        secret,
        &[timestamp.to_string().as_bytes(), b".", body.as_bytes()],
    )
}

/// The `Budlum-Signature` value of a delivery of `body` at `timestamp`.
///
/// exposed for: a backend or its tests building the header a delivery
/// carries; the node signs every delivery with it.
#[must_use]
pub fn signature_header(secret: &[u8], timestamp: u64, body: &str) -> String {
    format!(
        "t={timestamp},v1={}",
        hex::encode(mac(secret, timestamp, body))
    )
}

/// Check a delivery: the header's MAC over `body` under `secret`, and a
/// timestamp within `tolerance_secs` of `now`. A backend calls this before
/// acting on a notification.
///
/// exposed for: the backend side of a hook (a receiver library or a test);
/// the node only signs.
///
/// # Errors
///
/// A malformed header, a stale or future timestamp, or a MAC that does not
/// match.
pub fn verify(
    secret: &[u8],
    header: &str,
    body: &str,
    now: u64,
    tolerance_secs: u64,
) -> Result<(), String> {
    let mut timestamp = None;
    let mut v1 = None;
    for part in header.split(',') {
        match part.trim().split_once('=') {
            Some(("t", value)) => timestamp = value.parse::<u64>().ok(),
            Some(("v1", value)) => v1 = hex::decode(value).ok(),
            _ => {}
        }
    }
    let timestamp = timestamp.ok_or("the signature header has no timestamp")?;
    let given = v1.ok_or("the signature header has no v1 MAC")?;
    if now.abs_diff(timestamp) > tolerance_secs {
        return Err(format!(
            "the delivery is stamped {timestamp}, outside {tolerance_secs} s of {now}"
        ));
    }
    let expected = mac(secret, timestamp, body);
    if given.len() != expected.len() {
        return Err(String::from("the delivery MAC has the wrong length"));
    }
    let diff = given
        .iter()
        .zip(expected.iter())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b));
    if diff != 0 {
        return Err(String::from("the delivery MAC does not match"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"a shared hook secret";

    #[test]
    fn a_signed_delivery_verifies_and_a_changed_one_does_not() {
        let body = r#"{"feed":"finalizedHeads","height":7}"#;
        let header = signature_header(SECRET, 1_000, body);
        assert!(header.starts_with("t=1000,v1="));
        assert!(verify(SECRET, &header, body, 1_010, 300).is_ok());
        assert!(verify(
            SECRET,
            &header,
            r#"{"feed":"finalizedHeads","height":8}"#,
            1_010,
            300
        )
        .is_err());
        assert!(verify(b"another hook secret!", &header, body, 1_010, 300).is_err());
        // A captured delivery replayed later is refused by its timestamp.
        assert!(verify(SECRET, &header, body, 2_000, 300).is_err());
        assert!(verify(SECRET, "v1=00", body, 1_000, 300).is_err());
    }

    #[tokio::test]
    async fn a_delivery_goes_to_no_other_address_than_the_one_set() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        crate::crypto::tls::install_default_provider();
        let inner = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let outer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let elsewhere = inner.local_addr().unwrap();
        let url = format!("http://{}/hook", outer.local_addr().unwrap());
        let backend = async {
            let (mut stream, _) = outer.accept().await.unwrap();
            let mut request = [0u8; 1024];
            assert!(stream.read(&mut request).await.unwrap() > 0);
            let answer = format!(
                "HTTP/1.1 307 Temporary Redirect\r\nlocation: http://{elsewhere}/\r\n\
                 content-length: 0\r\nconnection: close\r\n\r\n"
            );
            stream.write_all(answer.as_bytes()).await.unwrap();
        };
        let client = http_client().unwrap();
        let send = client.post(&url).body("{}").send();
        let (sent, ()) = tokio::join!(send, backend);
        assert_eq!(sent.unwrap().status(), 307, "the redirect is the answer");
        let reached = tokio::time::timeout(Duration::from_millis(50), inner.accept()).await;
        assert!(reached.is_err(), "nothing connects to {elsewhere}");
    }

    #[test]
    fn a_hook_needs_an_http_url_a_long_secret_and_a_head_feed() {
        assert!(
            EventHook::new("https://backend.example/hook", SECRET, Feed::FinalizedHeads).is_ok()
        );
        assert!(EventHook::new("ftp://backend.example", SECRET, Feed::NewHeads).is_err());
        assert!(EventHook::new("https://backend.example", b"short", Feed::NewHeads).is_err());
        let logs = Feed::parse("logs", None).unwrap();
        assert!(EventHook::new("https://backend.example", SECRET, logs).is_err());
    }
}
