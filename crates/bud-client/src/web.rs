//! The browser binding: `js/worker.js` runs this module in a worker, where
//! a file is read and the private file system is written synchronously.

use crate::host::{Call, Host, Progress, Registration, Traces};
use crate::{Error, Lean, PutOptions, Seal};
use bud_core::content_id::ContentKey;
use bud_core::placement::Durability;
use bud_core::stream::{Reopen, Scratch, ScratchFile};
use js_sys::{Array, JsString, Promise, Uint8Array};
use serde_json::Value;
use std::io::{self, Read, Write};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

/// Bytes crossing the boundary at a time.
const PIECE: usize = 1 << 20;

#[wasm_bindgen]
extern "C" {
    /// What `js/host.js` implements.
    ///
    /// exposed for the page: the calls a host object answers.
    pub type BudHost;

    /// The answers to JSON-RPC calls, each as its response text, in order.
    #[wasm_bindgen(method, catch, js_name = callAll)]
    fn call_all(this: &BudHost, methods: Array, params: Array) -> Result<Promise, JsValue>;

    /// Have the page's wallet sign and send a registration.
    #[wasm_bindgen(method, catch)]
    fn register(this: &BudHost, registration: &str) -> Result<Promise, JsValue>;

    #[wasm_bindgen(method, catch)]
    fn wait(this: &BudHost, millis: u32) -> Result<Promise, JsValue>;

    #[wasm_bindgen(method)]
    fn progress(this: &BudHost, progress: &str);

    /// The file's length.
    #[wasm_bindgen(method, getter, js_name = sourceLength)]
    fn source_length(this: &BudHost) -> f64;

    /// The file's bytes from `offset`, at most `len`.
    #[wasm_bindgen(method, catch, js_name = readSource)]
    fn read_source(this: &BudHost, offset: f64, len: u32) -> Result<Uint8Array, JsValue>;

    #[wasm_bindgen(method, catch, js_name = clearScratch)]
    fn clear_scratch(this: &BudHost) -> Result<(), JsValue>;

    #[wasm_bindgen(method, catch, js_name = writeScratch)]
    fn write_scratch(this: &BudHost, offset: f64, bytes: Uint8Array) -> Result<(), JsValue>;

    #[wasm_bindgen(method, catch, js_name = readScratch)]
    fn read_scratch(this: &BudHost, offset: f64, len: u32) -> Result<Uint8Array, JsValue>;

    /// The longest content whose QR video the page writes and plays; 0 for
    /// a page without the machine.
    #[wasm_bindgen(method, getter, js_name = filmLimit)]
    fn film_limit(this: &BudHost) -> f64;

    /// The video of a content, or `null`.
    #[wasm_bindgen(method, catch, js_name = writeFilm)]
    fn write_film(this: &BudHost, content: Uint8Array, sources: Array) -> Result<Promise, JsValue>;

    /// The content of a video.
    #[wasm_bindgen(method, catch, js_name = playFilm)]
    fn play_film(this: &BudHost, film: Uint8Array, sources: Array) -> Result<Promise, JsValue>;

    /// What a content is found by, as JSON.
    #[wasm_bindgen(method, catch)]
    fn traces(this: &BudHost, content: Uint8Array) -> Result<Promise, JsValue>;

    /// Take the next bytes of what is read.
    #[wasm_bindgen(method, catch)]
    fn output(this: &BudHost, bytes: Uint8Array) -> Result<(), JsValue>;
}

fn said(e: &JsValue) -> String {
    e.as_string()
        .or_else(|| {
            e.dyn_ref::<js_sys::Error>()
                .map(|e| String::from(e.message()))
        })
        .unwrap_or_else(|| "the page's host failed".to_owned())
}

async fn done(promise: Result<Promise, JsValue>) -> Result<JsValue, String> {
    match promise {
        Ok(p) => JsFuture::from(p).await.map_err(|e| said(&e)),
        Err(e) => Err(said(&e)),
    }
}

/// The result of one JSON-RPC response text.
fn result_of(text: &JsValue) -> Result<Value, String> {
    let text = text.as_string().ok_or("no answer")?;
    let mut answer: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    if let Some(e) = answer.get("error").filter(|e| !e.is_null()) {
        let message = e.get("message").and_then(Value::as_str);
        return Err(message.unwrap_or("the gateway refused").to_owned());
    }
    Ok(answer
        .get_mut("result")
        .map(Value::take)
        .unwrap_or_default())
}

impl Host for BudHost {
    async fn call_all(&self, calls: Vec<Call>) -> Vec<Result<Value, String>> {
        let methods = Array::new();
        let params = Array::new();
        for call in &calls {
            methods.push(&JsString::from(call.method));
            params.push(&JsString::from(call.params.to_string()));
        }
        let count = calls.len();
        drop(calls);
        match done(BudHost::call_all(self, methods, params)).await {
            Ok(answers) => Array::from(&answers)
                .iter()
                .map(|a| result_of(&a))
                .collect(),
            Err(e) => vec![Err(e); count],
        }
    }

    async fn register(&self, registration: Registration) -> Result<(), String> {
        let text = serde_json::to_string(&registration).map_err(|e| e.to_string())?;
        done(BudHost::register(self, &text)).await.map(drop)
    }

    async fn wait(&self, millis: u32) {
        let _ = done(BudHost::wait(self, millis)).await;
    }

    fn progress(&self, progress: Progress) {
        if let Ok(text) = serde_json::to_string(&progress) {
            BudHost::progress(self, &text);
        }
    }

    fn film_limit(&self) -> u64 {
        // A double casts to the nearest whole number, and never wraps.
        BudHost::film_limit(self) as u64
    }

    async fn write_film(&self, content: &dyn Reopen, sources: Vec<Vec<u8>>) -> Option<Vec<u8>> {
        let answer = BudHost::write_film(self, page_bytes(content)?, page_list(sources));
        // A machine that fell writes nothing: the content is stored as it is.
        let film = done(answer).await.ok()?;
        film.dyn_into::<Uint8Array>().ok().map(|b| b.to_vec())
    }

    async fn play_film(&self, film: Vec<u8>, sources: Vec<Vec<u8>>) -> Result<Vec<u8>, String> {
        let film = Uint8Array::from(film.as_slice());
        let answer = BudHost::play_film(self, film, page_list(sources));
        done(answer)
            .await?
            .dyn_into::<Uint8Array>()
            .map(|b| b.to_vec())
            .map_err(|_| "the page's machine gave no bytes".to_owned())
    }

    async fn traces(&self, content: &dyn Reopen) -> Option<Traces> {
        let answer = done(BudHost::traces(self, page_bytes(content)?))
            .await
            .ok()?;
        serde_json::from_str(&answer.as_string()?).ok()
    }
}

/// A content as one array of the page.
fn page_bytes(content: &dyn Reopen) -> Option<Uint8Array> {
    let mut bytes = Vec::new();
    content.reopen().ok()?.read_to_end(&mut bytes).ok()?;
    Some(Uint8Array::from(bytes.as_slice()))
}

fn page_list(all: Vec<Vec<u8>>) -> Array {
    all.into_iter()
        .map(|b| Uint8Array::from(b.as_slice()))
        .collect()
}

/// Bytes read by position through one of the host's two readers.
struct Positioned<'h> {
    host: &'h BudHost,
    read: fn(&BudHost, f64, u32) -> Result<Uint8Array, JsValue>,
    at: u64,
    end: u64,
}

impl Read for Positioned<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = usize::try_from(self.end - self.at).unwrap_or(usize::MAX);
        let want = left.min(buf.len()).min(PIECE);
        if want == 0 {
            return Ok(0);
        }
        // Positions stay far below 2^53, which the length check of `put`
        // holds: they are exact as doubles.
        let got = (self.read)(self.host, self.at as f64, want as u32)
            .map_err(|e| io::Error::other(said(&e)))?;
        let n = got.length() as usize;
        if n == 0 || n > want {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        got.copy_to(buf.get_mut(..n).unwrap_or_default());
        self.at += n as u64;
        Ok(n)
    }
}

/// The page's file, read by slices.
struct PageFile<'h> {
    host: &'h BudHost,
    len: u64,
}

impl Reopen for PageFile<'_> {
    fn content_len(&self) -> u64 {
        self.len
    }

    fn reopen(&self) -> io::Result<Box<dyn Read + '_>> {
        Ok(Box::new(io::BufReader::with_capacity(
            PIECE,
            Positioned {
                host: self.host,
                read: BudHost::read_source,
                at: 0,
                end: self.len,
            },
        )))
    }
}

/// The page's one scratch file, in its private file system.
struct PageScratch(BudHost);

struct PageScratchFile {
    host: BudHost,
    len: u64,
    pending: Vec<u8>,
}

impl Scratch for PageScratch {
    fn create(&self) -> io::Result<Box<dyn ScratchFile>> {
        self.0
            .clear_scratch()
            .map_err(|e| io::Error::other(said(&e)))?;
        Ok(Box::new(PageScratchFile {
            host: JsValue::clone(self.0.as_ref()).unchecked_into(),
            len: 0,
            pending: Vec::new(),
        }))
    }
}

impl PageScratchFile {
    fn flush(&mut self) -> io::Result<()> {
        for piece in self.pending.chunks(PIECE) {
            self.host
                .write_scratch(self.len as f64, Uint8Array::from(piece))
                .map_err(|e| io::Error::other(said(&e)))?;
            self.len += piece.len() as u64;
        }
        self.pending.clear();
        Ok(())
    }
}

impl ScratchFile for PageScratchFile {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.pending.extend_from_slice(bytes);
        if self.pending.len() >= PIECE {
            self.flush()?;
        }
        Ok(())
    }

    fn close(&mut self) -> io::Result<()> {
        self.flush()
    }

    fn reader(&self) -> io::Result<Box<dyn Read + '_>> {
        Ok(Box::new(io::BufReader::with_capacity(
            PIECE,
            Positioned {
                host: &self.host,
                read: BudHost::read_scratch,
                at: 0,
                end: self.len,
            },
        )))
    }
}

impl Drop for PageScratchFile {
    fn drop(&mut self) {
        let _ = self.host.clear_scratch();
    }
}

/// What is read, handed to the page as it comes.
struct PageOutput<'h>(&'h BudHost);

impl Write for PageOutput<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for piece in buf.chunks(PIECE) {
            self.0
                .output(Uint8Array::from(piece))
                .map_err(|e| io::Error::other(said(&e)))?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What a page asks of [`put`].
#[derive(serde::Deserialize)]
struct PageOptions {
    #[serde(default)]
    class: Option<String>,
    days: u64,
    /// The content key of a sealed upload, in hex.
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    salt: Option<String>,
    #[serde(default)]
    registered: bool,
    /// The public objects its QR video leans on, in hex; the nearest ones
    /// when it is not given.
    #[serde(default)]
    sources: Option<Vec<String>>,
}

fn thrown(e: &Error) -> JsValue {
    js_sys::Error::new(&e.to_string()).into()
}

fn refused(why: &str) -> JsValue {
    js_sys::Error::new(why).into()
}

fn bytes32(hexed: &str) -> Result<[u8; 32], JsValue> {
    hex::decode(hexed.strip_prefix("0x").unwrap_or(hexed))
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| refused("expected 32 bytes in hex"))
}

fn whole(n: f64) -> Result<u64, JsValue> {
    // 2^53: every whole number up to it is exact.
    if (0.0..=9_007_199_254_740_992.0).contains(&n) && n.fract() == 0.0 {
        Ok(n as u64)
    } else {
        Err(refused("not a position in a file"))
    }
}

/// Upload the host's file. The stored object as JSON.
///
/// # Errors
///
/// The upload's error, as a JavaScript `Error`.
#[wasm_bindgen]
pub async fn put(host: BudHost, options: String) -> Result<String, JsValue> {
    let asked: PageOptions = serde_json::from_str(&options).map_err(|e| refused(&e.to_string()))?;
    let class = match asked.class.as_deref() {
        None => Durability::default(),
        Some(name) => Durability::ALL
            .into_iter()
            .find(|c| c.name() == name)
            .ok_or_else(|| refused("no such durability class"))?,
    };
    let salt = asked.salt.as_deref().map(bytes32).transpose()?;
    let seal = asked
        .key
        .as_deref()
        .map(bytes32)
        .transpose()?
        .map(|key| Seal {
            key: ContentKey(key),
            salt,
        });
    let lean = match &asked.sources {
        None => Lean::Search,
        Some(list) => Lean::On(list.iter().map(|k| bytes32(k)).collect::<Result<_, _>>()?),
    };
    let file = PageFile {
        host: &host,
        len: whole(host.source_length())?,
    };
    let scratch = PageScratch(JsValue::clone(host.as_ref()).unchecked_into());
    let stored = crate::put(
        &host,
        &file,
        &PutOptions {
            class,
            days: asked.days,
            seal,
            registered: asked.registered,
            lean,
            ..PutOptions::default()
        },
        &scratch,
    )
    .await
    .map_err(|e| thrown(&e))?;
    serde_json::to_string(&stored).map_err(|e| refused(&e.to_string()))
}

/// Read `object` to the host's output. The content length.
///
/// # Errors
///
/// The reader's error, as a JavaScript `Error`.
#[wasm_bindgen]
pub async fn get(host: BudHost, object: String, key: Option<String>) -> Result<f64, JsValue> {
    let key = key.as_deref().map(bytes32).transpose()?.map(ContentKey);
    crate::get(
        &host,
        &bytes32(&object)?,
        key.as_ref(),
        &mut PageOutput(&host),
    )
    .await
    .map(|len| len as f64)
    .map_err(|e| thrown(&e))
}

/// Read bytes `start..end` of the public `object` to the host's output.
///
/// # Errors
///
/// The reader's error, as a JavaScript `Error`.
#[wasm_bindgen(js_name = readRange)]
pub async fn read_range(
    host: BudHost,
    object: String,
    start: f64,
    end: f64,
) -> Result<(), JsValue> {
    crate::read_range(
        &host,
        &bytes32(&object)?,
        whole(start)?,
        whole(end)?,
        &mut PageOutput(&host),
    )
    .await
    .map_err(|e| thrown(&e))
}

/// What an opened link holds: the items of its volume, or the QR video that
/// plays back into them.
///
/// Convenience: what `open_link` returns to a page.
#[wasm_bindgen]
pub struct LinkInside {
    film: bool,
    bytes: Vec<u8>,
}

#[wasm_bindgen]
impl LinkInside {
    /// Whether the bytes are a QR video.
    #[wasm_bindgen(getter)]
    pub fn film(&self) -> bool {
        self.film
    }

    /// The bytes.
    #[wasm_bindgen(getter)]
    pub fn bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

/// The file a link leads to.
///
/// Convenience: what `link_file` returns to a page.
#[wasm_bindgen]
pub struct LinkFile(bud_core::link::Given);

#[wasm_bindgen]
impl LinkFile {
    /// Its name.
    #[wasm_bindgen(getter)]
    pub fn name(&self) -> String {
        self.0.name.clone()
    }

    /// Its media type, as its giver named it.
    #[wasm_bindgen(getter)]
    pub fn kind(&self) -> String {
        self.0.kind.clone()
    }

    /// Its bytes.
    #[wasm_bindgen(getter)]
    pub fn content(&self) -> Vec<u8> {
        self.0.content.clone()
    }
}

/// Open the sealed volume of the link in `address` at `now`, in seconds.
///
/// # Errors
///
/// Why it stays closed, as a JavaScript `Error`.
#[wasm_bindgen(js_name = openLink)]
pub fn open_link(
    address: &str,
    volume: &[u8],
    passphrase: &str,
    now: f64,
) -> Result<LinkInside, JsValue> {
    let link = bud_core::link::Link::parse(address)
        .ok_or_else(|| refused("this is no whole link: its key is missing"))?;
    let inside = link
        .open(volume, passphrase, whole(now)?)
        .map_err(|e| refused(&e.to_string()))?;
    Ok(match inside {
        bud_core::link::Inside::Items(bytes) => LinkInside { film: false, bytes },
        bud_core::link::Inside::Film(bytes) => LinkInside { film: true, bytes },
    })
}

/// The file in the items of an opened link.
///
/// # Errors
///
/// The items hold no single file, as a JavaScript `Error`.
///
/// exposed for the page `src/web_gateway/link_page.js`, as `linkFile`.
#[wasm_bindgen(js_name = linkFile)]
pub fn link_file(items: &[u8]) -> Result<LinkFile, JsValue> {
    bud_core::link::given(items)
        .map(LinkFile)
        .map_err(|e| refused(&e.to_string()))
}
