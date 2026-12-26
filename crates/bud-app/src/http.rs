//! A server for the programs of this device alone.
//!
//! It listens on the loopback address. A page in a browser reaches that
//! address too, so an ask that names another host, or that a page of another
//! origin sent, is refused before anything reads it.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

/// The longest body: a file is held whole while it is taken in.
pub const LONGEST_BODY: u64 = 4 << 30;
const LONGEST_HEAD: u64 = 64 << 10;
const PATIENCE: Duration = Duration::from_secs(20);

/// One ask.
#[derive(Debug, Clone, Default)]
pub struct Request {
    /// The method, in capitals.
    pub method: String,
    /// The path, decoded, without the question.
    pub path: String,
    /// The question behind `?`, decoded.
    pub query: Vec<(String, String)>,
    /// The heads, their names small.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl Request {
    /// A head by its small name.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// A word of the question.
    #[must_use]
    pub fn asked(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// One answer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Answer {
    /// The status.
    pub status: u16,
    /// The heads.
    pub headers: Vec<(&'static str, String)>,
    /// The body.
    pub body: Vec<u8>,
    /// For `HEAD`: the length of the body that is not sent.
    pub length: Option<u64>,
}

impl Answer {
    /// A status alone.
    #[must_use]
    pub fn status(status: u16) -> Self {
        Self {
            status,
            ..Self::default()
        }
    }

    /// With a head.
    #[must_use]
    pub fn with(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.headers.push((name, value.into()));
        self
    }

    /// With a body.
    #[must_use]
    pub fn body(mut self, body: Vec<u8>) -> Self {
        self.body = body;
        self
    }
}

/// `%41` to `A`; `None` for a half one or for what is no text.
#[must_use]
pub fn decoded(text: &str) -> Option<String> {
    let mut out = Vec::new();
    let mut rest = text.as_bytes();
    while let Some((first, tail)) = rest.split_first() {
        if *first == b'%' {
            let (two, tail) = tail.split_first_chunk::<2>()?;
            let mut byte = [0];
            hex::decode_to_slice(two, &mut byte).ok()?;
            out.extend(byte);
            rest = tail;
        } else {
            out.push(*first);
            rest = tail;
        }
    }
    String::from_utf8(out).ok()
}

/// A path as a link carries it.
#[must_use]
pub fn encoded(path: &str) -> String {
    let mut out = String::new();
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~/".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push_str(&hex::encode_upper([byte]));
        }
    }
    out
}

fn read_line(reader: &mut impl BufRead, left: &mut u64) -> io::Result<String> {
    let mut line = Vec::new();
    let read = reader.take(*left).read_until(b'\n', &mut line)?;
    *left = left.saturating_sub(read as u64);
    if line.pop() != Some(b'\n') {
        return Err(io::Error::other("the head is too long or was cut"));
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line).map_err(io::Error::other)
}

fn read_chunks(reader: &mut impl BufRead) -> io::Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let line = read_line(reader, &mut 1_024)?;
        let len = line.split(';').next().unwrap_or("").trim();
        let len = u64::from_str_radix(len, 16).map_err(io::Error::other)?;
        if len > LONGEST_BODY || body.len() as u64 + len > LONGEST_BODY {
            return Err(io::Error::other("the body is too long"));
        }
        if len == 0 {
            while !read_line(reader, &mut 1_024)?.is_empty() {}
            return Ok(body);
        }
        let before = body.len() as u64;
        reader.take(len).read_to_end(&mut body)?;
        if body.len() as u64 != before + len || !read_line(reader, &mut 16)?.is_empty() {
            return Err(io::Error::other("a broken body"));
        }
    }
}

/// Reads one ask; `Err` with an answer for one that is refused at once.
///
/// # Errors
///
/// What reading failed with.
pub fn read(stream: &mut (impl Read + Write), port: u16) -> io::Result<Result<Request, Answer>> {
    let mut reader = BufReader::new(stream);
    let mut left = LONGEST_HEAD;
    let first = read_line(&mut reader, &mut left)?;
    let mut words = first.split(' ');
    let (Some(method), Some(target)) = (words.next(), words.next()) else {
        return Ok(Err(Answer::status(400)));
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let Some(path) = decoded(path) else {
        return Ok(Err(Answer::status(400)));
    };
    let query = query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .filter_map(|(n, v)| Some((decoded(n)?, decoded(v)?)))
        .collect();
    let mut headers = Vec::new();
    loop {
        let line = read_line(&mut reader, &mut left)?;
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Ok(Err(Answer::status(400)));
        };
        headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
    }
    let mut request = Request {
        method: method.to_ascii_uppercase(),
        path,
        query,
        headers,
        body: Vec::new(),
    };
    if !is_ours(&request, port) {
        return Ok(Err(Answer::status(403)));
    }
    if request.header("expect").is_some() {
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
    }
    let chunked = request
        .header("transfer-encoding")
        .is_some_and(|e| e.eq_ignore_ascii_case("chunked"));
    if chunked {
        request.body = read_chunks(&mut reader)?;
    } else if let Some(len) = request.header("content-length") {
        let Ok(len) = len.parse::<u64>() else {
            return Ok(Err(Answer::status(400)));
        };
        if len > LONGEST_BODY {
            return Ok(Err(Answer::status(413)));
        }
        let mut body = Vec::new();
        reader.take(len).read_to_end(&mut body)?;
        if body.len() as u64 != len {
            return Err(io::Error::other("the body was cut"));
        }
        request.body = body;
    }
    Ok(Ok(request))
}

/// Whether a program of this device asks for this server by its own name.
/// A page of another origin says so; one that gave its own name this
/// address names another host.
fn is_ours(request: &Request, port: u16) -> bool {
    let host = request.header("host").unwrap_or("");
    let ours = [format!("127.0.0.1:{port}"), format!("localhost:{port}")];
    ours.iter().any(|o| o == host)
        && request
            .header("origin")
            .is_none_or(|o| ours.iter().any(|h| o == format!("http://{h}")))
        && request
            .header("sec-fetch-site")
            .is_none_or(|s| matches!(s, "same-origin" | "none"))
}

const fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        416 => "Range Not Satisfiable",
        _ if status < 400 => "OK",
        _ => "Error",
    }
}

/// Writes one answer.
///
/// # Errors
///
/// What writing failed with.
pub fn write(out: &mut impl Write, answer: &Answer) -> io::Result<()> {
    let mut head = format!("HTTP/1.1 {} {}\r\n", answer.status, reason(answer.status));
    for (name, value) in &answer.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    let len = answer.length.unwrap_or(answer.body.len() as u64);
    head.push_str(&format!(
        "content-length: {len}\r\nx-content-type-options: nosniff\r\nconnection: close\r\n\r\n"
    ));
    out.write_all(head.as_bytes())?;
    out.write_all(&answer.body)?;
    out.flush()
}

/// Answers one connection.
///
/// # Errors
///
/// What the connection failed with; the server goes on.
pub fn answer(
    mut stream: TcpStream,
    port: u16,
    serve: &mut dyn FnMut(Request) -> Answer,
) -> io::Result<()> {
    if !stream.peer_addr()?.ip().is_loopback() {
        return Ok(());
    }
    stream.set_read_timeout(Some(PATIENCE))?;
    stream.set_write_timeout(Some(PATIENCE))?;
    let said = match read(&mut stream, port)? {
        Ok(request) => serve(request),
        Err(refused) => refused,
    };
    write(&mut stream, &said)
}

/// A listener on this device alone.
///
/// # Errors
///
/// The port is taken.
pub fn listen(port: u16) -> io::Result<TcpListener> {
    TcpListener::bind(("127.0.0.1", port))
}
