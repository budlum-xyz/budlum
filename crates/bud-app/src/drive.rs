//! The files as a network drive (WebDAV), and the app interface beside it.
//!
//! Windows, macOS and Linux open such a drive by themselves, so a program
//! that knows only files reads and writes the person's archive. The drive's
//! address holds a secret of this device: a program the person did not give
//! it to finds nothing.
//!
//! * `/<secret>/…`: the drive.
//! * `/v1/records/<name>`, `/v1/watch?prefix=&after=`: [`crate::space`],
//!   with the app's pass as a bearer token.

use crate::http::{encoded, Answer, Request};
use crate::space::{Apps, SpaceError};
use bud_circle::circle::{Circle, CircleError, New};
use bud_circle::shelf::Kit;
use bud_core::circle_book::{Id, Version};
use bud_sync::{folder::path_of, is_own, kind_of};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use subtle::ConstantTimeEq;

/// The media type of a new version is what its name says.
const DAV: &str = "1, 2";

/// A file as the drive shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Shown {
    version: Id,
    kind: String,
    len: u64,
    time: u64,
}

/// The drive of one circle on this device.
pub struct Drive {
    secret: String,
    /// Folders with nothing in them yet: they are on this device only.
    folders: BTreeSet<String>,
    /// The file that was read last: a player asks for it piece by piece.
    last: Option<(Id, Vec<u8>)>,
}

impl Default for Drive {
    fn default() -> Self {
        Self::new()
    }
}

/// `Tue, 01 Jan 2030 00:00:00 GMT` of a time in seconds.
fn http_date(time: u64) -> String {
    let days = time / 86_400;
    let (h, m, s) = (time / 3_600 % 24, time / 60 % 60, time % 60);
    // The day count to a date of the Gregorian calendar.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    let name = |names: &[&'static str], at: u64| {
        usize::try_from(at)
            .ok()
            .and_then(|at| names.get(at).copied())
            .unwrap_or("")
    };
    let week = name(&["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"], days % 7);
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let month = name(&months, month - 1);
    format!("{week}, {day:02} {month} {year} {h:02}:{m:02}:{s:02} GMT")
}

fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn refused(error: &CircleError) -> Answer {
    let status = match error {
        CircleError::Unknown | CircleError::Deleted => 404,
        CircleError::NotYours => 403,
        _ => 503,
    };
    Answer::status(status).body(error.to_string().into_bytes())
}

/// The part of `len` bytes a `Range` head asks for; `None` when it asks for
/// no part, `Err` when it asks for one that is not there.
fn range(head: Option<&str>, len: u64) -> Result<Option<(u64, u64)>, ()> {
    let Some(asked) = head.and_then(|h| h.strip_prefix("bytes=")) else {
        return Ok(None);
    };
    let Some((from, to)) = asked.split_once('-').filter(|_| !asked.contains(',')) else {
        return Ok(None);
    };
    let last = len.checked_sub(1).ok_or(())?;
    let part = match (from.parse::<u64>(), to.parse::<u64>()) {
        (Ok(from), Ok(to)) => (from, to.min(last)),
        (Ok(from), Err(_)) if to.is_empty() => (from, last),
        (Err(_), Ok(tail)) if from.is_empty() && tail > 0 => (len.saturating_sub(tail), last),
        _ => return Ok(None),
    };
    if part.0 > part.1 {
        return Err(());
    }
    Ok(Some(part))
}

impl Drive {
    /// A drive with an address of its own.
    #[must_use]
    pub fn new() -> Self {
        Self::at(hex::encode(rand::random::<[u8; 16]>()))
    }

    /// The drive this device had before, so that its address stays.
    #[must_use]
    pub const fn at(secret: String) -> Self {
        Self {
            secret,
            folders: BTreeSet::new(),
            last: None,
        }
    }

    /// The address a person gives their system.
    #[must_use]
    pub fn address(&self, port: u16) -> String {
        format!("http://127.0.0.1:{port}/{}/", self.secret)
    }

    /// The files that stand, those that wait for a volume included.
    fn shown(circle: &Circle) -> BTreeMap<String, Shown> {
        let shown = |v: &Version| Shown {
            version: v.version,
            kind: v.kind.clone(),
            len: v.len,
            time: v.time,
        };
        let files = circle.files();
        let mut all: BTreeMap<String, Shown> = files
            .named()
            .into_iter()
            .filter(|(_, row)| !is_own(&row.version.kind))
            .map(|(name, row)| (name, shown(&row.version)))
            .collect();
        for version in circle.waiting().filter(|v| !is_own(&v.kind)) {
            all.retain(|_, s| !version.over.contains(&s.version) && s.version != version.version);
            all.insert(version.name.clone(), shown(version));
        }
        all
    }

    /// The name behind the drive's address; `None` when it is not there.
    fn name<'a>(&self, path: &'a str) -> Option<&'a str> {
        let (secret, name) = path.strip_prefix('/')?.split_once('/')?;
        bool::from(secret.as_bytes().ct_eq(self.secret.as_bytes())).then_some(name)
    }

    /// Answers one ask.
    pub fn answer(
        &mut self,
        kit: &mut Kit<'_>,
        circle: &mut Circle,
        apps: &mut Apps,
        request: &Request,
    ) -> Answer {
        if let Some(rest) = request.path.strip_prefix("/v1/") {
            return record(kit, apps, rest, request);
        }
        let path = request.path.clone();
        let Some(name) = self.name(&path) else {
            return Answer::status(404);
        };
        let name = name.trim_end_matches('/');
        match request.method.as_str() {
            "OPTIONS" => Answer::status(200)
                .with("dav", DAV)
                .with("ms-author-via", "DAV")
                .with(
                    "allow",
                    "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, MOVE, COPY, LOCK, UNLOCK",
                ),
            "GET" | "HEAD" => self.get(kit, circle, name, request),
            "PROPFIND" => self.list(circle, name, request),
            "PUT" => self.put(kit, circle, name, request),
            "DELETE" => self.delete(kit, circle, name),
            "MKCOL" => {
                if path_of(Path::new("/"), name).is_none() || self.is_there(circle, name) {
                    return Answer::status(405);
                }
                self.folders.insert(name.to_owned());
                Answer::status(201)
            }
            "MOVE" | "COPY" => self.shift(kit, circle, name, request),
            // One device has the drive open: a lock is always given.
            "LOCK" => {
                let token = format!("opaquelocktoken:{}", hex::encode(rand::random::<[u8; 16]>()));
                Answer::status(200)
                    .with("lock-token", format!("<{token}>"))
                    .with("content-type", "application/xml; charset=utf-8")
                    .body(lock_body(&token).into_bytes())
            }
            "UNLOCK" => Answer::status(204),
            "PROPPATCH" => Answer::status(207)
                .with("content-type", "application/xml; charset=utf-8")
                .body(
                    format!(
                        "<?xml version=\"1.0\"?><D:multistatus xmlns:D=\"DAV:\"><D:response>\
                         <D:href>{}</D:href><D:propstat><D:prop/><D:status>HTTP/1.1 200 OK\
                         </D:status></D:propstat></D:response></D:multistatus>",
                        encoded(&path)
                    )
                    .into_bytes(),
                ),
            _ => Answer::status(405),
        }
    }

    fn is_folder(&self, all: &BTreeMap<String, Shown>, name: &str) -> bool {
        name.is_empty()
            || self.folders.contains(name)
            || self.folders.iter().any(|f| under(f, name))
            || all.keys().any(|n| under(n, name))
    }

    fn is_there(&self, circle: &Circle, name: &str) -> bool {
        let all = Self::shown(circle);
        all.contains_key(name) || self.is_folder(&all, name)
    }

    fn content(
        &mut self,
        kit: &mut Kit<'_>,
        circle: &mut Circle,
        version: &Id,
    ) -> Result<&[u8], CircleError> {
        if self.last.as_ref().is_none_or(|(id, _)| id != version) {
            self.last = Some((*version, circle.read(kit, version)?));
        }
        Ok(self.last.as_ref().map_or(&[], |(_, content)| content))
    }

    fn get(
        &mut self,
        kit: &mut Kit<'_>,
        circle: &mut Circle,
        name: &str,
        request: &Request,
    ) -> Answer {
        let all = Self::shown(circle);
        let Some(file) = all.get(name) else {
            return Answer::status(if self.is_folder(&all, name) { 200 } else { 404 });
        };
        let part = range(request.header("range"), file.len);
        let mut answer = Answer::status(200)
            .with("content-type", file.kind.clone())
            .with("last-modified", http_date(file.time))
            .with("etag", format!("\"{}\"", hex::encode(file.version)))
            .with("accept-ranges", "bytes")
            // A page the person kept is not a page of this server.
            .with("content-security-policy", "sandbox; default-src 'none'");
        let (from, to) = match part {
            Err(()) => {
                return Answer::status(416).with("content-range", format!("bytes */{}", file.len))
            }
            Ok(None) => (0, file.len),
            Ok(Some((from, last))) => {
                answer.status = 206;
                answer = answer.with("content-range", format!("bytes {from}-{last}/{}", file.len));
                (from, last.saturating_add(1))
            }
        };
        if request.method == "HEAD" {
            answer.length = Some(to.saturating_sub(from));
            return answer;
        }
        let version = file.version;
        match self.content(kit, circle, &version) {
            Ok(content) => {
                let at = |n: u64| usize::try_from(n).unwrap_or(usize::MAX);
                let part = content.get(at(from)..at(to)).unwrap_or(&[]).to_vec();
                answer.body(part)
            }
            Err(e) => refused(&e),
        }
    }

    fn list(&self, circle: &Circle, name: &str, request: &Request) -> Answer {
        let all = Self::shown(circle);
        let mut out = String::from(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">",
        );
        if let Some(file) = all.get(name) {
            self.entry(&mut out, name, Some(file));
        } else if self.is_folder(&all, name) {
            self.entry(&mut out, name, None);
            if request.header("depth") != Some("0") {
                let mut inner = BTreeSet::new();
                for other in all.keys().chain(&self.folders) {
                    let Some(rest) = below(other, name) else {
                        continue;
                    };
                    let first = rest.split('/').next().unwrap_or(rest);
                    let child = if name.is_empty() {
                        first.to_owned()
                    } else {
                        format!("{name}/{first}")
                    };
                    inner.insert(child);
                }
                for child in inner {
                    self.entry(&mut out, &child, all.get(&child));
                }
            }
        } else {
            return Answer::status(404);
        }
        out.push_str("</D:multistatus>");
        Answer::status(207)
            .with("content-type", "application/xml; charset=utf-8")
            .body(out.into_bytes())
    }

    fn entry(&self, out: &mut String, name: &str, file: Option<&Shown>) {
        let slash = if file.is_none() && !name.is_empty() {
            "/"
        } else {
            ""
        };
        let shown = name.rsplit('/').next().unwrap_or(name);
        out.push_str(&format!(
            "<D:response><D:href>/{}/{}{slash}</D:href><D:propstat><D:prop>\
             <D:displayname>{}</D:displayname>",
            self.secret,
            encoded(name),
            escaped(if shown.is_empty() { "Budlum" } else { shown }),
        ));
        if let Some(file) = file {
            out.push_str(&format!(
                "<D:resourcetype/><D:getcontentlength>{}</D:getcontentlength>\
                 <D:getcontenttype>{}</D:getcontenttype><D:getlastmodified>{}\
                 </D:getlastmodified><D:getetag>\"{}\"</D:getetag>",
                file.len,
                escaped(&file.kind),
                http_date(file.time),
                hex::encode(file.version),
            ));
        } else {
            out.push_str("<D:resourcetype><D:collection/></D:resourcetype>");
        }
        out.push_str(
            "<D:supportedlock><D:lockentry><D:lockscope><D:exclusive/></D:lockscope>\
             <D:locktype><D:write/></D:locktype></D:lockentry></D:supportedlock></D:prop>\
             <D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
        );
    }

    fn put(
        &mut self,
        kit: &mut Kit<'_>,
        circle: &mut Circle,
        name: &str,
        request: &Request,
    ) -> Answer {
        let last = name.rsplit('/').next().unwrap_or("");
        // What a file manager writes for itself beside the files.
        let litter =
            last.starts_with("._") || [".DS_Store", "Thumbs.db", "desktop.ini"].contains(&last);
        if litter || path_of(Path::new("/"), name).is_none() {
            return Answer::status(403);
        }
        let all = Self::shown(circle);
        if self.is_folder(&all, name) {
            return Answer::status(409);
        }
        let before = all.get(name).map(|s| s.version);
        if before.is_some() && request.header("if-none-match") == Some("*") {
            return Answer::status(412);
        }
        match self.write(kit, circle, name, before, request.body.clone()) {
            Ok(()) => Answer::status(if before.is_some() { 204 } else { 201 }),
            Err(e) => refused(&e),
        }
    }

    fn write(
        &mut self,
        kit: &mut Kit<'_>,
        circle: &mut Circle,
        name: &str,
        before: Option<Id>,
        content: Vec<u8>,
    ) -> Result<(), CircleError> {
        let new = New {
            name: name.to_owned(),
            kind: kind_of(name).to_owned(),
            time: kit.now,
            over: before.into_iter().collect(),
        };
        circle.add(kit, new, content)?;
        self.folders.retain(|f| !under(name, f));
        Ok(())
    }

    fn delete(&mut self, kit: &Kit<'_>, circle: &mut Circle, name: &str) -> Answer {
        let all = Self::shown(circle);
        let versions: Vec<Id> = all
            .iter()
            .filter(|(n, _)| *n == name || under(n, name))
            .map(|(_, s)| s.version)
            .collect();
        let had = self.folders.len();
        self.folders.retain(|f| f != name && !under(f, name));
        if versions.is_empty() {
            return Answer::status(if had == self.folders.len() { 404 } else { 204 });
        }
        // To the bin: a drive has no question before it deletes.
        match circle.bin(&versions, kit.now) {
            Ok(()) => Answer::status(204),
            Err(e) => refused(&e),
        }
    }

    fn shift(
        &mut self,
        kit: &mut Kit<'_>,
        circle: &mut Circle,
        name: &str,
        request: &Request,
    ) -> Answer {
        let to = request.header("destination").and_then(|d| {
            let path = d.split_once("://").map_or(d, |(_, rest)| {
                rest.find('/').and_then(|i| rest.get(i..)).unwrap_or("/")
            });
            let path = crate::http::decoded(path)?;
            Some(self.name(&path)?.trim_end_matches('/').to_owned())
        });
        let Some(to) = to.filter(|to| path_of(Path::new("/"), to).is_some()) else {
            return Answer::status(403);
        };
        if to == name || under(&to, name) {
            return Answer::status(403);
        }
        let all = Self::shown(circle);
        let there = self.is_there(circle, &to);
        if there && request.header("overwrite") == Some("F") {
            return Answer::status(412);
        }
        let moves = request.method == "MOVE";
        let mut done = false;
        for (from, file) in all.iter().filter(|(n, _)| *n == name || under(n, name)) {
            let target = format!("{to}{}", from.get(name.len()..).unwrap_or(""));
            let content = match circle.read(kit, &file.version) {
                Ok(content) => content,
                Err(e) => return refused(&e),
            };
            // What stood there goes to the bin; the file keeps its history.
            if let Some(old) = all.get(&target) {
                if let Err(e) = circle.bin(&[old.version], kit.now) {
                    return refused(&e);
                }
            }
            let over = moves.then_some(file.version);
            if let Err(e) = self.write(kit, circle, &target, over, content) {
                return refused(&e);
            }
            done = true;
        }
        let folders: Vec<String> = self
            .folders
            .iter()
            .filter(|f| *f == name || under(f, name))
            .cloned()
            .collect();
        for folder in folders {
            if moves {
                self.folders.remove(&folder);
            }
            let tail = folder.get(name.len()..).unwrap_or("");
            self.folders.insert(format!("{to}{tail}"));
            done = true;
        }
        Answer::status(match (done, there) {
            (false, _) => 404,
            (true, true) => 204,
            (true, false) => 201,
        })
    }
}

/// The rest of `name` below `folder`.
fn below<'a>(name: &'a str, folder: &str) -> Option<&'a str> {
    if folder.is_empty() {
        return Some(name);
    }
    name.strip_prefix(folder)?.strip_prefix('/')
}

fn under(name: &str, folder: &str) -> bool {
    below(name, folder).is_some()
}

fn lock_body(token: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?><D:prop xmlns:D=\"DAV:\"><D:lockdiscovery><D:activelock>\
         <D:locktype><D:write/></D:locktype><D:lockscope><D:exclusive/></D:lockscope>\
         <D:depth>0</D:depth><D:timeout>Second-3600</D:timeout><D:locktoken>\
         <D:href>{token}</D:href></D:locktoken></D:activelock></D:lockdiscovery></D:prop>"
    )
}

/// The app interface.
fn record(kit: &mut Kit<'_>, apps: &mut Apps, rest: &str, request: &Request) -> Answer {
    let pass = request
        .header("authorization")
        .and_then(|a| a.strip_prefix("Bearer "))
        .unwrap_or("");
    let Ok(space) = apps.space(pass) else {
        return Answer::status(401);
    };
    let now_ms = kit.now.saturating_mul(1_000);
    let failed = |e: SpaceError| match e {
        SpaceError::Name => Answer::status(400),
        SpaceError::Circle(e) => refused(&e),
        e => Answer::status(503).body(e.to_string().into_bytes()),
    };
    let json = |value: serde_json::Value| {
        Answer::status(200)
            .with("content-type", "application/json")
            .body(value.to_string().into_bytes())
    };
    match (request.method.as_str(), rest.strip_prefix("records/")) {
        ("GET", Some("")) => {
            let prefix = request.asked("prefix").unwrap_or("");
            json(space.list(prefix).collect::<Vec<_>>().into())
        }
        ("GET", Some(name)) => match space.get(kit, name) {
            Ok(Some(value)) => Answer::status(200)
                .with("content-type", "application/octet-stream")
                .body(value),
            Ok(None) => Answer::status(404),
            Err(e) => failed(e),
        },
        ("PUT", Some(name)) => match space.put(kit, name, request.body.clone(), now_ms) {
            Ok(()) => Answer::status(204),
            Err(e) => failed(e),
        },
        ("DELETE", Some(name)) => match space.remove(name, now_ms) {
            Ok(()) => Answer::status(204),
            Err(e) => failed(e),
        },
        ("GET", None) if rest == "watch" => {
            let after = request
                .asked("after")
                .and_then(|a| a.parse().ok())
                .unwrap_or(0);
            let changes = space.watch(request.asked("prefix").unwrap_or(""), after);
            serde_json::to_value(changes).map_or_else(|_| Answer::status(500), json)
        }
        _ => Answer::status(404),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_date_is_the_one_of_the_calendar() {
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(http_date(951_782_400), "Tue, 29 Feb 2000 00:00:00 GMT");
        assert_eq!(http_date(1_893_455_999), "Mon, 31 Dec 2029 23:59:59 GMT");
    }

    #[test]
    fn a_range_is_inside_the_file_or_refused() {
        assert_eq!(range(None, 10), Ok(None));
        assert_eq!(range(Some("bytes=2-5"), 10), Ok(Some((2, 5))));
        assert_eq!(range(Some("bytes=2-"), 10), Ok(Some((2, 9))));
        assert_eq!(range(Some("bytes=-3"), 10), Ok(Some((7, 9))));
        assert_eq!(range(Some("bytes=0-99"), 10), Ok(Some((0, 9))));
        assert_eq!(range(Some("bytes=10-"), 10), Err(()));
        assert_eq!(range(Some("bytes=0-"), 0), Err(()));
        assert_eq!(range(Some("bytes=0-1,3-4"), 10), Ok(None));
    }
}
