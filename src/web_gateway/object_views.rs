//! The object host: `bud.<suffix>` serves the views of an object by its
//! commitment, with no name and no command line.
//!
//! - `GET /o/<commitment>/text`: the object's canonical `BUD-OBJECT 1`
//!   text, `text/plain`, its length known before the first symbol.
//! - `GET /o/<commitment>/frames`: the object's frame stream file.
//! - `GET /o/<commitment>/film`: the QR video a public object stores, as its
//!   writer made it, with the objects it leans on in [`SOURCES_HEADER`].
//! - `GET /o/<commitment>/qr`: a static page. With the machine's module at
//!   hand ([`machine_file`]) it plays the QR video on a canvas and rebuilds
//!   the content from the scenes it drew. Any other object it draws as its
//!   frame stream; [`QR_SCRIPT_PATH`] is that script. The server draws no
//!   picture and runs no machine.
//! - `GET /c/<tag>`: the page of a link. The key stands behind `#` and stays
//!   in the browser; the page fetches `GET /c/<tag>/volume`, the sealed
//!   bytes of whatever stands under the tag, and opens them itself.
//!
//! `bud` is a reserved label: the registry sells it to no one but the
//! primary seller and [`super::host::parse_host`] never resolves it, so no
//! site can stand at the object host. [`route_host`] answers the object
//! host before any name is looked at.
//!
//! The rules here are pure; the process builds each answer from symbols
//! each proven against the record every configured node agreed on.

use super::host::{parse_host, strip_port, Target};
use crate::bud::qr::encode::level_l_tables_js;
use crate::bud::registry::ObjectKey;

/// The label of the object host.
const OBJECT_HOST_LABEL: &str = "bud";

/// Where an object's views start: `/o/<commitment>/<view>`.
const OBJECT_VIEW_PREFIX: &str = "/o/";

/// Where a link starts: `/c/<tag>`.
const LINK_PREFIX: &str = "/c/";

/// The client's module, which `crates/bud-client/build-web.sh` writes beside
/// the machine's: it opens a link's volume in the browser.
pub const CLIENT_MODULE_PATH: &str = "/machine/bud_client_bg.wasm";
/// The script that runs it, from the same build.
pub const CLIENT_SCRIPT_PATH: &str = "/machine/bud_client.js";

/// The canvas page's script, the same for every object.
pub const QR_SCRIPT_PATH: &str = "/qr.js";

/// Repair frames a segment in a served frame stream: what `bud storage qr`
/// renders by default.
pub const FRAMES_REPAIR: u32 = 2;

/// The policy of the canvas page: its own script, its own frame stream,
/// nothing else.
pub const QR_PAGE_CSP: &str = "default-src 'none'; script-src 'self'; connect-src 'self'; \
     img-src 'none'; style-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// The policy of the canvas page that has the machine: its own scripts and
/// workers, and WebAssembly of its own host.
pub const FILM_PAGE_CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; \
     worker-src 'self'; connect-src 'self'; img-src 'none'; style-src 'none'; base-uri 'none'; \
     form-action 'none'; frame-ancestors 'none'";

/// The objects a served QR video leans on, by commitment and comma.
pub const SOURCES_HEADER: &str = "x-bud-sources";

/// Bytes of the content a served QR video plays back into.
pub const CONTENT_LENGTH_HEADER: &str = "x-bud-content-length";

/// The machine's module, which the operator builds with
/// `crates/bud-web/build.sh` and names in the gateway's configuration.
pub const MACHINE_MODULE_PATH: &str = "/machine/bud_web.wasm";

/// The scripts the page's machine runs in, the same `crates/bud-client`
/// gives every page.
#[must_use]
pub fn machine_file(path: &str) -> Option<&'static str> {
    Some(match path {
        "/machine/desk.js" => include_str!("../../crates/bud-client/js/desk.js"),
        "/machine/film.js" => include_str!("../../crates/bud-client/js/film.js"),
        "/machine/machine.js" => include_str!("../../crates/bud-client/js/machine.js"),
        "/machine/machine-worker.js" => {
            include_str!("../../crates/bud-client/js/machine-worker.js")
        }
        "/machine/page.js" => include_str!("film_page.js"),
        "/machine/link.js" => include_str!("link_page.js"),
        _ => return None,
    })
}

/// The tag a `/c/<tag>` or `/c/<tag>/volume` path names, and whether it
/// asks for the volume.
#[must_use]
pub fn parse_link_path(path: &str) -> Option<([u8; 32], bool)> {
    let rest = path.strip_prefix(LINK_PREFIX)?;
    let (tag, volume) = match rest.split_once('/') {
        Some((tag, "volume")) => (tag, true),
        Some(_) => return None,
        None => (rest, false),
    };
    let mut out = [0; 32];
    hex::decode_to_slice(tag, &mut out).ok()?;
    Some((out, volume))
}

/// The page of a link, the same bytes for every one of them.
#[must_use]
pub const fn link_page() -> &'static str {
    "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
     <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
     <meta name=\"robots\" content=\"noindex\">\n\
     <title>A file for you</title>\n</head>\n<body>\n\
     <p id=\"status\" role=\"status\">opening the link</p>\n\
     <form id=\"ask\" hidden><label>Passphrase \
     <input id=\"passphrase\" type=\"password\" autocomplete=\"off\"></label> \
     <button>Open</button></form>\n\
     <p><a id=\"save\" hidden>Save the file</a></p>\n\
     <p>The file opens on this device. This gateway sees that somebody asked \
     for the link, and nothing of what is in it. Whoever has saved the file \
     keeps it when the link is taken back.</p>\n\
     <script type=\"module\" src=\"/machine/link.js\"></script>\n</body>\n</html>\n"
}

/// What a host is to the gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostRoute {
    /// The object host.
    Objects,
    /// A site under a registry name.
    Site(Target),
}

/// The route of a `Host` header against `suffix`: the object host first,
/// then a registry name. `None` for a host the gateway does not answer.
#[must_use]
pub fn route_host(host: &str, suffix: &str) -> Option<HostRoute> {
    if is_object_host(host, suffix) {
        return Some(HostRoute::Objects);
    }
    parse_host(host, suffix).map(HostRoute::Site)
}

/// Whether `host` is `bud.<suffix>`, in any case and with any port.
#[must_use]
fn is_object_host(host: &str, suffix: &str) -> bool {
    let Some(host) = strip_port(host.trim()) else {
        return false;
    };
    let suffix = suffix.trim_matches('.');
    if suffix.is_empty() {
        return false;
    }
    host.eq_ignore_ascii_case(&format!("{OBJECT_HOST_LABEL}.{suffix}"))
}

/// One view of an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectView {
    /// The canonical text.
    Text,
    /// The frame stream file.
    Frames,
    /// The content itself, whole or a range of it; public objects only.
    Content,
    /// The stored QR video of a public object.
    Film,
    /// A thumbnail made from a public picture ([`super::derived`]).
    Derived,
    /// The canvas page.
    Qr,
}

impl ObjectView {
    /// The media type the view is served as.
    #[must_use]
    pub const fn mime(self) -> &'static str {
        match self {
            Self::Text => "text/plain; charset=utf-8",
            Self::Frames | Self::Content | Self::Film => "application/octet-stream",
            Self::Derived => "image/jpeg",
            Self::Qr => "text/html; charset=utf-8",
        }
    }
}

/// The commitment and view a `/o/<commitment>/<view>` path names: 64 hex
/// digits (an optional `0x`), then `text`, `frames`, `content`, `film`,
/// `view` or `qr`,
/// nothing after.
#[must_use]
pub fn parse_object_view(path: &str) -> Option<(ObjectKey, ObjectView)> {
    let rest = path.strip_prefix(OBJECT_VIEW_PREFIX)?;
    let (hex_part, view) = rest.split_once('/')?;
    let hex_part = hex_part.strip_prefix("0x").unwrap_or(hex_part);
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut key = [0u8; 32];
    hex::decode_to_slice(hex_part, &mut key).ok()?;
    if key == [0u8; 32] {
        return None;
    }
    let view = match view {
        "text" => ObjectView::Text,
        "frames" => ObjectView::Frames,
        "content" => ObjectView::Content,
        "film" => ObjectView::Film,
        "view" => ObjectView::Derived,
        "qr" => ObjectView::Qr,
        _ => return None,
    };
    Some((key, view))
}

/// The canvas page: static, the same bytes for every object. Its script
/// reads the commitment from the address. `machine`: the gateway has the
/// machine's module, and the page plays QR videos.
#[must_use]
pub fn qr_page(machine: bool) -> String {
    if machine {
        return "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
             <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
             <title>B.U.D. film</title>\n</head>\n<body>\n\
             <canvas id=\"frames\" width=\"1\" height=\"1\"></canvas>\n\
             <p id=\"status\" role=\"status\">reading the film</p>\n\
             <p><a id=\"save\" hidden>Save the content</a></p>\n\
             <p>Symbols a picture: <code>?line=1</code>, 3, 6, 9 or 24. \
             Pictures a second: <code>?fps=10</code>.</p>\n\
             <script type=\"module\" src=\"/machine/page.js\"></script>\n</body>\n</html>\n"
            .to_owned();
    }
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <title>B.U.D. frames</title>\n</head>\n<body>\n\
         <canvas id=\"frames\" width=\"1\" height=\"1\"></canvas>\n\
         <p id=\"status\">reading frames</p>\n\
         <p>Choose a layout with <code>?planes=3&amp;tiles=2x2&amp;px=4&amp;fps=10</code>.</p>\n\
         <script src=\"{QR_SCRIPT_PATH}\"></script>\n</body>\n</html>\n"
    )
}

/// The canvas page's script: the tree's level-L tables, then the drawing
/// code.
#[must_use]
pub fn qr_script() -> String {
    format!("{}{}", level_l_tables_js(), include_str!("qr_page.js"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::params::RESERVED_LABELS;

    const SUFFIX: &str = "budlum.xyz";

    #[test]
    fn a_site_name_cannot_shadow_the_object_host() {
        // The label is reserved: no name resolves there, and the object
        // host is answered before any name is looked at.
        assert!(RESERVED_LABELS.contains(&OBJECT_HOST_LABEL));
        assert_eq!(parse_host("bud.budlum.xyz", SUFFIX), None);
        for host in ["bud.budlum.xyz", "BUD.Budlum.XYZ", "bud.budlum.xyz:8443"] {
            assert_eq!(route_host(host, SUFFIX), Some(HostRoute::Objects), "{host}");
        }
        // Neither a subdomain called `bud` nor a name under it is the host.
        assert_eq!(route_host("bud.ayaz.budlum.xyz", SUFFIX), None);
        assert_eq!(route_host("x.bud.budlum.xyz", SUFFIX), None);
        assert_eq!(route_host("bud.evil.example", SUFFIX), None);
        assert_eq!(route_host("bud.budlum.xyz:0", SUFFIX), None);
        assert!(matches!(
            route_host("ayaz.budlum.xyz", SUFFIX),
            Some(HostRoute::Site(t)) if t.name == "ayaz.bud"
        ));
    }

    #[test]
    fn an_object_view_path_names_a_commitment_and_a_view() {
        let hex = "ab".repeat(32);
        assert_eq!(
            parse_object_view(&format!("/o/{hex}/text")),
            Some(([0xab; 32], ObjectView::Text))
        );
        assert_eq!(
            parse_object_view(&format!("/o/0x{hex}/frames")),
            Some(([0xab; 32], ObjectView::Frames))
        );
        assert_eq!(
            parse_object_view(&format!("/o/{hex}/film")),
            Some(([0xab; 32], ObjectView::Film))
        );
        assert_eq!(
            parse_object_view(&format!("/o/{hex}/view")),
            Some(([0xab; 32], ObjectView::Derived))
        );
        assert_eq!(
            parse_object_view(&format!("/o/{hex}/qr")),
            Some(([0xab; 32], ObjectView::Qr))
        );
        for bad in [
            format!("/o/{hex}"),
            format!("/o/{hex}/"),
            format!("/o/{hex}/text/"),
            format!("/o/{hex}/png"),
            format!("/o/{}/text", "00".repeat(32)),
            format!("/o/{}/text", "ab".repeat(31)),
            format!("/o/{}g/text", "ab".repeat(31) + "a"),
            format!("/bud/{hex}"),
        ] {
            assert_eq!(parse_object_view(&bad), None, "{bad}");
        }
    }

    #[test]
    fn the_qr_page_draws_from_the_frame_stream_and_serves_no_picture() {
        let page = qr_page(false);
        assert!(page.contains(&format!("<script src=\"{QR_SCRIPT_PATH}\"></script>")));
        assert!(!page.contains("<img"));
        assert!(QR_PAGE_CSP.contains("img-src 'none'"));
        // The gateway keeps the page's policy: it is stricter than its floor.
        let headers = crate::web_gateway::policy::content_headers_with_csp(
            ObjectView::Qr.mime(),
            crate::web_gateway::policy::RESOLUTION_CACHE,
            Some(QR_PAGE_CSP),
        );
        assert!(headers
            .iter()
            .any(|(n, v)| n == "content-security-policy" && v == QR_PAGE_CSP));
        let script = qr_script();
        assert!(script.contains("\"/frames\""));
        assert!(script.contains("BUDFRMS1"));
        // The script draws with the encoder's own tables.
        assert!(script.starts_with("const CAP=[[26,7,19,1,0,0],"));
        assert!(script.contains("[3706,30,118,19,119,6]]"));
        assert!(script.contains("[6,30,58,86,114,142,170]]"));
        assert_eq!(
            qr_page(false),
            page,
            "the page is the same for every object"
        );
    }

    #[test]
    fn the_film_page_runs_its_own_machine_and_no_one_elses() {
        let page = qr_page(true);
        assert!(page.contains("src=\"/machine/page.js\""));
        assert!(!page.contains("<img") && !page.contains("style"));
        // Every script it reaches is served, and each names only the others.
        for path in ["desk", "film", "machine", "machine-worker", "page", "link"] {
            let script = machine_file(&format!("/machine/{path}.js")).unwrap();
            for part in script.split("from \"").skip(1) {
                let name = part.split('"').next().unwrap_or_default();
                let name = name.strip_prefix("./").unwrap();
                if CLIENT_SCRIPT_PATH.ends_with(name) {
                    // The build's own, served from where the module lies.
                    continue;
                }
                assert!(
                    machine_file(&format!("/machine/{name}")).is_some(),
                    "{name}"
                );
            }
        }
        assert!(machine_file("/machine/../qr.js").is_none());
        // A site cannot ask for the policy this page has.
        let site = crate::web_gateway::policy::content_headers_with_csp(
            "text/html",
            crate::web_gateway::policy::RESOLUTION_CACHE,
            Some(FILM_PAGE_CSP),
        );
        assert!(!site.iter().any(|(_, v)| v.contains("wasm-unsafe-eval")));
        let own = crate::web_gateway::policy::own_page_headers(
            "text/html",
            crate::web_gateway::policy::RESOLUTION_CACHE,
            FILM_PAGE_CSP,
        );
        assert!(own.iter().any(|(_, v)| v == FILM_PAGE_CSP));
    }

    #[test]
    fn a_link_page_is_one_page_and_asks_for_the_volume_by_its_tag() {
        let tag = "ab".repeat(32);
        assert_eq!(
            parse_link_path(&format!("/c/{tag}")),
            Some(([0xab; 32], false))
        );
        assert_eq!(
            parse_link_path(&format!("/c/{tag}/volume")),
            Some(([0xab; 32], true))
        );
        for bad in ["/c/", "/c/ab", "/o/", &format!("/c/{tag}/x")] {
            assert_eq!(parse_link_path(bad), None, "{bad}");
        }
        assert!(link_page().contains("src=\"/machine/link.js\""));
        let script = machine_file("/machine/link.js").unwrap();
        // The key is read from the address and goes into the module alone:
        // the one request the page makes names the path.
        assert_eq!(script.matches("fetch(").count(), 1);
        assert!(script.contains("fetch(`${location.pathname}/volume`)"));
        assert!(!script.contains("innerHTML"));
    }
}
