//! Response policy: headers, rate limit and block list (B14, `A9`).
//!
//! Three things here are policy in the strict sense: they decide what a reader
//! is allowed to see and how often. All three are pure functions of their
//! inputs plus a carried state, so each rule is a unit test.
//!
//! # Origins
//!
//! Every `ad.budlum.xyz` is its own origin only once `budlum.xyz` is on the
//! Public Suffix List. Before that a site can set a cookie for `.budlum.xyz`
//! and affect the main site and every other name. The gateway's part of that
//! rule is simple and absolute: it sets no cookie at all, ever. That is what
//! `is_forbidden_header` enforces on the way out.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::net::IpAddr;

/// The headers every response carries.
///
/// `frame-ancestors 'none'` refuses framing entirely: a `.bud` site cannot be
/// put in an iframe, which removes the clickjacking surface a shared origin
/// pattern would otherwise carry. `no-referrer` keeps one name from learning
/// which other name a reader came from.
const DEFAULT_CSP: &str = "default-src 'self'; frame-ancestors 'none'";

/// A header the gateway must never emit.
///
/// `set-cookie` is the one that matters: a cookie set from a gateway response
/// belongs to `budlum.xyz`, not to the name, and would be sent to every other
/// name on the suffix. The rest are headers a gateway has no business
/// asserting: it is not the origin's application, and claims about
/// authentication, transport security or policy that the gateway invents are
/// read by the browser as if the site had made them.
#[must_use]
fn is_forbidden_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "set-cookie"
            | "clear-site-data"
            | "strict-transport-security"
            | "public-key-pins"
            | "alt-svc"
            | "access-control-allow-origin"
            | "access-control-allow-credentials"
            | "content-security-policy-report-only"
            | "x-frame-options"
    )
}

/// Whether `candidate` is at least as strict as `baseline` for a CSP.
///
/// The gateway can only narrow a site's loading rules, never widen them. A
/// site that declares its own policy is accepted only when it is a superset of
/// the baseline directives: it must carry `default-src` and `frame-ancestors`,
/// and it must not add a scheme or host the baseline does not reach. This is a
/// deliberately conservative comparison: a directive the gateway cannot parse
/// counts as wider, so an unparsable policy is refused rather than trusted.
#[must_use]
fn csp_is_at_least_as_strict(candidate: &str, baseline: &str) -> bool {
    let parse = |policy: &str| -> Option<BTreeMap<String, Vec<String>>> {
        // Restrict to RFC 9110 visible ASCII header-field bytes and a single
        // policy (no commas). Non-ASCII bytes cause `HeaderValue::from_str` to
        // fail on emission, which would drop the CSP header if accepted here.
        if !policy
            .bytes()
            .all(|b| b == b'\t' || (0x20..=0x7E).contains(&b))
            || policy.contains(',')
        {
            return None;
        }
        let mut parsed = BTreeMap::new();
        for directive in policy.split(';') {
            let mut parts = directive.split_whitespace();
            let Some(name) = parts.next() else {
                continue;
            };
            if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return None;
            }
            let values = parts.map(str::to_ascii_lowercase).collect();
            // Browsers honor the first duplicate directive; a map that kept
            // the last one could approve `default-src *; default-src 'none'`.
            if parsed.insert(name.to_ascii_lowercase(), values).is_some() {
                return None;
            }
        }
        Some(parsed)
    };
    let (Some(candidate), Some(baseline)) = (parse(candidate), parse(baseline)) else {
        return false;
    };
    if candidate.is_empty() {
        return false;
    }
    for (name, baseline_values) in &baseline {
        let Some(candidate_values) = candidate.get(name) else {
            return false;
        };
        // An empty floor directive (`sandbox`) is matched by the same empty
        // directive; any token added to it widens it and fails below.
        if candidate_values.is_empty() && !baseline_values.is_empty() {
            return false;
        }
        // CSP's `'none'` is the empty source set, and therefore narrower
        // than any source list. It only means that when it stands alone:
        // `'none' https://host` is not an empty set (and is not accepted).
        if candidate_values.len() == 1 && candidate_values[0] == "'none'" {
            continue;
        }
        for value in candidate_values {
            if !baseline_values.contains(value) {
                return false;
            }
        }
    }
    let floor_defaults = baseline.get("default-src");
    candidate.iter().all(|(name, values)| {
        baseline.contains_key(name)
            || is_valid_narrowing_directive(name, values)
            || is_fetch_directive_within(name, values, floor_defaults)
    })
}

/// Fetch directives a browser checks in place of `default-src`.
const FETCH_DIRECTIVES: [&str; 11] = [
    "child-src",
    "connect-src",
    "font-src",
    "frame-src",
    "img-src",
    "manifest-src",
    "media-src",
    "object-src",
    "script-src",
    "style-src",
    "worker-src",
];

/// A fetch directive replaces `default-src` for its kind of request, so it
/// narrows only when every source it names is one the floor's `default-src`
/// already allows, or when it is the empty set (`'none'` alone).
fn is_fetch_directive_within(name: &str, values: &[String], floor: Option<&Vec<String>>) -> bool {
    if !FETCH_DIRECTIVES.contains(&name) || values.is_empty() {
        return false;
    }
    if values == ["'none'"] {
        return true;
    }
    let Some(floor) = floor else {
        return false;
    };
    if floor.as_slice() == ["'none'"] {
        return false;
    }
    values.iter().all(|value| floor.contains(value))
}

/// Extra directives a site may add only when their token list genuinely narrows
/// origin behaviour (for example `base-uri` and `form-action` may carry only
/// `'none'` or `'self'`, never external exfiltration origins or `javascript:`).
fn is_valid_narrowing_directive(name: &str, values: &[String]) -> bool {
    match name {
        "frame-ancestors" => values == ["'none'"],
        "base-uri" | "form-action" => match values {
            [single] => single == "'none'" || single == "'self'",
            _ => false,
        },
        "upgrade-insecure-requests" | "block-all-mixed-content" => values.is_empty(),
        "sandbox" => values.iter().all(|token| {
            matches!(
                token.as_str(),
                "allow-downloads"
                    | "allow-forms"
                    | "allow-modals"
                    | "allow-orientation-lock"
                    | "allow-pointer-lock"
                    | "allow-presentation"
                    | "allow-scripts"
            )
        }),
        "require-trusted-types-for" => values == ["'script'"],
        "trusted-types" => values == ["'none'"],
        _ => false,
    }
}

/// The CSP floor for SVG: an image that can carry script is served with no
/// sources at all and sandboxed, so opening it directly runs nothing.
const SVG_SANDBOX_CSP: &str = "default-src 'none'; sandbox; frame-ancestors 'none'";

/// Whether `mime` is SVG, ignoring parameters such as a charset.
fn is_svg(mime: &str) -> bool {
    mime.split(';')
        .next()
        .is_some_and(|essence| essence.trim().eq_ignore_ascii_case("image/svg+xml"))
}

/// A header value with no control bytes (CR and LF included), or `fallback`.
fn sanitize_header_value(raw: &str, fallback: &str) -> String {
    if raw.is_empty() || raw.bytes().any(|b| b.is_ascii_control()) {
        fallback.to_string()
    } else {
        raw.to_string()
    }
}

/// The headers a successful content response carries.
///
/// `cache_control` differs by what is being answered: an object addressed by
/// `ContentId` never changes, so it is immutable for a year; a name
/// resolution answers with whatever the record says at the current height, so
/// it is short lived. Caching a resolution for a year would serve a site whose
/// name has changed hands.
#[must_use]
fn content_headers(mime: &str, cache_control: &str) -> Vec<(String, String)> {
    let clean_mime = sanitize_header_value(mime, "application/octet-stream");
    let clean_cache = sanitize_header_value(cache_control, "no-store");
    let baseline_csp = if is_svg(&clean_mime) {
        SVG_SANDBOX_CSP
    } else {
        DEFAULT_CSP
    };
    vec![
        ("content-type".to_string(), clean_mime),
        ("cache-control".to_string(), clean_cache),
        (
            "content-security-policy".to_string(),
            baseline_csp.to_string(),
        ),
        ("x-content-type-options".to_string(), "nosniff".to_string()),
        ("referrer-policy".to_string(), "no-referrer".to_string()),
        (
            "cross-origin-resource-policy".to_string(),
            "same-origin".to_string(),
        ),
    ]
}

/// `Cache-Control` for content addressed by `ContentId`: it can never change.
pub const IMMUTABLE_CACHE: &str = "public, max-age=31536000, immutable";

/// `Cache-Control` for a name resolution: short, because a record can move.
pub const RESOLUTION_CACHE: &str = "public, max-age=10";

/// Apply the site's own CSP when it is stricter than the baseline, and refuse
/// to apply it otherwise.
///
/// Returns the header list the gateway will actually send. A site's candidate
/// policy that is not at least as strict as `DEFAULT_CSP` is dropped, and the
/// baseline is sent: the gateway's policy is a floor, not a default.
#[must_use]
pub fn content_headers_with_csp(
    mime: &str,
    cache_control: &str,
    site_csp: Option<&str>,
) -> Vec<(String, String)> {
    let mut headers = content_headers(mime, cache_control);
    let floor_csp = if is_svg(mime) {
        SVG_SANDBOX_CSP
    } else {
        DEFAULT_CSP
    };
    if let Some(site) = site_csp {
        if csp_is_at_least_as_strict(site, floor_csp) {
            for (name, value) in &mut headers {
                if name == "content-security-policy" {
                    *value = site.to_string();
                }
            }
        }
    }
    headers.retain(|(name, _)| !is_forbidden_header(name));
    headers
}

/// The headers of a page the gateway wrote itself, under the page's own
/// policy. The floor of [`content_headers_with_csp`] is for bytes somebody
/// else published; this policy is a constant of this program, which its
/// `'static` holds it to.
#[must_use]
pub fn own_page_headers(
    mime: &str,
    cache_control: &str,
    csp: &'static str,
) -> Vec<(String, String)> {
    let mut headers = content_headers(mime, cache_control);
    for (name, value) in &mut headers {
        if name == "content-security-policy" {
            csp.clone_into(value);
        }
    }
    headers
}

/// Most clients the limiter remembers at once.
///
/// One entry is a short key and two integers, so the table stays within a few
/// megabytes. A client past the bound is refused rather than remembered: the
/// memory the limiter holds must not grow with the number of addresses an
/// attacker can name.
const MAX_TRACKED_CLIENTS: usize = 65_536;

/// How many times one client's budget an IPv6 site (a `/48`) may spend. A site
/// holds 65,536 client prefixes: without a bound of its own one of them could
/// fill the whole table, and every reader who came later was refused.
const SITE_FACTOR: u32 = 16;

/// A fixed-window rate limiter, per client address.
///
/// Per client, not global: one reader cannot spend another reader's budget. The
/// window is chosen by the caller in seconds and carried with the state, so a
/// test can advance a clock instead of sleeping.
///
/// The table is swept whenever the window changes, so a closed window is
/// forgotten without a caller having to ask, and it holds at most
/// `MAX_TRACKED_CLIENTS` keys. Both bounds hold whatever the keys are: a key is
/// only as trustworthy as the caller that derived it, and the gateway derives
/// it from the socket peer or from a configured proxy, never from a header the
/// client chose.
#[derive(Debug, Clone)]
pub struct RateLimiter {
    per_window: u32,
    window_secs: u64,
    counts: BTreeMap<IpAddr, (u64, u32)>,
    /// The window `counts` was last swept for.
    swept_window: Option<u64>,
}

/// What the limiter decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitDecision {
    /// The request counts against a fresh window.
    Allowed,
    /// The request counts against a window that was already open.
    AllowedWithinWindow,
    /// The budget for this window is spent.
    Refused,
}

impl RateLimiter {
    /// A limiter allowing `per_window` requests in each `window_secs` window.
    #[must_use]
    pub fn new(per_window: u32, window_secs: u64) -> Self {
        Self {
            per_window,
            window_secs: window_secs.max(1),
            counts: BTreeMap::new(),
            swept_window: None,
        }
    }

    /// Count one request from `client` at `now_secs`, against its site first: a
    /// site at its limit takes no more rows.
    pub fn check(&mut self, client: IpAddr, now_secs: u64) -> LimitDecision {
        let key = crate::rpc::rate_limit_bucket_key(client);
        let site = crate::rpc::site_bucket_key(client);
        let site_limit = self.per_window.saturating_mul(SITE_FACTOR);
        if site != key && self.count(site, site_limit, now_secs) == LimitDecision::Refused {
            return LimitDecision::Refused;
        }
        self.count(key, self.per_window, now_secs)
    }

    /// Count one request against `key`.
    ///
    /// A key the table does not hold is refused once the table is full. A key
    /// it holds keeps its own budget whatever the table holds.
    fn count(&mut self, key: IpAddr, limit: u32, now_secs: u64) -> LimitDecision {
        let window = now_secs / self.window_secs;
        if self.swept_window != Some(window) {
            self.sweep(window);
        }
        if self.per_window == 0 {
            return LimitDecision::Refused;
        }
        if let Some((_, used)) = self.counts.get_mut(&key) {
            return if *used >= limit {
                LimitDecision::Refused
            } else {
                *used = used.saturating_add(1);
                LimitDecision::AllowedWithinWindow
            };
        }
        if self.counts.len() >= MAX_TRACKED_CLIENTS {
            return LimitDecision::Refused;
        }
        self.counts.insert(key, (window, 1));
        LimitDecision::Allowed
    }

    /// Drop the keys whose window has closed, so the table does not grow with
    /// every address that ever connected. `check` runs it once whenever the
    /// window changes.
    fn sweep(&mut self, window: u64) {
        self.counts.retain(|_, (open, _)| *open == window);
        self.swept_window = Some(window);
    }

    /// Test-only view of limiter key retention after a window is pruned.
    #[cfg(test)]
    #[must_use]
    fn tracked_keys(&self) -> usize {
        self.counts.len()
    }
}

/// The gateway's block list.
///
/// A block list affects this gateway only. It never writes a chain record and
/// never changes what the name resolves to: a blocked name still resolves from
/// any other gateway, from the browser extension and from the wallet. The
/// block is a statement by this operator about what it will serve, which is
/// the only statement a host can honestly make.
#[derive(Debug, Clone, Default)]
pub struct BlockList {
    names: BTreeSet<String>,
}

/// The HTTP status a blocked name answers with: unavailable for legal reasons.
pub const BLOCKED_STATUS: u16 = 451;

impl BlockList {
    /// A block list from an iterator of names, normalised to lowercase.
    #[must_use]
    pub fn from_names<I: IntoIterator<Item = String>>(names: I) -> Self {
        Self {
            names: names
                .into_iter()
                .map(|name| name.trim().to_ascii_lowercase())
                .filter(|name| !name.is_empty())
                .collect(),
        }
    }

    /// Whether `name` is blocked.
    #[must_use]
    pub fn is_blocked(&self, name: &str) -> bool {
        self.names.contains(&name.trim().to_ascii_lowercase())
    }

    /// How many names are blocked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.names.len()
    }

    /// Whether the list is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_response_never_carries_a_cookie() {
        // The whole origin-isolation argument rests on this. A cookie set here
        // would be scoped to the suffix the gateway answers for, not to the
        // name, and would follow the reader to every other name.
        assert!(is_forbidden_header("Set-Cookie"));
        assert!(is_forbidden_header("set-cookie"));
        assert!(is_forbidden_header("Access-Control-Allow-Origin"));
        assert!(!is_forbidden_header("content-type"));
        // The builder drops anything forbidden even if a caller slips it in.
        let headers = content_headers_with_csp("text/html", IMMUTABLE_CACHE, None);
        assert!(headers.iter().all(|(name, _)| !is_forbidden_header(name)));
        assert!(headers.iter().all(|(name, _)| name != "set-cookie"));
    }

    #[test]
    fn the_baseline_headers_are_present_on_every_content_response() {
        let headers = content_headers_with_csp("text/css", IMMUTABLE_CACHE, None);
        let get = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
        };
        assert_eq!(get("content-type"), Some("text/css"));
        assert_eq!(get("cache-control"), Some(IMMUTABLE_CACHE));
        assert_eq!(get("content-security-policy"), Some(DEFAULT_CSP));
        assert_eq!(get("x-content-type-options"), Some("nosniff"));
        assert_eq!(get("referrer-policy"), Some("no-referrer"));
        assert_eq!(get("cross-origin-resource-policy"), Some("same-origin"));
    }

    #[test]
    fn content_is_immutable_but_a_resolution_is_not() {
        assert!(IMMUTABLE_CACHE.contains("immutable"));
        assert!(RESOLUTION_CACHE.contains("max-age=10"));
        // A resolution cached for a year would outlive the name's owner.
        assert!(!RESOLUTION_CACHE.contains("31536000"));
    }

    #[test]
    fn a_site_may_narrow_the_policy_but_not_widen_it() {
        // Narrowing: same directives, a stricter source list.
        assert!(csp_is_at_least_as_strict(
            "default-src 'none'; frame-ancestors 'none'",
            DEFAULT_CSP
        ));
        // Narrowing by adding a restricting directive.
        assert!(csp_is_at_least_as_strict(
            "default-src 'self'; frame-ancestors 'none'; sandbox",
            DEFAULT_CSP
        ));
        // Widening: an extra source. In particular, `'none'` only narrows
        // when it is the sole source (CSP ignores it when combined).
        assert!(!csp_is_at_least_as_strict(
            "default-src 'self' https://cdn.example; frame-ancestors 'none'",
            DEFAULT_CSP
        ));
        assert!(!csp_is_at_least_as_strict(
            "default-src 'none' https://cdn.example; frame-ancestors 'none'",
            DEFAULT_CSP
        ));
        // Widening: framing allowed.
        assert!(!csp_is_at_least_as_strict(
            "default-src 'self'; frame-ancestors *",
            DEFAULT_CSP
        ));
        // Missing the baseline directive altogether.
        assert!(!csp_is_at_least_as_strict(
            "frame-ancestors 'none'",
            DEFAULT_CSP
        ));
        // Unparsable is refused, not trusted.
        assert!(!csp_is_at_least_as_strict("", DEFAULT_CSP));
        // Reject duplicates rather than evaluating the last while a browser
        // enforces the first (which could be arbitrarily permissive).
        assert!(!csp_is_at_least_as_strict(
            "default-src *; default-src 'none'; frame-ancestors 'none'",
            DEFAULT_CSP
        ));
        assert!(!csp_is_at_least_as_strict(
            "default-src 'self'; frame-ancestors *; frame-ancestors 'none'",
            DEFAULT_CSP
        ));
        assert!(!csp_is_at_least_as_strict(
            "default-src 'self'; frame-ancestors 'none'\r\nx: y",
            DEFAULT_CSP
        ));
    }

    #[test]
    fn a_refused_site_policy_leaves_the_baseline_in_place() {
        assert!(!csp_is_at_least_as_strict(
            "default-src *; frame-ancestors *",
            DEFAULT_CSP
        ));
        let widened = content_headers_with_csp(
            "text/html",
            IMMUTABLE_CACHE,
            Some("default-src *; frame-ancestors *"),
        );
        let csp = widened
            .iter()
            .find(|(name, _)| name == "content-security-policy")
            .expect("the baseline is always sent");
        assert_eq!(csp.1, DEFAULT_CSP);

        let narrowed = content_headers_with_csp(
            "text/html",
            IMMUTABLE_CACHE,
            Some("default-src 'none'; frame-ancestors 'none'"),
        );
        let csp = narrowed
            .iter()
            .find(|(name, _)| name == "content-security-policy")
            .unwrap();
        assert_eq!(csp.1, "default-src 'none'; frame-ancestors 'none'");
    }

    fn client(n: u32) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::from(0x0A00_0000 + n))
    }

    #[test]
    fn one_ipv6_site_cannot_fill_the_rate_limiter() {
        let mut limiter = RateLimiter::new(2, 60);
        let of = |site: u16, subnet: u16| {
            IpAddr::V6(std::net::Ipv6Addr::new(
                0x2001, 0xdb8, site, subnet, 0, 0, 0, 1,
            ))
        };
        let served = (0..=u16::MAX)
            .filter(|n| limiter.check(of(0xcafe, *n), 0) != LimitDecision::Refused)
            .count();
        assert_eq!(served as u32, 2 * SITE_FACTOR);
        assert_eq!(limiter.tracked_keys(), served + 1);
        assert_eq!(limiter.check(of(0xbeef, 0), 0), LimitDecision::Allowed);
        assert_eq!(limiter.check(client(0), 0), LimitDecision::Allowed);
    }

    #[test]
    fn the_rate_limiter_counts_per_key_and_resets_with_the_window() {
        let mut limiter = RateLimiter::new(2, 60);
        assert_eq!(limiter.check(client(100001), 0), LimitDecision::Allowed);
        assert_eq!(
            limiter.check(client(100001), 10),
            LimitDecision::AllowedWithinWindow
        );
        assert_eq!(limiter.check(client(100001), 20), LimitDecision::Refused);
        // Another key is unaffected: one reader cannot spend another's budget.
        assert_eq!(limiter.check(client(100002), 20), LimitDecision::Allowed);
        // A new window resets the count and forgets the keys of the window
        // that closed: `b` was last seen in window 0.
        assert_eq!(limiter.check(client(100001), 60), LimitDecision::Allowed);
        assert_eq!(limiter.tracked_keys(), 1);
        // A later window forgets `a` too: the only key left is the new one.
        assert_eq!(limiter.check(client(100003), 120), LimitDecision::Allowed);
        assert_eq!(limiter.tracked_keys(), 1);
    }

    /// The table must not hold one entry per address that ever connected.
    ///
    /// A client that names a different address on every request added an
    /// entry per request, and nothing removed them. The table is bounded at
    /// 65,536 clients, and a new client past the bound is refused rather than
    /// remembered, so the memory the limiter holds does not grow with the
    /// traffic an attacker chooses to send.
    #[test]
    fn the_rate_limiter_holds_at_most_a_fixed_number_of_clients() {
        let mut limiter = RateLimiter::new(2, 60);
        let mut refused = 0usize;
        for i in 0..70_000u32 {
            if limiter.check(client(i), 0) == LimitDecision::Refused {
                refused += 1;
            }
        }
        assert!(
            limiter.tracked_keys() <= 65_536,
            "tracked {} clients, the bound is 65536",
            limiter.tracked_keys()
        );
        assert_eq!(
            refused,
            70_000 - 65_536,
            "every client past the bound is refused"
        );
        // A client already in the table keeps its own budget.
        assert_eq!(
            limiter.check(client(0), 1),
            LimitDecision::AllowedWithinWindow
        );
    }

    /// A closed window is forgotten without anyone calling `prune`.
    #[test]
    fn the_rate_limiter_forgets_closed_windows_by_itself() {
        let mut limiter = RateLimiter::new(2, 60);
        for i in 0..1_000u32 {
            let _ = limiter.check(client(i), 0);
        }
        assert_eq!(limiter.tracked_keys(), 1_000);
        let _ = limiter.check(client(100004), 60);
        assert_eq!(
            limiter.tracked_keys(),
            1,
            "the window of the first 1000 clients is closed"
        );
    }

    /// Being full for one window must not lock the gateway for the next one.
    #[test]
    fn a_full_rate_limiter_admits_new_clients_once_the_window_rolls() {
        let mut limiter = RateLimiter::new(2, 60);
        for i in 0..70_000u32 {
            let _ = limiter.check(client(i), 0);
        }
        assert_eq!(limiter.check(client(100005), 60), LimitDecision::Allowed);
    }

    #[test]
    fn the_block_list_affects_this_gateway_only_and_is_case_insensitive() {
        let list = BlockList::from_names(["Phish.bud".to_string(), "  ".to_string()]);
        assert_eq!(list.len(), 1, "an empty entry is not a name");
        assert!(list.is_blocked("phish.bud"));
        assert!(list.is_blocked("PHISH.BUD"));
        assert!(!list.is_blocked("ayaz.bud"));
        assert!(!BlockList::default().is_blocked("phish.bud"));
        assert_eq!(BLOCKED_STATUS, 451);
    }

    #[test]
    fn non_ascii_and_comma_site_csp_fall_back_to_baseline_and_zero_rate_refuses() {
        // Non-ASCII bytes in an allowed narrowing directive would fail HTTP
        // HeaderValue encoding and strip CSP if accepted; commas split policies.
        for bad in [
            "default-src 'self'; frame-ancestors 'none'; base-uri \u{00e9}",
            "default-src 'self'; frame-ancestors 'none'; sandbox \u{200b}",
            "default-src 'self'; frame-ancestors 'none'; base-uri 'self', default-src *",
        ] {
            assert!(
                !csp_is_at_least_as_strict(bad, DEFAULT_CSP),
                "malformed CSP must be refused: {bad:?}"
            );
            let headers = content_headers_with_csp("text/html", IMMUTABLE_CACHE, Some(bad));
            let csp = headers
                .iter()
                .find(|(name, _)| name == "content-security-policy")
                .expect("baseline CSP must remain present");
            assert_eq!(csp.1, DEFAULT_CSP);
        }

        let mut zero = RateLimiter::new(0, 60);
        assert_eq!(zero.check(client(0), 0), LimitDecision::Refused);
        assert_eq!(zero.tracked_keys(), 0);
    }

    #[test]
    fn csp_narrowing_directives_restrict_base_uri_form_action_and_sandbox() {
        for good in [
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'",
            "default-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'none'",
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'; sandbox allow-scripts",
        ] {
            assert!(
                csp_is_at_least_as_strict(good, DEFAULT_CSP),
                "strict narrowing directive must be accepted: {good:?}"
            );
        }
        for bad in [
            "default-src 'self'; frame-ancestors 'none'; base-uri https://evil.example",
            "default-src 'self'; frame-ancestors 'none'; form-action https://phish.example",
            "default-src 'self'; frame-ancestors 'none'; form-action javascript:alert(1)",
            "default-src 'self'; frame-ancestors 'none'; sandbox allow-scripts allow-same-origin",
            "default-src 'self'; frame-ancestors 'none'; base-uri 'self' 'none'",
        ] {
            assert!(
                !csp_is_at_least_as_strict(bad, DEFAULT_CSP),
                "loosening directive value must be refused: {bad:?}"
            );
        }
    }

    #[test]
    fn a_fetch_directive_narrows_only_within_the_floors_default_sources() {
        for good in [
            "default-src 'none'; script-src 'self'; connect-src 'self'; img-src 'none'; frame-ancestors 'none'",
            "default-src 'self'; style-src 'none'; frame-ancestors 'none'",
        ] {
            assert!(
                csp_is_at_least_as_strict(good, DEFAULT_CSP),
                "a fetch directive inside the floor must be accepted: {good:?}"
            );
        }
        for bad in [
            "default-src 'none'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
            "default-src 'none'; connect-src https://exfil.example; frame-ancestors 'none'",
            "default-src 'none'; img-src *; frame-ancestors 'none'",
            "default-src 'none'; script-src; frame-ancestors 'none'",
        ] {
            assert!(
                !csp_is_at_least_as_strict(bad, DEFAULT_CSP),
                "a fetch directive past the floor must be refused: {bad:?}"
            );
        }
        // The SVG floor has no sources: only an empty set narrows it.
        assert!(!csp_is_at_least_as_strict(
            "default-src 'none'; script-src 'self'; sandbox; frame-ancestors 'none'",
            SVG_SANDBOX_CSP
        ));
        assert!(csp_is_at_least_as_strict(
            "default-src 'none'; img-src 'none'; sandbox; frame-ancestors 'none'",
            SVG_SANDBOX_CSP
        ));
    }

    #[test]
    fn block_list_trims_lookup_whitespace_and_headers_strip_crlf() {
        let list = BlockList::from_names(["blocked.bud".to_string()]);
        assert!(
            list.is_blocked("  BLOCKED.bud \t"),
            "is_blocked must match trimmed case-folded names symmetrically with from_names"
        );
        let headers = content_headers_with_csp("text/html\r\nx-injected: 1", IMMUTABLE_CACHE, None);
        for (name, value) in &headers {
            assert!(
                !name.bytes().any(|b| b < 0x20 || b == 0x7f)
                    && !value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0),
                "emitted header must never contain CR/LF/NUL bytes: {name}: {value:?}"
            );
        }
    }
}
