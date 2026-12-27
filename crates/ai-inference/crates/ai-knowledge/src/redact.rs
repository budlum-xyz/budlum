//! Secret masking - hides confidential values in LLM input and in generated
//! artifacts while preserving code shape and line structure.
//!
//! Closed-circuit principle: no text entering AI inference layer may contain an API key,
//! token or password. This module cleans text in two layers:
//! 1) key-name patterns (`api_key: x`, `token = "y"`),
//! 2) known secret shapes (`sk-...`, `AKIA...`, `ghp_...`, JWT),
//! 3) PEM private key blocks (the base64 body lines carry no key name).

/// The fixed token substituted after masking.
pub const REDACTION_TOKEN: &str = "<SECRET:MASKED>";

const SECRET_KEYWORDS: &[&str] = &[
    "api_key",
    "apikey",
    "access_key",
    "secret",
    "token",
    "password",
    "passwd",
    "pwd",
    "private_key",
    "client_secret",
    "auth",
    "credential",
    "passphrase",
    "seed",
    "mnemonic",
    "privkey",
    "wallet_key",
];

/// Names of two words, written without a separator so that `private key`,
/// `private_key`, `private-key` and `privateKey` are the same name.
const TWO_WORD_KEYS: &[&str] = &[
    "apikey",
    "accesskey",
    "privatekey",
    "secretkey",
    "signingkey",
    "walletkey",
    "seedphrase",
    "recoveryphrase",
    "secretphrase",
    "backupphrase",
];

/// Names whose value is a run of words: masking the first one leaves the rest
/// of the phrase on the line.
const PHRASE_KEYWORDS: &[&str] = &["mnemonic", "seed", "phrase"];

/// Whole key names that contain a secret keyword only by accident. They are
/// matched exactly, so `author_token` or `authorization` still count as secret.
///
/// `authority` is deliberately NOT here. In this codebase an authority field
/// holds key material (validator/operator authority, wallet and keypair
/// configs), so exempting the name disables the keyword rule for exactly the
/// keys that must be masked. The exemption is only for names that cannot hold
/// a credential.
const BENIGN_KEYS: &[&str] = &["author", "authors", "max_tokens", "tokenizer", "secretary"];

/// Does a key name carry one of the secret keywords?
fn is_secret_key(key: &str) -> bool {
    // The mask names itself, not what stands under it.
    let key = strip_redaction_tokens(key);
    // The colon inside the mask itself is not a separator.
    if key.trim_end().ends_with("<SECRET") {
        return false;
    }
    let key_norm = key.to_lowercase().replace('-', "_");
    let bare =
        key_norm.trim_matches(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '\\');
    if BENIGN_KEYS.contains(&bare) {
        return false;
    }
    if SECRET_KEYWORDS.iter().any(|kw| key_norm.contains(kw)) {
        return true;
    }
    let joined: String = bare
        .chars()
        .filter(|c| *c != '_' && !c.is_whitespace())
        .collect();
    TWO_WORD_KEYS.iter().any(|name| joined.contains(name))
}

/// Whether the label of a table row says that the cell beside it holds a
/// secret: the label ends in a secret's name. A label that only starts with
/// one (`TokenFactory`) names something else.
pub(crate) fn is_secret_label(label: &str) -> bool {
    let joined: String = label
        .to_lowercase()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    let mut names = SECRET_KEYWORDS.iter().chain(TWO_WORD_KEYS);
    names.any(|name| joined.ends_with(&name.replace('_', "")))
}

fn is_generic_sk_key(v: &str) -> bool {
    v.len() >= 18
        && v.starts_with("sk-")
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_aws_access_key(v: &str) -> bool {
    v.len() == 20
        && (v.starts_with("AKIA") || v.starts_with("ASIA"))
        && v.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn is_github_token(v: &str) -> bool {
    v.len() >= 22
        && (v.starts_with("github_pat_")
            || v.starts_with("ghp_")
            || v.starts_with("gho_")
            || v.starts_with("ghu_")
            || v.starts_with("ghs_")
            || v.starts_with("ghr_"))
        && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_slack_token(v: &str) -> bool {
    v.len() >= 18
        && (v.starts_with("xoxb-")
            || v.starts_with("xoxa-")
            || v.starts_with("xoxp-")
            || v.starts_with("xoxr-")
            || v.starts_with("xoxs-")
            || v.starts_with("xapp-"))
}

/// Access tokens of package registries and code hosts, by their prefix.
fn is_registry_token(v: &str) -> bool {
    v.len() >= 24
        && ["glpat-", "npm_", "hf_", "pypi-", "dckr_pat_", "whsec_"]
            .iter()
            .any(|prefix| v.starts_with(prefix))
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_jwt(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts[0].starts_with("eyJ")
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

fn is_googoly_api_key(v: &str) -> bool {
    // Google API keys are 39 characters, prefix "AIza", the rest base62
    // (alphanumeric plus a few punctuation). This is a high-confidence prefix:
    // an unrelated 39-char token beginning with "AIza" is essentially a key.
    v.len() == 39
        && v.starts_with("AIza")
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_scoped_ant_key(v: &str) -> bool {
    // One scoped family uses an `sk-ant-api03-` prefix: long and prefixed.
    v.len() >= 20
        && v.starts_with("sk-ant-")
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_scoped_proj_key(v: &str) -> bool {
    // Another scoped family uses `sk-proj-` (long). The generic `sk-`
    // prefix is already covered by `is_generic_sk_key`; this catches the two
    // well-known scoped families and the legacy `sk-` form.
    v.len() >= 20
        && (v.starts_with("sk-proj-") || v.starts_with("sk-svcacct-"))
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_stripe_key(v: &str) -> bool {
    // Stripe keys are `sk_live_...` or `sk_test_...`, long and base62.
    v.len() >= 24
        && (v.starts_with("sk_live_") || v.starts_with("sk_test_") || v.starts_with("rk_live_"))
        && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_bearer_jwt_like(v: &str) -> bool {
    // A long dotted token that is not a JWT (no `eyJ` header) begins like a
    // compound credential. Kept conservative: only a string of 3 dot-separated
    // base64url segments with a long total, which is a JWT-shaped secret.
    let parts: Vec<&str> = v.split('.').collect();
    // Real tokens are encoded bytes, so they mix upper case, lower case and
    // digits. A host name or a dotted identifier does not.
    let mixed = v.bytes().any(|b| b.is_ascii_uppercase())
        && v.bytes().any(|b| b.is_ascii_lowercase())
        && v.bytes().any(|b| b.is_ascii_digit());
    parts.len() == 3
        && v.len() >= 40
        && mixed
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Known secret shapes: (kind name, detection function).
/// A predicate that says whether a value looks like a particular kind of
/// secret. The table is made of `(label, predicate)` pairs.
type ValuePredicate = fn(&str) -> bool;

const VALUE_PATTERNS: &[(&str, ValuePredicate)] = &[
    ("scoped_ant_key", is_scoped_ant_key),
    ("scoped_proj_key", is_scoped_proj_key),
    ("stripe_key", is_stripe_key),
    ("google_api_key", is_googoly_api_key),
    ("generic_sk_key", is_generic_sk_key),
    ("aws_access_key", is_aws_access_key),
    ("github_token", is_github_token),
    ("slack_token", is_slack_token),
    ("registry_token", is_registry_token),
    ("jwt", is_jwt),
    ("jwt_like_token", is_bearer_jwt_like),
];

/// Masking report: per-kind counts of the maskings applied.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RedactionReport {
    counts: std::collections::BTreeMap<String, usize>,
}

impl RedactionReport {
    fn add(&mut self, kind: &str) {
        *self.counts.entry(kind.to_string()).or_insert(0) += 1;
    }

    /// Total number of maskings.
    #[must_use]
    pub fn total(&self) -> usize {
        self.counts.values().sum()
    }

    /// Counts per kind.
    #[must_use]
    pub fn as_map(&self) -> &std::collections::BTreeMap<String, usize> {
        &self.counts
    }

    /// Was any masking performed?
    #[must_use]
    pub fn changed(&self) -> bool {
        self.total() > 0
    }
}

/// Masked text + report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionResult {
    text: String,
    report: RedactionReport,
}

impl RedactionResult {
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    #[must_use]
    pub fn report(&self) -> &RedactionReport {
        &self.report
    }

    #[must_use]
    pub fn into_text(self) -> String {
        self.text
    }
}

/// Characters that close a group or end a sentence: text made of them alone
/// is not a continuation of a value.
const CLOSERS: &[char] = &[
    ',', ';', ')', '}', ']', '&', '{', '"', '\'', '`', '.', '>', '/', '\\', ' ', '\t',
];

/// Names of a field whose value is itself a name (`name: DB_PASSWORD`), and of
/// the field beside it that holds the value.
const NAME_FIELDS: &[&str] = &["name", "key", "id", "field"];
const VALUE_FIELDS: &[&str] = &["value", "val", "default", "content", "stringvalue"];

/// What a line leaves open for the lines below it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Open {
    /// `key: |`: every deeper line is the secret.
    Block { indent: usize },
    /// `key:` with nothing after it: a deeper line that is no pair of its own
    /// is the secret.
    Nested { indent: usize },
    /// `key: [`: everything up to the bracket that closes it.
    Brackets { depth: usize },
    /// `key: """`: everything up to the same mark.
    Text(&'static str),
}

/// Offset of the closing quote `q` in `body` (a backslash escapes).
fn find_closing_quote(body: &str, q: char) -> Option<usize> {
    let mut escaped = false;
    for (i, c) in body.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == q {
            return Some(i);
        }
    }
    None
}

/// Offset just past the bracket that brings `depth` to zero, or the depth
/// left at the end of the text. Brackets inside a closed quote do not count.
fn close_brackets(body: &str, open: char, close: char, mut depth: usize) -> Result<usize, usize> {
    let mut at = 0;
    while let Some(c) = body[at..].chars().next() {
        at += c.len_utf8();
        if c == '"' || c == '\'' {
            if let Some(end) = find_closing_quote(&body[at..], c) {
                at += end + 1;
            }
        } else if c == open {
            depth += 1;
        } else if c == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Ok(at);
            }
        }
    }
    Err(depth)
}

/// Where an unquoted value ends in `body`.
///
/// White space ends it, unless the value is a phrase, and so does the double
/// quote that encloses the whole pair (`"X-Token: abc"`). A delimiter ends it
/// only when no part of the value can follow: a password may hold a bracket or
/// a comma, and cutting there would keep its tail.
fn unquoted_end(body: &str, is_phrase: bool, enclosed: bool) -> usize {
    let mut at = 0;
    while let Some(c) = body[at..].chars().next() {
        let after = at + c.len_utf8();
        match c {
            '\\' => {
                at = after + body[after..].chars().next().map_or(0, char::len_utf8);
                continue;
            }
            '"' if enclosed => return at,
            '"' | '\'' => {
                if let Some(end) = find_closing_quote(&body[after..], c) {
                    at = after + end + 1;
                    continue;
                }
            }
            ' ' | '\t' if !is_phrase => return at,
            ',' | ';' | ')' | '}' | ']' | '&' => {
                let rest = &body[after..];
                let rest = if is_phrase {
                    let stop = rest.find([',', ';', '&']).unwrap_or(rest.len());
                    if rest[..stop].trim_matches(CLOSERS).is_empty() {
                        rest
                    } else {
                        &rest[..stop]
                    }
                } else {
                    rest.split([' ', '\t']).next().unwrap_or_default()
                };
                if rest.trim_matches(CLOSERS).is_empty() || rest.contains([':', '=']) {
                    return at;
                }
            }
            _ => {}
        }
        at = after;
    }
    at
}

/// Whether a quoted string follows that is not itself the name of a pair.
fn quoted_value_follows(text: &str) -> bool {
    text.trim_start().strip_prefix('"').is_some_and(|body| {
        let rest = find_closing_quote(body, '"').map_or("", |i| &body[i + 1..]);
        !rest.trim_start().starts_with(':')
    })
}

/// The names the text before a separator may give its value: the identifier
/// next to the separator, and for `tokens["a"]` the indexed one.
fn names_a_secret(head: &str) -> (bool, String) {
    // `!=`, `+=`, `??=` and an optional field's `?:` belong to the operator.
    let head = head.trim_end().trim_end_matches([
        '!', '+', '?', '<', '>', '|', '&', '-', '*', '/', '%', '^', '~', ' ',
    ]);
    let key_seg = head
        .rfind([',', ';', '{', '[', '(', '?', '&'])
        .map_or(head, |i| &head[i + 1..])
        .trim();
    let last_word = |segment: &str| -> String {
        let quoted = segment.ends_with(['"', '\'', '`']);
        let word = if quoted {
            segment
        } else {
            segment.rsplit_once([' ', '\t']).map_or(segment, |(_, k)| k)
        };
        word.trim().to_string()
    };
    let key = last_word(key_seg);
    // `seed phrase: ...`: the last word alone does not name a secret.
    let mut words = key_seg.split_whitespace().rev();
    let two_words = match (words.next(), words.next()) {
        (Some(last), Some(first)) => format!("{first}{last}").to_lowercase(),
        _ => String::new(),
    };
    let two_words = two_words.trim_matches(|c| matches!(c, '"' | '\'' | '`' | '\\'));
    let indexed = head
        .strip_suffix(']')
        .and_then(|h| h.rfind('['))
        .is_some_and(|i| is_secret_key(&last_word(&head[..i])));
    let secret =
        indexed || is_secret_key(&key) || TWO_WORD_KEYS.iter().any(|n| two_words.ends_with(n));
    (secret, key.to_lowercase())
}

/// The scanner of one line. `named` says that a name field announced a secret
/// whose value field has not come yet; it lives one line longer than its line.
struct PairScan<'a> {
    line: &'a str,
    out: String,
    start: usize,
    /// Whether `start` lies inside a double-quoted string.
    in_quote: bool,
    /// Whether the double quotes of the line come in pairs.
    paired: bool,
    /// The last pair was `secret: word`: the word may be a type and the value
    /// come after an `=`.
    typed: bool,
    named: bool,
    /// The announcing name stands on this line, not on the one before.
    named_here: bool,
    open: Option<Open>,
}

impl<'a> PairScan<'a> {
    fn new(line: &'a str, named: bool) -> Self {
        let mut quotes = 0usize;
        let mut rest = line;
        while let Some(i) = find_closing_quote(rest, '"') {
            quotes += 1;
            rest = &rest[i + 1..];
        }
        Self {
            line,
            out: String::with_capacity(line.len()),
            start: 0,
            in_quote: false,
            paired: quotes % 2 == 0,
            typed: false,
            named,
            named_here: false,
            open: None,
        }
    }

    /// The next separator from `start`: its first byte and the byte past it.
    /// `:=`, `=>` and `==` are one. A comma counts after a quoted name that
    /// a quoted value follows (`header("X-Token", "abc")`). A backslash
    /// escapes the next character. An apostrophe opens nothing: it is prose
    /// far more often than a string delimiter.
    fn separator(&mut self) -> Option<(usize, usize)> {
        let text = &self.line[self.start..];
        let mut escaped = false;
        let mut closed_at = None;
        for (i, c) in text.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            let at = self.start + i;
            match c {
                '\\' => escaped = true,
                '"' => {
                    self.in_quote = !self.in_quote;
                    closed_at = (!self.in_quote).then_some(i + 1);
                }
                ':' | '=' => {
                    let run = text[i..]
                        .find(|c| !matches!(c, ':' | '=' | '>' | '~'))
                        .unwrap_or(text.len() - i);
                    return Some((at, at + run));
                }
                ',' if closed_at == Some(i) && quoted_value_follows(&text[i + 1..]) => {
                    return Some((at, at + 1));
                }
                _ => {}
            }
        }
        None
    }

    /// Copy the line up to `to`.
    fn copy_to(&mut self, to: usize) {
        self.out.push_str(&self.line[self.start..to]);
        self.start = to;
    }

    /// Replace the `len` bytes at `start` with the mask.
    fn mask(&mut self, len: usize, report: &mut RedactionReport) {
        let value = &self.line[self.start..self.start + len];
        if value.is_empty() || value == REDACTION_TOKEN {
            self.out.push_str(value);
        } else {
            report.add("key_value");
            self.out.push_str(REDACTION_TOKEN);
        }
        self.start += len;
    }

    fn run(&mut self, report: &mut RedactionReport) {
        while let Some((at, end)) = self.separator() {
            let head = &self.line[self.start..at];
            let (named_here, key) = names_a_secret(head);
            let comma = self.line[at..].starts_with(',');
            let assigned = self.line[at..].starts_with('=');
            let bare = key.trim_matches(|c| matches!(c, '"' | '\'' | '`' | '\\' | '-' | '<'));
            // `api_key: &str = "..."`: the type came first.
            let after_type = std::mem::take(&mut self.typed)
                && assigned
                && head.ends_with([' ', '\t'])
                && (!head.contains([',', ';']) || head.trim_end().ends_with([']', '>']));
            let announced = !comma && self.named && VALUE_FIELDS.contains(&bare);
            let is_name = !comma && NAME_FIELDS.contains(&bare);
            self.copy_to(end);
            let text = &self.line[self.start..];
            let lead = text.len() - text.trim_start().len();
            if is_name {
                let value = text[lead..].trim_start_matches(['"', '\'', '\\']);
                let stop = value
                    .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
                    .unwrap_or(value.len());
                self.named = is_secret_key(&value[..stop]);
                self.named_here = true;
            }
            if announced {
                self.named = false;
            }
            if !(named_here || after_type || announced) {
                continue;
            }
            self.copy_to(self.start + lead);
            let is_phrase = PHRASE_KEYWORDS.iter().any(|kw| key.contains(kw));
            self.value(is_phrase, report);
            self.typed = !assigned && !comma && self.line[..self.start].ends_with(|c| c != '"');
        }
        self.copy_to(self.line.len());
    }

    /// Mask the value at `start`, which belongs to a secret name.
    fn value(&mut self, is_phrase: bool, report: &mut RedactionReport) {
        let body = &self.line[self.start..];
        // The string around the pair ends here: `"password: "`.
        if self.in_quote && self.paired && body.starts_with('"') {
            return;
        }
        // An empty format hole.
        if body.starts_with("{}") {
            return;
        }
        for mark in ["\"\"\"", "'''"] {
            if let Some(text) = body.strip_prefix(mark) {
                self.copy_to(self.start + mark.len());
                match text.find(mark) {
                    Some(close) => {
                        self.mask(close, report);
                        self.copy_to(self.start + mark.len());
                    }
                    None => {
                        self.mask(text.len(), report);
                        self.open = Some(Open::Text(mark));
                    }
                }
                return;
            }
        }
        // `\"value\"` inside a quoted document.
        if let Some(text) = body.strip_prefix("\\\"") {
            self.copy_to(self.start + 2);
            let close = text
                .match_indices("\\\"")
                .map(|(i, _)| i)
                .find(|i| !text[..*i].ends_with('\\'))
                .unwrap_or(text.len());
            self.mask(close, report);
            self.copy_to((self.start + 2).min(self.line.len()));
            return;
        }
        // A quoted value ends at its quote, or with the line when it has none.
        if let Some(q) = body
            .chars()
            .next()
            .filter(|c| matches!(c, '"' | '\'' | '`'))
        {
            self.copy_to(self.start + 1);
            let close = find_closing_quote(&body[1..], q);
            self.mask(close.unwrap_or(body.len() - 1), report);
            if close.is_some() {
                self.copy_to(self.start + 1);
            }
            return;
        }
        for (open, close) in [('[', ']'), ('{', '}')] {
            if !body.starts_with(open) {
                continue;
            }
            match close_brackets(body, open, close, 0) {
                Ok(end) => self.mask(end, report),
                // The members of an object below are judged by their names.
                Err(_) if open == '{' && body[1..].trim().is_empty() => {}
                Err(depth) => {
                    self.copy_to(self.start + 1);
                    self.mask(body.len() - 1, report);
                    if open == '[' {
                        self.open = Some(Open::Brackets { depth });
                    }
                }
            }
            return;
        }
        // `Bearer <token>`: the scheme stays, the credential goes.
        if let Some((scheme, _)) = split_http_auth_scheme(body) {
            self.copy_to(self.start + scheme.len());
        }
        let end = unquoted_end(&self.line[self.start..], is_phrase, self.in_quote);
        self.mask(end, report);
    }
}

/// Mask the value of every `--name value` option whose name is a secret's.
fn redact_options(line: &str, report: &mut RedactionReport) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    let mut before = ' ';
    while let Some(at) = rest.find('-') {
        let starts = rest[..at].chars().next_back().unwrap_or(before);
        let option = rest[at..].trim_start_matches('-');
        let name_len = option
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            .unwrap_or(option.len());
        let name_end = rest.len() - option.len() + name_len;
        let after = &rest[name_end..];
        let value = after.trim_start_matches([' ', '\t']);
        let word_start = starts.is_whitespace() || matches!(starts, '"' | '\'' | '`' | '(');
        let hit = word_start
            && name_len > 2
            && value.len() < after.len()
            && !value.starts_with(['-', '|', '>', '<', '&', ';', '=', ':'])
            && is_secret_key(&option[..name_len]);
        let value_at = rest.len() - value.len();
        let len = match value.chars().next().filter(|c| matches!(c, '"' | '\'')) {
            Some(q) => find_closing_quote(&value[1..], q).map_or(value.len(), |i| i + 2),
            None => value
                .find([' ', '\t', '"', '\'', '`'])
                .unwrap_or(value.len()),
        };
        if hit && len > 0 {
            out.push_str(&rest[..value_at]);
            if value[..len] != *REDACTION_TOKEN {
                report.add("option");
            }
            out.push_str(REDACTION_TOKEN);
            rest = &rest[value_at + len..];
            before = 'x';
        } else {
            out.push_str(&rest[..name_end]);
            before = rest[..name_end].chars().next_back().unwrap_or(' ');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

/// Mask the text of every `<name>text</name>` whose name is a secret's.
fn redact_elements(line: &str, report: &mut RedactionReport) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(at) = rest.find('<') {
        let tag = &rest[at + 1..];
        let name_len = tag
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':')))
            .unwrap_or(tag.len());
        let name = &tag[..name_len];
        let text_at = tag.find('>').map(|i| at + 1 + i + 1);
        let text = text_at.and_then(|from| {
            let len = rest[from..].find(&format!("</{name}"))?;
            Some((from, len))
        });
        match text {
            Some((from, len)) if name_len > 0 && len > 0 && is_secret_key(name) => {
                out.push_str(&rest[..from]);
                if rest[from..from + len] != *REDACTION_TOKEN {
                    report.add("element");
                }
                out.push_str(REDACTION_TOKEN);
                rest = &rest[from + len..];
            }
            _ => {
                out.push_str(&rest[..=at]);
                rest = tag;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Split an HTTP auth scheme prefix (`Bearer `, `Basic `, `Token `, `Digest `, `ApiKey `)
/// from its credential value when followed by a non-whitespace token.
fn split_http_auth_scheme(body: &str) -> Option<(&str, &str)> {
    for scheme in ["bearer", "basic", "token", "digest", "apikey"] {
        if body.len() > scheme.len()
            && body
                .get(..scheme.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(scheme))
        {
            let after = &body[scheme.len()..];
            let trimmed = after.trim_start_matches([' ', '\t']);
            let ws_len = after.len() - trimmed.len();
            if ws_len > 0 && !trimmed.is_empty() {
                let prefix_len = scheme.len() + ws_len;
                return Some((&body[..prefix_len], trimmed));
            }
        }
    }
    None
}

/// Mask `scheme://user:password@host` URI credentials while preserving user and host.
fn redact_uri_userinfo(line: &str, report: &mut RedactionReport) -> String {
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0usize;
    while let Some(rel) = line[cursor..].find("://") {
        let auth_start = cursor + rel + 3;
        let rest = &line[auth_start..];
        let short = rest
            .find(['/', '?', '#', ' ', '\t', '"', '\''])
            .unwrap_or(rest.len());
        let whole = rest.find([' ', '\t', '"', '\'']).unwrap_or(rest.len());
        // A password may hold a raw `/`, `?` or `#`. What follows the colon of
        // a host is a port: digits only.
        let port = |s: &str| {
            s.split_once(':')
                .map_or(true, |(_, p)| p.bytes().all(|b| b.is_ascii_digit()))
        };
        let auth_len = if rest[..short].contains('@') || port(&rest[..short]) {
            short
        } else {
            rest[..whole].rfind('@').map_or(short, |at| {
                let host = &rest[at..whole];
                at + host.find(['/', '?', '#']).unwrap_or(host.len())
            })
        };
        let authority = &rest[..auth_len];
        if let Some(at_pos) = authority.rfind('@') {
            let userinfo = &authority[..at_pos];
            if let Some(colon_pos) = userinfo.find(':') {
                let pass = &userinfo[colon_pos + 1..];
                out.push_str(&line[cursor..auth_start + colon_pos + 1]);
                if pass.is_empty() || pass == REDACTION_TOKEN {
                    out.push_str(pass);
                } else {
                    report.add("uri_userinfo");
                    out.push_str(REDACTION_TOKEN);
                }
                out.push_str(&authority[at_pos..]);
                cursor = auth_start + auth_len;
                continue;
            }
        }
        out.push_str(&line[cursor..auth_start + auth_len]);
        cursor = auth_start + auth_len;
    }
    out.push_str(&line[cursor..]);
    out
}

/// Width of the leading white space of a line.
fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// What a YAML key line under a secret name leaves open: a block scalar
/// (`key: |`, `key: >`), or nothing yet (`key:`).
fn opens_below(line: &str) -> Option<Open> {
    let pos = line.find(':')?;
    let name = line[..pos].trim_start().trim_start_matches("- ").trim();
    let joined: String = name.to_lowercase().split_whitespace().collect();
    let two_words = TWO_WORD_KEYS.iter().any(|n| joined.ends_with(n));
    let indent = indent_of(line);
    let value = line[pos + 1..].trim();
    if value.is_empty() {
        // `if token:` opens code, `token:` a value.
        let plain = name
            .chars()
            .all(|c| c.is_alphanumeric() || c.is_whitespace() || "_-.\"'".contains(c));
        let one_name = !name.contains(char::is_whitespace) || two_words;
        return (plain && one_name && (two_words || is_secret_key(name)))
            .then_some(Open::Nested { indent });
    }
    if !(two_words || is_secret_key(&line[..pos])) {
        return None;
    }
    // YAML block scalar headers begin with `|` or `>`, followed by optional
    // chomping (`+`/`-`) and indentation (`1..=9`) indicators, plus an
    // optional trailing `#` comment (`|2`, `>+2`, `|  # keep verbatim`).
    let indicator = value.split('#').next().unwrap_or_default().trim_end();
    let mut chars = indicator.chars();
    match chars.next() {
        Some('|') | Some('>') => {}
        _ => return None,
    }
    if !chars.all(|c| c == '+' || c == '-' || c.is_ascii_digit()) {
        return None;
    }
    Some(Open::Block { indent })
}

/// Mask the known secret shapes inside a line (word boundaries are preserved).
fn redact_known_values(line: &str, report: &mut RedactionReport) -> String {
    let mut out = String::new();
    let mut current = String::new();
    let flush = |current: &mut String, out: &mut String, report: &mut RedactionReport| {
        if current.is_empty() {
            return;
        }
        // Sentence dots around a word are not part of the secret.
        let core = current.trim_matches('.');
        let lead_len = current.len() - current.trim_start_matches('.').len();
        let trail_len = current.len() - current.trim_end_matches('.').len();
        let find = |word: &str| {
            VALUE_PATTERNS
                .iter()
                .find(|(_, detect)| detect(word))
                .map(|(kind, _)| *kind)
        };
        if let Some(kind) = find(current.as_str()) {
            report.add(kind);
            out.push_str(REDACTION_TOKEN);
        } else if let Some(kind) = find(core).filter(|_| !core.is_empty()) {
            report.add(kind);
            out.push_str(&current[..lead_len]);
            out.push_str(REDACTION_TOKEN);
            out.push_str(&current[current.len() - trail_len..]);
        } else {
            out.push_str(current);
        }
        current.clear();
    };
    for ch in line.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.' {
            current.push(ch);
        } else {
            flush(&mut current, &mut out, report);
            out.push(ch);
        }
    }
    flush(&mut current, &mut out, report);
    out
}

/// Mask one line that no open block covers.
fn redact_line(
    line: &str,
    named: &mut bool,
    report: &mut RedactionReport,
) -> (String, Option<Open>) {
    let line = redact_uri_userinfo(line, report);
    let line = redact_options(&line, report);
    let line = redact_elements(&line, report);
    let mut scan = PairScan::new(&line, *named);
    scan.run(report);
    // A name waits for its value on its own line and on the next one.
    *named = scan.named && scan.named_here;
    let open = scan.open.take();
    (redact_known_values(&scan.out, report), open)
}

/// The whole line as one mask behind its indent.
fn masked_line(line: &str, kind: &str, report: &mut RedactionReport) -> String {
    let body = line.trim();
    if body != REDACTION_TOKEN {
        report.add(kind);
    }
    format!("{}{REDACTION_TOKEN}", &line[..indent_of(line)])
}

/// Mask the text: preserves code shape and line count. The mask itself is
/// never reported again.
#[must_use]
pub fn redact_text(text: &str) -> RedactionResult {
    let mut report = RedactionReport::default();
    let mut lines: Vec<String> = Vec::new();
    let mut open: Option<Open> = None;
    let mut named = false;
    // The label of the PEM block we are inside, not a flag: only that block's
    // own footer closes it, so an unrelated or injected `-----END ...` line is
    // body text like any other.
    let mut in_pem: Option<String> = None;
    for line in text.lines() {
        let before = in_pem.clone();
        in_pem = pem_after(line, before.clone());
        if before.is_some() || in_pem.is_some() || pem_header(line).is_some() {
            // A marker alone on its line stays. A line that shares it with
            // anything else (key material, a second header) goes whole.
            let alone = match (&before, &in_pem) {
                (Some(label), None) => line.trim() == format!("-----END {label}-----"),
                (None, Some(label)) => line.trim() == format!("-----BEGIN {label}-----"),
                _ => false,
            };
            if alone {
                lines.push(line.to_string());
            } else {
                lines.push(masked_line(line, "pem_private_key", &mut report));
            }
            continue;
        }
        let mut rest = line;
        let mut kept = String::new();
        match open.take() {
            Some(state) if line.trim().is_empty() => {
                open = Some(state);
                lines.push(line.to_string());
                continue;
            }
            Some(Open::Block { indent }) if indent_of(line) > indent => {
                open = Some(Open::Block { indent });
                lines.push(masked_line(line, "block_scalar", &mut report));
                continue;
            }
            Some(Open::Nested { indent }) => {
                let item = line.trim_start().starts_with("- ");
                let deeper = indent_of(line) > indent || (item && indent_of(line) == indent);
                if deeper {
                    open = Some(Open::Nested { indent });
                    let body = line.trim();
                    let bare = body.replace(REDACTION_TOKEN, "");
                    if !bare.contains([':', '=']) && !matches!(body, "{" | "}" | "[" | "]") {
                        lines.push(masked_line(line, "block_scalar", &mut report));
                        continue;
                    }
                }
            }
            Some(Open::Brackets { depth }) => match close_brackets(line, '[', ']', depth) {
                Ok(end) => {
                    kept = match line[..end - 1].trim() {
                        "" => line[..end].to_string(),
                        _ => masked_line(&line[..end - 1], "bracketed", &mut report) + "]",
                    };
                    rest = &line[end..];
                }
                Err(depth) => {
                    open = Some(Open::Brackets { depth });
                    lines.push(masked_line(line, "bracketed", &mut report));
                    continue;
                }
            },
            Some(Open::Text(mark)) => match line.find(mark) {
                Some(end) => {
                    kept = match line[..end].trim() {
                        "" => line[..end + mark.len()].to_string(),
                        _ => masked_line(&line[..end], "quoted_block", &mut report) + mark,
                    };
                    rest = &line[end + mark.len()..];
                }
                None => {
                    open = Some(Open::Text(mark));
                    lines.push(masked_line(line, "quoted_block", &mut report));
                    continue;
                }
            },
            _ => {}
        }
        // A line that does not nest under the block ends it; the next state
        // comes from this line alone.
        let (masked, opened) = redact_line(rest, &mut named, &mut report);
        open = opened.or_else(|| opens_below(rest)).or(open);
        lines.push(kept + &masked);
    }
    let mut masked = lines.join("\n");
    if text.ends_with('\n') {
        masked.push('\n');
    }
    RedactionResult {
        text: masked,
        report,
    }
}

/// The first PEM header of a private key in `text`: its label and the offset
/// just past it.
///
/// `RSA PRIVATE KEY` for the RSA header, so the footer that closes the block
/// can be matched by name: any line containing `-----END ` used to close it,
/// and a stray or deliberately injected footer inside the body then ended
/// masking early and left the rest of the key in clear.
fn pem_header(text: &str) -> Option<(String, usize)> {
    let mut from = 0;
    while let Some(at) = text[from..].find("-----BEGIN ") {
        let label_at = from + at + "-----BEGIN ".len();
        let end = text[label_at..].find("-----")?;
        let label = text[label_at..label_at + end].trim();
        from = label_at + end;
        if label.contains("PRIVATE KEY") {
            return Some((label.to_string(), from + 5));
        }
    }
    None
}

/// The private key block still open after `line`, given the one open before.
/// Markers can share a line: files joined without a line break put the footer
/// of a certificate and the header of a key on the same one.
fn pem_after(line: &str, mut open: Option<String>) -> Option<String> {
    let mut rest = line;
    loop {
        match &open {
            Some(label) => {
                let footer = format!("-----END {label}-----");
                let Some(at) = rest.find(&footer) else {
                    return open;
                };
                rest = &rest[at + footer.len()..];
                open = None;
            }
            None => {
                let (label, end) = pem_header(rest)?;
                rest = &rest[end..];
                open = Some(label);
            }
        }
    }
}

/// Replace every case-insensitive occurrence of `REDACTION_TOKEN` with a space
/// while preserving the case of all surrounding characters.
fn strip_redaction_tokens(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    let tok_len = REDACTION_TOKEN.len();
    while !rest.is_empty() {
        if rest
            .get(..tok_len)
            .is_some_and(|head| head.eq_ignore_ascii_case(REDACTION_TOKEN))
        {
            out.push(' ');
            rest = rest.get(tok_len..).unwrap_or("");
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            rest = rest.get(ch.len_utf8()..).unwrap_or("");
        } else {
            break;
        }
    }
    out
}

/// Is a value likely to contain a secret?
#[must_use]
pub fn looks_secretish(value: &str) -> bool {
    let stripped = strip_redaction_tokens(value);
    let lower = stripped.to_lowercase();
    if SECRET_KEYWORDS.iter().any(|kw| lower.contains(kw)) {
        return true;
    }
    if VALUE_PATTERNS.iter().any(|(_, detect)| detect(value)) {
        return true;
    }
    stripped
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'))
        .filter(|tok| !tok.is_empty())
        .any(|tok| {
            let core = tok.trim_matches('.');
            VALUE_PATTERNS
                .iter()
                .any(|(_, detect)| detect(tok) || (!core.is_empty() && detect(core)))
        })
}

/// A list of this many numbers under a secret name is key material.
const KEY_BYTES: usize = 8;

/// Whether a number under this name is the secret itself. A count of tokens
/// or the seed of a random generator is not.
fn number_is_secret(key: &str) -> bool {
    let key = key.to_lowercase();
    [
        "pass",
        "pwd",
        "secret",
        "private",
        "privkey",
        "credential",
        "mnemonic",
    ]
    .iter()
    .any(|kw| key.contains(kw))
}

/// Masks every string below a secret-named key (the whole value, whatever its
/// shape), and the numbers that can be a secret.
fn mask_all_strings(value: &serde_json::Value, numbers: bool) -> serde_json::Value {
    match value {
        serde_json::Value::String(s) if s.is_empty() => value.clone(),
        serde_json::Value::String(_) => REDACTION_TOKEN.into(),
        serde_json::Value::Number(_) if numbers => REDACTION_TOKEN.into(),
        serde_json::Value::Array(items) => {
            let numbers = numbers
                || (items.len() >= KEY_BYTES && items.iter().all(serde_json::Value::is_number));
            serde_json::Value::Array(items.iter().map(|v| mask_all_strings(v, numbers)).collect())
        }
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), mask_all_strings(v, numbers)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Runs every string in a structured value through the masking function
/// (rewrites the JSON tree). Cache records and LLM outputs are not written to
/// disk without passing through this function. A string under a key that names
/// a secret (`password`, `api_key`, ...) is masked whole, even when its shape is
/// not a known one, and so is the value beside a name that names one. A key
/// that is itself a known secret is masked too.
#[must_use]
pub fn redact_model_strings(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::String(s) => {
            let r = redact_text(s);
            serde_json::Value::String(r.into_text())
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(redact_model_strings).collect())
        }
        serde_json::Value::Object(map) => {
            let is_field = |k: &str, fields: &[&str]| fields.contains(&k.to_lowercase().as_str());
            let named = map
                .iter()
                .filter(|(k, _)| is_field(k, NAME_FIELDS))
                .filter_map(|(_, v)| v.as_str())
                .any(|name| !name.contains(char::is_whitespace) && is_secret_key(name));
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                let masked = if is_secret_key(k) || (named && is_field(k, VALUE_FIELDS)) {
                    mask_all_strings(v, number_is_secret(k))
                } else {
                    redact_model_strings(v)
                };
                let clean = redact_known_values(k, &mut RedactionReport::default());
                let mut name = clean.clone();
                let mut copy = 1usize;
                while out.contains_key(&name) {
                    copy += 1;
                    name = format!("{clean}#{copy}");
                }
                out.insert(name, masked);
            }
            serde_json::Value::Object(out)
        }
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_whole_phrase_is_masked_not_its_first_word() {
        for line in [
            "mnemonic: abandon ability able about above absent",
            "MNEMONIC=abandon ability able about above absent",
            "wallet_seed = abandon ability able about above absent",
            "seed phrase: abandon ability able about above absent",
            "my recovery phrase: abandon ability able about above absent",
            "passphrase: \"abandon ability able about above absent",
            "password: 'abandon ability able about above absent",
        ] {
            let out = redact_text(line);
            for word in ["abandon", "ability", "absent"] {
                assert!(!out.text().contains(word), "{line} -> {}", out.text());
            }
        }
        // The next field on the line stays readable.
        let out = redact_text("mnemonic: abandon ability, height: 7");
        assert_eq!(
            out.text(),
            format!("mnemonic: {REDACTION_TOKEN}, height: 7")
        );
    }

    #[test]
    fn a_secret_named_by_two_words_is_masked() {
        for line in [
            "private key: 5f1e2d3c",
            "Secret Key = 5f1e2d3c",
            "the api key: 5f1e2d3c",
            "\"signing key\": \"5f1e2d3c\"",
            "privateKey: 5f1e2d3c",
            "{\"walletPrivateKey\":\"5f1e2d3c\"}",
        ] {
            let out = redact_text(line);
            assert!(!out.text().contains("5f1e2d3c"), "{line} -> {}", out.text());
        }
        let object = serde_json::json!({
            "privateKey": "5f1e2d3c",
            "recovery phrase": "abandon ability",
            "publicKey": "aa",
        });
        let clean = redact_model_strings(&object);
        assert_eq!(clean["privateKey"], REDACTION_TOKEN);
        assert_eq!(clean["recovery phrase"], REDACTION_TOKEN);
        assert_eq!(clean["publicKey"], "aa");
        let pat = format!("use github_pat_{} here", "11ABCDEFG0abcdefghijkl");
        assert_eq!(
            redact_text(&pat).text(),
            format!("use {REDACTION_TOKEN} here")
        );
        // A plain key that names no secret is left alone.
        assert_eq!(
            redact_text("public key: 5f1e2d3c").text(),
            "public key: 5f1e2d3c"
        );
        assert_eq!(redact_text("sort key: name").text(), "sort key: name");
    }

    #[test]
    fn dotted_names_are_not_token_shaped_but_mixed_tokens_are() {
        assert!(!is_bearer_jwt_like(
            "service.long-internal-name.example-hostname-here"
        ));
        assert!(is_bearer_jwt_like(
            "aB3dEfGhIjKlMnOp.qRsTuVwXyZ012345.AbCdEfGhIjKlMnOp"
        ));
    }

    #[test]
    fn plain_keys_that_contain_a_keyword_are_not_masked() {
        let r = redact_text("author: Bob\nmax_tokens = 100");
        assert_eq!(r.text(), "author: Bob\nmax_tokens = 100");
        let r = redact_text("authorization: abc123");
        assert!(r.text().contains(REDACTION_TOKEN));
    }

    /// An `authority` field carries key material in this codebase, so the
    /// exact-name exemption must not cover it: the regression was that every
    /// redaction layer (text, structured, YAML block scalars) stopped masking
    /// it once the name was on the benign list.
    #[test]
    fn an_authority_key_is_masked_again() {
        let opaque = format!("{}{}", "Zm9vYmFy", "cXV1eA");
        let input = format!("authority: {opaque}");
        let r = redact_text(&input);
        assert!(
            r.text().contains(REDACTION_TOKEN),
            "an authority value must be masked: {}",
            r.text()
        );
        assert!(!r.text().contains(&opaque));
        assert!(is_secret_key("authority"));
        assert!(is_secret_key("Authority"));
    }

    #[test]
    fn redacts_api_key_value() {
        // The test data is built in pieces: no password pattern appears in the
        // static source (so a secret scan does not mistake this test file for a leak).
        let secret = format!("sk-{}", "abcdefghijklmnopqrstuvwxyz123");
        let input = format!("api_key: {secret}");
        let r = redact_text(&input);
        assert!(r.text().contains(REDACTION_TOKEN));
        assert!(!r.text().contains(&secret));
        assert!(r.report().changed());
    }

    /// The value end is a byte offset: one past the last character, so a
    /// multi-byte last character needs its own width added, not one. With
    /// `i + 1` the slice landed inside the character and the redactor
    /// panicked on the record instead of storing it.
    #[test]
    fn a_multibyte_value_is_redacted_without_panicking() {
        let secret = "de\u{011f}er\u{015f}\u{015f}";
        let input = format!("api_key: {secret},");
        let r = redact_text(&input);
        assert!(r.text().contains(REDACTION_TOKEN));
        assert!(!r.text().contains(secret));
        assert!(
            r.text().ends_with(','),
            "the punctuation after the value stays"
        );
        assert!(r.report().changed());
    }

    #[test]
    fn preserves_code_shape() {
        let input = "let api_key = \"secret123\";\nprintln!(\"ok\");";
        let r = redact_text(input);
        assert_eq!(r.text().lines().count(), input.lines().count());
        assert!(!r.text().contains("secret123"));
        assert!(r.text().contains("println!"));
    }

    #[test]
    fn plain_text_untouched() {
        let input = "fn main() { println!(\"hello\"); }";
        let r = redact_text(input);
        assert!(!r.report().changed());
        assert_eq!(r.text(), input);
    }

    #[test]
    fn github_token_redacted() {
        let secret = format!("ghp_{}", "abcdefghijklmnopqrstuvwxyz123456");
        let r = redact_text(&format!("token={secret}"));
        assert!(r.text().contains(REDACTION_TOKEN));
        assert!(!r.text().contains("ghp_"));
    }

    #[test]
    fn jwt_redacted() {
        let jwt = format!("eyJ{}.eyJ{}.{}", "hbGciOiJIUzI1NiJ9", "zdWIiOiIxIn0", "sig");
        let r = redact_text(&format!("auth: {jwt}"));
        assert!(r.text().contains(REDACTION_TOKEN));
    }

    #[test]
    fn already_redacted_stays_unchanged() {
        let input = format!("password = {REDACTION_TOKEN}");
        let r = redact_text(&input);
        assert_eq!(r.text(), input);
        assert!(!r.report().changed());
    }

    /// A Google API key in free text is masked even without a keyword.
    #[test]
    fn google_api_key_in_free_text_is_redacted() {
        // Real Google API keys are exactly 39 chars, prefix "AIza". Build a
        // deterministic synthetic one at that length (not a real key).
        let key = format!("AIza{}", "x".repeat(35));
        assert_eq!(key.len(), 39);
        let r = redact_text(&format!("refer to {key} in this note"));
        assert!(r.text().contains(REDACTION_TOKEN));
        assert!(!r.text().contains(&key));
        assert!(r.report().changed());
    }

    /// A scoped `sk-ant-` key in free text is masked.
    #[test]
    fn scoped_ant_key_in_free_text_is_redacted() {
        let key = format!("sk-ant-api03-{}", "abcdefghijklmnopqrstuv");
        let r = redact_text(&format!("credential {key} attached"));
        assert!(r.text().contains(REDACTION_TOKEN));
        assert!(!r.text().contains(&key));
    }

    /// A scoped `sk-proj-` key in free text is masked.
    #[test]
    fn scoped_proj_key_is_redacted() {
        let key = format!("sk-proj-{}", "abcdefghijklmnopqrstuv");
        let r = redact_text(&format!("using {key}"));
        assert!(r.text().contains(REDACTION_TOKEN));
        assert!(!r.text().contains(&key));
    }

    /// A Stripe live key in free text is masked.
    #[test]
    fn stripe_live_key_is_redacted() {
        let key = format!("sk_live_{}", "abcdefghijklmnopqrstuvwx");
        let r = redact_text(&format!("{key} for the charge"));
        assert!(r.text().contains(REDACTION_TOKEN));
        assert!(!r.text().contains(&key));
    }

    /// The new detectors must not make the value scanner start masking plain
    /// identifiers that merely contain a secretish prefix but are not secrets.
    #[test]
    fn no_false_positive_on_non_secrets() {
        for benign in [
            "sk-ant- is a doc prefix", // too short
            "AIza short",              // too short
            "sk-proj- short",
        ] {
            let r = redact_text(benign);
            assert!(!r.report().changed(), "false positive on: {benign}");
        }
    }

    #[test]
    fn looks_secretish_detects_and_ignores_redacted() {
        let secret = format!("sk-{}", "abcdefghijklmnopqrstuvwxyz123");
        assert!(looks_secretish(&secret));
        assert!(looks_secretish("password hint"));
        assert!(!looks_secretish(&format!("x {REDACTION_TOKEN} y")));
        assert!(!looks_secretish("hello world"));
    }

    /// A secret under a secret-named JSON key is masked even with no known shape.
    #[test]
    fn json_secret_key_masks_unshaped_value() {
        let pw = format!("hunter{}", 2);
        let hex = "a1b2c3d4".repeat(5);
        let v = serde_json::json!({
            "password": pw,
            "nested": {"api_key": hex, "note": "plain"},
            "list": [{"token": "abc def"}],
        });
        let out = redact_model_strings(&v).to_string();
        assert!(!out.contains(&pw));
        assert!(!out.contains(&hex));
        assert!(!out.contains("abc def"));
        assert!(out.contains("plain"));
        assert!(out.contains(REDACTION_TOKEN));
    }

    /// A known-shape secret followed by a full stop is still masked.
    #[test]
    fn secret_before_full_stop_is_masked() {
        let secret = format!("sk-{}", "abcdefghijklmnopqrstuvwxyz123");
        let r = redact_text(&format!("The key is {secret}."));
        assert!(!r.text().contains(&secret));
        assert!(r.report().total() >= 1);
        assert_eq!(r.text(), format!("The key is {REDACTION_TOKEN}."));
        let aws = format!("AKIA{}", "ABCDEFGHIJKLMNOP");
        let r = redact_text(&format!("see ({aws}). Done"));
        assert!(!r.text().contains(&aws));
        assert!(r.text().ends_with(". Done"));
    }

    /// Compact JSON: the secret key is not the first key on the line.
    #[test]
    fn compact_json_second_pair_is_masked() {
        let pw = format!("hunter{}", 2);
        let input = format!("{{\"user\":\"bob\",\"password\":\"{pw}\",\"n\":1}}");
        let r = redact_text(&input);
        assert!(!r.text().contains(&pw));
        assert!(r.text().contains("bob"));
        assert!(r.text().contains("\"n\":1"));
        assert!(r.report().changed());
    }

    /// A single apostrophe in prose must not hide the separator.
    #[test]
    fn apostrophe_in_prose_does_not_hide_secret() {
        let pw = format!("hunter{}", 2);
        let r = redact_text(&format!("don't set password: {pw}"));
        assert!(!r.text().contains(&pw));
        assert!(r.report().changed());
    }

    /// A YAML block scalar under a secret key is masked line by line.
    #[test]
    fn yaml_block_scalar_secret_is_masked() {
        let body1 = "Zm9vYmFyYmF6cXV4";
        let body2 = "c2VjcmV0bGluZXR3bw";
        let input = format!("name: x\nprivate_key: |\n  {body1}\n  {body2}\nnext: ok");
        let r = redact_text(&input);
        assert!(!r.text().contains(body1));
        assert!(!r.text().contains(body2));
        assert_eq!(r.text().lines().count(), input.lines().count());
        assert!(r.text().ends_with("next: ok"));

        let secret = format!("hunter{}", 2);
        for header in ["password: |  # keep", "password: |2", "private_key: >-2"] {
            let doc = format!("{header}\n  {secret}\nafter: safe");
            let masked = redact_text(&doc);
            assert!(
                !masked.text().contains(&secret),
                "unmasked body for {header}"
            );
            assert!(masked.text().ends_with("after: safe"));
        }
        let nested = format!("credentials:\n  username: bob\n  password: {secret}");
        let masked_nested = redact_text(&nested);
        assert!(masked_nested.text().contains("username: bob"));
        assert!(!masked_nested.text().contains(&secret));
    }

    /// A PEM private key body has no key name on its lines.
    #[test]
    fn pem_private_key_body_is_masked() {
        let begin = format!("-----BEGIN {} KEY-----", "RSA PRIVATE");
        let end = format!("-----END {} KEY-----", "RSA PRIVATE");
        let b1 = "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo";
        let b2 = "4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onL";
        let input = format!("before\n{begin}\n{b1}\n{b2}\n{end}\nafter");
        let r = redact_text(&input);
        assert!(!r.text().contains(b1));
        assert!(!r.text().contains(b2));
        assert!(r.text().contains(&begin));
        assert!(r.text().contains(&end));
        assert!(r.text().ends_with("after"));
        assert_eq!(r.text().lines().count(), input.lines().count());
        let one = format!("{begin}{b1}{end}");
        assert!(!redact_text(&one).text().contains(b1));
    }

    /// A key that shares its line with the header, or that carries an
    /// injected footer, must not survive.
    ///
    /// The masker used to emit the `-----BEGIN ...` line verbatim and treat any
    /// `-----END ` line as the end of the block. So key material placed on the
    /// header line was kept, and a `-----END` line inside the body closed the
    /// block early and left the rest of the key in clear - both of which are
    /// then hashed into the index and quoted into model prompts.
    #[test]
    fn pem_material_on_the_header_line_or_before_a_fake_footer_is_masked() {
        let body = "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo";
        let trailer = "4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onL";
        let begin = concat!("-----BEGIN RSA PRIVATE ", "KEY-----");
        let end = "-----END RSA PRIVATE KEY-----";

        // 1. Body on the header line.
        let inline = format!("{begin}{body}\n{trailer}\n{end}");
        let r = redact_text(&inline);
        assert!(
            !r.text().contains(body),
            "header-line key material survived"
        );
        assert!(!r.text().contains(trailer));
        assert_eq!(r.text().lines().count(), inline.lines().count());

        // 2. A `-----END` that is not this block's footer must not close it.
        let injected = format!("{begin}\n{body}\n-----END SOMETHING ELSE-----\n{trailer}\n{end}");
        let r = redact_text(&injected);
        assert!(
            !r.text().contains(body) && !r.text().contains(trailer),
            "an injected footer ended masking early"
        );

        // 3. The honest shape still keeps both markers.
        let honest = format!("{begin}\n{body}\n{end}");
        let r = redact_text(&honest);
        assert!(r.text().contains(begin) && r.text().contains(end));
        assert!(!r.text().contains(body));
    }

    /// Wallet material under seed-like key names is masked.
    #[test]
    fn seed_and_mnemonic_keys_are_masked() {
        let seed = "0123456789abcdef".repeat(4);
        let r = redact_text(&format!("seed: {seed}"));
        assert!(!r.text().contains(&seed));
        let words = "alpha bravo charlie delta echo foxtrot";
        let r = redact_text(&format!("mnemonic = \"{words}\""));
        assert!(!r.text().contains("alpha"));
        let r = redact_text(&format!("privkey: {seed}"));
        assert!(!r.text().contains(&seed));
        let r = redact_text(&format!("wallet_key={seed}"));
        assert!(!r.text().contains(&seed));
    }

    #[test]
    fn multi_field_unquoted_and_escaped_json_keys_are_masked() {
        let r1 = redact_text("api_key=alpha_secret, password=bravo_secret");
        assert!(!r1.text().contains("alpha_secret"), "{}", r1.text());
        assert!(!r1.text().contains("bravo_secret"), "{}", r1.text());

        // An empty first secret field must not abort redaction of later fields.
        let r2 = redact_text("api_key=, password=charlie_secret");
        assert!(!r2.text().contains("charlie_secret"), "{}", r2.text());

        let r3 = redact_text("export TOKEN=delta_secret SECRET=echo_secret");
        assert!(!r3.text().contains("delta_secret"), "{}", r3.text());
        assert!(!r3.text().contains("echo_secret"), "{}", r3.text());
    }

    #[test]
    fn redaction_token_prefix_cannot_smuggle_unmasked_secrets() {
        let smuggled = "REAL_SMUGGLED_SECRET_98765";

        // 1. Key-value text redaction must not bypass when value starts with <SECRET:MASKED>.
        let kv_quoted = format!("password: \"{REDACTION_TOKEN}{smuggled}\"");
        let r1 = redact_text(&kv_quoted);
        assert!(
            !r1.text().contains(smuggled),
            "quoted prefix-anchor smuggled secret: {}",
            r1.text()
        );
        assert!(r1.report().changed());

        let kv_unquoted = format!("api_key={REDACTION_TOKEN}{smuggled}");
        let r2 = redact_text(&kv_unquoted);
        assert!(
            !r2.text().contains(smuggled),
            "unquoted prefix-anchor smuggled secret: {}",
            r2.text()
        );
        assert!(r2.report().changed());

        // 2. Structured JSON redaction must not bypass when string starts with <SECRET:MASKED>.
        let json_in = serde_json::json!({
            "password": format!("{REDACTION_TOKEN}{smuggled}"),
        });
        let json_out = redact_model_strings(&json_in).to_string();
        assert!(
            !json_out.contains(smuggled),
            "json prefix-anchor smuggled secret: {json_out}"
        );

        // 3. looks_secretish must not short-circuit false when <SECRET:MASKED> sits beside a real secret.
        let live_sk = format!("sk-{}", "abcdefghijklmnopqrstuvwxyz123");
        assert!(
            looks_secretish(&format!("{REDACTION_TOKEN} {live_sk}")),
            "looks_secretish missed live sk- secret alongside redaction token"
        );
        assert!(
            looks_secretish(&format!("{REDACTION_TOKEN} password=hunter2")),
            "looks_secretish missed password keyword alongside redaction token"
        );
    }

    #[test]
    fn authorization_bearer_headers_url_query_params_and_uri_userinfo_are_masked() {
        let r_hdr = redact_text("Authorization: Bearer opaque_secret_token_999999");
        assert!(
            !r_hdr.text().contains("opaque_secret_token_999999"),
            "Bearer token leaked in HTTP header: {}",
            r_hdr.text()
        );
        let r_basic = redact_text("Authorization: Basic dXNlcjpzdXBlcnNlY3JldA==");
        assert!(
            !r_basic.text().contains("dXNlcjpzdXBlcnNlY3JldA=="),
            "Basic credential leaked in HTTP header: {}",
            r_basic.text()
        );
        let r_q = redact_text("GET https://api.example.com/v1?api_key=query_secret_77&page=2");
        assert!(
            !r_q.text().contains("query_secret_77") && r_q.text().contains("page=2"),
            "URL query api_key leaked or ate sibling param: {}",
            r_q.text()
        );
        let r_uri = redact_text("postgres://admin:UriPassSecret42@db.internal:5432/prod");
        assert!(
            !r_uri.text().contains("UriPassSecret42") && r_uri.text().contains("@db.internal"),
            "URI userinfo password leaked: {}",
            r_uri.text()
        );
    }

    /// Every shape a document gives a named secret, with `@` for the secret.
    const PLACES: &[&str] = &[
        "password: @",
        "password = @",
        "password=\"@\"",
        "password: '@'",
        "apiKey := \"@\"",
        "'password' => '@'",
        "let api_key: &str = \"@\";",
        "const TOKENS: [&str; 2] = [\"a\", \"@\"];",
        "password: Optional[str] = \"@\"",
        "if password != \"@\" {",
        "tokens[\"ci\"] = \"@\"",
        "config['password'] = '@'",
        "curl -H \"X-Api-Token: @\" https://example.com",
        "curl -H 'X-Api-Token: @' https://example.com",
        "curl -H \"Authorization: Bearer @\"",
        "request.header(\"X-Api-Token\", \"@\")",
        "body = \"{\\\"user\\\":\\\"bob\\\",\\\"password\\\":\\\"@\\\"}\"",
        "mysql --password @ -u bob",
        "mysql --password \"@\" -u bob",
        "command: [\"mysql\", \"--password\", \"@\"]",
        "<password>@</password>",
        "<db:Password type=\"text\">@</db:Password>",
        "{\"name\":\"DB_PASSWORD\",\"value\":\"@\"}",
        "- name: DB_PASSWORD\n  value: @",
        "postgres://bob:@@db.internal:5432/prod",
        "https://example.com/v1?api_key=@&page=2",
        "5\" pipe, password: @",
        "password:\n  @",
        "\"mnemonic\": [\n  \"abandon\",\n  \"@\"\n]",
        "tokens:\n- @",
        "secret = \"\"\"\nline\n@\n\"\"\"",
        "secret = \"\"\"@\"\"\"",
        concat!(
            "-----BEGIN PRIVATE ",
            "KEY-----\n@\n-----END PRIVATE ",
            "KEY-----"
        ),
        concat!(
            "-----END CERTIFICATE----------BEGIN PRIVATE ",
            "KEY-----\n@\n-----END PRIVATE ",
            "KEY-----"
        ),
    ];

    #[test]
    fn a_named_secret_is_masked_wherever_a_document_puts_it() {
        for place in PLACES {
            let before = "height: 7";
            let doc = format!(
                "{before}\n{}\nuser: bob",
                place.replacen('@', "zq7Vault", 1)
            );
            let doc = if place.starts_with("postgres") {
                doc
            } else {
                doc.replace('@', "zq7Vault")
            };
            let masked = redact_text(&doc);
            let text = masked.text();
            assert!(!text.contains("zq7Vault"), "{doc}\n->\n{text}");
            assert!(masked.report().changed(), "{doc}");
            // Nothing around it is lost, and a second pass finds nothing.
            assert!(
                text.starts_with(before) && text.ends_with("\nuser: bob"),
                "{text}"
            );
            assert_eq!(text.lines().count(), doc.lines().count());
            let again = redact_text(text);
            assert_eq!(again.text(), text);
            assert!(!again.report().changed(), "{text}");
        }
    }

    /// A password may hold the characters that end an unquoted value.
    #[test]
    fn the_tail_of_a_value_with_a_delimiter_in_it_is_masked() {
        for secret in [
            "ab,zq7",
            "ab;zq7",
            "ab)zq7",
            "ab]zq7",
            "ab&zq7",
            "ab}zq7",
            "a\"b\"zq7",
        ] {
            for place in ["DB_PASSWORD=@", "password: @", "Authorization: Bearer @"] {
                let line = place.replace('@', secret);
                let out = redact_text(&line);
                assert!(!out.text().contains("zq7"), "{line} -> {}", out.text());
            }
        }
        let uri = redact_text("postgres://bob:p/zq7?#x@db/prod");
        assert_eq!(
            uri.text(),
            format!("postgres://bob:{REDACTION_TOKEN}@db/prod")
        );
        let phrase = redact_text("mnemonic: abandon, ability, zq7, height: 7");
        assert_eq!(
            phrase.text(),
            format!("mnemonic: {REDACTION_TOKEN}, height: 7")
        );
        // The mask in front of a credential does not vouch for the rest.
        let smuggled = redact_text(&format!("Authorization: Bearer {REDACTION_TOKEN}zq7"));
        assert!(!smuggled.text().contains("zq7"));
    }

    #[test]
    fn text_that_names_no_secret_keeps_every_byte() {
        for text in [
            "println!(\"password: \");",
            "format!(\"token: {}\", 5)",
            "https://example.com:8080/path@x",
            "see http://[::1]:26657/status?height=7",
            "mysql --host db --port 3306",
            "a <b>bold</b> word - and a dash",
            "- name: LOG_LEVEL\n  value: debug",
            "if token:\n    count += 1",
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
        ] {
            let out = redact_text(text);
            assert_eq!(out.text(), text);
            assert!(!out.report().changed(), "{text}");
        }
    }

    #[test]
    fn numbers_and_names_of_a_structured_secret_are_masked() {
        let token = format!("ghp_{}", "abcdefghijklmnopqrstuvwxyz123456");
        let value = serde_json::json!({
            "private_key": [201, 202, 203, 204, 205, 206, 207, 208],
            "password": 918_273,
            "prompt_tokens": 120,
            "seed": 42,
            "owners": { token.clone(): "bob" },
            "env": [{"name": "DB_PASSWORD", "value": "zq7Vault"}, {"name": "LEVEL", "value": "debug"}],
        });
        let out = redact_model_strings(&value);
        let text = out.to_string();
        for leak in ["203", "918273", "zq7Vault", token.as_str()] {
            assert!(!text.contains(leak), "{leak} in {text}");
        }
        assert_eq!(out["prompt_tokens"], 120);
        assert_eq!(out["seed"], 42);
        assert_eq!(out["env"][1]["value"], "debug");
        assert_eq!(redact_model_strings(&out), out);
    }

    /// Text put together at random: no panic and no lost line, also when the
    /// masked text is masked again.
    #[test]
    fn masking_random_text_never_fails() {
        let parts = [
            "password",
            "token",
            "name",
            "value",
            "seed",
            "x",
            "\u{011f}",
            "7",
            " ",
            " ",
            "\t",
            ":",
            "=",
            ":",
            "=",
            ",",
            ";",
            "\"",
            "\"",
            "'",
            "`",
            "\\",
            "[",
            "]",
            "{",
            "}",
            "(",
            ")",
            "<",
            ">",
            "</",
            "-",
            "--",
            "&",
            "?",
            "://",
            "@",
            "/",
            "#",
            "|",
            "\n",
            "\n  ",
            "\n- ",
            "\"\"\"",
            "Bearer ",
            concat!("-----BEGIN PRIVATE ", "KEY-----"),
            concat!("-----END PRIVATE ", "KEY-----"),
            REDACTION_TOKEN,
        ];
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for round in 0..60_000 {
            let mut text = String::new();
            for _ in 0..(round % 24) + 1 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                text.push_str(parts[(state >> 20) as usize % parts.len()]);
            }
            let once = redact_text(&text);
            let twice = redact_text(once.text());
            for masked in [once, twice] {
                assert_eq!(
                    masked.text().lines().count(),
                    text.lines().count(),
                    "{text:?}"
                );
            }
        }
    }
}
