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

/// Whole key names that contain a secret keyword only by accident. They are
/// matched exactly, so `author_token` or `authorization` still count as secret.
///
/// `authority` is deliberately NOT here. In this codebase an authority field
/// holds key material (validator/operator authority, wallet and keypair
/// configs), so exempting the name disables the keyword rule for exactly the
/// keys that must be masked. The exemption is only for names that cannot hold
/// a credential.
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

const BENIGN_KEYS: &[&str] = &["author", "authors", "max_tokens", "tokenizer", "secretary"];

/// Does a key name carry one of the secret keywords?
fn is_secret_key(key: &str) -> bool {
    if key.contains("<SECRET") {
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

fn is_generic_sk_key(v: &str) -> bool {
    v.len() >= 18
        && v.starts_with("sk-")
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_aws_access_key(v: &str) -> bool {
    v.len() == 20
        && v.starts_with("AKIA")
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
            || v.starts_with("xoxs-"))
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

/// Position of the first `:` or `=` outside double quotes. A backslash
/// escapes the next character. A lone apostrophe does not open a quote: it is
/// ordinary prose far more often than a string delimiter.
fn find_separator(s: &str) -> Option<usize> {
    let mut in_quote = false;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            '"' => in_quote = !in_quote,
            ':' | '=' if !in_quote => return Some(i),
            _ => {}
        }
    }
    None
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

/// Mask the confidential field of every `key: value` / `key = value` pair on
/// the line. If the key name contains one of the secret keywords, the value is
/// replaced with the mask. A line may hold several pairs (compact JSON).
fn redact_key_value(line: &str, report: &mut RedactionReport) -> String {
    let mut out = String::with_capacity(line.len());
    let mut start = 0;
    while let Some(rel) = find_separator(&line[start..]) {
        let pos = start + rel;
        let head = &line[start..pos];
        // The key is the identifier immediately before the separator.
        let key_seg = head
            .rfind([',', ';', '{', '[', '?', '&'])
            .map_or(head, |i| &head[i + 1..])
            .trim();
        let key = if key_seg.ends_with('"') || key_seg.ends_with('\'') {
            key_seg
        } else {
            key_seg.rsplit_once([' ', '\t']).map_or(key_seg, |(_, k)| k)
        };
        out.push_str(head);
        out.push_str(&line[pos..=pos]);
        start = pos + 1;
        // `seed phrase: ...`: the last word alone does not name a secret.
        let mut last_two = key_seg.split_whitespace().rev();
        let two_words = match (last_two.next(), last_two.next()) {
            (Some(last), Some(first)) => format!("{first}{last}").to_lowercase(),
            _ => String::new(),
        };
        let two_words = two_words.trim_matches(|c| c == '"' || c == '\'');
        let named_by_two = TWO_WORD_KEYS.iter().any(|name| two_words.ends_with(name));
        if !named_by_two && !is_secret_key(key.trim()) {
            continue;
        }
        let key_lower = key.to_lowercase();
        let is_phrase = PHRASE_KEYWORDS.iter().any(|kw| key_lower.contains(kw));

        let after = &line[start..];
        let trimmed = after.trim_start();
        let lead_ws = &after[..after.len() - trimmed.len()];
        let quote = trimmed.chars().next().filter(|c| *c == '"' || *c == '\'');
        let q = quote.map(String::from).unwrap_or_default();
        let body = quote.map_or(trimmed, |_| &trimmed[1..]);

        // A quoted value that closes ends there; the rest of the line may hold more pairs.
        if let Some(close) = quote.and_then(|c| find_closing_quote(body, c)) {
            let value = &body[..close];
            out.push_str(lead_ws);
            out.push_str(&q);
            if value.is_empty() || value == REDACTION_TOKEN {
                out.push_str(value);
            } else {
                report.add("key_value");
                out.push_str(REDACTION_TOKEN);
            }
            out.push_str(&q);
            start += lead_ws.len() + 1 + close + 1;
            continue;
        }

        // HTTP authorization scheme prefix (`Authorization: Bearer <token>`,
        // `Basic <cred>`, `Token <tok>`, `ApiKey <key>`): preserve the scheme
        // keyword and mask the credential token that follows it.
        if quote.is_none() {
            if let Some((scheme_part, rest_tok)) = split_http_auth_scheme(body) {
                let tok_end = rest_tok
                    .char_indices()
                    .find(|(_, c)| matches!(c, ',' | ';' | ')' | '}' | ']' | '&' | ' ' | '\t'))
                    .map_or(rest_tok.len(), |(i, _)| i);
                let cred = &rest_tok[..tok_end];
                out.push_str(lead_ws);
                out.push_str(scheme_part);
                if cred.is_empty() || cred.starts_with(REDACTION_TOKEN) {
                    out.push_str(cred);
                } else {
                    report.add("key_value");
                    out.push_str(REDACTION_TOKEN);
                }
                start += lead_ws.len() + scheme_part.len() + tok_end;
                continue;
            }
        }

        // Otherwise the value runs until the next unquoted field delimiter
        // (comma, semicolon, closing bracket, query `&`, or whitespace), and
        // scanning continues across the rest of the line. A phrase holds
        // whitespace, and a quote that never closes hides where its value
        // ends: the first goes to the next other delimiter, the second to the
        // end of the line.
        let value_end = if quote.is_some() {
            body.len()
        } else {
            body.char_indices()
                .find(|(_, c)| {
                    matches!(c, ',' | ';' | ')' | '}' | ']' | '&')
                        || (!is_phrase && matches!(c, ' ' | '\t'))
                })
                .map_or(body.len(), |(i, _)| i)
        };
        let value = &body[..value_end];
        out.push_str(lead_ws);
        out.push_str(&q);
        if value.is_empty() || value == REDACTION_TOKEN {
            out.push_str(value);
        } else {
            report.add("key_value");
            out.push_str(REDACTION_TOKEN);
        }
        out.push_str(&q);
        start += lead_ws.len() + q.len() + value_end;
    }
    out.push_str(&line[start..]);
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
        let auth_len = rest
            .find(['/', '?', '#', ' ', '\t', '"', '\''])
            .unwrap_or(rest.len());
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

/// Does the line open a PEM private key block?
/// Width of the leading white space of a line.
fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// If the line opens a YAML block scalar (`key: |` or `key: >`) under a secret
/// key, returns the indent of the key line. The block lines that follow hold
/// the secret.
fn block_scalar_indent(line: &str) -> Option<usize> {
    let pos = line.find(':')?;
    if !is_secret_key(&line[..pos]) {
        return None;
    }
    let value = line[pos + 1..].trim();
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
    Some(indent_of(line))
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

/// Mask the text: preserves code shape and line count.
#[must_use]
pub fn redact_text(text: &str) -> RedactionResult {
    let mut report = RedactionReport::default();
    let mut lines: Vec<String> = Vec::new();
    // Indent of the key line of a secret block scalar we are inside.
    let mut block: Option<usize> = None;
    // The label of the PEM block we are inside, not a flag: only that block's
    // own footer closes it, so an unrelated or injected `-----END ...` line is
    // body text like any other.
    let mut in_pem: Option<String> = None;
    for line in text.lines() {
        if let Some(label) = in_pem.clone() {
            let footer = format!("-----END {label}-----");
            if line.trim_end() == footer {
                in_pem = None;
                lines.push(line.to_string());
            } else {
                report.add("pem_private_key");
                lines.push(REDACTION_TOKEN.to_string());
            }
            continue;
        }
        if let Some(label) = pem_block_label(line) {
            // A one-line block (BEGIN and END together) is masked whole.
            if line.contains("-----END ") {
                report.add("pem_private_key");
                lines.push(REDACTION_TOKEN.to_string());
            } else if line
                .trim_end()
                .ends_with(&format!("-----BEGIN {label}-----"))
            {
                // The header stands alone: keep it, mask what follows.
                in_pem = Some(label);
                lines.push(line.to_string());
            } else {
                // Anything else on the header line (key material, a comment
                // that is really the body, a second header) is masked with the
                // block: emitting the header verbatim kept whatever shared the
                // line, which is exactly where a key can hide.
                report.add("pem_private_key");
                lines.push(REDACTION_TOKEN.to_string());
                in_pem = Some(label);
            }
            continue;
        }
        if let Some(indent) = block {
            if line.trim().is_empty() {
                lines.push(line.to_string());
                continue;
            }
            let width = indent_of(line);
            if width > indent {
                report.add("block_scalar");
                lines.push(format!("{}{REDACTION_TOKEN}", &line[..width]));
                continue;
            }
        }
        // A line that does not nest under the block ends it; the next state
        // comes from this line alone.
        block = block_scalar_indent(line);
        let u = redact_uri_userinfo(line, &mut report);
        let l = redact_key_value(&u, &mut report);
        lines.push(redact_known_values(&l, &mut report));
    }
    RedactionResult {
        text: lines.join("\n"),
        report,
    }
}

/// The label of a PEM block whose header is on this line.
///
/// `Some("RSA PRIVATE KEY")` for the RSA PEM begin header, so the
/// footer that closes it can be matched by NAME: any line containing `-----END `
/// used to close the block, and a stray or deliberately injected footer inside
/// the body then ended masking early and left the rest of the key in clear.
fn pem_block_label(line: &str) -> Option<String> {
    let at = line.find("-----BEGIN ")?;
    let rest = &line[at + "-----BEGIN ".len()..];
    let end = rest.find("-----")?;
    let label = rest[..end].trim();
    if !label.contains("PRIVATE KEY") {
        return None;
    }
    Some(label.to_string())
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

/// Masks every string below a secret-named key (the whole value, whatever its shape).
fn mask_all_strings(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::String(s) => {
            if s.is_empty() || s == REDACTION_TOKEN {
                serde_json::Value::String(s.clone())
            } else {
                serde_json::Value::String(REDACTION_TOKEN.to_string())
            }
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(mask_all_strings).collect())
        }
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), mask_all_strings(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Runs every string in a structured value through the masking function
/// (rewrites the JSON tree). Cache records and LLM outputs are not written to
/// disk without passing through this function. A string under a key that names
/// a secret (`password`, `api_key`, ...) is masked whole, even when its shape is
/// not a known one.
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
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.iter()
                .map(|(k, v)| {
                    if is_secret_key(k) {
                        (k.clone(), mask_all_strings(v))
                    } else {
                        (k.clone(), redact_model_strings(v))
                    }
                })
                .collect(),
        ),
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
}
