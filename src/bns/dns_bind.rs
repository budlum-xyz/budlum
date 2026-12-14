//! DNS binding: a record in a DNS domain binds the domain to a BNS name.
//!
//! The binding has two halves, one per owner, and holds only when both say
//! the same thing:
//!
//! - the domain owner publishes a TXT record at `_budlum.<domain>` whose
//!   value is `budlum-bns=<name>.bud`;
//! - the BNS name's owner lists the domain in the name's `dns` record (a
//!   space-separated list of domains).
//!
//! Neither owner can claim the other alone: a TXT record naming somebody
//! else's BNS name binds nothing, and a `dns` record listing a domain whose
//! zone does not name the BNS name binds nothing either. A wallet or a
//! gateway that shows `example.com` as `ayaz.bud` checks both halves first.
//!
//! DNS answers are not chain facts. The BNS half is proven against the
//! registry root like any other record; the DNS half is as strong as the
//! resolver that answered it, which is why a DNS-over-HTTPS answer reports
//! whether the resolver validated it with DNSSEC (`AD`), and a caller that
//! moves value on a binding asks for it.

use std::collections::BTreeMap;

use crate::bns::registry::BnsRegistry;

/// The label the TXT record sits under: `_budlum.<domain>`.
const DNS_LABEL: &str = "_budlum";
/// The TXT value prefix; the BNS name follows it.
const TXT_PREFIX: &str = "budlum-bns=";
/// The BNS record key that lists the bound domains.
pub const RECORD_KEY: &str = "dns";
/// The longest domain name DNS carries.
const MAX_DOMAIN_LEN: usize = 253;

/// Why a domain and a BNS name are not bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsBindError {
    /// The domain is not a DNS name this binding accepts.
    InvalidDomain(String),
    /// The BNS name is not a valid `.bud` name.
    InvalidName(String),
    /// No TXT record under `_budlum.<domain>` names a BNS name.
    NoTxtRecord,
    /// The TXT records name other BNS names.
    TxtNamesAnother(Vec<String>),
    /// The BNS name's `dns` record does not list the domain.
    NotListedByName,
}

impl std::fmt::Display for DnsBindError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidDomain(d) => write!(f, "`{d}` is not a DNS domain name"),
            Self::InvalidName(n) => write!(f, "`{n}` is not a BNS name (name.bud)"),
            Self::NoTxtRecord => write!(
                f,
                "no TXT record at {DNS_LABEL}.<domain> starts with `{TXT_PREFIX}`"
            ),
            Self::TxtNamesAnother(names) => {
                write!(f, "the domain's TXT record names {}", names.join(", "))
            }
            Self::NotListedByName => write!(
                f,
                "the BNS name's `{RECORD_KEY}` record does not list the domain"
            ),
        }
    }
}

impl std::error::Error for DnsBindError {}

/// The domain in its canonical form (lowercase, no trailing dot), or why it
/// is not one: 1..=253 bytes, dot-separated LDH labels of 1..=63 bytes, at
/// least two labels, no label starting or ending with `-`, and not under
/// `.bud` (a BNS name binds itself).
///
/// # Errors
///
/// [`DnsBindError::InvalidDomain`].
fn canonical_domain(domain: &str) -> Result<String, DnsBindError> {
    let lower = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let bad = || DnsBindError::InvalidDomain(domain.to_string());
    if lower.is_empty() || lower.len() > MAX_DOMAIN_LEN || lower.ends_with(".bud") {
        return Err(bad());
    }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return Err(bad());
    }
    let label_ok = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if !labels.iter().all(|l| label_ok(l)) {
        return Err(bad());
    }
    Ok(lower)
}

/// The DNS name the TXT record of `domain` sits at.
///
/// # Errors
///
/// [`DnsBindError::InvalidDomain`].
pub fn txt_name(domain: &str) -> Result<String, DnsBindError> {
    Ok(format!("{DNS_LABEL}.{}", canonical_domain(domain)?))
}

/// The TXT value that binds a domain to `name`.
///
/// # Errors
///
/// [`DnsBindError::InvalidName`].
pub fn txt_value(name: &str) -> Result<String, DnsBindError> {
    if !BnsRegistry::is_valid_name(name) {
        return Err(DnsBindError::InvalidName(name.to_string()));
    }
    Ok(format!("{TXT_PREFIX}{name}"))
}

/// The BNS names a set of TXT strings name, in order, without repeats.
#[must_use]
pub fn names_in_txt(values: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for value in values {
        let Some(name) = value.trim().trim_matches('"').strip_prefix(TXT_PREFIX) else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        if BnsRegistry::is_valid_name(&name) && !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// The domains a BNS `dns` record value lists.
#[must_use]
fn domains_in_record(value: &str) -> Vec<String> {
    value
        .split([' ', ',', '\n'])
        .filter_map(|d| canonical_domain(d).ok())
        .collect()
}

/// The `dns` record value with `domain` added (kept once, in order).
///
/// # Errors
///
/// [`DnsBindError::InvalidDomain`].
pub fn record_with(current: Option<&str>, domain: &str) -> Result<String, DnsBindError> {
    let domain = canonical_domain(domain)?;
    let mut domains = current.map(domains_in_record).unwrap_or_default();
    if !domains.contains(&domain) {
        domains.push(domain);
    }
    Ok(domains.join(" "))
}

/// Check both halves: the domain's TXT strings name `name`, and the name's
/// records list the domain.
///
/// # Errors
///
/// The first half that does not hold.
pub fn check(
    domain: &str,
    txt_values: &[String],
    name: &str,
    records: &BTreeMap<String, String>,
) -> Result<(), DnsBindError> {
    let domain = canonical_domain(domain)?;
    if !BnsRegistry::is_valid_name(name) {
        return Err(DnsBindError::InvalidName(name.to_string()));
    }
    let named = names_in_txt(txt_values);
    if named.is_empty() {
        return Err(DnsBindError::NoTxtRecord);
    }
    if !named.iter().any(|n| n == name) {
        return Err(DnsBindError::TxtNamesAnother(named));
    }
    let listed = records
        .get(RECORD_KEY)
        .map(|v| domains_in_record(v))
        .unwrap_or_default();
    if !listed.contains(&domain) {
        return Err(DnsBindError::NotListedByName);
    }
    Ok(())
}

/// The TXT strings of a DNS-over-HTTPS JSON answer
/// (`application/dns-json`), and whether the resolver validated it (`AD`).
/// A TXT record split into several quoted strings is joined, as DNS
/// defines.
#[must_use]
pub fn txt_from_doh_json(answer: &serde_json::Value) -> (Vec<String>, bool) {
    const TXT_TYPE: u64 = 16;
    let validated = answer
        .get("AD")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let values = answer
        .get("Answer")
        .and_then(serde_json::Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter(|row| row.get("type").and_then(serde_json::Value::as_u64) == Some(TXT_TYPE))
                .filter_map(|row| row.get("data").and_then(serde_json::Value::as_str))
                .map(join_txt_strings)
                .collect()
        })
        .unwrap_or_default();
    (values, validated)
}

/// `"abc" "def"` to `abcdef`; an unquoted value is kept as it is.
fn join_txt_strings(data: &str) -> String {
    let data = data.trim();
    if !data.starts_with('"') {
        return data.to_string();
    }
    data.split('"')
        .enumerate()
        .filter(|(i, _)| i % 2 == 1)
        .map(|(_, part)| part)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn records(dns: &str) -> BTreeMap<String, String> {
        BTreeMap::from([(RECORD_KEY.to_string(), dns.to_string())])
    }

    #[test]
    fn both_halves_bind_a_domain_to_a_name() {
        let txt = vec![txt_value("ayaz.bud").unwrap()];
        assert_eq!(txt_name("Example.COM.").unwrap(), "_budlum.example.com");
        assert!(check("example.com", &txt, "ayaz.bud", &records("example.com")).is_ok());
        // The record may list several domains.
        assert!(check(
            "example.com",
            &txt,
            "ayaz.bud",
            &records("a.org example.com")
        )
        .is_ok());
    }

    #[test]
    fn one_half_alone_binds_nothing() {
        let txt = vec![txt_value("ayaz.bud").unwrap()];
        // The zone names another BNS name.
        assert_eq!(
            check("example.com", &txt, "other.bud", &records("example.com")),
            Err(DnsBindError::TxtNamesAnother(vec!["ayaz.bud".into()]))
        );
        // The BNS name does not list the domain.
        assert_eq!(
            check("example.com", &txt, "ayaz.bud", &records("a.org")),
            Err(DnsBindError::NotListedByName)
        );
        assert_eq!(
            check("example.com", &txt, "ayaz.bud", &BTreeMap::new()),
            Err(DnsBindError::NotListedByName)
        );
        // No TXT record at all.
        assert_eq!(
            check(
                "example.com",
                &["v=spf1 -all".into()],
                "ayaz.bud",
                &records("example.com")
            ),
            Err(DnsBindError::NoTxtRecord)
        );
    }

    #[test]
    fn domains_and_names_are_checked() {
        assert!(canonical_domain("localhost").is_err());
        assert!(canonical_domain("-bad.com").is_err());
        assert!(canonical_domain("ayaz.bud").is_err());
        assert!(canonical_domain("a_b.com").is_err());
        assert!(txt_value("Not A Name").is_err());
        assert_eq!(
            record_with(Some("a.org example.com"), "EXAMPLE.com").unwrap(),
            "a.org example.com"
        );
        assert_eq!(record_with(None, "b.net").unwrap(), "b.net");
    }

    #[test]
    fn a_doh_answer_yields_its_txt_strings() {
        let answer = serde_json::json!({
            "AD": true,
            "Answer": [
                { "name": "_budlum.example.com", "type": 16, "data": "\"budlum-bns=\" \"ayaz.bud\"" },
                { "name": "_budlum.example.com", "type": 5, "data": "alias.example.net." }
            ]
        });
        let (values, validated) = txt_from_doh_json(&answer);
        assert!(validated);
        assert_eq!(values, vec!["budlum-bns=ayaz.bud".to_string()]);
        assert_eq!(names_in_txt(&values), vec!["ayaz.bud".to_string()]);
        let (none, unvalidated) = txt_from_doh_json(&serde_json::json!({ "Status": 3 }));
        assert!(none.is_empty() && !unvalidated);
    }
}
