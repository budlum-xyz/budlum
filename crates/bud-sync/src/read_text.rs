//! The words of a file, as far as this device can read them.

use std::io::{Cursor, Read};
use std::panic::{catch_unwind, AssertUnwindSafe};

/// The most text one file gives the index.
const MOST_TEXT: usize = 8 << 20;
/// The most a part of an office file is opened to.
const MOST_PART: u64 = 32 << 20;
/// Pages of one PDF that are read.
const MOST_PAGES: usize = 5_000;

/// The text of a file; `None` for one that has none this device reads. A
/// photograph's words come from the tool of the system it lies on: its
/// caller gives them to the index itself.
#[must_use]
pub fn text_of(kind: &str, content: &[u8]) -> Option<String> {
    let mut text = if kind == "application/pdf" || content.starts_with(b"%PDF-") {
        // The reader of a format this old meets files of every kind.
        catch_unwind(AssertUnwindSafe(|| pdf(content))).ok()??
    } else if content.starts_with(b"PK\x03\x04") {
        office(content)?
    } else {
        plain(content)?
    };
    if text.len() > MOST_TEXT {
        let end = (0..=MOST_TEXT)
            .rev()
            .find(|i| text.is_char_boundary(*i))
            .unwrap_or(0);
        text.truncate(end);
    }
    (!text.trim().is_empty()).then_some(text)
}

/// A file that is text all through.
fn plain(content: &[u8]) -> Option<String> {
    let head = content.get(..content.len().min(MOST_TEXT))?;
    let text = match core::str::from_utf8(head) {
        Ok(text) => text,
        // Cut inside a letter.
        Err(e) if head.len() < content.len() && head.len() - e.valid_up_to() < 4 => {
            core::str::from_utf8(head.get(..e.valid_up_to())?).ok()?
        }
        Err(_) => return None,
    };
    let odd = text
        .chars()
        .filter(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t' | '\u{c}'))
        .count();
    (odd == 0).then(|| text.to_owned())
}

fn pdf(content: &[u8]) -> Option<String> {
    let document = lopdf::Document::load_mem(content).ok()?;
    let mut out = String::new();
    for page in document.get_pages().keys().take(MOST_PAGES) {
        // A page that does not read costs its own words only.
        out.push_str(&document.extract_text(&[*page]).unwrap_or_default());
        out.push('\n');
        if out.len() > MOST_TEXT {
            break;
        }
    }
    Some(out)
}

/// The parts of an office file that hold its words.
fn has_words(name: &str) -> bool {
    name == "word/document.xml"
        || name == "xl/sharedStrings.xml"
        || name == "content.xml"
        || [
            "word/footnotes",
            "word/header",
            "word/footer",
            "word/comments",
        ]
        .iter()
        .any(|p| name.starts_with(p))
        || (name.starts_with("ppt/slides/slide") || name.starts_with("ppt/notesSlides/"))
            && name.ends_with(".xml")
}

fn office(content: &[u8]) -> Option<String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(content)).ok()?;
    let names: Vec<String> = archive
        .file_names()
        .filter_map(|name| Some(name.ok()?.into_owned()))
        .filter(|name| has_words(name))
        .collect();
    let mut out = String::new();
    for name in names {
        let Ok(part) = archive.by_name(&name) else {
            continue;
        };
        let mut xml = Vec::new();
        if part.take(MOST_PART).read_to_end(&mut xml).is_ok() {
            words_of_xml(&String::from_utf8_lossy(&xml), &mut out);
            out.push('\n');
        }
        if out.len() > MOST_TEXT {
            break;
        }
    }
    Some(out)
}

/// The text between the tags. A tag that ends a paragraph, a cell or a line
/// parts two words; one inside a word does not.
fn words_of_xml(xml: &str, out: &mut String) {
    let mut rest = xml;
    while let Some((text, tail)) = rest.split_once('<') {
        unescape(text, out);
        let Some((tag, after)) = tail.split_once('>') else {
            return;
        };
        let name = tag
            .trim_start_matches('/')
            .split([' ', '/'])
            .next()
            .unwrap_or("");
        let parts = matches!(
            name,
            "w:p"
                | "w:tab"
                | "w:br"
                | "w:tc"
                | "si"
                | "a:p"
                | "a:br"
                | "text:p"
                | "text:h"
                | "text:tab"
                | "text:s"
                | "text:line-break"
                | "table:table-cell"
        );
        if parts {
            out.push(' ');
        }
        rest = after;
    }
}

fn unescape(text: &str, out: &mut String) {
    let mut rest = text;
    while let Some((before, tail)) = rest.split_once('&') {
        out.push_str(before);
        let Some((name, after)) = tail.split_once(';') else {
            out.push('&');
            rest = tail;
            continue;
        };
        let number = |digits: &str, radix| {
            u32::from_str_radix(digits, radix)
                .ok()
                .and_then(char::from_u32)
        };
        let letter = match name {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => name
                .strip_prefix("#x")
                .and_then(|n| number(n, 16))
                .or_else(|| name.strip_prefix('#').and_then(|n| number(n, 10))),
        };
        out.extend(letter);
        rest = after;
    }
    out.push_str(rest);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_read_and_bytes_are_not() {
        assert_eq!(
            text_of("", "\u{e7}ay\n".as_bytes()).as_deref(),
            Some("\u{e7}ay\n")
        );
        assert_eq!(text_of("", b"\x00\x01\x02"), None);
        assert_eq!(text_of("", b"\xff\xfe"), None);
        assert_eq!(text_of("application/pdf", b"%PDF-1.4 nothing"), None);
        assert_eq!(text_of("", b"PK\x03\x04broken"), None);
    }

    #[test]
    fn a_word_cut_by_tags_stays_one_word() {
        let mut out = String::new();
        let xml =
            "<w:p><w:r><w:t>bir</w:t></w:r><w:r><w:t>lik &amp; g&#252;&#xe7;</w:t></w:r></w:p>";
        words_of_xml(xml, &mut out);
        assert_eq!(out.trim(), "birlik & g\u{fc}\u{e7}");
    }
}
