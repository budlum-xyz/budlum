//! A folder and a circle that hold the same files.
//!
//! * [`folder`]: what changed in the folder goes into the journal, what came
//!   into the journal goes into the folder. Two devices that changed one
//!   file keep both.
//! * [`air`]: a file from screen to camera, without a network.
//! * [`export`]: everything as an ordinary archive, its history included.
//! * [`search`]: an index of three letters each, made on the device, kept in
//!   the circle. What a person looks for leaves the device in no form.
//! * [`import`]: the archive another service gives, read as it streams.
//! * [`room`]: what leaves a full phone, and what has to be true before.

pub mod about;
pub mod air;
pub mod export;
pub mod folder;
pub mod import;
pub mod read_text;
pub mod room;
pub mod search;

/// Files the wallet keeps for itself: they are in no folder and no list.
pub const OWN_KINDS: &str = "application/vnd.budlum.";

/// Whether a file is one of the wallet's own.
#[must_use]
pub fn is_own(kind: &str) -> bool {
    kind.starts_with(OWN_KINDS)
}

/// The media type a file's name says.
#[must_use]
pub fn kind_of(name: &str) -> &'static str {
    let end = name.rsplit_once('.').map_or("", |(_, end)| end);
    match end.to_ascii_lowercase().as_str() {
        "txt" | "log" => "text/plain",
        "md" => "text/markdown",
        "csv" => "text/csv",
        "html" | "htm" => "text/html",
        "json" => "application/json",
        "xml" => "application/xml",
        "pdf" => "application/pdf",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "odt" => "application/vnd.oasis.opendocument.text",
        "ods" => "application/vnd.oasis.opendocument.spreadsheet",
        "odp" => "application/vnd.oasis.opendocument.presentation",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "heic" => "image/heic",
        "dng" => "image/x-adobe-dng",
        "mp4" => "video/mp4",
        "mov" => "video/quicktime",
        "mp3" => "audio/mpeg",
        "m4a" => "audio/mp4",
        "wav" => "audio/wav",
        "flac" => "audio/flac",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
}
