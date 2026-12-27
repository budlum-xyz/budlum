//! The QR video machine in this process, for a device with threads. Answers
//! the film steps of [`crate::blocking::Device`].

use crate::Traces;
use bud_core::stream::Reopen;
use bud_qrv::found::{nearest_first, LeftBehind};
use bud_qrv::video::{Care, Object};
use std::io::Read;

fn threads() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

fn whole(content: &dyn Reopen) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(usize::try_from(content.content_len()).ok()?);
    content.reopen().ok()?.read_to_end(&mut bytes).ok()?;
    Some(bytes)
}

/// `content` as a QR video that comes back from its bytes alone: written at
/// once, then with every opened place checked, then with its packages
/// closed. `None` when none of them comes back.
#[must_use]
pub fn write(content: &dyn Reopen, sources: &[Vec<u8>]) -> Option<Vec<u8>> {
    let content = whole(content)?;
    let near = nearest_first(&content, sources);
    let quick = Care {
        checked: false,
        threads: threads(),
        ..Care::default()
    };
    let checked = Care {
        checked: true,
        ..quick
    };
    let closed = Care {
        closed: true,
        ..quick
    };
    [quick, checked, closed].into_iter().find_map(|care| {
        let film = Object::make_wide(&content, &near, care).ok()?.to_bytes();
        (play(&film, sources).ok()? == content).then_some(film)
    })
}

/// The content of `film`, held to the root its cover names.
///
/// # Errors
///
/// The machine's refusal.
pub fn play(film: &[u8], sources: &[Vec<u8>]) -> Result<Vec<u8>, String> {
    let near: Vec<&[u8]> = sources.iter().map(Vec::as_slice).collect();
    Object::from_bytes(film)
        .and_then(|mut o| o.open_wide(&near, threads()))
        .map_err(|e| e.to_string())
}

/// What `content` is found by.
#[must_use]
pub fn traces(content: &dyn Reopen) -> Option<Traces> {
    let left = LeftBehind::of(&whole(content)?);
    Some(Traces {
        traces: left.traces(),
        looks: left.looks(),
    })
}
