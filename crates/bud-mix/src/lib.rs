//! What a film, a photograph and a picture hold is foretold here, by many
//! contexts weighed together, and only what was not foretold is written. All
//! of it comes back bit for bit.
//!
//! * [`film`]: films in whatever box they come; the slices of H.264 are taken
//!   apart to the syntax and written again.
//! * [`hevc`]: the same for H.265, and for the photographs that hold it.
//! * [`photo`]: JPEG; its coefficients, with an album every eye has seen.
//! * [`pixel`]: pixels of one to four samples of a byte.
//! * [`mix`]: the kernel under all three, and under the reader of texts in
//!   `bud-qrv`.

#![forbid(unsafe_code)]
// The syntax of a slice and the places of a block come many at once and are
// walked by number.
#![allow(
    clippy::too_many_arguments,
    clippy::needless_range_loop,
    clippy::type_complexity,
    clippy::large_enum_variant
)]

mod bits;
pub mod film;
pub mod hevc;
pub mod mix;
mod model;
pub mod photo;
pub mod pixel;
mod syntax;
mod tables;

/// Do `count` works, on up to `threads` processors.
pub(crate) fn wide<T: Send>(
    count: usize,
    threads: usize,
    work: impl Fn(usize) -> T + Sync,
) -> Vec<T> {
    let threads = threads.min(count);
    if threads <= 1 {
        return (0..count).map(work).collect();
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let mut done: Vec<(usize, T)> = std::thread::scope(|s| {
        let one = || {
            let mut mine = Vec::new();
            loop {
                let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if k >= count {
                    return mine;
                }
                mine.push((k, work(k)));
            }
        };
        let others: Vec<_> = (1..threads).map(|_| s.spawn(one)).collect();
        let mut all = one();
        for o in others {
            // A thread that broke off leaves its works out; who asked for
            // them counts.
            all.extend(o.join().unwrap_or_default());
        }
        all
    });
    done.sort_by_key(|d| d.0);
    done.into_iter().map(|d| d.1).collect()
}
