//! B.U.D. QR video.
//!
//! A content is a video of QR symbols. The first symbol is the reference;
//! the later ones carry only what their scenes add to the scenes before them
//! and to what already stands in B.U.D. The network stores the bytes these
//! symbols carry; the content comes back only by playing the video and
//! reading its symbols, bit for bit.
//!
//! * [`qr`]: the symbols, drawn and read exactly;
//! * [`colour`]: up to twenty-four symbols in one coloured scene;
//! * [`map`]: what already stands somewhere is an address;
//! * [`machine`]: the difference machine, for the rest; films, photographs
//!   and pixels have eyes of their own in `bud-mix`;
//! * [`straight`]: scenes no machine shortens pass without it;
//! * [`video`]: content video, difference video, stored object;
//! * [`unpack`]: opening what is already packed;
//! * [`zlib`]: deflate streams packed again the way they were;
//! * [`letters`]: bytes written as letters;
//! * [`lzw`]: the pixels of a GIF picture;
//! * [`fax`]: scanned pages of a PDF or a TIFF;
//! * [`font`]: the glyphs of a Type 1 font;
//! * [`branch`]: branch addresses of machine code;
//! * [`text`]: the object as the text under an NFT;
//! * [`gif`]: a video as one file any phone shows;
//! * [`plane`]: finding the plane a content's bytes lie on.

pub mod branch;
pub mod colour;
pub mod fax;
pub mod font;
pub mod found;
pub mod gif;
pub mod letters;
pub mod lzw;
pub mod machine;
pub mod map;
pub mod plane;
pub mod qr;
pub mod sheet;
pub mod straight;
pub mod text;
pub mod unpack;
pub mod video;
pub mod zlib;

/// Do `work` for each of `count` places, on up to `threads` processors.
pub(crate) fn wide<T: Send>(
    count: usize,
    threads: usize,
    work: impl Fn(usize) -> T + Sync,
) -> Vec<T> {
    if threads < 2 || count < 2 {
        return (0..count).map(work).collect();
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let hand = || {
        let mut mine = Vec::new();
        loop {
            let k = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if k >= count {
                return mine;
            }
            mine.push((k, work(k)));
        }
    };
    let mut done: Vec<(usize, T)> = std::thread::scope(|s| {
        let hands: Vec<_> = (0..threads.min(count)).map(|_| s.spawn(hand)).collect();
        let done = hands.into_iter().filter_map(|h| h.join().ok());
        done.flatten().collect()
    });
    done.sort_by_key(|d| d.0);
    done.into_iter().map(|d| d.1).collect()
}
