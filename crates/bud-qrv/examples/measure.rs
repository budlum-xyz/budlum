//! The table of the directive: every file to its QR video, back from it, and
//! the size, the symbols and the time.
//!
//! `cargo run --release --example measure -- FILE...`; with `WITH=a:b` the
//! files `a` and `b` stand in B.U.D. already.

use bud_qrv::video::{Care, Object, Writing};
use std::error::Error;
use std::time::Instant;

fn main() -> Result<(), Box<dyn Error>> {
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let with = std::env::var("WITH").unwrap_or_default();
    let known = with
        .split(':')
        .filter(|p| !p.is_empty())
        .map(std::fs::read)
        .collect::<Result<Vec<_>, _>>()?;
    let known: Vec<&[u8]> = known.iter().map(Vec::as_slice).collect();
    println!(
        "{:34} {:>10} {:>10} {:>7} {:>6} {:>7} {:>7}",
        "file", "bytes", "stored", "saved", "codes", "write", "read"
    );
    let (mut all, mut kept) = (0, 0);
    for path in std::env::args().skip(1) {
        let content = std::fs::read(&path)?;
        let care = Care {
            threads,
            ..Care::default()
        };
        let clock = Instant::now();
        let object = Object::make_wide(&content, &known, care)?;
        let write = clock.elapsed().as_secs_f64();
        let bytes = object.to_bytes();
        if let Ok(dir) = std::env::var("OUT") {
            let name = path.rsplit('/').next().unwrap_or(&path);
            std::fs::write(format!("{dir}/{name}.bud"), &bytes)?;
        }
        let clock = Instant::now();
        let back = Object::from_bytes(&bytes)?.open_wide(&known, threads)?;
        let read = clock.elapsed().as_secs_f64();
        if back != content {
            return Err(format!("{path} came back as something else").into());
        }
        let way = match &object.writing {
            Writing::Straight => String::from("straight"),
            Writing::Difference { lanes, .. } => format!("{} lanes", lanes.len()),
        };
        println!(
            "{:34} {:10} {:10} {:6.2}% {:6} {write:7.2} {read:7.2}  {}{way}",
            path.rsplit('/').next().unwrap_or(&path),
            content.len(),
            bytes.len(),
            100.0 - 100.0 * bytes.len() as f64 / content.len().max(1) as f64,
            object.frames().len(),
            if object.opened { "opened, " } else { "" },
        );
        all += content.len();
        kept += bytes.len();
    }
    println!(
        "{all} -> {kept}, {:.2}% saved",
        100.0 - 100.0 * kept as f64 / all.max(1) as f64
    );
    Ok(())
}
