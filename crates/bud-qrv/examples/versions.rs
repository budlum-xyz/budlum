//! New versions beside the old ones: `versions DIR [COUNT]` writes every
//! `DIR/0000.b` while `DIR/0000.a` stands in B.U.D., and so on.

use bud_qrv::video::{Care, Object};
use std::error::Error;
use std::time::Instant;

fn main() -> Result<(), Box<dyn Error>> {
    let mut args = std::env::args().skip(1);
    let dir = args.next().ok_or("versions DIR [COUNT]")?;
    let count = args.next().map_or(Ok(1_000), |v| v.parse())?;
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let care = Care {
        threads,
        ..Care::default()
    };
    let (mut all, mut cover, mut codes) = (0, 0, 0);
    let (mut write, mut read) = (0.0, 0.0);
    let mut sizes = Vec::new();
    for i in 0..count {
        let old = std::fs::read(format!("{dir}/{i:04}.a"))?;
        let new = std::fs::read(format!("{dir}/{i:04}.b"))?;
        let clock = Instant::now();
        let object = Object::make_wide(&new, &[&old], care)?;
        let bytes = object.to_bytes();
        write += clock.elapsed().as_secs_f64();
        let clock = Instant::now();
        let back = Object::from_bytes(&bytes)?.open_wide(&[&old], threads)?;
        read += clock.elapsed().as_secs_f64();
        if back != new {
            return Err(format!("{i:04} came back as something else").into());
        }
        all += new.len();
        cover += bytes.len() - object.bytes.len();
        codes += object.frames().len();
        sizes.push(bytes.len());
    }
    sizes.sort_unstable();
    let kept: usize = sizes.iter().sum();
    println!(
        "{all} -> {kept}, {:.2}% saved, {codes} codes, covers {cover}, middle one {}, written in {write:.1} s, read in {read:.1} s",
        100.0 - 100.0 * kept as f64 / all.max(1) as f64,
        sizes.get(count / 2).copied().unwrap_or(0),
    );
    Ok(())
}
