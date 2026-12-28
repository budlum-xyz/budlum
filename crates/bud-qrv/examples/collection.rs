//! Files one after another, every one beside the nearest of those before it:
//! `collection FILE...`.

use bud_qrv::map::{traces, Traces};
use bud_qrv::unpack;
use bud_qrv::video::{Care, Object, MOST_REFERENCES};
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let care = Care {
        threads,
        ..Care::default()
    };
    let (mut all, mut kept, mut codes) = (0, 0, 0);
    let mut known: Vec<Vec<u8>> = Vec::new();
    let mut left = Traces::default();
    for path in std::env::args().skip(1) {
        let content = std::fs::read(&path)?;
        // Inside a package stands what its parts are.
        let shelf = unpack::shelf(&content);
        let mut near = left.nearest(&content);
        near.extend(left.nearest(&shelf));
        let mut order: Vec<u32> = Vec::new();
        for k in near {
            if !order.contains(&k) && order.len() < MOST_REFERENCES {
                order.push(k);
            }
        }
        let with: Vec<&[u8]> = order
            .iter()
            .map(|k| known[*k as usize].as_slice())
            .collect();
        let object = Object::make_wide(&content, &with, care)?;
        let bytes = object.to_bytes();
        if Object::from_bytes(&bytes)?.open_wide(&with, threads)? != content {
            return Err(format!("{path} came back as something else").into());
        }
        println!(
            "{path} {} -> {} beside {}",
            content.len(),
            bytes.len(),
            with.len()
        );
        all += content.len();
        kept += bytes.len();
        codes += object.frames().len();
        let mut own = traces(&content);
        own.extend(traces(&shelf));
        left.add(known.len() as u32, &own);
        known.push(content);
    }
    println!(
        "{all} -> {kept}, {:.2}% saved, {codes} codes",
        100.0 - 100.0 * kept as f64 / all.max(1) as f64
    );
    Ok(())
}
