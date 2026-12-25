//! Hurts whole objects of real files and tells where the reader falls:
//! `hurt SECONDS SEED FILE...`; with `WITH=FILE` that one stands in B.U.D.
//!
//! Build it with `panic = "unwind"`; falls inside `preflate-rs` are known
//! (İP-124).

use bud_qrv::machine::Blind;
use bud_qrv::video::Object;
use std::collections::BTreeMap;
use std::error::Error;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;
use std::time::Instant;

static FELL: Mutex<BTreeMap<String, u64>> = Mutex::new(BTreeMap::new());

struct Dice(u64);

impl Dice {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 16) as usize % n.max(1)
    }

    fn hurt(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut b = bytes.to_vec();
        let n = b.len();
        match self.below(5) {
            0 => b.truncate(self.below(n)),
            1 => {
                let (at, many) = (self.below(n), self.below(40));
                let v = [0, 255, self.below(256) as u8][self.below(3)];
                b.iter_mut().skip(at).take(many).for_each(|b| *b = v);
            }
            2 => b[self.below(n.min(60))] = self.below(256) as u8,
            _ => {
                for _ in 0..=self.below(4) {
                    b[self.below(n)] ^= 1 << self.below(8);
                }
            }
        }
        b
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    std::panic::set_hook(Box::new(|p| {
        let at = p.location().map_or(String::new(), ToString::to_string);
        if let Ok(mut fell) = FELL.lock() {
            *fell.entry(at).or_default() += 1;
        }
    }));
    let mut args = std::env::args().skip(1);
    let usage = "hurt SECONDS SEED FILE...";
    let seconds: u64 = args.next().ok_or(usage)?.parse()?;
    let mut dice = Dice(args.next().ok_or(usage)?.parse::<u64>()? | 1);
    let files = args.map(std::fs::read).collect::<Result<Vec<_>, _>>()?;
    let known = std::env::var("WITH").map_or(Ok(Vec::new()), std::fs::read)?;
    let known: Vec<&[u8]> = [known.as_slice()]
        .into_iter()
        .filter(|k| !k.is_empty())
        .collect();
    let mut objects = Vec::new();
    for f in &files {
        objects.push(Object::make(f, &known, &mut Blind)?.to_bytes());
    }
    let clock = Instant::now();
    let (mut tries, mut read, mut back, mut other) = (0u64, 0u64, 0u64, 0u64);
    while clock.elapsed().as_secs() < seconds {
        let k = dice.below(files.len());
        tries += 1;
        if dice.below(4) > 0 {
            // A hurt object is refused, or read as something.
            let hurt = dice.hurt(&objects[k]);
            let opened = catch_unwind(AssertUnwindSafe(|| {
                let mut object = Object::from_bytes(&hurt).ok()?;
                object.open(&known, &mut Blind).ok()
            }));
            read += u64::from(matches!(opened, Ok(Some(_))));
        } else {
            // A hurt content comes back whatever it is.
            let hurt = dice.hurt(&files[k]);
            let opened = catch_unwind(AssertUnwindSafe(|| {
                let bytes = Object::make(&hurt, &known, &mut Blind).ok()?.to_bytes();
                let mut object = Object::from_bytes(&bytes).ok()?;
                object.open(&known, &mut Blind).ok()
            }));
            match opened {
                Ok(Some(b)) if b == hurt => back += 1,
                _ => other += 1,
            }
        }
    }
    println!("{tries} tries: {read} hurt objects read as something, {back} hurt contents came back, {other} did not");
    if let Ok(fell) = FELL.lock() {
        fell.iter().for_each(|(at, n)| println!("{n:7} {at}"));
    }
    Ok(())
}
