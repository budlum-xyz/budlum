//! `bud-qrv`: a file becomes its QR video, and the video the file.

use bud_qrv::gif;
use bud_qrv::machine::Blind;
use bud_qrv::map::{traces, Traces};
use bud_qrv::qr::Layouts;
use bud_qrv::unpack::{self, Wish};
use bud_qrv::video::{content_frames, draw, Care, Object, Writing, MOST_REFERENCES};
use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;

const USAGE: &str = "\
bud-qrv make <file> <object>            write the file's QR video as differences
bud-qrv show <object> <video.gif>       draw the difference video
bud-qrv film <file> <video.gif>         draw the content video, every scene whole
bud-qrv open <object or video.gif> <file>   play the video and read the file from it
bud-qrv info <object>                   the cover and the size of every scene
  --with <file>   a content that stands in B.U.D. already; repeat for more
  --as-is         film the file itself, not what is inside it
  --threads <n>   processors to use (all)
  --scale <n>     pixels a module, 1 to 32 (4)";

fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

fn write(path: &str, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(Path::new(path), bytes).map_err(|e| format!("{path}: {e}"))
}

fn object_of(bytes: &[u8]) -> Result<Object, String> {
    let Some(pictures) = gif::read(bytes) else {
        return Object::from_bytes(bytes).map_err(|e| e.to_string());
    };
    // A film sent on its way may open on black or hold a torn picture. The
    // frames say how many there are, so a missing one is named below.
    let mut layouts = Layouts::default();
    let payloads: Vec<Vec<u8>> = pictures
        .iter()
        .filter_map(gif::sample)
        .filter_map(|symbol| layouts.read(&symbol).ok())
        .map(|(payload, _)| payload)
        .collect();
    if payloads.is_empty() {
        return Err("no picture shows a symbol of a QR video".to_owned());
    }
    Object::from_frames(payloads.iter().map(Vec::as_slice)).map_err(|e| e.to_string())
}

/// The contents nearest to `content` by their traces, the nearest first.
fn nearest<'a>(content: &[u8], known: &'a [Vec<u8>]) -> Vec<&'a [u8]> {
    let mut all = Traces::default();
    for (k, i) in known.iter().zip(0u32..) {
        all.add(i, &traces(k));
    }
    let mut order = all.nearest(content);
    order.extend(0..known.len() as u32);
    let mut out: Vec<u32> = Vec::new();
    for i in order {
        if !out.contains(&i) && out.len() < MOST_REFERENCES {
            out.push(i);
        }
    }
    out.iter().map(|i| known[*i as usize].as_slice()).collect()
}

fn run() -> Result<(), String> {
    let mut words = Vec::new();
    let mut known = Vec::new();
    let mut scale = 4usize;
    let mut care = Care {
        threads: std::thread::available_parallelism().map_or(1, usize::from),
        ..Care::default()
    };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut number = |name: &str| {
            let n = args.next().and_then(|n| n.parse::<usize>().ok());
            n.ok_or(format!("{name} needs a number"))
        };
        match a.as_str() {
            "--with" => known.push(read(&args.next().ok_or("--with needs a file")?)?),
            "--as-is" => care.closed = true,
            "--threads" => care.threads = number("--threads")?.max(1),
            "--scale" => scale = number("--scale")?,
            _ => words.push(a),
        }
    }
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let all: Vec<&[u8]> = known.iter().map(Vec::as_slice).collect();
    let text = |e: bud_qrv::video::VideoError| e.to_string();
    let clock = Instant::now();
    match words.as_slice() {
        ["make", from, to] => {
            let content = read(from)?;
            let near = nearest(&content, &known);
            let o = Object::make_wide(&content, &near, care).map_err(text)?;
            let bytes = o.to_bytes();
            write(to, &bytes)?;
            println!(
                "{} bytes{}, {} scenes -> {} bytes in {} symbols, {:.2} s",
                content.len(),
                if o.opened { ", opened" } else { "" },
                o.count(),
                bytes.len(),
                o.frames().len(),
                clock.elapsed().as_secs_f64(),
            );
        }
        ["show", from, to] => {
            let mut o = object_of(&read(from)?)?;
            o.open_wide(&all, care.threads).map_err(text)?;
            let symbols = draw(&o.frames(), &mut Layouts::default()).map_err(|e| e.to_string())?;
            write(to, &gif::write(&symbols, scale, 12))?;
            println!("{} symbols", symbols.len());
        }
        ["film", from, to] => {
            let content = read(from)?;
            let opened = if care.closed {
                None
            } else {
                let wish = Wish {
                    photos: care.photos,
                    stands: None,
                    original: None,
                };
                unpack::open(&content, wish, &[], care.threads)
            };
            let video = opened.map_or(content, |o| o.video);
            let symbols = draw(&content_frames(&video), &mut Layouts::default())
                .map_err(|e| e.to_string())?;
            write(to, &gif::write(&symbols, scale, 12))?;
            println!("{} symbols", symbols.len());
        }
        ["open", from, to] => {
            let mut o = object_of(&read(from)?)?;
            let content = o.open_wide(&all, care.threads).map_err(text)?;
            write(to, &content)?;
            println!(
                "{} bytes, the same video root, {:.2} s",
                content.len(),
                clock.elapsed().as_secs_f64()
            );
        }
        ["info", from] => {
            let mut o = object_of(&read(from)?)?;
            let mut out = format!(
                "{} bytes, {} shown in {} scenes\n{} bytes stand in B.U.D. already, {} references\n",
                o.len,
                o.shown,
                o.count(),
                o.map.copied(),
                o.references.len(),
            );
            out += &match &o.writing {
                Writing::Straight => "straight: no machine shortens it notably\n".to_owned(),
                Writing::Difference { lanes, parts } => {
                    let lanes = lanes.iter().map(|l| format!("{l:?}\n")).collect::<String>();
                    let straight: usize = parts
                        .iter()
                        .filter(|p| p.lane.is_none())
                        .map(|p| p.len)
                        .sum();
                    format!(
                        "{lanes}{} parts, {straight} bytes went straight\n",
                        parts.len()
                    )
                }
            };
            o.open(&all, &mut Blind).map_err(text)?;
            let mut before = 0;
            for (i, end) in o.ends.iter().enumerate() {
                out += &format!("scene {:>5} {:>6}\n", i + 1, end - before);
                before = *end;
            }
            // A reader that stops early, such as `head`, is no error.
            let _ = std::io::stdout().write_all(out.as_bytes());
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
