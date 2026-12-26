//! Golden vectors: the same content gives the same object on every target.
//!
//! `print` writes the table again, and the inputs into `QV_DIR`:
//! `cargo test --release print -- --ignored --nocapture`.

use bud_qrv::machine::Blind;
use bud_qrv::video::{Object, VideoError};
use sha2::{Digest, Sha256};

fn xorshift(x: &mut u32) -> u32 {
    *x ^= *x << 13;
    *x ^= *x >> 17;
    *x ^= *x << 5;
    *x
}

fn noise(n: usize) -> Vec<u8> {
    let mut x = 2_463_534_242;
    (0..n).map(|_| (xorshift(&mut x) >> 24) as u8).collect()
}

fn table() -> Vec<u8> {
    let mut x = 7;
    let mut out = String::from("no,city,degrees,damp\n");
    for i in 0..1_500 {
        let r = xorshift(&mut x);
        let city = ["Istanbul", "Ankara", "Izmir", "Bursa", "Konya"][r as usize % 5];
        out += &format!(
            "{i},{city},{}.{},{}\n",
            5 + r / 7 % 30,
            r / 77 % 10,
            30 + r / 99 % 60
        );
    }
    out.into_bytes()
}

/// 4 000 records of 12 bytes: a counter, two walks and a flag.
fn records(changed: bool) -> Vec<u8> {
    let mut x = 99;
    let (mut a, mut b) = (1_000i32, -500i32);
    let mut out = Vec::new();
    for i in 0..4_000u32 {
        a += (xorshift(&mut x) % 7) as i32 - 3;
        b += (xorshift(&mut x) % 5) as i32 - 2;
        let flag = xorshift(&mut x) % 3;
        if !(changed && i == 1_700) {
            out.extend_from_slice(&i.to_le_bytes());
            out.extend_from_slice(&(a as i16).to_le_bytes());
            out.extend_from_slice(&(b as i16).to_le_bytes());
            out.extend_from_slice(&flag.to_le_bytes());
        }
    }
    out
}

fn sound() -> Vec<u8> {
    let mut out = b"RIFF\x24\x7D\0\0WAVEfmt \x10\0\0\0\x01\0\x02\0\x44\xAC\0\0\x10\xB1\x02\0\x04\0\x10\0data\x00\x7D\0\0".to_vec();
    let mut x = 5;
    let (mut a, mut b) = (0i32, 12_000i32);
    for _ in 0..8_000 {
        a += b / 19;
        b -= a / 19;
        let hiss = (xorshift(&mut x) % 33) as i32 - 16;
        out.extend_from_slice(&((a + hiss) as i16).to_le_bytes());
        out.extend_from_slice(&((a / 2 - hiss) as i16).to_le_bytes());
    }
    out
}

fn picture() -> Vec<u8> {
    let mut out = b"P6\n64 64\n255\n".to_vec();
    let mut x = 3;
    for i in 0..4_096u32 {
        let (row, col) = (i / 64, i % 64);
        for c in 0..3 {
            out.push((row * 2 + col * (c + 1) + xorshift(&mut x) % 4) as u8);
        }
    }
    out
}

fn code() -> Vec<u8> {
    let mut out = b"\x7FELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x03\0\x3E\0".to_vec();
    let mut x = 11;
    while out.len() < 20_000 {
        let r = xorshift(&mut x);
        match r % 5 {
            0 => out.extend_from_slice(&[0x48, 0x89, 0xC0 | (r >> 9) as u8]),
            1 => out.extend_from_slice(&[0x48, 0x8B, 0x45, (r >> 11) as u8 & 0xF8]),
            2 => {
                let to = (r >> 8) % 40 * 480;
                let from = out.len() as u32 + 5;
                out.push(0xE8);
                out.extend_from_slice(&to.wrapping_sub(from).to_le_bytes());
            }
            3 => out.extend_from_slice(&[0x0F, 0x84, (r >> 12) as u8, 0, 0, 0]),
            _ => out.extend_from_slice(&[0x55, 0x48, 0x83, 0xEC, (r >> 13) as u8 & 0x78, 0xC3]),
        }
    }
    out
}

fn text() -> Vec<u8> {
    let words = "the first scene is the reference every later scene the difference machine expects"
        .split(' ')
        .collect::<Vec<_>>();
    let mut x = 21;
    let mut out = String::new();
    while out.len() < 40_000 {
        out += words[xorshift(&mut x) as usize % words.len()];
        out.push(if xorshift(&mut x).is_multiple_of(8) {
            '\n'
        } else {
            ' '
        });
    }
    out.into_bytes()
}

/// A table longer than one lane, and noise in the middle of it.
fn two_lanes() -> Vec<u8> {
    let mut x = 3;
    let mut out = Vec::new();
    for i in 0..230_000u32 {
        let r = xorshift(&mut x);
        out.extend_from_slice(format!("{i};{};{}\n", r % 997, r / 997 % 89).as_bytes());
        if i == 100_000 {
            out.extend(noise(30_000));
        }
    }
    out
}

/// The data of a token, short as they are.
fn token() -> Vec<u8> {
    "{\"name\":\"Bo\u{11f}azda Sabah #7\",\"description\":\"\u{130}stanbul Bo\u{11f}az\u{131}'nda g\u{fc}n do\u{11f}arken.\",\
     \"image\":\"ipfs://QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWWPbdG/7.jpg\",\"attributes\":\
     [{\"trait_type\":\"Mevsim\",\"value\":\"K\u{131}\u{15f}\"},{\"trait_type\":\"Y\u{131}l\",\"value\":\"2026\"}]}"
        .into()
}

/// A picture and a photograph as letters in a page.
fn letters() -> Vec<u8> {
    use bud_qrv::letters::{write, Way};
    let way = Way {
        filled: true,
        ..Way::default()
    };
    let png = write(include_bytes!("data/colour.png"), way);
    let jpeg = write(include_bytes!("data/larger.jpg"), way);
    [
        b"<html><body><img src=\"data:image/png;base64,",
        &png[..],
        b"\"><p>and</p><img src=\"data:image/jpeg;base64,",
        &jpeg[..],
        b"\"></body></html>",
    ]
    .concat()
}

type Vector = (&'static str, Vec<u8>, Option<Vec<u8>>);

fn inputs() -> Vec<Vector> {
    let mut later = text();
    later.splice(20_000..20_007, *b"a line is new.\n");
    vec![
        ("QV1 empty", Vec::new(), None),
        ("QV2 one byte", b"a".to_vec(), None),
        (
            "QV3 repeated",
            b"Broad Universal Database\n".repeat(1_000),
            None,
        ),
        ("QV4 noise", noise(20_000), None),
        ("QV5 table", table(), None),
        ("QV6 records", records(false), None),
        ("QV7 sound", sound(), None),
        ("QV8 picture", picture(), None),
        ("QV9 code", code(), None),
        ("QV10 text", text(), None),
        ("QV11 later text", later, Some(text())),
        ("QV12 later records", records(true), Some(records(false))),
        (
            "QV13 zip",
            include_bytes!("data/archive.zip").to_vec(),
            None,
        ),
        (
            "QV14 pdf",
            include_bytes!("data/document.pdf").to_vec(),
            None,
        ),
        ("QV15 png", include_bytes!("data/colour.png").to_vec(), None),
        ("QV16 jpeg", include_bytes!("data/photo.jpg").to_vec(), None),
        (
            "QV17 photograph",
            include_bytes!("data/larger.jpg").to_vec(),
            None,
        ),
        (
            "QV18 second report",
            include_bytes!("data/report2.zip").to_vec(),
            Some(include_bytes!("data/report.zip").to_vec()),
        ),
        (
            "QV19 trimmed film",
            noise(90_000)[31_000..77_000].to_vec(),
            Some(noise(90_000)),
        ),
        ("QV20 two lanes", two_lanes(), None),
        (
            "QV21 film",
            include_bytes!("../../bud-mix/tests/data/cabac.mp4").to_vec(),
            None,
        ),
        (
            "QV22 plain film",
            include_bytes!("../../bud-mix/tests/data/cavlc.mp4").to_vec(),
            None,
        ),
        ("QV23 token", token(), None),
        ("QV24 letters", letters(), None),
        (
            "QV25 telephone film",
            include_bytes!("../../bud-mix/tests/data/waves.mp4").to_vec(),
            None,
        ),
    ]
}

fn seal(v: &Vector) -> Result<(usize, String), VideoError> {
    let known: Vec<&[u8]> = v.2.iter().map(Vec::as_slice).collect();
    let bytes = Object::make(&v.1, &known, &mut Blind)?.to_bytes();
    let mut read = Object::from_bytes(&bytes)?;
    assert!(read.open(&known, &mut Blind)? == v.1, "{}", v.0);
    let hash = Sha256::digest(&bytes);
    Ok((
        bytes.len(),
        hash.iter().map(|b| format!("{b:02x}")).collect(),
    ))
}

#[test]
#[ignore = "writes the table"]
fn print() {
    for v in inputs() {
        if let Ok(dir) = std::env::var("QV_DIR") {
            let name = v.0.split(' ').next().unwrap_or("qv");
            std::fs::write(format!("{dir}/{name}"), &v.1).unwrap();
        }
        let (n, h) = seal(&v).unwrap();
        println!("    (\"{}\", {}, {n}, \"{h}\"),", v.0, v.1.len());
    }
}

const GOLDEN: &[(&str, usize, usize, &str)] = &[
    (
        "QV1 empty",
        0,
        10,
        "1ba1f09cd7e39e116bdaca6d980b403bc831852f48d9ac3b5b3edf610fe621f3",
    ),
    (
        "QV2 one byte",
        1,
        11,
        "d7297c1f5bd4a0fe56b9f031e986dff317b78b277f35823209c96becb84ab9dc",
    ),
    (
        "QV3 repeated",
        25000,
        35,
        "fe22fdfa9aedf96ba1f591fd382a26349cd197a8816f84232b275c91573c5730",
    ),
    (
        "QV4 noise",
        20000,
        20012,
        "b84c2468000ae54e62daf77bdd2fb6b6d9f7f2324ee6488f78d4ffba63f7ae40",
    ),
    (
        "QV5 table",
        28306,
        3421,
        "a1f71805ee33d8fddbd8c0dae03a86a79a071238f5b0a720b4b9672bd54646d2",
    ),
    (
        "QV6 records",
        48000,
        5386,
        "4cfd1f8bfe605e568698ea3d3d65cf9cf37fa56a15e1779cb20f398e855f5451",
    ),
    (
        "QV7 sound",
        32044,
        12377,
        "148bf104d9c3b1c2d4ea67e71f1858f97006fbab10a749f75ef222de029d6024",
    ),
    (
        "QV8 picture",
        12301,
        3870,
        "2dfe18a5c7d40a2b03b8d37a3a1ce85a908c97e0c5f96ba6a837945f0eb75036",
    ),
    (
        "QV9 code",
        20004,
        5186,
        "d8524eb10802198c954d3850b228207bed926c3d67669e45cedd40aa29b2448d",
    ),
    (
        "QV10 text",
        40007,
        3085,
        "0d5a4efae5e7932bdf2c7ad1f9e2d62d8f402f44e6166511783c0af9c212809c",
    ),
    (
        "QV11 later text",
        40015,
        47,
        "dbd3daaff708c6474931611601ae72db93295c077bd49265b911f97ba70c6b91",
    ),
    (
        "QV12 later records",
        47988,
        32,
        "524f790cd06aa9ed5a8c4c4fd472ab5e02889a8937e8b9473c0a158b9fb21cb0",
    ),
    (
        "QV13 zip",
        2656,
        1223,
        "01b2f341f67f176cbdd88121f465558214098e051e8a71e82a77f10282a97c36",
    ),
    (
        "QV14 pdf",
        2647,
        1229,
        "2b78171fae0574b38d5e70e226705164da4f40d1c1055e9219910b1bbae6743b",
    ),
    (
        "QV15 png",
        7175,
        4619,
        "4e693651b820d78aab87433044902e3416644633fe6bd4923b2a7767d1a86df7",
    ),
    (
        "QV16 jpeg",
        1170,
        666,
        "0f6223254fac8ca22e5a0caad8fe7b86a414d52f13d7b5218ef0b422817ac647",
    ),
    (
        "QV17 photograph",
        8893,
        6528,
        "b2a5f4f78d7c824aae0cf102f551ba4b596b7de848f49a48822748679a5a5e00",
    ),
    (
        "QV18 second report",
        3370,
        216,
        "80da317885c5bfdaa90ec7b2e35e324d3b8617746e5e1d631284e2590150bcf6",
    ),
    (
        "QV19 trimmed film",
        46000,
        29,
        "9b9e68a9d4ceb0acf04079d1e6b20eb4be35d2b04c4108008ee7abeed78f7bd3",
    ),
    (
        "QV20 two lanes",
        3087828,
        510905,
        "96175a63968b2de2e0cb10eac308fd5a50a4582ecfbdf728d85dd539ed54e9d0",
    ),
    (
        "QV21 film",
        2998,
        1876,
        "bbe78a2057b1c87d53254c8f763c151b279d28739684685007a8c10997fc6ea5",
    ),
    (
        "QV22 plain film",
        2705,
        1681,
        "048f954bb6f34fe79e769e7aa55455d5260cf5497fe54ab10df75ee5f2b81e2a",
    ),
    (
        "QV23 token",
        245,
        54,
        "2618d2e0c0a5b64c54fd2a5ffaabccb138a9fc71622253ba8b3caf1dab3f6ee0",
    ),
    (
        "QV24 letters",
        21533,
        11207,
        "551a6aa5c0c8a0531b479bb8b7a1df1dd1aa58952e581cdc163b09a5932fc7ff",
    ),
    (
        "QV25 telephone film",
        7578,
        6328,
        "a0b1b33908397751dcd069b5e7c76e2219222a57931fb6114d450cfd970a335c",
    ),
];

#[test]
fn the_golden_vectors_hold() {
    let inputs = inputs();
    assert_eq!(inputs.len(), GOLDEN.len());
    for (v, &(name, len, size, hash)) in inputs.iter().zip(GOLDEN) {
        assert_eq!((v.0, v.1.len()), (name, len));
        assert_eq!(seal(v), Ok((size, hash.to_owned())), "{name}");
    }
}
