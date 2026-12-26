//! A receipt on paper, and two phones that read it.
//!
//! The phones are channels of `bud-camera`: a lens, a sensor and a hand made
//! of numbers. What a real phone reads stays to be measured, and until then
//! the camera path stays closed.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bud_camera::channel::Channel;
use bud_camera::{Picture, SIDE};
use bud_core::lane::Receipt;
use bud_core::ticket::Ticket;
use bud_core::wallet_data::{Catalog, DataRoot};
use bud_end_to_end::{Hash, Town, CHAIN, EPOCH};
use bud_home::deeds;
use bud_home::home::Home;

fn png(p: &Picture) -> Vec<u8> {
    let (width, height) = (p.width as u32, p.height as u32);
    let raw: Vec<u8> = p.rgb.iter().flatten().copied().collect();
    let mut out = std::io::Cursor::new(Vec::new());
    image::RgbImage::from_raw(width, height, raw)
        .unwrap()
        .write_to(&mut out, image::ImageFormat::Png)
        .unwrap();
    out.into_inner()
}

/// The sheet as a picture of the side a channel takes.
fn sheet(path: &std::path::Path) -> Picture {
    let drawn = image::open(path).unwrap().to_rgb8();
    let side = SIDE as u32;
    let kind = image::imageops::FilterType::Triangle;
    let drawn = image::imageops::resize(&drawn, side, side, kind);
    Picture {
        width: SIDE,
        height: SIDE,
        rgb: drawn.pixels().map(|p| p.0).collect(),
    }
}

#[test]
fn a_printed_receipt_is_read_by_two_phones() {
    let town = Town::new(9, 2).unwrap();
    let key = town.account(0x71).unwrap();
    let root = DataRoot::from_seed(&[0x71; 32]);
    let mut home = Home::make(&town.room("home"), (CHAIN, town.route()), &root).unwrap();
    home.found(true, "home", &Catalog::new()).unwrap();
    for class in [Ticket::Carry64M, Ticket::S] {
        let order = home
            .online(&town, |w| deeds::ask_tickets(w, class, 16))
            .unwrap();
        let id = town.buy(&key, &order).unwrap();
        deeds::bought(&home, Some(id));
        home.save().unwrap();
        town.blocks(10).unwrap();
        home.online(&town, |w| w.round()).unwrap();
        town.blocks(2 * EPOCH).unwrap();
    }

    let file = town.room("deed.txt");
    let words = b"The house by the river goes to the two of them.";
    std::fs::write(&file, words).unwrap();
    home.online(&town, |w| {
        deeds::put(w, None, &file, "deed.txt")?;
        deeds::flush(w, None)
    })
    .unwrap();
    let mut shown = None;
    for _ in 0..4 {
        town.next_hour().unwrap();
        // The roots go to a relay, its word comes back, its hour closes.
        for _ in 0..3 {
            home.online(&town, |w| w.round()).unwrap();
            town.blocks(40).unwrap();
        }
        shown = home
            .online(&town, |w| deeds::receipt(w, None, "deed.txt"))
            .ok();
        if shown.is_some() {
            break;
        }
    }
    let shown = shown.expect("the hour of the file is sealed");
    let newest: Hash = town.hours_root().unwrap();
    shown.verify(&newest, Some(words)).unwrap();

    let paper = town.room("receipt.png");
    let scene = shown.scene().unwrap();
    deeds::print_code(&scene, &paper).unwrap();
    assert_eq!(deeds::read_code(&paper).unwrap(), scene);
    let sheet = sheet(&paper);
    // One close and one at arm's length. A photo that is not sharp is taken
    // again, as a person does.
    let still = |c: Channel| Channel {
        halved: false,
        scale: c.scale * 1.6,
        ..c
    };
    for (phone, channel) in [
        ("close", still(Channel::GOOD)),
        ("arm's length", still(Channel::MIDDLE)),
    ] {
        let read = (0..10).find_map(|shot| {
            let photo = town.room("photo.png");
            std::fs::write(&photo, png(&channel.shoot(&sheet, shot))).unwrap();
            deeds::read_code(&photo).ok()
        });
        let read = read.unwrap_or_else(|| panic!("the {phone} phone reads the sheet"));
        assert_eq!(read, scene, "{phone}");
        let receipt = Receipt::decode(&read).unwrap();
        receipt.verify(CHAIN, &newest).unwrap();
    }
}
