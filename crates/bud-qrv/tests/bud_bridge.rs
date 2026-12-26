//! One content on every road: as an object, as a film on a screen, as text,
//! as an object again.

use bud_qrv::video::{draw, Object};
use bud_qrv::{gif, qr::Layouts, text};

#[test]
fn content_survives_object_film_and_text() {
    let contents: [(&str, &[u8]); 7] = [
        ("package", include_bytes!("data/archive.zip")),
        ("document", include_bytes!("data/document.pdf")),
        ("picture", include_bytes!("data/colour.png")),
        ("photograph", include_bytes!("data/photo.jpg")),
        ("film", include_bytes!("../../bud-mix/tests/data/cavlc.mp4")),
        ("text", include_bytes!("corpus.rs")),
        ("one byte", b"x"),
    ];
    for (name, content) in contents {
        let made = Object::make_wide(content, &[], Default::default()).unwrap();
        let object = made.to_bytes();
        // Drawn as QR codes and read from the pixels.
        let symbols = draw(&made.frames(), &mut Layouts::default()).unwrap();
        let film = gif::write(&symbols, 2, 12);
        let mut layouts = Layouts::default();
        let seen: Vec<Vec<u8>> = gif::read(&film)
            .unwrap()
            .iter()
            .map(|p| layouts.read(&gif::sample(p).unwrap()).unwrap().0)
            .collect();
        let off_screen = Object::from_frames(seen.iter().map(Vec::as_slice))
            .unwrap()
            .to_bytes();
        assert!(off_screen == object, "{name}: the film");
        // Written as letters and read from them.
        let written = text::write(&off_screen);
        assert!(written.is_ascii());
        let again = text::read(&written).unwrap();
        assert!(again == object, "{name}: the text");
        let back = Object::from_bytes(&again)
            .and_then(|mut o| o.open_wide(&[], 1))
            .unwrap();
        assert!(back == content, "{name}");
    }
}
