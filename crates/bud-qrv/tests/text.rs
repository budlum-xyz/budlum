//! The object as the text under an NFT.

use bud_qrv::machine::{Blind, SCENE_BYTES};
use bud_qrv::text;
use bud_qrv::video::Object;

struct Random(u32);

impl Random {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 11) as u8).collect()
    }
}

#[test]
fn an_object_reads_back_from_its_text() {
    let mut r = Random(3);
    for n in [
        0,
        1,
        8,
        9,
        10,
        SCENE_BYTES - 1,
        SCENE_BYTES,
        SCENE_BYTES + 1,
        30_000,
    ] {
        let object = r.bytes(n);
        let text = text::write_long(&object);
        assert_eq!(text::read(&text).unwrap(), object);
        let body: usize = text.lines().skip(1).map(str::len).sum();
        let foot = text.lines().last().unwrap().len();
        assert_eq!(body - foot, text::characters(n));
        assert!(text.is_ascii());
    }
    assert_eq!(text::characters(SCENE_BYTES), 3_558);
}

#[test]
fn the_wallet_and_the_machine_write_the_same_text() {
    use bud_core::armor::{read, Armor};
    let mut r = Random(9);
    let content = b"one line under an NFT, and the same in both".repeat(3);
    let film = Object::make(&content, &[], &mut Blind).unwrap().to_bytes();
    for object in [film, r.bytes(0), r.bytes(700), r.bytes(3 * SCENE_BYTES + 5)] {
        let mut wallet = Vec::new();
        Armor::B94
            .write(&mut object.as_slice(), &mut wallet)
            .unwrap();
        assert_eq!(wallet, text::write(&object).into_bytes());
        let mut back = Vec::new();
        read(&mut wallet.as_slice(), &mut back).unwrap();
        assert_eq!(back, object);
    }
}

#[test]
fn the_text_of_a_short_content_is_one_line_and_nothing_more() {
    let content =
        "{\"name\":\"K\u{131}z Kulesi #12\",\"image\":\"ipfs://QmZbWN/12.jpg\"}".as_bytes();
    let object = Object::make(content, &[], &mut Blind).unwrap().to_bytes();
    let text = text::write(&object);
    assert_eq!(text.len(), text::length(object.len()));
    assert!(
        text.starts_with("BQV3:") && text.len() < content.len(),
        "{text}"
    );
    let opens = |text: &str| {
        let object = text::read(text).ok()?;
        Object::from_bytes(&object).ok()?.open(&[], &mut Blind).ok()
    };
    assert_eq!(opens(&text).as_deref(), Some(content));
    // One changed character, wherever it stands: nothing opens, or what was
    // written does, for the last byte of a code has room to spare.
    let mut opened = 0;
    for at in 0..text.len() {
        let every = if at + 2 < text.len() { 31 } else { 1 };
        for to in (0x21..=0x7eu8).skip(at % every).step_by(every) {
            let mut hurt = text.clone().into_bytes();
            hurt[at] = to;
            let back = opens(std::str::from_utf8(&hurt).unwrap());
            assert!(back.is_none() || back.as_deref() == Some(content), "{at}");
            opened += usize::from(back.is_some() && hurt != text.as_bytes());
        }
    }
    assert!(opened < 94, "{opened}");
}

#[test]
fn one_changed_character_refuses_the_text() {
    let object = Random(11).bytes(7_000);
    let text = text::write(&object);
    let mut r = Random(12);
    for _ in 0..400 {
        let mut hurt = text.clone().into_bytes();
        let at = r.next() as usize % hurt.len();
        let old = hurt[at];
        hurt[at] = 0x21 + (r.next() % 94) as u8;
        if hurt[at] != old && at + 1 < hurt.len() {
            assert!(text::read(std::str::from_utf8(&hurt).unwrap()).is_err());
        }
    }
    // A six-character tail is what no last block writes.
    let short = format!("{}\n!!!!!!\nend commitment=00\n", text::HEAD);
    assert_eq!(text::read(&short), Err(text::TextError::Line(2)));
}
