#![no_main]

//! The armors of an object: any text is refused or gives an object whose own
//! text gives it back; any bytes come back from their text in each alphabet,
//! and the wallet and the machine agree on B94.

use budlum_core::bud::armor::{read, Armor};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(object) = bud_qrv::text::read(text) {
            assert_eq!(
                bud_qrv::text::read(&bud_qrv::text::write(&object)).as_deref(),
                Ok(&object[..])
            );
        }
    }
    let mut bytes = Vec::new();
    let wallet = read(&mut { data }, &mut bytes);
    if let Ok((armor, len)) = wallet {
        assert_eq!(len, bytes.len() as u64);
        let mut again = Vec::new();
        armor.write(&mut bytes.as_slice(), &mut again).unwrap();
        let mut back = Vec::new();
        read(&mut again.as_slice(), &mut back).unwrap();
        assert_eq!(back, bytes);
    }
    for armor in Armor::ALL {
        let (mut text, mut back) = (Vec::new(), Vec::new());
        armor.write(&mut { data }, &mut text).unwrap();
        read(&mut text.as_slice(), &mut back).unwrap();
        assert_eq!(back, data);
        if armor == Armor::B94 {
            assert_eq!(text, bud_qrv::text::write(data).into_bytes());
        }
    }
    let long = bud_qrv::text::write_long(data);
    assert_eq!(bud_qrv::text::read(&long).as_deref(), Ok(data));
});
