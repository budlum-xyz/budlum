use super::*;

const SCAN: &[u8] = include_bytes!("../tests/data/scan.tif");

/// Words of nothing: blobs of ink on `w` by `h` pixels.
fn blots(w: u32, h: u32, seed: u32) -> Page {
    let row = w.div_ceil(8) as usize;
    let mut bits = vec![0u8; row * h as usize];
    let mut x = seed | 1;
    for _ in 0..w * h / 300 {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        let (left, top) = (x % w, (x >> 12) % h);
        for (dx, dy) in (0..x >> 28).flat_map(|dx| (0..1 + (x >> 25) % 7).map(move |dy| (dx, dy))) {
            let (at, y) = (left + dx * (dy % 2), top + dy);
            if at < w && y < h {
                bits[y as usize * row + at as usize / 8] |= 128 >> (at % 8);
            }
        }
    }
    Page {
        width: w,
        height: h,
        bits,
    }
}

#[test]
fn both_rules_read_back_to_the_page() {
    for (n, w) in [1, 7, 8, 9, 64, 65, 1_728, 2_561, 5_200]
        .into_iter()
        .enumerate()
    {
        for rule in [Rule::Plain, Rule::LookAhead] {
            let page = blots(w, 40, n as u32 * 77 + 5);
            let (mut stream, bits) = group4(&page, rule);
            // An end mark.
            stream.extend([0, 0x10, 0x01]);
            let (seen, end) = read(&stream, w).unwrap();
            assert!(
                end >= bits && seen.bits.starts_with(&page.bits),
                "{w} {rule:?}"
            );
        }
    }
}

#[test]
fn every_ink_component_survives_unchanged() {
    // Ink that hangs together is a letter or a speck; not one is joined, cut
    // or moved, whatever the machine makes of the page.
    let islands = |p: &Page| {
        let (w, h) = (p.width as usize, p.height as usize);
        let row = w.div_ceil(8);
        let mut ink: Vec<bool> = (0..w * h)
            .map(|i| p.bits[i / w * row + i % w / 8] >> (7 - i % w % 8) & 1 == 1)
            .collect();
        let mut all = Vec::new();
        for i in 0..w * h {
            if !std::mem::take(&mut ink[i]) {
                continue;
            }
            let (mut open, mut own) = (vec![i], Vec::new());
            while let Some(i) = open.pop() {
                own.push(i);
                let (x, y) = (i % w, i / w);
                for y in y.saturating_sub(1)..(y + 2).min(h) {
                    for x in x.saturating_sub(1)..(x + 2).min(w) {
                        if std::mem::take(&mut ink[y * w + x]) {
                            open.push(y * w + x);
                        }
                    }
                }
            }
            own.sort_unstable();
            all.push(own);
        }
        all
    };
    for (from, used, width) in places(SCAN) {
        let held = &SCAN[from..from + used];
        let before = read(held, width).unwrap().0;
        let shown = open(held, width).unwrap();
        let after = read(&close(&shown, used as u64).unwrap(), width).unwrap().0;
        let islands = [islands(&before), islands(&after)];
        assert!(islands[0].len() > 100);
        assert!(islands[0] == islands[1]);
    }
}

#[test]
fn a_broken_fax_stream_stays_closed() {
    let all = places(SCAN);
    assert!(!all.is_empty());
    for &(from, used, width) in &all {
        let held = &SCAN[from..from + used];
        assert_eq!(
            close(&open(held, width).unwrap(), used as u64).unwrap(),
            held
        );
        for at in (0..used - 8).step_by(used / 40 + 1) {
            let mut bad = held.to_vec();
            bad[at] ^= 0x55;
            // Opened or not, it is never taken for something else.
            if let Some(shown) = open(&bad, width) {
                assert_eq!(close(&shown, used as u64).unwrap(), bad);
            }
        }
        // Another width reads as something, and gives the bytes back or none.
        for width in [0, 1, width - 1, width + 1, 70_000] {
            if let Some(shown) = open(held, width) {
                assert_eq!(close(&shown, used as u64).unwrap(), held);
            }
        }
        let shown = open(held, width).unwrap();
        assert!(close(&shown[..shown.len() - 1], used as u64).is_none());
        assert!(close(&shown, used as u64 + 1).is_none());
    }
    assert!(open(&[0xFF; 600], 65_535).is_none_or(|s| close(&s, 600).is_some()));
    assert!(
        read(&vec![0xFF; 1 << 20], 65_535).is_none(),
        "too much white"
    );
}
