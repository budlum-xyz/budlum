use super::light::{add_residual, residual, Light, CELLS, HEAD, MOST_LIGHT};
use super::*;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn mixer(s: &mut u64) -> u64 {
    *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let z = (*s ^ (*s >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}
/// A picture of numbers any language can make: a mixer from a seed.
fn picture(w: usize, h: usize, seed: u64) -> Picture {
    let mut s = seed;
    let mut plane = |n: usize, smooth: usize| -> Vec<u16> {
        (0..n)
            .map(|i| ((mixer(&mut s) % 200) as usize + (i / smooth * 37) % 700) as u16)
            .collect()
    };
    let c = w.div_ceil(2) * h.div_ceil(2);
    Picture {
        w,
        h,
        p: [plane(w * h, 5), plane(c, 7), plane(c, 3)],
    }
}
fn plain(p: &Picture) -> Frame<'_> {
    Frame {
        picture: p,
        stamp: None,
    }
}
/// Turned by about 11 degrees, 1.3 times larger, off by a fraction.
const TURNED: [i32; 6] = [49_500, 9_600, -1_234_567, -9_600, 49_500, 765_432];

fn cases(w: usize, h: usize) -> Vec<Layer> {
    let base = Layer::whole(w, h, TURNED);
    let warm = [4_700, 0, 0, -21, 120, 4_300, -60, 9, 0, -200, 3_900, -13];
    vec![
        base,
        Layer {
            kernel: LINEAR,
            border: EXTEND,
            ..base
        },
        Layer {
            kernel: CUBIC_THREE_QUARTERS,
            border: CLEAR,
            colour: warm,
            ..base
        },
        Layer {
            taps: 11,
            to: [49_900, 9_100, 1_000_000, -9_100, 49_900, 1_965_432],
            ..base
        },
        Layer {
            alpha: 97,
            rect: [7, 5, 61, 43],
            ..base
        },
        Layer {
            add: true,
            alpha: 180,
            colour: warm,
            border: CLEAR,
            ..base
        },
    ]
}

#[test]
fn a_layer_that_changes_nothing_copies_the_source() {
    let s = picture(96, 64, 1);
    let mut d = Picture::black(96, 64);
    for kernel in [LINEAR, CUBIC_HALF, CUBIC_THREE_QUARTERS] {
        draw(
            plain(&s),
            &Layer {
                kernel,
                ..Layer::whole(96, 64, [65_536, 0, 0, 0, 65_536, 0])
            },
            None,
            &mut d,
        );
        assert_eq!(d, s);
    }
}

#[test]
fn weights_add_up_and_leave_whole_places_alone() {
    for t in weights() {
        assert_eq!(t[0], [0, 4096, 0, 0]);
        for p in 0..64 {
            assert_eq!(t[p].iter().sum::<i32>(), 4096);
            assert!(p == 0 || (0..4).all(|i| (t[p][i] - t[64 - p][3 - i]).abs() <= 2));
        }
    }
}

#[test]
fn two_halves_of_a_wipe_are_one_picture() {
    let (a, w, h) = (picture(80, 60, 2), 70, 50);
    let whole = Layer::whole(w, h, TURNED);
    let (mut one, mut two) = (Picture::black(w, h), Picture::black(w, h));
    draw(plain(&a), &whole, None, &mut one);
    draw(
        plain(&a),
        &Layer {
            rect: [0, 0, 34, h as u16],
            ..whole
        },
        None,
        &mut two,
    );
    draw(
        plain(&a),
        &Layer {
            rect: [34, 0, w as u16, h as u16],
            ..whole
        },
        None,
        &mut two,
    );
    assert_eq!(one, two);
}

#[test]
fn a_stamp_shows_the_source_only_where_it_is_opaque() {
    let (a, b) = (picture(64, 48, 3), picture(64, 48, 4));
    let mut d = a.clone();
    let mut stamp = vec![0u8; 64 * 48];
    (0..64 * 48)
        .filter(|i| i % 64 < 32)
        .for_each(|i| stamp[i] = 255);
    draw(
        Frame {
            picture: &b,
            stamp: Some(&stamp),
        },
        &Layer::whole(64, 48, [65_536, 0, 0, 0, 65_536, 0]),
        None,
        &mut d,
    );
    for y in 0..48 {
        assert_eq!(d.p[0][y * 64..y * 64 + 32], b.p[0][y * 64..y * 64 + 32]);
        assert_eq!(
            d.p[0][y * 64 + 32..y * 64 + 64],
            a.p[0][y * 64 + 32..y * 64 + 64]
        );
    }
}

/// Darker shadows, warmer light: a curve no matrix can draw.
fn warm_look() -> Look {
    let mut k = Look::plain();
    for (i, c) in k.0.iter_mut().enumerate() {
        let y = i as i64 / 81 * 128;
        c[0] = ((y * y * (3 * 1024 - 2 * y)) >> 20) as u16;
        c[1] = (i64::from(c[1]) + (512 - y) / 16).clamp(0, 1024) as u16;
        c[2] = (i64::from(c[2]) + (y - 512) / 12).clamp(0, 1024) as u16;
    }
    k
}

#[test]
fn a_plain_look_changes_nothing_and_a_look_bends_the_light() {
    let (a, w, h) = (picture(80, 60, 2), 70, 50);
    let l = Layer::whole(w, h, TURNED);
    let mut d = [
        Picture::black(w, h),
        Picture::black(w, h),
        Picture::black(w, h),
    ];
    draw(plain(&a), &l, None, &mut d[0]);
    draw(plain(&a), &l, Some(&Look::plain()), &mut d[1]);
    draw(plain(&a), &l, Some(&warm_look()), &mut d[2]);
    assert_eq!(d[0], d[1]);
    let curve = |y: i64| (y * y * (3 * 1024 - 2 * y)) >> 20;
    // on the points of the table the curve is met exactly, between them the
    // straight line is within the sagitta of a 128-step arc
    d[0].p[0]
        .iter()
        .zip(&d[2].p[0])
        .for_each(|(b, c)| assert!((curve(i64::from(*b)) - i64::from(*c)).abs() <= 13));
}

fn timeline() -> Timeline {
    let used = |n: u8, first| Used {
        content_id: [n; 32],
        first,
        count: 40,
    };
    let rows = (0..30u32)
        .flat_map(|t| {
            let mut a = Layer::whole(70, 50, TURNED);
            a.from[2] += t as i32 * 4_321;
            a.to = a.from;
            let b = Layer {
                alpha: (t * 8) as u16,
                taps: 3,
                to: [
                    a.to[0],
                    a.to[1],
                    a.to[2] + 99_999,
                    a.to[3],
                    a.to[4],
                    a.to[5],
                ],
                ..a
            };
            let one = Row {
                frame: t,
                source: 0,
                at: 10 + t,
                look: 0,
                layer: a,
            };
            // frame 7 is left to the difference video; from 20 on two layers
            let two = (t >= 20).then(|| Row {
                frame: t,
                source: 1,
                at: t - 20,
                look: 1,
                layer: b,
            });
            (t != 7).then_some(one).into_iter().chain(two)
        })
        .collect();
    Timeline {
        w: 70,
        h: 50,
        rate: (30, 1),
        frames: 30,
        sources: vec![used(1, 10), used(2, 0)],
        looks: vec![warm_look()],
        rows,
    }
}

#[test]
fn a_timeline_reads_back_and_draws() {
    let t = timeline();
    let b = t.encode();
    assert_eq!(b.len(), 28 + 80 + 4_374 + 136 * t.rows.len());
    assert_eq!(Timeline::decode(&b), Ok(t.clone()));
    let (a, c) = (picture(80, 60, 2), picture(90, 70, 5));
    let fetch = |s: u32, _| Some(plain(if s == 0 { &a } else { &c }));
    assert_eq!(t.render(7, fetch), Ok(None));
    assert!(t.render(25, fetch).unwrap().is_some());
    assert_eq!(t.render(25, |_, _| None), Err(Refusal::Source));
    let short = [255; 9];
    assert_eq!(
        t.render(25, |_, _| Some(Frame {
            picture: &a,
            stamp: Some(&short)
        })),
        Err(Refusal::Source)
    );
}

/// Light that leaks in from a corner and moves on.
fn leak() -> Light {
    let cell = |t: i32, p: i32, c: i32| ((c * 37 + p * 101) % 180 - 90 + t * (c % 7 - 3)) as i16;
    Light {
        first: 3,
        grids: (0..12)
            .map(|t| std::array::from_fn(|p| std::array::from_fn(|c| cell(t, p as i32, c as i32))))
            .collect(),
    }
}

#[test]
fn a_light_lies_only_over_its_own_frames() {
    let (before, l) = (picture(200, 150, 6), leak());
    for (frame, lit) in [(0, false), (2, false), (3, true), (14, true), (15, false)] {
        let mut d = before.clone();
        l.shine(&mut d, frame);
        assert_eq!(d != before, lit, "{frame}");
    }
}

#[test]
fn the_same_record_draws_the_same_picture_twice() {
    let (t, a, c, l) = (timeline(), picture(80, 60, 2), picture(90, 70, 5), leak());
    let once = || {
        let mut d = t
            .render(8, |s, _| Some(plain(if s == 0 { &a } else { &c })))
            .unwrap()
            .unwrap();
        l.shine(&mut d, 8);
        d
    };
    assert_eq!(once(), once());
}

#[test]
fn an_even_light_moves_every_sample_by_the_same_step() {
    for (w, h) in [(90, 160), (161, 91), (50, 50)] {
        let t = Light {
            first: 3,
            grids: vec![[[24; CELLS], [-10; CELLS], [7; CELLS]]; 12],
        };
        let mut d = Picture {
            w,
            h,
            p: Picture::black(w, h).p.map(|p| vec![500; p.len()]),
        };
        t.shine(&mut d, 3);
        assert!(d
            .p
            .iter()
            .zip([512, 495, 504])
            .all(|(p, v)| p.iter().all(|x| *x == v)));
    }
}

#[test]
fn a_residual_gives_back_what_the_drawing_missed() {
    let (goal, drawing) = (picture(70, 50, 2), picture(70, 50, 5));
    let mut d = drawing.clone();
    add_residual(&mut d, &residual(&goal, &drawing).unwrap()).unwrap();
    assert!(d
        .p
        .iter()
        .flatten()
        .zip(goal.p.iter().flatten())
        .all(|(a, b)| a.abs_diff(*b) <= 1));
    assert_eq!(
        add_residual(&mut d, &picture(70, 48, 5)),
        Err(Refusal::Bounds)
    );
    assert_eq!(residual(&goal, &picture(70, 48, 5)), Err(Refusal::Bounds));
}

#[test]
fn a_black_letter_over_a_bright_sky_comes_back_black() {
    let even = |y: u16| Picture {
        w: 32,
        h: 16,
        p: [vec![y; 512], vec![512; 128], vec![512; 128]],
    };
    for (letter, sky) in [(64, 940), (940, 64), (0, 1_023), (1_023, 0)] {
        let mut d = even(sky);
        add_residual(&mut d, &residual(&even(letter), &even(sky)).unwrap()).unwrap();
        assert!(d.p[0].iter().all(|v| v.abs_diff(letter) <= 1));
    }
}

#[test]
fn a_broken_light_is_refused_and_never_panics() {
    let b = leak().encode();
    assert_eq!(b.len(), HEAD + 12 * 864);
    assert_eq!(Light::decode(&b), Ok(leak()));
    (0..b.len()).for_each(|n| assert!(Light::decode(&b[..n]).is_err()));
    assert_eq!(Light::decode(&[&b[..], &[0]].concat()), Err(Refusal::Shape));
    for i in 0..8 * b.len() {
        let mut c = b.clone();
        c[i / 8] ^= 1 << (i % 8);
        if let Ok(t) = Light::decode(&c) {
            assert_eq!(t.encode(), c);
            t.shine(&mut Picture::black(18, 32), t.first);
        }
    }
    let mut t = leak();
    t.grids[4][1][9] = MOST_LIGHT + 1;
    assert_eq!(Light::decode(&t.encode()), Err(Refusal::Bounds));
}

#[test]
fn a_broken_timeline_is_refused_and_never_panics() {
    let t = timeline();
    let b = t.encode();
    (0..b.len())
        .step_by(7)
        .for_each(|n| assert!(Timeline::decode(&b[..n]).is_err()));
    assert_eq!(
        Timeline::decode(&[&b[..], &[0]].concat()),
        Err(Refusal::Shape)
    );
    let mut s = 9;
    for _ in 0..20_000 {
        let mut c = b.clone();
        let r = mixer(&mut s);
        c[(r >> 8) as usize % b.len()] ^= 1 << (r & 7);
        if let Ok(other) = Timeline::decode(&c) {
            assert_eq!(other.encode(), c);
        }
    }
    let bad = |f: fn(&mut Timeline)| {
        let mut t = timeline();
        f(&mut t);
        Timeline::decode(&t.encode())
    };
    assert_eq!(bad(|t| t.rows[3].source = 2), Err(Refusal::Source));
    assert_eq!(bad(|t| t.rows[3].at = 9), Err(Refusal::Source));
    assert_eq!(bad(|t| t.rows[3].layer.taps = 0), Err(Refusal::Bounds));
    assert_eq!(bad(|t| t.rows[3].layer.alpha = 257), Err(Refusal::Bounds));
    assert_eq!(bad(|t| t.rows.swap(3, 9)), Err(Refusal::Bounds));
    assert_eq!(bad(|t| t.w = 0), Err(Refusal::Bounds));
    assert_eq!(bad(|t| t.rows[3].look = 2), Err(Refusal::Source));
    assert_eq!(bad(|t| t.looks[0].0[5][1] = 1_025), Err(Refusal::Bounds));
}

/// K1 to K13 of the directive's appendix F.
const GOLDEN: [&str; 13] = [
    "795da2cc8c47636c3cc63deb94de6f689759448368422d9b242f5e1c6559f654",
    "48243241312fa7cc295d264f3e586d39f849cfb12028fd8a59139e9f2a5a72c6",
    "c3be63a288db380f5598cb9ca6b86ea3ddca5da1df4211472ae43d73f69fd073",
    "0acc7cb9f785dfb1f4d0d8caf23d0102e737e804c59d65fe6fb25d1eecb5cd87",
    "15c5e49acb15b1eb62303eb037927b61e75bc4e5fd3bd2861a9c0e7b65ae2148",
    "895ccbbe38baef84b634df44b26234135a0253ff5fe14e5b2f925b03b9e7b28c",
    "8f84589bfa53e7805bf0270badefec4e8b995fd07fb477fb5ed1923c72754bcd",
    "ad15227c5969fed9f903395a00c080de85cbd9c6e28da7483c91f2ad2be66730",
    "b4b1165a99d99ec589cbe7289231c0a062aab6c2d87b4604683bde1efb44fbf1",
    "708fad7771944ad6ac60960c245bc6226f145a5012a746ae17e9b8ef60e4b352",
    "18916876648874d3ac32f90811869617b985ba65ba4dec26c26f32a986e749f3",
    "435a55246311c47d17061b60e6022fa719ba68ec76c1687327ed3afdb67c621f",
    "d3ab0dee6751df6552ad617fc279804dca8ec3e164e74c9e6f9578f1f8e642c2",
];

#[test]
fn golden() {
    let (a, w, h) = (picture(80, 60, 2), 70, 50);
    let mut found = Vec::new();
    found.push(hex(&picture_hash(&a)));
    for l in &cases(w, h) {
        let mut d = picture(w, h, 6);
        draw(plain(&a), l, None, &mut d);
        found.push(hex(&picture_hash(&d)));
    }
    let stamp: Vec<u8> = (0..80 * 60).map(|i| (i * 7 % 256) as u8).collect();
    let mut d = picture(w, h, 6);
    draw(
        Frame {
            picture: &a,
            stamp: Some(&stamp),
        },
        &cases(w, h)[0],
        None,
        &mut d,
    );
    found.push(hex(&picture_hash(&d)));
    let t = timeline();
    let c = picture(90, 70, 5);
    let f = t
        .render(25, |s, _| Some(plain(if s == 0 { &a } else { &c })))
        .unwrap()
        .unwrap();
    found.push(hex(&picture_hash(&f)));
    found.push(hex(&Sha256::digest(t.encode())));
    // the three steps of a frame, upright and lying
    let t = leak();
    for (w, h) in [(90, 160), (161, 91)] {
        let mut d = picture(w, h, 6);
        t.shine(&mut d, 8);
        add_residual(&mut d, &picture(w, h, 7)).unwrap();
        found.push(hex(&picture_hash(&d)));
    }
    found.push(hex(&Sha256::digest(t.encode())));
    assert_eq!(found, GOLDEN);
}

#[test]
#[ignore = "timing"]
fn timing() {
    let s = picture(1_920, 1_080, 1);
    let mut d = Picture::black(1_080, 1_920);
    let map = [36_864, 0, 20_000_000, 0, 36_864, 0];
    for (n, l) in [
        (
            "çift doğrusal",
            Layer {
                kernel: LINEAR,
                ..Layer::whole(1_080, 1_920, map)
            },
        ),
        ("kübik", Layer::whole(1_080, 1_920, map)),
    ] {
        let t = std::time::Instant::now();
        (0..5).for_each(|_| draw(plain(&s), &l, None, &mut d));
        println!(
            "{n}: {:.0} ms kare (tek çekirdek)",
            t.elapsed().as_secs_f64() * 200.0
        );
    }
}
