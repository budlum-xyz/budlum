//! What the machine expects of a macroblock.
//!
//! The syntax elements are not coded as the film coded them. Each is asked
//! for in small questions, and every question looks at once to the left,
//! above, back to the picture before and at what this macroblock said so far.

use crate::bits::{Bad, Res};
use crate::mix::{spread, Coder, Curves, Set};
use crate::syntax::{
    chroma_blocks, parts, quarter, ref_places, Kind, Mb, Part, COL, DIRECT, EIGHT, I16, I4, I8,
    INTER, PCM, ROW, SKIP,
};
use crate::tables::ZIGZAG8;

/// What the model keeps of a macroblock.
///
/// Convenience: the type of a public field of the mixer, inside the crate.
#[derive(Clone)]
pub struct Trace {
    /// 0: not there.
    pub number: u32,
    pub kind: u8,
    pub ty: u8,
    pub cbp: u8,
    pub t8: bool,
    pub cmode: u8,
    pub qp: i8,
    pub dqp: i8,
    /// Coefficients that are not zero, for a four by four block, by place:
    /// luma 0 to 15, chroma 16 to 23 and 24 to 31.
    pub count: [u8; 32],
    /// Of a whole quarter of the luma.
    pub full: [u8; 4],
    /// Of the DC blocks: luma, first and second chroma.
    pub dcs: [u8; 3],
    pub luma: [i8; 256],
    pub dc: [i8; 16],
    pub cdc: [[i8; 8]; 2],
    pub cac: [[[i8; 16]; 8]; 2],
    pub mvd: [[[i16; 2]; 16]; 2],
    pub refs: [[u8; 4]; 2],
    pub mode: [u8; 16],
    /// The direction itself, by place; 2 where there is none.
    pub way: [u8; 16],
    /// Motion by place, and the reference of every quarter plus one.
    pub mv: [[[i16; 2]; 16]; 2],
    pub to: [[u8; 4]; 2],
}

impl Trace {
    pub const NONE: Self = Self {
        number: 0,
        kind: SKIP,
        ty: 0,
        cbp: 0,
        t8: false,
        cmode: 0,
        qp: 0,
        dqp: 0,
        count: [0; 32],
        full: [0; 4],
        dcs: [0; 3],
        luma: [0; 256],
        dc: [0; 16],
        cdc: [[0; 8]; 2],
        cac: [[[0; 16]; 8]; 2],
        mvd: [[[0; 2]; 16]; 2],
        refs: [[0; 4]; 2],
        mode: [9; 16],
        way: [2; 16],
        mv: [[[0; 2]; 16]; 2],
        to: [[0; 4]; 2],
    };
}

const fn steps() -> [u8; 256] {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = match i {
            0..=3 => i as u8,
            4..=5 => 4,
            6..=7 => 5,
            8..=10 => 6,
            11..=14 => 7,
            15..=20 => 8,
            21..=29 => 9,
            30..=42 => 10,
            43..=60 => 11,
            61..=90 => 12,
            91..=130 => 13,
            131..=190 => 14,
            _ => 15,
        };
        i += 1;
    }
    t
}
/// Places of a scan in a square of twelve, two free on every side.
const fn places<const N: usize>(scan: [u8; N], side: usize) -> [u8; N] {
    let mut t = [0u8; N];
    let mut i = 0;
    while i < N {
        let p = scan[i] as usize;
        t[i] = ((p / side + 2) * 12 + p % side + 2) as u8;
        i += 1;
    }
    t
}
const AT4: [u8; 16] = places([0, 1, 4, 8, 5, 2, 3, 6, 9, 12, 13, 10, 7, 11, 14, 15], 4);
const AT8: [u8; 64] = places(ZIGZAG8, 8);
/// A size in sixteen steps.
const STEP: [u8; 256] = steps();
#[inline(always)]
fn step(v: u32) -> u32 {
    u32::from(STEP[v.min(255) as usize])
}

/// Kinds of block: luma DC, luma AC of sixteen by sixteen, luma four by four,
/// chroma DC, chroma AC, luma eight by eight.
pub struct Model {
    t: Curves,
    skip: Set<6, 16, { 1 << 10 }>,
    kind: Set<6, 16, { 1 << 12 }>,
    small: Set<5, 16, { 1 << 12 }>,
    pattern: Set<6, 16, { 1 << 12 }>,
    motion: Set<7, 16, { 1 << 13 }>,
    count: Set<11, 24, { 1 << 15 }>,
    place: Set<10, 24, { 1 << 16 }>,
    level: Set<9, 24, { 1 << 15 }>,
    sign: Set<3, 8, { 1 << 11 }>,
    pub width: usize,
    pub now: Vec<Trace>,
    /// The pictures read last and when they are shown.
    held: [Vec<Trace>; 3],
    shown: [i64; 3],
    time: i64,
    /// Which of them stands nearest, and which next.
    first: usize,
    second: usize,
    pub chroma: u32,
    last_kinds: u32,
    recent: [u8; 6],
}

/// What stands around a block.
struct Around {
    left: [i8; 64],
    up: [i8; 64],
    past: [i8; 64],
    n_left: u32,
    n_up: u32,
    n_past: u32,
    n_ahead: u32,
    qp: u32,
    intra: u32,
    order: u32,
    /// How the block was predicted: the direction, or the shape of the part.
    way: u32,
    /// How far the motion went off, in steps.
    off: u32,
    n_far: u32,
}

impl Model {
    pub fn new(width: usize, height: usize, chroma: u32) -> Self {
        let n = width * height;
        Self {
            t: Curves::new(),
            skip: Set::new([4, 64, 16], 64, 255, 192),
            kind: Set::new([64, 512, 1], 512, 255, 192),
            small: Set::new([64, 64, 1], 64, 255, 192),
            pattern: Set::new([16, 64, 64], 64, 255, 192),
            motion: Set::new([128, 256, 128], 256, 255, 128),
            count: Set::new([64, 512, 1024], 512, 255, 128),
            place: Set::new([256, 2048, 1024], 2048, 400, 96),
            level: Set::new([256, 2048, 1024], 2048, 400, 96),
            sign: Set::new([64, 64, 64], 64, 1000, 64),
            width,
            now: vec![Trace::NONE; n],
            held: std::array::from_fn(|_| vec![Trace::NONE; n]),
            shown: [-(1i64 << 40); 3],
            time: -(1i64 << 40),
            first: 0,
            second: 1,
            chroma,
            last_kinds: 0,
            recent: [0; 6],
        }
    }

    /// Forget every picture and make room for others; what was learned stays.
    pub fn resize(&mut self, width: usize, height: usize, chroma: u32) {
        let n = width * height;
        self.width = width;
        self.chroma = chroma;
        self.now = vec![Trace::NONE; n];
        self.held = std::array::from_fn(|_| vec![Trace::NONE; n]);
        self.shown = [-(1i64 << 40); 3];
        self.time = -(1i64 << 40);
        (self.first, self.second) = (0, 1);
    }

    /// A new picture begins, shown at `time`. Of the pictures read before,
    /// the two shown nearest to it stand by: one may be earlier, one later.
    pub fn turn(&mut self, time: i64) {
        self.held.rotate_right(1);
        self.shown.rotate_right(1);
        std::mem::swap(&mut self.held[0], &mut self.now);
        self.shown[0] = self.time;
        self.time = time;
        for t in &mut self.now {
            t.number = 0;
        }
        let away = |k: usize| (time - self.shown[k]).abs() * 4 + k as i64;
        let mut order = [0usize, 1, 2];
        order.sort_by_key(|&k| away(k));
        (self.first, self.second) = (order[0], order[1]);
    }

    /// Code one macroblock at `at`, whose slice is `number`.
    pub fn mb<C: Coder>(
        &mut self,
        c: &mut C,
        mb: &mut Mb,
        at: usize,
        number: u32,
        kind: Kind,
        refs: [u32; 2],
        t8: bool,
        direct8: bool,
        qp: &mut i32,
    ) -> Res<()> {
        let w = self.width;
        let mut now = std::mem::replace(&mut self.now[at], Trace::NONE);
        let col = at % w;
        let nothing = Trace::NONE;
        let pic = std::mem::take(&mut self.now);
        let before = std::mem::take(&mut self.held[self.first]);
        let other = std::mem::take(&mut self.held[self.second]);
        let left = if col > 0 && pic[at - 1].number == number {
            &pic[at - 1]
        } else {
            &nothing
        };
        let up = if at >= w && pic[at - w].number == number {
            &pic[at - w]
        } else {
            &nothing
        };
        let right_up = if at >= w && col + 1 < w && pic[at - w + 1].number == number {
            &pic[at - w + 1]
        } else {
            &nothing
        };
        let left_up = if at >= w && col > 0 && pic[at - w - 1].number == number {
            &pic[at - w - 1]
        } else {
            &nothing
        };
        let past = &before[at];
        let far = &other[at];
        let ahead_right = if col + 1 < w {
            &before[at + 1]
        } else {
            &nothing
        };
        let ahead_down = if at + w < before.len() {
            &before[at + w]
        } else {
            &nothing
        };
        let r = self.mb_inner(
            c,
            mb,
            &mut now,
            Neighbours {
                left,
                up,
                left_up,
                right_up,
                past,
                far,
                ahead_right,
                ahead_down,
            },
            kind,
            refs,
            t8,
            direct8,
            qp,
        );
        now.number = number;
        self.now = pic;
        self.held[self.first] = before;
        self.held[self.second] = other;
        self.now[at] = now;
        r
    }

    fn mb_inner<C: Coder>(
        &mut self,
        c: &mut C,
        mb: &mut Mb,
        now: &mut Trace,
        n: Neighbours<'_>,
        kind: Kind,
        refs: [u32; 2],
        t8: bool,
        direct8: bool,
        qp: &mut i32,
    ) -> Res<()> {
        let b = kind == Kind::B;
        let ks = kind as u32;
        let k = |t: &Trace| if t.number == 0 { 8 } else { u32::from(t.kind) };
        let (kl, ku, kr, kp) = (k(n.left), k(n.up), k(n.right_up), k(n.past));
        let (kd, ka) = (k(n.ahead_down), k(n.ahead_right));
        now.kind = SKIP;
        now.ty = 0;
        now.cbp = 0;
        now.t8 = false;
        now.cmode = 0;
        now.dqp = 0;
        now.count = [0; 32];
        now.full = [0; 4];
        now.dcs = [0; 3];
        now.mvd = [[[0; 2]; 16]; 2];
        now.refs = [[0; 4]; 2];
        now.mode = [9; 16];
        now.way = [2; 16];
        now.to = [[0; 4]; 2];
        now.mv = [[[0; 2]; 16]; 2];
        now.qp = *qp as i8;
        if kind != Kind::I {
            let lk = self.last_kinds;
            let x = [
                spread(0, kl | ku << 4 | ks << 8),
                spread(1, kl | ku << 4 | kr << 8 | kp << 12 | ks << 16),
                spread(2, kp | kd << 4 | ka << 8 | ks << 12),
                spread(3, lk & 0xFFFF | ks << 16),
                spread(
                    4,
                    kl | ku << 4
                        | u32::from(n.left.cbp) << 8
                        | u32::from(n.up.cbp) << 14
                        | ks << 20,
                ),
                spread(
                    5,
                    kp | u32::from(n.past.cbp) << 4 | kl << 10 | ku << 14 | ks << 18,
                ),
            ];
            let skip = self.skip.bin(
                &self.t,
                c,
                &x,
                0,
                [ks as usize, (kl | ku << 4) as usize & 63, kp as usize],
                (kl | ku << 4) as usize & 63,
                mb.kind == SKIP,
            );
            if skip {
                Self::still(now, &n, b, 15);
                mb.kind = SKIP;
                self.last_kinds <<= 4;
                return Ok(());
            }
        }
        self.types(c, mb, &n, kind, [kl, ku, kr, kp], t8)?;
        self.last_kinds = self.last_kinds << 4 | u32::from(mb.kind);
        now.kind = mb.kind;
        now.ty = mb.ty;
        if mb.kind == PCM {
            mb.pcm.resize(256 + 32 * chroma_blocks(self.chroma), 0);
            for v in &mut mb.pcm {
                let mut x = 1u32;
                for i in (0..8).rev() {
                    x = x << 1 | u32::from(c.code(32_768, *v >> i & 1 == 1));
                }
                *v = x as u8;
            }
            now.cbp = 47;
            now.count = [16; 32];
            now.full = [64; 4];
            now.coef_clear();
            return Ok(());
        }
        if mb.intra() {
            self.modes(c, mb, now, &n);
        } else {
            self.references(c, mb, now, &n, b, refs)?;
            if mb.kind == DIRECT {
                Self::still(now, &n, b, 15);
            }
            self.motions(c, mb, now, &n, b)?;
        }
        if mb.kind != I16 {
            self.cbp(c, mb, &n, ks);
            let may = t8
                && mb.cbp & 15 != 0
                && match mb.kind {
                    INTER => true,
                    DIRECT => direct8,
                    EIGHT => mb.sub.iter().all(|&s| {
                        if b {
                            if s == 0 {
                                direct8
                            } else {
                                s < 4
                            }
                        } else {
                            s == 0
                        }
                    }),
                    _ => false,
                };
            if may {
                mb.t8 = self.eight(c, mb, &n, ks, mb.t8);
            } else {
                mb.t8 = mb.kind == I8;
            }
        }
        now.cbp = mb.cbp;
        now.t8 = mb.t8;
        now.cmode = mb.cmode;
        if mb.cbp == 0 && mb.kind != I16 {
            mb.dqp = 0;
            return Ok(());
        }
        mb.dqp = self.step_qp(c, mb, &n, ks, mb.dqp)?;
        *qp = (*qp + i32::from(mb.dqp) + 52) % 52;
        now.qp = *qp as i8;
        now.dqp = mb.dqp;
        self.residual(c, mb, now, &n, *qp as u32)
    }
}

struct Neighbours<'a> {
    left: &'a Trace,
    up: &'a Trace,
    left_up: &'a Trace,
    right_up: &'a Trace,
    past: &'a Trace,
    far: &'a Trace,
    ahead_right: &'a Trace,
    ahead_down: &'a Trace,
}

impl Trace {
    fn coef_clear(&mut self) {
        self.luma = [0; 256];
        self.dc = [0; 16];
        self.cdc = [[0; 8]; 2];
        self.cac = [[[0; 16]; 8]; 2];
    }
}

impl Model {
    /// A number below `1 << bits`, from its top bit, each bit under `x` and
    /// the bits before it.
    fn tree<C: Coder, const N: usize, const W: usize, const L: usize>(
        bank: &mut Set<N, W, L>,
        t: &Curves,
        c: &mut C,
        x: &[u32; N],
        set: usize,
        bits: u32,
        v: u32,
    ) -> u32 {
        let mut at = *x;
        let mut all = 1u32;
        let mut node = 1usize;
        for i in (0..bits).rev() {
            let row = set << bits | all as usize;
            let one = bank.bin(t, c, &at, node, [set, row, 0], row, v >> i & 1 == 1);
            all = all << 1 | u32::from(one);
            node = node << 1 | usize::from(one);
            if node > 15 {
                for a in &mut at {
                    *a = a.wrapping_add(all.wrapping_mul(0x9E3D_79B1));
                }
                node = 1;
            }
        }
        all - (1 << bits)
    }

    fn types<C: Coder>(
        &mut self,
        c: &mut C,
        mb: &mut Mb,
        n: &Neighbours<'_>,
        kind: Kind,
        k: [u32; 4],
        t8: bool,
    ) -> Res<()> {
        let [kl, ku, kr, kp] = k;
        let ks = kind as u32;
        let (tl, tu, tp) = (
            u32::from(n.left.ty),
            u32::from(n.up.ty),
            u32::from(n.past.ty),
        );
        let lk = self.last_kinds;
        // First what kind: 0 to 6 (I4, I8, I16, PCM, inter, quarters, direct).
        let x = [
            spread(16, kl | ku << 4 | ks << 8),
            spread(17, kp | ks << 8 | kl << 12),
            spread(18, kl | ku << 4 | kr << 8 | kp << 12 | ks << 16),
            spread(19, lk & 0xFFF | ks << 16),
            spread(
                20,
                u32::from(n.left.cbp) | u32::from(n.up.cbp) << 6 | ks << 16,
            ),
            spread(
                21,
                u32::from(n.left.t8)
                    | u32::from(n.up.t8) << 1
                    | kl << 4
                    | ku << 8
                    | ks << 12
                    | step(u32::from(n.left.full[1]) + u32::from(n.up.full[2])) << 16,
            ),
        ];
        let v = Self::tree(
            &mut self.kind,
            &self.t,
            c,
            &x,
            ks as usize,
            3,
            u32::from(mb.kind).wrapping_sub(1) & 7,
        ) as u8
            + 1;
        let ok = match kind {
            Kind::I => v <= PCM,
            Kind::P => v <= EIGHT,
            Kind::B => v <= DIRECT,
        };
        if !ok || (v == I8 && !t8) {
            return Err(Bad("macroblock type"));
        }
        mb.kind = v;
        match v {
            I4 | I8 | DIRECT => mb.ty = 0,
            PCM => mb.ty = 25,
            I16 => {
                let x = [
                    spread(24, 0),
                    spread(25, tl | kl << 8),
                    spread(26, tu | ku << 8),
                    spread(27, tl | tu << 8 | kl << 16 | ku << 20),
                    spread(28, tp | kp << 8),
                    spread(
                        29,
                        u32::from(n.left.cbp) | u32::from(n.up.cbp) << 6 | ks << 16,
                    ),
                ];
                let t = Self::tree(
                    &mut self.kind,
                    &self.t,
                    c,
                    &x,
                    4,
                    5,
                    u32::from(mb.ty).wrapping_sub(1) & 31,
                );
                if t > 23 {
                    return Err(Bad("macroblock type"));
                }
                mb.ty = t as u8 + 1;
                let k = (mb.ty - 1) / 4;
                mb.cbp = (k % 3) << 4 | if k >= 3 { 15 } else { 0 };
            }
            INTER | EIGHT => {
                let p = kind == Kind::P;
                if v == EIGHT {
                    if p {
                        // All references the first, said by the type.
                        let x = [
                            spread(30, 0),
                            spread(31, tl | tu << 4),
                            spread(32, kl | ku << 4),
                            spread(33, tp),
                            spread(34, self.last_kinds & 255),
                            spread(35, kp),
                        ];
                        mb.ty = 3 + u8::from(self.kind.bin(
                            &self.t,
                            c,
                            &x,
                            0,
                            [5, 0, 0],
                            0,
                            mb.ty == 4,
                        ));
                    } else {
                        mb.ty = 22;
                    }
                    let mut so_far = 0u32;
                    for q in 0..4 {
                        let x = [
                            spread(36, ks),
                            spread(37, so_far & 15 | (q as u32) << 8 | ks << 12),
                            spread(38, so_far & 0xFF | (q as u32) << 8 | ks << 12),
                            spread(39, so_far & 0xFFF | (q as u32) << 16 | ks << 20),
                            spread(40, kl | ku << 4 | (q as u32) << 8 | ks << 12),
                            spread(41, kp | tp << 4 | (q as u32) << 12 | ks << 16),
                        ];
                        let s = Self::tree(
                            &mut self.kind,
                            &self.t,
                            c,
                            &x,
                            6 + usize::from(p),
                            if p { 2 } else { 4 },
                            u32::from(mb.sub[q]),
                        );
                        if s > 12 {
                            return Err(Bad("quarter type"));
                        }
                        mb.sub[q] = s as u8;
                        so_far = so_far << 4 | s;
                    }
                } else {
                    let base = u32::from(!p);
                    let x = [
                        spread(42, ks),
                        spread(43, tl | kl << 8 | ks << 12),
                        spread(44, tu | ku << 8 | ks << 12),
                        spread(45, tl | tu << 8 | kl << 16 | ku << 20 | ks << 24),
                        spread(46, tp | kp << 8 | ks << 12),
                        spread(47, u32::from(n.right_up.ty) | kr << 8 | tu << 12 | ks << 20),
                    ];
                    let t = Self::tree(
                        &mut self.kind,
                        &self.t,
                        c,
                        &x,
                        8 + usize::from(p),
                        if p { 2 } else { 5 },
                        u32::from(mb.ty).wrapping_sub(base) & 31,
                    );
                    if t > if p { 2 } else { 20 } {
                        return Err(Bad("macroblock type"));
                    }
                    mb.ty = (t + base) as u8;
                }
            }
            _ => return Err(Bad("macroblock type")),
        }
        Ok(())
    }

    fn modes<C: Coder>(&mut self, c: &mut C, mb: &mut Mb, now: &mut Trace, n: &Neighbours<'_>) {
        let count = match mb.kind {
            I4 => 16,
            I8 => 4,
            _ => 0,
        };
        let ks = u32::from(mb.kind);
        let mut h = 0u32;
        for i in 0..count {
            let places: &[usize] = if count == 16 { &[0] } else { &[0, 1, 2, 3] };
            let first = if count == 16 { i } else { 4 * i };
            let at = ROW[first] * 4 + COL[first];
            let l = u32::from(if COL[first] > 0 {
                now.mode[at - 1]
            } else {
                n.left.mode[at + 3]
            });
            let u = u32::from(if ROW[first] > 0 {
                now.mode[at - 4]
            } else {
                n.up.mode[at + 12]
            });
            let p = u32::from(n.past.mode[at]);
            let x = [
                spread(0, ks | l << 4 | u << 8),
                spread(1, ks | (h & 0xF) << 4 | (i as u32) << 12),
                spread(2, ks | (h & 0xFF) << 4 | l << 12),
                spread(3, ks | p << 4 | l << 8),
                spread(4, ks | (h & 0xFFF) << 4),
            ];
            let near = (l * 10 + u) as usize % 64;
            let predicted = self.small.bin(
                &self.t,
                c,
                &x,
                0,
                [ks as usize, near, 0],
                near,
                mb.mode[i] == 8,
            );
            let v = if predicted {
                8
            } else {
                let y = [
                    spread(8, l << 4 | u),
                    spread(9, h & 0xFF),
                    spread(10, l),
                    spread(11, u),
                    spread(12, p << 4 | ks),
                ];
                Self::tree(
                    &mut self.small,
                    &self.t,
                    c,
                    &y,
                    4,
                    3,
                    u32::from(mb.mode[i] & 7),
                ) as u8
            };
            mb.mode[i] = v;
            h = h << 4 | u32::from(v);
            let of = |t: &Trace, at: usize| {
                (t.number > 0).then(|| {
                    if matches!(t.kind, I4 | I8) {
                        t.way[at]
                    } else {
                        2
                    }
                })
            };
            let (wl, wu) = (
                if COL[first] > 0 {
                    Some(now.way[at - 1])
                } else {
                    of(n.left, at + 3)
                },
                if ROW[first] > 0 {
                    Some(now.way[at - 4])
                } else {
                    of(n.up, at + 12)
                },
            );
            let expected = match (wl, wu) {
                (Some(l), Some(u)) => l.min(u),
                _ => 2,
            };
            let way = if v == 8 {
                expected
            } else {
                v + u8::from(v >= expected)
            };
            for k in places {
                now.mode[ROW[first + k] * 4 + COL[first + k]] = v;
                now.way[ROW[first + k] * 4 + COL[first + k]] = way;
            }
        }
        let (l, u, p) = (
            u32::from(n.left.cmode),
            u32::from(n.up.cmode),
            u32::from(n.past.cmode),
        );
        let y = [
            spread(16, ks),
            spread(17, l | u << 2 | ks << 4),
            spread(18, h & 0xFF | ks << 8),
            spread(19, p | l << 2 | ks << 4),
            spread(20, u32::from(mb.ty) | l << 5 | u << 7),
        ];
        mb.cmode = Self::tree(&mut self.small, &self.t, c, &y, 5, 2, u32::from(mb.cmode)) as u8;
    }

    fn references<C: Coder>(
        &mut self,
        c: &mut C,
        mb: &mut Mb,
        now: &mut Trace,
        n: &Neighbours<'_>,
        b: bool,
        refs: [u32; 2],
    ) -> Res<()> {
        let named = ref_places(mb, b);
        for l in 0..if b { 2 } else { 1 } {
            for q in 0..4 {
                let (lists, _) = quarter(mb, b, q);
                if lists >> l & 1 == 0 {
                    mb.refs[l][q] = 0;
                    continue;
                }
                if named[q] && refs[l] > 1 {
                    let left = u32::from(if q & 1 == 1 {
                        now.refs[l][q - 1]
                    } else {
                        n.left.refs[l][q + 1]
                    });
                    let up = u32::from(if q > 1 {
                        now.refs[l][q - 2]
                    } else {
                        n.up.refs[l][q + 2]
                    });
                    let past = u32::from(n.past.refs[l][q]);
                    let base = (l as u32) << 8 | u32::from(mb.kind) << 9;
                    let mut r = 0u32;
                    let v = u32::from(mb.refs[l][q]);
                    loop {
                        let k = r.min(6);
                        let x = [
                            spread(32, k | base),
                            spread(33, k | left.min(7) << 3 | up.min(7) << 6 | base << 4),
                            spread(34, k | past.min(7) << 3 | base << 4),
                            spread(
                                35,
                                k | left.min(7) << 3
                                    | up.min(7) << 6
                                    | past.min(7) << 9
                                    | (q as u32) << 12
                                    | base << 8,
                            ),
                            spread(36, k | u32::from(mb.ty) << 4 | (q as u32) << 9 | base << 4),
                        ];
                        if !self.small.bin(
                            &self.t,
                            c,
                            &x,
                            0,
                            [6 + l, k as usize, 0],
                            k as usize,
                            v > r,
                        ) {
                            break;
                        }
                        r += 1;
                        if r + 1 >= refs[l] {
                            break;
                        }
                    }
                    mb.refs[l][q] = r as u8;
                } else if !named[q] {
                    // The quarter belongs to a part that began before it.
                    mb.refs[l][q] = if mb.kind == INTER {
                        if q == 3 {
                            if named[2] {
                                mb.refs[l][2]
                            } else if named[1] {
                                mb.refs[l][1]
                            } else {
                                mb.refs[l][0]
                            }
                        } else {
                            mb.refs[l][0]
                        }
                    } else {
                        0
                    };
                } else {
                    mb.refs[l][q] = 0;
                }
                now.refs[l][q] = mb.refs[l][q];
            }
        }
        Ok(())
    }

    /// The motion at a place around the macroblock: the reference plus one
    /// (0 for none) and the vector; nothing where no macroblock is.
    fn around(
        now: &Trace,
        n: &Neighbours<'_>,
        l: usize,
        x: i32,
        y: i32,
        done: u16,
    ) -> Option<(u8, [i16; 2])> {
        let (t, x, y) = match (x, y) {
            (0..=3, 0..=3) => {
                if done >> (y * 4 + x) & 1 == 0 {
                    return None;
                }
                (now, x, y)
            }
            (..=-1, ..=-1) => (n.left_up, 3, 3),
            (..=-1, _) => (n.left, 3, y),
            (4.., ..=-1) => (n.right_up, 0, 3),
            (_, ..=-1) => (n.up, x, 3),
            _ => return None,
        };
        if t.number == 0 && !std::ptr::eq(t, now) {
            return None;
        }
        let (x, y) = (x as usize, y as usize);
        Some((t.to[l][y / 2 * 2 + x / 2], t.mv[l][y * 4 + x]))
    }

    /// What the standard predicts for a part, and the three it looks at.
    fn predicted(
        now: &Trace,
        n: &Neighbours<'_>,
        l: usize,
        p: &Part,
        to: u8,
        done: u16,
    ) -> ([i16; 2], [Option<(u8, [i16; 2])>; 3]) {
        let (x, y, w) = (p.x as i32, p.y as i32, p.w as i32);
        let a = Self::around(now, n, l, x - 1, y, done);
        let b = Self::around(now, n, l, x, y - 1, done);
        let c = Self::around(now, n, l, x + w, y - 1, done)
            .or_else(|| Self::around(now, n, l, x - 1, y - 1, done));
        let near = [a, b, c];
        let is = |v: &Option<(u8, [i16; 2])>| v.is_some_and(|v| v.0 == to);
        if p.w == 4 && p.h == 2 {
            let one = if y == 0 { &b } else { &a };
            if let (true, Some(v)) = (is(one), one) {
                return (v.1, near);
            }
        }
        if p.w == 2 && p.h == 4 {
            let one = if x == 0 { &a } else { &c };
            if let (true, Some(v)) = (is(one), one) {
                return (v.1, near);
            }
        }
        if b.is_none() && c.is_none() {
            return (a.map_or([0; 2], |v| v.1), near);
        }
        let same = near.iter().filter(|v| is(v)).count();
        if same == 1 {
            if let Some(Some(v)) = near.iter().find(|v| is(v)) {
                return (v.1, near);
            }
        }
        let of = |k: usize| {
            let v = near.map(|v| v.filter(|v| v.0 > 0).map_or(0, |v| v.1[k]));
            v[0].max(v[1]).min(v[0].min(v[1]).max(v[2]))
        };
        ([of(0), of(1)], near)
    }

    /// Motion nobody writes: of a skipped or direct macroblock, or of the
    /// quarters in `which`.
    fn still(now: &mut Trace, n: &Neighbours<'_>, b: bool, which: u8) {
        let whole = Part {
            x: 0,
            y: 0,
            w: 4,
            h: 4,
            lists: 3,
        };
        for l in 0..if b { 2 } else { 1 } {
            let mut to = 1u8;
            let mut v = [0i16; 2];
            if b {
                // The nearest reference around, and the middle of the motion.
                let (_, near) = Self::predicted(now, n, l, &whole, 1, 0);
                to = near
                    .iter()
                    .flatten()
                    .map(|v| v.0)
                    .filter(|&r| r > 0)
                    .min()
                    .unwrap_or(0);
                if to > 0 {
                    v = Self::predicted(now, n, l, &whole, to, 0).0;
                }
            } else {
                let (p, near) = Self::predicted(now, n, l, &whole, 1, 0);
                let zero = |v: &Option<(u8, [i16; 2])>| v.is_none_or(|v| v.0 == 1 && v.1 == [0; 2]);
                if !zero(&near[0]) && !zero(&near[1]) {
                    v = p;
                }
            }
            for q in 0..4 {
                if which >> q & 1 == 1 {
                    now.to[l][q] = to;
                    for k in 0..4 {
                        now.mv[l][ROW[q * 4 + k] * 4 + COL[q * 4 + k]] = v;
                    }
                }
            }
        }
    }

    fn motions<C: Coder>(
        &mut self,
        c: &mut C,
        mb: &mut Mb,
        now: &mut Trace,
        n: &Neighbours<'_>,
        b: bool,
    ) -> Res<()> {
        let mut list = [Part::default(); 16];
        let count = parts(mb, b, &mut list);
        let mut direct = 0u8;
        for q in 0..4 {
            let (lists, d) = quarter(mb, b, q);
            if d {
                direct |= 1 << q;
            }
            for l in 0..2 {
                now.to[l][q] = if lists >> l & 1 == 1 {
                    mb.refs[l][q] + 1
                } else {
                    0
                };
            }
        }
        if mb.kind == EIGHT && direct != 0 {
            Self::still(now, n, b, direct);
        }
        for l in 0..if b { 2 } else { 1 } {
            let mut last = [0i32; 2];
            let mut done = 0u16;
            for (q, p) in (0..).zip(&list[..count]) {
                let _ = q;
                let own = {
                    let mut m = 0u16;
                    for y in p.y..p.y + p.h {
                        m |= (((1u32 << p.w) - 1) << (y * 4 + p.x)) as u16;
                    }
                    m
                };
                // Direct quarters before this part are known.
                for q in 0..p.y / 2 * 2 + p.x / 2 {
                    if direct >> q & 1 == 1 {
                        done |= 0x33 << (q / 2 * 8 + q % 2 * 2);
                    }
                }
                if p.lists >> l & 1 == 0 {
                    done |= own;
                    continue;
                }
                let at = p.y * 4 + p.x;
                let to = mb.refs[l][p.y / 2 * 2 + p.x / 2] + 1;
                let (mvp, near) = Self::predicted(now, n, l, p, to, done);
                let left = if p.x > 0 {
                    now.mvd[l][at - 1]
                } else {
                    n.left.mvd[l][at + 3]
                };
                let up = if p.y > 0 {
                    now.mvd[l][at - 4]
                } else {
                    n.up.mvd[l][at + 12]
                };
                let past = (n.past.number > 0 && n.past.to[l][p.y / 2 * 2 + p.x / 2] > 0)
                    .then(|| n.past.mv[l][at]);
                let shape = (p.w * p.h).trailing_zeros();
                let r = u32::from(to - 1).min(3);
                let mut v = [0i16; 2];
                for k in 0..2 {
                    let (a, u) = (i32::from(left[k]), i32::from(up[k]));
                    let other = if k == 1 { i32::from(v[0]) } else { 0 };
                    let around = step(a.unsigned_abs() + u.unsigned_abs());
                    let away = |m: Option<[i16; 2]>| m.map(|m| i32::from(m[k]) - i32::from(mvp[k]));
                    let d: [Option<i32>; 3] =
                        std::array::from_fn(|i| away(near[i].filter(|v| v.0 > 0).map(|v| v.1)));
                    let z = away(past);
                    // A signed distance in seventeen steps, 0 for none.
                    let q = |v: Option<i32>| {
                        v.map_or(0, |v| { let s = step(v.unsigned_abs() * 2).min(7); if v < 0 { 8 - s } else { 8 + s } } + 1)
                    };
                    let far = d
                        .iter()
                        .flatten()
                        .map(|v| v.unsigned_abs())
                        .max()
                        .unwrap_or(0);
                    let base = k as u32 | shape << 1 | (l as u32) << 4;
                    let x = [
                        spread(0, base | around << 8 | step(far) << 12),
                        spread(
                            1,
                            k as u32
                                | step(a.unsigned_abs()) << 4
                                | step(u.unsigned_abs()) << 8
                                | r << 12,
                        ),
                        spread(2, base | step(other.unsigned_abs()) << 8 | around << 12),
                        spread(3, base | q(z) << 8 | step(far) << 13),
                        spread(
                            4,
                            k as u32
                                | step(last[k].unsigned_abs()) << 4
                                | step(other.unsigned_abs()) << 8
                                | shape << 12,
                        ),
                        spread(5, k as u32 | q(d[0]) << 1 | q(d[1]) << 6 | q(d[2]) << 11),
                        spread(
                            6,
                            base | u32::from(mb.ty) << 8 | r << 13 | u32::from(mb.kind) << 16,
                        ),
                    ];
                    let g = |v: Option<i32>| v.map_or(0, |v| 1 + (1 + v.signum()) as u32);
                    let signs = g(d[0]) | g(d[1]) << 2 | g(d[2]) << 4 | g(z) << 6;
                    v[k] = self.vector(
                        c,
                        &x,
                        k,
                        signs,
                        last[k].signum(),
                        i32::from(mb.mvd[l][at][k]),
                    )?;
                }
                last = [i32::from(v[0]), i32::from(v[1])];
                mb.mvd[l][at] = v;
                let mv = [mvp[0].wrapping_add(v[0]), mvp[1].wrapping_add(v[1])];
                for y in p.y..p.y + p.h {
                    for x in p.x..p.x + p.w {
                        now.mvd[l][y * 4 + x] = v;
                        now.mv[l][y * 4 + x] = mv;
                    }
                }
                done |= own;
            }
        }
        Ok(())
    }

    fn vector<C: Coder>(
        &mut self,
        c: &mut C,
        x: &[u32; 7],
        k: usize,
        signs: u32,
        last: i32,
        v: i32,
    ) -> Res<i16> {
        let size = v.unsigned_abs();
        // Class: 0, 1, 2 to 3, 4 to 7 and so on.
        let class = 32 - size.leading_zeros();
        let near = (x[0] & 7) as usize;
        let mut n = 0u32;
        while self.motion.bin(
            &self.t,
            c,
            x,
            n as usize,
            [
                k << 5 | n as usize,
                near * 16 + n as usize,
                k << 5 | n as usize,
            ],
            near * 16 + n as usize,
            class > n,
        ) {
            n += 1;
            if n > 14 {
                return Err(Bad("motion"));
            }
        }
        if n == 0 {
            return Ok(0);
        }
        let deeper = x.map(|x| x.wrapping_add((n + 1).wrapping_mul(0x9E3D_79B1)));
        let mut s = 1u32;
        for i in (0..n - 1).rev() {
            let one = size >> i & 1 == 1;
            let deep = n - 2 - i;
            s = s << 1
                | u32::from(if deep < 3 {
                    let node = [0, 1, 3][deep as usize] + (s & [0, 1, 3][deep as usize]) as usize;
                    self.motion.bin(
                        &self.t,
                        c,
                        &deeper,
                        node,
                        [
                            (k << 5) | (16 + deep as usize),
                            128 + deep as usize,
                            64 + n as usize,
                        ],
                        128 + deep as usize,
                        one,
                    )
                } else {
                    c.code(32_768, one)
                });
        }
        let y = [
            spread(0, signs | (k as u32) << 8),
            spread(1, (last + 1) as u32 | (k as u32) << 4 | n << 8),
            spread(2, signs | n << 8 | (k as u32) << 16),
        ];
        let neg = self.sign.bin(
            &self.t,
            c,
            &y,
            0,
            [32 + k, 32 + k, 32 + n as usize],
            32 + k,
            v < 0,
        );
        Ok(if neg { -(s as i32) } else { s as i32 } as i16)
    }

    fn cbp<C: Coder>(&mut self, c: &mut C, mb: &mut Mb, n: &Neighbours<'_>, ks: u32) {
        let (l, u, p) = (
            u32::from(n.left.cbp),
            u32::from(n.up.cbp),
            u32::from(n.past.cbp),
        );
        let kind = u32::from(mb.kind);
        let w = u32::from(mb.cbp);
        let mut v = 0u32;
        for q in 0..4u32 {
            let a = if q & 1 == 1 {
                v >> (q - 1) & 1
            } else {
                l >> (q + 1) & 1
            };
            let o = if q > 1 {
                v >> (q - 2) & 1
            } else {
                u >> (q + 2) & 1
            };
            let near = a | o << 1 | (p >> q & 1) << 2;
            let base = q | kind << 2 | ks << 5;
            let x = [
                spread(0, base | near << 8),
                spread(1, base | (l & 15) << 8 | (u & 15) << 12 | v << 16),
                spread(2, base | p << 8 | v << 16),
                spread(3, base | v << 8 | near << 12 | u32::from(mb.ty) << 16),
                spread(
                    4,
                    base | step(u32::from(n.left.full[(q | 1) as usize])) << 8
                        | step(u32::from(n.up.full[(q | 2) as usize])) << 12
                        | step(u32::from(n.past.full[q as usize])) << 16,
                ),
                spread(
                    5,
                    base | u32::from(n.ahead_down.cbp & 15) << 8
                        | u32::from(n.ahead_right.cbp & 15) << 12,
                ),
            ];
            v |= u32::from(self.pattern.bin(
                &self.t,
                c,
                &x,
                0,
                [q as usize, near as usize, 8 | kind as usize],
                near as usize,
                w >> q & 1 == 1,
            )) << q;
        }
        let (lc, uc, pc) = (l >> 4, u >> 4, p >> 4);
        let around = lc | uc << 2 | pc << 4;
        let base = 8 | kind << 4 | ks << 7;
        let x = [
            spread(8, base | around << 12),
            spread(9, base | v << 12 | lc << 16 | uc << 18),
            spread(10, base | v << 12),
            spread(11, base | v.count_ones() << 12 | around << 16),
            spread(
                12,
                base | u32::from(mb.cmode) << 12
                    | u32::from(n.left.count[16].max(n.up.count[18])) << 16,
            ),
            spread(
                13,
                base | u32::from(n.left.dcs[1]) << 12
                    | u32::from(n.up.dcs[1]) << 16
                    | u32::from(n.past.dcs[1]) << 20,
            ),
        ];
        let t = Self::tree(&mut self.pattern, &self.t, c, &x, 4, 2, w >> 4) & 3;
        mb.cbp = (v | t.min(2) << 4) as u8;
    }

    fn eight<C: Coder>(
        &mut self,
        c: &mut C,
        mb: &Mb,
        n: &Neighbours<'_>,
        ks: u32,
        v: bool,
    ) -> bool {
        let (l, u, p) = (
            u32::from(n.left.t8),
            u32::from(n.up.t8),
            u32::from(n.past.t8),
        );
        let kind = u32::from(mb.kind);
        let x = [
            spread(48, l | u << 1 | p << 2 | kind << 3 | ks << 6),
            spread(49, l | u << 1 | u32::from(mb.cbp) << 2 | kind << 8),
            spread(50, p | u32::from(mb.ty) << 1 | kind << 8 | ks << 12),
            spread(
                51,
                u32::from(n.left.kind) | u32::from(n.up.kind) << 4 | l << 8 | u << 9 | kind << 10,
            ),
            spread(52, p | u32::from(n.past.kind) << 1 | kind << 8),
        ];
        self.small.bin(
            &self.t,
            c,
            &x,
            0,
            [10, (l | u << 1 | p << 2) as usize, 0],
            (l | u << 1 | p << 2) as usize,
            v,
        )
    }

    fn step_qp<C: Coder>(
        &mut self,
        c: &mut C,
        mb: &Mb,
        n: &Neighbours<'_>,
        ks: u32,
        v: i8,
    ) -> Res<i8> {
        let v = i32::from(v);
        let p = |t: &Trace| (i32::from(t.dqp).clamp(-3, 3) + 3) as u32;
        let last = u32::from(self.recent[0]);
        let last2 = u32::from(self.recent[1]);
        let kind = u32::from(mb.kind);
        let away = |t: &Trace, q: i8| {
            if t.number == 0 {
                15
            } else {
                (i32::from(t.qp) - i32::from(q)).clamp(-6, 6) as u32 & 15
            }
        };
        let q = n.left.qp;
        let x = [
            spread(60, last | kind << 6 | ks << 10),
            spread(61, last | last2 << 6 | ks << 12),
            spread(62, p(n.past) | p(n.up) << 4 | ks << 8),
            spread(63, away(n.up, q) | away(n.past, q) << 4 | ks << 8),
            spread(64, u32::from(mb.cbp) | ks << 8),
        ];
        let zero = self.small.bin(&self.t, c, &x, 0, [11, 0, 0], 0, v == 0);
        let mut out = 0;
        if !zero {
            let neg = self.small.bin(&self.t, c, &x, 1, [12, 1, 0], 1, v < 0);
            let size = v.unsigned_abs();
            let mut k = 1u32;
            loop {
                if !self.small.bin(
                    &self.t,
                    c,
                    &x,
                    2 + k.min(12) as usize,
                    [13 + usize::from(neg), 2, 0],
                    2,
                    size > k,
                ) {
                    break;
                }
                k += 1;
                if k > 26 {
                    return Err(Bad("quantiser step"));
                }
            }
            out = if neg { -(k as i32) } else { k as i32 };
        }
        if !(-26..=25).contains(&out) {
            return Err(Bad("quantiser step"));
        }
        self.recent.rotate_right(1);
        self.recent[0] = (out + 32) as u8;
        Ok(out as i8)
    }

    fn residual<C: Coder>(
        &mut self,
        c: &mut C,
        mb: &mut Mb,
        now: &mut Trace,
        n: &Neighbours<'_>,
        qp: u32,
    ) -> Res<()> {
        let intra = u32::from(mb.intra());
        let mut a = Around {
            left: [0; 64],
            up: [0; 64],
            past: [0; 64],
            n_left: 0,
            n_up: 0,
            n_past: 0,
            n_ahead: 0,
            qp,
            intra,
            order: 0,
            way: 0,
            off: 0,
            n_far: 0,
        };
        let shape = match mb.kind {
            I16 => 16 + u32::from((mb.ty - 1) & 3),
            INTER => 20 + u32::from(mb.ty).min(3),
            EIGHT => 24,
            _ => 25,
        };
        let way = |now: &Trace, at: usize| {
            if matches!(mb.kind, I4 | I8) {
                u32::from(now.way[at])
            } else {
                shape
            }
        };
        let moved: u32 = if mb.intra() {
            0
        } else {
            (0..4)
                .map(|q| {
                    let v = now.mvd[0][q * 5];
                    let w = now.mvd[1][q * 5];
                    u32::from(v[0].unsigned_abs())
                        + u32::from(v[1].unsigned_abs())
                        + u32::from(w[0].unsigned_abs())
                        + u32::from(w[1].unsigned_abs())
                })
                .sum()
        };
        a.off = step(moved);
        a.way = shape;
        let there = |t: &Trace, v: u8| if t.number == 0 { 17 } else { u32::from(v) };
        if mb.kind == I16 {
            for i in 0..16 {
                (a.left[i], a.up[i], a.past[i]) = (
                    if n.left.dcs[0] > 0 { n.left.dc[i] } else { 0 },
                    if n.up.dcs[0] > 0 { n.up.dc[i] } else { 0 },
                    if n.past.dcs[0] > 0 { n.past.dc[i] } else { 0 },
                );
            }
            a.n_left = there(n.left, n.left.dcs[0]);
            a.n_up = there(n.up, n.up.dcs[0]);
            a.n_past = there(n.past, n.past.dcs[0]);
            let k = self.block(c, 0, &mut mb.dc, &a)?;
            now.dcs[0] = k as u8;
            for i in 0..16 {
                now.dc[i] = mb.dc[i].clamp(-127, 127) as i8;
            }
        }
        for q in 0..4 {
            if mb.cbp >> q & 1 == 0 {
                continue;
            }
            // Which quarter stands to the left and above.
            let (lq, uq) = (q ^ 1, q ^ 2);
            let first = q * 4;
            let place = |k: usize| ROW[k] * 4 + COL[k];
            if mb.t8 {
                let (lt, ut): (Option<&Trace>, Option<&Trace>) = (
                    if q & 1 == 0 { Some(n.left) } else { None },
                    if q < 2 { Some(n.up) } else { None },
                );
                let (lf, uf) = (
                    lt.map_or(now.full[lq], |t| t.full[lq]),
                    ut.map_or(now.full[uq], |t| t.full[uq]),
                );
                {
                    let ls = lt.map_or(&now.luma, |t| &t.luma);
                    let us = ut.map_or(&now.luma, |t| &t.luma);
                    if lf > 0 {
                        a.left.copy_from_slice(&ls[lq * 64..lq * 64 + 64]);
                    } else {
                        a.left = [0; 64];
                    }
                    if uf > 0 {
                        a.up.copy_from_slice(&us[uq * 64..uq * 64 + 64]);
                    } else {
                        a.up = [0; 64];
                    }
                    if n.past.full[q] > 0 {
                        a.past.copy_from_slice(&n.past.luma[q * 64..q * 64 + 64]);
                    } else {
                        a.past = [0; 64];
                    }
                }
                a.n_left = if lt.is_some_and(|t| t.number == 0) {
                    65
                } else {
                    u32::from(lf)
                };
                a.n_up = if ut.is_some_and(|t| t.number == 0) {
                    65
                } else {
                    u32::from(uf)
                };
                a.n_past = there(n.past, n.past.full[q]);
                a.n_ahead = u32::from(n.past.full[q | 1]) + u32::from(n.past.full[q | 2]);
                a.order = q as u32;
                a.way = way(now, place(first));
                a.n_far = there(n.far, n.far.full[q]);
                let k = self.block(c, 5, &mut mb.luma[q * 64..q * 64 + 64], &a)?;
                now.full[q] = k as u8;
                for i in 0..64 {
                    now.luma[q * 64 + i] = mb.luma[q * 64 + i].clamp(-127, 127) as i8;
                }
                for k4 in first..first + 4 {
                    now.count[place(k4)] = k.div_ceil(4) as u8;
                }
                continue;
            }
            let (cat, len) = if mb.kind == I16 { (1, 15) } else { (2, 16) };
            now.luma[q * 64..q * 64 + 64].fill(0);
            for k in first..first + 4 {
                let at = place(k);
                let (x, y) = (COL[k], ROW[k]);
                let sub = k & 3;
                let get = |t: &Trace, q: usize, sub: usize, n: u8, to: &mut [i8; 64]| {
                    if n > 0 {
                        for i in 0..16 {
                            to[i] = t.luma[q * 64 + 4 * i + sub];
                        }
                    } else {
                        to[..16].fill(0);
                    }
                };
                if x > 0 {
                    let from = if sub & 1 == 1 { q } else { lq };
                    a.n_left = u32::from(now.count[at - 1]);
                    get(now, from, sub ^ 1, now.count[at - 1], &mut a.left);
                } else {
                    a.n_left = there(n.left, n.left.count[at + 3]);
                    get(n.left, lq, sub ^ 1, n.left.count[at + 3], &mut a.left);
                }
                if y > 0 {
                    let from = if sub & 2 == 2 { q } else { uq };
                    a.n_up = u32::from(now.count[at - 4]);
                    get(now, from, sub ^ 2, now.count[at - 4], &mut a.up);
                } else {
                    a.n_up = there(n.up, n.up.count[at + 12]);
                    get(n.up, uq, sub ^ 2, n.up.count[at + 12], &mut a.up);
                }
                a.n_past = there(n.past, n.past.count[at]);
                get(n.past, q, sub, n.past.count[at], &mut a.past);
                a.n_ahead = u32::from(if x < 3 {
                    n.past.count[at + 1]
                } else {
                    n.ahead_right.count[at - 3]
                }) + u32::from(if y < 3 {
                    n.past.count[at + 4]
                } else {
                    n.ahead_down.count[at - 12]
                });
                a.order = k as u32;
                a.way = way(now, at);
                a.n_far = there(n.far, n.far.count[at]);
                let m = self.block(c, cat, &mut mb.luma[k * 16..k * 16 + len], &a)?;
                now.count[at] = m as u8;
                now.full[q] += m as u8;
                for i in 0..len {
                    now.luma[q * 64 + 4 * i + sub] = mb.luma[k * 16 + i].clamp(-127, 127) as i8;
                }
            }
        }
        if mb.cbp >> 4 == 0 {
            return Ok(());
        }
        let blocks = chroma_blocks(self.chroma);
        a.way = if mb.kind == I16 || mb.intra() {
            u32::from(mb.cmode)
        } else {
            shape
        };
        a.n_far = 0;
        for i in 0..2 {
            for k in 0..blocks {
                a.left[k] = if n.left.dcs[1 + i] > 0 {
                    n.left.cdc[i][k]
                } else {
                    0
                };
                a.up[k] = if n.up.dcs[1 + i] > 0 {
                    n.up.cdc[i][k]
                } else {
                    0
                };
                // The other component says more than the picture before.
                a.past[k] = if i == 1 {
                    if now.dcs[1] > 0 {
                        now.cdc[0][k]
                    } else {
                        0
                    }
                } else if n.past.dcs[1] > 0 {
                    n.past.cdc[0][k]
                } else {
                    0
                };
            }
            a.n_left = there(n.left, n.left.dcs[1 + i]);
            a.n_up = there(n.up, n.up.dcs[1 + i]);
            a.n_past = if i == 1 {
                u32::from(now.dcs[1])
            } else {
                there(n.past, n.past.dcs[1])
            };
            a.n_ahead = u32::from(mb.cbp & 15).count_ones();
            a.order = i as u32;
            let m = self.block(c, 3, &mut mb.cdc[i][..blocks], &a)?;
            now.dcs[1 + i] = m as u8;
            for k in 0..blocks {
                now.cdc[i][k] = mb.cdc[i][k].clamp(-127, 127) as i8;
            }
        }
        if mb.cbp >> 4 == 2 {
            for i in 0..2 {
                let base = 16 + 8 * i;
                for k in 0..blocks {
                    let get = |t: &Trace, k: usize, n: u8, to: &mut [i8; 64]| {
                        if n > 0 {
                            to[..16].copy_from_slice(&t.cac[i][k]);
                        } else {
                            to[..16].fill(0);
                        }
                    };
                    if k & 1 == 1 {
                        a.n_left = u32::from(now.count[base + k - 1]);
                        get(now, k - 1, now.count[base + k - 1], &mut a.left);
                    } else {
                        a.n_left = there(n.left, n.left.count[base + k + 1]);
                        get(n.left, k + 1, n.left.count[base + k + 1], &mut a.left);
                    }
                    if k > 1 {
                        a.n_up = u32::from(now.count[base + k - 2]);
                        get(now, k - 2, now.count[base + k - 2], &mut a.up);
                    } else {
                        a.n_up = there(n.up, n.up.count[base + blocks - 2 + k]);
                        get(
                            n.up,
                            blocks - 2 + k,
                            n.up.count[base + blocks - 2 + k],
                            &mut a.up,
                        );
                    }
                    if i == 1 {
                        a.n_past = u32::from(now.count[16 + k]);
                        if a.n_past > 0 {
                            let other = now.cac[0][k];
                            a.past[..16].copy_from_slice(&other);
                        } else {
                            a.past[..16].fill(0);
                        }
                    } else {
                        a.n_past = there(n.past, n.past.count[16 + k]);
                        get(n.past, k, n.past.count[16 + k], &mut a.past);
                    }
                    a.n_ahead = u32::from(now.dcs[1 + i]);
                    a.order = (i * 8 + k) as u32;
                    let m = self.block(c, 4, &mut mb.cac[i][k][..15], &a)?;
                    now.count[base + k] = m as u8;
                    for j in 0..15 {
                        now.cac[i][k][j] = mb.cac[i][k][j].clamp(-127, 127) as i8;
                    }
                }
            }
        }
        Ok(())
    }

    fn block<C: Coder>(
        &mut self,
        c: &mut C,
        cat: u32,
        block: &mut [i16],
        a: &Around,
    ) -> Res<usize> {
        let len = block.len();
        let t = &self.t;
        let total = block.iter().filter(|&&v| v != 0).count() as u32;
        // How many, first.
        let big = len == 64;
        let q = |n: u32| if big { step(n) } else { n };
        let (nl, nu, np) = (q(a.n_left), q(a.n_up), q(a.n_past));
        let mean = if a.n_left == 17 || a.n_left == 65 {
            a.n_up
        } else if a.n_up == 17 || a.n_up == 65 {
            a.n_left
        } else {
            (a.n_left + a.n_up + 1) >> 1
        };
        let nm = q(mean);
        let kind = cat | a.intra << 3;
        let qp = a.qp >> 1;
        let x = [
            spread(0, kind | nl << 4 | nu << 9),
            spread(1, kind | np << 4 | nm << 9),
            spread(2, kind | qp << 4 | nm << 9),
            spread(3, kind | a.order << 4 | nm << 9),
            spread(4, kind | step(a.n_ahead) << 4 | np << 9 | nm.min(7) << 14),
            spread(5, kind | nl << 4 | nu << 9 | np << 14),
            spread(6, kind | qp << 4),
            spread(7, kind | np << 4 | step(a.n_ahead) << 9 | a.order << 14),
            spread(20, kind | a.way << 4 | nm << 9),
            spread(21, kind | a.off << 4 | nm << 9 | a.way << 14),
            spread(22, kind | np << 4 | q(a.n_far) << 9 | nm.min(7) << 14),
        ];
        let set = (kind as usize) << 1;
        let row = (nm as usize) | (cat as usize) << 5;
        let any = self.count.bin(
            t,
            c,
            &x,
            0,
            [set, row, (qp & 31) as usize | (cat as usize) << 5],
            row,
            total > 0,
        );
        if !any {
            return Ok(0);
        }
        let bits = if big {
            6
        } else if len > 8 {
            4
        } else if len > 4 {
            3
        } else {
            2
        };
        let mut at = x;
        let (mut all, mut node) = (1u32, 1usize);
        for i in (0..bits).rev() {
            let row = 256 + ((all as usize & 63) | (cat as usize & 3) << 6);
            let one = self.count.bin(
                t,
                c,
                &at,
                node,
                [
                    set + 1,
                    row,
                    256 + ((cat as usize) << 5 | nm.min(31) as usize),
                ],
                row,
                total.wrapping_sub(1) >> i & 1 == 1,
            );
            all = all << 1 | u32::from(one);
            node = node << 1 | usize::from(one);
            if node > 15 {
                for v in &mut at {
                    *v = v.wrapping_add(all.wrapping_mul(0x9E3D_79B1));
                }
                node = 1;
            }
        }
        let total = all - (1 << bits) + 1;
        if total as usize > len {
            return Err(Bad("coefficients"));
        }
        // Where and how large, from the lowest frequency.
        const SIDE: usize = 12;
        let scan: &[u8] = if big {
            &AT8
        } else if len == 15 {
            &AT4[1..]
        } else {
            &AT4
        };
        let mut nb = [0u8; SIDE * SIDE];
        let mut ps = [0u8; SIDE * SIDE];
        let mut me = [0u8; SIDE * SIDE];
        for i in 0..len {
            let p = usize::from(scan[i]);
            nb[p] = a.left[i]
                .unsigned_abs()
                .saturating_add(a.up[i].unsigned_abs());
            ps[p] = a.past[i].unsigned_abs();
        }
        let blur = |v: &[u8; SIDE * SIDE], p: usize| {
            2 * u32::from(v[p])
                + u32::from(v[p - 1])
                + u32::from(v[p + 1])
                + u32::from(v[p - SIDE])
                + u32::from(v[p + SIDE])
        };
        let mut left = total;
        let mut n = 0usize;
        let mut run = 0u32;
        let mut flags = 0u32;
        let nb_ = if big { step(total) + 16 } else { total };
        let (mut last, mut sum) = (0u32, 0u32);
        for i in 0..len {
            let p = usize::from(scan[i]);
            let rest = (len - i) as u32;
            let near = blur(&nb, p);
            let past = blur(&ps, p);
            let own = 2 * (u32::from(me[p - 1]) + u32::from(me[p - SIDE]))
                + u32::from(me[p - 1 - SIDE])
                + u32::from(me[p - 2])
                + u32::from(me[p - 2 * SIDE]);
            let lb = if big { step(left) + 16 } else { left };
            let one = if left == rest {
                true
            } else {
                let base = kind | (i as u32) << 4;
                let x = [
                    spread(0, base | lb << 10),
                    spread(1, base | step(near) << 10 | step(past) << 14),
                    spread(2, base | nb_ << 10 | run.min(7) << 16),
                    spread(3, base | step(own) << 10 | left.min(15) << 14),
                    spread(4, kind | lb << 4 | rest << 10 | (flags & 7) << 17),
                    spread(5, base | step(near + past) << 10 | lb << 14),
                    spread(6, base | qp << 10 | nb_ << 16),
                    spread(
                        7,
                        kind | step(near) << 4 | step(own) << 8 | lb << 12 | (flags & 1) << 18,
                    ),
                    spread(20, base | a.way << 10 | left.min(3) << 15),
                    spread(21, base | step(own) << 10 | step(near) << 14),
                ];
                let row = (i & 63) | (cat as usize) << 6 | (left.min(3) as usize) << 9;
                self.place.bin(
                    t,
                    c,
                    &x,
                    i & 15,
                    [
                        (kind as usize) << 4 | left.min(15) as usize,
                        row,
                        (step(near) << 4 | step(own)) as usize | (cat as usize & 3) << 8,
                    ],
                    row,
                    block[i] != 0,
                )
            };
            flags = flags << 1 | u32::from(one);
            if !one {
                run += 1;
                continue;
            }
            n += 1;
            left -= 1;
            run = 0;
            let v = i32::from(block[i]);
            let size = v.unsigned_abs();
            let ib = if big { step(i as u32) } else { i as u32 };
            let mean = if n > 1 {
                step((sum * 4 + (n as u32 - 1) / 2) / (n as u32 - 1))
            } else {
                15
            };
            let x = [
                spread(8, kind | step(own) << 4 | ib << 8 | left.min(7) << 12),
                spread(9, kind | ib << 4 | step(near) << 8 | step(past) << 12),
                spread(
                    10,
                    kind | step(near) << 4 | last.min(15) << 8 | left.min(3) << 12,
                ),
                spread(11, kind | mean << 4 | left.min(15) << 8 | last.min(7) << 12),
                spread(12, kind | qp << 4 | ib << 10 | left.min(3) << 14),
                spread(13, kind | step(near) << 4 | step(past) << 8 | mean << 12),
                spread(14, kind | nb_ << 4 | ib << 10 | last.min(3) << 14),
                spread(
                    15,
                    kind | step(near + past) << 4 | step(own) << 8 | ib << 12,
                ),
                spread(20, kind | ib << 4 | a.way << 8 | step(own) << 13),
            ];
            let bin = |level: &mut Set<9, 24, { 1 << 15 }>, c: &mut C, k: u32, one: bool| {
                let row = k as usize | (cat as usize) << 4 | (mean as usize & 15) << 7;
                level.bin(
                    t,
                    c,
                    &x,
                    k as usize,
                    [
                        (kind as usize) << 4 | k as usize,
                        row,
                        (ib as usize & 15) << 4 | k as usize | (cat as usize & 3) << 8,
                    ],
                    row,
                    one,
                )
            };
            let mut got = 1u32;
            if bin(&mut self.level, c, 0, size > 1) {
                got = 2;
                if bin(&mut self.level, c, 1, size > 2) {
                    // From three on: classes of one, two, four and so on.
                    let r = size.wrapping_sub(3).wrapping_add(1);
                    let class = 31 - r.max(1).leading_zeros();
                    let mut k = 0u32;
                    while bin(&mut self.level, c, 2 + k.min(5), class > k) {
                        k += 1;
                        if k > 14 {
                            return Err(Bad("level"));
                        }
                    }
                    let mut m = 1u32;
                    for i in (0..k).rev() {
                        let one = r >> i & 1 == 1;
                        let deep = k - 1 - i;
                        m = m << 1
                            | u32::from(if deep < 2 {
                                bin(
                                    &mut self.level,
                                    c,
                                    if k == 1 {
                                        8
                                    } else if deep == 0 {
                                        8 + k.min(5)
                                    } else {
                                        14 + (m & 1)
                                    },
                                    one,
                                )
                            } else {
                                c.code(32_768, one)
                            });
                    }
                    got = m - 1 + 3;
                }
            }
            last = got;
            sum += got;
            me[p] = got.min(255) as u8;
            let neg = if i < 3 || cat == 0 || cat == 3 {
                let s = |v: i8| (1 + v.signum()) as u32;
                let near = s(a.left[i]) | s(a.up[i]) << 2 | s(a.past[i]) << 4;
                let x = [
                    spread(16, kind | (i as u32) << 4 | near << 10),
                    spread(
                        17,
                        kind | (i as u32) << 4
                            | s(a.left[i]) << 10
                            | s(a.up[i]) << 12
                            | got.min(3) << 14,
                    ),
                    spread(18, kind | (i as u32) << 4 | a.order << 10),
                ];
                self.sign.bin(
                    t,
                    c,
                    &x,
                    0,
                    [(kind as usize) | 16, i & 31, cat as usize],
                    i & 31,
                    v < 0,
                )
            } else {
                c.code(32_768, v < 0)
            };
            let got = i16::try_from(got).map_err(|_| Bad("level"))?;
            block[i] = if neg { -got } else { got };
            if left == 0 {
                break;
            }
        }
        Ok(n)
    }
}
