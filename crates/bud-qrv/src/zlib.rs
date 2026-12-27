//! Deflate as zlib does it.
//!
//! Most writers of PNG, PDF, ZIP and GZIP hand their bytes to zlib. So the
//! machine does what zlib did: the same window, the same chains, the same
//! trees. Three small numbers then stand for a whole packed stream, where a
//! list of corrections takes a hundred bytes. Which numbers they are is tried
//! word by word: a wrong way is left where it first says something else.
//!
//! A port of `deflate.c` and `trees.c` of zlib 1.3 (Jean-loup Gailly, Mark
//! Adler; zlib license), changed: safe Rust, one input, one output.

const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
const MIN_LOOKAHEAD: usize = MAX_MATCH + MIN_MATCH + 1;
const WINDOW: usize = 1 << 15;
const MASK: usize = WINDOW - 1;
const MAX_DIST: usize = WINDOW - MIN_LOOKAHEAD;
const TOO_FAR: usize = 4_096;

const LITERALS: usize = 256;
const L_CODES: usize = LITERALS + 1 + 29;
const D_CODES: usize = 30;
const BL_CODES: usize = 19;
const HEAP: usize = 2 * L_CODES + 1;
const END: usize = 256;
const EXTRA_L: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const EXTRA_D: [u8; D_CODES] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const EXTRA_BL: [u8; BL_CODES] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 7];
const ORDER: [usize; BL_CODES] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// A distance (0: none) and a letter or a length: what a stream says.
pub type Word = (u16, u8);

/// How zlib was asked to pack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Way {
    /// 1 to 9.
    pub level: u8,
    /// 1 to 9.
    pub memory: u8,
    /// 0: default, 1: filtered, 3: runs.
    pub strategy: u8,
}

impl Way {
    /// The notes that say it.
    #[must_use]
    pub fn notes(self) -> Vec<u8> {
        vec![1, self.level << 4 | self.memory, self.strategy]
    }

    /// What `notes` say, where they say a way.
    #[must_use]
    pub const fn of(notes: &[u8]) -> Option<Self> {
        match *notes {
            [1, both, strategy] => Some(Self {
                level: both >> 4,
                memory: both & 15,
                strategy,
            }),
            _ => None,
        }
    }
}

/// The longest match that is still "good", lazy, nice, and the chain.
const SETTINGS: [(usize, usize, usize, usize); 10] = [
    (0, 0, 0, 0),
    (4, 4, 8, 4),
    (4, 5, 16, 8),
    (4, 6, 32, 32),
    (4, 4, 16, 16),
    (8, 16, 32, 32),
    (8, 16, 128, 128),
    (8, 32, 128, 256),
    (32, 128, 258, 1_024),
    (32, 258, 258, 4_096),
];

/// A symbol: its count or its code, its parent or its length.
#[derive(Clone, Copy, Default)]
struct Node {
    count: u16,
    len: u16,
}

struct Tables {
    length: [u8; 256],
    base_length: [u16; 29],
    distance: [u8; 512],
    base_distance: [u16; D_CODES],
    fixed: [Node; L_CODES + 2],
    fixed_distance: [Node; D_CODES],
}

const fn reversed(mut code: u32, len: u32) -> u16 {
    let mut out = 0;
    let mut i = 0;
    while i < len {
        out = out << 1 | code & 1;
        code >>= 1;
        i += 1;
    }
    out as u16
}

fn codes(tree: &mut [Node], most: usize, count: &[u16; 16]) {
    let mut next = [0u32; 16];
    let mut code = 0u32;
    for bits in 1..16 {
        code = (code + u32::from(count[bits - 1])) << 1;
        next[bits] = code;
    }
    for n in tree.iter_mut().take(most + 1) {
        let len = usize::from(n.len);
        if len > 0 {
            n.count = reversed(next[len], len as u32);
            next[len] += 1;
        }
    }
}

impl Tables {
    fn new() -> Self {
        let mut t = Self {
            length: [0; 256],
            base_length: [0; 29],
            distance: [0; 512],
            base_distance: [0; D_CODES],
            fixed: [Node::default(); L_CODES + 2],
            fixed_distance: [Node::default(); D_CODES],
        };
        let mut length = 0usize;
        for code in 0..28 {
            t.base_length[code] = length as u16;
            for _ in 0..1 << EXTRA_L[code] {
                t.length[length.min(255)] = code as u8;
                length += 1;
            }
        }
        t.length[255] = 28;
        let mut dist = 0usize;
        for code in 0..16 {
            t.base_distance[code] = dist as u16;
            for _ in 0..1 << EXTRA_D[code] {
                t.distance[dist] = code as u8;
                dist += 1;
            }
        }
        dist >>= 7;
        for code in 16..D_CODES {
            t.base_distance[code] = (dist << 7) as u16;
            for _ in 0..1 << (EXTRA_D[code] - 7) {
                t.distance[256 + dist] = code as u8;
                dist += 1;
            }
        }
        let mut count = [0u16; 16];
        for (n, node) in t.fixed.iter_mut().enumerate() {
            node.len = match n {
                0..=143 => 8,
                144..=255 => 9,
                256..=279 => 7,
                _ => 8,
            };
            count[usize::from(node.len)] += 1;
        }
        codes(&mut t.fixed, L_CODES + 1, &count);
        for (n, node) in t.fixed_distance.iter_mut().enumerate() {
            *node = Node {
                count: reversed(n as u32, 5),
                len: 5,
            };
        }
        t
    }
    fn distance(&self, dist: usize) -> usize {
        usize::from(if dist < 256 {
            self.distance[dist]
        } else {
            self.distance[256 + (dist >> 7)]
        })
    }
}

/// Bits, the lowest first, compared with what they should become.
struct Out<'a> {
    bytes: Vec<u8>,
    hold: u64,
    have: u32,
    goal: Option<&'a [u8]>,
    wrong: bool,
}

impl Out<'_> {
    #[inline]
    fn put(&mut self, v: u32, n: u32) {
        self.hold |= u64::from(v) << self.have;
        self.have += n;
        while self.have >= 8 {
            self.byte(self.hold as u8);
            self.hold >>= 8;
            self.have -= 8;
        }
    }
    fn byte(&mut self, b: u8) {
        if let Some(goal) = self.goal {
            self.wrong |= goal.get(self.bytes.len()) != Some(&b);
        }
        self.bytes.push(b);
    }
    fn align(&mut self) {
        if self.have > 0 {
            self.byte(self.hold as u8);
        }
        (self.hold, self.have) = (0, 0);
    }
    fn code(&mut self, n: Node) {
        self.put(u32::from(n.count), u32::from(n.len));
    }
}

struct Trees<'a> {
    t: Tables,
    letters: [Node; HEAP],
    distances: [Node; 2 * D_CODES + 1],
    lengths: [Node; 2 * BL_CODES + 1],
    heap: [usize; HEAP],
    heap_len: usize,
    heap_max: usize,
    depth: [u8; HEAP],
    best: i64,
    fixed: i64,
    said: Vec<Word>,
    /// What the goal says, and how far this is.
    goal: &'a [Word],
    told: usize,
    room: usize,
    out: Out<'a>,
}

/// Which of the three trees.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Which {
    Letters,
    Distances,
    Lengths,
}

impl Trees<'_> {
    fn begin(&mut self) {
        self.letters
            .iter_mut()
            .take(L_CODES)
            .for_each(|n| n.count = 0);
        self.distances
            .iter_mut()
            .take(D_CODES)
            .for_each(|n| n.count = 0);
        self.lengths
            .iter_mut()
            .take(BL_CODES)
            .for_each(|n| n.count = 0);
        self.letters[END].count = 1;
        (self.best, self.fixed) = (0, 0);
        self.said.clear();
    }

    /// One word more; a word the goal does not say ends the work at once.
    fn say(&mut self, word: Word) {
        self.out.wrong |= self.goal.get(self.told).is_some_and(|g| *g != word);
        self.told += 1;
        self.said.push(word);
    }

    fn letter(&mut self, c: u8) -> bool {
        self.say((0, c));
        self.letters[usize::from(c)].count += 1;
        self.said.len() == self.room
    }

    fn matched(&mut self, dist: usize, len: usize) -> bool {
        self.say((dist as u16, len as u8));
        self.letters[usize::from(self.t.length[len]) + LITERALS + 1].count += 1;
        let d = self.t.distance(dist - 1);
        self.distances[d].count += 1;
        self.said.len() == self.room
    }

    fn tree(&mut self, which: Which) -> &mut [Node] {
        match which {
            Which::Letters => &mut self.letters,
            Which::Distances => &mut self.distances,
            Which::Lengths => &mut self.lengths,
        }
    }

    fn smaller(tree: &[Node], depth: &[u8], n: usize, m: usize) -> bool {
        tree[n].count < tree[m].count || (tree[n].count == tree[m].count && depth[n] <= depth[m])
    }

    fn sink(&mut self, which: Which, mut k: usize) {
        let tree: &[Node] = match which {
            Which::Letters => &self.letters,
            Which::Distances => &self.distances,
            Which::Lengths => &self.lengths,
        };
        let v = self.heap[k];
        let mut j = k << 1;
        while j <= self.heap_len {
            if j < self.heap_len && Self::smaller(tree, &self.depth, self.heap[j + 1], self.heap[j])
            {
                j += 1;
            }
            if Self::smaller(tree, &self.depth, v, self.heap[j]) {
                break;
            }
            self.heap[k] = self.heap[j];
            k = j;
            j <<= 1;
        }
        self.heap[k] = v;
    }

    /// Build a tree; gives its largest code that is used.
    fn build(&mut self, which: Which) -> usize {
        let elems = match which {
            Which::Letters => L_CODES,
            Which::Distances => D_CODES,
            Which::Lengths => BL_CODES,
        };
        let mut most: isize = -1;
        self.heap_len = 0;
        self.heap_max = HEAP;
        for n in 0..elems {
            if self.tree(which)[n].count != 0 {
                self.heap_len += 1;
                self.heap[self.heap_len] = n;
                most = n as isize;
                self.depth[n] = 0;
            } else {
                self.tree(which)[n].len = 0;
            }
        }
        while self.heap_len < 2 {
            let node = if most < 2 {
                most += 1;
                most as usize
            } else {
                0
            };
            self.heap_len += 1;
            self.heap[self.heap_len] = node;
            self.tree(which)[node].count = 1;
            self.depth[node] = 0;
            self.best -= 1;
            self.fixed -= match which {
                Which::Letters => i64::from(self.t.fixed[node].len),
                Which::Distances => 5,
                Which::Lengths => 0,
            };
        }
        let most = most as usize;
        for n in (1..=self.heap_len / 2).rev() {
            self.sink(which, n);
        }
        let mut node = elems;
        loop {
            let n = self.heap[1];
            self.heap[1] = self.heap[self.heap_len];
            self.heap_len -= 1;
            self.sink(which, 1);
            let m = self.heap[1];
            self.heap_max -= 2;
            self.heap[self.heap_max + 1] = n;
            self.heap[self.heap_max] = m;
            let tree = self.tree(which);
            tree[node].count = tree[n].count.wrapping_add(tree[m].count);
            tree[n].len = node as u16;
            tree[m].len = node as u16;
            self.depth[node] = self.depth[n].max(self.depth[m]) + 1;
            self.heap[1] = node;
            node += 1;
            self.sink(which, 1);
            if self.heap_len < 2 {
                break;
            }
        }
        self.heap_max -= 1;
        self.heap[self.heap_max] = self.heap[1];
        let count = self.bit_lengths(which, most);
        codes(self.tree(which), most, &count);
        most
    }

    fn bit_lengths(&mut self, which: Which, most: usize) -> [u16; 16] {
        let (extra, base, longest): (&[u8], usize, usize) = match which {
            Which::Letters => (&EXTRA_L, LITERALS + 1, 15),
            Which::Distances => (&EXTRA_D, 0, 15),
            Which::Lengths => (&EXTRA_BL, 0, 7),
        };
        let mut count = [0u16; 16];
        let mut over = 0i32;
        let root = self.heap[self.heap_max];
        self.tree(which)[root].len = 0;
        let mut h = self.heap_max + 1;
        while h < HEAP {
            let n = self.heap[h];
            h += 1;
            let tree = self.tree(which);
            let mut bits = usize::from(tree[usize::from(tree[n].len)].len) + 1;
            if bits > longest {
                bits = longest;
                over += 1;
            }
            tree[n].len = bits as u16;
            if n > most {
                continue;
            }
            count[bits] += 1;
            let more = if n >= base {
                usize::from(extra[n - base])
            } else {
                0
            };
            let f = i64::from(tree[n].count);
            self.best += f * (bits + more) as i64;
            let fixed = match which {
                Which::Letters => usize::from(self.t.fixed[n].len),
                Which::Distances => 5,
                Which::Lengths => continue,
            };
            self.fixed += f * (fixed + more) as i64;
        }
        if over == 0 {
            return count;
        }
        while over > 0 {
            let mut bits = longest - 1;
            while count[bits] == 0 {
                bits -= 1;
            }
            count[bits] -= 1;
            count[bits + 1] += 2;
            count[longest] -= 1;
            over -= 2;
        }
        for bits in (1..=longest).rev() {
            let mut n = count[bits];
            while n != 0 {
                h -= 1;
                let m = self.heap[h];
                if m > most {
                    continue;
                }
                let tree = self.tree(which);
                if usize::from(tree[m].len) != bits {
                    let more = (bits as i64 - i64::from(tree[m].len)) * i64::from(tree[m].count);
                    tree[m].len = bits as u16;
                    self.best += more;
                }
                n -= 1;
            }
        }
        count
    }

    /// The runs of a tree's lengths; counts them, or sends them.
    fn runs(&mut self, which: Which, most: usize, send: bool) {
        let mut before = 0xFFFFu16;
        let mut next = self.tree(which)[0].len;
        let mut count = 0usize;
        let limits = |next: u16, now: Option<u16>| {
            if next == 0 {
                (138, 3)
            } else if now == Some(next) {
                (6, 3)
            } else {
                (7, 4)
            }
        };
        let (mut high, mut low) = limits(next, None);
        for n in 0..=most {
            let now = next;
            next = if n == most {
                0xFFFF
            } else {
                self.tree(which)[n + 1].len
            };
            count += 1;
            if count < high && now == next {
                continue;
            }
            let say = |s: &mut Self, code: usize, more: usize, bits: u32| {
                if send {
                    let node = s.lengths[code];
                    s.out.code(node);
                    s.out.put(more as u32, bits);
                } else {
                    s.lengths[code].count += 1;
                }
            };
            if count < low {
                for _ in 0..count {
                    say(self, usize::from(now), 0, 0);
                }
            } else if now != 0 {
                if now != before {
                    say(self, usize::from(now), 0, 0);
                    count -= 1;
                }
                say(self, 16, count.wrapping_sub(3) & 3, 2);
            } else if count <= 10 {
                say(self, 17, count - 3, 3);
            } else {
                say(self, 18, count - 11, 7);
            }
            count = 0;
            before = now;
            (high, low) = limits(next, Some(now));
        }
    }

    fn symbols(&mut self, fixed: bool) {
        let said = std::mem::take(&mut self.said);
        for &(dist, c) in &said {
            let letters: &[Node] = if fixed { &self.t.fixed } else { &self.letters };
            if dist == 0 {
                self.out.code(letters[usize::from(c)]);
                continue;
            }
            let code = usize::from(self.t.length[usize::from(c)]);
            self.out.code(letters[code + LITERALS + 1]);
            if EXTRA_L[code] != 0 {
                let more = u32::from(c) - u32::from(self.t.base_length[code]);
                self.out.put(more, u32::from(EXTRA_L[code]));
            }
            let dist = usize::from(dist) - 1;
            let code = self.t.distance(dist);
            let node = if fixed {
                self.t.fixed_distance[code]
            } else {
                self.distances[code]
            };
            self.out.code(node);
            if EXTRA_D[code] != 0 {
                let more = dist as u32 - u32::from(self.t.base_distance[code]);
                self.out.put(more, u32::from(EXTRA_D[code]));
            }
        }
        let end = if fixed {
            self.t.fixed[END]
        } else {
            self.letters[END]
        };
        self.out.code(end);
        self.said = said;
    }

    /// End a block. `plain`: its bytes, where the window still has them.
    fn flush(&mut self, plain: Option<&[u8]>, len: usize, last: bool) {
        let letters = self.build(Which::Letters);
        let distances = self.build(Which::Distances);
        self.runs(Which::Letters, letters, false);
        self.runs(Which::Distances, distances, false);
        self.build(Which::Lengths);
        let mut most = BL_CODES - 1;
        while most >= 3 && self.lengths[ORDER[most]].len == 0 {
            most -= 1;
        }
        self.best += 3 * (most as i64 + 1) + 14;
        let fixed = (self.fixed + 10) >> 3;
        let best = ((self.best + 10) >> 3).min(fixed);
        let tail = u32::from(last);
        match plain {
            Some(bytes) if len as i64 + 4 <= best => {
                self.out.put(tail, 3);
                self.out.align();
                for b in (len as u16)
                    .to_le_bytes()
                    .into_iter()
                    .chain((!(len as u16)).to_le_bytes())
                {
                    self.out.byte(b);
                }
                for &b in bytes {
                    self.out.byte(b);
                }
            }
            _ if fixed == best => {
                self.out.put(2 + tail, 3);
                self.symbols(true);
            }
            _ => {
                self.out.put(4 + tail, 3);
                self.out.put((letters + 1 - 257) as u32, 5);
                self.out.put(distances as u32, 5);
                self.out.put((most + 1 - 4) as u32, 4);
                for &k in &ORDER[..=most] {
                    let len = self.lengths[k].len;
                    self.out.put(u32::from(len), 3);
                }
                self.runs(Which::Letters, letters, true);
                self.runs(Which::Distances, distances, true);
                self.symbols(false);
            }
        }
        self.begin();
        if last {
            self.out.align();
        }
    }
}

struct Packer<'a> {
    trees: Trees<'a>,
    input: &'a [u8],
    read: usize,
    window: Vec<u8>,
    high: usize,
    prev: Vec<u16>,
    head: Vec<u16>,
    hash: usize,
    hash_mask: usize,
    hash_shift: u32,
    at: usize,
    ahead: usize,
    block: isize,
    match_start: usize,
    /// Good, lazy, nice, chain.
    set: (usize, usize, usize, usize),
}

impl Packer<'_> {
    #[inline]
    fn roll(&mut self, c: u8) {
        self.hash = (self.hash << self.hash_shift ^ usize::from(c)) & self.hash_mask;
    }

    /// Enter the string at `at`; gives the one before it with its hash.
    #[inline]
    fn insert(&mut self, at: usize) -> usize {
        self.roll(self.window[at + MIN_MATCH - 1]);
        let head = self.head[self.hash];
        self.prev[at & MASK] = head;
        self.head[self.hash] = at as u16;
        usize::from(head)
    }

    fn fill(&mut self) {
        loop {
            let mut more = 2 * WINDOW - self.ahead - self.at;
            if self.at >= WINDOW + MAX_DIST {
                self.window.copy_within(WINDOW..2 * WINDOW - more, 0);
                self.match_start = self.match_start.wrapping_sub(WINDOW);
                self.at -= WINDOW;
                self.block -= WINDOW as isize;
                for v in self.head.iter_mut().chain(&mut self.prev) {
                    *v = v.saturating_sub(WINDOW as u16);
                }
                more += WINDOW;
            }
            if self.read == self.input.len() {
                break;
            }
            let n = more.min(self.input.len() - self.read);
            let to = self.at + self.ahead;
            self.window[to..to + n].copy_from_slice(&self.input[self.read..self.read + n]);
            self.read += n;
            self.ahead += n;
            if self.ahead >= MIN_MATCH {
                self.hash = usize::from(self.window[self.at]);
                self.roll(self.window[self.at + 1]);
            }
            if self.ahead >= MIN_LOOKAHEAD || self.read == self.input.len() {
                break;
            }
        }
        // What was never written reads as nothing.
        let now = self.at + self.ahead;
        if self.high < 2 * WINDOW {
            let from = self.high.max(now);
            let to = (now + MAX_MATCH).min(2 * WINDOW);
            if from < to {
                self.window[from..to].fill(0);
                self.high = to;
            }
        }
    }

    fn longest(&mut self, mut found: usize, before: usize) -> usize {
        let (good, _, nice, mut chain) = self.set;
        if before >= good {
            chain >>= 2;
        }
        let nice = nice.min(self.ahead);
        let limit = self.at.saturating_sub(MAX_DIST);
        let mut best = before;
        let w = &self.window;
        let scan = &w[self.at..self.at + MAX_MATCH];
        loop {
            // The last bytes of a longer match first.
            if w[found + best] == scan[best]
                && w[found + best - 1] == scan[best - 1]
                && w[found] == scan[0]
                && w[found + 1] == scan[1]
            {
                let there = &w[found..found + MAX_MATCH];
                let len = 2 + there[2..]
                    .iter()
                    .zip(&scan[2..])
                    .take_while(|(a, b)| a == b)
                    .count();
                if len > best {
                    self.match_start = found;
                    best = len;
                    if len >= nice || len == MAX_MATCH {
                        break;
                    }
                }
            }
            found = usize::from(self.prev[found & MASK]);
            chain -= 1;
            if found <= limit || chain == 0 {
                break;
            }
        }
        best.min(self.ahead)
    }

    fn end_block(&mut self, last: bool) {
        let len = (self.at as isize - self.block) as usize;
        let plain = usize::try_from(self.block).ok().map(|b| b..b + len);
        self.trees.flush(plain.map(|r| &self.window[r]), len, last);
        self.block = self.at as isize;
    }

    /// Bytes wait for a match at once.
    fn fast(&mut self) {
        while !self.trees.out.wrong {
            if self.ahead < MIN_LOOKAHEAD {
                self.fill();
                if self.ahead == 0 {
                    break;
                }
            }
            let mut found = 0;
            if self.ahead >= MIN_MATCH {
                found = self.insert(self.at);
            }
            let mut len = 0;
            if found != 0 && self.at - found <= MAX_DIST {
                len = self.longest(found, MIN_MATCH - 1);
            }
            let full;
            if len >= MIN_MATCH {
                full = self
                    .trees
                    .matched(self.at - self.match_start, len - MIN_MATCH);
                self.ahead -= len;
                if len <= self.set.1 && self.ahead >= MIN_MATCH {
                    for _ in 1..len {
                        self.at += 1;
                        self.insert(self.at);
                    }
                    self.at += 1;
                } else {
                    self.at += len;
                    self.hash = usize::from(self.window[self.at]);
                    self.roll(self.window[self.at + 1]);
                }
            } else {
                full = self.trees.letter(self.window[self.at]);
                self.ahead -= 1;
                self.at += 1;
            }
            if full {
                self.end_block(false);
            }
        }
    }

    /// A match waits for a better one a byte later.
    fn slow(&mut self, filtered: bool) {
        let (mut len, mut waits) = (MIN_MATCH - 1, false);
        while !self.trees.out.wrong {
            if self.ahead < MIN_LOOKAHEAD {
                self.fill();
                if self.ahead == 0 {
                    break;
                }
            }
            let mut found = 0;
            if self.ahead >= MIN_MATCH {
                found = self.insert(self.at);
            }
            let (before, start) = (len, self.match_start);
            len = MIN_MATCH - 1;
            if found != 0 && before < self.set.1 && self.at - found <= MAX_DIST {
                len = self.longest(found, before);
                if len <= 5
                    && (filtered
                        || (len == MIN_MATCH && self.at.wrapping_sub(self.match_start) > TOO_FAR))
                {
                    len = MIN_MATCH - 1;
                }
            }
            if before >= MIN_MATCH && len <= before {
                let most = self.at + self.ahead - MIN_MATCH;
                let full = self.trees.matched(self.at - 1 - start, before - MIN_MATCH);
                self.ahead -= before - 1;
                for _ in 0..before - 2 {
                    self.at += 1;
                    if self.at <= most {
                        self.insert(self.at);
                    }
                }
                waits = false;
                len = MIN_MATCH - 1;
                self.at += 1;
                if full {
                    self.end_block(false);
                }
            } else if waits {
                if self.trees.letter(self.window[self.at - 1]) {
                    self.end_block(false);
                }
                self.at += 1;
                self.ahead -= 1;
            } else {
                waits = true;
                self.at += 1;
                self.ahead -= 1;
            }
        }
        if waits && self.at > 0 {
            self.trees.letter(self.window[self.at - 1]);
        }
    }

    /// Only runs of one byte.
    fn runs(&mut self) {
        while !self.trees.out.wrong {
            if self.ahead <= MAX_MATCH {
                self.fill();
                if self.ahead == 0 {
                    break;
                }
            }
            let mut len = 0;
            if self.ahead >= MIN_MATCH && self.at > 0 {
                let c = self.window[self.at - 1];
                len = self.window[self.at..self.at + MAX_MATCH]
                    .iter()
                    .take_while(|&&b| b == c)
                    .count()
                    .min(self.ahead);
            }
            let full = if len >= MIN_MATCH {
                self.ahead -= len;
                self.at += len;
                self.trees.matched(1, len - MIN_MATCH)
            } else {
                self.ahead -= 1;
                self.at += 1;
                self.trees.letter(self.window[self.at - 1])
            };
            if full {
                self.end_block(false);
            }
        }
    }
}

/// `input` packed the way zlib does it. With a `goal`, a stream and what it
/// says, the work ends where the result is no longer the goal, and only the
/// goal itself is given.
#[must_use]
pub fn pack(input: &[u8], way: Way, goal: Option<(&[u8], &[Word])>) -> Option<Vec<u8>> {
    if !(1..=9).contains(&way.level)
        || !(1..=9).contains(&way.memory)
        || !matches!(way.strategy, 0 | 1 | 3)
    {
        return None;
    }
    let bits = u32::from(way.memory) + 7;
    let (goal, words) = goal.map_or((None, &[][..]), |g| (Some(g.0), g.1));
    let mut p = Packer {
        trees: Trees {
            t: Tables::new(),
            letters: [Node::default(); HEAP],
            distances: [Node::default(); 2 * D_CODES + 1],
            lengths: [Node::default(); 2 * BL_CODES + 1],
            heap: [0; HEAP],
            heap_len: 0,
            heap_max: HEAP,
            depth: [0; HEAP],
            best: 0,
            fixed: 0,
            said: Vec::new(),
            goal: words,
            told: 0,
            room: (1 << (way.memory + 6)) - 1,
            out: Out {
                bytes: Vec::with_capacity(goal.map_or(input.len() / 2, <[u8]>::len) + 16),
                hold: 0,
                have: 0,
                goal,
                wrong: false,
            },
        },
        input,
        read: 0,
        // A few bytes more than the window: the search looks ahead.
        window: vec![0; 2 * WINDOW + MAX_MATCH + 2],
        high: 0,
        prev: vec![0; WINDOW],
        head: vec![0; 1 << bits],
        hash: 0,
        hash_mask: (1 << bits) - 1,
        hash_shift: bits.div_ceil(3),
        at: 0,
        ahead: 0,
        block: 0,
        match_start: 0,
        set: SETTINGS[usize::from(way.level)],
    };
    p.trees.begin();
    match (way.strategy, way.level) {
        (3, _) => p.runs(),
        (_, 1..=3) => p.fast(),
        (s, _) => p.slow(s == 1),
    }
    if p.trees.out.wrong {
        return None;
    }
    p.end_block(true);
    let out = p.trees.out;
    match goal {
        Some(g) if out.wrong || out.bytes.len() != g.len() => None,
        _ => Some(out.bytes),
    }
}

/// How zlib was asked for a stream, where it was zlib. The ways that are most
/// used come first; one that is not it mostly ends within a few words.
#[must_use]
pub fn find(told: &Told, packed: &[u8]) -> Option<Way> {
    let packed = packed.get(..told.used)?;
    let goal = Some((packed, told.said.as_slice()));
    for strategy in [0, 1, 3] {
        for level in [6, 9, 1, 5, 4, 3, 2, 8, 7] {
            for memory in [8, 9] {
                let way = Way {
                    level,
                    memory,
                    strategy,
                };
                if pack(&told.plain, way, goal).is_some() {
                    return Some(way);
                }
            }
        }
    }
    None
}

/// Bits of a stream, the lowest first; zeros past its end.
struct Bits<'a> {
    bytes: &'a [u8],
    at: usize,
    hold: u64,
    have: u32,
}

impl Bits<'_> {
    /// At least 48 bits are at hand.
    #[inline]
    fn fill(&mut self) {
        while self.have <= 56 {
            let b = self.bytes.get(self.at).map_or(0, |&b| u64::from(b));
            self.hold |= b << self.have;
            self.at += 1;
            self.have += 8;
        }
    }
    #[inline]
    fn take(&mut self, n: u8) -> usize {
        let v = self.hold & ((1 << n) - 1);
        self.hold >>= n;
        self.have -= u32::from(n);
        v as usize
    }
    /// The first byte no block has used.
    const fn byte(&self) -> usize {
        self.at - self.have as usize / 8
    }
}

/// The symbols of a tree by the next bits: a symbol and its length.
struct Symbols {
    of: Vec<(u16, u8)>,
    bits: u8,
}

impl Symbols {
    fn new(lens: &[u8]) -> Option<Self> {
        let bits = *lens.iter().max()?;
        let mut count = [0u32; 16];
        for &l in lens {
            count[usize::from(l)] += u32::from(l > 0);
        }
        let (mut next, mut code) = ([0u32; 17], 0u32);
        for l in 1..=usize::from(bits) {
            next[l] = code;
            code += count[l];
            if code > 1 << l {
                return None;
            }
            code <<= 1;
        }
        let mut of = vec![(0, 0); 1 << bits];
        for (n, &l) in lens.iter().enumerate().filter(|l| *l.1 > 0) {
            let first = usize::from(reversed(next[usize::from(l)], u32::from(l)));
            next[usize::from(l)] += 1;
            for i in (first..of.len()).step_by(1 << l) {
                of[i] = (n as u16, l);
            }
        }
        Some(Self { of, bits })
    }
    #[inline]
    fn read(&self, bits: &mut Bits<'_>) -> Option<usize> {
        let (symbol, len) = self.of[(bits.hold & ((1 << self.bits) - 1)) as usize];
        bits.take(len);
        (len > 0).then_some(usize::from(symbol))
    }
}

/// So many words tell one way from another.
const MOST_WORDS: usize = 1 << 20;

/// What a deflate stream says.
#[derive(Debug, Clone, Default)]
pub struct Told {
    /// The bytes it stands for.
    pub plain: Vec<u8>,
    /// Its first words, up to the first block that only holds bytes.
    pub said: Vec<Word>,
    /// Bytes of the stream.
    pub used: usize,
}

/// Read the deflate stream `packed` starts with, of at most `room` bytes.
/// `None` for what is none.
#[must_use]
pub fn unpack(packed: &[u8], room: usize) -> Option<Told> {
    let t = Tables::new();
    let mut bits = Bits {
        bytes: packed,
        at: 0,
        hold: 0,
        have: 0,
    };
    let mut out = Told::default();
    let mut words = true;
    loop {
        bits.fill();
        let last = bits.take(1) == 1;
        let (letters, distances) = match bits.take(2) {
            0 => {
                words = false;
                let at = bits.byte();
                let head = packed.get(at..at + 4)?;
                let len = usize::from(u16::from_le_bytes([head[0], head[1]]));
                if len != usize::from(!u16::from_le_bytes([head[2], head[3]])) {
                    return None;
                }
                out.plain
                    .extend_from_slice(packed.get(at + 4..at + 4 + len)?);
                (bits.at, bits.hold, bits.have) = (at + 4 + len, 0, 0);
                if out.plain.len() > room {
                    return None;
                }
                if last {
                    break;
                }
                continue;
            }
            1 => {
                let lens = t.fixed.map(|n| n.len as u8);
                (Symbols::new(&lens)?, Symbols::new(&[5; 32])?)
            }
            2 => {
                let n = (bits.take(5) + 257, bits.take(5) + 1, bits.take(4) + 4);
                let mut own = [0u8; BL_CODES];
                for &k in &ORDER[..n.2] {
                    bits.fill();
                    own[k] = bits.take(3) as u8;
                }
                let own = Symbols::new(&own)?;
                let mut lens = Vec::with_capacity(320);
                while lens.len() < n.0 + n.1 {
                    bits.fill();
                    let (len, count) = match own.read(&mut bits)? {
                        16 => (*lens.last()?, 3 + bits.take(2)),
                        17 => (0, 3 + bits.take(3)),
                        18 => (0, 11 + bits.take(7)),
                        len => (len as u8, 1),
                    };
                    lens.resize(lens.len() + count, len);
                }
                if lens.len() > n.0 + n.1 {
                    return None;
                }
                let (letters, distances) = lens.split_at(n.0);
                (Symbols::new(letters)?, Symbols::new(distances)?)
            }
            _ => return None,
        };
        loop {
            bits.fill();
            let symbol = letters.read(&mut bits)?;
            if symbol < END {
                out.plain.push(symbol as u8);
                if words {
                    out.said.push((0, symbol as u8));
                    words = out.said.len() < MOST_WORDS;
                }
            } else if symbol == END {
                break;
            } else {
                let code = symbol - LITERALS - 1;
                let more = bits.take(*EXTRA_L.get(code)?);
                let len = match code {
                    28 => MAX_MATCH - MIN_MATCH,
                    _ => usize::from(t.base_length[code]) + more,
                };
                let code = distances.read(&mut bits)?;
                let dist = usize::from(*t.base_distance.get(code)?) + 1;
                let dist = dist + bits.take(EXTRA_D[code]);
                let from = out.plain.len().checked_sub(dist)?;
                for i in from..from + len + MIN_MATCH {
                    out.plain.push(out.plain[i]);
                }
                if words {
                    out.said.push((dist as u16, len as u8));
                    words = out.said.len() < MOST_WORDS;
                }
            }
            if out.plain.len() > room || bits.byte() > packed.len() {
                return None;
            }
        }
        if last {
            break;
        }
    }
    out.used = bits.byte();
    (out.used <= packed.len()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(n: usize) -> Vec<u8> {
        let mut x = 5u32;
        let mut out = Vec::new();
        while out.len() < n {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let words = ["scene", "stream", "the", "zlib", "0123", "<w:t>"];
            out.extend_from_slice(words[(x >> 16) as usize % 6].as_bytes());
            out.push((x >> 24) as u8 & 63 | 32);
        }
        out
    }

    #[test]
    fn every_way_is_found_again() {
        for n in [0, 1, 2, 3, 300, 90_000] {
            let plain = text(n);
            for level in 1..=9 {
                for (memory, strategy) in [(8, 0), (9, 0), (8, 1), (9, 3)] {
                    let way = Way {
                        level,
                        memory,
                        strategy,
                    };
                    let packed = pack(&plain, way, None).unwrap();
                    // What lies behind a stream is not its own.
                    let more = [&packed[..], b"PK\x01\x02"].concat();
                    let told = unpack(&more, 1 << 20).unwrap();
                    assert!(told.plain == plain && told.used == packed.len());
                    let found = find(&told, &more).unwrap();
                    assert_eq!(Way::of(&found.notes()), Some(found));
                    assert_eq!(pack(&plain, found, None).unwrap(), packed);
                }
            }
        }
    }

    #[test]
    fn hurt_streams_are_refused_or_read() {
        let plain = text(20_000);
        let way = Way {
            level: 6,
            memory: 8,
            strategy: 0,
        };
        let packed = pack(&plain, way, None).unwrap();
        let mut x = 9u32;
        for _ in 0..4_000 {
            let mut hurt = packed.clone();
            for _ in 0..1 + x % 3 {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                let at = (x >> 8) as usize % hurt.len();
                hurt[at] ^= 1 << (x >> 5 & 7);
            }
            hurt.truncate(1 + (x >> 4) as usize % (2 * packed.len()));
            if let Some(told) = unpack(&hurt, 1 << 16) {
                assert!(told.plain.len() <= 1 << 16 && told.used <= hurt.len());
                if let Some(way) = find(&told, &hurt) {
                    let again = pack(&told.plain, way, None).unwrap();
                    assert_eq!(again, hurt[..told.used]);
                }
            }
        }
        // More than there is room for.
        assert!(unpack(&packed, 19_999).is_none());
    }
}
