//! The one line: everything a person sends goes through here.
//!
//! A caller seals its bytes and names their class. The line picks the way
//! (the room, a direct link, a relay, in that order), the turn, and the
//! speed; it lists every piece in the hour before it leaves, and it pays the
//! relay when one carries. No other module of a client holds a connection
//! that sends a user's bytes.

use crate::hours::Hours;
use crate::Hash;
use bud_core::hash::hash_fields_bytes;
use bud_core::lane::{LEAF_APP, LEAF_CALL_SECOND, LEAF_ENVELOPE, LEAF_OBJECT};
use std::collections::{BTreeMap, VecDeque};

/// What the bytes are, in the order they leave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    /// A call's voice.
    Voice,
    /// A call's picture.
    Video,
    /// A message, a notice, an application's record.
    Message,
    /// A file, a photo, a film, a recording.
    File,
    /// A whole device's backup, and what keeps two devices alike.
    Backup,
}

impl Class {
    /// Every class, the first to leave first.
    pub const ALL: [Self; 5] = [
        Self::Voice,
        Self::Video,
        Self::Message,
        Self::File,
        Self::Backup,
    ];

    const fn place(self) -> usize {
        match self {
            Self::Voice => 0,
            Self::Video => 1,
            Self::Message => 2,
            Self::File => 3,
            Self::Backup => 4,
        }
    }

    /// Whether it is a call's: listed by the second, and never waits.
    const fn is_live(self) -> bool {
        matches!(self, Self::Voice | Self::Video)
    }
}

/// How two devices reach each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Way {
    /// The same room, or a Garden: no bill.
    Room,
    /// One device to the other: no bill.
    Direct,
    /// Over a relay, which is paid by the byte.
    Relay,
}

impl Way {
    /// Every way, the first to try first.
    pub const ALL: [Self; 3] = [Self::Room, Self::Direct, Self::Relay];

    /// What the screen says.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Room => "the same room",
            Self::Direct => "direct",
            Self::Relay => "over a relay",
        }
    }
}

/// Why bytes did not leave.
///
/// Convenience: the refusal of `Line`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LineError {
    /// No way reaches the other device now.
    #[error("the other device cannot be reached")]
    NoWay,
    /// The hour lists no more pieces.
    #[error("the hour is full")]
    Hour,
    /// The relay wants the key of the next step.
    #[error("the relay waits for the next step's key")]
    Unpaid,
    /// The way took the bytes and failed.
    #[error("the way failed: {0}")]
    Broken(String),
}

/// A connection of one way. The line owns it.
///
/// WIRING: an app implements it over its radio, its local network and its
/// relay.
pub trait Carrier {
    /// Whether it reaches the other device now.
    fn reaches(&self) -> bool;
    /// Sends sealed bytes.
    ///
    /// # Errors
    ///
    /// [`LineError::Unpaid`] when a relay is owed first, and
    /// [`LineError::Broken`].
    fn send(&mut self, class: Class, sealed: &[u8]) -> Result<(), LineError>;
}

/// Something sealed that waits for its turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parcel {
    /// What it is.
    pub class: Class,
    /// Which call, circle, file or application it belongs to.
    pub stream: [u8; 16],
    /// Whether an application sends it.
    pub app: bool,
    /// The sealed bytes.
    pub sealed: Vec<u8>,
}

/// Bytes of a live second not listed yet.
struct Second {
    at: u64,
    bytes: u64,
    digest: Hash,
}

impl Second {
    fn take(&mut self, sealed: &[u8]) {
        self.bytes = self.bytes.saturating_add(sealed.len() as u64);
        self.digest = second_digest(&self.digest, sealed);
    }
}

/// The digest of a second of a call after one more packet. Both ends reach
/// the same one, so the leaf of the receiver shows that it arrived.
#[must_use]
pub fn second_digest(before: &Hash, packet: &[u8]) -> Hash {
    hash_fields_bytes(&[b"BDLM_CALL_SECOND_V1", before, packet])
}

pub use bud_core::lane::piece_digest;

/// The share of a second one parcel of a backup may take while a call runs.
const SLICE_MS: u64 = 20;
/// The least a line is taken to carry before it is measured, bytes a second.
const LEAST_SPEED: u64 = 16 * 1024;
/// How long after its last packet a call is over for the line.
const CALL_IDLE_MS: u64 = 2_000;

/// How fast the way is and how much of it calls take.
#[derive(Debug, Clone, Copy)]
struct Speed {
    /// Bytes a second the way was measured at.
    line: u64,
    /// Bytes a second of live packets.
    live: u64,
    /// The last live packet.
    live_at: Option<u64>,
    second: u64,
    in_second: u64,
}

impl Speed {
    fn packet(&mut self, now: u64, bytes: u64) {
        let second = now / 1_000;
        if second != self.second {
            // The larger of the last second and a slow fall from the peak:
            // a pause between two words does not hand the line away.
            self.live = self.in_second.max(self.live - self.live / 4);
            (self.second, self.in_second) = (second, 0);
        }
        self.in_second = self.in_second.saturating_add(bytes);
        self.live = self.live.max(self.in_second);
        self.live_at = Some(now);
    }

    fn in_call(&self, now: u64) -> bool {
        self.live_at
            .is_some_and(|at| now.saturating_sub(at) < CALL_IDLE_MS)
    }

    /// What a backup may take each second beside the calls: a fifth of the
    /// line is never given away.
    fn spare(&self) -> u64 {
        (self.line - self.line / 5).saturating_sub(self.live)
    }
}

/// A device's line to one other device or service.
pub struct Line<C> {
    ways: BTreeMap<Way, C>,
    waiting: [VecDeque<Parcel>; 5],
    speed: Speed,
    /// When the next piece of a backup may leave.
    bulk_from: u64,
    seconds: BTreeMap<([u8; 16], bool), Second>,
}

impl<C: Carrier> Default for Line<C> {
    fn default() -> Self {
        Self {
            ways: BTreeMap::new(),
            waiting: core::array::from_fn(|_| VecDeque::new()),
            speed: Speed {
                line: LEAST_SPEED,
                live: 0,
                live_at: None,
                second: 0,
                in_second: 0,
            },
            bulk_from: 0,
            seconds: BTreeMap::new(),
        }
    }
}

/// What left, and by which way.
///
/// Convenience: what a step of `Line` sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Left {
    /// The class.
    pub class: Class,
    /// The way.
    pub way: Way,
    /// The bytes.
    pub bytes: u64,
}

impl<C: Carrier> Line<C> {
    /// Gives the line a way to use, in the place of the one it had.
    pub fn connect(&mut self, way: Way, carrier: C) {
        self.ways.insert(way, carrier);
    }

    /// The way the next bytes go.
    #[must_use]
    pub fn way(&self) -> Option<Way> {
        self.ways
            .iter()
            .find(|(_, carrier)| carrier.reaches())
            .map(|(way, _)| *way)
    }

    /// A measure of the way: `bytes` took `ms`.
    ///
    /// WIRING: a `Carrier` of an app reports what it measured.
    pub fn measured(&mut self, bytes: u64, ms: u64) {
        let now = bytes.saturating_mul(1_000) / ms.max(1);
        // Falls at once and rises slowly: a call must not wait for the line
        // to find out that it has narrowed.
        self.speed.line = if now < self.speed.line {
            now
        } else {
            self.speed.line + (now - self.speed.line) / 4
        }
        .max(LEAST_SPEED);
    }

    /// Puts sealed bytes in their queue.
    pub fn offer(&mut self, parcel: Parcel) {
        if let Some(queue) = self.waiting.get_mut(parcel.class.place()) {
            queue.push_back(parcel);
        }
    }

    /// The bytes that wait.
    #[must_use]
    pub fn waiting(&self) -> usize {
        self.waiting.iter().flatten().map(|p| p.sealed.len()).sum()
    }

    /// Drops the pictures that wait: a call keeps its voice and its newest
    /// picture.
    ///
    /// WIRING: a call screen drops the pictures that wait when a newer one is
    /// ready.
    pub fn drop_video(&mut self) -> usize {
        self.waiting
            .get_mut(Class::Video.place())
            .map_or(0, |queue| {
                let gone = queue.len();
                queue.clear();
                gone
            })
    }

    /// The class whose turn it is at `now` milliseconds.
    fn turn(&self, now: u64) -> Option<Class> {
        let first = Class::ALL.into_iter().find(|class| {
            self.waiting
                .get(class.place())
                .is_some_and(|queue| !queue.is_empty())
        })?;
        let bulk = matches!(first, Class::File | Class::Backup);
        if bulk && self.speed.in_call(now) && now < self.bulk_from {
            return None;
        }
        Some(first)
    }

    /// Bytes one parcel of a file or a backup should have: small enough that
    /// a voice packet which comes behind it waits [`SLICE_MS`] at most.
    #[must_use]
    pub fn slice(&self, now: u64) -> usize {
        if self.speed.in_call(now) {
            usize::try_from((self.speed.line * SLICE_MS / 1_000).max(1_024)).unwrap_or(usize::MAX)
        } else {
            1 << 20
        }
    }

    /// Sends what has its turn. `hour` is the running hour of the network.
    /// `None` when nothing may leave now.
    ///
    /// # Errors
    ///
    /// [`LineError`]; the parcel keeps its place and its leaf is listed
    /// only once.
    pub fn send(
        &mut self,
        hours: &mut Hours,
        hour: u32,
        now: u64,
    ) -> Result<Option<Left>, LineError> {
        self.end_seconds(hours, hour, now)?;
        let Some(class) = self.turn(now) else {
            return Ok(None);
        };
        let way = self.way().ok_or(LineError::NoWay)?;
        let queue = self
            .waiting
            .get_mut(class.place())
            .ok_or(LineError::NoWay)?;
        let Some(parcel) = queue.front() else {
            return Ok(None);
        };
        if !hours.is_open(hour) {
            return Err(LineError::Hour);
        }
        let carrier = self.ways.get_mut(&way).ok_or(LineError::NoWay)?;
        carrier.send(class, &parcel.sealed)?;
        let bytes = parcel.sealed.len() as u64;
        if class.is_live() {
            self.seconds
                .entry((parcel.stream, class == Class::Voice))
                .or_insert(Second {
                    at: now / 1_000,
                    bytes: 0,
                    digest: [0; 32],
                })
                .take(&parcel.sealed);
            self.speed.packet(now, bytes);
        } else {
            let kind = match (parcel.app, class) {
                (true, _) => LEAF_APP,
                (false, Class::Message) => LEAF_ENVELOPE,
                (false, _) => LEAF_OBJECT,
            };
            hours
                .list(
                    hour,
                    kind,
                    parcel.stream,
                    bytes,
                    piece_digest(&parcel.sealed),
                )
                .ok_or(LineError::Hour)?;
            if matches!(class, Class::File | Class::Backup) {
                let spare = self.speed.spare().max(LEAST_SPEED / 8);
                self.bulk_from = now.saturating_add(bytes.saturating_mul(1_000).div_ceil(spare));
            }
        }
        queue.pop_front();
        Ok(Some(Left { class, way, bytes }))
    }

    /// Lists the seconds of a call that are over.
    fn end_seconds(&mut self, hours: &mut Hours, hour: u32, now: u64) -> Result<(), LineError> {
        let over: Vec<_> = self
            .seconds
            .iter()
            .filter(|(_, s)| s.at < now / 1_000)
            .map(|(key, _)| *key)
            .collect();
        for key in over {
            if let Some(s) = self.seconds.remove(&key) {
                hours
                    .list(hour, LEAF_CALL_SECOND, key.0, s.bytes, s.digest)
                    .ok_or(LineError::Hour)?;
            }
        }
        Ok(())
    }

    /// Lists what is left of a call before its hour is closed.
    ///
    /// # Errors
    ///
    /// [`LineError::Hour`] when the hour is closed already.
    ///
    /// WIRING: an app lists the last seconds of a call with it before it
    /// closes the hour.
    pub fn end_hour(&mut self, hours: &mut Hours, hour: u32) -> Result<(), LineError> {
        self.end_seconds(hours, hour, u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    #[derive(Clone, Default)]
    struct Wire {
        up: Rc<Cell<bool>>,
        sent: Rc<RefCell<Vec<(Class, usize)>>>,
    }

    impl Wire {
        fn new(up: bool) -> Self {
            let wire = Self::default();
            wire.up.set(up);
            wire
        }
    }

    impl Carrier for Wire {
        fn reaches(&self) -> bool {
            self.up.get()
        }
        fn send(&mut self, class: Class, sealed: &[u8]) -> Result<(), LineError> {
            self.sent.borrow_mut().push((class, sealed.len()));
            Ok(())
        }
    }

    fn parcel(class: Class, len: usize) -> Parcel {
        Parcel {
            class,
            stream: [class.place() as u8; 16],
            app: false,
            sealed: vec![7; len],
        }
    }

    #[test]
    fn a_newer_picture_drops_the_waiting_ones_and_no_sound() {
        let mut line: Line<Wire> = Line::default();
        for class in [Class::Video, Class::Voice, Class::Video] {
            line.offer(parcel(class, 100));
        }
        assert_eq!(line.drop_video(), 2);
        assert_eq!(line.drop_video(), 0);
        assert_eq!(line.waiting[Class::Voice.place()].len(), 1);
    }

    #[test]
    fn a_backup_never_delays_a_voice_packet() {
        let (mut line, mut hours) = (Line::default(), Hours::default());
        let wire = Wire::new(true);
        line.connect(Way::Direct, wire.clone());
        // Two megabits a second.
        for _ in 0..40 {
            line.measured(250_000, 1_000);
        }
        let mut backup = 0u64;
        for now in 0..10_000u64 {
            if now % 60 == 0 {
                line.offer(parcel(Class::Voice, 261));
            }
            if line.waiting() < 1_000 {
                line.offer(parcel(Class::Backup, line.slice(now)));
            }
            while let Some(left) = line.send(&mut hours, 1, now).unwrap() {
                if left.class == Class::Backup {
                    backup += left.bytes;
                    // It is gone within the slice a voice packet may wait.
                    assert!(left.bytes * 1_000 / 250_000 <= SLICE_MS || now < 60);
                }
                if left.class == Class::Voice {
                    assert_eq!(now % 60, 0, "a voice packet leaves at once");
                }
            }
        }
        // It still uses what the call leaves, and never the line's last fifth.
        let limit = 10 * (250_000 - 50_000);
        assert!(backup > limit / 2, "{backup}");
        assert!(backup <= limit, "{backup}");
    }

    #[test]
    fn the_line_prefers_the_room_over_the_relay() {
        let (mut line, mut hours) = (Line::default(), Hours::default());
        let (room, direct, relay) = (Wire::new(true), Wire::new(true), Wire::new(true));
        line.connect(Way::Relay, relay.clone());
        line.connect(Way::Room, room.clone());
        line.connect(Way::Direct, direct.clone());
        for (up, way) in [
            ([true, true, true], Some(Way::Room)),
            ([false, true, true], Some(Way::Direct)),
            ([false, false, true], Some(Way::Relay)),
            ([false, false, false], None),
        ] {
            for (wire, up) in [&room, &direct, &relay].into_iter().zip(up) {
                wire.up.set(up);
            }
            assert_eq!(line.way(), way);
            line.offer(parcel(Class::Message, 10));
            match (way, line.send(&mut hours, 1, 0)) {
                (Some(way), Ok(Some(left))) => assert_eq!(left.way, way),
                (None, Err(LineError::NoWay)) => assert_eq!(line.waiting(), 10),
                other => panic!("{other:?}"),
            }
        }
        for wire in [room, direct, relay] {
            assert_eq!(wire.sent.borrow().len(), 1);
        }
    }

    #[test]
    fn every_byte_sent_is_under_a_leaf() {
        let (mut line, mut hours) = (Line::default(), Hours::default());
        line.connect(Way::Room, Wire::new(true));
        let mut sent = 0;
        for now in 0..5_000u64 {
            match now % 100 {
                0 => line.offer(parcel(Class::Voice, 261)),
                10 => line.offer(parcel(Class::Video, 1_045)),
                20 => line.offer(parcel(Class::Message, 300)),
                30 => line.offer(parcel(Class::File, 2_000)),
                _ => {}
            }
            while let Some(left) = line.send(&mut hours, 4, now).unwrap() {
                sent += left.bytes;
            }
        }
        for now in 5_000..60_000 {
            while let Some(left) = line.send(&mut hours, 4, now).unwrap() {
                sent += left.bytes;
            }
        }
        line.end_hour(&mut hours, 4).unwrap();
        assert_eq!(line.waiting(), 0);
        let pieces = hours.pieces(4);
        assert_eq!(pieces.iter().map(|p| p.bytes).sum::<u64>(), sent);
        assert_eq!(sent, 50 * (261 + 1_045 + 300 + 2_000));
        // A second of a call is one leaf for its voice and one for its
        // picture.
        let seconds = pieces.iter().filter(|p| p.kind == LEAF_CALL_SECOND);
        assert_eq!(seconds.count(), 10);
        // The receiver reaches the same leaf from what arrived.
        let digest = (0..10).fold([0; 32], |d, _| second_digest(&d, &[7; 261]));
        assert!(hours.find(&digest).is_some());
        hours.close(4);
        line.offer(parcel(Class::Message, 1));
        assert_eq!(line.send(&mut hours, 4, 60_000), Err(LineError::Hour));
    }

    /// The clients of this repository open no connection of their own.
    #[test]
    fn no_other_module_sends_user_bytes() {
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let clients = ["bud-circle", "bud-call", "bud-sync", "bud-app"];
        let doors = [
            "TcpStream",
            "UdpSocket",
            "UnixStream",
            "libp2p",
            "reqwest",
            "hyper::",
            "quinn",
            "WebSocket",
        ];
        let mut read = 0;
        for name in clients {
            let mut open = vec![crates.join(name).join("src")];
            while let Some(dir) = open.pop() {
                for entry in std::fs::read_dir(&dir).unwrap() {
                    let path = entry.unwrap().path();
                    if path.is_dir() {
                        open.push(path);
                        continue;
                    }
                    let text = std::fs::read_to_string(&path).unwrap();
                    read += 1;
                    // The page of an app on this device is answered here, and
                    // to this device alone.
                    let local = path.ends_with("bud-app/src/http.rs")
                        && text.contains("ip().is_loopback()")
                        && text.contains("TcpListener::bind((\"127.0.0.1\", port))")
                        && text.matches("TcpListener::bind").count() == 1
                        && !text.contains("TcpStream::connect");
                    for door in doors {
                        if local && door == "TcpStream" {
                            continue;
                        }
                        assert!(!text.contains(door), "{} uses {door}", path.display());
                    }
                }
            }
        }
        assert!(read >= clients.len());
    }
}
