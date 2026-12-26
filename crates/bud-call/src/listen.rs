//! The receiving half: packets open once, are put in order in a buffer of 80
//! to 200 ms, and what is lost is passed over.

use crate::talk::{CallSecret, Picture, Report, CONTROL_STREAM, VIDEO_STREAM, VOICE_STREAM};
use crate::wire::Unit;
use crate::CallError;
use bud_core::call::{join_video, CallStream, VOICE};
use std::collections::BTreeMap;

/// The least and the most the buffer waits, milliseconds.
pub const WAIT_MS: (u64, u64) = (80, 200);
/// How often a receiver reports.
pub const REPORT_MS: u64 = 250;
/// The milliseconds of one voice packet.
pub const VOICE_MS: u64 = 60;
/// Units one sender may have waiting: more than the buffer's time holds.
const MAX_WAITING: usize = 64;

/// What a unit was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Came {
    /// Voice, now in the buffer.
    Voice,
    /// A picture, now in the buffer.
    Picture,
    /// A report on what the seat sent.
    Report {
        /// Whom it is about.
        about: u16,
        /// The report.
        report: Report,
    },
}

/// What comes out of the buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    /// 60 ms of voice.
    Voice(Vec<u8>),
    /// 60 ms that did not come: the decoder fills them.
    Gap,
    /// A picture, byte for byte what the encoder gave.
    Picture(Picture),
}

/// One sender as this device hears it.
struct Ear {
    voice: CallStream,
    video: CallStream,
    control: CallStream,
    /// Voice by number, with the time it came.
    sounds: BTreeMap<u32, (u64, Vec<u8>)>,
    /// The next voice packet to play.
    next_sound: Option<u32>,
    pictures: BTreeMap<u32, (u64, Picture)>,
    next_picture: u32,
    /// Whether what is shown stands on a whole key picture.
    whole: bool,
    /// Pictures that came and those that did not since the last report.
    came: u32,
    missed: u32,
    bytes: u64,
    /// The smallest difference between arrival and capture, and how far
    /// above it the last pictures were.
    fastest: Option<i64>,
    late: u64,
    wait: u64,
    reported: u64,
}

impl Ear {
    fn new(secret: &CallSecret, seat: u16, session: &[u8; 8], now: u64) -> Self {
        Self {
            voice: secret.stream(seat, session, VOICE_STREAM),
            video: secret.stream(seat, session, VIDEO_STREAM),
            control: secret.stream(seat, session, CONTROL_STREAM),
            sounds: BTreeMap::new(),
            next_sound: None,
            pictures: BTreeMap::new(),
            next_picture: 0,
            whole: false,
            came: 0,
            missed: 0,
            bytes: 0,
            fastest: None,
            late: 0,
            wait: WAIT_MS.0,
            reported: now,
        }
    }

    /// Learns how unsteady the way is from one more capture time.
    fn timed(&mut self, sent_ms: u64, now: u64) {
        let took = i64::try_from(now)
            .unwrap_or(i64::MAX)
            .saturating_sub(i64::try_from(sent_ms).unwrap_or(i64::MAX));
        let fastest = self.fastest.map_or(took, |f| f.min(took));
        self.fastest = Some(fastest);
        let late = u64::try_from(took.saturating_sub(fastest)).unwrap_or(0);
        // Rises at once, falls by a sixteenth: one slow packet is a warning.
        self.late = late.max(self.late - self.late / 16);
        self.wait = (self.late + VOICE_MS).clamp(WAIT_MS.0, WAIT_MS.1);
    }

    fn take(&mut self, unit: &Unit, now: u64) -> Result<Came, CallError> {
        let first = unit.packets.first().ok_or(CallError::Shape)?;
        let size: usize = unit.packets.iter().map(Vec::len).sum();
        let came = match first.first() {
            Some(&VOICE_STREAM) => {
                let (number, sound) = self.voice.open(first)?;
                if sound.len() != VOICE {
                    return Err(CallError::Shape);
                }
                self.timed(u64::from(number) * VOICE_MS, now);
                if self.next_sound.is_none_or(|next| number >= next)
                    && self.sounds.len() < MAX_WAITING
                {
                    self.sounds.insert(number, (now, sound));
                }
                Came::Voice
            }
            Some(&VIDEO_STREAM) => {
                let mut parts = Vec::with_capacity(unit.packets.len());
                let mut last: Option<u32> = None;
                for packet in &unit.packets {
                    let (number, part) = self.video.open(packet)?;
                    // The packets of one picture follow each other.
                    if last.is_some_and(|l| l.checked_add(1) != Some(number)) {
                        return Err(CallError::Shape);
                    }
                    last = Some(number);
                    parts.push(part);
                }
                let picture = Picture::decode(&join_video(&parts)?)?;
                if picture.index >= self.next_picture && self.pictures.len() < MAX_WAITING {
                    self.pictures.insert(picture.index, (now, picture));
                }
                Came::Picture
            }
            Some(&CONTROL_STREAM) => {
                let (_, plain) = self.control.open(first)?;
                let (about, report) = plain.split_first_chunk::<2>().ok_or(CallError::Shape)?;
                Came::Report {
                    about: u16::from_le_bytes(*about),
                    report: Report::decode(report)?,
                }
            }
            _ => return Err(CallError::Shape),
        };
        self.bytes = self.bytes.saturating_add(size as u64);
        Ok(came)
    }

    fn sounds(&mut self, now: u64, out: &mut Vec<Out>) {
        while let Some((&number, (at, _))) = self.sounds.first_key_value() {
            let next = *self.next_sound.get_or_insert(number);
            let due = now >= at.saturating_add(self.wait);
            if number != next && !due {
                break;
            }
            if number == next && !due && self.sounds.len() < 2 && now < at + WAIT_MS.0 {
                break;
            }
            // Gaps longer than the buffer are silence, not a row of guesses.
            let gap = number.saturating_sub(next).min(4);
            out.extend((0..gap).map(|_| Out::Gap));
            if let Some((_, (_, sound))) = self.sounds.pop_first() {
                out.push(Out::Voice(sound));
            }
            self.next_sound = number.checked_add(1);
        }
    }

    fn pictures(&mut self, now: u64, out: &mut Vec<Out>) {
        while let Some((&index, (at, picture))) = self.pictures.first_key_value() {
            if index != self.next_picture && now < at.saturating_add(self.wait) {
                break;
            }
            let missed = index.saturating_sub(self.next_picture);
            self.missed = self.missed.saturating_add(missed);
            self.came = self.came.saturating_add(1);
            self.next_picture = index.saturating_add(1);
            // A difference to a picture that never came shows nothing true.
            self.whole = picture.key || (self.whole && missed == 0);
            let Some((_, (_, picture))) = self.pictures.pop_first() else {
                break;
            };
            if self.whole {
                out.push(Out::Picture(picture));
            }
        }
    }

    fn report(&mut self, now: u64) -> Option<Report> {
        let since = now.saturating_sub(self.reported);
        if since < REPORT_MS {
            return None;
        }
        let all = u64::from(self.came).saturating_add(u64::from(self.missed));
        let lost = (u64::from(self.missed) * 1_000)
            .checked_div(all)
            .unwrap_or(0);
        let report = Report {
            lost_per_mille: u16::try_from(lost).unwrap_or(1_000),
            late_ms: u16::try_from(self.late).unwrap_or(u16::MAX),
            bytes_a_second: u32::try_from(self.bytes.saturating_mul(1_000) / since)
                .unwrap_or(u32::MAX),
            wants_key: all > 0 && !self.whole,
        };
        (self.came, self.missed, self.bytes, self.reported) = (0, 0, 0, now);
        Some(report)
    }
}

/// The receiving half of a call.
pub struct Listener {
    secret: CallSecret,
    ears: BTreeMap<(u16, [u8; 8]), Ear>,
    /// The seats that take part: a unit from another is refused before a
    /// key is made for it.
    seats: Vec<u16>,
}

/// Sessions of one seat a call holds: the running one and the one before.
const SESSIONS: usize = 2;

impl Listener {
    /// Hears the members on these seats.
    #[must_use]
    pub const fn new(secret: CallSecret, seats: Vec<u16>) -> Self {
        Self {
            secret,
            ears: BTreeMap::new(),
            seats,
        }
    }

    /// Takes a unit in at `now` milliseconds.
    ///
    /// # Errors
    ///
    /// [`CallError`] for one that does not open, came before or is of a
    /// stranger.
    pub fn take(&mut self, unit: &Unit, now: u64) -> Result<Came, CallError> {
        if !self.seats.contains(&unit.seat) {
            return Err(CallError::NoSeat);
        }
        let name = (unit.seat, unit.session);
        if let Some(ear) = self.ears.get_mut(&name) {
            return ear.take(unit, now);
        }
        // A session begins with a packet that opens.
        let mut ear = Ear::new(&self.secret, unit.seat, &unit.session, now);
        let came = ear.take(unit, now)?;
        let old: Vec<_> = self
            .ears
            .iter()
            .filter(|((seat, _), _)| *seat == unit.seat)
            .map(|(name, ear)| (ear.reported, *name))
            .collect();
        if old.len() >= SESSIONS {
            if let Some((_, oldest)) = old.iter().min() {
                self.ears.remove(oldest);
            }
        }
        self.ears.insert(name, ear);
        Ok(came)
    }

    /// What is played and shown at `now`, by seat.
    pub fn play(&mut self, now: u64) -> Vec<(u16, Out)> {
        let mut all = Vec::new();
        for ((seat, _), ear) in &mut self.ears {
            let mut out = Vec::new();
            ear.sounds(now, &mut out);
            ear.pictures(now, &mut out);
            all.extend(out.into_iter().map(|o| (*seat, o)));
        }
        all
    }

    /// The reports that are due: about whom, and what.
    pub fn reports(&mut self, now: u64) -> Vec<(u16, Report)> {
        self.ears
            .iter_mut()
            .filter_map(|((seat, _), ear)| Some((*seat, ear.report(now)?)))
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::talk::Talker;
    use crate::wire::SEALED_VOICE;

    fn secret(epoch: u8) -> CallSecret {
        CallSecret::new(&[epoch; 32], &[9; 16])
    }

    #[test]
    fn a_call_needs_no_validator() {
        // Two members of a circle, a way between them and nothing else.
        let (mut a, mut b) = (Talker::new(&secret(1), 0), Talker::new(&secret(1), 1));
        let mut at_a = Listener::new(secret(1), vec![1]);
        let mut at_b = Listener::new(secret(1), vec![0]);
        let voice = Unit::decode(&a.voice(&[7; VOICE]).unwrap().encode()).unwrap();
        assert_eq!(at_b.take(&voice, 5), Ok(Came::Voice));
        let picture = b.picture(true, 0, b"face").unwrap();
        assert_eq!(at_a.take(&picture, 5), Ok(Came::Picture));
        assert_eq!(at_b.play(200), [(0, Out::Voice(vec![7; VOICE]))]);
        assert!(matches!(&at_a.play(200)[..], [(1, Out::Picture(p))] if p.bytes == b"face"));
        assert_eq!(at_b.take(&picture, 6), Err(CallError::NoSeat));
    }

    #[test]
    fn a_call_packet_opens_once_and_every_voice_packet_has_one_length() {
        let mut talker = Talker::new(&secret(1), 0);
        let mut listener = Listener::new(secret(1), vec![0]);
        for sound in [[0u8; VOICE], [255; VOICE]] {
            let unit = talker.voice(&sound).unwrap();
            assert_eq!(unit.encode().len(), crate::wire::HEAD + SEALED_VOICE);
            listener.take(&unit, 1).unwrap();
            assert!(matches!(listener.take(&unit, 1), Err(CallError::Packet(_))));
        }
        // The same member starts again: no key and number meet twice.
        let one = Talker::new(&secret(1), 0).voice(&[0; VOICE]).unwrap();
        let two = Talker::new(&secret(1), 0).voice(&[0; VOICE]).unwrap();
        assert_ne!(one.packets, two.packets);
    }

    #[test]
    fn a_frame_arrives_bit_for_bit_or_not_at_all() {
        let mut talker = Talker::new(&secret(1), 0);
        let mut listener = Listener::new(secret(1), vec![0]);
        let bytes: Vec<u8> = (0..9_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let unit = talker.picture(true, 0, &bytes).unwrap();
        listener.take(&unit, 1).unwrap();
        let [(0, Out::Picture(picture))] = &listener.play(1)[..] else {
            panic!("one picture")
        };
        assert_eq!(picture.bytes, bytes);
        for harm in 0..3 {
            let mut unit = talker.picture(true, 0, &bytes).unwrap();
            match harm {
                0 => drop(unit.packets.remove(3)),
                1 => unit.packets[2][40] ^= 1,
                _ => drop(unit.packets.pop()),
            }
            assert!(listener.take(&unit, 2).is_err());
        }
        assert!(listener.play(500).is_empty());
    }

    #[test]
    fn a_lost_frame_never_blocks_the_next() {
        let mut talker = Talker::new(&secret(1), 0);
        let mut listener = Listener::new(secret(1), vec![0]);
        let units: Vec<Unit> = (0..6)
            .map(|i| {
                talker
                    .picture(i == 0 || i == 4, i * 60, &[i as u8])
                    .unwrap()
            })
            .collect();
        for (i, unit) in units.iter().enumerate() {
            if i != 2 {
                listener.take(unit, 60 * i as u64).unwrap();
            }
        }
        let shown: Vec<u8> = listener
            .play(1_000)
            .into_iter()
            .filter_map(|(_, o)| match o {
                Out::Picture(p) => p.bytes.first().copied(),
                _ => None,
            })
            .collect();
        // The third is lost, the fourth differs from it; the key goes on.
        assert_eq!(shown, [0, 1, 4, 5]);
        let sounds: Vec<Unit> = (0..4).map(|i| talker.voice(&[i; VOICE]).unwrap()).collect();
        for i in [0, 2, 3] {
            listener.take(&sounds[i], 1_000 + 60 * i as u64).unwrap();
        }
        let heard: Vec<Out> = listener.play(2_000).into_iter().map(|(_, o)| o).collect();
        assert_eq!(heard.len(), 4);
        assert_eq!(heard[1], Out::Gap);
    }

    #[test]
    fn a_receiver_that_missed_the_key_asks_for_one() {
        let mut talker = Talker::new(&secret(1), 0);
        let mut listener = Listener::new(secret(1), vec![0]);
        let _lost = talker.picture(true, 0, b"key").unwrap();
        listener
            .take(&talker.picture(false, 40, b"d").unwrap(), 0)
            .unwrap();
        assert!(listener.play(300).is_empty());
        let reports = listener.reports(300);
        assert!(reports[0].1.wants_key);
        assert_eq!(reports[0].1.lost_per_mille, 500);
        assert!(listener.reports(400).is_empty(), "every 250 ms");
        // It reaches the sender sealed like everything else.
        let mut back = Listener::new(secret(1), vec![1]);
        let unit = Talker::new(&secret(1), 1).report(0, &reports[0].1).unwrap();
        let came = Came::Report {
            about: 0,
            report: reports[0].1,
        };
        assert_eq!(back.take(&unit, 1), Ok(came));
    }

    #[test]
    fn a_late_joiner_cannot_open_earlier_packets() {
        // Joining turned the circle's epoch: the new member has epoch 2.
        let before = Talker::new(&secret(1), 0).voice(&[1; VOICE]).unwrap();
        let after = Talker::new(&secret(2), 0).voice(&[2; VOICE]).unwrap();
        let mut late = Listener::new(secret(2), vec![0]);
        assert!(matches!(late.take(&before, 1), Err(CallError::Packet(_))));
        assert_eq!(late.take(&after, 1), Ok(Came::Voice));
        assert_ne!(secret(1).room(), secret(2).room());
    }

    #[test]
    fn the_call_secret_is_gone_after_the_call() {
        let id: [u8; 16] = rand::random();
        let first = CallSecret::new(&[1; 32], &id);
        let packet = Talker::new(&first, 0).voice(&[1; VOICE]).unwrap();
        // Ending the call drops the secret, which wipes it. The id is drawn
        // anew for each call, so the next one opens nothing of this.
        drop(first);
        let next = CallSecret::new(&[1; 32], &rand::random());
        assert!(Listener::new(next, vec![0]).take(&packet, 1).is_err());
        const fn wiped<T: zeroize::ZeroizeOnDrop>() {}
        wiped::<zeroize::Zeroizing<[u8; 32]>>();
    }
}
