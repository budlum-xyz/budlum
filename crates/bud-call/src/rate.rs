//! What a camera sends: which codec, how many pictures, when a key picture.
//!
//! A narrow line gets fewer pictures and never worse ones: what is sent is
//! what the recording keeps. The voice is never dropped.

use crate::listen::VOICE_MS;
use crate::talk::Report;
use crate::wire::Unit;
use crate::CallError;
use bud_core::call::VOICE;

/// The pictures a second, the most first.
pub const STEPS: [u8; 4] = [24, 15, 8, 4];
/// What a call of one person may take each second, voice and seal included:
/// 640 by 360 at 24 pictures.
///
/// Convenience: the speed `Camera::shot` holds a call to.
pub const GATE_BITS: u32 = 150_000;
/// Reports without a loss before the next step up.
const CALM: u8 = 12;

/// A codec of a camera, in the order they are tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Codec {
    /// AV1.
    Av1,
    /// VP9.
    Vp9,
    /// H.264, its pictures with start codes, so no side data is needed.
    H264,
}

impl Codec {
    /// Every codec, the first to try first.
    pub const ALL: [Self; 3] = [Self::Av1, Self::Vp9, Self::H264];

    /// The name a browser and an Android phone know it by at 640 by 360.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Av1 => "av01.0.01M.08",
            Self::Vp9 => "vp09.00.21.08",
            Self::H264 => "avc1.42E01E",
        }
    }

    /// The first codec this device encodes and every listener decodes.
    ///
    /// WIRING: the call screen of an app asks it.
    #[must_use]
    pub fn choose(encodes: &[Self], listeners: &[&[Self]]) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|c| encodes.contains(c) && listeners.iter().all(|l| l.contains(c)))
    }
}

/// What the camera is told for one moment.
///
/// Convenience: the answer of `Camera::shot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shot {
    /// No picture now.
    Skip,
    /// A picture that differs from the last one sent.
    Change,
    /// A picture that stands alone.
    Key,
}

/// The camera's side of a call. The encoder is given a constant quantizer
/// and only the pictures this lets through, so a picture that is not sent is
/// not encoded either and nothing differs from it.
#[derive(Debug, Clone)]
pub struct Camera {
    step: usize,
    calm: u8,
    key_due: bool,
    last_ms: Option<u64>,
}

impl Default for Camera {
    fn default() -> Self {
        Self {
            step: 0,
            calm: 0,
            key_due: true,
            last_ms: None,
        }
    }
}

impl Camera {
    /// The pictures a second now.
    ///
    /// WIRING: the call screen of an app reads it to set its camera.
    #[must_use]
    pub fn pictures_a_second(&self) -> u8 {
        STEPS.get(self.step).copied().unwrap_or(4)
    }

    /// Somebody joined: they need a key picture.
    pub const fn joined(&mut self) {
        self.key_due = true;
    }

    /// Takes a report in. Loss or a growing delay takes one step down at
    /// once; three calm seconds take one step up.
    pub fn heard(&mut self, report: &Report) {
        self.key_due |= report.wants_key;
        let narrow = report.lost_per_mille > 30 || u64::from(report.late_ms) > 2 * VOICE_MS;
        if narrow {
            self.step = (self.step + 1).min(STEPS.len() - 1);
            self.calm = 0;
        } else {
            self.calm = self.calm.saturating_add(1);
            if self.calm >= CALM {
                (self.step, self.calm) = (self.step.saturating_sub(1), 0);
            }
        }
    }

    /// What to do with the picture the camera has at `now` milliseconds.
    /// `waiting`: bytes the line still has to send.
    ///
    /// WIRING: the call screen of an app asks it for every picture its camera
    /// has.
    pub fn shot(&mut self, now: u64, waiting: usize) -> Shot {
        let gap = 1_000 / u64::from(self.pictures_a_second());
        // A tenth early is on time: cameras are not exact.
        let early = self
            .last_ms
            .is_some_and(|last| now < last.saturating_add(gap - gap / 10));
        // Half a second of the gate's speed is waiting: another picture
        // would only grow old.
        let full = waiting > GATE_BITS as usize / 16;
        if (early || full) && !(self.key_due && !full) {
            return Shot::Skip;
        }
        // The next one is due a gap after this one was, so a camera that is
        // a little early each time does not send more than the step says.
        self.last_ms = Some(match self.last_ms {
            Some(last) if !early && now < last + 2 * gap => last + gap,
            _ => now,
        });
        if core::mem::take(&mut self.key_due) {
            Shot::Key
        } else {
            Shot::Change
        }
    }
}

/// A recording of what this device sent, when everybody agreed: the packets
/// of its voice and its pictures in the order they were sealed, those the
/// line passed over included.
///
/// Convenience: what a recorded call leaves; `to_ivf` exports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recording {
    /// The codec of its pictures.
    pub codec: Codec,
    /// Voice, one packet every 60 ms.
    pub voice: Vec<[u8; VOICE]>,
    /// Pictures: whether key, when, and the encoder's bytes.
    pub pictures: Vec<(bool, u32, Vec<u8>)>,
}

/// Who agreed that a call is kept.
///
/// WIRING: an app keeps one while a call may be recorded.
#[derive(Debug, Clone, Default)]
pub struct Consent {
    seats: Vec<u16>,
    agreed: Vec<u16>,
}

impl Consent {
    /// Asks the members on these seats.
    #[must_use]
    pub const fn ask(seats: Vec<u16>) -> Self {
        Self {
            seats,
            agreed: Vec::new(),
        }
    }

    /// `seat` said yes.
    pub fn yes(&mut self, seat: u16) {
        if self.seats.contains(&seat) && !self.agreed.contains(&seat) {
            self.agreed.push(seat);
        }
    }

    /// Somebody joined: they are asked too, and until then nothing is kept.
    pub fn joined(&mut self, seat: u16) {
        if !self.seats.contains(&seat) {
            self.seats.push(seat);
        }
    }

    /// Whether everybody said yes.
    #[must_use]
    pub fn given(&self) -> bool {
        !self.seats.is_empty() && self.seats.iter().all(|s| self.agreed.contains(s))
    }
}

impl Recording {
    /// Starts one, if everybody agreed.
    #[must_use]
    pub fn start(consent: &Consent, codec: Codec) -> Option<Self> {
        consent.given().then_some(Self {
            codec,
            voice: Vec::new(),
            pictures: Vec::new(),
        })
    }

    /// The voice as a voice message.
    #[must_use]
    pub fn voice(&self) -> crate::voice::VoiceMessage {
        crate::voice::VoiceMessage {
            packets: self.voice.clone(),
        }
    }

    /// The pictures as an IVF film, which every player and the machine
    /// reads; the codec's bytes are untouched.
    ///
    /// WIRING: an app exports a recorded call with it.
    #[must_use]
    pub fn to_ivf(&self, width: u16, height: u16) -> Vec<u8> {
        let four: &[u8; 4] = match self.codec {
            Codec::Av1 => b"AV01",
            Codec::Vp9 => b"VP90",
            Codec::H264 => b"H264",
        };
        let count = u32::try_from(self.pictures.len()).unwrap_or(u32::MAX);
        let mut out = b"DKIF\0\0\x20\0".to_vec();
        out.extend_from_slice(four);
        out.extend_from_slice(&width.to_le_bytes());
        out.extend_from_slice(&height.to_le_bytes());
        out.extend_from_slice(&1_000u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        for (_, at, bytes) in &self.pictures {
            out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(0).to_le_bytes());
            out.extend_from_slice(&u64::from(*at).to_le_bytes());
            out.extend_from_slice(bytes);
        }
        out
    }
}

/// One device's camera and voice in a call, with the recording beside them.
pub struct Sender {
    talker: crate::talk::Talker,
    /// The camera's rules.
    pub camera: Camera,
    /// The recording, while there is one.
    pub recording: Option<Recording>,
}

impl Sender {
    /// Sends with `talker`.
    #[must_use]
    pub fn new(talker: crate::talk::Talker) -> Self {
        Self {
            talker,
            camera: Camera::default(),
            recording: None,
        }
    }

    /// A packet of voice: always sent.
    ///
    /// # Errors
    ///
    /// What sealing refuses.
    pub fn voice(&mut self, packet: &[u8; VOICE]) -> Result<Unit, CallError> {
        if let Some(recording) = &mut self.recording {
            recording.voice.push(*packet);
        }
        self.talker.voice(packet)
    }

    /// A picture the encoder gave after [`Camera::shot`] asked for it.
    ///
    /// # Errors
    ///
    /// What sealing refuses.
    pub fn picture(&mut self, key: bool, at_ms: u32, bytes: &[u8]) -> Result<Unit, CallError> {
        if let Some(recording) = &mut self.recording {
            recording.pictures.push((key, at_ms, bytes.to_vec()));
        }
        self.talker.picture(key, at_ms, bytes)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::listen::{Listener, Out};
    use crate::talk::{CallSecret, Talker};

    fn secret() -> CallSecret {
        CallSecret::new(&[1; 32], &[2; 16])
    }

    const CALM_REPORT: Report = Report {
        lost_per_mille: 0,
        late_ms: 20,
        bytes_a_second: 18_000,
        wants_key: false,
    };

    #[test]
    fn a_call_sends_one_key_frame_while_nobody_joins() {
        let mut camera = Camera::default();
        let shots = |camera: &mut Camera, from: u64| {
            (from..from + 600_000)
                .step_by(1_000 / 30)
                .map(|now| camera.shot(now, 0))
                .filter(|s| *s == Shot::Key)
                .count()
        };
        assert_eq!(shots(&mut camera, 0), 1, "ten minutes");
        camera.joined();
        assert_eq!(shots(&mut camera, 600_000), 1);
        camera.heard(&Report {
            wants_key: true,
            ..CALM_REPORT
        });
        assert_eq!(camera.shot(1_300_000, 0), Shot::Key);
        assert_eq!(camera.shot(1_301_000, 0), Shot::Change);
    }

    #[test]
    fn a_narrow_line_drops_frames_and_never_their_quality() {
        let mut camera = Camera::default();
        let bad = Report {
            lost_per_mille: 80,
            ..CALM_REPORT
        };
        let mut seen = vec![camera.pictures_a_second()];
        for _ in 0..5 {
            camera.heard(&bad);
            seen.push(camera.pictures_a_second());
        }
        assert_eq!(seen, [24, 15, 8, 4, 4, 4]);
        for _ in 0..3 * CALM {
            camera.heard(&CALM_REPORT);
        }
        assert_eq!(camera.pictures_a_second(), 24);
        // Ten seconds at the lowest step are forty pictures and the one the
        // next second begins with, and a camera has no other wheel to turn:
        // there is no quality to set.
        for _ in 0..3 {
            camera.heard(&bad);
        }
        let sent = (0..10_000)
            .step_by(33)
            .filter(|now| camera.shot(*now, 0) != Shot::Skip)
            .count();
        assert_eq!(sent, 41);
        assert_eq!(camera.shot(19_000, 1 << 20), Shot::Skip, "the line is full");
    }

    #[test]
    fn a_recording_is_the_packets_that_were_sent() {
        let mut consent = Consent::ask(vec![0, 1]);
        consent.yes(0);
        assert!(Recording::start(&consent, Codec::Vp9).is_none());
        consent.yes(1);
        let mut sender = Sender::new(Talker::new(&secret(), 0));
        sender.recording = Recording::start(&consent, Codec::Vp9);
        let mut listener = Listener::new(secret(), vec![0]);
        let mut heard = Vec::new();
        for i in 0..20u32 {
            let picture = sender.picture(i == 0, i * 60, &[i as u8; 300]).unwrap();
            let voice = sender.voice(&[i as u8; VOICE]).unwrap();
            listener.take(&voice, u64::from(i) * 60).unwrap();
            // The way loses every fifth picture; the recording does not.
            if i % 5 != 4 {
                listener.take(&picture, u64::from(i) * 60).unwrap();
            }
            heard.extend(listener.play(u64::from(i) * 60 + 200));
        }
        let kept = sender.recording.unwrap();
        assert_eq!(kept.pictures.len(), 20);
        assert_eq!(kept.voice().packets.len(), 20);
        for (_, out) in heard {
            match out {
                Out::Voice(v) => assert!(kept.voice.iter().any(|k| k[..] == v[..])),
                Out::Picture(p) => assert_eq!(kept.pictures[p.index as usize].2, p.bytes),
                Out::Gap => {}
            }
        }
        let film = kept.to_ivf(640, 360);
        assert_eq!(film.len(), 32 + 20 * (12 + 300));
        assert_eq!(&film[32 + 12..32 + 312], &[0; 300]);
    }

    #[test]
    fn the_encoder_falls_back_from_av1_to_vp9_to_h264() {
        use Codec::{Av1, Vp9, H264};
        let all: &[Codec] = &Codec::ALL;
        assert_eq!(Codec::choose(all, &[all, all]), Some(Av1));
        assert_eq!(Codec::choose(&[Vp9, H264], &[all]), Some(Vp9));
        assert_eq!(Codec::choose(all, &[all, &[H264, Vp9]]), Some(Vp9));
        assert_eq!(Codec::choose(all, &[&[H264], all]), Some(H264));
        assert_eq!(Codec::choose(&[Av1], &[&[H264]]), None, "voice alone");
    }

    #[test]
    fn voice_survives_when_video_is_dropped() {
        let mut sender = Sender::new(Talker::new(&secret(), 0));
        let mut listener = Listener::new(secret(), vec![0]);
        let mut heard = 0;
        for i in 0..100u64 {
            let voice = sender.voice(&[1; VOICE]).unwrap();
            listener.take(&voice, i * 60).unwrap();
            // The line stays full, so the camera sends nothing.
            assert_eq!(sender.camera.shot(i * 60, 1 << 20), Shot::Skip);
            heard += listener.play(i * 60 + 100).len();
        }
        assert_eq!(heard, 100);
    }

    #[test]
    fn a_phone_and_a_browser_see_each_other() {
        // The phone encodes H.264 alone, the browser all three. Both choose
        // the same codec and open what the other sends.
        let (phone, page): (&[Codec], &[Codec]) = (&[Codec::H264], &Codec::ALL);
        let codec = Codec::choose(phone, &[page]).unwrap();
        assert_eq!(Codec::choose(page, &[phone]), Some(codec));
        for (from, to) in [(0, 1), (1, 0)] {
            let unit = Talker::new(&secret(), from)
                .picture(true, 0, b"\0\0\0\x01\x65picture")
                .unwrap();
            let unit = Unit::decode(&unit.encode()).unwrap();
            let mut there = Listener::new(secret(), vec![from]);
            there.take(&unit, 0).unwrap();
            assert_eq!(there.play(0).len(), 1, "{from} to {to}");
        }
    }
}
