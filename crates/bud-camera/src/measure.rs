//! The bench: every candidate and the reference mode over one channel.

use crate::channel::Channel;
use crate::code::Noise;
use crate::glyph::{draw, read, CANDIDATES};
use crate::session::{Receiver, Scene, Seen, Session};

/// Bytes of a network frame around its symbol.
const FRAME_HEAD: usize = 26;

/// What one way of showing frames came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Score {
    /// The candidate.
    pub name: String,
    /// Pictures shown, lessons included.
    pub pictures: usize,
    /// Frames shown.
    pub shown: usize,
    /// Frames read back as they were.
    pub read: usize,
    /// Bytes of symbols read in a second.
    pub bytes_per_second: usize,
}

impl Score {
    fn of(
        name: &str,
        pictures: usize,
        shown: usize,
        read: usize,
        symbol: usize,
        fps: usize,
    ) -> Self {
        Self {
            name: name.to_owned(),
            pictures,
            shown,
            read,
            bytes_per_second: (read * symbol * fps).checked_div(pictures).unwrap_or(0),
        }
    }

    /// Whether at least nine of ten frames were read: what opens a layout,
    /// once three phones and two screens say so.
    #[must_use]
    pub const fn passes(&self) -> bool {
        self.shown > 0 && self.read * 10 >= self.shown * 9
    }
}

fn frames(noise: &mut Noise, count: usize, len: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|_| (0..len).map(|_| (noise.next() >> 32) as u8).collect())
        .collect()
}

/// Show `scenes` pictures of frames with symbols of `symbol` bytes, `fps` a
/// second, through `channel`: P2's candidates and the reference mode, in
/// that order. The lessons of the reference mode count against it as they
/// would in a session that goes on.
#[must_use]
pub fn measure(channel: &Channel, symbol: usize, scenes: usize, fps: usize) -> Vec<Score> {
    let len = symbol + FRAME_HEAD;
    let mut noise = Noise::new(24);
    let mut out = Vec::new();
    for (name, profile) in CANDIDATES {
        let each = profile.room() / len;
        let mut good = 0;
        for i in 0..scenes {
            let sent = frames(&mut noise, each, len);
            let came = draw(&profile, &sent)
                .and_then(|p| read(&profile, &channel.shoot(&p, i as u64)))
                .map_or_else(|_| Vec::new(), |r| r.frames);
            good += if came == sent { each } else { 0 };
        }
        out.push(Score::of(name, scenes, scenes * each, good, symbol, fps));
    }
    let sessions = [
        ("reference, 4 px", Session::new(54)),
        (
            "reference, 3 px",
            Session {
                cell_px: 3,
                ..Session::new(54)
            },
        ),
    ];
    for (name, session) in sessions {
        let Ok(mut receiver) = Receiver::new(session) else {
            continue;
        };
        let each = session.room() / len;
        let lesson = 1 + session.pilots();
        let mut good = 0;
        for i in 0..lesson + scenes {
            let (picture, sent) = match session.scene(i % (lesson + crate::session::BETWEEN)) {
                Scene::Lock => (session.lock(), None),
                Scene::Pilot(k) => (session.pilot(k), None),
                Scene::Data(_) => {
                    let sent = frames(&mut noise, each, len);
                    let Ok(picture) = session.data(&sent) else {
                        continue;
                    };
                    (picture, Some(sent))
                }
            };
            let came = receiver.see(&channel.shoot(&picture, i as u64));
            if let (Some(sent), Ok(Seen::Frames(came, _))) = (sent, came) {
                good += if came == sent { each } else { 0 };
            }
        }
        // A long session spends a lesson on every `BETWEEN` scenes.
        let mut score = Score::of(
            name,
            session.pictures(scenes),
            scenes * each,
            good,
            symbol,
            fps,
        );
        let long = scenes * (lesson + crate::session::BETWEEN);
        score.bytes_per_second = (good * symbol * fps * crate::session::BETWEEN)
            .checked_div(long)
            .unwrap_or(0);
        out.push(score);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reference_mode_and_p2_are_measured_side_by_side() {
        let scores = measure(&Channel::GOOD, 2_911, 2, 30);
        assert_eq!(scores.len(), CANDIDATES.len() + 2);
        let of = |name: &str| scores.iter().find(|s| s.name == name);
        for name in ["P2-A", "P2-C", "reference, 4 px"] {
            assert!(of(name).is_some_and(Score::passes), "{name}: {scores:?}");
        }
        // What the directive asks of the path: 100 KB a second.
        assert!(scores
            .iter()
            .any(|s| s.passes() && s.bytes_per_second >= 100_000));
        assert!(scores.iter().all(|s| s.read <= s.shown && s.shown > 0));
    }
}
