//! `--outbox`: the messages a domain sends, as files in a directory.
//!
//! An operator writes one message per `*.json` file
//! (`budlum_core::domain::outbox::OutboxMessage`), the same one on every
//! signer's machine. When the hub committed the block that sent it, the file
//! moves to `sent/` and the message's delivery lies beside it, ready for
//! `bud domain deliver --file`.
//!
//! A message has another id in every block, so the hub cannot tell a repeated
//! one. That is why the blocks that carry messages are written to
//! `.in-flight` before one of them is signed or mined: after a restart a
//! message is free again only if another block took the height.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use budlum_core::cross_domain::event_tree::DomainEvent;
use budlum_core::cross_domain::hub_events::prove_event;
use budlum_core::domain::outbox::{send, OutboxMessage, Source};
use budlum_core::settlement::domains::DeliverMessage;
use serde::{Deserialize, Serialize};

/// The most message files the directory may hold.
const MAX_FILES: usize = 1_024;
/// The largest file the producer reads from it.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;
const JOURNAL: &str = ".in-flight";
const SENT: &str = "sent";

/// A block that sends messages and that the hub has not judged yet.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Flight {
    height: u64,
    block_hash: [u8; 32],
    events: Vec<DomainEvent>,
}

/// What the hub committed at a height of the domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Committed {
    pub(super) block_hash: [u8; 32],
    pub(super) sequence: u64,
}

pub(super) struct OutboxDir {
    dir: PathBuf,
    source: Source,
    flights: Vec<Flight>,
    /// Heights the hub could not tell the block of.
    unknown: BTreeSet<u64>,
}

impl OutboxDir {
    /// Open the outbox of `source` in `dir`.
    ///
    /// # Errors
    ///
    /// A directory that is not there or not writable, or a journal that does
    /// not read: going on without it could send a message twice.
    pub(super) fn open(dir: &Path, source: Source) -> Result<Self, String> {
        std::fs::create_dir_all(dir.join(SENT))
            .map_err(|e| format!("cannot open the outbox {}: {e}", dir.display()))?;
        let journal = dir.join(JOURNAL);
        let flights = if journal.exists() {
            read(&journal)?
        } else {
            Vec::new()
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            source,
            flights,
            unknown: BTreeSet::new(),
        })
    }

    pub(super) const fn source(&self) -> Source {
        self.source
    }

    /// The hub derives the domain's class anew when its proofs change.
    pub(super) fn set_class(&mut self, class: budlum_core::crypto::facts::QuantumClass) {
        self.source.class = class;
    }

    /// The message files by name.
    fn files(&self) -> Result<Vec<(String, OutboxMessage)>, String> {
        let entries = std::fs::read_dir(&self.dir)
            .map_err(|e| format!("cannot read {}: {e}", self.dir.display()))?;
        let mut names: Vec<String> = entries
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| name.ends_with(".json") && !name.starts_with('.'))
            .collect();
        names.sort_unstable();
        if names.len() > MAX_FILES {
            return Err(format!(
                "{} holds more than {MAX_FILES} messages",
                self.dir.display()
            ));
        }
        names
            .into_iter()
            .map(|name| {
                let path = self.dir.join(&name);
                let message: OutboxMessage = read(&path)?;
                message
                    .check(self.source.domain)
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                Ok((name, message))
            })
            .collect()
    }

    /// The messages block `height` may send: those of the directory that no
    /// block of another height carries.
    pub(super) fn messages(&self, height: u64) -> Result<Vec<OutboxMessage>, String> {
        let carried: Vec<OutboxMessage> = self
            .flights
            .iter()
            .filter(|flight| flight.height != height)
            .flat_map(|flight| flight.events.iter().filter_map(OutboxMessage::of))
            .collect();
        let mut free: Vec<OutboxMessage> = Vec::new();
        for (_, message) in self.files()? {
            if !carried.contains(&message) && !free.contains(&message) {
                free.push(message);
            }
        }
        Ok(free)
    }

    /// The events that send this directory's free messages in block `height`.
    pub(super) fn events(&self, height: u64) -> Result<Vec<DomainEvent>, String> {
        Ok(send(&self.messages(height)?, self.source, height))
    }

    /// Remember that block `height` with the hash `block_hash` sends `events`,
    /// before the block is signed or mined on.
    pub(super) fn note(
        &mut self,
        height: u64,
        block_hash: [u8; 32],
        events: &[DomainEvent],
    ) -> Result<(), String> {
        let known = |flight: &Flight| flight.height == height && flight.block_hash == block_hash;
        if events.is_empty() || self.flights.iter().any(known) {
            return Ok(());
        }
        self.flights.push(Flight {
            height,
            block_hash,
            events: events.to_vec(),
        });
        self.save()
    }

    /// The noted heights the hub has passed.
    pub(super) fn passed(&self, tip: u64) -> BTreeSet<u64> {
        self.flights
            .iter()
            .map(|flight| flight.height)
            .filter(|height| *height <= tip && !self.unknown.contains(height))
            .collect()
    }

    /// The hub does not tell which block it committed at `height`. Until a
    /// restart asks again, the messages of that height stay where they are:
    /// they may have been sent.
    pub(super) fn leave(&mut self, height: u64) {
        self.unknown.insert(height);
    }

    /// The hub committed `committed` at `height`: file what that block sent
    /// and free what the other blocks of the height carried. Returns the
    /// deliveries that were written.
    pub(super) fn settle(
        &mut self,
        height: u64,
        committed: Committed,
    ) -> Result<Vec<PathBuf>, String> {
        let mut written = Vec::new();
        let ours = self
            .flights
            .iter()
            .find(|flight| flight.height == height && flight.block_hash == committed.block_hash);
        if let Some(flight) = ours {
            let files = self.files()?;
            for (at, event) in flight.events.iter().enumerate() {
                let message = OutboxMessage::of(event);
                let held = files
                    .iter()
                    .find(|(_, held)| Some(held) == message.as_ref())
                    .and_then(|(name, _)| name.strip_suffix(".json"));
                let stem = held.unwrap_or("message");
                let delivery = DeliverMessage {
                    domain_id: self.source.domain,
                    domain_height: height,
                    sequence: committed.sequence,
                    block_hash: committed.block_hash,
                    event: event.clone(),
                    proof: prove_event(&flight.events, at).ok_or("an event has no proof")?,
                };
                let name = format!("{stem}-{height}-{at}.deliver.json");
                let path = self.dir.join(SENT).join(name);
                write(&path, &delivery)?;
                if let Some(stem) = held {
                    let from = self.dir.join(format!("{stem}.json"));
                    let to = self.dir.join(SENT).join(format!("{stem}-{height}.json"));
                    std::fs::rename(&from, &to)
                        .map_err(|e| format!("cannot move {}: {e}", from.display()))?;
                }
                written.push(path);
            }
        }
        self.flights.retain(|flight| flight.height != height);
        self.save()?;
        Ok(written)
    }

    fn save(&self) -> Result<(), String> {
        write(&self.dir.join(JOURNAL), &self.flights)
    }
}

fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, String> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| {
            file.take(MAX_FILE_BYTES.saturating_add(1))
                .read_to_end(&mut bytes)
        })
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES {
        return Err(format!("{} is too large", path.display()));
    }
    serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// Write `value` under `path` in one step.
fn write<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    use std::io::Write as _;
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    let mut part = path.as_os_str().to_owned();
    part.push(".part");
    let part = PathBuf::from(part);
    std::fs::File::create(&part)
        .and_then(|mut file| {
            file.write_all(&bytes)?;
            file.sync_all()
        })
        .and_then(|()| std::fs::rename(&part, path))
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use budlum_core::core::address::Address;
    use budlum_core::cross_domain::hub_events::events_root;
    use budlum_core::crypto::facts::QuantumClass;

    const SOURCE: Source = Source {
        domain: 4,
        class: QuantumClass::Classical,
    };

    fn message(nonce: u64) -> OutboxMessage {
        OutboxMessage {
            target_domain: 1,
            sender: Address::from([7; 32]),
            recipient: Address::from([8; 32]),
            topic: "statement/v1".into(),
            payload_hash: [9; 32],
            nonce,
            expiry_height: 900,
        }
    }

    fn block(hash: u8) -> Committed {
        Committed {
            block_hash: [hash; 32],
            sequence: 0,
        }
    }

    /// A message leaves the outbox once, with the block the hub committed.
    /// Neither a restart nor a block that lost its height sends it again or
    /// loses it.
    #[test]
    fn a_message_is_sent_once_across_restarts_and_lost_blocks() {
        let dir = tempfile::tempdir().unwrap();
        write(&dir.path().join("a.json"), &message(1)).unwrap();
        write(&dir.path().join("b.json"), &message(2)).unwrap();
        let open = || OutboxDir::open(dir.path(), SOURCE).unwrap();

        let mut outbox = open();
        let first = outbox.events(10).unwrap();
        assert_eq!(first.len(), 2);
        outbox.note(10, [1; 32], &first).unwrap();
        let mut outbox = open();
        assert!(outbox.messages(11).unwrap().is_empty(), "both are carried");
        assert_eq!(
            outbox.messages(10).unwrap().len(),
            2,
            "one block per height"
        );
        assert!(outbox.passed(9).is_empty());
        assert_eq!(outbox.passed(12), BTreeSet::from([10]));
        let mut asked = open();
        asked.leave(10);
        assert!(asked.passed(12).is_empty(), "the hub is not asked again");
        assert!(
            asked.messages(11).unwrap().is_empty(),
            "nor is it sent again"
        );

        // Another block took height 10: both are free again.
        assert!(outbox.settle(10, block(2)).unwrap().is_empty());
        assert_eq!(outbox.messages(11).unwrap().len(), 2);

        let second = send(&[message(2)], SOURCE, 11);
        outbox.note(11, [3; 32], &second).unwrap();
        let written = open().settle(11, block(3)).unwrap();
        assert_eq!(open().messages(12).unwrap(), [message(1)]);
        let delivery: DeliverMessage = read(&written[0]).unwrap();
        assert_eq!(delivery.event, second[0]);
        assert!(delivery.proof.verify(events_root(&second)));
        assert!(dir.path().join("sent/b-11.json").exists());
        assert!(open().passed(u64::MAX).is_empty());
    }

    #[test]
    fn an_outbox_that_does_not_read_stops_the_producer() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.json"), "{").unwrap();
        let outbox = OutboxDir::open(dir.path(), SOURCE).unwrap();
        assert!(outbox.messages(1).is_err());
        let own = OutboxMessage {
            target_domain: 4,
            ..message(0)
        };
        write(&dir.path().join("a.json"), &own).unwrap();
        assert!(outbox.messages(1).unwrap_err().contains("addressed to"));
        std::fs::write(dir.path().join(JOURNAL), "[").unwrap();
        assert!(OutboxDir::open(dir.path(), SOURCE).is_err());
    }
}
