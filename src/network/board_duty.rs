//! What a validator does for the boards it may sit on: it seats its receive
//! key once, publishes its ticket keys when it is drawn for a season, and
//! signs the purchases of that season. The custody worker sends the
//! transactions, so an account never races itself for a nonce.
//!
//! Every secret of a board comes from one file of 32 random bytes beside the
//! database. It is not the account key: a board secret signs blinded points
//! for strangers all day.

use crate::bud::duty::DutyTask;
use crate::bud::registry::BudRegistry;
use crate::bud::ticket::{prove_possession, sign_blinded, ticket_public, ticket_secret, Ticket};
use crate::bud::tx::BudTx;
use crate::core::address::Address;
use crate::core::hash::hash_fields_bytes;
use crate::crypto::hpke::HpkeKeyPair;
use zeroize::Zeroizing;

/// The most points one transaction signs: well inside a transaction.
const MAX_POINTS: usize = 2_048;

/// The secrets of a board member.
pub struct BoardSecrets {
    kem_public: Vec<u8>,
    receive: Zeroizing<[u8; 32]>,
    tickets: Zeroizing<[u8; 32]>,
}

impl BoardSecrets {
    /// Reads the file at `path`, or writes a new one.
    ///
    /// # Errors
    ///
    /// A file that is not 32 bytes of hex, or cannot be read or written.
    pub fn open(path: &std::path::Path) -> Result<Self, String> {
        let at = |e: &dyn std::fmt::Display| format!("the board key {}: {e}", path.display());
        let mut seed = Zeroizing::new([0u8; 32]);
        if path.exists() {
            let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| at(&e))?);
            hex::decode_to_slice(text.trim(), &mut *seed).map_err(|e| at(&e))?;
        } else {
            seed = Zeroizing::new(crate::wallet::generate_entropy());
            let text = Zeroizing::new(hex::encode(*seed));
            crate::crypto::key_file::write_atomic_owner_only(path, text.as_bytes())
                .map_err(|e| at(&e))?;
        }
        Self::from_seed(&seed).map_err(|e| at(&e))
    }

    /// The pair a question to this node is sealed to.
    ///
    /// # Errors
    ///
    /// The seed gives no key.
    pub fn receive_keys(&self) -> Result<HpkeKeyPair, String> {
        HpkeKeyPair::from_seed(&*self.receive).map_err(|e| format!("{e:?}"))
    }

    fn from_seed(seed: &[u8; 32]) -> Result<Self, String> {
        let part =
            |what: &[u8]| Zeroizing::new(hash_fields_bytes(&[b"BDLM_BOARD_SECRET_V1", what, seed]));
        let receive = part(b"receive");
        let kem = HpkeKeyPair::from_seed(&*receive).map_err(|e| format!("{e:?}"))?;
        Ok(Self {
            kem_public: kem.public_key().to_vec(),
            receive,
            tickets: part(b"tickets"),
        })
    }
}

/// What the boards want from a member at one block.
#[derive(Debug, Clone, Default)]
pub struct BoardWork {
    /// Whether tickets are sold on this chain at all.
    pub open: bool,
    /// The receive key the member has seated.
    pub kem_public: Option<Vec<u8>>,
    /// Seasons it is drawn for and has published no keys of.
    pub keyless: Vec<u16>,
    /// Purchases it has not signed: id, season, class, points.
    pub purchases: Vec<([u8; 32], u16, Ticket, Vec<u8>)>,
}

/// Reads the work of `member` from the registry, as much as one transaction
/// answers.
#[must_use]
pub fn work_of(registry: &BudRegistry, member: &Address, epoch: u64) -> BoardWork {
    if !registry.params().sealed_tickets_at(epoch) {
        return BoardWork::default();
    }
    let me = *member.as_bytes();
    let now = registry.season_at(epoch);
    let (mut purchases, mut points) = (Vec::new(), 0usize);
    for (id, p) in registry.unanswered(&me) {
        let count = p.blinded.len() / 48;
        let keyed = registry.place_on_board(p.season, &me).is_some_and(|at| {
            registry
                .season(p.season)
                .is_some_and(|s| s.keys.contains_key(&at))
        });
        if !keyed || points.saturating_add(count) > MAX_POINTS {
            continue;
        }
        points = points.saturating_add(count);
        purchases.push((id, p.season, p.class, p.blinded.clone()));
    }
    BoardWork {
        open: true,
        kem_public: registry.board_key(&me).map(|k| k.kem_public.clone()),
        keyless: [now, now.saturating_add(1)]
            .into_iter()
            .filter(|season| {
                registry.place_on_board(*season, &me).is_some_and(|at| {
                    registry
                        .season(*season)
                        .is_some_and(|s| !s.keys.contains_key(&at))
                })
            })
            .collect(),
        purchases,
    }
}

/// The transactions that do `work`.
#[must_use]
pub fn tasks(secrets: &BoardSecrets, chain_id: u64, work: &BoardWork) -> Vec<DutyTask> {
    if !work.open {
        return Vec::new();
    }
    let mut out = Vec::new();
    // Not when another key is seated: its owner may still be reading
    // capsules that were sealed to it.
    if work.kem_public.is_none() {
        out.push(BudTx::RegisterBoardKey {
            kem_public: secrets.kem_public.clone(),
            lane: None,
        });
    }
    for season in &work.keyless {
        let (mut keys, mut proofs) = (Vec::new(), Vec::new());
        for class in Ticket::ALL {
            let secret = ticket_secret(&secrets.tickets, *season, class.class());
            keys.extend_from_slice(&ticket_public(&secret).to_compressed());
            proofs.extend_from_slice(&prove_possession(chain_id, *season, class.class(), &secret));
        }
        out.push(BudTx::RegisterTicketKeys {
            season: *season,
            keys,
            proofs,
        });
    }
    let answers: Vec<([u8; 32], Vec<u8>)> = work
        .purchases
        .iter()
        .filter_map(|(id, season, class, blinded)| {
            let secret = ticket_secret(&secrets.tickets, *season, class.class());
            let signed: Result<Vec<[u8; 48]>, _> = blinded
                .as_chunks::<48>()
                .0
                .iter()
                .map(|point| sign_blinded(&secret, point))
                .collect();
            Some((*id, signed.ok()?.concat()))
        })
        .collect();
    if !answers.is_empty() {
        out.push(BudTx::AnswerTickets { answers });
    }
    out.into_iter()
        .map(|tx| DutyTask::Board(Box::new(tx)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_board_key_is_written_once_and_read_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.board");
        let first = BoardSecrets::open(&path).unwrap();
        let again = BoardSecrets::open(&path).unwrap();
        assert_eq!(first.kem_public, again.kem_public);
        assert_eq!(*first.tickets, *again.tickets);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::write(&path, "not a key").unwrap();
        assert!(BoardSecrets::open(&path).is_err());
    }
}
