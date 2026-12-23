//! The heir's light client: how the chain learns a finalized state root of
//! the Ethereum ledger its heir log lives on.
//!
//! The genesis names a checkpoint of the heir's beacon chain
//! ([`HeirCheckpoint`]): a sync-committee period and the SSZ root of the
//! committee that signs in it. From there the chain follows the beacon chain
//! by itself. A [`HeirHeader`] carries a beacon node's own
//! `LightClientFinalityUpdate`, the committee that signed it and, once a
//! period, the root of the next committee; the chain checks the committee
//! against the root it holds, the aggregate signature against the
//! participating members, the finalized header under the attested state root
//! and the execution payload under the finalized body root. The execution
//! state root is then the heir's root, and [`super::succession::HeirSync`]
//! opens its proofs against it.
//!
//! What is trusted: the genesis checkpoint, and from then on an honest two
//! thirds of each 512-member sync committee. The heir orders anchors and
//! never signs for the chain (guardrail 7), so a committee that lies can
//! delay or misorder a succession; it cannot finalize a checkpoint, which
//! takes the surviving lane's own signatures.
//!
//! The client fails closed. A fork the genesis schedule does not name, a
//! payload shape the parser does not know or a missed committee handover
//! leaves the last roots in place and the heir silent, and a chain without a
//! live heir pauses instead of melting a lane.

use serde::{Deserialize, Serialize};

use crate::cross_domain::external::ethereum::{EthereumSyncAdapter, SszCommitteePin};
use crate::cross_domain::external::ethereum_ssz::{
    self as ssz, ForkEpoch, ForkSchedule, SLOTS_PER_SYNC_COMMITTEE_PERIOD,
};
use crate::cross_domain::external::intake::PairingBls;
use crate::cross_domain::external::{
    AdapterId, ExternalFinalityAdapter, RawConsensusEvidence, VerificationPolicy,
};

/// The finalized roots the client keeps: a relayer proves the ledger at a
/// block and the chain may accept a newer header before the proof lands.
const MAX_ROOTS: usize = 16;
/// The largest finality update a header carries. A real one is about 2.6 kB.
const MAX_UPDATE_BYTES: usize = 16_384;
/// The label the adapter's evidence is filed under.
const HEIR_NETWORK: &str = "heir";
/// The generalized index of `next_sync_committee` in the beacon state: 55
/// before the Electra container shape, 87 from it on.
const NEXT_COMMITTEE_GINDEX: [u64; 2] = [55, 87];

/// One entry of the heir's fork schedule.
///
/// exposed for: the schedule field of `HeirCheckpoint`, which the genesis
/// names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeirFork {
    /// The epoch the fork activates at.
    pub epoch: u64,
    /// The four-byte fork version, hex.
    pub version: String,
}

/// The point of the heir's beacon chain the client starts from. Genesis
/// data: the ceremony reads it from a beacon node it trusts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeirCheckpoint {
    /// The sync-committee period the client starts in.
    pub period: u64,
    /// `hash_tree_root` of that period's `SyncCommittee`, hex.
    pub sync_committee_root: String,
    /// The beacon chain's `genesis_validators_root`, hex.
    pub genesis_validators_root: String,
    /// The fork schedule, newest first, from Deneb on.
    pub forks: Vec<HeirFork>,
}

fn hex_array<const N: usize>(text: &str, what: &str) -> Result<[u8; N], String> {
    hex::decode(text.trim().trim_start_matches("0x"))
        .ok()
        .and_then(|raw| raw.try_into().ok())
        .ok_or_else(|| format!("{what} is not {N} bytes of hex"))
}

impl HeirCheckpoint {
    /// The checkpoint template of the beacon chain behind `heir_chain_id`:
    /// its identity and fork schedule, with the period and the committee
    /// root left for the ceremony. `None` for a chain this node does not
    /// know.
    #[must_use]
    pub fn template(heir_chain_id: u64) -> Option<Self> {
        let (root, forks): (&str, [(u64, &str); 3]) = match heir_chain_id {
            super::heir::ETHEREUM_MAINNET_CHAIN_ID => (
                "4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95",
                [
                    (411_392, "06000000"),
                    (364_032, "05000000"),
                    (269_568, "04000000"),
                ],
            ),
            super::heir::ETHEREUM_SEPOLIA_CHAIN_ID => (
                "d8ea171f3c94aea21ebc42a1ed61052acf3f9209c00e4efbaaddac09ed9b8078",
                [
                    (272_640, "90000075"),
                    (222_464, "90000074"),
                    (132_608, "90000073"),
                ],
            ),
            _ => return None,
        };
        Some(Self {
            period: 0,
            sync_committee_root: String::new(),
            genesis_validators_root: format!("0x{root}"),
            forks: forks
                .into_iter()
                .map(|(epoch, version)| HeirFork {
                    epoch,
                    version: format!("0x{version}"),
                })
                .collect(),
        })
    }

    /// The pin the client verifies its first header against.
    ///
    /// # Errors
    ///
    /// A field is not hex of its size, the committee root is zero, or the
    /// fork schedule is empty or out of order.
    pub fn pin(&self) -> Result<SszCommitteePin, String> {
        let committee_ssz_root: [u8; 32] =
            hex_array(&self.sync_committee_root, "the heir's sync committee root")?;
        if committee_ssz_root == [0; 32] {
            return Err("the heir's sync committee root is zero".into());
        }
        let entries = self
            .forks
            .iter()
            .map(|fork| {
                Ok(ForkEpoch {
                    activation_epoch: fork.epoch,
                    version: hex_array(&fork.version, "a heir fork version")?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(SszCommitteePin {
            period: self.period,
            committee_ssz_root,
            genesis_validators_root: hex_array(
                &self.genesis_validators_root,
                "the heir's genesis validators root",
            )?,
            fork_schedule: ForkSchedule::from_descending_epochs(entries)
                .map_err(|e| e.to_string())?,
        })
    }
}

/// The committee of the next period, proved under the finality update's
/// attested state.
///
/// exposed for: the field of `HeirHeader` that `LaneTx::HeirHeader` carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextCommittee {
    /// `hash_tree_root` of the next `SyncCommittee`.
    pub root: [u8; 32],
    /// The SSZ branch from that root to the attested header's state root.
    pub branch: Vec<[u8; 32]>,
}

/// One step of the heir's light client. Anyone may relay it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeirHeader {
    /// The canonical SSZ encoding of the `SyncCommittee` that signed.
    pub committee: Vec<u8>,
    /// The canonical SSZ encoding of the `LightClientFinalityUpdate`.
    pub update: Vec<u8>,
    /// The next period's committee, when this update proves it.
    pub next: Option<NextCommittee>,
}

/// A finalized execution state root of the heir's ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeirRoot {
    /// The finalized beacon slot.
    pub slot: u64,
    /// The execution state root of that slot's payload.
    pub state_root: [u8; 32],
}

/// The light client's state, kept with the succession state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeirClient {
    /// The period and committee root in force; `None` until the first
    /// accepted header, when the genesis checkpoint is.
    pub committee: Option<(u64, [u8; 32])>,
    /// The next period's committee root, once a header proved it.
    pub next: Option<[u8; 32]>,
    /// The newest finalized roots, oldest first.
    pub roots: Vec<HeirRoot>,
}

/// Why a header was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeirHeaderError {
    /// The chain names no heir, or its heir names no checkpoint.
    NoCheckpoint,
    /// The update is oversized or does not parse.
    Malformed(String),
    /// The signature period is neither the committee's nor the next one's
    /// with a proved committee.
    Period { signed: u64, held: u64 },
    /// The update does not verify.
    Refused(String),
    /// The next committee is not proved by this update.
    NextCommittee(&'static str),
    /// The header moves nothing: no newer root and no new committee.
    NoProgress,
}

impl std::fmt::Display for HeirHeaderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "heir header refused: {self:?}")
    }
}

impl std::error::Error for HeirHeaderError {}

impl HeirClient {
    /// Whether `root` is one of the finalized roots the client holds.
    #[must_use]
    pub fn holds(&self, root: &[u8; 32]) -> bool {
        self.roots.iter().any(|held| held.state_root == *root)
    }

    /// The newest finalized root.
    #[must_use]
    pub fn newest(&self) -> Option<HeirRoot> {
        self.roots.last().copied()
    }

    /// Verify `header` from `checkpoint` and move the client.
    ///
    /// # Errors
    ///
    /// [`HeirHeaderError`]; the client is left as it was.
    pub fn apply(
        &mut self,
        checkpoint: &SszCommitteePin,
        header: &HeirHeader,
    ) -> Result<HeirRoot, HeirHeaderError> {
        if header.update.len() > MAX_UPDATE_BYTES
            || header.committee.len() != ssz::SYNC_COMMITTEE_SSZ_LEN
        {
            return Err(HeirHeaderError::Malformed(
                "the committee or the update has the wrong size".into(),
            ));
        }
        let schedule = &checkpoint.fork_schedule;
        let update = ssz::parse_finality_update(&header.update, schedule)
            .map_err(|e| HeirHeaderError::Malformed(e.to_string()))?;
        let signed = update.signature_slot / SLOTS_PER_SYNC_COMMITTEE_PERIOD;
        let (held, root) = self
            .committee
            .unwrap_or((checkpoint.period, checkpoint.committee_ssz_root));
        let (committee_ssz_root, rotated) = if signed == held {
            (root, false)
        } else {
            match self.next {
                Some(next) if Some(signed) == held.checked_add(1) => (next, true),
                _ => return Err(HeirHeaderError::Period { signed, held }),
            }
        };
        let adapter = EthereumSyncAdapter::new(HEIR_NETWORK, None, Some(Box::new(PairingBls)))
            .with_ssz_committee_pin(SszCommitteePin {
                period: signed,
                committee_ssz_root,
                genesis_validators_root: checkpoint.genesis_validators_root,
                fork_schedule: schedule.clone(),
            });
        let committee_len = u32::try_from(header.committee.len())
            .map_err(|_| HeirHeaderError::Malformed("the committee is too long".into()))?;
        let mut payload = Vec::with_capacity(4 + header.committee.len() + header.update.len());
        payload.extend_from_slice(&committee_len.to_le_bytes());
        payload.extend_from_slice(&header.committee);
        payload.extend_from_slice(&header.update);
        let verified = adapter
            .verify(
                &RawConsensusEvidence {
                    adapter: AdapterId::from_name(&format!("ethereum-sync-{HEIR_NETWORK}")),
                    evidence_version: 4,
                    network: HEIR_NETWORK.to_string(),
                    payload,
                    declared_height: 0,
                    declared_root: [0; 32],
                    submitter: crate::core::address::Address::zero(),
                },
                &VerificationPolicy::reverification(),
            )
            .map_err(|e| HeirHeaderError::Refused(e.to_string()))?;

        let next = match &header.next {
            Some(next) => {
                Self::check_next(&update, schedule, signed, next)?;
                Some(next.root)
            }
            None => None,
        };
        let newest = self.newest().map(|held| held.slot);
        let newer = newest.is_none_or(|slot| verified.height > slot);
        // A handover learned from an older update is progress too: it is how
        // a client that was away for whole periods catches up.
        let learned = next.is_some() && (rotated || self.next.is_none());
        if !newer && !learned {
            return Err(HeirHeaderError::NoProgress);
        }
        self.committee = Some((signed, committee_ssz_root));
        self.next = if rotated { next } else { self.next.or(next) };
        let accepted = HeirRoot {
            slot: verified.height,
            state_root: verified.state_root,
        };
        if newer {
            self.roots.push(accepted);
            if self.roots.len() > MAX_ROOTS {
                self.roots.remove(0);
            }
        }
        Ok(accepted)
    }

    /// The next committee stands only when the finalized header lies in the
    /// signing period too: a committee read from an unfinalized state could
    /// still be reverted.
    fn check_next(
        update: &ssz::FinalityUpdate,
        schedule: &ForkSchedule,
        signed: u64,
        next: &NextCommittee,
    ) -> Result<(), HeirHeaderError> {
        let period = |slot: u64| slot / SLOTS_PER_SYNC_COMMITTEE_PERIOD;
        if period(update.attested.beacon.slot) != signed
            || period(update.finalized.beacon.slot) != signed
        {
            return Err(HeirHeaderError::NextCommittee(
                "the update does not finalize a header of the signing period",
            ));
        }
        if next.root == [0; 32] {
            return Err(HeirHeaderError::NextCommittee("the root is zero"));
        }
        let [deneb, electra] = NEXT_COMMITTEE_GINDEX;
        let gindex = if ssz::finality_gindex(update.attested.beacon.slot, schedule) == 105 {
            deneb
        } else {
            electra
        };
        let proven =
            crate::cross_domain::evm::sync_committee::walk_branch(next.root, &next.branch, gindex);
        if proven != Some(update.attested.beacon.state_root) {
            return Err(HeirHeaderError::NextCommittee(
                "the branch does not reach the attested state root",
            ));
        }
        Ok(())
    }
}

/// Split a beacon node's `LightClientUpdate` (the SSZ answer of
/// `/eth/v1/beacon/light_client/updates`, without its length and fork digest)
/// into what a [`HeirHeader`] carries: the finality update it contains, the
/// next period's full committee, and its proof.
///
/// # Errors
///
/// The bytes are not a Deneb or later `LightClientUpdate`.
fn split_light_client_update(bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>, NextCommittee), String> {
    let word = |at: usize| -> Result<usize, String> {
        bytes
            .get(at..at + 4)
            .and_then(|raw| raw.try_into().ok())
            .map(|raw| u32::from_le_bytes(raw) as usize)
            .ok_or_else(|| "the update is truncated".to_string())
    };
    let take = |from: usize, len: usize| -> Result<&[u8], String> {
        from.checked_add(len)
            .and_then(|to| bytes.get(from..to))
            .ok_or_else(|| "the update is truncated".to_string())
    };
    let nodes = |raw: &[u8]| -> Vec<[u8; 32]> { raw.as_chunks::<32>().0.to_vec() };
    let committee_len = ssz::SYNC_COMMITTEE_SSZ_LEN;
    // attested offset, committee, next branch, finalized offset, finality
    // branch, sync aggregate, signature slot.
    let fixed =
        |next: usize, finality: usize| 4 + committee_len + 32 * next + 4 + 32 * finality + 160 + 8;
    let attested_at = word(0)?;
    let (next_len, finality_len) = if attested_at == fixed(5, 6) {
        (5, 6)
    } else if attested_at == fixed(6, 7) {
        (6, 7)
    } else {
        return Err(format!(
            "the first offset {attested_at} is no known LightClientUpdate shape"
        ));
    };
    let committee = take(4, committee_len)?.to_vec();
    let next_branch = nodes(take(4 + committee_len, 32 * next_len)?);
    let finalized_word = 4 + committee_len + 32 * next_len;
    let finalized_at = word(finalized_word)?;
    // Finality branch, sync aggregate and signature slot, in the order the
    // finality update keeps them.
    let tail = take(finalized_word + 4, 32 * finality_len + 168)?;
    let attested = finalized_at
        .checked_sub(attested_at)
        .ok_or_else(|| "the header offsets are out of order".to_string())
        .and_then(|len| take(attested_at, len))?;
    let finalized = bytes
        .get(finalized_at..)
        .ok_or_else(|| "the update is truncated".to_string())?;
    let head = 8 + tail.len();
    let offset = |value: usize| u32::try_from(value).map_err(|_| "offset overflow".to_string());
    let mut update = Vec::with_capacity(head + attested.len() + finalized.len());
    update.extend_from_slice(&offset(head)?.to_le_bytes());
    update.extend_from_slice(&offset(head + attested.len())?.to_le_bytes());
    update.extend_from_slice(tail);
    update.extend_from_slice(attested);
    update.extend_from_slice(finalized);
    let root = ssz::sync_committee_root(&committee).map_err(|e| e.to_string())?;
    Ok((
        update,
        committee,
        NextCommittee {
            root,
            branch: next_branch,
        },
    ))
}

/// A `SyncCommittee` out of what a beacon node serves: its own SSZ bytes, or
/// the `LightClientUpdate` of the period before, which carries it as the next
/// committee.
///
/// # Errors
///
/// The bytes are neither.
fn committee_from_beacon(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.len() == ssz::SYNC_COMMITTEE_SSZ_LEN {
        return Ok(bytes.to_vec());
    }
    split_light_client_update(unframed(bytes)).map(|(_, committee, _)| committee)
}

/// The SSZ root of the committee [`committee_from_beacon`] reads: what the
/// ceremony writes into the genesis.
///
/// # Errors
///
/// As [`committee_from_beacon`].
pub fn committee_root_from_beacon(bytes: &[u8]) -> Result<[u8; 32], String> {
    ssz::sync_committee_root(&committee_from_beacon(bytes)?).map_err(|e| e.to_string())
}

/// The header that relays `update` signed by `committee`. `update` is a
/// `LightClientFinalityUpdate`, or a `LightClientUpdate`, which also hands
/// the next committee over.
///
/// # Errors
///
/// The committee is unreadable.
pub fn header_from_beacon(update: &[u8], committee: &[u8]) -> Result<HeirHeader, String> {
    let committee = committee_from_beacon(committee)?;
    Ok(
        if let Ok((update, _, next)) = split_light_client_update(unframed(update)) {
            HeirHeader {
                committee,
                update,
                next: Some(next),
            }
        } else {
            HeirHeader {
                committee,
                update: update.to_vec(),
                next: None,
            }
        },
    )
}

/// `/eth/v1/beacon/light_client/updates` frames each update with its length
/// (eight bytes, little endian, counting the digest) and its fork digest. The
/// first update of such an answer, or the bytes as they are.
fn unframed(bytes: &[u8]) -> &[u8] {
    const DIGEST: usize = 4;
    bytes
        .split_first_chunk::<8>()
        .and_then(|(len, rest)| {
            let len = usize::try_from(u64::from_le_bytes(*len)).ok()?;
            rest.get(DIGEST..len)
        })
        .unwrap_or(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UPDATE: &[u8] =
        include_bytes!("../../../tests/vectors/ethereum/fulu-p1915-finality-update.ssz");
    const UPDATE_508: &[u8] =
        include_bytes!("../../../tests/vectors/ethereum/fulu-p1915-finality-update-508.ssz");
    const COMMITTEE: &[u8] =
        include_bytes!("../../../tests/vectors/ethereum/fulu-p1915-committee.ssz");
    const PERIOD: u64 = 1_915;
    const COMMITTEE_ROOT: &str = "e74fea87ad2fcc14a1f8fcc4b7364216a20aab11d3860690811b61eb35ffa659";

    fn checkpoint(period: u64) -> HeirCheckpoint {
        HeirCheckpoint {
            period,
            sync_committee_root: COMMITTEE_ROOT.into(),
            ..HeirCheckpoint::template(1).unwrap()
        }
    }

    fn header(update: &[u8]) -> HeirHeader {
        HeirHeader {
            committee: COMMITTEE.to_vec(),
            update: update.to_vec(),
            next: None,
        }
    }

    fn real_root() -> [u8; 32] {
        hex_array(
            "6a49d5a110676d5ec0d98f424251ad26d1b773b00c09ddeaaabea9d4c04fa2a4",
            "root",
        )
        .unwrap()
    }

    /// A finality update of Ethereum mainnet, as a beacon node served it,
    /// gives the chain that block's execution state root.
    #[test]
    fn a_real_mainnet_header_anchors_the_heirs_root() {
        let pin = checkpoint(PERIOD).pin().unwrap();
        let mut client = HeirClient::default();
        assert!(!client.holds(&real_root()));
        let accepted = client.apply(&pin, &header(UPDATE)).unwrap();
        assert_eq!(accepted.slot, 15_692_704);
        assert_eq!(accepted.state_root, real_root());
        assert!(client.holds(&real_root()));
        assert_eq!(client.newest(), Some(accepted));
        // The same header again moves nothing, so it is refused: a free
        // transaction cannot fill a block twice.
        let before = client.clone();
        assert_eq!(
            client.apply(&pin, &header(UPDATE)),
            Err(HeirHeaderError::NoProgress)
        );
        assert_eq!(client, before);
    }

    #[test]
    fn a_header_the_committee_did_not_sign_is_refused() {
        let pin = checkpoint(PERIOD).pin().unwrap();
        for (what, at) in [
            ("signature", 250),
            ("attested header", 420),
            ("payload", 1_900),
        ] {
            let mut update = UPDATE.to_vec();
            update[at] ^= 1;
            let mut client = HeirClient::default();
            assert!(client.apply(&pin, &header(&update)).is_err(), "{what}");
            assert_eq!(client, HeirClient::default(), "{what}");
        }
        // Another committee than the pinned one, however well formed.
        let mut committee = COMMITTEE.to_vec();
        committee.swap(0, 48);
        let forged = HeirHeader {
            committee,
            ..header(UPDATE)
        };
        assert!(HeirClient::default().apply(&pin, &forged).is_err());
    }

    /// Only the committee in force signs; the next one after its root was
    /// proved, and no other period at all.
    #[test]
    fn a_period_without_a_proved_committee_is_refused() {
        let early = checkpoint(PERIOD - 1).pin().unwrap();
        let mut client = HeirClient::default();
        assert_eq!(
            client.apply(&early, &header(UPDATE)),
            Err(HeirHeaderError::Period {
                signed: PERIOD,
                held: PERIOD - 1
            })
        );
        // Once the handover is known the same header rotates the client.
        client.next = Some(hex_array(COMMITTEE_ROOT, "root").unwrap());
        client.apply(&early, &header(UPDATE)).unwrap();
        assert_eq!(
            client.committee,
            Some((PERIOD, hex_array(COMMITTEE_ROOT, "root").unwrap()))
        );
        assert_eq!(client.next, None);
        // A skipped period stays closed.
        let far = checkpoint(PERIOD - 2).pin().unwrap();
        let mut client = HeirClient {
            next: Some(hex_array(COMMITTEE_ROOT, "root").unwrap()),
            ..HeirClient::default()
        };
        assert!(client.apply(&far, &header(UPDATE)).is_err());
    }

    /// A claimed next committee without its branch moves nothing, not even
    /// the root the rest of the header proves.
    #[test]
    fn a_next_committee_needs_its_branch() {
        let pin = checkpoint(PERIOD).pin().unwrap();
        let mut client = HeirClient::default();
        for branch in [Vec::new(), vec![[0; 32]; 5], vec![[0; 32]; 6]] {
            let claimed = HeirHeader {
                next: Some(NextCommittee {
                    root: [7; 32],
                    branch,
                }),
                ..header(UPDATE)
            };
            assert!(matches!(
                client.apply(&pin, &claimed),
                Err(HeirHeaderError::NextCommittee(_))
            ));
        }
        assert_eq!(client, HeirClient::default());
    }

    /// A `LightClientUpdate` holds a finality update; taking it apart gives
    /// back the bytes a beacon node serves for the finality endpoint.
    #[test]
    fn a_light_client_update_splits_into_its_finality_update() {
        let word = |at: usize| u32::from_le_bytes(UPDATE[at..at + 4].try_into().unwrap()) as usize;
        let (attested_at, finalized_at) = (word(0), word(4));
        let branch = [[3u8; 32]; 6];
        let fixed = 4 + COMMITTEE.len() + 192 + 4 + (attested_at - 8);
        let mut full = u32::try_from(fixed).unwrap().to_le_bytes().to_vec();
        full.extend_from_slice(COMMITTEE);
        full.extend_from_slice(branch.as_flattened());
        full.extend_from_slice(
            &u32::try_from(fixed + finalized_at - attested_at)
                .unwrap()
                .to_le_bytes(),
        );
        full.extend_from_slice(&UPDATE[8..]);
        let mut framed = (full.len() as u64 + 4).to_le_bytes().to_vec();
        framed.extend_from_slice(&[9; 4]);
        framed.extend_from_slice(&full);
        for served in [&full, &framed] {
            let header = header_from_beacon(served, served).unwrap();
            assert_eq!(header.update, UPDATE);
            assert_eq!(header.committee, COMMITTEE);
            let next = header.next.unwrap();
            assert_eq!(hex::encode(next.root), COMMITTEE_ROOT);
            assert_eq!(next.branch, branch);
        }
        assert_eq!(
            header_from_beacon(UPDATE_508, COMMITTEE).unwrap(),
            header(UPDATE_508)
        );
        assert!(split_light_client_update(&full[..full.len() / 2]).is_err());
        assert!(split_light_client_update(UPDATE).is_err());
        assert!(committee_from_beacon(&[]).is_err());
    }
}
