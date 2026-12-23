//! A hub for the follow mode tests: the chain's own account state behind the
//! RPC methods a domain producer calls. A carried commitment runs through the
//! settlement door a block uses, and every checkpoint has a certificate that
//! verifies.
//!
//! Convenience: `#[cfg(test)]` fixture of the `budlum-domain-producer` binary.

use std::sync::{Arc, Mutex};

/// A lane's members and their signers.
type LaneSigners = Vec<([u8; 32], LaneSigner)>;

use budlum_core::consensus::global_block::{LaneSetRoots, FINALITY_POLICY_ID};
use budlum_core::consensus::ldf::certificate::{
    CheckpointSubject, LaneAttestation, LdfCertificate,
};
use budlum_core::consensus::ldf::lanes::{LaneMember, LaneSet};
use budlum_core::consensus::ldf::params::LdfParams;
use budlum_core::consensus::ldf::sig::{BudlRow, Lane, LaneSigner};
use budlum_core::consensus::universal_finality::FinalityGrade;
use budlum_core::core::account::AccountState;
use budlum_core::core::transaction::{Transaction, TransactionType};
use budlum_core::cross_domain::external::IntakeState;
use budlum_core::cross_domain::hub_events::EventList;
use budlum_core::crypto::facts::QuantumClass;
use budlum_core::domain::{ConsensusDomain, DomainStatus};
use budlum_core::light_client::ldf_proof::checkpoint_proof;
use budlum_core::settlement::domains::{execute_settlement_tx, SettlementTxContext};
use jsonrpsee::server::ServerHandle;
use jsonrpsee::types::ErrorObjectOwned;
use jsonrpsee::RpcModule;
use serde_json::{json, Value};

pub const CHAIN: u64 = 45_262;

/// The slots one lane A test key signs, and half the slots of a lane B one:
/// a checkpoint of [`CHAIN`] is two blocks.
const KEY_CHECKPOINTS: u64 = 8;

type Lanes = [LaneSet; 2];

struct Inner {
    domain: u32,
    state: AccountState,
    lanes: Lanes,
    signers: [Vec<([u8; 32], LaneSigner)>; 2],
    /// Every certificate with the lane sets that signed it.
    certificates: Vec<(LdfCertificate, Lanes)>,
    /// Refusals of the settlement door.
    refused: Vec<String>,
}

#[derive(Clone)]
pub struct EchoHub(Arc<Mutex<Inner>>);

fn refuse(why: impl ToString) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-32_000, why.to_string(), None::<()>)
}

impl EchoHub {
    /// A hub with `domain` in its registry and its first checkpoint
    /// certified.
    pub fn new(domain: ConsensusDomain) -> Self {
        let id = domain.id;
        let mut state = AccountState::new();
        state.settlement.domains.register(domain).unwrap();
        let hub = Self(Arc::new(Mutex::new(Inner {
            domain: id,
            state,
            lanes: [LaneSet::new(Lane::A), LaneSet::new(Lane::B)],
            signers: [Vec::new(), Vec::new()],
            certificates: Vec::new(),
            refused: Vec::new(),
        })));
        hub.finalize_checkpoint();
        hub
    }

    /// The lanes whose keys sign from checkpoint number `first` on.
    fn seat(first: u64) -> (Lanes, [LaneSigners; 2]) {
        let interval = LdfParams::for_chain(CHAIN).checkpoint_blocks;
        let mut lanes = [LaneSet::new(Lane::A), LaneSet::new(Lane::B)];
        let mut signers = [Vec::new(), Vec::new()];
        for i in 1..=3u8 {
            let budl =
                LaneSigner::lane_a_from_chain(BudlRow::TestFast, [i; 32], interval, first, None)
                    .unwrap();
            let lms = LaneSigner::lms_in_era(
                budlum_budl::lms::LmsHeight::H5,
                [0x40 | i; 32],
                [i; 16],
                first * interval,
                None,
            );
            for (lane, signer, id) in [(0, budl, [i; 32]), (1, lms, [0x80 | i; 32])] {
                lanes[lane]
                    .insert(LaneMember {
                        id,
                        weight: 10,
                        key: signer.key(),
                        export_key: Vec::new(),
                        next: None,
                        standby: None,
                    })
                    .unwrap();
                signers[lane].push((id, signer));
            }
        }
        (lanes, signers)
    }

    /// Move the hub to its next checkpoint and certify it.
    pub fn finalize_checkpoint(&self) {
        let hub = &mut *self.0.lock().unwrap();
        let interval = LdfParams::for_chain(CHAIN).checkpoint_blocks;
        let index = u8::try_from(hub.certificates.len() + 1).unwrap();
        let height = u64::from(index) * interval;
        if (u64::from(index) - 1).is_multiple_of(KEY_CHECKPOINTS) {
            (hub.lanes, hub.signers) = Self::seat(u64::from(index));
        }
        let subject = CheckpointSubject {
            chain_id: CHAIN,
            height,
            block_hash: [index; 32],
            lock_hash: [1; 32],
            state_root: [2; 32],
            prev_certificate: hub
                .certificates
                .last()
                .map_or([0; 32], |(last, _)| last.digest()),
            lane_set_roots: LaneSetRoots {
                lane_a: hub.lanes[0].root(),
                lane_b: hub.lanes[1].root(),
            },
            policy_id: FINALITY_POLICY_ID,
        };
        let sign = |signers: &mut Vec<([u8; 32], LaneSigner)>, message: &[u8]| {
            signers
                .iter_mut()
                .map(|(member, signer)| LaneAttestation {
                    member: *member,
                    signature: signer.sign(height, message).unwrap(),
                })
                .collect()
        };
        let [a, b] = &mut hub.signers;
        let certificate = LdfCertificate {
            lane_a: sign(a, &subject.message(Lane::A)),
            lane_b: sign(b, &subject.message(Lane::B)),
            subject,
        };
        let ldf = &mut hub.state.settlement.ldf;
        ldf.record_certificate(height, certificate.digest())
            .unwrap();
        ldf.checkpoint_hashes
            .insert(height, certificate.subject.block_hash);
        hub.state.current_block_height = height + 1;
        hub.certificates.push((certificate, hub.lanes.clone()));
    }

    pub fn domain(&self) -> ConsensusDomain {
        let hub = self.0.lock().unwrap();
        let domain = hub.state.settlement.domains.get(hub.domain).unwrap();
        domain.clone()
    }

    fn class(&self, domain: &ConsensusDomain) -> QuantumClass {
        self.with_state(|state| state.settlement.domains.quantum_class(domain))
    }

    /// Run `write` on the hub's state.
    pub fn with_state<T>(&self, write: impl FnOnce(&mut AccountState) -> T) -> T {
        write(&mut self.0.lock().unwrap().state)
    }

    pub fn grade(&self, checkpoint: u64) -> FinalityGrade {
        let hub = self.0.lock().unwrap();
        hub.state
            .settlement
            .ldf
            .co_finality(checkpoint)
            .unwrap()
            .grade
    }

    /// The echo domains recorded for `checkpoint`.
    ///
    /// Convenience: read by the follow tests of this binary.
    pub fn echoed_by(&self, checkpoint: u64) -> Vec<u32> {
        let hub = self.0.lock().unwrap();
        let counted = hub.state.settlement.ldf.counted_echo_domains(checkpoint);
        counted.iter().map(|domain| domain.domain_id).collect()
    }

    pub fn refused(&self) -> Vec<String> {
        self.0.lock().unwrap().refused.clone()
    }

    pub fn is_active(&self) -> bool {
        self.domain().status == DomainStatus::Active
    }

    fn carry(&self, tx: &Transaction) -> Result<String, ErrorObjectOwned> {
        let TransactionType::Settlement(settlement) = &tx.tx_type else {
            return Err(refuse("not a settlement transaction"));
        };
        let hub = &mut *self.0.lock().unwrap();
        let context = SettlementTxContext {
            sender: tx.from,
            chain_id: CHAIN,
            fee: 0,
            bls: IntakeState::production_bls,
        };
        execute_settlement_tx(&mut hub.state, &context, settlement).map_err(|why| {
            hub.refused.push(why.to_string());
            refuse(why)
        })?;
        Ok(tx.hash.clone())
    }

    fn proof(&self, height: Option<u64>) -> Result<Value, ErrorObjectOwned> {
        let hub = self.0.lock().unwrap();
        let (certificate, lanes) = hub
            .certificates
            .iter()
            .rev()
            .find(|(c, _)| height.is_none_or(|height| c.subject.height == height))
            .ok_or_else(|| refuse("no LDF certificate at this height"))?;
        serde_json::to_value(checkpoint_proof(certificate, &lanes[0], &lanes[1], None))
            .map_err(refuse)
    }

    /// Serve the hub over HTTP.
    pub async fn serve(&self) -> (String, ServerHandle) {
        let server = jsonrpsee::server::ServerBuilder::default()
            .build("127.0.0.1:0")
            .await
            .unwrap();
        let url = format!("http://{}", server.local_addr().unwrap());
        let mut module = RpcModule::new(self.clone());
        module
            .register_method("bud_chainId", |_, _, _| format!("0x{CHAIN:x}"))
            .unwrap();
        module
            .register_method("bud_getNonce", |_, _, _| "0x0")
            .unwrap();
        module
            .register_method("bud_getAuthPolicy", |_, _, _| Value::Null)
            .unwrap();
        module
            .register_method("bud_sendRawTransaction", |params, hub, _| {
                hub.carry(&params.one::<Transaction>()?)
            })
            .unwrap();
        module
            .register_method("bud_getDomainInfo", |_, hub, _| {
                let domain = hub.domain();
                let (admitted, changes, disabled) = hub.with_state(|state| {
                    (
                        state.poa_admission(domain.id),
                        state.settlement.domains.signer_set_changes(domain.id),
                        state.scheme_registry.disabled(),
                    )
                });
                json!({
                    "record": serde_json::to_string(&domain).unwrap(),
                    "quantumClass": hub.class(&domain).as_str(),
                    "admittedAuthorities": admitted,
                    "zkState": null,
                    "signerSetChanges": format!("0x{changes:x}"),
                    "disabledSchemes": disabled,
                })
            })
            .unwrap();
        module
            .register_method("bud_getDomainEvents", |params, hub, _| {
                let (domain, height): (u32, u64) = params.parse()?;
                let hub = hub.0.lock().unwrap();
                serde_json::to_value(EventList::read(&hub.state, domain, height)).map_err(refuse)
            })
            .unwrap();
        module
            .register_method("bud_getDomainCommitment", |params, hub, _| {
                let (domain, height): (u32, u64) = params.parse()?;
                let hub = hub.0.lock().unwrap();
                let held = hub
                    .state
                    .settlement
                    .commitments
                    .get(domain, height, 0)
                    .ok_or_else(|| refuse("no accepted commitment"))?;
                Ok::<_, ErrorObjectOwned>(json!({ "commitment": {
                    "domainBlockHash": hex::encode(held.domain_block_hash),
                    "sequence": "0x0",
                }}))
            })
            .unwrap();
        module
            .register_method("bud_getPendingDeliveries", |params, hub, _| {
                let domain: u32 = params.one()?;
                let hub = hub.0.lock().unwrap();
                Ok::<_, ErrorObjectOwned>(
                    budlum_core::settlement::delivery::pending_deliveries_json(
                        &hub.state, CHAIN, domain,
                    ),
                )
            })
            .unwrap();
        module
            .register_method("bud_getLdfCheckpointProof", |params, hub, _| {
                hub.proof(params.one()?)
            })
            .unwrap();
        (url, server.start(module))
    }
}
