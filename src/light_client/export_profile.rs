//! Export proof profiles: Budlum finality checked by another chain.
//!
//! A target chain verifies the hub itself (the pull mode). Each target asks
//! for the scheme it can check, so the hub serves one proof per profile:
//!
//! | Profile    | Target                       | Lane A                          | Lane B          |
//! |------------|------------------------------|---------------------------------|-----------------|
//! | `evm-ldf`  | EVM chains                   | BLS12-381 quorum (EIP-2537)     | LMS over SHA-256 |
//! | `wasm-ldf` | Cosmos chains (CosmWasm)     | BLS12-381 quorum (host pairing) | LMS over SHA-256 |
//!
//! Both profiles verify the same rule: two thirds of lane A weight signed
//! the checkpoint with BLS, and two thirds of the work-lane committee signed
//! its subject with LMS. Lane A's BLS keys are committed in the lane A set
//! root (each member's `export_key`), so the target checks them against the
//! root the certified subject names; the BPQS lane key enters only by its
//! digest. There is no BLS-only mode, no optimistic window, no fixed
//! attesting key, no ML-DSA and no Ed25519 path, and a target contract has
//! no admin key, no upgrade path and no pause switch. A target without a
//! BLS pairing keeps its verifier closed.
//!
//! The committee is followed through the `next_lane_set_root` of the last
//! checkpoint block of an epoch: the proof carries that block's hash
//! preimage and the next sets, the target recomputes the block hash the
//! certified subject names, reads the root from the lock fields and checks
//! the next sets against it.
//!
//! This module is the reference both target verifiers mirror; the tests
//! below generate the fixture the Foundry tests replay.

use budlum_types::ldf::{
    dec_u128, hash_fields, hex32, hex_bytes, keyed_root, lane_root, member_leaf, verify_lane,
    LaneMemberWire, LaneSignature, LdfSubject, Quorum, LANE_B_TAG, LANE_SET_DOMAIN,
};
use serde::{Deserialize, Serialize};

use crate::consensus::ldf::certificate::LdfCertificate;
use crate::consensus::ldf::lanes::LaneSet;

/// The export proof profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExportProfile {
    /// EVM chains: BLS12-381 through the EIP-2537 precompiles, LMS through
    /// the SHA-256 precompile.
    #[serde(rename = "evm-ldf")]
    EvmLdf,
    /// Cosmos chains: a CosmWasm light client with the host's BLS12-381
    /// pairing; closed where the host offers none.
    #[serde(rename = "wasm-ldf")]
    WasmLdf,
}

impl ExportProfile {
    /// The profile named `name`.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "evm-ldf" => Some(Self::EvmLdf),
            "wasm-ldf" => Some(Self::WasmLdf),
            _ => None,
        }
    }

    /// The profile's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::EvmLdf => "evm-ldf",
            Self::WasmLdf => "wasm-ldf",
        }
    }
}

/// A lane A member as a target reads it: the BPQS lane key enters only by
/// its digest, the BLS key in full.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportLaneAMember {
    /// The account id.
    #[serde(with = "hex32")]
    pub id: [u8; 32],
    /// Its stake.
    #[serde(with = "dec_u128")]
    pub weight: u128,
    /// The digest of its lane A (BPQS) key.
    #[serde(with = "hex32")]
    pub key_digest: [u8; 32],
    /// Its BLS12-381 public key, 96-byte compressed G2 (empty: cannot sign).
    #[serde(with = "hex_bytes")]
    pub export_key: Vec<u8>,
}

impl ExportLaneAMember {
    /// The member's leaf in the lane A set.
    #[must_use]
    pub fn leaf(&self) -> [u8; 32] {
        member_leaf(&self.id, self.weight, &self.key_digest, &self.export_key)
    }
}

/// The root of a lane A list given in id order.
///
/// # Errors
///
/// [`ExportError::Order`] when the ids are not strictly increasing.
pub fn lane_a_root(members: &[ExportLaneAMember]) -> Result<[u8; 32], ExportError> {
    if members.windows(2).any(|w| w[0].id >= w[1].id) {
        return Err(ExportError::Order);
    }
    let leaves: Vec<([u8; 32], [u8; 32])> = members.iter().map(|m| (m.id, m.leaf())).collect();
    Ok(keyed_root(LANE_SET_DOMAIN, &leaves))
}

/// Lane A's BLS quorum for one checkpoint: the aggregate of the precommit
/// signatures over `checkpoint_signing_message`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlsQuorum {
    /// The epoch the precommits signed.
    pub epoch: u64,
    /// One bit per lane A member in id order, low bit first.
    #[serde(with = "hex_bytes")]
    pub signers: Vec<u8>,
    /// The aggregate signature, 48-byte compressed G1.
    #[serde(with = "hex_bytes")]
    pub aggregate_signature: Vec<u8>,
}

/// A committee rotation: the hash preimage of the epoch's last checkpoint
/// block and the sets its `next_lane_set_root` commits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportRotation {
    /// The fields the block hash frames (`Block::hash_preimage_fields`).
    pub header_fields: Vec<HexBytes>,
    /// The next lane A set, in id order.
    pub next_lane_a: Vec<ExportLaneAMember>,
    /// The next work-lane committee.
    pub next_lane_b: Vec<LaneMemberWire>,
    /// The root of the next committee seat table.
    #[serde(with = "hex32")]
    pub seats_root: [u8; 32],
}

/// Bytes serialized as hex.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HexBytes(#[serde(with = "hex_bytes")] pub Vec<u8>);

/// One export proof (`bud_getLdfExportProof`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LdfExportProof {
    /// The profile the proof is for.
    pub profile: ExportProfile,
    /// The certified subject.
    pub subject: LdfSubject,
    /// Lane A as it certified the checkpoint, in id order.
    pub lane_a: Vec<ExportLaneAMember>,
    /// The work-lane committee as it certified the checkpoint.
    pub lane_b: Vec<LaneMemberWire>,
    /// Lane A's BLS quorum.
    pub bls: BlsQuorum,
    /// The committee's LMS signatures over the subject.
    pub lane_b_signatures: Vec<LaneSignature>,
    /// The committee rotation, when the checkpoint commits one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation: Option<ExportRotation>,
}

/// What a target trusts: the chain, the policy and the two set roots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportTrust {
    /// The Budlum chain id.
    pub chain_id: u64,
    /// The finality policy.
    pub policy_id: u32,
    /// Lane A's set root.
    #[serde(with = "hex32")]
    pub lane_a_root: [u8; 32],
    /// The committee's set root.
    #[serde(with = "hex32")]
    pub lane_b_root: [u8; 32],
}

/// A checkpoint a target accepted, and the trust after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedExport {
    /// The checkpoint height.
    pub height: u64,
    /// Its block hash.
    pub block_hash: [u8; 32],
    /// The state root after it.
    pub state_root: [u8; 32],
    /// The trust for the next proof (moved by a rotation).
    pub trust: ExportTrust,
}

/// Why a target refuses an export proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportError {
    /// Another chain or policy.
    WrongChain,
    /// The subject names sets the target does not trust.
    SetsNotTrusted,
    /// A member list does not hash to its root.
    SetRootMismatch,
    /// A lane A list out of id order.
    Order,
    /// A malformed signer bitmap.
    Bitmap,
    /// A signer without a BLS key, or a key that does not decode.
    BadBlsKey,
    /// The BLS aggregate does not verify.
    BadBlsSignature,
    /// A lane holds less than two thirds.
    NoQuorum(&'static str),
    /// A lane B signature does not verify.
    LaneB(budlum_types::ldf::LdfVerifyError),
    /// The rotation preimage does not hash to the block, or carries no root.
    Rotation(&'static str),
}

impl std::fmt::Display for ExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongChain => f.write_str("another chain or finality policy"),
            Self::SetsNotTrusted => f.write_str("the subject names sets the target does not trust"),
            Self::SetRootMismatch => f.write_str("a member list does not hash to its root"),
            Self::Order => f.write_str("a lane A list out of id order"),
            Self::Bitmap => f.write_str("a malformed signer bitmap"),
            Self::BadBlsKey => f.write_str("a signer without a valid BLS key"),
            Self::BadBlsSignature => f.write_str("the BLS aggregate does not verify"),
            Self::NoQuorum(lane) => write!(f, "{lane} holds less than two thirds"),
            Self::LaneB(e) => write!(f, "lane B: {e}"),
            Self::Rotation(why) => write!(f, "rotation: {why}"),
        }
    }
}

/// The bytes lane A's BLS quorum signs: the precommit message of the
/// checkpoint the subject names.
#[must_use]
pub fn bls_message(subject: &LdfSubject, epoch: u64) -> Vec<u8> {
    crate::chain::finality::checkpoint_signing_message(
        subject.chain_id,
        epoch,
        subject.height,
        &hex::encode(subject.block_hash),
    )
}

/// The `next_lane_set_root` a header commits for these sets (the node's
/// `set_commitments`).
#[must_use]
pub fn next_lane_set_root(
    lane_a_root: &[u8; 32],
    lane_b_root: &[u8; 32],
    seats_root: &[u8; 32],
) -> [u8; 32] {
    hash_fields(&[
        b"BDLM_NEXT_LANE_SET_V1",
        lane_a_root,
        lane_b_root,
        seats_root,
    ])
}

/// Read the `next_lane_set_root` from a block hash preimage that hashes to
/// `block_hash`.
///
/// # Errors
///
/// [`ExportError::Rotation`] when the fields do not hash to the block, the
/// lock field is short, or it carries no root.
pub fn rotation_root(fields: &[HexBytes], block_hash: &[u8; 32]) -> Result<[u8; 32], ExportError> {
    use crate::core::block::{LOCK_NEXT_LANE_SET_ROOT_AT, PREIMAGE_LOCK_FIELD};
    let refs: Vec<&[u8]> = fields.iter().map(|f| f.0.as_slice()).collect();
    if refs.first().copied() != Some(b"BDLM_BLOCK_V5".as_slice()) {
        return Err(ExportError::Rotation("not a block hash preimage"));
    }
    if hash_fields(&refs) != *block_hash {
        return Err(ExportError::Rotation(
            "the preimage does not hash to the block",
        ));
    }
    let lock = refs
        .get(PREIMAGE_LOCK_FIELD)
        .ok_or(ExportError::Rotation("no lock fields"))?;
    let at = LOCK_NEXT_LANE_SET_ROOT_AT;
    if lock.len() < at + 33
        || refs.get(PREIMAGE_LOCK_FIELD - 1).copied()
            != Some(b"BDLM_BLOCK_LOCK_FIELDS_V1".as_slice())
    {
        return Err(ExportError::Rotation("no lock fields"));
    }
    if lock[at] != 1 {
        return Err(ExportError::Rotation("the block commits no next lane sets"));
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&lock[at + 1..at + 33]);
    Ok(root)
}

fn bls_signers(n: usize, bitmap: &[u8]) -> Result<Vec<usize>, ExportError> {
    if bitmap.len() != n.div_ceil(8) {
        return Err(ExportError::Bitmap);
    }
    if n % 8 != 0 {
        if let Some(last) = bitmap.last() {
            if last >> (n % 8) != 0 {
                return Err(ExportError::Bitmap);
            }
        }
    }
    Ok((0..n)
        .filter(|i| bitmap[i / 8] & (1 << (i % 8)) != 0)
        .collect())
}

/// Verify lane A's BLS quorum against its member list.
fn verify_bls_quorum(
    lane_a: &[ExportLaneAMember],
    subject: &LdfSubject,
    bls: &BlsQuorum,
) -> Result<(), ExportError> {
    use bls12_381::{G2Affine, G2Projective};
    let signers = bls_signers(lane_a.len(), &bls.signers)?;
    let total = lane_a.iter().fold(0u128, |a, m| a.saturating_add(m.weight));
    let mut signed = 0u128;
    let mut aggregate = G2Projective::identity();
    for i in &signers {
        let member = &lane_a[*i];
        let bytes: [u8; 96] = member
            .export_key
            .as_slice()
            .try_into()
            .map_err(|_| ExportError::BadBlsKey)?;
        let key = Option::<G2Affine>::from(G2Affine::from_compressed(&bytes))
            .ok_or(ExportError::BadBlsKey)?;
        aggregate += G2Projective::from(key);
        signed = signed.saturating_add(member.weight);
    }
    if total == 0 || signed.saturating_mul(3) < total.saturating_mul(2) {
        return Err(ExportError::NoQuorum("lane A"));
    }
    let key = G2Affine::from(aggregate).to_compressed();
    crate::chain::finality::verify_bls_sig(
        &key,
        &bls_message(subject, bls.epoch),
        &bls.aggregate_signature,
    )
    .map_err(|_| ExportError::BadBlsSignature)
}

/// Verify an export proof the way a target does, and return the checkpoint
/// and the trust after it.
///
/// # Errors
///
/// [`ExportError`] naming the first check that fails.
pub fn verify_export_proof(
    trust: &ExportTrust,
    proof: &LdfExportProof,
) -> Result<VerifiedExport, ExportError> {
    let s = &proof.subject;
    if s.chain_id != trust.chain_id || s.policy_id != trust.policy_id {
        return Err(ExportError::WrongChain);
    }
    if s.lane_a_root != trust.lane_a_root || s.lane_b_root != trust.lane_b_root {
        return Err(ExportError::SetsNotTrusted);
    }
    if lane_a_root(&proof.lane_a)? != trust.lane_a_root
        || lane_root(&proof.lane_b).map_err(ExportError::LaneB)? != trust.lane_b_root
    {
        return Err(ExportError::SetRootMismatch);
    }
    verify_bls_quorum(&proof.lane_a, s, &proof.bls)?;
    verify_lane(
        LANE_B_TAG,
        &proof.lane_b,
        s.height,
        &s.message(LANE_B_TAG),
        &proof.lane_b_signatures,
        Quorum::TwoThirds,
    )
    .map_err(|e| match e {
        budlum_types::ldf::LdfVerifyError::NoQuorum => ExportError::NoQuorum("lane B"),
        other => ExportError::LaneB(other),
    })?;
    let mut next = *trust;
    if let Some(r) = &proof.rotation {
        let root = rotation_root(&r.header_fields, &s.block_hash)?;
        let a = lane_a_root(&r.next_lane_a)?;
        let b = lane_root(&r.next_lane_b).map_err(ExportError::LaneB)?;
        if next_lane_set_root(&a, &b, &r.seats_root) != root {
            return Err(ExportError::Rotation(
                "the next sets are not the committed ones",
            ));
        }
        next.lane_a_root = a;
        next.lane_b_root = b;
    }
    Ok(VerifiedExport {
        height: s.height,
        block_hash: s.block_hash,
        state_root: s.state_root,
        trust: next,
    })
}

/// A lane A set as a target reads it, in id order.
#[must_use]
pub fn export_lane_a(set: &LaneSet) -> Vec<ExportLaneAMember> {
    set.members
        .values()
        .map(|m| ExportLaneAMember {
            id: m.id,
            weight: m.weight,
            key_digest: m.key.digest(),
            export_key: m.export_key.clone(),
        })
        .collect()
}

/// Build an export proof from a certificate, the sets that signed it, lane
/// A's BLS quorum and (at the last checkpoint of an epoch) the rotation.
#[must_use]
pub fn export_proof(
    profile: ExportProfile,
    certificate: &LdfCertificate,
    lane_a: &LaneSet,
    committee: &LaneSet,
    bls: BlsQuorum,
    rotation: Option<ExportRotation>,
) -> LdfExportProof {
    use super::ldf_proof::{certificate_wire, lane_set_wire};
    let wire = certificate_wire(certificate);
    LdfExportProof {
        profile,
        subject: wire.subject,
        lane_a: export_lane_a(lane_a),
        lane_b: lane_set_wire(committee),
        bls,
        lane_b_signatures: wire.lane_b,
        rotation,
    }
}

/// Lane A's BLS quorum from a BLS finality certificate: the certificate's
/// signers (by address, from the snapshot it was counted under) re-indexed
/// over lane A in id order.
///
/// # Errors
///
/// A signer that is not a lane A member: the aggregate then holds a key the
/// target cannot account for.
pub fn bls_quorum_from(
    cert: &crate::chain::finality::FinalityCert,
    snapshot: &crate::chain::finality::ValidatorSetSnapshot,
    lane_a: &LaneSet,
) -> Result<BlsQuorum, String> {
    let order: Vec<[u8; 32]> = lane_a.members.keys().copied().collect();
    let mut bitmap = vec![0u8; order.len().div_ceil(8)];
    for (i, v) in snapshot.validators.iter().enumerate() {
        if cert
            .bitmap
            .get(i / 8)
            .is_some_and(|b| b & (1 << (i % 8)) != 0)
        {
            let at = order
                .binary_search(&v.address.0)
                .map_err(|_| format!("signer {} is not a lane A member", v.address))?;
            bitmap[at / 8] |= 1 << (at % 8);
        }
    }
    Ok(BlsQuorum {
        epoch: cert.epoch,
        signers: bitmap,
        aggregate_signature: cert.agg_sig_bls.clone(),
    })
}

/// A compressed G2 point in the EIP-2537 encoding: `x.c0 | x.c1 | y.c0 |
/// y.c1`, each coordinate left-padded to 64 bytes.
#[must_use]
pub fn g2_eip2537(compressed: &[u8]) -> Option<Vec<u8>> {
    use bls12_381::G2Affine;
    let bytes: [u8; 96] = compressed.try_into().ok()?;
    let p = Option::<G2Affine>::from(G2Affine::from_compressed(&bytes))?;
    let raw = p.to_uncompressed();
    // to_uncompressed is x.c1 | x.c0 | y.c1 | y.c0, 48 bytes each.
    let mut out = vec![0u8; 256];
    for (slot, src) in [(0usize, 48usize), (1, 0), (2, 144), (3, 96)] {
        out[slot * 64 + 16..slot * 64 + 64].copy_from_slice(&raw[src..src + 48]);
    }
    Some(out)
}

/// The negation of a compressed G1 point in the EIP-2537 encoding: `x | y`,
/// each left-padded to 64 bytes.
#[must_use]
pub fn g1_neg_eip2537(compressed: &[u8]) -> Option<Vec<u8>> {
    use bls12_381::G1Affine;
    let bytes: [u8; 48] = compressed.try_into().ok()?;
    let p = Option::<G1Affine>::from(G1Affine::from_compressed(&bytes))?;
    let raw = (-p).to_uncompressed();
    let mut out = vec![0u8; 128];
    out[16..64].copy_from_slice(&raw[..48]);
    out[80..128].copy_from_slice(&raw[48..96]);
    Some(out)
}

/// The LMS public key inside a lane B member's canonical key bytes.
#[must_use]
pub fn lms_public_key(member: &LaneMemberWire) -> Option<Vec<u8>> {
    match crate::consensus::ldf::sig::LaneKey::from_bytes(&member.key).ok()? {
        crate::consensus::ldf::sig::LaneKey::Lms { public_key } => Some(public_key),
        crate::consensus::ldf::sig::LaneKey::Bpqs { .. } => None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::consensus::ldf::certificate::{CheckpointSubject, LaneAttestation};
    use crate::consensus::ldf::lanes::LaneMember;
    use crate::consensus::ldf::sig::{Lane, LaneSigner};
    use crate::settlement::global_block::{LaneSetRoots, FINALITY_POLICY_ID as P};
    use bls12_381::{G1Affine, G1Projective, G2Affine, Scalar};
    use budlum_bpqs::lms::LmsHeight;

    /// A checkpoint signed by both lanes, with everything a target needs.
    pub(crate) struct Signed {
        pub proof: LdfExportProof,
        pub trust: ExportTrust,
        pub bls_secrets: Vec<Scalar>,
    }

    fn bls_secret(i: u8) -> Scalar {
        Scalar::from(u64::from(i) * 7919 + 13)
    }

    /// Lane A of `n` members with BLS keys, lane B of `n` LMS members, a
    /// subject at `height`, `a_sign` BLS signers and `b_sign` LMS signers.
    pub(crate) fn signed(n: u8, height: u64, a_sign: usize, b_sign: usize) -> Signed {
        signed_for(n, height, a_sign, b_sign, [0x5A; 32])
    }

    /// [`signed`] for a checkpoint block with hash `block_hash`.
    pub(crate) fn signed_for(
        n: u8,
        height: u64,
        a_sign: usize,
        b_sign: usize,
        block_hash: [u8; 32],
    ) -> Signed {
        let mut a = LaneSet::new(Lane::A);
        let mut b = LaneSet::new(Lane::B);
        let mut sb = Vec::new();
        let mut secrets = Vec::new();
        for i in 1..=n {
            let sk = bls_secret(i);
            let pk = G2Affine::from(G2Affine::generator() * sk).to_compressed();
            let lane_key = LaneSigner::bpqs_test([i; 32], 5).unwrap().key();
            a.insert(LaneMember {
                id: [i; 32],
                weight: 10,
                key: lane_key,
                export_key: pk.to_vec(),
            })
            .unwrap();
            secrets.push(sk);
            let id = [0x80 | i; 32];
            let s = LaneSigner::lms(LmsHeight::H5, [0x40 | i; 32], [i; 16]);
            b.insert(LaneMember {
                id,
                weight: 2,
                key: s.key(),
                export_key: Vec::new(),
            })
            .unwrap();
            sb.push((id, s));
        }
        let subject = CheckpointSubject {
            chain_id: 45_262,
            height,
            block_hash,
            lock_hash: [0x6B; 32],
            state_root: [0x7C; 32],
            prev_certificate: [0; 32],
            lane_set_roots: LaneSetRoots {
                lane_a: a.root(),
                lane_b: b.root(),
            },
            policy_id: P,
        };
        let mb = subject.message(Lane::B);
        let lane_b: Vec<LaneAttestation> = sb
            .iter_mut()
            .take(b_sign)
            .map(|(id, s)| LaneAttestation {
                member: *id,
                signature: s.sign(height, &mb).unwrap(),
            })
            .collect();
        let certificate = LdfCertificate {
            subject,
            lane_a: Vec::new(),
            lane_b,
        };
        let wire_subject = super::super::ldf_proof::subject_wire(&certificate.subject);
        let msg = bls_message(&wire_subject, 3);
        let mut agg = G1Projective::identity();
        let mut bitmap = vec![0u8; usize::from(n).div_ceil(8)];
        for (i, sk) in secrets.iter().enumerate().take(a_sign) {
            let sig = crate::chain::finality::sign_bls(sk, &msg);
            let p = Option::<G1Affine>::from(G1Affine::from_compressed(
                &<[u8; 48]>::try_from(sig.as_slice()).unwrap(),
            ))
            .unwrap();
            agg += G1Projective::from(p);
            bitmap[i / 8] |= 1 << (i % 8);
        }
        let bls = BlsQuorum {
            epoch: 3,
            signers: bitmap,
            aggregate_signature: G1Affine::from(agg).to_compressed().to_vec(),
        };
        let proof = export_proof(ExportProfile::EvmLdf, &certificate, &a, &b, bls, None);
        let trust = ExportTrust {
            chain_id: 45_262,
            policy_id: P,
            lane_a_root: a.root(),
            lane_b_root: b.root(),
        };
        Signed {
            proof,
            trust,
            bls_secrets: secrets,
        }
    }

    #[test]
    fn both_lanes_at_two_thirds_verify_and_the_target_reads_the_node_roots() {
        let s = signed(4, 25, 3, 3);
        assert_eq!(lane_a_root(&s.proof.lane_a).unwrap(), s.trust.lane_a_root);
        let v = verify_export_proof(&s.trust, &s.proof).unwrap();
        assert_eq!(v.height, 25);
        assert_eq!(v.state_root, [0x7C; 32]);
        assert_eq!(v.trust, s.trust);
        assert_eq!(s.bls_secrets.len(), 4);
        let json = serde_json::to_string(&s.proof).unwrap();
        assert!(json.contains("\"profile\":\"evm-ldf\""));
        let back: LdfExportProof = serde_json::from_str(&json).unwrap();
        assert_eq!(back, s.proof);
    }

    #[test]
    fn either_lane_alone_never_verifies() {
        let s = signed(4, 25, 2, 4);
        assert_eq!(
            verify_export_proof(&s.trust, &s.proof),
            Err(ExportError::NoQuorum("lane A"))
        );
        let s = signed(4, 25, 4, 2);
        assert_eq!(
            verify_export_proof(&s.trust, &s.proof),
            Err(ExportError::NoQuorum("lane B"))
        );
    }

    #[test]
    fn a_forged_aggregate_or_a_foreign_set_is_refused() {
        let mut s = signed(4, 25, 3, 3);
        s.proof.bls.signers = vec![0b0111 ^ 0b1100];
        assert_eq!(
            verify_export_proof(&s.trust, &s.proof),
            Err(ExportError::BadBlsSignature)
        );
        let mut s = signed(4, 25, 3, 3);
        s.proof.bls.signers = vec![0b0001_0111];
        assert_eq!(
            verify_export_proof(&s.trust, &s.proof),
            Err(ExportError::Bitmap)
        );
        let mut s = signed(4, 25, 3, 3);
        s.proof.lane_a[0].weight = 1_000;
        assert_eq!(
            verify_export_proof(&s.trust, &s.proof),
            Err(ExportError::SetRootMismatch)
        );
        let s = signed(4, 25, 3, 3);
        let mut other = s.trust;
        other.chain_id = 1;
        assert_eq!(
            verify_export_proof(&other, &s.proof),
            Err(ExportError::WrongChain)
        );
    }

    #[test]
    fn the_rotation_follows_the_next_lane_set_root_of_the_certified_block() {
        let next = signed(5, 30, 4, 4);
        let seats_root = [0x33; 32];
        let committed = next_lane_set_root(
            &next.trust.lane_a_root,
            &next.trust.lane_b_root,
            &seats_root,
        );
        let mut block = crate::core::block::Block::new(25, String::new(), Vec::new());
        block.next_lane_set_root = Some(committed);
        let fields: Vec<HexBytes> = block
            .hash_preimage_fields()
            .into_iter()
            .map(HexBytes)
            .collect();
        assert_eq!(
            crate::core::hash::hash_fields_bytes(
                &fields.iter().map(|f| f.0.as_slice()).collect::<Vec<_>>()
            ),
            block.calculate_hash_bytes()
        );
        assert_eq!(
            rotation_root(&fields, &block.calculate_hash_bytes()),
            Ok(committed)
        );
        let rotation = ExportRotation {
            header_fields: fields,
            next_lane_a: next.proof.lane_a.clone(),
            next_lane_b: next.proof.lane_b.clone(),
            seats_root,
        };
        // The rotation's block must be the certified one.
        let mut elsewhere = signed(4, 25, 3, 3);
        elsewhere.proof.rotation = Some(rotation.clone());
        assert_eq!(
            verify_export_proof(&elsewhere.trust, &elsewhere.proof),
            Err(ExportError::Rotation(
                "the preimage does not hash to the block"
            ))
        );
        let mut s = signed_for(4, 25, 3, 3, block.calculate_hash_bytes());
        s.proof.rotation = Some(rotation.clone());
        let v = verify_export_proof(&s.trust, &s.proof).unwrap();
        assert_eq!(v.trust, next.trust);
        // Sets other than the committed ones are refused.
        let mut s = signed_for(4, 25, 3, 3, block.calculate_hash_bytes());
        let mut wrong = rotation;
        wrong.seats_root = [0x34; 32];
        s.proof.rotation = Some(wrong);
        assert_eq!(
            verify_export_proof(&s.trust, &s.proof),
            Err(ExportError::Rotation(
                "the next sets are not the committed ones"
            ))
        );
    }

    #[test]
    fn the_eip2537_encodings_hold_the_same_points() {
        let pk = G2Affine::from(G2Affine::generator() * bls_secret(1)).to_compressed();
        let enc = g2_eip2537(&pk).unwrap();
        assert_eq!(enc.len(), 256);
        assert!(enc[..16].iter().all(|b| *b == 0));
        let generator = g2_eip2537(&G2Affine::generator().to_compressed()).unwrap();
        assert_eq!(
            hex::encode(&generator[16..64]),
            "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"
        );
        let sig = crate::chain::finality::sign_bls(&bls_secret(1), b"m");
        assert_eq!(g1_neg_eip2537(&sig).unwrap().len(), 128);
        assert!(ExportProfile::parse("evm-ldf").is_some());
        assert!(ExportProfile::parse("bls-only").is_none());
    }
}
