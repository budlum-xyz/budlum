//! WIRING: unwired - no dispute or slashing path takes a DA fraud proof yet;
//! the anchored-domain record that checked one was removed with the
//! unification ledger, and DA committee slashing has no door of its own.
//!
//! DA fraud proofs against a signed [`DaHeader`]: a single-axis bad encoding,
//! a cell that opens differently under the row and the column roots, and a
//! committee that signed two headers at one height. [`verify_da_fraud_proof`]
//! checks one and names the signers it makes slashable.

use super::*;

/// Axis selector for a 2D Reed-Solomon bad-encoding fraud proof.
///
/// WIRING: Distinguishes row and column openings inside [`DaFraudKind::BadAxisEncoding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaAxis {
    /// Horizontal row axis committed under `DaHeader::row_roots_root`.
    Row,
    /// Vertical column axis committed under `DaHeader::col_roots_root`.
    Col,
}

/// Authenticated raw share opening along a committed row or column Merkle root.
///
/// WIRING: Source-share witness inside [`DaFraudKind::BadAxisEncoding`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaOpenedAxisShare {
    pub share_index: u16,
    pub share_bytes: Vec<u8>,
    pub share_to_axis_branch: Vec<Hash32>,
}

/// Compact, deterministically verifiable fraud evidence against a signed [`DaHeader`].
///
/// WIRING: Variant payload of [`DaFraudProof`] verified by [`verify_da_fraud_proof`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaFraudKind {
    /// Al-Bassam et al. single-axis bad-encoding fraud proof: `k = square_size / 2`
    /// Merkle-authenticated shares define a unique degree `< k` Reed-Solomon
    /// polynomial whose canonical evaluation at `bad_index` disagrees with the
    /// committed digest at `bad_index` under the same row or column root.
    BadAxisEncoding {
        axis: DaAxis,
        axis_index: u16,
        axis_root: Hash32,
        axis_to_header_branch: Vec<Hash32>,
        source_openings: Vec<DaOpenedAxisShare>,
        bad_index: u16,
        bad_share_digest: Hash32,
        bad_share_to_axis_branch: Vec<Hash32>,
    },
    /// Dual-axis inconsistency proof: cell `(row, col)` opens to two distinct
    /// share digests under `header.row_roots_root` and `header.col_roots_root`.
    AxisCellMismatch {
        row: u16,
        col: u16,
        row_share_digest: Hash32,
        row_root: Hash32,
        share_to_row_branch: Vec<Hash32>,
        row_to_axis_branch: Vec<Hash32>,
        col_share_digest: Hash32,
        col_root: Hash32,
        share_to_col_branch: Vec<Hash32>,
        col_to_axis_branch: Vec<Hash32>,
    },
    /// Slashable committee equivocation: committee member(s) signed two distinct
    /// canonical `DaHeader` roots at the exact same `(network, namespace_id, height)`.
    HeaderEquivocation {
        conflicting_header: DaHeader,
        conflicting_signatures: Vec<DaAttestationSig>,
    },
}

/// Signed DA fraud proof bundle evaluated by [`verify_da_fraud_proof`].
///
/// WIRING: the input of [`verify_da_fraud_proof`], the dispute door for DA
/// committee slashing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaFraudProof {
    pub header: DaHeader,
    pub signatures: Vec<DaAttestationSig>,
    pub kind: DaFraudKind,
}

/// Deterministic slashable attribution emitted when [`verify_da_fraud_proof`] succeeds.
///
/// WIRING: the result of [`verify_da_fraud_proof`], read by the caller that
/// slashes the named signers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaFraudVerdict {
    pub height: u64,
    pub invalid_data_root: Hash32,
    pub slashable_signers: Vec<[u8; 32]>,
    pub slashed_weight: u128,
    pub total_committee_weight: u128,
    pub quorum_safety_breached: bool,
}

fn verify_da_committee_map(
    pinned: &PinnedDaCommittee,
) -> Result<(BTreeMap<[u8; 32], &DaCommitteeMember>, u128), AdapterError> {
    if pinned.members.is_empty() || pinned.members.len() > MAX_DA_COMMITTEE {
        return Err(AdapterError::ConsensusRule {
            rule: format!(
                "pinned DA committee size {} outside 1..={MAX_DA_COMMITTEE}",
                pinned.members.len()
            ),
        });
    }
    let mut map = BTreeMap::new();
    let mut total = 0u128;
    for m in &pinned.members {
        if m.ed25519_pubkey == [0u8; 32] || m.voting_weight == 0 {
            return Err(AdapterError::ConsensusRule {
                rule: "pinned DA committee contains zero pubkey or zero weight".into(),
            });
        }
        if map.insert(m.ed25519_pubkey, m).is_some() {
            return Err(AdapterError::ConsensusRule {
                rule: "pinned DA committee contains duplicate pubkey".into(),
            });
        }
        total = total
            .checked_add(u128::from(m.voting_weight))
            .ok_or_else(|| AdapterError::ConsensusRule {
                rule: "pinned DA committee stake overflows u128".into(),
            })?;
    }
    Ok((map, total))
}

fn verify_da_header_signatures(
    network: &str,
    header: &DaHeader,
    namespace_id: &Hash32,
    signatures: &[DaAttestationSig],
    members: &BTreeMap<[u8; 32], &DaCommitteeMember>,
) -> Result<BTreeSet<[u8; 32]>, AdapterError> {
    if signatures.is_empty() || signatures.len() > MAX_DA_COMMITTEE {
        return Err(AdapterError::ConsensusRule {
            rule: "DA fraud proof signature list is empty or exceeds committee cap".into(),
        });
    }
    let expected_root = compute_da_data_root(
        header.square_size,
        &header.nmt_roots_root,
        &header.row_roots_root,
        &header.col_roots_root,
    );
    if !bool::from(subtle::ConstantTimeEq::ct_eq(
        expected_root.as_slice(),
        header.data_root.as_slice(),
    )) {
        return Err(AdapterError::ConsensusRule {
            rule: "DA fraud proof header data_root does not match axis commitments".into(),
        });
    }
    let vote = da_header_sign_bytes(network, header, namespace_id);
    let mut signers = BTreeSet::new();
    for sig in signatures {
        if !signers.insert(sig.signer_pubkey) {
            return Err(AdapterError::ConsensusRule {
                rule: "duplicate signer in DA fraud proof".into(),
            });
        }
        let Some(member) = members.get(&sig.signer_pubkey) else {
            return Err(AdapterError::ConsensusRule {
                rule: "DA fraud proof cites signature from non-committee key".into(),
            });
        };
        crate::crypto::primitives::verify_signature(&vote, &sig.ed25519_sig, &sig.signer_pubkey)
            .map_err(|_| AdapterError::Crypto {
                what: "DA fraud proof Ed25519 signature invalid".into(),
            })?;
        if !member.pq_pubkey.is_empty() {
            if sig.pq_sig.is_empty() {
                return Err(AdapterError::Crypto {
                    what: "DA fraud proof omits mandatory ML-DSA-65 co-signature".into(),
                });
            }
            crate::crypto::primitives::PqKeyPair::verify(
                &member.pq_pubkey,
                crate::crypto::ctx::CROSS_DOMAIN_V1,
                &vote,
                &sig.pq_sig,
            )
            .map_err(|_| AdapterError::Crypto {
                what: "DA fraud proof ML-DSA-65 co-signature invalid".into(),
            })?;
        }
    }
    Ok(signers)
}

/// Verify a compact DA fraud proof and attribute slashable committee weight.
///
/// Covers 2D Reed-Solomon bad-encoding, row/column axis mismatch, and committee
/// header equivocation, returning the sorted set of slashable committee signers.
///
/// Guarantees zero false positives against any honestly extended 2D Reed-Solomon
/// square while catching every single-cell encoding or equivocation fault with
/// `O(k)` share openings.
///
/// # Errors
///
/// Returns [`AdapterError`] if any committee signature (including mandatory
/// ML-DSA-65 co-signatures) or Merkle opening fails, or if the challenged square
/// is in fact validly encoded (no fraud established).
///
/// WIRING: Settlement dispute and committee-slashing entry point complementing
/// [`DataAvailabilityAdapter`] probabilistic DAS intake.
pub fn verify_da_fraud_proof(
    network: &str,
    pinned: &PinnedDaCommittee,
    proof: &DaFraudProof,
) -> Result<DaFraudVerdict, AdapterError> {
    if network.trim().is_empty() {
        return Err(AdapterError::ConsensusRule {
            rule: "DA fraud proof network identifier must be non-empty".into(),
        });
    }
    let (member_map, total_stake) = verify_da_committee_map(pinned)?;
    let header = &proof.header;
    if !(2..=MAX_DA_SQUARE_SIZE).contains(&header.square_size)
        || !header.square_size.is_power_of_two()
    {
        return Err(AdapterError::ConsensusRule {
            rule: format!("DA fraud proof square_size {} invalid", header.square_size),
        });
    }
    let primary_signers = verify_da_header_signatures(
        network,
        header,
        &pinned.namespace_id,
        &proof.signatures,
        &member_map,
    )?;
    let axis_depth = header.square_size.trailing_zeros() as usize;

    let offenders: Vec<[u8; 32]> = match &proof.kind {
        DaFraudKind::BadAxisEncoding {
            axis,
            axis_index,
            axis_root,
            axis_to_header_branch,
            source_openings,
            bad_index,
            bad_share_digest,
            bad_share_to_axis_branch,
        } => {
            if header.square_size > MAX_FRAUD_PROOF_SQUARE_SIZE {
                return Err(AdapterError::ConsensusRule {
                    rule: format!(
                        "DA bad-encoding fraud square_size {} exceeds {MAX_FRAUD_PROOF_SQUARE_SIZE}",
                        header.square_size
                    ),
                });
            }
            if *axis_index >= header.square_size || *bad_index >= header.square_size {
                return Err(AdapterError::ConsensusRule {
                    rule: "DA bad-encoding fraud axis_index or bad_index out of range".into(),
                });
            }
            let header_axis_root = match axis {
                DaAxis::Row => &header.row_roots_root,
                DaAxis::Col => &header.col_roots_root,
            };
            if !verify_axis_branch(
                axis_root,
                *axis_index,
                axis_depth,
                axis_to_header_branch,
                header_axis_root,
            ) {
                return Err(AdapterError::ConsensusRule {
                    rule: "DA bad-encoding axis_root failed inclusion against header".into(),
                });
            }
            let k = usize::from(header.square_size / 2);
            if source_openings.len() != k {
                return Err(AdapterError::ConsensusRule {
                    rule: format!(
                        "DA bad-encoding fraud requires exactly {k} source openings, got {}",
                        source_openings.len()
                    ),
                });
            }
            let mut seen = BTreeSet::new();
            let mut indices = Vec::with_capacity(k);
            let mut share_refs = Vec::with_capacity(k);
            let mut share_len: Option<usize> = None;
            for opening in source_openings {
                if opening.share_index >= header.square_size
                    || opening.share_index == *bad_index
                    || !seen.insert(opening.share_index)
                {
                    return Err(AdapterError::ConsensusRule {
                        rule: "DA bad-encoding fraud source share index invalid or duplicated"
                            .into(),
                    });
                }
                validate_share_slice(&opening.share_bytes)?;
                if let Some(len) = share_len {
                    if opening.share_bytes.len() != len {
                        return Err(AdapterError::ConsensusRule {
                            rule: "DA bad-encoding source shares have unequal byte length".into(),
                        });
                    }
                } else {
                    share_len = Some(opening.share_bytes.len());
                }
                let digest = compute_da_share_digest(&opening.share_bytes);
                if !verify_axis_branch(
                    &digest,
                    opening.share_index,
                    axis_depth,
                    &opening.share_to_axis_branch,
                    axis_root,
                ) {
                    return Err(AdapterError::ConsensusRule {
                        rule: "DA bad-encoding source share failed axis Merkle opening".into(),
                    });
                }
                indices.push(opening.share_index);
                share_refs.push(opening.share_bytes.as_slice());
            }
            if !verify_axis_branch(
                bad_share_digest,
                *bad_index,
                axis_depth,
                bad_share_to_axis_branch,
                axis_root,
            ) {
                return Err(AdapterError::ConsensusRule {
                    rule: "DA bad-encoding challenged digest failed axis Merkle opening".into(),
                });
            }
            let weights = barycentric_weights(&indices)?;
            let expected_share = evaluate_rs_share_at(
                &indices,
                &weights,
                &share_refs,
                share_len.unwrap_or(0),
                *bad_index,
            )?;
            let expected_digest = compute_da_share_digest(&expected_share);
            if bool::from(subtle::ConstantTimeEq::ct_eq(
                expected_digest.as_slice(),
                bad_share_digest.as_slice(),
            )) {
                return Err(AdapterError::ConsensusRule {
                    rule: "challenged DA share matches canonical Reed-Solomon encoding (no fraud)"
                        .into(),
                });
            }
            primary_signers.into_iter().collect()
        }
        DaFraudKind::AxisCellMismatch {
            row,
            col,
            row_share_digest,
            row_root,
            share_to_row_branch,
            row_to_axis_branch,
            col_share_digest,
            col_root,
            share_to_col_branch,
            col_to_axis_branch,
        } => {
            if *row >= header.square_size || *col >= header.square_size {
                return Err(AdapterError::ConsensusRule {
                    rule: "DA axis-mismatch coordinate exceeds square_size".into(),
                });
            }
            let row_ok = verify_axis_branch(
                row_share_digest,
                *col,
                axis_depth,
                share_to_row_branch,
                row_root,
            ) && verify_axis_branch(
                row_root,
                *row,
                axis_depth,
                row_to_axis_branch,
                &header.row_roots_root,
            );
            let col_ok = verify_axis_branch(
                col_share_digest,
                *row,
                axis_depth,
                share_to_col_branch,
                col_root,
            ) && verify_axis_branch(
                col_root,
                *col,
                axis_depth,
                col_to_axis_branch,
                &header.col_roots_root,
            );
            if !row_ok || !col_ok {
                return Err(AdapterError::ConsensusRule {
                    rule: "DA axis-mismatch fraud proof contains invalid Merkle branch".into(),
                });
            }
            if bool::from(subtle::ConstantTimeEq::ct_eq(
                row_share_digest.as_slice(),
                col_share_digest.as_slice(),
            )) {
                return Err(AdapterError::ConsensusRule {
                    rule: "DA row and column commitments agree at challenged cell (no fraud)"
                        .into(),
                });
            }
            primary_signers.into_iter().collect()
        }
        DaFraudKind::HeaderEquivocation {
            conflicting_header,
            conflicting_signatures,
        } => {
            if conflicting_header.height != header.height {
                return Err(AdapterError::ConsensusRule {
                    rule: "DA header equivocation requires identical height".into(),
                });
            }
            if !(2..=MAX_DA_SQUARE_SIZE).contains(&conflicting_header.square_size)
                || !conflicting_header.square_size.is_power_of_two()
            {
                return Err(AdapterError::ConsensusRule {
                    rule: "DA conflicting header square_size invalid".into(),
                });
            }
            if bool::from(subtle::ConstantTimeEq::ct_eq(
                conflicting_header.data_root.as_slice(),
                header.data_root.as_slice(),
            )) && conflicting_header.time_secs == header.time_secs
            {
                return Err(AdapterError::ConsensusRule {
                    rule: "DA equivocation headers are identical (no fraud)".into(),
                });
            }
            let secondary_signers = verify_da_header_signatures(
                network,
                conflicting_header,
                &pinned.namespace_id,
                conflicting_signatures,
                &member_map,
            )?;
            let double_signers: Vec<[u8; 32]> = primary_signers
                .intersection(&secondary_signers)
                .copied()
                .collect();
            if double_signers.is_empty() {
                return Err(AdapterError::ConsensusRule {
                    rule: "no overlapping committee signer across conflicting DA headers".into(),
                });
            }
            double_signers
        }
    };

    let mut slashed_weight = 0u128;
    for pk in &offenders {
        if let Some(m) = member_map.get(pk) {
            slashed_weight = slashed_weight.saturating_add(u128::from(m.voting_weight));
        }
    }
    Ok(DaFraudVerdict {
        height: header.height,
        invalid_data_root: header.data_root,
        slashable_signers: offenders,
        slashed_weight,
        total_committee_weight: total_stake,
        quorum_safety_breached: slashed_weight.saturating_mul(3) >= total_stake,
    })
}
