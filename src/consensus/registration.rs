//! The validator key binding rule: the one check that decides whether a
//! consensus key registration may be attached to a validator address.
//!
//! Mempool admission and block validation in `Blockchain`, the account-state
//! transition and the executor all call [`verify_consensus_keys`]; there is no
//! second definition. The sender's transaction signature binds the address to
//! the registration it carries. This rule binds the rest:
//!
//! - the BLS key is of the pinned RFC 9380 suite and proves possession of its
//!   secret with a proof of possession over the validator address and the
//!   chain id, so a key registered for one address or one chain is no use for
//!   another;
//! - the leader commitment is a chain head that is not all zero, over a chain
//!   whose length is between one and the election chain length;
//! - the PQ key is a well-formed key of the validator suite.

use crate::chain::finality::{verify_pop, ValidatorEntry, BLS_SCHEME_RFC9380_V1};
use crate::consensus::hash_chain_election::ELECTION_CHAIN_LENGTH;
use crate::core::address::Address;
use crate::core::transaction::ConsensusKeyRegistration;

/// Why a consensus key registration was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrationError {
    /// The registration names a BLS suite other than the pinned one.
    BlsScheme(String),
    /// The leader commitment is all zero.
    ZeroLeaderCommitment,
    /// The leader chain length is zero or above the election chain length.
    LeaderChainLength(u64),
    /// The BLS key or its proof of possession does not verify for this
    /// address and chain.
    ProofOfPossession,
    /// The PQ key is not a well-formed key of the validator suite.
    PqKey(String),
}

impl std::fmt::Display for RegistrationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BlsScheme(got) => {
                write!(f, "Expected BLS scheme {BLS_SCHEME_RFC9380_V1}, got {got}")
            }
            Self::ZeroLeaderCommitment => f.write_str("The leader commitment must not be all zero"),
            Self::LeaderChainLength(_) => {
                f.write_str("The leader commitment chain length is out of range")
            }
            Self::ProofOfPossession => {
                f.write_str("BLS public key or RFC 9380 proof of possession is invalid")
            }
            Self::PqKey(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for RegistrationError {}

impl From<RegistrationError> for String {
    fn from(error: RegistrationError) -> Self {
        error.to_string()
    }
}

/// Checks a consensus key registration for `validator` on `chain_id`.
///
/// # Errors
///
/// [`RegistrationError`] naming the first check that failed, in the order the
/// module header lists them.
pub fn verify_consensus_keys(
    registration: &ConsensusKeyRegistration,
    validator: Address,
    chain_id: u64,
) -> Result<(), RegistrationError> {
    if registration.scheme_id != BLS_SCHEME_RFC9380_V1 {
        return Err(RegistrationError::BlsScheme(registration.scheme_id.clone()));
    }
    let leader = &registration.leader_commitment;
    if leader.commitment == [0u8; 32] {
        return Err(RegistrationError::ZeroLeaderCommitment);
    }
    if leader.length == 0 || leader.length > ELECTION_CHAIN_LENGTH {
        return Err(RegistrationError::LeaderChainLength(leader.length));
    }
    let entry = ValidatorEntry {
        address: validator,
        stake: 0,
        bls_public_key: registration.bls_public_key.clone(),
        pop_signature: registration.pop_signature.clone(),
        pq_public_key: registration.pq_public_key.clone(),
    };
    if !verify_pop(&entry, chain_id) {
        return Err(RegistrationError::ProofOfPossession);
    }
    crate::crypto::primitives::PqKeyPair::validate_public_key(&registration.pq_public_key)
        .map_err(|error| RegistrationError::PqKey(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::primitives::ValidatorKeys;

    const CHAIN: u64 = crate::core::transaction::DEFAULT_CHAIN_ID;

    fn honest() -> (Address, ConsensusKeyRegistration) {
        let keys = ValidatorKeys::generate().expect("validator keys");
        let registration = keys
            .consensus_key_registration(CHAIN)
            .expect("registration");
        (keys.address(), registration)
    }

    /// Every way a registration can be wrong, and the honest one, with the
    /// address and chain it is checked against.
    fn corpus() -> Vec<(&'static str, Address, u64, ConsensusKeyRegistration)> {
        let (address, good) = honest();
        let (other_address, other) = honest();
        let mut cases = vec![
            ("honest", address, CHAIN, good.clone()),
            ("other honest", other_address, CHAIN, other.clone()),
            ("another address", other_address, CHAIN, good.clone()),
            ("another chain", address, CHAIN + 1, good.clone()),
            ("chain zero", address, 0, good.clone()),
        ];
        let mut case = good.clone();
        case.scheme_id = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_".into();
        cases.push(("another BLS suite", address, CHAIN, case));
        let mut case = good.clone();
        case.leader_commitment.commitment = [0; 32];
        cases.push(("zero leader commitment", address, CHAIN, case));
        let mut case = good.clone();
        case.leader_commitment.length = 0;
        cases.push(("empty leader chain", address, CHAIN, case));
        let mut case = good.clone();
        case.leader_commitment.length = ELECTION_CHAIN_LENGTH;
        cases.push(("longest leader chain", address, CHAIN, case));
        let mut case = good.clone();
        case.leader_commitment.length = ELECTION_CHAIN_LENGTH + 1;
        cases.push(("too long leader chain", address, CHAIN, case));
        let mut case = good.clone();
        case.bls_public_key = other.bls_public_key.clone();
        cases.push(("borrowed BLS key", address, CHAIN, case));
        let mut case = good.clone();
        case.pop_signature = other.pop_signature.clone();
        cases.push(("borrowed proof of possession", address, CHAIN, case));
        let mut case = good.clone();
        case.pop_signature.clear();
        cases.push(("missing proof of possession", address, CHAIN, case));
        let mut case = good.clone();
        case.bls_public_key = vec![0; 96];
        cases.push(("zero BLS key", address, CHAIN, case));
        let mut case = good.clone();
        case.pq_public_key.truncate(case.pq_public_key.len() - 1);
        cases.push(("short PQ key", address, CHAIN, case));
        let mut case = good.clone();
        case.pq_public_key.clear();
        cases.push(("missing PQ key", address, CHAIN, case));
        let mut case = good;
        case.pq_public_key = other.pq_public_key;
        cases.push(("another validator's PQ key", address, CHAIN, case));
        cases
    }

    /// Every case of the corpus gets the verdict written here. The PQ key is
    /// checked for form only, so a registration carrying another validator's
    /// well-formed PQ key passes this rule; the BLS key is the one bound to
    /// the address by a proof of possession.
    #[test]
    fn the_rule_decides_every_case_of_the_corpus() {
        const ACCEPTED: [&str; 4] = [
            "honest",
            "other honest",
            "longest leader chain",
            "another validator's PQ key",
        ];
        for (name, address, chain_id, registration) in corpus() {
            let verdict = verify_consensus_keys(&registration, address, chain_id);
            assert_eq!(
                verdict.is_ok(),
                ACCEPTED.contains(&name),
                "{name}: {verdict:?}"
            );
        }
    }

    #[test]
    fn an_honest_registration_verifies() {
        let (address, registration) = honest();
        assert_eq!(verify_consensus_keys(&registration, address, CHAIN), Ok(()));
    }

    #[test]
    fn each_refusal_names_its_check() {
        let expected = [
            ("another address", RegistrationError::ProofOfPossession),
            ("another chain", RegistrationError::ProofOfPossession),
            (
                "another BLS suite",
                RegistrationError::BlsScheme("BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_".into()),
            ),
            (
                "zero leader commitment",
                RegistrationError::ZeroLeaderCommitment,
            ),
            (
                "empty leader chain",
                RegistrationError::LeaderChainLength(0),
            ),
            (
                "too long leader chain",
                RegistrationError::LeaderChainLength(ELECTION_CHAIN_LENGTH + 1),
            ),
            ("borrowed BLS key", RegistrationError::ProofOfPossession),
            (
                "borrowed proof of possession",
                RegistrationError::ProofOfPossession,
            ),
            (
                "missing proof of possession",
                RegistrationError::ProofOfPossession,
            ),
            ("zero BLS key", RegistrationError::ProofOfPossession),
        ];
        let corpus = corpus();
        for (name, error) in expected {
            let (_, address, chain_id, registration) = corpus
                .iter()
                .find(|(case, ..)| *case == name)
                .expect("case in corpus");
            assert_eq!(
                verify_consensus_keys(registration, *address, *chain_id),
                Err(error),
                "{name}"
            );
        }
        for name in ["short PQ key", "missing PQ key"] {
            let (_, address, chain_id, registration) = corpus
                .iter()
                .find(|(case, ..)| *case == name)
                .expect("case in corpus");
            assert!(
                matches!(
                    verify_consensus_keys(registration, *address, *chain_id),
                    Err(RegistrationError::PqKey(_))
                ),
                "{name}"
            );
        }
    }
}
