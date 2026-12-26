//! The network that makes itself smaller: a shorter QR video of the same
//! content takes the place of an object once a committee opened it.

use super::bud_film::{film, plain};
use crate::bud::film::FilmName;
use crate::bud::registry::{
    BondOut, BudQuery, BudRegistry, ReencodeStage, Registered, RegistryError,
};

const OWNER: [u8; 32] = [1; 32];
const PROPOSER: [u8; 32] = [2; 32];
const LIFE: u64 = 40_000;
const SHORT_LIFE: u64 = 6_000;

/// A registry whose price is far above its smallest fee, so that two objects
/// of these sizes do not cost the same.
fn registry() -> BudRegistry {
    let mut r = super::bud_film::registry();
    let mut params = *r.params();
    params.fees.price_per_gib_year *= 10_000;
    r.set_params(params);
    r
}

/// A content no codec of the register makes shorter.
fn content(seed: u32) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9) | 1;
    (0..200_000)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 11) as u8
        })
        .collect()
}

fn put(r: &mut BudRegistry, owner: [u8; 32], content: &[u8]) -> [u8; 32] {
    let epoch = r.epoch();
    let Ok(Registered::New(key)) = r.register_placed(owner, plain(content).record, epoch, LIFE)
    else {
        panic!("a plain object registers");
    };
    r.ack_all(&key);
    r.confirm_for_tests(&key);
    key
}

fn shorter(r: &mut BudRegistry, content: &[u8], sources: &[[u8; 32]]) -> [u8; 32] {
    let names: Vec<FilmName> = sources
        .iter()
        .map(|s| r.object(s).unwrap().record.reference.name.unwrap())
        .collect();
    let (record, head) = film(content, &names, sources);
    let epoch = r.epoch();
    let key = match r.register_film(PROPOSER, record, sources, &head, epoch, SHORT_LIFE) {
        Ok(Registered::New(key)) => key,
        other => panic!("{other:?}"),
    };
    r.ack_all(&key);
    r.confirm_for_tests(&key);
    key
}

fn step(r: &mut BudRegistry) {
    let next = r.epoch() + 1;
    r.step_reencodings_for_tests(next, 40, 4);
}

fn step_to(r: &mut BudRegistry, epoch: u64) {
    r.step_reencodings_for_tests(epoch, 40, 4);
}

fn committee(r: &BudRegistry, old: &[u8; 32]) -> Vec<[u8; 32]> {
    r.reencoding(old).unwrap().committee.clone()
}

/// An object, a later content and the shorter video over it, proposed and
/// with its committee drawn.
fn proposed(r: &mut BudRegistry) -> ([u8; 32], [u8; 32], u64) {
    let old = put(r, OWNER, &content(1));
    let later = put(r, OWNER, &content(2));
    let new = shorter(r, &content(1), &[later]);
    let bond = r.reencode_object(PROPOSER, &old, &new).unwrap();
    assert!(bond > 0);
    step(r);
    (old, new, bond)
}

fn accept(r: &mut BudRegistry, old: &[u8; 32], new: &[u8; 32]) {
    for member in committee(r, old).iter().take(6) {
        r.vote_reencode(member, old, new, true).unwrap();
    }
    assert_eq!(r.reencoding(old).unwrap().stage, ReencodeStage::Probation);
}

#[test]
fn a_smaller_encoding_with_the_same_content_id_replaces_the_object() {
    let mut r = registry();
    // The new object leans on nothing: what stands on the old one must not
    // read further for the change.
    let old = put(&mut r, OWNER, &content(1));
    let new = shorter(&mut r, &content(1), &[]);
    let bond = r.reencode_object(PROPOSER, &old, &new).unwrap();
    step(&mut r);
    let lean = shorter_over(&mut r, &old);
    let id = r.object(&old).unwrap().record.content_id;
    let ends = r.object(&old).unwrap().expires_at;
    accept(&mut r, &old, &new);
    // Through the probation the old object answers under its key.
    let due = r.reencoding(&old).unwrap().due;
    step_to(&mut r, due - 1);
    assert_eq!(r.query_json(&BudQuery::Object(old))["status"], "live");
    step_to(&mut r, due);
    assert!(r.object(&old).is_none() && r.reencoding(&old).is_none());
    let stands = r.object(&new).unwrap();
    assert_eq!(stands.record.content_id, id);
    assert_eq!(stands.owner, OWNER);
    assert!(stands.expires_at >= ends, "the owner's time is kept");
    // The old key leads to it, and what leaned on the old one leans on it.
    let answer = r.query_json(&BudQuery::Object(old));
    assert_eq!(answer["status"], "replaced");
    assert_eq!(answer["replaced_by"], hex::encode(new));
    assert_eq!(r.stands_on(&lean), vec![new]);
    assert_eq!(
        r.take_bonds(),
        vec![BondOut {
            to: Some(PROPOSER),
            atoms: bond
        }]
    );
}

/// A video of a third content that leans on `source`.
fn shorter_over(r: &mut BudRegistry, source: &[u8; 32]) -> [u8; 32] {
    let name = r.object(source).unwrap().record.reference.name.unwrap();
    let (record, head) = film(&content(3), &[name], &[*source]);
    let epoch = r.epoch();
    let Ok(Registered::New(key)) =
        r.register_film(OWNER, record, &[*source], &head, epoch, SHORT_LIFE)
    else {
        panic!("a video over the object registers");
    };
    r.ack_all(&key);
    r.confirm_for_tests(&key);
    key
}

#[test]
fn a_proposal_that_could_harm_the_object_is_refused() {
    let mut r = registry();
    let old = put(&mut r, OWNER, &content(1));
    let other = put(&mut r, OWNER, &content(2));
    let new = shorter(&mut r, &content(1), &[other]);
    let refused = |r: &mut BudRegistry, by, a: &[u8; 32], b: &[u8; 32]| {
        let root = r.state_root();
        assert!(r.reencode_object(by, a, b).is_err());
        assert_eq!(r.state_root(), root, "a refusal changes nothing");
    };
    // Another content, the longer for the shorter, a stranger's object.
    refused(&mut r, PROPOSER, &other, &new);
    refused(&mut r, OWNER, &new, &old);
    refused(&mut r, OWNER, &old, &new);
    // A video over the very object it would replace.
    let mut r = registry();
    let old = put(&mut r, OWNER, &content(1));
    let above = shorter_over(&mut r, &old);
    let circle = shorter(&mut r, &content(1), &[above]);
    refused(&mut r, PROPOSER, &old, &circle);
}

#[test]
fn six_of_eight_votes_and_no_refusal_accept_a_reencoding() {
    let mut r = registry();
    let (old, new, bond) = proposed(&mut r);
    let members = committee(&r, &old);
    assert_eq!(members.len(), 8);
    assert!(!members.contains(&PROPOSER) && !members.contains(&OWNER));
    assert_eq!(
        r.vote_reencode(&[250; 32], &old, &new, true),
        Err(RegistryError::NotAuthorized)
    );
    for member in &members[..5] {
        assert_eq!(r.reencode_votes_due(member), vec![(old, new)]);
        r.vote_reencode(member, &old, &new, true).unwrap();
        assert!(r.reencode_votes_due(member).is_empty());
        assert!(r.vote_reencode(member, &old, &new, true).is_err());
    }
    assert_eq!(r.reencoding(&old).unwrap().stage, ReencodeStage::Voting);
    r.vote_reencode(&members[5], &old, &new, true).unwrap();
    assert_eq!(r.reencoding(&old).unwrap().stage, ReencodeStage::Probation);

    // One vote against and six for: nothing is replaced, nobody is punished.
    let mut r = registry();
    let (old, new, _) = proposed(&mut r);
    let members = committee(&r, &old);
    r.vote_reencode(&members[0], &old, &new, false).unwrap();
    for member in &members[1..6] {
        r.vote_reencode(member, &old, &new, true).unwrap();
    }
    assert!(r.reencoding(&old).is_none() && r.object(&old).is_some());
    assert_eq!(
        r.take_bonds(),
        vec![BondOut {
            to: Some(PROPOSER),
            atoms: bond
        }]
    );

    // A network with too few domains draws no committee, and the proposal
    // runs out.
    let mut r = registry();
    let old = put(&mut r, OWNER, &content(1));
    let later = put(&mut r, OWNER, &content(2));
    let new = shorter(&mut r, &content(1), &[later]);
    r.reencode_object(PROPOSER, &old, &new).unwrap();
    let due = r.reencoding(&old).unwrap().due;
    r.step_reencodings_for_tests(1, 40, 2);
    assert!(committee(&r, &old).is_empty());
    r.step_reencodings_for_tests(due + 1, 40, 2);
    assert!(r.reencoding(&old).is_none());
}

#[test]
fn a_fault_in_probation_restores_the_old_encoding_and_burns_the_bond() {
    let burned = |bond| BondOut {
        to: None,
        atoms: bond,
    };
    // A second committee finds that it does not open.
    let mut r = registry();
    let (old, new, bond) = proposed(&mut r);
    let before = serde_json::to_value(r.object(&old).unwrap()).unwrap();
    accept(&mut r, &old, &new);
    let deposit = r.challenge_reencode([3; 32], &old).unwrap();
    assert_eq!(deposit, bond / 2);
    step(&mut r);
    for member in committee(&r, &old).iter().take(6) {
        r.vote_reencode(member, &old, &new, false).unwrap();
    }
    assert!(r.reencoding(&old).is_none());
    let after = serde_json::to_value(r.object(&old).unwrap()).unwrap();
    assert_eq!(after, before, "the old object was never touched");
    assert_eq!(
        r.take_bonds(),
        vec![
            burned(bond),
            BondOut {
                to: Some([3; 32]),
                atoms: deposit
            }
        ]
    );

    // The new object is lost while it is on probation.
    let mut r = registry();
    let (old, new, bond) = proposed(&mut r);
    accept(&mut r, &old, &new);
    r.drop_for_tests(&new);
    step(&mut r);
    assert!(r.object(&old).is_some() && r.reencoding(&old).is_none());
    assert_eq!(r.take_bonds(), vec![burned(bond)]);

    // A challenge the second committee does not follow costs its deposit.
    let mut r = registry();
    let (old, new, _) = proposed(&mut r);
    accept(&mut r, &old, &new);
    let deposit = r.challenge_reencode([3; 32], &old).unwrap();
    step(&mut r);
    accept(&mut r, &old, &new);
    assert_eq!(r.take_bonds(), vec![burned(deposit)]);
}

#[test]
fn half_of_the_saved_fee_extends_the_lifetime() {
    let mut r = registry();
    let (old, new, _) = proposed(&mut r);
    accept(&mut r, &old, &new);
    let due = r.reencoding(&old).unwrap().due;
    step_to(&mut r, due - 1);
    let ends = r.object(&old).unwrap().expires_at;
    step_to(&mut r, due);
    let stands = r.object(&new).unwrap();
    // The new object and the content it leans on live a quarter longer for
    // half of what the old one no longer costs.
    assert!(
        stands.expires_at > ends + (ends - due) / 4,
        "{} after {ends}",
        stands.expires_at
    );
}
