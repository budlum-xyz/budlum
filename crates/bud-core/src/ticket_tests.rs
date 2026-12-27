use super::*;
use bls12_381::Scalar;

fn keys(season: u16, class: u8) -> [Scalar; TICKET_BOARD] {
    std::array::from_fn(|i| {
        Scalar::from(1_000 * u64::from(season) + 10 * u64::from(class) + i as u64 + 1)
    })
}
fn board(season: u16, class: u8) -> Option<[G2Affine; TICKET_BOARD]> {
    (season < 9).then(|| keys(season, class).map(|k| (G2Projective::generator() * k).into()))
}
fn ticket(i: u64, season: u16, class: u8, members: u8) -> Shown {
    let names = h(&[b"owner", &i.to_le_bytes()]);
    let k: Scalar = (0..TICKET_BOARD)
        .filter(|j| members >> j & 1 == 1)
        .map(|j| keys(season, class)[j])
        .sum();
    let s = G1Affine::from(ticket_point(1, season, class, &names) * k).to_compressed();
    Shown {
        season,
        class,
        names,
        members,
        signature: s,
    }
}

#[test]
fn a_block_of_tickets_passes_whole_or_not_at_all() {
    let all: Vec<Shown> = (0..24)
        .map(|i| {
            ticket(
                i,
                3 + (i % 2) as u16,
                1 + (i % 3) as u8,
                [0x1f, 0x7f][(i % 5 == 0) as usize],
            )
        })
        .collect();
    assert_eq!(verify_tickets(1, &all, board), Ok(()));
    assert_eq!(verify_tickets(1, &[], board), Ok(()));
    assert!(verify_tickets(2, &all, board).is_err());
    for i in 0..all.len() {
        let mut bad = all.clone();
        bad[i].names[0] ^= 1;
        assert_eq!(verify_tickets(1, &bad, board), Err(TicketError::Signature));
    }
    // two signatures changed places: their plain sum is still right
    let mut bad = all.clone();
    (bad[0].signature, bad[6].signature) = (all[6].signature, all[0].signature);
    assert_eq!(verify_tickets(1, &bad, board), Err(TicketError::Signature));
    assert_eq!(
        verify_tickets(1, &[ticket(1, 3, 1, 0x0f)], board),
        Err(TicketError::Shape)
    );
    assert_eq!(
        verify_tickets(1, &[ticket(1, 3, 1, 0x9f)], board),
        Err(TicketError::Shape)
    );
    assert_eq!(
        verify_tickets(
            1,
            &[Shown {
                season: 9,
                ..all[0]
            }],
            board
        ),
        Err(TicketError::NoKeys)
    );
}

#[test]
fn the_ticket_vector_is_that_of_the_second_implementation() {
    let t = ticket(7, 3, 1, 0x1f);
    let expected = "020c9e179bd97344b0376726e66c4c99c739ffd188586b9bdf6d4304fa476792";
    assert_eq!(hex::encode(h(&[&t.signature])), expected);
}

/// The most tickets a block carries: a million bytes of opening and
/// registering, 337 bytes a volume.
#[test]
fn a_full_block_of_tickets_is_checked_within_a_second() {
    let all: Vec<Shown> = (0..2_967)
        .map(|i| ticket(i, 3, 1 + (i % 4) as u8, 0x1f))
        .collect();
    let started = std::time::Instant::now();
    verify_tickets(1, &all, board).unwrap();
    let took = started.elapsed();
    // An unoptimized build proves the answer, an optimized one the time.
    assert!(
        cfg!(debug_assertions) || took.as_millis() < 1_000,
        "{took:?}"
    );
}

#[test]
fn a_wrong_ticket_is_found_and_the_others_stand() {
    let mut all: Vec<Shown> = (0..33).map(|i| ticket(i, 3, 1, 0x1f)).collect();
    all[4].names[0] ^= 1;
    all[31].signature = all[30].signature;
    assert_eq!(wrong_tickets(1, &all, &board), [4, 31]);
    assert!(wrong_tickets(1, &all[5..31], &board).is_empty());
    assert!(wrong_tickets(1, &[], &board).is_empty());
}

#[test]
fn a_key_needs_its_secret() {
    let (mine, other) = (keys(3, 1)[0], keys(3, 1)[1]);
    let public = ticket_public(&mine).to_compressed();
    let proof = prove_possession(1, 3, 1, &mine);
    assert_eq!(
        check_possession((1, 3, 1), &public, &proof),
        Ok(ticket_public(&mine))
    );
    let theirs = prove_possession(1, 3, 1, &other);
    assert_eq!(
        check_possession((1, 3, 1), &public, &theirs),
        Err(TicketError::Signature)
    );
    // and one network's, season's or class's proof is no other's
    for place in [(2, 3, 1), (1, 4, 1), (1, 3, 2)] {
        assert_eq!(
            check_possession(place, &public, &proof),
            Err(TicketError::Signature)
        );
    }
}

#[test]
fn a_member_that_answers_wrong_is_seen_before_the_buyer_unblinds() {
    let secret = keys(3, 1)[0];
    let asked: Vec<[u8; 48]> = (0..5u8)
        .map(|i| {
            blind(
                &ticket_point(1, 3, 1, &[i; 32]),
                &blind_factor(&[i + 9; 32]),
            )
        })
        .collect();
    let mut given: Vec<[u8; 48]> = asked
        .iter()
        .map(|b| sign_blinded(&secret, b).unwrap())
        .collect();
    let key = ticket_public(&secret);
    assert_eq!(check_answers(&key, &asked, &given), Ok(()));
    given.swap(1, 2);
    assert_eq!(
        check_answers(&key, &asked, &given),
        Err(TicketError::Signature)
    );
    assert_eq!(
        check_answers(&key, &asked, &given[..4]),
        Err(TicketError::Shape)
    );
}
